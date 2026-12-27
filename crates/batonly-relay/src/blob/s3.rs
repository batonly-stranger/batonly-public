//! S3-compatible storage through AWS Signature Version 4 query-string
//! pre-signing ("Authenticating Requests: Using Query Parameters"). Works
//! with Cloudflare R2 (`region = "auto"`), `MinIO` and AWS S3.
//!
//! Upload URLs sign `content-length` as well as `host`, so the store
//! refuses a body of any other size. The payload is `UNSIGNED-PAYLOAD`:
//! integrity comes from the client-side AEAD, not from S3.
//!
//! Download URLs sign `response-content-type` and
//! `response-content-disposition`, so the store answers every download as
//! a file of opaque bytes, whatever headers the upload carried (those are
//! not signed, and the store would otherwise repeat them).
//!
//! Operators MUST set a bucket lifecycle rule that expires objects
//! after `limits.blob_max_ttl` plus a day, as a backstop for the sweeper.

use std::fmt::Write as _;
use std::time::Duration;

use async_trait::async_trait;
use batonly_core::types::Timestamp;
use bytes::Bytes;
use http_body_util::Empty;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use sha2::{Digest as _, Sha256};

use super::{Method, ObjectStore, Presign, StoreError, hex, hmac_sha256};
use crate::config::{S3Config, Secret};

type HttpsClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Empty<Bytes>>;

/// An S3-compatible bucket.
pub struct S3Store {
    scheme: String,
    host: String,
    path_prefix: String,
    region: String,
    access_key_id: String,
    secret: Secret,
    http: HttpsClient,
}

impl std::fmt::Debug for S3Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Store")
            .field("host", &self.host)
            .field("region", &self.region)
            .finish_non_exhaustive()
    }
}

/// RFC 3986 percent-encoding as `SigV4` wants it: everything but the
/// unreserved characters, with upper-case hex.
fn uri_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// What a download URL tells the store to answer with, in place of the
/// `Content-Type` and `Content-Disposition` stored with the object: a file
/// to save, never a page to show. In the order they are signed.
const DOWNLOAD_OVERRIDES: &[(&str, &str)] = &[
    ("response-content-disposition", "attachment"),
    ("response-content-type", "application/octet-stream"),
];

/// `YYYYMMDDTHHMMSSZ` for `now_ms`.
fn amz_date(now_ms: i64) -> String {
    let t = Timestamp::from_unix_seconds(now_ms.div_euclid(1000));
    String::from(t).replace(['-', ':'], "")
}

impl S3Store {
    /// A store for `cfg`, which [`crate::config::Config::validate`] has
    /// checked.
    ///
    /// # Errors
    ///
    /// The endpoint does not parse, or the TLS client cannot be built.
    pub fn new(cfg: &S3Config) -> std::io::Result<Self> {
        let uri: http::Uri = cfg
            .endpoint
            .parse()
            .map_err(|_| std::io::Error::other("blobs.s3.endpoint does not parse"))?;
        let scheme = uri.scheme_str().unwrap_or("https").to_owned();
        let authority = uri
            .authority()
            .ok_or_else(|| std::io::Error::other("blobs.s3.endpoint has no host"))?;
        let default_port = if scheme == "https" { 443 } else { 80 };
        let endpoint_host = match authority.port_u16() {
            Some(p) if p != default_port => format!("{}:{p}", authority.host()),
            _ => authority.host().to_owned(),
        };
        let (host, path_prefix) = if cfg.path_style {
            (endpoint_host, format!("/{}", uri_encode(&cfg.bucket)))
        } else {
            (format!("{}.{endpoint_host}", cfg.bucket), String::new())
        };
        Ok(Self {
            scheme,
            host,
            path_prefix,
            region: cfg.region.clone(),
            access_key_id: cfg.access_key_id.clone(),
            secret: cfg.secret_access_key.clone(),
            http: relay_https_client()?,
        })
    }

    /// The pre-signed URL for `p`. A download is answered as an attachment
    /// of opaque bytes ([`DOWNLOAD_OVERRIDES`]).
    fn sign(&self, p: &Presign<'_>) -> String {
        let overrides = match p.method {
            Method::Get => DOWNLOAD_OVERRIDES,
            _ => &[],
        };
        self.sign_with(p, overrides)
    }

    /// [`Self::sign`] with `extra` query parameters signed in: names that
    /// sort after `X-Amz-SignedHeaders`, in code-point order, each with its
    /// value as it is to be sent.
    fn sign_with(&self, p: &Presign<'_>, extra: &[(&str, &str)]) -> String {
        let date_time = amz_date(p.now_ms);
        let date = &date_time[..8];
        let scope = format!("{date}/{}/s3/aws4_request", self.region);
        let credential = format!("{}/{scope}", self.access_key_id);
        let path = format!("{}/{}", self.path_prefix, uri_encode(p.key));
        let (headers, signed) = match p.content_length {
            Some(n) => (
                format!("content-length:{n}\nhost:{}\n", self.host),
                "content-length;host",
            ),
            None => (format!("host:{}\n", self.host), "host"),
        };
        // Already in code-point order: lower-case names sort after `X-Amz-`.
        let mut query = format!(
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={}&X-Amz-Date={date_time}\
             &X-Amz-Expires={}&X-Amz-SignedHeaders={}",
            uri_encode(&credential),
            p.expires_secs.clamp(1, 604_800),
            uri_encode(signed),
        );
        for (name, value) in extra {
            let _ = write!(query, "&{}={}", uri_encode(name), uri_encode(value));
        }
        let canonical = format!(
            "{}\n{path}\n{query}\n{headers}\n{signed}\nUNSIGNED-PAYLOAD",
            p.method.as_str()
        );
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{date_time}\n{scope}\n{}",
            hex(&Sha256::digest(canonical.as_bytes()))
        );
        let k_secret = zeroize::Zeroizing::new(format!("AWS4{}", self.secret.expose()));
        let k_date = hmac_sha256(k_secret.as_bytes(), date.as_bytes());
        let k_region = hmac_sha256(&k_date, self.region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let sig = hex(&hmac_sha256(&k_signing, to_sign.as_bytes()));
        format!(
            "{}://{}{path}?{query}&X-Amz-Signature={sig}",
            self.scheme, self.host
        )
    }
}

/// An HTTPS client with the system's root certificates, for the relay's
/// own calls to the storage endpoint (deletes). Plain `http` is allowed
/// because the endpoint is operator configuration, checked by
/// [`crate::config::Config::validate`] (loopback only).
fn relay_https_client() -> std::io::Result<HttpsClient> {
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_connect_timeout(Some(Duration::from_secs(10)));
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(batonly_relay_client::blob::tls_config()?)
        .https_or_http()
        .enable_http1()
        .wrap_connector(http);
    Ok(Client::builder(TokioExecutor::new()).build(https))
}

#[async_trait]
impl ObjectStore for S3Store {
    fn presign(&self, p: &Presign<'_>) -> Result<String, StoreError> {
        Ok(self.sign(p))
    }

    async fn delete(&self, key: &str, now_ms: i64) -> Result<(), StoreError> {
        let url = self.sign(&Presign {
            method: Method::Delete,
            key,
            content_length: None,
            now_ms,
            expires_secs: 60,
            holder: None,
        });
        let req = http::Request::delete(url)
            .body(Empty::<Bytes>::new())
            .map_err(|_| StoreError("cannot build delete request".into()))?;
        let res = tokio::time::timeout(Duration::from_secs(30), self.http.request(req))
            .await
            .map_err(|_| StoreError("delete timed out".into()))?
            .map_err(|_| StoreError("delete request failed".into()))?;
        let status = res.status();
        if status.is_success() || status == http::StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(StoreError(format!(
                "delete answered HTTP {}",
                status.as_u16()
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aws_example() -> S3Store {
        // The example in AWS's "Authenticating Requests: Using Query
        // Parameters (AWS Signature Version 4)". AWS's documented example
        // credentials, not real ones.
        S3Store::new(&S3Config {
            endpoint: "https://s3.amazonaws.com".into(),
            bucket: "examplebucket".into(),
            region: "us-east-1".into(),
            path_style: false,
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: Secret::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
        })
        .unwrap()
    }

    const AWS_EXAMPLE_GET: Presign<'static> = Presign {
        method: Method::Get,
        key: "test.txt",
        content_length: None,
        now_ms: 1_369_353_600_000, // 2013-05-24T00:00:00Z
        expires_secs: 86_400,
        holder: None,
    };

    /// AWS's example has no parameters beyond the signing ones.
    #[tokio::test]
    async fn matches_the_aws_presigned_get_example() {
        let url = aws_example().sign_with(&AWS_EXAMPLE_GET, &[]);
        assert_eq!(
            url,
            "https://examplebucket.s3.amazonaws.com/test.txt\
             ?X-Amz-Algorithm=AWS4-HMAC-SHA256\
             &X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request\
             &X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host\
             &X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
        );
    }

    /// A download URL fixes the answer's content type and disposition, and
    /// both are under the signature (the expected value was computed with
    /// a separate `SigV4` implementation on the same example). Uploads and
    /// deletes carry neither.
    #[tokio::test]
    async fn a_download_url_signs_the_answer_as_an_attachment_of_bytes() {
        let s = aws_example();
        let url = s.sign(&AWS_EXAMPLE_GET);
        assert_eq!(
            url,
            "https://examplebucket.s3.amazonaws.com/test.txt\
             ?X-Amz-Algorithm=AWS4-HMAC-SHA256\
             &X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request\
             &X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host\
             &response-content-disposition=attachment\
             &response-content-type=application%2Foctet-stream\
             &X-Amz-Signature=99633de8ad57e23c39b8ed28fbce8064003b4d1576899e043512508932a1ec1e"
        );
        // Signed: another value needs another signature.
        let html = s.sign_with(
            &AWS_EXAMPLE_GET,
            &[
                ("response-content-disposition", "attachment"),
                ("response-content-type", "text/html"),
            ],
        );
        assert_ne!(
            url.rsplit_once('=').unwrap().1,
            html.rsplit_once('=').unwrap().1
        );
        // The names are in the order they are signed.
        assert!(DOWNLOAD_OVERRIDES.is_sorted());
        assert!(
            DOWNLOAD_OVERRIDES
                .iter()
                .all(|(n, _)| *n > "X-Amz-SignedHeaders")
        );
        for method in [Method::Put, Method::Delete] {
            let url = s.sign(&Presign {
                method,
                ..AWS_EXAMPLE_GET
            });
            assert!(!url.contains("response-content"), "{url}");
        }
    }

    #[tokio::test]
    async fn path_style_put_signs_the_length() {
        let s = S3Store::new(&S3Config {
            endpoint: "http://127.0.0.1:9000".into(),
            bucket: "batonly".into(),
            region: "us-east-1".into(),
            path_style: true,
            access_key_id: "test".into(),
            secret_access_key: Secret::new("test-secret"),
        })
        .unwrap();
        let p = Presign {
            method: Method::Put,
            key: "019a7a3e-6000-7000-8000-0000000000b1",
            content_length: Some(1234),
            now_ms: 1_762_956_120_400,
            expires_secs: 900,
            holder: Some("a-device"),
        };
        let url = s.sign(&p);
        assert!(
            url.starts_with("http://127.0.0.1:9000/batonly/019a7a3e-6000-7000-8000-0000000000b1?")
        );
        assert!(url.contains("X-Amz-SignedHeaders=content-length%3Bhost"));
        assert!(url.contains("X-Amz-Date=20251112T140200Z"));
        assert!(!url.contains("test-secret"));
        assert!(!url.contains("a-device"), "S3 URLs carry no holder");
        let other = s.sign(&Presign {
            content_length: Some(1235),
            ..p
        });
        assert_ne!(url, other, "the length is signed");
    }

    #[test]
    fn encoding_dates_and_default_ports() {
        let s = S3Store::new(&S3Config {
            endpoint: "https://acct.r2.cloudflarestorage.com:443".into(),
            bucket: "b-1".into(),
            access_key_id: "k".into(),
            secret_access_key: Secret::new("s"),
            ..S3Config::default()
        })
        .unwrap();
        assert_eq!(s.host, "acct.r2.cloudflarestorage.com");
        assert_eq!(s.path_prefix, "/b-1");
        assert_eq!(uri_encode("a/b c~"), "a%2Fb%20c~");
        assert_eq!(amz_date(1_369_353_600_999), "20130524T000000Z");
    }
}
