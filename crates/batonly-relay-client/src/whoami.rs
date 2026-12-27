//! Asking the relay which IPv4 address it sees this computer come from
//! (C74, #1622): `GET /v1/whoami` over IPv4 only, so the answer is the
//! home's public IPv4 address (relay.md § Who is asking).
//!
//! The request is held to the relay connection's own rules: TLS with the
//! same roots and the relay's host name for SNI (plain `http` only to a
//! loopback address, as `ws://` is), only the relay's IPv4 addresses
//! dialled, no proxy from the environment, no redirect followed, at most
//! [`BODY_MAX`] bytes read, and within the caller's time. Anything but a
//! `200` whose body is `{"seen_from": "<IPv4>"}` is [`NotLearned`]: an
//! older relay (`404`), a limit (`429`), a relay error, an IPv6 or absent
//! address.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt as _, Empty, Limited};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::dns::Name;
use hyper_util::rt::TokioExecutor;

use crate::frames::{WHOAMI_PATH, WS_PATH};

/// The most of an answer's body read, bytes: `{"seen_from":"255.255.255.255"}`
/// is 32.
pub const BODY_MAX: usize = 256;

/// Why no address was learned. None of them carries an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotLearned {
    /// The relay URL is not `wss://` (or `ws://` to a loopback address),
    /// or has no host.
    BadUrl,
    /// The TLS settings could not be built.
    Tls,
    /// No IPv4 connection to the relay (no IPv4 address, refused, TLS
    /// failed).
    Unreachable,
    /// The caller's time ran out.
    TimedOut,
    /// The relay answered with this status, not `200` (`404` from a relay
    /// without `/v1/whoami`, `429`, a redirect, an error).
    Status(u16),
    /// A body too large, not JSON, or without an IPv4 `seen_from`.
    Answer,
}

/// The relay's `/v1/whoami` URL for its WebSocket URL `ws_url`
/// (`wss://host[:port]/v1/ws` gives `https://host[:port]/v1/whoami`).
///
/// # Errors
///
/// [`NotLearned::BadUrl`].
pub fn whoami_url(ws_url: &str) -> Result<http::Uri, NotLearned> {
    let uri: http::Uri = ws_url.parse().map_err(|_| NotLearned::BadUrl)?;
    let scheme = match uri.scheme_str() {
        Some("wss") => "https",
        Some("ws") => "http",
        _ => return Err(NotLearned::BadUrl),
    };
    let authority = uri.authority().ok_or(NotLearned::BadUrl)?;
    if uri.path() != WS_PATH && !uri.path().is_empty() && uri.path() != "/" {
        return Err(NotLearned::BadUrl);
    }
    if authority.as_str().contains('@') {
        return Err(NotLearned::BadUrl);
    }
    let host = authority
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let local = host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if scheme == "http" && !local {
        return Err(NotLearned::BadUrl);
    }
    format!("{scheme}://{authority}{WHOAMI_PATH}")
        .parse()
        .map_err(|_| NotLearned::BadUrl)
}

/// Ask the relay of `ws_url` for this computer's public IPv4 address,
/// within `within`. `tls` is the relay connection's own TLS settings, or
/// `None` for the system's roots ([`crate::blob::tls_config`]).
///
/// # Errors
///
/// [`NotLearned`], never with an address in it.
pub async fn whoami(
    ws_url: &str,
    tls: Option<Arc<rustls::ClientConfig>>,
    within: Duration,
) -> Result<Ipv4Addr, NotLearned> {
    let uri = whoami_url(ws_url)?;
    let tls = match tls {
        Some(t) => (*t).clone(),
        None => crate::blob::tls_config().map_err(|_| NotLearned::Tls)?,
    };
    let local_only = uri.scheme_str() == Some("http");
    let mut http = HttpConnector::new_with_resolver(V4Resolver { local_only });
    http.enforce_http(false);
    http.set_connect_timeout(Some(within));
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1()
        .wrap_connector(http);
    let client: HyperClient<_, Empty<Bytes>> = HyperClient::builder(TokioExecutor::new())
        .pool_max_idle_per_host(0)
        .build(https);
    let req = http::Request::get(uri)
        .header(http::header::ACCEPT, "application/json")
        .body(Empty::new())
        .map_err(|_| NotLearned::BadUrl)?;
    let asked = async {
        let res = client
            .request(req)
            .await
            .map_err(|_| NotLearned::Unreachable)?;
        let status = res.status();
        if status != http::StatusCode::OK {
            return Err(NotLearned::Status(status.as_u16()));
        }
        let body = Limited::new(res.into_body(), BODY_MAX)
            .collect()
            .await
            .map_err(|_| NotLearned::Answer)?
            .to_bytes();
        seen_from(&body)
    };
    tokio::time::timeout(within, asked)
        .await
        .unwrap_or(Err(NotLearned::TimedOut))
}

/// The IPv4 address in a `/v1/whoami` body.
///
/// # Errors
///
/// [`NotLearned::Answer`] when it is not `{"seen_from": "<IPv4>"}`.
pub fn seen_from(body: &[u8]) -> Result<Ipv4Addr, NotLearned> {
    #[derive(serde::Deserialize)]
    struct Body {
        seen_from: Option<String>,
    }
    let b: Body = serde_json::from_slice(body).map_err(|_| NotLearned::Answer)?;
    b.seen_from
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .ok_or(NotLearned::Answer)
}

/// The relay's host name resolved to its IPv4 addresses only, so the
/// relay sees this computer's IPv4 address. Without TLS (`local_only`),
/// only loopback addresses.
#[derive(Debug, Clone, Copy)]
struct V4Resolver {
    local_only: bool,
}

impl tower_service::Service<Name> for V4Resolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = std::io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let local_only = self.local_only;
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|a| a.is_ipv4() && (!local_only || a.ip().is_loopback()))
                .collect();
            if addrs.is_empty() {
                return Err(std::io::Error::other("the relay has no IPv4 address"));
            }
            Ok(addrs.into_iter())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_url_follows_the_relay_url_and_its_rules() {
        assert_eq!(
            whoami_url("wss://relay.example/v1/ws").unwrap().to_string(),
            "https://relay.example/v1/whoami"
        );
        assert_eq!(
            whoami_url("wss://relay.example:8443/v1/ws")
                .unwrap()
                .to_string(),
            "https://relay.example:8443/v1/whoami"
        );
        assert_eq!(
            whoami_url("ws://127.0.0.1:9000/v1/ws").unwrap().to_string(),
            "http://127.0.0.1:9000/v1/whoami"
        );
        for bad in [
            "ws://relay.example/v1/ws",
            "https://relay.example/v1/ws",
            "wss://user@relay.example/v1/ws",
            "wss://relay.example/other",
            "not a url",
        ] {
            assert_eq!(whoami_url(bad), Err(NotLearned::BadUrl), "{bad}");
        }
    }

    #[test]
    fn only_an_ipv4_seen_from_is_learned() {
        assert_eq!(
            seen_from(br#"{"seen_from":"203.0.113.7"}"#),
            Ok(Ipv4Addr::new(203, 0, 113, 7))
        );
        for bad in [
            &br#"{"seen_from":null}"#[..],
            br#"{"seen_from":"2001:db8::1"}"#,
            br#"{"seen_from":"::ffff:203.0.113.7"}"#,
            br#"{"seen_from":7}"#,
            br"{}",
            b"203.0.113.7",
        ] {
            assert_eq!(seen_from(bad), Err(NotLearned::Answer));
        }
    }
}
