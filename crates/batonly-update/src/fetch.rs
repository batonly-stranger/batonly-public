//! Downloads: only `https`, only GitHub's release hosts, with limits.
//!
//! Requests start on `github.com` under the public releases repository's
//! `/releases/` path. GitHub answers a release download with a redirect to
//! its asset host, so redirects (at most [`MAX_REDIRECTS`]) may also go to
//! [`ASSET_HOSTS`], and nowhere else. The signature, not the host, is what
//! makes a download trusted; the host rule keeps the updater from being
//! pointed at arbitrary servers.
//!
//! The update feeds are the one exception ([`Feed`], [`fetch_feed`]): each
//! is asked for first on [`FEED_HOST`], a name the project controls, which
//! answers with a redirect to the feed's file in the releases repository.
//! That host is asked for the two feed files and nothing else, and what it
//! can change is small: the feed it serves itself, or nothing. Its redirect
//! is followed only to the feed's own file on GitHub; anything else it
//! answers is passed over and that file is read instead. Releases, their
//! `SHA256SUMS`, signatures and archives never come from it.

use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt as _, Empty};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;

use crate::{RELEASES_REPO, UpdateError};

/// Where release downloads start.
pub const RELEASE_HOST: &str = "github.com";
/// GitHub's release asset hosts, which release downloads redirect to.
pub const ASSET_HOSTS: &[&str] = &[
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
];
/// Redirects followed per download.
pub const MAX_REDIRECTS: usize = 5;

/// The host the update feeds are asked for first: the project's own name,
/// so the feeds can move without a new build. Only the feeds
/// ([`STABLE_FEED`], [`BETA_FEED`]), and only over `https`.
pub const FEED_HOST: &str = "releases.batonly.ai";
/// How long [`FEED_HOST`] may take to answer before the feed's file on
/// GitHub is read instead. Its usual answer is a redirect with no body.
pub const FEED_HOST_LIMIT: Duration = Duration::from_secs(30);

/// An update feed: a small JSON file naming the channel's newest release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Feed {
    /// Where it is asked for first, on [`FEED_HOST`].
    pub url: &'static str,
    /// The feed's file in the releases repository: the only place `url`
    /// may redirect to, and where the feed is read when [`FEED_HOST`]
    /// doesn't give it.
    pub github: &'static str,
}

/// The stable channel's feed: the desktop updater's manifest of the
/// releases repository's latest release. (The command line reads no feed
/// on `stable`: it takes `SHA256SUMS` of GitHub's latest release.)
pub const STABLE_FEED: Feed = Feed {
    url: "https://releases.batonly.ai/latest.json",
    github: "https://github.com/rehatch-ai/batonly-releases/releases/latest/download/latest.json",
};
/// The beta channel's feed (#404): the manifest of the newest beta, on the
/// releases repository's `beta` release, a fixed tag that is never
/// GitHub's "latest" (docs/dev/releases.md, "Update channels"). The
/// desktop app and the command line read the same file on `beta`.
pub const BETA_FEED: Feed = Feed {
    url: "https://releases.batonly.ai/latest-beta.json",
    github: "https://github.com/rehatch-ai/batonly-releases/releases/download/beta/latest-beta.json",
};
/// Every feed.
pub const FEEDS: [Feed; 2] = [STABLE_FEED, BETA_FEED];

impl Feed {
    /// Where the feed is read, in the order asked: [`FEED_HOST`], then the
    /// releases repository.
    #[must_use]
    pub const fn urls(&self) -> [&'static str; 2] {
        [self.url, self.github]
    }

    /// The feed asked for at `url` on [`FEED_HOST`]: `url` must be that
    /// feed's [`Feed::url`] exactly.
    #[must_use]
    pub fn at(url: &str) -> Option<Self> {
        FEEDS.into_iter().find(|feed| feed.url == url)
    }
}
/// A download fails after this long without data (the desktop updater's
/// limit).
pub const IDLE_LIMIT: Duration = Duration::from_mins(1);

/// One HTTP response, with no redirect followed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// The `Location` header, for a redirect.
    pub location: Option<String>,
    /// The body (empty for a redirect).
    pub body: Vec<u8>,
}

/// One `GET`, without following redirects. Implementations must stop
/// reading the body past `max_body` bytes (with [`UpdateError::TooLarge`])
/// and give up at `deadline` ([`UpdateError::Timeout`]).
pub trait Transport {
    /// `GET url`.
    ///
    /// # Errors
    ///
    /// Network failures, the size limit or the deadline.
    fn get(&self, url: &str, max_body: u64, deadline: Instant) -> Result<Response, UpdateError>;
}

/// Check that `url` may be fetched: `https`, no user info, default port,
/// and either `github.com` under the releases repository's `/releases/`
/// path, or (`redirect` only) one of [`ASSET_HOSTS`].
///
/// # Errors
///
/// [`UpdateError::Url`].
pub fn check_url(url: &str, redirect: bool) -> Result<(), UpdateError> {
    let bad = |why: &str| UpdateError::Url {
        url: url.to_owned(),
        why: why.to_owned(),
    };
    if url.bytes().any(|b| b <= b' ' || b == 0x7f) || !url.is_ascii() {
        return Err(bad("spaces, control or non-ASCII characters"));
    }
    let uri: http::Uri = url.parse().map_err(|_| bad("not a URL"))?;
    if uri.scheme_str() != Some("https") {
        return Err(bad("only https is allowed"));
    }
    let auth = uri.authority().ok_or_else(|| bad("no host"))?;
    if auth.as_str().contains('@') {
        return Err(bad("user info is not allowed"));
    }
    if auth.port_u16().is_some_and(|p| p != 443) || auth.as_str().ends_with(':') {
        return Err(bad("only the default https port is allowed"));
    }
    let host = auth.host().to_ascii_lowercase();
    let path = uri.path();
    if path.split('/').any(|seg| seg == "." || seg == "..") || path.contains('\\') {
        return Err(bad("dot segments are not allowed"));
    }
    if host == RELEASE_HOST {
        let prefix = format!("/{RELEASES_REPO}/releases/");
        if !path.starts_with(&prefix) {
            return Err(bad(&format!("only {RELEASE_HOST}{prefix} is allowed")));
        }
        return Ok(());
    }
    if redirect && ASSET_HOSTS.contains(&host.as_str()) {
        return Ok(());
    }
    Err(bad(&format!(
        "only {RELEASE_HOST} (and GitHub's release asset hosts, by redirect) is allowed"
    )))
}

/// Check that `url` may be asked for on [`FEED_HOST`]: it must be one of
/// the feeds' URLs there, exactly (so `https`, the default port, that path
/// and nothing after it). Returns the feed.
///
/// # Errors
///
/// [`UpdateError::Url`].
pub fn check_feed_url(url: &str) -> Result<Feed, UpdateError> {
    Feed::at(url).ok_or_else(|| UpdateError::Url {
        url: url.to_owned(),
        why: format!("only the update feeds are read from {FEED_HOST}"),
    })
}

/// Check that a request for a feed that was answered at `from` with a
/// redirect may go on to `to`.
///
/// From a feed's URL on [`FEED_HOST`], only to that feed's own file in the
/// releases repository ([`Feed::github`]), exactly: not another path, host
/// or scheme, and not the other channel's file. From GitHub's release
/// hosts, wherever a release download may go ([`check_url`]). From
/// anywhere else, nowhere.
///
/// # Errors
///
/// [`UpdateError::Url`].
pub fn check_feed_redirect(from: &str, to: &str) -> Result<(), UpdateError> {
    if let Some(feed) = Feed::at(from) {
        if to == feed.github {
            return Ok(());
        }
        return Err(UpdateError::Url {
            url: to.to_owned(),
            why: format!("{} may redirect only to {}", feed.url, feed.github),
        });
    }
    // Not a feed's URL, so `from` must itself be a place a release
    // download may be (never `FEED_HOST`: `check_url` refuses it).
    check_url(from, true)?;
    check_url(to, true)
}

/// Read `feed`: from [`FEED_HOST`] if it serves the feed itself, otherwise
/// from the feed's file in the releases repository, following GitHub's
/// redirects as [`fetch`] does.
///
/// [`FEED_HOST`] is asked first and normally answers with a redirect to
/// that file. Its redirect is never followed anywhere else: whatever it
/// answers other than the feed itself (a redirect, an error, nothing
/// within [`FEED_HOST_LIMIT`]), the next request is for [`Feed::github`]
/// and nothing else. So a failure is the one the releases repository gives,
/// as before the feeds had a host of their own.
///
/// # Errors
///
/// As [`fetch`] of [`Feed::github`].
pub fn fetch_feed<T: Transport + ?Sized>(
    t: &T,
    feed: Feed,
    max_body: u64,
    deadline: Instant,
    what: &str,
) -> Result<Vec<u8>, UpdateError> {
    if let Some(body) = from_feed_host(t, feed, max_body, deadline) {
        return Ok(body);
    }
    fetch(t, feed.github, max_body, deadline, what)
}

/// The feed as [`FEED_HOST`] serves it itself (a `200` within the size
/// limit), or `None`.
fn from_feed_host<T: Transport + ?Sized>(
    t: &T,
    feed: Feed,
    max_body: u64,
    deadline: Instant,
) -> Option<Vec<u8>> {
    check_feed_url(feed.url).ok()?;
    let now = Instant::now();
    if now >= deadline {
        return None;
    }
    let res = t
        .get(feed.url, max_body, deadline.min(now + FEED_HOST_LIMIT))
        .ok()?;
    (res.status == 200 && res.body.len() as u64 <= max_body).then_some(res.body)
}

/// `GET url`, following allowed redirects, and return the body of the `200`.
///
/// # Errors
///
/// A disallowed URL or redirect, too many redirects, another status, or
/// the transport's errors.
pub fn fetch<T: Transport + ?Sized>(
    t: &T,
    url: &str,
    max_body: u64,
    deadline: Instant,
    what: &str,
) -> Result<Vec<u8>, UpdateError> {
    check_url(url, false)?;
    let mut url = url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        if Instant::now() >= deadline {
            return Err(UpdateError::Timeout);
        }
        let res = t.get(&url, max_body, deadline)?;
        match res.status {
            200 => {
                if res.body.len() as u64 > max_body {
                    return Err(UpdateError::TooLarge {
                        what: what.to_owned(),
                        limit: max_body,
                    });
                }
                return Ok(res.body);
            }
            301 | 302 | 303 | 307 | 308 => {
                let loc = res.location.ok_or_else(|| {
                    UpdateError::Network(format!("{what}: a redirect without a Location"))
                })?;
                let next = if loc.starts_with('/') && !loc.starts_with("//") {
                    // A path on the same host.
                    let uri: http::Uri = url.parse().map_err(|_| UpdateError::Url {
                        url: url.clone(),
                        why: "not a URL".into(),
                    })?;
                    let host = uri.authority().map_or("", http::uri::Authority::as_str);
                    format!("https://{host}{loc}")
                } else {
                    loc
                };
                check_url(&next, true)?;
                url = next;
            }
            404 => {
                return Err(UpdateError::Network(format!(
                    "{what}: not found at {url} (has a release been published yet?)"
                )));
            }
            s => {
                return Err(UpdateError::Network(format!("{what}: HTTP {s} from {url}")));
            }
        }
    }
    Err(UpdateError::Network(format!(
        "{what}: more than {MAX_REDIRECTS} redirects"
    )))
}

type Https = hyper_rustls::HttpsConnector<HttpConnector>;

/// What the command-line updater says it is. Fixed: the same for every
/// install and version, so a request says nothing about this one.
pub const USER_AGENT: &str = "batonly-cli-updater";

/// The real transport: hyper over rustls with the system's root
/// certificates, `https` only, HTTP/1.1.
pub struct HttpsTransport {
    rt: tokio::runtime::Runtime,
    client: Client<Https, Empty<Bytes>>,
}

impl std::fmt::Debug for HttpsTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HttpsTransport")
    }
}

impl HttpsTransport {
    /// A transport identifying itself as [`USER_AGENT`].
    ///
    /// # Errors
    ///
    /// The runtime or TLS configuration cannot be built.
    pub fn new() -> Result<Self, UpdateError> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| UpdateError::Network(format!("cannot start the HTTP client: {e}")))?;
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(cert);
        }
        let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| UpdateError::Network(format!("TLS: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_connect_timeout(Some(Duration::from_secs(15)));
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_only()
            .enable_http1()
            .wrap_connector(http);
        Ok(Self {
            rt,
            client: Client::builder(TokioExecutor::new()).build(https),
        })
    }

    async fn get_async(
        &self,
        url: &str,
        max_body: u64,
        deadline: Instant,
    ) -> Result<Response, UpdateError> {
        let req = http::Request::get(url)
            .header(http::header::USER_AGENT, USER_AGENT)
            .body(Empty::new())
            .map_err(|e| UpdateError::Network(format!("{url}: {e}")))?;
        let deadline = tokio::time::Instant::from_std(deadline);
        let res = tokio::time::timeout_at(deadline, self.client.request(req))
            .await
            .map_err(|_| UpdateError::Timeout)?
            .map_err(|e| UpdateError::Network(format!("cannot download {url}: {e}")))?;
        let status = res.status().as_u16();
        let location = res
            .headers()
            .get(http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        // Only a 200's body is wanted (an error page can be large).
        if status != 200 {
            return Ok(Response {
                status,
                location,
                body: Vec::new(),
            });
        }
        let too_large = || UpdateError::TooLarge {
            what: url.to_owned(),
            limit: max_body,
        };
        let declared = res
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        if declared.is_some_and(|n| n > max_body) {
            return Err(too_large());
        }
        let mut body = res.into_body();
        let mut out = Vec::new();
        loop {
            let idle = tokio::time::Instant::now() + IDLE_LIMIT;
            let frame = tokio::time::timeout_at(idle.min(deadline), body.frame())
                .await
                .map_err(|_| UpdateError::Timeout)?;
            let Some(frame) = frame else { break };
            let frame =
                frame.map_err(|e| UpdateError::Network(format!("downloading {url}: {e}")))?;
            if let Ok(data) = frame.into_data() {
                if (out.len() + data.len()) as u64 > max_body {
                    return Err(too_large());
                }
                out.extend_from_slice(&data);
            }
        }
        Ok(Response {
            status,
            location,
            body: out,
        })
    }
}

impl Transport for HttpsTransport {
    fn get(&self, url: &str, max_body: u64, deadline: Instant) -> Result<Response, UpdateError> {
        // The caller checked the URL; check again, so this transport alone
        // never talks to another host: GitHub's release hosts, or the feed
        // host for exactly a feed.
        if check_feed_url(url).is_err() {
            check_url(url, true)?;
        }
        self.rt.block_on(self.get_async(url, max_body, deadline))
    }
}
