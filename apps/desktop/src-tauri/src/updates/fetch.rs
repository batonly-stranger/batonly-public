//! The updater's downloads, each with a size limit of this app's own.
//!
//! The app fetches the manifest and the package itself and hands the bytes
//! to the updater plugin (`Updater::restore_update`, `Update::install`),
//! which then makes no request. The plugin's own `check` and `download`
//! read whatever the server sends into memory, and its API has no way to
//! stop them: the progress callback returns nothing, and the HTTP client
//! builder it exposes has no size setting. So the limit is applied here,
//! on the bytes as they arrive: a response that announces more than the
//! limit is refused before its body is read, and one that sends more than
//! it announced (or announces nothing) is dropped at the first byte past
//! the limit.
//!
//! The client is the one the plugin builds (`reqwest`, the system's proxy
//! settings and certificate store), so a network the updater worked on
//! before still works.
//!
//! A manifest request follows a redirect only where a manifest's may go
//! ([`feed_redirect_allowed`]): from the project's own host to that
//! manifest's file in the releases repository, and from there on GitHub's
//! release hosts. A package request follows a redirect only to GitHub's
//! release hosts ([`package_redirect_allowed`]), as the command line's
//! downloads do. No request sends a `Referer`.

use std::time::Duration;

/// The most a manifest may be. Ours is a few kilobytes: a version, notes
/// and one URL and signature per platform.
pub const MANIFEST_MAX: u64 = 256 * 1024;

/// The most an update package may be: about three times the largest one.
/// In the release dry runs of November 2026 the Linux installers together
/// (the `.AppImage`, which carries its own web view libraries, and the
/// `.deb`) are about 95 MiB, the macOS ones about 35 MiB and the Windows
/// ones about 10 MiB. The command-line updater's limit is 256 MiB
/// (`batonly_update::MAX_ARCHIVE`).
pub const PACKAGE_MAX: u64 = 300 * 1024 * 1024;

/// What the updater says it is. Fixed: the same for every install and
/// version, so a request says nothing about this one.
const USER_AGENT: &str = "batonly-desktop-updater";

/// Which download a failure is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum What {
    /// The channel's manifest.
    Manifest,
    /// The update package.
    Package,
}

impl What {
    /// `manifest` or `package`, as the `update_too_large` error names it
    /// (docs/dev/ui-contract.md § 0.3).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manifest => "manifest",
            Self::Package => "package",
        }
    }
}

/// Why a download gave nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    /// The response is, or says it is, larger than the limit. Nothing of
    /// it is kept.
    #[error("the update {} is larger than this app accepts ({limit} bytes); ignored", .what.as_str())]
    TooLarge {
        /// The download.
        what: What,
        /// The limit it passed, in bytes.
        limit: u64,
    },
    /// `204 No Content`: the server has nothing to offer.
    #[error("the server has no update {}", .0.as_str())]
    NoContent(What),
    /// Any other status than `200`.
    #[error("the update {} couldn't be downloaded: HTTP {status}", .what.as_str())]
    Status {
        /// The download.
        what: What,
        /// The status code.
        status: u16,
    },
    /// The request or the transfer failed.
    #[error("the update {} couldn't be downloaded: {why}", .what.as_str())]
    Network {
        /// The download.
        what: What,
        /// The client's error.
        why: String,
    },
}

/// The start of every client here: the plugin's TLS setup, the fixed user
/// agent, no `Referer` on a redirect (the place that redirected is nobody
/// else's business), and `stall` as the longest wait for more data.
fn builder(stall: Duration) -> reqwest::ClientBuilder {
    // As the plugin does before its own requests: `reqwest` is built
    // without a TLS provider of its own.
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        // Fails only if another thread installed one meanwhile.
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
    reqwest::ClientBuilder::new()
        .user_agent(USER_AGENT)
        .referer(false)
        .read_timeout(stall)
}

/// The base of the vitals client (G22b): the shared TLS setup, the agent and
/// no referer, with `total` as the limit on a whole request. The vitals
/// module adds its own redirect rule (none), so the updater's rule can change
/// without changing where an install id may go.
pub(crate) fn vitals_builder(total: Duration) -> reqwest::ClientBuilder {
    builder(total).timeout(total)
}

/// The client for a manifest: `https` only, each request within `total`,
/// `stall` the longest wait for more data, and redirects only where a
/// manifest's may go ([`feed_redirect_allowed`]).
///
/// # Errors
///
/// The client can't be built (its TLS setup).
pub fn feed_client(total: Duration, stall: Duration) -> Result<reqwest::Client, String> {
    feed_builder(total, stall)
        .https_only(true)
        .build()
        .map_err(|e| e.to_string())
}

/// [`feed_client`] short of `https` only: the time limits and the
/// redirect rule. The tests' manifest client is built from it too, so a
/// test fails if either is lost.
fn feed_builder(total: Duration, stall: Duration) -> reqwest::ClientBuilder {
    builder(stall).timeout(total).redirect(feed_redirects())
}

/// The client for a package: `https` only, the whole download within
/// `total`, `stall` the longest wait for more data, and redirects only to
/// GitHub's release hosts ([`package_redirect_allowed`]).
///
/// # Errors
///
/// The client can't be built (its TLS setup).
pub fn package_client(total: Duration, stall: Duration) -> Result<reqwest::Client, String> {
    package_builder(total, stall)
        .https_only(true)
        .build()
        .map_err(|e| e.to_string())
}

/// [`package_client`] short of `https` only: the time limits and the
/// redirect rule. The tests' package client is built from it too, so a
/// test fails if either is lost.
fn package_builder(total: Duration, stall: Duration) -> reqwest::ClientBuilder {
    builder(stall).timeout(total).redirect(package_redirects())
}

/// Whether a package request that has been to `previous` may go on to
/// `next`: at most [`batonly_update::fetch::MAX_REDIRECTS`] redirects, each
/// to a place a release download may be, by the command line's rule
/// (`batonly_update::fetch::check_url` with `redirect`): `https`, no user
/// info, the default port, and `github.com` under the releases
/// repository's `/releases/` path or one of GitHub's release asset hosts
/// (`ASSET_HOSTS`).
#[must_use]
pub fn package_redirect_allowed(previous: &[reqwest::Url], next: &reqwest::Url) -> bool {
    previous.len() <= batonly_update::fetch::MAX_REDIRECTS
        && batonly_update::fetch::check_url(next.as_str(), true).is_ok()
}

/// [`package_redirect_allowed`] as the client's redirect policy.
fn package_redirects() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if package_redirect_allowed(attempt.previous(), attempt.url()) {
            attempt.follow()
        } else {
            let refused = format!(
                "a redirect to {} isn't one an update package may follow",
                attempt.url()
            );
            attempt.error(refused)
        }
    })
}

/// The redirects one manifest request follows at most: the project's
/// host's one, then GitHub's own.
const FEED_REDIRECTS: usize = batonly_update::fetch::MAX_REDIRECTS + 1;

/// Whether a manifest request that has been to `previous` (the endpoint
/// first, the place that answered with this redirect last) may go on to
/// `next`. The rule is the command line's
/// (`batonly_update::fetch::check_feed_redirect`): from the manifest's URL
/// on the project's host only to that manifest's file in the releases
/// repository, exactly; from GitHub's release hosts only to GitHub's
/// release hosts; from anywhere else, nowhere.
#[must_use]
pub fn feed_redirect_allowed(previous: &[reqwest::Url], next: &reqwest::Url) -> bool {
    previous.len() <= FEED_REDIRECTS
        && previous.last().is_some_and(|from| {
            batonly_update::fetch::check_feed_redirect(from.as_str(), next.as_str()).is_ok()
        })
}

/// [`feed_redirect_allowed`] as the client's redirect policy: a redirect
/// it refuses fails the request, and nothing is asked of its target.
fn feed_redirects() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if feed_redirect_allowed(attempt.previous(), attempt.url()) {
            attempt.follow()
        } else {
            let refused = format!(
                "a redirect to {} isn't one an update manifest may follow",
                attempt.url()
            );
            attempt.error(refused)
        }
    })
}

/// `GET url` and return the body, which may be at most `max` bytes.
///
/// A `Content-Length` over `max` is refused without reading the body.
/// Otherwise the bytes are counted as they arrive, and the transfer is
/// dropped (the connection with it) as soon as the count would pass `max`:
/// the body is never collected first and measured after.
///
/// # Errors
///
/// [`FetchError`]: over the limit, another status than `200`, or the
/// network.
pub async fn get_bounded(
    client: &reqwest::Client,
    url: &str,
    accept: &'static str,
    what: What,
    max: u64,
) -> Result<Vec<u8>, FetchError> {
    get_bounded_within(client, url, accept, what, max, None).await
}

/// [`get_bounded`], with `within` (when given) as the limit on this whole
/// request in place of the client's.
///
/// # Errors
///
/// As [`get_bounded`]; running past `within` is a [`FetchError::Network`].
pub async fn get_bounded_within(
    client: &reqwest::Client,
    url: &str,
    accept: &'static str,
    what: What,
    max: u64,
    within: Option<Duration>,
) -> Result<Vec<u8>, FetchError> {
    let network = |e: reqwest::Error| FetchError::Network {
        what,
        why: e.to_string(),
    };
    let too_large = || FetchError::TooLarge { what, limit: max };

    let mut req = client.get(url).header(reqwest::header::ACCEPT, accept);
    if let Some(within) = within {
        req = req.timeout(within);
    }
    let mut res = req.send().await.map_err(network)?;
    match res.status().as_u16() {
        200 => {}
        204 => return Err(FetchError::NoContent(what)),
        status => return Err(FetchError::Status { what, status }),
    }
    // What the server announces: the header as sent, and what the client
    // made of it.
    let announced = res
        .headers()
        .get(reqwest::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .max(res.content_length());
    if announced.is_some_and(|n| n > max) {
        return Err(too_large());
    }
    // The buffer never holds more than `max` bytes of room: the announced
    // size (at most `max`) up front, or else room grown in bounded steps.
    let cap = usize::try_from(max).unwrap_or(usize::MAX);
    let mut body: Vec<u8> = Vec::with_capacity(
        announced.map_or(0, |n| usize::try_from(n).unwrap_or(usize::MAX).min(cap)),
    );
    while let Some(chunk) = res.chunk().await.map_err(network)? {
        let have = body.len() as u64;
        if have.saturating_add(chunk.len() as u64) > max {
            // Dropping `res` on return ends the transfer.
            return Err(too_large());
        }
        make_room(&mut body, chunk.len(), cap);
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The most the buffer grows by at once, once it is this large: past it,
/// room is added in steps of this size rather than by doubling.
const GROW_STEP: usize = 16 * 1024 * 1024;

/// Room in `body` for `more` bytes, where `body.len() + more <= cap`
/// (checked by the caller). The capacity doubles while it is small, then
/// grows by [`GROW_STEP`], and never passes `cap`: a body at the limit
/// never holds much more than the limit, as `Vec`'s own doubling would
/// (up to twice it).
fn make_room(body: &mut Vec<u8>, more: usize, cap: usize) {
    let need = body.len().saturating_add(more);
    if need <= body.capacity() {
        return;
    }
    let step = body.capacity().clamp(4096, GROW_STEP);
    let target = need.max(body.capacity().saturating_add(step)).min(cap);
    // `need <= cap`, so `target >= need`.
    body.reserve_exact(target - body.len());
}

#[cfg(test)]
pub mod testing {
    //! A local HTTP server for the updater's tests: one canned response
    //! per path, over plain HTTP on the loopback interface.

    use std::collections::HashMap;
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// What the server answers on a path.
    #[derive(Debug, Clone)]
    pub enum Reply {
        /// `200` with a `Content-Length` and the body.
        Sized(Vec<u8>),
        /// `200`, chunked (no `Content-Length`), the body in small pieces.
        Chunked(Vec<u8>),
        /// `200` announcing this `Content-Length`, then no body at all.
        Announces(u64),
        /// `200`, chunked, and data for as long as the client reads.
        Endless,
        /// `200`, chunked, and one byte every 100 ms for as long as the
        /// client reads: never a stall, never an end.
        Drip,
        /// This status with an empty body.
        Status(u16),
        /// `302` to this URL.
        Redirect(String),
    }

    /// The running server. Its thread ends with the test process.
    #[derive(Debug)]
    pub struct Server {
        base: String,
        sent: Arc<AtomicU64>,
        heads: Arc<Mutex<Vec<String>>>,
    }

    impl Server {
        /// Serve `routes` (path to reply) on a free loopback port.
        pub fn start(routes: impl IntoIterator<Item = (&'static str, Reply)>) -> Self {
            let routes: Arc<HashMap<&'static str, Reply>> = Arc::new(routes.into_iter().collect());
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let sent = Arc::new(AtomicU64::new(0));
            let heads = Arc::new(Mutex::new(Vec::new()));
            let counter = Arc::clone(&sent);
            let seen = Arc::clone(&heads);
            std::thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let routes = Arc::clone(&routes);
                    let counter = Arc::clone(&counter);
                    let seen = Arc::clone(&seen);
                    std::thread::spawn(move || {
                        // A client that goes away mid-answer is expected.
                        let _ = answer(stream, &routes, &counter, &seen);
                    });
                }
            });
            Self { base, sent, heads }
        }

        /// The request heads received so far (request line and headers),
        /// in order.
        pub fn heads(&self) -> Vec<String> {
            self.heads.lock().unwrap().clone()
        }

        /// The URL of `path` on this server.
        pub fn url(&self, path: &str) -> String {
            format!("{}{path}", self.base)
        }

        /// Body bytes written so far, over all requests.
        pub fn sent(&self) -> u64 {
            self.sent.load(Ordering::SeqCst)
        }
    }

    /// A client for [`Server`]: the app's, but over plain HTTP and never
    /// through a proxy the machine may have set.
    pub fn client() -> reqwest::Client {
        super::builder(Duration::from_secs(20))
            .no_proxy()
            .build()
            .unwrap()
    }

    /// The app's manifest client for [`Server`] (`feed_builder`, as
    /// `feed_client` builds it), over plain HTTP and never through a proxy.
    pub fn feed_client() -> reqwest::Client {
        feed_client_within(Duration::from_secs(20))
    }

    /// [`feed_client`], with `total` as the limit on a whole request.
    pub fn feed_client_within(total: Duration) -> reqwest::Client {
        super::feed_builder(total, Duration::from_secs(20))
            .no_proxy()
            .build()
            .unwrap()
    }

    /// The app's package client for [`Server`] (`package_builder`, as
    /// `package_client` builds it), over plain HTTP and never through a
    /// proxy.
    pub fn package_client() -> reqwest::Client {
        package_client_within(Duration::from_secs(20))
    }

    /// [`package_client`], with `total` as the limit on a whole request.
    pub fn package_client_within(total: Duration) -> reqwest::Client {
        super::package_builder(total, Duration::from_secs(20))
            .no_proxy()
            .build()
            .unwrap()
    }

    fn answer(
        mut stream: TcpStream,
        routes: &HashMap<&'static str, Reply>,
        sent: &AtomicU64,
        heads: &Mutex<Vec<String>>,
    ) -> std::io::Result<()> {
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte)? == 0 {
                return Ok(());
            }
            head.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&head);
        heads.lock().unwrap().push(head.to_string());
        let path = head.split(' ').nth(1).unwrap_or("/");
        let reply = routes.get(path).cloned().unwrap_or(Reply::Status(404));
        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
        let piece = |stream: &mut TcpStream, data: &[u8]| -> std::io::Result<()> {
            write!(stream, "{:x}\r\n", data.len())?;
            stream.write_all(data)?;
            stream.write_all(b"\r\n")?;
            sent.fetch_add(data.len() as u64, Ordering::SeqCst);
            Ok(())
        };
        match reply {
            Reply::Sized(body) => {
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )?;
                stream.write_all(&body)?;
                sent.fetch_add(body.len() as u64, Ordering::SeqCst);
            }
            Reply::Chunked(body) => {
                stream.write_all(chunked.as_bytes())?;
                for data in body.chunks(4096) {
                    piece(&mut stream, data)?;
                }
                stream.write_all(b"0\r\n\r\n")?;
            }
            Reply::Announces(len) => {
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                )?;
                stream.flush()?;
                // Keep the connection open: a client that waited for the
                // body would hang here, not fail.
                std::thread::sleep(Duration::from_secs(30));
            }
            Reply::Endless => {
                stream.write_all(chunked.as_bytes())?;
                let data = [b' '; 16 * 1024];
                loop {
                    piece(&mut stream, &data)?;
                }
            }
            Reply::Redirect(to) => {
                write!(
                    stream,
                    "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )?;
            }
            Reply::Drip => {
                stream.write_all(chunked.as_bytes())?;
                loop {
                    piece(&mut stream, b" ")?;
                    stream.flush()?;
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            Reply::Status(status) => {
                write!(
                    stream,
                    "HTTP/1.1 {status} Status\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )?;
            }
        }
        stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::testing::{Reply, Server, client, feed_client_within, package_client_within};
    use super::{FetchError, MANIFEST_MAX, PACKAGE_MAX, What, get_bounded};

    fn get(server: &Server, path: &str, what: What, max: u64) -> Result<Vec<u8>, FetchError> {
        tauri::async_runtime::block_on(get_bounded(
            &client(),
            &server.url(path),
            "application/octet-stream",
            what,
            max,
        ))
    }

    /// The limits themselves: a manifest of a few kilobytes has room, and
    /// the package limit is above the command-line updater's.
    #[test]
    fn the_limits_are_256_kib_and_300_mib() {
        assert_eq!(MANIFEST_MAX, 262_144);
        assert_eq!(PACKAGE_MAX, 314_572_800);
    }

    /// A body of exactly the limit is taken whole, announced or not; one
    /// byte more is refused, announced or not.
    #[test]
    fn a_body_at_the_limit_is_taken_and_one_byte_more_is_refused() {
        const MAX: u64 = 100_000;
        let at = vec![7_u8; 100_000];
        let over = vec![7_u8; 100_001];
        let server = Server::start([
            ("/sized-at", Reply::Sized(at.clone())),
            ("/chunked-at", Reply::Chunked(at.clone())),
            ("/sized-over", Reply::Sized(over.clone())),
            ("/chunked-over", Reply::Chunked(over)),
            ("/empty", Reply::Sized(Vec::new())),
        ]);
        assert_eq!(
            get(&server, "/sized-at", What::Package, MAX),
            Ok(at.clone())
        );
        assert_eq!(get(&server, "/chunked-at", What::Package, MAX), Ok(at));
        for path in ["/sized-over", "/chunked-over"] {
            assert_eq!(
                get(&server, path, What::Package, MAX),
                Err(FetchError::TooLarge {
                    what: What::Package,
                    limit: MAX
                }),
                "{path}"
            );
        }
        assert_eq!(get(&server, "/empty", What::Manifest, 0), Ok(Vec::new()));
        assert_eq!(
            get(&server, "/sized-at", What::Manifest, 0),
            Err(FetchError::TooLarge {
                what: What::Manifest,
                limit: 0
            })
        );
    }

    /// The buffer is sized from the announced length, and without one it
    /// grows in steps that never pass the limit: a body at the limit holds
    /// no more room than the limit, not the double that `Vec`'s own growth
    /// would give.
    #[test]
    fn the_buffer_never_has_more_room_than_the_limit() {
        const MAX: u64 = 100_000;
        let at = vec![7_u8; 100_000];
        let small = vec![7_u8; 30_000];
        let server = Server::start([
            ("/sized-at", Reply::Sized(at.clone())),
            ("/chunked-at", Reply::Chunked(at.clone())),
            ("/sized-small", Reply::Sized(small.clone())),
        ]);
        let body = get(&server, "/sized-at", What::Package, MAX).unwrap();
        assert_eq!(body, at);
        assert_eq!(body.capacity(), 100_000);
        let body = get(&server, "/chunked-at", What::Package, MAX).unwrap();
        assert_eq!(body, at);
        assert!(body.capacity() <= 100_000, "{}", body.capacity());
        let body = get(&server, "/sized-small", What::Package, MAX).unwrap();
        assert_eq!(body, small);
        assert_eq!(body.capacity(), 30_000);
    }

    /// The growth steps: doubling while small, then [`super::GROW_STEP`]
    /// at a time, capped at the limit, and always room for the next piece.
    #[test]
    fn room_grows_in_bounded_steps_up_to_the_limit() {
        use super::{GROW_STEP, make_room};
        let cap = 3 * GROW_STEP + 5;
        let mut body = Vec::new();
        make_room(&mut body, 10, cap);
        assert!(body.capacity() >= 10 && body.capacity() <= 4096);
        let mut grown = vec![0_u8; GROW_STEP];
        make_room(&mut grown, 1, cap);
        assert_eq!(grown.capacity(), 2 * GROW_STEP);
        let mut near = vec![0_u8; 3 * GROW_STEP];
        make_room(&mut near, 5, cap);
        assert_eq!(near.capacity(), cap, "capped at the limit");
        let mut big_piece: Vec<u8> = Vec::new();
        make_room(&mut big_piece, GROW_STEP + 1, cap);
        assert!(big_piece.capacity() > GROW_STEP);
        assert!(big_piece.capacity() <= cap);
    }

    /// A server that keeps sending a byte now and then never trips the
    /// stall limit; the total limit the app's clients are built with
    /// (`package_builder`, `feed_builder`) ends it.
    #[test]
    fn a_slow_drip_is_ended_by_the_total_limit() {
        let server = Server::start([("/drip", Reply::Drip)]);
        for (made, what) in [
            (package_client_within(Duration::from_secs(1)), What::Package),
            (feed_client_within(Duration::from_secs(1)), What::Manifest),
        ] {
            let started = Instant::now();
            let ended = tauri::async_runtime::block_on(get_bounded(
                &made,
                &server.url("/drip"),
                "application/octet-stream",
                what,
                PACKAGE_MAX,
            ))
            .unwrap_err();
            assert!(
                matches!(ended, FetchError::Network { what: w, .. } if w == what),
                "{ended:?}"
            );
            assert!(started.elapsed() < Duration::from_secs(10), "{what:?}");
        }
        assert!(server.sent() > 0, "the drip had started");

        // With the stall limit alone (the client here allows 20 s between
        // bytes), the same drip is still going after a few seconds.
        let still_going = tauri::async_runtime::block_on(async {
            tokio::time::timeout(
                Duration::from_secs(2),
                get_bounded(
                    &client(),
                    &server.url("/drip"),
                    "application/octet-stream",
                    What::Package,
                    PACKAGE_MAX,
                ),
            )
            .await
        });
        assert!(still_going.is_err(), "{still_going:?}");
    }

    /// A response that announces more than the limit is refused on its
    /// headers: the server here never sends a body, so a client that
    /// waited for one would not answer with "too large".
    #[test]
    fn an_announced_size_over_the_limit_is_refused_before_the_body() {
        let server = Server::start([
            ("/package", Reply::Announces(PACKAGE_MAX + 1)),
            ("/huge", Reply::Announces(1 << 62)),
        ]);
        for path in ["/package", "/huge"] {
            assert_eq!(
                get(&server, path, What::Package, PACKAGE_MAX),
                Err(FetchError::TooLarge {
                    what: What::Package,
                    limit: PACKAGE_MAX
                }),
                "{path}"
            );
        }
        assert_eq!(server.sent(), 0);
    }

    /// A body with no announced size and no end is cut off while it
    /// arrives: the call returns, and the server was stopped soon after
    /// the limit, not after sending without bound.
    #[test]
    fn an_endless_body_is_cut_off_while_it_arrives() {
        let server = Server::start([("/endless", Reply::Endless)]);
        assert_eq!(
            get(&server, "/endless", What::Manifest, MANIFEST_MAX),
            Err(FetchError::TooLarge {
                what: What::Manifest,
                limit: MANIFEST_MAX
            })
        );
        // What was written past the limit sat in socket buffers when the
        // connection was dropped.
        std::thread::sleep(std::time::Duration::from_millis(500));
        let sent = server.sent();
        assert!(sent >= MANIFEST_MAX, "{sent}");
        assert!(sent < MANIFEST_MAX + 64 * 1024 * 1024, "{sent}");
        let later = {
            std::thread::sleep(std::time::Duration::from_millis(300));
            server.sent()
        };
        assert_eq!(sent, later, "the server is no longer being read");
    }

    /// Other answers are told apart: nothing to offer, another status,
    /// and a server that isn't there.
    #[test]
    fn other_answers_are_not_bodies() {
        let server = Server::start([
            ("/none", Reply::Status(204)),
            ("/error", Reply::Status(500)),
        ]);
        assert_eq!(
            get(&server, "/none", What::Manifest, MANIFEST_MAX),
            Err(FetchError::NoContent(What::Manifest))
        );
        assert_eq!(
            get(&server, "/error", What::Manifest, MANIFEST_MAX),
            Err(FetchError::Status {
                what: What::Manifest,
                status: 500
            })
        );
        assert_eq!(
            get(&server, "/missing", What::Package, PACKAGE_MAX),
            Err(FetchError::Status {
                what: What::Package,
                status: 404
            })
        );
        // A port nothing listens on.
        let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/x", gone.local_addr().unwrap());
        drop(gone);
        let refused = tauri::async_runtime::block_on(get_bounded(
            &client(),
            &url,
            "application/json",
            What::Manifest,
            MANIFEST_MAX,
        ))
        .unwrap_err();
        assert!(
            matches!(
                refused,
                FetchError::Network {
                    what: What::Manifest,
                    ..
                }
            ),
            "{refused:?}"
        );
    }

    /// Where a package's redirect may go, as the client sees it: the
    /// `Location` resolved against the URL that answered (as `reqwest`
    /// does), then the command line's rule. GitHub's release hosts over
    /// `https` on the default port, and nothing else; a `Location` that
    /// only differs in case or an explicit `:443` is normalised and
    /// allowed, while a trailing dot, user info or another port is refused.
    #[test]
    fn a_package_redirect_goes_only_to_github_s_release_hosts() {
        use super::package_redirect_allowed;
        let from = reqwest::Url::parse(
            "https://github.com/rehatch-ai/batonly-releases/releases/download/v1.2.3/Batonly.AppImage",
        )
        .unwrap();
        let next = |location: &str| from.join(location).unwrap();
        let allowed =
            |location: &str| package_redirect_allowed(std::slice::from_ref(&from), &next(location));

        for location in [
            "https://release-assets.githubusercontent.com/github-production-release-asset/1/x?sig=y",
            "https://objects.githubusercontent.com/x",
            "https://github.com/rehatch-ai/batonly-releases/releases/download/v1.2.4/Batonly.AppImage",
            "/rehatch-ai/batonly-releases/releases/download/v1.2.4/Batonly.AppImage",
            // Case and the default port are normalised by the URL parser.
            "HTTPS://RELEASE-ASSETS.GITHUBUSERCONTENT.COM/x",
            "https://Release-Assets.GitHubUserContent.com/x",
            "https://release-assets.githubusercontent.com:443/x",
        ] {
            assert!(allowed(location), "{location} -> {}", next(location));
        }
        // The normalised form is what is checked.
        assert_eq!(
            next("HTTPS://RELEASE-ASSETS.GITHUBUSERCONTENT.COM/x").as_str(),
            "https://release-assets.githubusercontent.com/x"
        );

        for location in [
            // A trailing dot is another name as far as the rule goes.
            "https://release-assets.githubusercontent.com./x",
            "https://github.com./rehatch-ai/batonly-releases/releases/download/v1.2.3/B",
            // User info, before a release host or as the host.
            "https://user@release-assets.githubusercontent.com/x",
            "https://user:pw@release-assets.githubusercontent.com/x",
            "https://release-assets.githubusercontent.com@example.com/x",
            // Another port.
            "https://release-assets.githubusercontent.com:8443/x",
            "https://github.com:444/rehatch-ai/batonly-releases/releases/download/v1.2.3/B",
            // Plain http, another host, a look-alike, another repository
            // or path (path case is not normalised).
            "http://release-assets.githubusercontent.com/x",
            "https://example.com/x",
            "https://release-assets.githubusercontent.com.example.com/x",
            "https://evil-githubusercontent.com/x",
            "https://releases.batonly.ai/latest.json",
            "https://github.com/sammyhuang/batonly/releases/download/v1.2.3/B",
            "https://github.com/SAMMYHUANG/BATONLY-RELEASES/releases/download/v1.2.3/B",
            "/rehatch-ai/batonly-releases/../batonly/releases/download/v1/B",
            "//example.com/x",
        ] {
            assert!(!allowed(location), "{location} -> {}", next(location));
        }

        // At most as many redirects as the command line follows.
        let asset = reqwest::Url::parse("https://release-assets.githubusercontent.com/x").unwrap();
        let chain = |n: usize| vec![from.clone(); n];
        assert!(package_redirect_allowed(
            &chain(batonly_update::fetch::MAX_REDIRECTS),
            &asset
        ));
        assert!(!package_redirect_allowed(
            &chain(batonly_update::fetch::MAX_REDIRECTS + 1),
            &asset
        ));
    }

    /// The package client applies that rule: a redirect it may not follow
    /// fails the download, and nothing is asked of its target. (The local
    /// server is not a release host, so every redirect from it is one it
    /// may not follow; a client without the rule follows it.)
    #[test]
    fn the_package_client_refuses_a_redirect_it_may_not_follow() {
        let target = Server::start([("/p", Reply::Sized(b"package".to_vec()))]);
        for location in [
            target.url("/p"),
            target.url("/p").to_uppercase(),
            target.url("/p").replace("http://", "http://user@"),
        ] {
            let moved = Server::start([("/moved", Reply::Redirect(location.clone()))]);
            let fetched = |client: &reqwest::Client| {
                tauri::async_runtime::block_on(get_bounded(
                    client,
                    &moved.url("/moved"),
                    "application/octet-stream",
                    What::Package,
                    PACKAGE_MAX,
                ))
            };
            let refused = fetched(&super::testing::package_client()).unwrap_err();
            assert!(
                matches!(
                    refused,
                    FetchError::Network {
                        what: What::Package,
                        ..
                    }
                ),
                "{location}: {refused:?}"
            );
        }
        assert!(target.heads().is_empty(), "the target was never asked");
        let moved = Server::start([("/moved", Reply::Redirect(target.url("/p")))]);
        let followed = tauri::async_runtime::block_on(get_bounded(
            &client(),
            &moved.url("/moved"),
            "application/octet-stream",
            What::Package,
            PACKAGE_MAX,
        ));
        assert_eq!(followed, Ok(b"package".to_vec()));
    }

    /// Every request carries the fixed user agent and no `Referer`, also
    /// the one made after a redirect.
    #[test]
    fn requests_carry_a_fixed_user_agent_and_no_referer() {
        let target = Server::start([("/p", Reply::Sized(b"package".to_vec()))]);
        let moved = Server::start([("/moved", Reply::Redirect(target.url("/p")))]);
        let body = tauri::async_runtime::block_on(get_bounded(
            &client(),
            &moved.url("/moved"),
            "application/octet-stream",
            What::Package,
            PACKAGE_MAX,
        ));
        assert_eq!(body, Ok(b"package".to_vec()));
        let heads: Vec<String> = moved
            .heads()
            .into_iter()
            .chain(target.heads())
            .map(|h| h.to_ascii_lowercase())
            .collect();
        assert_eq!(heads.len(), 2, "{heads:?}");
        for head in &heads {
            assert!(
                head.contains("\r\nuser-agent: batonly-desktop-updater\r\n"),
                "{head}"
            );
            assert!(!head.contains("referer"), "{head}");
            assert!(!head.contains("batonly/"), "{head}");
        }
    }

    /// A per-request limit replaces the client's for that request.
    #[test]
    fn a_request_s_own_limit_ends_a_slow_answer() {
        let server = Server::start([("/drip", Reply::Drip)]);
        let started = Instant::now();
        let ended = tauri::async_runtime::block_on(super::get_bounded_within(
            &client(),
            &server.url("/drip"),
            "application/json",
            What::Manifest,
            MANIFEST_MAX,
            Some(Duration::from_secs(1)),
        ))
        .unwrap_err();
        assert!(matches!(ended, FetchError::Network { .. }), "{ended:?}");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    /// The app's own clients ask only over `https`.
    #[test]
    fn the_app_s_clients_refuse_plain_http() {
        let server = Server::start([("/m", Reply::Sized(b"{}".to_vec()))]);
        let app_client = super::package_client(
            std::time::Duration::from_secs(5),
            std::time::Duration::from_secs(5),
        )
        .unwrap();
        let refused = tauri::async_runtime::block_on(get_bounded(
            &app_client,
            &server.url("/m"),
            "application/json",
            What::Manifest,
            MANIFEST_MAX,
        ))
        .unwrap_err();
        assert!(matches!(refused, FetchError::Network { .. }), "{refused:?}");
        let feed_client = super::feed_client(
            std::time::Duration::from_secs(5),
            std::time::Duration::from_secs(5),
        )
        .unwrap();
        let refused = tauri::async_runtime::block_on(get_bounded(
            &feed_client,
            &server.url("/m"),
            "application/json",
            What::Manifest,
            MANIFEST_MAX,
        ))
        .unwrap_err();
        assert!(matches!(refused, FetchError::Network { .. }), "{refused:?}");
        assert_eq!(server.sent(), 0);
    }
}
