//! Memory-backend blob transfers are bounded per device and in time
//! (#200): a download URL is reusable until it expires, so one device must
//! not be able to hold many slow transfers open, nor one for ever.
//!
//! The deadline is configured short (`upload_grace_secs` caps it), and the
//! blobs are larger than the socket buffers between the relay and a reader
//! that stops reading, so the relay cannot finish writing on its own. Every
//! wait has a generous upper bound; nothing races a timer. The deadline
//! bounds every transfer, so under it a test moves no more of a blob than
//! it must: the blob is stored without an HTTP upload (`stored`), and a
//! download other than the stalled one is read to its head only
//! (`download_head`). On a loaded CI runner moving 32 MiB can take longer
//! than 3 s, and the relay then closes the connection as it should (an
//! upload got 408 and the test's write `BrokenPipe`).

mod common;

use std::time::{Duration, Instant};

use batonly_relay::config::{BlobBackend, Config};
use batonly_relay_client::client::Client;
use batonly_relay_client::frames::Mode;
use common::{Relay, id_of, key, test_config};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Larger than what the kernel and hyper buffer for a reader that stops.
const BIG: usize = 32 * 1024 * 1024;

fn config(deadline_secs: u64, per_device: u32) -> Config {
    let mut cfg = test_config();
    cfg.blobs.backend = BlobBackend::Memory;
    cfg.blobs.upload_grace_secs = deadline_secs;
    cfg.blobs.max_transfers_per_device = per_device;
    cfg.metrics.listen = Some("127.0.0.1:0".parse().unwrap());
    cfg
}

/// A uploads, B reads.
async fn devices(relay: &Relay) -> (Client, Client, batonly_core::types::DeviceId) {
    let (ka, kb) = (key("transfers A"), key("transfers B"));
    let mut a = relay.connect(&ka, Mode::Pull).await;
    a.peers_allow(&id_of(&kb)).await.unwrap();
    let b = relay.connect(&kb, Mode::Pull).await;
    (a, b, id_of(&kb))
}

fn path_of(url: &str) -> String {
    let rest = url.split_once("://").unwrap().1;
    rest[rest.find('/').unwrap()..].to_owned()
}

async fn connect(relay: &Relay) -> TcpStream {
    TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap()
}

/// A connection for a reader that stops reading: a small receive buffer,
/// so the relay cannot push the whole blob into it.
async fn connect_slow(relay: &Relay) -> TcpStream {
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(16 * 1024).unwrap();
    sock.connect(relay.running.local_addr()).await.unwrap()
}

/// Read a response's head (through the blank line), returning it and any
/// body bytes read with it.
async fn read_head(s: &mut TcpStream) -> (String, usize) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(20), s.read(&mut chunk))
            .await
            .expect("a response head")
            .unwrap();
        assert!(n > 0, "closed before a response head");
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end + 4]).into_owned();
            return (head, buf.len() - end - 4);
        }
    }
}

fn content_length(head: &str) -> usize {
    head.lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().unwrap())
        })
        .unwrap_or(0)
}

/// Read a whole response on a connection that may stay open; returns the
/// head and the body length.
async fn read_response(s: &mut TcpStream) -> (String, usize) {
    let (head, mut got) = read_head(s).await;
    let want = content_length(&head);
    let mut chunk = vec![0u8; 256 * 1024];
    while got < want {
        let n = tokio::time::timeout(Duration::from_secs(20), s.read(&mut chunk))
            .await
            .expect("the body keeps coming")
            .unwrap();
        assert!(n > 0, "closed after {got} of {want} bytes");
        got += n;
    }
    assert_eq!(got, want, "{head}");
    (head, got)
}

async fn get(s: &mut TcpStream, path: &str) {
    let req = format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
}

/// One request on a fresh connection; the whole response. The relay may
/// answer before it has read all of a request (a refused or cut upload)
/// and close; its answer is still readable, so a failed write is reported
/// with it rather than in its place.
async fn request(relay: &Relay, req: &[u8]) -> (String, usize) {
    let mut s = connect(relay).await;
    let wrote = s.write_all(req).await;
    let (head, n) = read_response(&mut s).await;
    if let Err(e) = wrote {
        eprintln!("the request write failed ({e}) after the relay answered: {head}");
    }
    (head, n)
}

/// A blob of `size` bytes from A, readable by `reader`.
async fn upload(
    relay: &Relay,
    a: &mut Client,
    reader: &batonly_core::types::DeviceId,
    size: usize,
) -> String {
    let slot = a
        .blob_put(
            size as u64,
            std::slice::from_ref(reader),
            relay.now() + 3_600_000,
        )
        .await
        .unwrap();
    let mut req = format!(
        "PUT {} HTTP/1.1\r\nHost: x\r\nContent-Length: {size}\r\n\r\n",
        path_of(&slot.url)
    )
    .into_bytes();
    req.resize(req.len() + size, b'c');
    let (head, _) = request(relay, &req).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    slot.blob_id
}

/// A download of `path` on a fresh connection, read to its head, which is
/// returned, and then abandoned. Under a short deadline a test checks only
/// that a download it does not stall is let in: reading all of it would
/// race the deadline on a loaded machine. Whole downloads are read under
/// a 60 s deadline instead
/// (`the_cap_counts_uploads_and_frees_on_completion_and_abort`).
async fn download_head(relay: &Relay, path: &str) -> String {
    let mut s = connect(relay).await;
    get(&mut s, path).await;
    read_head(&mut s).await.0
}

/// B's next download of `path` while its one slot is held by a transfer
/// that started after `start` under a `deadline`: refused with `429`,
/// unless the machine stalled past that deadline first, which frees the
/// slot (the download is then let in, and abandoned). Whether it was
/// refused.
async fn refused_while_held(relay: &Relay, path: &str, start: Instant, deadline: Duration) -> bool {
    let head = download_head(relay, path).await;
    if head.starts_with("HTTP/1.1 200") {
        assert!(
            start.elapsed() >= deadline,
            "let in with the slot held, after {:?}: {head}",
            start.elapsed()
        );
        return false;
    }
    assert!(head.starts_with("HTTP/1.1 429"), "{head}");
    assert!(
        head.to_ascii_lowercase().contains("retry-after: 1"),
        "{head}"
    );
    true
}

/// A blob of `size` bytes from A, readable by `reader`, stored without an
/// HTTP upload: for a relay whose transfer deadline (which bounds uploads
/// too) is shorter than uploading it may take on a loaded machine.
async fn stored(
    relay: &Relay,
    a: &mut Client,
    reader: &batonly_core::types::DeviceId,
    size: usize,
) -> String {
    let slot = a
        .blob_put(
            size as u64,
            std::slice::from_ref(reader),
            relay.now() + 3_600_000,
        )
        .await
        .unwrap();
    relay
        .running
        .memory_blob_store(&path_of(&slot.url), vec![b'c'; size])
        .await
        .unwrap();
    slot.blob_id
}

/// Wait (at most 10 s) until the memory store has `n` transfers in flight.
async fn transfers_become(relay: &Relay, n: u32) {
    let start = Instant::now();
    while relay.running.memory_blob_transfers() != Some(n) {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "transfers in flight stayed {:?}, not {n}",
            relay.running.memory_blob_transfers()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Read until the relay closes the connection; the bytes read.
async fn read_until_closed(s: &mut TcpStream) -> usize {
    let mut got = 0;
    let mut chunk = vec![0u8; 256 * 1024];
    loop {
        let r = tokio::time::timeout(Duration::from_secs(30), s.read(&mut chunk))
            .await
            .expect("the relay closes the connection");
        match r {
            Ok(0) | Err(_) => return got,
            Ok(n) => got += n,
        }
    }
}

async fn metric(relay: &Relay, line_start: &str) -> String {
    let mut s = TcpStream::connect(relay.running.metrics_addr().unwrap())
        .await
        .unwrap();
    s.write_all(b"GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out.lines()
        .find(|l| l.starts_with(line_start))
        .unwrap_or_else(|| panic!("no {line_start} in {out}"))
        .to_owned()
}

/// Wait (at most 20 s) until the relay has cut `n` transfers at their
/// deadline.
async fn timeouts_become(relay: &Relay, n: u32) {
    let want = format!("batonly_relay_blob_transfer_timeouts_total {n}");
    let start = Instant::now();
    loop {
        let line = metric(relay, "batonly_relay_blob_transfer_timeouts_total").await;
        if line == want {
            return;
        }
        assert!(start.elapsed() < Duration::from_secs(20), "still {line}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn a_slow_download_is_cut_at_its_deadline_and_the_cap_is_per_device() {
    let relay = Relay::with_config(config(3, 1)).await;
    let (mut a, mut b, kb) = devices(&relay).await;
    let id = stored(&relay, &mut a, &kb, BIG).await;
    transfers_become(&relay, 0).await;
    let url = path_of(&b.blob_get(&id).await.unwrap().url);

    // B starts a download and stops reading after the head.
    let start = Instant::now();
    let mut slow = connect_slow(&relay).await;
    get(&mut slow, &url).await;
    let (head, _) = read_head(&mut slow).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(content_length(&head), BIG);
    transfers_become(&relay, 1).await;

    // B's next transfer, with the same reusable URL, is refused.
    let refused = refused_while_held(&relay, &url, start, Duration::from_secs(3)).await;

    // The cap is per device: A's download is let in meanwhile.
    let a_url = path_of(&a.blob_get(&id).await.unwrap().url);
    let ok = download_head(&relay, &a_url).await;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    assert_eq!(content_length(&ok), BIG);
    if !refused || start.elapsed() >= Duration::from_secs(3) {
        eprintln!(
            "note: the machine stalled past B's deadline; the per-device cap was not shown this run"
        );
    }

    // The slow download is cut at its deadline: once the relay says so,
    // the reader finds the rest of the blob is not coming.
    timeouts_become(&relay, 1).await;
    let got = read_until_closed(&mut slow).await;
    assert!(got < BIG, "the slow reader got all {got} bytes");
    assert!(
        start.elapsed() >= Duration::from_secs(3),
        "cut before the deadline: {:?}",
        start.elapsed()
    );
    // Its slot (and A's) is given back, so B can download again.
    transfers_become(&relay, 0).await;
    let again = download_head(&relay, &url).await;
    assert!(again.starts_with("HTTP/1.1 200"), "{again}");
    assert_eq!(content_length(&again), BIG);

    assert_eq!(
        metric(&relay, "batonly_relay_blob_transfer_timeouts_total").await,
        "batonly_relay_blob_transfer_timeouts_total 1"
    );
    assert_eq!(
        metric(
            &relay,
            "batonly_relay_rate_limited_total{bucket=\"blob_transfers_per_device\"}"
        )
        .await,
        format!(
            "batonly_relay_rate_limited_total{{bucket=\"blob_transfers_per_device\"}} {}",
            u8::from(refused)
        )
    );
}

#[tokio::test]
async fn the_cap_counts_uploads_and_frees_on_completion_and_abort() {
    let relay = Relay::with_config(config(60, 1)).await;
    let (mut a, mut b, kb) = devices(&relay).await;
    let first = a
        .blob_put(1000, std::slice::from_ref(&kb), relay.now() + 3_600_000)
        .await
        .unwrap();
    let second = a
        .blob_put(1000, std::slice::from_ref(&kb), relay.now() + 3_600_000)
        .await
        .unwrap();
    let put = |url: &str, body: usize| {
        let mut req = format!(
            "PUT {} HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n",
            path_of(url)
        )
        .into_bytes();
        req.resize(req.len() + body, b'u');
        req
    };

    // An upload in flight holds A's one slot...
    let mut slow = connect(&relay).await;
    slow.write_all(&put(&first.url, 100)).await.unwrap();
    transfers_become(&relay, 1).await;
    // ...so A's next one is refused, before its body is read.
    let (refused, _) = request(&relay, &put(&second.url, 1000)).await;
    assert!(refused.starts_with("HTTP/1.1 429"), "{refused}");
    // Once it completes, the slot is free again.
    slow.write_all(&[b'u'; 900]).await.unwrap();
    let (done, _) = read_response(&mut slow).await;
    assert!(done.starts_with("HTTP/1.1 200"), "{done}");
    transfers_become(&relay, 0).await;
    let (ok, _) = request(&relay, &put(&second.url, 1000)).await;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");

    // A download the client abandons gives its slot back too.
    let id = upload(&relay, &mut a, &kb, BIG).await;
    let url = path_of(&b.blob_get(&id).await.unwrap().url);
    let mut dropped = connect(&relay).await;
    get(&mut dropped, &url).await;
    let (head, _) = read_head(&mut dropped).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    transfers_become(&relay, 1).await;
    drop(dropped);
    transfers_become(&relay, 0).await;
    let (ok, n) = request(
        &relay,
        format!("GET {url} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes(),
    )
    .await;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    assert_eq!(n, BIG);
}

/// Read until `n` body bytes (counting `already`) have arrived.
async fn read_body_to(s: &mut TcpStream, already: usize, n: usize) -> usize {
    let mut got = already;
    let mut chunk = vec![0u8; 16 * 1024];
    while got < n {
        let want = (n - got).min(chunk.len());
        let r = tokio::time::timeout(Duration::from_secs(20), s.read(&mut chunk[..want]))
            .await
            .expect("the body keeps coming")
            .unwrap();
        assert!(r > 0, "closed after {got} bytes");
        got += r;
    }
    got
}

#[tokio::test]
async fn behind_a_proxy_a_download_also_has_its_own_connection_and_deadline() {
    // Behind a proxy a download's connection is not kept alive either: the
    // slot and the deadline stay with it until it closes.
    let mut cfg = config(3, 1);
    cfg.behind_proxy = true;
    let relay = Relay::with_config(cfg).await;
    let (mut a, mut b, kb) = devices(&relay).await;
    let id = stored(&relay, &mut a, &kb, BIG).await;
    let url = path_of(&b.blob_get(&id).await.unwrap().url);

    let start = Instant::now();
    let mut slow = connect_slow(&relay).await;
    get(&mut slow, &url).await;
    let (head, already) = read_head(&mut slow).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(
        head.to_ascii_lowercase().contains("connection: close"),
        "{head}"
    );
    // Some of the blob read, then nothing: far more is left than the
    // buffers between the relay and the reader hold. Only a little, as the
    // read through the small window runs under the deadline too.
    let part = read_body_to(&mut slow, already, 1024 * 1024).await;
    if !refused_while_held(&relay, &url, start, Duration::from_secs(3)).await {
        eprintln!("note: the machine stalled past the deadline; the 429 was not seen this run");
    }

    timeouts_become(&relay, 1).await;
    let got = read_until_closed(&mut slow).await;
    assert!(
        part + got < BIG,
        "the slow reader got all {} bytes",
        part + got
    );
    assert!(start.elapsed() >= Duration::from_secs(3));
    transfers_become(&relay, 0).await;
    let ok = download_head(&relay, &url).await;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    assert_eq!(content_length(&ok), BIG);
}

#[tokio::test]
async fn leaving_the_last_bytes_unread_does_not_keep_the_connection() {
    // The #232 review: behind a proxy, a reader that read all but the last
    // ~700 KiB kept its connection for ever, with the slot and deadline
    // already given back. Now the relay either finishes writing into the
    // socket buffers and closes, or cuts the connection at the deadline;
    // either way it lets go well before the test gives up.
    for behind_proxy in [true, false] {
        let mut cfg = config(3, 1);
        cfg.behind_proxy = behind_proxy;
        // Longer than the test waits, so a kept-alive connection is not
        // closed by the header timeout instead.
        cfg.timeouts.header_ms = 120_000;
        let relay = Relay::with_config(cfg).await;
        let (mut a, mut b, kb) = devices(&relay).await;
        let size = 8 * 1024 * 1024;
        let id = stored(&relay, &mut a, &kb, size).await;
        let url = path_of(&b.blob_get(&id).await.unwrap().url);

        let mut slow = connect_slow(&relay).await;
        get(&mut slow, &url).await;
        let (head, already) = read_head(&mut slow).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        read_body_to(&mut slow, already, size - 700 * 1024).await;

        // Without reading more, the relay lets go of the transfer...
        transfers_become(&relay, 0).await;
        let ok = download_head(&relay, &url).await;
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
        assert_eq!(content_length(&ok), size);
        // ...and of the connection: what is left of it ends.
        read_until_closed(&mut slow).await;
    }
}

#[tokio::test]
async fn blob_http_retries_a_429_until_the_slot_is_free() {
    use batonly_relay_client::blob::{BlobHttp, UrlPolicy};

    let relay = Relay::with_config(config(60, 1)).await;
    let (mut a, mut b, kb) = devices(&relay).await;
    let http = BlobHttp::new(UrlPolicy::for_relay(&relay.url())).unwrap();
    let rate_limited = || async {
        let line = metric(
            &relay,
            "batonly_relay_rate_limited_total{bucket=\"blob_transfers_per_device\"}",
        )
        .await;
        line.rsplit(' ').next().unwrap().parse::<u64>().unwrap()
    };
    // Hold A's one slot with an upload whose body stops halfway.
    let half_put = |url: &str| {
        let mut req = format!(
            "PUT {} HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n",
            path_of(url)
        )
        .into_bytes();
        req.resize(req.len() + 500, b'h');
        req
    };

    // An upload: refused while the slot is held, done once it is free.
    let held = a
        .blob_put(1000, std::slice::from_ref(&kb), relay.now() + 3_600_000)
        .await
        .unwrap();
    let mut holder = connect(&relay).await;
    holder.write_all(&half_put(&held.url)).await.unwrap();
    transfers_become(&relay, 1).await;
    let wanted = a
        .blob_put(1000, std::slice::from_ref(&kb), relay.now() + 3_600_000)
        .await
        .unwrap();
    let put = tokio::spawn({
        let (http, url) = (http.clone(), wanted.url.clone());
        async move { http.put(&url, vec![b'w'; 1000]).await }
    });
    let start = Instant::now();
    while rate_limited().await < 1 {
        assert!(start.elapsed() < Duration::from_secs(20), "never refused");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    holder.write_all(&[b'h'; 500]).await.unwrap();
    let (done, _) = read_response(&mut holder).await;
    assert!(done.starts_with("HTTP/1.1 200"), "{done}");
    put.await.unwrap().unwrap();

    // A download (B's own slot, held the same way by B's upload).
    let ka = id_of(&key("transfers A"));
    b.peers_allow(&ka).await.unwrap();
    let b_slot = b
        .blob_put(1000, &[ka], relay.now() + 3_600_000)
        .await
        .unwrap();
    let mut holder = connect(&relay).await;
    holder.write_all(&half_put(&b_slot.url)).await.unwrap();
    transfers_become(&relay, 1).await;
    let url = b.blob_get(&wanted.blob_id).await.unwrap().url;
    let get = tokio::spawn({
        let http = http.clone();
        async move { http.get(&url, 1000).await }
    });
    let start = Instant::now();
    while rate_limited().await < 2 {
        assert!(start.elapsed() < Duration::from_secs(20), "never refused");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    holder.write_all(&[b'h'; 500]).await.unwrap();
    let (done, _) = read_response(&mut holder).await;
    assert!(done.starts_with("HTTP/1.1 200"), "{done}");
    assert_eq!(get.await.unwrap().unwrap(), vec![b'w'; 1000]);
}

#[tokio::test]
async fn large_uploads_refused_by_the_cap_are_retried_not_reset() {
    // The #232 re-review: the relay answers 429 before reading the body
    // and closes, so a client still sending a large body used to see a
    // connection reset instead of the 429, and gave up. Uploads now wait
    // for `100 Continue` before sending the body.
    use batonly_relay_client::blob::{BlobHttp, UrlPolicy};

    let mut cfg = config(60, 1);
    cfg.blobs.memory_max_bytes = 512 * 1024 * 1024;
    let relay = Relay::with_config(cfg).await;
    let (mut a, _b, kb) = devices(&relay).await;
    let http = BlobHttp::new(UrlPolicy::for_relay(&relay.url())).unwrap();
    let size = 64 * 1024 * 1024;

    // A's one slot is held by an upload whose body stops halfway.
    let held = a
        .blob_put(1000, std::slice::from_ref(&kb), relay.now() + 3_600_000)
        .await
        .unwrap();
    let mut holder = connect(&relay).await;
    let mut req = format!(
        "PUT {} HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n",
        path_of(&held.url)
    )
    .into_bytes();
    req.resize(req.len() + 500, b'h');
    holder.write_all(&req).await.unwrap();
    transfers_become(&relay, 1).await;

    let mut uploads = Vec::new();
    for i in 0..4u8 {
        let slot = a
            .blob_put(
                size as u64,
                std::slice::from_ref(&kb),
                relay.now() + 3_600_000,
            )
            .await
            .unwrap();
        let http = http.clone();
        uploads.push(tokio::spawn(async move {
            http.put(&slot.url, vec![i; size]).await
        }));
    }
    // Refused about three times each while the slot is held (a reset
    // would have ended an upload at its first refusal)...
    let start = Instant::now();
    loop {
        let line = metric(
            &relay,
            "batonly_relay_rate_limited_total{bucket=\"blob_transfers_per_device\"}",
        )
        .await;
        if line.rsplit(' ').next().unwrap().parse::<u64>().unwrap() >= 12 {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(30), "{line}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // ...and all go through once it is free.
    holder.write_all(&[b'h'; 500]).await.unwrap();
    let (done, _) = read_response(&mut holder).await;
    assert!(done.starts_with("HTTP/1.1 200"), "{done}");
    for u in uploads {
        u.await.unwrap().unwrap();
    }
    assert_eq!(relay.running.memory_blob_objects(), Some(5));
}

/// What a fake blob server does with one attempt.
#[derive(Clone, Copy)]
enum Fake {
    /// Reset the connection after the request head (`SO_LINGER` 0).
    Reset,
    /// Answer with this status line and headers, body unread.
    Answer(&'static str),
    /// `100 Continue`, read the 4096-byte body, answer 200.
    Accept,
}

/// A fake blob server on loopback doing `script`, one attempt per
/// connection; resolves to the number of attempts once a connection
/// beyond the script would be needed or the script ends with `Accept`.
async fn fake_server(script: Vec<Fake>) -> (String, tokio::task::JoinHandle<usize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        for (n, step) in script.into_iter().enumerate() {
            let (mut s, _) = listener.accept().await.unwrap();
            let (head, already) = read_head(&mut s).await;
            assert!(head.starts_with("PUT /blob "), "{head}");
            match step {
                Fake::Reset => {
                    s.set_zero_linger().unwrap();
                    drop(s);
                }
                Fake::Answer(head) => {
                    s.write_all(
                        format!("{head}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .as_bytes(),
                    )
                    .await
                    .unwrap();
                }
                Fake::Accept => {
                    assert!(
                        head.to_ascii_lowercase().contains("expect: 100-continue"),
                        "{head}"
                    );
                    s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.unwrap();
                    assert_eq!(read_body_to(&mut s, already, 4096).await, 4096);
                    s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                    return n + 1;
                }
            }
        }
        // No more steps: count any further attempt as a failure of the test.
        let extra = tokio::time::timeout(Duration::from_millis(500), listener.accept()).await;
        assert!(extra.is_err(), "an attempt beyond the script");
        usize::MAX
    });
    (base, server)
}

fn fake_http(base: &str) -> batonly_relay_client::blob::BlobHttp {
    use batonly_relay_client::blob::{BlobHttp, UrlPolicy};
    BlobHttp::new(UrlPolicy::for_relay(base))
        .unwrap()
        .with_retry_backoff(Duration::from_millis(10))
}

#[tokio::test]
async fn blob_http_retries_an_upload_whose_connection_is_reset() {
    // A server that resets the connection under an upload (as a relay
    // refusing it early can) before answering: BlobHttp tries again
    // instead of failing the transfer (#232 re-review). A fake server, so
    // the reset happens every time.
    let (base, server) = fake_server(vec![Fake::Reset, Fake::Reset, Fake::Accept]).await;
    fake_http(&base)
        .put(&format!("{base}/blob"), vec![7; 4096])
        .await
        .unwrap();
    assert_eq!(server.await.unwrap(), 3);
}

#[tokio::test]
async fn blob_http_gives_up_on_a_server_that_always_resets() {
    // Resets and gateway errors are tried again 5 times, not for the
    // whole transfer limit (#232 round 3).
    use batonly_relay_client::blob::TransferError;

    let (base, server) = fake_server(vec![Fake::Reset; 6]).await;
    let start = Instant::now();
    let r = fake_http(&base)
        .put(&format!("{base}/blob"), vec![7; 4096])
        .await;
    assert!(matches!(r, Err(TransferError::Network(_))), "{r:?}");
    assert!(start.elapsed() < Duration::from_secs(10));
    assert_eq!(server.await.unwrap(), usize::MAX);

    let (base, server) = fake_server(vec![Fake::Answer("HTTP/1.1 502 Bad Gateway"); 6]).await;
    let r = fake_http(&base)
        .put(&format!("{base}/blob"), vec![7; 4096])
        .await;
    assert_eq!(r, Err(TransferError::Http(502)));
    assert_eq!(server.await.unwrap(), usize::MAX);
}

#[tokio::test]
async fn blob_http_retries_gateway_errors_honouring_a_503_retry_after() {
    // What a proxy such as Cloudflare may answer when the relay refused an
    // upload early and closed (#232 round 3).
    let (base, server) = fake_server(vec![
        Fake::Answer("HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1"),
        Fake::Answer("HTTP/1.1 520 Unknown"),
        Fake::Answer("HTTP/1.1 504 Gateway Timeout"),
        Fake::Accept,
    ])
    .await;
    let start = Instant::now();
    fake_http(&base)
        .put(&format!("{base}/blob"), vec![7; 4096])
        .await
        .unwrap();
    assert_eq!(server.await.unwrap(), 4);
    // The 503's Retry-After, not the 10 ms backoff.
    assert!(start.elapsed() >= Duration::from_secs(1));
}
