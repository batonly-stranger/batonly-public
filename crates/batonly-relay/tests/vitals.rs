//! The usage-vitals collector (G22a, #1227): `POST /v1/vitals`.

mod common;

use std::sync::{Arc, Mutex, OnceLock};

use batonly_relay::config::TrustedProxy;
use batonly_relay::vitals::{self, Store};
use common::{Relay, test_config, until};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Everything the relay logs in this test binary, at every level.
static LOG: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();

struct Sink(Arc<Mutex<Vec<u8>>>);
impl std::io::Write for Sink {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn log() -> Arc<Mutex<Vec<u8>>> {
    Arc::clone(LOG.get_or_init(|| {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&buf);
        tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .with_writer(move || Sink(Arc::clone(&sink)))
                .finish(),
        )
        .expect("this test binary owns the global subscriber");
        buf
    }))
}

const ID: &str = "0123456789abcdef0123456789abcdef";
const JSON: &str = "Content-Type: application/json\r\n";

fn config(dir: &tempfile::TempDir) -> batonly_relay::config::Config {
    log();
    let mut c = test_config();
    c.vitals.enabled = true;
    c.vitals.db = Some(dir.path().join("vitals.db"));
    c
}

fn body_at(ts: i64, event: &str, id: &str) -> String {
    format!(
        r#"{{"event":"{event}","install_id":"{id}","app_version":"0.9.1","os":"macos","ts":{ts}}}"#
    )
}

fn body(relay: &Relay, event: &str, id: &str) -> String {
    body_at(relay.now() / 1000, event, id)
}

/// One raw request; returns the response and this client's own local
/// address (to look for it in the logs).
async fn post(relay: &Relay, extra: &str, body: &str) -> (String, String) {
    let mut s = TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    let local = s.local_addr().unwrap().to_string();
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{body}",
        vitals::PATH,
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    (String::from_utf8_lossy(&out).into_owned(), local)
}

/// A status the shared file names (#1229 N-d).
fn answer(key: &str) -> u16 {
    u16::try_from(contract()["answers"][key].as_u64().unwrap()).unwrap()
}

async fn send(relay: &Relay, body: &str) -> String {
    post(relay, JSON, body).await.0
}

fn status(resp: &str) -> &str {
    resp.lines().next().unwrap_or("")
}

fn code(resp: &str) -> u16 {
    status(resp)
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

fn contract() -> Value {
    serde_json::from_str(include_str!(
        "../../../docs/protocol/examples/vitals.vector.json"
    ))
    .unwrap()
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn it_is_off_unless_the_config_turns_it_on() {
    let relay = Relay::start().await;
    let r = send(&relay, &body(&relay, "app_opened", ID)).await;
    assert_eq!(code(&r), answer("off"), "{r}");
}

/// The contract file the app's tests read too: the relay's lists are the
/// file's, and every body the file names gets the answer it names.
#[tokio::test]
async fn the_relay_follows_the_shared_contract() {
    let c = contract();
    assert_eq!(strings(&c["plain_events"]), vitals::PLAIN_EVENTS);
    assert_eq!(c["step_event"]["name"], vitals::STEP_EVENT);
    assert_eq!(
        c["step_event"]["steps"].as_array().unwrap().len(),
        usize::from(vitals::LAST_STEP)
    );
    assert_eq!(
        strings(&c["code_events"]["setup_failed"]),
        vitals::SETUP_FAILED_CODES
    );
    assert_eq!(strings(&c["code_events"]["crash"]), vitals::CRASH_CODES);
    assert_eq!(strings(&c["os"]["accepted"]), vitals::OSES);
    assert_eq!(c["other_code"], vitals::OTHER);
    assert_eq!(c["path"], vitals::PATH);

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(&dir);
    // Every case below is a different install so no limit gets in the way.
    cfg.vitals.new_installs_per_minute = 10_000;
    cfg.vitals.global_per_minute = 100_000;
    let relay = Relay::with_config(cfg).await;
    let ok = c["answers"]["accepted"].as_u64().unwrap();
    let mut n = 0u32;
    let mut id = || {
        n += 1;
        format!("{n:032x}")
    };
    let mut events = strings(&c["plain_events"]);
    for s in c["step_event"]["steps"].as_array().unwrap() {
        events.push(format!("setup_step_reached:{s}"));
    }
    for (ev, codes) in c["code_events"].as_object().unwrap() {
        for code in strings(codes) {
            events.push(format!("{ev}:{code}"));
        }
        events.push(format!("{ev}:{}", "unlisted_but_well_formed"));
    }
    for e in &events {
        let r = send(&relay, &body(&relay, e, &id())).await;
        assert_eq!(u64::from(code(&r)), ok, "{e}: {r}");
    }
    let refused = c["answers"]["refused_event"].as_u64().unwrap();
    for e in strings(&c["refused_events"]) {
        let r = send(&relay, &body(&relay, &e, &id())).await;
        assert_eq!(u64::from(code(&r)), refused, "{e:?}: {r}");
    }
    let shape = c["answers"]["refused_shape_or_time"].as_u64().unwrap();
    let base = body(&relay, "app_opened", &id());
    let with = |field: &str, from: &str, to: &str| {
        let _ = field;
        base.replace(from, to)
    };
    for bad in strings(&c["install_id"]["refused"]) {
        let b = body(&relay, "app_opened", &bad);
        let r = send(&relay, &b).await;
        assert_eq!(u64::from(code(&r)), shape, "id {bad:?}: {r}");
    }
    for bad in strings(&c["app_version"]["refused"]) {
        let r = send(&relay, &with("app_version", "0.9.1", &bad)).await;
        assert_eq!(u64::from(code(&r)), shape, "version {bad:?}: {r}");
    }
    for good in strings(&c["app_version"]["accepted"]) {
        let b = body(&relay, "app_opened", &id()).replace("0.9.1", &good);
        let r = send(&relay, &b).await;
        assert_eq!(u64::from(code(&r)), ok, "version {good:?}: {r}");
    }
    for bad in strings(&c["os"]["refused"]) {
        let r = send(&relay, &with("os", "macos", &bad)).await;
        assert_eq!(u64::from(code(&r)), shape, "os {bad:?}: {r}");
    }
    for good in strings(&c["os"]["accepted"]) {
        let b = body(&relay, "app_opened", &id()).replace("macos", &good);
        assert_eq!(u64::from(code(&send(&relay, &b).await)), ok, "os {good}");
    }
}

#[tokio::test]
async fn the_answers_are_bare_and_the_type_and_size_are_checked() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Relay::with_config(config(&dir)).await;
    let r = send(&relay, &body(&relay, "app_opened", ID)).await;
    assert_eq!(code(&r), 204, "{r}");
    assert!(r.to_lowercase().contains("cache-control: no-store"), "{r}");
    assert!(
        r.split("\r\n\r\n").nth(1).unwrap_or("").is_empty(),
        "no body: {r}"
    );
    // `ts` window.
    let now = relay.now() / 1000;
    for ts in [now - 8 * 86_400, now + 2 * 3_600] {
        let r = send(
            &relay,
            &body_at(ts, "app_opened", "00000000000000000000000000000001"),
        )
        .await;
        assert_eq!(code(&r), 400, "{ts}: {r}");
    }
    // Not JSON by its type: a web page's form post cannot be one.
    for extra in [
        "",
        "Content-Type: text/plain\r\n",
        "Content-Type: application/x-www-form-urlencoded\r\n",
    ] {
        let (r, _) = post(&relay, extra, &body(&relay, "app_opened", ID)).await;
        assert_eq!(code(&r), answer("not_json"), "{extra:?}: {r}");
    }
    let big = format!(
        "{{\"event\":\"app_opened\",\"pad\":\"{}\"}}",
        "a".repeat(4096)
    );
    assert_eq!(code(&send(&relay, &big).await), answer("too_big"));
    assert_eq!(code(&send(&relay, "{\"event\":1}").await), 400);
    // Another method is refused by the route.
    let mut s = TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    s.write_all(b"GET /v1/vitals HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    assert!(String::from_utf8_lossy(&out).contains("405"));
}

#[tokio::test]
async fn a_body_that_does_not_arrive_times_out() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = config(&dir);
    c.vitals.body_wait_s = 1;
    let relay = Relay::with_config(c).await;
    let mut s = TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    // 100 bytes promised, 5 sent.
    s.write_all(
        format!("POST {} HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n{JSON}Connection: close\r\n\r\n{{\"ev\"", vitals::PATH)
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    assert_eq!(code(&String::from_utf8_lossy(&out)), 408);
}

#[tokio::test]
async fn nothing_about_the_sender_is_logged_or_stored() {
    let sink = log();
    let dir = tempfile::tempdir().unwrap();
    let mut c = config(&dir);
    c.vitals.per_install_per_hour = 1;
    let relay = Relay::with_config(c).await;
    let extra = format!(
        "{JSON}CF-Connecting-IP: 203.0.113.77\r\nX-Forwarded-For: 198.51.100.9\r\n\
         User-Agent: vitals-test-agent-xyz\r\nCookie: session=secret-cookie-value\r\n\
         Referer: https://example.invalid/private\r\n"
    );
    // Extra body fields are dropped too.
    let b = body(&relay, "app_opened", ID).replace(
        "\"os\"",
        "\"ip\":\"192.0.2.55\",\"name\":\"Pat Example\",\"os\"",
    );
    let (r, local) = post(&relay, &extra, &b).await;
    assert_eq!(code(&r), 204, "{r}");
    // A refused one, a rate-limited one and a wrong-type one are silent too.
    let (r2, _) = post(&relay, &extra, &b).await;
    assert_eq!(code(&r2), answer("rate_limited"), "{r2}");
    let _ = post(&relay, &extra, "not json").await;
    let _ = post(&relay, "User-Agent: vitals-test-agent-xyz\r\n", &b).await;
    drop(relay);
    // Every byte of the database folder, once the control id is there.
    let stored = folder_once_it_holds(dir.path(), ID).await;
    let logged = sink.lock().unwrap().clone();
    // The positive control: the capture works, it holds the start line.
    assert!(
        contains(&logged, b"usage vitals are on"),
        "the capture is empty"
    );
    let client_port = local.rsplit(':').next().unwrap().to_owned();
    for needle in [
        "203.0.113.77",
        "198.51.100.9",
        "192.0.2.55",
        "vitals-test-agent-xyz",
        "secret-cookie-value",
        "example.invalid",
        "Pat Example",
        &local,
    ] {
        let n = needle.as_bytes();
        assert!(!contains(&stored, n), "stored: {needle}");
        assert!(!contains(&logged, n), "logged: {needle}");
    }
    assert!(!contains(
        &logged,
        format!("127.0.0.1:{client_port}").as_bytes()
    ));
    // A request leaves no log line: nothing of its content is in the log.
    for needle in [ID, "install_id", "0.9.1"] {
        assert!(!contains(&logged, needle.as_bytes()), "logged: {needle}");
    }
}

/// One look at every file of the database folder (the database and its
/// write-ahead log), and why the look was not whole, if it was not. The
/// `-shm` file is skipped: it is SQLite's shared-memory index (page numbers
/// and checksums, never row content), and Windows keeps a byte-range lock on
/// it while the database is open (os error 33).
fn folder_bytes(dir: &std::path::Path) -> (Vec<u8>, Option<String>) {
    let (mut bytes, mut unread) = (Vec::new(), None);
    for e in std::fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        if path.to_string_lossy().ends_with("-shm") {
            continue;
        }
        match std::fs::read(&path) {
            Ok(b) => bytes.extend(b),
            Err(e) => unread = Some(format!("{:?}: {e}", path.file_name())),
        }
    }
    (bytes, unread)
}

/// The folder's bytes once a whole look holds `control` (#1284). Dropping the
/// relay only starts its shutdown, and closing the database moves the log
/// into the main file, so one look made meanwhile can miss a stored row.
/// What every look read is returned, so nothing seen on the way is left out
/// of the checks for what must not be there.
async fn folder_once_it_holds(dir: &std::path::Path, control: &str) -> Vec<u8> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut seen = Vec::new();
    loop {
        let (look, unread) = folder_bytes(dir);
        let held = contains(&look, control.as_bytes());
        seen.extend(look);
        if held && unread.is_none() {
            return seen;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "after 10 s: the control id {control} stored: {held}; a file not read: {unread:?}"
        );
        // Not a thread sleep: the relay's tasks end on this runtime.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn an_install_and_the_route_are_rate_limited() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = config(&dir);
    c.vitals.per_install_per_hour = 3;
    let relay = Relay::with_config(c).await;
    for _ in 0..3 {
        assert_eq!(
            code(&send(&relay, &body(&relay, "app_opened", ID)).await),
            204
        );
    }
    let r = send(&relay, &body(&relay, "app_opened", ID)).await;
    assert_eq!(code(&r), answer("rate_limited"), "{r}");
    assert!(r.to_lowercase().contains("retry-after"), "{r}");
    let other = "fedcba9876543210fedcba9876543210";
    assert_eq!(
        code(&send(&relay, &body(&relay, "app_opened", other)).await),
        204
    );

    // The whole route: its own bucket, however many installs.
    let dir = tempfile::tempdir().unwrap();
    let mut c = config(&dir);
    c.vitals.global_per_minute = 2;
    let relay = Relay::with_config(c).await;
    for i in 0..2 {
        let id = format!("{i:032x}");
        assert_eq!(
            code(&send(&relay, &body(&relay, "app_opened", &id)).await),
            204
        );
    }
    let r = send(&relay, &body(&relay, "app_opened", &format!("{:032x}", 9))).await;
    assert_eq!(code(&r), answer("rate_limited"), "{r}");
}

#[tokio::test]
async fn made_up_installs_come_from_a_small_bucket_of_their_own() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = config(&dir);
    c.vitals.new_installs_per_minute = 3;
    let relay = Relay::with_config(c).await;
    let mut ok = 0;
    for i in 0..10 {
        let r = send(&relay, &body(&relay, "app_opened", &format!("{i:032x}"))).await;
        if code(&r) == 204 {
            ok += 1;
        }
    }
    assert_eq!(ok, 3);
    // An install the route knows is not held back by the flood.
    assert_eq!(
        code(&send(&relay, &body(&relay, "app_opened", &format!("{:032x}", 0))).await),
        204
    );
}

#[tokio::test]
async fn a_days_share_of_the_raw_table_is_capped() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = config(&dir);
    c.vitals.max_rows = 90; // 1 row a day for 90 days
    c.vitals.new_installs_per_minute = 10_000;
    c.vitals.global_per_minute = 100_000;
    let path = c.vitals.db.clone().unwrap();
    let relay = Relay::with_config(c).await;
    for i in 0..5 {
        let r = send(&relay, &body(&relay, "app_opened", &format!("{i:032x}"))).await;
        assert_eq!(code(&r), 204, "{r}");
    }
    drop(relay);
    // One a day: the day's cap held, the other four were only counted.
    assert_eq!(Store::open(&path).unwrap().raw_rows().unwrap(), 1);
}

#[tokio::test]
async fn the_pruner_runs_at_start() {
    let dir = tempfile::tempdir().unwrap();
    let c = config(&dir);
    let path = c.vitals.db.clone().unwrap();
    let relay = Relay::with_config(c.clone()).await;
    let now = relay.now() / 1000;
    drop(relay);
    // An old row, put in the file while the relay is down.
    {
        let s = Store::open(&path).unwrap();
        let e = vitals::parse(body_at(now - 6 * 86_400, "app_opened", ID).as_bytes(), now).unwrap();
        s.record(&e, now, vitals::Caps::of(&c.vitals)).unwrap();
        // Make it 100 days old.
        drop(s);
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute("UPDATE events SET ts_hour = ts_hour - ?1", [94 * 86_400])
            .unwrap();
    }
    assert_eq!(Store::open(&path).unwrap().raw_rows().unwrap(), 1);
    let relay = Relay::with_config(c).await;
    until("the start-up prune", || {
        Store::open(&path).unwrap().raw_rows().unwrap() == 0
    })
    .await;
    drop(relay);
}

#[tokio::test]
async fn it_works_behind_a_trusted_proxy_without_reading_its_headers() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = config(&dir);
    c.proxy.trusted = TrustedProxy::Cloudflare;
    let relay = Relay::with_config(c).await;
    let extra = format!("{JSON}CF-Connecting-IP: 203.0.113.99\r\n");
    let (r, _) = post(&relay, &extra, &body(&relay, "app_opened", ID)).await;
    assert_eq!(code(&r), 204, "{r}");
    let logged = log().lock().unwrap().clone();
    assert!(!contains(&logged, b"203.0.113.99"));
}

#[tokio::test]
async fn the_summary_reads_what_was_counted() {
    let dir = tempfile::tempdir().unwrap();
    let c = config(&dir);
    let path = c.vitals.db.clone().unwrap();
    let relay = Relay::with_config(c).await;
    for e in [
        "setup_step_reached:1",
        "setup_step_reached:2",
        "setup_completed",
        "crash:panic",
    ] {
        assert_eq!(code(&send(&relay, &body(&relay, e, ID)).await), 204, "{e}");
    }
    let text = vitals::summary(&path, relay.now() / 1000, 30).unwrap();
    for want in ["setup_step_reached 1", "setup_completed", "0.9.1", "panic"] {
        assert!(text.contains(want), "{want}: {text}");
    }
    let store = Store::open(&path).unwrap();
    let now = relay.now() / 1000;
    assert_eq!(store.prune(now + 91 * 86_400, 90).unwrap(), 4);
    let after = vitals::summary(&path, now, 30).unwrap();
    assert!(after.contains("panic"), "{after}");
    assert!(after.contains("(distinct installs seen)   0"), "{after}");
}

/// The bodies the file names, through the real validator and through the
/// route: every accepted body is taken (204), every refused one is refused
/// with the status the file gives for its kind (an event off the list 422,
/// anything else 400). `ts` is moved into the relay's clock window.
#[tokio::test]
async fn the_files_bodies_get_the_validators_and_the_routes_answer() {
    let c = contract();
    let ts = c["body_inputs"]["ts"].as_i64().unwrap();
    let answers = &c["answers"];
    let status_of = |k: &str| u16::try_from(answers[k].as_u64().unwrap()).unwrap();
    let accepted = c["accepted_bodies"].as_array().unwrap();
    let refused = c["refused_bodies"].as_array().unwrap();
    assert_ne!(accepted.len(), 0, "the file names accepted bodies");
    assert_ne!(refused.len(), 0, "the file names refused bodies");

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(&dir);
    cfg.vitals.new_installs_per_minute = 10_000;
    cfg.vitals.global_per_minute = 100_000;
    cfg.vitals.per_install_per_hour = 10_000;
    let relay = Relay::with_config(cfg).await;
    let now = relay.now() / 1000;
    let moved = |b: &Value| {
        let mut b = b.clone();
        if let Some(t) = b.get_mut("ts") {
            *t = Value::from(now);
        }
        serde_json::to_string(&b).unwrap()
    };

    for b in accepted {
        let bytes = serde_json::to_vec(b).unwrap();
        let parsed = vitals::parse(&bytes, ts).unwrap_or_else(|e| panic!("{e:?}: {b}"));
        // What was read is what the body says: a listed code quietly counted
        // as the unknown one would still be accepted (#1229 N-i).
        let sent = b["event"].as_str().unwrap();
        let read = if parsed.detail.is_empty() {
            parsed.name.to_owned()
        } else {
            format!("{}:{}", parsed.name, parsed.detail)
        };
        let unlisted = sent.split_once(':').is_some_and(|(name, code)| {
            c["code_events"][name]
                .as_array()
                .is_some_and(|l| !l.iter().any(|x| x == code))
        });
        if unlisted {
            assert_eq!(parsed.detail, c["other_code"].as_str().unwrap(), "{b}");
        } else {
            assert_eq!(read, sent, "{b}");
        }
        let r = send(&relay, &moved(b)).await;
        assert_eq!(code(&r), status_of("accepted"), "{b}: {r}");
    }
    for b in refused {
        let bytes = serde_json::to_vec(b).unwrap();
        let want = match vitals::parse(&bytes, ts) {
            Ok(_) => panic!("the validator took a refused body: {b}"),
            Err(vitals::Refused::Event) => status_of("refused_event"),
            Err(_) => status_of("refused_shape_or_time"),
        };
        let r = send(&relay, &moved(b)).await;
        assert_eq!(code(&r), want, "{b}: {r}");
    }
}

/// #1229 N-d: the file's code shape is the validator's.
#[test]
fn the_files_code_shape_is_the_validators() {
    let c = contract();
    assert_eq!(c["code_shape"], "[a-z0-9_]{1,40}");
    let kind = c["content_type"].as_str().unwrap();
    assert_eq!(JSON, format!("Content-Type: {kind}\r\n"));
    let ts = c["body_inputs"]["ts"].as_i64().unwrap();
    let parse = |code: &str| {
        let mut b = c["accepted_bodies"][0].clone();
        b["event"] = Value::from(format!("setup_failed:{code}"));
        vitals::parse(&serde_json::to_vec(&b).unwrap(), ts)
    };
    let longest = parse(&"a".repeat(40)).unwrap();
    assert_eq!(longest.detail, c["other_code"].as_str().unwrap());
    assert!(parse(&"a".repeat(41)).is_err());
    assert!(parse("A").is_err());
}
