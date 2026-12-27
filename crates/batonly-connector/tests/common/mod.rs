//! Shared test helpers: the spec's example grant and fixed test keys.
#![allow(dead_code)] // each test binary uses a different subset

use std::path::PathBuf;

use batonly_connector::policy::{AgentOffer, CredentialInfo, TaskRequest};
use batonly_core::grant::{Caps, Grant, Mode2Format, Mode2Provider};
use batonly_core::mode3::{CardResources, CardSandbox, Platform, ToolTunnel};
use batonly_core::types::{DeviceId, Mode, Timestamp, b64u_decode};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};

pub fn example(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/protocol/examples")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

pub fn fixture(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read_to_string(path).unwrap()
}

/// `docs/protocol/examples/grant.valid.json`: revision 3, agent `research`
/// (summarise and web-research auto, send-email ask, shell never, default
/// never; modes 1 and 2; wall-clock 3600 s), grant caps $2.00 / 14400 s /
/// 400 turns, 2 concurrent tasks, expires 2027-02-12.
pub fn grant() -> Grant {
    Grant::from_value(&example("grant.valid.json")).unwrap()
}

/// B's fixed test signing key (TEST KEYS ONLY), from the envelope vector.
pub fn key_b() -> SigningKey {
    let v = example("envelope.vector.json");
    let seed = b64u_decode(v["sender"]["ed25519_seed"].as_str().unwrap()).unwrap();
    SigningKey::from_bytes(&seed.try_into().unwrap())
}

pub fn requester() -> DeviceId {
    grant().requester
}

pub fn ts(s: &str) -> Timestamp {
    s.parse().unwrap()
}

/// 2026-12-01T00:00:00Z: after issue, before expiry.
pub fn now() -> Timestamp {
    ts("2026-12-01T00:00:00Z")
}

pub fn offer() -> AgentOffer {
    AgentOffer {
        skills: ["summarise", "web-research", "send-email", "shell"]
            .into_iter()
            .map(String::from)
            .collect(),
        modes: [Mode::BHosts, Mode::APaysTokens].into_iter().collect(),
        loaded: std::collections::BTreeSet::new(),
        mode1_caps: batonly_connector::policy::Mode1Caps::default(),
        mode3: None,
        mode3_skills: ["summarise", "web-research", "send-email", "shell"]
            .into_iter()
            .map(String::from)
            .collect(),
        ..AgentOffer::default()
    }
}

/// A valid Mode 2 request for `summarise` under revision 3.
pub fn request() -> TaskRequest {
    let g = grant();
    TaskRequest {
        sender: g.requester.clone(),
        grant_id: g.grant_id.clone(),
        grant_revision: 3,
        agent_id: "research".into(),
        skill_id: Some("summarise".into()),
        mode: Mode::APaysTokens,
        caps: Some(Caps {
            spend_usd: Some("0.50".parse().unwrap()),
            wall_clock_s: Some(1800),
            turns: None,
        }),
        credential: Some(CredentialInfo {
            provider: Mode2Provider::OpenRouter,
            format: Mode2Format::OpenAiChatCompletions,
            expires_at: ts("2026-12-01T02:00:00Z"),
        }),
        inline_text_bytes: 100,
        has_raw_parts: false,
        has_tag_chars: false,
        mode3: None,
    }
}

/// A fresh scratch directory unique to this test process and `name`, under
/// `prefix` in the temp folder. It removes itself, with everything in it,
/// when dropped at the end of the test (declare it before whatever uses the
/// folder, so that is dropped first). A folder that cannot be removed (a
/// file still open on Windows) is left for the runner's clean-up.
pub struct Scratch(PathBuf);

impl Scratch {
    pub fn new(prefix: &str, name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl std::ops::Deref for Scratch {
    type Target = PathBuf;
    fn deref(&self) -> &PathBuf {
        &self.0
    }
}

impl AsRef<std::path::Path> for Scratch {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}

impl From<&Scratch> for PathBuf {
    fn from(dir: &Scratch) -> PathBuf {
        dir.0.clone()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A fresh [`Scratch`] directory unique to this test process and `name`.
pub fn scratch(name: &str) -> Scratch {
    Scratch::new("batonly-test", name)
}

/// How long one test may run, teardown included, before the whole binary
/// is aborted. Each test takes seconds; this is minutes so a loaded runner
/// never trips it, and a hang fails in minutes instead of running for
/// hours (a `daemon_e2e` binary once spun for 12 h in a test's teardown).
pub const TEST_LIMIT: std::time::Duration = std::time::Duration::from_mins(10);

/// Abort the test binary if the calling test is still running after
/// [`TEST_LIMIT`]. Call it first in a test.
///
/// A `tokio::time::timeout` around the body would not do: it cannot fire
/// while the body blocks a thread, and it ends before the runtime is
/// dropped, which waits without limit for every `spawn_blocking` task. So
/// the watchdog is a plain thread, disarmed only when the test's own
/// thread exits (libtest runs each test on its own thread): its sender
/// lives in a thread local, dropped then.
pub fn watchdog() {
    use std::cell::RefCell;
    use std::sync::mpsc;
    thread_local! {
        static ARMED: RefCell<Option<mpsc::Sender<()>>> = const { RefCell::new(None) };
    }
    let (tx, rx) = mpsc::channel::<()>();
    ARMED.with(|a| *a.borrow_mut() = Some(tx));
    let name = std::thread::current()
        .name()
        .unwrap_or("<unnamed>")
        .to_owned();
    std::thread::spawn(move || {
        if rx.recv_timeout(TEST_LIMIT) == Err(mpsc::RecvTimeoutError::Timeout) {
            // Straight to stderr: `eprintln!` here goes to the test's
            // captured output, which the abort throws away.
            use std::io::Write as _;
            let _ = writeln!(
                std::io::stderr(),
                "watchdog: test `{name}` still running after {TEST_LIMIT:?} \
                 (hung in its body or its teardown); aborting the test binary"
            );
            std::process::abort();
        }
    });
}

/// Open `env` as `me`, from the paired device `from` (no seen set).
pub fn open_as(
    me: &batonly_core::crypto::DeviceIdentity,
    from: &DeviceId,
    env: &Value,
) -> Option<batonly_core::envelope::Opened> {
    use batonly_core::envelope::{OpenContext, ReceiverState, no_provisional};
    let id = me.device.device_id();
    let paired = |d: &DeviceId| d == from;
    batonly_core::envelope::open(
        &serde_json::to_vec(env).ok()?,
        &OpenContext {
            me: &id,
            keys: &me.enc_keys,
            is_paired: &paired,
            provisional: &no_provisional,
            state: &ReceiverState::default(),
            now: Timestamp::now(),
        },
    )
    .ok()
}

/// The other side of a re-verification with B's connector, played with
/// the core state machine by `me` (a device B has pinned, such as a
/// rotated key), over B's outbox and receive path.
pub struct OtherSide {
    pub me: batonly_core::crypto::DeviceIdentity,
    pub b: DeviceId,
    pub b_enc: [u8; 32],
    pub engine: batonly_core::pairing::reverify::Reverifier,
    pub log: batonly_core::pairing::reverify::PresentedLog,
    pub seq: u64,
    /// B's envelopes to `me` already looked at.
    pub seen: usize,
}

impl OtherSide {
    /// `me`, paired with B (identity `b_dir`'s), sending from `first_seq`.
    pub fn new(
        me: batonly_core::crypto::DeviceIdentity,
        b_dir: &std::path::Path,
        first_seq: u64,
    ) -> Self {
        let (b_ident, _) = batonly_relay_client::device_dir::DataDir::new(b_dir)
            .identity(Timestamp::now())
            .unwrap();
        let b = b_ident.device.device_id();
        let b_kid = b_ident.enc_keys.current_statement().kid.clone();
        let b_enc = b_ident.enc_keys.current().secret.public_key();
        let my_kid = me.enc_keys.current_statement().kid.clone();
        let engine = batonly_core::pairing::reverify::Reverifier::new(
            me.device.device_id(),
            my_kid,
            b.clone(),
            b_kid,
        );
        Self {
            me,
            b,
            b_enc,
            engine,
            log: batonly_core::pairing::reverify::PresentedLog::default(),
            seq: first_seq,
            seen: 0,
        }
    }

    /// Seal `kind`/`body` to B.
    pub fn seal(&mut self, kind: &str, body: serde_json::Map<String, Value>) -> Value {
        use batonly_core::envelope::{Payload, SealParams, new_envelope_id, seal_payload};
        let now = Timestamp::now();
        let key = batonly_core::crypto::DeviceKey::from_seed(&self.me.device.seed());
        self.seq += 1;
        seal_payload(
            &SealParams {
                sender: &key,
                to: &self.b,
                recipient_enc_pk: &self.b_enc,
                id: new_envelope_id(now).unwrap(),
                ts: u64::try_from(now.unix_millis()).unwrap(),
                ttl: 3600,
            },
            &Payload::new(self.seq, kind, body),
        )
        .unwrap()
        .to_value()
    }

    /// Hand B's new `pair.verify.*` envelopes to the engine; returns the
    /// steps.
    pub fn read(
        &mut self,
        h: &batonly_connector::daemon::DaemonHandle,
    ) -> Vec<batonly_core::pairing::reverify::Step> {
        let me = self.me.device.device_id();
        let sent = h.wire().sent_envelopes(&me).unwrap();
        let mut steps = Vec::new();
        for (kind, env) in sent.iter().skip(self.seen) {
            if kind.starts_with("pair.verify.") {
                let o = open_as(&self.me, &self.b, env).expect("opens");
                if let Ok(s) =
                    self.engine
                        .handle(kind, &o.payload.body, Timestamp::now(), &mut self.log)
                {
                    steps.push(s);
                }
            }
        }
        self.seen = sent.len();
        steps
    }

    /// Deliver what `step` sends to B.
    pub fn send(
        &mut self,
        h: &batonly_connector::daemon::DaemonHandle,
        step: &batonly_core::pairing::reverify::Step,
    ) {
        for o in &step.send {
            let env = self.seal(o.kind(), o.to_body());
            assert_eq!(
                h.receive_envelope(&env),
                batonly_connector::daemon::ReceiveOutcome::Accepted
            );
        }
    }
}

/// B's user re-checks the rotated key `me` (`batonly pair confirm`): a
/// re-verification in which `me`'s user accepts, and B's user confirms the
/// words shown. Returns what B's *Match* did: the grant re-issued, if any.
///
/// # Panics
///
/// When the re-verification does not reach B's words.
pub async fn reverify_rotated(
    h: &batonly_connector::daemon::DaemonHandle,
    b_dir: &std::path::Path,
    me: batonly_core::crypto::DeviceIdentity,
    relay_url: &str,
    first_seq: u64,
) -> Result<Option<Grant>, batonly_connector::daemon::DaemonError> {
    use batonly_connector::daemon::reverify::Stage;
    use batonly_core::pairing::reverify::Notice;
    let key = batonly_core::crypto::DeviceKey::from_seed(&me.device.seed());
    let new = key.device_id();
    let mut side = OtherSide::new(me, b_dir, first_seq);
    let (mut c, _) = batonly_relay_client::client::Client::connect(
        relay_url,
        key.signing_key(),
        &batonly_relay_client::client::Options::default(),
    )
    .await
    .unwrap();
    c.peers_allow(&side.b).await.unwrap();
    let view = h.confirm_peer(&new)?;
    let session: batonly_core::types::Uuid7 = view.session.parse().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut accepted = false;
    loop {
        assert!(std::time::Instant::now() < deadline, "no words");
        for s in side.read(h) {
            if s.notices.iter().any(|n| matches!(n, Notice::Prompt { .. })) && !accepted {
                accepted = true;
                let step = side
                    .engine
                    .accept_prompt(&session, Timestamp::now())
                    .unwrap();
                side.send(h, &step);
            }
        }
        if let Some(v) = h.reverify_view(&new)
            && let Stage::Compare { words, .. } = v.stage
        {
            c.close().await;
            return h
                .reverify_decide(&new, &session, true, &words)
                .await
                .and_then(|(_, g)| g);
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// What `batonly grant issue` does before it queues a spec, for tests that
/// issue grants through the handle: tie it to what is live for the peer now
/// (#392), a revision of the live grant (`base_grant_id`, `base_revision`)
/// or a new grant (`expect_new`). The connector refuses a spec tied to
/// neither.
#[allow(async_fn_in_trait)] // test helper; never used across threads by name
pub trait IssueTied {
    /// [`batonly_connector::daemon::DaemonHandle::issue_grant`] with `spec`
    /// tied to the peer's live grant, or marked new.
    async fn issue_tied(
        &self,
        peer: &DeviceId,
        spec: &batonly_connector::daemon::GrantSpec,
    ) -> Result<Grant, batonly_connector::daemon::DaemonError>;
}

impl IssueTied for batonly_connector::daemon::DaemonHandle {
    async fn issue_tied(
        &self,
        peer: &DeviceId,
        spec: &batonly_connector::daemon::GrantSpec,
    ) -> Result<Grant, batonly_connector::daemon::DaemonError> {
        let spec = tied(self.grant_for(peer).ok().flatten(), spec.clone());
        self.issue_grant(peer, &spec).await
    }
}

/// `spec` tied to `live` (the peer's grant), as [`IssueTied`] ties it.
#[must_use]
pub fn tied(
    live: Option<Grant>,
    spec: batonly_connector::daemon::GrantSpec,
) -> batonly_connector::daemon::GrantSpec {
    match live.filter(|g| g.status == batonly_core::grant::GrantStatus::Active) {
        Some(g) => batonly_connector::daemon::GrantSpec {
            base_grant_id: Some(g.grant_id),
            base_revision: Some(g.revision),
            ..spec
        },
        None => batonly_connector::daemon::GrantSpec {
            expect_new: true,
            ..spec
        },
    }
}

pub const TEST_IMAGE: &str = "ghcr.io/batonly/mode3-base@sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945";

pub fn card_sandbox() -> CardSandbox {
    CardSandbox {
        image: TEST_IMAGE.parse().unwrap(),
        size_mib: 2048,
        platforms: vec![Platform::LinuxArm64, Platform::LinuxAmd64],
        resources: CardResources {
            vcpus: Some(4),
            memory_mib: Some(4096),
            disk_mib: Some(16384),
        },
        egress: vec!["api.github.com:443".parse().unwrap()],
        tool_tunnel: ToolTunnel::default(),
    }
}

pub fn mode3_block() -> Value {
    json!({
        "image": TEST_IMAGE,
        "platform": "linux/arm64",
        "resources": {"vcpus": 2, "memory_mib": 2048, "disk_mib": 8192},
        "egress": ["api.github.com:443"],
        "keep_s": 3600
    })
}

/// Now for tests that make keys and then rotate them or compare against
/// their times: the wall clock, but never back. A host's time sync that
/// steps the wall clock back (train 115's Windows runner saw a 2.47 s step
/// at its time service's sync, between a pairing and a rotation) cannot
/// make it run backward, so a key made a moment ago is never "newer than
/// now": it holds still until the wall clock catches up. Nor does it fall
/// behind the wall clock (train 162, 15 Dec: the wall time at the first
/// call moved on by an `Instant` did, after the host's time sync moved the
/// wall clock forward under load), so a command `submit_command` stamps
/// with the wall clock is never dated after a daemon's now on this clock,
/// which the queue refuses as `lapsed`.
pub fn test_now() -> Timestamp {
    static LAST: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(i64::MIN);
    Timestamp::from_unix_millis(never_back(&LAST, Timestamp::now().unix_millis()))
}

/// `wall`, or the latest value `last` has given if that is later; `last`
/// keeps the larger. [`test_now`]'s step, on its own for a test.
pub fn never_back(last: &std::sync::atomic::AtomicI64, wall: i64) -> i64 {
    last.fetch_max(wall, std::sync::atomic::Ordering::SeqCst)
        .max(wall)
}

/// [`test_now`] as a daemon's clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct MonotonicClock;

impl batonly_connector::clock::Clock for MonotonicClock {
    fn now(&self) -> Timestamp {
        test_now()
    }
}
