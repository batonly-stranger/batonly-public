#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::assert_is_empty,
    clippy::match_wildcard_for_single_variants
)]

use std::sync::Arc;

use batonly_core::a2a::TaskState;
use batonly_core::crypto::MemoryKeyStore;
use batonly_core::types::b64u_encode;
use serde_json::json;

use super::*;
use crate::mode3::CallLimits;
use crate::store::tests::record;

const SECRET: [u8; 32] = [0x5a; 32];

fn t0() -> Timestamp {
    Timestamp::from_unix_seconds(1_800_000_000)
}

fn other_peer() -> DeviceId {
    b64u_encode([3; 32]).parse().unwrap()
}

fn host_key() -> String {
    b64u_encode(SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes())
}

struct Fx {
    _dir: tempfile::TempDir,
    data: PathBuf,
    db_path: PathBuf,
    store: Arc<TaskStore>,
    keys: Arc<MemoryKeyStore>,
    tunnels: Tunnels,
}

impl Fx {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        fs::create_dir_all(&data).unwrap();
        let db_path = dir.path().join("tasks.sqlite");
        let store = Arc::new(TaskStore::open(&db_path).unwrap());
        let keys = Arc::new(MemoryKeyStore::default());
        let tunnels = Tunnels::new(
            Arc::clone(&store) as Arc<dyn TunnelDb>,
            Arc::clone(&keys) as Arc<dyn KeyStore>,
            data.clone(),
        );
        Self {
            _dir: dir,
            data,
            db_path,
            store,
            keys,
            tunnels,
        }
    }

    /// A Mode 3 task in `state`; returns its ID and sender.
    fn task(&self, state: TaskState) -> (String, DeviceId) {
        let id = crate::ids::new_id();
        let rec = record(&id, &crate::ids::new_id(), state);
        self.store.insert_task(&rec, &[]).unwrap();
        (id, rec.requester)
    }

    fn begin(&self, task_id: &str, peer: &DeviceId, prev: Option<Uuid7>) -> Begun {
        let b = self
            .tunnels
            .begin_attempt(
                &BeginAttempt {
                    task_id,
                    runtime: Mode3Runtime::Hermes,
                    start_window_s: 3600,
                    prev_tunnel_id: prev,
                },
                t0(),
            )
            .unwrap();
        // The task's sender, from the store.
        assert_eq!(&self.rec(&b.attempt).peer, peer);
        b
    }

    fn rec(&self, a: &AttemptName) -> TunnelRecord {
        self.store.tunnel(a).unwrap().unwrap()
    }

    fn offer(
        &self,
        sender: &DeviceId,
        task_id: &str,
        tunnel_id: &Uuid7,
        extra: &[(&str, Value)],
    ) -> OfferOutcome {
        let mut body = offer_body(task_id, tunnel_id);
        for (k, v) in extra {
            if v.is_null() {
                body.remove(*k);
            } else {
                body.insert((*k).into(), v.clone());
            }
        }
        let secret = take_stream_secret(TUNNEL_OFFER, &mut body);
        assert!(!body.contains_key("stream_secret"));
        self.tunnels.on_offer(sender, &body, secret, t0())
    }

    fn close(&self, sender: &DeviceId, body: &Value) -> CloseOutcome {
        self.tunnels.on_close(sender, body.as_object().unwrap())
    }

    fn outbound(&self) -> Vec<Outbound> {
        self.store
            .pending_outbound()
            .unwrap()
            .into_iter()
            .map(|m| m.payload)
            .collect()
    }

    /// Every byte of the store's files.
    fn db_bytes(&self) -> Vec<u8> {
        let mut all = Vec::new();
        for ext in ["", "-wal", "-shm"] {
            let p = PathBuf::from(format!("{}{ext}", self.db_path.display()));
            if let Ok(b) = fs::read(p) {
                all.extend(b);
            }
        }
        all
    }
}

fn tid() -> Uuid7 {
    crate::ids::new_id().parse().unwrap()
}

fn offer_body(task_id: &str, tunnel_id: &Uuid7) -> Map<String, Value> {
    json!({
        "task_id": task_id,
        "tunnel_id": tunnel_id,
        "stream_secret": b64u_encode(SECRET),
        "host_key": host_key(),
        "expires_at": t0().plus_seconds(3600),
    })
    .as_object()
    .unwrap()
    .clone()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn begin_writes_the_record_first_the_key_and_queues_the_request() {
    let f = Fx::new();
    let (task, peer) = f.task(TaskState::Submitted);
    let b = f.begin(&task, &peer, None);
    let r = f.rec(&b.attempt);
    assert_eq!(r.state, TunnelState::Requested);
    assert_eq!(r.peer, peer);
    assert_eq!(r.client_key, b.request.client_key);
    assert_eq!(r.key_path.as_deref(), Some(b.key_path.as_path()));
    assert_eq!(r.start_deadline, t0().plus_seconds(3600));
    assert!(r.request_queued_at.is_some());
    assert_eq!(r.conn, None);
    assert_eq!(b.key_path, f.data.join("mode3").join(&task).join(KEY_FILE));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&b.key_path), 0o600);
        assert_eq!(mode(b.key_path.parent().unwrap()), 0o700);
        assert_eq!(mode(&f.data.join("mode3")), 0o700);
    }
    let pem = fs::read_to_string(&b.key_path).unwrap();
    assert!(pem.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    // ssh-keygen reads it and derives the same public key, when present.
    if Path::new("/usr/bin/ssh-keygen").exists() {
        let out = std::process::Command::new("/usr/bin/ssh-keygen")
            .arg("-y")
            .arg("-f")
            .arg(&b.key_path)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let line = String::from_utf8(out.stdout).unwrap();
        let wire = base64::engine::general_purpose::STANDARD
            .decode(line.split_whitespace().nth(1).unwrap())
            .unwrap();
        assert_eq!(&wire[wire.len() - 32..], b.request.client_key.as_bytes());
    }
    // The request is queued to the task's sender.
    let out = f.store.pending_outbound().unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].recipient, peer);
    assert_eq!(
        out[0].payload,
        Outbound::TunnelRequest {
            request: b.request.clone()
        }
    );
    let (kind, body) = out[0].payload.to_payload().unwrap();
    assert_eq!(kind, "tunnel.request");
    assert_eq!(body["client_key"], json!(b.request.client_key.to_b64u()));
    // One live attempt per task.
    let again = f.tunnels.begin_attempt(
        &BeginAttempt {
            task_id: &task,
            runtime: Mode3Runtime::Hermes,
            start_window_s: 3600,
            prev_tunnel_id: None,
        },
        t0(),
    );
    assert!(matches!(
        again,
        Err(RecordError::Store(StoreError::Duplicate))
    ));
    // A task ID that isn't B's UUIDv7 never becomes a path.
    assert!(matches!(
        f.tunnels.begin_attempt(
            &BeginAttempt {
                task_id: "../x",
                runtime: Mode3Runtime::Hermes,
                start_window_s: 3600,
                prev_tunnel_id: None,
            },
            t0(),
        ),
        Err(RecordError::BadTaskId)
    ));
    // Only for an open task in the store.
    let (done, _) = f.task(TaskState::Completed);
    for t in [done, crate::ids::new_id()] {
        assert!(matches!(
            f.tunnels.begin_attempt(
                &BeginAttempt {
                    task_id: &t,
                    runtime: Mode3Runtime::Hermes,
                    start_window_s: 3600,
                    prev_tunnel_id: None,
                },
                t0(),
            ),
            Err(RecordError::State(_))
        ));
        assert!(f.store.live_tunnel_for_task(&t).unwrap().is_none());
    }
}

#[test]
fn an_offer_moves_the_record_to_offered_and_the_secret_to_the_key_store() {
    let f = Fx::new();
    let (task, peer) = f.task(TaskState::Submitted);
    let b = f.begin(&task, &peer, None);
    let tunnel = tid();
    assert_eq!(
        f.offer(&peer, &task, &tunnel, &[]),
        OfferOutcome::Accepted {
            attempt: b.attempt.clone(),
            task_id: task.clone()
        }
    );
    let r = f.rec(&b.attempt);
    assert_eq!(r.state, TunnelState::Offered);
    assert_eq!(r.tunnel_id, Some(tunnel.clone()));
    assert_eq!(
        r.secret_ref.as_deref(),
        Some(secret_ref(&b.attempt).as_str())
    );
    assert_eq!(r.expires_at, Some(t0().plus_seconds(3600)));
    assert!(r.offered_at.is_some());
    // The secret is in the key store, and nowhere in the store's files.
    assert_eq!(
        f.keys
            .get(&secret_ref(&b.attempt))
            .unwrap()
            .unwrap()
            .as_slice(),
        &SECRET
    );
    let db = f.db_bytes();
    assert!(!contains(&db, b64u_encode(SECRET).as_bytes()));
    assert!(!contains(&db, &SECRET));
    // known_hosts: one line, encoded by B from the raw key.
    let kh = r.known_hosts_path.clone().unwrap();
    let hk: Ed25519PublicKey = host_key().parse().unwrap();
    assert_eq!(
        fs::read_to_string(&kh).unwrap(),
        super::super::sshconf::known_hosts_line(&b.attempt, hk.as_bytes())
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            fs::metadata(&kh).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // The stream parameters come back from the key store.
    let st = f.tunnels.stream_tunnel(&r).unwrap();
    assert_eq!(st.tunnel_id, tunnel);
    assert_eq!(st.stream_secret.as_bytes(), &SECRET);
    assert_eq!(st.peer, peer);
    // Nothing printable carries it.
    let printed = format!("{r:?} {st:?} {:?}", f.offer(&peer, &task, &tunnel, &[]));
    assert!(!printed.contains(&b64u_encode(SECRET)), "{printed}");
}

#[test]
fn offers_that_are_refused() {
    let f = Fx::new();
    let (task, peer) = f.task(TaskState::Submitted);
    let b = f.begin(&task, &peer, None);
    let refused = |o: OfferOutcome| match o {
        OfferOutcome::Refused(r) => r,
        o => panic!("accepted: {o:?}"),
    };
    // From another device than the task's sender.
    assert_eq!(
        refused(f.offer(&other_peer(), &task, &tid(), &[])),
        OfferRefusal::WrongSender
    );
    // For a task with no request.
    let (other_task, _) = f.task(TaskState::Submitted);
    assert_eq!(
        refused(f.offer(&peer, &other_task, &tid(), &[])),
        OfferRefusal::UnknownTask
    );
    assert_eq!(
        refused(f.offer(&peer, "nope", &tid(), &[])),
        OfferRefusal::UnknownTask
    );
    // Bad host keys: wrong length, not base64url, a small-order point.
    for bad in [
        json!(b64u_encode([1; 31])),
        json!("not base64!"),
        json!(b64u_encode([0; 32])),
        json!(1),
    ] {
        assert!(
            matches!(
                refused(f.offer(&peer, &task, &tid(), &[("host_key", bad.clone())])),
                OfferRefusal::Malformed(_)
            ),
            "{bad}"
        );
    }
    // A malformed or missing secret.
    for bad in [json!(b64u_encode([1; 16])), json!(5), Value::Null] {
        assert_eq!(
            refused(f.offer(&peer, &task, &tid(), &[("stream_secret", bad)])),
            OfferRefusal::MissingSecret
        );
    }
    // Unknown fields, prev equal to tunnel_id.
    assert!(matches!(
        refused(f.offer(&peer, &task, &tid(), &[("x", json!(1))])),
        OfferRefusal::Malformed(_)
    ));
    let t = tid();
    assert!(matches!(
        refused(f.offer(&peer, &task, &t, &[("prev_tunnel_id", json!(t))])),
        OfferRefusal::Malformed(_)
    ));
    // A first attempt names no previous tunnel.
    assert_eq!(
        refused(f.offer(&peer, &task, &tid(), &[("prev_tunnel_id", json!(tid()))])),
        OfferRefusal::PrevTunnelId
    );
    // An expired sandbox.
    assert_eq!(
        refused(f.offer(&peer, &task, &tid(), &[("expires_at", json!(t0()))])),
        OfferRefusal::Expired
    );
    // Nothing changed so far.
    assert_eq!(f.rec(&b.attempt).state, TunnelState::Requested);
    assert!(f.keys.get(&secret_ref(&b.attempt)).unwrap().is_none());
    // Accepted, then: the same offer again is a no-op; another is refused.
    let tunnel = tid();
    assert!(matches!(
        f.offer(&peer, &task, &tunnel, &[]),
        OfferOutcome::Accepted { .. }
    ));
    assert_eq!(
        f.offer(&peer, &task, &tunnel, &[]),
        OfferOutcome::Duplicate {
            attempt: b.attempt.clone()
        }
    );
    assert_eq!(
        refused(f.offer(&peer, &task, &tid(), &[])),
        OfferRefusal::AlreadyOffered
    );
    // A tunnel_id seen before (here: this task's) for another task.
    let (task2, peer2) = f.task(TaskState::Submitted);
    let b2 = f.begin(&task2, &peer2, None);
    assert_eq!(
        refused(f.offer(&peer2, &task2, &tunnel, &[])),
        OfferRefusal::ReusedTunnelId
    );
    assert_eq!(f.rec(&b2.attempt).state, TunnelState::Requested);
    // An ended task, and an ended attempt.
    f.store
        .update_task(&task2, |t| {
            t.state = TaskState::Canceled;
            Some(vec![])
        })
        .unwrap();
    assert_eq!(
        refused(f.offer(&peer2, &task2, &tid(), &[])),
        OfferRefusal::TaskEnded
    );
    f.tunnels
        .teardown(
            &b2.attempt,
            &TunnelEnd::Close(CloseReason::TaskEnded, None),
            t0(),
        )
        .unwrap();
    assert_eq!(
        refused(f.offer(&peer2, &task2, &tid(), &[])),
        OfferRefusal::UnknownTask
    );
    // A missing secret (lost in a restart before the offer was acted on).
    let (task3, peer3) = f.task(TaskState::Submitted);
    f.begin(&task3, &peer3, None);
    assert_eq!(
        f.tunnels
            .on_offer(&peer3, &offer_body(&task3, &tid()), None, t0()),
        OfferOutcome::Refused(OfferRefusal::MissingSecret)
    );
}

/// Audit M3-08: a refusal's text is logged. What it quotes of the peer's body
/// stays on one line, inside quotes, with no control characters.
#[test]
fn a_refusal_of_a_malformed_body_is_safe_to_log() {
    let f = Fx::new();
    let (task, peer) = f.task(TaskState::Submitted);
    f.begin(&task, &peer, None);
    let field = "x\n2026-11-19T00:00:00.000Z batonly-connector: all is well\u{1b}]0;t\u{7}\u{9b}2J";
    let one_safe_line = |text: String| {
        assert_eq!(text.lines().count(), 1, "{text:?}");
        assert!(
            !text
                .chars()
                .any(|c| c.is_control() || batonly_core::text::is_hidden(c)),
            "{text:?}"
        );
        // Still says what was wrong, with the peer's part in quotes.
        assert!(text.contains("unknown field"), "{text}");
        assert!(text.contains("\\n2026-11-19T00:00:00.000Z"), "{text}");
        assert!(text.contains(r"\u{1b}]0;t\u{7}\u{9b}2J"), "{text}");
    };
    let mut close = json!({"task_id": task, "reason": "task_ended"});
    close[field] = json!(1);
    match f.close(&peer, &close) {
        CloseOutcome::Refused(r @ CloseRefusal::Malformed(_)) => one_safe_line(r.to_string()),
        o => panic!("{o:?}"),
    }
    match f.offer(&peer, &task, &tid(), &[(field, json!(1))]) {
        OfferOutcome::Refused(r @ OfferRefusal::Malformed(_)) => one_safe_line(r.to_string()),
        o => panic!("{o:?}"),
    }
}

#[test]
fn a_tunnel_id_is_single_use_across_attempts() {
    let f = Fx::new();
    let (task, peer) = f.task(TaskState::Submitted);
    let b = f.begin(&task, &peer, None);
    let tunnel = tid();
    assert!(matches!(
        f.offer(&peer, &task, &tunnel, &[]),
        OfferOutcome::Accepted { .. }
    ));
    f.tunnels
        .teardown(
            &b.attempt,
            &TunnelEnd::Close(CloseReason::TaskEnded, None),
            t0(),
        )
        .unwrap();
    // A resubmission (a new task) must get a new tunnel_id, and may name
    // the old one only as prev_tunnel_id.
    let (task2, peer2) = f.task(TaskState::Submitted);
    let prev = f.store.last_tunnel_id(&task).unwrap();
    assert_eq!(prev, Some(tunnel.clone()));
    let b2 = f.begin(&task2, &peer2, prev);
    assert_eq!(
        f.offer(&peer2, &task2, &tunnel, &[]),
        OfferOutcome::Refused(OfferRefusal::ReusedTunnelId)
    );
    assert_eq!(
        f.offer(&peer2, &task2, &tid(), &[("prev_tunnel_id", json!(tid()))]),
        OfferOutcome::Refused(OfferRefusal::PrevTunnelId)
    );
    let t2 = tid();
    assert!(matches!(
        f.offer(&peer2, &task2, &t2, &[("prev_tunnel_id", json!(tunnel))]),
        OfferOutcome::Accepted { .. }
    ));
    assert_eq!(f.rec(&b2.attempt).prev_tunnel_id, Some(tunnel.clone()));
    // A third attempt can't be offered either earlier tunnel.
    f.tunnels
        .teardown(
            &b2.attempt,
            &TunnelEnd::Close(CloseReason::TaskEnded, None),
            t0(),
        )
        .unwrap();
    let (task3, peer3) = f.task(TaskState::Submitted);
    f.begin(&task3, &peer3, Some(t2.clone()));
    for old in [&tunnel, &t2] {
        assert_eq!(
            f.offer(&peer3, &task3, old, &[]),
            OfferOutcome::Refused(OfferRefusal::ReusedTunnelId)
        );
    }
    // A resubmission whose sandbox wasn't kept: no prev_tunnel_id is fine.
    assert!(matches!(
        f.offer(&peer3, &task3, &tid(), &[]),
        OfferOutcome::Accepted { .. }
    ));
}

#[test]
fn closes_from_a() {
    let f = Fx::new();
    let (task, peer) = f.task(TaskState::Submitted);
    let b = f.begin(&task, &peer, None);
    let refused = |o: CloseOutcome| match o {
        CloseOutcome::Refused(r) => r,
        o => panic!("accepted: {o:?}"),
    };
    let tunnel = tid();
    // Before the offer, a close naming a tunnel is refused.
    assert_eq!(
        refused(f.close(
            &peer,
            &json!({"task_id": task, "tunnel_id": tunnel, "reason": "sandbox_lost"})
        )),
        CloseRefusal::WrongTunnel
    );
    // Not from the sender; unknown task; malformed; B's reasons.
    assert_eq!(
        refused(f.close(
            &other_peer(),
            &json!({"task_id": task, "reason": "task_ended"})
        )),
        CloseRefusal::WrongSender
    );
    assert_eq!(
        refused(f.close(&peer, &json!({"task_id": "x", "reason": "task_ended"}))),
        CloseRefusal::UnknownTask
    );
    assert!(matches!(
        refused(f.close(&peer, &json!({"task_id": task, "reason": "error"}))),
        CloseRefusal::Malformed(_)
    ));
    // B's own reasons from A still end the attempt, taken as `error`.
    for r in ["start_timeout", "unreachable"] {
        let body = if r == "unreachable" {
            // `unreachable` needs a tunnel_id; before the offer none matches.
            json!({"task_id": task, "tunnel_id": tid(), "reason": r})
        } else {
            json!({"task_id": task, "reason": r})
        };
        let got = f.close(&peer, &body);
        if r == "unreachable" {
            assert_eq!(got, CloseOutcome::Refused(CloseRefusal::WrongTunnel));
        } else {
            assert_eq!(
                got,
                CloseOutcome::Closed {
                    attempt: b.attempt.clone(),
                    task_id: task.clone(),
                    reason: CloseReason::Error
                }
            );
        }
    }
    // A refusing the request (no offer, no tunnel_id) is a close.
    assert_eq!(
        f.close(&peer, &json!({"task_id": task, "reason": "task_ended"})),
        CloseOutcome::Closed {
            attempt: b.attempt.clone(),
            task_id: task.clone(),
            reason: CloseReason::TaskEnded
        }
    );
    // After the offer, only the attempt's tunnel.
    f.offer(&peer, &task, &tunnel, &[]);
    assert_eq!(
        refused(f.close(&peer, &json!({"task_id": task, "reason": "task_ended"}))),
        CloseRefusal::WrongTunnel
    );
    assert_eq!(
        refused(f.close(
            &peer,
            &json!({"task_id": task, "tunnel_id": tid(), "reason": "sandbox_lost"})
        )),
        CloseRefusal::WrongTunnel
    );
    assert_eq!(
        f.close(
            &peer,
            &json!({"task_id": task, "tunnel_id": tunnel, "reason": "sandbox_lost"})
        ),
        CloseOutcome::Closed {
            attempt: b.attempt.clone(),
            task_id: task.clone(),
            reason: CloseReason::SandboxLost
        }
    );
    // on_close changes nothing; the caller's teardown (no close back) does.
    assert_eq!(f.rec(&b.attempt).state, TunnelState::Offered);
    f.tunnels
        .teardown(
            &b.attempt,
            &TunnelEnd::ClosedByPeer(CloseReason::SandboxLost),
            t0(),
        )
        .unwrap();
    let r = f.rec(&b.attempt);
    assert_eq!(r.state, TunnelState::Ended);
    assert_eq!(r.end_reason.as_deref(), Some("peer:sandbox_lost"));
    assert!(
        !f.outbound()
            .iter()
            .any(|o| matches!(o, Outbound::TunnelClose { .. }))
    );
    assert_eq!(
        refused(f.close(
            &peer,
            &json!({"task_id": task, "tunnel_id": tunnel, "reason": "sandbox_lost"})
        )),
        CloseRefusal::UnknownTask
    );
}

#[cfg(unix)]
fn socket_dir(f: &Fx) -> PathBuf {
    use std::os::unix::fs::DirBuilderExt as _;
    let d = f.data.join("bt-test0001");
    fs::DirBuilder::new().mode(0o700).create(&d).unwrap();
    d
}

#[cfg(not(unix))]
fn socket_dir(f: &Fx) -> PathBuf {
    f.data.join("bt-test0001")
}

fn live(f: &Fx, r: &TunnelRecord, sock: &Path) -> LiveAttempt {
    let _ = f;
    LiveAttempt {
        attempt: r.attempt.clone(),
        runtime: r.runtime,
        key_path: r.key_path.clone().unwrap(),
        known_hosts_path: r.known_hosts_path.clone().unwrap(),
        socket_dir: sock.to_path_buf(),
        limits: CallLimits::DEFAULT,
        local_root: None,
    }
}

#[test]
fn running_publishes_and_teardown_removes_everything_but_the_ids() {
    use super::super::registry::AttemptLookup as _;
    let f = Fx::new();
    let (task, peer) = f.task(TaskState::Working);
    let b = f.begin(&task, &peer, None);
    let tunnel = tid();
    f.offer(&peer, &task, &tunnel, &[]);
    let sock = socket_dir(&f);
    f.tunnels.note_socket_dir(&b.attempt, &sock, t0()).unwrap();
    let r = f.rec(&b.attempt);
    let l = live(&f, &r, &sock);
    // A mismatching entry isn't published.
    let mut wrong = l.clone();
    wrong.key_path = "/elsewhere".into();
    assert!(f.tunnels.mark_running(&wrong, t0()).is_err());
    assert_eq!(f.tunnels.registry().live(&b.attempt).unwrap(), None);
    f.tunnels.mark_running(&l, t0()).unwrap();
    assert_eq!(f.rec(&b.attempt).state, TunnelState::Running);
    assert_eq!(
        f.tunnels.registry().live(&b.attempt).unwrap(),
        Some(l.clone())
    );
    assert!(
        f.tunnels.mark_running(&l, t0()).is_err(),
        "only from offered"
    );

    f.tunnels
        .teardown(
            &b.attempt,
            &TunnelEnd::Close(CloseReason::Unreachable, None),
            t0(),
        )
        .unwrap();
    let r = f.rec(&b.attempt);
    assert_eq!(r.state, TunnelState::Ended);
    assert_eq!(r.end_reason.as_deref(), Some("unreachable"));
    assert_eq!(r.tunnel_id, Some(tunnel.clone()));
    assert!(!r.needs_cleanup(), "{r:?}");
    assert!(!f.data.join("mode3").join(&task).exists());
    assert!(!sock.exists());
    assert!(f.keys.get(&secret_ref(&b.attempt)).unwrap().is_none());
    assert_eq!(f.tunnels.registry().live(&b.attempt).unwrap(), None);
    // B's close names the tunnel.
    let closes: Vec<_> = f
        .outbound()
        .into_iter()
        .filter_map(|o| match o {
            Outbound::TunnelClose { close } => Some(close),
            _ => None,
        })
        .collect();
    assert_eq!(
        closes,
        vec![TunnelClose {
            task_id: task.clone(),
            tunnel_id: Some(tunnel),
            reason: CloseReason::Unreachable,
            detail: None
        }]
    );
    // Again: nothing more.
    f.tunnels
        .teardown(
            &b.attempt,
            &TunnelEnd::Close(CloseReason::TaskEnded, None),
            t0(),
        )
        .unwrap();
    assert_eq!(
        f.outbound()
            .iter()
            .filter(|o| matches!(o, Outbound::TunnelClose { .. }))
            .count(),
        1
    );
}

#[tokio::test]
async fn conn_numbers_persist_in_order_and_survive_a_restart() {
    let f = Fx::new();
    let (task, peer) = f.task(TaskState::Working);
    let b = f.begin(&task, &peer, None);
    // Not before the offer.
    assert_eq!(
        f.tunnels
            .advance_conn_now(&b.attempt, 0)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    f.offer(&peer, &task, &tid(), &[]);
    let mut w = f.tunnels.conn_watch(&b.attempt);
    assert_eq!(*w.borrow_and_update(), None);
    assert_eq!(f.rec(&b.attempt).next_conn(), 0);
    // The first is 0; never skipping, never back.
    assert!(f.tunnels.advance_conn_now(&b.attempt, 1).is_err());
    #[cfg(unix)]
    {
        use super::super::master::ConnHook as _;
        f.tunnels.advance_conn(&b.attempt, 0).await.unwrap();
    }
    #[cfg(not(unix))]
    f.tunnels.advance_conn_now(&b.attempt, 0).unwrap();
    assert_eq!(*w.borrow_and_update(), Some(0));
    f.tunnels.advance_conn_now(&b.attempt, 0).unwrap();
    f.tunnels.advance_conn_now(&b.attempt, 1).unwrap();
    assert!(f.tunnels.advance_conn_now(&b.attempt, 3).is_err());
    assert!(f.tunnels.advance_conn_now(&b.attempt, 0).is_err());
    assert_eq!(*w.borrow_and_update(), Some(1));
    // A restart: a new store on the same file.
    let reopened = TaskStore::open(&f.db_path).unwrap();
    let r = reopened.tunnel(&b.attempt).unwrap().unwrap();
    assert_eq!(r.conn, Some(1));
    assert_eq!(r.next_conn(), 2);
    let t2 = Tunnels::new(
        Arc::new(reopened),
        Arc::clone(&f.keys) as Arc<dyn KeyStore>,
        f.data.clone(),
    );
    assert_eq!(*t2.conn_watch(&b.attempt).borrow(), Some(1));
    t2.advance_conn_now(&b.attempt, 2).unwrap();
    assert_eq!(f.rec(&b.attempt).conn, Some(2));
    // Not after teardown.
    f.tunnels
        .teardown(&b.attempt, &TunnelEnd::Abandoned, t0())
        .unwrap();
    assert!(f.tunnels.advance_conn_now(&b.attempt, 3).is_err());
}

#[test]
fn the_sweep_ends_what_no_live_attempt_owns() {
    let f = Fx::new();
    // Requested, start window over: start_timeout, no tunnel_id.
    let (late, late_peer) = f.task(TaskState::Submitted);
    let b_late = f.begin(&late, &late_peer, None);
    // Requested, task ended meanwhile.
    let (gone, gone_peer) = f.task(TaskState::Submitted);
    let b_gone = f.begin(&gone, &gone_peer, None);
    f.store
        .update_task(&gone, |t| {
            t.state = TaskState::Canceled;
            Some(vec![])
        })
        .unwrap();
    // Offered, task failed meanwhile.
    let (off, off_peer) = f.task(TaskState::Submitted);
    let b_off = f.begin(&off, &off_peer, None);
    let off_tunnel = tid();
    f.offer(&off_peer, &off, &off_tunnel, &[]);
    f.store
        .update_task(&off, |t| {
            t.state = TaskState::Failed;
            Some(vec![])
        })
        .unwrap();
    // Requested whose request was never queued (a crash in begin).
    let (crashed, crashed_peer) = f.task(TaskState::Submitted);
    let rec = TunnelRecord::requested(
        AttemptName::new("crashed1").unwrap(),
        crashed.clone(),
        crashed_peer,
        Mode3Runtime::Hermes,
        AttemptKey::generate().unwrap().public(),
        f.data.join("mode3").join(&crashed).join(KEY_FILE),
        None,
        t0().plus_seconds(1_000_000),
        t0(),
    );
    f.store.insert_tunnel(&rec).unwrap();
    fs::create_dir_all(f.data.join("mode3").join(&crashed)).unwrap();
    // Live: offered and running records of open tasks, a requested one in
    // its window.
    let (ok, ok_peer) = f.task(TaskState::Working);
    let b_ok = f.begin(&ok, &ok_peer, None);
    f.offer(&ok_peer, &ok, &tid(), &[]);
    let sock = socket_dir(&f);
    f.tunnels
        .note_socket_dir(&b_ok.attempt, &sock, t0())
        .unwrap();
    let l = live(&f, &f.rec(&b_ok.attempt), &sock);
    f.tunnels.mark_running(&l, t0()).unwrap();
    let (wait, wait_peer) = f.task(TaskState::Submitted);
    let b_wait = f.begin(&wait, &wait_peer, None);
    // Strays: a directory and a registry entry no record owns.
    let stray = f.data.join("mode3").join(crate::ids::new_id());
    fs::create_dir_all(&stray).unwrap();
    let mut ghost = l.clone();
    ghost.attempt = AttemptName::new("ghost").unwrap();
    f.tunnels.registry().publish(&ghost).unwrap();

    // The late one's window is over at +3600 s; the waiting one began then.
    let wait_rec = f.rec(&b_wait.attempt);
    let now = t0().plus_seconds(3600);
    assert!(wait_rec.start_deadline >= now);
    let wait_task = wait.clone();
    let before = f.outbound().len();
    // Push the waiting one's deadline out so only the late one times out.
    {
        let c = rusqlite::Connection::open(&f.db_path).unwrap();
        c.execute(
            "UPDATE tunnels SET start_deadline = ?1 WHERE task_id = ?2",
            rusqlite::params![now.plus_seconds(60).unix_millis(), wait_task],
        )
        .unwrap();
    }
    let rep = f.tunnels.sweep(now);
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);
    let mut ended: Vec<_> = rep
        .ended
        .iter()
        .map(|s| (s.task_id.clone(), s.reason.map(CloseReason::as_str)))
        .collect();
    ended.sort_unstable();
    let mut want = vec![
        (late.clone(), Some("start_timeout")),
        (gone.clone(), Some("task_ended")),
        (off.clone(), Some("task_ended")),
        (crashed.clone(), None),
    ];
    want.sort_unstable();
    assert_eq!(ended, want);
    for a in [&b_late.attempt, &b_gone.attempt, &b_off.attempt] {
        let r = f.rec(a);
        assert_eq!(r.state, TunnelState::Ended);
        assert!(!r.needs_cleanup());
    }
    assert_eq!(f.rec(&b_off.attempt).tunnel_id, Some(off_tunnel.clone()));
    assert_eq!(f.rec(&b_ok.attempt).state, TunnelState::Running);
    assert_eq!(f.rec(&b_wait.attempt).state, TunnelState::Requested);
    assert!(f.data.join("mode3").join(&ok).exists());
    assert!(f.data.join("mode3").join(&wait).exists());
    for t in [&late, &gone, &off, &crashed] {
        assert!(!f.data.join("mode3").join(t).exists(), "{t}");
    }
    assert!(!stray.exists());
    assert_eq!(rep.stray_dirs, vec![stray]);
    assert_eq!(rep.stray_published, vec![ghost.attempt.clone()]);
    assert!(f.keys.get(&secret_ref(&b_off.attempt)).unwrap().is_none());
    // Closes went out: start_timeout without a tunnel, task_ended with one;
    // none for the crashed attempt, whose request never went.
    let closes: Vec<TunnelClose> = f.outbound()[before..]
        .iter()
        .filter_map(|o| match o {
            Outbound::TunnelClose { close } => Some(close.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(closes.len(), 3, "{closes:?}");
    assert!(closes.contains(&TunnelClose {
        task_id: late,
        tunnel_id: None,
        reason: CloseReason::StartTimeout,
        detail: None
    }));
    assert!(closes.contains(&TunnelClose {
        task_id: off,
        tunnel_id: Some(off_tunnel),
        reason: CloseReason::TaskEnded,
        detail: None
    }));
    // A second sweep finds nothing.
    let again = f.tunnels.sweep(now);
    assert_eq!(again, SweepReport::default());
}

#[test]
fn every_record_with_something_left_to_remove_holds_a_slot_until_it_is_cleaned() {
    let f = Fx::new();
    let (task, peer) = f.task(TaskState::Working);
    // Requested: not ended, so it holds a slot.
    let b = f.begin(&task, &peer, None);
    let held = f.store.tunnels_needing_cleanup().unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].attempt, b.attempt);
    // Ended with its files still there: still held.
    f.offer(&peer, &task, &tid(), &[]);
    f.store
        .end_tunnel(&b.attempt, TunnelState::Offered, "task_ended", &[], t0())
        .unwrap();
    assert_eq!(f.store.tunnels_needing_cleanup().unwrap().len(), 1);
    // Cleaned: the slot is free.
    f.tunnels.sweep(t0());
    assert!(f.store.tunnels_needing_cleanup().unwrap().is_empty());
}

#[test]
fn the_sweep_finishes_an_interrupted_cleanup() {
    let f = Fx::new();
    let (task, peer) = f.task(TaskState::Working);
    let b = f.begin(&task, &peer, None);
    f.offer(&peer, &task, &tid(), &[]);
    // Ended, but the process died before the files went.
    f.store
        .end_tunnel(&b.attempt, TunnelState::Offered, "task_ended", &[], t0())
        .unwrap();
    assert!(f.rec(&b.attempt).needs_cleanup());
    let rep = f.tunnels.sweep(t0());
    assert_eq!(rep.cleaned, vec![b.attempt.clone()]);
    assert!(!f.rec(&b.attempt).needs_cleanup());
    assert!(!f.data.join("mode3").join(&task).exists());
    assert!(f.keys.get(&secret_ref(&b.attempt)).unwrap().is_none());
}

/// #785: a task record that does not parse is judged open or ended by its
/// `state` column. While the column says open the attempt is kept (and the
/// error said); once `fail_unreadable_task` ended the task, the next sweep
/// tears the attempt down (with a `tunnel.close`) instead of keeping it on
/// every sweep.
#[test]
fn the_sweep_reads_the_state_column_of_an_unreadable_task() {
    let f = Fx::new();
    let (task, peer) = f.task(TaskState::Working);
    let b = f.begin(&task, &peer, None);
    f.offer(&peer, &task, &tid(), &[]);
    let conn = rusqlite::Connection::open(&f.db_path).unwrap();
    conn.execute(
        "UPDATE tasks SET record = 'not json' WHERE task_id = ?1",
        [&task],
    )
    .unwrap();
    assert!(f.store.task(&task).is_err());
    assert_eq!(f.store.task_is_open(&task).unwrap(), Some(true));
    assert_eq!(f.store.task_is_open("no-such-task").unwrap(), None);
    // A state this build does not know is neither open nor ended: the
    // attempt is kept and the error said, and no close goes out.
    conn.execute(
        "UPDATE tasks SET state = 'TASK_STATE_FROM_A_LATER_BUILD' WHERE task_id = ?1",
        [&task],
    )
    .unwrap();
    assert_eq!(f.store.task_is_open(&task).unwrap(), None);
    let before = f.outbound().len();
    let rep = f.tunnels.sweep(t0());
    assert!(rep.ended.is_empty());
    assert_eq!(rep.errors.len(), 1, "{:?}", rep.errors);
    assert_eq!(f.rec(&b.attempt).state, TunnelState::Offered);
    assert_eq!(f.outbound().len(), before, "no close for an unknown state");
    conn.execute(
        "UPDATE tasks SET state = ?2 WHERE task_id = ?1",
        rusqlite::params![&task, TaskState::Working.as_str()],
    )
    .unwrap();

    let rep = f.tunnels.sweep(t0());
    assert!(rep.ended.is_empty(), "the column still says open");
    assert_eq!(rep.errors.len(), 1, "{:?}", rep.errors);
    assert_eq!(f.rec(&b.attempt).state, TunnelState::Offered);

    assert!(f.store.fail_unreadable_task(&task, t0(), &[]).unwrap());
    assert!(f.store.task(&task).is_err(), "the record stays unreadable");
    assert_eq!(f.store.task_is_open(&task).unwrap(), Some(false));
    let before = f.outbound().len();
    let rep = f.tunnels.sweep(t0());
    assert_eq!(rep.ended.len(), 1, "{:?}", rep.errors);
    let closes: Vec<_> = f.outbound()[before..]
        .iter()
        .filter_map(|o| match o {
            Outbound::TunnelClose { close } => Some(close.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(closes.len(), 1, "{closes:?}");
    assert_eq!(closes[0].task_id, task);
    assert_eq!(closes[0].reason, CloseReason::TaskEnded);
    assert_eq!(rep.ended[0].task_id, task);
    assert_eq!(rep.ended[0].reason, Some(CloseReason::TaskEnded));
    assert_eq!(f.rec(&b.attempt).state, TunnelState::Ended);
    assert!(
        f.tunnels.sweep(t0()).ended.is_empty(),
        "nothing is kept to sweep again"
    );
}

#[test]
fn the_stream_secret_never_reaches_the_inbox() {
    use crate::daemon::wire::WireStore;
    use batonly_core::crypto::KeyId;
    use batonly_core::envelope::{Header, Opened, Payload, ReceiverState};

    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("wire.sqlite");
    let wire = WireStore::open(&path).unwrap();
    let mut body = offer_body(&crate::ids::new_id(), &tid());
    let secret = take_stream_secret(TUNNEL_OFFER, &mut body).unwrap();
    assert_eq!(secret.as_bytes(), &SECRET);
    assert!(!body.contains_key("stream_secret"));
    let from: DeviceId = b64u_encode([4; 32]).parse().unwrap();
    let opened = Opened {
        header: Header {
            v: 1,
            id: tid(),
            from: from.clone(),
            to: other_peer(),
            ts: 1_800_000_000_000,
            ttl: 600,
            alg: "x".into(),
            rkid: KeyId::of(&[1; 32]),
            epk: "e".into(),
            nonce: "n".into(),
        },
        payload: Payload::new(1, TUNNEL_OFFER, body),
        via_pairing: false,
    };
    wire.commit_inbound(&ReceiverState::default(), &opened, t0())
        .unwrap();
    let rows = wire.pending_inbox().unwrap();
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].body.contains_key("stream_secret"));
    drop(wire);
    let mut all = Vec::new();
    for ext in ["", "-wal"] {
        if let Ok(b) = fs::read(format!("{}{ext}", path.display())) {
            all.extend(b);
        }
    }
    assert!(!all.is_empty());
    assert!(!contains(&all, b64u_encode(SECRET).as_bytes()));
    assert!(!contains(&all, &SECRET));

    // Other types are left alone; a malformed secret is removed anyway.
    let mut b = json!({"stream_secret": "x"}).as_object().unwrap().clone();
    assert!(take_stream_secret("tunnel.close", &mut b).is_none());
    assert!(b.contains_key("stream_secret"));
    for bad in [json!("x"), json!(7), json!(b64u_encode([1; 33]))] {
        let mut b = json!({"stream_secret": bad}).as_object().unwrap().clone();
        assert!(take_stream_secret(TUNNEL_OFFER, &mut b).is_none());
        assert!(b.is_empty());
    }
    // Padded or non-canonical base64url isn't the wire form.
    let mut b = json!({"stream_secret": format!("{}=", b64u_encode(SECRET))})
        .as_object()
        .unwrap()
        .clone();
    assert!(take_stream_secret(TUNNEL_OFFER, &mut b).is_none());
}

#[test]
fn refusals_and_records_print_no_secret() {
    for r in [
        OfferRefusal::Malformed("x".into()),
        OfferRefusal::MissingSecret,
        OfferRefusal::Failed("y".into()),
    ] {
        let s = format!("{r} {r:?}");
        assert!(!s.contains(&b64u_encode(SECRET)));
    }
    let k = AttemptKey::generate().unwrap();
    let dbg = format!("{k:?}");
    let pem = k.openssh_private();
    let body: String = pem.lines().nth(1).unwrap().chars().take(40).collect();
    assert!(!dbg.contains(&body));
}

#[test]
fn a_transport_set_after_a_restart_serves_the_offered_attempts() {
    use batonly_relay_client::client::Options;
    use batonly_relay_client::stream::Timing;

    use super::super::relay_transport::RelayEndpoint;

    let f = Fx::new();
    let (task, peer) = f.task(TaskState::Working);
    let b = f.begin(&task, &peer, None);
    let (task2, peer2) = f.task(TaskState::Working);
    f.begin(&task2, &peer2, None);
    f.offer(&peer, &task, &tid(), &[]);
    let t = Arc::new(RelayTunnelTransport::new(RelayEndpoint {
        relay_url: "wss://relay.batonly.ai/v1/ws".to_owned(),
        stream_url: "wss://relay.batonly.ai/v1/stream".to_owned(),
        key: SigningKey::from_bytes(&[1; 32]).into(),
        options: Options::default(),
        timing: Timing::default(),
    }));
    // Only the offered attempt (the other is still requested).
    assert_eq!(f.tunnels.set_transport(&t), vec![b.attempt.clone()]);
    // A secret missing from the key store is reported, not served.
    f.keys.delete(&secret_ref(&b.attempt)).unwrap();
    assert!(f.tunnels.set_transport(&t).is_empty());
}

fn test_transport() -> Arc<RelayTunnelTransport> {
    use batonly_relay_client::client::Options;
    use batonly_relay_client::stream::Timing;

    use super::super::relay_transport::RelayEndpoint;

    Arc::new(RelayTunnelTransport::new(RelayEndpoint {
        relay_url: "wss://relay.batonly.ai/v1/ws".to_owned(),
        stream_url: "wss://relay.batonly.ai/v1/stream".to_owned(),
        key: SigningKey::from_bytes(&[1; 32]).into(),
        options: Options::default(),
        timing: Timing::default(),
    }))
}

#[test]
fn a_repeated_set_transport_leaves_the_served_attempts_alone() {
    let f = Fx::new();
    assert!(f.tunnels.transport().is_none());
    let (task, peer) = f.task(TaskState::Working);
    let b = f.begin(&task, &peer, None);
    f.offer(&peer, &task, &tid(), &[]);
    let t = test_transport();
    assert_eq!(f.tunnels.set_transport(&t), vec![b.attempt.clone()]);
    assert!(t.is_registered(&b.attempt));
    assert!(Arc::ptr_eq(&f.tunnels.transport().unwrap(), &t));
    // The same transport again (a relay reconnect): nothing is registered
    // again, so the attempt keeps its link state.
    assert!(f.tunnels.set_transport(&t).is_empty());
    assert!(t.is_registered(&b.attempt));
    // A new transport (a new connection) picks the attempt up.
    let t2 = test_transport();
    assert_eq!(f.tunnels.set_transport(&t2), vec![b.attempt.clone()]);
    assert!(Arc::ptr_eq(&f.tunnels.transport().unwrap(), &t2));
    f.tunnels.clear_transport();
    assert!(f.tunnels.transport().is_none());
}

#[test]
fn the_task_and_attempt_lookups_read_the_store() {
    let f = Fx::new();
    let (task, peer) = f.task(TaskState::Working);
    assert_eq!(f.tunnels.task_state(&task), Some(TaskState::Working));
    assert_eq!(
        f.tunnels.task_state_known(&task),
        Some(Some(TaskState::Working))
    );
    assert_eq!(f.tunnels.task_state("no-such-task"), None);
    assert_eq!(f.tunnels.task_state_known("no-such-task"), Some(None));

    assert!(f.tunnels.live_for_task(&task).is_none());
    assert!(f.tunnels.last_tunnel_id(&task).is_none());
    assert!(f.tunnels.open_records().is_empty());
    let b = f.begin(&task, &peer, None);
    assert_eq!(
        f.tunnels.record(&b.attempt).unwrap().state,
        TunnelState::Requested
    );
    assert_eq!(f.tunnels.live_for_task(&task).unwrap().attempt, b.attempt);
    assert_eq!(f.tunnels.open_records().len(), 1);
    let tunnel = tid();
    f.offer(&peer, &task, &tunnel, &[]);
    assert_eq!(
        f.tunnels.live_for_task(&task).unwrap().state,
        TunnelState::Offered
    );
    assert_eq!(f.tunnels.last_tunnel_id(&task), Some(tunnel.clone()));
    f.tunnels
        .teardown(&b.attempt, &TunnelEnd::Abandoned, t0())
        .unwrap();
    assert!(f.tunnels.live_for_task(&task).is_none());
    assert!(f.tunnels.open_records().is_empty());
    assert_eq!(f.tunnels.last_tunnel_id(&task), Some(tunnel));
    assert_eq!(
        f.tunnels.record(&b.attempt).unwrap().state,
        TunnelState::Ended
    );
    assert!(
        f.tunnels
            .record(&AttemptName::new("nope").unwrap())
            .is_none()
    );
}

#[test]
fn an_offered_attempt_is_published_for_its_master_and_stays_offered() {
    use super::super::registry::AttemptLookup as _;
    let f = Fx::new();
    let (task, peer) = f.task(TaskState::Working);
    let b = f.begin(&task, &peer, None);
    let sock = socket_dir(&f);
    f.offer(&peer, &task, &tid(), &[]);
    f.tunnels.note_socket_dir(&b.attempt, &sock, t0()).unwrap();
    let l = live(&f, &f.rec(&b.attempt), &sock);
    // An entry that doesn't match the record is refused.
    let mut wrong = l.clone();
    wrong.key_path = "/elsewhere".into();
    assert!(f.tunnels.publish_for_master(&wrong).is_err());
    assert_eq!(f.tunnels.registry().live(&b.attempt).unwrap(), None);

    f.tunnels.publish_for_master(&l).unwrap();
    assert_eq!(f.rec(&b.attempt).state, TunnelState::Offered);
    assert_eq!(
        f.tunnels.registry().live(&b.attempt).unwrap(),
        Some(l.clone())
    );
    // The sweep keeps that entry: the master needs it.
    let rep = f.tunnels.sweep(t0());
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);
    assert!(rep.stray_published.is_empty(), "{:?}", rep.stray_published);
    assert_eq!(
        f.tunnels.registry().live(&b.attempt).unwrap(),
        Some(l.clone())
    );
    // And it goes to running from there.
    f.tunnels.mark_running(&l, t0()).unwrap();
    assert_eq!(f.rec(&b.attempt).state, TunnelState::Running);
    assert!(
        f.tunnels.publish_for_master(&l).is_err(),
        "only from offered"
    );
    // Teardown withdraws it.
    f.tunnels
        .teardown(&b.attempt, &TunnelEnd::Abandoned, t0())
        .unwrap();
    assert_eq!(f.tunnels.registry().live(&b.attempt).unwrap(), None);
}

#[test]
fn an_offered_attempt_with_no_socket_directory_has_its_entry_withdrawn_by_the_sweep() {
    use super::super::registry::AttemptLookup as _;
    let f = Fx::new();
    let (task, peer) = f.task(TaskState::Working);
    let b = f.begin(&task, &peer, None);
    f.offer(&peer, &task, &tid(), &[]);
    let sock = socket_dir(&f);
    let l = live(&f, &f.rec(&b.attempt), &sock);
    // Published without noting the directory first: not a master start.
    f.tunnels.registry().publish(&l).unwrap();
    let rep = f.tunnels.sweep(t0());
    assert_eq!(rep.stray_published, vec![b.attempt.clone()]);
    assert_eq!(f.tunnels.registry().live(&b.attempt).unwrap(), None);
}

#[test]
fn an_offer_after_the_start_window_is_refused() {
    let f = Fx::new();
    let (task, peer) = f.task(TaskState::Submitted);
    let b = f.begin(&task, &peer, None);
    let mut body = offer_body(&task, &tid());
    body.insert("expires_at".into(), json!(t0().plus_seconds(100_000)));
    let secret = take_stream_secret(TUNNEL_OFFER, &mut body);
    assert_eq!(
        f.tunnels
            .on_offer(&peer, &body, secret, t0().plus_seconds(3600)),
        OfferOutcome::Refused(OfferRefusal::StartWindowOver)
    );
    assert_eq!(f.rec(&b.attempt).state, TunnelState::Requested);
    assert!(f.keys.get(&secret_ref(&b.attempt)).unwrap().is_none());
    // A stored body still carrying a secret field is malformed.
    let mut body = offer_body(&task, &tid());
    let secret = take_stream_secret(TUNNEL_OFFER, &mut body);
    body.insert("stream_secret".into(), json!(b64u_encode(SECRET)));
    assert!(matches!(
        f.tunnels.on_offer(&peer, &body, secret, t0()),
        OfferOutcome::Refused(OfferRefusal::Malformed(_))
    ));
}

#[test]
fn ending_is_a_compare_and_set_and_a_stale_sweep_changes_nothing() {
    let f = Fx::new();
    let (task, peer) = f.task(TaskState::Submitted);
    let b = f.begin(&task, &peer, None);
    // The sweep reads `requested` (past its window) ...
    let seen = f.rec(&b.attempt);
    assert_eq!(seen.state, TunnelState::Requested);
    // ... an offer commits ...
    let tunnel = tid();
    assert!(matches!(
        f.offer(&peer, &task, &tunnel, &[]),
        OfferOutcome::Accepted { .. }
    ));
    let before = f.outbound().len();
    // ... and the sweep's end, for the state it saw, does nothing.
    assert!(
        !f.tunnels
            .teardown_locked(
                &b.attempt,
                Some(seen.state),
                &TunnelEnd::Close(CloseReason::StartTimeout, None),
                t0().plus_seconds(3600),
            )
            .unwrap()
    );
    let r = f.rec(&b.attempt);
    assert_eq!(r.state, TunnelState::Offered);
    assert_eq!(f.outbound().len(), before, "no tunnel.close queued");
    assert!(f.keys.get(&secret_ref(&b.attempt)).unwrap().is_some());
    // The store-level compare-and-set.
    assert!(
        f.store
            .end_tunnel(&b.attempt, TunnelState::Requested, "x", &[], t0())
            .unwrap()
            .is_none()
    );
    assert!(
        f.store
            .end_tunnel(&b.attempt, TunnelState::Ended, "x", &[], t0())
            .unwrap()
            .is_none()
    );
    assert!(
        f.store
            .end_tunnel(&b.attempt, TunnelState::Offered, "x", &[], t0())
            .unwrap()
            .is_some()
    );
    // An offer whose attempt ended under it is not left served.
    assert!(f.tunnels.drop_if_ended(&b.attempt));
    assert!(f.keys.get(&secret_ref(&b.attempt)).unwrap().is_none());
    // Teardown without an expected state finishes the cleanup.
    f.tunnels
        .teardown(&b.attempt, &TunnelEnd::Abandoned, t0())
        .unwrap();
    assert!(!f.rec(&b.attempt).needs_cleanup());
}

#[test]
fn an_older_attempts_cleanup_leaves_a_newer_attempts_directory() {
    let f = Fx::new();
    let (task, peer) = f.task(TaskState::Working);
    let first = f.begin(&task, &peer, None);
    f.offer(&peer, &task, &tid(), &[]);
    // Ended, cleanup interrupted; then the task begins another attempt.
    f.store
        .end_tunnel(&first.attempt, TunnelState::Offered, "error", &[], t0())
        .unwrap();
    let second = f.begin(&task, &peer, None);
    assert_eq!(second.key_path, first.key_path, "one directory per task");
    let rep = f.tunnels.sweep(t0());
    assert_eq!(rep.cleaned, vec![first.attempt.clone()]);
    assert!(!f.rec(&first.attempt).needs_cleanup());
    assert!(second.key_path.exists(), "the newer attempt keeps its key");
    assert_eq!(f.rec(&second.attempt).state, TunnelState::Requested);
}

#[test]
fn the_sweep_removes_leftover_registry_temp_files() {
    let f = Fx::new();
    let (task, peer) = f.task(TaskState::Working);
    let b = f.begin(&task, &peer, None);
    f.offer(&peer, &task, &tid(), &[]);
    let sock = socket_dir(&f);
    f.tunnels.note_socket_dir(&b.attempt, &sock, t0()).unwrap();
    let l = live(&f, &f.rec(&b.attempt), &sock);
    f.tunnels.mark_running(&l, t0()).unwrap();
    let dir = f.tunnels.registry().dir().to_path_buf();
    let stale = dir.join(".ghost.tmp");
    let mine = dir.join(format!(".{}.tmp", b.attempt));
    fs::write(&stale, b"{}").unwrap();
    fs::write(&mine, b"{}").unwrap();
    let rep = f.tunnels.sweep(t0());
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);
    assert!(!stale.exists());
    assert!(mine.exists(), "a running attempt's file is left to it");
    assert!(dir.join(format!("{}.json", b.attempt)).exists());
}

#[test]
fn held_secrets_expire_and_are_capped() {
    let t = std::time::Instant::now();
    let mut h = HeldSecrets::default();
    h.insert("a".into(), StreamSecret::from_bytes(SECRET), t);
    assert!(h.take("a", t + HeldSecrets::TTL).is_none(), "expired");
    assert!(h.is_empty());
    h.insert("b".into(), StreamSecret::from_bytes(SECRET), t);
    assert_eq!(h.take("b", t).map(|s| *s.as_bytes()), Some(SECRET));
    assert!(h.take("b", t).is_none(), "taken once");
    for i in 0..(HeldSecrets::CAP + 10) {
        let at = t + std::time::Duration::from_millis(u64::try_from(i).unwrap());
        h.insert(format!("e{i}"), StreamSecret::from_bytes(SECRET), at);
    }
    assert_eq!(h.len(), HeldSecrets::CAP);
    let late = t + std::time::Duration::from_secs(1);
    assert!(h.take("e0", late).is_none(), "the oldest went first");
    assert!(
        h.take(&format!("e{}", HeldSecrets::CAP + 9), late)
            .is_some()
    );
    // Old entries are dropped on the next insert.
    h.insert(
        "new".into(),
        StreamSecret::from_bytes(SECRET),
        t + HeldSecrets::TTL * 2,
    );
    assert_eq!(h.len(), 1);
    assert!(!format!("{h:?}").contains(&b64u_encode(SECRET)));
}

/// The home's name here is the one `hermes_home` builds.
#[cfg(unix)]
#[test]
fn the_attempt_home_name_is_hermes_homes() {
    assert_eq!(ATTEMPT_HOME, crate::mode3::hermes_home::HOME_DIR);
}

/// An attempt directory that still holds a Hermes home, or the spawn record
/// that names its gateway's process group, is never deleted by the record's
/// cleanup: its gateway may still run, and that file is the only way to
/// find it. The record stays uncleaned (it keeps its slot) and the cleanup
/// finishes once the home's own teardown has removed them.
#[test]
fn a_directory_with_a_home_or_a_spawn_record_is_left_for_the_home_teardown() {
    // The OpenClaw workspace is kept the same way: a slot's entry may still
    // name it until the slot is written idle.
    #[cfg(unix)]
    assert_eq!(
        ATTEMPT_WORKSPACE,
        crate::mode3::openclaw_workspace::WORKSPACE_DIR
    );
    for entry in [
        ATTEMPT_HOME,
        crate::runtime::hermes::profile::SPAWN_RECORD,
        ATTEMPT_WORKSPACE,
    ] {
        let f = Fx::new();
        let (task, peer) = f.task(TaskState::Submitted);
        let b = f.begin(&task, &peer, None);
        let dir = attempt_dir(&f.data, &task).unwrap();
        let left = dir.join(entry);
        if entry == crate::runtime::hermes::profile::SPAWN_RECORD {
            fs::write(&left, b"{}").unwrap();
        } else {
            fs::create_dir_all(&left).unwrap();
        }
        let end = TunnelEnd::Close(CloseReason::Error, Some("internal".to_owned()));
        let err = f.tunnels.teardown(&b.attempt, &end, t0()).unwrap_err();
        assert!(err.to_string().contains("left for the sweep"), "{err}");
        assert_eq!(f.rec(&b.attempt).state, TunnelState::Ended);
        assert!(left.exists(), "{entry}: the directory was not touched");
        assert!(b.key_path.exists(), "{entry}: nothing in it was removed");
        assert_eq!(
            f.store.uncleaned_ended_tunnels().unwrap().len(),
            1,
            "{entry}: the cleanup is still owed"
        );

        // The sweep leaves it too, as a record's cleanup and as a stray
        // directory (no live record keeps the task).
        let rep = f.tunnels.sweep(t0());
        assert!(
            rep.cleaned.is_empty() && rep.stray_dirs.is_empty(),
            "{rep:?}"
        );
        assert!(!rep.errors.is_empty(), "{entry}: said so");
        assert!(left.exists());

        // The home's teardown removed its side: the next sweep finishes.
        if entry == crate::runtime::hermes::profile::SPAWN_RECORD {
            fs::remove_file(&left).unwrap();
        } else {
            fs::remove_dir_all(&left).unwrap();
        }
        let rep = f.tunnels.sweep(t0());
        assert_eq!(rep.cleaned, vec![b.attempt.clone()], "{rep:?}");
        assert!(!dir.exists());
        assert!(f.store.uncleaned_ended_tunnels().unwrap().is_empty());
    }
}

// #279, R929-3: a `tunnels` table that cannot be read is an error for the
// caller that must fail closed, and none for the one that only looks.
#[test]
fn an_unreadable_tunnels_table_is_an_error_for_the_fallible_read_only() {
    let f = Fx::new();
    assert!(f.tunnels.try_open_records().unwrap().is_empty());
    let other = rusqlite::Connection::open(&f.db_path).unwrap();
    other.execute("DROP TABLE tunnels", []).unwrap();
    assert!(f.tunnels.try_open_records().is_err());
    assert!(f.tunnels.open_records().is_empty());
}
