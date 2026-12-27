//! Tests of A rotating its own device key (#220) over an in-process relay.

// A, its peers p and q, a connection c and a view v: short names read best.
#![allow(clippy::many_single_char_names, clippy::assert_is_empty)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use batonly_core::crypto::{DeviceIdentity, EncKeyStatement};
use batonly_core::envelope::{
    self, OpenContext, Payload, ReceiverState, SealParams, new_envelope_id,
};
use batonly_core::pairing::{PeerRecord, Role, Rotation, SafetyCode};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay::config::Config;
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::client::{Client, Options};
use batonly_relay_client::clock::{Clock, ManualClock};
use batonly_relay_client::device_dir::{DataDir, StoredPeer};
use batonly_relay_client::frames::Mode;
use serde_json::{Value, json};

use super::super::tests::{advance_clock, view};
use super::*;
use crate::model::DeliveryState;
use crate::requester::Requester;

struct Relay {
    running: batonly_relay::Running,
    clock: ManualClock,
}

impl Relay {
    async fn start() -> Self {
        Self::start_with(batonly_relay::config::Limits::default()).await
    }

    async fn start_with(limits: batonly_relay::config::Limits) -> Self {
        let clock = ManualClock::at_system_time();
        let running = batonly_relay::start(
            Config {
                listen: "127.0.0.1:0".parse().unwrap(),
                relay_id: "127.0.0.1".to_owned(),
                limits,
                ..Config::default()
            },
            Arc::new(MemoryMailbox::new()),
            Arc::new(clock.clone()),
        )
        .await
        .unwrap();
        Self { running, clock }
    }

    fn url(&self) -> String {
        self.running.ws_url()
    }
}

/// A paired device with its own relay connection.
struct Peer {
    id: DeviceIdentity,
}

impl Peer {
    fn new() -> Self {
        Self {
            id: DeviceIdentity::generate(super::super::now().plus_seconds(-7200)).unwrap(),
        }
    }

    fn device_id(&self) -> DeviceId {
        self.id.device.device_id()
    }

    /// Pin this peer in A's `dir`, on `relay`.
    fn pin(&self, dir: &std::path::Path, relay: &Relay, own_device: bool) {
        let dd = DataDir::new(dir);
        let at = super::super::now().plus_seconds(-3600);
        let _ = dd.identity(at).unwrap();
        dd.save_peer(&StoredPeer {
            record: PeerRecord {
                device_id: self.device_id(),
                name: Some("B".into()),
                enc_key: self.id.enc_keys.current_statement().clone(),
                relay: relay.url(),
                versions: vec![1],
                features: Vec::new(),
                paired_at: at,
                safety_code: SafetyCode::from_hash(&[0; 64]),
                safety_code_verified: true,
                safety_code_version: 2,
                safety_code_verified_at: None,
                role: Role::Inviter,
                own_device,
                joined_by_link: false,
            },
            last_seq_sent: 0,
            last_seq_received: 0,
            seen: Vec::new(),
            peer_paired_at_ms: None,
        })
        .unwrap();
    }

    async fn connect(&self, relay: &Relay) -> Client {
        let opts = Options {
            mode: Mode::Pull,
            ts: Some(relay.clock.now_ms()),
            ..Options::default()
        };
        Client::connect(&relay.url(), self.id.device.signing_key(), &opts)
            .await
            .unwrap()
            .0
    }

    /// What reached this peer from `from`: (type, body), in mailbox order.
    async fn received_from(&self, relay: &Relay, from: &DeviceId) -> Vec<(String, Value)> {
        let mut c = self.connect(relay).await;
        let (items, _) = c.fetch(0, 100).await.unwrap();
        let me = self.device_id();
        let paired = |d: &DeviceId| d == from;
        items
            .into_iter()
            .filter_map(|d| d.env)
            .filter(|env| env.pointer("/h/from").and_then(Value::as_str) == Some(from.as_str()))
            .map(|env| {
                let bytes = serde_json::to_vec(&env).unwrap();
                let o = envelope::open(
                    &bytes,
                    &OpenContext {
                        me: &me,
                        keys: &self.id.enc_keys,
                        is_paired: &paired,
                        provisional: &envelope::no_provisional,
                        state: &ReceiverState::default(),
                        now: super::super::now(),
                    },
                )
                .unwrap();
                (o.payload.kind, Value::Object(o.payload.body))
            })
            .collect()
    }

    /// The rotations that reached this peer from `old`, verified.
    async fn rotations(&self, relay: &Relay, old: &DeviceId) -> Vec<Rotation> {
        self.received_from(relay, old)
            .await
            .into_iter()
            .filter(|(k, b)| k == "identity.update" && b.get("rotate").is_some())
            .map(|(_, b)| Rotation::verify(&b["rotate"], old).unwrap())
            .collect()
    }

    /// Apply A's rotation as a peer does (pairing.md § Key rotation, step
    /// 2): allow the new ID, take the old one off its allowlist.
    async fn apply(&self, relay: &Relay, old: &DeviceId, new: &DeviceId) {
        let mut c = self.connect(relay).await;
        c.peers_allow(new).await.unwrap();
        c.peers_remove(old).await.unwrap();
    }

    /// An envelope of `kind` from this peer to `a` (its current key).
    fn seal_to(&self, a: &Requester, kind: &str, body: Value) -> Value {
        let Value::Object(body) = body else {
            panic!("an object")
        };
        let at = super::super::now();
        envelope::seal_payload(
            &SealParams {
                sender: &self.id.device,
                to: &a.device_id(),
                recipient_enc_pk: &a.identity.enc_keys.current().secret.public_key(),
                id: new_envelope_id(at).unwrap(),
                ts: u64::try_from(at.unix_millis()).unwrap(),
                ttl: 3600,
            },
            &Payload::new(1, kind, body),
        )
        .unwrap()
        .to_value()
    }
}

/// Open A on `dir`, with no pauses between passes.
fn open_a(dir: &std::path::Path) -> Requester {
    let mut a = Requester::open(dir).unwrap();
    a.outbox.backoff_first = Duration::ZERO;
    a.outbox.clock_pause = Duration::ZERO;
    a
}

/// A's connection, as its identity now.
async fn connect_a(a: &mut Requester, relay: &Relay) -> Client {
    a.client_opts.ts = Some(i64::try_from(now_ms()).unwrap());
    a.connect(&relay.url()).await.unwrap()
}

/// A with two paired peers on `relay`; `allowing` says which of them
/// allow A at the relay.
async fn world(relay: &Relay, allowing: [bool; 2]) -> (tempfile::TempDir, Requester, Peer, Peer) {
    let dir = tempfile::tempdir().unwrap();
    let (mut p, mut q) = (Peer::new(), Peer::new());
    if p.device_id().as_str() > q.device_id().as_str() {
        std::mem::swap(&mut p, &mut q);
    }
    p.pin(dir.path(), relay, false);
    q.pin(dir.path(), relay, false);
    let a = open_a(dir.path());
    for (peer, allow) in [(&p, allowing[0]), (&q, allowing[1])] {
        if allow {
            let mut c = peer.connect(relay).await;
            c.peers_allow(&a.device_id()).await.unwrap();
        }
    }
    (dir, a, p, q)
}

/// Resume until promoted (reconnecting as it says), and once more as the
/// new ID. Returns the last view and the connection.
async fn run_to_promotion(
    a: &mut Requester,
    relay: &Relay,
    mut c: Client,
) -> (OwnRotationView, Client) {
    for _ in 0..8 {
        let v = a.rotation_resume(&mut c).await.unwrap();
        if v.reconnect {
            c.close().await;
            c = connect_a(a, relay).await;
            continue;
        }
        assert!(!matches!(v.step, OwnRotationStep::Held), "held: {v:?}");
        if v.step == OwnRotationStep::Done {
            return (v, c);
        }
    }
    panic!("not promoted")
}

/// Every file under `dir`, for "the old seed is nowhere".
fn files_under(dir: &std::path::Path) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        if path.is_dir() {
            out.extend(files_under(&path));
        } else if let Ok(b) = std::fs::read(&path) {
            out.push(b);
        }
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// The meta rows under `prefixes`, and every pin file's bytes.
fn untouchable(
    a: &Requester,
    dir: &std::path::Path,
    prefixes: &[&str],
) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for prefix in prefixes {
        for (k, v) in a.store.meta_prefixed(prefix).unwrap() {
            out.insert(format!("meta:{k}"), v.into_bytes());
        }
    }
    for e in std::fs::read_dir(dir.join("peers")).unwrap() {
        let path = e.unwrap().path();
        out.insert(
            format!("pin:{}", path.display()),
            std::fs::read(&path).unwrap(),
        );
    }
    out
}

/// The rows of grants, cards, own-device marks, confirmations and
/// history, and re-check marks: none is the rotation's to change.
const NOT_THE_ROTATIONS: &[&str] = &[
    super::super::GRANT,
    super::super::CARD,
    super::super::own_device::CLEARED,
    super::super::own_device::CONFIRMED,
    super::super::own_device::HISTORY,
    super::super::own_device::HISTORY_GONE,
    super::super::reverify::UNRECORDED,
    crate::mode3::approval::APPROVAL,
];

/// Write rows standing for a grant, a card and own-device history for
/// `peer`, and, for a pin marked as own-device, the confirmation record
/// that binds the mark to it, as after pairing, marking and a grant.
fn put_records(a: &Requester, peer: &DeviceId) {
    let pin = a.dir.load_peer(peer).unwrap().unwrap().record;
    let mut rows = vec![
        (
            format!("{}{peer}", super::super::GRANT),
            r#"{"grant":"kept"}"#.to_owned(),
        ),
        (
            format!("{}{peer}/g1/agent", super::super::CARD),
            r#"{"card":"kept"}"#.to_owned(),
        ),
        (
            format!("{}{peer}/0001", super::super::own_device::HISTORY),
            r#"{"change":"set","by":"user"}"#.to_owned(),
        ),
    ];
    if pin.own_device {
        rows.push((
            format!("{}{peer}", super::super::own_device::CONFIRMED),
            json!({
                "paired_at": pin.paired_at.to_string(),
                "verified_at": pin.paired_at.to_string(),
                "kid": pin.enc_key.kid.as_str(),
            })
            .to_string(),
        ));
    }
    for (k, v) in rows {
        a.store.set_meta(&k, &v).unwrap();
    }
}

/// The whole rotation with two peers: registered, allowed, queued, pushed,
/// accepted, drained, promoted; each peer gets the rotation once, signed
/// by both keys, with `at` strictly after the newest time in the old
/// ring; the old device key leaves the key store; this process takes the
/// new identity. Once the peers applied it, the probes show that they took
/// the key; once they speak to it, that their users re-checked it, and the
/// state goes.
#[tokio::test]
async fn a_rotation_runs_to_the_end_and_its_peers_apply_it() {
    let relay = Relay::start().await;
    let (dir, mut a, p, q) = world(&relay, [true, true]).await;
    let old = a.device_id();
    let newest_before = a.identity.enc_keys.newest_time();
    let old_seed = a.identity.device.seed();
    let mut c = connect_a(&mut a, &relay).await;
    let v = a.rotate_own_key(&c, &relay.url()).unwrap();
    assert_eq!(v.step, OwnRotationStep::Register);
    assert_eq!(v.old_device_id, old.as_str());
    assert!(v.discardable);
    let at: Timestamp = v.at.parse().unwrap();
    assert!(
        at > newest_before,
        "`at` strictly after the ring's newest time"
    );
    let new: DeviceId = v.new_device_id.parse().unwrap();
    // Starting again returns the same rotation.
    assert_eq!(
        a.rotate_own_key(&c, &relay.url()).unwrap().new_device_id,
        v.new_device_id
    );

    let v = a.rotation_resume(&mut c).await.unwrap();
    assert!(v.reconnect, "{v:?}");
    assert_eq!(v.step, OwnRotationStep::Done);
    assert_eq!(a.device_id(), new);
    for peer in [&p, &q] {
        let got = peer.rotations(&relay, &old).await;
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!((&got[0].old, &got[0].new, got[0].at), (&old, &new, at));
    }
    assert!(a.store.outbox_pending().unwrap().is_empty());
    let ks = a.dir.key_store().unwrap();
    assert!(DeviceIdentity::pending_rotation(&ks).unwrap().is_none());
    let loaded = DeviceIdentity::load_or_create(&ks, super::super::now())
        .unwrap()
        .0;
    assert_eq!(loaded.device.device_id(), new);
    let old_seed_b64 = batonly_core::types::b64u_encode(*old_seed);
    assert!(
        !files_under(&dir.path().join("keys"))
            .iter()
            .any(|f| contains(f, old_seed_b64.as_bytes())),
        "the old device key is not in the key store's files"
    );

    // Connected again as the new ID: the probes go, refused while the
    // peers have not applied the rotation (unknown: nothing changes).
    c.close().await;
    let mut c = connect_a(&mut a, &relay).await;
    let v = a.rotation_resume(&mut c).await.unwrap();
    assert!(!v.reconnect);
    assert!(
        v.peers
            .iter()
            .all(|x| !x.applied && !x.rechecked && x.status == OwnRotationPeerStatus::Accepted)
    );
    assert!(
        a.store.outbox_pending().unwrap().is_empty(),
        "a refused probe goes"
    );

    // The peers apply it; the next start (past the probe's floor) probes
    // again, and the relay's `ok` shows that they took the new key. That
    // their users re-checked it shows only when they speak to it.
    p.apply(&relay, &old, &new).await;
    q.apply(&relay, &old, &new).await;
    c.close().await;
    drop(a);
    advance_clock(6 * 60_000);
    relay.clock.advance_ms(6 * 60_000);
    let mut a = open_a(dir.path());
    let mut c = connect_a(&mut a, &relay).await;
    let v = a.rotation_resume(&mut c).await.unwrap();
    assert!(v.peers.iter().all(|x| x.applied && !x.rechecked), "{v:?}");
    for peer in [&p, &q] {
        let probes: Vec<_> = peer
            .received_from(&relay, &new)
            .await
            .into_iter()
            .filter(|(k, _)| k == "identity.update")
            .collect();
        assert_eq!(probes.len(), 1, "{probes:?}");
        // The exact statement the rotation carried: not newer than what
        // the peer pinned from it.
        let rot = &peer.rotations(&relay, &old).await[0];
        let st = EncKeyStatement::verify(&probes[0].1["enc_key"], &new).unwrap();
        assert_eq!(&st, &rot.enc_key);
    }
    for peer in [&p, &q] {
        let env = peer.seal_to(&a, "card.update", json!({"cards": []}));
        a.receive(&env).unwrap();
    }
    assert!(a.rotation_status().unwrap().is_none(), "settled");
    advance_clock(-6 * 60_000);
}

/// Promotion needs the relay's acceptance for every peer not excluded: a
/// peer whose push the relay refuses (`not_allowed`, unknown) holds it,
/// and only the user's choice to stop waiting lets it go on. At
/// promotion, what the old ID still had queued for that peer is dropped
/// (a task waiting on it says why), and the peer gets a notice that it may
/// still trust the old key, until the user dismisses it.
#[tokio::test]
async fn promotion_waits_for_every_peer_not_excluded() {
    let relay = Relay::start().await;
    let (dir, a, p, q) = world(&relay, [true, false]).await;
    drop(a);
    // AD-03: q's name has control, bidi and zero-width characters and is
    // very long; every view and notice shows it cleaned and capped.
    let dd = DataDir::new(dir.path());
    let mut stored = dd.load_peer(&q.device_id()).unwrap().unwrap();
    stored.record.name = Some(format!("Q\u{202e}u\u{200b}x\u{7}y{}", "z".repeat(100)));
    dd.save_peer(&stored).unwrap();
    // p's name has nothing visible in it: the view has none.
    let mut stored = dd.load_peer(&p.device_id()).unwrap().unwrap();
    stored.record.name = Some("\u{200b}\u{7}".into());
    dd.save_peer(&stored).unwrap();
    let mut a = open_a(dir.path());
    let old = a.device_id();
    let cleaned = format!("Quxy{}\u{2026}", "z".repeat(59));
    let mut c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    assert_eq!(
        a.rotation_resume(&mut c).await.unwrap().step,
        OwnRotationStep::Waiting
    );
    // A task to q queued meanwhile, from the old key: it never goes (q
    // refuses this device).
    let mut task = view();
    task.delivery = DeliveryState::Sending;
    a.a2a(
        &q.device_id(),
        "SendMessage",
        json!({"message": {"messageId": "m1"}}),
        None,
        "l",
        Some(&task),
    )
    .unwrap();
    for _ in 0..3 {
        let v = a.rotation_resume(&mut c).await.unwrap();
        assert_eq!(v.step, OwnRotationStep::Waiting, "{v:?}");
        assert!(!v.reconnect);
        assert!(!v.discardable, "sent: only goes forward");
        let qv = peer_view(&v, &q);
        assert_eq!(qv.status, OwnRotationPeerStatus::WaitingForRelay);
        assert!(qv.old_id_refused_unknown && !qv.applied);
        assert_eq!(qv.stop_waiting, Some(StopWaiting::CutsOff));
        let pv = peer_view(&v, &p);
        assert_eq!(pv.status, OwnRotationPeerStatus::Accepted);
        assert_eq!(pv.name, None);
        assert_eq!(pv.stop_waiting, None);
        assert_eq!(a.device_id(), old, "not promoted");
    }
    // The confirmation's words: "not known to have taken", the name quoted
    // and escaped, with the device ID.
    let text = stop_waiting_text(
        Some("B\u{1b}[2J"),
        q.device_id().as_str(),
        StopWaiting::CutsOff,
    );
    assert!(text.contains("not known to have taken"), "{text}");
    assert!(
        text.contains("may still trust this computer's old key"),
        "{text}"
    );
    assert!(
        text.contains(q.device_id().as_str()) && !text.contains('\u{1b}'),
        "{text}"
    );
    // Quoted once: `untrusted` adds the quotes.
    let text = stop_waiting_text(Some("Bo"), q.device_id().as_str(), StopWaiting::CutsOff);
    assert!(text.starts_with("Stop waiting for \"Bo\" ("), "{text}");

    // The user stops waiting for q: promoted. q may still trust the old key.
    let v = a.rotation_exclude_peer(&q.device_id()).unwrap();
    let qv = peer_view(&v, &q);
    assert_eq!(qv.status, OwnRotationPeerStatus::Excluded);
    assert_eq!(qv.name.as_deref(), Some(cleaned.as_str()));
    assert!(qv.still_trusts_old_key);
    assert_eq!(v.step, OwnRotationStep::Ready);
    let v = a.rotation_resume(&mut c).await.unwrap();
    assert!(v.reconnect && v.step == OwnRotationStep::Done, "{v:?}");
    assert_ne!(a.device_id(), old);
    // What the old ID had queued for q went, the rotation row with it, and
    // the task says why.
    assert!(a.store.outbox_pending().unwrap().is_empty());
    let t = a.store.task("l").unwrap().unwrap();
    assert_eq!(t.delivery, DeliveryState::Expired);
    assert_eq!(t.reason.as_deref(), Some(crate::model::reason::UNDELIVERED));
    assert_eq!(t.reason_params["cause"], "rotated");
    assert_eq!(
        crate::model::reason::explain_for(crate::model::reason::UNDELIVERED, &t.reason_params),
        Some(crate::model::reason::UNDELIVERED_ROTATED)
    );
    let st = a.own_rotation_state().unwrap().unwrap();
    assert!(st.rows.is_empty());
    let notices = old_key_notices(&a.store).unwrap();
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert_eq!(notices[0].device_id, q.device_id().as_str());
    assert_eq!(notices[0].why, old_key_why::EXCLUDED);
    assert!(notices[0].message().contains("Remove this computer"));
    assert_eq!(notices[0].name.as_deref(), Some(cleaned.as_str()));
    a.dismiss_old_key_notice(&q.device_id()).unwrap();
    assert!(old_key_notices(&a.store).unwrap().is_empty());
    // Dismissed, not deleted: the record is the only durable note that the
    // device may still trust the old key, and it is listed again on request.
    let all = old_key_notices_all(&a.store).unwrap();
    assert_eq!(all.len(), 1, "{all:?}");
    assert!(all[0].dismissed);
    assert_eq!(all[0].why, old_key_why::EXCLUDED);
    // Dismissing again changes nothing.
    a.dismiss_old_key_notice(&q.device_id()).unwrap();
    assert_eq!(old_key_notices_all(&a.store).unwrap(), all);
}

fn peer_view(v: &OwnRotationView, peer: &Peer) -> OwnRotationPeer {
    v.peers
        .iter()
        .find(|x| x.device_id == peer.device_id().as_str())
        .cloned()
        .unwrap()
}

/// The open tasks to a peer of the rotation end at promotion,
/// `peer_key_rotated` by this device: the peer ends them when it applies
/// the rotation, and their answers would go to the old ID.
#[tokio::test]
async fn open_tasks_to_the_peers_end_at_promotion() {
    let relay = Relay::start().await;
    let (_dir, mut a, p, _q) = world(&relay, [true, true]).await;
    let mut t = view();
    t.agent_key = format!("{}/research", p.device_id());
    t.task_id = Some("t1".into());
    t.state = Some(crate::model::TaskState::Working);
    t.touch();
    a.store.put_task(&t).unwrap();
    let c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    let _ = run_to_promotion(&mut a, &relay, c).await;
    let t = a.store.task("l").unwrap().unwrap();
    assert_eq!(t.state, Some(crate::model::TaskState::Canceled));
    assert_eq!(
        t.reason.as_deref(),
        Some(crate::model::reason::PEER_KEY_ROTATED)
    );
    assert_eq!(t.reason_params["by"], "self");
    assert!(!t.wants_attention(), "this device's own doing");
}

/// A peer whose pin can't be read holds the whole rotation: registered and
/// the others allowed, but nothing is queued for anyone, until the user
/// stops waiting for it.
#[tokio::test]
async fn a_held_peer_holds_the_whole_rotation() {
    let relay = Relay::start().await;
    let (dir, a, p, q) = world(&relay, [true, true]).await;
    drop(a);
    let path = dir
        .path()
        .join("peers")
        .join(format!("{}.json", q.device_id()));
    std::fs::write(&path, b"{ not json").unwrap();
    let mut a = open_a(dir.path());
    let old = a.device_id();
    let mut c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    let v = a.rotation_resume(&mut c).await.unwrap();
    assert_eq!(v.step, OwnRotationStep::Held, "{v:?}");
    let qv = peer_view(&v, &q);
    assert_eq!(qv.status, OwnRotationPeerStatus::Held);
    assert_eq!(qv.pin, Some(PinState::Unreadable));
    assert_eq!(qv.stop_waiting, Some(StopWaiting::CutsOff));
    assert!(
        a.store.outbox_pending().unwrap().is_empty(),
        "nothing queued"
    );
    assert!(p.rotations(&relay, &old).await.is_empty());
    // Held again on the next resume: never resolved by itself.
    assert_eq!(
        a.rotation_resume(&mut c).await.unwrap().step,
        OwnRotationStep::Held
    );
    a.rotation_exclude_peer(&q.device_id()).unwrap();
    let (v, _c) = run_to_promotion(&mut a, &relay, c).await;
    assert_eq!(v.step, OwnRotationStep::Done);
    assert_eq!(p.rotations(&relay, &old).await.len(), 1);
    // Excluding a device the rotation doesn't know is refused.
    let stranger = Peer::new();
    let relay2 = Relay::start().await;
    let (_d2, mut b, _p2, _q2) = world(&relay2, [true, true]).await;
    let c2 = connect_a(&mut b, &relay2).await;
    b.rotate_own_key(&c2, &relay2.url()).unwrap();
    assert!(b.rotation_exclude_peer(&stranger.device_id()).is_err());
}

/// The user unpairs a peer during the rotation, before it was sent: the
/// rotation no longer waits for it, and it is taken off the new ID's
/// allowlist. Unpaired after its rotation was accepted, it gets a notice:
/// it may take the rotation and drop the unpairing the old key sealed.
#[tokio::test]
async fn unpairing_a_peer_lets_the_rotation_go_on_without_it() {
    let relay = Relay::start().await;
    let (_dir, mut a, p, q) = world(&relay, [true, true]).await;
    let old = a.device_id();
    let mut c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    crash::at("marked");
    assert!(a.rotation_resume(&mut c).await.is_err());
    assert_eq!(
        a.unpair(&q.device_id()).unwrap(),
        crate::requester::UnpairOutcome::Unpaired
    );
    let st = a.own_rotation_state().unwrap().unwrap();
    assert!(st.rotation.unpaired().contains(&q.device_id()));
    assert!(st.unallow.contains(&q.device_id()));
    let (v, mut c) = run_to_promotion(&mut a, &relay, c).await;
    assert_eq!(v.step, OwnRotationStep::Done);
    let qv = peer_view(&v, &q);
    assert_eq!(qv.status, OwnRotationPeerStatus::Unpaired);
    assert!(!qv.still_trusts_old_key, "its unpairing went first");
    assert!(old_key_notices(&a.store).unwrap().is_empty());
    assert_eq!(p.rotations(&relay, &old).await.len(), 1);
    assert!(q.rotations(&relay, &old).await.is_empty());
    let allowed = c.peers_list().await.unwrap();
    assert!(
        allowed.contains(&p.device_id().as_str().to_owned()),
        "{allowed:?}"
    );
    assert!(
        !allowed.contains(&q.device_id().as_str().to_owned()),
        "{allowed:?}"
    );

    // Unpaired after its rotation was accepted.
    let relay = Relay::start().await;
    let (_dir, mut a, _p, q) = world(&relay, [true, true]).await;
    let mut c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    crash::at("drained");
    assert!(a.rotation_resume(&mut c).await.is_err());
    a.unpair(&q.device_id()).unwrap();
    let (_v, _c) = run_to_promotion(&mut a, &relay, c).await;
    let notices = old_key_notices(&a.store).unwrap();
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert_eq!(notices[0].why, old_key_why::UNPAIRED);
    assert_eq!(notices[0].name.as_deref(), Some("B"));
    assert!(notices[0].message().contains("remove this computer there"));
}

/// Excluding a peer that was allowed under the new ID but never sent the
/// rotation takes it off the new ID's allowlist.
#[tokio::test]
async fn an_excluded_peer_leaves_the_new_ids_allowlist() {
    let relay = Relay::start().await;
    let (_dir, mut a, p, q) = world(&relay, [true, true]).await;
    let old = a.device_id();
    let mut c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    crash::at("marked");
    assert!(a.rotation_resume(&mut c).await.is_err());
    a.rotation_exclude_peer(&q.device_id()).unwrap();
    let (_v, mut c) = run_to_promotion(&mut a, &relay, c).await;
    assert!(q.rotations(&relay, &old).await.is_empty());
    let allowed = c.peers_list().await.unwrap();
    assert!(allowed.contains(&p.device_id().as_str().to_owned()));
    assert!(!allowed.contains(&q.device_id().as_str().to_owned()));
}

/// A kill at any step: the next process goes on from what was stored, and
/// the end is the same: each peer gets the rotation once, the new identity
/// is the key store's, nothing the old ID sealed is left queued.
#[tokio::test]
async fn a_kill_at_any_step_resumes_to_the_same_end() {
    for point in [
        "started",
        "registered",
        "allowed",
        "marked",
        "queued",
        "pushed",
        "drained",
        "promoted",
        "dropped",
        "probe_queued",
    ] {
        let relay = Relay::start().await;
        let (dir, mut a, p, q) = world(&relay, [true, true]).await;
        let old = a.device_id();
        crash::at(point);
        let mut c = connect_a(&mut a, &relay).await;
        let mut crashed = a.rotate_own_key(&c, &relay.url()).is_err();
        for _ in 0..4 {
            if crashed {
                break;
            }
            match a.rotation_resume(&mut c).await {
                Err(_) => crashed = true,
                Ok(v) if v.reconnect => {
                    c.close().await;
                    c = connect_a(&mut a, &relay).await;
                }
                Ok(_) => {}
            }
        }
        assert!(crashed, "{point}: the crash point was reached");
        c.close().await;
        drop(a);
        let mut a = open_a(dir.path());
        let c = connect_a(&mut a, &relay).await;
        let (v, _c) = run_to_promotion(&mut a, &relay, c).await;
        assert_eq!(v.step, OwnRotationStep::Done, "{point}");
        let new = a.device_id();
        assert_ne!(new, old, "{point}");
        for peer in [&p, &q] {
            let got = peer.rotations(&relay, &old).await;
            assert_eq!(got.len(), 1, "{point}: {got:?}");
            assert_eq!(got[0].new, new, "{point}");
        }
        let ks = a.dir.key_store().unwrap();
        assert!(
            DeviceIdentity::pending_rotation(&ks).unwrap().is_none(),
            "{point}"
        );
        assert_eq!(
            DeviceIdentity::load_or_create(&ks, super::super::now())
                .unwrap()
                .0
                .device
                .device_id(),
            new,
            "{point}"
        );
        assert!(
            a.store
                .outbox_pending()
                .unwrap()
                .iter()
                .all(|e| sealed_by(&e.bytes) != Some(old.clone())),
            "{point}"
        );
        assert!(
            a.own_rotation_state()
                .unwrap()
                .unwrap()
                .promoted_ms
                .is_some()
        );
    }
}

/// A kill after the relay took a rotation push and before it was
/// recorded, and the peer then applied the rotation (the old ID is off its
/// allowlist): the same envelope pushed again is answered as a duplicate
/// (`ok`), so the acceptance is recorded after all and the rotation
/// finishes; the peer got it once.
#[tokio::test]
async fn an_unrecorded_acceptance_is_recorded_from_the_duplicate_answer() {
    let relay = Relay::start().await;
    let (dir, mut a, p, q) = world(&relay, [true, true]).await;
    let old = a.device_id();
    crash::at("pushed");
    let mut c = connect_a(&mut a, &relay).await;
    let v = a.rotate_own_key(&c, &relay.url()).unwrap();
    let new: DeviceId = v.new_device_id.parse().unwrap();
    assert!(a.rotation_resume(&mut c).await.is_err());
    let st = a.own_rotation_state().unwrap().unwrap();
    let mut pushed = None;
    for peer in [&p, &q] {
        if !peer.rotations(&relay, &old).await.is_empty()
            && !st.rotation.peers()[&peer.device_id()].accepted
        {
            pushed = Some(peer);
        }
    }
    let x = pushed.expect("one push reached the relay unrecorded");
    x.apply(&relay, &old, &new).await;
    c.close().await;
    drop(a);
    let mut a = open_a(dir.path());
    let c = connect_a(&mut a, &relay).await;
    let (v, _c) = run_to_promotion(&mut a, &relay, c).await;
    assert_eq!(v.step, OwnRotationStep::Done);
    assert_eq!(x.rotations(&relay, &old).await.len(), 1);
}

/// The rotation, end to end with its probes, changes no pin, own-device
/// mark, confirmation record, history, grant or card on this device.
#[tokio::test]
async fn the_rotation_leaves_marks_records_and_grants_alone() {
    let relay = Relay::start().await;
    let dir = tempfile::tempdir().unwrap();
    let p = Peer::new();
    p.pin(dir.path(), &relay, true);
    let mut a = open_a(dir.path());
    let mut c = p.connect(&relay).await;
    c.peers_allow(&a.device_id()).await.unwrap();
    put_records(&a, &p.device_id());
    // A's approval of the peer's Mode 3 sandbox (#763).
    let approval = format!(
        "{}{}/agent",
        crate::mode3::approval::APPROVAL,
        p.device_id()
    );
    a.store
        .set_meta(&approval, r#"{"approval":"kept"}"#)
        .unwrap();
    let standing = a.own_device_standing(&p.device_id());
    assert!(a.own_device_marked(&p.device_id()), "{standing:?}");
    let before = untouchable(&a, dir.path(), NOT_THE_ROTATIONS);
    let old = a.device_id();
    let c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    let (_v, mut c) = run_to_promotion(&mut a, &relay, c).await;
    let new = a.device_id();
    p.apply(&relay, &old, &new).await;
    a.own_rotation_mem.probed.clear();
    advance_clock(6 * 60_000);
    let v = a.rotation_resume(&mut c).await.unwrap();
    advance_clock(-6 * 60_000);
    assert!(
        v.peers[0].applied,
        "the probe showed it took the key: {v:?}"
    );
    // The approval is for the peer's device, not for this device's key:
    // the pass that clears approvals of unpaired devices leaves it.
    assert_eq!(a.prune_mode3_approvals().unwrap(), 0);
    assert_eq!(untouchable(&a, dir.path(), NOT_THE_ROTATIONS), before);
    assert_eq!(a.own_device_standing(&p.device_id()), standing);
}

/// The probe after promotion: never changes a pin, mark or grant; a
/// refusal is unknown and leaves the peer waiting; it is tried again once
/// at each start (not within 5 minutes of the last) and otherwise at most
/// hourly; once a peer took the key, no more probes, and the state stays
/// until the peer speaks to the new key.
#[tokio::test]
async fn probes_are_harmless_and_come_at_most_hourly_and_at_each_start() {
    let relay = Relay::start().await;
    let (dir, mut a, p, q) = world(&relay, [true, true]).await;
    let old = a.device_id();
    let c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    let (_v, mut c) = run_to_promotion(&mut a, &relay, c).await;
    let new = a.device_id();
    put_records(&a, &p.device_id());
    put_records(&a, &q.device_id());
    let before = untouchable(&a, dir.path(), NOT_THE_ROTATIONS);
    let count =
        |got: Vec<(String, Value)>| got.iter().filter(|(k, _)| k == "identity.update").count();

    // Probed once (refused: neither applied yet). Not again within the
    // hour in this process.
    assert_eq!(count(p.received_from(&relay, &new).await), 0);
    a.rotation_tick();
    a.flush(&mut c).await.unwrap();
    assert!(a.store.outbox_pending().unwrap().is_empty());
    let st = a.own_rotation_state().unwrap().unwrap();
    assert!(st.probes.values().all(|x| x.row.is_none()));
    assert!(!st.rotation.applied(&p.device_id()));

    // A new start within 5 minutes of the last probe: none.
    c.close().await;
    drop(a);
    let mut a = open_a(dir.path());
    a.rotation_tick();
    assert!(a.store.outbox_pending().unwrap().is_empty(), "the floor");
    drop(a);

    // q applies; p not. A new start more than 5 minutes later probes
    // again at once: q shows it took the key.
    q.apply(&relay, &old, &new).await;
    advance_clock(6 * 60_000);
    relay.clock.advance_ms(6 * 60_000);
    let mut a = open_a(dir.path());
    let mut c = connect_a(&mut a, &relay).await;
    a.rotation_tick();
    a.flush(&mut c).await.unwrap();
    let st = a.own_rotation_state().unwrap().unwrap();
    assert!(st.rotation.applied(&q.device_id()));
    assert!(!st.rotation.applied(&p.device_id()));
    assert_eq!(count(q.received_from(&relay, &new).await), 1);
    // p applies, but within the hour, in this process, no probe goes.
    p.apply(&relay, &old, &new).await;
    a.rotation_tick();
    assert!(a.store.outbox_pending().unwrap().is_empty());
    // An hour later it does.
    let hour = i64::try_from(PROBE_EVERY_MS).unwrap();
    advance_clock(hour);
    relay.clock.advance_ms(hour);
    c.close().await;
    let mut c = connect_a(&mut a, &relay).await;
    a.rotation_tick();
    a.flush(&mut c).await.unwrap();
    let st = a.own_rotation_state().unwrap().unwrap();
    assert!(st.rotation.applied(&p.device_id()) && st.rotation.applied(&q.device_id()));
    // Taken, not re-checked: no more probes, and the state stays.
    a.own_rotation_mem.probed.clear();
    advance_clock(hour);
    a.rotation_tick();
    assert!(a.store.outbox_pending().unwrap().is_empty());
    let v = a.rotation_status().unwrap().unwrap();
    assert!(v.peers.iter().all(|x| x.applied && !x.rechecked));
    assert_eq!(untouchable(&a, dir.path(), NOT_THE_ROTATIONS), before);
    advance_clock(-2 * hour - 6 * 60_000);
}

/// No probe after 14 days, and the state goes then.
#[tokio::test]
async fn probes_stop_after_fourteen_days() {
    let relay = Relay::start().await;
    let (_dir, mut a, _p, _q) = world(&relay, [true, true]).await;
    let c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    let (_v, _c) = run_to_promotion(&mut a, &relay, c).await;
    let mut st = a.own_rotation_state().unwrap().unwrap();
    st.promoted_ms = Some(now_ms() - PROBE_FOR_MS - 1);
    for p in st.probes.values_mut() {
        p.last_ms = 0;
    }
    a.save_rotation(&st).unwrap();
    a.own_rotation_mem.probed.clear();
    a.rotation_tick();
    assert!(a.store.outbox_pending().unwrap().is_empty());
    assert!(a.rotation_status().unwrap().is_none(), "the window is over");
}

/// The first valid envelope from a peer to the new key shows that its
/// user re-checked it.
#[tokio::test]
async fn a_peer_speaking_to_the_new_key_has_rechecked_it() {
    let relay = Relay::start().await;
    let (_dir, mut a, p, q) = world(&relay, [true, true]).await;
    let c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    let (_v, _c) = run_to_promotion(&mut a, &relay, c).await;
    let env = p.seal_to(&a, "card.update", json!({"cards": []}));
    assert!(matches!(
        a.receive(&env).unwrap(),
        crate::requester::Received::Accepted { .. }
    ));
    let v = a.rotation_status().unwrap().unwrap();
    let pv = peer_view(&v, &p);
    assert!(pv.applied && pv.rechecked);
    let qv = peer_view(&v, &q);
    assert!(!qv.applied && !qv.rechecked);
}

/// The rotation's `at` must be strictly after the newest time in the key
/// ring: with a clock behind it, nothing starts, and the error says until
/// when. A clock more than 5 minutes ahead of the relay's starts nothing
/// either.
#[tokio::test]
async fn a_clock_behind_the_key_ring_or_ahead_of_the_relay_starts_nothing() {
    let relay = Relay::start().await;
    let dir = tempfile::tempdir().unwrap();
    let _ = DataDir::new(dir.path())
        .identity(super::super::now().plus_seconds(3600))
        .unwrap();
    let p = Peer::new();
    p.pin(dir.path(), &relay, false);
    let mut a = open_a(dir.path());
    let c = connect_a(&mut a, &relay).await;
    match a.rotate_own_key(&c, &relay.url()) {
        Err(RequesterError::Coded { code, params, .. }) => {
            assert_eq!(code, "rotation_clock_behind");
            assert!(params.contains_key("until"), "{params:?}");
        }
        other => panic!("{other:?}"),
    }
    assert!(a.rotation_status().unwrap().is_none());
    let ks = a.dir.key_store().unwrap();
    assert!(DeviceIdentity::pending_rotation(&ks).unwrap().is_none());

    let (_dir, mut a, _p, _q) = world(&relay, [true, true]).await;
    let c = connect_a(&mut a, &relay).await;
    advance_clock(6 * 60_000);
    let r = a.rotate_own_key(&c, &relay.url());
    advance_clock(-6 * 60_000);
    match r {
        Err(RequesterError::Coded { code, .. }) => assert_eq!(code, "rotation_clock_ahead"),
        other => panic!("{other:?}"),
    }
    assert!(a.rotation_status().unwrap().is_none());
}

/// A relay that refuses the new device (its limit on new devices) stops
/// the rotation before anything is sent: it can still be discarded.
#[tokio::test]
async fn a_relay_refusing_the_new_device_sends_nothing() {
    let relay = Relay::start_with(batonly_relay::config::Limits {
        new_devices_per_ip_per_hour: 3,
        ..batonly_relay::config::Limits::default()
    })
    .await;
    let (_dir, mut a, p, _q) = world(&relay, [true, true]).await;
    let old = a.device_id();
    let mut c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    assert!(a.rotation_resume(&mut c).await.is_err());
    let v = a.rotation_status().unwrap().unwrap();
    assert_eq!(v.step, OwnRotationStep::Register);
    assert!(v.discardable);
    assert!(a.store.outbox_pending().unwrap().is_empty());
    assert!(p.rotations(&relay, &old).await.is_empty());
    a.rotation_discard().unwrap();
    assert!(a.rotation_status().unwrap().is_none());
}

/// A rotation row whose lifetime ends before the relay took it is kept and
/// shown as expired; only the user's choice ends the wait.
#[tokio::test]
async fn a_rotation_row_past_its_lifetime_waits_for_the_user() {
    let relay = Relay::start().await;
    let (_dir, mut a, _p, q) = world(&relay, [true, false]).await;
    let mut c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    assert_eq!(
        a.rotation_resume(&mut c).await.unwrap().step,
        OwnRotationStep::Waiting
    );
    let eight_days = 8 * 24 * 3_600_000;
    advance_clock(eight_days);
    relay.clock.advance_ms(eight_days);
    c.close().await;
    let mut c = connect_a(&mut a, &relay).await;
    let v = a.rotation_resume(&mut c).await.unwrap();
    assert_eq!(v.step, OwnRotationStep::Waiting);
    let qv = peer_view(&v, &q);
    assert!(qv.expired, "{qv:?}");
    assert_eq!(a.store.outbox_pending().unwrap().len(), 1, "kept");
    a.rotation_exclude_peer(&q.device_id()).unwrap();
    let (v, _c) = run_to_promotion(&mut a, &relay, c).await;
    assert_eq!(v.step, OwnRotationStep::Done);
    advance_clock(-eight_days);
}

/// A pairing session holds the data directory's pairing lock: the rotation
/// neither starts nor promotes meanwhile. Once the rotation was sent,
/// pairing refuses to start.
#[tokio::test]
async fn the_pairing_lock_keeps_pairing_and_promotion_apart() {
    let relay = Relay::start().await;
    let (dir, mut a, _p, _q) = world(&relay, [true, true]).await;
    let dd = DataDir::new(dir.path());
    let mut c = connect_a(&mut a, &relay).await;
    let guard = dd.pairing_guard().unwrap();
    match a.rotate_own_key(&c, &relay.url()) {
        Err(RequesterError::Coded { code, .. }) => assert_eq!(code, "rotation_pairing_running"),
        other => panic!("{other:?}"),
    }
    drop(guard);
    assert!(crate::pairing::rotation_blocks_pairing(&dd).is_none());
    a.rotate_own_key(&c, &relay.url()).unwrap();
    assert!(
        crate::pairing::rotation_blocks_pairing(&dd).is_none(),
        "not sent yet: a device paired now is sent the rotation"
    );
    let guard = dd.pairing_guard().unwrap();
    assert!(a.rotation_resume(&mut c).await.is_err());
    assert_eq!(
        a.rotation_status().unwrap().unwrap().step,
        OwnRotationStep::Ready
    );
    assert!(
        crate::pairing::rotation_blocks_pairing(&dd).map(|(code, _)| code)
            == Some(crate::pairing::fail_code::KEY_ROTATION_RUNNING),
        "sent: pairing waits"
    );
    drop(guard);
    let (v, _c) = run_to_promotion(&mut a, &relay, c).await;
    assert_eq!(v.step, OwnRotationStep::Done);
    assert!(crate::pairing::rotation_blocks_pairing(&dd).is_none());
}

/// Nothing sent: the rotation can be thrown away, and its key goes. A kill
/// between the key store's discard and the state's removal leaves a state
/// with no key: it is removed, and a new rotation can start.
#[tokio::test]
async fn a_rotation_never_sent_can_be_discarded() {
    let relay = Relay::start().await;
    let (_dir, mut a, _p, _q) = world(&relay, [true, true]).await;
    let mut c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    crash::at("marked");
    assert!(a.rotation_resume(&mut c).await.is_err());
    assert!(a.rotation_discard().is_err(), "marked sent: only forward");

    let relay2 = Relay::start().await;
    let (dir2, mut b, _p2, _q2) = world(&relay2, [true, true]).await;
    let c2 = connect_a(&mut b, &relay2).await;
    let first = b.rotate_own_key(&c2, &relay2.url()).unwrap();
    assert!(first.discardable);
    crash::at("discarded");
    assert!(b.rotation_discard().is_err());
    drop(b);
    let mut b = open_a(dir2.path());
    assert!(
        b.rotation_status().unwrap().is_none(),
        "the stale state went"
    );
    let c2 = connect_a(&mut b, &relay2).await;
    let second = b.rotate_own_key(&c2, &relay2.url()).unwrap();
    assert_ne!(second.new_device_id, first.new_device_id);
    b.rotation_discard().unwrap();
    assert!(b.rotation_status().unwrap().is_none());
}

/// The user's `Unpaired` is made in one place, and that is reached only
/// from the user's unpairing (`Requester::unpair`): never from a pin that
/// is missing or can't be read. (A check of the source: it fails when a
/// new call site appears, so that it is looked at.)
#[test]
fn only_the_users_unpairing_makes_an_unpaired_witness() {
    fn sources(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().and_then(|x| x.to_str()) == Some("rs") {
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                out.push((name, std::fs::read_to_string(&path).unwrap()));
            }
        }
    }
    let mut files = Vec::new();
    sources(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    let witness = ["Unpaired", "::by_user("].concat();
    let call_site = ["self.rotation", "_unpaired("].concat();
    let made: Vec<&str> = files
        .iter()
        .filter(|(n, t)| t.contains(&witness) && !n.ends_with("_tests.rs"))
        .map(|(n, _)| n.as_str())
        .collect();
    assert_eq!(made, ["own_rotation.rs"]);
    let called: Vec<&str> = files
        .iter()
        .filter(|(_, t)| t.contains(&call_site))
        .map(|(n, _)| n.as_str())
        .collect();
    assert_eq!(called, ["peers.rs"]);
    let peers = &files.iter().find(|(n, _)| n == "peers.rs").unwrap().1;
    let unpair = &peers[peers.find("fn unpair_with(").unwrap()..];
    let unpair = &unpair[..unpair.find("\n    }\n").unwrap()];
    assert_eq!(
        unpair.matches(&call_site).count(),
        peers.matches(&call_site).count()
    );
}

/// A never-sent state whose key store holds another rotation's pending key
/// instead, marked sent (a store restored under the key store): the state
/// gives way to one for that key, which is carried to the end.
#[tokio::test]
async fn a_state_for_another_pending_key_gives_way_to_it() {
    let relay = Relay::start().await;
    let (_dir, mut a, p, _q) = world(&relay, [true, true]).await;
    let c = connect_a(&mut a, &relay).await;
    let first = a.rotate_own_key(&c, &relay.url()).unwrap();
    crash::at("discarded");
    assert!(a.rotation_discard().is_err());
    let ks = a.dir.key_store().unwrap();
    let at = super::super::now().plus_seconds(1);
    let other = DeviceIdentity::begin_rotation(&ks, at, at)
        .unwrap()
        .new_id();
    DeviceIdentity::mark_rotation_sent(&ks, &other).unwrap();
    let v = a.rotation_status().unwrap().unwrap();
    assert_eq!(v.new_device_id, other.as_str());
    assert_ne!(v.new_device_id, first.new_device_id);
    assert!(!v.discardable, "sent: only forward");
    let (v, _c) = run_to_promotion(&mut a, &relay, c).await;
    assert_eq!(v.step, OwnRotationStep::Done);
    assert_eq!(a.device_id(), other);
    assert_eq!(
        p.rotations(&relay, &first.old_device_id.parse().unwrap())
            .await
            .len(),
        1
    );
}

/// While a promotion is not recorded (a kill after the key store switched,
/// before the old ID's rows were dropped), the state is kept even when no
/// peer is waited for; once recorded it settles.
#[tokio::test]
async fn an_unrecorded_promotion_keeps_its_state() {
    let relay = Relay::start().await;
    let (_dir, mut a, p, q) = world(&relay, [false, false]).await;
    let mut c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    assert_eq!(
        a.rotation_resume(&mut c).await.unwrap().step,
        OwnRotationStep::Waiting
    );
    a.rotation_exclude_peer(&p.device_id()).unwrap();
    a.rotation_exclude_peer(&q.device_id()).unwrap();
    crash::at("dropped");
    assert!(a.rotation_resume(&mut c).await.is_err());
    let st = a.own_rotation_state().unwrap().unwrap();
    assert!(a.rotation_promoted(&st) && st.promoted_ms.is_none());
    a.rotation_tick();
    let st = a.own_rotation_state().unwrap().expect("kept");
    assert!(st.promoted_ms.is_none());
    a.rotation_on_open();
    a.rotation_tick();
    assert!(
        a.rotation_status().unwrap().is_none(),
        "recorded, then settled"
    );
}

/// A stored statement that no longer verifies does not keep the state past
/// its 14 days.
#[tokio::test]
async fn a_bad_statement_still_lets_the_state_settle() {
    let relay = Relay::start().await;
    let (_dir, mut a, _p, _q) = world(&relay, [true, true]).await;
    let c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    let (_v, _c) = run_to_promotion(&mut a, &relay, c).await;
    let mut st = a.own_rotation_state().unwrap().unwrap();
    st.statement = json!({"not": "a statement"});
    st.promoted_ms = Some(now_ms() - PROBE_FOR_MS - 1);
    a.save_rotation(&st).unwrap();
    a.own_rotation_mem.probed.clear();
    a.rotation_tick();
    assert!(a.rotation_status().unwrap().is_none());
}

/// When the core refuses to mark a promotion the key store made (a store
/// older than the key store), each peer not accepted in that state gets a
/// `not_accepted` notice, and an excluded one its `excluded` notice.
#[tokio::test]
async fn a_refused_core_promotion_leaves_notices_for_peers_not_accepted() {
    let relay = Relay::start().await;
    let (dir, mut a, p, q) = world(&relay, [true, false]).await;
    let r = Peer::new();
    r.pin(dir.path(), &relay, false);
    a.reload_peers().unwrap();
    let mut c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    assert_eq!(
        a.rotation_resume(&mut c).await.unwrap().step,
        OwnRotationStep::Waiting
    );
    a.rotation_exclude_peer(&r.device_id()).unwrap();
    // The state as a restored store would hold it: q not accepted.
    let older = a.own_rotation_state().unwrap().unwrap();
    a.rotation_exclude_peer(&q.device_id()).unwrap();
    crash::at("promoted");
    assert!(a.rotation_resume(&mut c).await.is_err());
    a.save_rotation(&older).unwrap();
    c.close().await;
    drop(a);
    let a = open_a(dir.path());
    let st = a.own_rotation_state().unwrap().unwrap();
    assert!(st.promoted_ms.is_some());
    let notices: BTreeMap<String, String> = old_key_notices(&a.store)
        .unwrap()
        .into_iter()
        .map(|n| (n.device_id, n.why))
        .collect();
    assert_eq!(
        notices.get(q.device_id().as_str()).map(String::as_str),
        Some(old_key_why::NOT_ACCEPTED)
    );
    assert_eq!(
        notices.get(r.device_id().as_str()).map(String::as_str),
        Some(old_key_why::EXCLUDED)
    );
    assert!(!notices.contains_key(p.device_id().as_str()));
}

/// A connection to another relay than the rotation's is refused
/// (`rotation_other_relay`) before anything is sent over it, at the start
/// and on every resume, before and after the switch: nothing is pushed,
/// registered or promoted through it.
#[tokio::test]
async fn a_connection_to_another_relay_is_refused() {
    let relay = Relay::start().await;
    let other = Relay::start().await;
    let (_dir, mut a, p, q) = world(&relay, [true, true]).await;
    let old = a.device_id();
    let code_of = |r: Result<OwnRotationView>| match r {
        Err(RequesterError::Coded { code, params, .. }) => (code, params),
        r => panic!("not refused: {r:?}"),
    };

    // Start: the connection must be to the relay named.
    a.client_opts.ts = Some(i64::try_from(now_ms()).unwrap());
    let elsewhere = a.connect(&other.url()).await.unwrap();
    let (code, params) = code_of(a.rotate_own_key(&elsewhere, &relay.url()));
    assert_eq!(code, "rotation_other_relay");
    assert_eq!(params["relay"], relay.url().as_str());
    assert!(a.rotation_status().unwrap().is_none(), "nothing started");

    // Under way: a resume over the other relay does nothing.
    let c = connect_a(&mut a, &relay).await;
    let v = a.rotate_own_key(&c, &relay.url()).unwrap();
    assert_eq!(v.relay, relay.url());
    let mut elsewhere = a.connect(&other.url()).await.unwrap();
    let (code, _) = code_of(a.rotation_resume(&mut elsewhere).await);
    assert_eq!(code, "rotation_other_relay");
    let v = a.rotation_status().unwrap().unwrap();
    assert_eq!(v.step, OwnRotationStep::Register, "{v:?}");
    assert!(a.store.outbox_pending().unwrap().is_empty());
    assert_eq!(a.device_id(), old, "not promoted");
    elsewhere.close().await;

    // To the switch over the rotation's relay; then the probes refuse the
    // other relay too.
    let (v, c) = run_to_promotion(&mut a, &relay, c).await;
    assert_eq!(v.step, OwnRotationStep::Done);
    c.close().await;
    a.client_opts.ts = Some(i64::try_from(now_ms()).unwrap());
    let mut elsewhere = a.connect(&other.url()).await.unwrap();
    let (code, _) = code_of(a.rotation_resume(&mut elsewhere).await);
    assert_eq!(code, "rotation_other_relay");
    elsewhere.close().await;
    // The other relay never saw a rotation for the peers.
    for peer in [&p, &q] {
        assert!(peer.rotations(&other, &old).await.is_empty());
        assert_eq!(peer.rotations(&relay, &old).await.len(), 1);
    }
}

/// A pending key whose state was never stored (a run stopped right after
/// making it) is carried on only over its relay too: the state rebuilt for
/// it names the paired devices' relay, and a connection to another is
/// refused before anything is sent.
#[tokio::test]
async fn a_rebuilt_rotation_refuses_another_relay_too() {
    let relay = Relay::start().await;
    let other = Relay::start().await;
    let (_dir, mut a, p, _q) = world(&relay, [true, true]).await;
    let old = a.device_id();
    let ks = a.dir.key_store().unwrap();
    let at = super::super::now().plus_seconds(1);
    DeviceIdentity::begin_rotation(&ks, at, at).unwrap();
    assert!(a.own_rotation_state().unwrap().is_none(), "not stored");
    a.client_opts.ts = Some(i64::try_from(now_ms()).unwrap());
    let mut elsewhere = a.connect(&other.url()).await.unwrap();
    match a.rotation_resume(&mut elsewhere).await {
        Err(RequesterError::Coded { code, params, .. }) => {
            assert_eq!(code, "rotation_other_relay");
            assert_eq!(params["relay"], relay.url().as_str());
        }
        r => panic!("not refused: {r:?}"),
    }
    elsewhere.close().await;
    let v = a.rotation_status().unwrap().unwrap();
    assert_eq!(v.step, OwnRotationStep::Register, "{v:?}");
    assert_eq!(v.relay, relay.url());
    assert!(a.store.outbox_pending().unwrap().is_empty());
    assert_eq!(a.device_id(), old);
    assert!(p.rotations(&other, &old).await.is_empty());
}

/// #958 item 1: a device whose own key change A has not re-checked (its
/// new key pinned unverified) is not allowed under A's new ID when A
/// changes its own key; a verified peer is, as before. Once A's user
/// starts the re-check, the key is allowed under the new ID (so the
/// re-check's answers can reach it), and only then.
#[tokio::test]
async fn a_key_not_rechecked_is_allowed_under_the_new_id_only_for_its_recheck() {
    let relay = Relay::start().await;
    let (_dir, mut a, p, q) = world(&relay, [true, true]).await;
    // q moves to q2 before A's own key change: A pins q2 unverified.
    let q2 = Peer::new();
    let r = Rotation::sign(
        &q.id.device,
        &q2.id.device,
        q2.id.enc_keys.current_statement(),
        super::super::now(),
    )
    .unwrap();
    let env = q.seal_to(&a, "identity.update", json!({ "rotate": r }));
    a.receive(&env).unwrap();
    let pending = super::super::peers::pending_rotations(&a.store).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].new, q2.device_id());
    // q2 allows A, as a device that changed its key does.
    q2.connect(&relay)
        .await
        .peers_allow(&a.device_id())
        .await
        .unwrap();

    let c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    let (_v, mut c) = run_to_promotion(&mut a, &relay, c).await;
    let new = a.device_id();
    // The verified peer is on the new ID's allowlist; q2 is not, and is
    // held for the new ID.
    a.apply_allowlist(&mut c).await.unwrap();
    let allowed = c.peers_list().await.unwrap();
    assert!(
        allowed.contains(&p.device_id().as_str().to_owned()),
        "{allowed:?}"
    );
    assert!(
        !allowed.contains(&q2.device_id().as_str().to_owned()),
        "{allowed:?}"
    );
    assert!(a.allow_held(&q2.device_id()));
    assert_eq!(
        a.store
            .meta(&format!(
                "requester/own_rotation_allow_held/{}/{new}",
                q2.device_id()
            ))
            .unwrap()
            .as_deref(),
        Some("held")
    );

    // A's user starts the re-check: q2 goes on the new ID's allowlist.
    a.confirm_peer(&q2.device_id()).unwrap();
    a.apply_allowlist(&mut c).await.unwrap();
    let allowed = c.peers_list().await.unwrap();
    assert!(
        allowed.contains(&q2.device_id().as_str().to_owned()),
        "{allowed:?}"
    );
    assert!(a.allow_held(&q2.device_id()), "held until it matches");
}

/// #958 review (1): A changes its key twice while B's new key waits for
/// its re-check. The second change's hold does not overwrite the first's:
/// a re-check started between the second change's Allow step and its
/// switch still puts the key on the ID in use, and once the second switch
/// is done the running re-check has it on the newest ID too.
#[tokio::test]
async fn a_second_own_key_change_keeps_a_recheck_reachable() {
    let relay = Relay::start().await;
    let (_dir, mut a, p, q) = world(&relay, [true, true]).await;
    let q2 = Peer::new();
    let r = Rotation::sign(
        &q.id.device,
        &q2.id.device,
        q2.id.enc_keys.current_statement(),
        super::super::now(),
    )
    .unwrap();
    let env = q.seal_to(&a, "identity.update", json!({ "rotate": r }));
    a.receive(&env).unwrap();
    q2.connect(&relay)
        .await
        .peers_allow(&a.device_id())
        .await
        .unwrap();
    // The first key change, to the end.
    let c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    let zero = a.device_id();
    let (_v, c) = run_to_promotion(&mut a, &relay, c).await;
    let first = a.device_id();
    // The peers take it, so the second change's pushes from it are taken.
    p.apply(&relay, &zero, &first).await;
    q2.apply(&relay, &zero, &first).await;
    // The second, stopped after its Allow step.
    c.close().await;
    let mut c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    crash::at("marked");
    assert!(a.rotation_resume(&mut c).await.is_err());
    // A's user starts the re-check: q2 goes on the ID in use.
    a.confirm_peer(&q2.device_id()).unwrap();
    a.apply_allowlist(&mut c).await.unwrap();
    let allowed = c.peers_list().await.unwrap();
    assert!(
        allowed.contains(&q2.device_id().as_str().to_owned()),
        "{allowed:?}"
    );
    // The second switch: the running re-check has it on the newest ID.
    let (_v, mut c) = run_to_promotion(&mut a, &relay, c).await;
    assert_ne!(a.device_id(), first);
    a.apply_allowlist(&mut c).await.unwrap();
    let allowed = c.peers_list().await.unwrap();
    assert!(
        allowed.contains(&q2.device_id().as_str().to_owned()),
        "{allowed:?}"
    );
}

/// #964 item 6: a peer allowed under A's new ID at the Allow step (and
/// its push accepted, so it holds nothing up) whose own key change
/// arrives before A's promotion (A forgets its old ID and
/// takes it off the old ID's allowlist) is taken off the new ID's
/// allowlist too once A switches to it.
#[tokio::test]
async fn a_peer_forgotten_before_promotion_leaves_the_new_ids_allowlist() {
    let relay = Relay::start().await;
    let (_dir, mut a, p, q) = world(&relay, [true, true]).await;
    let mut c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    crash::at("drained");
    assert!(a.rotation_resume(&mut c).await.is_err());
    let st = a.own_rotation_state().unwrap().unwrap();
    assert!(st.rotation.peers()[&q.device_id()].allowed);
    // q moves to q2: A forgets q, and its removal is made under the old ID.
    let q2 = Peer::new();
    let r = Rotation::sign(
        &q.id.device,
        &q2.id.device,
        q2.id.enc_keys.current_statement(),
        super::super::now(),
    )
    .unwrap();
    let env = q.seal_to(&a, "identity.update", json!({ "rotate": r }));
    a.receive(&env).unwrap();
    q2.connect(&relay)
        .await
        .peers_allow(&a.device_id())
        .await
        .unwrap();
    a.finish_retirements().unwrap();
    assert!(a.peer_forgotten(&q.device_id()));
    a.apply_allowlist(&mut c).await.unwrap();
    assert!(
        !c.peers_list()
            .await
            .unwrap()
            .contains(&q.device_id().as_str().to_owned())
    );
    let (_v, mut c) = run_to_promotion(&mut a, &relay, c).await;
    a.apply_allowlist(&mut c).await.unwrap();
    let allowed = c.peers_list().await.unwrap();
    assert!(
        allowed.contains(&p.device_id().as_str().to_owned()),
        "{allowed:?}"
    );
    assert!(
        !allowed.contains(&q.device_id().as_str().to_owned()),
        "{allowed:?}"
    );
}

/// A stand-in connection to `url` that takes every push and records it.
struct Taking {
    url: String,
    pushed: usize,
}

impl Taking {
    fn to(url: &str) -> Self {
        Self {
            url: url.to_owned(),
            pushed: 0,
        }
    }
}

impl super::super::Pusher for Taking {
    fn push_env(
        &mut self,
        _env: &Value,
    ) -> impl std::future::Future<Output = std::result::Result<(), ClientError>> {
        self.pushed += 1;
        std::future::ready(Ok(()))
    }

    fn url(&self) -> &str {
        &self.url
    }
}

/// A connection to another relay than the rotation's pushes no rotation
/// row and no probe (the rows stay queued); a connection to the
/// rotation's own relay still does (#655).
#[tokio::test]
async fn a_foreign_relay_connection_pushes_no_rotation_row_or_probe() {
    let relay = Relay::start().await;
    let foreign = "ws://127.0.0.1:9/other";
    // Rotation rows: queued, the peers not allowing the old ID yet.
    let (dir, mut a, _p, _q) = world(&relay, [false, false]).await;
    let mut c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    let _ = a.rotation_resume(&mut c).await.unwrap();
    let queued = a.store.outbox_pending().unwrap().len();
    assert!(queued >= 1, "rotation rows are queued");
    let mut other = Taking::to(foreign);
    assert_eq!(a.push_queued(&mut other).await.unwrap(), 0);
    assert_eq!(other.pushed, 0, "no rotation row to a foreign relay");
    assert_eq!(a.store.outbox_pending().unwrap().len(), queued);
    let mut own = Taking::to(&relay.url());
    a.outbox.begin_pass("again");
    assert_eq!(a.push_queued(&mut own).await.unwrap(), queued);
    assert_eq!(
        own.pushed, queued,
        "the rotation's own relay still gets them"
    );
    drop((a, dir));

    // Probes: after promotion, a new start more than 5 minutes later.
    let (dir, mut a, p, q) = world(&relay, [true, true]).await;
    let c = connect_a(&mut a, &relay).await;
    a.rotate_own_key(&c, &relay.url()).unwrap();
    let (_v, c) = run_to_promotion(&mut a, &relay, c).await;
    c.close().await;
    drop(a);
    let hour = i64::try_from(PROBE_EVERY_MS).unwrap();
    advance_clock(hour);
    relay.clock.advance_ms(hour);
    let mut a = open_a(dir.path());
    a.rotation_tick();
    let queued = a.store.outbox_pending().unwrap().len();
    assert!(
        queued >= 1,
        "probes are queued ({}, {})",
        p.device_id(),
        q.device_id()
    );
    let mut other = Taking::to(foreign);
    a.outbox.begin_pass("foreign");
    assert_eq!(a.push_queued(&mut other).await.unwrap(), 0);
    assert_eq!(other.pushed, 0, "no probe to a foreign relay");
    assert_eq!(a.store.outbox_pending().unwrap().len(), queued);
    let mut own = Taking::to(&relay.url());
    a.outbox.begin_pass("own");
    assert_eq!(a.push_queued(&mut own).await.unwrap(), queued);
    advance_clock(-hour);
}

/// #489: after the relay lost its database, a paired device missing from
/// `peers.list` is allowed again; one the list has is left alone (the
/// request is not made); one with a removal queued is skipped.
#[tokio::test]
async fn paired_devices_the_relay_lost_are_allowed_again() {
    let relay = Relay::start().await;
    let (_dir, mut a, p, q) = world(&relay, [false, false]).await;
    let mut c = connect_a(&mut a, &relay).await;
    let (pid, qid) = (
        p.device_id().as_str().to_owned(),
        q.device_id().as_str().to_owned(),
    );
    assert!(c.peers_list().await.unwrap().is_empty());

    // Missing: both are sent.
    a.resend_missing_allows(&mut c, &[]).await.unwrap();
    let mut got = c.peers_list().await.unwrap();
    got.sort();
    assert_eq!(got, vec![pid.clone(), qid.clone()]);

    // Present: a list that has both makes no request, so a device the
    // relay really lacks stays out.
    let relay2 = Relay::start().await;
    let mut c2 = connect_a(&mut a, &relay2).await;
    a.resend_missing_allows(&mut c2, &[pid.clone(), qid.clone()])
        .await
        .unwrap();
    assert!(c2.peers_list().await.unwrap().is_empty());
    // One listed, one not: only the missing one is sent.
    a.resend_missing_allows(&mut c2, std::slice::from_ref(&pid))
        .await
        .unwrap();
    assert_eq!(c2.peers_list().await.unwrap(), vec![qid.clone()]);

    // A removal queued: skipped. Never a device that is not paired.
    let relay3 = Relay::start().await;
    let mut c3 = connect_a(&mut a, &relay3).await;
    let (k, v) = super::super::peers::allowlist_removal(&p.device_id(), &relay3.url());
    a.store.set_meta(&k, &v).unwrap();
    a.resend_missing_allows(&mut c3, &[]).await.unwrap();
    assert_eq!(c3.peers_list().await.unwrap(), vec![qid.clone()]);
    let stranger = Peer::new().device_id().as_str().to_owned();
    assert!(!c3.peers_list().await.unwrap().contains(&stranger));
}

/// #489: a relay that refuses the request ends the pass quietly, with no
/// retry loop: the next connection tries again.
#[tokio::test]
async fn a_relay_refusing_the_resend_is_not_retried_in_a_loop() {
    let relay = Relay::start_with(batonly_relay::config::Limits {
        control_ops_per_min: 1,
        ..batonly_relay::config::Limits::default()
    })
    .await;
    let (_dir, mut a, _p, _q) = world(&relay, [false, false]).await;
    let mut c = connect_a(&mut a, &relay).await;
    // Use up the bucket (burst: twice the rate).
    let _ = c.peers_list().await;
    let _ = c.peers_list().await;
    let started = std::time::Instant::now();
    a.resend_missing_allows(&mut c, &[]).await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// #489 with #958: a peer's new key not re-checked, whose allow this
/// device's own key change holds back, is not allowed again by the resend
/// (the relay lacks it); once the re-check starts it is.
#[tokio::test]
async fn the_resend_leaves_a_held_or_unchecked_key_off_the_allowlist() {
    let relay = Relay::start().await;
    let (_dir, mut a, p, q) = world(&relay, [true, true]).await;
    let q2 = Peer::new();
    let r = Rotation::sign(
        &q.id.device,
        &q2.id.device,
        q2.id.enc_keys.current_statement(),
        super::super::now(),
    )
    .unwrap();
    let env = q.seal_to(&a, "identity.update", json!({ "rotate": r }));
    a.receive(&env).unwrap();
    q2.connect(&relay)
        .await
        .peers_allow(&a.device_id())
        .await
        .unwrap();
    let (pid, q2id) = (
        p.device_id().as_str().to_owned(),
        q2.device_id().as_str().to_owned(),
    );

    // Pending re-check: left out; the verified peer is sent.
    let mut c = connect_a(&mut a, &relay).await;
    a.resend_missing_allows(&mut c, &[]).await.unwrap();
    let listed = c.peers_list().await.unwrap();
    assert!(listed.contains(&pid), "{listed:?}");
    assert!(!listed.contains(&q2id), "{listed:?}");

    // Held for A's own new key: still left out after the change.
    a.rotate_own_key(&c, &relay.url()).unwrap();
    let (_v, mut c) = run_to_promotion(&mut a, &relay, c).await;
    assert!(a.allow_held(&q2.device_id()));
    a.resend_missing_allows(&mut c, &[]).await.unwrap();
    let listed = c.peers_list().await.unwrap();
    assert!(!listed.contains(&q2id), "{listed:?}");
}
