//! Deliveries from a paired device whose pairing record can't be read,
//! against an in-process relay: held unacked without ending the
//! connection, so another device's deliveries are taken meanwhile, and
//! taken on the next connection once the record reads again.

#![allow(clippy::missing_panics_doc, clippy::similar_names)]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use batonly_client::requester::{Requester, RequesterError, SendTask};
use batonly_core::crypto::DeviceKey;
use batonly_core::envelope::{
    self, OpenContext, Payload, ReceiverState, SealParams, new_envelope_id, no_provisional,
    seal_payload,
};
use batonly_core::pairing::{Confirmation, PairingPayload};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay::config::Config;
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::client::{Client, Event, Options};
use batonly_relay_client::clock::SystemClock;
use batonly_relay_client::device_dir::{DataDir, StoredPeer};
use batonly_relay_client::pairing::{self, Decision, Device, Inviter, Paired, PairingUi};

/// Matches at once and saves the pair to the data directory.
struct SaveUi(DataDir);

impl PairingUi for SaveUi {
    fn confirm(&self, _c: Confirmation) -> impl Future<Output = Decision> + Send {
        std::future::ready(Decision::Match)
    }

    fn persist(&self, paired: &Paired) -> Result<(), String> {
        self.0
            .save_peer(&StoredPeer::from_paired(paired))
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// Pair `b_dir` (inviter) with `a_dir` (joiner). Returns B's device ID.
async fn pair(url: &str, b_dir: &Path, a_dir: &Path) -> DeviceId {
    let (b_dd, a_dd) = (DataDir::new(b_dir), DataDir::new(a_dir));
    let (b_id, _) = b_dd.identity(Timestamp::now()).unwrap();
    let (a_id, _) = a_dd.identity(Timestamp::now()).unwrap();
    let opts = pairing::Options::default();
    let mut bc = Client::connect(url, b_id.device.signing_key(), &Options::default())
        .await
        .unwrap()
        .0;
    let mut ac = Client::connect(url, a_id.device.signing_key(), &Options::default())
        .await
        .unwrap()
        .0;
    let b_dev = Device {
        identity: &b_id,
        name: Some("B"),
        features: &[],
    };
    let a_dev = Device {
        identity: &a_id,
        name: Some("A"),
        features: &[],
    };
    let inviter = Inviter::open(&mut bc, b_dev, url, &opts).await.unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let (b_ui, a_ui) = (SaveUi(b_dd), SaveUi(a_dd));
    let (bp, ap) = tokio::join!(
        inviter.run(&mut bc, b_dev, &b_ui, &opts),
        pairing::join(payload, &mut ac, a_dev, &a_ui, &opts),
    );
    bp.unwrap();
    ap.unwrap();
    bc.close().await;
    ac.close().await;
    b_id.device.device_id()
}

/// Push a `pair.remove` from the device in `from_dir` to A.
async fn push_remove(url: &str, from_dir: &Path, a_dir: &Path) {
    push(url, from_dir, a_dir, 10_000, "pair.remove").await;
}

/// Push a payload of `kind` with `seq` from the device in `from_dir` to A.
async fn push(url: &str, from_dir: &Path, a_dir: &Path, seq: u64, kind: &str) {
    let (from, _) = DataDir::new(from_dir).identity(Timestamp::now()).unwrap();
    let (a, _) = DataDir::new(a_dir).identity(Timestamp::now()).unwrap();
    let key = DeviceKey::from_seed(&from.device.seed());
    let now = Timestamp::now();
    let env = seal_payload(
        &SealParams {
            sender: &key,
            to: &a.device.device_id(),
            recipient_enc_pk: &a.enc_keys.current().secret.public_key(),
            id: new_envelope_id(now).unwrap(),
            ts: u64::try_from(now.unix_millis()).unwrap(),
            ttl: 3600,
        },
        &Payload::new(seq, kind, serde_json::Map::new()),
    )
    .unwrap()
    .to_value();
    let mut c = Client::connect(url, key.signing_key(), &Options::default())
        .await
        .unwrap()
        .0;
    c.push(&env, None).await.unwrap();
    c.close().await;
}

/// How long a sync waits for a quiet relay before it ends. Generous: on a
/// loaded CI runner the first delivery can take longer than half a second, and
/// a sync that ends early reads as "the removal was not taken".
const SYNC_IDLE: Duration = Duration::from_secs(5);

#[tokio::test(flavor = "multi_thread")]
async fn a_held_delivery_holds_up_no_other_device_and_comes_again() {
    let relay = batonly_relay::start(
        Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            relay_id: "127.0.0.1".to_owned(),
            ..Config::default()
        },
        Arc::new(MemoryMailbox::new()),
        Arc::new(SystemClock),
    )
    .await
    .unwrap();
    let url = relay.ws_url();
    let (a_dir, b_dir, c_dir) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let b = pair(&url, b_dir.path(), a_dir.path()).await;
    let c = pair(&url, c_dir.path(), a_dir.path()).await;
    let path = DataDir::new(a_dir.path())
        .peers_dir()
        .unwrap()
        .join(format!("{b}.json"));
    let good = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"not a pin").unwrap();
    // B's removal first, then C's.
    push_remove(&url, b_dir.path(), a_dir.path()).await;
    push_remove(&url, c_dir.path(), a_dir.path()).await;

    let mut a = Requester::open(a_dir.path()).unwrap();
    assert!(!a.knows(&b) && a.knows(&c));
    let mut conn = a.connect(&url).await.unwrap();
    a.sync(&mut conn, SYNC_IDLE, |_| false, |_| {})
        .await
        .unwrap();
    assert!(!a.knows(&c), "C's removal is taken behind B's held one");
    conn.close().await;

    // B's record reads again: the next connection brings its removal.
    std::fs::write(&path, &good).unwrap();
    let mut conn = a.connect(&url).await.unwrap();
    a.sync(&mut conn, SYNC_IDLE, |_| false, |_| {})
        .await
        .unwrap();
    conn.close().await;
    assert!(!a.knows(&b));
    assert!(DataDir::new(a_dir.path()).load_peer(&b).unwrap().is_none());
}

/// The payload types A sent to the device in `dir`, as it receives them.
async fn received_by(url: &str, dir: &Path, a: &DeviceId) -> Vec<String> {
    let (me, _) = DataDir::new(dir).identity(Timestamp::now()).unwrap();
    let id = me.device.device_id();
    let mut c = Client::connect(url, me.device.signing_key(), &Options::default())
        .await
        .unwrap()
        .0;
    let mut kinds = Vec::new();
    let mut state = ReceiverState::default();
    while let Ok(Ok(Event::Deliver(d))) =
        tokio::time::timeout(Duration::from_secs(1), c.next_event()).await
    {
        let Some(env) = d.env else { continue };
        let paired = |d: &DeviceId| d == a;
        if let Ok(o) = envelope::open(
            &serde_json::to_vec(&env).unwrap(),
            &OpenContext {
                me: &id,
                keys: &me.enc_keys,
                is_paired: &paired,
                provisional: &no_provisional,
                state: &state,
                now: Timestamp::now(),
            },
        ) {
            let _ = state.commit(&o, Timestamp::now());
            kinds.push(o.payload.kind);
        }
        c.ack(&[d.cursor]).await.unwrap();
    }
    c.close().await;
    kinds
}

/// B's record reads again while deliveries from it are held on A's
/// connection: the sync ends so the caller reconnects, and the next
/// connection takes them all in order (three pings answered, then the
/// removal), before anything that came later.
#[tokio::test(flavor = "multi_thread")]
async fn held_deliveries_come_again_in_order_after_a_mid_connection_recovery() {
    let relay = batonly_relay::start(
        Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            relay_id: "127.0.0.1".to_owned(),
            ..Config::default()
        },
        Arc::new(MemoryMailbox::new()),
        Arc::new(SystemClock),
    )
    .await
    .unwrap();
    let url = relay.ws_url();
    let (a_dir, b_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let b = pair(&url, b_dir.path(), a_dir.path()).await;
    let a_id = DataDir::new(a_dir.path())
        .identity(Timestamp::now())
        .unwrap()
        .0
        .device
        .device_id();
    let path = DataDir::new(a_dir.path())
        .peers_dir()
        .unwrap()
        .join(format!("{b}.json"));
    let good = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"not a pin").unwrap();
    // What pairing left for B (A's first messages) is not counted.
    let _ = received_by(&url, b_dir.path(), &a_id).await;

    push(&url, b_dir.path(), a_dir.path(), 10_000, "peer.ping").await;
    push(&url, b_dir.path(), a_dir.path(), 10_001, "peer.ping").await;
    let mut a = Requester::open(a_dir.path()).unwrap();
    let mut conn = a.connect(&url).await.unwrap();
    a.sync(&mut conn, SYNC_IDLE, |_| false, |_| {})
        .await
        .unwrap();
    assert!(!a.knows(&b), "both held");

    // Readable again; the next delivery on this connection ends it.
    std::fs::write(&path, &good).unwrap();
    push(&url, b_dir.path(), a_dir.path(), 10_002, "peer.ping").await;
    push(&url, b_dir.path(), a_dir.path(), 10_003, "pair.remove").await;
    let err = a
        .sync(&mut conn, SYNC_IDLE, |_| false, |_| {})
        .await
        .unwrap_err();
    // Its own kind of error: a reconnect, not a failure.
    assert!(matches!(err, RequesterError::Redeliver), "{err}");
    assert!(err.to_string().contains("reads again"), "{err}");
    conn.close().await;

    let mut conn = a.connect(&url).await.unwrap();
    a.sync(&mut conn, SYNC_IDLE, |_| false, |_| {})
        .await
        .unwrap();
    conn.close().await;
    assert!(!a.knows(&b), "the removal, taken last");
    let kinds = received_by(&url, b_dir.path(), &a_id).await;
    assert_eq!(
        kinds.iter().filter(|k| *k == "peer.pong").count(),
        3,
        "every ping before the removal answered: {kinds:?}"
    );
}

/// B's record is damaged while its removal waits at the relay, so A holds
/// the removal; then the user deletes the record. That is not "not
/// paired": on the next connection the removal is dropped with a re-check
/// owed, and when the record is put back as it was (verified), B loads
/// flagged, on its record too, and nothing is sent to it.
#[tokio::test(flavor = "multi_thread")]
async fn a_record_deleted_during_a_hold_and_put_back_loads_flagged() {
    let relay = batonly_relay::start(
        Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            relay_id: "127.0.0.1".to_owned(),
            ..Config::default()
        },
        Arc::new(MemoryMailbox::new()),
        Arc::new(SystemClock),
    )
    .await
    .unwrap();
    let url = relay.ws_url();
    let (a_dir, b_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let b = pair(&url, b_dir.path(), a_dir.path()).await;
    let dd = DataDir::new(a_dir.path());
    let path = dd.peers_dir().unwrap().join(format!("{b}.json"));
    let good = std::fs::read(&path).unwrap();
    assert!(
        dd.load_peer(&b)
            .unwrap()
            .unwrap()
            .record
            .safety_code_verified
    );
    std::fs::write(&path, b"not a pin").unwrap();
    push_remove(&url, b_dir.path(), a_dir.path()).await;

    // Held: not acked.
    let mut a = Requester::open(a_dir.path()).unwrap();
    let mut conn = a.connect(&url).await.unwrap();
    a.sync(&mut conn, SYNC_IDLE, |_| false, |_| {})
        .await
        .unwrap();
    conn.close().await;
    assert!(!a.knows(&b));
    assert!(!a.reverify_unrecorded(&b), "nothing dropped yet");
    drop(a);

    // The user deletes the damaged record; Batonly starts again and the
    // relay delivers the removal again.
    std::fs::remove_file(&path).unwrap();
    let mut a = Requester::open(a_dir.path()).unwrap();
    let mut conn = a.connect(&url).await.unwrap();
    a.sync(&mut conn, SYNC_IDLE, |_| false, |_| {})
        .await
        .unwrap();
    conn.close().await;
    assert!(!a.knows(&b));
    assert!(a.reverify_unrecorded(&b), "dropped, with the re-check owed");
    drop(a);

    // The record is put back as it was.
    std::fs::write(&path, &good).unwrap();
    let mut a = Requester::open(a_dir.path()).unwrap();
    assert!(a.knows(&b));
    assert!(
        !dd.load_peer(&b)
            .unwrap()
            .unwrap()
            .record
            .safety_code_verified,
        "flagged on its record as it loads"
    );
    let refused = a
        .send_task(
            &b,
            &SendTask {
                text: "hi".into(),
                ..SendTask::default()
            },
        )
        .unwrap_err()
        .to_string();
    assert!(refused.contains("not verified"), "{refused}");
    // The removal was acked when it was dropped: it doesn't come again.
    let mut conn = a.connect(&url).await.unwrap();
    a.sync(&mut conn, SYNC_IDLE, |_| false, |_| {})
        .await
        .unwrap();
    conn.close().await;
    assert!(a.knows(&b));
}
