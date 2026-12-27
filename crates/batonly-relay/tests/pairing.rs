//! End-to-end pairing (#9) between two in-process devices through an
//! in-process relay: the happy path, a link edited to name another relay,
//! a second joiner on one link (a leaked link), expired, unknown and used
//! tokens, a safety code that does not match, cancelling, failures after
//! the inviter accepted or the joiner saved the pair, and the
//! commit-then-reveal aborts driven by a scripted peer: a reveal that does
//! not open the commitment, no reveal within 2 minutes, a stray nonce, and
//! a reveal push the relay refuses.

#![allow(
    clippy::missing_panics_doc,
    clippy::assert_is_empty,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use batonly_core::crypto::DeviceIdentity;
use batonly_core::envelope::{self, OpenContext, Opened, Payload, ReceiverState, SealParams};
use batonly_core::pairing::{
    Confirmation, DeclineReason, Invitation, InviterEvent, Joining, Nonce, PairNonce, PairingError,
    PairingPayload, PairingSecret, REVEAL_TIMEOUT_SECS, Role, kind,
};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay_client::client::{Client, ClientError, Event, Options as ClientOptions};
use batonly_relay_client::frames::Mode;
use batonly_relay_client::pairing::{
    Decision, Device, Inviter, Options, PairError, Paired, PairingUi, join,
};
use common::Relay;
use serde_json::Map;
use tokio::sync::mpsc;

/// A scripted user: answers each `confirm` from a channel (or a fixed
/// decision) and records what it was shown.
type Hook = Box<dyn Fn() + Send + Sync>;

struct ScriptUi {
    fixed: Option<Decision>,
    decisions: tokio::sync::Mutex<Option<mpsc::UnboundedReceiver<Decision>>>,
    shown: Mutex<Vec<Confirmation>>,
    connecting: Mutex<Vec<DeviceId>>,
    dropped: Mutex<Vec<PairingError>>,
    persisted: Mutex<Vec<Paired>>,
    cancel: Arc<tokio::sync::Notify>,
    /// When set, `cancelled` is ready once this flag is, and nothing wakes
    /// the session when it is set: the session sees it only when something
    /// else wakes it (a delivery), in the same poll.
    quiet_cancel: Option<Arc<AtomicBool>>,
    fail_persist: bool,
    on_persist: Option<Hook>,
}

impl ScriptUi {
    fn fixed(d: Decision) -> Self {
        Self {
            fixed: Some(d),
            decisions: tokio::sync::Mutex::new(None),
            shown: Mutex::new(Vec::new()),
            connecting: Mutex::new(Vec::new()),
            dropped: Mutex::new(Vec::new()),
            persisted: Mutex::new(Vec::new()),
            cancel: Arc::new(tokio::sync::Notify::new()),
            quiet_cancel: None,
            fail_persist: false,
            on_persist: None,
        }
    }

    fn scripted() -> (Self, mpsc::UnboundedSender<Decision>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut ui = Self::fixed(Decision::Cancel);
        ui.fixed = None;
        ui.decisions = tokio::sync::Mutex::new(Some(rx));
        (ui, tx)
    }

    fn shown(&self) -> Vec<Confirmation> {
        self.shown.lock().unwrap().clone()
    }

    fn connecting(&self) -> Vec<DeviceId> {
        self.connecting.lock().unwrap().clone()
    }

    fn persisted(&self) -> usize {
        self.persisted.lock().unwrap().len()
    }
}

impl PairingUi for ScriptUi {
    fn confirm(&self, c: Confirmation) -> impl Future<Output = Decision> + Send {
        self.shown.lock().unwrap().push(c);
        async move {
            if let Some(d) = self.fixed {
                return d;
            }
            let mut g = self.decisions.lock().await;
            g.as_mut().unwrap().recv().await.unwrap_or(Decision::Cancel)
        }
    }

    fn connecting(&self, peer: &DeviceId) {
        self.connecting.lock().unwrap().push(peer.clone());
    }

    fn cancelled(&self) -> impl Future<Output = ()> + Send {
        let (quiet, cancel) = (self.quiet_cancel.clone(), Arc::clone(&self.cancel));
        async move {
            match quiet {
                Some(flag) => {
                    std::future::poll_fn(|_| {
                        if flag.load(Ordering::SeqCst) {
                            std::task::Poll::Ready(())
                        } else {
                            std::task::Poll::Pending
                        }
                    })
                    .await;
                }
                None => cancel.notified().await,
            }
        }
    }

    fn dropped(&self, e: &PairingError) {
        self.dropped.lock().unwrap().push(e.clone());
    }

    fn persist(&self, paired: &Paired) -> Result<(), String> {
        if let Some(hook) = &self.on_persist {
            hook();
        }
        if self.fail_persist {
            return Err("disk full".into());
        }
        self.persisted.lock().unwrap().push(paired.clone());
        Ok(())
    }
}

struct Dev {
    id: DeviceIdentity,
    name: &'static str,
}

impl Dev {
    fn new(name: &'static str) -> Self {
        Self {
            id: DeviceIdentity::generate(Timestamp::now()).unwrap(),
            name,
        }
    }

    fn device_id(&self) -> DeviceId {
        self.id.device.device_id()
    }

    fn as_device(&self) -> Device<'_> {
        Device {
            identity: &self.id,
            name: Some(self.name),
            features: &[],
        }
    }

    async fn connect(&self, relay: &Relay) -> Client {
        relay
            .connect(self.id.device.signing_key(), Mode::Push)
            .await
    }
}

fn opts(timeout_ms: u64) -> Options {
    Options {
        timeout: Duration::from_millis(timeout_ms),
        ..Options::default()
    }
}

async fn wait_for(cond: impl Fn() -> bool) {
    for _ in 0..500 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("condition not reached");
}

/// When to ask the relay to close a token for `inv`: the link's own
/// expiry is now + 15 minutes by this process's clock, and the relay
/// refuses one more than 15 minutes ahead of its own, so a relay clock read
/// a millisecond earlier would refuse it. A little early, as the client's
/// `pair_open` does (`PAIR_TOKEN_MARGIN_MS`).
fn token_expiry(inv: &Invitation) -> i64 {
    inv.expires_at().unix_millis() - 5_000
}

#[tokio::test]
async fn two_devices_pair_and_can_talk() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("Sam's MacBook"), Dev::new("Alex's laptop"));
    let mut bc = b.connect(&relay).await;
    let mut ac = a.connect(&relay).await;
    let o = opts(10_000);

    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let link = inviter.link();
    let payload = PairingPayload::parse_link(&link).unwrap();
    let (b_ui, a_ui) = (
        ScriptUi::fixed(Decision::Match),
        ScriptUi::fixed(Decision::Match),
    );

    let (bp, ap) = tokio::join!(
        inviter.run(&mut bc, b.as_device(), &b_ui, &o),
        join(payload, &mut ac, a.as_device(), &a_ui, &o),
    );
    let (bp, ap) = (bp.unwrap(), ap.unwrap());

    // Each side pinned the other's device ID and current encryption key.
    assert_eq!(bp.record.device_id, a.device_id());
    assert_eq!(
        bp.record.enc_pk(),
        a.id.enc_keys.current().secret.public_key()
    );
    assert_eq!(bp.record.role, Role::Inviter);
    assert_eq!(bp.record.name.as_deref(), Some("Alex's laptop"));
    assert_eq!(ap.record.device_id, b.device_id());
    assert_eq!(
        ap.record.enc_pk(),
        b.id.enc_keys.current().secret.public_key()
    );
    assert_eq!(ap.record.role, Role::Joiner);
    assert_eq!(ap.record.name.as_deref(), Some("Sam's MacBook"));
    assert_eq!(ap.record.relay, relay.url());

    // Both users saw the same six words, labelled v2, and the relay host.
    let (bs, as_) = (b_ui.shown(), a_ui.shown());
    assert_eq!(bs.len(), 1);
    assert_eq!(as_.len(), 1);
    assert_eq!(bs[0].safety_code, as_[0].safety_code);
    assert_eq!(bs[0].safety_code, bp.record.safety_code);
    assert_eq!((bs[0].code_version, as_[0].code_version), (2, 2));
    assert_eq!(bs[0].relay_host, "127.0.0.1");
    assert_eq!(as_[0].relay_host, "127.0.0.1");
    assert_eq!(b_ui.connecting(), vec![a.device_id()]);
    assert_eq!(b_ui.persisted.lock().unwrap().len(), 1);
    assert_eq!(a_ui.persisted.lock().unwrap().len(), 1);
    assert_eq!(
        (bp.record.safety_code_version, ap.record.safety_code_version),
        (2, 2)
    );

    // Sequence bookkeeping: A sent request (1), reveal (2) and confirm
    // (3); B sent nonce (1) and accept (2).
    assert_eq!((ap.last_seq_sent, bp.last_seq_received), (3, 3));
    assert_eq!((bp.last_seq_sent, ap.last_seq_received), (2, 2));
    assert_eq!(bp.seen.len(), 3);

    // Each is on the other's relay allowlist.
    assert_eq!(
        bc.peers_list().await.unwrap(),
        vec![a.device_id().to_string()]
    );
    assert_eq!(
        ac.peers_list().await.unwrap(),
        vec![b.device_id().to_string()]
    );

    // And they can now exchange an ordinary envelope using the records.
    let now = Timestamp::now();
    let env = envelope::seal_payload(
        &SealParams {
            sender: &a.id.device,
            to: &ap.record.device_id,
            recipient_enc_pk: &ap.record.enc_pk(),
            id: envelope::new_envelope_id(now).unwrap(),
            ts: u64::try_from(now.unix_millis()).unwrap(),
            ttl: 3600,
        },
        &Payload::new(ap.last_seq_sent + 1, "peer.ping", Map::new()),
    )
    .unwrap();
    ac.push(&env.to_value(), None).await.unwrap();
    let item = loop {
        // Receipts for B's own pairing envelopes may come first.
        if let Event::Deliver(item) = bc.next_event().await.unwrap() {
            break item;
        }
    };
    let me = b.device_id();
    let peer = bp.record.device_id.clone();
    let is_paired = |d: &DeviceId| *d == peer;
    let opened = envelope::open(
        &serde_json::to_vec(item.env.as_ref().unwrap()).unwrap(),
        &OpenContext {
            me: &me,
            keys: &b.id.enc_keys,
            is_paired: &is_paired,
            provisional: &batonly_core::envelope::no_provisional,
            state: &ReceiverState::default(),
            now,
        },
    )
    .unwrap();
    assert_eq!(opened.payload.kind, "peer.ping");

    // The token was closed when pairing completed: a third device using the
    // same link gets the same answer as for a link nobody opened.
    let c = Dev::new("Someone else");
    let mut cc = c.connect(&relay).await;
    let used = join(
        PairingPayload::parse_link(&link).unwrap(),
        &mut cc,
        c.as_device(),
        &ScriptUi::fixed(Decision::Match),
        &o,
    )
    .await
    .unwrap_err();
    assert!(matches!(used, PairError::LinkExpiredOrUsed), "{used:?}");

    let mut unknown = PairingPayload::parse_link(&link).unwrap();
    unknown.secret = PairingSecret::generate().unwrap();
    let never_opened = join(
        unknown,
        &mut cc,
        c.as_device(),
        &ScriptUi::fixed(Decision::Match),
        &o,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(never_opened, PairError::LinkExpiredOrUsed),
        "{never_opened:?}"
    );
    assert_eq!(used.to_string(), never_opened.to_string());
    // The refused joiner does not keep the inviter on its allowlist.
    assert!(cc.peers_list().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_link_edited_to_name_another_relay_never_pairs() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let o = opts(1_500);

    // The inviter's link names ws://127.0.0.1:<port>/v1/ws. The joiner gets
    // the same link with the relay rewritten to ws://localhost:<port>/v1/ws:
    // the same relay process, so the request is delivered, but a different
    // string, so the transcripts differ.
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let mut payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    payload.relay = relay.url().replace("127.0.0.1", "localhost");
    let mut ac = Client::connect(
        &payload.relay,
        a.id.device.signing_key(),
        &ClientOptions {
            relay_id: Some("127.0.0.1".into()),
            ..relay.opts(Mode::Push)
        },
    )
    .await
    .unwrap()
    .0;

    let (b_ui, a_ui) = (
        ScriptUi::fixed(Decision::Match),
        ScriptUi::fixed(Decision::Match),
    );
    let (bp, ap) = tokio::join!(
        tokio::time::timeout(
            Duration::from_secs(3),
            inviter.run(&mut bc, b.as_device(), &b_ui, &o)
        ),
        join(payload, &mut ac, a.as_device(), &a_ui, &o),
    );
    // The inviter never answers with a nonce, so the joiner shows no words
    // at all and times out.
    assert!(matches!(ap, Err(PairError::TimedOut)), "{ap:?}");
    assert!(a_ui.shown().is_empty());
    // The inviter dropped the request at the proof check: its user was
    // never asked, and nothing was paired.
    assert!(bp.is_err(), "inviter kept waiting");
    assert_eq!(
        *b_ui.dropped.lock().unwrap(),
        vec![PairingError::BadProof],
        "the inviter received the request and refused its proof"
    );
    assert!(b_ui.shown().is_empty());
    assert!(b_ui.persisted.lock().unwrap().is_empty());
    assert!(bc.peers_list().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_second_joiner_ends_the_session_as_a_leaked_link() {
    let relay = Relay::start().await;
    let (b, j1, j2) = (Dev::new("B"), Dev::new("First"), Dev::new("Second"));
    let mut bc = b.connect(&relay).await;
    let mut c1 = j1.connect(&relay).await;
    let mut c2 = j2.connect(&relay).await;
    let o = opts(10_000);

    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let link = inviter.link();
    // B's user never decides: the session must end on its own.
    let (b_ui, _b_tx) = ScriptUi::scripted();
    let (u1, _u1_tx) = ScriptUi::scripted();
    let u2 = ScriptUi::fixed(Decision::Match);

    let second = async {
        // The first joiner's words are on B's screen when the second one
        // answers the link.
        wait_for(|| b_ui.shown().len() == 1).await;
        join(
            PairingPayload::parse_link(&link).unwrap(),
            &mut c2,
            j2.as_device(),
            &u2,
            &o,
        )
        .await
    };
    let (bp, r1, r2) = tokio::join!(
        inviter.run(&mut bc, b.as_device(), &b_ui, &o),
        join(
            PairingPayload::parse_link(&link).unwrap(),
            &mut c1,
            j1.as_device(),
            &u1,
            &o
        ),
        second,
    );
    assert!(
        matches!(bp, Err(PairError::Aborted(DeclineReason::LinkLeaked))),
        "{bp:?}"
    );
    assert!(
        matches!(r1, Err(PairError::Declined(DeclineReason::LinkLeaked))),
        "{r1:?}"
    );
    assert!(
        matches!(r2, Err(PairError::Declined(DeclineReason::LinkLeaked))),
        "{r2:?}"
    );
    // The second joiner was never shown anything to compare.
    assert!(u2.shown().is_empty());
    assert_eq!(b_ui.shown().len(), 1);
    assert!(b_ui.persisted.lock().unwrap().is_empty());
    // Nobody is left on anybody's allowlist, and the link is closed.
    assert!(bc.peers_list().await.unwrap().is_empty());
    assert!(c1.peers_list().await.unwrap().is_empty());
    assert!(c2.peers_list().await.unwrap().is_empty());
    let c = Dev::new("Third");
    let mut cc = c.connect(&relay).await;
    let e = join(
        PairingPayload::parse_link(&link).unwrap(),
        &mut cc,
        c.as_device(),
        &ScriptUi::fixed(Decision::Match),
        &o,
    )
    .await
    .unwrap_err();
    assert!(matches!(e, PairError::LinkExpiredOrUsed), "{e:?}");
}

#[tokio::test]
async fn expired_links_are_refused() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let mut ac = a.connect(&relay).await;
    let o = opts(2_000);

    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();

    // On the joiner's clock the link has expired: refused before anything
    // is sent.
    let late = Options {
        now: Arc::new({
            let at = payload.expires_at;
            move || at.plus_seconds(1)
        }),
        ..o.clone()
    };
    let e = join(
        payload.clone(),
        &mut ac,
        a.as_device(),
        &ScriptUi::fixed(Decision::Match),
        &late,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(e, PairError::Pairing(PairingError::Expired)),
        "{e:?}"
    );
    assert!(ac.peers_list().await.unwrap().is_empty());

    // The joiner's clock says the link is fine, but the relay's token has
    // expired (re-opening a token can only shorten it): the relay refuses
    // the push, with the same answer as for an unknown token.
    bc.pair_open(
        &inviter.invitation().token().to_b64u(),
        relay.now() + 1_000,
        5,
    )
    .await
    .unwrap();
    relay.clock.advance_ms(2_000);
    let e = join(
        payload,
        &mut ac,
        a.as_device(),
        &ScriptUi::fixed(Decision::Match),
        &o,
    )
    .await
    .unwrap_err();
    assert!(matches!(e, PairError::LinkExpiredOrUsed), "{e:?}");
}

#[tokio::test]
async fn a_safety_code_mismatch_on_the_joiner_unpairs_both() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let mut ac = a.connect(&relay).await;
    let o = opts(10_000);

    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let b_ui = ScriptUi::fixed(Decision::Match);
    // A's user decides only after B's accept has arrived, so the decline
    // can reach B (B allows A once it accepts).
    let (a_ui, a_tx) = ScriptUi::scripted();
    let director = async {
        // B has accepted once A is on its allowlist; give the accept a
        // moment to reach A.
        wait_for(|| allows(&relay, &b, &a)).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        a_tx.send(Decision::NoMatch).unwrap();
    };
    let ((), bp, ap) = tokio::join!(
        director,
        inviter.run(&mut bc, b.as_device(), &b_ui, &o),
        join(payload, &mut ac, a.as_device(), &a_ui, &o),
    );
    assert!(matches!(ap, Err(PairError::Mismatch)), "{ap:?}");
    assert!(
        matches!(bp, Err(PairError::Declined(DeclineReason::Mismatch))),
        "{bp:?}"
    );
    assert!(b_ui.persisted.lock().unwrap().is_empty());
    assert!(a_ui.persisted.lock().unwrap().is_empty());
    assert!(bc.peers_list().await.unwrap().is_empty());
    assert!(ac.peers_list().await.unwrap().is_empty());
}

#[tokio::test]
async fn an_inviter_mismatch_declines_the_joiner() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let mut ac = a.connect(&relay).await;
    let o = opts(1_500);

    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let (b_ui, a_ui) = (
        ScriptUi::fixed(Decision::NoMatch),
        ScriptUi::fixed(Decision::Match),
    );
    let (bp, ap) = tokio::join!(
        inviter.run(&mut bc, b.as_device(), &b_ui, &o),
        join(payload, &mut ac, a.as_device(), &a_ui, &o),
    );
    assert!(
        matches!(ap, Err(PairError::Declined(DeclineReason::Mismatch))),
        "{ap:?}"
    );
    // The session is over: pairing again needs a new link.
    assert!(matches!(bp, Err(PairError::Mismatch)), "{bp:?}");
    assert!(bc.peers_list().await.unwrap().is_empty());
    assert!(ac.peers_list().await.unwrap().is_empty());
}

/// #331: the joiner's user says the words do not match while the inviter's
/// user has not decided, so no accept exists yet: the decline still
/// reaches the inviter (it rides on the link's token) and ends its session.
#[tokio::test]
async fn a_joiner_decline_before_the_accept_reaches_the_inviter() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let mut ac = a.connect(&relay).await;
    let o = opts(10_000);
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    // B's user never decides; A's user says no at once.
    let (b_ui, _b_tx) = ScriptUi::scripted();
    let a_ui = ScriptUi::fixed(Decision::NoMatch);
    let (bp, ap) = tokio::join!(
        inviter.run(&mut bc, b.as_device(), &b_ui, &o),
        join(payload, &mut ac, a.as_device(), &a_ui, &o),
    );
    assert!(matches!(ap, Err(PairError::Mismatch)), "{ap:?}");
    assert!(
        matches!(bp, Err(PairError::Declined(DeclineReason::Mismatch))),
        "{bp:?}"
    );
    assert!(!allows(&relay, &b, &a));
    assert!(!allows(&relay, &a, &b));
}

fn allows(relay: &Relay, device: &Dev, peer: &Dev) -> bool {
    relay
        .mailbox
        .is_peer(&device.device_id(), &peer.device_id())
        .unwrap()
}

#[tokio::test]
async fn an_inviter_persist_failure_unallows_the_joiner() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let mut ac = a.connect(&relay).await;
    let o = opts(5_000);
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let mut b_ui = ScriptUi::fixed(Decision::Match);
    b_ui.fail_persist = true;
    let a_ui = ScriptUi::fixed(Decision::Match);
    let (bp, ap) = tokio::join!(
        inviter.run(&mut bc, b.as_device(), &b_ui, &o),
        join(payload, &mut ac, a.as_device(), &a_ui, &o),
    );
    assert!(matches!(bp, Err(PairError::Persist(_))), "{bp:?}");
    // A completed first (it saves before confirming); B could not save, so
    // it takes A off its allowlist rather than leave a half pair.
    assert!(ap.is_ok(), "{ap:?}");
    assert!(!allows(&relay, &b, &a));
    assert!(bc.peers_list().await.unwrap().is_empty());
    // #333: A saved a pair B could not, so B told A to drop it: a
    // `pair.remove` waits in A's mailbox (A allowed B until it gets it).
    let mut state = ReceiverState::default();
    let told = tokio::time::timeout(
        Duration::from_secs(5),
        next_pairing(&mut ac, &a, &["pair.remove"], &mut state),
    )
    .await
    .expect("a pair.remove reaches A");
    assert_eq!(told.payload.kind, "pair.remove");
    assert_eq!(told.header.from, b.device_id());
}

/// #333: the inviter cannot save the pair and cannot tell the joiner to drop
/// its own: the error says so (the app and the CLI must not say the other
/// device was told), after two tries within the cleanup budget.
#[tokio::test]
async fn an_inviter_that_cannot_save_or_tell_the_joiner_says_so() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let frozen = Arc::new(AtomicBool::new(false));
    let mut bc = connect_via_proxy(&b, &relay, Arc::clone(&frozen), Duration::ZERO).await;
    let mut ac = a.connect(&relay).await;
    let o = Options {
        cleanup_timeout: CLEANUP,
        cleanup_floor: CLEANUP,
        ..opts(5_000)
    };
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    // B's save fails, and its link to the relay goes silent as it does.
    let mut b_ui = ScriptUi::fixed(Decision::Match);
    b_ui.fail_persist = true;
    let f = Arc::clone(&frozen);
    b_ui.on_persist = Some(Box::new(move || f.store(true, Ordering::SeqCst)));
    let a_ui = ScriptUi::fixed(Decision::Match);
    let (bp, ap) = Box::pin(tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(
            inviter.run(&mut bc, b.as_device(), &b_ui, &o),
            join(payload, &mut ac, a.as_device(), &a_ui, &o),
        )
    }))
    .await
    .expect("both returned");
    assert!(ap.is_ok(), "{:?}", ap.err());
    let told_not = match &bp {
        Err(PairError::PersistNotTold(_)) => true,
        Err(PairError::CleanupNeeded { error, .. }) => {
            matches!(**error, PairError::PersistNotTold(_))
        }
        _ => false,
    };
    assert!(told_not, "{:?}", bp.err());
}

/// #333: a ui that already holds a pair with the other device.
struct PairedUi {
    inner: ScriptUi,
    peer: DeviceId,
    /// `use_link` was called.
    link_used: AtomicBool,
}

impl PairingUi for PairedUi {
    fn confirm(&self, c: Confirmation) -> impl Future<Output = Decision> + Send {
        self.inner.confirm(c)
    }

    fn cancelled(&self) -> impl Future<Output = ()> + Send {
        self.inner.cancelled()
    }

    fn already_paired(&self, peer: &DeviceId) -> bool {
        *peer == self.peer
    }

    fn use_link(&self, _token: &str, _expires_at: Timestamp) -> Result<(), String> {
        self.link_used.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn persist(&self, paired: &Paired) -> Result<(), String> {
        self.inner.persist(paired)
    }
}

/// #333: a joiner that already holds a pair with the inviter refuses before
/// it uses the link, allows or sends anything, and its allowlist entry for
/// the inviter (the standing pair's) stays.
#[tokio::test]
async fn a_joiner_that_is_paired_with_the_inviter_refuses_and_keeps_the_entry() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let mut ac = a.connect(&relay).await;
    let o = opts(5_000);
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    ac.peers_allow(&b.device_id()).await.unwrap();
    let a_ui = PairedUi {
        inner: ScriptUi::fixed(Decision::Match),
        peer: b.device_id(),
        link_used: AtomicBool::new(false),
    };
    let out = join(payload, &mut ac, a.as_device(), &a_ui, &o).await;
    assert!(
        matches!(&out, Err(PairError::AlreadyPaired(d)) if *d == b.device_id()),
        "{:?}",
        out.err()
    );
    assert!(allows(&relay, &a, &b), "the standing pair's entry stays");
    assert_eq!(a_ui.inner.shown().len(), 0);
    // Nothing was used or sent: the link is unused, B's mailbox is empty,
    // and A's allowlist is what it was.
    assert!(!a_ui.link_used.load(Ordering::SeqCst), "the link is unused");
    let now = Timestamp::now().unix_millis();
    assert_eq!(relay.mailbox.count(&b.device_id(), now).unwrap(), 0);
    assert_eq!(
        ac.peers_list().await.unwrap(),
        vec![b.device_id().to_string()]
    );
}

/// #333: an inviter that already holds a pair with the joiner refuses at its
/// request: nothing is allowed or removed for it, the joiner is told, and the
/// standing pair's entry stays.
#[tokio::test]
async fn an_inviter_that_is_paired_with_the_joiner_refuses_and_keeps_the_entry() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let mut ac = a.connect(&relay).await;
    let o = opts(5_000);
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    bc.peers_allow(&a.device_id()).await.unwrap();
    let b_ui = PairedUi {
        inner: ScriptUi::fixed(Decision::Match),
        peer: a.device_id(),
        link_used: AtomicBool::new(false),
    };
    let a_ui = ScriptUi::fixed(Decision::Match);
    let (bp, ap) = tokio::join!(
        inviter.run(&mut bc, b.as_device(), &b_ui, &o),
        join(payload, &mut ac, a.as_device(), &a_ui, &o),
    );
    assert!(
        matches!(&bp, Err(PairError::AlreadyPaired(d)) if *d == a.device_id()),
        "{:?}",
        bp.err()
    );
    assert!(matches!(ap, Err(PairError::Declined(_))), "{:?}", ap.err());
    assert!(allows(&relay, &b, &a), "the standing pair's entry stays");
    assert_eq!(b_ui.inner.shown().len(), 0);
}

#[tokio::test]
async fn an_inviter_timeout_after_accepting_unallows_and_declines() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let mut ac = a.connect(&relay).await;
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &opts(800))
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let b_ui = ScriptUi::fixed(Decision::Match);
    // A's user never answers.
    let (a_ui, _a_tx) = ScriptUi::scripted();
    let (bo, ao) = (opts(800), opts(10_000));
    let (bp, ap) = tokio::join!(
        inviter.run(&mut bc, b.as_device(), &b_ui, &bo),
        join(payload, &mut ac, a.as_device(), &a_ui, &ao),
    );
    assert!(matches!(bp, Err(PairError::TimedOut)), "{bp:?}");
    assert!(
        matches!(ap, Err(PairError::Declined(DeclineReason::Timeout))),
        "{ap:?}"
    );
    assert!(!allows(&relay, &b, &a));
    assert!(!allows(&relay, &a, &b));
}

#[tokio::test]
async fn losing_the_connection_after_accepting_reports_the_leftover_peer() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let mut ac = a.connect(&relay).await;
    let o = opts(3_000);
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let b_ui = ScriptUi::fixed(Decision::Match);
    let (a_ui, _a_tx) = ScriptUi::scripted();
    let replaced = async {
        // Once B has accepted (A is on its allowlist), B connects again
        // elsewhere: the relay closes the session's connection (4009).
        wait_for(|| allows(&relay, &b, &a)).await;
        b.connect(&relay).await
    };
    let (bp, _ap, mut b2) = tokio::join!(
        inviter.run(&mut bc, b.as_device(), &b_ui, &o),
        join(payload, &mut ac, a.as_device(), &a_ui, &o),
        replaced,
    );
    let Err(PairError::CleanupNeeded { peer, error }) = bp else {
        panic!("expected CleanupNeeded, got {bp:?}")
    };
    assert_eq!(peer, a.device_id());
    assert!(matches!(*error, PairError::Relay(_)), "{error:?}");
    // The caller can finish the cleanup on its next connection.
    assert!(allows(&relay, &b, &a));
    b2.peers_remove(&peer).await.unwrap();
    assert!(!allows(&relay, &b, &a));
}

#[tokio::test]
async fn cancelling_closes_the_token_and_unallows_the_joiner() {
    let relay = Relay::start().await;
    let (b, a, c) = (Dev::new("B"), Dev::new("A"), Dev::new("C"));
    let mut bc = b.connect(&relay).await;
    let mut ac = a.connect(&relay).await;
    let mut cc = c.connect(&relay).await;
    let o = opts(10_000);
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let link = inviter.link();
    let b_ui = ScriptUi::fixed(Decision::Match);
    let (a_ui, _a_tx) = ScriptUi::scripted();
    let director = async {
        wait_for(|| allows(&relay, &b, &a)).await;
        b_ui.cancel.notify_one();
    };
    let ((), bp, ap) = tokio::join!(
        director,
        inviter.run(&mut bc, b.as_device(), &b_ui, &o),
        join(
            PairingPayload::parse_link(&link).unwrap(),
            &mut ac,
            a.as_device(),
            &a_ui,
            &o
        ),
    );
    assert!(matches!(bp, Err(PairError::Cancelled)), "{bp:?}");
    assert!(
        matches!(ap, Err(PairError::Declined(DeclineReason::Cancelled))),
        "{ap:?}"
    );
    assert!(!allows(&relay, &b, &a));
    assert!(!allows(&relay, &a, &b));
    // The token was closed: the link no longer works.
    let e = join(
        PairingPayload::parse_link(&link).unwrap(),
        &mut cc,
        c.as_device(),
        &ScriptUi::fixed(Decision::Match),
        &o,
    )
    .await
    .unwrap_err();
    assert!(matches!(e, PairError::LinkExpiredOrUsed), "{e:?}");
}

#[tokio::test]
async fn a_joiner_cancel_before_any_accept_ends_quietly() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let mut ac = a.connect(&relay).await;
    let o = opts(10_000);
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let (a_ui, _a_tx) = ScriptUi::scripted();
    a_ui.cancel.notify_one();
    let e = join(payload, &mut ac, a.as_device(), &a_ui, &o)
        .await
        .unwrap_err();
    assert!(matches!(e, PairError::Cancelled), "{e:?}");
    assert!(!allows(&relay, &a, &b));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_joiner_that_saved_the_pair_keeps_it_if_the_confirm_is_lost() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let mut ac = a.connect(&relay).await;
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &opts(1_500))
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let b_ui = ScriptUi::fixed(Decision::Match);
    let mut a_ui = ScriptUi::fixed(Decision::Match);
    // While A saves the pair, A connects again elsewhere, so the relay
    // closes the session's connection and the confirm cannot be sent.
    let (url, key, copts) = (
        relay.url(),
        a.id.device.signing_key().clone(),
        relay.opts(Mode::Push),
    );
    a_ui.on_persist = Some(Box::new(move || {
        let (url, key, copts) = (url.clone(), key.clone(), copts.clone());
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let (c, _) = Client::connect(&url, &key, &copts).await.unwrap();
                    // Give the relay time to close the older connection.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    drop(c);
                });
        })
        .join()
        .unwrap();
    }));
    let (bo, ao) = (opts(1_500), opts(10_000));
    let (bp, ap) = tokio::join!(
        inviter.run(&mut bc, b.as_device(), &b_ui, &bo),
        join(payload, &mut ac, a.as_device(), &a_ui, &ao),
    );
    let ap = ap.expect("the saved pair stands");
    assert_eq!(ap.record.device_id, b.device_id());
    assert_eq!(a_ui.persisted(), 1);
    // A did not take B off its allowlist.
    assert!(allows(&relay, &a, &b));
    // B never got the confirm, so it timed out and unpaired on its side.
    assert!(matches!(bp, Err(PairError::TimedOut)), "{bp:?}");
    assert!(!allows(&relay, &b, &a));
}

/// The relay's idle limit in these tests.
const IDLE_MS: u64 = 1000;
/// How often a session pings in these tests: far under [`IDLE_MS`], so the
/// test thread can stall for most of a second under load without the relay
/// seeing an idle connection (#208: with 400 ms and 100 ms, a 300 ms stall
/// on a busy CI machine closed one).
const KEEPALIVE: Duration = Duration::from_millis(50);

/// Users who take longer than the relay's idle limit: the joiner opens the
/// link `join_after` late, and both take three idle limits to decide.
async fn pair_with_slow_users(
    keepalive: Duration,
    join_after: Duration,
) -> (Result<Paired, PairError>, Result<Paired, PairError>) {
    let mut config = common::test_config();
    config.timeouts.idle_ms = IDLE_MS;
    let relay = Relay::with_config(config).await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let o = Options {
        keepalive,
        ..opts(10_000)
    };
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let (b_ui, b_tx) = ScriptUi::scripted();
    let (a_ui, a_tx) = ScriptUi::scripted();
    let joiner = async {
        tokio::time::sleep(join_after).await;
        let mut ac = a.connect(&relay).await;
        let users = async {
            tokio::time::sleep(Duration::from_millis(3 * IDLE_MS)).await;
            let _ = a_tx.send(Decision::Match);
            let _ = b_tx.send(Decision::Match);
        };
        let (r, ()) = tokio::join!(join(payload, &mut ac, a.as_device(), &a_ui, &o), users);
        r
    };
    tokio::join!(inviter.run(&mut bc, b.as_device(), &b_ui, &o), joiner)
}

fn closed_as_idle(r: &Result<Paired, PairError>) -> bool {
    matches!(
        r,
        Err(PairError::Relay(
            batonly_relay_client::client::ClientError::Closed(Some(1000))
        ))
    )
}

#[tokio::test]
async fn a_session_pings_so_the_relay_does_not_close_it_as_idle() {
    let (bp, ap) = Box::pin(pair_with_slow_users(KEEPALIVE, Duration::ZERO)).await;
    assert_eq!(
        bp.unwrap().record.safety_code,
        ap.unwrap().record.safety_code
    );
}

#[tokio::test]
async fn a_link_opened_late_still_pairs() {
    // `batonly pair show`, and the other person opens the link a while later.
    let (bp, ap) = Box::pin(pair_with_slow_users(
        KEEPALIVE,
        Duration::from_millis(3 * IDLE_MS),
    ))
    .await;
    assert_eq!(
        bp.unwrap().record.safety_code,
        ap.unwrap().record.safety_code
    );
}

#[tokio::test]
async fn without_pings_the_relay_closes_a_waiting_session() {
    // The control for the tests above: the relay's idle close is what
    // ends both sessions here, well before the 10 s session timeout (the
    // run lasts as long as the users' 3 idle limits).
    let started = std::time::Instant::now();
    let (bp, ap) = Box::pin(pair_with_slow_users(
        Duration::from_secs(60),
        Duration::ZERO,
    ))
    .await;
    assert!(closed_as_idle(&bp), "{bp:?}");
    assert!(closed_as_idle(&ap), "{ap:?}");
    assert!(
        started.elapsed() < Duration::from_secs(9),
        "{:?}",
        started.elapsed()
    );
}

// ---------- a scripted peer, for the commit-then-reveal aborts ----------

/// Wait for the next delivered envelope and open it as a pairing message
/// from a sender that is not paired, admitting `admits`.
async fn next_pairing(
    c: &mut Client,
    dev: &Dev,
    admits: &'static [&'static str],
    state: &mut ReceiverState,
) -> Opened {
    loop {
        let Event::Deliver(item) = tokio::time::timeout(Duration::from_secs(120), c.next_event())
            .await
            .expect("an envelope within the backstop")
            .unwrap()
        else {
            continue;
        };
        let me = dev.device_id();
        let not_paired = |_: &DeviceId| false;
        let provisional = |_: &DeviceId| admits;
        let now = Timestamp::now();
        let opened = envelope::open(
            &serde_json::to_vec(item.env.as_ref().unwrap()).unwrap(),
            &OpenContext {
                me: &me,
                keys: &dev.id.enc_keys,
                is_paired: &not_paired,
                provisional: &provisional,
                state,
                now,
            },
        )
        .unwrap();
        state.commit(&opened, now).unwrap();
        c.ack(&[item.cursor]).await.unwrap();
        return opened;
    }
}

/// Seal a pairing payload from `from` to `to` and push it.
async fn push(
    c: &mut Client,
    from: &Dev,
    (to, pk): (&DeviceId, &[u8; 32]),
    seq: u64,
    kind_: &str,
    body: Map<String, serde_json::Value>,
    token: Option<&str>,
) -> Result<(), batonly_relay_client::client::ClientError> {
    let now = Timestamp::now();
    let env = envelope::seal_payload(
        &SealParams {
            sender: &from.id.device,
            to,
            recipient_enc_pk: pk,
            id: envelope::new_envelope_id(now).unwrap(),
            ts: u64::try_from(now.unix_millis()).unwrap(),
            ttl: 900,
        },
        &Payload::new(seq, kind_, body),
    )
    .unwrap();
    c.push(&env.to_value(), token).await.map(drop)
}

/// A scripted joiner sends a valid request, takes the inviter's nonce, and
/// then reveals a nonce that does not open its commitment: the inviter
/// ends the session without showing words and tells the joiner.
#[tokio::test]
async fn a_reveal_that_does_not_open_the_commitment_ends_the_session() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let mut ac = a.connect(&relay).await;
    let o = opts(10_000);
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let b_ui = ScriptUi::fixed(Decision::Match);
    let script = async {
        let j = Joining::new(
            payload.clone(),
            &a.id.device,
            a.id.enc_keys.current_statement(),
            None,
            vec![],
            Timestamp::now(),
        )
        .unwrap();
        let token = j.token().to_b64u();
        let to = (&b.device_id(), &payload.enc_pk);
        ac.peers_allow(&b.device_id()).await.unwrap();
        push(
            &mut ac,
            &a,
            to,
            1,
            kind::REQUEST,
            j.request().to_body(),
            Some(&token),
        )
        .await
        .unwrap();
        let mut state = ReceiverState::default();
        let n = next_pairing(&mut ac, &a, kind::JOINER_FROM_INVITER, &mut state).await;
        assert_eq!(n.payload.kind, kind::NONCE);
        let forged = PairNonce {
            token: token.clone(),
            nonce: Nonce::generate().unwrap(),
        };
        push(
            &mut ac,
            &a,
            to,
            2,
            kind::REVEAL,
            forged.to_body(),
            Some(&token),
        )
        .await
        .unwrap();
        next_pairing(&mut ac, &a, kind::JOINER_FROM_INVITER, &mut state).await
    };
    let (bp, decline) = tokio::join!(inviter.run(&mut bc, b.as_device(), &b_ui, &o), script);
    assert!(
        matches!(bp, Err(PairError::Aborted(DeclineReason::BadCommitment))),
        "{bp:?}"
    );
    assert!(b_ui.shown().is_empty(), "no code is shown");
    assert_eq!(decline.payload.kind, kind::DECLINE);
    assert_eq!(decline.payload.body["reason"], "bad_commitment");
    assert!(bc.peers_list().await.unwrap().is_empty());
}

/// A scripted joiner that never reveals: 2 minutes after the relay accepted
/// the nonce push (on the inviter's clock, moved forward here), the session
/// ends as `reveal_timeout`.
#[tokio::test]
async fn no_reveal_within_two_minutes_ends_the_session() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let mut ac = a.connect(&relay).await;
    let skew = Arc::new(AtomicI64::new(0));
    let o = Options {
        keepalive: Duration::from_millis(20),
        now: Arc::new({
            let skew = Arc::clone(&skew);
            move || Timestamp::now().plus_seconds(skew.load(Ordering::SeqCst))
        }),
        ..opts(60_000)
    };
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let b_ui = ScriptUi::fixed(Decision::Match);
    let script = async {
        let j = Joining::new(
            payload.clone(),
            &a.id.device,
            a.id.enc_keys.current_statement(),
            None,
            vec![],
            Timestamp::now(),
        )
        .unwrap();
        let token = j.token().to_b64u();
        ac.peers_allow(&b.device_id()).await.unwrap();
        push(
            &mut ac,
            &a,
            (&b.device_id(), &payload.enc_pk),
            1,
            kind::REQUEST,
            j.request().to_body(),
            Some(&token),
        )
        .await
        .unwrap();
        let mut state = ReceiverState::default();
        let n = next_pairing(&mut ac, &a, kind::JOINER_FROM_INVITER, &mut state).await;
        assert_eq!(n.payload.kind, kind::NONCE);
        // Nothing comes back; time moves on.
        wait_for(|| !b_ui.connecting().is_empty()).await;
        skew.store(REVEAL_TIMEOUT_SECS, Ordering::SeqCst);
        next_pairing(&mut ac, &a, kind::JOINER_FROM_INVITER, &mut state).await
    };
    let (bp, decline) = tokio::join!(inviter.run(&mut bc, b.as_device(), &b_ui, &o), script);
    assert!(
        matches!(bp, Err(PairError::Aborted(DeclineReason::RevealTimeout))),
        "{bp:?}"
    );
    assert_eq!(decline.payload.body["reason"], "reveal_timeout");
    assert!(b_ui.shown().is_empty());
}

/// A scripted inviter: a nonce with another session's token is ignored by
/// the joiner (it neither aborts nor counts as the nonce); the real one
/// then gets the reveal, and words are shown only after that push.
#[tokio::test]
async fn a_stray_nonce_is_ignored_by_the_joiner() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let mut ac = a.connect(&relay).await;
    let o = opts(10_000);
    let mut inv = Invitation::new(
        &b.id.device,
        b.id.enc_keys.current_statement(),
        &relay.url(),
        Some("B".into()),
        vec![],
        Timestamp::now(),
    )
    .unwrap();
    bc.pair_open(&inv.token().to_b64u(), token_expiry(&inv), 5)
        .await
        .unwrap();
    let payload = inv.payload().clone();
    let (a_ui, a_tx) = ScriptUi::scripted();
    let a_shown = || a_ui.shown().len();
    let script = async {
        let mut state = ReceiverState::default();
        let req = next_pairing(&mut bc, &b, kind::INVITER_FROM_ANYONE, &mut state).await;
        let InviterEvent::SendNonce { peer, enc_pk, body } = inv
            .handle(&req.header.from, &req.payload, Timestamp::now())
            .unwrap()
        else {
            panic!("expected a nonce")
        };
        let stray = PairNonce {
            token: PairingSecret::generate().unwrap().relay_token().to_b64u(),
            nonce: Nonce::generate().unwrap(),
        };
        push(
            &mut bc,
            &b,
            (&peer, &enc_pk),
            1,
            kind::NONCE,
            stray.to_body(),
            None,
        )
        .await
        .unwrap();
        push(
            &mut bc,
            &b,
            (&peer, &enc_pk),
            2,
            kind::NONCE,
            body.to_body(),
            None,
        )
        .await
        .unwrap();
        let rev = next_pairing(&mut bc, &b, kind::INVITER_FROM_JOINER, &mut state).await;
        assert_eq!(rev.payload.kind, kind::REVEAL);
        let InviterEvent::Candidate(c) = inv
            .handle(&rev.header.from, &rev.payload, Timestamp::now())
            .unwrap()
        else {
            panic!("expected the words")
        };
        wait_for(|| a_shown() == 1).await;
        let _ = a_tx.send(Decision::Cancel);
        c
    };
    let (c, ap) = tokio::join!(script, join(payload, &mut ac, a.as_device(), &a_ui, &o));
    assert!(matches!(ap, Err(PairError::Cancelled)), "{ap:?}");
    assert_eq!(a_ui.shown()[0].safety_code, c.safety_code);
    assert_eq!(
        *a_ui.dropped.lock().unwrap(),
        vec![PairingError::WrongSession]
    );
}

/// A scripted inviter opens its token for one use: the joiner's request
/// uses it, so the relay refuses the reveal push and the joiner shows no
/// words.
#[tokio::test]
async fn a_refused_reveal_push_shows_no_words() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let mut ac = a.connect(&relay).await;
    let o = opts(10_000);
    let mut inv = Invitation::new(
        &b.id.device,
        b.id.enc_keys.current_statement(),
        &relay.url(),
        None,
        vec![],
        Timestamp::now(),
    )
    .unwrap();
    bc.pair_open(&inv.token().to_b64u(), token_expiry(&inv), 1)
        .await
        .unwrap();
    let payload = inv.payload().clone();
    let a_ui = ScriptUi::fixed(Decision::Match);
    let script = async {
        let mut state = ReceiverState::default();
        let req = next_pairing(&mut bc, &b, kind::INVITER_FROM_ANYONE, &mut state).await;
        let InviterEvent::SendNonce { peer, enc_pk, body } = inv
            .handle(&req.header.from, &req.payload, Timestamp::now())
            .unwrap()
        else {
            panic!("expected a nonce")
        };
        push(
            &mut bc,
            &b,
            (&peer, &enc_pk),
            1,
            kind::NONCE,
            body.to_body(),
            None,
        )
        .await
        .unwrap();
    };
    let ((), ap) = tokio::join!(script, join(payload, &mut ac, a.as_device(), &a_ui, &o));
    assert!(matches!(ap, Err(PairError::LinkExpiredOrUsed)), "{ap:?}");
    assert!(
        a_ui.shown().is_empty(),
        "no words without an accepted reveal"
    );
    assert!(ac.peers_list().await.unwrap().is_empty());
}

/// A scripted inviter whose accept names someone other than the link's
/// name: the joiner aborts.
#[tokio::test]
async fn an_accept_with_another_name_is_refused() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let mut ac = a.connect(&relay).await;
    let o = opts(10_000);
    let mut inv = Invitation::new(
        &b.id.device,
        b.id.enc_keys.current_statement(),
        &relay.url(),
        Some("B".into()),
        vec![],
        Timestamp::now(),
    )
    .unwrap();
    bc.pair_open(&inv.token().to_b64u(), token_expiry(&inv), 5)
        .await
        .unwrap();
    let payload = inv.payload().clone();
    let a_ui = ScriptUi::fixed(Decision::Match);
    let script = async {
        let mut state = ReceiverState::default();
        let req = next_pairing(&mut bc, &b, kind::INVITER_FROM_ANYONE, &mut state).await;
        let InviterEvent::SendNonce { peer, enc_pk, body } = inv
            .handle(&req.header.from, &req.payload, Timestamp::now())
            .unwrap()
        else {
            panic!()
        };
        push(
            &mut bc,
            &b,
            (&peer, &enc_pk),
            1,
            kind::NONCE,
            body.to_body(),
            None,
        )
        .await
        .unwrap();
        let rev = next_pairing(&mut bc, &b, kind::INVITER_FROM_JOINER, &mut state).await;
        inv.handle(&rev.header.from, &rev.payload, Timestamp::now())
            .unwrap();
        let mut accept = inv.accept().unwrap();
        accept.name = Some("Someone else".into());
        bc.peers_allow(&peer).await.unwrap();
        push(
            &mut bc,
            &b,
            (&peer, &enc_pk),
            2,
            kind::ACCEPT,
            accept.to_body(),
            None,
        )
        .await
        .unwrap();
        state
    };
    let (mut state, ap) = tokio::join!(script, join(payload, &mut ac, a.as_device(), &a_ui, &o));
    assert!(
        matches!(ap, Err(PairError::Pairing(PairingError::NameMismatch))),
        "{ap:?}"
    );
    assert!(a_ui.persisted.lock().unwrap().is_empty());
    // The inviter is told (it would otherwise wait out its window).
    let told = tokio::time::timeout(
        Duration::from_secs(5),
        next_pairing(&mut bc, &b, kind::INVITER_FROM_ACCEPTED, &mut state),
    )
    .await
    .expect("a decline reaches B");
    assert_eq!(told.payload.kind, kind::DECLINE);
}

/// A TCP proxy to `upstream` that passes bytes both ways until `frozen` is
/// set. After that it drops every byte it reads and keeps the sockets open
/// (a relay that answered hello and auth and then went silent), or, when
/// `lag` is not zero, passes each chunk on after `lag` (a slow relay).
fn freezable_proxy(
    upstream: std::net::SocketAddr,
    frozen: Arc<AtomicBool>,
    lag: Duration,
) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((down, _)) = listener.accept().await else {
                return;
            };
            let Ok(up) = tokio::net::TcpStream::connect(upstream).await else {
                continue;
            };
            let (mut dr, mut dw) = down.into_split();
            let (mut ur, mut uw) = up.into_split();
            let (f1, f2) = (Arc::clone(&frozen), Arc::clone(&frozen));
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let Ok(n) = dr.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    if f1.load(Ordering::SeqCst) {
                        if lag.is_zero() {
                            continue;
                        }
                        tokio::time::sleep(lag).await;
                    }
                    if uw.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let Ok(n) = ur.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    if f2.load(Ordering::SeqCst) {
                        if lag.is_zero() {
                            continue;
                        }
                        tokio::time::sleep(lag).await;
                    }
                    if dw.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// Connect `dev` to the relay through a proxy that can be frozen.
async fn connect_via_proxy(
    dev: &Dev,
    relay: &Relay,
    frozen: Arc<AtomicBool>,
    lag: Duration,
) -> Client {
    let proxy = freezable_proxy(relay.running.local_addr(), frozen, lag);
    let url = format!("ws://127.0.0.1:{}/v1/ws", proxy.port());
    let copts = ClientOptions {
        relay_id: Some("127.0.0.1".to_owned()),
        ..relay.opts(Mode::Push)
    };
    Client::connect(&url, dev.id.device.signing_key(), &copts)
        .await
        .expect("auth succeeds")
        .0
}

/// A short cleanup limit, so the tests below end in about a second.
const CLEANUP: Duration = Duration::from_millis(400);

/// How the #329 wiring tests end: the cancelling side's result and how
/// long `run` or `join` took after the cancel.
struct Frozen {
    out: Result<(), PairError>,
    elapsed: Duration,
    /// The inviter's allowlist still has the joiner.
    inviter_lists_joiner: bool,
    /// The joiner's allowlist still has the inviter.
    joiner_lists_inviter: bool,
    /// A third device cannot use the link any more.
    link_closed: bool,
}

/// #329 wiring: the relay goes silent once the words are on screen and one
/// side's user cancels. That side (`inviter_side` says which; its link to
/// the relay goes through the frozen proxy) must return shortly after the
/// cancel: the `pair.decline`, the allowlist removal, the token close and
/// the ack of a held accept each give up at the shared cleanup limit.
/// With `match_first` the inviter's user taps Match before the freeze, so
/// the inviter has allowed the joiner and the joiner holds the accept.
/// (Without the bounds the calls never return and the outer 10 s limit
/// fails the test.)
async fn cancel_on_a_silent_relay(
    inviter_side: bool,
    match_first: bool,
    lag: Duration,
    cleanup: Duration,
    floor: Duration,
) -> Frozen {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let frozen = Arc::new(AtomicBool::new(false));
    // The third device is connected up front, so its try at the link comes
    // right after the cleanup.
    let c = Dev::new("C");
    let mut cc = c.connect(&relay).await;
    let (mut bc, mut ac) = if inviter_side {
        (
            connect_via_proxy(&b, &relay, Arc::clone(&frozen), lag).await,
            a.connect(&relay).await,
        )
    } else {
        (
            b.connect(&relay).await,
            connect_via_proxy(&a, &relay, Arc::clone(&frozen), lag).await,
        )
    };
    let o = Options {
        cleanup_timeout: cleanup,
        cleanup_floor: floor,
        ..opts(60_000)
    };
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let payload2 = PairingPayload::parse_link(&inviter.link()).unwrap();
    let (b_ui, tx_b) = ScriptUi::scripted();
    let (a_ui, _tx_a) = ScriptUi::scripted();
    let (done, other_stop) = (tokio::sync::Notify::new(), tokio::sync::Notify::new());
    let cancelling = if inviter_side { &b_ui } else { &a_ui };
    let script = async {
        wait_for(|| !b_ui.shown().is_empty() && !a_ui.shown().is_empty()).await;
        if match_first {
            tx_b.send(Decision::Match).unwrap();
            // Wait until the inviter has allowed the joiner and the accept
            // is stored for the joiner (the real condition), then a short
            // margin for the relay's answer to the inviter's push to be
            // on its way before the freeze (the freeze comes after it,
            // so this test covers the cleanup only).
            wait_for(|| {
                allows(&relay, &b, &a)
                    && relay
                        .mailbox
                        .count(&a.device_id(), Timestamp::now().unix_millis())
                        .unwrap()
                        == 1
            })
            .await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        frozen.store(true, Ordering::SeqCst);
        let start = std::time::Instant::now();
        cancelling.cancel.notify_one();
        done.notified().await;
        start.elapsed()
    };
    let inviter_fut = async {
        if inviter_side {
            let out = inviter
                .run(&mut bc, b.as_device(), &b_ui, &o)
                .await
                .map(|_| ());
            done.notify_one();
            other_stop.notify_one();
            Some(out)
        } else {
            tokio::select! {
                _ = inviter.run(&mut bc, b.as_device(), &b_ui, &o) => {}
                () = other_stop.notified() => {}
            }
            None
        }
    };
    let joiner_fut = async {
        if inviter_side {
            tokio::select! {
                _ = join(payload, &mut ac, a.as_device(), &a_ui, &o) => {}
                () = other_stop.notified() => {}
            }
            None
        } else {
            let out = join(payload, &mut ac, a.as_device(), &a_ui, &o)
                .await
                .map(|_| ());
            done.notify_one();
            other_stop.notify_one();
            Some(out)
        }
    };
    let (elapsed, i, j) = Box::pin(tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(script, inviter_fut, joiner_fut)
    }))
    .await
    .expect("returned after the cancel");
    let (b_dev, a_dev) = (b.device_id(), a.device_id());
    let inviter_lists_joiner = relay.mailbox.is_peer(&b_dev, &a_dev).unwrap();
    let joiner_lists_inviter = relay.mailbox.is_peer(&a_dev, &b_dev).unwrap();
    // A third device tries the link: a closed token refuses it at once.
    let tried = tokio::time::timeout(
        Duration::from_secs(2),
        join(
            payload2,
            &mut cc,
            c.as_device(),
            &ScriptUi::fixed(Decision::Cancel),
            &opts(2_000),
        ),
    )
    .await;
    let link_closed = matches!(tried, Ok(Err(PairError::LinkExpiredOrUsed)));
    Frozen {
        out: i.or(j).expect("the cancelling side finished"),
        elapsed,
        inviter_lists_joiner,
        joiner_lists_inviter,
        link_closed,
    }
}

fn assert_cancelled_shortly(f: &Frozen, removal_fails: bool) {
    if removal_fails {
        // The inviter could not take the joiner off its allowlist in time,
        // so it reports the leftover peer, with the cancel as the cause.
        let Err(PairError::CleanupNeeded { error, .. }) = &f.out else {
            panic!("{:?}", f.out);
        };
        assert!(matches!(**error, PairError::Cancelled), "{error:?}");
    } else {
        assert!(matches!(f.out, Err(PairError::Cancelled)), "{:?}", f.out);
    }
    // The freeze took effect (a call waited for the limit) ...
    assert!(f.elapsed >= CLEANUP, "{:?}", f.elapsed);
    // ... and the shared limit, not one per call, bounded the cleanup.
    assert!(f.elapsed < Duration::from_secs(5), "{:?}", f.elapsed);
}

#[tokio::test]
async fn an_inviter_cancel_on_a_silent_relay_returns_shortly() {
    assert_cancelled_shortly(
        &Box::pin(cancel_on_a_silent_relay(
            true,
            false,
            Duration::ZERO,
            CLEANUP,
            CLEANUP,
        ))
        .await,
        false,
    );
}

#[tokio::test]
async fn an_inviter_cancel_after_match_on_a_silent_relay_returns_shortly() {
    assert_cancelled_shortly(
        &Box::pin(cancel_on_a_silent_relay(
            true,
            true,
            Duration::ZERO,
            CLEANUP,
            CLEANUP,
        ))
        .await,
        true,
    );
}

#[tokio::test]
async fn a_joiner_cancel_on_a_silent_relay_returns_shortly() {
    assert_cancelled_shortly(
        &Box::pin(cancel_on_a_silent_relay(
            false,
            false,
            Duration::ZERO,
            CLEANUP,
            CLEANUP,
        ))
        .await,
        false,
    );
}

#[tokio::test]
async fn a_joiner_cancel_holding_the_accept_on_a_silent_relay_returns_shortly() {
    assert_cancelled_shortly(
        &Box::pin(cancel_on_a_silent_relay(
            false,
            true,
            Duration::ZERO,
            CLEANUP,
            CLEANUP,
        ))
        .await,
        false,
    );
}

/// #332 wiring: the inviter's clock is about 890 s behind the relay's, so
/// the link (15 minutes by that clock) outlives the relay's token by about
/// 10 s. With no joiner, the session ends `TimedOut` at the token's end,
/// not at the link's (the old code waited the full 900 s).
#[tokio::test]
async fn a_slow_clock_does_not_outlive_the_relay_token() {
    let relay = Relay::start().await;
    let b = Dev::new("B");
    let mut bc = b.connect(&relay).await;
    let o = Options {
        now: Arc::new(|| Timestamp::now().plus_seconds(-890)),
        keepalive: Duration::from_millis(200),
        ..opts(60_000)
    };
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let b_ui = ScriptUi::fixed(Decision::Match);
    let start = std::time::Instant::now();
    let out = tokio::time::timeout(
        Duration::from_secs(30),
        inviter.run(&mut bc, b.as_device(), &b_ui, &o),
    )
    .await
    .expect("ended at the token's end");
    let took = start.elapsed();
    assert!(matches!(out, Err(PairError::TimedOut)), "{out:?}");
    assert!(took < Duration::from_secs(20), "{took:?}");
}

/// #329 floor: a slow but answering relay (0.4 s each way, so a call takes
/// 0.8 s) and a 1.5 s shared budget with a 1.5 s floor. The decline uses
/// 0.8 s; the removal and the token close then have less than a call takes
/// left (or nothing), and only the floor lets them finish. Checked right
/// after the return: a request given up on is applied by the relay 0.4 s
/// later, so only an answered one shows.
const SLOW: Duration = Duration::from_millis(400);
const SLOW_BUDGET: Duration = Duration::from_millis(1_500);

#[tokio::test]
async fn an_inviter_on_a_slow_relay_still_removes_the_joiner_and_closes_the_token() {
    let f = Box::pin(cancel_on_a_silent_relay(
        true,
        true,
        SLOW,
        SLOW_BUDGET,
        SLOW_BUDGET,
    ))
    .await;
    assert!(matches!(f.out, Err(PairError::Cancelled)), "{:?}", f.out);
    assert!(!f.inviter_lists_joiner);
    assert!(f.link_closed);
}

/// An inviter that cancels without Match on a slow relay still closes the
/// token. (This does not pin the token-close floor: the test passes without
/// it, so that floor has no test of its own.)
#[tokio::test]
async fn an_inviter_cancel_without_match_on_a_slow_relay_closes_the_token() {
    let f = Box::pin(cancel_on_a_silent_relay(
        true,
        false,
        SLOW,
        SLOW_BUDGET,
        SLOW_BUDGET,
    ))
    .await;
    assert!(matches!(f.out, Err(PairError::Cancelled)), "{:?}", f.out);
    assert!(f.link_closed);
}

/// The joiner's removal of the inviter shares the deadline and has the same
/// floor: after the decline and the ack have used the budget it still goes
/// through.
#[tokio::test]
async fn a_joiner_on_a_slow_relay_still_removes_the_inviter() {
    let f = Box::pin(cancel_on_a_silent_relay(
        false,
        true,
        SLOW,
        SLOW_BUDGET,
        SLOW_BUDGET,
    ))
    .await;
    assert!(matches!(f.out, Err(PairError::Cancelled)), "{:?}", f.out);
    assert!(!f.joiner_lists_inviter);
}

/// The cleanup shares one budget: a silent relay, a 1 s budget and a 0.1 s
/// floor end in about 1.2 s (decline, then the two floors), where a fresh
/// budget per call would take 3 s.
#[tokio::test]
async fn the_cleanup_shares_one_budget_not_one_per_call() {
    let f = Box::pin(cancel_on_a_silent_relay(
        true,
        true,
        Duration::ZERO,
        Duration::from_secs(1),
        Duration::from_millis(100),
    ))
    .await;
    assert!(f.elapsed >= Duration::from_secs(1), "{:?}", f.elapsed);
    assert!(f.elapsed < Duration::from_millis(2_000), "{:?}", f.elapsed);
}

/// The floor never exceeds `cleanup_timeout`: with a 0.2 s budget and a
/// 5 s floor the cleanup still ends in about 0.6 s.
#[tokio::test]
async fn the_floor_is_capped_at_the_cleanup_timeout() {
    let f = Box::pin(cancel_on_a_silent_relay(
        true,
        true,
        Duration::ZERO,
        Duration::from_millis(200),
        Duration::from_secs(5),
    ))
    .await;
    assert!(f.elapsed < Duration::from_millis(2_000), "{:?}", f.elapsed);
}

// #585: the relay calls inside a live session are bounded and end at the
// user's cancel (the relay goes silent right before the call).

/// A short call limit, so the tests below end in about a second.
const CALL: Duration = Duration::from_millis(300);

/// The inviter's user taps Match while the relay is silent (the proxy of the
/// inviter's link freezes once the words are on screen). With `cancel`, the
/// user cancels 100 ms later and the call limit is long, so only the cancel
/// can end the wait; without it, the call limit does. The inviter's result
/// and how long `run` took after the tap.
async fn match_on_a_silent_relay(cancel: bool) -> (Result<(), PairError>, Duration) {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let frozen = Arc::new(AtomicBool::new(false));
    let mut bc = connect_via_proxy(&b, &relay, Arc::clone(&frozen), Duration::ZERO).await;
    let mut ac = a.connect(&relay).await;
    let o = Options {
        call_limit: if cancel { Duration::from_mins(5) } else { CALL },
        cleanup_timeout: CLEANUP,
        cleanup_floor: CLEANUP,
        ..opts(60_000)
    };
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let (b_ui, tx_b) = ScriptUi::scripted();
    let (a_ui, _tx_a) = ScriptUi::scripted();
    let stop_joiner = tokio::sync::Notify::new();
    let script = async {
        wait_for(|| !b_ui.shown().is_empty() && !a_ui.shown().is_empty()).await;
        frozen.store(true, Ordering::SeqCst);
        let start = std::time::Instant::now();
        tx_b.send(Decision::Match).unwrap();
        if cancel {
            tokio::time::sleep(Duration::from_millis(100)).await;
            b_ui.cancel.notify_one();
        }
        start
    };
    let inviter_fut = async {
        let out = inviter
            .run(&mut bc, b.as_device(), &b_ui, &o)
            .await
            .map(|_| ());
        let done = std::time::Instant::now();
        stop_joiner.notify_one();
        (out, done)
    };
    let joiner_fut = async {
        tokio::select! {
            _ = join(payload, &mut ac, a.as_device(), &a_ui, &o) => {}
            () = stop_joiner.notified() => {}
        }
    };
    let (start, (out, done), ()) = Box::pin(tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(script, inviter_fut, joiner_fut)
    }))
    .await
    .expect("the inviter returned");
    (out, done.duration_since(start))
}

#[tokio::test]
async fn an_inviters_match_on_a_silent_relay_ends_at_the_call_limit() {
    let (out, elapsed) = match_on_a_silent_relay(false).await;
    // The token close and the allow each give up. The joiner was noted
    // before the allow, so `run` tried to take it off the allowlist and
    // (the relay being silent) reports it, with the stalled call as the
    // cause.
    let Err(PairError::CleanupNeeded { error, .. }) = &out else {
        panic!("{out:?}");
    };
    assert!(
        matches!(**error, PairError::Relay(ClientError::Timeout(_))),
        "{out:?}"
    );
    assert!(elapsed >= CALL, "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(8), "{elapsed:?}");
}

#[tokio::test]
async fn a_cancel_during_the_inviters_match_on_a_silent_relay_ends_the_wait() {
    // The call limit is 5 minutes: only the cancel can end the wait.
    let (out, elapsed) = match_on_a_silent_relay(true).await;
    let cause = match &out {
        Err(PairError::CleanupNeeded { error, .. }) => &**error,
        Err(e) => e,
        Ok(()) => panic!("paired"),
    };
    assert!(matches!(cause, PairError::Cancelled), "{out:?}");
    assert!(elapsed < Duration::from_secs(8), "{elapsed:?}");
}

/// The joiner's link to the relay goes silent before it joins: its
/// `peers.allow` and request push are the calls that stall. With `cancel`,
/// the user cancels 100 ms in (long call limit); the result and how long
/// `join` took. The relay took nothing here, so the allowlist is not
/// checked: see `a_joiner_whose_request_fails_takes_the_inviter_off_its_allowlist`.
async fn join_on_a_silent_relay(cancel: bool) -> (Result<(), PairError>, Duration) {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let frozen = Arc::new(AtomicBool::new(false));
    let mut bc = b.connect(&relay).await;
    let mut ac = connect_via_proxy(&a, &relay, Arc::clone(&frozen), Duration::ZERO).await;
    let o = Options {
        call_limit: if cancel { Duration::from_mins(5) } else { CALL },
        cleanup_timeout: CLEANUP,
        cleanup_floor: CLEANUP,
        ..opts(60_000)
    };
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let (a_ui, _tx_a) = ScriptUi::scripted();
    frozen.store(true, Ordering::SeqCst);
    let start = std::time::Instant::now();
    let script = async {
        if cancel {
            tokio::time::sleep(Duration::from_millis(100)).await;
            a_ui.cancel.notify_one();
        }
    };
    let (out, ()) = Box::pin(tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            async {
                join(payload, &mut ac, a.as_device(), &a_ui, &o)
                    .await
                    .map(|_| ())
            },
            script
        )
    }))
    .await
    .expect("the joiner returned");
    (out, start.elapsed())
}

#[tokio::test]
async fn a_joiner_on_a_silent_relay_gives_up_at_the_call_limit() {
    let (out, elapsed) = join_on_a_silent_relay(false).await;
    assert!(
        matches!(out, Err(PairError::Relay(ClientError::Timeout(_)))),
        "{out:?}"
    );
    assert!(elapsed >= CALL, "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(8), "{elapsed:?}");
}

#[tokio::test]
async fn a_joiners_cancel_on_a_silent_relay_ends_its_first_calls() {
    let (out, elapsed) = join_on_a_silent_relay(true).await;
    assert!(matches!(out, Err(PairError::Cancelled)), "{out:?}");
    assert!(elapsed < Duration::from_secs(8), "{elapsed:?}");
}

// Review of #806: what stands once the pair is saved, and the allowlist after
// a stalled call.

/// The pair stands whichever way its last calls end. `via_proxy` is the
/// side whose link to the relay goes silent as it saves the pair (`persist`
/// freezes it); the other side is on a direct link. The inviter's result,
/// the joiner's, and how long the joiner took.
async fn pair_then_freeze_in_persist(
    freeze_inviter: bool,
) -> (
    Result<Paired, PairError>,
    Result<Paired, PairError>,
    Duration,
) {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let frozen = Arc::new(AtomicBool::new(false));
    let (mut bc, mut ac) = if freeze_inviter {
        (
            connect_via_proxy(&b, &relay, Arc::clone(&frozen), Duration::ZERO).await,
            a.connect(&relay).await,
        )
    } else {
        (
            b.connect(&relay).await,
            connect_via_proxy(&a, &relay, Arc::clone(&frozen), Duration::ZERO).await,
        )
    };
    let o = Options {
        call_limit: CALL,
        cleanup_timeout: CLEANUP,
        cleanup_floor: CLEANUP,
        ..opts(1_500)
    };
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let (mut b_ui, mut a_ui) = (
        ScriptUi::fixed(Decision::Match),
        ScriptUi::fixed(Decision::Match),
    );
    let f = Arc::clone(&frozen);
    let hook: Hook = Box::new(move || f.store(true, Ordering::SeqCst));
    if freeze_inviter {
        b_ui.on_persist = Some(hook);
    } else {
        a_ui.on_persist = Some(hook);
    }
    let start = std::time::Instant::now();
    let (bp, ap) = Box::pin(tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(inviter.run(&mut bc, b.as_device(), &b_ui, &o), async {
            let r = join(payload, &mut ac, a.as_device(), &a_ui, &o).await;
            (r, start.elapsed())
        },)
    }))
    .await
    .expect("both sides returned");
    (bp, ap.0, ap.1)
}

/// Issue scenario 2: the relay goes silent as the joiner saves the pair, so
/// its `pair.confirm` push cannot be answered. `join` returns the saved pair
/// at the call limit instead of hanging (the inviter, never getting the
/// confirm, times out).
#[tokio::test]
async fn a_joiners_confirm_push_on_a_silent_relay_ends_at_the_call_limit() {
    let (bp, ap, elapsed) = Box::pin(pair_then_freeze_in_persist(false)).await;
    assert!(ap.is_ok(), "the saved pair stands: {ap:?}");
    assert!(elapsed >= CALL, "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(8), "{elapsed:?}");
    assert!(matches!(bp, Err(PairError::TimedOut)), "{bp:?}");
}

/// The inviter's ack of the confirm cannot be answered once the pair is
/// saved: the pair stands (it is not reported as an error).
#[tokio::test]
async fn an_inviters_failed_ack_after_saving_the_pair_keeps_the_pair() {
    let (bp, ap, _) = Box::pin(pair_then_freeze_in_persist(true)).await;
    assert!(bp.is_ok(), "the saved pair stands: {bp:?}");
    assert!(ap.is_ok(), "{ap:?}");
}

/// The joiner's user cancels while the pair is being saved: the confirm still
/// goes out, and both sides end paired (as before #585).
#[tokio::test]
async fn a_joiners_cancel_inside_persist_still_sends_the_confirm() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let mut ac = a.connect(&relay).await;
    let o = opts(10_000);
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let b_ui = ScriptUi::fixed(Decision::Match);
    let mut a_ui = ScriptUi::fixed(Decision::Match);
    let cancel = Arc::clone(&a_ui.cancel);
    a_ui.on_persist = Some(Box::new(move || cancel.notify_one()));
    let (bp, ap) = tokio::join!(
        inviter.run(&mut bc, b.as_device(), &b_ui, &o),
        join(payload, &mut ac, a.as_device(), &a_ui, &o),
    );
    assert_eq!(a_ui.persisted(), 1);
    let ap = ap.expect("the joiner's saved pair stands");
    let bp = bp.expect("the inviter got the confirm");
    assert_eq!(ap.record.device_id, b.device_id());
    assert_eq!(bp.record.device_id, a.device_id());
    assert!(allows(&relay, &a, &b) && allows(&relay, &b, &a));
}

/// A TCP proxy to `upstream` that passes everything at once until `armed`
/// is set; the first chunk the relay sends after that (the answer to the
/// call the test is waiting for) is passed on at once too, and from then on
/// every chunk, both ways, takes `lag`. The slowdown starts before that
/// answer is written, so the client cannot send its next call ahead of it.
fn slow_after_next_answer_proxy(
    upstream: std::net::SocketAddr,
    armed: Arc<AtomicBool>,
    lag: Duration,
) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((down, _)) = listener.accept().await else {
                return;
            };
            let Ok(up) = tokio::net::TcpStream::connect(upstream).await else {
                continue;
            };
            let slow = Arc::new(AtomicBool::new(false));
            let (mut dr, mut dw) = down.into_split();
            let (mut ur, mut uw) = up.into_split();
            let (slow1, slow2, armed2) = (Arc::clone(&slow), Arc::clone(&slow), Arc::clone(&armed));
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let Ok(n) = dr.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    if slow1.load(Ordering::SeqCst) {
                        tokio::time::sleep(lag).await;
                    }
                    if uw.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let Ok(n) = ur.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    if slow2.load(Ordering::SeqCst) {
                        tokio::time::sleep(lag).await;
                    } else if armed2.load(Ordering::SeqCst) {
                        slow2.store(true, Ordering::SeqCst);
                    }
                    if dw.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// A call that fails after the joiner allowed the inviter (here: the link
/// turns slow right after the allow was answered, so the request push times
/// out at the call limit) takes the inviter off the joiner's allowlist
/// again, whatever the error was: the removal that follows (under the long
/// cleanup budget) is answered on the slow link. Deterministic: the proxy
/// itself starts the slowdown, ahead of the allow's answer.
#[tokio::test]
async fn a_joiner_whose_request_fails_takes_the_inviter_off_its_allowlist() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let armed = Arc::new(AtomicBool::new(false));
    let mut bc = b.connect(&relay).await;
    let proxy = slow_after_next_answer_proxy(
        relay.running.local_addr(),
        Arc::clone(&armed),
        Duration::from_millis(500),
    );
    let url = format!("ws://127.0.0.1:{}/v1/ws", proxy.port());
    let copts = ClientOptions {
        relay_id: Some("127.0.0.1".to_owned()),
        ..relay.opts(Mode::Push)
    };
    let mut ac = Client::connect(&url, a.id.device.signing_key(), &copts)
        .await
        .expect("auth succeeds")
        .0;
    let o = Options {
        call_limit: Duration::from_millis(200),
        cleanup_timeout: Duration::from_secs(3),
        cleanup_floor: Duration::from_secs(3),
        ..opts(60_000)
    };
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let (a_ui, _tx) = ScriptUi::scripted();
    armed.store(true, Ordering::SeqCst);
    let out = Box::pin(tokio::time::timeout(
        Duration::from_secs(10),
        join(payload, &mut ac, a.as_device(), &a_ui, &o),
    ))
    .await
    .expect("the joiner returned");
    assert!(
        matches!(out, Err(PairError::Relay(ClientError::Timeout(_)))),
        "{:?}",
        out.err()
    );
    // The removal is on its way through the slow link.
    wait_for(|| !allows(&relay, &a, &b)).await;
}

// #333, second part: what the session does when a call fails or the user
// cancels while the pair is nearly done.

/// A TCP proxy to `upstream` that counts the chunks the client sends once
/// `count` is non-zero and drops the one that brings it to 1 (setting
/// `dropped`): `count` 3 drops the third chunk after it was set. Everything
/// else passes. While `hold` is set it keeps what the relay sends that has
/// `marker` (the text of a `deliver` frame: receipts and answers don't) in a
/// buffer and passes it on in one write once `hold` is cleared; `buffered`
/// is set once the buffer holds one. `release`, if given, is set right after
/// the held bytes are written (no await between), so a test can order an
/// event right after the delivery without racing the proxy's own wake-ups.
fn chunk_proxy(
    upstream: std::net::SocketAddr,
    count: Arc<std::sync::atomic::AtomicUsize>,
    dropped: Arc<AtomicBool>,
    hold: Arc<AtomicBool>,
    buffered: Arc<std::sync::atomic::AtomicUsize>,
    marker: String,
    release: Option<Arc<AtomicBool>>,
) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((down, _)) = listener.accept().await else {
                return;
            };
            let Ok(up) = tokio::net::TcpStream::connect(upstream).await else {
                continue;
            };
            let (mut dr, mut dw) = down.into_split();
            let (mut ur, mut uw) = up.into_split();
            let release = release.clone();
            let (count, dropped, hold, buffered) = (
                Arc::clone(&count),
                Arc::clone(&dropped),
                Arc::clone(&hold),
                Arc::clone(&buffered),
            );
            let marker = marker.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let Ok(n) = dr.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let c = count.load(Ordering::SeqCst);
                    if c > 0 {
                        count.store(c - 1, Ordering::SeqCst);
                        if c == 1 {
                            dropped.store(true, Ordering::SeqCst);
                            continue;
                        }
                    }
                    if uw.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut pending: Vec<u8> = Vec::new();
                loop {
                    if !hold.load(Ordering::SeqCst) && !pending.is_empty() {
                        if let Some(f) = &release {
                            // Let every task that is already woken run first,
                            // then write and set the flag with no await
                            // between: on this runtime nothing runs in
                            // between, so the session sees the flag and the
                            // delivery in the same poll. The flag is set
                            // after the write, so if the write has to wait
                            // (a full socket) the session gets the delivery
                            // first and never the flag alone.
                            for _ in 0..4 {
                                tokio::task::yield_now().await;
                            }
                            while !pending.is_empty() {
                                match dw.try_write(&pending) {
                                    Ok(n) => {
                                        pending.drain(..n);
                                    }
                                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                        break;
                                    }
                                    Err(_) => return,
                                }
                            }
                            if dw.write_all(&pending).await.is_err() {
                                return;
                            }
                            pending.clear();
                            f.store(true, Ordering::SeqCst);
                        } else {
                            if dw.write_all(&pending).await.is_err() {
                                return;
                            }
                            pending.clear();
                        }
                    }
                    tokio::select! {
                        r = ur.read(&mut buf) => {
                            let Ok(n) = r else { return };
                            if n == 0 {
                                return;
                            }
                            // Held: only what has the marker (a delivery);
                            // an answer to a call passes, so that a call of
                            // the session in flight when the hold began is
                            // not held back with it.
                            let has_marker = !marker.is_empty()
                                && buf[..n]
                                    .windows(marker.len())
                                    .any(|w| w == marker.as_bytes());
                            if hold.load(Ordering::SeqCst) && has_marker {
                                pending.extend_from_slice(&buf[..n]);
                                buffered.store(1, Ordering::SeqCst);
                            } else if dw.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                        () = tokio::time::sleep(Duration::from_millis(2)) => {}
                    }
                }
            });
        }
    });
    addr
}

/// A TCP proxy that, once `frozen` is set, drops what the client sends and
/// what the relay sends, and instead sends the client a WebSocket ping every
/// 20 ms: a relay that never answers but keeps the connection moving.
fn busy_but_silent_proxy(
    upstream: std::net::SocketAddr,
    frozen: Arc<AtomicBool>,
) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((down, _)) = listener.accept().await else {
                return;
            };
            let Ok(up) = tokio::net::TcpStream::connect(upstream).await else {
                continue;
            };
            let (mut dr, dw) = down.into_split();
            let (mut ur, mut uw) = up.into_split();
            let dw = Arc::new(tokio::sync::Mutex::new(dw));
            let (f1, f2, f3) = (
                Arc::clone(&frozen),
                Arc::clone(&frozen),
                Arc::clone(&frozen),
            );
            let (dw2, dw3) = (Arc::clone(&dw), Arc::clone(&dw));
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let Ok(n) = dr.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    if !f1.load(Ordering::SeqCst) && uw.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let Ok(n) = ur.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    if !f2.load(Ordering::SeqCst)
                        && dw2.lock().await.write_all(&buf[..n]).await.is_err()
                    {
                        return;
                    }
                }
            });
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    if f3.load(Ordering::SeqCst)
                        && dw3.lock().await.write_all(&[0x89, 0x00]).await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// A joiner whose own save fails after the inviter accepted: the inviter is
/// told at once (it does not wait out its window) and the held accept is
/// acked, so nothing is left in the joiner's mailbox.
#[tokio::test]
async fn a_joiner_whose_save_fails_declines_to_the_inviter_and_acks_the_accept() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let mut ac = a.connect(&relay).await;
    // B's window is long: only a decline can end it early.
    let bo = opts(60_000);
    let ao = opts(10_000);
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &bo)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let b_ui = ScriptUi::fixed(Decision::Match);
    let mut a_ui = ScriptUi::fixed(Decision::Match);
    a_ui.fail_persist = true;
    let (bp, ap) = Box::pin(tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            inviter.run(&mut bc, b.as_device(), &b_ui, &bo),
            join(payload, &mut ac, a.as_device(), &a_ui, &ao),
        )
    }))
    .await
    .expect("B did not wait out its window");
    assert!(matches!(ap, Err(PairError::Persist(_))), "{:?}", ap.err());
    assert!(matches!(bp, Err(PairError::Declined(_))), "{:?}", bp.err());
    let now = Timestamp::now().unix_millis();
    assert_eq!(relay.mailbox.count(&a.device_id(), now).unwrap(), 0);
    assert!(!allows(&relay, &a, &b), "A removed B again");
    assert!(!allows(&relay, &b, &a), "B removed A again");
}

/// A joiner whose call is lost (the relay never saw its ack of the nonce) and
/// whose user then cancels: the inviter is told with a `pair.decline`.
async fn a_joiner_cancels_with_the_nth_chunk_lost(lost: usize) {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (dropped, hold) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    let proxy = chunk_proxy(
        relay.running.local_addr(),
        Arc::clone(&count),
        Arc::clone(&dropped),
        hold,
        Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        String::new(),
        None,
    );
    let url = format!("ws://127.0.0.1:{}/v1/ws", proxy.port());
    let copts = ClientOptions {
        relay_id: Some("127.0.0.1".to_owned()),
        ..relay.opts(Mode::Push)
    };
    let mut ac = Client::connect(&url, a.id.device.signing_key(), &copts)
        .await
        .unwrap()
        .0;
    let bo = opts(60_000);
    let ao = Options {
        call_limit: Duration::from_mins(5),
        ..opts(60_000)
    };
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &bo)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let (b_ui, _tx_b) = ScriptUi::scripted();
    let (a_ui, _tx_a) = ScriptUi::scripted();
    // The joiner's chunks from here: the allow, the request push, then the
    // ack of B's nonce: the third is lost.
    count.store(lost, Ordering::SeqCst);
    let script = async {
        wait_for(|| dropped.load(Ordering::SeqCst)).await;
        a_ui.cancel.notify_one();
    };
    let (bp, ap, ()) = Box::pin(tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            inviter.run(&mut bc, b.as_device(), &b_ui, &bo),
            join(payload, &mut ac, a.as_device(), &a_ui, &ao),
            script
        )
    }))
    .await
    .expect("B did not wait out its window");
    assert!(matches!(ap, Err(PairError::Cancelled)), "{:?}", ap.err());
    assert!(matches!(bp, Err(PairError::Declined(_))), "{:?}", bp.err());
}

/// The joiner's `pair.confirm` on a relay that never answers but keeps the
/// connection moving ends at the hard cap (three call limits), not at twenty.
#[tokio::test]
async fn a_busy_but_silent_relay_cannot_hold_the_confirm_past_the_cap() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let frozen = Arc::new(AtomicBool::new(false));
    let mut bc = b.connect(&relay).await;
    let proxy = busy_but_silent_proxy(relay.running.local_addr(), Arc::clone(&frozen));
    let url = format!("ws://127.0.0.1:{}/v1/ws", proxy.port());
    let copts = ClientOptions {
        relay_id: Some("127.0.0.1".to_owned()),
        ..relay.opts(Mode::Push)
    };
    let mut ac = Client::connect(&url, a.id.device.signing_key(), &copts)
        .await
        .unwrap()
        .0;
    let limit = Duration::from_millis(150);
    let ao = Options {
        call_limit: limit,
        cleanup_timeout: CLEANUP,
        cleanup_floor: CLEANUP,
        ..opts(10_000)
    };
    let bo = opts(1_500);
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &bo)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let b_ui = ScriptUi::fixed(Decision::Match);
    let mut a_ui = ScriptUi::fixed(Decision::Match);
    let (f, started) = (Arc::clone(&frozen), Arc::new(std::sync::Mutex::new(None)));
    let s2 = Arc::clone(&started);
    a_ui.on_persist = Some(Box::new(move || {
        f.store(true, Ordering::SeqCst);
        *s2.lock().unwrap() = Some(std::time::Instant::now());
    }));
    let (_bp, (ap, ended)) = Box::pin(tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(inviter.run(&mut bc, b.as_device(), &b_ui, &bo), async {
            let r = join(payload, &mut ac, a.as_device(), &a_ui, &ao).await;
            (r, std::time::Instant::now())
        },)
    }))
    .await
    .expect("both returned");
    let took = ended.duration_since(started.lock().unwrap().expect("persisted"));
    assert!(ap.is_ok(), "the saved pair stands: {ap:?}");
    // Three limits (450 ms) at most plus slack; twenty would be 3 s.
    assert!(took >= limit, "{took:?}");
    assert!(took < limit * 17, "{took:?}");
}

/// The user cancels in the same wake-up in which the joiner's confirm
/// arrives: the confirm is already in the inviter's socket when the cancel
/// (a flag that wakes nobody) is set and the connection is let through, so
/// the session sees both in one poll. It opens and saves the confirm; it is
/// not dropped.
#[tokio::test]
async fn a_confirm_that_arrives_with_the_inviters_cancel_is_saved() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let hold = Arc::new(AtomicBool::new(false));
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dropped = Arc::new(AtomicBool::new(false));
    let buffered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // Set by the proxy right after it writes the held confirm: the cancel.
    let quiet = Arc::new(AtomicBool::new(false));
    let proxy = chunk_proxy(
        relay.running.local_addr(),
        count,
        dropped,
        Arc::clone(&hold),
        Arc::clone(&buffered),
        "\"op\":\"deliver\"".to_owned(),
        Some(Arc::clone(&quiet)),
    );
    let url = format!("ws://127.0.0.1:{}/v1/ws", proxy.port());
    let copts = ClientOptions {
        relay_id: Some("127.0.0.1".to_owned()),
        ..relay.opts(Mode::Push)
    };
    let mut bc = Client::connect(&url, b.id.device.signing_key(), &copts)
        .await
        .unwrap()
        .0;
    let mut ac = a.connect(&relay).await;
    let o = opts(10_000);
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let mut b_ui = ScriptUi::fixed(Decision::Match);
    b_ui.quiet_cancel = Some(Arc::clone(&quiet));
    let mut a_ui = ScriptUi::fixed(Decision::Match);
    // The joiner has saved its pair and is about to send the confirm: what
    // the relay sends B from here is held in the sockets.
    let h = Arc::clone(&hold);
    a_ui.on_persist = Some(Box::new(move || h.store(true, Ordering::SeqCst)));
    // The two sessions run in this task, and anything that wakes it polls
    // both: the cancel is set by a task of its own, once the joiner is done,
    // so that nothing but B's own connection wakes B's session after it.
    let joined = Arc::new(tokio::sync::Notify::new());
    let (j2, h2, buffered2) = (
        Arc::clone(&joined),
        Arc::clone(&hold),
        Arc::clone(&buffered),
    );
    let script = tokio::spawn(async move {
        // The relay has sent B a delivery, the confirm (the only one since
        // the hold began): the proxy holds it.
        wait_for(|| buffered2.load(Ordering::SeqCst) >= 1).await;
        j2.notified().await;
        // The connection is let through; the proxy sets the cancel (nothing
        // wakes B for it) right after it writes the delivery, which wakes B
        // with both there.
        h2.store(false, Ordering::SeqCst);
    });
    let (bp, ap) = tokio::join!(inviter.run(&mut bc, b.as_device(), &b_ui, &o), async {
        let r = join(payload, &mut ac, a.as_device(), &a_ui, &o).await;
        joined.notify_one();
        r
    },);
    script.await.unwrap();
    assert!(ap.is_ok(), "{:?}", ap.err());
    assert!(bp.is_ok(), "the inviter saved the confirm: {:?}", bp.err());
    assert_eq!(b_ui.persisted(), 1);
}

/// #333: the inviter's clock steps back 10 minutes between its `pair.accept`
/// and the `pair.remove` it sends when its save fails: the remove is sealed
/// no earlier than the accept, so the joiner (which compares it with the
/// accept's time) does not take it for a message of an earlier pair.
#[tokio::test]
async fn a_remove_is_sealed_no_earlier_than_the_accept_even_if_the_clock_steps_back() {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let mut bc = b.connect(&relay).await;
    let mut ac = a.connect(&relay).await;
    let back = Arc::new(AtomicI64::new(0));
    let clock = Arc::clone(&back);
    let bo = Options {
        now: Arc::new(move || {
            Timestamp::from_unix_millis(
                Timestamp::now().unix_millis() + clock.load(Ordering::SeqCst),
            )
        }),
        ..opts(5_000)
    };
    let ao = opts(5_000);
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &bo)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let mut b_ui = ScriptUi::fixed(Decision::Match);
    b_ui.fail_persist = true;
    let c2 = Arc::clone(&back);
    b_ui.on_persist = Some(Box::new(move || c2.store(-600_000, Ordering::SeqCst)));
    let a_ui = ScriptUi::fixed(Decision::Match);
    let (bp, ap) = tokio::join!(
        inviter.run(&mut bc, b.as_device(), &b_ui, &bo),
        join(payload, &mut ac, a.as_device(), &a_ui, &ao),
    );
    assert!(matches!(bp, Err(PairError::Persist(_))), "{:?}", bp.err());
    let accept_ts = ap.expect("the joiner saved").peer_paired_at_ms;
    let mut state = ReceiverState::default();
    let told = tokio::time::timeout(
        Duration::from_secs(5),
        next_pairing(&mut ac, &a, &["pair.remove"], &mut state),
    )
    .await
    .expect("a pair.remove reaches A");
    assert!(
        told.header.ts >= accept_ts,
        "remove sealed at {} before the accept at {accept_ts}",
        told.header.ts
    );
}

/// A TCP proxy that, once `flood` is set, drops what the relay sends and
/// writes bursts of `frame` (a WebSocket text frame) to the client without pause; the
/// client's own frames still go to the relay. `bursts` counts the bursts
/// written, so a test can act once the flood is really under way; `passed`
/// counts the answers to a push (they carry `duplicate`) passed on before the
/// flood, so a test can wait until the answer it expects has got through (a
/// call of the client still waiting for its answer when the flood begins is
/// ended by the flood itself: "the relay sent past the window").
fn flood_proxy(
    upstream: std::net::SocketAddr,
    flood: Arc<AtomicBool>,
    bursts: Arc<std::sync::atomic::AtomicUsize>,
    passed: Arc<std::sync::atomic::AtomicUsize>,
    frame: Vec<u8>,
) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((down, _)) = listener.accept().await else {
                return;
            };
            let Ok(up) = tokio::net::TcpStream::connect(upstream).await else {
                continue;
            };
            let (mut dr, dw) = down.into_split();
            let (mut ur, mut uw) = up.into_split();
            let dw = Arc::new(tokio::sync::Mutex::new(dw));
            let (f2, f3) = (Arc::clone(&flood), Arc::clone(&flood));
            let (dw2, dw3) = (Arc::clone(&dw), Arc::clone(&dw));
            let bursts = Arc::clone(&bursts);
            let passed2 = Arc::clone(&passed);
            // A burst per write, so that something is always waiting.
            let frame = frame.repeat(400);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let Ok(n) = dr.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 || uw.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let Ok(n) = ur.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    if !f2.load(Ordering::SeqCst) {
                        if dw2.lock().await.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                        // An answer to a push carries `duplicate`.
                        if buf[..n].windows(11).any(|w| w == b"\"duplicate\"") {
                            passed2.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                }
            });
            tokio::spawn(async move {
                loop {
                    // No pause: the socket always has frames waiting.
                    tokio::task::yield_now().await;
                    if f3.load(Ordering::SeqCst) {
                        if dw3.lock().await.write_all(&frame).await.is_err() {
                            return;
                        }
                        bursts.fetch_add(1, Ordering::SeqCst);
                    }
                }
            });
        }
    });
    addr
}

/// A WebSocket text frame (server to client, so unmasked) of `text`.
fn ws_text(text: &str) -> Vec<u8> {
    assert!(text.len() < 126);
    let mut f = vec![0x81, u8::try_from(text.len()).unwrap()];
    f.extend_from_slice(text.as_bytes());
    f
}

/// The inviter waits (for a joiner, or, with `accepted`, for the joiner's
/// confirm) and the relay floods it with `frame`s; the user cancels once
/// the proxy has written [`FLOOD_BURSTS`] bursts (no wall-clock margin: a
/// slow runner only makes the flood take longer). It ends at the cancel, not
/// at the session's deadline (#333).
const FLOOD_BURSTS: usize = 5;

/// Starvation: the inviter has not returned this long after the cancel's
/// flood began. Far past any honest finish (the drain after a cancel is 2 s
/// of items, the cleanup well under a second here), and wide enough for a
/// runner at a load of 200 on 16 cores, where the 3 worker threads get a
/// small share of the CPU. A flood that holds the cancel back for ever (the
/// bug) still ends here.
const FLOOD_STARVED: Duration = Duration::from_secs(120);

/// The most the cancel may take once made, same reason: a 15 s bound failed
/// on a loaded CI runner (the drain's 2 s limit is read only between items).
const FLOOD_CANCEL_WITHIN: Duration = Duration::from_secs(60);

async fn cancel_in_a_flood(
    frame: Vec<u8>,
    accepted: bool,
) -> (Result<Paired, PairError>, Duration) {
    let relay = Relay::start().await;
    let (b, a) = (Dev::new("B"), Dev::new("A"));
    let flood = Arc::new(AtomicBool::new(false));
    let bursts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let passed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let proxy = flood_proxy(
        relay.running.local_addr(),
        Arc::clone(&flood),
        Arc::clone(&bursts),
        Arc::clone(&passed),
        frame,
    );
    let url = format!("ws://127.0.0.1:{}/v1/ws", proxy.port());
    let copts = ClientOptions {
        relay_id: Some("127.0.0.1".to_owned()),
        ..relay.opts(Mode::Push)
    };
    let mut bc = Client::connect(&url, b.id.device.signing_key(), &copts)
        .await
        .unwrap()
        .0;
    let mut ac = a.connect(&relay).await;
    let o = Options {
        cleanup_timeout: CLEANUP,
        cleanup_floor: CLEANUP,
        ..opts(60_000)
    };
    let inviter = Inviter::open(&mut bc, b.as_device(), &relay.url(), &o)
        .await
        .unwrap();
    let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
    let (b_ui, tx_b) = ScriptUi::scripted();
    // The joiner never decides: B's accept stays unconfirmed.
    let (a_ui, _tx_a) = ScriptUi::scripted();
    let cancelled_at: Arc<std::sync::Mutex<Option<std::time::Instant>>> =
        Arc::new(std::sync::Mutex::new(None));
    let script = async {
        if accepted {
            wait_for(|| !b_ui.shown().is_empty() && !a_ui.shown().is_empty()).await;
            let before = passed.load(Ordering::SeqCst);
            tx_b.send(Decision::Match).unwrap();
            wait_for(|| {
                relay
                    .mailbox
                    .count(&a.device_id(), Timestamp::now().unix_millis())
                    .unwrap()
                    == 1
            })
            .await;
            // The relay's answer to B's push (the last call of B's here: after
            // the close and the allow) has reached B, so no call of B's is
            // waiting for an answer the flood would swallow.
            wait_for(|| passed.load(Ordering::SeqCst) > before).await;
        }
        flood.store(true, Ordering::SeqCst);
        // The user's cancel is made by a task of its own (the runtime has
        // several threads), once the flood has been written: the sessions
        // below run in this task, and a flood that keeps it busy must not
        // also keep the cancel from being made.
        let cancel = Arc::clone(&b_ui.cancel);
        let at = Arc::clone(&cancelled_at);
        let bursts = Arc::clone(&bursts);
        tokio::spawn(async move {
            while bursts.load(Ordering::SeqCst) < FLOOD_BURSTS {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            *at.lock().unwrap() = Some(std::time::Instant::now());
            cancel.notify_one();
        });
    };

    let stop_joiner = tokio::sync::Notify::new();
    let run = async {
        let r = inviter.run(&mut bc, b.as_device(), &b_ui, &o).await;
        let ended = std::time::Instant::now();
        stop_joiner.notify_one();
        (r, ended)
    };
    let joiner = async {
        if accepted {
            tokio::select! {
                _ = join(payload, &mut ac, a.as_device(), &a_ui, &o) => {}
                () = stop_joiner.notified() => {}
            }
        }
    };
    let ((out, ended), (), ()) = Box::pin(tokio::time::timeout(FLOOD_STARVED, async {
        tokio::join!(run, script, joiner)
    }))
    .await
    .expect("the inviter returned");
    let at = cancelled_at.lock().unwrap().unwrap_or_else(|| {
        panic!(
            "the cancel was made (the inviter ended first: {:?})",
            out.as_ref().err()
        )
    });
    (out, ended.duration_since(at))
}

#[tokio::test]
async fn a_joiners_cancel_inside_a_call_declines_to_the_inviter() {
    // The joiner's chunks: the allow, the request push, the ack of the nonce.
    a_joiner_cancels_with_the_nth_chunk_lost(3).await;
}

/// The same for the `pair.reveal` push (the fourth chunk): a cancel there
/// must not leave the inviter waiting for the reveal.
#[tokio::test]
async fn a_joiners_cancel_inside_the_reveal_push_declines_to_the_inviter() {
    a_joiner_cancels_with_the_nth_chunk_lost(4).await;
}

fn cancelled_or_cleanup(out: &Result<Paired, PairError>) -> bool {
    match out {
        Err(PairError::Cancelled) => true,
        Err(PairError::CleanupNeeded { error, .. }) => matches!(**error, PairError::Cancelled),
        _ => false,
    }
}

/// A relay that keeps sending well-formed receipts cannot hold the
/// inviter's cancel back (#333, 2d must not delay the cancel). A
/// multi-thread runtime, so that the proxy's writer runs while the session
/// reads: on one thread the flood never overlaps the session's polls and the
/// test passes without the fix.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_flood_of_receipts_does_not_hold_back_the_inviters_cancel() {
    let frame = ws_text(r#"{"op":"receipt","id":"x","to":"y","state":"delivered"}"#);
    let (out, took) = Box::pin(cancel_in_a_flood(frame, false)).await;
    assert!(cancelled_or_cleanup(&out), "{:?}", out.err());
    eprintln!("the cancel was answered after {took:?}");
    // The bound is generous (a slow runner); starvation shows as the
    // `FLOOD_STARVED` timeout in `cancel_in_a_flood`.
    assert!(took < FLOOD_CANCEL_WITHIN, "{took:?}");
}

/// The same, once the inviter accepted, with items that do not open (a
/// multi-thread runtime, for the reason above).
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_flood_of_items_that_do_not_open_does_not_hold_back_the_cancel() {
    let frame = ws_text(r#"{"op":"deliver","cursor":3,"env":{"h":{"v":1},"ct":"x","sig":"y"}}"#);
    let (out, took) = Box::pin(cancel_in_a_flood(frame, true)).await;
    assert!(cancelled_or_cleanup(&out), "{:?}", out.err());
    eprintln!("the cancel was answered after {took:?}");
    // The bound is generous (a slow runner); starvation shows as the
    // `FLOOD_STARVED` timeout in `cancel_in_a_flood`.
    assert!(took < FLOOD_CANCEL_WITHIN, "{took:?}");
}
