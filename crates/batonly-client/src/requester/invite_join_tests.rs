#![allow(clippy::assert_is_empty)]

//! The app's side of handshake 3 (C53): against an owner made with the
//! core's own functions (`check_request`, `CheckedRequest::accept`), so a
//! difference with the owner's connector shows here.

use batonly_core::crypto::{DeviceKey, EncKeyRing, EncKeyStatement, EncryptionSecret};
use batonly_core::envelope::{OpenContext, Payload, ReceiverState, SealParams, new_envelope_id};
use batonly_core::pairing::invite::{
    ACCEPT_TTL_SECS, DeclineReason, InviteLink, check_request, kind as invite_kind,
    owner_provisional,
};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay_client::client::ClientError;
use batonly_relay_client::frames::ErrorCode as RelayCode;
use serde_json::Value;

use super::{InviteJoinState, InviteRelay, refusal};
use crate::requester::tests::advance_clock;
use crate::requester::{Received, Requester};

const RELAY: &str = "wss://relay.batonly.ai/v1/ws";

struct Owner {
    key: DeviceKey,
    enc_seed: [u8; 32],
    statement: EncKeyStatement,
    link: InviteLink,
    seq: u64,
}

impl Owner {
    fn new(n: u8, name: Option<&str>) -> Self {
        let key = DeviceKey::from_seed(&[n; 32]);
        let enc_seed = [n.wrapping_add(100); 32];
        let enc = EncryptionSecret::from_bytes(enc_seed);
        let now = Timestamp::now();
        let statement = EncKeyStatement::sign(&key, &enc.public_key(), now);
        let link = InviteLink::create(
            RELAY,
            key.device_id(),
            enc.public_key(),
            name.map(str::to_owned),
            vec![],
            now,
        )
        .unwrap();
        Self {
            key,
            enc_seed,
            statement,
            link,
            seq: 0,
        }
    }

    fn id(&self) -> DeviceId {
        self.key.device_id()
    }

    fn text(&self) -> String {
        self.link.to_link().to_string()
    }

    /// Open the friend's request as the owner's connector does: from a
    /// device it has not admitted, `invite.request` only.
    fn open_request(&self, env: &Value) -> (DeviceId, serde_json::Map<String, Value>) {
        let ring = EncKeyRing::with_current(
            &self.key,
            EncryptionSecret::from_bytes(self.enc_seed),
            Timestamp::now(),
        );
        let bytes = serde_json::to_vec(env).unwrap();
        let state = ReceiverState::default();
        let o = batonly_core::envelope::open(
            &bytes,
            &OpenContext {
                me: &self.id(),
                keys: &ring,
                is_paired: &|_| false,
                provisional: &|_| owner_provisional(true),
                state: &state,
                now: Timestamp::now(),
            },
        )
        .unwrap();
        assert_eq!(o.payload.kind, invite_kind::REQUEST);
        assert_eq!(o.payload.seq, 1);
        (o.header.from, o.payload.body)
    }

    /// Seal `kind` with `body` to the friend.
    fn seal(&mut self, to: &Requester, kind: &str, body: serde_json::Map<String, Value>) -> Value {
        self.seq += 1;
        let pk = to
            .identity
            .enc_keys
            .current_statement()
            .public_key()
            .unwrap();
        let now = Timestamp::now();
        batonly_core::envelope::seal_payload(
            &SealParams {
                sender: &self.key,
                to: &to.device_id(),
                recipient_enc_pk: &pk,
                id: new_envelope_id(now).unwrap(),
                ts: u64::try_from(now.unix_millis()).unwrap(),
                // An accept's lifetime, so a test may read it a day later.
                ttl: ACCEPT_TTL_SECS,
            },
            &Payload::new(self.seq, kind, body),
        )
        .unwrap()
        .to_value()
    }

    /// The owner's accept for the request `env`.
    fn accept(&mut self, to: &Requester, env: &Value) -> Value {
        let (from, body) = self.open_request(env);
        let checked = check_request(&self.link, &from, &body, false, Timestamp::now()).unwrap();
        let accept = checked.accept(&self.link, &self.statement, vec![]).unwrap();
        self.seal(to, invite_kind::ACCEPT, accept.to_body())
    }

    fn decline(&mut self, to: &Requester, env: &Value, reason: DeclineReason) -> Value {
        let (from, body) = self.open_request(env);
        let checked = check_request(&self.link, &from, &body, false, Timestamp::now()).unwrap();
        self.seal(to, invite_kind::DECLINE, checked.decline(reason).to_body())
    }
}

/// A relay that records what it is asked and answers as told.
#[derive(Default)]
struct FakeRelay {
    allowed: Vec<DeviceId>,
    pushed: Vec<(Value, String)>,
    refuse_push: Option<RelayCode>,
}

#[allow(clippy::unused_async_trait_impl)] // the trait is async; the fake answers at once
impl InviteRelay for FakeRelay {
    async fn allow(&mut self, owner: &DeviceId) -> Result<(), ClientError> {
        self.allowed.push(owner.clone());
        Ok(())
    }

    async fn push_with_token(&mut self, env: &Value, token: &str) -> Result<(), ClientError> {
        if let Some(code) = self.refuse_push {
            return Err(ClientError::Relay {
                code,
                message: "no".into(),
                retry_after_ms: None,
            });
        }
        self.pushed.push((env.clone(), token.to_owned()));
        Ok(())
    }
}

fn app() -> (tempfile::TempDir, Requester) {
    let dir = tempfile::tempdir().unwrap();
    let r = Requester::open(dir.path()).unwrap();
    (dir, r)
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

/// The request as the fake relay took it.
fn pushed_request(r: &Requester) -> (Value, String, FakeRelay) {
    let mut relay = FakeRelay::default();
    block_on(r.push_invites(&mut relay)).unwrap();
    assert_eq!(relay.pushed.len(), 1);
    let (env, token) = relay.pushed[0].clone();
    (env, token, relay)
}

/// A link of this computer itself, a six-word link and a text that is no
/// link start nothing and store nothing; the own link is never spent.
#[test]
fn links_that_start_nothing_store_nothing() {
    let (_d, mut a) = app();
    let own = InviteLink::create(
        RELAY,
        a.device_id(),
        a.identity
            .enc_keys
            .current_statement()
            .public_key()
            .unwrap(),
        None,
        vec![],
        Timestamp::now(),
    )
    .unwrap();
    let v = a.invite_join(&own.to_link()).unwrap();
    assert_eq!(v.state, InviteJoinState::Ended);
    assert_eq!(v.code.as_deref(), Some(refusal::OWN_LINK));
    let v = a.invite_join("hello there").unwrap();
    assert_eq!(v.code.as_deref(), Some(refusal::NOT_A_LINK));
    let six = batonly_core::pairing::PairingPayload::create(
        RELAY,
        DeviceKey::from_seed(&[9; 32]).device_id(),
        EncryptionSecret::from_bytes([8; 32]).public_key(),
        None,
        vec![],
        Timestamp::now(),
    )
    .unwrap();
    let v = a.invite_join(&six.to_link()).unwrap();
    assert_eq!(v.code.as_deref(), Some(refusal::SIX_WORDS));
    assert!(a.invite_joins().unwrap().is_empty());
    let mut relay = FakeRelay::default();
    block_on(a.push_invites(&mut relay)).unwrap();
    assert!(relay.pushed.is_empty() && relay.allowed.is_empty());
}

/// The whole road: the request is made once (a second paste sends nothing
/// new), pushed with the link's token after the owner is allowed, the
/// owner's checks pass on it, and its accept pins the owner as let in by a
/// link, served like a checked pair. A redelivered accept is a replay.
#[test]
fn an_accept_pins_the_owner_as_joined_by_link() {
    let (_d, mut a) = app();
    let mut b = Owner::new(1, Some("Sam"));
    let v = a.invite_join(&format!("  {}\n", b.text())).unwrap();
    assert_eq!(v.state, InviteJoinState::Waiting);
    assert_eq!(v.name.as_deref(), Some("Sam"));
    assert!(!v.pushed);
    // The app connects for it with nothing paired yet.
    assert_eq!(a.any_relay().as_deref(), Some(RELAY));
    // A second paste: the same attempt.
    let again = a.invite_join(&b.text()).unwrap();
    assert_eq!(again, v);
    let (env, token, relay) = pushed_request(&a);
    assert_eq!(relay.allowed, vec![b.id()]);
    assert_eq!(token, b.link.relay_token().to_b64u());
    // Pushed once: the next pass sends nothing.
    let mut relay = FakeRelay::default();
    block_on(a.push_invites(&mut relay)).unwrap();
    assert!(relay.pushed.is_empty());
    assert!(a.invite_joins().unwrap()[0].pushed);

    let accept = b.accept(&a, &env);
    let r = a.receive(&accept).unwrap();
    assert!(matches!(r, Received::Accepted { .. }), "{r:?}");
    let views = a.invite_joins().unwrap();
    assert_eq!(views[0].state, InviteJoinState::Joined);
    let pin = a.dir.load_peer(&b.id()).unwrap().unwrap();
    assert!(pin.record.joined_by_link);
    assert!(!pin.record.safety_code_verified);
    assert_eq!(pin.record.name.as_deref(), Some("Sam"));
    assert!(a.peers.contains_key(&b.id()));
    // Served like a checked pair: nothing refuses a send for its standing.
    assert!(a.refuse_unverified(&b.id()).is_ok());
    // A redelivered accept is a replay, from a paired device now.
    assert!(matches!(a.receive(&accept).unwrap(), Received::Dropped(_)));
    // Pasting the link again: it comes back by its pin, nothing is made.
    let back = a.invite_join(&b.text()).unwrap();
    assert_eq!(back.state, InviteJoinState::Joined);
    let mut relay = FakeRelay::default();
    block_on(a.push_invites(&mut relay)).unwrap();
    assert!(relay.pushed.is_empty());
}

/// `agent_busy` keeps the link (opening it again asks again); `link_used`
/// ends the attempt and the secret goes, and the owner leaves the
/// allowlist.
#[test]
fn declines_end_the_attempt_and_say_why() {
    let (_d, mut a) = app();
    let mut b = Owner::new(2, None);
    a.invite_join(&b.text()).unwrap();
    let (env, _, _) = pushed_request(&a);
    let busy = b.decline(&a, &env, DeclineReason::AgentBusy);
    a.receive(&busy).unwrap();
    let v = &a.invite_joins().unwrap()[0];
    assert_eq!(v.state, InviteJoinState::Ended);
    assert_eq!(v.code.as_deref(), Some("invite.agent_busy"));
    assert!(v.may_ask_again);
    // Opened again: a new request.
    let v = a.invite_join(&b.text()).unwrap();
    assert_eq!(v.state, InviteJoinState::Waiting);
    let (env2, _, _) = pushed_request(&a);
    assert_ne!(env2["h"]["id"], env["h"]["id"]);
    let used = b.decline(&a, &env2, DeclineReason::LinkUsed);
    a.receive(&used).unwrap();
    let v = &a.invite_joins().unwrap()[0];
    assert_eq!(v.code.as_deref(), Some("invite.link_used"));
    assert!(!v.may_ask_again);
    let row = a.store.meta(&super::key(&b.id())).unwrap().unwrap();
    assert!(!row.contains("\"link\""), "the secret is gone");
    assert!(a.pending_allowlist_relays().contains(&RELAY.to_owned()));
    assert!(a.dir.load_peer(&b.id()).unwrap().is_none());
}

/// An accept that does not verify (another link's secret behind the same
/// token is impossible, so: a name that is not the link's) saves nothing.
#[test]
fn a_bad_accept_saves_nothing() {
    let (_d, mut a) = app();
    let mut b = Owner::new(3, Some("Sam"));
    a.invite_join(&b.text()).unwrap();
    let (env, _, _) = pushed_request(&a);
    let (from, body) = b.open_request(&env);
    let checked = check_request(&b.link, &from, &body, false, Timestamp::now()).unwrap();
    let mut accept = checked
        .accept(&b.link, &b.statement, vec![])
        .unwrap()
        .to_body();
    accept.insert("name".into(), Value::from("Mallory"));
    let bad = b.seal(&a, invite_kind::ACCEPT, accept);
    a.receive(&bad).unwrap();
    let v = &a.invite_joins().unwrap()[0];
    assert_eq!(v.code.as_deref(), Some("invite.bad_accept"));
    assert!(a.dir.load_peer(&b.id()).unwrap().is_none());
    assert!(!a.peers.contains_key(&b.id()));
}

/// Before its pair is saved nothing but the two answers is opened from the
/// owner: a grant sent ahead of the accept is dropped.
#[test]
fn nothing_else_is_opened_before_the_pair() {
    let (_d, mut a) = app();
    let mut b = Owner::new(4, None);
    a.invite_join(&b.text()).unwrap();
    let _ = pushed_request(&a);
    let grant = b.seal(&a, "grant.issue", serde_json::Map::new());
    assert!(matches!(a.receive(&grant).unwrap(), Received::Dropped(_)));
    assert_eq!(a.invite_joins().unwrap()[0].state, InviteJoinState::Waiting);
}

/// The relay refuses the push (`relay.not_allowed`): the link's uses are
/// gone, `invite.used_up`.
#[test]
fn a_refused_push_is_used_up() {
    let (_d, mut a) = app();
    let b = Owner::new(5, None);
    a.invite_join(&b.text()).unwrap();
    let mut relay = FakeRelay {
        refuse_push: Some(RelayCode::NotAllowed),
        ..FakeRelay::default()
    };
    block_on(a.push_invites(&mut relay)).unwrap();
    let v = &a.invite_joins().unwrap()[0];
    assert_eq!(v.code.as_deref(), Some("invite.used_up"));
    // Another refusal (the relay's own trouble) leaves it waiting.
    let c = Owner::new(6, None);
    let (_d2, mut a2) = app();
    a2.invite_join(&c.text()).unwrap();
    let mut relay = FakeRelay {
        refuse_push: Some(RelayCode::RateLimited),
        ..FakeRelay::default()
    };
    block_on(a2.push_invites(&mut relay)).unwrap();
    let v = &a2.invite_joins().unwrap()[0];
    assert_eq!(v.state, InviteJoinState::Waiting);
    assert!(!v.pushed);
}

/// A link that runs out by this computer's clock while it waits ends
/// `invite.link_expired`, and its secret goes.
#[test]
fn a_link_that_runs_out_while_waiting_ends() {
    let (_d, mut a) = app();
    let b = Owner::new(7, None);
    a.invite_join(&b.text()).unwrap();
    advance_clock(25 * 3600 * 1000);
    let mut relay = FakeRelay::default();
    block_on(a.push_invites(&mut relay)).unwrap();
    advance_clock(-25 * 3600 * 1000);
    assert!(relay.pushed.is_empty());
    let v = &a.invite_joins().unwrap()[0];
    assert_eq!(v.code.as_deref(), Some("invite.link_expired"));
}

/// The kind sent is this computer's own operating system, never a guess.
#[test]
fn the_kind_is_this_computers_own() {
    let k = super::this_computer_kind();
    if cfg!(target_os = "macos") {
        assert_eq!(k.as_str(), "mac");
    } else if cfg!(target_os = "windows") {
        assert_eq!(k.as_str(), "windows");
    } else if cfg!(target_os = "linux") {
        assert_eq!(k.as_str(), "linux");
    }
}

/// The link moved to another device before this app's pair was saved
/// (`pair.remove {reason: "replaced"}`): `invite.replaced`, and the link is
/// kept so "Use it here" asks again.
#[test]
fn replaced_before_the_pair_keeps_the_link() {
    let (_d, mut a) = app();
    let mut b = Owner::new(8, None);
    a.invite_join(&b.text()).unwrap();
    let _ = pushed_request(&a);
    let mut body = serde_json::Map::new();
    body.insert("reason".into(), Value::from("replaced"));
    let gone = b.seal(&a, "pair.remove", body);
    assert!(matches!(
        a.receive(&gone).unwrap(),
        Received::Accepted { .. }
    ));
    let v = &a.invite_joins().unwrap()[0];
    assert_eq!(v.code.as_deref(), Some("invite.replaced"));
    assert!(v.may_ask_again);
    // "Use it here": a new request on the same link.
    let v = a.invite_join(&b.text()).unwrap();
    assert_eq!(v.state, InviteJoinState::Waiting);
}

/// A pass carries its card (C53, card.md § Passing a card): a first pass
/// with no notes has the card's words in its sidecar and no text part; a
/// change names Version 1 in `referenceTaskIds`; the card is kept so a
/// resubmission sends it again.
#[test]
fn a_pass_carries_its_card() {
    use crate::requester::SendTask;
    use crate::requester::peers::tests::{B, a_paired_with, issue};
    use batonly_core::a2a::CardPass;
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    issue(&mut a, &mut b, 1, &serde_json::json!([1]), "2.00");
    let first = CardPass {
        gaps: Some(vec!["Lisbon".into(), "3 days".into()]),
        card_revision: Some(4),
        change_of: None,
    };
    let v = a
        .send_task(
            &b.id(),
            &SendTask {
                skill_id: Some("summarise".into()),
                card: Some(first.clone()),
                ..SendTask::default()
            },
        )
        .unwrap();
    let sent = b.queued(&a, "a2a.request");
    let req = &sent.last().unwrap().1.payload.body;
    let params = &req["rpc"]["params"];
    let side = &req["task"];
    assert_eq!(
        side["card"]["gaps"],
        serde_json::json!(["Lisbon", "3 days"]),
        "{req:?}"
    );
    assert_eq!(side["card"]["card_revision"], 4, "{req:?}");
    assert_eq!(params["message"]["parts"], serde_json::json!([]), "{req:?}");
    assert_eq!(a.card_of(&v.local_id).unwrap(), Some(first));
    // Without a card, an empty text is still refused.
    assert!(a.send_task(&b.id(), &SendTask::default()).is_err());
    // A change names the card.
    let change = CardPass {
        gaps: None,
        card_revision: None,
        change_of: Some("task-v1".into()),
    };
    a.send_task(
        &b.id(),
        &SendTask {
            text: "Make it two days.".into(),
            skill_id: Some("summarise".into()),
            card: Some(change),
            ..SendTask::default()
        },
    )
    .unwrap();
    let sent = b.queued(&a, "a2a.request");
    let req = &sent.last().unwrap().1.payload.body;
    let msg = &req["rpc"]["params"]["message"];
    assert_eq!(
        msg["referenceTaskIds"],
        serde_json::json!(["task-v1"]),
        "{req:?}"
    );
    assert_eq!(msg["parts"][0]["text"], "Make it two days.", "{req:?}");
}

/// A decline the relay delivers again ends nothing: after `agent_busy`,
/// the link asked again waits on.
#[test]
fn a_redelivered_decline_ends_nothing() {
    let (_d, mut a) = app();
    let mut b = Owner::new(9, None);
    a.invite_join(&b.text()).unwrap();
    let (env, _, _) = pushed_request(&a);
    let busy = b.decline(&a, &env, DeclineReason::AgentBusy);
    a.receive(&busy).unwrap();
    a.invite_join(&b.text()).unwrap();
    let r = a.receive(&busy).unwrap();
    assert!(matches!(r, Received::Dropped(_)), "{r:?}");
    assert_eq!(a.invite_joins().unwrap()[0].state, InviteJoinState::Waiting);
}

/// The owner read the request in time; its accept is read after the link
/// ran out here (this computer was off): it still pairs.
#[test]
fn an_accept_read_after_the_link_ran_out_still_pairs() {
    let (_d, mut a) = app();
    let mut b = Owner::new(10, None);
    a.invite_join(&b.text()).unwrap();
    let (env, _, _) = pushed_request(&a);
    let accept = b.accept(&a, &env);
    advance_clock(25 * 3600 * 1000);
    let mut relay = FakeRelay::default();
    let pushed = block_on(a.push_invites(&mut relay));
    let state = a.invite_joins().unwrap()[0].state;
    let r = a.receive(&accept);
    advance_clock(-25 * 3600 * 1000);
    pushed.unwrap();
    assert_eq!(state, InviteJoinState::Waiting);
    assert!(matches!(r.unwrap(), Received::Accepted { .. }));
    assert_eq!(a.invite_joins().unwrap()[0].state, InviteJoinState::Joined);
}

/// The app stopped between saving the pin and marking the attempt joined:
/// the next sync marks it joined, and the owner is never taken off the
/// relay allowlist, even once the link runs out.
#[test]
fn a_pinned_owner_stays_on_the_relay() {
    let (_d, mut a) = app();
    let mut b = Owner::new(11, None);
    a.invite_join(&b.text()).unwrap();
    let (env, _, _) = pushed_request(&a);
    let accept = b.accept(&a, &env);
    a.receive(&accept).unwrap();
    let k = super::key(&b.id());
    let row = a.store.meta(&k).unwrap().unwrap();
    let waiting = row.replace("\"joined\"", "\"waiting\"");
    assert_ne!(row, waiting);
    a.store.set_meta(&k, &waiting).unwrap();
    advance_clock(9 * 24 * 3600 * 1000);
    let mut relay = FakeRelay::default();
    let pushed = block_on(a.push_invites(&mut relay));
    advance_clock(-9 * 24 * 3600 * 1000);
    pushed.unwrap();
    assert_eq!(a.invite_joins().unwrap()[0].state, InviteJoinState::Joined);
    let removal = format!("requester/relay_remove/{}", b.id());
    assert!(a.store.meta(&removal).unwrap().is_none());
    a.queue_relay_remove(&b.id(), RELAY).unwrap();
    assert!(a.store.meta(&removal).unwrap().is_none());
}

/// An end that could ask again keeps the link only until it runs out: the
/// sweep then drops the secret and takes the owner off the relay.
#[test]
fn a_kept_link_goes_when_it_runs_out() {
    let (_d, mut a) = app();
    let mut b = Owner::new(12, None);
    a.invite_join(&b.text()).unwrap();
    let (env, _, _) = pushed_request(&a);
    let busy = b.decline(&a, &env, DeclineReason::AgentBusy);
    a.receive(&busy).unwrap();
    advance_clock(25 * 3600 * 1000);
    let swept = a.invite_sweep();
    advance_clock(-25 * 3600 * 1000);
    swept.unwrap();
    let row = a.store.meta(&super::key(&b.id())).unwrap().unwrap();
    assert!(!row.contains("\"link\""), "the secret is gone");
    let v = &a.invite_joins().unwrap()[0];
    assert_eq!(v.code.as_deref(), Some("invite.agent_busy"));
    assert!(!v.may_ask_again);
    let removal = format!("requester/relay_remove/{}", b.id());
    assert!(a.store.meta(&removal).unwrap().is_some());
}
