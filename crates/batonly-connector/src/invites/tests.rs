//! The shared code's tests, against a fake relay (the seam C7 fills).

use std::sync::Arc;

use batonly_core::crypto::{DeviceIdentity, KeyStore as _, MemoryKeyStore};
use batonly_core::pairing::invite::{CLOCK_SLACK_SECS, InviteLink, TOKEN_USES};
use batonly_core::types::Timestamp;

use super::*;

const T0: i64 = 1_765_000_000_000;

fn at(secs: i64) -> Timestamp {
    Timestamp::from_unix_millis(T0).plus_seconds(secs)
}

/// A relay that answers as told and remembers what it was asked.
#[derive(Default)]
struct FakeRelay {
    answer: Option<OpenRefusal>,
    asked: Vec<(String, i64, u32)>,
}

impl InviteRelay for FakeRelay {
    async fn open_invite_token(
        &mut self,
        token: &str,
        link_expires_at_ms: i64,
        max_uses: u32,
    ) -> Result<(), OpenRefusal> {
        // As a relay would, it answers later.
        tokio::task::yield_now().await;
        self.asked
            .push((token.to_owned(), link_expires_at_ms, max_uses));
        match &self.answer {
            None => Ok(()),
            Some(r) => Err(r.clone()),
        }
    }
}

struct Fx {
    tmp: tempfile::TempDir,
    keys: Arc<MemoryKeyStore>,
    store: InviteStore,
    id: DeviceIdentity,
}

fn fx() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let keys = Arc::new(MemoryKeyStore::default());
    let store = InviteStore::open(tmp.path(), keys.clone()).unwrap();
    store.set_owner_name(Some("Sam")).unwrap();
    Fx {
        tmp,
        keys,
        store,
        id: DeviceIdentity::generate(at(0)).unwrap(),
    }
}

impl Fx {
    fn owner(&self) -> Owner<'_> {
        Owner {
            relay: "wss://relay.batonly.ai/v1/ws",
            device_id: self.id.device.device_id(),
            enc_key: self.id.enc_keys.current_statement(),
        }
    }
}

#[tokio::test]
async fn a_made_link_is_kept_open_at_the_relay_and_handed_out_the_same() {
    let f = fx();
    let mut relay = FakeRelay::default();
    let made = make(&f.store, &f.owner(), &mut relay, at(0)).await.unwrap();
    assert_eq!(made.name.as_deref(), Some("Sam"));
    assert_eq!(made.expires_at, at(86_400));
    let link = f.store.link(&made.id).unwrap();
    // The relay was asked for the link's invite token, 10 uses, the
    // link's expiry.
    assert_eq!(
        relay.asked,
        vec![(
            link.relay_token().to_b64u(),
            at(86_400).unix_millis(),
            TOKEN_USES
        )]
    );
    // The link is a v 3 link naming this device, its key and its name.
    let parsed = InviteLink::parse_link(&link.to_link()).unwrap();
    assert_eq!(parsed.device_id, f.id.device.device_id());
    assert_eq!(
        parsed.enc_pk,
        f.id.enc_keys.current_statement().public_key().unwrap()
    );
    assert_eq!(parsed.name.as_deref(), Some("Sam"));
    let r = f.store.get(&made.id).unwrap();
    assert_eq!(r.state, State::Open);
    assert_eq!(r.handshake, 3);
    // Across a restart (a new store on the same folder and key store), the
    // same link.
    let again = InviteStore::open(f.tmp.path(), f.keys.clone()).unwrap();
    // Once handed out, a restart keeps it.
    f.store
        .update(&made.id, |r| {
            r.handed_out = true;
            Ok(())
        })
        .unwrap();
    assert_eq!(again.withdraw_never_handed_out().unwrap(), 0);
    assert_eq!(
        again.link(&made.id).unwrap().to_link().as_str(),
        link.to_link().as_str()
    );
}

#[tokio::test]
async fn a_refused_link_leaves_nothing_behind() {
    for (refusal, code) in [
        (OpenRefusal::RelayTooOld, "invite.relay_too_old"),
        (OpenRefusal::TooManyLinks, "invite.too_many_links"),
        (OpenRefusal::NotConnected, "invite.not_connected"),
        (
            OpenRefusal::Other("relay.rate_limited".into()),
            "invite.relay_refused",
        ),
    ] {
        let f = fx();
        let mut relay = FakeRelay {
            answer: Some(refusal),
            ..FakeRelay::default()
        };
        let e = make(&f.store, &f.owner(), &mut relay, at(0))
            .await
            .unwrap_err();
        assert_eq!(e.code(), code);
        assert!(f.store.records().unwrap().is_empty(), "{code}");
        // No secret is left in the key store either.
        let entries: Vec<_> = std::fs::read_dir(f.store.dir())
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .filter(|n| n.to_string_lossy().ends_with(".json"))
            .filter(|n| n != "owner-name.json")
            .collect();
        assert!(entries.is_empty(), "{code}: {entries:?}");
        let token = &relay.asked[0].0;
        assert_eq!(f.store.find_by_token(token).unwrap(), None);
    }
}

#[test]
fn the_owner_sentences_are_true() {
    assert_eq!(
        MakeError::TooManyLinks.to_string(),
        "This computer already has 20 invite links at the Batonly server that have not run out, which is the most at once. No link was made. A link runs out 24 hours after it was made. To make room now, stop a link that nobody has used: `batonly invite stop`. A link that someone got in on counts until it runs out, stopped or not."
    );
    assert!(
        MakeError::RelayTooOld
            .to_string()
            .contains("No link was made")
    );
}

#[tokio::test]
async fn a_link_without_a_name_carries_none() {
    let f = fx();
    f.store.set_owner_name(None).unwrap();
    // Whatever this computer holds: the chosen name is gone, so the link
    // carries the computer's first name or nothing, never the computer's
    // own name.
    let made = make(&f.store, &f.owner(), &mut FakeRelay::default(), at(0))
        .await
        .unwrap();
    assert_eq!(made.name, name::system_first_name());
    assert_eq!(f.store.link(&made.id).unwrap().name, made.name);
}

#[test]
fn the_token_is_capped_by_the_relays_clock() {
    let link_end = at(86_400).unix_millis();
    // Clocks agree: the link's expiry.
    assert_eq!(token_expires_at(link_end, at(0).unix_millis()), link_end);
    // This computer's clock is 10 minutes ahead of the relay's: capped.
    let relay_now = at(-600).unix_millis();
    assert_eq!(
        token_expires_at(link_end, relay_now),
        relay_now + 86_400_000
    );
}

/// Randy's review of C7: a relay that knows invite links refuses a token
/// only when this computer's clock is off its own by more than the slack;
/// the owner is then told to fix the clock, never that the server needs an
/// update. A refusal with the clocks together is an old relay.
#[test]
fn a_clock_ahead_is_named_as_the_clock_not_an_old_relay() {
    let relay_now = at(0).unix_millis();
    let slack_ms = CLOCK_SLACK_SECS * 1000;
    for (ahead_ms, want) in [
        (0, OpenRefusal::RelayTooOld),
        (slack_ms, OpenRefusal::RelayTooOld),
        (-slack_ms, OpenRefusal::RelayTooOld),
        (slack_ms + 1, OpenRefusal::ClockOff),
        (10 * 60_000, OpenRefusal::ClockOff),
        (-(10 * 60_000), OpenRefusal::ClockOff),
        (2 * 86_400_000, OpenRefusal::ClockOff),
    ] {
        assert_eq!(
            bad_request_refusal(relay_now + ahead_ms, relay_now),
            want,
            "{ahead_ms}"
        );
    }
    // What the owner reads, and its number is the slack's.
    assert_eq!(MakeError::ClockOff.code(), "invite.clock_off");
    assert_eq!(CLOCK_SLACK_SECS, 5 * 60);
    assert_eq!(
        MakeError::ClockOff.to_string(),
        "This computer's clock is more than 5 minutes off the Batonly server's. No link was made. Set the date and time right, then make the link again."
    );
    assert!(!MakeError::ClockOff.to_string().contains("update"));
}

#[test]
fn a_link_reference_says_nothing_of_the_secret() {
    let f = fx();
    let link = InviteLink::create(
        "wss://relay.batonly.ai/v1/ws",
        f.id.device.device_id(),
        [9; 32],
        None,
        vec![],
        at(0),
    )
    .unwrap();
    let text = link.to_link();
    let r = link_ref(&text).unwrap();
    assert_eq!(r, link_ref_of(&link.secret));
    assert_ne!(r, link.relay_token().to_b64u());
    assert_ne!(r, link.secret.to_b64u().as_str());
    assert_eq!(link_ref("https://example.com/"), Err(NOT_AN_INVITE_LINK));
    // A six-word link is not an invite link.
    let six = batonly_core::pairing::PairingPayload::create(
        "wss://relay.batonly.ai/v1/ws",
        f.id.device.device_id(),
        [9; 32],
        None,
        vec![],
        at(0),
    )
    .unwrap();
    assert_eq!(link_ref(&six.to_link()), Err(NOT_AN_INVITE_LINK));
}

/// N4: from a device not admitted, only `invite.request` is opened.
#[test]
fn only_an_invite_request_is_opened_from_a_device_not_admitted() {
    assert!(opens_from_not_admitted("invite.request"));
    for t in [
        "a2a.request",
        "a2a.response",
        "grant.issue",
        "grant.revoke",
        "invite.accept",
        "invite.decline",
        "pair.request",
        "pair.remove",
        "identity.update",
        "card.update",
        "",
    ] {
        assert!(!opens_from_not_admitted(t), "{t}");
    }
}

/// Nothing of a made link is in the store's folder but its record, and
/// the record holds no secret.
#[tokio::test]
async fn the_folder_holds_no_secret() {
    let f = fx();
    let made = make(&f.store, &f.owner(), &mut FakeRelay::default(), at(0))
        .await
        .unwrap();
    let link = f.store.link(&made.id).unwrap();
    let secret = link.secret.to_b64u();
    let token = link.relay_token().to_b64u();
    for e in std::fs::read_dir(f.store.dir()).unwrap() {
        let p = e.unwrap().path();
        let text = std::fs::read_to_string(&p).unwrap_or_default();
        assert!(!text.contains(secret.as_str()), "{p:?}");
        assert!(!text.contains(&token), "{p:?}");
    }
    assert!(
        f.keys
            .get(&format!("invite-{}", made.id))
            .unwrap()
            .is_some()
    );
}

// ---------- C8: a request judged against the store ----------

mod judged {
    use batonly_core::envelope::Payload;
    use batonly_core::pairing::invite::{
        FriendEvent, InviteJoining, JoinerKind, Outcome, RemoveReason, RequestRefusal, kind,
    };
    use batonly_core::types::DeviceId;
    use serde_json::{Map, Value};

    use super::*;

    struct Friend(DeviceIdentity);

    impl Friend {
        fn new() -> Self {
            Self(DeviceIdentity::generate(at(0)).unwrap())
        }

        fn id(&self) -> DeviceId {
            self.0.device.device_id()
        }

        fn attempt(&self, link: &InviteLink, now: Timestamp) -> InviteJoining {
            InviteJoining::new(
                link.clone(),
                &self.0.device,
                self.0.enc_keys.current_statement(),
                JoinerKind::Iphone,
                vec![],
                now,
            )
            .unwrap()
        }
    }

    fn ask(f: &Fx, who: &Friend, link: &InviteLink, now: Timestamp) -> Result<Judged, Refused> {
        let body = who.attempt(link, now).request().to_body();
        judge(&f.store, &who.id(), &body, |_| false, false, now)
    }

    fn answer(f: &Fx, who: &Friend, link: &InviteLink, now: Timestamp) -> Answer {
        ask(f, who, link, now).unwrap().answer
    }

    async fn made(f: &Fx) -> (String, InviteLink) {
        let m = make(&f.store, &f.owner(), &mut FakeRelay::default(), at(0))
            .await
            .unwrap();
        let link = f.store.link(&m.id).unwrap();
        (m.id, link)
    }

    /// invite.md § Steps 4 and 5 on both sides: the owner admits, its
    /// accept verifies on the friend's side, and the pair is saved there.
    #[tokio::test]
    async fn the_first_device_gets_in() {
        let f = fx();
        let (id, link) = made(&f).await;
        let phone = Friend::new();
        let mut attempt = phone.attempt(&link, at(10));
        let j = judge(
            &f.store,
            &phone.id(),
            &attempt.request().to_body(),
            |_| false,
            false,
            at(10),
        )
        .unwrap();
        assert_eq!(j.answer, Answer::Admit);
        assert_eq!(j.record.id, id);
        assert_eq!(f.store.update(&id, |r| r.admit(&phone.id())).unwrap(), None);
        let rec = f.store.get(&id).unwrap();
        let acc = j.request.accept(&j.link, &rec.enc_key, vec![]).unwrap();
        let ev = attempt
            .handle(
                &f.id.device.device_id(),
                &Payload::new(1, kind::ACCEPT, acc.to_body()),
                at(11),
            )
            .unwrap();
        let FriendEvent::Paired(p) = ev else {
            panic!("expected the pair, got {ev:?}")
        };
        assert_eq!(p.name.as_deref(), Some("Sam"));
        assert_eq!(p.device_id, f.id.device.device_id());
        let saved = j.request.friend_pair(at(10));
        assert_eq!(saved.device_id, phone.id());
        assert_eq!(saved.kind, JoinerKind::Iphone);
    }

    /// N3 (Sam, 14 Dec): a second device takes an unused link's place
    /// before the first card, also after the first is in; the first may
    /// take it back ("Use it here"); after the first card the link is
    /// spent for everyone else, and the holder is accepted again.
    #[tokio::test]
    async fn a_second_device_after_the_first_is_in() {
        let f = fx();
        let (id, link) = made(&f).await;
        let (phone, laptop, tablet) = (Friend::new(), Friend::new(), Friend::new());

        assert_eq!(answer(&f, &phone, &link, at(10)), Answer::Admit);
        f.store.update(&id, |r| r.admit(&phone.id())).unwrap();
        // The first is in; the holder asking again is row 4.
        assert_eq!(answer(&f, &phone, &link, at(20)), Answer::AcceptAgain);

        // The second device arrives after the first is in.
        assert_eq!(
            answer(&f, &laptop, &link, at(30)),
            Answer::ReplaceThenAdmit { out: phone.id() }
        );
        let out = f.store.update(&id, |r| r.admit(&laptop.id())).unwrap();
        assert_eq!(out, Some(phone.id()));
        // The first device is told it was replaced, and may ask again.
        assert_eq!(
            RemoveReason::of_body(&RemoveReason::Replaced.to_body()),
            RemoveReason::Replaced
        );
        assert!(Outcome::Replaced.may_ask_again());
        // "Use it here": its pair was deleted at the swap, so it is not
        // "paired otherwise", and it takes the link back.
        assert_eq!(
            answer(&f, &phone, &link, at(40)),
            Answer::ReplaceThenAdmit { out: laptop.id() }
        );
        f.store.update(&id, |r| r.admit(&phone.id())).unwrap();

        // The first card: spent.
        f.store.update(&id, |r| r.card_passed(&phone.id())).unwrap();
        assert_eq!(
            answer(&f, &laptop, &link, at(50)),
            Answer::Decline(DeclineReason::LinkUsed)
        );
        assert_eq!(
            answer(&f, &tablet, &link, at(50)),
            Answer::Decline(DeclineReason::LinkUsed)
        );
        assert_eq!(answer(&f, &phone, &link, at(50)), Answer::AcceptAgain);

        // Removed: the holder is told so, everyone else that the link was
        // taken back.
        f.store.withdraw(&id, Withdrawal::HolderRemoved).unwrap();
        assert_eq!(
            answer(&f, &phone, &link, at(60)),
            Answer::Decline(DeclineReason::Removed)
        );
        assert_eq!(
            answer(&f, &laptop, &link, at(60)),
            Answer::Decline(DeclineReason::LinkWithdrawn)
        );
        // A request sent in time and read past the link's end (the record
        // is kept 5 minutes longer for this).
        let late = tablet.attempt(&link, at(70)).request().to_body();
        assert_eq!(
            judge(
                &f.store,
                &tablet.id(),
                &late,
                |_| false,
                false,
                at(86_400 + 10)
            )
            .unwrap()
            .answer,
            Answer::Decline(DeclineReason::LinkExpired)
        );
    }

    #[tokio::test]
    async fn requests_that_fail_a_check_are_dropped_unanswered() {
        let f = fx();
        let (id, link) = made(&f).await;
        let (phone, other) = (Friend::new(), Friend::new());
        let body = phone.attempt(&link, at(10)).request().to_body();

        // 1. Closed body.
        let mut b = body.clone();
        b.insert("name".into(), Value::from("Maya"));
        assert!(matches!(
            judge(&f.store, &phone.id(), &b, |_| false, false, at(10)),
            Err(Refused::Check(RequestRefusal::Malformed(_)))
        ));
        // 2. A token this computer holds no record for.
        let mut b = body.clone();
        b.insert("token".into(), Value::from("A".repeat(43)));
        assert!(matches!(
            judge(&f.store, &phone.id(), &b, |_| false, false, at(10)),
            Err(Refused::Check(RequestRefusal::UnknownLink))
        ));
        // 3. Another sender with this device's proof.
        assert!(matches!(
            judge(&f.store, &other.id(), &body, |_| false, false, at(10)),
            Err(Refused::Check(RequestRefusal::BadProof))
        ));
        // 5. A device paired by the six words (or another link).
        assert!(matches!(
            judge(&f.store, &phone.id(), &body, |_| true, false, at(10)),
            Err(Refused::Check(RequestRefusal::AlreadyPaired))
        ));
        // ...but the holder of this link is not "paired otherwise".
        f.store.update(&id, |r| r.admit(&phone.id())).unwrap();
        assert_eq!(
            judge(&f.store, &phone.id(), &body, |_| true, false, at(10))
                .unwrap()
                .answer,
            Answer::AcceptAgain
        );
        // A deleted link is unknown.
        f.store.discard(&id).unwrap();
        assert!(matches!(
            judge(&f.store, &phone.id(), &body, |_| false, false, at(10)),
            Err(Refused::Check(RequestRefusal::UnknownLink))
        ));
        let _: Map<String, Value> = body;
    }

    /// Row 6: while the agent is lent to someone else, the link is not
    /// spent and the same device may ask again.
    #[tokio::test]
    async fn agent_busy_does_not_spend_the_link() {
        let f = fx();
        let (_, link) = made(&f).await;
        let phone = Friend::new();
        let body = phone.attempt(&link, at(10)).request().to_body();
        let j = judge(&f.store, &phone.id(), &body, |_| false, true, at(10)).unwrap();
        assert_eq!(j.answer, Answer::Decline(DeclineReason::AgentBusy));
        assert!(!DeclineReason::AgentBusy.is_final());
        assert_eq!(answer(&f, &phone, &link, at(20)), Answer::Admit);
    }

    // ---------- C13: admission acts on what the store decides ----------

    /// Randy's review of C8: admission acts on the result of
    /// `store.update`, not on `Judged.answer`. A link spent, withdrawn or
    /// taken by another device after the request was judged lets nobody
    /// in, and the record is left as the other change made it.
    #[tokio::test]
    async fn admission_acts_on_the_store_not_on_the_judged_answer() {
        let f = fx();
        let (id, link) = made(&f).await;
        let (phone, laptop) = (Friend::new(), Friend::new());

        // Spent in between: the laptop's "replace" becomes "used".
        let j = ask(&f, &phone, &link, at(10)).unwrap();
        assert_eq!(
            settle(&f.store, &j, at(10), false).unwrap(),
            Settled::Admitted { out: None }
        );
        let j = ask(&f, &laptop, &link, at(20)).unwrap();
        assert_eq!(j.answer, Answer::ReplaceThenAdmit { out: phone.id() });
        f.store.update(&id, |r| r.card_passed(&phone.id())).unwrap();
        assert_eq!(
            settle(&f.store, &j, at(20), false).unwrap(),
            Settled::Decline(DeclineReason::LinkUsed)
        );
        let r = f.store.get(&id).unwrap();
        assert_eq!((r.state, r.holder), (State::Spent, Some(phone.id())));

        // Withdrawn in between (the terminal's stop).
        let (id2, link2) = made(&f).await;
        let j = ask(&f, &laptop, &link2, at(30)).unwrap();
        assert_eq!(j.answer, Answer::Admit);
        f.store.withdraw(&id2, Withdrawal::LinkOnly).unwrap();
        assert_eq!(
            settle(&f.store, &j, at(30), false).unwrap(),
            Settled::Decline(DeclineReason::LinkWithdrawn)
        );
        assert_eq!(f.store.get(&id2).unwrap().holder, None);

        // Swapped in between: judged "admit" on an open link, but another
        // device got in first. Nobody is let in and nothing is answered.
        let (id3, link3) = made(&f).await;
        let j = ask(&f, &laptop, &link3, at(40)).unwrap();
        assert_eq!(j.answer, Answer::Admit);
        let other = Friend::new();
        let k = ask(&f, &other, &link3, at(40)).unwrap();
        assert_eq!(
            settle(&f.store, &k, at(40), false).unwrap(),
            Settled::Admitted { out: None }
        );
        assert_eq!(
            settle(&f.store, &j, at(40), false).unwrap(),
            Settled::Changed
        );
        assert_eq!(f.store.get(&id3).unwrap().holder, Some(other.id()));

        // Busy in between.
        let (_, link4) = made(&f).await;
        let j = ask(&f, &laptop, &link4, at(50)).unwrap();
        assert_eq!(
            settle(&f.store, &j, at(50), true).unwrap(),
            Settled::Decline(DeclineReason::AgentBusy)
        );
        // Run out in between (read past `expires_at` by the owner's clock).
        let j = ask(&f, &laptop, &link4, at(60)).unwrap();
        assert_eq!(
            settle(&f.store, &j, at(86_400), false).unwrap(),
            Settled::Decline(DeclineReason::LinkExpired)
        );
    }

    /// The kind the holder got in with is kept, and only a new holder
    /// changes it; an admission that could not be finished is undone.
    #[tokio::test]
    async fn the_holders_kind_is_kept_and_an_unfinished_admission_is_undone() {
        let f = fx();
        let (id, link) = made(&f).await;
        let phone = Friend::new();
        let j = ask(&f, &phone, &link, at(10)).unwrap();
        settle(&f.store, &j, at(10), false).unwrap();
        let r = f.store.get(&id).unwrap();
        assert_eq!(r.holder_kind, Some(JoinerKind::Iphone));
        // The holder asking again (row 4) changes nothing.
        let j = ask(&f, &phone, &link, at(20)).unwrap();
        assert_eq!(
            settle(&f.store, &j, at(20), false).unwrap(),
            Settled::AcceptAgain
        );
        assert_eq!(f.store.get(&id).unwrap(), r);
        undo_admission(&f.store, &id, &phone.id(), None).unwrap();
        let r = f.store.get(&id).unwrap();
        assert_eq!(
            (r.state, r.holder, r.holder_kind),
            (State::Open, None, None)
        );
        // A record that moved on is left alone.
        let j = ask(&f, &phone, &link, at(30)).unwrap();
        settle(&f.store, &j, at(30), false).unwrap();
        f.store.update(&id, |r| r.card_passed(&phone.id())).unwrap();
        undo_admission(&f.store, &id, &phone.id(), None).unwrap();
        assert_eq!(f.store.get(&id).unwrap().state, State::Spent);
    }

    /// Every removal withdraws the removed holder's links with
    /// `HolderRemoved`: asking again on its own link is answered `removed`,
    /// never let in. A card passed spends only the holder's links.
    #[tokio::test]
    async fn a_removed_holder_is_refused_on_its_own_link() {
        let f = fx();
        let (id, link) = made(&f).await;
        let (_, other_link) = made(&f).await;
        let (phone, laptop) = (Friend::new(), Friend::new());
        settle(
            &f.store,
            &ask(&f, &phone, &link, at(10)).unwrap(),
            at(10),
            false,
        )
        .unwrap();
        assert_eq!(f.store.held_by(&phone.id()).unwrap().len(), 1);
        assert_eq!(f.store.card_passed_by(&laptop.id()).unwrap(), 0);
        assert_eq!(f.store.card_passed_by(&phone.id()).unwrap(), 1);
        assert_eq!(f.store.card_passed_by(&phone.id()).unwrap(), 0);
        assert_eq!(f.store.get(&id).unwrap().state, State::Spent);
        assert_eq!(f.store.withdraw_held_by(&phone.id()).unwrap(), 1);
        assert_eq!(f.store.withdraw_held_by(&phone.id()).unwrap(), 0);
        assert_eq!(f.store.held_by(&phone.id()).unwrap(), Vec::new());
        let j = ask(&f, &phone, &link, at(20)).unwrap();
        assert_eq!(
            settle(&f.store, &j, at(20), false).unwrap(),
            Settled::Decline(DeclineReason::Removed)
        );
        // The other link is untouched.
        assert_eq!(answer(&f, &laptop, &other_link, at(20)), Answer::Admit);
    }

    /// Randy's review of C13: an admission undone after the device it
    /// replaced could not be removed gives the link back to that device, so
    /// two devices are never in on one link; a new holder starts not
    /// admitted.
    #[tokio::test]
    async fn an_undone_swap_gives_the_link_back() {
        let f = fx();
        let (id, link) = made(&f).await;
        let (phone, laptop) = (Friend::new(), Friend::new());
        settle(
            &f.store,
            &ask(&f, &phone, &link, at(10)).unwrap(),
            at(10),
            false,
        )
        .unwrap();
        mark_admitted(&f.store, &id, &phone.id()).unwrap();
        let j = ask(&f, &laptop, &link, at(20)).unwrap();
        assert_eq!(
            settle(&f.store, &j, at(20), false).unwrap(),
            Settled::Admitted {
                out: Some(phone.id())
            }
        );
        let r = f.store.get(&id).unwrap();
        assert_eq!(r.holder, Some(laptop.id()));
        assert!(!r.holder_admitted, "a new holder starts not admitted");
        // The phone's removal failed: the link goes back to it, as it was.
        undo_admission(&f.store, &id, &laptop.id(), Some(&j.record)).unwrap();
        let r = f.store.get(&id).unwrap();
        assert_eq!(r.state, State::Held);
        assert_eq!(r.holder, Some(phone.id()));
        assert_eq!(r.holder_kind, Some(JoinerKind::Iphone));
        assert!(r.holder_admitted);
        // Only the device that holds it is marked admitted.
        mark_admitted(&f.store, &id, &laptop.id()).unwrap();
        assert_eq!(f.store.get(&id).unwrap().holder, Some(phone.id()));
    }
}
