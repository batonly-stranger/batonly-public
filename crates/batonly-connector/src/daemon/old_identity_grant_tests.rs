//! C17 (#1418), found by Tess on Windows: this computer's device identity
//! changed (its key store lost it, after a Windows password reset; a new
//! one was made), so a grant issued under the old identity can no longer
//! be revoked with a signature. On a real daemon (fake runtime, a fixed
//! clock, a peer file, a relay nothing listens on) whose `keys` folder is
//! emptied between two starts, as Tess's was:
//!
//! * removing that friend drops its grant on this computer once (set
//!   aside, no retry queued, nothing more on later ticks), and the friend
//!   still cannot reach the agent (no pin, no runtime token, no grant
//!   admission would read);
//! * a friend who was not removed has that grant ended once by the first
//!   safety pass after the start, the same way;
//! * the next friend is not told the agent is lent to someone else;
//! * a friend invited again gets only the new grant's terms, never the old
//!   grant's (a new grant ID, the new identity, the new skills).
//!
//! The store's set-aside is covered on its own too.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use batonly_core::grant::{Grant, GrantStatus, SkillPolicy};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay_client::device_dir;

use super::peers::PinShown;
use crate::clock::ManualClock;
use crate::daemon::config::{AgentSpec, GrantSpec, SkillSpec};
use crate::daemon::{Daemon, DaemonOptions};
use crate::runtime::fake::{FakeAdapter, openclaw_like};

/// The queued-retry rows of `revoke_or_retry` (`peers::REVOKE_RETRY`).
const REVOKE_RETRY: &str = "revoke_retry/";

/// A pinned, verified device from seed `seed`.
fn pin(seed: u8) -> device_dir::StoredPeer {
    let dk = batonly_core::crypto::DeviceKey::from_seed(&[seed; 32]);
    let at = Timestamp::from_unix_millis(1_700_000_000_000);
    device_dir::StoredPeer {
        record: batonly_core::pairing::PeerRecord {
            device_id: dk.device_id(),
            name: None,
            enc_key: batonly_core::crypto::EncKeyStatement::sign(&dk, &[9_u8; 32], at),
            relay: "ws://127.0.0.1:9".into(),
            versions: vec![1],
            features: Vec::new(),
            paired_at: at,
            safety_code: batonly_core::pairing::SafetyCode::from_hash(&[0; 64]),
            safety_code_verified: true,
            safety_code_version: 2,
            safety_code_verified_at: None,
            role: batonly_core::pairing::Role::Inviter,
            own_device: false,
            joined_by_link: false,
        },
        last_seq_sent: 0,
        last_seq_received: 0,
        seen: Vec::new(),
        peer_paired_at_ms: Some(1_699_999_999_000),
    }
}

/// A daemon on `dir` serving agent `research` (skills `summarise`,
/// `translate`), Mode 1, on a clock that stands still, with no tick of its
/// own during the test (the test runs the revocation pass itself).
async fn start(dir: &Path, fake: &FakeAdapter, clock: &Arc<dyn crate::clock::Clock>) -> Daemon {
    let skill = |id: &str| SkillSpec {
        id: id.into(),
        name: None,
        description: None,
        tags: Vec::new(),
    };
    let mut o = DaemonOptions::new(
        dir.to_path_buf(),
        vec![AgentSpec {
            id: "research".into(),
            name: None,
            description: None,
            skills: vec![skill("summarise"), skill("translate")],
            mode3: None,
        }],
        Arc::new(fake.clone()),
    );
    o.clock = Arc::clone(clock);
    o.tick = Duration::from_secs(3600);
    o.relay_url = Some("ws://127.0.0.1:9".into());
    let daemon = Daemon::start(o).unwrap();
    assert!(daemon.wait_ready(Duration::from_secs(30)).await);
    daemon
}

/// A new grant with `summarise` run under `policy` (the other skill asks).
/// The old grant is issued with `Auto` and the new link's with `Never`, so
/// which terms a grant carries shows in that one policy.
fn spec(policy: SkillPolicy) -> GrantSpec {
    GrantSpec {
        expect_new: true,
        skills: [("summarise".to_owned(), policy)].into(),
        plain_chat: Some(SkillPolicy::Ask),
        default_skill_policy: SkillPolicy::Ask,
        ..GrantSpec::default()
    }
}

struct Rig {
    daemon: Daemon,
    fake: FakeAdapter,
    dir: tempfile::TempDir,
    friend: DeviceId,
    /// The grant the earlier identity issued to `friend`.
    old: Grant,
}

impl Rig {
    fn shared(&self) -> &super::Shared {
        &self.daemon.shared
    }

    /// Whether a friend other than `friend` would be told the agent is lent
    /// to someone else (`invite_agent_busy`'s view, C17 row 6).
    fn next_friend_told_lent(&self) -> bool {
        let s = self.shared();
        let next = pin(4).record.device_id;
        let view = super::peers::sharing_grants(s.orch.store(), &s.sealer.wire, s.now()).unwrap();
        !view.conflicts(&next, &["research"], None).is_empty()
    }

    fn retry_rows(&self) -> usize {
        self.shared()
            .sealer
            .wire
            .meta_prefixed(REVOKE_RETRY)
            .unwrap()
            .len()
    }
}

/// `friend` (device 2) paired and granted `summarise` (`Auto`) under the first
/// identity; then the daemon stops, its `keys` folder is emptied (the
/// identity is lost) and it starts again under a new identity, and its
/// first safety pass has run (which ends the old identity's grant). The
/// old grant is then stored again as it was, as when a removal or an
/// invite reaches it before that pass: what those paths do with it on
/// their own.
async fn rig_after_identity_change() -> Rig {
    let r = rig_after_first_pass().await;
    r.shared().orch.store().put_grant(&r.old).unwrap();
    // As Tess found it: the old grant is still the friend's, active, and
    // a next friend would be told the agent is lent.
    let g = r.shared().grant_for(&r.friend).unwrap().unwrap();
    assert_eq!(g.grant_id, r.old.grant_id);
    assert_eq!(g.status, GrantStatus::Active);
    assert!(r.shared().of_old_identity(&g));
    assert!(r.next_friend_told_lent());
    r
}

/// [`rig_after_identity_change`] up to the daemon's first safety pass
/// under the new identity, the old grant as that pass left it.
async fn rig_after_first_pass() -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let data = device_dir::DataDir::new(dir.path());
    data.ensure_root().unwrap();
    data.save_peer(&pin(2)).unwrap();
    let friend = pin(2).record.device_id;
    let clock: Arc<dyn crate::clock::Clock> = Arc::new(ManualClock::new(
        Timestamp::from_unix_millis(1_800_000_000_000),
    ));
    let fake = FakeAdapter::new(openclaw_like(), clock.clone());
    let daemon = start(dir.path(), &fake, &clock).await;
    let first = daemon.shared.signing_device();
    let old = daemon
        .shared
        .issue_grant(&friend, &spec(SkillPolicy::Auto))
        .await
        .unwrap();
    assert_eq!(old.provider, first);
    daemon.shutdown().await;

    // The identity is lost; the next start makes a new one.
    std::fs::remove_dir_all(dir.path().join("keys")).unwrap();
    let daemon = start(dir.path(), &fake, &clock).await;
    assert_ne!(daemon.shared.signing_device(), first, "a new identity");
    // The first safety pass (the tick is an hour: no second one).
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while daemon
        .shared
        .safety_ticks
        .load(std::sync::atomic::Ordering::SeqCst)
        == 0
    {
        assert!(std::time::Instant::now() < deadline, "no first pass");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Rig {
        daemon,
        fake,
        dir,
        friend,
        old,
    }
}

/// A friend who was NOT removed: the old identity's grant is ended by the
/// first safety pass after the start, once (set aside, its token dropped,
/// no retry), so a next friend is not told the agent is lent; the friend
/// keeps its pin (it pinned the old identity and must pair again to get a
/// grant), and later passes do nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_friends_grant_of_an_earlier_identity_is_ended_once_at_start() {
    let r = rig_after_first_pass().await;
    let s = r.shared();
    assert!(s.orch.store().grant(&r.old.grant_id).unwrap().is_none());
    assert!(s.grant_for(&r.friend).unwrap().is_none());
    assert!(!r.next_friend_told_lent());
    assert!(r.fake.dropped_peers().contains(&r.friend));
    assert_eq!(r.retry_rows(), 0);
    assert!(
        device_dir::DataDir::new(r.dir.path())
            .load_peer(&r.friend)
            .unwrap()
            .is_some()
    );
    let dropped = r.fake.dropped_peers().len();
    for _ in 0..3 {
        s.retry_revocations().await;
    }
    assert!(s.orch.store().grant(&r.old.grant_id).unwrap().is_none());
    assert_eq!(r.fake.dropped_peers().len(), dropped, "nothing more done");
    assert!(!r.next_friend_told_lent());
}

/// A grant of the current identity is never touched by that pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_pass_keeps_a_grant_of_the_current_identity() {
    let r = rig_after_first_pass().await;
    let s = r.shared();
    let new = s
        .issue_grant(&r.friend, &spec(SkillPolicy::Never))
        .await
        .unwrap();
    s.retry_revocations().await;
    let g = s.orch.store().grant(&new.grant_id).unwrap().unwrap();
    assert_eq!(g.status, GrantStatus::Active);
    assert!(
        r.next_friend_told_lent(),
        "the friend holds the agent again"
    );
}

/// Removing the friend drops the old identity's grant once: set aside (no
/// grant the store or admission reads), no retry queued, the runtime
/// token dropped, the pin forgotten; later revocation passes find nothing
/// to do; and the next friend is not told the agent is lent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_friends_grant_of_an_earlier_identity_is_dropped_once() {
    let r = rig_after_identity_change().await;
    let s = r.shared();
    s.unpair_by_user(&r.friend, PinShown::Unchecked)
        .await
        .unwrap();

    // Dropped: no row in the grants, no revocation pending, no retry.
    assert!(s.orch.store().grant(&r.old.grant_id).unwrap().is_none());
    assert!(
        !s.orch
            .store()
            .pending_revocations()
            .unwrap()
            .iter()
            .any(|(g, _)| *g == r.old.grant_id)
    );
    assert_eq!(r.retry_rows(), 0, "no retry queued");
    // The removed friend can't reach the agent: no pin, no runtime token,
    // and no grant for admission to read (it reads the grant by its ID:
    // none is `grant_unknown`).
    assert!(
        device_dir::DataDir::new(r.dir.path())
            .load_peer(&r.friend)
            .unwrap()
            .is_none()
    );
    assert!(s.sealer.peer(&r.friend).is_none());
    assert!(r.fake.dropped_peers().contains(&r.friend));
    assert!(s.grant_for(&r.friend).unwrap().is_none());

    // The next friend is not told the agent is lent.
    assert!(!r.next_friend_told_lent());

    // Later passes: nothing to retry, nothing comes back.
    for _ in 0..3 {
        s.retry_revocations().await;
    }
    assert_eq!(r.retry_rows(), 0);
    assert!(s.orch.store().grant(&r.old.grant_id).unwrap().is_none());
    assert!(!r.next_friend_told_lent());
}

/// A retry queued before this fix (Tess's computer: the removal ran on the
/// old code, so a `revoke_retry` row waits and the grant is active) is
/// finished on the next pass, once: the row goes, the grant is set aside,
/// and no further pass does anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retry_queued_before_is_finished_on_the_next_pass_once() {
    let r = rig_after_identity_change().await;
    let s = r.shared();
    s.sealer
        .wire
        .set_meta(
            &format!("{REVOKE_RETRY}{}", r.old.grant_id),
            &serde_json::json!({"peer": r.friend, "reason": crate::revocation::PEER_UNPAIRED})
                .to_string(),
        )
        .unwrap();
    assert!(r.next_friend_told_lent());
    s.retry_revocations().await;
    assert_eq!(r.retry_rows(), 0);
    assert!(s.orch.store().grant(&r.old.grant_id).unwrap().is_none());
    assert!(r.fake.dropped_peers().contains(&r.friend));
    assert!(!r.next_friend_told_lent());
    s.retry_revocations().await;
    assert_eq!(r.retry_rows(), 0);
}

/// Invited again after the removal, the friend gets only the new grant:
/// a new ID, revision 1, the new identity as provider, the new link's
/// skill policy, not the old grant's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_friend_invited_again_after_removal_gets_only_the_new_terms() {
    let r = rig_after_identity_change().await;
    let s = r.shared();
    s.unpair_by_user(&r.friend, PinShown::Unchecked)
        .await
        .unwrap();
    // Paired again through a new link.
    device_dir::DataDir::new(r.dir.path())
        .save_peer(&pin(2))
        .unwrap();
    let new = s
        .issue_grant(&r.friend, &spec(SkillPolicy::Never))
        .await
        .unwrap();
    assert_new_terms(&r, &new);
}

/// The same when the owner invites the friend again without removing it
/// first: the old identity's grant is no base for the new one, and it is
/// set aside, so its terms are never admitted again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_friend_invited_again_without_a_removal_gets_only_the_new_terms() {
    let r = rig_after_identity_change().await;
    let s = r.shared();
    // `grant.preview` builds on nothing either.
    let p = s
        .preview_grant(&r.friend, &spec(SkillPolicy::Never))
        .await
        .unwrap();
    assert!(p.base.is_none());
    let new = s
        .issue_grant(&r.friend, &spec(SkillPolicy::Never))
        .await
        .unwrap();
    assert_new_terms(&r, &new);
    assert!(s.orch.store().grant(&r.old.grant_id).unwrap().is_none());
}

fn assert_new_terms(r: &Rig, new: &Grant) {
    let s = r.shared();
    assert_ne!(new.grant_id, r.old.grant_id);
    assert_eq!(new.revision, 1);
    assert_eq!(new.provider, s.signing_device());
    assert_eq!(new.status, GrantStatus::Active);
    // The new link's terms, not the old grant's.
    assert_eq!(
        r.old.agent("research").unwrap().skills.get("summarise"),
        Some(&SkillPolicy::Auto)
    );
    let agent = new.agent("research").unwrap();
    assert_eq!(
        agent.skills.get("summarise"),
        Some(&SkillPolicy::Never),
        "{new:?}"
    );
    // The old grant is gone from the store: a request naming it is
    // `grant_unknown`.
    assert!(s.orch.store().grant(&r.old.grant_id).unwrap().is_none());
    let current = s.grant_for(&r.friend).unwrap().unwrap();
    assert_eq!(current.grant_id, new.grant_id);
}

/// The store moves only an active grant of another identity than the one
/// given: never one of this identity, a revoked one, or one that does not
/// read (that one is [`crate::store::TaskStore::set_aside_grant`]'s).
#[test]
fn the_store_sets_aside_only_an_active_grant_of_another_identity() {
    let store = crate::store::TaskStore::open_in_memory().unwrap();
    let now = Timestamp::from_unix_millis(1_800_000_000_000);
    let v: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../docs/protocol/examples/grant.valid.json"
    ))
    .unwrap();
    let base = Grant::from_value(&v).unwrap();
    let ours = base.provider.clone();
    let other = pin(7).record.device_id;
    let fresh = |status| {
        let mut g = base.clone();
        g.grant_id = crate::ids::new_id().parse().unwrap();
        g.status = status;
        store.put_grant(&g).unwrap();
        g
    };
    let active = fresh(GrantStatus::Active);
    let revoked = fresh(GrantStatus::Revoked);
    // Of this identity: kept.
    assert!(
        !store
            .set_aside_grant_of_old_identity(&active.grant_id, &ours, now)
            .unwrap()
    );
    assert!(store.grant(&active.grant_id).unwrap().is_some());
    // Revoked: kept.
    assert!(
        !store
            .set_aside_grant_of_old_identity(&revoked.grant_id, &other, now)
            .unwrap()
    );
    assert!(store.grant(&revoked.grant_id).unwrap().is_some());
    // Active, of another identity than `other`: moved.
    assert!(
        store
            .set_aside_grant_of_old_identity(&active.grant_id, &other, now)
            .unwrap()
    );
    assert!(store.grant(&active.grant_id).unwrap().is_none());
    // Nothing stored: nothing moved.
    assert!(
        !store
            .set_aside_grant_of_old_identity(&active.grant_id, &other, now)
            .unwrap()
    );
}
