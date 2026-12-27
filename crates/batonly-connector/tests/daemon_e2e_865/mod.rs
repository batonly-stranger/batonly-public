//! Item 865: the grant at admission follows the owner's switches, narrowing
//! only. A friend let in by an invite link holds the grant at admission;
//! switching a skill off or "Something else" off re-issues it as its next
//! revision without what was switched off, and the friend's device gets it
//! (sent while it was not reading, read later). Switch-on never widens a
//! live grant (Sam, 16 Dec 2026): switching on again re-issues nothing. A
//! grant the
//! owner issued from the terminal is never touched, and a re-issue that
//! failed is made by the next expiry pass.
//! A module of `daemon_e2e` for its harness (the relay, the friend, the
//! control socket).

use super::*;
use batonly_connector::daemon::OwnerSkillsSetup;
use batonly_connector::owner_skills::{Root, RootKind};
use batonly_core::grant::{Grant, SkillPolicy};
use batonly_core::pairing::invite::JoinerKind;

const AGENT: &str = "research";
const SKILL: &str = "summarise";

/// The owner's connector with its switches: `summarise` switched on (in
/// the owner's program's own folder) and "Something else" on, loaded as
/// the next start loads them.
async fn start_owner(b_dir: &Path, relay: &Relay, fake: &FakeAdapter) -> Daemon {
    let src = b_dir.join("owner-skills");
    let skill_dir = src.join(SKILL);
    std::fs::create_dir_all(&skill_dir).unwrap();
    std::fs::write(
        skill_dir.join("SKILL.md"),
        format!("---\nname: {SKILL}\ndescription: Summarise a text\n---\nSummarise it.\n"),
    )
    .unwrap();
    let mut setup = OwnerSkillsSetup {
        roots: vec![Root {
            kind: RootKind::OpenclawManaged,
            dir: src,
        }],
        ..OwnerSkillsSetup::default()
    };
    let start = |setup: &OwnerSkillsSetup| {
        let mut o = DaemonOptions::new(b_dir.to_path_buf(), agents(), Arc::new(fake.clone()));
        o.tick = Duration::from_millis(100);
        o.orchestrator.ready_poll = Duration::from_millis(10);
        o.control_socket = true;
        o.relay_url = Some(relay.url());
        o.owner_skills = Some(setup.clone());
        Daemon::start(o).unwrap()
    };
    let first = start(&setup);
    assert!(first.wait_ready(T).await && first.wait_connected(T).await);
    {
        let mut s = Socket::open(b_dir).await;
        s.ok(
            "skill.switch_on",
            json!({"agent": AGENT, "skill": SKILL, "confirmed": true}),
        )
        .await;
        s.ok(
            "sharing.something_else_on",
            json!({"agent": AGENT, "confirmed": true}),
        )
        .await;
    }
    first.shutdown().await;
    let cdir = batonly_connector::daemon::connector_dir(b_dir);
    setup.loaded = [(
        AGENT.to_owned(),
        batonly_connector::owner_skills::loadable(&cdir, AGENT).unwrap(),
    )]
    .into();
    let d = start(&setup);
    assert!(d.wait_ready(T).await && d.wait_connected(T).await);
    d
}

/// A friend let in by an invite link, with the grant at admission read.
async fn link_friend(relay: &Relay, s: &mut Socket, b_dir: &Path) -> (Friend, DeviceId, DeviceId) {
    let (id, link) = invite_link(s).await;
    let owner = link.device_id.clone();
    let mut phone = Friend::new(relay).await;
    phone.ask(&link, JoinerKind::Iphone).await;
    phone
        .until("its accept and the grant", &owner, |g| {
            g.iter().any(|(k, _)| k == "invite.accept") && g.iter().any(|(k, _)| k == "grant.issue")
        })
        .await;
    until_b("admitted", || {
        invite_store(b_dir).get(&id).unwrap().holder_admitted
    })
    .await;
    let dev = phone.device();
    (phone, dev, owner)
}

fn agent_of(g: &Grant) -> &batonly_core::grant::AgentGrant {
    g.agents
        .iter()
        .find(|a| a.agent_id.as_str() == AGENT)
        .unwrap()
}

/// The grants the friend's device got, in order.
fn grants_got(f: &Friend) -> Vec<Value> {
    f.got
        .iter()
        .filter(|(k, _)| k == "grant.issue")
        .map(|(_, b)| b["grant"].clone())
        .collect()
}

/// Two more finished expiry passes.
async fn two_passes(h: &batonly_connector::daemon::DaemonHandle) {
    let want = h.expiry_runs() + 2;
    until_b("two expiry passes", || h.expiry_runs() >= want).await;
}

/// A skill switched off, then "Something else" off: each re-issues the
/// grant at admission as its next revision without it, the rest kept, and
/// the friend's device, not reading meanwhile, gets both with the cards
/// after. Switching both on again changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn switching_off_narrows_the_grant_at_admission_and_the_friend_gets_it() {
    watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("865-narrow-b");
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    let daemon = start_owner(&b_dir, &relay, &fake).await;
    let h = daemon.handle();
    let mut s = Socket::open(&b_dir).await;
    let (mut phone, dev, owner) = link_friend(&relay, &mut s, &b_dir).await;
    let before = h.grant_for(&dev).unwrap().unwrap();
    assert_eq!(
        agent_of(&before).skills.get(SKILL),
        Some(&SkillPolicy::Auto)
    );
    assert_eq!(agent_of(&before).plain_chat, Some(SkillPolicy::Auto));

    s.ok("skill.switch_off", json!({"agent": AGENT, "skill": SKILL}))
        .await;
    let off = h.grant_for(&dev).unwrap().unwrap();
    assert_eq!(off.grant_id, before.grant_id);
    assert_eq!(off.revision, before.revision + 1);
    assert!(!agent_of(&off).skills.contains_key(SKILL), "{off:?}");
    assert_eq!(agent_of(&off).plain_chat, Some(SkillPolicy::Auto));
    assert_eq!(off.expires_at, before.expires_at);
    assert_eq!(off.caps, before.caps);
    assert_eq!(off.concurrent_tasks, before.concurrent_tasks);

    s.ok("sharing.something_else_off", json!({"agent": AGENT}))
        .await;
    let closed = h.grant_for(&dev).unwrap().unwrap();
    assert_eq!(closed.revision, before.revision + 2);
    assert_eq!(agent_of(&closed).plain_chat, Some(SkillPolicy::Never));
    assert_eq!(closed.expires_at, before.expires_at);

    // The friend reads now: the last revision came, the cards after it.
    let want = closed.revision;
    phone
        .until("the narrowed grant and its cards", &owner, |g| {
            let i = g
                .iter()
                .rposition(|(k, b)| k == "grant.issue" && b["grant"]["revision"] == json!(want));
            i.is_some_and(|i| g[i..].iter().any(|(k, _)| k == "card.update"))
        })
        .await;
    let last = grants_got(&phone).pop().unwrap();
    assert_eq!(last["agents"][0]["plain_chat"], "never", "{last}");
    assert!(last["agents"][0]["skills"].get(SKILL).is_none(), "{last}");

    // Switch-on never widens a live grant (Sam, 16 Dec 2026): no re-issue,
    // the grant stays as it was.
    s.ok(
        "skill.switch_on",
        json!({"agent": AGENT, "skill": SKILL, "confirmed": true}),
    )
    .await;
    s.ok(
        "sharing.something_else_on",
        json!({"agent": AGENT, "confirmed": true}),
    )
    .await;
    two_passes(&h).await;
    assert_eq!(h.grant_for(&dev).unwrap().unwrap(), closed);
    daemon.shutdown().await;
}

/// A grant the owner issued from the terminal (here over the friend's
/// grant at admission) is never re-issued by a switch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_issued_in_the_terminal_is_not_touched() {
    watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("865-cli-b");
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    let daemon = start_owner(&b_dir, &relay, &fake).await;
    let h = daemon.handle();
    let mut s = Socket::open(&b_dir).await;
    let (_phone, dev, _owner) = link_friend(&relay, &mut s, &b_dir).await;
    let admitted = h.grant_for(&dev).unwrap().unwrap();
    // The owner's own revision over the grant at admission, as `grant
    // issue` makes it: the same shape, so only the record keeps it out.
    let spec = GrantSpec {
        skills: [(SKILL.to_owned(), SkillPolicy::Auto)].into(),
        default_skill_policy: SkillPolicy::Never,
        plain_chat: Some(SkillPolicy::Auto),
        ..auto_spec()
    };
    let out = submit_command(
        &b_dir,
        &json!({"op": "grant.issue", "peer": dev, "spec": common::tied(Some(admitted.clone()), spec)}),
        T,
    )
    .await
    .unwrap();
    let CommandOutcome::Done(v) = out else {
        panic!("the daemon did not run the command")
    };
    assert_eq!(v["ok"], true, "{v}");
    let mine = h.grant_for(&dev).unwrap().unwrap();
    assert_eq!(mine.grant_id, admitted.grant_id);
    assert_eq!(mine.revision, admitted.revision + 1);
    assert_eq!(agent_of(&mine).skills.get(SKILL), Some(&SkillPolicy::Auto));
    assert_eq!(agent_of(&mine).default_skill_policy, SkillPolicy::Never);
    s.ok("skill.switch_off", json!({"agent": AGENT, "skill": SKILL}))
        .await;
    s.ok("sharing.something_else_off", json!({"agent": AGENT}))
        .await;
    two_passes(&h).await;
    assert_eq!(h.grant_for(&dev).unwrap().unwrap(), mine);
    daemon.shutdown().await;
}

/// A re-issue that fails when the switch changes is made by the next
/// expiry pass, once it can be.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_re_issue_that_failed_is_made_by_the_next_pass() {
    watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("865-retry-b");
    let fake = FakeAdapter::new(caps(), Arc::new(batonly_connector::clock::SystemClock));
    let daemon = start_owner(&b_dir, &relay, &fake).await;
    let h = daemon.handle();
    let mut s = Socket::open(&b_dir).await;
    let (_phone, dev, _owner) = link_friend(&relay, &mut s, &b_dir).await;
    let before = h.grant_for(&dev).unwrap().unwrap();
    fake.set_provision_fails(true);
    // The switch itself is made; the grant could not follow it yet.
    s.ok("skill.switch_off", json!({"agent": AGENT, "skill": SKILL}))
        .await;
    two_passes(&h).await;
    assert_eq!(h.grant_for(&dev).unwrap().unwrap(), before);
    fake.set_provision_fails(false);
    until_b("the pass re-issued it", || {
        h.grant_for(&dev).unwrap().is_some_and(|g| {
            g.revision == before.revision + 1 && !agent_of(&g).skills.contains_key(SKILL)
        })
    })
    .await;
    daemon.shutdown().await;
}
