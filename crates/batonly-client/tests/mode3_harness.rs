//! The Mode 3A fake-backed harness (#22): self-tests of the fake sandbox and
//! the scripted B, and one wiring test that the harness compiles against the
//! tip and that the fake follows create / key / copy / destroy semantics.
//!
//! Nothing here needs the Mode 3 host: A's real `Requester` is used only for
//! what exists today (pairing, the own-device mark, grant and card intake).
#![cfg(unix)]

mod support;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use batonly_client::mode3::tunnel_end::Refusal;
use batonly_core::mode3::{CloseReason, Ed25519PublicKey};
use batonly_sandbox::ssh::AuthorizedKey;
use batonly_sandbox::{
    ExecRequest, ImageRef, PullLimit, Resources, SandboxError, SandboxName, SandboxProvider,
    SandboxSpec, SandboxState,
};
use support::fake_sandbox::{FakeHome, FakePower, FakeProvider, FakeSsh, HOST_KEY, IN};
use support::scripted_b::{IMAGE, ScriptedB, detail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const NAME: &str = "bt-0123abcd";

fn spec(name: &str) -> SandboxSpec {
    SandboxSpec {
        name: SandboxName::parse(name).unwrap(),
        image: IMAGE.parse::<ImageRef>().unwrap(),
        resources: Resources::DEFAULT,
        egress: Vec::new(),
        max_lifetime: Duration::from_secs(3600),
        disk_mib: None,
    }
}

fn key(n: u8) -> Ed25519PublicKey {
    let sk = ed25519_dalek::SigningKey::from_bytes(&[n; 32]);
    Ed25519PublicKey::from_bytes(sk.verifying_key().to_bytes()).unwrap()
}

fn auth(n: u8, label: &str) -> AuthorizedKey {
    AuthorizedKey {
        key: key(n),
        label: label.to_owned(),
    }
}

async fn pulled(p: &FakeProvider) {
    let img: ImageRef = IMAGE.parse().unwrap();
    p.pull(&img, PullLimit::new(64, 1024).unwrap())
        .await
        .unwrap();
}

/// The wiring test: create needs a pulled image, a key for the sandbox's
/// attempt is installed and removed, a file is copied in and the output copied
/// out, and destroy leaves nothing (and destroying it again is fine).
#[tokio::test]
async fn the_fake_follows_create_key_copy_destroy() {
    let p = Arc::new(FakeProvider::new());
    let name = SandboxName::parse(NAME).unwrap();
    // `create` never pulls.
    assert!(matches!(
        p.create(&spec(NAME)).await,
        Err(SandboxError::Backend { op: "create", .. })
    ));
    pulled(&p).await;
    p.create(&spec(NAME)).await.unwrap();
    assert_eq!(p.state(&name).await.unwrap(), Some(SandboxState::Running));
    // A name is used once.
    assert!(p.create(&spec(NAME)).await.is_err());

    // The attempt's key goes in and out of the instance's part of the file.
    let ssh = FakeSsh::new(Arc::clone(&p));
    ssh.set_authorized_keys(&[auth(1, "t-1")]).unwrap();
    assert_eq!(ssh.keys(), vec![key(1)]);
    assert_eq!(ssh.host_key(&name).await.unwrap().to_b64u(), HOST_KEY);
    ssh.set_authorized_keys(&[]).unwrap();
    assert_eq!(p.home.authorized().len(), 0);

    // Copy in, the guest writes an output, copy out.
    p.write_file(&name, &format!("{IN}a.txt"), b"in")
        .await
        .unwrap();
    assert!(p.put_output(NAME, "r/result.txt", b"out"));
    p.stop_guest_processes(&name).await.unwrap();
    let l = p.list_outputs(&name).await.unwrap();
    assert_eq!(l.paths, vec!["r/result.txt".to_owned()]);
    let mut sink = Vec::new();
    let r = p
        .read_output(
            &name,
            "r/result.txt",
            &mut sink,
            1024,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert!(r.complete);
    assert_eq!(sink, b"out");

    p.destroy(&name).await.unwrap();
    assert_eq!(p.state(&name).await.unwrap(), None);
    p.destroy(&name).await.unwrap();
    assert_eq!(p.list_own().await.unwrap().len(), 0);
    let ops = p.ops();
    assert!(ops.iter().any(|o| o.starts_with("destroy")), "{ops:?}");
}

#[tokio::test]
async fn pause_resume_stop_follow_the_states() {
    let p = FakeProvider::new();
    let name = SandboxName::parse(NAME).unwrap();
    pulled(&p).await;
    p.create(&spec(NAME)).await.unwrap();
    assert!(p.resume(&name).await.is_err(), "only a paused one resumes");
    p.pause(&name).await.unwrap();
    assert!(p.pause(&name).await.is_err());
    let req = ExecRequest {
        argv: vec!["true".into()],
        user: None,
        timeout: Duration::from_secs(1),
    };
    assert!(p.exec(&name, &req).await.is_err(), "no exec while paused");
    p.resume(&name).await.unwrap();
    assert!(p.exec(&name, &req).await.is_ok());
    let boot = p.run_state(&name).await.unwrap().unwrap().boot;
    p.stop(&name).await.unwrap();
    p.boot_behind_back(NAME);
    let boot2 = p.run_state(&name).await.unwrap().unwrap().boot;
    assert_ne!(boot, boot2, "a stop and a start change the boot identity");
}

#[tokio::test]
async fn the_disk_cap_and_the_disk_range_are_enforced() {
    let p = FakeProvider::new();
    let name = SandboxName::parse(NAME).unwrap();
    pulled(&p).await;
    let mut small = spec(NAME);
    small.disk_mib = Some(512);
    assert!(matches!(
        p.create(&small).await,
        Err(SandboxError::Invalid(_))
    ));
    *p.disk_bytes_override.lock().unwrap() = Some(8);
    p.create(&spec(NAME)).await.unwrap();
    p.write_file(&name, &format!("{IN}a"), b"12345678")
        .await
        .unwrap();
    let e = p
        .write_file(&name, &format!("{IN}b"), b"9")
        .await
        .unwrap_err();
    assert!(matches!(e, SandboxError::Backend { op: "write", .. }));
    assert!(
        !p.put_output(NAME, "o", b"1"),
        "the guest's write fails too"
    );
    // Overwriting a file counts the difference only.
    p.write_file(&name, &format!("{IN}a"), b"abcdefgh")
        .await
        .unwrap();
}

#[tokio::test]
async fn output_listing_applies_a_checks_and_caps() {
    let p = FakeProvider::new();
    let name = SandboxName::parse(NAME).unwrap();
    pulled(&p).await;
    p.create(&spec(NAME)).await.unwrap();
    p.put_output(NAME, "ok.txt", b"x");
    p.put_output(NAME, "a/../b", b"x");
    p.put_output(NAME, "a//b", b"x");
    p.put_output(NAME, "n\nl", b"x");
    let l = p.list_outputs(&name).await.unwrap();
    assert_eq!(l.paths, vec!["ok.txt".to_owned()]);
    assert_eq!(l.dropped, 3);
    for i in 0..300 {
        p.put_output(NAME, &format!("f{i:03}"), b"x");
    }
    let l = p.list_outputs(&name).await.unwrap();
    assert_eq!(l.paths.len(), batonly_sandbox::MAX_OUTPUTS);
    // A read past the cap is incomplete.
    p.put_output(NAME, "big", b"0123456789");
    let mut sink = Vec::new();
    let r = p
        .read_output(&name, "big", &mut sink, 4, Duration::from_secs(1))
        .await
        .unwrap();
    assert!(!r.complete);
}

#[tokio::test]
async fn keys_are_per_instance_and_merge_on_a_shared_home() {
    let one = Arc::new(FakeProvider::on_home(Arc::new(FakeHome::default()), "aaa"));
    let two = Arc::new(one.sibling("bbb"));
    let (s1, s2) = (
        FakeSsh::new(Arc::clone(&one)),
        FakeSsh::new(Arc::clone(&two)),
    );
    s1.set_authorized_keys(&[auth(1, "t-1")]).unwrap();
    s2.set_authorized_keys(&[auth(2, "t-2"), auth(3, "t-3")])
        .unwrap();
    assert_eq!(one.home.authorized().len(), 3);
    // One instance rewriting its set never drops the other's.
    s1.set_authorized_keys(&[]).unwrap();
    assert_eq!(s2.keys(), vec![key(2), key(3)]);
    assert_eq!(s1.keys().len(), 0);
    assert_eq!(one.home.authorized().len(), 2);
    // Labels and ids are checked as the real crate checks them.
    assert!(s1.set_authorized_keys(&[auth(1, "Bad Label")]).is_err());
    assert!(one.home.write_keys("not valid!", &[]).is_err());
    one.home.forget_keys("bbb").unwrap();
    assert_eq!(one.home.authorized().len(), 0);
    assert!(one.home.forget_keys("default").is_err());
}

#[tokio::test]
async fn the_instance_registry_and_forget_report_as_the_backend_does() {
    let home = Arc::new(FakeHome::default());
    let one = FakeProvider::on_home(Arc::clone(&home), "aaa");
    let dir = std::path::Path::new("/data/a");
    let reg = home.register_instance("aaa", dir).unwrap();
    assert!(matches!(
        home.register_instance("aaa", dir),
        Err(SandboxError::Busy(_))
    ));
    assert!(home.register_instance("default", dir).is_err());
    let two = one.sibling("bbb");
    let reg2 = home
        .register_instance("bbb", std::path::Path::new("/data/b"))
        .unwrap();
    let others = home.other_instances("aaa");
    assert_eq!(others.len(), 1);
    assert!(others[0].running);

    // Sandboxes are listed per instance.
    pulled(&one).await;
    one.create(&spec(NAME)).await.unwrap();
    two.create(&spec("bt-4567cdef")).await.unwrap();
    assert_eq!(one.list_own().await.unwrap().len(), 1);
    assert_eq!(two.list_own().await.unwrap().len(), 1);

    // A running instance is not forgotten; one that stopped is, with its
    // sandboxes, keys and registration.
    assert!(matches!(
        one.forget_instance("bbb"),
        Err(SandboxError::Busy(_))
    ));
    drop(reg2);
    FakeSsh::new(Arc::new(two.sibling("bbb")))
        .set_authorized_keys(&[auth(7, "t-7")])
        .unwrap();
    // One sandbox that can't be shown to carry the label: incomplete.
    two.unlabelled.lock().unwrap().insert("bt-4567cdef".into());
    // (`two` and `one` share the home, so `one` forgets `bbb` through its own
    // list of the stubborn names.)
    one.unlabelled.lock().unwrap().insert("bt-4567cdef".into());
    let e = one.forget_instance("bbb").unwrap_err();
    assert!(
        matches!(e, SandboxError::Incomplete { left: 1, .. }),
        "{e:?}"
    );
    assert_eq!(home.other_instances("aaa").len(), 1, "registration stays");
    assert_eq!(
        home.authorized().len(),
        0,
        "the instance's keys went first, before the failure"
    );
    one.unlabelled.lock().unwrap().clear();
    one.forget_instance("bbb").unwrap();
    assert_eq!(home.other_instances("aaa").len(), 0);
    assert_eq!(home.authorized().len(), 0);
    assert_eq!(one.names(), vec![NAME.to_owned()]);
    assert!(one.forget_instance("aaa").is_err(), "not itself");
    drop(reg);
}

#[tokio::test]
async fn the_fake_ssh_server_serves_a_running_sandbox_only() {
    let p = Arc::new(FakeProvider::new());
    let name = SandboxName::parse(NAME).unwrap();
    pulled(&p).await;
    p.create(&spec(NAME)).await.unwrap();
    let ssh = FakeSsh::new(Arc::clone(&p));
    let server = ssh.server(&name);
    let boot = server.check().await.unwrap();
    assert!(boot.is_some());
    p.expire(NAME);
    assert!(matches!(
        server.check().await,
        Err(Refusal::NotRunning(Some(SandboxState::Stopped)))
    ));
    p.destroy(&name).await.unwrap();
    assert!(matches!(
        server.check().await,
        Err(Refusal::NotRunning(None))
    ));
    // A backend that is no longer a tested version refuses.
    p.not_ready.store(true, Ordering::SeqCst);
    assert!(matches!(server.check().await, Err(Refusal::NotAllowed(_))));
    p.not_ready.store(false, Ordering::SeqCst);
    // `cat` echoes, and a spawn is counted.
    let mut proc = server.spawn().unwrap();
    proc.input.write_all(b"hi").await.unwrap();
    let mut buf = [0u8; 2];
    proc.output.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hi");
    proc.control.kill().await;
    assert_eq!(ssh.spawns.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn failures_are_scripted_and_the_relaxed_profile_refuses_egress() {
    let p = FakeProvider::new();
    let img: ImageRef = IMAGE.parse().unwrap();
    *p.fail_pull.lock().unwrap() = Some(SandboxError::Policy("too big".into()));
    assert!(
        p.pull(&img, PullLimit::new(64, 1024).unwrap())
            .await
            .is_err()
    );
    pulled(&p).await;
    *p.fail_create.lock().unwrap() = Some(SandboxError::Timeout { op: "create" });
    assert!(p.create(&spec(NAME)).await.is_err());
    p.relaxed.store(true, Ordering::SeqCst);
    let mut with_egress = spec(NAME);
    with_egress.egress = vec!["a.example.com:443".parse().unwrap()];
    assert!(matches!(
        p.create(&with_egress).await,
        Err(SandboxError::Unavailable(_))
    ));
    p.create(&spec(NAME)).await.unwrap();
    *p.fail_destroy.lock().unwrap() = Some(SandboxError::Incomplete {
        op: "destroy",
        left: 1,
    });
    let name = SandboxName::parse(NAME).unwrap();
    assert!(p.destroy(&name).await.is_err());
    p.destroy(&name).await.unwrap();
}

#[test]
fn the_fake_power_counts_live_assertions() {
    use batonly_client::power::KeepAwake;
    let fake = FakePower::default();
    let (held, taken) = (Arc::clone(&fake.held), Arc::clone(&fake.taken));
    let ka = KeepAwake::with_backend(Box::new(fake));
    let g = ka.acquire("mode 3 task").unwrap();
    assert_eq!(held.load(Ordering::SeqCst), 1);
    drop(g);
    assert_eq!(held.load(Ordering::SeqCst), 0);
    assert_eq!(taken.load(Ordering::SeqCst), 1);
}

#[test]
fn detail_codes_go_through_one_seam() {
    for c in detail::A_DETAIL_CODES {
        assert!(detail::is_a_code(c), "{c}");
    }
    // Backend text is never a code.
    assert!(!detail::is_a_code("sandbox backend failed (create): boom"));
    assert!(!detail::is_a_code("Pull_Failed"));
    assert!(!detail::is_code_shaped(""));
    assert!(!detail::is_code_shaped(&"a".repeat(65)));
}

/// B's script against A's real `Requester`: pair, mark, share a card with a
/// Mode 3 entry, and A takes it as an own-device Mode 3 offer.
#[test]
fn the_scripted_b_pairs_shares_and_asks_for_a_tunnel() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ScriptedB::new();
    let mut a = b.pair_own_device(dir.path(), "ws://127.0.0.1:4100/v1/ws");
    b.share(&mut a, &ScriptedB::sandbox(&[]));
    assert!(a.holds_own_device(&b.id()));
    a.mode3_send_allowed(&b.id(), "research").unwrap();
    // The wire shapes B sends pass the core's own checks.
    assert!(b.take_from_a(&a).iter().all(|e| !e.is("tunnel.offer")));
    assert!(detail::is_a_code("no_attach"));
    // Reasons by role: nothing is shared but `task_ended` and `error`.
    assert!(support::scripted_b::B_CLOSE_REASONS.contains(&CloseReason::Unreachable));
    assert!(!support::scripted_b::A_CLOSE_REASONS.contains(&CloseReason::Unreachable));
    assert!(support::scripted_b::A_CLOSE_REASONS.contains(&CloseReason::SandboxLost));
    assert!(!support::scripted_b::B_CLOSE_REASONS.contains(&CloseReason::SandboxLost));
}

async fn read_r(
    p: &FakeProvider,
    name: &SandboxName,
    sink: &mut Vec<u8>,
) -> Result<batonly_sandbox::ReadOutcome, SandboxError> {
    p.read_output(name, "r.txt", sink, 10, Duration::from_secs(1))
        .await
}

#[tokio::test]
async fn copy_out_needs_a_running_sandbox() {
    let p = FakeProvider::new();
    let name = SandboxName::parse(NAME).unwrap();
    pulled(&p).await;
    p.create(&spec(NAME)).await.unwrap();
    p.put_output(NAME, "r.txt", b"x");
    let mut sink = Vec::new();
    // Stop guest processes, copy, then pause (mode3.md § 8): the order works.
    p.stop_guest_processes(&name).await.unwrap();
    assert!(read_r(&p, &name, &mut sink).await.unwrap().complete);
    p.pause(&name).await.unwrap();
    assert!(p.stop_guest_processes(&name).await.is_err());
    assert!(p.list_outputs(&name).await.is_err());
    assert!(read_r(&p, &name, &mut sink).await.is_err());
    // Nor from a stopped one's disk.
    p.resume(&name).await.unwrap();
    p.stop(&name).await.unwrap();
    assert!(p.list_outputs(&name).await.is_err());
    assert!(read_r(&p, &name, &mut sink).await.is_err());
}

#[tokio::test]
async fn a_missing_output_is_a_failed_file_and_egress_needs_the_proxy() {
    let p = FakeProvider::new();
    let name = SandboxName::parse(NAME).unwrap();
    pulled(&p).await;
    p.create(&spec(NAME)).await.unwrap();
    let mut sink = Vec::new();
    let r = p
        .read_output(&name, "gone", &mut sink, 10, Duration::from_secs(1))
        .await
        .unwrap();
    assert!(!r.complete);
    assert_eq!(r.written, 0);
    p.no_egress_proxy.store(true, Ordering::SeqCst);
    let mut with_egress = spec("bt-4567cdef");
    with_egress.egress = vec!["a.example.com:443".parse().unwrap()];
    assert!(matches!(
        p.create(&with_egress).await,
        Err(SandboxError::Unavailable(_))
    ));
    // Listing is sorted.
    p.no_egress_proxy.store(false, Ordering::SeqCst);
    p.create(&spec("bt-0000aaaa")).await.unwrap();
    let names: Vec<String> = p
        .list_own()
        .await
        .unwrap()
        .iter()
        .map(|n| n.as_str().to_owned())
        .collect();
    assert_eq!(names, vec!["bt-0000aaaa".to_owned(), NAME.to_owned()]);
}

// ---------- the scripted B's own order checks ----------

fn world() -> (
    ScriptedB,
    batonly_client::requester::Requester,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ScriptedB::new();
    let mut a = b.pair_own_device(dir.path(), "ws://127.0.0.1:4100/v1/ws");
    b.share(&mut a, &ScriptedB::sandbox(&[]));
    (b, a, dir)
}

fn offer_json(tunnel_id: &str) -> batonly_core::mode3::TunnelOffer {
    serde_json::from_value(serde_json::json!({
        "task_id": "t1",
        "tunnel_id": tunnel_id,
        "stream_secret": "A".repeat(43),
        "host_key": HOST_KEY,
        "expires_at": "2030-01-01T00:00:00Z",
    }))
    .unwrap()
}

#[test]
#[should_panic(expected = "terminal event goes before tunnel.close")]
fn b_cannot_close_before_the_terminal_event() {
    let (mut b, mut a, _d) = world();
    b.adopt_task("t1");
    b.close_tunnel(&mut a, "t1", None, CloseReason::TaskEnded, None);
}

#[test]
#[should_panic(expected = "one tunnel.request per attempt")]
fn b_sends_one_request_per_attempt() {
    let (mut b, mut a, _d) = world();
    b.adopt_task("t1");
    b.request_tunnel(&mut a, "t1");
    b.request_tunnel(&mut a, "t1");
}

#[test]
#[should_panic(expected = "only for a task A has accepted")]
fn b_requests_only_for_an_accepted_task() {
    let (mut b, mut a, _d) = world();
    b.request_tunnel(&mut a, "t1");
}

#[test]
fn the_overtaking_request_has_a_raw_variant() {
    let (mut b, mut a, _d) = world();
    b.request_tunnel_raw(&mut a, "t1");
    assert_eq!(b.client_key("t1").as_bytes().len(), 32);
}

#[test]
#[should_panic(expected = "does not send tunnel.close sandbox_lost")]
fn b_does_not_send_a_reason_of_a() {
    let (mut b, mut a, _d) = world();
    b.adopt_task("t1");
    b.close_tunnel(&mut a, "t1", None, CloseReason::SandboxLost, None);
}

#[test]
#[should_panic(expected = "only conn + 1 replaces")]
fn the_stream_may_not_jump_conns() {
    let (mut b, _a, _d) = world();
    let offer = offer_json("019a7a3e-7400-7000-8000-0000000000f2");
    let timing = || batonly_relay_client::stream::Timing::default();
    b.stream_config(&offer, "ws://r/v1/ws", "wss://s", 0, timing());
    b.stream_config(&offer, "ws://r/v1/ws", "wss://s", 1, timing());
    b.stream_config(&offer, "ws://r/v1/ws", "wss://s", 3, timing());
}

#[test]
#[should_panic(expected = "first connection is conn 0")]
fn the_stream_starts_at_conn_zero() {
    let (mut b, _a, _d) = world();
    let offer = offer_json("019a7a3e-7400-7000-8000-0000000000f3");
    b.stream_config(
        &offer,
        "ws://r/v1/ws",
        "wss://s",
        1,
        batonly_relay_client::stream::Timing::default(),
    );
}
