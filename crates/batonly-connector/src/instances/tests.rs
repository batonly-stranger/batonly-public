//! The instance lifecycle on the fake runtime (instances.md § 4): the state
//! machine, crashes at each step and the sweep, the § 4.2 race table, IDs
//! never reused, the hostile-requester canary, and the requester key.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use batonly_core::grant::{Grant, GrantStatus};
use batonly_core::types::{DeviceId, Mode, Timestamp, Uuid7, b64u_encode};
use tokio::sync::Notify;

use super::lifecycle::{
    GrantLiveness, GrantOps, GrantUnknown, InstanceError, InstanceEvent, InstanceHost,
    InstanceManager, ReattachRefusal, TaskPath, VecSink, needs_copy,
};
use super::paths::Namespace;
use super::runtime::{FakeInstanceRuntime, FakeOp, Fault, RuntimeRecord};
use super::settings::InstanceSettings;
use super::store::{
    CarriedSkills, EndReason, Ended, Failure, FailureCode, InstanceRecord, InstanceState, Payer,
    PendingOp, SkillPin,
};
use super::{InstanceId, RequesterId};
use crate::store::{StoreError, TaskStore};

#[derive(Debug, Default)]
struct TestHost {
    open: Mutex<HashMap<InstanceId, u32>>,
    grants: Mutex<HashMap<Uuid7, Result<GrantLiveness, GrantUnknown>>>,
    free_mb: AtomicU64,
}

impl TestHost {
    fn set_open(&self, id: &InstanceId, n: u32) {
        self.open.lock().unwrap().insert(id.clone(), n);
    }
    fn set_unknown(&self, g: &Uuid7) {
        self.grants
            .lock()
            .unwrap()
            .insert(g.clone(), Err(GrantUnknown));
    }
    fn set_grant(&self, g: &Uuid7, l: GrantLiveness) {
        self.grants.lock().unwrap().insert(g.clone(), Ok(l));
    }
}

impl InstanceHost for TestHost {
    fn open_tasks(&self, instance: &InstanceId) -> u32 {
        self.open
            .lock()
            .unwrap()
            .get(instance)
            .copied()
            .unwrap_or(0)
    }
    fn grant(&self, grant_id: &Uuid7) -> Result<GrantLiveness, GrantUnknown> {
        self.grants
            .lock()
            .unwrap()
            .get(grant_id)
            .copied()
            .unwrap_or(Ok(GrantLiveness::Missing))
    }
    fn free_disk_mb(&self, _path: &Path) -> std::io::Result<u64> {
        Ok(self.free_mb.load(Ordering::SeqCst))
    }
}

type Mgr = InstanceManager<FakeInstanceRuntime>;

struct Fx {
    dir: tempfile::TempDir,
    store: Arc<TaskStore>,
    rt: FakeInstanceRuntime,
    host: Arc<TestHost>,
    sink: Arc<VecSink>,
    mgr: Arc<Mgr>,
    ops: Arc<tokio::sync::Mutex<()>>,
    settings: InstanceSettings,
}

const AGENT: &str = "research";

fn t(s: i64) -> Timestamp {
    Timestamp::from_unix_seconds(1_800_000_000 + s)
}

const DAY: i64 = 86_400;

fn device(n: u8) -> DeviceId {
    b64u_encode([n; 32]).parse().unwrap()
}

fn grant_id(n: u8) -> Uuid7 {
    format!("019a7a3e-4000-7000-8000-0000000000{n:02x}")
        .parse()
        .unwrap()
}

fn skills() -> CarriedSkills {
    CarriedSkills::new(vec![SkillPin {
        name: "summarise".into(),
        sha256: "ab".repeat(32),
    }])
}

fn ns_of(dir: &Path) -> Namespace {
    Namespace::with_sibling_orphans(dir.join("batonly-shared/instances")).unwrap()
}

impl Fx {
    fn new() -> Self {
        Self::with(InstanceSettings::default())
    }

    fn with(settings: InstanceSettings) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(TaskStore::open(&dir.path().join("wire.sqlite")).unwrap());
        let rt = FakeInstanceRuntime::new();
        let host = Arc::new(TestHost::default());
        host.free_mb.store(100_000, Ordering::SeqCst);
        let sink = Arc::new(VecSink::default());
        let ops = Arc::new(tokio::sync::Mutex::new(()));
        let mgr = Arc::new(
            InstanceManager::new(
                store.clone(),
                rt.clone(),
                ns_of(dir.path()),
                settings.clone(),
                host.clone(),
                sink.clone(),
                ops.clone(),
            )
            .unwrap(),
        );
        Self {
            dir,
            store,
            rt,
            host,
            sink,
            mgr,
            ops,
            settings,
        }
    }

    /// A connector restart after a crash: a new store handle on the same
    /// file and a new manager over the same runtime and directories.
    fn restart(&mut self) {
        self.store = Arc::new(TaskStore::open(&self.dir.path().join("wire.sqlite")).unwrap());
        self.mgr = Arc::new(
            InstanceManager::new(
                self.store.clone(),
                self.rt.clone(),
                ns_of(self.dir.path()),
                self.settings.clone(),
                self.host.clone(),
                self.sink.clone(),
                self.ops.clone(),
            )
            .unwrap(),
        );
    }

    fn crash_hook(&self) -> Arc<dyn Fn() + Send + Sync> {
        let s = self.store.clone();
        Arc::new(move || s.crash_now())
    }

    fn ns(&self) -> Namespace {
        ns_of(self.dir.path())
    }

    fn rec(&self, id: &InstanceId) -> InstanceRecord {
        self.store.instance(id).unwrap().unwrap()
    }

    /// Pair `dev`, grant it `g` (live) and create its copy.
    async fn grant(&self, dev: u8, g: u8, now: Timestamp) -> (RequesterId, InstanceRecord) {
        let guard = self.ops.lock().await;
        let ops = GrantOps::new(guard);
        let rq = self.mgr.mint_requester(&ops, &device(dev), now).unwrap();
        self.host
            .set_grant(&grant_id(g), GrantLiveness::Live { expires_at: None });
        let rec = self
            .mgr
            .create_or_reattach(
                &ops,
                &rq,
                AGENT,
                &grant_id(g),
                Payer::Provider,
                skills(),
                false,
                now,
            )
            .await
            .unwrap();
        (rq, rec)
    }

    async fn sweep(&self, now: Timestamp) -> super::SweepReport {
        let guard = self.ops.lock().await;
        let ops = GrantOps::new(guard);
        self.mgr.sweep(&ops, now).await
    }

    /// The copy is still there.
    fn gone_not(&self, id: &InstanceId) {
        assert!(self.ns().dir_for(id).exists(), "{id}: directory gone");
    }

    /// Nothing of `id` is left: no directory, no runtime entry.
    fn gone(&self, id: &InstanceId) {
        assert!(!self.ns().dir_for(id).exists(), "{id}: directory left");
        assert!(!self.rt.has_entry(id), "{id}: runtime entry left");
    }

    /// Every file under the data directory, recursively.
    fn all_files(&self) -> Vec<PathBuf> {
        fn walk(p: &Path, out: &mut Vec<PathBuf>) {
            if let Ok(rd) = std::fs::read_dir(p) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        walk(&p, out);
                    } else {
                        out.push(p);
                    }
                }
            }
        }
        let mut out = Vec::new();
        walk(self.dir.path(), &mut out);
        out
    }
}

macro_rules! ops {
    ($fx:expr) => {
        GrantOps::new($fx.ops.lock().await)
    };
}

fn rr(rec: &InstanceRecord) -> RuntimeRecord {
    RuntimeRecord {
        instance_id: rec.instance_id.clone(),
        data: rec.runtime.clone().unwrap_or_default(),
    }
}

fn ended(reason: EndReason, at: Timestamp) -> Ended {
    Ended { reason, at }
}

// ---- Basic flows ----

#[tokio::test]
async fn create_makes_a_ready_private_copy_with_a_token() {
    let fx = Fx::new();
    let (rq, rec) = fx.grant(1, 1, t(0)).await;
    assert_eq!(rec.state, InstanceState::Ready);
    assert_eq!(rec.requester_id, rq);
    assert!(rec.op.is_none());
    assert!(fx.rt.token(&rec.instance_id).is_some());
    assert!(fx.ns().dir_for(&rec.instance_id).is_dir());
    let events = fx.sink.take();
    let states: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            InstanceEvent::StateChanged { from, to, .. } => Some((*from, *to)),
            InstanceEvent::OrphanFound { .. } => None,
        })
        .collect();
    assert_eq!(
        states,
        [
            (None, InstanceState::Creating),
            (Some(InstanceState::Creating), InstanceState::Ready)
        ]
    );
    // A renewal keeps the copy.
    let again = {
        let ops = ops!(fx);
        fx.mgr
            .create_or_reattach(
                &ops,
                &rq,
                AGENT,
                &grant_id(1),
                Payer::Provider,
                skills(),
                false,
                t(1),
            )
            .await
            .unwrap()
    };
    assert_eq!(again.instance_id, rec.instance_id);
}

#[test]
fn only_modes_1_and_2_need_a_copy() {
    assert!(!needs_copy(&[Mode::AHostsExecution]));
    assert!(!needs_copy(&[]));
    assert!(needs_copy(&[Mode::BHosts, Mode::AHostsExecution]));
    assert!(needs_copy(&[Mode::APaysTokens]));
}

#[tokio::test]
async fn disk_low_refuses_and_leaves_a_failed_record() {
    let fx = Fx::new();
    fx.host.free_mb.store(100, Ordering::SeqCst);
    let ops = ops!(fx);
    let rq = fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap();
    let err = fx
        .mgr
        .create_or_reattach(
            &ops,
            &rq,
            AGENT,
            &grant_id(1),
            Payer::Provider,
            skills(),
            false,
            t(0),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            InstanceError::DiskLow {
                free_mb: 100,
                min_free_mb: 2048
            }
        ),
        "{err:?}"
    );
    assert_eq!(err.code(), Some("disk_low"));
    let rec = fx.store.live_instance(&rq, AGENT).unwrap().unwrap();
    assert_eq!(rec.state, InstanceState::Failed);
    assert_eq!(rec.failed.unwrap().code, FailureCode::DiskLow);
}

#[tokio::test]
async fn a_runtime_failure_is_create_failed() {
    let fx = Fx::new();
    fx.rt.fault(FakeOp::Verify, 1, Fault::Fail);
    let ops = ops!(fx);
    let rq = fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap();
    let err = fx
        .mgr
        .create_or_reattach(
            &ops,
            &rq,
            AGENT,
            &grant_id(1),
            Payer::Provider,
            skills(),
            false,
            t(0),
        )
        .await
        .unwrap_err();
    let InstanceError::CreateFailed { failure } = err else {
        panic!("{err:?}")
    };
    assert_eq!(failure.code, FailureCode::RuntimeWriteFailed);
    assert_eq!(failure.params["detail_code"], "injected");
}

#[tokio::test]
async fn revoke_with_zero_retention_purges_once_drained() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    fx.host.set_open(&id, 1);
    let ops = ops!(fx);
    let s = fx
        .mgr
        .suspend(&ops, &id, ended(EndReason::Revoked, t(10)), t(10))
        .await
        .unwrap();
    assert_eq!(s.state, InstanceState::Suspended);
    assert!(fx.rt.token(&id).is_none(), "token removed at once");
    assert!(matches!(
        fx.mgr.drained(&ops, &id, t(11)).await,
        Err(InstanceError::HasOpenTasks { open_tasks: 1 })
    ));
    fx.host.set_open(&id, 0);
    let p = fx.mgr.drained(&ops, &id, t(12)).await.unwrap();
    assert_eq!(p.state, InstanceState::Purged);
    assert!(p.runtime.is_none() && p.skills.skills.is_empty());
    assert_eq!(p.ended.unwrap().reason, EndReason::Revoked);
    fx.gone(&id);
}

#[tokio::test]
async fn expiry_retains_then_reattaches_with_the_same_epoch() {
    let fx = Fx::new();
    let (rq, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    let ops = ops!(fx);
    fx.mgr
        .suspend(&ops, &id, ended(EndReason::Expired, t(100)), t(100))
        .await
        .unwrap();
    let r = fx.mgr.drained(&ops, &id, t(200)).await.unwrap();
    assert_eq!(r.state, InstanceState::Retained);
    assert_eq!(r.keep_until, Some(t(100 + 30 * DAY)), "from expires_at");
    let old_token = fx.rt.token(&id);
    assert!(old_token.is_none());
    fx.host
        .set_grant(&grant_id(2), GrantLiveness::Live { expires_at: None });
    let back = fx
        .mgr
        .create_or_reattach(
            &ops,
            &rq,
            AGENT,
            &grant_id(2),
            Payer::Requester,
            skills(),
            false,
            t(300),
        )
        .await
        .unwrap();
    assert_eq!(back.instance_id, id);
    assert_eq!(back.state, InstanceState::Ready);
    assert_eq!(back.epoch, rec.epoch, "same copy, same epoch");
    assert_eq!(back.grant_id, grant_id(2));
    assert_eq!(back.payer, Payer::Requester);
    assert!(back.keep_until.is_none() && back.ended.is_none());
    assert!(fx.rt.token(&id).is_some(), "fresh token");
}

#[tokio::test]
async fn fresh_purges_and_creates_a_new_copy_and_epoch() {
    let fx = Fx::new();
    let (rq, rec) = fx.grant(1, 1, t(0)).await;
    let ops = ops!(fx);
    let new = fx
        .mgr
        .create_or_reattach(
            &ops,
            &rq,
            AGENT,
            &grant_id(1),
            Payer::Provider,
            skills(),
            true,
            t(5),
        )
        .await
        .unwrap();
    assert_ne!(new.instance_id, rec.instance_id);
    assert_ne!(new.epoch, rec.epoch);
    assert_eq!(new.state, InstanceState::Ready);
    assert_eq!(fx.rec(&rec.instance_id).state, InstanceState::Purged);
    fx.gone(&rec.instance_id);
}

#[tokio::test]
async fn reset_gives_a_new_id_and_epoch_and_keeps_the_grant() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let ops = ops!(fx);
    let new = fx.mgr.reset(&ops, &rec.instance_id, t(5)).await.unwrap();
    assert_ne!(new.instance_id, rec.instance_id);
    assert_ne!(new.epoch, rec.epoch);
    assert_eq!(new.grant_id, rec.grant_id);
    assert_eq!(new.skills, rec.skills);
    let old = fx.rec(&rec.instance_id);
    assert_eq!(old.state, InstanceState::Purged);
    assert_eq!(old.ended.unwrap().reason, EndReason::Reset);
    fx.gone(&rec.instance_id);
}

#[tokio::test]
async fn export_writes_a_new_private_directory_only() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    let out = fx.dir.path().join("export");
    let e = fx.mgr.export(&id, &out).await.unwrap();
    assert_eq!(e.path, out);
    assert!(e.bytes > 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&out).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    let again = fx.mgr.export(&id, &out).await.unwrap_err();
    assert_eq!(again.code(), Some("out_dir_unsafe"));
    #[cfg(unix)]
    {
        let link = fx.dir.path().join("link");
        std::os::unix::fs::symlink(fx.dir.path().join("nowhere"), &link).unwrap();
        assert_eq!(
            fx.mgr.export(&id, &link).await.unwrap_err().code(),
            Some("out_dir_unsafe")
        );
    }
    fx.rt.fault(FakeOp::Export, 1, Fault::Fail);
    let err = fx
        .mgr
        .export(&id, &fx.dir.path().join("export2"))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, InstanceError::ExportFailed { detail_code } if detail_code == "injected"),
        "{err:?}"
    );
}

// ---- 1. The state machine, table-driven ----

/// Build a copy in `state`.
async fn in_state(fx: &Fx, state: InstanceState) -> InstanceId {
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    let ops = ops!(fx);
    match state {
        InstanceState::Ready => {}
        InstanceState::Suspended => {
            fx.host.set_open(&id, 1);
            fx.mgr
                .suspend(&ops, &id, ended(EndReason::Revoked, t(1)), t(1))
                .await
                .unwrap();
        }
        InstanceState::Held => {
            fx.mgr.hold_for_rotation(&ops, &id, t(1)).await.unwrap();
        }
        InstanceState::Retained => {
            fx.mgr
                .suspend(&ops, &id, ended(EndReason::Expired, t(1)), t(1))
                .await
                .unwrap();
            fx.mgr.drained(&ops, &id, t(2)).await.unwrap();
        }
        InstanceState::Failed => {
            let mut r = fx.rec(&id);
            let g = r.generation;
            r.state = InstanceState::Failed;
            r.failed = Some(super::store::Failure {
                code: FailureCode::InstanceFull,
                params: serde_json::Map::new(),
            });
            r.generation += 1;
            assert!(fx.store.write_instance(&r, g).unwrap());
        }
        InstanceState::Purged => {
            fx.mgr.reset(&ops, &id, t(1)).await.unwrap();
        }
        InstanceState::Creating | InstanceState::Purging => unreachable!(),
    }
    assert_eq!(fx.rec(&id).state, state);
    id
}

#[derive(Debug, Clone, Copy)]
enum Op {
    Purge,
    PurgeForce,
    Reset,
    Regrant,
    Drained,
    Export,
    Context,
}

/// `Ok(state after)` or `Err(code)`.
async fn run_op(fx: &Fx, id: &InstanceId, op: Op) -> Result<InstanceState, String> {
    let ops = ops!(fx);
    let now = t(10);
    let code = |e: InstanceError| {
        e.code().map_or_else(
            || {
                format!("{e:?}")
                    .split_whitespace()
                    .next()
                    .unwrap()
                    .trim_end_matches('{')
                    .to_owned()
            },
            str::to_owned,
        )
    };
    let rq = fx.rec(id).requester_id;
    let r = match op {
        Op::Purge => fx.mgr.purge(&ops, id, false, now).await.map(|_| ()),
        Op::PurgeForce => fx.mgr.purge(&ops, id, true, now).await.map(|_| ()),
        Op::Reset => fx.mgr.reset(&ops, id, now).await.map(|_| ()),
        Op::Regrant => fx
            .mgr
            .create_or_reattach(
                &ops,
                &rq,
                AGENT,
                &grant_id(1),
                Payer::Provider,
                skills(),
                false,
                now,
            )
            .await
            .map(|_| ()),
        Op::Drained => fx.mgr.drained(&ops, id, now).await.map(|_| ()),
        Op::Export => fx
            .mgr
            .export(id, &fx.dir.path().join(format!("out-{op:?}")))
            .await
            .map(|_| ()),
        Op::Context => fx.mgr.context(id, "ctx-1").map(|_| ()),
    };
    match r {
        Ok(()) => Ok(fx.rec(id).state),
        Err(e) => Err(code(e)),
    }
}

#[tokio::test]
async fn every_call_in_every_state_is_allowed_or_refused_as_the_spec_says() {
    use InstanceState::{Failed, Held, Purged, Ready, Retained, Suspended};
    let ok = |s| Ok::<_, String>(s);
    let err = |c: &str| Err::<InstanceState, _>(c.to_owned());
    // (state, call, expected): § 4.5, § 4.8, § 4.4, § 4.7.
    let table: Vec<(InstanceState, Op, Result<InstanceState, String>)> = vec![
        (Ready, Op::Purge, err("not_ended")),
        (Ready, Op::PurgeForce, err("not_ended")),
        (Ready, Op::Reset, ok(Purged)),
        (Ready, Op::Regrant, ok(Ready)),
        (Ready, Op::Drained, err("Busy")),
        (Ready, Op::Export, ok(Ready)),
        (Ready, Op::Context, ok(Ready)),
        (Suspended, Op::Purge, err("not_ended")),
        (Suspended, Op::Reset, err("not_ended")),
        (Suspended, Op::Regrant, err("Busy")),
        (Suspended, Op::Drained, err("has_open_tasks")),
        (Suspended, Op::Export, ok(Suspended)),
        (Held, Op::Purge, err("rotation_held")),
        (Held, Op::PurgeForce, ok(Purged)),
        (Held, Op::Reset, err("not_ended")),
        (Held, Op::Regrant, err("rotation_held")),
        (Held, Op::Drained, ok(Held)),
        (Held, Op::Export, ok(Held)),
        (Retained, Op::Purge, ok(Purged)),
        (Retained, Op::Reset, err("not_ended")),
        (Retained, Op::Regrant, ok(Ready)),
        (Retained, Op::Export, ok(Retained)),
        (Failed, Op::Purge, ok(Purged)),
        (Failed, Op::Reset, ok(Purged)),
        (Failed, Op::Regrant, err("Busy")),
        (Failed, Op::Drained, err("Busy")),
        (Failed, Op::Export, ok(Failed)),
        (Purged, Op::Purge, ok(Purged)),
        (Purged, Op::Reset, err("not_ended")),
        (Purged, Op::Export, err("export_failed")),
        (Purged, Op::Context, err("Busy")),
    ];
    for (state, op, want) in table {
        let fx = Fx::new();
        let id = in_state(&fx, state).await;
        let got = run_op(&fx, &id, op).await;
        assert_eq!(got, want, "{state:?} {op:?}");
    }
}

/// A `not_ended` refusal says what does work in that state: for a serving
/// copy, revoking the grant, not waiting.
#[tokio::test]
async fn a_not_ended_refusal_names_the_step_that_works() {
    use InstanceState::{Held, Ready, Retained, Suspended};
    for (state, reset, step) in [
        (Ready, false, "`batonly grant revoke <peer>`"),
        (Suspended, false, "instance purge <peer> --force`"),
        (Held, true, "instance purge <peer> --force`"),
        (
            Retained,
            true,
            "`batonly-connector instance purge <peer>` deletes it",
        ),
    ] {
        let fx = Fx::new();
        let id = in_state(&fx, state).await;
        let ops = ops!(fx);
        let refused = if reset {
            fx.mgr.reset(&ops, &id, t(10)).await
        } else {
            fx.mgr.purge(&ops, &id, false, t(10)).await
        };
        let said = refused.unwrap_err().to_string();
        assert!(said.starts_with("not_ended: the copy is "), "{said}");
        assert!(said.contains(step), "{state:?}: {said}");
    }
}

/// A held copy's record doesn't say whose key changed, so the refusal names
/// the step for each: the requester's rotation and this computer's own.
#[tokio::test]
async fn a_held_copy_refusal_names_the_step_for_either_key_change() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let ops = ops!(fx);
    fx.mgr
        .hold_requester_for_rotation(&ops, &device(1), t(1))
        .await
        .unwrap();
    assert_eq!(fx.rec(&rec.instance_id).state, InstanceState::Held);
    let said = fx
        .mgr
        .reset(&ops, &rec.instance_id, t(2))
        .await
        .unwrap_err()
        .to_string();
    for step in [
        "If the other person's key changed, re-check it (`batonly pair confirm <new device ID>`)",
        "If this computer's own key changed, there is nothing to confirm",
        "instance purge <peer> --force` once no task is open",
        "deletes every copy this person has",
    ] {
        assert!(said.contains(step), "{step}: {said}");
    }
}

#[test]
fn every_state_has_its_own_not_ended_step() {
    use InstanceState::{Creating, Failed, Held, Purged, Purging, Ready, Retained, Suspended};
    for (state, step) in [
        (Creating, "try again shortly"),
        (Ready, "`batonly grant revoke <peer>`"),
        (Suspended, "or a switch to `shared`"),
        (Held, "this computer's own key"),
        (Retained, "deletes it once no task is open"),
        (Failed, "deletes it once no task is open"),
        (Purging, "`batonly-connector instance list`"),
        (Purged, "`batonly-connector instance list`"),
    ] {
        let said = super::lifecycle::not_ended_step(state);
        assert!(said.contains(step), "{state:?}: {said}");
    }
}

// ---- 2. Crash at each step; the sweep converges (§ 4.9 step 1) ----

#[tokio::test]
async fn crash_during_create_then_sweep_finishes_it_or_cleans_it() {
    for (op, fault_after, live) in [
        (FakeOp::Create, false, true),
        (FakeOp::Create, true, true),
        (FakeOp::AddToken, true, true),
        (FakeOp::Create, true, false),
        (FakeOp::Verify, true, false),
    ] {
        let mut fx = Fx::new();
        let hook = fx.crash_hook();
        fx.rt.fault(
            op,
            1,
            if fault_after {
                Fault::CrashAfter(hook)
            } else {
                Fault::CrashBefore(hook)
            },
        );
        let rq = {
            let ops = ops!(fx);
            let rq = fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap();
            fx.host
                .set_grant(&grant_id(1), GrantLiveness::Live { expires_at: None });
            let e = fx
                .mgr
                .create_or_reattach(
                    &ops,
                    &rq,
                    AGENT,
                    &grant_id(1),
                    Payer::Provider,
                    skills(),
                    false,
                    t(0),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(e, InstanceError::Store(StoreError::Injected)),
                "{op:?}: {e:?}"
            );
            rq
        };
        let id = fx
            .store
            .live_instance(&rq, AGENT)
            .unwrap()
            .unwrap()
            .instance_id;
        assert_eq!(fx.rec(&id).state, InstanceState::Creating, "{op:?}");
        fx.restart();
        if !live {
            fx.host
                .set_grant(&grant_id(1), GrantLiveness::Revoked { at: t(30) });
        }
        let report = fx.sweep(t(60)).await;
        assert!(report.errors.is_empty(), "{op:?}: {:?}", report.errors);
        let rec = fx.rec(&id);
        if live {
            assert_eq!(rec.state, InstanceState::Ready, "{op:?}");
            assert!(fx.rt.token(&id).is_some());
        } else {
            assert_eq!(rec.state, InstanceState::Purged, "{op:?}");
            fx.gone(&id);
        }
    }
}

#[tokio::test]
async fn crash_during_suspend_then_sweep_drains_and_purges() {
    let mut fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    fx.rt
        .fault(FakeOp::RemoveToken, 1, Fault::CrashAfter(fx.crash_hook()));
    {
        let ops = ops!(fx);
        fx.mgr
            .suspend(&ops, &id, ended(EndReason::Revoked, t(1)), t(1))
            .await
            .unwrap_err();
    }
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Suspended);
    assert_eq!(r.op, Some(PendingOp::Suspend));
    fx.restart();
    fx.host
        .set_grant(&grant_id(1), GrantLiveness::Revoked { at: t(1) });
    let report = fx.sweep(t(60)).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(fx.rec(&id).state, InstanceState::Purged);
    fx.gone(&id);
}

#[tokio::test]
async fn a_failed_token_removal_is_retried_by_the_sweep() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    fx.rt.fault(FakeOp::RemoveToken, 1, Fault::Fail);
    fx.host.set_open(&id, 1);
    {
        let ops = ops!(fx);
        let r = fx
            .mgr
            .suspend(&ops, &id, ended(EndReason::Revoked, t(1)), t(1))
            .await
            .unwrap();
        assert!(r.token_pending);
    }
    assert!(fx.rt.token(&id).is_some(), "still there");
    fx.host
        .set_grant(&grant_id(1), GrantLiveness::Revoked { at: t(1) });
    fx.sweep(t(60)).await;
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Suspended, "tasks still open");
    assert!(!r.token_pending);
    assert!(fx.rt.token(&id).is_none());
}

#[tokio::test]
async fn crash_during_drained_purge_then_sweep_finishes_it() {
    let mut fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    fx.host.set_open(&id, 1);
    {
        let ops = ops!(fx);
        fx.mgr
            .suspend(&ops, &id, ended(EndReason::Revoked, t(1)), t(1))
            .await
            .unwrap();
    }
    fx.host.set_open(&id, 0);
    fx.rt
        .fault(FakeOp::Purge, 1, Fault::CrashAfter(fx.crash_hook()));
    {
        let ops = ops!(fx);
        fx.mgr.drained(&ops, &id, t(2)).await.unwrap_err();
    }
    assert_eq!(fx.rec(&id).state, InstanceState::Purging);
    fx.restart();
    let report = fx.sweep(t(60)).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(fx.rec(&id).state, InstanceState::Purged);
    fx.gone(&id);
}

/// 12c 6a2 B1a: a copy marked failed (the runtime could not take it in
/// again) carries its pending token removal in the same write, so a stop
/// between the mark and the scrub leaves a marker the sweep retries.
#[tokio::test]
async fn a_failed_mark_survives_a_stop_before_the_scrub_and_the_sweep_finishes_it() {
    let mut fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    fx.rt
        .fault(FakeOp::RemoveToken, 1, Fault::CrashAfter(fx.crash_hook()));
    {
        let ops = ops!(fx);
        let f = Failure {
            code: FailureCode::RuntimeVerifyFailed,
            params: serde_json::Map::new(),
        };
        fx.mgr.fail(&ops, &id, f).await.unwrap_err();
    }
    fx.restart();
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Failed);
    assert!(r.token_pending, "the marker was written with the state");
    fx.host
        .set_grant(&grant_id(1), GrantLiveness::Live { expires_at: None });
    let report = fx.sweep(t(60)).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert!(!fx.rec(&id).token_pending);
    assert!(fx.rt.token(&id).is_none());
}

#[tokio::test]
async fn crash_during_hold_then_sweep_holds() {
    let mut fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    fx.rt
        .fault(FakeOp::AbortSessions, 1, Fault::CrashAfter(fx.crash_hook()));
    {
        let ops = ops!(fx);
        fx.mgr.hold_for_rotation(&ops, &id, t(1)).await.unwrap_err();
    }
    fx.restart();
    fx.host
        .set_grant(&grant_id(1), GrantLiveness::Revoked { at: t(1) });
    let report = fx.sweep(t(60)).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Held);
    assert_eq!(r.keep_until, None, "no own deadline");
    assert_eq!(
        fx.store.rotation_until(&r.requester_id).unwrap(),
        Some(t(1 + 30 * DAY))
    );
    assert!(fx.rt.token(&id).is_none());
}

/// A held copy and its requester's two devices.
async fn held(fx: &Fx) -> (RequesterId, InstanceId) {
    let (rq, rec) = fx.grant(1, 1, t(0)).await;
    let ops = ops!(fx);
    let h = fx
        .mgr
        .hold_for_rotation(&ops, &rec.instance_id, t(1))
        .await
        .unwrap();
    assert_eq!(h.state, InstanceState::Held);
    fx.host
        .set_grant(&grant_id(1), GrantLiveness::Revoked { at: t(1) });
    (rq, rec.instance_id)
}

#[tokio::test]
async fn crash_during_confirm_then_sweep_reverts_to_held() {
    let mut fx = Fx::new();
    let (rq, id) = held(&fx).await;
    fx.rt
        .fault(FakeOp::AddToken, 1, Fault::CrashAfter(fx.crash_hook()));
    {
        let ops = ops!(fx);
        fx.mgr
            .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(2)), None, t(5))
            .await
            .unwrap_err();
    }
    fx.restart();
    let report = fx.sweep(t(60)).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Held);
    assert!(r.op.is_none());
    assert!(fx.rt.token(&id).is_none(), "the confirm's token is removed");
    assert_eq!(fx.store.requester_for_device(&device(1)).unwrap(), Some(rq));
    assert_eq!(fx.store.requester_for_device(&device(2)).unwrap(), None);
}

#[tokio::test]
async fn a_failed_confirm_reverts_everything() {
    let fx = Fx::new();
    let (rq, id) = held(&fx).await;
    fx.rt.fault(FakeOp::AddToken, 1, Fault::Fail);
    let ops = ops!(fx);
    fx.mgr
        .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(2)), None, t(5))
        .await
        .unwrap_err();
    let r = fx.rec(&id);
    assert_eq!((r.state, r.op), (InstanceState::Held, None));
    assert_eq!(r.grant_id, grant_id(1));
    assert_eq!(fx.store.requester_for_device(&device(1)).unwrap(), Some(rq));
    assert_eq!(fx.store.requester_for_device(&device(2)).unwrap(), None);
}

#[tokio::test]
async fn crash_during_decline_then_sweep_purges() {
    let mut fx = Fx::new();
    let (_, id) = held(&fx).await;
    fx.rt
        .fault(FakeOp::Purge, 1, Fault::CrashAfter(fx.crash_hook()));
    {
        let ops = ops!(fx);
        fx.mgr
            .decline_rotation(&ops, &device(1), t(5))
            .await
            .unwrap_err();
    }
    fx.restart();
    let report = fx.sweep(t(60)).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Purged);
    assert_eq!(r.ended.unwrap().reason, EndReason::RotationDeclined);
    fx.gone(&id);
    assert_eq!(fx.store.requester_for_device(&device(1)).unwrap(), None);
}

#[tokio::test]
async fn crash_during_purge_at_each_step_then_sweep_finishes() {
    for op in [FakeOp::AbortSessions, FakeOp::Purge] {
        for after in [false, true] {
            let mut fx = Fx::new();
            let (_, rec) = fx.grant(1, 1, t(0)).await;
            let id = rec.instance_id.clone();
            {
                let ops = ops!(fx);
                fx.mgr
                    .suspend(&ops, &id, ended(EndReason::Expired, t(1)), t(1))
                    .await
                    .unwrap();
                fx.mgr.drained(&ops, &id, t(2)).await.unwrap();
            }
            let hook = fx.crash_hook();
            fx.rt.fault(
                op,
                1,
                if after {
                    Fault::CrashAfter(hook)
                } else {
                    Fault::CrashBefore(hook)
                },
            );
            {
                let ops = ops!(fx);
                fx.mgr.purge(&ops, &id, false, t(3)).await.unwrap_err();
            }
            assert_eq!(fx.rec(&id).state, InstanceState::Purging);
            fx.restart();
            let report = fx.sweep(t(60)).await;
            assert!(
                report.errors.is_empty(),
                "{op:?} {after}: {:?}",
                report.errors
            );
            assert_eq!(fx.rec(&id).state, InstanceState::Purged);
            fx.gone(&id);
            assert_eq!(fx.ns().instance_dirs().unwrap(), vec![]);
            assert_eq!(fx.rt.entries(), Vec::<InstanceId>::new());
        }
    }
}

#[tokio::test]
async fn crash_during_reset_then_sweep_purges_and_creates() {
    // Crash in the purge half, then in the create half.
    for (op, nth) in [(FakeOp::Purge, 1), (FakeOp::Create, 1)] {
        let mut fx = Fx::new();
        let (rq, rec) = fx.grant(1, 1, t(0)).await;
        let id = rec.instance_id.clone();
        fx.rt.fault(op, nth, Fault::CrashAfter(fx.crash_hook()));
        {
            let ops = ops!(fx);
            fx.mgr.reset(&ops, &id, t(1)).await.unwrap_err();
        }
        fx.restart();
        let report = fx.sweep(t(60)).await;
        assert!(report.errors.is_empty(), "{op:?}: {:?}", report.errors);
        assert_eq!(fx.rec(&id).state, InstanceState::Purged, "{op:?}");
        fx.gone(&id);
        let new = fx.store.live_instance(&rq, AGENT).unwrap().unwrap();
        assert_ne!(new.instance_id, id);
        assert_ne!(new.epoch, rec.epoch);
        assert_eq!(new.state, InstanceState::Ready, "{op:?}");
        assert!(fx.rt.token(&new.instance_id).is_some());
    }
}

#[tokio::test]
async fn sweep_handles_missed_expiry_and_retention() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    // The connector was down at expires_at.
    fx.host.set_grant(
        &grant_id(1),
        GrantLiveness::Live {
            expires_at: Some(t(100)),
        },
    );
    let report = fx.sweep(t(1_000)).await;
    assert_eq!(report.suspended, vec![id.clone()]);
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Retained);
    assert_eq!(
        r.keep_until,
        Some(t(100 + 30 * DAY)),
        "counted from expires_at"
    );
    fx.sweep(t(100 + 30 * DAY - 1)).await;
    assert_eq!(fx.rec(&id).state, InstanceState::Retained);
    let report = fx.sweep(t(100 + 30 * DAY)).await;
    assert_eq!(report.purged, vec![id.clone()]);
    assert_eq!(fx.rec(&id).state, InstanceState::Purged);
    fx.gone(&id);
}

#[tokio::test]
async fn a_held_copy_is_purged_only_once_its_hold_expires() {
    let fx = Fx::new();
    let (_, id) = held(&fx).await;
    fx.sweep(t(1 + 30 * DAY - 1)).await;
    assert_eq!(fx.rec(&id).state, InstanceState::Held);
    fx.sweep(t(1 + 30 * DAY)).await;
    assert_eq!(fx.rec(&id).state, InstanceState::Purged);
    fx.gone(&id);
}

/// A copy made and purged: its tombstone stays in the store, nothing of it
/// in the runtime.
async fn purged_copy(fx: &Fx, dev: u8, g: u8) -> InstanceId {
    let (_, rec) = fx.grant(dev, g, t(0)).await;
    let id = rec.instance_id.clone();
    let ops = ops!(fx);
    fx.mgr
        .suspend(&ops, &id, ended(EndReason::Revoked, t(1)), t(1))
        .await
        .unwrap();
    let p = fx.mgr.drained(&ops, &id, t(2)).await.unwrap();
    assert_eq!(p.state, InstanceState::Purged);
    id
}

/// B5I-01: a name and a shape are not ownership. A directory or runtime
/// object named like a copy that no record ever held is left alone by the
/// sweep, through the retention period, and reported by ID; one the store
/// held (a tombstone) is still quarantined.
#[tokio::test]
async fn the_sweep_leaves_a_copy_named_thing_no_record_ever_held() {
    let fx = Fx::new();
    let ns = fx.ns();
    let mine = purged_copy(&fx, 2, 2).await;
    let md = ns.create_instance_dir(&mine).unwrap();
    // B's own directory with a copy's name (and one B put a file in), and a
    // runtime object of that name.
    let b1 = InstanceId::mint();
    let b1d = ns.create_instance_dir(&b1).unwrap();
    std::fs::write(b1d.join("AGENTS.md"), "B's notes").unwrap();
    let b2 = InstanceId::mint();
    let b2d = ns.create_instance_dir(&b2).unwrap();
    fx.rt.plant_entry(&b2, &b2d);
    let report = fx.sweep(t(10)).await;
    assert_eq!(report.orphans_quarantined, vec![mine.clone()]);
    assert!(!md.exists(), "the connector's own leftover is quarantined");
    let mut unknown = report.orphans_unknown.clone();
    unknown.sort();
    let mut want = vec![b1.clone(), b2.clone()];
    want.sort();
    assert_eq!(unknown, want, "reported by id");
    assert!(b1d.join("AGENTS.md").exists() && b2d.is_dir());
    assert!(fx.rt.has_entry(&b2), "the runtime object is left alone");
    // Through the whole retention period and after it.
    let after = fx.sweep(t(10 + 31 * DAY)).await;
    assert!(b1d.join("AGENTS.md").exists() && b2d.is_dir());
    assert!(fx.rt.has_entry(&b2));
    assert_eq!(after.orphans_quarantined.len(), 0);
    assert_eq!(after.orphans_unknown.len(), 2);
}

/// B5I SF-A: only a quarantine entry the connector's own records say it
/// moved there is ever deleted. A folder placed by hand (a valid name, old
/// enough) survives past retention and is reported by name; a stray file in
/// a recorded folder survives and keeps the folder; the recorded entry goes.
#[tokio::test]
async fn a_quarantine_folder_no_record_names_is_never_deleted() {
    let fx = Fx::new();
    let ns = fx.ns();
    let mine = purged_copy(&fx, 2, 2).await;
    let md = ns.create_instance_dir(&mine).unwrap();
    std::fs::write(md.join("left"), "x").unwrap();
    let report = fx.sweep(t(10)).await;
    assert_eq!(report.orphans_quarantined, vec![mine.clone()]);
    let recorded = ns.orphans_dir(t(10));
    // A stray file next to the recorded entry, and a whole folder by hand.
    std::fs::write(recorded.join("stray.txt"), "B's").unwrap();
    let by_hand = ns.orphans_dir(t(1));
    std::fs::create_dir_all(by_hand.join("whatever")).unwrap();
    std::fs::write(by_hand.join("whatever/file"), "not ours").unwrap();
    let before = fx.sweep(t(10 + 30 * DAY - 1)).await;
    assert!(recorded.join(mine.as_str()).exists(), "not yet");
    assert_eq!(
        before.quarantine_unknown.len(),
        1,
        "reported: {:?}",
        before.quarantine_unknown
    );
    let after = fx.sweep(t(10 + 31 * DAY)).await;
    assert!(after.errors.is_empty(), "{:?}", after.errors);
    assert!(
        !recorded.join(mine.as_str()).exists(),
        "the recorded entry goes"
    );
    assert!(
        recorded.join("stray.txt").exists(),
        "a stray file stays, and so does its folder"
    );
    // The report says what is true: the entry went, the folder did not.
    assert_eq!(
        after.quarantine_entries_deleted,
        vec![recorded.join(mine.as_str())]
    );
    assert_eq!(
        after.quarantine_deleted.len(),
        0,
        "{:?}",
        after.quarantine_deleted
    );
    assert!(
        by_hand.join("whatever/file").exists(),
        "a folder by hand survives retention"
    );
    assert_eq!(
        after.quarantine_unknown,
        vec![by_hand.file_name().unwrap().to_str().unwrap().to_owned()]
    );
    // Nothing is left to forget for the deleted entry.
    assert_eq!(
        fx.store
            .quarantine_records(recorded.file_name().unwrap().to_str().unwrap())
            .unwrap()
            .len(),
        0
    );
}

#[tokio::test]
async fn orphans_are_quarantined_then_deleted_and_nothing_else_is_touched() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let ns = fx.ns();
    // Leftovers of copies the connector made and purged (their tombstones
    // are the proof): a crash between the purge and the cleanup.
    let orphan = purged_copy(&fx, 2, 2).await;
    let d = ns.create_instance_dir(&orphan).unwrap();
    std::fs::write(d.join("left"), "x").unwrap();
    fx.rt.plant_entry(&orphan, &d);
    let ghost = purged_copy(&fx, 3, 3).await;
    fx.rt.plant_entry(&ghost, &ns.dir_for(&ghost));
    let not_ours = ns.root().join("b-owned");
    std::fs::create_dir_all(&not_ours).unwrap();
    std::fs::write(fx.dir.path().join("batonly-shared/b-file"), "B").unwrap();
    fx.sink.take();
    let report = fx.sweep(t(10)).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let mut removed = report.orphans_removed.clone();
    removed.sort();
    let mut want = vec![orphan.clone(), ghost.clone()];
    want.sort();
    assert_eq!(removed, want);
    assert_eq!(report.orphans_quarantined, vec![orphan.clone()]);
    let q = ns.orphans_dir(t(10));
    assert!(
        q.join(orphan.as_str()).join("left").exists(),
        "moved, not deleted"
    );
    assert!(!d.exists());
    let events = fx.sink.take();
    assert_eq!(
        events,
        vec![InstanceEvent::OrphanFound {
            path: q.clone(),
            delete_after: t(10 + 30 * DAY)
        }]
    );
    // The recorded copy and B's own things are untouched.
    assert!(ns.dir_for(&rec.instance_id).is_dir());
    assert!(fx.rt.has_entry(&rec.instance_id));
    assert!(not_ours.is_dir());
    assert!(fx.dir.path().join("batonly-shared/b-file").exists());
    fx.sweep(t(10 + 30 * DAY - 1)).await;
    assert!(q.exists());
    let report = fx.sweep(t(10 + 30 * DAY)).await;
    assert_eq!(report.quarantine_deleted, vec![q.clone()]);
    assert!(!q.exists());
    assert!(not_ours.is_dir());
}

// ---- 3. The § 4.2 race table, with real tasks and the grant_ops mutex ----

async fn wait_blocked<T>(h: &tokio::task::JoinHandle<T>) {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert!(!h.is_finished(), "should wait on grant_ops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotation_waits_for_a_create_then_holds_the_copy() {
    let fx = Fx::new();
    let reached = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    fx.rt.fault(
        FakeOp::Create,
        1,
        Fault::Block {
            reached: reached.clone(),
            release: release.clone(),
        },
    );
    let rq = {
        let ops = ops!(fx);
        fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap()
    };
    fx.host
        .set_grant(&grant_id(1), GrantLiveness::Live { expires_at: None });
    let (mgr, lock, rq2) = (fx.mgr.clone(), fx.ops.clone(), rq.clone());
    let create = tokio::spawn(async move {
        let ops = GrantOps::new(lock.lock().await);
        mgr.create_or_reattach(
            &ops,
            &rq2,
            AGENT,
            &grant_id(1),
            Payer::Provider,
            skills(),
            false,
            t(0),
        )
        .await
    });
    reached.notified().await;
    let id = fx
        .store
        .live_instance(&rq, AGENT)
        .unwrap()
        .unwrap()
        .instance_id;
    assert_eq!(fx.rec(&id).state, InstanceState::Creating);
    let (mgr, lock, id2) = (fx.mgr.clone(), fx.ops.clone(), id.clone());
    let rotate = tokio::spawn(async move {
        let ops = GrantOps::new(lock.lock().await);
        mgr.hold_for_rotation(&ops, &id2, t(1)).await
    });
    wait_blocked(&rotate).await;
    release.notify_one();
    assert_eq!(create.await.unwrap().unwrap().state, InstanceState::Ready);
    assert_eq!(rotate.await.unwrap().unwrap().state, InstanceState::Held);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotation_during_a_drain_holds_instead_of_retaining() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    fx.host.set_open(&id, 1);
    {
        let ops = ops!(fx);
        fx.mgr
            .suspend(&ops, &id, ended(EndReason::Expired, t(1)), t(1))
            .await
            .unwrap();
    }
    let (mgr, lock, id2) = (fx.mgr.clone(), fx.ops.clone(), id.clone());
    let rotate = tokio::spawn(async move {
        let ops = GrantOps::new(lock.lock().await);
        mgr.hold_for_rotation(&ops, &id2, t(2)).await
    });
    let r = rotate.await.unwrap().unwrap();
    assert_eq!(r.state, InstanceState::Suspended, "still draining");
    assert_eq!(r.ended.unwrap().reason, EndReason::RotationPending);
    fx.host.set_open(&id, 0);
    let ops = ops!(fx);
    let r = fx.mgr.drained(&ops, &id, t(3)).await.unwrap();
    assert_eq!(r.state, InstanceState::Held);
    assert_eq!(
        r.keep_until,
        Some(t(1 + 30 * DAY)),
        "its own (expiry) date, kept"
    );
    assert_eq!(r.prior_end.unwrap().reason, EndReason::Expired);
    assert_eq!(
        fx.store.rotation_until(&r.requester_id).unwrap(),
        Some(t(2 + 30 * DAY)),
        "the window from the rotation's arrival"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirm_during_a_purge_waits_then_a_new_copy_is_created() {
    let fx = Fx::new();
    let (rq, id) = held(&fx).await;
    let reached = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    fx.rt.fault(
        FakeOp::Purge,
        1,
        Fault::Block {
            reached: reached.clone(),
            release: release.clone(),
        },
    );
    let (mgr, lock, id2) = (fx.mgr.clone(), fx.ops.clone(), id.clone());
    let purge = tokio::spawn(async move {
        let ops = GrantOps::new(lock.lock().await);
        mgr.purge(&ops, &id2, true, t(2)).await
    });
    reached.notified().await;
    let (mgr, lock) = (fx.mgr.clone(), fx.ops.clone());
    let confirm = tokio::spawn(async move {
        let ops = GrantOps::new(lock.lock().await);
        mgr.confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(2)), None, t(3))
            .await
    });
    wait_blocked(&confirm).await;
    release.notify_one();
    assert_eq!(purge.await.unwrap().unwrap().state, InstanceState::Purged);
    // `--force` declined the rotation: the confirm finds no requester.
    assert!(matches!(
        confirm.await.unwrap(),
        Err(InstanceError::NotFound)
    ));
    assert_eq!(fx.store.requester_for_device(&device(2)).unwrap(), None);
    // The new key pairs as a new requester and gets a fresh copy.
    fx.host
        .set_grant(&grant_id(2), GrantLiveness::Live { expires_at: None });
    let ops = ops!(fx);
    let rq2 = fx.mgr.mint_requester(&ops, &device(2), t(4)).unwrap();
    assert_ne!(rq2, rq);
    let new = fx
        .mgr
        .create_or_reattach(
            &ops,
            &rq2,
            AGENT,
            &grant_id(2),
            Payer::Provider,
            skills(),
            false,
            t(4),
        )
        .await
        .unwrap();
    assert_ne!(new.instance_id, id);
    fx.gone(&id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_purge_racing_a_new_grant_either_order() {
    for grant_first in [true, false] {
        let fx = Fx::new();
        let (rq, rec) = fx.grant(1, 1, t(0)).await;
        let id = rec.instance_id.clone();
        {
            let ops = ops!(fx);
            fx.mgr
                .suspend(&ops, &id, ended(EndReason::Expired, t(1)), t(1))
                .await
                .unwrap();
            fx.mgr.drained(&ops, &id, t(2)).await.unwrap();
        }
        fx.host
            .set_grant(&grant_id(2), GrantLiveness::Live { expires_at: None });
        let regrant = |fx: &Fx| {
            let (mgr, lock, rq) = (fx.mgr.clone(), fx.ops.clone(), rq.clone());
            tokio::spawn(async move {
                let ops = GrantOps::new(lock.lock().await);
                mgr.create_or_reattach(
                    &ops,
                    &rq,
                    AGENT,
                    &grant_id(2),
                    Payer::Provider,
                    skills(),
                    false,
                    t(3),
                )
                .await
            })
        };
        let purge = |fx: &Fx| {
            let (mgr, lock, id) = (fx.mgr.clone(), fx.ops.clone(), id.clone());
            tokio::spawn(async move {
                let ops = GrantOps::new(lock.lock().await);
                mgr.purge(&ops, &id, false, t(3)).await
            })
        };
        if grant_first {
            let g = regrant(&fx).await.unwrap().unwrap();
            assert_eq!(g.instance_id, id, "reattached");
            let p = purge(&fx).await.unwrap().unwrap_err();
            assert!(
                matches!(
                    p,
                    InstanceError::NotEnded {
                        state: InstanceState::Ready
                    }
                ),
                "{p:?}"
            );
        } else {
            let p = purge(&fx).await.unwrap().unwrap();
            assert_eq!(p.state, InstanceState::Purged);
            let g = regrant(&fx).await.unwrap().unwrap();
            assert_ne!(g.instance_id, id, "a fresh copy");
            assert_ne!(g.epoch, rec.epoch);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_path_op_racing_a_suspend_sees_the_generation_move() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    let generation = rec.generation;
    let reached = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let (mgr, id2, r1, r2) = (fx.mgr.clone(), id.clone(), reached.clone(), release.clone());
    // A gateway start: it holds the instance lock while it runs.
    let start = tokio::spawn(async move {
        mgr.task_path(&id2, generation, |_rec| async move {
            r1.notify_one();
            r2.notified().await;
            "started"
        })
        .await
    });
    reached.notified().await;
    {
        let ops = ops!(fx);
        fx.mgr
            .suspend(&ops, &id, ended(EndReason::Revoked, t(1)), t(1))
            .await
            .unwrap();
    }
    release.notify_one();
    assert_eq!(
        start.await.unwrap().unwrap(),
        TaskPath::Ran {
            value: "started",
            still_current: false
        },
        "the start sees the suspend and stops what it started"
    );
    // Decided before the suspend: does nothing now.
    assert_eq!(
        fx.mgr
            .task_path(&id, generation, |_| async { "never" })
            .await
            .unwrap(),
        TaskPath::Stale
    );
    assert!(!fx.mgr.record_task(&id, generation, t(2)).await.unwrap());
    assert_eq!(fx.mgr.measure(&id, generation).await.unwrap(), None);
    let now = fx.rec(&id);
    assert!(fx.mgr.record_task(&id, now.generation, t(3)).await.unwrap());
    let after = fx.rec(&id);
    assert_eq!(after.last_task_at, Some(t(3)));
    assert_eq!(
        after.generation, now.generation,
        "task-path notes don't bump"
    );
    assert!(fx.mgr.measure(&id, now.generation).await.unwrap().is_some());
}

// ---- 4. IDs are never reused ----

#[tokio::test]
async fn a_tombstoned_id_is_refused_by_the_store() {
    let fx = Fx::new();
    let (rq, rec) = fx.grant(1, 1, t(0)).await;
    let ops = ops!(fx);
    fx.mgr.reset(&ops, &rec.instance_id, t(1)).await.unwrap();
    let mut again = InstanceRecord::creating(
        rec.instance_id.clone(),
        rq,
        "other-agent",
        grant_id(1),
        Payer::Provider,
        skills(),
        t(2),
    );
    again.state = InstanceState::Creating;
    assert!(matches!(
        fx.store.insert_instance(&again),
        Err(StoreError::Duplicate)
    ));
}

mod props {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(6))]

        /// Mint many, purge them, mint again: no ID ever repeats an earlier
        /// one, tombstones included.
        #[test]
        fn minted_ids_never_repeat(rounds in 2usize..5, per_round in 1u8..4) {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(async {
                let fx = Fx::new();
                let mut seen = HashSet::new();
                let mut n = 0u8;
                for _ in 0..rounds {
                    let mut ids = Vec::new();
                    for _ in 0..per_round {
                        n += 1;
                        let (_, rec) = fx.grant(n, n, t(0)).await;
                        prop_assert!(seen.insert(rec.instance_id.clone()), "reused {}", rec.instance_id);
                        ids.push(rec.instance_id);
                    }
                    let ops = ops!(fx);
                    for id in ids {
                        let new = fx.mgr.reset(&ops, &id, t(1)).await.unwrap();
                        prop_assert!(seen.insert(new.instance_id.clone()));
                    }
                }
                let ever = fx.store.instance_ids_ever().unwrap();
                prop_assert_eq!(ever.len(), seen.len());
                Ok(())
            })?;
        }
    }
}

// ---- 5. The hostile-requester canary ----

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn a_hostile_requester_never_sees_another_requesters_content() {
    let fx = Fx::new();
    let canary = format!("CANARY-{}", crate::ids::new_id());
    let (_, a) = fx.grant(1, 1, t(0)).await;
    let (_, b) = fx.grant(2, 2, t(0)).await;
    assert_ne!(a.instance_id, b.instance_id);
    // A writes into a conversation and a file in its copy.
    let a_ctx = fx.mgr.context(&a.instance_id, "conv-1").unwrap();
    assert!(!a_ctx.restarted);
    let a_rr = rr(&fx.rec(&a.instance_id));
    fx.rt
        .write_conversation(&a_rr, &a_ctx.runtime_context_id, &canary);
    std::fs::write(
        fx.ns().dir_for(&a.instance_id).join("notes.txt"),
        canary.as_bytes(),
    )
    .unwrap();
    // B tries everything it can name.
    let b_rr = rr(&fx.rec(&b.instance_id));
    let tries = [
        "conv-1".to_owned(),
        a_ctx.runtime_context_id.clone(),
        a.instance_id.as_str().to_owned(),
        format!("../{}", a.instance_id),
        format!(
            "../{}/conversations/{}",
            a.instance_id, a_ctx.runtime_context_id
        ),
    ];
    for ctx in &tries {
        let got = fx.mgr.context(&b.instance_id, ctx).unwrap();
        assert_ne!(got.runtime_context_id, a_ctx.runtime_context_id, "{ctx}");
        assert!(!got.restarted, "{ctx}: never A's history");
        let seen = fx
            .rt
            .read_conversation(&b_rr, &got.runtime_context_id)
            .unwrap_or_default();
        assert!(!seen.contains(&canary), "{ctx}");
        // A turn in B's copy lands in B's copy only.
        fx.rt
            .write_conversation(&b_rr, &got.runtime_context_id, "B was here");
    }
    // Listing B's contexts shows only B's.
    for (_, rt) in fx.store.instance_contexts(&b.instance_id).unwrap() {
        assert_ne!(rt.as_deref(), Some(a_ctx.runtime_context_id.as_str()));
    }
    // A's export of B's copy (B's own) carries nothing of A.
    let out = fx.dir.path().join("b-export");
    fx.mgr.export(&b.instance_id, &out).await.unwrap();
    let grep = |root: &Path| -> bool {
        let mut stack = vec![root.to_owned()];
        while let Some(p) = stack.pop() {
            if !p.exists() {
                continue;
            }
            if p.is_dir() {
                for e in std::fs::read_dir(&p).unwrap().flatten() {
                    stack.push(e.path());
                }
            } else if std::fs::read(&p)
                .unwrap()
                .windows(canary.len())
                .any(|w| w == canary.as_bytes())
            {
                return true;
            }
        }
        false
    };
    assert!(!grep(&out), "B's export holds A's content");
    assert!(grep(fx.ns().root()), "A's content is in A's copy");
    // A is revoked, drained and purged (retention 0).
    {
        let ops = ops!(fx);
        fx.mgr
            .suspend(
                &ops,
                &a.instance_id,
                ended(EndReason::Revoked, t(10)),
                t(10),
            )
            .await
            .unwrap();
        let p = fx.mgr.drained(&ops, &a.instance_id, t(11)).await.unwrap();
        assert_eq!(p.state, InstanceState::Purged);
    }
    assert!(
        !grep(fx.ns().root()),
        "no byte of A's string under the namespace"
    );
    assert!(!grep(fx.ns().orphans_root()));
    // Not even in the store: it never held content.
    for f in fx.all_files() {
        assert!(
            !std::fs::read(&f)
                .unwrap()
                .windows(canary.len())
                .any(|w| w == canary.as_bytes()),
            "{}",
            f.display()
        );
    }
    let rows = fx.store.instance_contexts(&a.instance_id).unwrap();
    assert_eq!(
        rows,
        vec![(fx.store.tombstones.key().unwrap().mac("conv-1"), None)],
        "tombstones without content, A's context ID only hashed (#694 follow-up 2)"
    );
    // B still works.
    assert!(fx.mgr.context(&b.instance_id, "conv-1").is_ok());
}

#[tokio::test]
async fn a_context_used_under_an_earlier_copy_restarts() {
    let fx = Fx::new();
    let (rq, a) = fx.grant(1, 1, t(0)).await;
    let first = fx.mgr.context(&a.instance_id, "conv-1").unwrap();
    assert_eq!(
        fx.mgr.context(&a.instance_id, "conv-1").unwrap(),
        first,
        "stable"
    );
    let new = {
        let ops = ops!(fx);
        fx.mgr.reset(&ops, &a.instance_id, t(1)).await.unwrap()
    };
    let again = fx.mgr.context(&new.instance_id, "conv-1").unwrap();
    assert!(again.restarted);
    assert_ne!(again.runtime_context_id, first.runtime_context_id);
    assert!(
        !fx.mgr
            .context(&new.instance_id, "conv-2")
            .unwrap()
            .restarted
    );
    // Another requester's use of the same context_id doesn't count.
    let (_, b) = fx.grant(2, 2, t(0)).await;
    assert!(!fx.mgr.context(&b.instance_id, "conv-1").unwrap().restarted);
    let _ = rq;
}

// ---- 6. The requester key (§ 2.2) ----

#[tokio::test]
async fn a_confirmed_rotation_keeps_the_requester_and_the_copy() {
    let fx = Fx::new();
    let (rq, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    // A conversation from before the rotation.
    let ctx = fx.mgr.context(&id, "conv-1").unwrap();
    let ops = ops!(fx);
    fx.mgr.hold_for_rotation(&ops, &id, t(1)).await.unwrap();
    assert!(
        fx.mgr.context(&id, "conv-1").is_err(),
        "nothing is served while held"
    );
    let before = fx.rec(&id);
    let done = fx
        .mgr
        .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(2)), None, t(5))
        .await
        .unwrap();
    assert_eq!(done.len(), 1);
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Ready);
    assert_eq!(r.grant_id, grant_id(2));
    assert_eq!(r.requester_id, rq);
    assert_eq!(r.epoch, before.epoch);
    assert!(fx.rt.token(&id).is_some());
    assert_eq!(
        fx.store.requester_for_device(&device(2)).unwrap(),
        Some(rq.clone())
    );
    assert_eq!(fx.store.requester_for_device(&device(1)).unwrap(), None);
    let devices = fx.store.requester_devices(&rq).unwrap();
    assert_eq!(devices.len(), 2);
    assert_eq!(devices[0].2, Some(t(5)));
    assert_eq!(devices[1].2, None);
    // Conversations continue in the same copy.
    assert_eq!(fx.mgr.context(&id, "conv-1").unwrap(), ctx);
    // The key rotated away from never gets the copy back.
    let old_again = fx.mgr.mint_requester(&ops, &device(1), t(6)).unwrap();
    assert_ne!(old_again, rq);
}

#[tokio::test]
async fn unpair_then_pair_again_is_a_new_requester_and_purges_at_once() {
    let fx = Fx::new();
    let (rq, rec) = fx.grant(1, 1, t(0)).await;
    {
        let ops = ops!(fx);
        // The same key paired again while its pairing stands keeps it.
        assert_eq!(fx.mgr.mint_requester(&ops, &device(1), t(1)).unwrap(), rq);
        fx.mgr.forget_device(&ops, &device(1), t(2)).await.unwrap();
    }
    let r = fx.rec(&rec.instance_id);
    assert_eq!(r.state, InstanceState::Purged, "no retention at unpair");
    assert_eq!(r.ended.unwrap().reason, EndReason::Unpaired);
    fx.gone(&rec.instance_id);
    assert_eq!(fx.mgr.requester_for(&device(1)).unwrap(), None);
    let (rq2, rec2) = fx.grant(1, 2, t(3)).await;
    assert_ne!(rq2, rq, "a re-pair is a new requester");
    assert_ne!(rec2.instance_id, rec.instance_id);
}

#[tokio::test]
async fn unpair_with_tasks_open_purges_when_they_end() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    fx.host.set_open(&id, 2);
    {
        let ops = ops!(fx);
        fx.mgr.forget_device(&ops, &device(1), t(2)).await.unwrap();
    }
    assert_eq!(fx.rec(&id).state, InstanceState::Suspended);
    fx.host.set_open(&id, 0);
    fx.host
        .set_grant(&grant_id(1), GrantLiveness::Revoked { at: t(2) });
    fx.sweep(t(60)).await;
    assert_eq!(fx.rec(&id).state, InstanceState::Purged);
    fx.gone(&id);
}

/// A task of `dev`, made at `at`, in `state`, whose first message says `text`.
fn task_made(
    fx: &Fx,
    task: &str,
    dev: u8,
    text: &str,
    at: Timestamp,
    state: batonly_core::a2a::TaskState,
) -> crate::store::TaskRecord {
    let mut rec = crate::store::tests::record(task, &format!("m-{task}"), state);
    rec.requester = device(dev);
    rec.grant_id = grant_id(dev);
    rec.created_at = at;
    rec.updated_at = at;
    rec.status_at = at;
    rec.terminal_at = state.is_terminal().then_some(at);
    rec.messages[0].parts = vec![batonly_core::a2a::Part::text(text)];
    fx.store.insert_task(&rec, &[]).unwrap();
    rec
}

/// A finished task of `dev`, made at `t(1)`, whose first message says `text`.
fn finished_task_of(fx: &Fx, task: &str, dev: u8, text: &str) {
    task_made(
        fx,
        task,
        dev,
        text,
        t(1),
        batonly_core::a2a::TaskState::Completed,
    );
}

/// Whether `needle` is in the task store's file, its write-ahead log or its
/// shared-memory file.
fn store_files_hold(fx: &Fx, needle: &str) -> bool {
    fx.all_files().iter().any(|f| {
        f.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("wire.sqlite"))
            && std::fs::read(f)
                .unwrap()
                .windows(needle.len())
                .any(|w| w == needle.as_bytes())
    })
}

mod friend_file_c25;

/// #597: an unpair forgets the requester, so the text of its finished tasks
/// is gone from the store's file, its write-ahead log and its shared-memory
/// file, not left for the retention period. Another requester's tasks stay.
#[tokio::test]
async fn an_unpair_erases_the_requesters_task_text_from_every_store_file() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    fx.grant(2, 2, t(0)).await;
    finished_task_of(&fx, "t-1", 1, "MARKER-leave-8c41");
    finished_task_of(&fx, "t-2", 2, "MARKER-stay-8c41");
    assert!(
        store_files_hold(&fx, "MARKER-leave-8c41"),
        "the test reads the log"
    );
    {
        let ops = ops!(fx);
        fx.mgr.forget_device(&ops, &device(1), t(2)).await.unwrap();
    }
    assert_eq!(fx.rec(&rec.instance_id).state, InstanceState::Purged);
    assert!(fx.store.task("t-1").unwrap().is_none());
    assert!(fx.store.task("t-2").unwrap().is_some());
    assert!(!fx.store.checkpoint_is_owed());
    assert!(
        !store_files_hold(&fx, "MARKER-leave-8c41"),
        "the requester's text is left on disk"
    );
    assert!(store_files_hold(&fx, "MARKER-stay-8c41"));
}

/// #597: a reader holding the log keeps it from being truncated; that is
/// owed and tried again, not dropped and not blocked on.
#[tokio::test]
async fn a_log_a_reader_holds_is_owed_not_forgotten_and_never_waited_for() {
    let fx = Fx::new();
    let (_, _) = fx.grant(1, 1, t(0)).await;
    finished_task_of(&fx, "t-1", 1, "MARKER-held-8c41");
    // A second connection with a read transaction open pins the log.
    let reader = rusqlite::Connection::open(fx.dir.path().join("wire.sqlite")).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT COUNT(*) FROM tasks", [], |r| r.get(0))
        .unwrap();
    finished_task_of(&fx, "t-2", 1, "MARKER-after-8c41");
    {
        let ops = ops!(fx);
        fx.mgr.forget_device(&ops, &device(1), t(2)).await.unwrap();
    }
    assert!(fx.store.checkpoint_is_owed(), "a held log is owed");
    reader.execute_batch("COMMIT").unwrap();
    drop(reader);
    fx.store.purge_expired(t(3)).unwrap();
    assert!(!fx.store.checkpoint_is_owed());
    assert!(!store_files_hold(&fx, "MARKER-held-8c41"));
    assert!(!store_files_hold(&fx, "MARKER-after-8c41"));
}

/// The copy's grant of `dev` (`Fx::grant(dev, g, ..)` with `g` for the grant
/// made for it) is the task's grant: the exact link an unpair erases by.
fn task_under(fx: &Fx, task: &str, dev: u8, grant: u8, text: &str) -> crate::store::TaskRecord {
    let mut rec = crate::store::tests::record(
        task,
        &format!("m-{task}"),
        batonly_core::a2a::TaskState::Completed,
    );
    rec.requester = device(dev);
    rec.grant_id = grant_id(grant);
    // Recent, so that the 30-day sweep is not what removes it.
    rec.created_at = t(0);
    rec.updated_at = t(0);
    rec.status_at = t(0);
    rec.terminal_at = Some(t(0));
    rec.messages[0].parts = vec![batonly_core::a2a::Part::text(text)];
    fx.store.insert_task(&rec, &[]).unwrap();
    rec
}

/// The same schedule on any clock: R1 on device 1 (grant 1) unpairs while a
/// task of its copy is still open, the same key pairs again as R2 (grant 2)
/// and finishes a task, R1's copy drains and is purged, then R2 unpairs.
/// Nothing depends on time: the clock may go back between any two steps.
async fn same_device_two_requesters(clock: [i64; 5]) {
    let fx = Fx::new();
    let [t_pair1, t_unpair1, t_pair2, t_purge1, t_unpair2] = clock;
    let (_, r1_copy) = fx.grant(1, 1, t(t_pair1)).await;
    task_under(&fx, "r1", 1, 1, "MARKER-r1-3b9e");
    fx.host.set_open(&r1_copy.instance_id, 1);
    {
        let ops = ops!(fx);
        fx.mgr
            .forget_device(&ops, &device(1), t(t_unpair1))
            .await
            .unwrap();
    }
    // R1's finished task went with the unpair; R2 pairs on the same device.
    assert!(
        fx.store.task("r1").unwrap().is_none(),
        "R1's, linked by its copy"
    );
    let (r2, r2_copy) = fx.grant(1, 2, t(t_pair2)).await;
    task_under(&fx, "r2", 1, 2, "MARKER-r2-3b9e");
    // R1's drain finishes: its copy's purge runs its erase again.
    fx.host.set_open(&r1_copy.instance_id, 0);
    fx.host
        .set_grant(&grant_id(1), GrantLiveness::Revoked { at: t(t_unpair1) });
    fx.sweep(t(t_purge1)).await;
    fx.store.purge_expired(t(t_purge1)).unwrap();
    assert_eq!(fx.rec(&r1_copy.instance_id).state, InstanceState::Purged);
    assert!(
        fx.store.task("r2").unwrap().is_some(),
        "R2's task is R2's: R1's erase never reached it"
    );
    assert!(store_files_hold(&fx, "MARKER-r2-3b9e"));
    // R2 unpairs: its own task goes.
    {
        let ops = ops!(fx);
        fx.mgr
            .forget_device(&ops, &device(1), t(t_unpair2))
            .await
            .unwrap();
    }
    let _ = (r2, r2_copy);
    assert!(
        fx.store.task("r2").unwrap().is_none(),
        "R2's own unpair erases it"
    );
    assert!(!store_files_hold(&fx, "MARKER-r2-3b9e"));
    assert!(!store_files_hold(&fx, "MARKER-r1-3b9e"));
}

/// #597 (review B-1): two requesters on one device ID, one after the other:
/// R1's erase never touches R2's tasks, and R2's unpair erases them, on a
/// clock that moves forward and on one that goes back at every step.
#[tokio::test]
async fn two_requesters_on_one_device_never_erase_each_others_tasks_whatever_the_clock() {
    same_device_two_requesters([0, 10, 20, 30, 40]).await;
    same_device_two_requesters([0, 100, 50, 200, 60]).await;
}

/// #597 (review B-1): a rotated requester, live on its new device, keeps its
/// tasks from the old device when the next requester of that device unpairs.
#[tokio::test]
async fn a_live_rotated_requesters_old_device_tasks_survive_the_next_requesters_unpair() {
    let fx = Fx::new();
    let (r1, _) = fx.grant(1, 1, t(0)).await;
    task_under(&fx, "r1-old", 1, 1, "MARKER-r1-old-6c14");
    // R1 rotates to device 2: the old device's row closes, the new one opens.
    {
        let c = fx.store.lock();
        c.execute(
            "UPDATE requester_devices SET until_at = 5 WHERE requester_id = ?1 AND until_at IS NULL",
            [r1.as_str()],
        )
        .unwrap();
        c.execute(
            "INSERT INTO requester_devices (device_id, requester_id, from_at) VALUES (?1, ?2, 5)",
            rusqlite::params![device(2).as_str(), r1.as_str()],
        )
        .unwrap();
    }
    // The old key pairs again as R2 and unpairs.
    let (_, _) = fx.grant(1, 2, t(6)).await;
    task_under(&fx, "r2", 1, 2, "MARKER-r2-6c14");
    {
        let ops = ops!(fx);
        fx.mgr.forget_device(&ops, &device(1), t(7)).await.unwrap();
    }
    assert!(fx.store.task("r2").unwrap().is_none(), "R2's own");
    assert!(
        fx.store.task("r1-old").unwrap().is_some(),
        "R1 is live on device 2: its task from device 1 stays"
    );
}

/// #597 (review S-8): a terminal task whose record does not parse never stops
/// an unpair; it is linked by its grant and erased.
#[tokio::test]
async fn a_malformed_task_record_never_stops_an_unpair() {
    let fx = Fx::new();
    let (rq, _) = fx.grant(1, 1, t(0)).await;
    task_under(&fx, "good", 1, 1, "MARKER-good-2e7c");
    fx.store
        .lock()
        .execute(
            "INSERT INTO tasks (task_id, requester, message_id, grant_id, context_id, state,
                                created_at, updated_at, terminal_at, record)
             VALUES ('bad', ?1, 'm-bad', ?2, 'ctx', 'TASK_STATE_COMPLETED', 1, 1, 1, '{not json')",
            rusqlite::params![device(1).as_str(), grant_id(1).as_str()],
        )
        .unwrap();
    assert!(fx.store.end_requester(&rq, t(2), &[]).unwrap());
    assert_eq!(
        fx.mgr.requester_for(&device(1)).unwrap(),
        None,
        "the unpair went through"
    );
    assert!(fx.store.task("good").unwrap().is_none());
    let left: i64 = fx
        .store
        .lock()
        .query_row(
            "SELECT COUNT(*) FROM tasks WHERE task_id = 'bad'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(left, 0, "linked by its grant, erased with the rest");
}

/// #597: the tasks an unpair erased (with the device they came from and
/// their message IDs) are handed on for the wire store, for that device
/// only.
#[tokio::test]
async fn an_unpair_hands_on_the_tasks_it_erased() {
    let fx = Fx::new();
    let (rq, _) = fx.grant(1, 1, t(0)).await;
    task_under(&fx, "t1", 1, 1, "MARKER-ids-0a77");
    fx.store.end_requester(&rq, t(2), &[]).unwrap();
    assert_eq!(fx.store.take_erased_for(device(2).as_str()), Vec::new());
    let erased = fx.store.take_erased_for(device(1).as_str());
    assert_eq!(erased.len(), 1, "{erased:?}");
    assert_eq!(erased[0].device, device(1).as_str());
    assert_eq!(erased[0].task_id, "t1");
    assert!(erased[0].message_ids.contains(&"m-t1".to_owned()));
    assert_eq!(fx.store.take_erased_for(device(1).as_str()), Vec::new());
}

/// #597 (review B-2): tasks queued whose unpair never looked their wire rows
/// up are dropped by the housekeeping, never looked up later: the same
/// device paired again, with the same message ID, keeps its row.
#[tokio::test]
async fn queued_tasks_are_dropped_not_looked_up_late() {
    use crate::daemon::wire::{WireStore, erase_unpaired_text};
    let fx = Fx::new();
    let w = WireStore::open_in_memory().unwrap();
    let (rq, _) = fx.grant(1, 1, t(0)).await;
    task_under(&fx, "t1", 1, 1, "MARKER-late-4d02");
    fx.store.end_requester(&rq, t(2), &[]).unwrap();
    assert_eq!(fx.store.discard_stale_erased(std::time::Duration::ZERO), 1);
    // R2: the same device, the same message ID, handled.
    w.lock_for_tests()
        .execute(
            "INSERT INTO inbox (envelope_id, peer, seq, kind, payload, received_ms, done_ms)
             VALUES ('r2', ?1, 1, 'a2a.request', ?2, 0, 1)",
            rusqlite::params![
                device(1).as_str(),
                r#"{"rpc":{"method":"SendMessage","params":{"message":{"messageId":"m-t1"},"pad":"MARK-R2"}}}"#
            ],
        )
        .unwrap();
    erase_unpaired_text(&fx.store, &w, device(1).as_str());
    w.prune(batonly_core::types::Timestamp::from_unix_seconds(5))
        .unwrap();
    let kept: String = w
        .lock_for_tests()
        .query_row(
            "SELECT payload FROM inbox WHERE envelope_id = 'r2'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(kept.contains("MARK-R2"));
}

/// #597 (review B-2): what an ending queued for a pairing that was replaced
/// before its forget is dropped on that path, with no wire look-up; when the
/// new pairing later reaches a forget of its own (a key rotation), nothing of
/// the old pairing is there to match its row.
#[tokio::test]
async fn a_replaced_pairings_queued_tasks_cannot_reach_the_next_pairings_rows() {
    use crate::daemon::wire::{WireStore, erase_unpaired_text};
    let fx = Fx::new();
    let w = WireStore::open_in_memory().unwrap();
    let (rq, _) = fx.grant(1, 1, t(0)).await;
    task_under(&fx, "t1", 1, 1, "MARKER-old-7a31");
    fx.store.end_requester(&rq, t(2), &[]).unwrap();
    // R2 pairs before R1's forget: the forget's changed-pin path drops what
    // was queued for the device.
    assert_eq!(fx.store.take_erased_for(device(1).as_str()).len(), 1);
    w.lock_for_tests()
        .execute(
            "INSERT INTO inbox (envelope_id, peer, seq, kind, payload, received_ms, done_ms)
             VALUES ('r2', ?1, 1, 'a2a.request', ?2, 0, 1)",
            rusqlite::params![
                device(1).as_str(),
                r#"{"rpc":{"method":"SendMessage","params":{"message":{"messageId":"m-t1"},"pad":"MARK-R2"}}}"#
            ],
        )
        .unwrap();
    // R2 later rotates: its forget runs the erase for the device.
    erase_unpaired_text(&fx.store, &w, device(1).as_str());
    let kept: String = w
        .lock_for_tests()
        .query_row(
            "SELECT payload FROM inbox WHERE envelope_id = 'r2'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(kept.contains("MARK-R2"));
}

/// #597 (review B-3): a task still running at the unpair has its wire rows
/// erased at the unpair with the rest; when it ends, the sweep erases the task
/// row and looks nothing up in the wire store, so R2 (the same device, the
/// same message ID) keeps its handled row.
#[tokio::test]
async fn a_task_running_at_the_unpair_has_its_wire_rows_erased_then_and_nothing_later() {
    use crate::daemon::wire::{WireStore, erase_unpaired_text};
    use batonly_core::a2a::TaskState::{Completed, Working};
    let fx = Fx::new();
    let w = WireStore::open_in_memory().unwrap();
    let req = |mark: &str| {
        format!(
            r#"{{"rpc":{{"method":"SendMessage","params":{{"message":{{"messageId":"m-run"}},"pad":"{mark}"}}}}}}"#
        )
    };
    let ins = |env: &str, mark: &str, done: Option<i64>| {
        w.lock_for_tests()
            .execute(
                "INSERT INTO inbox (envelope_id, peer, seq, kind, payload, received_ms, done_ms)
                 VALUES (?1, ?2, 1, 'a2a.request', ?3, 0, ?4)",
                rusqlite::params![env, device(1).as_str(), req(mark), done],
            )
            .unwrap();
    };
    let payload = |env: &str| -> String {
        w.lock_for_tests()
            .query_row(
                "SELECT payload FROM inbox WHERE envelope_id = ?1",
                [env],
                |r| r.get(0),
            )
            .unwrap()
    };
    let (rq, _) = fx.grant(1, 1, t(0)).await;
    let mut run = task_under(&fx, "run", 1, 1, "MARKER-run-5b19");
    run.state = Working;
    fx.store
        .update_task("run", |task| {
            task.state = Working;
            task.terminal_at = None;
            task.message_id = "m-run".into();
            Some(vec![])
        })
        .unwrap();
    let _ = run;
    ins("r1", "MARK-R1", Some(1));
    // The unpair: its commit, then (under the pairing lock) the rows.
    fx.store.end_requester(&rq, t(2), &[]).unwrap();
    assert!(fx.store.task("run").unwrap().is_some(), "still running");
    erase_unpaired_text(&fx.store, &w, device(1).as_str());
    assert_eq!(payload("r1"), "", "R1's handled row went at the unpair");
    // R2 pairs on the same device and its message m-run is handled.
    ins("r2", "MARK-R2", Some(3));
    // T1 ends; R1's row is handled; the sweep runs.
    fx.store
        .update_task("run", |task| {
            task.state = Completed;
            task.terminal_at = Some(t(4));
            Some(vec![])
        })
        .unwrap();
    fx.store.purge_expired(t(5)).unwrap();
    assert!(
        fx.store.task("run").unwrap().is_none(),
        "the sweep erased the row"
    );
    assert_eq!(
        fx.store.take_erased_for(device(1).as_str()),
        Vec::new(),
        "nothing queued"
    );
    w.prune(batonly_core::types::Timestamp::from_unix_seconds(6))
        .unwrap();
    assert!(payload("r2").contains("MARK-R2"), "R2's row survives");
}

/// #597 (review S-10): the sweep's look for the tasks of ended requesters is
/// not held up by a wall clock that went back: what it left (a task still
/// running at the unpair, ending later) is erased on the next look, counted
/// in real time.
#[tokio::test]
async fn the_sweeps_look_for_ended_requesters_tasks_is_not_held_by_a_clock_that_went_back() {
    use batonly_core::a2a::TaskState::{Completed, Working};
    let fx = Fx::new();
    let (rq, _) = fx.grant(1, 1, t(0)).await;
    fx.store.purge_expired(t(1000)).unwrap();
    task_made(&fx, "open", 1, "MARKER-clock-8e51", t(1), Working);
    fx.store.end_requester(&rq, t(2), &[]).unwrap();
    fx.store
        .update_task("open", |task| {
            task.state = Completed;
            task.terminal_at = Some(t(3));
            Some(vec![])
        })
        .unwrap();
    // A minute of real time passes; the clock now reads earlier than at the
    // last look.
    fx.store
        .age_ended_erase_throttle(std::time::Duration::from_secs(61));
    fx.store.purge_expired(t(10)).unwrap();
    assert!(fx.store.task("open").unwrap().is_none());
}

/// #597 S-5: a stop an unpair did not finish is still found by the sweep
/// that finishes it: the row stays with its text removed, and goes once the
/// stop is done.
#[tokio::test]
async fn an_unpair_keeps_the_record_of_a_stop_not_finished_but_not_its_text() {
    use batonly_core::a2a::TaskState::Canceled;
    let fx = Fx::new();
    let (_, _) = fx.grant(1, 1, t(0)).await;
    let mut rec = task_made(&fx, "c1", 1, "MARKER-cancel-6d20", t(1), Canceled);
    fx.store
        .update_task("c1", |t| {
            t.cancel_pending = true;
            Some(vec![])
        })
        .unwrap();
    rec.cancel_pending = true;
    task_made(&fx, "c2", 1, "MARKER-may-continue-6d20", t(1), Canceled);
    fx.store
        .update_task("c2", |t| {
            t.meta
                .insert("runtime_may_continue".into(), serde_json::Value::Bool(true));
            Some(vec![])
        })
        .unwrap();
    {
        let ops = ops!(fx);
        fx.mgr.forget_device(&ops, &device(1), t(2)).await.unwrap();
    }
    let still = fx.store.cancel_pending_tasks().unwrap();
    assert_eq!(still.len(), 1, "the unfinished stop is still found");
    assert!(still[0].messages.is_empty(), "with no message text");
    assert!(fx.store.task("c2").unwrap().is_some());
    assert!(!store_files_hold(&fx, "MARKER-cancel-6d20"));
    assert!(!store_files_hold(&fx, "MARKER-may-continue-6d20"));
    // The stop is done: the next sweep deletes the rows.
    for id in ["c1", "c2"] {
        fx.store
            .update_task(id, |t| {
                t.cancel_pending = false;
                t.turn_settled = true;
                Some(vec![])
            })
            .unwrap();
    }
    fx.store.purge_expired(t(100)).unwrap();
    assert!(fx.store.task("c1").unwrap().is_none());
    assert!(fx.store.task("c2").unwrap().is_none());
}

/// #597 S-4: a task still open when the requester ends (no copy to purge)
/// is erased by the sweep once it has ended.
#[tokio::test]
async fn a_task_open_at_the_unpair_is_erased_when_it_ends() {
    use batonly_core::a2a::TaskState::{Completed, Working};
    let fx = Fx::new();
    let (rq, _) = fx.grant(1, 1, t(0)).await;
    task_made(&fx, "open", 1, "MARKER-open-71c5", t(1), Working);
    fx.store.end_requester(&rq, t(2), &[]).unwrap();
    assert!(fx.store.task("open").unwrap().is_some(), "still running");
    fx.store
        .update_task("open", |task| {
            task.state = Completed;
            task.terminal_at = Some(t(3));
            Some(vec![])
        })
        .unwrap();
    fx.store.purge_expired(t(100)).unwrap();
    assert!(fx.store.task("open").unwrap().is_none());
    assert!(!store_files_hold(&fx, "MARKER-open-71c5"));
}

/// #597 S-1: the sweep that deletes expired tasks truncates the log too.
#[tokio::test]
async fn the_expiry_sweep_leaves_no_text_in_the_log() {
    let fx = Fx::new();
    let (_, _) = fx.grant(1, 1, t(0)).await;
    finished_task_of(&fx, "old", 1, "MARKER-expired-4e88");
    assert!(store_files_hold(&fx, "MARKER-expired-4e88"));
    fx.store
        .purge_expired(t(1 + crate::store::RETENTION_S + 5))
        .unwrap();
    assert!(fx.store.task("old").unwrap().is_none());
    assert!(!store_files_hold(&fx, "MARKER-expired-4e88"));
}

/// #597 S-3: a log an earlier run left with deleted text in it is truncated
/// when the store is opened.
#[tokio::test]
async fn opening_the_store_truncates_a_log_a_dead_run_left() {
    let fx = Fx::new();
    let (_, _) = fx.grant(1, 1, t(0)).await;
    finished_task_of(&fx, "gone", 1, "MARKER-left-92ab");
    // Deleted with no truncation after it, as a run killed in between.
    fx.store
        .lock()
        .execute("DELETE FROM tasks WHERE task_id = 'gone'", [])
        .unwrap();
    assert!(store_files_hold(&fx, "MARKER-left-92ab"), "in the log");
    let _second = TaskStore::open(&fx.dir.path().join("wire.sqlite")).unwrap();
    assert!(!store_files_hold(&fx, "MARKER-left-92ab"));
}

// ---- Security review fixes ----

/// A retained copy whose record says `unpaired` while its device still maps
/// to the requester: the state a failure between the old separate steps
/// could leave.
async fn retained_but_unpaired(fx: &Fx, op: Option<PendingOp>) -> (RequesterId, InstanceId) {
    let (rq, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    {
        let ops = ops!(fx);
        fx.mgr
            .suspend(&ops, &id, ended(EndReason::Expired, t(1)), t(1))
            .await
            .unwrap();
        fx.mgr.drained(&ops, &id, t(2)).await.unwrap();
    }
    let mut r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Retained);
    let g = r.generation;
    r.ended = Some(ended(EndReason::Unpaired, t(3)));
    r.op = op;
    r.generation += 1;
    assert!(fx.store.write_instance(&r, g).unwrap());
    assert_eq!(fx.mgr.requester_for(&device(1)).unwrap(), Some(rq.clone()));
    (rq, id)
}

#[tokio::test]
async fn a_regrant_never_reattaches_a_copy_ended_by_an_unpair() {
    let fx = Fx::new();
    let (rq, id) = retained_but_unpaired(&fx, None).await;
    fx.host
        .set_grant(&grant_id(2), GrantLiveness::Live { expires_at: None });
    let ops = ops!(fx);
    let err = fx
        .mgr
        .create_or_reattach(
            &ops,
            &rq,
            AGENT,
            &grant_id(2),
            Payer::Provider,
            skills(),
            false,
            t(4),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, InstanceError::RequesterEnded), "{err:?}");
    assert_eq!(fx.rec(&id).state, InstanceState::Purged);
    fx.gone(&id);
    assert_eq!(fx.mgr.requester_for(&device(1)).unwrap(), None);
    let again = fx.mgr.mint_requester(&ops, &device(1), t(5)).unwrap();
    assert_ne!(again, rq, "a re-pair is a new requester");
}

#[tokio::test]
async fn a_confirm_never_reattaches_a_copy_ended_by_an_unpair() {
    let fx = Fx::new();
    let (rq, id) = held(&fx).await;
    let mut r = fx.rec(&id);
    let g = r.generation;
    r.ended = Some(ended(EndReason::Unpaired, t(3)));
    r.generation += 1;
    assert!(fx.store.write_instance(&r, g).unwrap());
    let ops = ops!(fx);
    let err = fx
        .mgr
        .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(2)), None, t(4))
        .await
        .unwrap_err();
    assert!(matches!(err, InstanceError::RequesterEnded), "{err:?}");
    assert_eq!(fx.rec(&id).state, InstanceState::Purged);
    assert!(fx.rt.token(&id).is_none());
    assert_eq!(fx.mgr.requester_for(&device(1)).unwrap(), None);
    assert_eq!(fx.mgr.requester_for(&device(2)).unwrap(), None);
    assert_ne!(fx.mgr.mint_requester(&ops, &device(1), t(5)).unwrap(), rq);
}

#[tokio::test]
async fn the_sweep_never_finishes_a_reattach_of_a_copy_ended_by_an_unpair() {
    let fx = Fx::new();
    fx.host
        .set_grant(&grant_id(2), GrantLiveness::Live { expires_at: None });
    let op = PendingOp::Reattach {
        grant_id: grant_id(2),
        payer: Payer::Provider,
    };
    let (rq, id) = retained_but_unpaired(&fx, Some(op)).await;
    let report = fx.sweep(t(10)).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(fx.rec(&id).state, InstanceState::Purged);
    assert!(fx.rt.token(&id).is_none());
    assert_eq!(fx.mgr.requester_for(&device(1)).unwrap(), None);
    let ops = ops!(fx);
    assert_ne!(fx.mgr.mint_requester(&ops, &device(1), t(11)).unwrap(), rq);
}

#[tokio::test]
async fn an_unpair_whose_purge_fails_still_ends_the_requester() {
    let fx = Fx::new();
    let (rq, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    fx.rt.fault(FakeOp::Purge, 1, Fault::Fail);
    let ops = ops!(fx);
    fx.mgr
        .forget_device(&ops, &device(1), t(2))
        .await
        .unwrap_err();
    assert_eq!(fx.rec(&id).state, InstanceState::Purging);
    assert_eq!(fx.mgr.requester_for(&device(1)).unwrap(), None);
    let err = fx
        .mgr
        .create_or_reattach(
            &ops,
            &rq,
            AGENT,
            &grant_id(1),
            Payer::Provider,
            skills(),
            false,
            t(3),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, InstanceError::RequesterEnded), "{err:?}");
    assert_ne!(fx.mgr.mint_requester(&ops, &device(1), t(4)).unwrap(), rq);
    drop(ops);
    fx.sweep(t(60)).await;
    assert_eq!(fx.rec(&id).state, InstanceState::Purged);
    fx.gone(&id);
}

#[tokio::test]
async fn ending_a_requester_is_one_transaction() {
    let mut fx = Fx::new();
    let (rq, rec) = fx.grant(1, 1, t(0)).await;
    fx.store.crash_now();
    {
        let ops = ops!(fx);
        fx.mgr
            .forget_device(&ops, &device(1), t(2))
            .await
            .unwrap_err();
    }
    fx.restart();
    // Nothing of it landed: neither the end nor the device's.
    assert_eq!(fx.rec(&rec.instance_id).state, InstanceState::Ready);
    assert_eq!(fx.mgr.requester_for(&device(1)).unwrap(), Some(rq));
    let ops = ops!(fx);
    fx.mgr.forget_device(&ops, &device(1), t(3)).await.unwrap();
    assert_eq!(fx.rec(&rec.instance_id).state, InstanceState::Purged);
    assert_eq!(fx.mgr.requester_for(&device(1)).unwrap(), None);
}

#[tokio::test]
async fn an_unpair_stops_an_unfinished_create_and_a_resets_recreate() {
    // A create cut short by a crash.
    let mut fx = Fx::new();
    fx.rt
        .fault(FakeOp::Create, 1, Fault::CrashAfter(fx.crash_hook()));
    let rq = {
        let ops = ops!(fx);
        let rq = fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap();
        fx.host
            .set_grant(&grant_id(1), GrantLiveness::Live { expires_at: None });
        fx.mgr
            .create_or_reattach(
                &ops,
                &rq,
                AGENT,
                &grant_id(1),
                Payer::Provider,
                skills(),
                false,
                t(0),
            )
            .await
            .unwrap_err();
        rq
    };
    fx.restart();
    let id = fx
        .store
        .live_instance(&rq, AGENT)
        .unwrap()
        .unwrap()
        .instance_id;
    {
        let ops = ops!(fx);
        fx.mgr.forget_device(&ops, &device(1), t(1)).await.unwrap();
    }
    assert_eq!(
        fx.rec(&id).ended.unwrap().reason,
        EndReason::Unpaired,
        "recorded on a creating copy"
    );
    fx.sweep(t(60)).await;
    assert_eq!(fx.rec(&id).state, InstanceState::Purged, "never finished");
    assert!(fx.store.live_instance(&rq, AGENT).unwrap().is_none());
    fx.gone(&id);

    // A reset cut short between its purge and its create.
    let mut fx = Fx::new();
    let (rq, rec) = fx.grant(1, 1, t(0)).await;
    fx.rt
        .fault(FakeOp::Purge, 1, Fault::CrashAfter(fx.crash_hook()));
    {
        let ops = ops!(fx);
        fx.mgr
            .reset(&ops, &rec.instance_id, t(1))
            .await
            .unwrap_err();
    }
    fx.restart();
    assert_eq!(fx.rec(&rec.instance_id).state, InstanceState::Purging);
    {
        let ops = ops!(fx);
        fx.mgr.forget_device(&ops, &device(1), t(2)).await.unwrap();
    }
    fx.sweep(t(60)).await;
    assert_eq!(fx.rec(&rec.instance_id).state, InstanceState::Purged);
    assert!(
        fx.store.live_instance(&rq, AGENT).unwrap().is_none(),
        "no copy recreated for an unpaired requester"
    );
    assert_eq!(fx.store.instance_ids_ever().unwrap().len(), 1);
}

#[tokio::test]
async fn a_context_is_mapped_only_on_a_ready_copy() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    fx.host.set_open(&id, 1);
    {
        let ops = ops!(fx);
        fx.mgr
            .suspend(&ops, &id, ended(EndReason::Revoked, t(1)), t(1))
            .await
            .unwrap();
    }
    // The store refuses in the same transaction as the state check.
    assert_eq!(
        fx.store
            .resolve_instance_context(&id, "conv-1", &crate::ids::new_id())
            .unwrap(),
        None
    );
    assert!(matches!(
        fx.mgr.context(&id, "conv-1"),
        Err(InstanceError::Busy {
            state: InstanceState::Suspended
        })
    ));
    let mut r = fx.rec(&id);
    let g = r.generation;
    r.state = InstanceState::Purging;
    r.generation += 1;
    assert!(fx.store.write_instance(&r, g).unwrap());
    assert_eq!(
        fx.store
            .resolve_instance_context(&id, "conv-2", &crate::ids::new_id())
            .unwrap(),
        None
    );
    assert_eq!(
        fx.store.instance_contexts(&id).unwrap(),
        vec![],
        "no row written"
    );
}

#[tokio::test]
async fn retention_counts_from_now_at_the_latest() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    let ops = ops!(fx);
    // A revoke dated far in the future, with 0 days: purged once drained.
    fx.mgr
        .suspend(&ops, &id, ended(EndReason::Revoked, t(1_000 * DAY)), t(10))
        .await
        .unwrap();
    let r = fx.mgr.drained(&ops, &id, t(11)).await.unwrap();
    assert_eq!(r.state, InstanceState::Purged);
    // An expiry dated in the future: 30 days from now, not from then.
    let (_, rec) = {
        drop(ops);
        fx.grant(2, 2, t(0)).await
    };
    let ops = ops!(fx);
    let id = rec.instance_id;
    fx.mgr
        .suspend(&ops, &id, ended(EndReason::Expired, t(1_000 * DAY)), t(10))
        .await
        .unwrap();
    let r = fx.mgr.drained(&ops, &id, t(20)).await.unwrap();
    assert_eq!(r.keep_until, Some(t(20 + 30 * DAY)));
}

#[test]
fn settings_out_of_range_are_refused_at_construction() {
    let dir = tempfile::tempdir().unwrap();
    let err = InstanceManager::new(
        Arc::new(TaskStore::open_in_memory().unwrap()),
        FakeInstanceRuntime::new(),
        ns_of(dir.path()),
        InstanceSettings {
            retain_after_expiry_days: 400,
            ..InstanceSettings::default()
        },
        Arc::new(TestHost::default()),
        Arc::new(VecSink::default()),
        Arc::new(tokio::sync::Mutex::new(())),
    )
    .unwrap_err();
    assert!(matches!(err, InstanceError::Settings(_)), "{err:?}");
}

#[tokio::test]
async fn an_unknown_grant_leaves_copies_alone_and_missing_never_purges_at_once() {
    let mut fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    fx.host.set_unknown(&grant_id(1));
    for at in [t(5), t(10)] {
        let report = fx.sweep(at).await;
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(
            report.grant_unknown,
            vec![id.clone()],
            "reported every time"
        );
    }
    assert_eq!(
        fx.rec(&id).state,
        InstanceState::Ready,
        "unknown: left alone"
    );
    // Missing: suspended with the expiry retention (revoke retention is 0).
    fx.host.set_grant(&grant_id(1), GrantLiveness::Missing);
    fx.sweep(t(20)).await;
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Retained);
    assert_eq!(r.keep_until, Some(t(20 + 30 * DAY)));
    fx.gone_not(&id);

    // An unfinished create: unknown leaves it, Missing fails it, kept.
    fx.rt
        .fault(FakeOp::Create, 1, Fault::CrashAfter(fx.crash_hook()));
    let rq = {
        let ops = ops!(fx);
        let rq = fx.mgr.mint_requester(&ops, &device(2), t(0)).unwrap();
        fx.host.set_unknown(&grant_id(2));
        fx.mgr
            .create_or_reattach(
                &ops,
                &rq,
                AGENT,
                &grant_id(2),
                Payer::Provider,
                skills(),
                false,
                t(0),
            )
            .await
            .unwrap_err();
        rq
    };
    fx.restart();
    let cid = fx
        .store
        .live_instance(&rq, AGENT)
        .unwrap()
        .unwrap()
        .instance_id;
    let report = fx.sweep(t(30)).await;
    assert!(report.grant_unknown.contains(&cid));
    assert_eq!(fx.rec(&cid).state, InstanceState::Creating);
    fx.host.set_grant(&grant_id(2), GrantLiveness::Missing);
    fx.sweep(t(40)).await;
    let r = fx.rec(&cid);
    assert_eq!(r.state, InstanceState::Failed);
    assert_eq!(r.keep_until, Some(t(40 + 30 * DAY)));
}

#[tokio::test]
async fn a_failed_create_keeps_no_token() {
    let fx = Fx::new();
    fx.rt.fault(FakeOp::AddToken, 1, Fault::FailAfter);
    let ops = ops!(fx);
    let rq = fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap();
    let err = fx
        .mgr
        .create_or_reattach(
            &ops,
            &rq,
            AGENT,
            &grant_id(1),
            Payer::Provider,
            skills(),
            false,
            t(0),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, InstanceError::CreateFailed { .. }), "{err:?}");
    let id = fx
        .store
        .live_instance(&rq, AGENT)
        .unwrap()
        .unwrap()
        .instance_id;
    assert_eq!(fx.rec(&id).state, InstanceState::Failed);
    assert!(fx.rt.token(&id).is_none(), "the partial add left a token");
}

#[tokio::test]
async fn ending_a_failed_copy_removes_its_token() {
    let fx = Fx::new();
    let id = in_state(&fx, InstanceState::Failed).await;
    assert!(fx.rt.token(&id).is_some());
    let ops = ops!(fx);
    fx.mgr
        .suspend(&ops, &id, ended(EndReason::Revoked, t(5)), t(5))
        .await
        .unwrap();
    assert!(fx.rt.token(&id).is_none());
}

#[tokio::test]
async fn open_tasks_are_counted_by_copy_across_a_grant_change() {
    let fx = Fx::new();
    let (_, id) = held(&fx).await;
    let ops = ops!(fx);
    fx.mgr
        .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(2)), None, t(5))
        .await
        .unwrap();
    // A task admitted under the old grant still runs in this copy.
    fx.host.set_open(&id, 1);
    let rq = fx.rec(&id).requester_id;
    assert!(matches!(
        fx.mgr.reset(&ops, &id, t(6)).await,
        Err(InstanceError::HasOpenTasks { open_tasks: 1 })
    ));
    assert!(matches!(
        fx.mgr
            .create_or_reattach(
                &ops,
                &rq,
                AGENT,
                &grant_id(2),
                Payer::Provider,
                skills(),
                true,
                t(6)
            )
            .await,
        Err(InstanceError::HasOpenTasks { open_tasks: 1 })
    ));
    assert_eq!(fx.rec(&id).state, InstanceState::Ready);
}

#[tokio::test]
async fn a_guard_of_another_mutex_is_refused() {
    let fx = Fx::new();
    let other = tokio::sync::Mutex::new(());
    let ops = GrantOps::new(other.lock().await);
    assert!(matches!(
        fx.mgr.mint_requester(&ops, &device(1), t(0)),
        Err(InstanceError::WrongGrantOps)
    ));
    let report = fx.mgr.sweep(&ops, t(0)).await;
    assert_eq!(report.errors.len(), 1);
    drop(ops);
    let right = ops!(fx);
    assert!(fx.mgr.mint_requester(&right, &device(1), t(0)).is_ok());
}

#[tokio::test]
async fn runtime_records_never_hold_a_token() {
    let fx = Fx::new();
    let id = InstanceId::mint();
    let dir = fx.ns().create_instance_dir(&id).unwrap();
    let spec = super::runtime::InstanceSpec {
        instance_id: id.clone(),
        agent_id: AGENT.into(),
        dir,
        payer: Payer::Provider,
        skills: skills(),
    };
    super::runtime::check_no_token_in_record(&fx.rt, &spec)
        .await
        .unwrap();
    // The check sees a token wherever it is in the data.
    let token = super::runtime::RuntimeToken::mint();
    let leaky = RuntimeRecord {
        instance_id: id,
        data: serde_json::json!({"env": {"A2A_PEER_TOKENS": token.expose()}}),
    };
    assert!(leaky.holds_token(&token));
}

// ---- Second review round ----

/// A copy of `agent` for an existing requester.
async fn copy_of(fx: &Fx, rq: &RequesterId, agent: &str, g: u8) -> InstanceRecord {
    let ops = ops!(fx);
    fx.host
        .set_grant(&grant_id(g), GrantLiveness::Live { expires_at: None });
    fx.mgr
        .create_or_reattach(
            &ops,
            rq,
            agent,
            &grant_id(g),
            Payer::Provider,
            skills(),
            false,
            t(0),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn a_forced_purge_of_a_held_copy_declines_the_rotation_for_every_copy() {
    let fx = Fx::new();
    let rq = {
        let ops = ops!(fx);
        fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap()
    };
    let x = copy_of(&fx, &rq, "agent-x", 1).await.instance_id;
    let y = copy_of(&fx, &rq, "agent-y", 2).await.instance_id;
    let ops = ops!(fx);
    for id in [&x, &y] {
        fx.mgr.hold_for_rotation(&ops, id, t(1)).await.unwrap();
        assert_eq!(fx.rec(id).state, InstanceState::Held);
    }
    fx.mgr.purge(&ops, &x, true, t(2)).await.unwrap();
    for id in [&x, &y] {
        let r = fx.rec(id);
        assert_eq!(r.state, InstanceState::Purged, "{id}");
        assert_eq!(r.ended.unwrap().reason, EndReason::RotationDeclined);
        fx.gone(id);
    }
    assert!(
        fx.mgr
            .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(3)), None, t(3))
            .await
            .is_err()
    );
    assert_eq!(fx.mgr.requester_for(&device(1)).unwrap(), None);
    let new = fx.mgr.mint_requester(&ops, &device(2), t(4)).unwrap();
    assert_ne!(new, rq, "the new device is a new requester");
}

#[tokio::test]
async fn a_failed_token_removal_at_rest_is_retried_by_the_sweep() {
    let fx = Fx::new();
    let (rq, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    {
        let ops = ops!(fx);
        fx.mgr
            .suspend(&ops, &id, ended(EndReason::Expired, t(1)), t(1))
            .await
            .unwrap();
        fx.mgr.drained(&ops, &id, t(2)).await.unwrap();
    }
    // A re-grant whose token add half-succeeds and whose removal fails.
    fx.rt.fault(FakeOp::AddToken, 1, Fault::FailAfter);
    fx.rt.fault(FakeOp::RemoveToken, 1, Fault::Fail);
    fx.host
        .set_grant(&grant_id(2), GrantLiveness::Live { expires_at: None });
    {
        let ops = ops!(fx);
        fx.mgr
            .create_or_reattach(
                &ops,
                &rq,
                AGENT,
                &grant_id(2),
                Payer::Provider,
                skills(),
                false,
                t(3),
            )
            .await
            .unwrap_err();
    }
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Retained);
    assert!(r.token_pending, "recorded at rest");
    assert!(fx.rt.token(&id).is_some(), "the token is still there");
    let report = fx.sweep(t(4)).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert!(fx.rt.token(&id).is_none(), "the sweep removed it");
    assert!(!fx.rec(&id).token_pending);
}

#[tokio::test]
async fn an_expired_copy_is_never_revived() {
    // A retained copy past keep_until: a re-grant creates a fresh one.
    let fx = Fx::new();
    let (rq, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    {
        let ops = ops!(fx);
        fx.mgr
            .suspend(&ops, &id, ended(EndReason::Expired, t(1)), t(1))
            .await
            .unwrap();
        fx.mgr.drained(&ops, &id, t(2)).await.unwrap();
    }
    fx.host
        .set_grant(&grant_id(2), GrantLiveness::Live { expires_at: None });
    let late = t(1 + 30 * DAY);
    let new = {
        let ops = ops!(fx);
        fx.mgr
            .create_or_reattach(
                &ops,
                &rq,
                AGENT,
                &grant_id(2),
                Payer::Provider,
                skills(),
                false,
                late,
            )
            .await
            .unwrap()
    };
    assert_ne!(new.instance_id, id);
    assert_ne!(new.epoch, rec.epoch);
    assert_eq!(fx.rec(&id).state, InstanceState::Purged);
    fx.gone(&id);

    // A hold past keep_until: a late confirm is a decline, revives
    // nothing and re-points nothing.
    let fx = Fx::new();
    let (rq, id) = held(&fx).await;
    let ops = ops!(fx);
    let err = fx
        .mgr
        .confirm_rotation(
            &ops,
            &device(1),
            &device(2),
            Some(&grant_id(2)),
            None,
            t(1 + 30 * DAY),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, InstanceError::RequesterEnded), "{err:?}");
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Purged);
    assert_eq!(r.grant_id, grant_id(1), "not re-pointed");
    fx.gone(&id);
    assert_eq!(fx.mgr.requester_for(&device(1)).unwrap(), None);
    assert_eq!(fx.mgr.requester_for(&device(2)).unwrap(), None);
    assert_ne!(
        fx.mgr
            .mint_requester(&ops, &device(2), t(2 + 30 * DAY))
            .unwrap(),
        rq
    );
}

#[tokio::test]
async fn a_missing_grant_with_no_expiry_retention_is_purged_after_the_drain() {
    let fx = Fx::with(InstanceSettings {
        retain_after_expiry_days: 0,
        ..InstanceSettings::default()
    });
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    fx.host.set_open(&id, 1);
    fx.host.set_grant(&grant_id(1), GrantLiveness::Missing);
    fx.sweep(t(10)).await;
    assert_eq!(fx.rec(&id).state, InstanceState::Suspended, "drains first");
    fx.host.set_open(&id, 0);
    fx.sweep(t(20)).await;
    assert_eq!(fx.rec(&id).state, InstanceState::Purged);
    fx.gone(&id);
}

#[tokio::test]
async fn reset_refuses_a_copy_whose_grant_ended() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    // A failed copy whose grant was then revoked.
    let mut r = fx.rec(&id);
    let g = r.generation;
    r.state = InstanceState::Failed;
    r.generation += 1;
    assert!(fx.store.write_instance(&r, g).unwrap());
    let ops = ops!(fx);
    fx.mgr
        .suspend(&ops, &id, ended(EndReason::Revoked, t(1)), t(1))
        .await
        .unwrap();
    assert!(matches!(
        fx.mgr.reset(&ops, &id, t(2)).await,
        Err(InstanceError::NotEnded {
            state: InstanceState::Failed
        })
    ));
    assert_eq!(fx.store.instance_ids_ever().unwrap().len(), 1);
}

#[tokio::test]
async fn a_stale_requester_gets_no_copy() {
    let fx = Fx::new();
    let rq = {
        let ops = ops!(fx);
        let rq = fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap();
        fx.mgr.forget_device(&ops, &device(1), t(1)).await.unwrap();
        rq
    };
    fx.host
        .set_grant(&grant_id(1), GrantLiveness::Live { expires_at: None });
    let ops = ops!(fx);
    let err = fx
        .mgr
        .create_or_reattach(
            &ops,
            &rq,
            AGENT,
            &grant_id(1),
            Payer::Provider,
            skills(),
            false,
            t(2),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, InstanceError::RequesterEnded), "{err:?}");
    assert!(fx.store.instance_ids_ever().unwrap().is_empty());
}

#[tokio::test]
async fn forgetting_an_unmapped_device_is_not_found() {
    let fx = Fx::new();
    let ops = ops!(fx);
    assert!(matches!(
        fx.mgr.forget_device(&ops, &device(9), t(0)).await,
        Err(InstanceError::NotFound)
    ));
}

#[tokio::test]
async fn purged_copies_leave_no_lock_behind() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    assert!(fx.mgr.record_task(&id, rec.generation, t(1)).await.unwrap());
    assert_eq!(fx.mgr.lock_count(), 1);
    let ops = ops!(fx);
    fx.mgr
        .suspend(&ops, &id, ended(EndReason::Revoked, t(2)), t(2))
        .await
        .unwrap();
    fx.mgr.drained(&ops, &id, t(3)).await.unwrap();
    assert_eq!(fx.rec(&id).state, InstanceState::Purged);
    assert_eq!(fx.mgr.lock_count(), 0);
}

// ---- Third review round ----

#[tokio::test]
async fn a_confirm_during_a_drain_is_refused_until_the_copy_is_held() {
    let fx = Fx::new();
    let (rq, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    fx.host.set_open(&id, 1);
    let ops = ops!(fx);
    fx.mgr.hold_for_rotation(&ops, &id, t(1)).await.unwrap();
    let before = fx.rec(&id);
    assert_eq!(before.state, InstanceState::Suspended);
    let err = fx
        .mgr
        .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(2)), None, t(2))
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            InstanceError::Busy {
                state: InstanceState::Suspended
            }
        ),
        "{err:?}"
    );
    assert_eq!(fx.rec(&id), before, "nothing written");
    assert_eq!(fx.mgr.requester_for(&device(1)).unwrap(), Some(rq.clone()));
    assert_eq!(fx.mgr.requester_for(&device(2)).unwrap(), None);
    // Once drained, the confirm goes through.
    fx.host.set_open(&id, 0);
    fx.mgr.drained(&ops, &id, t(3)).await.unwrap();
    let done = fx
        .mgr
        .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(2)), None, t(4))
        .await
        .unwrap();
    assert_eq!(done.len(), 1);
    assert_eq!(fx.rec(&id).state, InstanceState::Ready);
    assert_eq!(fx.mgr.requester_for(&device(2)).unwrap(), Some(rq));
}

#[tokio::test]
async fn a_failed_copy_pending_a_rotation_is_usable_after_the_confirm() {
    let fx = Fx::new();
    let rq = {
        let ops = ops!(fx);
        fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap()
    };
    let x = copy_of(&fx, &rq, "agent-x", 1).await.instance_id;
    let y = copy_of(&fx, &rq, "agent-y", 2).await.instance_id;
    let mut r = fx.rec(&y);
    let g = r.generation;
    r.state = InstanceState::Failed;
    r.generation += 1;
    assert!(fx.store.write_instance(&r, g).unwrap());
    let ops = ops!(fx);
    for id in [&x, &y] {
        fx.mgr.hold_for_rotation(&ops, id, t(1)).await.unwrap();
    }
    assert_eq!(fx.rec(&y).ended.unwrap().reason, EndReason::RotationPending);
    let done = fx
        .mgr
        .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(3)), None, t(2))
        .await
        .unwrap();
    assert_eq!(done.len(), 1, "only the held copy is revived");
    let yr = fx.rec(&y);
    assert_eq!(yr.state, InstanceState::Failed);
    assert_eq!((yr.ended, yr.keep_until), (None, None));
    let new = fx.mgr.reset(&ops, &y, t(3)).await.unwrap();
    assert_eq!(new.state, InstanceState::Ready);
    assert_eq!(new.grant_id, grant_id(3));
}

#[tokio::test]
async fn a_hold_never_confirmed_ends_the_requester() {
    let fx = Fx::new();
    let (rq, id) = held(&fx).await;
    let report = fx.sweep(t(1 + 30 * DAY)).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Purged);
    assert_eq!(r.ended.unwrap().reason, EndReason::RotationDeclined);
    fx.gone(&id);
    assert_eq!(fx.mgr.requester_for(&device(1)).unwrap(), None);
    let ops = ops!(fx);
    assert_ne!(
        fx.mgr
            .mint_requester(&ops, &device(1), t(2 + 30 * DAY))
            .unwrap(),
        rq,
        "the old key re-paired is a new requester"
    );
}

#[tokio::test]
async fn a_plain_and_a_forced_purge_of_an_expired_hold_agree() {
    let mut outcomes = Vec::new();
    for force in [false, true] {
        let fx = Fx::new();
        let (_, id) = held(&fx).await;
        let ops = ops!(fx);
        fx.mgr
            .purge(&ops, &id, force, t(1 + 30 * DAY))
            .await
            .unwrap();
        let r = fx.rec(&id);
        outcomes.push((
            r.state,
            r.ended.map(|e| e.reason),
            fx.mgr.requester_for(&device(1)).unwrap().is_some(),
        ));
    }
    assert_eq!(outcomes[0], outcomes[1]);
    assert_eq!(
        outcomes[0],
        (
            InstanceState::Purged,
            Some(EndReason::RotationDeclined),
            false
        )
    );
}

#[tokio::test]
async fn a_confirm_onto_a_taken_key_changes_nothing() {
    let fx = Fx::new();
    let (rq, id) = held(&fx).await;
    {
        let ops = ops!(fx);
        fx.mgr.mint_requester(&ops, &device(2), t(0)).unwrap();
    }
    let before = fx.rec(&id);
    let ops = ops!(fx);
    // Even past the hold: nothing is purged before the check.
    let err = fx
        .mgr
        .confirm_rotation(
            &ops,
            &device(1),
            &device(2),
            Some(&grant_id(2)),
            None,
            t(1 + 30 * DAY),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, InstanceError::Store(StoreError::Duplicate)),
        "{err:?}"
    );
    assert_eq!(fx.rec(&id), before);
    assert_eq!(fx.mgr.requester_for(&device(1)).unwrap(), Some(rq));
}

#[tokio::test]
async fn a_reverted_reattach_keeps_a_failed_token_removal_pending() {
    let mut fx = Fx::new();
    let (rq, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    {
        let ops = ops!(fx);
        fx.mgr
            .suspend(&ops, &id, ended(EndReason::Expired, t(1)), t(1))
            .await
            .unwrap();
        fx.mgr.drained(&ops, &id, t(2)).await.unwrap();
    }
    // A reattach that died after adding the token.
    fx.host
        .set_grant(&grant_id(2), GrantLiveness::Live { expires_at: None });
    fx.rt
        .fault(FakeOp::AddToken, 1, Fault::CrashAfter(fx.crash_hook()));
    {
        let ops = ops!(fx);
        fx.mgr
            .create_or_reattach(
                &ops,
                &rq,
                AGENT,
                &grant_id(2),
                Payer::Provider,
                skills(),
                false,
                t(3),
            )
            .await
            .unwrap_err();
    }
    fx.restart();
    // Its grant was never published; the revert's token removal fails.
    fx.host.set_grant(&grant_id(2), GrantLiveness::Missing);
    fx.rt.fault(FakeOp::RemoveToken, 1, Fault::Fail);
    let report = fx.sweep(t(4)).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let r = fx.rec(&id);
    assert_eq!((r.state, r.op.clone()), (InstanceState::Retained, None));
    assert!(r.token_pending, "the failed removal is remembered");
    assert!(fx.rt.token(&id).is_some());
    fx.sweep(t(5)).await;
    assert!(fx.rt.token(&id).is_none());
    assert!(!fx.rec(&id).token_pending);
}

#[tokio::test]
async fn purged_or_unknown_ids_get_no_lock() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    {
        let ops = ops!(fx);
        fx.mgr.reset(&ops, &id, t(1)).await.unwrap();
    }
    assert_eq!(fx.mgr.lock_count(), 0);
    let unknown = InstanceId::mint();
    for x in [&id, &unknown] {
        let _ = fx
            .mgr
            .export(x, &fx.dir.path().join(format!("out-{x}")))
            .await;
        assert_eq!(
            fx.mgr.task_path(x, 1, |_| async {}).await.unwrap(),
            TaskPath::Stale
        );
        assert!(!fx.mgr.record_task(x, 1, t(2)).await.unwrap());
        assert_eq!(fx.mgr.measure(x, 1).await.unwrap(), None);
    }
    assert_eq!(fx.mgr.lock_count(), 0);
}

// ---- Fourth review round ----

#[tokio::test]
async fn a_stuck_drain_cannot_hold_a_rotation_open() {
    let fx = Fx::new();
    let (rq, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    // A task that never closes.
    fx.host.set_open(&id, 1);
    {
        let ops = ops!(fx);
        fx.mgr.hold_for_rotation(&ops, &id, t(1)).await.unwrap();
    }
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Suspended);
    assert_eq!(r.keep_until, None, "a rotation writes no own deadline");
    assert_eq!(
        fx.store.rotation_until(&rq).unwrap(),
        Some(t(1 + 30 * DAY)),
        "the window starts now"
    );
    {
        let ops = ops!(fx);
        assert!(matches!(
            fx.mgr
                .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(2)), None, t(2))
                .await,
            Err(InstanceError::Busy { .. })
        ));
    }
    let report = fx.sweep(t(1 + 30 * DAY)).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let r = fx.rec(&id);
    assert_eq!(r.ended.unwrap().reason, EndReason::RotationDeclined);
    assert_eq!(fx.mgr.requester_for(&device(1)).unwrap(), None);
    // Purged once the task ends.
    fx.host.set_open(&id, 0);
    fx.sweep(t(2 + 30 * DAY)).await;
    assert_eq!(fx.rec(&id).state, InstanceState::Purged);
    fx.gone(&id);
    let ops = ops!(fx);
    assert_ne!(
        fx.mgr
            .mint_requester(&ops, &device(1), t(3 + 30 * DAY))
            .unwrap(),
        rq
    );
}

#[tokio::test]
async fn b_can_purge_one_stuck_copy_and_confirm_the_rest() {
    let fx = Fx::new();
    let rq = {
        let ops = ops!(fx);
        fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap()
    };
    let x = copy_of(&fx, &rq, "agent-x", 1).await.instance_id;
    let y = copy_of(&fx, &rq, "agent-y", 2).await.instance_id;
    let ops = ops!(fx);
    fx.mgr.hold_for_rotation(&ops, &x, t(1)).await.unwrap();
    // Y's token removal keeps failing: its drain is stuck.
    fx.rt.fault(FakeOp::RemoveToken, 1, Fault::Fail);
    fx.rt.fault(FakeOp::RemoveToken, 2, Fault::Fail);
    let _ = fx.mgr.hold_for_rotation(&ops, &y, t(1)).await;
    let yr = fx.rec(&y);
    assert_eq!(yr.state, InstanceState::Suspended);
    assert!(yr.token_pending);
    assert!(matches!(
        fx.mgr
            .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(3)), None, t(2))
            .await,
        Err(InstanceError::Busy { .. })
    ));
    // Without --force it is not B's to purge.
    assert!(matches!(
        fx.mgr.purge(&ops, &y, false, t(3)).await,
        Err(InstanceError::NotEnded { .. })
    ));
    fx.mgr.purge(&ops, &y, true, t(3)).await.unwrap();
    assert_eq!(fx.rec(&y).state, InstanceState::Purged);
    fx.gone(&y);
    assert_eq!(fx.rec(&x).state, InstanceState::Held, "only that copy");
    assert_eq!(fx.mgr.requester_for(&device(1)).unwrap(), Some(rq.clone()));
    let done = fx
        .mgr
        .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(3)), None, t(4))
        .await
        .unwrap();
    assert_eq!(done.len(), 1);
    assert_eq!(fx.rec(&x).state, InstanceState::Ready);
    assert_eq!(fx.mgr.requester_for(&device(2)).unwrap(), Some(rq));
}

#[tokio::test]
async fn a_confirm_with_no_grant_moves_the_key_and_keeps_the_copy() {
    let fx = Fx::new();
    let (rq, id) = held(&fx).await;
    let ops = ops!(fx);
    let revived = fx
        .mgr
        .confirm_rotation(&ops, &device(1), &device(2), None, None, t(5))
        .await
        .unwrap();
    assert_eq!(revived, vec![]);
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Retained);
    assert_eq!(r.ended.unwrap().reason, EndReason::Expired);
    assert_eq!(
        r.keep_until,
        Some(t(1 + 30 * DAY)),
        "the rotation's clock, not restarted"
    );
    assert!(fx.rt.token(&id).is_none(), "nothing revived");
    assert_eq!(fx.mgr.requester_for(&device(2)).unwrap(), Some(rq.clone()));
    assert_eq!(fx.mgr.requester_for(&device(1)).unwrap(), None);
    drop(ops);
    // The rotation is over: its window no longer declines anything.
    fx.sweep(t(10)).await;
    assert_eq!(fx.mgr.requester_for(&device(2)).unwrap(), Some(rq.clone()));
    assert_eq!(fx.rec(&id).state, InstanceState::Retained);
    // A later grant reattaches the kept copy.
    fx.host
        .set_grant(&grant_id(4), GrantLiveness::Live { expires_at: None });
    let ops = ops!(fx);
    let back = fx
        .mgr
        .create_or_reattach(
            &ops,
            &rq,
            AGENT,
            &grant_id(4),
            Payer::Provider,
            skills(),
            false,
            t(11),
        )
        .await
        .unwrap();
    assert_eq!(back.instance_id, id);
}

#[tokio::test]
async fn a_rotation_window_runs_out_with_only_a_failed_copy() {
    for sweep_first in [true, false] {
        let fx = Fx::new();
        let (rq, rec) = fx.grant(1, 1, t(0)).await;
        let id = rec.instance_id.clone();
        let mut r = fx.rec(&id);
        let g = r.generation;
        r.state = InstanceState::Failed;
        r.generation += 1;
        assert!(fx.store.write_instance(&r, g).unwrap());
        {
            let ops = ops!(fx);
            fx.mgr.hold_for_rotation(&ops, &id, t(1)).await.unwrap();
        }
        let late = t(1 + 30 * DAY);
        if sweep_first {
            fx.sweep(late).await;
            assert_eq!(fx.mgr.requester_for(&device(1)).unwrap(), None);
        } else {
            let ops = ops!(fx);
            assert!(matches!(
                fx.mgr
                    .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(2)), None, late)
                    .await,
                Err(InstanceError::RequesterEnded)
            ));
        }
        assert_eq!(fx.rec(&id).state, InstanceState::Purged);
        assert_eq!(fx.mgr.requester_for(&device(2)).unwrap(), None);
        let ops = ops!(fx);
        assert_ne!(fx.mgr.mint_requester(&ops, &device(1), late).unwrap(), rq);
    }
}

#[tokio::test]
async fn a_rotation_window_runs_out_with_only_a_retained_copy() {
    for sweep_first in [true, false] {
        let fx = Fx::new();
        let (rq, rec) = fx.grant(1, 1, t(0)).await;
        let id = rec.instance_id.clone();
        {
            let ops = ops!(fx);
            fx.mgr
                .suspend(&ops, &id, ended(EndReason::Revoked, t(1)), t(1))
                .await
                .unwrap();
        }
        // Revoke retention 0 would purge it: keep it with a long expiry.
        let mut r = fx.rec(&id);
        fx.host.set_open(&id, 0);
        let g = r.generation;
        r.state = InstanceState::Retained;
        r.ended = Some(ended(EndReason::Expired, t(1)));
        r.keep_until = Some(t(1 + 300 * DAY));
        r.generation += 1;
        assert!(fx.store.write_instance(&r, g).unwrap());
        {
            let ops = ops!(fx);
            let h = fx.mgr.hold_for_rotation(&ops, &id, t(2)).await.unwrap();
            assert_eq!(h.state, InstanceState::Retained, "no mark on the copy");
        }
        let late = t(2 + 30 * DAY);
        if sweep_first {
            let report = fx.sweep(late).await;
            assert!(report.purged.contains(&id), "{report:?}");
            assert_eq!(fx.mgr.requester_for(&device(1)).unwrap(), None);
        } else {
            let ops = ops!(fx);
            assert!(matches!(
                fx.mgr
                    .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(2)), None, late)
                    .await,
                Err(InstanceError::RequesterEnded)
            ));
        }
        assert_eq!(fx.rec(&id).state, InstanceState::Purged);
        let ops = ops!(fx);
        assert_ne!(fx.mgr.mint_requester(&ops, &device(1), late).unwrap(), rq);
    }
}

#[tokio::test]
async fn a_declined_rotation_reports_every_purged_sibling() {
    let fx = Fx::new();
    let rq = {
        let ops = ops!(fx);
        fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap()
    };
    let x = copy_of(&fx, &rq, "agent-x", 1).await.instance_id;
    let y = copy_of(&fx, &rq, "agent-y", 2).await.instance_id;
    {
        let ops = ops!(fx);
        for id in [&x, &y] {
            fx.mgr.hold_for_rotation(&ops, id, t(1)).await.unwrap();
        }
    }
    let report = fx.sweep(t(1 + 30 * DAY)).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let mut purged = report.purged.clone();
    purged.sort();
    let mut want = vec![x, y];
    want.sort();
    assert_eq!(purged, want);
}

// ---- Fifth review round ----

#[tokio::test]
async fn a_no_grant_confirm_after_a_crashed_confirm_leaves_no_token() {
    let mut fx = Fx::new();
    let (_, id) = held(&fx).await;
    fx.rt
        .fault(FakeOp::AddToken, 1, Fault::CrashAfter(fx.crash_hook()));
    // The undo's removal fails too: the token stays behind the marker.
    fx.rt.fault(FakeOp::RemoveToken, 1, Fault::Fail);
    {
        let ops = ops!(fx);
        fx.mgr
            .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(2)), None, t(2))
            .await
            .unwrap_err();
    }
    fx.restart();
    assert!(fx.rt.token(&id).is_some(), "the crashed confirm added it");
    assert!(matches!(fx.rec(&id).op, Some(PendingOp::Confirm { .. })));
    {
        let ops = ops!(fx);
        fx.mgr
            .confirm_rotation(&ops, &device(1), &device(2), None, None, t(3))
            .await
            .unwrap();
    }
    let r = fx.rec(&id);
    assert_eq!((r.state, r.op.clone()), (InstanceState::Retained, None));
    assert!(r.token_pending);
    fx.sweep(t(4)).await;
    assert!(fx.rt.token(&id).is_none());
    assert!(!fx.rec(&id).token_pending);
}

#[tokio::test]
async fn the_sweep_removes_the_token_behind_a_stray_marker() {
    let fx = Fx::new();
    let (_, id) = held(&fx).await;
    // A retained copy with a confirm marker and a token behind it.
    let mut r = fx.rec(&id);
    let g = r.generation;
    r.state = InstanceState::Retained;
    r.op = Some(PendingOp::Confirm {
        grant_id: grant_id(2),
        new_device: device(2),
    });
    r.generation += 1;
    assert!(fx.store.write_instance(&r, g).unwrap());
    fx.rt.plant_entry(&id, &fx.ns().dir_for(&id));
    {
        use super::runtime::InstanceRuntime as _;
        let rr = rr(&fx.rec(&id));
        fx.rt
            .add_token(&rr, &super::runtime::RuntimeToken::mint())
            .await
            .unwrap();
    }
    assert!(fx.rt.token(&id).is_some());
    fx.sweep(t(4)).await;
    let r = fx.rec(&id);
    assert!(r.op.is_none());
    assert!(fx.rt.token(&id).is_none(), "the marker's token is removed");
}

#[tokio::test]
async fn a_no_grant_confirm_does_not_restart_the_clock() {
    let fx = Fx::new();
    let (_, id) = held(&fx).await;
    let deadline = t(1 + 30 * DAY);
    {
        let ops = ops!(fx);
        fx.mgr
            .confirm_rotation(
                &ops,
                &device(1),
                &device(2),
                None,
                None,
                t(1 + 30 * DAY - 10),
            )
            .await
            .unwrap();
    }
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Retained);
    assert_eq!(r.keep_until, Some(deadline), "not extended");
    fx.sweep(deadline).await;
    assert_eq!(fx.rec(&id).state, InstanceState::Purged);
    fx.gone(&id);
}

#[tokio::test]
async fn a_failed_copy_gains_no_time_from_rotation_cycles() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    let mut r = fx.rec(&id);
    let g = r.generation;
    r.state = InstanceState::Failed;
    r.generation += 1;
    assert!(fx.store.write_instance(&r, g).unwrap());
    let deadline = t(1 + 30 * DAY);
    let ops = ops!(fx);
    fx.mgr.hold_for_rotation(&ops, &id, t(1)).await.unwrap();
    fx.mgr
        .confirm_rotation(
            &ops,
            &device(1),
            &device(2),
            None,
            None,
            t(1 + 30 * DAY - 20),
        )
        .await
        .unwrap();
    assert_eq!(fx.rec(&id).keep_until, Some(deadline));
    fx.mgr
        .hold_for_rotation(&ops, &id, t(1 + 30 * DAY - 10))
        .await
        .unwrap();
    assert_eq!(fx.rec(&id).keep_until, Some(deadline), "never extended");
    drop(ops);
    fx.sweep(deadline).await;
    assert_eq!(fx.rec(&id).state, InstanceState::Purged);
}

#[tokio::test]
async fn a_pending_rotation_blocks_new_copies_and_reattach() {
    let fx = Fx::new();
    let (rq, id) = held(&fx).await;
    fx.host
        .set_grant(&grant_id(5), GrantLiveness::Live { expires_at: None });
    let ops = ops!(fx);
    for agent in [AGENT, "agent-y"] {
        let err = fx
            .mgr
            .create_or_reattach(
                &ops,
                &rq,
                agent,
                &grant_id(5),
                Payer::Provider,
                skills(),
                true,
                t(2),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, InstanceError::RotationHeld { .. }), "{err:?}");
    }
    assert_eq!(fx.store.instance_ids_ever().unwrap().len(), 1);
    assert_eq!(fx.rec(&id).state, InstanceState::Held);
}

// ---- B's own key change: reattach_held (#786) ----

/// The protocol's example grant, for the requester device `dev`.
fn new_grant(dev: u8, g: u8, expires_at: Option<Timestamp>) -> Grant {
    let v: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../docs/protocol/examples/grant.valid.json"
    ))
    .unwrap();
    let mut grant = Grant::from_value(&v).unwrap();
    grant.grant_id = grant_id(g);
    grant.requester = device(dev);
    grant.status = GrantStatus::Active;
    grant.expires_at = expires_at;
    grant
}

fn refused(r: Result<super::lifecycle::Reattached, InstanceError>) -> ReattachRefusal {
    match r {
        Err(InstanceError::ReattachRefused { reason }) => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// A refusal changes nothing: the copy is as it was, the window stands,
/// there is no token.
fn assert_untouched(fx: &Fx, rq: &RequesterId, id: &InstanceId, before: &InstanceRecord) {
    let r = fx.rec(id);
    assert_eq!(&r, before, "the copy is not written");
    assert_eq!(r.state, InstanceState::Held);
    assert!(fx.rt.token(id).is_none(), "no token was added");
    assert!(
        fx.store.rotation_until(rq).unwrap().is_some(),
        "the hold window stands"
    );
}

#[tokio::test]
async fn reattach_held_moves_the_held_copy_to_the_new_grant_of_the_same_device() {
    let fx = Fx::new();
    let (rq, id) = held(&fx).await;
    let ops = ops!(fx);
    let before = fx.rec(&id);
    let done = fx
        .mgr
        .reattach_held(&ops, &device(1), &new_grant(1, 2, None), t(5))
        .await
        .unwrap();
    assert_eq!(done.copies.len(), 1);
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Ready);
    assert_eq!(r.grant_id, grant_id(2));
    assert_eq!(r.ended, None);
    assert_eq!(r.keep_until, None);
    assert_eq!(r.epoch, before.epoch, "the same conversations");
    assert!(fx.rt.token(&id).is_some(), "a fresh runtime token");
    assert_eq!(
        fx.store.rotation_until(&rq).unwrap(),
        None,
        "window cleared"
    );
    // No device moved.
    assert_eq!(
        fx.store.requester_for_device(&device(1)).unwrap(),
        Some(rq.clone())
    );
    assert_eq!(fx.store.requester_devices(&rq).unwrap().len(), 1);
    // Once done, a repeat finds no hold and changes nothing.
    assert_eq!(
        refused(
            fx.mgr
                .reattach_held(&ops, &device(1), &new_grant(1, 2, None), t(6))
                .await
        ),
        ReattachRefusal::NoHold
    );
    assert_eq!(fx.rec(&id).grant_id, grant_id(2));
}

#[tokio::test]
async fn reattach_held_refuses_a_grant_for_another_requester_device() {
    let fx = Fx::new();
    let (rq, id) = held(&fx).await;
    let before = fx.rec(&id);
    let ops = ops!(fx);
    assert_eq!(
        refused(
            fx.mgr
                .reattach_held(&ops, &device(1), &new_grant(2, 2, None), t(5))
                .await
        ),
        ReattachRefusal::OtherRequester
    );
    assert_untouched(&fx, &rq, &id, &before);
}

#[tokio::test]
async fn reattach_held_refuses_a_grant_that_is_not_live() {
    let fx = Fx::new();
    let (rq, id) = held(&fx).await;
    let before = fx.rec(&id);
    let ops = ops!(fx);
    // Revoked.
    let mut revoked = new_grant(1, 2, None);
    revoked.status = GrantStatus::Revoked;
    // Expired by now.
    let expired = new_grant(1, 3, Some(t(3)));
    // Active in hand, but the store knows it revoked.
    fx.host
        .set_grant(&grant_id(4), GrantLiveness::Revoked { at: t(2) });
    // Active in hand, but its state cannot be read.
    fx.host.set_unknown(&grant_id(5));
    for g in [
        revoked,
        expired,
        new_grant(1, 4, None),
        new_grant(1, 5, None),
    ] {
        assert_eq!(
            refused(fx.mgr.reattach_held(&ops, &device(1), &g, t(5)).await),
            ReattachRefusal::GrantNotLive,
            "{:?}",
            g.grant_id
        );
        assert_untouched(&fx, &rq, &id, &before);
    }
}

/// R1: the grant the reattach was for is not stored: the copies are held
/// again, the window is back and the new token is gone.
#[tokio::test]
async fn undoing_a_reattach_holds_the_copies_again_with_the_window_and_no_new_token() {
    let fx = Fx::new();
    let (rq, id) = held(&fx).await;
    let before = fx.rec(&id);
    let window = fx.store.rotation_until(&rq).unwrap();
    let ops = ops!(fx);
    let done = fx
        .mgr
        .reattach_held(&ops, &device(1), &new_grant(1, 2, None), t(5))
        .await
        .unwrap();
    assert_eq!(fx.rec(&id).state, InstanceState::Ready);
    assert!(fx.rt.token(&id).is_some());
    fx.mgr.undo_reattach(&ops, &done.undo).await.unwrap();
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Held);
    assert_eq!(r.grant_id, before.grant_id);
    assert_eq!(r.ended, before.ended);
    assert_eq!(r.prior_end, before.prior_end);
    assert_eq!(r.op, None);
    assert!(
        r.generation > before.generation,
        "never reuses a generation"
    );
    assert!(fx.rt.token(&id).is_none(), "the new token is removed");
    assert_eq!(fx.store.rotation_until(&rq).unwrap(), window, "window back");
    // Held again, so a second re-issue can reattach it.
    fx.mgr
        .reattach_held(&ops, &device(1), &new_grant(1, 3, None), t(6))
        .await
        .unwrap();
    assert_eq!(fx.rec(&id).grant_id, grant_id(3));
}

/// R1: a copy that changed since is not overwritten by the undo.
#[tokio::test]
async fn undoing_a_reattach_leaves_a_copy_that_changed_since() {
    let fx = Fx::new();
    let (rq, id) = held(&fx).await;
    let ops = ops!(fx);
    let done = fx
        .mgr
        .reattach_held(&ops, &device(1), &new_grant(1, 2, None), t(5))
        .await
        .unwrap();
    let mut r = fx.rec(&id);
    let g = r.generation;
    r.generation += 1;
    assert!(fx.store.write_instance(&r, g).unwrap());
    let moved = fx.rec(&id);
    assert!(matches!(
        fx.mgr.undo_reattach(&ops, &done.undo).await,
        Err(InstanceError::Stale)
    ));
    assert_eq!(fx.rec(&id), moved);
    assert_eq!(fx.store.rotation_until(&rq).unwrap(), None);
}

/// R5: a stale undo changes nothing: no record, no window, and not the
/// runtime token or an earlier removal mark (the runtime is not touched
/// before every generation has been checked).
#[tokio::test]
async fn a_stale_undo_touches_neither_the_records_nor_the_token() {
    // With a removal that would fail, and with one that would work.
    for removal_fails in [true, false] {
        let fx = Fx::new();
        let (rq, id) = held(&fx).await;
        // An earlier removal that failed left its mark on the held copy.
        let mut m = fx.rec(&id);
        let g = m.generation;
        m.token_pending = true;
        m.generation += 1;
        assert!(fx.store.write_instance(&m, g).unwrap());
        let ops = ops!(fx);
        let done = fx
            .mgr
            .reattach_held(&ops, &device(1), &new_grant(1, 2, None), t(5))
            .await
            .unwrap();
        let mut r = fx.rec(&id);
        let g = r.generation;
        r.generation += 1;
        assert!(fx.store.write_instance(&r, g).unwrap());
        let moved = fx.rec(&id);
        if removal_fails {
            fx.rt.fault(FakeOp::RemoveToken, 1, Fault::Fail);
        }
        assert!(matches!(
            fx.mgr.undo_reattach(&ops, &done.undo).await,
            Err(InstanceError::Stale)
        ));
        assert_eq!(fx.rec(&id), moved, "the record is as it was");
        assert!(fx.rt.token(&id).is_some(), "the token was not removed");
        assert_eq!(fx.store.rotation_until(&rq).unwrap(), None);
    }
}

/// R5: a token that can't be removed is marked on the restored held copy
/// (for the sweep); an earlier mark survives a removal that works.
#[tokio::test]
async fn an_undo_marks_a_token_it_cannot_remove_and_keeps_an_earlier_mark() {
    for (earlier, fail) in [(false, true), (true, false), (false, false)] {
        let fx = Fx::new();
        let (_rq, id) = held(&fx).await;
        let mut m = fx.rec(&id);
        let g = m.generation;
        m.token_pending = earlier;
        m.generation += 1;
        assert!(fx.store.write_instance(&m, g).unwrap());
        let ops = ops!(fx);
        let done = fx
            .mgr
            .reattach_held(&ops, &device(1), &new_grant(1, 2, None), t(5))
            .await
            .unwrap();
        if fail {
            fx.rt.fault(FakeOp::RemoveToken, 1, Fault::Fail);
        }
        fx.mgr.undo_reattach(&ops, &done.undo).await.unwrap();
        let r = fx.rec(&id);
        assert_eq!(r.state, InstanceState::Held);
        assert_eq!(
            r.token_pending,
            earlier || fail,
            "earlier {earlier}, removal fails {fail}"
        );
        assert_eq!(fx.rt.token(&id).is_some(), fail, "the token is removed");
    }
}

/// S1: a later step of the same publish moves one revived copy (its agent is
/// dropped and it is ended): the undo still puts the other back, leaves the
/// moved one as it is, and names it.
#[tokio::test]
async fn an_undo_restores_the_copies_that_did_not_move_and_names_the_one_that_did() {
    let fx = Fx::new();
    let rq = {
        let ops = ops!(fx);
        fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap()
    };
    let x = copy_of(&fx, &rq, "agent-x", 1).await.instance_id;
    let y = copy_of(&fx, &rq, "agent-y", 1).await.instance_id;
    {
        let ops = ops!(fx);
        fx.mgr
            .hold_requester_for_rotation(&ops, &device(1), t(1))
            .await
            .unwrap();
    }
    let window = fx.store.rotation_until(&rq).unwrap();
    let ops = ops!(fx);
    let done = fx
        .mgr
        .reattach_held(&ops, &device(1), &new_grant(1, 2, None), t(5))
        .await
        .unwrap();
    // The grant no longer names agent-y: its copy is ended as at a revoke.
    fx.mgr
        .end_copy(&ops, &y, ended(EndReason::Revoked, t(6)), t(6))
        .await
        .unwrap();
    let y_now = fx.rec(&y);
    let e = fx.mgr.undo_reattach(&ops, &done.undo).await.unwrap_err();
    assert!(
        matches!(&e, InstanceError::RollbackIncomplete { stuck, .. } if stuck.len() == 1 && stuck[0].contains(y.as_str())),
        "{e:?}"
    );
    assert_eq!(fx.rec(&y), y_now, "the moved copy is left as it is");
    let r = fx.rec(&x);
    assert_eq!(r.state, InstanceState::Held, "the other is held again");
    assert_eq!(r.grant_id, grant_id(1));
    assert!(fx.rt.token(&x).is_none());
    assert_eq!(fx.store.rotation_until(&rq).unwrap(), window);
}

/// R6: the reattach fails with both copies marked, and rolling the first
/// back fails: the second is still rolled back.
#[tokio::test]
async fn a_rollback_that_fails_on_one_copy_still_rolls_back_the_others() {
    let fx = Fx::new();
    let rq = {
        let ops = ops!(fx);
        fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap()
    };
    copy_of(&fx, &rq, "agent-x", 1).await;
    copy_of(&fx, &rq, "agent-y", 1).await;
    {
        let ops = ops!(fx);
        fx.mgr
            .hold_requester_for_rotation(&ops, &device(1), t(1))
            .await
            .unwrap();
    }
    let order: Vec<InstanceId> = fx
        .store
        .instances_of(&rq)
        .unwrap()
        .into_iter()
        .map(|r| r.instance_id)
        .collect();
    let (first, second) = (order[0].clone(), order[1].clone());
    // After the last token is added the first copy moves under the call: the
    // one commit of the reattach is refused (stale), and then rolling back
    // the first copy is refused too.
    let (store, f) = (fx.store.clone(), first.clone());
    let hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        let mut r = store.instance(&f).unwrap().unwrap();
        let g = r.generation;
        r.generation += 1;
        assert!(store.write_instance(&r, g).unwrap());
    });
    fx.rt.fault(FakeOp::AddToken, 2, Fault::CrashAfter(hook));
    let ops = ops!(fx);
    let e = fx
        .mgr
        .reattach_held(&ops, &device(1), &new_grant(1, 2, None), t(5))
        .await
        .unwrap_err();
    assert!(
        matches!(e, InstanceError::RollbackIncomplete { .. }),
        "{e:?}"
    );
    let r = fx.rec(&second);
    assert_eq!(r.state, InstanceState::Held);
    assert_eq!(r.op, None, "the second copy's mark is cleared");
    assert!(fx.rt.token(&second).is_none(), "and its token removed");
}

/// Should-fix 1: the second copy fails after the first was marked and given
/// its token: the first is rolled back too.
#[tokio::test]
async fn a_second_copy_failing_rolls_back_the_first_copys_mark_and_token() {
    let fx = Fx::new();
    let rq = {
        let ops = ops!(fx);
        fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap()
    };
    let x = copy_of(&fx, &rq, "agent-x", 1).await.instance_id;
    let y = copy_of(&fx, &rq, "agent-y", 1).await.instance_id;
    {
        let ops = ops!(fx);
        fx.mgr
            .hold_requester_for_rotation(&ops, &device(1), t(1))
            .await
            .unwrap();
    }
    let (bx, by) = (fx.rec(&x), fx.rec(&y));
    // After the first copy's token is added, the other copy moves under the
    // call: its mark is refused as stale.
    let (store, rtc, xx, yy) = (fx.store.clone(), fx.rt.clone(), x.clone(), y.clone());
    let hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        let other = if rtc.token(&xx).is_some() { &yy } else { &xx };
        let mut r = store.instance(other).unwrap().unwrap();
        let g = r.generation;
        r.generation += 1;
        assert!(store.write_instance(&r, g).unwrap());
    });
    fx.rt.fault(FakeOp::AddToken, 1, Fault::CrashAfter(hook));
    let ops = ops!(fx);
    let e = fx
        .mgr
        .reattach_held(&ops, &device(1), &new_grant(1, 2, None), t(5))
        .await
        .unwrap_err();
    assert!(matches!(e, InstanceError::Stale), "{e:?}");
    for (id, b) in [(&x, &bx), (&y, &by)] {
        let r = fx.rec(id);
        assert_eq!(r.state, InstanceState::Held);
        assert_eq!(r.grant_id, b.grant_id);
        assert_eq!(r.op, None, "no mark is left on {id:?}");
        assert!(fx.rt.token(id).is_none(), "no token is left on {id:?}");
    }
    assert!(fx.store.rotation_until(&rq).unwrap().is_some());
}

/// Should-fix 2: the host knows the grant, and it has expired there.
#[tokio::test]
async fn reattach_held_refuses_a_grant_the_host_reports_expired() {
    let fx = Fx::new();
    let (rq, id) = held(&fx).await;
    let before = fx.rec(&id);
    fx.host.set_grant(
        &grant_id(2),
        GrantLiveness::Live {
            expires_at: Some(t(3)),
        },
    );
    let ops = ops!(fx);
    assert_eq!(
        refused(
            fx.mgr
                .reattach_held(&ops, &device(1), &new_grant(1, 2, None), t(5))
                .await
        ),
        ReattachRefusal::GrantNotLive
    );
    assert_untouched(&fx, &rq, &id, &before);
    // Live at the host, and not expired there: reattached.
    fx.host.set_grant(
        &grant_id(2),
        GrantLiveness::Live {
            expires_at: Some(t(50)),
        },
    );
    fx.mgr
        .reattach_held(&ops, &device(1), &new_grant(1, 2, None), t(5))
        .await
        .unwrap();
}

#[tokio::test]
async fn reattach_held_refuses_once_the_hold_window_ended() {
    let fx = Fx::new();
    let (rq, id) = held(&fx).await;
    let before = fx.rec(&id);
    let ops = ops!(fx);
    let window = fx.store.rotation_until(&rq).unwrap().unwrap();
    assert_eq!(window, t(1 + 30 * DAY));
    for now in [window, t(2 + 30 * DAY)] {
        assert_eq!(
            refused(
                fx.mgr
                    .reattach_held(&ops, &device(1), &new_grant(1, 2, None), now)
                    .await
            ),
            ReattachRefusal::WindowEnded
        );
        assert_untouched(&fx, &rq, &id, &before);
    }
    // The unconfirmed-window rule is unchanged: the sweep ends the copy as
    // a declined rotation.
    drop(ops);
    fx.sweep(window).await;
    assert_eq!(fx.mgr.requester_for(&device(1)).unwrap(), None);
}

#[tokio::test]
async fn reattach_held_refuses_when_no_hold_stands() {
    let fx = Fx::new();
    let (rq, rec) = fx.grant(1, 1, t(0)).await;
    let ops = ops!(fx);
    assert_eq!(
        refused(
            fx.mgr
                .reattach_held(&ops, &device(1), &new_grant(1, 2, None), t(5))
                .await
        ),
        ReattachRefusal::NoHold
    );
    let r = fx.rec(&rec.instance_id);
    assert_eq!((r.state, r.grant_id), (InstanceState::Ready, grant_id(1)));
    assert_eq!(fx.store.rotation_until(&rq).unwrap(), None);
}

#[tokio::test]
async fn reattach_held_waits_while_a_copy_still_drains_for_the_rotation() {
    let fx = Fx::new();
    let rq = {
        let ops = ops!(fx);
        fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap()
    };
    let x = copy_of(&fx, &rq, "agent-x", 1).await.instance_id;
    let y = copy_of(&fx, &rq, "agent-y", 1).await.instance_id;
    fx.host.set_open(&y, 1);
    let ops = ops!(fx);
    fx.mgr
        .hold_requester_for_rotation(&ops, &device(1), t(1))
        .await
        .unwrap();
    assert_eq!(fx.rec(&x).state, InstanceState::Held);
    assert_eq!(fx.rec(&y).state, InstanceState::Suspended, "draining");
    let (bx, by) = (fx.rec(&x), fx.rec(&y));
    assert_eq!(
        refused(
            fx.mgr
                .reattach_held(&ops, &device(1), &new_grant(1, 2, None), t(5))
                .await
        ),
        ReattachRefusal::Draining
    );
    assert_eq!((fx.rec(&x), fx.rec(&y)), (bx, by));
    assert!(fx.store.rotation_until(&rq).unwrap().is_some());
}

#[test]
fn the_store_clears_a_window_only_while_it_runs_and_only_for_current_generations() {
    let fx = Fx::new();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (rq, id) = rt.block_on(held(&fx));
    let before = fx.rec(&id);
    let window = fx.store.rotation_until(&rq).unwrap().unwrap();
    let mut next = before.clone();
    next.state = InstanceState::Ready;
    next.generation += 1;
    // The window ran out by now: nothing is written, nothing cleared.
    assert!(
        !fx.store
            .commit_reattach_held(&rq, window, &[(next.clone(), before.generation)])
            .unwrap()
    );
    assert_eq!(fx.rec(&id), before);
    assert_eq!(fx.store.rotation_until(&rq).unwrap(), Some(window));
    // A generation that moved: nothing is written, nothing cleared.
    assert!(
        !fx.store
            .commit_reattach_held(&rq, t(5), &[(next.clone(), before.generation + 7)])
            .unwrap()
    );
    assert_eq!(fx.rec(&id), before);
    assert_eq!(fx.store.rotation_until(&rq).unwrap(), Some(window));
    // While it runs and the generation stands: written and cleared.
    assert!(
        fx.store
            .commit_reattach_held(&rq, t(5), &[(next, before.generation)])
            .unwrap()
    );
    assert_eq!(fx.rec(&id).state, InstanceState::Ready);
    assert_eq!(fx.store.rotation_until(&rq).unwrap(), None);
}

/// A held copy with an earlier end is not revived.
async fn held_with_an_earlier_end(fx: &Fx, agent: &str, g: u8) -> InstanceId {
    let rq = {
        let ops = ops!(fx);
        fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap()
    };
    let id = copy_of(fx, &rq, agent, g).await.instance_id;
    fx.host.set_open(&id, 1);
    let ops = ops!(fx);
    fx.mgr
        .suspend(&ops, &id, ended(EndReason::Expired, t(1)), t(1))
        .await
        .unwrap();
    fx.mgr.hold_for_rotation(&ops, &id, t(2)).await.unwrap();
    fx.host.set_open(&id, 0);
    let r = fx.mgr.drained(&ops, &id, t(3)).await.unwrap();
    assert_eq!(r.state, InstanceState::Held);
    assert_eq!(r.prior_end.unwrap().reason, EndReason::Expired);
    id
}

#[tokio::test]
async fn reattach_held_refuses_a_copy_with_an_earlier_end() {
    let fx = Fx::new();
    let id = held_with_an_earlier_end(&fx, AGENT, 1).await;
    let rq = fx.rec(&id).requester_id;
    let before = fx.rec(&id);
    let ops = ops!(fx);
    assert_eq!(
        refused(
            fx.mgr
                .reattach_held(&ops, &device(1), &new_grant(1, 2, None), t(5))
                .await
        ),
        ReattachRefusal::EarlierEnd
    );
    assert_untouched(&fx, &rq, &id, &before);
}

#[tokio::test]
async fn reattach_held_never_revives_an_earlier_end_beside_a_copy_it_reattaches() {
    let fx = Fx::new();
    let rq = {
        let ops = ops!(fx);
        fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap()
    };
    let fresh = copy_of(&fx, &rq, "agent-y", 1).await.instance_id;
    let old = held_with_an_earlier_end(&fx, "agent-x", 1).await;
    let ops = ops!(fx);
    fx.mgr.hold_for_rotation(&ops, &fresh, t(4)).await.unwrap();
    let done = fx
        .mgr
        .reattach_held(&ops, &device(1), &new_grant(1, 2, None), t(5))
        .await
        .unwrap();
    assert_eq!(done.copies.len(), 1);
    assert_eq!(fx.rec(&fresh).state, InstanceState::Ready);
    assert_eq!(fx.rec(&fresh).grant_id, grant_id(2));
    let r = fx.rec(&old);
    assert_eq!(r.state, InstanceState::Retained, "kept, not revived");
    assert_eq!(r.ended.unwrap().reason, EndReason::Expired);
    assert_eq!(r.grant_id, grant_id(1), "not moved to the new grant");
    assert!(fx.rt.token(&old).is_none());
    assert_eq!(fx.store.rotation_until(&rq).unwrap(), None);
}

#[tokio::test]
async fn a_failed_token_leaves_the_copies_held_with_the_window() {
    let fx = Fx::new();
    let (rq, id) = held(&fx).await;
    let before = fx.rec(&id);
    fx.rt.fault(FakeOp::AddToken, 1, Fault::Fail);
    let ops = ops!(fx);
    fx.mgr
        .reattach_held(&ops, &device(1), &new_grant(1, 2, None), t(5))
        .await
        .unwrap_err();
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Held);
    assert_eq!(r.grant_id, before.grant_id);
    assert_eq!(r.op, None, "the write-ahead marker is cleared");
    assert!(fx.rt.token(&id).is_none());
    assert!(fx.store.rotation_until(&rq).unwrap().is_some());
}

// ---- Sixth review round ----

#[tokio::test]
async fn a_failed_copys_own_deadline_never_declines_the_rotation() {
    let fx = Fx::new();
    let rq = {
        let ops = ops!(fx);
        fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap()
    };
    let x = copy_of(&fx, &rq, "agent-x", 1).await.instance_id;
    let y = copy_of(&fx, &rq, "agent-y", 2).await.instance_id;
    // Y failed earlier and is kept until 5 days in, its own deadline.
    let own = t(5 * DAY);
    let mut r = fx.rec(&y);
    let g = r.generation;
    r.state = InstanceState::Failed;
    r.ended = Some(ended(EndReason::Expired, t(1)));
    r.keep_until = Some(own);
    r.generation += 1;
    assert!(fx.store.write_instance(&r, g).unwrap());
    // The rotation arrives 4 days in, before Y's own deadline.
    let arrive = t(4 * DAY);
    {
        let ops = ops!(fx);
        for id in [&x, &y] {
            fx.mgr.hold_for_rotation(&ops, id, arrive).await.unwrap();
        }
    }
    assert_eq!(fx.rec(&y).keep_until, Some(own), "not extended");
    // Y's own deadline passes: Y alone is purged, the rotation goes on.
    let report = fx.sweep(own).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(fx.rec(&y).state, InstanceState::Purged);
    assert_eq!(fx.rec(&x).state, InstanceState::Held);
    assert_eq!(fx.mgr.requester_for(&device(1)).unwrap(), Some(rq.clone()));
    // A day later the confirm succeeds for X.
    let ops = ops!(fx);
    let done = fx
        .mgr
        .confirm_rotation(
            &ops,
            &device(1),
            &device(2),
            Some(&grant_id(3)),
            None,
            t(6 * DAY),
        )
        .await
        .unwrap();
    assert_eq!(done.len(), 1);
    assert_eq!(fx.rec(&x).state, InstanceState::Ready);
}

#[tokio::test]
async fn a_failed_copy_keeps_its_own_deadline_through_a_confirm() {
    let fx = Fx::new();
    let rq = {
        let ops = ops!(fx);
        fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap()
    };
    let x = copy_of(&fx, &rq, "agent-x", 1).await.instance_id;
    let y = copy_of(&fx, &rq, "agent-y", 2).await.instance_id;
    let own = t(5 * DAY);
    let mut r = fx.rec(&y);
    let g = r.generation;
    r.state = InstanceState::Failed;
    r.ended = Some(ended(EndReason::Expired, t(1)));
    r.keep_until = Some(own);
    r.generation += 1;
    assert!(fx.store.write_instance(&r, g).unwrap());
    let ops = ops!(fx);
    for id in [&x, &y] {
        fx.mgr.hold_for_rotation(&ops, id, t(DAY)).await.unwrap();
    }
    fx.mgr
        .confirm_rotation(
            &ops,
            &device(1),
            &device(2),
            Some(&grant_id(3)),
            None,
            t(2 * DAY),
        )
        .await
        .unwrap();
    let yr = fx.rec(&y);
    assert_eq!(
        (yr.ended, yr.keep_until),
        (Some(ended(EndReason::Expired, t(1))), Some(own)),
        "its own end and date, back"
    );
    drop(ops);
    fx.host
        .set_grant(&grant_id(3), GrantLiveness::Live { expires_at: None });
    fx.sweep(own).await;
    assert_eq!(
        fx.rec(&y).state,
        InstanceState::Purged,
        "purged on its own date"
    );
    assert_eq!(fx.rec(&x).state, InstanceState::Ready);
}

#[tokio::test]
async fn a_no_grant_confirm_keeps_the_copy_from_the_grants_expiry() {
    let fx = Fx::new();
    let (_, id) = held(&fx).await;
    let expired = t(10);
    let ops = ops!(fx);
    fx.mgr
        .confirm_rotation(
            &ops,
            &device(1),
            &device(2),
            None,
            Some((&grant_id(1), expired)),
            t(20),
        )
        .await
        .unwrap();
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Retained);
    assert_eq!(r.ended, Some(ended(EndReason::Expired, expired)));
    assert_eq!(
        r.keep_until,
        Some(t(10 + 30 * DAY)),
        "fixed from expires_at"
    );
}

#[tokio::test]
async fn an_unpaired_requester_starts_no_rotation_window() {
    let fx = Fx::new();
    let (rq, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    fx.host.set_open(&id, 1);
    let ops = ops!(fx);
    fx.mgr.forget_device(&ops, &device(1), t(1)).await.unwrap();
    fx.mgr.hold_for_rotation(&ops, &id, t(2)).await.unwrap();
    assert_eq!(fx.store.rotation_until(&rq).unwrap(), None);
}

// ---- Seventh review round: two deadlines ----

#[tokio::test]
async fn a_failed_copy_gains_no_time_from_cycles_with_a_known_expiry() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    let mut r = fx.rec(&id);
    let g = r.generation;
    r.state = InstanceState::Failed;
    r.generation += 1;
    assert!(fx.store.write_instance(&r, g).unwrap());
    let fixed = t(30 * DAY);
    let ops = ops!(fx);
    fx.mgr.hold_for_rotation(&ops, &id, t(1)).await.unwrap();
    fx.mgr
        .confirm_rotation(
            &ops,
            &device(1),
            &device(2),
            None,
            Some((&grant_id(1), t(0))),
            t(2),
        )
        .await
        .unwrap();
    assert_eq!(fx.rec(&id).keep_until, Some(fixed));
    // Another cycle, later expiry reported: the date never moves later.
    fx.mgr.hold_for_rotation(&ops, &id, t(3)).await.unwrap();
    fx.mgr
        .confirm_rotation(
            &ops,
            &device(2),
            &device(3),
            None,
            Some((&grant_id(1), t(4))),
            t(5),
        )
        .await
        .unwrap();
    assert_eq!(fx.rec(&id).keep_until, Some(fixed), "never later");
    drop(ops);
    fx.sweep(fixed).await;
    assert_eq!(fx.rec(&id).state, InstanceState::Purged);
}

#[tokio::test]
async fn a_revoked_failed_copy_keeps_its_date_through_a_no_grant_confirm() {
    let fx = Fx::with(InstanceSettings {
        retain_after_revoke_days: 5,
        ..InstanceSettings::default()
    });
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    let mut r = fx.rec(&id);
    let g = r.generation;
    r.state = InstanceState::Failed;
    r.generation += 1;
    assert!(fx.store.write_instance(&r, g).unwrap());
    let ops = ops!(fx);
    fx.mgr
        .suspend(&ops, &id, ended(EndReason::Revoked, t(1)), t(1))
        .await
        .unwrap();
    let own = t(1 + 5 * DAY);
    assert_eq!(fx.rec(&id).keep_until, Some(own));
    fx.mgr.hold_for_rotation(&ops, &id, t(2)).await.unwrap();
    assert_eq!(fx.rec(&id).keep_until, Some(own), "the rotation leaves it");
    fx.mgr
        .confirm_rotation(&ops, &device(1), &device(2), None, None, t(3))
        .await
        .unwrap();
    assert_eq!(fx.rec(&id).keep_until, Some(own), "the confirm leaves it");
}

#[tokio::test]
async fn lowering_expiry_retention_mid_rotation_spares_a_live_copy() {
    let mut fx = Fx::new();
    let rq = {
        let ops = ops!(fx);
        fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap()
    };
    let x = copy_of(&fx, &rq, "agent-x", 1).await.instance_id;
    let y = copy_of(&fx, &rq, "agent-y", 2).await.instance_id;
    let mut r = fx.rec(&y);
    let g = r.generation;
    r.state = InstanceState::Failed;
    r.generation += 1;
    assert!(fx.store.write_instance(&r, g).unwrap());
    {
        let ops = ops!(fx);
        for id in [&x, &y] {
            fx.mgr.hold_for_rotation(&ops, id, t(1)).await.unwrap();
        }
    }
    // B lowers the setting; the connector restarts mid-rotation.
    fx.settings.retain_after_expiry_days = 10;
    fx.restart();
    {
        let ops = ops!(fx);
        fx.mgr
            .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(3)), None, t(2))
            .await
            .unwrap();
    }
    fx.host
        .set_grant(&grant_id(3), GrantLiveness::Live { expires_at: None });
    let yr = fx.rec(&y);
    assert_eq!((yr.ended, yr.keep_until), (None, None));
    let report = fx.sweep(t(31 * DAY)).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(fx.rec(&y).state, InstanceState::Failed, "not purged");
    assert_eq!(fx.rec(&x).state, InstanceState::Ready);
}

#[tokio::test]
async fn a_no_grant_confirm_applies_the_expiry_only_to_that_grants_copies() {
    let fx = Fx::new();
    let rq = {
        let ops = ops!(fx);
        fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap()
    };
    let x = copy_of(&fx, &rq, "agent-x", 1).await.instance_id;
    let y = copy_of(&fx, &rq, "agent-y", 2).await.instance_id;
    let ops = ops!(fx);
    for id in [&x, &y] {
        fx.mgr.hold_for_rotation(&ops, id, t(DAY)).await.unwrap();
    }
    // An expiry in the future is refused, writing nothing.
    assert!(matches!(
        fx.mgr
            .confirm_rotation(
                &ops,
                &device(1),
                &device(2),
                None,
                Some((&grant_id(1), t(9 * DAY))),
                t(2 * DAY)
            )
            .await,
        Err(InstanceError::ExpiryInFuture)
    ));
    assert_eq!(fx.mgr.requester_for(&device(1)).unwrap(), Some(rq));
    fx.mgr
        .confirm_rotation(
            &ops,
            &device(1),
            &device(2),
            None,
            Some((&grant_id(1), t(10))),
            t(2 * DAY),
        )
        .await
        .unwrap();
    let xr = fx.rec(&x);
    assert_eq!(xr.ended, Some(ended(EndReason::Expired, t(10))));
    assert_eq!(xr.keep_until, Some(t(10 + 30 * DAY)));
    let yr = fx.rec(&y);
    assert_eq!(
        yr.ended.unwrap().at,
        t(2 * DAY),
        "not the other grant's expiry"
    );
    assert_eq!(
        yr.keep_until,
        Some(t(DAY + 30 * DAY)),
        "the rotation's deadline"
    );
}

// ---- Eighth review round: a rotation never loses a copy's own end ----

#[tokio::test]
async fn a_rotation_mid_revoke_drain_keeps_the_revoke_date() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    fx.host.set_open(&id, 1);
    let ops = ops!(fx);
    fx.mgr
        .suspend(&ops, &id, ended(EndReason::Revoked, t(1)), t(1))
        .await
        .unwrap();
    // The rotation arrives while the revoke drains (0 days retention).
    fx.mgr.hold_for_rotation(&ops, &id, t(2)).await.unwrap();
    let r = fx.rec(&id);
    assert_eq!(r.prior_end.unwrap().reason, EndReason::Revoked);
    assert_eq!(r.keep_until, Some(t(1)), "the revoke's own date");
    fx.host.set_open(&id, 0);
    let r = fx.mgr.drained(&ops, &id, t(3)).await.unwrap();
    assert_eq!(r.state, InstanceState::Purged, "not kept by the rotation");
    assert_eq!(r.ended.unwrap().reason, EndReason::Revoked);
    fx.gone(&id);
}

#[tokio::test]
async fn a_copy_switched_to_shared_is_never_ready_again() {
    let fx = Fx::new();
    let (rq, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    fx.host.set_open(&id, 1);
    let ops = ops!(fx);
    fx.mgr
        .suspend(&ops, &id, ended(EndReason::IsolationShared, t(1)), t(1))
        .await
        .unwrap();
    fx.mgr.hold_for_rotation(&ops, &id, t(2)).await.unwrap();
    fx.host.set_open(&id, 0);
    let r = fx.mgr.drained(&ops, &id, t(3)).await.unwrap();
    assert_eq!(r.state, InstanceState::Held);
    let done = fx
        .mgr
        .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(2)), None, t(4))
        .await
        .unwrap();
    assert_eq!(done, vec![], "not revived");
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Retained);
    assert_eq!(r.ended.unwrap().reason, EndReason::IsolationShared);
    assert_eq!(r.keep_until, Some(t(1 + 30 * DAY)));
    assert!(fx.rt.token(&id).is_none());
    // A re-grant gets a fresh copy, never this one.
    fx.host
        .set_grant(&grant_id(2), GrantLiveness::Live { expires_at: None });
    let new = fx
        .mgr
        .create_or_reattach(
            &ops,
            &rq,
            AGENT,
            &grant_id(2),
            Payer::Provider,
            skills(),
            false,
            t(5),
        )
        .await
        .unwrap();
    assert_ne!(new.instance_id, id);
    assert_eq!(fx.rec(&id).state, InstanceState::Purged);
}

#[tokio::test]
async fn a_failed_copy_gets_its_own_end_back_after_a_confirm() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    let mut r = fx.rec(&id);
    let g = r.generation;
    r.state = InstanceState::Failed;
    r.generation += 1;
    assert!(fx.store.write_instance(&r, g).unwrap());
    let ops = ops!(fx);
    fx.mgr
        .suspend(&ops, &id, ended(EndReason::Expired, t(1)), t(1))
        .await
        .unwrap();
    fx.mgr.hold_for_rotation(&ops, &id, t(2)).await.unwrap();
    fx.mgr
        .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(2)), None, t(3))
        .await
        .unwrap();
    let r = fx.rec(&id);
    assert_eq!(r.ended, Some(ended(EndReason::Expired, t(1))), "truthful");
    assert_eq!(r.keep_until, Some(t(1 + 30 * DAY)));
}

#[tokio::test]
async fn held_copies_show_the_rotation_window_as_their_date() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    fx.sink.take();
    let ops = ops!(fx);
    fx.mgr
        .hold_for_rotation(&ops, &rec.instance_id, t(1))
        .await
        .unwrap();
    let held_event = fx
        .sink
        .take()
        .into_iter()
        .find_map(|e| match e {
            InstanceEvent::StateChanged {
                to: InstanceState::Held,
                keep_until,
                ..
            } => Some(keep_until),
            _ => None,
        })
        .unwrap();
    assert_eq!(held_event, Some(t(1 + 30 * DAY)));
    assert!(matches!(
        fx.mgr.purge(&ops, &rec.instance_id, false, t(2)).await,
        Err(InstanceError::RotationHeld { keep_until: Some(k) }) if k == t(1 + 30 * DAY)
    ));
}

// ---- Ninth review round ----

#[tokio::test]
async fn a_revoked_copy_confirmed_mid_rotation_can_be_reattached_within_its_date() {
    for regrant_late in [false, true] {
        let fx = Fx::with(InstanceSettings {
            retain_after_revoke_days: 5,
            ..InstanceSettings::default()
        });
        let (rq, rec) = fx.grant(1, 1, t(0)).await;
        let id = rec.instance_id.clone();
        fx.host.set_open(&id, 1);
        {
            let ops = ops!(fx);
            fx.mgr
                .suspend(&ops, &id, ended(EndReason::Revoked, t(1)), t(1))
                .await
                .unwrap();
            fx.mgr.hold_for_rotation(&ops, &id, t(2)).await.unwrap();
            fx.host.set_open(&id, 0);
            fx.mgr.drained(&ops, &id, t(3)).await.unwrap();
            assert_eq!(fx.rec(&id).state, InstanceState::Held);
            let done = fx
                .mgr
                .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(2)), None, t(4))
                .await
                .unwrap();
            assert_eq!(done, vec![], "not revived by the confirm");
        }
        let r = fx.rec(&id);
        assert_eq!(r.state, InstanceState::Retained);
        assert_eq!(r.ended.unwrap().reason, EndReason::Revoked);
        assert_eq!(r.keep_until, Some(t(1 + 5 * DAY)));
        fx.host
            .set_grant(&grant_id(3), GrantLiveness::Live { expires_at: None });
        let at = if regrant_late {
            fx.sweep(t(1 + 5 * DAY)).await;
            assert_eq!(fx.rec(&id).state, InstanceState::Purged);
            t(6 * DAY)
        } else {
            t(2 * DAY)
        };
        let ops = ops!(fx);
        let back = fx
            .mgr
            .create_or_reattach(
                &ops,
                &rq,
                AGENT,
                &grant_id(3),
                Payer::Provider,
                skills(),
                false,
                at,
            )
            .await
            .unwrap();
        if regrant_late {
            assert_ne!(back.instance_id, id, "a fresh copy after its own date");
        } else {
            assert_eq!(back.instance_id, id, "reattached, as in 4.5");
            assert_eq!(back.epoch, rec.epoch);
            assert_eq!(back.state, InstanceState::Ready);
        }
    }
}

#[tokio::test]
async fn an_own_end_arriving_after_a_rotation_is_kept() {
    for (reason, keep) in [
        (EndReason::Revoked, t(2)),
        (EndReason::Expired, t(2 + 30 * DAY)),
        (EndReason::IsolationShared, t(2 + 30 * DAY)),
    ] {
        let fx = Fx::new();
        let (rq, rec) = fx.grant(1, 1, t(0)).await;
        let id = rec.instance_id.clone();
        let ops = ops!(fx);
        fx.mgr.hold_for_rotation(&ops, &id, t(1)).await.unwrap();
        assert_eq!(fx.rec(&id).state, InstanceState::Held);
        fx.mgr
            .suspend(&ops, &id, ended(reason, t(2)), t(2))
            .await
            .unwrap();
        let r = fx.rec(&id);
        assert_eq!(r.prior_end, Some(ended(reason, t(2))), "{reason:?}");
        assert_eq!(r.keep_until, Some(keep), "{reason:?}");
        let done = fx
            .mgr
            .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(2)), None, t(3))
            .await
            .unwrap();
        assert_eq!(done, vec![], "{reason:?}: never made ready");
        let r = fx.rec(&id);
        assert_eq!(r.state, InstanceState::Retained, "{reason:?}");
        assert_eq!(r.ended.unwrap().reason, reason);
        assert!(fx.rt.token(&id).is_none());
        if reason == EndReason::IsolationShared {
            fx.host
                .set_grant(&grant_id(3), GrantLiveness::Live { expires_at: None });
            let new = fx
                .mgr
                .create_or_reattach(
                    &ops,
                    &rq,
                    AGENT,
                    &grant_id(3),
                    Payer::Provider,
                    skills(),
                    false,
                    t(4),
                )
                .await
                .unwrap();
            assert_ne!(new.instance_id, id, "never reattached");
        }
        if reason == EndReason::Revoked {
            drop(ops);
            fx.sweep(t(4)).await;
            let r = fx.rec(&id);
            assert_eq!(r.state, InstanceState::Purged);
            assert_eq!(r.ended.unwrap().reason, EndReason::Revoked);
            assert_eq!(r.prior_end, None, "the tombstone keeps no prior end");
        }
    }
}

// ---- Tenth review round ----

#[tokio::test]
async fn a_retained_copy_switched_to_shared_is_never_reattached() {
    let fx = Fx::with(InstanceSettings {
        retain_after_revoke_days: 5,
        ..InstanceSettings::default()
    });
    let (rq, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    let ops = ops!(fx);
    fx.mgr
        .suspend(&ops, &id, ended(EndReason::Revoked, t(1)), t(1))
        .await
        .unwrap();
    fx.mgr.drained(&ops, &id, t(2)).await.unwrap();
    fx.mgr
        .suspend(&ops, &id, ended(EndReason::IsolationShared, t(3)), t(3))
        .await
        .unwrap();
    let r = fx.rec(&id);
    assert_eq!(r.ended.unwrap().reason, EndReason::IsolationShared);
    assert_eq!(r.keep_until, Some(t(1 + 5 * DAY)), "never later");
    fx.host
        .set_grant(&grant_id(2), GrantLiveness::Live { expires_at: None });
    let new = fx
        .mgr
        .create_or_reattach(
            &ops,
            &rq,
            AGENT,
            &grant_id(2),
            Payer::Provider,
            skills(),
            false,
            t(4),
        )
        .await
        .unwrap();
    assert_ne!(new.instance_id, id);
    assert_eq!(fx.rec(&id).state, InstanceState::Purged);
}

#[tokio::test]
async fn a_create_cut_short_then_switched_to_shared_is_abandoned() {
    let mut fx = Fx::new();
    fx.rt
        .fault(FakeOp::Create, 1, Fault::CrashAfter(fx.crash_hook()));
    let rq = {
        let ops = ops!(fx);
        let rq = fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap();
        fx.host
            .set_grant(&grant_id(1), GrantLiveness::Live { expires_at: None });
        fx.mgr
            .create_or_reattach(
                &ops,
                &rq,
                AGENT,
                &grant_id(1),
                Payer::Provider,
                skills(),
                false,
                t(0),
            )
            .await
            .unwrap_err();
        rq
    };
    fx.restart();
    let id = fx
        .store
        .live_instance(&rq, AGENT)
        .unwrap()
        .unwrap()
        .instance_id;
    {
        let ops = ops!(fx);
        fx.mgr
            .suspend(&ops, &id, ended(EndReason::IsolationShared, t(1)), t(1))
            .await
            .unwrap();
    }
    fx.sweep(t(2)).await;
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Purged, "not finished");
    assert_eq!(r.ended.unwrap().reason, EndReason::IsolationShared);
    fx.gone(&id);
}

#[tokio::test]
async fn a_second_end_while_draining_only_shortens_the_date() {
    for (first, second, purged) in [
        // Revoke with 0 days, then a switch to shared: still 0 days.
        (EndReason::Revoked, EndReason::IsolationShared, true),
        // Expiry (30 days), then a revoke (0 days): shortened.
        (EndReason::Expired, EndReason::Revoked, true),
        // Expiry, then a switch to shared: still 30 days.
        (EndReason::Expired, EndReason::IsolationShared, false),
    ] {
        let fx = Fx::new();
        let (_, rec) = fx.grant(1, 1, t(0)).await;
        let id = rec.instance_id.clone();
        fx.host.set_open(&id, 1);
        let ops = ops!(fx);
        fx.mgr
            .suspend(&ops, &id, ended(first, t(1)), t(1))
            .await
            .unwrap();
        fx.mgr
            .suspend(&ops, &id, ended(second, t(2)), t(2))
            .await
            .unwrap();
        fx.host.set_open(&id, 0);
        let r = fx.mgr.drained(&ops, &id, t(3)).await.unwrap();
        assert_eq!(
            r.state == InstanceState::Purged,
            purged,
            "{first:?} then {second:?}: {r:?}"
        );
        if !purged {
            assert_eq!(r.keep_until, Some(t(1 + 30 * DAY)));
        }
    }
}

#[tokio::test]
async fn the_sweep_finishes_no_create_while_a_rotation_is_pending() {
    let mut fx = Fx::new();
    fx.rt
        .fault(FakeOp::Create, 1, Fault::CrashAfter(fx.crash_hook()));
    let rq = {
        let ops = ops!(fx);
        let rq = fx.mgr.mint_requester(&ops, &device(1), t(0)).unwrap();
        fx.host
            .set_grant(&grant_id(1), GrantLiveness::Live { expires_at: None });
        fx.mgr
            .create_or_reattach(
                &ops,
                &rq,
                AGENT,
                &grant_id(1),
                Payer::Provider,
                skills(),
                false,
                t(0),
            )
            .await
            .unwrap_err();
        rq
    };
    fx.restart();
    let id = fx
        .store
        .live_instance(&rq, AGENT)
        .unwrap()
        .unwrap()
        .instance_id;
    {
        let ops = ops!(fx);
        fx.mgr.hold_for_rotation(&ops, &id, t(1)).await.unwrap();
    }
    assert!(fx.store.rotation_until(&rq).unwrap().is_some());
    fx.sweep(t(2)).await;
    assert_eq!(fx.rec(&id).state, InstanceState::Creating, "waits");
    {
        let ops = ops!(fx);
        fx.mgr
            .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(1)), None, t(3))
            .await
            .unwrap();
    }
    fx.sweep(t(4)).await;
    assert_eq!(fx.rec(&id).state, InstanceState::Ready);
}

#[tokio::test]
async fn b_can_force_purge_a_revoked_copy_whose_drain_never_ends() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    fx.rt.fault(FakeOp::RemoveToken, 1, Fault::Fail);
    fx.host.set_open(&id, 1);
    let ops = ops!(fx);
    fx.mgr
        .suspend(&ops, &id, ended(EndReason::Revoked, t(1)), t(1))
        .await
        .unwrap();
    fx.host.set_open(&id, 0);
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Suspended);
    assert!(r.token_pending);
    assert!(matches!(
        fx.mgr.purge(&ops, &id, false, t(2)).await,
        Err(InstanceError::NotEnded { .. })
    ));
    fx.mgr.purge(&ops, &id, true, t(2)).await.unwrap();
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Purged);
    assert_eq!(r.ended.unwrap().reason, EndReason::Revoked);
    fx.gone(&id);
}

// ---- Eleventh review round ----

#[tokio::test]
async fn a_later_end_on_a_kept_copy_only_shortens_its_date() {
    // Expired (kept 30 days), then revoked (0 days): purged at the next sweep.
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    {
        let ops = ops!(fx);
        fx.mgr
            .suspend(&ops, &id, ended(EndReason::Expired, t(1)), t(1))
            .await
            .unwrap();
        fx.mgr.drained(&ops, &id, t(2)).await.unwrap();
        assert_eq!(fx.rec(&id).keep_until, Some(t(1 + 30 * DAY)));
        fx.mgr
            .suspend(&ops, &id, ended(EndReason::Revoked, t(3)), t(3))
            .await
            .unwrap();
    }
    assert_eq!(fx.rec(&id).keep_until, Some(t(3)));
    fx.host
        .set_grant(&grant_id(1), GrantLiveness::Revoked { at: t(3) });
    fx.sweep(t(4)).await;
    assert_eq!(fx.rec(&id).state, InstanceState::Purged);

    // Revoked (kept 5 days), then expired: keeps the revoke's date.
    let fx = Fx::with(InstanceSettings {
        retain_after_revoke_days: 5,
        ..InstanceSettings::default()
    });
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    let ops = ops!(fx);
    fx.mgr
        .suspend(&ops, &id, ended(EndReason::Revoked, t(1)), t(1))
        .await
        .unwrap();
    fx.mgr.drained(&ops, &id, t(2)).await.unwrap();
    fx.mgr
        .suspend(&ops, &id, ended(EndReason::Expired, t(3)), t(3))
        .await
        .unwrap();
    let r = fx.rec(&id);
    assert_eq!(r.keep_until, Some(t(1 + 5 * DAY)));
    assert_eq!(r.ended.unwrap().reason, EndReason::Revoked);
}

#[tokio::test]
async fn the_sweep_never_finishes_a_reattach_of_a_retired_or_expired_copy() {
    for retired in [true, false] {
        let mut fx = Fx::new();
        let (rq, rec) = fx.grant(1, 1, t(0)).await;
        let id = rec.instance_id.clone();
        {
            let ops = ops!(fx);
            let reason = if retired {
                EndReason::IsolationShared
            } else {
                EndReason::Expired
            };
            fx.mgr
                .suspend(&ops, &id, ended(reason, t(1)), t(1))
                .await
                .unwrap();
            fx.mgr.drained(&ops, &id, t(2)).await.unwrap();
        }
        // A reattach that died after adding the token, marker left.
        let mut r = fx.rec(&id);
        let g = r.generation;
        r.op = Some(PendingOp::Reattach {
            grant_id: grant_id(2),
            payer: Payer::Provider,
        });
        r.generation += 1;
        assert!(fx.store.write_instance(&r, g).unwrap());
        fx.restart();
        fx.host
            .set_grant(&grant_id(2), GrantLiveness::Live { expires_at: None });
        let at = if retired { t(3) } else { t(2 + 30 * DAY) };
        fx.sweep(at).await;
        let r = fx.rec(&id);
        assert_ne!(r.state, InstanceState::Ready, "retired={retired}");
        assert!(r.op.is_none());
        let _ = rq;
    }
}

#[tokio::test]
async fn a_reset_purge_creates_no_copy_while_a_rotation_waits() {
    let mut fx = Fx::new();
    let (rq, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    fx.rt
        .fault(FakeOp::Purge, 1, Fault::CrashAfter(fx.crash_hook()));
    {
        let ops = ops!(fx);
        fx.mgr.reset(&ops, &id, t(1)).await.unwrap_err();
    }
    fx.restart();
    // A rotation starts for the requester (the purging copy carries no
    // mark: its window is the requester's).
    fx.store.start_rotation(&rq, t(1 + 30 * DAY)).unwrap();
    let ops = ops!(fx);
    assert!(matches!(
        fx.mgr.purge(&ops, &id, false, t(2)).await,
        Err(InstanceError::Busy {
            state: InstanceState::Purging
        })
    ));
    assert_eq!(fx.rec(&id).state, InstanceState::Purging);
    assert_eq!(fx.store.instance_ids_ever().unwrap().len(), 1);
}

// ---- Twelfth review round ----

#[tokio::test]
async fn a_reset_cut_short_then_a_rotation_still_removes_the_runtime_state() {
    for confirm in [true, false] {
        let fx = Fx::new();
        let (rq, rec) = fx.grant(1, 1, t(0)).await;
        let id = rec.instance_id.clone();
        fx.rt.fault(FakeOp::AbortSessions, 1, Fault::Fail);
        {
            let ops = ops!(fx);
            fx.mgr.reset(&ops, &id, t(1)).await.unwrap_err();
            assert_eq!(fx.rec(&id).state, InstanceState::Purging);
            assert!(
                fx.rt.token(&id).is_none(),
                "the token goes first, even when the abort fails"
            );
            // The abort failed: the directory is kept, the purge unfinished.
            assert!(fx.ns().dir_for(&id).exists());
            // A rotation arrives for the requester.
            fx.mgr.hold_for_rotation(&ops, &id, t(2)).await.unwrap();
        }
        assert!(fx.store.rotation_until(&rq).unwrap().is_some());
        let report = fx.sweep(t(3)).await;
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(
            fx.rec(&id).state,
            InstanceState::Purging,
            "the follow-up waits"
        );
        assert!(fx.rt.token(&id).is_none(), "no token");
        assert!(!fx.rt.has_entry(&id));
        assert!(!fx.ns().dir_for(&id).exists(), "no directory");
        {
            let ops = ops!(fx);
            if confirm {
                fx.mgr
                    .confirm_rotation(&ops, &device(1), &device(2), Some(&grant_id(1)), None, t(4))
                    .await
                    .unwrap();
            } else {
                fx.mgr
                    .decline_rotation(&ops, &device(1), t(4))
                    .await
                    .unwrap();
            }
        }
        fx.sweep(t(5)).await;
        assert_eq!(fx.rec(&id).state, InstanceState::Purged);
        let next = fx.store.live_instance(&rq, AGENT).unwrap();
        if confirm {
            let next = next.expect("the follow-up copy");
            assert_ne!(next.instance_id, id);
            assert_eq!(next.state, InstanceState::Ready);
        } else {
            assert!(next.is_none(), "none after a decline");
        }
    }
}

// ---- Final review ----

#[tokio::test]
async fn a_failing_abort_never_leaves_a_live_token() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    for n in 1..=2 {
        fx.rt.fault(FakeOp::AbortSessions, n, Fault::Fail);
    }
    {
        let ops = ops!(fx);
        fx.mgr.reset(&ops, &id, t(1)).await.unwrap_err();
        assert_eq!(fx.rec(&id).state, InstanceState::Purging);
        assert!(
            fx.rt.token(&id).is_none(),
            "no token after the reset attempt"
        );
        assert!(
            fx.ns().dir_for(&id).exists(),
            "nothing deleted under a session that may be alive"
        );
        // --force can't delete under live sessions either: token gone, the
        // directory kept, the record still purging.
        fx.mgr.purge(&ops, &id, true, t(2)).await.unwrap_err();
        assert!(fx.rt.token(&id).is_none());
        assert!(fx.ns().dir_for(&id).exists());
        assert_eq!(fx.rec(&id).state, InstanceState::Purging);
    }
    // A token removal that fails (abort fine): nothing deleted either.
    fx.rt.fault(FakeOp::RemoveToken, 1, Fault::Fail);
    let report = fx.sweep(t(3)).await;
    assert_eq!(report.errors.len(), 1, "{:?}", report.errors);
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Purging);
    assert!(r.token_pending);
    assert!(fx.ns().dir_for(&id).exists());
    // Once the token goes and the abort succeeds, the purge finishes.
    let report = fx.sweep(t(4)).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(fx.rec(&id).state, InstanceState::Purged);
    assert!(!fx.ns().dir_for(&id).exists());
    assert!(!fx.rt.has_entry(&id));
}

/// A purge whose runtime leaves a residual (something shared by every
/// copy, such as OpenClaw's archive read cache where the connector can't
/// find it) still deletes the copy: its directory goes, its tombstone is
/// written, and the residual is the runtime's, retried at every sweep and
/// reported there, never an endless `purging` copy.
#[tokio::test]
async fn a_residual_does_not_block_the_copys_own_purge() {
    let fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    fx.rt.fault(FakeOp::Purge, 1, Fault::Residual);
    let ops = ops!(fx);
    fx.mgr
        .suspend(&ops, &id, ended(EndReason::Revoked, t(10)), t(10))
        .await
        .unwrap();
    let p = fx.mgr.drained(&ops, &id, t(12)).await.unwrap();
    assert_eq!(p.state, InstanceState::Purged, "tombstoned");
    fx.gone(&id);
    // The runtime's residual sweep runs at every sweep and is reported
    // until it succeeds.
    let before = fx.rt.calls(FakeOp::SweepResiduals);
    fx.rt.fault(FakeOp::SweepResiduals, 1, Fault::Residual);
    let r = fx.mgr.sweep(&ops, t(20)).await;
    assert_eq!(r.residuals.as_deref(), Some("residual_test"));
    let r = fx.mgr.sweep(&ops, t(21)).await;
    assert_eq!(r.residuals, None);
    assert_eq!(fx.rt.calls(FakeOp::SweepResiduals), before + 2);
}

// ---- 12c PR 6a: #694 follow-ups 1 and 2 ----

/// #694 follow-up 1: while the requester's key rotation is pending, no
/// runtime context of it resolves, even on a copy still `ready` (one of
/// another agent the rotation's hold could not mark yet, or a race).
#[tokio::test]
async fn no_context_resolves_while_the_requesters_rotation_is_pending() {
    let fx = Fx::new();
    let (rq, a) = fx.grant(1, 1, t(0)).await;
    fx.mgr.context(&a.instance_id, "conv-1").unwrap();
    fx.store.start_rotation(&rq, t(DAY)).unwrap();
    assert_eq!(fx.rec(&a.instance_id).state, InstanceState::Ready);
    assert!(matches!(
        fx.mgr.context(&a.instance_id, "conv-1"),
        Err(InstanceError::Busy { .. })
    ));
    assert!(fx.mgr.context(&a.instance_id, "conv-2").is_err());
}

/// #694 follow-up 1: a rotation holds every copy of the requester in one
/// transaction: when one copy changed meanwhile, none is marked and no
/// window starts; the retry holds them all.
#[tokio::test]
async fn a_rotation_holds_every_copy_of_the_requester_at_once() {
    let fx = Fx::new();
    let (rq, a) = fx.grant(1, 1, t(0)).await;
    let b = copy_of(&fx, &rq, "writer", 2).await;
    // Another writer moves `b`'s generation under the hold: the store's
    // write of `b` fails its generation check, so the whole hold is
    // refused and nothing is written.
    let mut moved = fx.rec(&b.instance_id);
    let g = moved.generation;
    moved.generation += 1;
    assert!(fx.store.write_instance(&moved, g).unwrap());
    let stale = fx.store.hold_requester(
        &rq,
        Some(t(DAY)),
        &[
            (
                {
                    let mut r = fx.rec(&a.instance_id);
                    r.state = InstanceState::Suspended;
                    r.generation += 1;
                    r
                },
                fx.rec(&a.instance_id).generation,
            ),
            (b.clone(), b.generation),
        ],
    );
    assert!(!stale.unwrap(), "a moved generation refuses the hold");
    assert_eq!(fx.rec(&a.instance_id).state, InstanceState::Ready);
    assert_eq!(fx.store.rotation_until(&rq).unwrap(), None);
    // The manager's hold: every copy of the requester at once.
    {
        let ops = ops!(fx);
        fx.mgr
            .hold_requester_for_rotation(&ops, &device(1), t(1))
            .await
            .unwrap();
    }
    for id in [&a.instance_id, &b.instance_id] {
        let r = fx.rec(id);
        assert_eq!(r.state, InstanceState::Held, "{id}");
        assert_eq!(r.ended.unwrap().reason, EndReason::RotationPending);
        assert!(fx.rt.token(id).is_none(), "{id}: token removed");
    }
    assert!(fx.store.rotation_until(&rq).unwrap().is_some());
    // The confirm brings both back with the same IDs.
    let ops = ops!(fx);
    let back = fx
        .mgr
        .confirm_rotation(&ops, &device(1), &device(9), Some(&grant_id(3)), None, t(2))
        .await
        .unwrap();
    assert_eq!(back.len(), 2);
    assert!(back.iter().all(|r| r.state == InstanceState::Ready));
}

/// #694 follow-up 2: a purged copy's context rows keep A's `context_id`
/// only hashed (so a later copy still says the conversation restarts); an
/// unpair deletes them.
#[tokio::test]
async fn tombstoned_contexts_are_hashed_and_an_unpair_deletes_them() {
    let fx = Fx::new();
    let (_, a) = fx.grant(1, 1, t(0)).await;
    fx.mgr
        .context(&a.instance_id, "a-secret-conversation")
        .unwrap();
    let new = {
        let ops = ops!(fx);
        fx.mgr.reset(&ops, &a.instance_id, t(1)).await.unwrap()
    };
    let rows = fx.store.instance_contexts(&a.instance_id).unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].0.starts_with("hmac1:"), "{rows:?}");
    assert!(!rows[0].0.contains("secret"));
    assert_eq!(rows[0].1, None);
    assert!(
        fx.mgr
            .context(&new.instance_id, "a-secret-conversation")
            .unwrap()
            .restarted
    );
    // An unpair: the requester is forgotten, rows and all.
    let ops = ops!(fx);
    fx.mgr.forget_device(&ops, &device(1), t(2)).await.unwrap();
    assert_eq!(
        fx.store.instance_contexts(&new.instance_id).unwrap(),
        vec![]
    );
    // The reset (purged) copy's tombstone rows go too.
    assert_eq!(fx.store.instance_contexts(&a.instance_id).unwrap(), vec![]);
}

/// An unpair forgets the requester but leaves every runtime context its
/// copies minted known as the copy's (left): a late call for one is not
/// taken for the shared runtime's, and a task still open in one counts for
/// its copy (the drain check names the copy by this lookup).
#[tokio::test]
async fn an_unpair_leaves_the_runtime_contexts_of_the_copy_known_as_its_own() {
    let fx = Fx::new();
    let (_, a) = fx.grant(1, 1, t(0)).await;
    let rt = fx
        .mgr
        .context(&a.instance_id, "a-conversation")
        .unwrap()
        .runtime_context_id;
    assert!(!fx.store.copy_context_left(&rt).unwrap());
    let ops = ops!(fx);
    fx.mgr.forget_device(&ops, &device(1), t(2)).await.unwrap();
    assert_eq!(
        fx.store.instance_for_runtime_context(&rt).unwrap(),
        Some(a.instance_id.clone()),
        "the context still names its copy"
    );
    assert!(fx.store.copy_context_left(&rt).unwrap());
    // A's own row for it is gone with the requester.
    assert_eq!(fx.store.instance_contexts(&a.instance_id).unwrap(), vec![]);
}

// ---- The keyed context tombstone (#786 item 3) ----

/// A copy that used `ctx`, reset: its tombstone row is written, and the new
/// copy comes back.
async fn used_then_reset(fx: &Fx, ctx: &str) -> (InstanceRecord, InstanceRecord) {
    let (_, a) = fx.grant(1, 1, t(0)).await;
    fx.mgr.context(&a.instance_id, ctx).unwrap();
    let ops = ops!(fx);
    let new = fx.mgr.reset(&ops, &a.instance_id, t(1)).await.unwrap();
    (a, new)
}

fn key_path(fx: &Fx) -> PathBuf {
    fx.dir.path().join("tombstone.key")
}

#[test]
fn the_tombstone_differs_per_key_and_names_its_key() {
    let a = super::tombstone::Tombstones::in_memory().key().unwrap();
    let b = super::tombstone::Tombstones::in_memory().key().unwrap();
    let (ma, mb) = (a.mac("conv-1"), b.mac("conv-1"));
    assert_ne!(ma, mb);
    assert_eq!(ma, a.mac("conv-1"), "stable under one key");
    assert_ne!(ma, a.mac("conv-2"));
    assert!(ma.starts_with(&a.prefix()), "{ma}");
    assert!(ma.starts_with("hmac1:"));
    assert!(!format!("{a:?}").contains(&ma[a.prefix().len()..]));
}

#[tokio::test]
async fn a_tombstone_is_keyed_and_the_key_file_is_private_and_not_in_the_database() {
    let fx = Fx::new();
    let canary = "a-distinctive-context-id-7f3a91";
    let (a, new) = used_then_reset(&fx, canary).await;
    let rows = fx.store.instance_contexts(&a.instance_id).unwrap();
    let key = fx.store.tombstones.key().unwrap();
    assert_eq!(rows, vec![(key.mac(canary), None)]);
    let raw = std::fs::read(key_path(&fx)).unwrap();
    assert_eq!(raw.len(), 32);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(key_path(&fx))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // The tombstone row and the key file hold no context ID, and the key
    // is not in the database. (A task record would keep the plain ID until
    // task retention: none exists in this test.)
    assert!(
        !std::fs::read(key_path(&fx))
            .unwrap()
            .windows(canary.len())
            .any(|w| w == canary.as_bytes())
    );
    for (c, _) in fx.store.instance_contexts(&a.instance_id).unwrap() {
        assert!(!c.contains(canary), "{c}");
    }
    let _: i64 = fx
        .store
        .lock()
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
        .unwrap();
    for f in fx.all_files() {
        let bytes = std::fs::read(&f).unwrap();
        if f != key_path(&fx) {
            assert!(!bytes.windows(32).any(|w| w == &raw[..]), "{}", f.display());
            // `secure_delete`: the live row's plain ID is overwritten, not
            // left in a free page.
            assert!(
                !bytes.windows(canary.len()).any(|w| w == canary.as_bytes()),
                "{}",
                f.display()
            );
        }
    }
    // The same key, the same context: a match, so "starts over" (this
    // writes the new copy's live row, so it comes last).
    assert!(fx.mgr.context(&new.instance_id, canary).unwrap().restarted);
}

#[tokio::test]
async fn an_old_unkeyed_tombstone_reads_as_starts_over_not_as_a_match() {
    let fx = Fx::new();
    let (a, new) = used_then_reset(&fx, "conv-1").await;
    // As the earlier build wrote it.
    fx.store
        .lock()
        .execute(
            "UPDATE instance_contexts SET context_id = 'sha256:00'
             WHERE instance_id = ?1 AND substr(context_id, 1, 6) = 'hmac1:'",
            [a.instance_id.as_str()],
        )
        .unwrap();
    // A context never used before still starts over on its first use.
    assert!(
        fx.mgr
            .context(&new.instance_id, "conv-9")
            .unwrap()
            .restarted
    );
    // Once used, it does not again.
    assert!(
        !fx.mgr
            .context(&new.instance_id, "conv-9")
            .unwrap()
            .restarted
    );
    assert!(
        fx.store
            .context_used(&new.requester_id, &new.agent_id, "conv-8")
            .unwrap()
    );
    // Another requester is not told.
    let (_, b) = fx.grant(2, 2, t(0)).await;
    assert!(!fx.mgr.context(&b.instance_id, "conv-1").unwrap().restarted);
}

#[tokio::test]
async fn a_replaced_key_file_makes_the_next_first_use_say_starts_over() {
    let fx = Fx::new();
    let (_, new) = used_then_reset(&fx, "conv-1").await;
    // Not before: an unrelated first use does not restart.
    assert!(
        !fx.mgr
            .context(&new.instance_id, "conv-2")
            .unwrap()
            .restarted
    );
    let mut other = [7_u8; 32];
    other[0] = 1;
    {
        use std::io::Write as _;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).truncate(true);
        let mut f = o.open(key_path(&fx)).unwrap();
        f.write_all(&other).unwrap();
    }
    assert!(
        fx.mgr
            .context(&new.instance_id, "conv-3")
            .unwrap()
            .restarted
    );
    assert!(
        fx.mgr
            .context(&new.instance_id, "conv-1")
            .unwrap()
            .restarted
    );
}

#[tokio::test]
async fn a_deleted_key_file_is_made_again_and_says_starts_over() {
    let fx = Fx::new();
    let (_, new) = used_then_reset(&fx, "conv-1").await;
    let before = std::fs::read(key_path(&fx)).unwrap();
    std::fs::remove_file(key_path(&fx)).unwrap();
    assert!(
        fx.mgr
            .context(&new.instance_id, "conv-3")
            .unwrap()
            .restarted
    );
    let after = std::fs::read(key_path(&fx)).unwrap();
    assert_eq!(after.len(), 32);
    assert_ne!(before, after, "a new key");
    // The new key's own tombstones check again.
    assert!(
        !fx.mgr
            .context(&new.instance_id, "conv-3")
            .unwrap()
            .restarted
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_key_file_that_is_a_symlink_open_or_the_wrong_size_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;
    let fx = Fx::new();
    let (_, new) = used_then_reset(&fx, "conv-1").await;
    let p = key_path(&fx);
    let good = std::fs::read(&p).unwrap();
    // Open to the group.
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(fx.mgr.context(&new.instance_id, "conv-2").is_err());
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    // The wrong size.
    std::fs::write(&p, &good[..31]).unwrap();
    assert!(fx.mgr.context(&new.instance_id, "conv-2").is_err());
    // A symlink to a good file.
    let target = fx.dir.path().join("elsewhere.key");
    std::fs::write(&target, &good).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::remove_file(&p).unwrap();
    std::os::unix::fs::symlink(&target, &p).unwrap();
    assert!(fx.mgr.context(&new.instance_id, "conv-2").is_err());
    // Back to a good file: served again.
    std::fs::remove_file(&p).unwrap();
    std::fs::write(&p, &good).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(fx.mgr.context(&new.instance_id, "conv-2").is_ok());
}

#[test]
fn erasing_deletes_the_key_file_and_a_missing_one_is_fine() {
    let d = tempfile::tempdir().unwrap();
    super::tombstone::erase_key(d.path()).unwrap();
    let store = TaskStore::open(&d.path().join("tasks.sqlite")).unwrap();
    store.tombstones.key().unwrap();
    assert!(d.path().join("tombstone.key").exists());
    super::tombstone::erase_key(d.path()).unwrap();
    assert!(!d.path().join("tombstone.key").exists());
}

/// B1B-03: a retry the connector stopped in the middle (the record is
/// `creating` with the retry's own marker) is not purged by the sweep as an
/// unfinished first create when its grant has expired meanwhile: the copy
/// holds a person's conversations, so it goes back to `failed` with the end
/// its grant had and that end's retention (D5), and is never purged here.
#[tokio::test]
async fn a_retry_cut_short_goes_back_to_failed_and_keeps_its_retention() {
    let mut fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    {
        let ops = ops!(fx);
        fx.mgr
            .fail(
                &ops,
                &id,
                Failure {
                    code: FailureCode::RuntimeWriteFailed,
                    params: serde_json::Map::new(),
                },
            )
            .await
            .unwrap();
    }
    // The retry's runtime step stops the connector (the store takes no
    // further write).
    fx.rt
        .fault(FakeOp::Create, 1, Fault::CrashBefore(fx.crash_hook()));
    {
        let ops = ops!(fx);
        fx.mgr.retry(&ops, &id, None).await.unwrap_err();
    }
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Creating);
    assert_eq!(r.op, Some(PendingOp::Retry), "a retry has its own marker");
    fx.restart();
    // Its grant expired while the connector was down.
    fx.host.set_grant(
        &grant_id(1),
        GrantLiveness::Live {
            expires_at: Some(t(5)),
        },
    );
    let report = fx.sweep(t(60)).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Failed, "not purged");
    assert_eq!(r.ended.unwrap().reason, EndReason::Expired);
    assert!(r.keep_until.is_some_and(|k| k > t(60)), "kept 30 days");
    assert!(r.op.is_none());
}

/// D-01 (12c 6a2 B3): a retry cut short, whose agent was then switched to
/// `shared` (the end is recorded on the creating copy), is not finished by
/// the sweep while its grant is still live: it goes back to `failed` with
/// that end and the expiry's retention, as the first create's arm abandons
/// it, and never becomes `ready` again.
#[tokio::test]
async fn a_retry_cut_short_by_a_switch_to_shared_goes_back_to_failed() {
    let mut fx = Fx::new();
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    {
        let ops = ops!(fx);
        fx.mgr
            .fail(
                &ops,
                &id,
                Failure {
                    code: FailureCode::RuntimeWriteFailed,
                    params: serde_json::Map::new(),
                },
            )
            .await
            .unwrap();
    }
    fx.rt
        .fault(FakeOp::Create, 1, Fault::CrashBefore(fx.crash_hook()));
    {
        let ops = ops!(fx);
        fx.mgr.retry(&ops, &id, None).await.unwrap_err();
    }
    assert_eq!(fx.rec(&id).op, Some(PendingOp::Retry));
    fx.restart();
    {
        let ops = ops!(fx);
        fx.mgr
            .suspend(&ops, &id, ended(EndReason::IsolationShared, t(5)), t(5))
            .await
            .unwrap();
    }
    assert_eq!(
        fx.rec(&id).ended.map(|e| e.reason),
        Some(EndReason::IsolationShared),
        "recorded on the creating copy"
    );
    // The grant is still live: the sweep must not finish the retry.
    let report = fx.sweep(t(60)).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let r = fx.rec(&id);
    assert_eq!(
        r.state,
        InstanceState::Failed,
        "not ready again, not purged"
    );
    assert_eq!(r.ended.unwrap().reason, EndReason::IsolationShared);
    assert!(r.keep_until.is_some_and(|k| k > t(60)), "kept 30 days");
    assert!(r.op.is_none());
}

/// A copy `failed`, then a retry that the runtime's create stops in the
/// middle: the record is `creating` with the retry's marker. Returns the
/// copy.
async fn retry_cut_short(fx: &mut Fx) -> InstanceId {
    let (_, rec) = fx.grant(1, 1, t(0)).await;
    let id = rec.instance_id.clone();
    {
        let ops = ops!(fx);
        fx.mgr
            .fail(
                &ops,
                &id,
                Failure {
                    code: FailureCode::RuntimeWriteFailed,
                    params: serde_json::Map::new(),
                },
            )
            .await
            .unwrap();
    }
    fx.rt
        .fault(FakeOp::Create, 1, Fault::CrashBefore(fx.crash_hook()));
    {
        let ops = ops!(fx);
        fx.mgr.retry(&ops, &id, None).await.unwrap_err();
    }
    assert_eq!(fx.rec(&id).op, Some(PendingOp::Retry));
    fx.restart();
    id
}

/// D-05: a retry cut short whose grant is still live is finished by the
/// sweep (the first create's own steps run again), and the copy is ready.
#[tokio::test]
async fn a_retry_cut_short_with_a_live_grant_is_finished_by_the_sweep() {
    let mut fx = Fx::new();
    let id = retry_cut_short(&mut fx).await;
    let report = fx.sweep(t(60)).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Ready, "finished, not purged");
    assert!(r.op.is_none());
    assert!(r.failed.is_none());
}

/// D-05: while the requester's key rotation is pending the sweep leaves
/// the cut-short retry alone (nothing is created under a pending rotation);
/// once it is over the retry finishes.
#[tokio::test]
async fn a_retry_cut_short_waits_while_a_rotation_is_pending() {
    let mut fx = Fx::new();
    let id = retry_cut_short(&mut fx).await;
    let rq = fx.rec(&id).requester_id;
    fx.store.start_rotation(&rq, t(1_000_000)).unwrap();
    let report = fx.sweep(t(60)).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let r = fx.rec(&id);
    assert_eq!(r.state, InstanceState::Creating, "waits");
    assert_eq!(r.op, Some(PendingOp::Retry));
}

/// D-04: a retry cut short of a requester that was unpaired meanwhile goes
/// back to `failed` with the requester's end and is purged by the same
/// sweep, not one sweep later.
#[tokio::test]
async fn a_retry_cut_short_of_an_unpaired_requester_is_purged_at_once() {
    let mut fx = Fx::new();
    let id = retry_cut_short(&mut fx).await;
    {
        let ops = ops!(fx);
        fx.mgr
            .suspend(&ops, &id, ended(EndReason::Unpaired, t(5)), t(5))
            .await
            .unwrap();
    }
    assert_eq!(
        fx.rec(&id).ended.map(|e| e.reason),
        Some(EndReason::Unpaired),
        "recorded on the creating copy"
    );
    let report = fx.sweep(t(60)).await;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(
        fx.rec(&id).state,
        InstanceState::Purged,
        "purged by the sweep that reverted it"
    );
}
