//! What a runtime does for instances (instances.md § 3, § 4.8): create one
//! from the template, read it back, add and remove its task token, abort
//! its sessions, purge, export, measure, and list what it holds in the
//! connector's `rh-req-*` namespace.
//!
//! Every call is keyed by instance ID and idempotent (§ 4.2): re-running a
//! half-done create or purge converges. The OpenClaw and Hermes
//! implementations come with PRs 4 and 5; [`FakeInstanceRuntime`] is the
//! test double this PR's lifecycle is proven on.

use std::fmt;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use batonly_core::types::b64u_encode;
use serde_json::Value;

use super::ids::InstanceId;
use super::store::{CarriedSkills, Payer};

/// What the runtime is asked to build (§ 2.3): everything is the instance's
/// own, nothing is copied from the shared agent or another instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceSpec {
    /// The instance: runtime agent, peer name and directory name.
    pub instance_id: InstanceId,
    /// The shared agent it is a copy of (B's template).
    pub agent_id: String,
    /// The instance's directory (workspace or home), created `0700` by the
    /// manager before the runtime is called.
    pub dir: PathBuf,
    /// Who pays for its model calls (§ 5).
    pub payer: Payer,
    /// The approved skills it carries (§ 2.4).
    pub skills: CarriedSkills,
}

/// What the runtime created, as stored in the instance record's `runtime`
/// column (OpenClaw: entry ID, peer name; Hermes: home, port, spawn record).
/// The instance ID is always there, so a record that never got its runtime
/// data can still be purged by ID.
///
/// **Never a token** (§ 10.2): `data` is stored in the task store, so it
/// must hold no runtime task token, control token or proxy token. The
/// manager checks this after every [`InstanceRuntime::add_token`] (a debug
/// assertion), and every adapter must pass [`check_no_token_in_record`]
/// (PRs 4 and 5).
#[derive(Debug, Clone, PartialEq)]
pub struct RuntimeRecord {
    /// The instance.
    pub instance_id: InstanceId,
    /// The runtime's own data (`null` when nothing was recorded).
    pub data: Value,
}

impl RuntimeRecord {
    /// Whether `data` holds `token` anywhere (it must not).
    #[must_use]
    pub fn holds_token(&self, token: &RuntimeToken) -> bool {
        serde_json::to_string(&self.data).is_ok_and(|s| s.contains(token.expose()))
    }

    /// A record naming only the instance (a crash before the runtime's
    /// data was written).
    #[must_use]
    pub fn bare(instance_id: InstanceId) -> Self {
        Self {
            instance_id,
            data: Value::Null,
        }
    }
}

/// A runtime task token (§ 10.2): minted per instance by the connector, new
/// at each reattach and rotation confirm, never stored in the task store
/// and never sent on the wire. The connector keeps no copy after
/// [`InstanceRuntime::add_token`]: the manager drops it (zeroized) once the
/// call returns. Where the token lives afterwards (OpenClaw's config, a
/// Hermes home's `.env`) is the runtime's, decided by PRs 4 and 5.
pub struct RuntimeToken(zeroize::Zeroizing<String>);

impl RuntimeToken {
    /// 32 random bytes, base64url.
    ///
    /// # Panics
    ///
    /// If the OS random number generator fails.
    #[must_use]
    pub fn mint() -> Self {
        let mut b = zeroize::Zeroizing::new([0u8; 32]);
        if let Err(e) = getrandom::fill(b.as_mut()) {
            panic!("OS random number generator: {e}");
        }
        Self(zeroize::Zeroizing::new(b64u_encode(b.as_ref())))
    }

    /// The token, for the runtime's config.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RuntimeToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RuntimeToken(..)")
    }
}

/// Something in the runtime named in the connector's namespace (an OpenClaw
/// entry, peer or binding named `rh-req-*`; a Hermes gateway in an instance
/// home), as the sweep sees it (§ 4.9 step 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceEntry {
    /// The instance it is named for.
    pub instance_id: InstanceId,
}

/// A runtime call that failed, as a machine code (§ 4.1). Never carries
/// file content or a token.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuntimeError {
    /// The runtime config or home couldn't be written (`runtime_write_failed`).
    #[error("runtime write failed: {detail_code}")]
    Write {
        /// What failed.
        detail_code: String,
    },
    /// The read-back didn't match (`runtime_verify_failed`).
    #[error("runtime read-back differs in {fields:?}")]
    Verify {
        /// The fields that differ.
        fields: Vec<String>,
    },
    /// An approved skill couldn't be copied or hash-checked
    /// (`skill_copy_failed`).
    #[error("skill {skill} couldn't be copied")]
    SkillCopy {
        /// The skill.
        skill: String,
    },
}

impl RuntimeError {
    /// Whether this is a residual (`residual_*`): the instance itself is
    /// gone, and only something the runtime keeps for every instance (the
    /// OpenClaw dead end, its archive read cache) is left to clean up. The
    /// manager finishes the purge all the same and the runtime's
    /// [`InstanceRuntime::sweep_residuals`] retries it.
    #[must_use]
    pub fn is_residual(&self) -> bool {
        matches!(self, Self::Write { detail_code } if detail_code.starts_with("residual_"))
    }

    /// The detail code for `export_failed` and logs.
    #[must_use]
    pub fn detail_code(&self) -> &str {
        match self {
            Self::Write { detail_code } => detail_code,
            Self::Verify { .. } => "verify",
            Self::SkillCopy { .. } => "skill_copy",
        }
    }
}

/// A runtime's instance operations. Every call is idempotent and keyed by
/// instance ID (§ 4.2).
#[async_trait]
pub trait InstanceRuntime: Send + Sync + 'static {
    /// Build the instance from the template into `spec.dir` and the
    /// runtime's config: hash-checked skills, entry or home, binding (§ 3).
    /// No token yet. Re-running on a half-built instance converges.
    async fn create(&self, spec: &InstanceSpec) -> Result<RuntimeRecord, RuntimeError>;

    /// Read back what [`Self::create`] wrote and compare.
    async fn verify(&self, rec: &RuntimeRecord, spec: &InstanceSpec) -> Result<(), RuntimeError>;

    /// Set the instance's task token, replacing any earlier one.
    async fn add_token(
        &self,
        rec: &RuntimeRecord,
        token: &RuntimeToken,
    ) -> Result<(), RuntimeError>;

    /// Remove the instance's task token (OpenClaw: the peer; Hermes: stop the
    /// gateway and remove it from `.env`). Gone already is success. Keyed by
    /// `rec.instance_id`: it must work on a record whose `data` is `null`
    /// (a crash before the runtime's data was stored), finding the token by
    /// the instance ID alone; the sweep relies on it to clear
    /// `token_pending`. It also **disables the instance's proxy profile**
    /// (§ 5.3: a suspended copy may not spend), before removing the token,
    /// so a removal that fails still leaves the proxy refusing its calls.
    async fn remove_token(&self, rec: &RuntimeRecord) -> Result<(), RuntimeError>;

    /// Abort the instance's running sessions. `Ok` means no session of the
    /// instance is alive any more: the manager deletes the instance's
    /// runtime state and directory only after this succeeded, and never
    /// under a session that may still be running (`--force` included).
    async fn abort_sessions(&self, rec: &RuntimeRecord) -> Result<(), RuntimeError>;

    /// Remove the instance from the runtime: sessions deleted, entry,
    /// binding, peer and token removed, and its **proxy profile dropped**
    /// (§ 4.8, § 5.3). Works on a record whose token was never removed (the
    /// sweep's abandoned create): the token goes too. The manager deletes
    /// the directory afterwards. Gone already is success. A `residual_*`
    /// error ([`RuntimeError::is_residual`]) means the instance itself is
    /// gone.
    async fn purge(&self, rec: &RuntimeRecord) -> Result<(), RuntimeError>;

    /// Write the instance's workspace copy and transcripts into `out`, an
    /// existing empty private directory. Returns the bytes written.
    async fn export(&self, rec: &RuntimeRecord, out: &Path) -> Result<u64, RuntimeError>;

    /// What the runtime holds in the `rh-req-*` namespace.
    async fn list_namespace(&self) -> Result<Vec<NamespaceEntry>, RuntimeError>;

    /// The connector's own records of copies, handed once at start: whether
    /// an ID was ever held (a row in any state, a tombstone included). A
    /// runtime removes an `rh-req-*` object it finds only for an ID these
    /// records held; the default ignores them.
    fn set_records(&self, known: std::sync::Arc<dyn Fn(&InstanceId) -> bool + Send + Sync>) {
        let _ = known;
    }

    /// Remove an unrecorded runtime object of the namespace (§ 4.9 step 4),
    /// after deleting its sessions. Never touches the directory.
    async fn remove_orphan(&self, id: &InstanceId) -> Result<(), RuntimeError>;

    /// Bytes on disk the instance uses.
    async fn measure(&self, rec: &RuntimeRecord) -> Result<u64, RuntimeError>;

    /// Clean what purges left that belongs to no one instance (a residual,
    /// [`RuntimeError::is_residual`]): run by every sweep, the start sweep
    /// included, until it succeeds. The default has none.
    ///
    /// # Errors
    ///
    /// A residual still left.
    async fn sweep_residuals(&self) -> Result<(), RuntimeError> {
        Ok(())
    }

    /// Remove what the shared agent kept from the friends it served before
    /// its agent was switched to copies (C16 part 3, #1417): its sessions
    /// and the runtime's own state for it, never its config or B's things.
    /// Run at every copies start; nothing there is success. The default has
    /// none.
    ///
    /// # Errors
    ///
    /// Something was left; the next start tries again.
    async fn retire_shared(&self) -> Result<(), RuntimeError> {
        Ok(())
    }
}

/// A runtime behind a trait object: the daemon holds the OpenClaw, Hermes
/// or fake runtime as one type.
#[async_trait]
impl InstanceRuntime for std::sync::Arc<dyn InstanceRuntime> {
    async fn create(&self, spec: &InstanceSpec) -> Result<RuntimeRecord, RuntimeError> {
        (**self).create(spec).await
    }
    async fn verify(&self, rec: &RuntimeRecord, spec: &InstanceSpec) -> Result<(), RuntimeError> {
        (**self).verify(rec, spec).await
    }
    async fn add_token(
        &self,
        rec: &RuntimeRecord,
        token: &RuntimeToken,
    ) -> Result<(), RuntimeError> {
        (**self).add_token(rec, token).await
    }
    async fn remove_token(&self, rec: &RuntimeRecord) -> Result<(), RuntimeError> {
        (**self).remove_token(rec).await
    }
    async fn abort_sessions(&self, rec: &RuntimeRecord) -> Result<(), RuntimeError> {
        (**self).abort_sessions(rec).await
    }
    async fn purge(&self, rec: &RuntimeRecord) -> Result<(), RuntimeError> {
        (**self).purge(rec).await
    }
    async fn export(&self, rec: &RuntimeRecord, out: &Path) -> Result<u64, RuntimeError> {
        (**self).export(rec, out).await
    }
    async fn list_namespace(&self) -> Result<Vec<NamespaceEntry>, RuntimeError> {
        (**self).list_namespace().await
    }
    async fn remove_orphan(&self, id: &InstanceId) -> Result<(), RuntimeError> {
        (**self).remove_orphan(id).await
    }
    fn set_records(&self, known: std::sync::Arc<dyn Fn(&InstanceId) -> bool + Send + Sync>) {
        (**self).set_records(known);
    }
    async fn measure(&self, rec: &RuntimeRecord) -> Result<u64, RuntimeError> {
        (**self).measure(rec).await
    }
    async fn sweep_residuals(&self) -> Result<(), RuntimeError> {
        (**self).sweep_residuals().await
    }
    async fn retire_shared(&self) -> Result<(), RuntimeError> {
        (**self).retire_shared().await
    }
}

/// A contract check every [`InstanceRuntime`] must pass (the fake here; the
/// OpenClaw and Hermes adapters in PRs 4 and 5): after `create` and
/// `add_token`, neither the record `create` returned nor one from a second
/// `create` (a re-run after a crash) holds the token.
///
/// # Errors
///
/// The runtime's errors.
///
/// # Panics
///
/// If a record holds the token.
#[cfg(any(test, feature = "test-util"))]
pub async fn check_no_token_in_record<R: InstanceRuntime>(
    runtime: &R,
    spec: &InstanceSpec,
) -> Result<(), RuntimeError> {
    let rec = runtime.create(spec).await?;
    let token = RuntimeToken::mint();
    runtime.add_token(&rec, &token).await?;
    assert!(!rec.holds_token(&token), "create's record holds the token");
    let again = runtime.create(spec).await?;
    assert!(
        !again.holds_token(&token),
        "a re-run's record holds the token"
    );
    runtime.purge(&again).await
}

#[cfg(any(test, feature = "test-util"))]
pub use fake::{FakeInstanceRuntime, FakeOp, Fault};

#[cfg(any(test, feature = "test-util"))]
mod fake {
    use std::collections::{BTreeMap, HashMap};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, MutexGuard};

    use async_trait::async_trait;
    use batonly_core::types::Uuid7;
    use serde_json::json;
    use tokio::sync::Notify;

    use super::{
        InstanceId, InstanceRuntime, InstanceSpec, NamespaceEntry, RuntimeError, RuntimeRecord,
        RuntimeToken,
    };

    /// A fake runtime call, for fault injection and counting.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum FakeOp {
        /// [`InstanceRuntime::create`].
        Create,
        /// [`InstanceRuntime::verify`].
        Verify,
        /// [`InstanceRuntime::add_token`].
        AddToken,
        /// [`InstanceRuntime::remove_token`].
        RemoveToken,
        /// [`InstanceRuntime::abort_sessions`].
        AbortSessions,
        /// [`InstanceRuntime::purge`].
        Purge,
        /// [`InstanceRuntime::export`].
        Export,
        /// [`InstanceRuntime::list_namespace`].
        ListNamespace,
        /// [`InstanceRuntime::remove_orphan`].
        RemoveOrphan,
        /// [`InstanceRuntime::measure`].
        Measure,
        /// [`InstanceRuntime::sweep_residuals`].
        SweepResiduals,
        /// [`InstanceRuntime::retire_shared`].
        RetireShared,
    }

    /// What happens at the chosen call.
    #[derive(Clone)]
    pub enum Fault {
        /// The call fails without doing anything.
        Fail,
        /// The call does its work, then fails (a partial change).
        FailAfter,
        /// The call does its work, then fails as a residual
        /// (`residual_test`): the instance is gone, something shared is
        /// left.
        Residual,
        /// The hook runs (a test makes the store crash in it), then the call
        /// fails without doing anything: a crash after the write-ahead record
        /// and before the runtime change.
        CrashBefore(Arc<dyn Fn() + Send + Sync>),
        /// The call does its work, then the hook runs, then it succeeds: a
        /// crash after the runtime change and before the mark-done write.
        CrashAfter(Arc<dyn Fn() + Send + Sync>),
        /// The call signals `reached`, then waits for `release`, then does
        /// its work: for race tests.
        Block {
            /// Signalled when the call is reached.
            reached: Arc<Notify>,
            /// Waited for before going on.
            release: Arc<Notify>,
        },
    }

    impl std::fmt::Debug for Fault {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(match self {
                Self::Fail => "Fail",
                Self::FailAfter => "FailAfter",
                Self::Residual => "Residual",
                Self::CrashBefore(_) => "CrashBefore",
                Self::CrashAfter(_) => "CrashAfter",
                Self::Block { .. } => "Block",
            })
        }
    }

    #[derive(Debug, Default)]
    struct Entry {
        dir: PathBuf,
        token: Option<String>,
    }

    #[derive(Debug, Default)]
    struct State {
        entries: BTreeMap<InstanceId, Entry>,
        calls: HashMap<FakeOp, u32>,
        faults: Vec<(FakeOp, u32, Fault)>,
    }

    /// The fake has no proxy: its token stands for both the runtime token
    /// and the proxy profile (gone at `remove_token` and `purge`, as the
    /// trait asks of the profile).
    ///
    /// An in-memory runtime config (entries and tokens) over real
    /// directories: one directory per instance, and a conversation file
    /// per runtime context (`conversations/<runtime context>.txt`) so
    /// canary tests can write and read content. Clones share state, as two
    /// connector runs share one runtime.
    #[derive(Debug, Clone, Default)]
    pub struct FakeInstanceRuntime {
        state: Arc<Mutex<State>>,
    }

    impl FakeInstanceRuntime {
        /// An empty runtime.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        fn lock(&self) -> MutexGuard<'_, State> {
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }

        /// Inject `fault` at the `nth` (1-based, counted from now) call of
        /// `op`.
        pub fn fault(&self, op: FakeOp, nth: u32, fault: Fault) {
            let mut s = self.lock();
            let at = s.calls.get(&op).copied().unwrap_or(0) + nth;
            s.faults.push((op, at, fault));
        }

        /// Calls of `op` so far.
        #[must_use]
        pub fn calls(&self, op: FakeOp) -> u32 {
            self.lock().calls.get(&op).copied().unwrap_or(0)
        }

        /// Whether the runtime holds an entry for `id`.
        #[must_use]
        pub fn has_entry(&self, id: &InstanceId) -> bool {
            self.lock().entries.contains_key(id)
        }

        /// The instance's current token, if any.
        #[must_use]
        pub fn token(&self, id: &InstanceId) -> Option<String> {
            self.lock().entries.get(id).and_then(|e| e.token.clone())
        }

        /// The IDs of every entry.
        #[must_use]
        pub fn entries(&self) -> Vec<InstanceId> {
            self.lock().entries.keys().cloned().collect()
        }

        /// Add an entry no record names (an orphan, for sweep tests).
        pub fn plant_entry(&self, id: &InstanceId, dir: &Path) {
            self.lock().entries.insert(
                id.clone(),
                Entry {
                    dir: dir.to_owned(),
                    token: None,
                },
            );
        }

        fn dir_of(&self, rec: &RuntimeRecord) -> Option<PathBuf> {
            if let Some(e) = self.lock().entries.get(&rec.instance_id) {
                return Some(e.dir.clone());
            }
            rec.data
                .get("dir")
                .and_then(|d| d.as_str())
                .map(PathBuf::from)
        }

        /// The conversation file of a runtime context. The context must be
        /// a `UUIDv7` (the connector mints them), so no text from A ever
        /// becomes a path.
        fn conversation(&self, rec: &RuntimeRecord, runtime_context: &str) -> Option<PathBuf> {
            runtime_context.parse::<Uuid7>().ok()?;
            Some(
                self.dir_of(rec)?
                    .join("conversations")
                    .join(format!("{runtime_context}.txt")),
            )
        }

        /// Append `text` to the conversation of `runtime_context` in the
        /// instance (a turn of the runtime).
        ///
        /// # Panics
        ///
        /// On an invalid runtime context or an I/O error (tests only).
        pub fn write_conversation(&self, rec: &RuntimeRecord, runtime_context: &str, text: &str) {
            use std::io::Write as _;
            let p = self
                .conversation(rec, runtime_context)
                .expect("a minted runtime context");
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .expect("open");
            f.write_all(text.as_bytes()).expect("write");
        }

        /// The conversation of `runtime_context` in the instance, if any.
        #[must_use]
        pub fn read_conversation(
            &self,
            rec: &RuntimeRecord,
            runtime_context: &str,
        ) -> Option<String> {
            std::fs::read_to_string(self.conversation(rec, runtime_context)?).ok()
        }

        /// Count the call; run its fault, if one is due.
        async fn enter(&self, op: FakeOp) -> Result<After, RuntimeError> {
            let fault = {
                let mut s = self.lock();
                let n = s.calls.entry(op).or_insert(0);
                *n += 1;
                let n = *n;
                let i = s.faults.iter().position(|(o, at, _)| *o == op && *at == n);
                i.map(|i| s.faults.remove(i).2)
            };
            let fail = || RuntimeError::Write {
                detail_code: "injected".into(),
            };
            match fault {
                None => Ok(After::Ok),
                Some(Fault::Fail) => Err(fail()),
                Some(Fault::FailAfter) => Ok(After::Fail),
                Some(Fault::Residual) => Ok(After::Residual),
                Some(Fault::CrashBefore(hook)) => {
                    hook();
                    Err(fail())
                }
                Some(Fault::CrashAfter(hook)) => Ok(After::Hook(hook)),
                Some(Fault::Block { reached, release }) => {
                    reached.notify_one();
                    release.notified().await;
                    Ok(After::Ok)
                }
            }
        }

        fn leave(after: After) -> Result<(), RuntimeError> {
            match after {
                After::Ok => Ok(()),
                After::Hook(hook) => {
                    hook();
                    Ok(())
                }
                After::Fail => Err(RuntimeError::Write {
                    detail_code: "injected_after".into(),
                }),
                After::Residual => Err(RuntimeError::Write {
                    detail_code: "residual_test".into(),
                }),
            }
        }
    }

    /// What happens once a call did its work.
    enum After {
        Ok,
        Hook(Arc<dyn Fn() + Send + Sync>),
        Fail,
        Residual,
    }

    fn io(e: &std::io::Error) -> RuntimeError {
        RuntimeError::Write {
            detail_code: format!("io_{:?}", e.kind()).to_lowercase(),
        }
    }

    fn dir_size(p: &Path) -> std::io::Result<u64> {
        let mut total = 0;
        let m = match std::fs::symlink_metadata(p) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
        };
        if m.is_dir() {
            for e in std::fs::read_dir(p)? {
                total += dir_size(&e?.path())?;
            }
        } else if m.is_file() {
            total += m.len();
        }
        Ok(total)
    }

    fn copy_tree(from: &Path, to: &Path) -> std::io::Result<u64> {
        let mut total = 0;
        for e in std::fs::read_dir(from)? {
            let e = e?;
            let m = std::fs::symlink_metadata(e.path())?;
            let target = to.join(e.file_name());
            if m.is_dir() {
                std::fs::create_dir(&target)?;
                total += copy_tree(&e.path(), &target)?;
            } else if m.is_file() {
                total += std::fs::copy(e.path(), &target)?;
            }
        }
        Ok(total)
    }

    #[async_trait]
    impl InstanceRuntime for FakeInstanceRuntime {
        async fn create(&self, spec: &InstanceSpec) -> Result<RuntimeRecord, RuntimeError> {
            let after = self.enter(FakeOp::Create).await?;
            let skills = serde_json::to_string(&spec.skills).map_err(|_| RuntimeError::Write {
                detail_code: "skills".into(),
            })?;
            std::fs::write(spec.dir.join("instance.json"), skills).map_err(|e| io(&e))?;
            self.lock()
                .entries
                .entry(spec.instance_id.clone())
                .or_default()
                .dir
                .clone_from(&spec.dir);
            Self::leave(after)?;
            Ok(RuntimeRecord {
                instance_id: spec.instance_id.clone(),
                data: json!({"kind": "fake", "dir": spec.dir}),
            })
        }

        async fn verify(
            &self,
            rec: &RuntimeRecord,
            spec: &InstanceSpec,
        ) -> Result<(), RuntimeError> {
            let after = self.enter(FakeOp::Verify).await?;
            let mut fields = Vec::new();
            if !self.has_entry(&rec.instance_id) {
                fields.push("entry".to_owned());
            }
            if !spec.dir.join("instance.json").is_file() {
                fields.push("dir".to_owned());
            }
            Self::leave(after)?;
            if fields.is_empty() {
                Ok(())
            } else {
                Err(RuntimeError::Verify { fields })
            }
        }

        async fn add_token(
            &self,
            rec: &RuntimeRecord,
            token: &RuntimeToken,
        ) -> Result<(), RuntimeError> {
            let after = self.enter(FakeOp::AddToken).await?;
            {
                let mut s = self.lock();
                let e = s
                    .entries
                    .get_mut(&rec.instance_id)
                    .ok_or_else(|| RuntimeError::Write {
                        detail_code: "no_entry".into(),
                    })?;
                e.token = Some(token.expose().to_owned());
            }
            Self::leave(after)?;
            Ok(())
        }

        async fn remove_token(&self, rec: &RuntimeRecord) -> Result<(), RuntimeError> {
            let after = self.enter(FakeOp::RemoveToken).await?;
            if let Some(e) = self.lock().entries.get_mut(&rec.instance_id) {
                e.token = None;
            }
            Self::leave(after)?;
            Ok(())
        }

        async fn abort_sessions(&self, _rec: &RuntimeRecord) -> Result<(), RuntimeError> {
            let after = self.enter(FakeOp::AbortSessions).await?;
            Self::leave(after)?;
            Ok(())
        }

        async fn purge(&self, rec: &RuntimeRecord) -> Result<(), RuntimeError> {
            let after = self.enter(FakeOp::Purge).await?;
            if let Some(dir) = self.dir_of(rec) {
                match std::fs::remove_dir_all(dir.join("conversations")) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io(&e)),
                    _ => {}
                }
            }
            self.lock().entries.remove(&rec.instance_id);
            Self::leave(after)?;
            Ok(())
        }

        async fn export(&self, rec: &RuntimeRecord, out: &Path) -> Result<u64, RuntimeError> {
            let after = self.enter(FakeOp::Export).await?;
            let dir = self.dir_of(rec).ok_or_else(|| RuntimeError::Write {
                detail_code: "no_entry".into(),
            })?;
            let n = copy_tree(&dir, out).map_err(|e| io(&e))?;
            Self::leave(after)?;
            Ok(n)
        }

        async fn list_namespace(&self) -> Result<Vec<NamespaceEntry>, RuntimeError> {
            let after = self.enter(FakeOp::ListNamespace).await?;
            let out = self
                .entries()
                .into_iter()
                .map(|instance_id| NamespaceEntry { instance_id })
                .collect();
            Self::leave(after)?;
            Ok(out)
        }

        async fn remove_orphan(&self, id: &InstanceId) -> Result<(), RuntimeError> {
            let after = self.enter(FakeOp::RemoveOrphan).await?;
            self.lock().entries.remove(id);
            Self::leave(after)?;
            Ok(())
        }

        async fn sweep_residuals(&self) -> Result<(), RuntimeError> {
            let after = self.enter(FakeOp::SweepResiduals).await?;
            Self::leave(after)
        }

        async fn retire_shared(&self) -> Result<(), RuntimeError> {
            let after = self.enter(FakeOp::RetireShared).await?;
            Self::leave(after)
        }

        async fn measure(&self, rec: &RuntimeRecord) -> Result<u64, RuntimeError> {
            let after = self.enter(FakeOp::Measure).await?;
            let n = match self.dir_of(rec) {
                Some(d) => dir_size(&d).map_err(|e| io(&e))?,
                None => 0,
            };
            Self::leave(after)?;
            Ok(n)
        }
    }
}
