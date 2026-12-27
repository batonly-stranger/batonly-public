//! Fakes for A's Mode 3 tests: an in-memory sandbox backend that follows the
//! semantics of `batonly_sandbox::SandboxProvider` (every call logged, failures
//! scripted), a shared "home" with per-instance authorised keys and an
//! instance registry (#662), the SSH side (`cat` as the server: a connection
//! echoes), and a keep-awake backend that counts.
//!
//! SEAM: the host's own SSH trait (`SandboxSsh`, not merged yet) will be
//! implemented by [`FakeSsh`] with a one-line adapter over
//! [`FakeSsh::set_authorized_keys`], [`FakeSsh::host_key`] and
//! [`FakeSsh::server`], whose shapes follow `ssh::write_authorized_keys_for`,
//! `ssh::host_key` and `SshServer`.

#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use batonly_client::mode3::tunnel_end::{Boot, Refusal, ServerProcess, SshServer};
use batonly_client::power;
use batonly_core::mode3::Ed25519PublicKey;
use batonly_sandbox::ssh::AuthorizedKey;
use batonly_sandbox::{
    ExecOutput, ExecRequest, ImageRef, Listing, MAX_OUTPUTS, PullLimit, PullReport, ReadOutcome,
    RunState, SandboxError, SandboxName, SandboxProvider, SandboxSpec, SandboxState,
    valid_output_path,
};
use tokio::io::AsyncWriteExt as _;

pub const HOST_KEY: &str = "CkuFyogrUVPphMJ3fmHW5Kd39qoM4BBGbbAGgXkt0-o";
pub const OUT: &str = "/home/batonly/work/out/";
pub const IN: &str = "/home/batonly/work/in/";

/// The instance of a provider started without an instance id (as
/// `batonly_sandbox::ssh::DEFAULT_INSTANCE`).
pub const DEFAULT_INSTANCE: &str = "default";

/// An instance id a registered A instance may use: `[a-z0-9]{1,32}`, not
/// [`DEFAULT_INSTANCE`] (as the real crate checks it).
pub fn valid_instance(i: &str) -> bool {
    (1..=32).contains(&i.len())
        && i.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && i != DEFAULT_INSTANCE
}

#[derive(Debug, Clone)]
pub struct FakeSandbox {
    pub state: SandboxState,
    pub spec: SandboxSpec,
    /// The A instance that created it (its label).
    pub instance: String,
    pub files: BTreeMap<String, Vec<u8>>,
    /// The disk's size in bytes (the spec's whole GiB, or the test's override).
    pub disk_bytes: u64,
    /// Its egress credential is registered with A's proxy.
    pub egress_registered: bool,
    /// Processes a guest "runs" (the test's stand-in); stopped by
    /// `stop_guest_processes`.
    pub processes: u32,
    /// Changes whenever the sandbox stops or starts.
    pub boot: u64,
}

impl FakeSandbox {
    pub fn used_bytes(&self) -> u64 {
        self.files.values().map(|v| v.len() as u64).sum()
    }
}

/// A registered A instance, as `msb::other_instances` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceRow {
    pub id: String,
    pub data_dir: PathBuf,
    pub running: bool,
}

/// What several A instances share on one backend home: the sandboxes, the
/// authorised keys (one part per instance, merged), the instance registry and
/// the image cache.
#[derive(Default)]
pub struct FakeHome {
    pub boxes: Mutex<HashMap<String, FakeSandbox>>,
    /// `ssh/keys.d/<instance>`.
    pub parts: Mutex<BTreeMap<String, Vec<AuthorizedKey>>>,
    /// `instances/<id>`: the data directory and whether it runs.
    pub instances: Mutex<BTreeMap<String, (PathBuf, bool)>>,
    pub pulled: Mutex<HashSet<String>>,
}

impl FakeHome {
    /// The home's one authorised-keys file: every instance's keys.
    pub fn authorized(&self) -> Vec<AuthorizedKey> {
        self.parts
            .lock()
            .unwrap()
            .values()
            .flat_map(|v| v.iter().cloned())
            .collect()
    }

    pub fn authorized_keys(&self) -> Vec<Ed25519PublicKey> {
        self.authorized().iter().map(|k| k.key).collect()
    }

    /// As `ssh::write_authorized_keys_for` (`DEFAULT_INSTANCE` is the
    /// single-owner path): replaces the instance's part; no keys removes it.
    pub fn write_keys(&self, instance: &str, keys: &[AuthorizedKey]) -> Result<(), SandboxError> {
        if instance != DEFAULT_INSTANCE && !valid_instance(instance) {
            return Err(SandboxError::Invalid("instance must be [a-z0-9]{1,32}"));
        }
        for k in keys {
            let ok = (1..=64).contains(&k.label.len())
                && k.label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            if !ok {
                return Err(SandboxError::Invalid(
                    "authorised key label must be [a-z0-9-]{1,64}",
                ));
            }
        }
        let mut parts = self.parts.lock().unwrap();
        if keys.is_empty() {
            parts.remove(instance);
        } else {
            parts.insert(instance.to_owned(), keys.to_vec());
        }
        Ok(())
    }

    /// As `ssh::forget_instance_keys`.
    pub fn forget_keys(&self, instance: &str) -> Result<(), SandboxError> {
        if !valid_instance(instance) {
            return Err(SandboxError::Invalid("instance must be [a-z0-9]{1,32}"));
        }
        self.parts.lock().unwrap().remove(instance);
        Ok(())
    }

    /// As `msb::register_instance`: marks the instance running until the
    /// result is dropped; one that runs already is `Busy`.
    pub fn register_instance(
        self: &Arc<Self>,
        instance: &str,
        data_dir: &Path,
    ) -> Result<FakeRegistration, SandboxError> {
        if !valid_instance(instance) {
            return Err(SandboxError::Invalid("instance must be [a-z0-9]{1,32}"));
        }
        let mut all = self.instances.lock().unwrap();
        if all.get(instance).is_some_and(|(_, running)| *running) {
            return Err(SandboxError::Busy(format!(
                "instance {instance} runs already"
            )));
        }
        all.insert(instance.to_owned(), (data_dir.to_path_buf(), true));
        Ok(FakeRegistration {
            home: Arc::clone(self),
            instance: instance.to_owned(),
        })
    }

    /// As `msb::other_instances`.
    pub fn other_instances(&self, current: &str) -> Vec<InstanceRow> {
        self.instances
            .lock()
            .unwrap()
            .iter()
            .filter(|(id, _)| id.as_str() != current)
            .map(|(id, (dir, running))| InstanceRow {
                id: id.clone(),
                data_dir: dir.clone(),
                running: *running,
            })
            .collect()
    }
}

/// Held while an instance runs; dropping it marks the instance not running
/// (the registration stays, as the real one does).
pub struct FakeRegistration {
    home: Arc<FakeHome>,
    instance: String,
}

impl Drop for FakeRegistration {
    fn drop(&mut self) {
        if let Some(e) = self.home.instances.lock().unwrap().get_mut(&self.instance) {
            e.1 = false;
        }
    }
}

/// The in-memory backend.
pub struct FakeProvider {
    pub home: Arc<FakeHome>,
    /// The A instance this provider serves: its sandboxes carry the label and
    /// only they are listed.
    pub instance: String,
    pub log: Mutex<Vec<String>>,
    /// The next pull fails with this.
    pub fail_pull: Mutex<Option<SandboxError>>,
    /// The next create fails with this.
    pub fail_create: Mutex<Option<SandboxError>>,
    /// The next destroy fails with this.
    pub fail_destroy: Mutex<Option<SandboxError>>,
    /// Windows' relaxed profile: egress refused (as `MsbProvider`).
    pub relaxed: AtomicBool,
    /// No egress proxy is running: a sandbox with egress can't be created.
    pub no_egress_proxy: AtomicBool,
    /// `ready` refuses (msb is no longer a tested version).
    pub not_ready: AtomicBool,
    /// A disk size in bytes used instead of the spec's, to hit "disk full"
    /// without writing GiB.
    pub disk_bytes_override: Mutex<Option<u64>>,
    /// Sandboxes `forget_instance` can't show to carry the instance label.
    pub unlabelled: Mutex<HashSet<String>>,
    pub pulls: AtomicUsize,
    pub creates: AtomicUsize,
    /// A pull waits here until opened (`None`: no wait).
    pub pull_gate: Mutex<Option<tokio::sync::watch::Receiver<bool>>>,
    /// Listing the outputs waits here until opened (`None`: no wait).
    pub list_gate: Mutex<Option<tokio::sync::watch::Receiver<bool>>>,
    pub lists: AtomicUsize,
}

impl Default for FakeProvider {
    fn default() -> Self {
        Self::on_home(Arc::new(FakeHome::default()), DEFAULT_INSTANCE)
    }
}

impl FakeProvider {
    pub fn new() -> Self {
        Self::default()
    }

    /// A provider for A instance `instance` on `home`.
    pub fn on_home(home: Arc<FakeHome>, instance: &str) -> Self {
        Self {
            home,
            instance: instance.to_owned(),
            log: Mutex::default(),
            fail_pull: Mutex::default(),
            fail_create: Mutex::default(),
            fail_destroy: Mutex::default(),
            relaxed: AtomicBool::new(false),
            no_egress_proxy: AtomicBool::new(false),
            not_ready: AtomicBool::new(false),
            disk_bytes_override: Mutex::default(),
            unlabelled: Mutex::default(),
            pulls: AtomicUsize::new(0),
            creates: AtomicUsize::new(0),
            pull_gate: Mutex::default(),
            list_gate: Mutex::default(),
            lists: AtomicUsize::new(0),
        }
    }

    /// Another instance's provider on the same home.
    pub fn sibling(&self, instance: &str) -> Self {
        Self::on_home(Arc::clone(&self.home), instance)
    }

    pub fn note(&self, s: impl Into<String>) {
        self.log.lock().unwrap().push(s.into());
    }

    pub fn ops(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    pub fn get(&self, name: &str) -> Option<FakeSandbox> {
        self.home.boxes.lock().unwrap().get(name).cloned()
    }

    /// Every sandbox on the home, by name, whichever instance made it.
    pub fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = self.home.boxes.lock().unwrap().keys().cloned().collect();
        v.sort();
        v
    }

    /// The guest writes `bytes` to `out/<rel>`. `false`: the disk is full and
    /// nothing was written.
    pub fn put_output(&self, name: &str, rel: &str, bytes: &[u8]) -> bool {
        self.guest_write(name, &format!("{OUT}{rel}"), bytes)
            .is_ok()
    }

    /// The guest starts a background process (attempt 1 leaves it behind).
    pub fn start_process(&self, name: &str) {
        self.home
            .boxes
            .lock()
            .unwrap()
            .get_mut(name)
            .unwrap()
            .processes += 1;
    }

    /// The VM dies behind A's back.
    pub fn crash(&self, name: &str) {
        if let Some(b) = self.home.boxes.lock().unwrap().get_mut(name)
            && b.state != SandboxState::Stopped
        {
            b.state = SandboxState::Stopped;
            b.boot += 1;
        }
    }

    /// The sandbox's lifetime ran out: the host stopped it (spec § 4.4).
    pub fn expire(&self, name: &str) {
        self.crash(name);
    }

    /// A connection through the host-side SSH server boots a stopped sandbox
    /// (the new boot identity is what the tunnel end notices).
    pub fn boot_behind_back(&self, name: &str) {
        if let Some(b) = self.home.boxes.lock().unwrap().get_mut(name)
            && b.state == SandboxState::Stopped
        {
            b.state = SandboxState::Running;
            b.boot += 1;
        }
    }

    fn guest_write(&self, name: &str, path: &str, bytes: &[u8]) -> Result<(), SandboxError> {
        let mut boxes = self.home.boxes.lock().unwrap();
        let b = boxes.get_mut(name).ok_or_else(|| no_sandbox(name))?;
        let old = b.files.get(path).map_or(0, |v| v.len() as u64);
        if b.used_bytes() - old + bytes.len() as u64 > b.disk_bytes {
            return Err(SandboxError::Backend {
                op: "write",
                detail: "no space left on device".into(),
            });
        }
        b.files.insert(path.to_owned(), bytes.to_vec());
        Ok(())
    }

    fn with<T>(
        &self,
        name: &SandboxName,
        f: impl FnOnce(&mut FakeSandbox) -> Result<T, SandboxError>,
    ) -> Result<T, SandboxError> {
        let mut b = self.home.boxes.lock().unwrap();
        let s = b
            .get_mut(name.as_str())
            .ok_or_else(|| no_sandbox(name.as_str()))?;
        f(s)
    }

    /// As `MsbProvider::forget_instance`: removes another instance's
    /// sandboxes, keys and registration. A sandbox that can't be shown to
    /// carry the label is left, and the whole call is `Incomplete` (counts
    /// only), leaving the registration and keys for a later try.
    pub fn forget_instance(&self, instance: &str) -> Result<(), SandboxError> {
        if !valid_instance(instance) || instance == self.instance {
            return Err(SandboxError::Invalid("not another instance"));
        }
        if self
            .home
            .instances
            .lock()
            .unwrap()
            .get(instance)
            .is_some_and(|(_, running)| *running)
        {
            return Err(SandboxError::Busy(format!("instance {instance} runs")));
        }
        self.note(format!("forget_instance {instance}"));
        // The instance's keys go first (as the real call does): whatever is
        // left after an `Incomplete` serves no connection.
        self.home.parts.lock().unwrap().remove(instance);
        let mut left = 0usize;
        let mut boxes = self.home.boxes.lock().unwrap();
        let theirs: Vec<String> = boxes
            .iter()
            .filter(|(_, b)| b.instance == instance)
            .map(|(n, _)| n.clone())
            .collect();
        let stubborn = self.unlabelled.lock().unwrap();
        for n in theirs {
            if stubborn.contains(&n) {
                left += 1;
            } else {
                boxes.remove(&n);
            }
        }
        if left > 0 {
            return Err(SandboxError::Incomplete {
                op: "forget_instance",
                left,
            });
        }
        drop(boxes);
        self.home.instances.lock().unwrap().remove(instance);
        Ok(())
    }
}

/// The guest can answer only while the VM runs.
fn running(b: &FakeSandbox) -> Result<(), SandboxError> {
    if b.state == SandboxState::Running {
        Ok(())
    } else {
        Err(SandboxError::Invalid("not running"))
    }
}

fn no_sandbox(name: &str) -> SandboxError {
    SandboxError::Backend {
        op: "fake",
        detail: format!("no sandbox {name}"),
    }
}

#[async_trait]
impl SandboxProvider for FakeProvider {
    async fn pull(&self, image: &ImageRef, _limit: PullLimit) -> Result<PullReport, SandboxError> {
        self.note(format!("pull {image}"));
        self.pulls.fetch_add(1, Ordering::SeqCst);
        let gate = self.pull_gate.lock().unwrap().clone();
        if let Some(mut g) = gate {
            let _ = g.wait_for(|open| *open).await;
        }
        if let Some(e) = self.fail_pull.lock().unwrap().take() {
            return Err(e);
        }
        let new = self.home.pulled.lock().unwrap().insert(image.to_string());
        Ok(PullReport {
            downloaded: u64::from(new),
            cache_growth: u64::from(new),
        })
    }

    async fn create(&self, spec: &SandboxSpec) -> Result<(), SandboxError> {
        spec.check()?;
        if !spec.egress.is_empty() && self.no_egress_proxy.load(Ordering::SeqCst) {
            return Err(SandboxError::Unavailable(
                "no egress proxy is running".into(),
            ));
        }
        if !spec.egress.is_empty() && self.relaxed.load(Ordering::SeqCst) {
            return Err(SandboxError::Unavailable(
                "sandbox egress on the relaxed (Windows) profile hasn't been checked".into(),
            ));
        }
        if let Some(e) = self.fail_create.lock().unwrap().take() {
            return Err(e);
        }
        // `create` never pulls: the image must be there.
        if !self
            .home
            .pulled
            .lock()
            .unwrap()
            .contains(&spec.image.to_string())
        {
            return Err(SandboxError::Backend {
                op: "create",
                detail: "image not found locally".into(),
            });
        }
        let mut boxes = self.home.boxes.lock().unwrap();
        if boxes.contains_key(spec.name.as_str()) {
            return Err(SandboxError::Backend {
                op: "create",
                detail: "name already in use".into(),
            });
        }
        self.note(format!("create {}", spec.name));
        self.creates.fetch_add(1, Ordering::SeqCst);
        let disk_bytes = self
            .disk_bytes_override
            .lock()
            .unwrap()
            .unwrap_or(spec.disk_gib() << 30);
        boxes.insert(
            spec.name.as_str().to_owned(),
            FakeSandbox {
                state: SandboxState::Running,
                spec: spec.clone(),
                instance: self.instance.clone(),
                files: BTreeMap::new(),
                disk_bytes,
                egress_registered: !spec.egress.is_empty(),
                processes: 0,
                boot: 1,
            },
        );
        Ok(())
    }

    async fn exec(
        &self,
        name: &SandboxName,
        req: &ExecRequest,
    ) -> Result<ExecOutput, SandboxError> {
        self.note(format!("exec {name} {}", req.argv.join(" ")));
        self.with(name, |b| {
            if b.state != SandboxState::Running {
                return Err(SandboxError::Invalid("not running"));
            }
            Ok(ExecOutput {
                code: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        })
    }

    async fn write_file(
        &self,
        name: &SandboxName,
        guest_path: &str,
        bytes: &[u8],
    ) -> Result<(), SandboxError> {
        self.note(format!("write {name} {guest_path}"));
        self.with(name, |b| {
            if b.state != SandboxState::Running {
                return Err(SandboxError::Invalid("not running"));
            }
            Ok(())
        })?;
        self.guest_write(name.as_str(), guest_path, bytes)
    }

    async fn pause(&self, name: &SandboxName) -> Result<(), SandboxError> {
        self.note(format!("pause {name}"));
        self.with(name, |b| {
            if b.state != SandboxState::Running {
                return Err(SandboxError::Invalid("not running"));
            }
            b.state = SandboxState::Paused;
            Ok(())
        })
    }

    async fn resume(&self, name: &SandboxName) -> Result<(), SandboxError> {
        self.note(format!("resume {name}"));
        self.with(name, |b| {
            if b.state != SandboxState::Paused {
                return Err(SandboxError::Invalid("not paused"));
            }
            b.state = SandboxState::Running;
            Ok(())
        })
    }

    async fn stop(&self, name: &SandboxName) -> Result<(), SandboxError> {
        self.note(format!("stop {name}"));
        self.with(name, |b| {
            if b.state != SandboxState::Stopped {
                b.state = SandboxState::Stopped;
                b.boot += 1;
            }
            Ok(())
        })
    }

    async fn destroy(&self, name: &SandboxName) -> Result<(), SandboxError> {
        self.note(format!("destroy {name}"));
        if let Some(e) = self.fail_destroy.lock().unwrap().take() {
            return Err(e);
        }
        // A sandbox that doesn't exist is destroyed already.
        self.home.boxes.lock().unwrap().remove(name.as_str());
        Ok(())
    }

    async fn ready(&self, _name: &SandboxName) -> Result<(), SandboxError> {
        if self.not_ready.load(Ordering::SeqCst) {
            return Err(SandboxError::Unavailable(
                "msb is not a tested version".into(),
            ));
        }
        Ok(())
    }

    async fn state(&self, name: &SandboxName) -> Result<Option<SandboxState>, SandboxError> {
        Ok(self
            .home
            .boxes
            .lock()
            .unwrap()
            .get(name.as_str())
            .map(|b| b.state))
    }

    async fn run_state(&self, name: &SandboxName) -> Result<Option<RunState>, SandboxError> {
        Ok(self
            .home
            .boxes
            .lock()
            .unwrap()
            .get(name.as_str())
            .map(|b| RunState {
                state: b.state,
                boot: Some(format!("boot-{}", b.boot)),
            }))
    }

    async fn stop_guest_processes(&self, name: &SandboxName) -> Result<(), SandboxError> {
        self.note(format!("stop_guest_processes {name}"));
        self.with(name, |b| {
            // Real calls go through exec: a paused VM runs nothing and a
            // stopped one has no guest to ask (mode3.md § 8).
            running(b)?;
            b.processes = 0;
            Ok(())
        })
    }

    async fn list_outputs(&self, name: &SandboxName) -> Result<Listing, SandboxError> {
        self.lists.fetch_add(1, Ordering::SeqCst);
        let gate = self.list_gate.lock().unwrap().clone();
        if let Some(mut g) = gate {
            let _ = g.wait_for(|open| *open).await;
        }
        self.with(name, |b| {
            running(b)?;
            // The guest's answer is untrusted: A's checks drop bad names and
            // cut the list at `MAX_OUTPUTS`.
            let mut dropped = 0usize;
            let mut paths: Vec<String> = Vec::new();
            for k in b.files.keys() {
                match k.strip_prefix(OUT) {
                    Some(rel) if valid_output_path(rel) => paths.push(rel.to_owned()),
                    Some(_) => dropped += 1,
                    None => {}
                }
            }
            paths.sort();
            if paths.len() > MAX_OUTPUTS {
                dropped += paths.len() - MAX_OUTPUTS;
                paths.truncate(MAX_OUTPUTS);
            }
            Ok(Listing { paths, dropped })
        })
    }

    async fn read_output(
        &self,
        name: &SandboxName,
        rel: &str,
        sink: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
        cap: u64,
        _timeout: Duration,
    ) -> Result<ReadOutcome, SandboxError> {
        let bytes = self.with(name, |b| {
            running(b)?;
            Ok(b.files.get(&format!("{OUT}{rel}")).cloned())
        })?;
        // A file that is gone (the guest removed it after the listing) is a
        // failed file, not an error: the read exits non-zero.
        let Some(bytes) = bytes else {
            return Ok(ReadOutcome {
                written: 0,
                complete: false,
            });
        };
        let n = (bytes.len() as u64).min(cap);
        sink.write_all(&bytes[..usize::try_from(n).unwrap()])
            .await?;
        Ok(ReadOutcome {
            written: n,
            complete: (bytes.len() as u64) <= cap,
        })
    }

    async fn list_own(&self) -> Result<Vec<SandboxName>, SandboxError> {
        let mut names: Vec<String> = self
            .home
            .boxes
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, b)| b.instance == self.instance)
            .map(|(k, _)| k.clone())
            .collect();
        names.sort();
        Ok(names
            .iter()
            .filter_map(|k| SandboxName::parse(k).ok())
            .collect())
    }
}

/// The fake's SSH side for one A instance.
pub struct FakeSsh {
    pub provider: Arc<FakeProvider>,
    /// Every set of keys written, in order (labels).
    pub writes: Mutex<Vec<Vec<String>>>,
    /// Server processes started.
    pub spawns: Arc<AtomicUsize>,
    /// Writing the authorised keys fails while this is set (a full disk).
    pub fail_write: AtomicBool,
    /// After this many more successful writes, every write fails *early*
    /// (the file is left as it was: the writer's other failure mode, a
    /// failure before it touched anything); `-1`: off.
    pub fail_after_writes: std::sync::atomic::AtomicI64,
    /// `host_key` fails while this is set.
    pub fail_host_key: AtomicBool,
}

impl FakeSsh {
    pub fn new(provider: Arc<FakeProvider>) -> Self {
        Self {
            provider,
            writes: Mutex::new(Vec::new()),
            spawns: Arc::new(AtomicUsize::new(0)),
            fail_write: AtomicBool::new(false),
            fail_after_writes: std::sync::atomic::AtomicI64::new(-1),
            fail_host_key: AtomicBool::new(false),
        }
    }

    /// This instance's keys (its part of the home's file).
    pub fn keys(&self) -> Vec<Ed25519PublicKey> {
        self.provider
            .home
            .parts
            .lock()
            .unwrap()
            .get(&self.provider.instance)
            .map(|v| v.iter().map(|k| k.key).collect())
            .unwrap_or_default()
    }

    /// As `ssh::write_authorized_keys_for` (the full set of live attempts).
    pub fn set_authorized_keys(&self, keys: &[AuthorizedKey]) -> Result<(), SandboxError> {
        let left = self.fail_after_writes.load(Ordering::SeqCst);
        if left == 0 {
            // Early: nothing was written, the old file stays.
            return Err(SandboxError::Io(std::io::Error::other(
                "keys file not written",
            )));
        }
        if left > 0 {
            self.fail_after_writes.fetch_sub(1, Ordering::SeqCst);
        }
        if self.fail_write.load(Ordering::SeqCst) {
            // As the real writer: a failed write drops the instance's whole
            // part, so none of its keys is in the file until it is written
            // again.
            self.provider
                .home
                .parts
                .lock()
                .unwrap()
                .remove(&self.provider.instance);
            return Err(SandboxError::Io(std::io::Error::other(
                "keys file not written",
            )));
        }
        self.provider
            .home
            .write_keys(&self.provider.instance, keys)?;
        self.writes
            .lock()
            .unwrap()
            .push(keys.iter().map(|k| k.label.clone()).collect());
        Ok(())
    }

    /// As `ssh::host_key`: fixed, for a sandbox that exists.
    pub async fn host_key(&self, name: &SandboxName) -> Result<Ed25519PublicKey, SandboxError> {
        if self.fail_host_key.load(Ordering::SeqCst) {
            return Err(no_sandbox(name.as_str()));
        }
        self.provider
            .state(name)
            .await?
            .ok_or_else(|| no_sandbox(name.as_str()))?;
        Ok(HOST_KEY.parse().unwrap())
    }

    pub fn server(&self, name: &SandboxName) -> Arc<dyn SshServer> {
        Arc::new(Cat {
            provider: Arc::clone(&self.provider),
            name: name.clone(),
            spawns: Arc::clone(&self.spawns),
        })
    }
}

/// `cat` as the SSH server, serving only a running sandbox.
struct Cat {
    provider: Arc<FakeProvider>,
    name: SandboxName,
    spawns: Arc<AtomicUsize>,
}

#[async_trait]
impl SshServer for Cat {
    async fn check(&self) -> Result<Boot, Refusal> {
        self.provider
            .ready(&self.name)
            .await
            .map_err(|e| Refusal::NotAllowed(e.to_string()))?;
        match self.provider.run_state(&self.name).await {
            Ok(Some(RunState {
                state: SandboxState::Running,
                boot,
            })) => Ok(boot),
            Ok(s) => Err(Refusal::NotRunning(s.map(|r| r.state))),
            Err(e) => Err(Refusal::StateUnknown(e.to_string())),
        }
    }

    async fn stop_sandbox(&self) -> Result<(), String> {
        self.provider
            .stop(&self.name)
            .await
            .map_err(|e| e.to_string())
    }

    fn spawn(&self) -> std::io::Result<ServerProcess> {
        let child = tokio::process::Command::new("cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        self.spawns.fetch_add(1, Ordering::SeqCst);
        ServerProcess::from_child(child)
    }
}

/// A keep-awake backend that counts live assertions.
#[derive(Default)]
pub struct FakePower {
    pub held: Arc<AtomicUsize>,
    pub taken: Arc<AtomicUsize>,
}

struct Held(Arc<AtomicUsize>);

impl power::Assertion for Held {
    fn is_alive(&mut self) -> bool {
        true
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl power::Backend for FakePower {
    fn support(&self) -> power::Support {
        power::Support::Supported
    }

    fn hold(&self, _reason: &str) -> Result<Box<dyn power::Assertion>, power::Error> {
        self.held.fetch_add(1, Ordering::SeqCst);
        self.taken.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(Held(Arc::clone(&self.held))))
    }
}
