//! Starting A's Mode 3 orchestrator for the app (spec § 6, PR 4a): the
//! sandbox backend on this machine, A's instance on its home, the key store
//! and the pieces [`super::host::HostConfig`] wants.
//!
//! **Order** (mode3.md § 4.1; the instance registry of `batonly-sandbox`):
//!
//! 1. The platform runs sandboxes ([`super::approval::host_platform`]) and
//!    `msb` is found; otherwise Mode 3 is off, with the reason.
//! 2. This data directory's instance is **registered on the home before the
//!    provider is started** (and so before the first write of the
//!    authorised keys): a running instance is never forgotten by another.
//!    `Busy` means another process of this data directory runs the
//!    instance; the caller tries again later.
//! 3. The provider starts for the instance (it repairs the merged keys
//!    file), then [`super::tidy_instances`] forgets instances that are gone
//!    and drops the keys of idle ones.
//! 4. The orchestrator starts, with the requester reached over the mail
//!    channel ([`super::mail`]).

use std::path::PathBuf;
use std::sync::Arc;

use batonly_sandbox::msb::{MsbHome, MsbProvider, Registration, register_instance};
use batonly_sandbox::{SandboxError, SandboxProvider};
use ed25519_dalek::SigningKey;
use tokio::sync::mpsc;

use super::host::{HostConfig, HostTimers, Mail, Mode3Event, Mode3Host, MsbSsh, PairReader};
use super::secrets::StreamSecrets;
use super::tunnel_end::TunnelLimits;
use crate::power::KeepAwake;
use crate::store::Store;

/// Why Mode 3 isn't running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Off {
    /// This machine can't run it (no sandbox platform, no `msb`, a home
    /// that doesn't work): not tried again soon. The text is for the log.
    Unavailable(String),
    /// Another process runs this data directory's instance: tried again.
    Busy,
    /// Something failed that may pass: tried again.
    Failed(String),
}

/// A running orchestrator and what keeps it registered.
pub struct Wiring {
    pub host: Mode3Host,
    pub events: mpsc::UnboundedReceiver<Mode3Event>,
    _registration: Option<Registration>,
}

impl std::fmt::Debug for Wiring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Wiring")
    }
}

impl Wiring {
    /// A wiring with nothing behind it, for tests.
    #[cfg(test)]
    pub(crate) fn fake(host: Mode3Host, events: mpsc::UnboundedReceiver<Mode3Event>) -> Self {
        Self {
            host,
            events,
            _registration: None,
        }
    }
}

/// Where `msb` is: `BATONLY_MSB` (a path), else the first `msb` on `PATH`.
#[must_use]
pub fn find_msb() -> Option<PathBuf> {
    find_msb_in(std::env::var_os("BATONLY_MSB"), std::env::var_os("PATH"))
}

/// [`find_msb`] for the given values. Only absolute `PATH` entries count: a
/// relative one would mean whatever the working directory holds.
fn find_msb_in(
    var: Option<std::ffi::OsString>,
    path: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    if let Some(p) = var {
        let p = PathBuf::from(p);
        return p.is_file().then_some(p);
    }
    let name = if cfg!(windows) { "msb.exe" } else { "msb" };
    std::env::split_paths(&path?)
        .filter(|d| d.is_absolute())
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// What [`start`] takes (owned: it runs as a task of its own).
pub struct StartArgs {
    pub data_dir: PathBuf,
    pub key: SigningKey,
    pub store: Arc<Store>,
    pub mail: Arc<dyn Mail>,
    pub pair_reader: Option<PairReader>,
    pub results_base: Option<PathBuf>,
}

/// Starts the orchestrator.
///
/// # Errors
///
/// [`Off`] says why not.
pub async fn start(args: StartArgs) -> Result<Wiring, Off> {
    let StartArgs {
        data_dir,
        key,
        store,
        mail,
        pair_reader,
        results_base,
    } = args;
    let data_dir = data_dir.as_path();
    if super::approval::host_platform().is_none() {
        return Err(Off::Unavailable(
            "this computer has no sandbox platform".into(),
        ));
    }
    let msb = find_msb().ok_or_else(|| Off::Unavailable("msb was not found".into()))?;
    let home = MsbHome::default_for_user().map_err(|e| Off::Unavailable(e.to_string()))?;
    let instance =
        super::instance_id(data_dir).map_err(|e| Off::Failed(format!("instance id: {e}")))?;
    // Registered before anything of the home is written (the keys included).
    let registration = match register_instance(&home, &instance, data_dir) {
        Ok(r) => r,
        Err(SandboxError::Busy(_)) => return Err(Off::Busy),
        Err(e) => return Err(Off::Failed(format!("registering the instance: {e}"))),
    };
    let provider = Arc::new(
        MsbProvider::start_for(msb, home.clone(), Some(&instance))
            .await
            .map_err(|e| match e {
                SandboxError::Unavailable(m) => Off::Unavailable(m),
                e => Off::Failed(e.to_string()),
            })?,
    );
    super::tidy_instances(&provider, &home, &instance).await;
    let key_store = batonly_relay_client::device_dir::DataDir::new(data_dir)
        .key_store()
        .map_err(|e| Off::Failed(format!("key store: {e}")))?;
    let (tx, events) = mpsc::unbounded_channel();
    let host = Mode3Host::start(
        HostConfig {
            provider: Arc::clone(&provider) as Arc<dyn SandboxProvider>,
            ssh: Arc::new(MsbSsh(provider)),
            keep_awake: KeepAwake::system(),
            secrets: StreamSecrets::new(Arc::new(key_store)),
            store,
            mail,
            pair_reader,
            key,
            data_root: data_dir.to_path_buf(),
            results_base,
            timing: batonly_relay_client::stream::Timing::default(),
            tunnel_limits: TunnelLimits::default(),
            timers: HostTimers::default(),
        },
        tx,
    );
    Ok(Wiring {
        host,
        events,
        _registration: Some(registration),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::path::Path;

    fn exe(dir: &Path) -> PathBuf {
        let p = dir.join(if cfg!(windows) { "msb.exe" } else { "msb" });
        std::fs::write(&p, b"x").unwrap();
        p
    }

    #[test]
    fn the_variable_names_the_file_and_is_never_second_guessed() {
        let d = tempfile::tempdir().unwrap();
        let on_path = exe(d.path());
        let path = std::env::join_paths([d.path()]).unwrap();
        // The variable wins; a missing file is "not found", not a fall
        // back to PATH.
        let missing = OsString::from(d.path().join("nope"));
        assert_eq!(find_msb_in(Some(missing), Some(path.clone())), None);
        let named = OsString::from(&on_path);
        assert_eq!(find_msb_in(Some(named), None), Some(on_path.clone()));
        assert_eq!(find_msb_in(None, Some(path)), Some(on_path));
        assert_eq!(find_msb_in(None, None), None);
    }

    #[test]
    fn a_relative_path_entry_is_not_searched() {
        let d = tempfile::tempdir().unwrap();
        exe(d.path());
        // Relative to the working directory, which anything may be: skipped.
        let rel = OsString::from("some/relative/dir");
        assert_eq!(find_msb_in(None, Some(rel)), None);
    }

    /// A fake host and wiring are what the worker tests start from.
    #[tokio::test]
    async fn a_fake_wiring_hands_over_what_the_host_is_told() {
        let (host, mut probe) = Mode3Host::probe();
        let (_tx, events) = mpsc::unbounded_channel();
        let w = Wiring::fake(host, events);
        assert_eq!(probe.told(), 0);
        w.host.set_relay(None);
        assert_eq!(probe.told(), 1);
        assert_eq!(probe.relay(), None);
    }
}
