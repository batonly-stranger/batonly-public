//! Where this computer's connector keeps its data (#387, D3): one lookup
//! for every program that looks for it from outside (the desktop app, the
//! CLI, a socket client), so they agree with each other and with the
//! connector.
//!
//! In order ([`find_connector`]):
//! 1. `$BATONLY_CONNECTOR_DIR`, when it is an absolute path (a relative one
//!    is ignored with a note: never taken from the caller's working folder).
//! 2. The data directory recorded in the installed service unit (the
//!    launchd plist on macOS, the systemd user unit on Linux, the record of
//!    the sign-in task on Windows), when it carries the connector's marker
//!    line and that
//!    folder holds a connector. A GUI app started from Finder or the Dock
//!    has none of the service's environment; the unit file is where a
//!    connector installed with its own folder is found. The systemd unit
//!    is looked for under `$XDG_CONFIG_HOME` as the caller has it, which a
//!    GUI app may not have as the installing terminal did.
//! 3. The folder a connector started with no `--data-dir` uses
//!    ([`device_dir::resolve_provider_root`]): `~/.config/batonly-provider`,
//!    or the old `~/.config/batonly` a connector set up there keeps.
//! 4. When that refuses (both hold a connector, or one can't be looked at):
//!    the one whose connector runs, else the only one that holds a
//!    connector, else, both holding one, [`DATA_DIR_AMBIGUOUS`].
//!
//! Between 2 and 3/4, a running connector wins: the unit's folder with its
//! service stopped gives way to a default folder whose connector runs
//! (one started in a terminal), noted as [`UNIT_DIR_NOT_RUNNING`].
//!
//! `$BATONLY_DATA_DIR` is not read: in the desktop app's environment it
//! names the app's own folder, and a connector service has its own copy in
//! its unit file (read in step 2).
//!
//! "A connector is set up here" has one meaning: its config or its task
//! store exists ([`device_dir::has_connector_state`], as the connector's
//! own default lookup counts it). Whether the pending approvals can be
//! read is a separate check, [`can_read_approvals`].
//!
//! Errors and notes are stable codes with named values (D6); the words
//! are the caller's.

use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};

use batonly_relay_client::device_dir::{self, DataDirError, ProviderRootSource};
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::service;

/// Both default folders hold a connector and none of them runs. Params:
/// `legacy_dir` (`~/.config/batonly`) and `provider_dir`
/// (`~/.config/batonly-provider`).
pub const DATA_DIR_AMBIGUOUS: &str = "data_dir_ambiguous";
/// Note: `$BATONLY_CONNECTOR_DIR` is not an absolute path and was ignored.
/// Param: `value`.
pub const CONNECTOR_DIR_NOT_ABSOLUTE: &str = "connector_dir_not_absolute";
/// Note: the installed unit's recorded folder is not an absolute path and
/// was ignored. Param: `dir`.
pub const UNIT_DIR_NOT_ABSOLUTE: &str = "unit_dir_not_absolute";
/// Note: the installed unit's recorded folder holds no connector, so the
/// default folders were looked at. Param: `dir`.
pub const UNIT_DIR_NOT_SET_UP: &str = "unit_dir_not_set_up";
/// Note: whether the installed unit's recorded folder holds a connector
/// can't be told (a folder on the way can't be looked at), so the default
/// folders were looked at. Param: `dir`.
pub const UNIT_DIR_UNREADABLE: &str = "unit_dir_unreadable";
/// Note: the installed unit's folder holds a connector that is not
/// running, and one in a default folder is: that one was taken. Param:
/// `dir` (the unit's).
pub const UNIT_DIR_NOT_RUNNING: &str = "unit_dir_not_running";

/// Most bytes of a unit file read for its marker line.
const UNIT_READ_LIMIT: u64 = 1024 * 1024;

/// Why the folder was chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// `$BATONLY_CONNECTOR_DIR`.
    Override,
    /// The installed service unit's recorded data directory.
    InstalledUnit,
    /// `~/.config/batonly-provider` (also on a fresh install).
    Default,
    /// The old `~/.config/batonly` a connector set up there keeps.
    Legacy,
}

/// A code with named values: a note on the lookup, or why it failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Coded {
    pub code: &'static str,
    pub params: Map<String, Value>,
}

impl Coded {
    fn new(code: &'static str, params: Value) -> Self {
        let params = match params {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        Self { code, params }
    }
}

/// Why no folder can be named: [`DATA_DIR_AMBIGUOUS`].
pub type DiscoveryError = Coded;

/// The connector's folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Found {
    /// Absolute, except as `$BATONLY_CONNECTOR_DIR` or the unit names it
    /// (both are checked to be absolute).
    pub dir: PathBuf,
    /// A connector is set up in it (its config or its task store exists).
    /// `false`: where one would be; nothing is there yet.
    pub set_up: bool,
    /// A connector runs on it now (never `true` when not set up).
    pub running: bool,
    pub source: Source,
    /// What was skipped on the way, oldest first.
    pub notes: Vec<Coded>,
}

/// Reads the data directory recorded in the installed unit under a home
/// (and `$XDG_CONFIG_HOME`, for a systemd user unit).
pub type UnitDataDirFn = Box<dyn Fn(&Path, Option<&Path>) -> Option<String>>;
/// Whether a connector is set up in a folder.
pub type HasStateFn = Box<dyn Fn(&Path) -> Result<bool, DataDirError>>;
/// Whether a connector runs on a folder.
pub type IsRunningFn = Box<dyn Fn(&Path) -> bool>;

/// What [`find_connector`] looks at, injectable for tests.
pub struct DiscoveryEnv {
    /// The user's home; `None`: none is known, and the system's temporary
    /// folder stands in, as for the connector
    /// ([`device_dir::DataDir::default_provider_root`]).
    pub home: Option<PathBuf>,
    /// `$BATONLY_CONNECTOR_DIR`.
    pub connector_dir_env: Option<OsString>,
    /// `$XDG_CONFIG_HOME`, where a systemd user unit is looked for (as the
    /// CLI's service commands read it). A GUI app may not have the value
    /// the terminal that installed the service had.
    pub xdg_config_home: Option<PathBuf>,
    /// The data directory recorded in the installed unit under this home
    /// (and `xdg_config_home`), if a unit with the connector's marker is
    /// there.
    pub unit_data_dir: UnitDataDirFn,
    /// Whether a connector is set up in a folder.
    pub has_state: HasStateFn,
    /// Whether a connector runs on a folder.
    pub is_running: IsRunningFn,
}

impl DiscoveryEnv {
    /// This process's: its home, `$BATONLY_CONNECTOR_DIR`, the unit for
    /// this user, and the real checks.
    #[must_use]
    pub fn from_process() -> Self {
        Self {
            home: device_dir::home_dir(),
            connector_dir_env: std::env::var_os("BATONLY_CONNECTOR_DIR"),
            xdg_config_home: std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
            unit_data_dir: Box::new(installed_unit_data_dir),
            has_state: Box::new(device_dir::has_connector_state),
            is_running: Box::new(crate::daemon::is_running),
        }
    }
}

/// The data directory recorded in the installed unit for this user under
/// `home` (and `xdg_config_home` on Linux, [`service::unit_path`]), if one
/// with the connector's marker line is there. `None` on a system without
/// a supported service manager.
#[must_use]
pub fn installed_unit_data_dir(home: &Path, xdg_config_home: Option<&Path>) -> Option<String> {
    let platform = service::Platform::current().ok()?;
    // Windows: the record is under the profile, not under a `HOME` that one
    // terminal sets.
    let profile = (platform == service::Platform::Windows)
        .then(service::service_home)
        .flatten();
    let home = profile.as_deref().unwrap_or(home);
    recorded_data_dir(&service::unit_path(platform, home, xdg_config_home))
}

/// The data directory in the marker line of the unit file at `unit`
/// ([`service::marker_data_dir`]), if it can be read and has one.
#[must_use]
pub fn recorded_data_dir(unit: &Path) -> Option<String> {
    let mut text = String::new();
    std::fs::File::open(unit)
        .ok()?
        .take(UNIT_READ_LIMIT)
        .read_to_string(&mut text)
        .ok()?;
    service::marker_data_dir(&text)
}

/// Whether the pending approvals can be read from `dir`: its task store
/// exists. A connector set up with only its config has none yet.
#[must_use]
pub fn can_read_approvals(dir: &Path) -> bool {
    device_dir::connector_tasks_path(dir).is_file()
}

/// Where this computer's connector keeps its data (see the module's
/// order).
///
/// # Errors
///
/// [`DATA_DIR_AMBIGUOUS`]: both default folders hold a connector and none
/// of them runs.
pub fn find_connector(env: &DiscoveryEnv) -> Result<Found, DiscoveryError> {
    let mut notes = Vec::new();
    let set_up = |d: &Path| (env.has_state)(d).unwrap_or(false);
    let found = |dir: PathBuf, source: Source, notes: Vec<Coded>| {
        let set_up = set_up(&dir);
        let running = set_up && (env.is_running)(&dir);
        Found {
            dir,
            set_up,
            running,
            source,
            notes,
        }
    };

    // 1. `$BATONLY_CONNECTOR_DIR`, absolute only.
    if let Some(v) = env.connector_dir_env.as_ref().filter(|v| !v.is_empty()) {
        let dir = PathBuf::from(v);
        if dir.is_absolute() {
            return Ok(found(dir, Source::Override, notes));
        }
        notes.push(Coded::new(
            CONNECTOR_DIR_NOT_ABSOLUTE,
            json!({"value": v.to_string_lossy()}),
        ));
    }

    // 2. The installed unit's recorded folder (a real home only: the unit
    // is under it).
    let mut unit = None;
    if let Some(home) = &env.home
        && let Some(recorded) = (env.unit_data_dir)(home, env.xdg_config_home.as_deref())
    {
        let dir = PathBuf::from(&recorded);
        let skipped = if dir.is_absolute() {
            match (env.has_state)(&dir) {
                Ok(true) => {
                    unit = Some(found(dir, Source::InstalledUnit, Vec::new()));
                    None
                }
                Ok(false) => Some(UNIT_DIR_NOT_SET_UP),
                // Not "no connector": it can't be told.
                Err(_) => Some(UNIT_DIR_UNREADABLE),
            }
        } else {
            Some(UNIT_DIR_NOT_ABSOLUTE)
        };
        if let Some(code) = skipped {
            notes.push(Coded::new(code, json!({"dir": recorded})));
        }
    }

    // 3 and 4. A running connector wins over a stopped one in the unit's
    // folder (the service stopped, one started in a terminal); otherwise
    // the unit's folder comes first.
    let defaults = default_found(env, &found);
    let mut f = match (unit, defaults) {
        (Some(u), Ok(d)) if !u.running && d.running => {
            notes.push(Coded::new(
                UNIT_DIR_NOT_RUNNING,
                json!({"dir": u.dir.to_string_lossy()}),
            ));
            d
        }
        (Some(u), _) => u,
        (None, d) => d?,
    };
    f.notes = notes;
    Ok(f)
}

/// Steps 3 and 4: the default folders, as a connector started with no
/// `--data-dir` picks one, then the fallback when that refuses.
fn default_found(
    env: &DiscoveryEnv,
    found: &impl Fn(PathBuf, Source, Vec<Coded>) -> Found,
) -> Result<Found, DiscoveryError> {
    let set_up = |d: &Path| (env.has_state)(d).unwrap_or(false);
    // The caller's `$BATONLY_DATA_DIR` is not passed: for the desktop app
    // it names the app's own folder.
    let home = env.home.clone().unwrap_or_else(std::env::temp_dir);
    if let Ok(p) = device_dir::resolve_provider_root(None, &home, &env.has_state) {
        let source = match p.source {
            ProviderRootSource::Legacy => Source::Legacy,
            ProviderRootSource::Provider | ProviderRootSource::Override => Source::Default,
        };
        return Ok(found(p.root, source, Vec::new()));
    }

    // Refused: both hold a connector, or one can't be looked at. A
    // connector service runs anyway (its folder is in its unit): a folder
    // whose connector runs is that one.
    let absolute = |p: PathBuf| std::path::absolute(&p).unwrap_or(p);
    let provider = absolute(device_dir::provider_dir_under(&home));
    let legacy = absolute(home.join(".config").join("batonly"));
    let held: Vec<(PathBuf, Source)> = [
        (provider.clone(), Source::Default),
        (legacy.clone(), Source::Legacy),
    ]
    .into_iter()
    .filter(|(d, _)| set_up(d))
    .collect();
    if let Some((d, source)) = held.iter().find(|(d, _)| (env.is_running)(d)) {
        return Ok(found(d.clone(), *source, Vec::new()));
    }
    match held.len() {
        // Neither can be told to hold one: where a fresh one would be.
        0 => Ok(found(provider, Source::Default, Vec::new())),
        1 => {
            let (d, source) = held
                .into_iter()
                .next()
                .unwrap_or((provider, Source::Default));
            Ok(found(d, source, Vec::new()))
        }
        _ => Err(Coded::new(
            DATA_DIR_AMBIGUOUS,
            json!({
                "legacy_dir": legacy.to_string_lossy(),
                "provider_dir": provider.to_string_lossy(),
            }),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A connector's task store in `dir`.
    fn store_in(dir: &Path) {
        std::fs::create_dir_all(dir.join("connector")).unwrap();
        std::fs::write(device_dir::connector_tasks_path(dir), b"").unwrap();
    }

    /// A connector's config (no task store) in `dir`.
    fn config_in(dir: &Path) {
        std::fs::create_dir_all(dir.join("connector")).unwrap();
        std::fs::write(device_dir::connector_config_path(dir), b"").unwrap();
    }

    /// The real checks on files, with `home`, no unit and nothing running.
    fn env_at(home: &Path) -> DiscoveryEnv {
        DiscoveryEnv {
            home: Some(home.to_path_buf()),
            connector_dir_env: None,
            xdg_config_home: None,
            unit_data_dir: Box::new(|_, _| None),
            has_state: Box::new(device_dir::has_connector_state),
            is_running: Box::new(|_| false),
        }
    }

    fn legacy(home: &Path) -> PathBuf {
        home.join(".config").join("batonly")
    }

    #[test]
    fn nothing_set_up_names_the_default_folder_and_asks_nothing_runs() {
        let home = tempfile::tempdir().unwrap();
        let mut env = env_at(home.path());
        env.is_running = Box::new(|_| panic!("no connector to ask"));
        let f = find_connector(&env).unwrap();
        assert_eq!(f.dir, device_dir::provider_dir_under(home.path()));
        assert_eq!(f.source, Source::Default);
        assert!(!f.set_up && !f.running && f.notes.is_empty(), "{f:?}");
    }

    #[test]
    fn the_default_folders_are_the_resolvers_and_either_meaning_of_set_up_counts() {
        let home = tempfile::tempdir().unwrap();
        // The old root, with only a config: the connector's own rule.
        config_in(&legacy(home.path()));
        for running in [false, true] {
            let mut env = env_at(home.path());
            env.is_running = Box::new(move |_| running);
            let f = find_connector(&env).unwrap();
            assert_eq!(
                (f.dir.as_path(), f.source, f.set_up, f.running),
                (legacy(home.path()).as_path(), Source::Legacy, true, running)
            );
            // Set up, but no task store yet: nothing to read.
            assert!(!can_read_approvals(&f.dir));
        }
        let home = tempfile::tempdir().unwrap();
        let provider = device_dir::provider_dir_under(home.path());
        store_in(&provider);
        let f = find_connector(&env_at(home.path())).unwrap();
        assert_eq!(
            (f.dir.as_path(), f.source),
            (provider.as_path(), Source::Default)
        );
        assert!(f.set_up && can_read_approvals(&f.dir));
    }

    #[test]
    fn an_absolute_connector_dir_comes_first_and_a_relative_one_is_ignored() {
        let home = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        store_in(other.path());
        let unit_dir = tempfile::tempdir().unwrap();
        store_in(unit_dir.path());
        store_in(&device_dir::provider_dir_under(home.path()));
        let recorded = unit_dir.path().to_string_lossy().into_owned();
        let mut env = env_at(home.path());
        env.unit_data_dir = Box::new(move |_, _| Some(recorded.clone()));
        env.connector_dir_env = Some(other.path().as_os_str().to_owned());
        let f = find_connector(&env).unwrap();
        assert_eq!(
            (f.dir.as_path(), f.source),
            (other.path(), Source::Override)
        );
        assert!(f.set_up);
        // An absolute one is used even with nothing set up there.
        let empty = tempfile::tempdir().unwrap();
        env.connector_dir_env = Some(empty.path().as_os_str().to_owned());
        let f = find_connector(&env).unwrap();
        assert_eq!((f.dir.as_path(), f.set_up), (empty.path(), false));
        // A relative one: never under the working folder; noted, and the
        // next source (the unit) is used.
        env.connector_dir_env = Some("connector-here".into());
        let f = find_connector(&env).unwrap();
        assert_eq!(
            (f.dir.as_path(), f.source),
            (unit_dir.path(), Source::InstalledUnit)
        );
        assert_eq!(f.notes.len(), 1);
        assert_eq!(f.notes[0].code, CONNECTOR_DIR_NOT_ABSOLUTE);
        assert_eq!(f.notes[0].params["value"], "connector-here");
        // Empty: as if not set.
        env.connector_dir_env = Some(OsString::new());
        let f = find_connector(&env).unwrap();
        assert!(f.notes.is_empty() && f.source == Source::InstalledUnit);
    }

    #[test]
    fn the_installed_units_recorded_folder_comes_before_the_default_ones() {
        let home = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        store_in(elsewhere.path());
        store_in(&device_dir::provider_dir_under(home.path()));
        // A real unit as `batonly connector service install` writes it.
        // Absolute on every platform (a Unix path is not on Windows).
        let spec = service::ServiceSpec::new(
            home.path().join("bin").join("batonly"),
            elsewhere.path().to_path_buf(),
            Vec::new(),
        )
        .unwrap();
        for platform in [service::Platform::Launchd, service::Platform::Systemd] {
            let unit = service::unit_path(platform, home.path(), None);
            std::fs::create_dir_all(unit.parent().unwrap()).unwrap();
            std::fs::write(&unit, spec.render(platform)).unwrap();
            let asked = std::sync::Arc::new(std::sync::Mutex::new(None));
            let seen = std::sync::Arc::clone(&asked);
            let mut env = env_at(home.path());
            env.unit_data_dir = Box::new(move |h: &Path, xdg: Option<&Path>| {
                *seen.lock().unwrap() = Some((h.to_path_buf(), xdg.map(Path::to_path_buf)));
                recorded_data_dir(&unit)
            });
            let xdg = home.path().join("xdg");
            env.xdg_config_home = Some(xdg.clone());
            env.is_running = Box::new(|_| true);
            let f = find_connector(&env).unwrap();
            assert_eq!(
                (f.dir.as_path(), f.source, f.set_up, f.running),
                (elsewhere.path(), Source::InstalledUnit, true, true)
            );
            // The unit is looked for with the caller's home and `$XDG_CONFIG_HOME`.
            assert_eq!(
                asked.lock().unwrap().clone(),
                Some((home.path().to_path_buf(), Some(xdg)))
            );
        }
        // A unit without the marker is not the connector's.
        let foreign = home.path().join("foreign.plist");
        std::fs::write(&foreign, "<plist><dict></dict></plist>").unwrap();
        assert_eq!(recorded_data_dir(&foreign), None);
        assert_eq!(recorded_data_dir(&home.path().join("missing")), None);
    }

    #[test]
    fn a_unit_folder_with_no_connector_or_a_relative_one_is_noted_and_skipped() {
        let home = tempfile::tempdir().unwrap();
        let provider = device_dir::provider_dir_under(home.path());
        store_in(&provider);
        let stale = tempfile::tempdir().unwrap();
        let recorded = stale.path().to_string_lossy().into_owned();
        let mut env = env_at(home.path());
        let r = recorded.clone();
        env.unit_data_dir = Box::new(move |_, _| Some(r.clone()));
        let f = find_connector(&env).unwrap();
        assert_eq!(
            (f.dir.as_path(), f.source),
            (provider.as_path(), Source::Default)
        );
        assert_eq!(f.notes[0].code, UNIT_DIR_NOT_SET_UP);
        assert_eq!(f.notes[0].params["dir"], recorded.as_str());
        env.unit_data_dir = Box::new(|_, _| Some("rel/dir".into()));
        let f = find_connector(&env).unwrap();
        assert_eq!(f.source, Source::Default);
        assert_eq!(f.notes[0].code, UNIT_DIR_NOT_ABSOLUTE);
    }

    #[test]
    fn both_default_folders_set_up_the_running_one_wins_else_a_code() {
        let home = tempfile::tempdir().unwrap();
        let old = legacy(home.path());
        let new = device_dir::provider_dir_under(home.path());
        // One by its config, one by its task store: both count.
        config_in(&old);
        store_in(&new);
        for (runs, source) in [(&old, Source::Legacy), (&new, Source::Default)] {
            let runs = runs.clone();
            let mut env = env_at(home.path());
            env.is_running = Box::new(move |d: &Path| d == runs);
            let f = find_connector(&env).unwrap();
            assert_eq!((f.source, f.running), (source, true));
        }
        let e = find_connector(&env_at(home.path())).unwrap_err();
        assert_eq!(e.code, DATA_DIR_AMBIGUOUS);
        assert_eq!(e.params["legacy_dir"], old.to_string_lossy().as_ref());
        assert_eq!(e.params["provider_dir"], new.to_string_lossy().as_ref());
        assert_eq!(
            serde_json::to_value(&e).unwrap()["code"],
            "data_dir_ambiguous"
        );
    }

    #[test]
    fn a_refused_lookup_with_one_readable_connector_uses_it() {
        let home = tempfile::tempdir().unwrap();
        let new = device_dir::provider_dir_under(home.path());
        store_in(&new);
        let old = legacy(home.path());
        let mut env = env_at(home.path());
        // The old root can't be looked at: the resolver refuses.
        let o = old.clone();
        env.has_state = Box::new(move |d: &Path| {
            if d == o {
                Err(DataDirError("cannot look".into()))
            } else {
                device_dir::has_connector_state(d)
            }
        });
        let f = find_connector(&env).unwrap();
        assert_eq!(
            (f.dir.as_path(), f.source, f.set_up),
            (new.as_path(), Source::Default, true)
        );
        // Nothing that can be told to hold one: where a fresh one would be.
        std::fs::remove_dir_all(&new).unwrap();
        let f = find_connector(&env).unwrap();
        assert_eq!((f.dir.as_path(), f.set_up), (new.as_path(), false));
    }

    #[test]
    fn no_home_falls_back_to_the_temporary_folder_as_the_connector_does() {
        let env = DiscoveryEnv {
            home: None,
            connector_dir_env: None,
            xdg_config_home: None,
            unit_data_dir: Box::new(|_, _| panic!("no home: no unit to read")),
            has_state: Box::new(|_| Ok(false)),
            is_running: Box::new(|_| panic!("nothing set up")),
        };
        let f = find_connector(&env).unwrap();
        let want =
            std::path::absolute(device_dir::provider_dir_under(&std::env::temp_dir())).unwrap();
        assert_eq!((f.dir, f.source, f.set_up), (want, Source::Default, false));
    }

    #[test]
    fn a_running_default_connector_wins_over_a_stopped_unit_folder() {
        let home = tempfile::tempdir().unwrap();
        let provider = device_dir::provider_dir_under(home.path());
        store_in(&provider);
        let unit_dir = tempfile::tempdir().unwrap();
        store_in(unit_dir.path());
        let recorded = unit_dir.path().to_string_lossy().into_owned();
        let r = recorded.clone();
        let mut env = env_at(home.path());
        env.unit_data_dir = Box::new(move |_, _| Some(r.clone()));
        // Neither runs: the unit's folder, by the order.
        let f = find_connector(&env).unwrap();
        assert_eq!(
            (f.dir.as_path(), f.source),
            (unit_dir.path(), Source::InstalledUnit)
        );
        assert!(f.notes.is_empty(), "{f:?}");
        // The default one runs, the unit's doesn't: the running one, noted.
        let p = provider.clone();
        env.is_running = Box::new(move |d: &Path| d == p);
        let f = find_connector(&env).unwrap();
        assert_eq!(
            (f.dir.as_path(), f.source, f.running),
            (provider.as_path(), Source::Default, true)
        );
        assert_eq!(f.notes.len(), 1);
        assert_eq!(f.notes[0].code, UNIT_DIR_NOT_RUNNING);
        assert_eq!(f.notes[0].params["dir"], recorded.as_str());
        // Both run: the unit's folder.
        env.is_running = Box::new(|_| true);
        let f = find_connector(&env).unwrap();
        assert_eq!(f.source, Source::InstalledUnit);
        // The defaults are ambiguous: the unit's folder still names it.
        config_in(&legacy(home.path()));
        env.is_running = Box::new(|_| false);
        let f = find_connector(&env).unwrap();
        assert_eq!(f.source, Source::InstalledUnit);
    }

    #[test]
    fn a_unit_folder_that_cannot_be_looked_at_is_noted_as_unreadable() {
        let home = tempfile::tempdir().unwrap();
        let unit_dir = tempfile::tempdir().unwrap();
        let recorded = unit_dir.path().to_string_lossy().into_owned();
        let r = recorded.clone();
        let u = unit_dir.path().to_path_buf();
        let mut env = env_at(home.path());
        env.unit_data_dir = Box::new(move |_, _| Some(r.clone()));
        env.has_state = Box::new(move |d: &Path| {
            if d == u {
                Err(DataDirError("cannot look".into()))
            } else {
                device_dir::has_connector_state(d)
            }
        });
        let f = find_connector(&env).unwrap();
        assert_eq!(f.source, Source::Default);
        assert_eq!(f.notes.len(), 1);
        assert_eq!(f.notes[0].code, UNIT_DIR_UNREADABLE);
        assert_eq!(f.notes[0].params["dir"], recorded.as_str());
    }
}
