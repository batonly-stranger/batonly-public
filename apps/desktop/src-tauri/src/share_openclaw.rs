//! The OpenClaw program the setup screen found on macOS (#1351), kept here
//! on the Rust side (the web view never gets a path) until the setup
//! writes it: checked again then, and written as `openclaw_bin` (and, for
//! an `env node` script, `node_bin`), so a start uses only what was
//! checked. Elsewhere nothing is kept: the program is looked for on `PATH`,
//! as before.

use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};

use batonly_connector::daemon;

use crate::billing::IpcError;
use crate::share_setup::code;

/// The program and Node the last search offered (usable ones only).
type Found = Option<(PathBuf, Option<PathBuf>)>;

/// What the last search offered, kept until the setup writes it. The app
/// has one ([`crate::share_setup::Kept::app`]); each test makes its own
/// (#1374).
#[derive(Default)]
pub(crate) struct Offered(Mutex<Found>);

impl Offered {
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(None))
    }
}

/// Keep what a search offered: an OpenClaw it may share (no problem, a
/// version it serves), else nothing.
pub(crate) fn remember(offered: &Offered, found: &daemon::detect::Detected) {
    use daemon::detect::Verdict;
    let usable = found.openclaw.as_ref().and_then(|o| {
        let ok = o.problem.is_none()
            && matches!(o.verdict, Verdict::Reviewed | Verdict::UncheckedAllowed);
        ok.then(|| o.program_path.clone().map(|p| (p, o.node_path.clone())))
            .flatten()
    });
    *offered.0.lock().unwrap_or_else(PoisonError::into_inner) = usable;
}

/// What the setup writes: the program the search offered and its Node,
/// checked again now as a new find. `None`: nothing was offered (the setup
/// is written without them, and the program is looked for on `PATH`, as
/// before).
///
/// # Errors
///
/// [`code::OPENCLAW_CHANGED`]: what was offered no longer passes (gone,
/// changed, or no usable Node any more): the person looks again.
pub(crate) async fn setup_paths(offered: &Offered) -> Result<Found, IpcError> {
    let offered = offered
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    setup_paths_of(offered).await
}

/// [`setup_paths`] for what was offered (tests give their own).
async fn setup_paths_of(offered: Found) -> Result<Found, IpcError> {
    let Some((program, node)) = offered else {
        return Ok(None);
    };
    tauri::async_runtime::spawn_blocking(move || still_passes(&program, node.as_deref()))
        .await
        .map_err(|_| IpcError::new(code::INTERNAL))?
        .map(Some)
        .ok_or_else(|| IpcError::new(code::OPENCLAW_CHANGED))
}

/// The offered program and Node.js, judged again as a new find: `None`
/// when they no longer pass, or another Node.js would be taken now.
#[cfg(target_os = "macos")]
fn still_passes(
    program: &std::path::Path,
    node: Option<&std::path::Path>,
) -> Option<(PathBuf, Option<PathBuf>)> {
    let home = std::env::home_dir();
    let (_, node_dirs) = daemon::detect::usual_openclaw_places(home.as_deref());
    let path = std::env::var_os("PATH");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let judged = daemon::openclaw_search::judge(
        program,
        path.as_deref(),
        &node_dirs,
        &std::env::temp_dir(),
        deadline,
    );
    (judged.issue.is_none() && judged.node.as_deref() == node)
        .then_some((judged.program, judged.node))
}

/// Off macOS nothing is offered ([`remember`] keeps none), so nothing passes.
#[cfg(not(target_os = "macos"))]
fn still_passes(
    _program: &std::path::Path,
    _node: Option<&std::path::Path>,
) -> Option<(PathBuf, Option<PathBuf>)> {
    None
}

/// What a start of the saved OpenClaw setup would find now (#1351), for
/// the main window's line: codes only, never a path.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct SavedState {
    /// The setup is an OpenClaw one, on a Mac.
    pub openclaw: bool,
    /// `None`: nothing to say. Else the `OpenClaw program` check's
    /// `problem` code ([`daemon::doctor::openclaw_problem`]).
    pub problem: Option<&'static str>,
    /// A start refuses it (else a warning).
    pub refused: bool,
}

const NOTHING: SavedState = SavedState {
    openclaw: false,
    problem: None,
    refused: false,
};

/// [`SavedState`] for the setup at `config` whose sharing part looks
/// things up on `path_env`: the program and Node it names, or finds there,
/// as a start judges them ([`openclaw::program::resolve`]: the check reads,
/// it runs nothing).
#[cfg(target_os = "macos")]
fn saved_state(
    config: &std::path::Path,
    path_env: Option<&std::ffi::OsStr>,
    scratch: &std::path::Path,
) -> SavedState {
    use batonly_connector::runtime::openclaw::program;
    use daemon::doctor::openclaw_problem;
    let Ok(daemon::RuntimeConfig::Openclaw {
        openclaw_bin,
        node_bin,
        ..
    }) = daemon::ConnectorConfig::load(config).map(|c| c.runtime)
    else {
        return NOTHING;
    };
    let refused = |code: &str| SavedState {
        openclaw: true,
        problem: Some(openclaw_problem(code).unwrap_or("cannot_tell")),
        refused: true,
    };
    // `node_bin` without `openclaw_bin`, or not absolute: a start refuses it.
    if node_bin.is_some()
        && (openclaw_bin.is_none()
            || !node_bin
                .as_deref()
                .is_some_and(std::path::Path::is_absolute))
    {
        return refused("openclaw_program_cannot_tell");
    }
    let bin = openclaw_bin.map(|b| {
        if b.is_relative() && b.components().count() > 1 {
            std::path::absolute(&b).unwrap_or(b)
        } else {
            b
        }
    });
    match program::resolve(bin.as_deref(), node_bin.as_deref(), path_env, scratch) {
        Err(r) => refused(&r.code()),
        Ok(Some(program::Start {
            warning: Some(w), ..
        })) => SavedState {
            openclaw: true,
            problem: openclaw_problem(&format!("openclaw_{}", w.problem.code())),
            refused: false,
        },
        Ok(_) => SavedState {
            openclaw: true,
            problem: None,
            refused: false,
        },
    }
}

/// [`SavedState`] for this computer's setup, if it is set up.
#[cfg(target_os = "macos")]
fn state_now() -> SavedState {
    match crate::share_setup::locate().ok().filter(|p| p.set_up) {
        None => NOTHING,
        Some(place) => saved_state(
            &daemon::config_path(&place.dir),
            crate::share_hermes::sharing_path(&place.dir).as_deref(),
            &daemon::connector_dir(&place.dir),
        ),
    }
}

/// Off macOS there is nothing to say.
#[cfg(not(target_os = "macos"))]
fn state_now() -> SavedState {
    NOTHING
}

/// The last answer and when it was made.
fn last() -> &'static Mutex<Option<(std::time::Instant, SavedState)>> {
    static LAST: std::sync::OnceLock<Mutex<Option<(std::time::Instant, SavedState)>>> =
        std::sync::OnceLock::new();
    LAST.get_or_init(Mutex::default)
}

/// How often the saved program is checked at most.
const EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// The saved OpenClaw setup as a start would find it now (#1351, macOS;
/// elsewhere nothing): `{openclaw, problem, refused}`. Checked at most once
/// a minute, off the main thread; the check reads and runs nothing.
#[tauri::command]
pub async fn share_openclaw_saved(app: tauri::AppHandle) -> Result<serde_json::Value, IpcError> {
    crate::terms::require(&app)?;
    {
        let l = last().lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((at, s)) = l.as_ref()
            && at.elapsed() < EVERY
        {
            return serde_json::to_value(s).map_err(|_| IpcError::new(code::INTERNAL));
        }
    }
    let answer = tauri::async_runtime::spawn_blocking(state_now)
        .await
        .map_err(|_| IpcError::new(code::INTERNAL))?;
    *last().lock().unwrap_or_else(PoisonError::into_inner) =
        Some((std::time::Instant::now(), answer.clone()));
    serde_json::to_value(answer).map_err(|_| IpcError::new(code::INTERNAL))
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use super::*;

    fn exe(p: &Path, text: &str, mode: u32) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// What the screen offered is written only if it still passes now, with
    /// the same Node; anything else is refused, and nothing offered is
    /// nothing written.
    #[test]
    fn the_offered_program_is_checked_again_before_it_is_written() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let root = std::fs::canonicalize(d.path()).unwrap();
        let pkg = root.join("lib/node_modules/openclaw");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(pkg.join("package.json"), r#"{"name":"openclaw"}"#).unwrap();
        exe(&pkg.join("openclaw.mjs"), "#!/usr/bin/env node\n", 0o755);
        let bin = root.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(pkg.join("openclaw.mjs"), bin.join("openclaw")).unwrap();
        exe(&bin.join("node"), "", 0o755);
        let program = bin.join("openclaw");
        let node = bin.join("node");

        assert_eq!(rt.block_on(setup_paths_of(None)).unwrap(), None);

        let offered = Some((program.clone(), Some(node.clone())));
        assert_eq!(
            rt.block_on(setup_paths_of(offered.clone())).unwrap(),
            Some((program.clone(), Some(node.clone())))
        );

        // The Node can now be changed by anyone: refused, not replaced.
        std::fs::set_permissions(&node, std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = rt.block_on(setup_paths_of(offered)).unwrap_err();
        assert_eq!(
            serde_json::to_value(e).unwrap()["code"],
            code::OPENCLAW_CHANGED
        );
        std::fs::set_permissions(&node, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Gone.
        let e = rt
            .block_on(setup_paths_of(Some((root.join("gone/openclaw"), None))))
            .unwrap_err();
        assert_eq!(
            serde_json::to_value(e).unwrap()["code"],
            code::OPENCLAW_CHANGED
        );
    }

    /// The main window's line: what a start would do with the saved setup,
    /// as codes; the named paths are the only ones used.
    #[test]
    fn the_saved_setup_is_judged_as_a_start_judges_it() {
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let root = std::fs::canonicalize(d.path()).unwrap();
        let pkg = root.join("lib/node_modules/openclaw");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(pkg.join("package.json"), "{}").unwrap();
        exe(&pkg.join("openclaw.mjs"), "#!/usr/bin/env node\n", 0o755);
        let bin = root.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(pkg.join("openclaw.mjs"), bin.join("openclaw")).unwrap();
        exe(&bin.join("node"), "", 0o755);
        let config = root.join("connector.toml");
        let write = |extra: &str| {
            std::fs::write(
                &config,
                format!("[runtime]\nkind = \"openclaw\"\ngateway_url = \"http://127.0.0.1:1\"\nconfig_path = \"/x/openclaw.json\"\n{extra}[[agents]]\nid = \"research\"\n"),
            )
            .unwrap();
        };
        let named = format!(
            "openclaw_bin = {:?}\nnode_bin = {:?}\n",
            bin.join("openclaw"),
            bin.join("node")
        );
        write(&named);
        let ok = saved_state(&config, None, &root);
        assert_eq!(
            ok,
            SavedState {
                openclaw: true,
                problem: None,
                refused: false
            }
        );
        std::fs::set_permissions(bin.join("node"), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            saved_state(&config, None, &root),
            SavedState {
                openclaw: true,
                problem: Some("anyone_can_change"),
                refused: true
            }
        );
        std::fs::remove_file(bin.join("node")).unwrap();
        assert_eq!(
            saved_state(&config, Some(bin.as_os_str()), &root),
            SavedState {
                openclaw: true,
                problem: Some("node_missing"),
                refused: true
            },
            "never another Node, even one on the PATH"
        );
        // No paths named: what the sharing part's PATH gives, as before.
        write("");
        assert_eq!(
            saved_state(&config, Some(std::ffi::OsStr::new("/nowhere")), &root).problem,
            None
        );
        exe(&bin.join("node"), "", 0o755);
        let found = saved_state(&config, Some(bin.as_os_str()), &root);
        assert!(found.openclaw && !found.refused, "{found:?}");
        // Not an OpenClaw setup.
        std::fs::write(
            &config,
            "[runtime]\nkind = \"hermes\"\n[[agents]]\nid = \"a\"\n",
        )
        .unwrap();
        assert_eq!(saved_state(&config, None, &root), NOTHING);
    }
}
