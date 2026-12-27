//! The Hermes program the person chooses (#1342, PR B): in the setup's list
//! of what the search found, or in the system's file window; and later in
//! Settings, or from the warning about the saved one.
//!
//! The web view never sends a path. It sends the index of a row of the last
//! search, or asks for the file window, which runs here. Each choice is
//! checked as a NEW program (`daemon::detect::judge_chosen`: the trust check
//! first, nothing run when it refuses, then its version) before it is kept,
//! and again right before it is written. The setup writes it in the file it
//! creates (`share_setup::create`); Settings writes the one key with the
//! connector's config writer (`daemon::set_hermes_bin`), after asking when
//! sharing is on (a restart stops the tasks that run), and starts sharing
//! again when it was on, or was stopped by the program now replaced.
//!
//! Folders go to the person's own screen only: nothing here logs, prints or
//! sends one anywhere else (a test checks the source).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use batonly_connector::daemon;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tauri::{AppHandle, Manager as _, State as Managed};

use crate::approvals::Approvals;
use crate::billing::IpcError;
use crate::confirm::{self, Answer, Question};
use crate::share_setup::{Scratch, locate};

/// The codes of these commands (errors.md § Share detection codes).
pub(crate) mod code {
    /// Another choice or check is running.
    pub const BUSY: &str = "share_hermes_busy";
    /// The row asked for is not in the last search.
    pub const NO_SUCH_ROW: &str = "share_hermes_no_such_row";
    /// The file chosen is not one Batonly can run (gone, not a file).
    pub const NOT_USABLE: &str = "share_hermes_not_usable";
    /// The program no longer passes the check made right before the write.
    pub const CHANGED: &str = "share_hermes_changed";
    /// The sharing settings changed at the same moment: nothing written.
    pub const SETTINGS_CHANGED: &str = "share_hermes_settings_changed";
    /// The sharing settings can't be read (or are not a Hermes setup).
    pub const SETTINGS_UNREADABLE: &str = "share_hermes_settings_unreadable";
    /// The settings could not be written.
    pub const WRITE_FAILED: &str = "share_hermes_write_failed";
    /// No setup to change.
    pub const NOT_SET_UP: &str = "share_hermes_not_set_up";
}

/// The search's programs (by row) and the program kept for the setup.
#[derive(Default)]
struct Picks {
    /// The programs of the last search's rows, in order.
    found: Vec<PathBuf>,
    /// The program the setup will write: the one the person picked, else
    /// the first the search found that can be shared.
    chosen: Option<PathBuf>,
}

/// The Hermes choice between commands: the search's programs and the one
/// kept for the setup, and the one-at-a-time flag. The app has one
/// ([`crate::share_setup::Kept::app`]); each test makes its own, so no test
/// sees another's choice or is refused while another checks (#1374).
#[derive(Default)]
pub(crate) struct Choice {
    picks: Mutex<Picks>,
    /// One choice or check at a time, of any kind: a choice (from the
    /// setup's list, the file window or Settings), the setup's own check of
    /// its choice, and the saved program's check. While one runs, a choice
    /// is refused ([`code::BUSY`]) and the saved check gives its last
    /// answer, so no answer from before a change can come back after it.
    busy: std::sync::atomic::AtomicBool,
}

impl Choice {
    pub(crate) const fn new() -> Self {
        Self {
            picks: Mutex::new(Picks {
                found: Vec::new(),
                chosen: None,
            }),
            busy: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn picks(&self) -> std::sync::MutexGuard<'_, Picks> {
        self.picks.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
impl Choice {
    /// A choice mid-check that keeps `program`, as another test would leave
    /// it.
    pub(crate) fn checking_with(program: PathBuf) -> Self {
        Self {
            picks: Mutex::new(Picks {
                found: vec![program.clone()],
                chosen: Some(program),
            }),
            busy: std::sync::atomic::AtomicBool::new(true),
        }
    }
}

/// The app's own choice.
fn app_choice() -> &'static Choice {
    &crate::share_setup::Kept::app().hermes
}

/// [`Choice::busy`] taken until dropped.
struct Busy<'a>(&'a std::sync::atomic::AtomicBool);

impl<'a> Busy<'a> {
    fn take(choice: &'a Choice) -> Result<Self, IpcError> {
        if choice.busy.swap(true, std::sync::atomic::Ordering::SeqCst) {
            Err(IpcError::new(code::BUSY))
        } else {
            Ok(Self(&choice.busy))
        }
    }
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The search ran: its rows' programs, and the first that can be shared as
/// the setup's choice until the person picks another.
pub(crate) fn remember_search(choice: &Choice, found: &daemon::detect::Detected) {
    let mut p = choice.picks();
    p.found = found
        .hermes_found
        .iter()
        .map(|f| f.program.clone())
        .collect();
    p.chosen = found
        .hermes_found
        .iter()
        .find(|f| shareable(f.hermes.verdict))
        .map(|f| f.program.clone());
}

/// The program the setup writes, checked again now: `Ok(None)` when none
/// was found or chosen (the setup then names none, as before).
///
/// # Errors
///
/// [`code::CHANGED`] when the kept program no longer passes;
/// [`code::BUSY`] while another check runs.
pub(crate) async fn setup_program(
    choice: &Choice,
    connector_config: PathBuf,
) -> Result<Option<PathBuf>, IpcError> {
    let _busy = Busy::take(choice)?;
    let chosen = choice.picks().chosen.clone();
    let Some(program) = chosen else {
        return Ok(None);
    };
    let judged = judge(program.clone(), connector_config).await?;
    if shareable(judged.verdict) {
        Ok(Some(program))
    } else {
        Err(IpcError::new(code::CHANGED))
    }
}

fn shareable(v: daemon::detect::Verdict) -> bool {
    matches!(
        v,
        daemon::detect::Verdict::Reviewed | daemon::detect::Verdict::UncheckedAllowed
    )
}

/// `program` judged as a new program, off the async runtime, in a private
/// scratch folder removed after.
async fn judge(
    program: PathBuf,
    connector_config: PathBuf,
) -> Result<daemon::detect::Hermes, IpcError> {
    tauri::async_runtime::spawn_blocking(move || {
        let scratch = Scratch::new().ok_or_else(|| IpcError::new("internal"))?;
        Ok(daemon::detect::judge_chosen(
            &program,
            &connector_config,
            &scratch.0,
        ))
    })
    .await
    .map_err(|_| IpcError::new("internal"))?
}

/// Where the choice comes from.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(tag = "from", rename_all = "snake_case", deny_unknown_fields)]
pub enum From {
    /// A row of the last search.
    Found {
        /// Its place in the list.
        index: usize,
    },
    /// The system's file window (no fields: anything else is refused).
    Window {},
}

/// A program chosen and checked: what the screen shows.
#[derive(Debug, Clone, Serialize)]
pub struct Checked {
    /// Its folder (the person's own screen only).
    pub folder: String,
    /// Its version, as plain text.
    pub version: Option<String>,
    /// What Batonly says about it.
    pub verdict: daemon::detect::Verdict,
}

fn folder_of(program: &Path) -> String {
    program
        .parent()
        .map(|d| {
            batonly_connector::runtime::hermes::profile::without_verbatim(d)
                .display()
                .to_string()
        })
        .unwrap_or_default()
}

/// The folder the file window opens in (dot folders such as `~/.local/bin`
/// are hidden on a Mac): the saved program's, else the first found
/// program's, else the first usual folder that exists.
fn window_start(choice: &Choice, saved: Option<&Path>) -> Option<PathBuf> {
    let found = choice.picks().found.first().cloned();
    saved
        .or(found.as_deref())
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .filter(|d| d.is_dir())
        .or_else(|| {
            daemon::detect::usual_hermes_dirs(std::env::home_dir().as_deref())
                .into_iter()
                .find(|d| d.is_dir())
        })
}

/// The program `from` names: a row's, or one picked in the file window
/// (`None` when the window was closed with nothing).
async fn program_of(
    app: &AppHandle,
    choice: &Choice,
    from: From,
    saved: Option<&Path>,
) -> Result<Option<PathBuf>, IpcError> {
    match from {
        From::Found { index } => choice
            .picks()
            .found
            .get(index)
            .cloned()
            .map(Some)
            .ok_or_else(|| IpcError::new(code::NO_SUCH_ROW)),
        From::Window {} => {
            use tauri_plugin_dialog::DialogExt as _;
            let hold = confirm::hold_dialog().ok_or_else(|| IpcError::new(confirm::DIALOG_OPEN))?;
            let (answer, mut answered) = tauri::async_runtime::channel::<Option<PathBuf>>(1);
            let mut dialog = app.dialog().file();
            if let Some(window) = app.get_webview_window("main") {
                dialog = dialog.set_parent(&window);
            }
            if let Some(dir) = window_start(choice, saved) {
                dialog = dialog.set_directory(dir);
            }
            if cfg!(windows) {
                dialog = dialog.add_filter("Programs", &["exe", "cmd", "bat"]);
            }
            dialog.pick_file(move |chosen| {
                drop(hold);
                let _ = answer.try_send(chosen.and_then(|f| f.into_path().ok()));
            });
            let Some(path) = answered.recv().await.flatten() else {
                return Ok(None);
            };
            if !path.is_file() {
                return Err(IpcError::new(code::NOT_USABLE));
            }
            Ok(Some(path))
        }
    }
}

/// The setup's choice (screen 1): a row, or a program from the file window,
/// checked as a new program; kept for the setup when it can be shared.
/// `null` when the window was closed with nothing.
#[tauri::command]
pub async fn share_hermes_choose(app: AppHandle, from: From) -> Result<Value, IpcError> {
    crate::terms::require(&app)?;
    let choice = app_choice();
    let _busy = Busy::take(choice)?;
    let config = locate()
        .ok()
        .map_or_else(PathBuf::new, |p| daemon::config_path(&p.dir));
    let Some(program) = program_of(&app, choice, from, None).await? else {
        return Ok(Value::Null);
    };
    let judged = judge(program.clone(), config).await?;
    if shareable(judged.verdict) {
        choice.picks().chosen = Some(program.clone());
    }
    serde_json::to_value(Checked {
        folder: folder_of(&program),
        version: judged.version,
        verdict: judged.verdict,
    })
    .map_err(|_| IpcError::new("internal"))
}

/// What a change in Settings did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Saved {
    /// Saved, and sharing started again with it.
    Restarted,
    /// Saved; sharing is off, so it is used the next time it starts.
    NextStart,
    /// Saved, but sharing did not start again.
    NotRestarted,
}

/// Change the saved program (Settings, or the warning): a row or a program
/// from the file window, checked as a new program. When it can't be shared
/// nothing is saved and the check's answer comes back. When sharing is on,
/// the person is asked first (the restart stops the tasks that run); Cancel
/// changes nothing. `{checked, saved}`: `saved` null when nothing was saved.
#[tauri::command]
pub async fn share_hermes_set(
    app: AppHandle,
    approvals: Managed<'_, Arc<Approvals>>,
    shown: Managed<'_, Arc<crate::connector_service::Shown>>,
    from: From,
) -> Result<Value, IpcError> {
    crate::terms::require(&app)?;
    let choice = app_choice();
    let _busy = Busy::take(choice)?;
    let place = locate()?;
    if !place.set_up {
        return Err(IpcError::new(code::NOT_SET_UP));
    }
    let config = daemon::config_path(&place.dir);
    let saved_bin = daemon::detect::configured_hermes(&config);
    let Some(program) = program_of(&app, choice, from, saved_bin.as_deref()).await? else {
        return Ok(Value::Null);
    };
    // Sharing on: the person is asked before anything is saved.
    let simulated = app.state::<crate::AppState>().backend_kind == "mock";
    let client = crate::connector_service::client_if_any(&approvals, simulated)
        .ok()
        .flatten();
    let host = crate::connector_service::Host::system();
    let state = crate::connector_service::current(&host, client.as_ref())
        .await
        .ok()
        .map(|s| s.state);
    let running = matches!(
        state,
        Some(
            crate::connector_service::State::Running { .. }
                | crate::connector_service::State::Starting
                | crate::connector_service::State::NeedsRestart
                | crate::connector_service::State::ConnectFailed
        )
    );
    let outcome = decide(
        running,
        || judge(program.clone(), config.clone()),
        || confirm::ask(&app, use_it_question()),
        || async {
            let (dir, p) = (place.dir.clone(), program.clone());
            tauri::async_runtime::spawn_blocking(move || daemon::set_hermes_bin(&dir, &p))
                .await
                .map_err(|_| IpcError::new("internal"))?
                .map(|_| ())
                .map_err(|e| IpcError::new(write_code(e)))
        },
    )
    .await?;
    let checked = |j: daemon::detect::Hermes| Checked {
        folder: folder_of(&program),
        version: j.version,
        verdict: j.verdict,
    };
    let judged = match outcome {
        Outcome::Refused(j) => return Ok(json!({"checked": checked(j), "saved": null})),
        Outcome::Cancelled(j) => {
            return Ok(json!({"checked": checked(j), "saved": null, "cancelled": true}));
        }
        Outcome::Written(j) => j,
    };
    let checked = checked(judged);
    forget_saved_status();
    // Started again when it was on, or when it is installed and stopped
    // (a refused program stops it; the switch is left as the person set
    // it: a service switched off is not started).
    let restart = running
        || matches!(
            state,
            Some(crate::connector_service::State::InstalledStopped { .. })
        );
    let saved = if restart {
        let r = crate::connector_service::restart(&host, |_q| async { Answer::Yes }).await;
        crate::connector_service::republish(&app, &shown, client.as_ref()).await;
        if r.is_ok() {
            Saved::Restarted
        } else {
            Saved::NotRestarted
        }
    } else {
        Saved::NextStart
    };
    Ok(json!({"checked": checked, "saved": saved}))
}

/// What a change came to.
#[derive(Debug)]
enum Outcome {
    /// The program can't be shared: nothing asked, nothing written.
    Refused(daemon::detect::Hermes),
    /// The person did not say "Use it": nothing written.
    Cancelled(daemon::detect::Hermes),
    /// Written (after the second check passed).
    Written(daemon::detect::Hermes),
}

/// The steps of a change, in their order, with the outside parts given:
/// `judge` (the check), `ask` (the question, only when `running`) and
/// `write`. Nothing is written unless the first check passes, the person
/// says yes when asked, and the check made again right before the write
/// passes too ([`code::CHANGED`] when it does not).
async fn decide<J, JF, A, AF, W, WF>(
    running: bool,
    judge: J,
    ask: A,
    write: W,
) -> Result<Outcome, IpcError>
where
    J: Fn() -> JF,
    JF: std::future::Future<Output = Result<daemon::detect::Hermes, IpcError>>,
    A: FnOnce() -> AF,
    AF: std::future::Future<Output = Answer>,
    W: FnOnce() -> WF,
    WF: std::future::Future<Output = Result<(), IpcError>>,
{
    let first = judge().await?;
    if !shareable(first.verdict) {
        return Ok(Outcome::Refused(first));
    }
    if running && !matches!(ask().await, Answer::Yes) {
        return Ok(Outcome::Cancelled(first));
    }
    // Checked again right before the write: what was picked may have
    // changed while the person read the question.
    if !shareable(judge().await?.verdict) {
        return Err(IpcError::new(code::CHANGED));
    }
    write().await?;
    Ok(Outcome::Written(first))
}

fn write_code(e: daemon::HermesBinError) -> &'static str {
    match e {
        daemon::HermesBinError::Changed => code::SETTINGS_CHANGED,
        daemon::HermesBinError::Unreadable | daemon::HermesBinError::NotHermes => {
            code::SETTINGS_UNREADABLE
        }
        daemon::HermesBinError::NotEditable
        | daemon::HermesBinError::LinkNotPrivate
        | daemon::HermesBinError::Failed => code::WRITE_FAILED,
    }
}

/// The question before a change while sharing is on.
fn use_it_question() -> Question {
    Question {
        target: "hermes_program".to_owned(),
        title: "Use this Hermes program?",
        message: "Sharing stops for a moment and starts again. Tasks that are running stop."
            .to_owned(),
        yes: "Use it",
    }
}

/// The saved program's last check: when it was made, and its answer.
struct Status {
    at: Instant,
    answer: SavedState,
}

/// `share_hermes_saved`'s answer: whether this is a Hermes setup, and its
/// saved program now (`None` when it saves none).
#[derive(Debug, Clone, Serialize)]
pub struct SavedState {
    /// A Hermes setup on this computer.
    pub hermes: bool,
    /// Its saved program, as it is now.
    pub program: Option<daemon::detect::SavedHermes>,
}

fn status() -> &'static Mutex<Option<Status>> {
    static STATUS: std::sync::OnceLock<Mutex<Option<Status>>> = std::sync::OnceLock::new();
    STATUS.get_or_init(Mutex::default)
}

/// How often the saved program is checked at most.
const STATUS_EVERY: Duration = Duration::from_secs(60);

/// After a change: the next ask checks again at once.
fn forget_saved_status() {
    *status().lock().unwrap_or_else(PoisonError::into_inner) = None;
    *kept().lock().unwrap_or_else(PoisonError::into_inner) = None;
}

/// The version of the program in use as last judged: kept from the app's
/// start (or the last choice) until the program, its folder or its
/// checkout changes, so the looks in between run nothing.
fn kept() -> &'static Mutex<Option<daemon::detect::KeptVersion>> {
    static KEPT: std::sync::OnceLock<Mutex<Option<daemon::detect::KeptVersion>>> =
        std::sync::OnceLock::new();
    KEPT.get_or_init(Mutex::default)
}

/// The `PATH` the sharing part looks `hermes` up on: the one its installed
/// unit records (launchd, systemd); with none installed yet, the one an
/// install would record from the app's. On Windows the sign-in task gets
/// the user's own environment, which the app also runs with.
pub(crate) fn sharing_path(data_dir: &Path) -> Option<std::ffi::OsString> {
    use batonly_connector::service;
    if cfg!(windows) {
        return std::env::var_os("PATH");
    }
    Some(
        service::installed_path(data_dir)
            .unwrap_or_else(|| service::service_path(std::env::var_os("PATH").as_deref()))
            .into(),
    )
}

/// The Hermes program a start uses (#1342: `hermes_bin`, else the one the
/// last start recorded, else the first on the sharing part's own `PATH`)
/// as it is now, for the main window's line and Settings: `{hermes,
/// program}`, `program` null when there is none. Every look runs the trust
/// check only; the program itself runs only when its version is not kept
/// ([`kept`]). Judged as a start judges it (the running setup's walk time),
/// off the main thread, at most once a minute, and never while another
/// check or choice runs ([`Choice::busy`]): then, or within the minute, the last
/// answer comes back (null before the first).
#[tauri::command]
pub async fn share_hermes_saved(app: AppHandle) -> Result<Value, IpcError> {
    crate::terms::require(&app)?;
    let last = |s: &Option<Status>| s.as_ref().map(|s| s.answer.clone());
    {
        let s = status().lock().unwrap_or_else(PoisonError::into_inner);
        if s.as_ref().is_some_and(|s| s.at.elapsed() < STATUS_EVERY) {
            return serde_json::to_value(last(&s)).map_err(|_| IpcError::new("internal"));
        }
    }
    let Ok(_busy) = Busy::take(app_choice()) else {
        let s = status().lock().unwrap_or_else(PoisonError::into_inner);
        return serde_json::to_value(last(&s)).map_err(|_| IpcError::new("internal"));
    };
    let dir = locate().ok().filter(|p| p.set_up).map(|p| p.dir);
    let answer = match dir {
        None => SavedState {
            hermes: false,
            program: None,
        },
        Some(dir) => tauri::async_runtime::spawn_blocking(move || {
            let config = daemon::config_path(&dir);
            let hermes = matches!(
                daemon::ConnectorConfig::load(&config).map(|c| c.runtime),
                Ok(daemon::RuntimeConfig::Hermes { .. })
            );
            let path = sharing_path(&dir);
            let scratch = Scratch::new();
            let mut kept = kept().lock().unwrap_or_else(PoisonError::into_inner);
            let program = daemon::detect::saved_hermes(
                &config,
                path.as_deref(),
                scratch.as_ref().map(|s| s.0.as_path()),
                &mut kept,
            );
            SavedState { hermes, program }
        })
        .await
        .map_err(|_| IpcError::new("internal"))?,
    };
    *status().lock().unwrap_or_else(PoisonError::into_inner) = Some(Status {
        at: Instant::now(),
        answer: answer.clone(),
    });
    serde_json::to_value(answer).map_err(|_| IpcError::new("internal"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No folder reaches a log, a print or an event: the production code
    /// of this module holds no such call.
    #[test]
    fn the_module_logs_and_prints_nothing() {
        let src = include_str!("share_hermes.rs");
        let production = &src[..src.find("#[cfg(test)]\nmod tests").unwrap()];
        for bad in [
            "println!",
            "eprintln!",
            "dbg!",
            "log::info",
            "log::warn",
            "log::error",
            "log::debug",
            "tracing::",
            "elog!",
            ".emit(",
            "emit_to",
            "{:?}",
        ] {
            assert!(!production.contains(bad), "{bad}");
        }
    }

    fn code_of(e: IpcError) -> String {
        serde_json::to_value(e).unwrap()["code"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn hermes(verdict: daemon::detect::Verdict) -> daemon::detect::Hermes {
        daemon::detect::Hermes {
            version: None,
            verdict,
        }
    }

    /// Runs [`decide`] with the checks answering `verdicts` in turn, the
    /// question answering `answer`: what it came to, how often it checked,
    /// whether it asked and whether it wrote.
    fn run_decide(
        running: bool,
        verdicts: &[daemon::detect::Verdict],
        answer: Answer,
    ) -> (Result<Outcome, IpcError>, usize, bool, bool) {
        let checks = std::cell::Cell::new(0);
        let asked = std::cell::Cell::new(false);
        let wrote = std::cell::Cell::new(false);
        let out = tauri::async_runtime::block_on(decide(
            running,
            || {
                let n = checks.get();
                checks.set(n + 1);
                let v = verdicts[n.min(verdicts.len() - 1)];
                async move { Ok(hermes(v)) }
            },
            || {
                asked.set(true);
                async move { answer }
            },
            || {
                wrote.set(true);
                async { Ok(()) }
            },
        ));
        (out, checks.get(), asked.get(), wrote.get())
    }

    #[test]
    fn nothing_is_written_unless_every_step_says_yes() {
        use daemon::detect::Verdict as V;
        // Can't be shared: nothing asked, nothing written.
        for v in [
            V::NotAllowedAnyone,
            V::NotAllowedOtherAccount,
            V::NotAllowedCannotTell,
            V::NotAllowedUnfinished,
            V::NotSupported,
            V::Unknown,
        ] {
            let (out, checks, asked, wrote) = run_decide(true, &[v], Answer::Yes);
            assert!(matches!(out, Ok(Outcome::Refused(_))), "{v:?}");
            assert_eq!((checks, asked, wrote), (1, false, false), "{v:?}");
        }
        // Sharing on, and the person says no (or the question fails).
        for a in [
            Answer::No,
            Answer::TooFast,
            Answer::Busy,
            Answer::TooSoon,
            Answer::TimedOut,
        ] {
            let (out, checks, asked, wrote) = run_decide(true, &[V::Reviewed], a);
            assert!(matches!(out, Ok(Outcome::Cancelled(_))));
            assert_eq!((checks, asked, wrote), (1, true, false));
        }
        // Changed between the two checks: refused, nothing written.
        let (out, checks, _, wrote) =
            run_decide(true, &[V::Reviewed, V::NotAllowedAnyone], Answer::Yes);
        assert_eq!(code_of(out.map(|_| ()).unwrap_err()), code::CHANGED);
        assert_eq!((checks, wrote), (2, false));
        // Every step yes: written once, after two checks; asked only when
        // sharing is on.
        let (out, checks, asked, wrote) = run_decide(true, &[V::Reviewed], Answer::Yes);
        assert!(matches!(out, Ok(Outcome::Written(_))));
        assert_eq!((checks, asked, wrote), (2, true, true));
        let (out, checks, asked, wrote) = run_decide(false, &[V::UncheckedAllowed], Answer::No);
        assert!(matches!(out, Ok(Outcome::Written(_))));
        assert_eq!((checks, asked, wrote), (2, false, true));
    }

    #[test]
    fn one_check_or_choice_at_a_time() {
        let choice = Choice::default();
        let first = Busy::take(&choice).unwrap();
        assert_eq!(
            code_of(Busy::take(&choice).map(|_| ()).unwrap_err()),
            code::BUSY
        );
        // The setup's own check of its choice waits its turn too.
        let e = tauri::async_runtime::block_on(setup_program(&choice, PathBuf::new())).unwrap_err();
        assert_eq!(code_of(e), code::BUSY);
        // Another choice (another test's) is not held by this one.
        assert!(Busy::take(&Choice::default()).is_ok());
        drop(first);
        assert!(Busy::take(&choice).is_ok());
    }

    #[test]
    fn a_choice_names_no_path_from_the_web_view() {
        assert!(serde_json::from_value::<From>(json!({"from": "window"})).is_ok());
        assert!(serde_json::from_value::<From>(json!({"from": "found", "index": 1})).is_ok());
        for bad in [
            json!({"from": "path", "path": "/x"}),
            json!({"from": "window", "path": "/x"}),
            json!({"from": "found", "index": 1, "path": "/x"}),
        ] {
            assert!(
                serde_json::from_value::<From>(bad.clone()).is_err(),
                "{bad}"
            );
        }
    }

    /// Every code is in errors.md.
    #[test]
    fn the_codes_are_in_the_docs() {
        let doc = include_str!("../../../../docs/protocol/errors.md");
        for c in [
            code::BUSY,
            code::NO_SUCH_ROW,
            code::NOT_USABLE,
            code::CHANGED,
            code::SETTINGS_CHANGED,
            code::SETTINGS_UNREADABLE,
            code::WRITE_FAILED,
            code::NOT_SET_UP,
        ] {
            assert!(doc.contains(&format!("`{c}`")), "{c}");
        }
    }

    #[test]
    fn the_question_and_the_codes() {
        let q = use_it_question();
        assert_eq!(q.title, "Use this Hermes program?");
        assert_eq!(q.yes, "Use it");
        assert_eq!(
            q.message,
            "Sharing stops for a moment and starts again. Tasks that are running stop."
        );
        assert_eq!(
            write_code(daemon::HermesBinError::Changed),
            code::SETTINGS_CHANGED
        );
        assert_eq!(
            write_code(daemon::HermesBinError::Unreadable),
            code::SETTINGS_UNREADABLE
        );
        assert_eq!(
            write_code(daemon::HermesBinError::Failed),
            code::WRITE_FAILED
        );
    }
}
