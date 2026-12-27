//! The `sharing` window (C47 part C, #1448; N10): the one window that may
//! widen what friends get, and that never shows a friend's text. It holds
//! the app's widening steps: the AI key box (C16 part 2,
//! `share_key_save`), which took the place of the Hermes model key step, in
//! each of its forms ([`SHOWS`], [`sharing_view`]), and "What should your
//! agent offer?" (C44, `offer.rs`). Web search (C63) and invites (C12) come
//! to this window in the issues that build them (docs/dev/guard.md).
//!
//! It is opened only by Rust: the main window can only ask
//! ([`sharing_open`], with a closed list of what to show). What it may call
//! is `capabilities/sharing.json` and `windows::WINDOW_ONLY`; it may not
//! listen to events, so nothing the app sends about friends reaches it.

use std::time::Duration;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, Runtime, Webview};
use tauri_plugin_opener::OpenerExt as _;

use crate::billing::IpcError;
use crate::windows::{self, Window};

/// Told to `main` when the key step in `sharing` ended: `{saved}`, whether
/// the key was saved ("Continue") or not ("Not now"). It carries no key.
pub const KEY_STEP_EVENT: &str = "sharing-key-step";

/// What `main` may ask the `sharing` window to show: a closed list of
/// `(asked, view, form)`. `view` is what the window shows: `key`, the AI key
/// box (C16 part 2), or `six_words`, the six-word switch (C15), which only
/// this window may turn off, or `offer`, "What should your agent offer?"
/// (C44, `offer.rs`), or `turn_on`, "Share your agent" (C44 part 3b,
/// `turn_on.rs`), whose one button turns sharing on first. `form` is the key box's form: `key`, the
/// setup's key step, and `ai_key_add` (Settings, "Add a key") show its
/// "Save" form; `ai_key_change` its "Change key" form; `ai_key_copy` its
/// "Save and copy invite link" form (the main window copies the link when
/// the step ends saved). The six-word switch, the offer screen and "Share
/// your agent" have no form (`save`, unused).
const SHOWS: &[(&str, &str, &str)] = &[
    ("key", "key", "save"),
    ("ai_key_add", "key", "save"),
    ("ai_key_change", "key", "change"),
    ("ai_key_copy", "key", "copy"),
    ("offer", "offer", "save"),
    ("six_words", "six_words", "save"),
    ("turn_on", "turn_on", "save"),
    // C108 (#1869): "Share your agent" with its question already asked, for
    // the main window's (or the tray's) "Turn sharing on" ([`ASK_NOW`]).
    ("turn_on_ask", "turn_on", "save"),
];

/// C108 (#1869): the window was opened by a "Turn sharing on" press in the
/// main window or the tray, so "Share your agent" presses its own button
/// once by itself and Rust asks its question (`turn_on::sharing_turn_on`)
/// with no second press. All of it is minted and cleared here, in Rust:
/// set only by [`sharing_open`] `turn_on_ask` for a window it CREATES (an
/// open window only comes to the front and asks nothing), never stored on
/// disk, never set by a page. It asks; it never answers: the yes is still
/// the owner's "Turn on" in the system question, asked on every
/// `sharing_turn_on` whatever these say.
#[derive(Debug, Default)]
pub(crate) struct AskNow {
    /// Told to the page once, by the first [`sharing_view`] read.
    pub page: bool,
    /// Taken by the next `sharing_turn_on`: its question may take the
    /// longer text (`turn_on::long_text`).
    pub at_once: bool,
    /// When the last `turn_on_ask` open asked (for [`ASK_COOLDOWN`]).
    pub last: Option<std::time::Instant>,
    /// C108 (Tess, Mac; Randy): an open found the window already open and
    /// only brought it to the front. Taken by the page's next
    /// [`sharing_view`] read: "Share your agent" then drops a failure it
    /// still shows (it may be old), and asks and checks nothing. A plain
    /// focus of the window (Cmd-Tab, the return from a system question)
    /// never sets it.
    pub fronted: bool,
}

/// A second `turn_on_ask` within this time of the last one opens the
/// window without asking (Randy: a page that opens it over and over can't
/// put the question up over and over).
pub(crate) const ASK_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(5);

/// [`AskNow`], kept in the app's state (made on first use, as the page's
/// ready count is), so each app (and each test's app) has its own.
#[derive(Default)]
struct AskState(std::sync::Mutex<AskNow>);

/// The app's [`AskNow`], copied (the tests read it).
#[cfg(test)]
fn ask_now<R: Runtime>(app: &AppHandle<R>) -> AskNow {
    // `manage` keeps the first one: a second call changes nothing.
    app.manage(AskState::default());
    let s = app.state::<AskState>();
    let a =
        s.0.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    AskNow {
        page: a.page,
        at_once: a.at_once,
        last: a.last,
        fronted: a.fronted,
    }
}

/// Runs `f` on the app's [`AskNow`].
fn with_ask<R: Runtime, T>(app: &AppHandle<R>, f: impl FnOnce(&mut AskNow) -> T) -> T {
    app.manage(AskState::default());
    let s = app.state::<AskState>();
    let mut a =
        s.0.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    f(&mut a)
}

/// What a new window created by `what` leaves in `ask` at `now`: a
/// `turn_on_ask` outside the cooldown asks (both flags set); anything else,
/// or one inside the cooldown, asks nothing and clears what an earlier
/// open left (a window closed before its press must not hand its ask to
/// the next one).
pub(crate) fn mint(ask: &mut AskNow, what: &str, now: std::time::Instant) {
    let asks = what == "turn_on_ask"
        && ask
            .last
            .is_none_or(|t| now.saturating_duration_since(t) >= ASK_COOLDOWN);
    ask.page = asks;
    ask.at_once = asks;
    if asks {
        ask.last = Some(now);
    }
}

/// [`AskNow::page`], taken: true once after an asking open.
pub(crate) fn take_page_ask<R: Runtime>(app: &AppHandle<R>) -> bool {
    with_ask(app, |a| std::mem::take(&mut a.page))
}

/// [`AskNow::fronted`], taken: true once after an open that only brought
/// the window to the front.
pub(crate) fn take_fronted<R: Runtime>(app: &AppHandle<R>) -> bool {
    with_ask(app, |a| std::mem::take(&mut a.fronted))
}

/// [`AskNow::at_once`], taken by `sharing_turn_on`: true once after an
/// asking open, for the first press only.
pub(crate) fn take_at_once<R: Runtime>(app: &AppHandle<R>) -> bool {
    with_ask(app, |a| std::mem::take(&mut a.at_once))
}

/// C108: the window an asking open built was not built in time, never said
/// it was ready, or was closed first: nothing it minted is left for a later
/// window. It never showed a question, so it does not count for the
/// cooldown either: "Try again" after a blank window (#1842) asks again.
fn drop_ask<R: Runtime>(app: &AppHandle<R>) {
    with_ask(app, |a| {
        a.page = false;
        a.at_once = false;
        a.last = None;
    });
}

/// What `main` asked the window to show last, `(view, form)` ([`SHOWS`]):
/// the window reads it when it opens ([`sharing_view`]). A window already
/// open keeps what it shows, and is only brought to the front.
static ASKED: std::sync::Mutex<(&'static str, &'static str)> =
    std::sync::Mutex::new(("key", "save"));

/// [`ASKED`], read.
fn asked() -> (&'static str, &'static str) {
    *ASKED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Tests only: [`ASKED`] is one for the process, and the tests that open
/// the window on mock apps run in parallel; each takes this first, so one
/// that reads [`asked_view`] sees its own open.
#[cfg(test)]
static TEST_OPENS: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// [`TEST_OPENS`], held for one test.
#[cfg(test)]
pub(crate) fn test_opens() -> std::sync::MutexGuard<'static, ()> {
    TEST_OPENS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The view of [`ASKED`] (the tests read it).
#[cfg(test)]
pub(crate) fn asked_view() -> &'static str {
    asked().0
}

/// Whether a window showing `shown` ([`ASKED`]) is stale once the key is
/// removed: only the key box's "Change key" form, which speaks of a key in
/// use. The Save forms (the setup's key step among them) and the six-word
/// switch stay.
fn stale_after_remove(shown: (&str, &str)) -> bool {
    shown == ("key", "change")
}

/// After "Remove key" (`ai_key_remove`): closes the `sharing` window if it
/// shows the "Change key" form ([`stale_after_remove`]), so a later "Add a
/// key" opens the Save form instead of bringing the stale one to the front.
/// `true` when it closed one.
pub(crate) fn close_change_form<R: Runtime>(app: &AppHandle<R>) -> bool {
    close_if_stale(app, asked())
}

/// [`close_change_form`] for a window showing `shown`.
fn close_if_stale<R: Runtime>(app: &AppHandle<R>, shown: (&str, &str)) -> bool {
    let Some(w) = app.get_webview_window(Window::Sharing.label()) else {
        return false;
    };
    if !stale_after_remove(shown) {
        return false;
    }
    let _ = w.destroy();
    true
}

/// After "Take sharing off this computer" (`connector_remove`): when the
/// removal succeeded, closes the `sharing` window, whatever step it shows, so
/// "Turn sharing on" opens a fresh one instead of bringing a stale offer to
/// the front. A failed removal leaves it. `true` when it closed one.
pub(crate) fn close_after_sharing_removed<R: Runtime, T, E>(
    app: &AppHandle<R>,
    removed: &Result<T, E>,
) -> bool {
    if removed.is_err() {
        return false;
    }
    let Some(w) = app.get_webview_window(Window::Sharing.label()) else {
        return false;
    };
    let _ = w.destroy();
    true
}

/// The window's title and size.
const TITLE: &str = "Batonly";
const SIZE: (f64, f64) = (520.0, 420.0);

/// How long building the window may take before the open is given up
/// (#1842). A build that never comes back is logged and answered
/// `window_failed`, so the main window shows its box, not a press that
/// never ends.
const BUILD_WAIT: Duration = Duration::from_secs(10);

/// How long a new window's page has to say it is ready, by asking what to
/// show ([`sharing_view`], the first thing it does), before the open counts
/// as failed (#1842). Tess (Windows 11) saw a window that stayed white for
/// minutes: such a window is closed and the main window shows the
/// `window_failed` box with "Try again" instead.
const READY_WAIT: Duration = Duration::from_secs(10);

/// How often the wait for the page looks whether the window is still
/// there (the person may close it).
const READY_STEP: Duration = Duration::from_millis(250);

/// One open at a time: two presses in a row must not both build the
/// window. The second waits, then finds the first's window and brings it to
/// the front.
static OPENING: tauri::async_runtime::Mutex<()> = tauri::async_runtime::Mutex::const_new(());

/// The handshake of the window's page with Rust (#1842): a count of
/// [`sharing_view`] calls, which [`open_view`] waits on. Kept in the app's
/// state (made on first use), so each app (and each test's app) has its own.
#[derive(Default)]
struct PageReady {
    count: std::sync::Mutex<u64>,
    changed: std::sync::Condvar,
}

fn page_ready<R: Runtime>(app: &AppHandle<R>) -> tauri::State<'_, PageReady> {
    // `manage` keeps the first one: a second call changes nothing.
    app.manage(PageReady::default());
    app.state::<PageReady>()
}

/// The page asked what to show: [`open_view`] stops waiting.
pub(crate) fn page_spoke<R: Runtime>(app: &AppHandle<R>) {
    let ready = page_ready(app);
    let mut n = ready
        .count
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *n = n.wrapping_add(1);
    ready.changed.notify_all();
}

/// The entry of [`SHOWS`] for `what`, if it is on the list.
fn shows(what: &str) -> Option<&'static (&'static str, &'static str, &'static str)> {
    SHOWS.iter().find(|(w, _, _)| *w == what)
}

/// Opens the `sharing` window on `what` ([`SHOWS`]). Called from `main`; it
/// changes nothing by itself. Answers once the new window's page has said
/// it is ready ([`open_view`]).
///
/// Async on purpose (#1842): Tauri 2 says building a window in a
/// synchronous command deadlocks on Windows (the window builder's `new`,
/// "Known issues"; `WebView2`, `wry#583`). A synchronous command runs on the
/// main thread inside `WebView2`'s message handler; an async one runs on the
/// async runtime, and the build is sent to the main thread from there.
///
/// # Errors
///
/// `unknown_view` for anything not on the list; `window_failed`.
#[tauri::command]
pub async fn sharing_open<R: Runtime>(app: AppHandle<R>, what: String) -> Result<(), IpcError> {
    open_view(&app, &what).await
}

/// [`sharing_open`], for Rust's own callers too (`sharing_open_first`, the
/// tray's "Turn sharing on"): never on the main thread.
///
/// # Errors
///
/// As [`sharing_open`].
pub(crate) async fn open_view<R: Runtime>(app: &AppHandle<R>, what: &str) -> Result<(), IpcError> {
    open_view_within(app, what, BUILD_WAIT, READY_WAIT).await
}

/// [`open_view`] with its two waits given (the tests make them short).
async fn open_view_within<R: Runtime>(
    app: &AppHandle<R>,
    what: &str,
    build_wait: Duration,
    ready_wait: Duration,
) -> Result<(), IpcError> {
    let Some(entry) = shows(what) else {
        // #1842: every failure of the open is written to app.log. The name the page sent is not (it is not on the
        // list, so nothing here vouches for it).
        return Err(open_failed(None, "unknown_view", "not on the list"));
    };
    let _one = OPENING.lock().await;
    let handle = app.clone();
    // Every wait is off the main thread and off the async runtime's own
    // threads: one blocking task.
    tauri::async_runtime::spawn_blocking(move || {
        open_blocking(&handle, entry, build_wait, ready_wait)
    })
    .await
    .map_err(|e| open_failed(Some(entry.0), "window_failed", &e.to_string()))?
}

/// [`open_view_within`]'s steps, on a blocking thread: build (or bring to
/// the front), then wait for a new window's page to speak.
fn open_blocking<R: Runtime>(
    app: &AppHandle<R>,
    entry: &'static (&'static str, &'static str, &'static str),
    build_wait: Duration,
    ready_wait: Duration,
) -> Result<(), IpcError> {
    let name = entry.0;
    let ready = page_ready(app);
    // Read before the build, so a page quicker than this code still counts.
    let seen = *ready
        .count
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Only a window this open builds may be closed by it: one already open
    // (a key step under way, say) is only brought to the front.
    let was_open = app.get_webview_window(Window::Sharing.label()).is_some();
    // The build waits for the main thread. On its own thread, so a build
    // that never comes back is given up after `build_wait`. A build that
    // comes back after that closes its own window: nobody waits on it.
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = app.clone();
    std::thread::spawn(move || {
        let built = open_window(&handle, entry);
        let fresh = matches!(built, Ok(true));
        if tx.send(built).is_err() && fresh {
            close_unready(&handle, "closed: built after the open was given up");
        }
    });
    let Ok(built) = rx.recv_timeout(build_wait) else {
        if !was_open {
            close_unready(app, "closed: not built in time");
        }
        return Err(open_failed(
            Some(name),
            "window_failed",
            &format!("not built within {} s", build_wait.as_secs_f32()),
        ));
    };
    let fresh = built?;
    if !fresh {
        return Ok(());
    }
    batonly_core::elog!(
        "{}",
        windows::step_line(Window::Sharing.label(), "waiting for the page")
    );
    let deadline = std::time::Instant::now() + ready_wait;
    loop {
        let count = ready
            .count
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        // In short steps, so a window the person closes ends the wait.
        let (count, _) = ready
            .changed
            .wait_timeout_while(count, left.min(READY_STEP), |n| *n == seen)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let spoke = *count != seen;
        drop(count);
        if spoke {
            batonly_core::elog!("{}", windows::step_line(Window::Sharing.label(), "ready"));
            return Ok(());
        }
        if app.get_webview_window(Window::Sharing.label()).is_none() {
            // Closed by the person before its page spoke: nothing to say,
            // and nothing it minted is left for the next window (C108).
            drop_ask(app);
            batonly_core::elog!(
                "{}",
                windows::step_line(Window::Sharing.label(), "closed before its page was ready")
            );
            return Ok(());
        }
        if left.is_zero() {
            break;
        }
    }
    // A window whose page never spoke is closed, not left blank: "Try
    // again" then builds a new one.
    close_unready(app, "closed: the page did not say it was ready");
    Err(open_failed(
        Some(name),
        "window_failed",
        &format!(
            "the page did not say it was ready within {} s",
            ready_wait.as_secs_f32()
        ),
    ))
}

/// The build step of [`open_view`]: sets what the window shows and opens it
/// (or brings the open one to the front). Answers whether it built a new
/// window. Never call it on the main thread in a command (see
/// [`sharing_open`]).
fn open_window<R: Runtime>(
    app: &AppHandle<R>,
    &(name, view, form): &'static (&'static str, &'static str, &'static str),
) -> Result<bool, IpcError> {
    // An open window keeps its view and form: a key step under way is not
    // taken away from under the person.
    let fresh = app.get_webview_window(Window::Sharing.label()).is_none();
    if fresh {
        *ASKED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = (view, form);
        // C108: the one-time ask, only for a window this open builds (an
        // open one only comes to the front). Cleared again if the window is
        // not built in time or its page never says it is ready
        // ([`drop_ask`]), so only a built, ready window can carry one.
        with_ask(app, |a| {
            mint(a, name, std::time::Instant::now());
            a.fronted = false;
        });
    } else {
        // C108: the page drops a failure it still shows; it asks nothing.
        with_ask(app, |a| a.fronted = true);
        batonly_core::elog!(
            "{}",
            windows::step_line(
                Window::Sharing.label(),
                "open already, brought to the front"
            )
        );
    }
    windows::open(app, Window::Sharing, TITLE, SIZE)
        .map(|_| fresh)
        .map_err(|e| open_failed(Some(name), "window_failed", &e.to_string()))
}

/// The build step alone, for the tests: the mock runtime's window has no
/// page to say it is ready.
#[cfg(test)]
pub(crate) fn open_now<R: Runtime>(app: &AppHandle<R>, what: &str) -> Result<(), IpcError> {
    let entry = shows(what).ok_or_else(|| IpcError::new("unknown_view"))?;
    open_window(app, entry).map(drop)
}

/// Closes a `sharing` window this open built and nobody can use (its page
/// did not say it was ready, or it came too late), and logs why.
fn close_unready<R: Runtime>(app: &AppHandle<R>, why: &str) {
    drop_ask(app);
    if let Some(w) = app.get_webview_window(Window::Sharing.label()) {
        batonly_core::elog!("{}", windows::step_line(Window::Sharing.label(), why));
        let _ = w.destroy();
    }
}

/// The line `app.log` gets when [`sharing_open`] fails (#1842): the step asked for
/// (only one of [`SHOWS`]), the code the page gets, and the reason.
fn open_failed_line(what: Option<&str>, code: &str, reason: &str) -> String {
    let what = what.unwrap_or("?");
    format!("batonly: the sharing window could not be opened ({what}): {code}: {reason}")
}

/// Writes the failure to `app.log` and answers with its code.
fn open_failed(what: Option<&str>, code: &'static str, reason: &str) -> IpcError {
    batonly_core::elog!("{}", open_failed_line(what, code, reason));
    IpcError::new(code)
}

/// What the window shows: `{view, form, runtime, cardLimitUsd, askNow}`. `view`
/// and `form` are what `main` asked for when it was opened ([`SHOWS`]);
/// `runtime` `hermes`, `openclaw` or null ([`crate::ai_key::runtime_of`]);
/// `cardLimitUsd` the most a friend's card may cost, as text
/// ([`batonly_connector::daemon::ADMISSION_SPEND_USD`], the one place it is
/// kept); `askNow` ([`AskNow::page`], C108) true only on the first read
/// after an asking `turn_on_ask` open; `fronted` ([`AskNow::fronted`])
/// true once after an open that only brought the open window to the front. Only the app's own values: nothing a friend wrote.
/// `sharing` only.
///
/// # Errors
///
/// `wrong_window`.
#[tauri::command]
pub async fn sharing_view<R: Runtime>(webview: Webview<R>) -> Result<serde_json::Value, IpcError> {
    windows::require(&webview, Window::Sharing)?;
    // #1842: the page's first call is its "ready" ([`open_view`] waits on it).
    batonly_core::elog!(
        "{}",
        windows::step_line(Window::Sharing.label(), "the page asked what to show")
    );
    page_spoke(webview.app_handle());
    let (view, form) = asked();
    let ask_now = view == "turn_on" && take_page_ask(webview.app_handle());
    let fronted = take_fronted(webview.app_handle());
    let runtime = tauri::async_runtime::spawn_blocking(|| {
        crate::share_setup::locate()
            .map_or(serde_json::Value::Null, |p| crate::ai_key::runtime_of(&p))
    })
    .await
    .unwrap_or(serde_json::Value::Null);
    Ok(serde_json::json!({
        "view": view,
        "form": form,
        "runtime": runtime,
        "cardLimitUsd": batonly_connector::daemon::ADMISSION_SPEND_USD,
        "askNow": ask_now,
        "fronted": fronted,
    }))
}

/// OpenRouter's page of the person's API keys, where a key is made and its
/// limit raised.
pub(crate) const OPENROUTER_KEYS_PAGE: &str = "https://openrouter.ai/keys";

/// The OpenRouter pages the key box links to, fixed here: the window names
/// one of these, never an address. `keys`: "Get a key from OpenRouter";
/// `terms`: "OpenRouter's rules".
const PAGES: &[(&str, &str)] = &[
    ("keys", OPENROUTER_KEYS_PAGE),
    ("terms", "https://openrouter.ai/terms"),
];

/// Open one of [`PAGES`] in the system browser. `sharing` only.
///
/// # Errors
///
/// `wrong_window`, `unknown_page`, or `open_failed` (with `url`).
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub fn sharing_open_page<R: Runtime>(webview: Webview<R>, page: String) -> Result<(), IpcError> {
    windows::require(&webview, Window::Sharing)?;
    let Some((_, url)) = PAGES.iter().find(|(p, _)| *p == page) else {
        return Err(IpcError::new("unknown_page"));
    };
    webview
        .app_handle()
        .opener()
        .open_url(*url, None::<&str>)
        .map_err(|_| IpcError::new("open_failed").with("url", *url))
}

#[derive(Clone, Serialize)]
struct KeyStep {
    saved: bool,
}

/// The key step in `sharing` ended: `main` goes on with its setup, and the
/// window closes. `sharing` only.
///
/// # Errors
///
/// `wrong_window`.
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub fn sharing_key_done<R: Runtime>(webview: Webview<R>, saved: bool) -> Result<(), IpcError> {
    windows::require(&webview, Window::Sharing)?;
    let _ = webview.emit_to(crate::windows::MAIN, KEY_STEP_EVENT, KeyStep { saved });
    let _ = webview.window().destroy();
    // The setup goes on in the main window: bring it back to the front.
    if let Some(main) = webview
        .app_handle()
        .get_webview_window(crate::windows::MAIN)
    {
        let _ = main.set_focus();
    }
    Ok(())
}

/// Closes the `sharing` window, if open: the main window's key step ended
/// there ("Not now", or its setup was closed), so the key box must not stay
/// open with nobody waiting for it. Only closes; changes nothing else.
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub fn sharing_close<R: Runtime>(app: AppHandle<R>) {
    if let Some(w) = app.get_webview_window(Window::Sharing.label()) {
        let _ = w.destroy();
    }
}

#[cfg(test)]
#[path = "sharing_window_open_tests.rs"]
mod open_tests;

#[cfg(test)]
#[path = "sharing_window_ready_tests.rs"]
mod ready_tests;

#[cfg(test)]
#[path = "sharing_window_removed_tests.rs"]
mod removed_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// Randy on 1641: after "Remove key", only the "Change key" form is
    /// stale; the Save forms and the six-word switch stay open.
    #[test]
    fn only_the_change_form_is_stale_after_a_removal() {
        let stale: Vec<&str> = SHOWS
            .iter()
            .filter(|(_, view, form)| stale_after_remove((view, form)))
            .map(|(asked, _, _)| *asked)
            .collect();
        assert_eq!(stale, ["ai_key_change"]);
    }

    /// The window open on "Change key" closes after a removal; one on
    /// another step, or none, is left alone. ([`ASKED`] is the whole app's,
    /// which other tests set: the step shown is given here.)
    #[test]
    fn a_removal_closes_a_window_on_the_change_form_only() {
        let app = tauri::test::mock_app();
        let h = app.handle().clone();
        assert!(!close_if_stale(&h, ("key", "change")), "no window");
        windows::open(&h, Window::Sharing, TITLE, SIZE).unwrap();
        assert!(
            !close_if_stale(&h, ("six_words", "save")),
            "the switch stays"
        );
        assert!(!close_if_stale(&h, ("key", "save")), "a Save form stays");
        assert!(!close_if_stale(&h, ("key", "copy")), "a Save form stays");
        assert!(close_if_stale(&h, ("key", "change")));
    }
}

/// C108's once-only ask ([`AskNow`]), in its own file.
#[cfg(test)]
mod ask_now_tests;

/// C108's ask on #1842's async open, in its own file.
#[cfg(test)]
mod ask_open_tests;
