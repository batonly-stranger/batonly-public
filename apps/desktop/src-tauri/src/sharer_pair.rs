//! What is left of pairing as the sharer from the window (Phase 2B, G4b
//! #1174 and G9 #1179; #1074), over the connector's control socket
//! (`pair.state`, `pair.cancel`; ui-contract § 2.2, § 5.5).
//!
//! C60 (#1461) removed the six commands of the old pair and grant screens
//! (`sharer_pair_invite`, `sharer_pair_state`, `sharer_pair_decide`,
//! `sharer_pair_cancel`, `sharer_grant_choices`, `sharer_grant`): no screen
//! called them since C44 part 2, and a link is made in the sharing window
//! now (`offer_invite_copy`, `invite.make`). What stays:
//!
//! * the start clean-up ([`end_left_over_at_start`],
//!   `sharer_pair_clear_left_over`): an invitation the connector holds and
//!   this app did not open is ended by its session;
//! * the own-link check ([`is_own_link`]) and the withdrawal on close,
//!   update and exit ([`withdraw_on_close`], [`withdraw_before_update`],
//!   [`withdraw_on_exit`]). They act on the invitation this app opened, and
//!   since C60 nothing in the app opens one, so they find nothing to do
//!   (kept by design, C60; a later phase may remove them). The sharing
//!   window's own-link check is the connector's `invite.own_link`
//!   (`own_sharer`).
//!
//! Errors are `{code, params}`.

use std::future::Future;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Map, Value, json};
use tauri::{AppHandle, State};
use zeroize::{Zeroize, Zeroizing};

use crate::approvals::{Approvals, DecideError};

/// The feature group `hello` must list for the pairing ops.
const PAIRING: &str = "pairing";
/// A read of `pair.state` or an answer to `pair.cancel`.
const SHORT: Duration = Duration::from_secs(10);
/// The scheme and host of a pairing link; the part after `#` is its secret.
const LINK_PREFIX: &str = "batonly://pair#";
/// What B is told when B's own invitation is opened or pasted on B's own
/// computer (the window words it the same way, `OWN_LINK_LINE`).
pub(crate) const OWN_LINK_MESSAGE: &str = "That link is the one you made for someone else. Send it to the person you are sharing with, and have them open it on their own computer.";

/// The invitation this app opened: its session, and (until the pairing is
/// decided or ended) the fragment of its link, kept only to recognise it.
/// Nothing in this version builds it (C60, #1461: no command opens an
/// invitation); the own-link check and the withdrawal on close, update and
/// exit still read it. Inert by design; a later phase may remove it.
struct Own {
    session: String,
    fragment: Option<Zeroizing<String>>,
}

static OWN: Mutex<Option<Own>> = Mutex::new(None);
/// The session being withdrawn: forgotten for the window at once, but kept
/// until `pair.cancel` has been sent, so the exit path can still send it.
/// Whether the exit path has already waited for a withdrawal.
static WAITED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static LEAVING: Mutex<Option<String>> = Mutex::new(None);
/// Held by the start clean-up and by the update's withdrawal, so the two
/// never read and cancel at the same time.
static FIRST_STATE: tauri::async_runtime::Mutex<()> = tauri::async_runtime::Mutex::const_new(());

fn own() -> std::sync::MutexGuard<'static, Option<Own>> {
    OWN.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn leaving() -> std::sync::MutexGuard<'static, Option<String>> {
    LEAVING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A session this app still has to withdraw: the one it holds, else one
/// whose cancel has not been sent yet.
fn to_withdraw() -> Option<String> {
    our_session().or_else(|| leaving().clone())
}

fn our_session() -> Option<String> {
    own().as_ref().map(|o| o.session.clone())
}

fn fragment(link: &str) -> Option<&str> {
    // The joiner trims what is pasted, so this does too.
    let link = link.trim();
    let f = link.strip_prefix(LINK_PREFIX).unwrap_or(link);
    let f = f.rsplit('#').next().unwrap_or(f);
    (!f.is_empty()).then_some(f)
}

/// Whether `link` is the invitation this app opened and still holds: B's
/// own link opened or pasted on B's own computer (G9). Refused by the
/// `batonly://` handler and by the join screen with a plain message.
#[must_use]
pub(crate) fn is_own_link(link: &str) -> bool {
    let Some(f) = fragment(link) else {
        return false;
    };
    own()
        .as_ref()
        .and_then(|o| o.fragment.as_ref())
        .is_some_and(|o| same(o.as_bytes(), f.as_bytes()))
}

/// Equal, in time that does not depend on where they differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

fn client(state: &Approvals) -> Result<&Arc<crate::control_client::Client>, DecideError> {
    state
        .control()
        .ok_or_else(|| DecideError::code("no_connector"))
}

fn text<'a>(m: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    m.get(k).and_then(Value::as_str)
}

/// The app takes every open control-socket invitation it does not hold for
/// its own left-over: another client of the same user would lose its link too
/// (it ends closed).
///
/// An invitation the connector holds and this app did not open: it outlived
/// a crash or a forced quit, and while it is open the connector is off the
/// relay (G14A1-2).
#[derive(Debug, PartialEq, Eq)]
enum LeftOver {
    /// None is open.
    No,
    /// One was open and the connector took the cancel.
    Ended,
    /// One is open and the cancel did not go through.
    Held,
}

/// End a left-over invitation, naming its session. Call only while holding
/// [`FIRST_STATE`] and only when this app holds none.
async fn left_over<F, Fut>(call: &F) -> LeftOver
where
    F: Fn(&'static str, Map<String, Value>, Duration) -> Fut,
    Fut: Future<Output = Result<Map<String, Value>, DecideError>>,
{
    // No answer: nothing is known to be open.
    let Ok(mut state) = call("pair.state", Map::new(), SHORT).await else {
        return LeftOver::No;
    };
    // An unread link may be in the answer: wiped, it is nobody's to use.
    for key in ["link", "app_link"] {
        if let Some(Value::String(l)) = state.get_mut(key) {
            l.zeroize();
        }
    }
    let open = matches!(
        text(&state, "phase"),
        Some("waiting" | "connecting" | "words" | "confirming")
    );
    let Some(session) = text(&state, "session").filter(|_| open) else {
        return LeftOver::No;
    };
    let mut p = Map::new();
    p.insert("session".to_owned(), json!(session));
    if call("pair.cancel", p, SHORT).await.is_ok() {
        LeftOver::Ended
    } else {
        LeftOver::Held
    }
}

/// [`left_over`] under [`FIRST_STATE`]; `true` while one stays open.
async fn clear_with<F, Fut>(call: F) -> bool
where
    F: Fn(&'static str, Map<String, Value>, Duration) -> Fut,
    Fut: Future<Output = Result<Map<String, Value>, DecideError>>,
{
    let _first = FIRST_STATE.lock().await;
    our_session().is_none() && left_over(&call).await == LeftOver::Held
}

/// At app start, terms accepted or not (it only ends a link): with a client
/// of its own, which is dropped afterwards, so that no command gains one.
pub(crate) fn end_left_over_at_start() {
    let st = Approvals::new(true);
    tauri::async_runtime::spawn(async move {
        let _ = clear_with(|op, p, w| call_on(&st, op, p, w)).await;
    });
}

/// End an invitation left by an earlier run of the app. `{held}` is `true`
/// while one is still open. No terms gate: it only withdraws. It takes
/// nothing from the page and never touches this run's own invitation.
#[tauri::command]
pub async fn sharer_pair_clear_left_over(
    state: State<'_, Arc<Approvals>>,
) -> Result<Value, DecideError> {
    let st: &Approvals = &state;
    client(st)?;
    Ok(json!({"held": clear_with(|op, p, w| call_on(st, op, p, w)).await}))
}

/// Withdraw whatever this app opened. Never fails.
async fn cancel_with<F, Fut>(call: F) -> Value
where
    F: Fn(&'static str, Map<String, Value>, Duration) -> Fut,
    Fut: Future<Output = Result<Map<String, Value>, DecideError>>,
{
    // Gone for the window at once; kept as `LEAVING` until it is sent.
    let held = own().take().map(|o| o.session);
    if let Some(s) = held {
        *leaving() = Some(s);
    }
    let pending = leaving().clone();
    if pending.is_some() {
        send_cancel(&call, pending).await;
    }
    json!({})
}

/// One `pair.cancel`, naming `session` when there is one. The session stays
/// as leaving until the connector has answered, so a cancel that could not
/// be sent is tried again on exit.
async fn send_cancel<F, Fut>(call: &F, session: Option<String>)
where
    F: Fn(&'static str, Map<String, Value>, Duration) -> Fut,
    Fut: Future<Output = Result<Map<String, Value>, DecideError>>,
{
    let mut p = Map::new();
    if let Some(s) = &session {
        p.insert("session".to_owned(), json!(s));
        *leaving() = Some(s.clone());
    }
    let sent = call("pair.cancel", p, SHORT).await.is_ok();
    if !sent {
        // A line for a support log (no code, no session): why a link stayed open.
        batonly_core::elog!("batonly: a pairing withdrawal could not be sent");
    }
    if sent && let Some(s) = session {
        let mut l = leaving();
        if l.as_deref() == Some(s.as_str()) {
            *l = None;
        }
    }
}

async fn call_on(
    state: &Approvals,
    op: &'static str,
    params: Map<String, Value>,
    within: Duration,
) -> Result<Map<String, Value>, DecideError> {
    // A retried read of the first `pair.state` would find its link taken,
    // so no op is retried here.
    client(state)?
        .call(op, params, Some(PAIRING), within, false)
        .await
        .map(|(v, _)| v)
        .map_err(|e| e.error())
}

/// The window was closed (hidden or quit): the invitation is withdrawn,
/// so the connector goes back to the relay and the link stops working.
pub(crate) fn withdraw_on_close<R: tauri::Runtime>(app: &AppHandle<R>) {
    use tauri::Manager as _;
    if to_withdraw().is_none() {
        return;
    }
    let Some(st) = app.try_state::<Arc<Approvals>>() else {
        return;
    };
    let st = Arc::clone(&st);
    tauri::async_runtime::spawn(async move {
        let _ = cancel_with(|op, p, w| call_on(&st, op, p, w)).await;
    });
}

/// Before an update is installed (every platform): the invitation is
/// withdrawn and the answer awaited. On Windows the updater plugin ends the
/// process itself, so no exit event comes; this does not depend on one.
///
/// `install` runs after it, and the start clean-up does not run meanwhile
/// (G9d-1).
pub(crate) async fn withdraw_before_update<R: tauri::Runtime, T>(
    app: &AppHandle<R>,
    install: impl Future<Output = T>,
) -> T {
    use tauri::Manager as _;
    holding_invites(async {
        if to_withdraw().is_some()
            && let Some(st) = app.try_state::<Arc<Approvals>>()
        {
            let st = Arc::clone(&st);
            let _ = cancel_with(|op, p, w| call_on(&st, op, p, w)).await;
        }
        install.await
    })
    .await
}

/// A start clean-up under way ends first, and none runs until `then` has
/// returned.
async fn holding_invites<T>(then: impl Future<Output = T>) -> T {
    let _held = FIRST_STATE.lock().await;
    then.await
}

/// The longest the app waits for the withdrawal on the way out. A stuck read
/// holding the client's call lock can use all of it before the app quits (the
/// G18 quit test should expect that).
const EXIT_WAIT: Duration = Duration::from_secs(12);

/// The same, on the way out: waits (up to [`EXIT_WAIT`] in all, the wait for
/// the client's call lock included) because the process ends. A withdrawal
/// the close began and has not sent yet is sent again; the connector ignores
/// the second.
pub(crate) fn withdraw_on_exit<R: tauri::Runtime>(app: &AppHandle<R>) {
    use tauri::Manager as _;
    if to_withdraw().is_none() {
        return;
    }
    // `ExitRequested` and then `Exit` both come here: the wait is spent once.
    let waited = WAITED.swap(true, Ordering::SeqCst);
    let Some(st) = app.try_state::<Arc<Approvals>>() else {
        return;
    };
    let st = Arc::clone(&st);
    if waited {
        // A withdrawal still owed after that (the first cancel failed, or an
        // exit was prevented and the app kept running) is tried again, with
        // no wait.
        tauri::async_runtime::spawn(async move {
            let _ = cancel_with(|op, p, w| call_on(&st, op, p, w)).await;
        });
        return;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    tauri::async_runtime::spawn(async move {
        let _ = cancel_with(|op, p, w| call_on(&st, op, p, w)).await;
        let _ = tx.send(());
    });
    let _ = rx.recv_timeout(EXIT_WAIT);
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::needless_pass_by_value,
        clippy::type_complexity,
        clippy::map_unwrap_or
    )]
    use super::*;
    use std::sync::Mutex as StdMutex;
    use tauri::Manager;

    // The comparison copy is process-wide: every test that touches it takes this.
    static SERIAL: StdMutex<()> = StdMutex::new(());
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    type Log = Arc<StdMutex<Vec<(String, Map<String, Value>)>>>;
    type Answers = Vec<(&'static str, Result<Map<String, Value>, DecideError>)>;

    fn m(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    /// A fake connector: answers by op, and records what was sent.
    fn fake(
        answers: Answers,
    ) -> (
        Log,
        impl Fn(
            &'static str,
            Map<String, Value>,
            Duration,
        ) -> std::future::Ready<Result<Map<String, Value>, DecideError>>,
    ) {
        let log: Log = Arc::default();
        let l = log.clone();
        let f = move |op: &'static str, p: Map<String, Value>, _w: Duration| {
            l.lock().unwrap().push((op.to_owned(), p));
            let r = answers
                .iter()
                .find(|(o, _)| *o == op)
                .map(|(_, r)| r.clone())
                .unwrap_or_else(|| Ok(Map::new()));
            std::future::ready(r)
        };
        (log, f)
    }

    fn ops(log: &Log) -> Vec<String> {
        log.lock().unwrap().iter().map(|(o, _)| o.clone()).collect()
    }

    fn run<T>(f: impl Future<Output = T>) -> T {
        tauri::async_runtime::block_on(f)
    }

    fn forget_own() {
        *own() = None;
    }

    /// The record an invitation of this app would leave (C60: nothing in
    /// the app opens one any more, so the tests of what stays build it).
    fn hold(session: &str, link: &str) {
        *own() = Some(Own {
            session: session.to_owned(),
            fragment: fragment(link).map(|f| Zeroizing::new(f.to_owned())),
        });
    }

    fn open_ours() {
        hold("s1", "batonly://pair#SECRET1");
    }

    fn orphan() -> Map<String, Value> {
        m(json!({"phase": "waiting", "session": "old", "link": "batonly://pair#OLD"}))
    }

    fn cancel_params(log: &Log) -> Vec<Map<String, Value>> {
        log.lock()
            .unwrap()
            .iter()
            .filter(|(o, _)| o == "pair.cancel")
            .map(|(_, p)| p.clone())
            .collect()
    }

    /// G14A1-2: an invitation this run did not open is ended by its session;
    /// one that cannot be ended is said to be held.
    #[test]
    fn a_left_over_invitation_is_ended_by_name() {
        let _g = serial();
        forget_own();
        let (log, call) = fake(vec![("pair.state", Ok(orphan()))]);
        assert!(!run(clear_with(call)));
        assert_eq!(ops(&log), ["pair.state", "pair.cancel"]);
        assert_eq!(log.lock().unwrap()[1].1["session"], "old");
        let (_log, call) = fake(vec![
            ("pair.state", Ok(orphan())),
            ("pair.cancel", Err(DecideError::code("timeout"))),
        ]);
        assert!(run(clear_with(call)), "still open");
        for ended in ["none", "paired", "failed"] {
            let state = m(json!({"phase": ended, "session": "old"}));
            let (log, call) = fake(vec![("pair.state", Ok(state))]);
            assert!(!run(clear_with(call)));
            assert_eq!(ops(&log), ["pair.state"], "{ended}");
        }
    }

    /// This run's own invitation is not left over: nothing is read or sent.
    #[test]
    fn our_own_invitation_is_not_cleared_as_left_over() {
        let _g = serial();
        open_ours();
        let (log, call) = fake(vec![("pair.state", Ok(orphan()))]);
        assert!(!run(clear_with(call)));
        assert_eq!(ops(&log), Vec::<String>::new());
        assert!(our_session().is_some());
        forget_own();
    }

    #[test]
    fn cancel_withdraws_what_we_opened_and_never_fails() {
        let _g = serial();
        open_ours();
        let (log, call) = fake(vec![(
            "pair.cancel",
            Err(DecideError::code("no_connector")),
        )]);
        assert_eq!(run(cancel_with(call)), json!({}));
        assert_eq!(ops(&log), ["pair.cancel"]);
        assert!(our_session().is_none());
        assert!(!is_own_link("batonly://pair#SECRET1"));
        // It could not be sent, so it is tried again (on exit); once sent,
        // nothing of ours is open and the connector (and another client's
        // pairing) is not touched.
        let (log, call) = fake(vec![]);
        assert_eq!(run(cancel_with(call)), json!({}));
        assert_eq!(ops(&log), ["pair.cancel"]);
        let (log, call) = fake(vec![]);
        assert_eq!(run(cancel_with(call)), json!({}));
        assert_eq!(ops(&log), Vec::<String>::new());
    }

    #[test]
    fn the_open_handler_refuses_our_own_link_and_keeps_it_from_the_window() {
        let _g = serial();
        open_ours();
        let app = tauri::test::mock_app();
        let handle = app.handle().clone();
        handle.manage(crate::deep_link::Pending::default());
        let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n = sent.clone();
        // `listen_any`: the event goes to `main` (windows.rs), not to the app.
        tauri::Listener::listen_any(&handle, crate::deep_link::PAIR_LINK_EVENT, move |_| {
            n.fetch_add(1, Ordering::SeqCst);
        });
        // Someone else's link is kept for the window.
        crate::deep_link::opened(&handle, &["batonly://pair#OTHERS".to_owned()]);
        assert_eq!(
            crate::deep_link::take(&handle).as_deref(),
            Some("batonly://pair#OTHERS")
        );
        // Ours is refused: nothing is kept, and no `pair-link` goes out.
        let after_others = sent.load(Ordering::SeqCst);
        assert_eq!(after_others, 1, "the listener does count");
        crate::deep_link::opened(&handle, &["batonly://pair#SECRET1".to_owned()]);
        assert!(crate::deep_link::take(&handle).is_none());
        assert_eq!(
            sent.load(Ordering::SeqCst),
            after_others,
            "no pair-link for our own"
        );
        forget_own();
    }

    #[test]
    fn the_own_link_is_recognised_in_either_form() {
        let _g = serial();
        *own() = Some(Own {
            session: "s".to_owned(),
            fragment: Some(Zeroizing::new("abc-DEF_1".to_owned())),
        });
        assert!(is_own_link("batonly://pair#abc-DEF_1"));
        assert!(is_own_link("abc-DEF_1"));
        assert!(!is_own_link("batonly://pair#abc"));
        assert!(!is_own_link(""));
        forget_own();
    }

    #[test]
    fn the_connectors_https_form_is_recognised_when_the_batonly_form_is_opened() {
        let _g = serial();
        forget_own();
        hold("s1", "https://batonly.example/pair#FRAG-9");
        assert!(is_own_link("batonly://pair#FRAG-9"));
        assert!(!is_own_link("batonly://pair#FRAG-8"));
        forget_own();
    }

    /// The join screen and the link lookup go through the same check.
    #[test]
    fn the_join_screen_checks_the_own_link() {
        let lib = include_str!("lib.rs");
        let start = lib.split("async fn pair_start(").nth(1).unwrap();
        assert!(start[..start.find("\n}\n").unwrap()].contains("sharer_pair::is_own_link"));
        let relay = lib.split("async fn pair_link_relay(").nth(1).unwrap();
        assert!(relay[..relay.find("\n}\n").unwrap()].contains("sharer_pair::is_own_link"));
    }

    #[test]
    fn a_pasted_own_link_is_the_one_message() {
        // The join screen refuses with this sentence; the window's own line
        // (`OWN_LINK_LINE` in shareFlow.ts) says the same.
        assert!(OWN_LINK_MESSAGE.contains("made for someone else"));
        assert!(!OWN_LINK_MESSAGE.contains("batonly://"));
    }

    /// G9b-2: a pasted link with white space around it is still ours.
    #[test]
    fn an_own_link_with_white_space_is_still_refused() {
        let _g = serial();
        forget_own();
        open_ours();
        for pasted in [
            "batonly://pair#SECRET1 ",
            " batonly://pair#SECRET1",
            "\nbatonly://pair#SECRET1\r\n",
            "\t batonly://pair#SECRET1 \n",
        ] {
            assert!(is_own_link(pasted), "{pasted:?}");
        }
        assert!(!is_own_link("batonly://pair#SECRET1X "));
        forget_own();
    }

    /// G9b-4: every cancel names the session, and one with nothing held
    /// sends nothing at all.
    #[test]
    fn a_cancel_names_the_session_it_withdraws() {
        let _g = serial();
        forget_own();
        open_ours();
        let (log, call) = fake(vec![]);
        run(cancel_with(call));
        assert_eq!(cancel_params(&log), [m(json!({"session": "s1"}))]);
        let (log, call) = fake(vec![]);
        run(cancel_with(call));
        assert_eq!(ops(&log), Vec::<String>::new());
    }

    /// G9b-3: the session is kept for the exit path until the cancel is
    /// sent, so a close whose spawned cancel is still waiting is covered.
    #[test]
    fn a_withdrawal_not_yet_sent_is_still_there_for_the_exit() {
        let _g = serial();
        forget_own();
        open_ours();
        let seen = Arc::new(StdMutex::new(None));
        let s2 = seen.clone();
        let call = move |op: &'static str, _p: Map<String, Value>, _w: Duration| {
            if op == "pair.cancel" {
                // Gone for the window, still pending for the exit.
                *s2.lock().unwrap() = Some((our_session(), to_withdraw()));
            }
            std::future::ready(Ok(Map::new()))
        };
        run(cancel_with(call));
        assert_eq!(
            seen.lock().unwrap().clone(),
            Some((None, Some("s1".to_owned())))
        );
        assert!(to_withdraw().is_none(), "cleared once sent");
    }

    /// G9b-6: the close and exit wiring is still there. Removing a call
    /// fails this, and so does moving the close one below the early return.
    #[test]
    fn the_close_and_exit_paths_withdraw() {
        let bg = include_str!("background.rs");
        let body = bg.split("pub fn close_requested").nth(1).unwrap();
        let body = &body[..body.find("\n}\n").unwrap()];
        // Two calls: the early return (no state) and the normal path.
        assert_eq!(
            body.matches("sharer_pair::withdraw_on_close(app)").count(),
            2
        );
        let early = body.find("let Some(bg)").unwrap();
        assert!(body[early..early + 160].contains("withdraw_on_close"));
        // The normal one comes after the action is known, is chosen by
        // `withdraws_on_close`, and runs before the close steps.
        let action = body.find("bg.on_close()").expect("the action");
        let choice = body.find("withdraws_on_close(action)").expect("the choice");
        let normal = body.rfind("sharer_pair::withdraw_on_close(app)").unwrap();
        let steps = body.find("close_steps(action)").unwrap();
        assert!(action < choice && choice < normal && normal < steps);
        let lib = include_str!("lib.rs");
        let run = lib.split(".run(|app, event|").nth(1).unwrap();
        let run = &run[..run.find("});").unwrap()];
        assert!(run.contains("RunEvent::ExitRequested"));
        assert!(run.contains("RunEvent::Exit"));
        assert!(run.contains("sharer_pair::withdraw_on_exit(app)"));
    }

    /// G9d-1: the update waits for a start clean-up under way (the lock it
    /// holds), and keeps another out until it has installed.
    #[test]
    fn the_update_waits_for_the_lock_and_keeps_it_while_it_installs() {
        let _g = serial();
        forget_own();
        run(async {
            let under_way = FIRST_STATE.lock().await;
            let mut update = Box::pin(holding_invites(async {
                // What was held meanwhile is there to withdraw, and the
                // lock is still taken.
                (to_withdraw().is_some(), FIRST_STATE.try_lock().is_err())
            }));
            let waits = std::future::poll_fn(|cx| {
                std::task::Poll::Ready(update.as_mut().poll(cx).is_pending())
            })
            .await;
            assert!(waits);
            open_ours();
            drop(under_way);
            assert_eq!(update.await, (true, true));
        });
        forget_own();
    }

    /// G9c-N5: a cancel that could not be sent stays for the exit.
    #[test]
    fn a_cancel_that_failed_is_kept_for_the_exit() {
        let _g = serial();
        forget_own();
        open_ours();
        let (_l, call) = fake(vec![(
            "pair.cancel",
            Err(DecideError::code("no_connector")),
        )]);
        run(cancel_with(call));
        assert_eq!(to_withdraw().as_deref(), Some("s1"));
        let (_l, call) = fake(vec![]);
        run(cancel_with(call));
        assert!(to_withdraw().is_none());
    }

    /// G9c-1: the update install withdraws first, on every platform.
    #[test]
    fn the_update_install_withdraws_before_it_installs() {
        let up = include_str!("updates.rs");
        let body = up.split("pub async fn install<").nth(1).unwrap();
        let body = &body[..body.find("\n}\n").unwrap()];
        // The wrapped install is only built here, and run by the withdrawal.
        let a = body
            .find("let install = async {")
            .expect("the install is wrapped");
        let i = body.find(".install(bytes)").expect("installs");
        let w = body
            .find("withdraw_before_update(app, install).await")
            .expect("withdraws");
        assert!(a < i && i < w);
        // The restart happens inside the held part, not after it.
        assert!(body[i..w].contains("restart_app(app)"));
        assert!(!body[w..].contains("restart_app(app)"));
        assert!(!body.contains("app.restart()"));
        assert!(!body[..w].contains("install.await"));
        let src = include_str!("sharer_pair.rs");
        let withdraw = src
            .split("async fn withdraw_before_update<")
            .nth(1)
            .unwrap();
        let withdraw = &withdraw[..withdraw.find("\n}\n").unwrap()];
        let cancel = withdraw.find("cancel_with(").expect("cancels");
        let run = withdraw.find("install.await").expect("runs the install");
        assert!(cancel < run, "withdraw, then stop the service and install");
    }

    /// G9d (review rest): a second exit path with a withdrawal still owed
    /// tries it again, with no second wait.
    #[test]
    fn a_withdrawal_still_owed_is_tried_again_on_the_next_exit() {
        let src = include_str!("sharer_pair.rs");
        let f = src.split("pub(crate) fn withdraw_on_exit").nth(1).unwrap();
        let f = &f[..f.find("\n}\n").unwrap()];
        let swap = f.find("WAITED.swap(true").unwrap();
        let retry = f.find("if waited {").unwrap();
        let wait = f.find("recv_timeout(EXIT_WAIT)").unwrap();
        assert!(
            swap < retry && retry < wait,
            "the retry is before the one wait"
        );
        assert!(f[retry..wait].contains("cancel_with"), "it sends");
    }

    /// #1233 G9d-N4: with nothing open the update's withdrawal sends
    /// nothing, then installs.
    #[test]
    fn the_updates_withdrawal_with_nothing_open_installs() {
        let _g = serial();
        forget_own();
        *leaving() = None;
        let app = tauri::test::mock_app();
        let installed = run(withdraw_before_update(app.handle(), async { 7 }));
        assert_eq!(installed, 7);
        assert!(to_withdraw().is_none());
    }
}
