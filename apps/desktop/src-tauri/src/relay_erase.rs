//! "Erase my data on the server" (#561, U-25): `relay_erase_preview` and
//! `relay_erase`. Problems cross as a code plus parameters ([`IpcError`],
//! family `relay_erase` in the UI contract); the sentences are the web
//! view's.
//!
//! The web view can ask for the preview and, with the `plan_id` of the
//! preview it showed, for the erase. It can never say that the user
//! confirmed: `relay_erase` builds the question here, from a FRESH preview
//! (never from what the page sent), asks it in the system dialog
//! (`confirm.rs`, with its one second of read time), and only on that yes
//! calls the backend with `confirmed = true`. A fresh preview whose
//! `plan_id` is not the one the page showed is `preview_changed`, and
//! nothing is erased.

use std::future::Future;
use std::sync::Arc;

use batonly_client::backend::{AppBackend, BackendError, BackendResult};
use batonly_client::relay_backend;
use batonly_client::requester::{RelayErasePreview, RelayEraseResult};
use tauri::{AppHandle, Emitter as _, State};

use crate::AppState;
use crate::billing::IpcError;
use crate::confirm::{self, Answer, Question};

/// Tells the sheet where an erase is: `asking` (dialog open), `erasing`.
pub const PHASE_EVENT: &str = "relay-erase-phase";

/// The code when the plan the page showed is not the plan now.
const PREVIEW_CHANGED: &str = "preview_changed";

/// The question before erasing, from the backend's own preview.
#[must_use]
pub fn question(p: &RelayErasePreview) -> Question {
    // Dee's words (C48): no counts, no server address, no "identity". The
    // preview still says what is ended; the question says it in plain words.
    Question {
        // One decision per plan: a no holds for this plan, not for the next.
        target: format!("relay_erase:{}", p.plan_id),
        title: "Erase your data on the server?",
        message: "Erase what Batonly's server keeps for this computer? Your friends lose access, \
                  cards still with your agent stop, and anything not yet sent is dropped. Your \
                  cards and results stay on this computer."
            .to_owned(),
        yes: "Erase",
    }
}

/// A backend failure as a code and parameters. The backend's own text is
/// never passed on (it can hold the relay's): a failure without a code is
/// `internal`.
pub(crate) fn of_backend(e: &BackendError) -> IpcError {
    match e {
        BackendError::Coded { code, params } => {
            let mut c = IpcError::new(code);
            for (k, v) in params {
                c = c.with(k, v.clone());
            }
            c
        }
        // The worker never picked the call up (the backend says so in its
        // text; the text itself is not passed on): nothing ran.
        e if relay_backend::is_not_run(e) => IpcError::new("worker_busy"),
        e => e.code().map_or_else(IpcError::internal, IpcError::new),
    }
}

/// Run a blocking backend call off the async threads.
pub(crate) async fn blocking<T: Send + 'static>(
    backend: &Arc<dyn AppBackend>,
    f: impl FnOnce(&dyn AppBackend) -> BackendResult<T> + Send + 'static,
) -> Result<T, IpcError> {
    let b = Arc::clone(backend);
    tauri::async_runtime::spawn_blocking(move || f(b.as_ref()))
        .await
        .map_err(|_| IpcError::internal())?
        .map_err(|e| of_backend(&e))
}

/// The erase, with the dialog as `ask` (the app's system dialog; a stand-in
/// in tests). The only way `confirmed = true` reaches the backend is the
/// yes of `ask`, for a plan that is still the one the page showed.
///
/// # Errors
///
/// `preview_changed`, the codes of a refused dialog (`not_confirmed`,
/// `confirm_too_fast`, `dialog_open`, `confirm_wait`, `confirm_timed_out`),
/// and the backend's: `relay_unreachable`, `relay_refused`
/// (`retry_after_ms`), `busy`, `relay_unknown`, `partly_erased`, `worker_busy` (the app was busy, nothing
/// ran), `internal`.
pub async fn erase<F, Fut>(
    backend: &Arc<dyn AppBackend>,
    plan_id: String,
    ask: F,
) -> Result<RelayEraseResult, IpcError>
where
    F: FnOnce(Question) -> Fut,
    Fut: Future<Output = Answer>,
{
    let fresh = blocking(backend, |b| b.relay_erase_preview()).await?;
    if plan_id.is_empty() || fresh.plan_id != plan_id {
        return Err(IpcError::new(PREVIEW_CHANGED));
    }
    if let Some(code) = ask(question(&fresh)).await.refusal() {
        return Err(IpcError::new(code));
    }
    blocking(backend, move |b| b.relay_erase(true, &plan_id)).await
}

/// What erasing would remove or end, with nothing changed: the counts, the
/// relay hosts (`relay_assumed` when no pair names one) and the `plan_id`
/// to hand to `relay_erase`.
///
/// # Errors
///
/// `relay_unknown`, `internal`.
#[tauri::command]
pub async fn relay_erase_preview(
    state: State<'_, AppState>,
) -> Result<RelayErasePreview, IpcError> {
    blocking(&state.backend, |b| b.relay_erase_preview()).await
}

/// Erase this computer's data on the relay and forget every pair here,
/// after the system dialog. Takes only the `plan_id` the screen showed.
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub async fn relay_erase(
    app: AppHandle,
    state: State<'_, AppState>,
    plan_id: String,
) -> Result<RelayEraseResult, IpcError> {
    erase_with_dialog(
        &state.backend,
        plan_id,
        |phase| {
            let _ = app.emit_to(crate::windows::MAIN, PHASE_EVENT, phase);
        },
        |q| confirm::ask(&app, q),
    )
    .await
}

/// The whole composition behind the command: look again, ask with `ask`
/// (telling the sheet the phases through `emit`), refuse unless the answer is
/// Yes, and only then erase. The command holds no logic of its own, so a test
/// with fakes covers every step.
///
/// # Errors
///
/// As [`erase`].
pub async fn erase_with_dialog<E, A, Fut>(
    backend: &Arc<dyn AppBackend>,
    plan_id: String,
    emit: E,
    ask: A,
) -> Result<RelayEraseResult, IpcError>
where
    E: Fn(&'static str),
    A: FnOnce(Question) -> Fut,
    Fut: Future<Output = Answer>,
{
    erase(backend, plan_id, |q| ask_with_phases(emit, ask, q)).await
}

/// Ask the question with `ask` (the system dialog), telling the sheet where
/// the erase is through `emit`: `asking` while the dialog is open, and
/// `erasing` once the yes is in. The answer is `ask`'s, unchanged: the erase
/// runs on exactly the answer that came back.
async fn ask_with_phases<E, A, Fut>(emit: E, ask: A, q: Question) -> Answer
where
    E: Fn(&'static str),
    A: FnOnce(Question) -> Fut,
    Fut: Future<Output = Answer>,
{
    emit("asking");
    let answer = ask(q).await;
    if answer == Answer::Yes {
        emit("erasing");
    }
    answer
}

#[cfg(test)]
mod tests {
    use super::*;
    use batonly_client::backend::EventSink;
    use batonly_client::model::{AgentSummary, SendTaskRequest, TaskView};
    use std::sync::Mutex;

    /// A backend that records what `relay_erase` was called with.
    struct Fake {
        plan: String,
        erased_with: Mutex<Vec<(bool, String)>>,
        fail: Option<BackendError>,
    }

    impl Fake {
        fn new(plan: &str) -> Arc<Self> {
            Arc::new(Self {
                plan: plan.to_owned(),
                erased_with: Mutex::default(),
                fail: None,
            })
        }
    }

    fn unused<T>() -> BackendResult<T> {
        Err(BackendError::Other("unused".into()))
    }

    impl AppBackend for Fake {
        fn agents(&self) -> BackendResult<Vec<AgentSummary>> {
            unused()
        }
        fn tasks(&self) -> BackendResult<Vec<TaskView>> {
            unused()
        }
        fn task(&self, _: &str) -> BackendResult<TaskView> {
            unused()
        }
        fn send(&self, _: SendTaskRequest) -> BackendResult<TaskView> {
            unused()
        }
        fn answer(&self, _: &str, _: &str) -> BackendResult<TaskView> {
            unused()
        }
        fn cancel(&self, _: &str) -> BackendResult<TaskView> {
            unused()
        }
        fn set_sink(&self, _: Arc<dyn EventSink>) {}
        fn relay_erase_preview(&self) -> BackendResult<RelayErasePreview> {
            Ok(RelayErasePreview {
                pairs: 2,
                open_tasks: 1,
                queued_messages: 0,
                relays: vec!["relay.example".into()],
                relay_assumed: false,
                plan_id: self.plan.clone(),
            })
        }
        fn relay_erase(&self, confirmed: bool, plan_id: &str) -> BackendResult<RelayEraseResult> {
            self.erased_with
                .lock()
                .unwrap()
                .push((confirmed, plan_id.to_owned()));
            if let Some(BackendError::Coded { code, params }) = &self.fail {
                return Err(BackendError::Coded {
                    code,
                    params: params.clone(),
                });
            }
            Ok(RelayEraseResult {
                pairs_removed: 2,
                tasks_ended: 1,
                peers_told: 2,
                keys_pending: false,
                relays_erased: vec!["relay.example".into()],
            })
        }
    }

    fn run(
        fake: &Arc<Fake>,
        plan: &str,
        answer: Answer,
    ) -> (Result<RelayEraseResult, IpcError>, Option<Question>) {
        let backend: Arc<dyn AppBackend> = fake.clone();
        let asked = Mutex::new(None);
        let r = tauri::async_runtime::block_on(erase(&backend, plan.to_owned(), |q| {
            *asked.lock().unwrap() = Some(q);
            async move { answer }
        }));
        (r, asked.into_inner().unwrap())
    }

    fn code(r: Result<RelayEraseResult, IpcError>) -> String {
        serde_json::to_value(r.unwrap_err()).unwrap()["code"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    #[test]
    fn a_yes_for_the_plan_shown_erases_with_confirmed_true() {
        let fake = Fake::new("p1");
        let (r, asked) = run(&fake, "p1", Answer::Yes);
        assert_eq!(r.unwrap().pairs_removed, 2);
        assert!(asked.is_some());
        assert_eq!(*fake.erased_with.lock().unwrap(), [(true, "p1".to_owned())]);
    }

    #[test]
    fn a_changed_plan_erases_nothing_and_asks_nothing() {
        let fake = Fake::new("p2");
        let (r, asked) = run(&fake, "p1", Answer::Yes);
        assert_eq!(code(r), "preview_changed");
        assert!(asked.is_none(), "no dialog for a plan the user didn't see");
        assert!(fake.erased_with.lock().unwrap().is_empty());
    }

    #[test]
    fn no_plan_at_all_is_a_changed_plan() {
        let fake = Fake::new("");
        let (r, asked) = run(&fake, "", Answer::Yes);
        assert_eq!(code(r), "preview_changed");
        assert!(asked.is_none());
        assert!(fake.erased_with.lock().unwrap().is_empty());
    }

    #[test]
    fn a_declined_dialog_erases_nothing() {
        for (answer, want) in [
            (Answer::No, "not_confirmed"),
            (Answer::TooFast, "confirm_too_fast"),
            (Answer::Busy, "dialog_open"),
            (Answer::TooSoon, "confirm_wait"),
            (Answer::TimedOut, "confirm_timed_out"),
        ] {
            let fake = Fake::new("p1");
            let (r, _) = run(&fake, "p1", answer);
            assert_eq!(code(r), want);
            assert!(fake.erased_with.lock().unwrap().is_empty(), "{want}");
        }
    }

    #[test]
    fn the_command_takes_only_a_plan_id() {
        // The page can't pass `confirmed`: neither command has a parameter
        // for it, and the only `true` handed to the backend is the dialog's.
        let source = include_str!("relay_erase.rs");
        let command = source
            .split("pub async fn relay_erase(")
            .nth(1)
            .and_then(|s| s.split(')').next())
            .expect("the command's parameters");
        assert!(!command.contains("confirmed"), "{command}");
        let production = source.split("#[cfg(test)]").next().unwrap();
        assert_eq!(production.matches("relay_erase(true").count(), 1);
    }

    #[test]
    fn the_backend_failures_cross_as_codes_without_text() {
        let mut params = serde_json::Map::new();
        params.insert("retry_after_ms".into(), 5000.into());
        let mut fake = Fake::new("p1");
        Arc::get_mut(&mut fake).unwrap().fail = Some(BackendError::Coded {
            code: "relay_refused",
            params,
        });
        let (r, _) = run(&fake, "p1", Answer::Yes);
        let v = serde_json::to_value(r.unwrap_err()).unwrap();
        assert_eq!(v["code"], "relay_refused");
        assert_eq!(v["params"]["retry_after_ms"], 5000);
        // A failure with no code never carries the backend's words.
        let e = of_backend(&BackendError::Other("raw relay text".into()));
        assert!(
            !serde_json::to_string(&e)
                .unwrap()
                .contains("raw relay text")
        );
    }

    #[test]
    fn a_busy_worker_is_not_an_unknown_failure() {
        let e = of_backend(&BackendError::Other(
            "The app is busy with the network; nothing was done. Try again.".into(),
        ));
        assert_eq!(serde_json::to_value(e).unwrap()["code"], "worker_busy");
    }

    #[test]
    fn the_dialog_counts_this_computers_unsent_messages_only() {
        let p = RelayErasePreview {
            pairs: 1,
            open_tasks: 0,
            queued_messages: 4,
            relays: vec!["a.example".into(), "b.example".into()],
            relay_assumed: false,
            plan_id: "p".into(),
        };
        let m = question(&p).message;
        // C48 (Dee): one fixed sentence; no counts, no addresses.
        assert!(m.contains("anything not yet sent is dropped"), "{m}");
        assert!(!m.contains('4') && !m.contains("a.example"), "{m}");
        let _ = p;
    }

    #[test]
    fn the_dialog_reads_right_with_no_relay_and_with_no_pairs() {
        let p = RelayErasePreview {
            pairs: 0,
            open_tasks: 0,
            queued_messages: 0,
            relays: vec![],
            relay_assumed: false,
            plan_id: "p".into(),
        };
        let m = question(&p).message;
        assert!(
            m.starts_with("Erase what Batonly's server keeps for this computer?"),
            "{m}"
        );
        assert!(!m.contains("  "), "{m}");
    }

    #[test]
    fn the_busy_test_uses_the_backends_own_text() {
        for (t, m) in [(true, false), (false, true), (false, false)] {
            let e = of_backend(&BackendError::Other(
                relay_backend::not_run_text(t, m).into(),
            ));
            assert_eq!(serde_json::to_value(e).unwrap()["code"], "worker_busy");
        }
    }

    #[test]
    fn the_command_is_exactly_the_composition_with_the_apps_dialog_and_event() {
        // The Tauri command can't be run in a test (the dialog and the event
        // need a real app window), so its whole text is pinned instead:
        // spaces aside, it is this and nothing else. Any extra statement,
        // wrapper, helper or changed argument fails here.
        let source = include_str!("relay_erase.rs");
        let production = source.split("#[cfg(test)]").next().unwrap();
        let command = production
            .split("pub async fn relay_erase(")
            .nth(1)
            .and_then(|s| s.split("\n}\n").next())
            .expect("the command");
        let squeezed: String = command.split_whitespace().collect();
        let want: String = r"
            app: AppHandle,
            state: State<'_, AppState>,
            plan_id: String,
        ) -> Result<RelayEraseResult, IpcError> {
            erase_with_dialog(
                &state.backend,
                plan_id,
                |phase| {
                    let _ = app.emit_to(crate::windows::MAIN, PHASE_EVENT, phase);
                },
                |q| confirm::ask(&app, q),
            )
            .await
        "
        .split_whitespace()
        .collect();
        assert_eq!(squeezed, want);
        assert_eq!(production.matches("confirm::ask(").count(), 1);
        assert_eq!(production.matches("relay_erase(true").count(), 1);
    }

    /// Run the whole composition with a fake dialog; returns the result, the
    /// phases told, and the number of backend erase calls.
    fn composed(
        plan_asked: &str,
        plan_now: &str,
        answer: Answer,
    ) -> (Result<RelayEraseResult, IpcError>, Vec<&'static str>, usize) {
        let fake = Fake::new(plan_now);
        let backend: Arc<dyn AppBackend> = fake.clone();
        let phases = Mutex::new(Vec::new());
        let r = tauri::async_runtime::block_on(erase_with_dialog(
            &backend,
            plan_asked.to_owned(),
            |p| phases.lock().unwrap().push(p),
            |_| async move { answer },
        ));
        let calls = fake.erased_with.lock().unwrap().len();
        (r, phases.into_inner().unwrap(), calls)
    }

    #[test]
    fn the_composition_erases_only_on_a_yes_for_the_plan_shown() {
        for answer in [
            Answer::Yes,
            Answer::No,
            Answer::TimedOut,
            Answer::TooFast,
            Answer::Busy,
            Answer::TooSoon,
        ] {
            let (r, phases, calls) = composed("p1", "p1", answer);
            let yes = answer == Answer::Yes;
            assert_eq!(calls, usize::from(yes), "{answer:?}");
            assert_eq!(r.is_ok(), yes, "{answer:?}");
            let want: &[&str] = if yes {
                &["asking", "erasing"]
            } else {
                &["asking"]
            };
            assert_eq!(phases, want, "{answer:?}");
            if !yes {
                assert_eq!(code(r), answer.refusal().unwrap(), "{answer:?}");
            }
        }
    }

    #[test]
    fn the_composition_with_a_changed_or_empty_plan_asks_and_erases_nothing() {
        for asked in ["old", ""] {
            let (r, phases, calls) = composed(asked, "p1", Answer::Yes);
            assert_eq!(calls, 0, "{asked:?}");
            assert!(phases.is_empty(), "{asked:?}");
            assert_eq!(code(r), "preview_changed");
        }
    }

    #[test]
    fn the_dialog_names_no_address_counts_and_what_stays() {
        let p = RelayErasePreview {
            pairs: 1,
            open_tasks: 3,
            queued_messages: 0,
            relays: vec!["relay.example".into(), "bad”\u{202e}host".into()],
            relay_assumed: false,
            plan_id: "p".into(),
        };
        let q = question(&p);
        // C48 (Dee): Batonly's server, never an address; no counts.
        assert_eq!(
            q.message,
            "Erase what Batonly's server keeps for this computer? Your friends lose access, \
             cards still with your agent stop, and anything not yet sent is dropped. Your \
             cards and results stay on this computer."
        );
        assert_eq!(q.yes, "Erase");
        // The same words whatever the plan says.
        let assumed = question(&RelayErasePreview {
            relay_assumed: true,
            ..p
        });
        assert_eq!(assumed.message, q.message);
    }
}
