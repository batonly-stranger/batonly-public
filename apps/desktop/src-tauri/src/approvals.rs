//! B's approvals on the desktop (#16; task-lifecycle.md § Auth-required).
//!
//! When this computer also runs Batonly's connector (it shares an agent),
//! a task that uses a skill granted `ask` waits in `AUTH_REQUIRED` until B
//! decides. The app lists those tasks (read from the connector's task
//! store, read-only, so it works whether or not the connector runs and
//! never changes its files), notifies when a new one arrives, and sends
//! B's decision to the running connector through its command queue
//! (`task.approve` / `task.deny`), the same way `batonly connector
//! approve` does. With no answer by the grant's deadline the connector
//! rejects the task (`approval_timeout`): the default is no.
//!
//! The connector's data directory is looked up on every pass by the
//! connector library's lookup (`connector_dir`,
//! `batonly_connector::discovery`): `$BATONLY_CONNECTOR_DIR`, the folder
//! the installed service unit records, then `~/.config/batonly-provider` or
//! the old `~/.config/batonly` a connector set up there keeps.
//!
//! While the connector's control socket (Windows: its named pipe, #387 PR
//! E2c) is up with events (#387 PR F3a, [`crate::control_client`]), the list is read with
//! `approvals.list`, a decision is sent as `task.approve` or `task.deny`
//! over the socket, and `approvals-updated` is fed from the
//! `approval.waiting` and `approval.ended` events; the 3 s look then
//! waits. Without the socket (not reachable, an older connector without
//! `events`, Windows) the look and the file queue above are the fallback,
//! unchanged (D7).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use batonly_connector::daemon::{self, CommandOutcome, CommandState, PendingApproval};
use batonly_connector::discovery::{self, DiscoveryEnv, DiscoveryError};
use batonly_core::types::Timestamp;
use batonly_relay_client::device_dir::DataDir;
use serde::Serialize;
use serde_json::json;
use tauri::{AppHandle, Emitter, Manager};

use crate::notices::{Notice, Target};

/// Sent with the current [`ApprovalsState`] whenever it changes.
pub const APPROVALS_EVENT: &str = "approvals-updated";
/// How often the connector's task store is looked at.
const LOOK_EVERY: Duration = Duration::from_secs(3);
/// How long a decision waits for the connector to run it.
const DECIDE_WAIT: Duration = Duration::from_secs(10);
/// Most characters of A's text, and of A's device name, in a notification.
const NOTIFY_TEXT: usize = 120;
const NOTIFY_NAME: usize = 40;

/// One task waiting for B, as the window shows it: the connector's view
/// ([`PendingApproval`]: the kind of approval, the message part by part
/// with file contents, the marker codes, `ready`, `unseen` and the `view`
/// an approval must name), and who asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApprovalView {
    /// What B is shown and asked to approve, as the connector built it.
    /// Everything of A's in it is untrusted: shown as text only.
    #[serde(flatten)]
    pub request: PendingApproval,
    /// Who asked: the paired device's name (untrusted text), if it gave one.
    pub requester_name: Option<String>,
    pub requester_id: String,
    /// Another device paired with this connector uses the same name (as
    /// shown): the name is the other device's choice, so the window says
    /// to go by the device ID.
    pub name_shared: bool,
}

/// Why a decision didn't take effect: a code the window words (the
/// connector's `reason`, or one of this module's), and named values for
/// those words (ui-contract.md § 2.12.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DecideError {
    pub code: String,
    pub params: serde_json::Map<String, serde_json::Value>,
}

/// `e` as the app's window may say it: a store that could not be opened names its path in the connector's text
/// (for the log and the terminal), so here it is the app's words without it (#1573, Dee's rule).
fn app_words(e: &impl std::fmt::Display) -> String {
    let text = e.to_string();
    if text.contains(batonly_core::sqlite_open::UNOPENABLE_CAUSE) {
        batonly_core::sqlite_open::UNOPENABLE_APP_TEXT.to_owned()
    } else {
        text
    }
}

impl DecideError {
    pub(crate) fn code(code: &str) -> Self {
        Self {
            code: code.to_owned(),
            params: serde_json::Map::new(),
        }
    }

    /// With the connector's own line, for a code the window has no words for.
    fn with_message(code: &str, message: &str) -> Self {
        let mut e = Self::code(code);
        e.params.insert("message".to_owned(), json!(message));
        e
    }
}

/// Why nothing can be decided now, as [`Approvals::decide`] would refuse
/// it, from what `state` read: checked before a decision is asked about.
#[must_use]
pub fn not_ready_to_decide(state: &ApprovalsState) -> Option<&'static str> {
    if !state.available {
        Some("no_connector")
    } else if !state.running {
        Some("connector_not_running")
    } else {
        None
    }
}

/// What the window shows about approvals.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ApprovalsState {
    /// This computer has a connector.
    pub available: bool,
    /// It is running, so a decision takes effect now.
    pub running: bool,
    /// Why the list can't be read (another connector version), if so.
    pub problem: Option<String>,
    /// Oldest deadline first.
    pub items: Vec<ApprovalView>,
}

/// Where this computer's connector keeps its data, as every program that
/// looks for it finds it ([`discovery::find_connector`], #387):
/// `$BATONLY_CONNECTOR_DIR` (absolute only), the folder the installed
/// service unit records, then where a connector started with no
/// `--data-dir` looks. The app's `$BATONLY_DATA_DIR` is not read: in the
/// app's environment it names the app's own folder (the app refuses to
/// share one with a running connector), and a connector service has its
/// own copy in its unit file. The app's own data folder is not looked at
/// either.
///
/// `Ok(None)`: no connector is set up (neither its config nor its task
/// store exists). `Ok(Some((dir, running)))`: where it is and whether it
/// runs.
///
/// # Errors
///
/// The lookup's code ([`discovery::DATA_DIR_AMBIGUOUS`]: both default
/// folders hold a connector and none of them runs); [`problem_text`]
/// words it for the window.
pub fn connector_dir() -> Result<discovery::Found, DiscoveryError> {
    discovery::find_connector(&DiscoveryEnv::from_process())
}

/// The app's log line for the lookup's notes (codes only: their values are
/// folder names), or `None` when there are none.
fn notes_line(codes: &[&'static str]) -> Option<String> {
    (!codes.is_empty()).then(|| format!("batonly: connector lookup: {}", codes.join(", ")))
}

/// The folder and whether it runs, when a connector is set up there.
fn located(found: discovery::Found) -> Option<(PathBuf, bool)> {
    found.set_up.then_some((found.dir, found.running))
}

/// The window's words for a lookup's code (D6: the library gives codes and
/// values, the app the words).
fn problem_text(e: &DiscoveryError) -> String {
    let param = |k: &str| e.params.get(k).and_then(|v| v.as_str()).unwrap_or("?");
    match e.code {
        discovery::DATA_DIR_AMBIGUOUS => format!(
            "Batonly cannot tell which folder your connector uses: both {} and {} hold one. \
             Keep the one you use and move the other one's connector folder away.",
            param("legacy_dir"),
            param("provider_dir")
        ),
        code => format!("Batonly cannot find your connector ({code})."),
    }
}

/// [`Approvals::state`] for what the lookup found.
fn state_for(found: Result<Option<(PathBuf, bool)>, DiscoveryError>) -> ApprovalsState {
    let (dir, running) = match found {
        Ok(Some(found)) => found,
        Ok(None) => return ApprovalsState::default(),
        // A connector exists, but which folder is its is not known.
        Err(e) => {
            return ApprovalsState {
                available: true,
                problem: Some(problem_text(&e)),
                ..ApprovalsState::default()
            };
        }
    };
    let mut st = ApprovalsState {
        available: true,
        running,
        ..ApprovalsState::default()
    };
    // Set up with only its config: no task store, so nothing waits yet.
    if !discovery::can_read_approvals(&dir) {
        return st;
    }
    match daemon::pending_approvals(&dir) {
        Ok(mut pending) => {
            name_cards(&dir, &mut pending);
            st.items = views(&dir, pending);
        }
        Err(e) => st.problem = Some(format!("Approvals can't be read: {}", app_words(&e))),
    }
    st
}

/// What the window was last told, for [`publish`].
#[derive(Debug)]
struct Shown {
    /// The state last sent with [`APPROVALS_EVENT`].
    last: Option<ApprovalsState>,
    /// No list was read yet: the first one's new tasks get one summary
    /// notification, so a restart doesn't repeat every waiting task.
    first: bool,
}

/// B's approvals for this app.
#[derive(Debug)]
pub struct Approvals {
    /// Whether to look for a connector at all (`false`: simulated peers, no
    /// approvals).
    enabled: bool,
    /// A fixed connector directory (tests).
    fixed: Option<PathBuf>,
    /// Tasks already notified about.
    seen: Mutex<HashSet<String>>,
    /// The lookup's note codes last logged: each change is logged once.
    noted: Mutex<Vec<&'static str>>,
    /// What the window was last told.
    shown: Mutex<Shown>,
    /// The system's notices for waiting cards (C71).
    cards: crate::card_notice::Tracker,
    /// The connector's control socket (#387 PR F3a), when enabled.
    #[cfg(any(unix, windows))]
    control: Option<Arc<crate::control_client::Client>>,
}

impl Approvals {
    #[must_use]
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            fixed: None,
            seen: Mutex::new(HashSet::new()),
            noted: Mutex::new(Vec::new()),
            shown: Mutex::new(Shown {
                last: None,
                first: true,
            }),
            cards: crate::card_notice::Tracker::default(),
            #[cfg(any(unix, windows))]
            control: enabled.then(|| {
                Arc::new(crate::control_client::Client::new(Box::new(|| {
                    locate().map_err(|e| DecideError {
                        code: e.code.to_owned(),
                        params: e.params,
                    })
                })))
            }),
        }
    }

    #[cfg(test)]
    fn at(dir: &Path) -> Self {
        Self {
            fixed: Some(dir.to_path_buf()),
            ..Self::new(false)
        }
    }

    /// The same, with `control` as its socket client (tests).
    #[cfg(all(test, unix))]
    pub(crate) fn with_control(control: Arc<crate::control_client::Client>) -> Self {
        Self {
            control: Some(control),
            ..Self::new(false)
        }
    }

    /// The socket client, when the events connection is up.
    #[cfg(any(unix, windows))]
    pub(crate) fn live_control(&self) -> Option<&Arc<crate::control_client::Client>> {
        self.control.as_ref().filter(|c| c.live_dir().is_some())
    }

    /// The socket client (`None` with simulated peers).
    #[cfg(any(unix, windows))]
    pub(crate) fn control(&self) -> Option<&Arc<crate::control_client::Client>> {
        self.control.as_ref()
    }

    fn dir(&self) -> Result<Option<(PathBuf, bool)>, DiscoveryError> {
        if let Some(d) = &self.fixed {
            return Ok(Some((d.clone(), daemon::is_running(d))));
        }
        if !self.enabled {
            return Ok(None);
        }
        let found = connector_dir()?;
        if let Some(line) = self.notes_changed(&found.notes) {
            batonly_core::elog!("{line}");
        }
        Ok(located(found))
    }

    /// The log line for `notes` when their codes differ from the last ones
    /// seen (an ignored relative `$BATONLY_CONNECTOR_DIR`, a unit folder
    /// with no connector, ...), so they are not silent and not repeated
    /// every pass.
    fn notes_changed(&self, notes: &[discovery::Coded]) -> Option<String> {
        let codes: Vec<&'static str> = notes.iter().map(|n| n.code).collect();
        let mut last = self
            .noted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *last == codes {
            return None;
        }
        *last = codes;
        notes_line(&last)
    }

    /// The current state: whether there is a connector, whether it runs,
    /// and the tasks waiting for B, from the task store (the look).
    #[must_use]
    pub fn state(&self) -> ApprovalsState {
        state_for(self.dir())
    }

    /// The current state, over the control socket while it is up
    /// (`approvals.list`), else from the task store as [`Self::state`].
    pub async fn current(self: &Arc<Self>) -> ApprovalsState {
        #[cfg(any(unix, windows))]
        if let Some(c) = self.live_control()
            && let Ok((dir, _, items)) = c.approvals().await
        {
            // The names come from the peer files: off the async threads.
            if let Ok(st) =
                tauri::async_runtime::spawn_blocking(move || socket_state(&dir, items)).await
            {
                return st;
            }
        }
        let a = Arc::clone(self);
        tauri::async_runtime::spawn_blocking(move || a.state())
            .await
            .unwrap_or_default()
    }

    /// Approve (`true`) or decline the task. Returns its new state.
    ///
    /// An approval names the `view` the window showed
    /// ([`PendingApproval::view`]); the connector refuses it when what B
    /// would be shown now differs. `unseen_ack`: B said to approve although
    /// part of the request can't be shown. `note`: B's note to A on a
    /// decline (#407), checked by the connector (`bad_request` with
    /// `params.member: "note"` when too long or not plain text); ignored on
    /// an approval.
    ///
    /// # Errors
    ///
    /// A code: no connector (`no_connector`), it isn't running
    /// (`connector_not_running`), it didn't answer in time (`queued_*`: the
    /// decision then runs when it can), or the connector's `reason` for
    /// refusing (`view_changed`, `files_not_shown`,
    /// `unseen_not_acknowledged`, `view_required`,
    /// `not_awaiting_approval`, …; `refused` when it gave none).
    pub async fn decide(
        &self,
        task_id: &str,
        approve: bool,
        view: Option<&str>,
        unseen_ack: bool,
        note: Option<&str>,
    ) -> Result<String, DecideError> {
        // Over the socket while it is up; when nothing could be sent there,
        // through the file queue as before (D7).
        #[cfg(any(unix, windows))]
        if let Some(c) = self.live_control() {
            use crate::control_client::CallError;
            match c
                .decide(decision(task_id, approve, view, unseen_ack, note))
                .await
            {
                Err(CallError::NotSent(_)) => {}
                r => return r.map_err(|e| e.error()),
            }
        }
        let (dir, running) = match self.dir() {
            Ok(Some(found)) => found,
            Ok(None) => return Err(DecideError::code("no_connector")),
            // Which folder is the connector's is not known: nothing can
            // be decided. The lookup's code goes with it, for the window.
            Err(e) => return Err(not_found_refusal(&e)),
        };
        if !running {
            return Err(DecideError::code("connector_not_running"));
        }
        // Never upgrade a running connector's command store.
        daemon::check_command_queue(&dir)
            .map_err(|e| DecideError::with_message("command_queue", &app_words(&e)))?;
        let body = decision(task_id, approve, view, unseen_ack, note);
        match daemon::submit_command(&dir, &body, DECIDE_WAIT).await {
            Ok(CommandOutcome::Done(v)) if v["ok"] == true => {
                Ok(v["task"]["state"].as_str().unwrap_or("").to_owned())
            }
            Ok(CommandOutcome::Done(v)) => Err(refusal(&v)),
            Ok(CommandOutcome::Queued(st)) => Err(DecideError::code(match st {
                CommandState::NotRunning => "queued_not_running",
                CommandState::Starting => "queued_starting",
                CommandState::Waiting => "queued_waiting",
                CommandState::Running => "queued_running",
            })),
            Err(e) => Err(DecideError::with_message("command_failed", &app_words(&e))),
        }
    }

    /// The task IDs of the cards that wait, while the last list was read
    /// without a problem (`None` before the first read, and while the
    /// connector can't be found or its list read: a card notice's click
    /// then waits for the next good read).
    pub(crate) fn waiting_ids(&self) -> Option<Vec<String>> {
        let shown = self
            .shown
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let last = shown.last.as_ref().filter(|s| readable(s))?;
        Some(
            last.items
                .iter()
                .map(|a| a.request.task_id.clone())
                .collect(),
        )
    }

    /// The system's notices for waiting cards, with the cards each is about.
    pub(crate) fn card_notices(&self) -> &crate::card_notice::Tracker {
        &self.cards
    }

    /// The tasks in `items` not notified about yet whose deadline hasn't
    /// passed at `now`; all of them are remembered.
    fn new_ones<'a>(&self, items: &'a [ApprovalView], now: Timestamp) -> Vec<&'a ApprovalView> {
        let mut seen = self
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        items
            .iter()
            .filter(|a| seen.insert(a.request.task_id.clone()))
            .filter(|a| a.request.deadline.is_none_or(|d| d > now))
            .collect()
    }
}

/// Where the connector is and whether it runs, as [`Approvals::state`]
/// looks it up (without logging the lookup's notes, which the look does).
#[cfg(any(unix, windows))]
fn locate() -> Result<Option<(PathBuf, bool)>, DiscoveryError> {
    connector_dir().map(located)
}

/// The window's state from an `approvals.list` read over the socket: the
/// connector runs, and the names come from its peer files, as for the look.
#[cfg(any(unix, windows))]
pub(crate) fn socket_state(dir: &Path, items: Vec<PendingApproval>) -> ApprovalsState {
    ApprovalsState {
        available: true,
        running: true,
        problem: None,
        items: views(dir, items),
    }
}

/// A decision while the connector's folder is not known: the connector
/// can't act (`connector_not_running`), with the lookup's code as
/// `lookup` so the window can say why.
fn not_found_refusal(e: &DiscoveryError) -> DecideError {
    let mut d = DecideError::code("connector_not_running");
    d.params.insert("lookup".to_owned(), json!(e.code));
    d
}

/// The connector command for B's decision: `task.approve` with the view
/// the window showed (and `unseen_ack` only when B gave it), or
/// `task.deny`, which names no view and carries B's note when B wrote one
/// (#407; never on an approval). An approval carries `confirmed: true`
/// (#387 PR E2: the connector refuses a `task.approve` without it,
/// `not_confirmed`): its one caller, `card_box::decide_open_card`, sends
/// it only for "Pass to my agent" pressed in the decision box, the one
/// window that may call it (C47, N10). A denial needs no confirmation.
fn decision(
    task_id: &str,
    approve: bool,
    view: Option<&str>,
    unseen_ack: bool,
    note: Option<&str>,
) -> serde_json::Value {
    if !approve {
        let mut body = json!({"op": "task.deny", "task": task_id});
        if let Some(note) = note {
            body["note"] = json!(note);
        }
        return body;
    }
    let mut body = json!({"op": "task.approve", "task": task_id, "confirmed": true});
    if let Some(view) = view {
        body["view"] = json!(view);
    }
    if unseen_ack {
        body["unseen_ack"] = json!(true);
    }
    body
}

/// The connector's refusal `v` as a code: its `code`, else the `reason` it
/// mirrors for one release (#399), as A takes a reason from B
/// ([`batonly_client::model::reason::from_b_fields`]: a `code` that is
/// present but not code-shaped does not fall back to `reason`), else `refused`,
/// with its `params` (`files`, `state`) and, as `message`, its own line
/// for a code the window has no words for.
fn refusal(v: &serde_json::Value) -> DecideError {
    let code =
        batonly_client::model::reason::from_b_fields(v["code"].as_str(), v["reason"].as_str())
            .unwrap_or("refused");
    let mut e = match v["error"].as_str() {
        Some(message) => DecideError::with_message(code, message),
        None => DecideError::code(code),
    };
    if let Some(params) = v["params"].as_object() {
        for (k, value) in params {
            e.params.insert(k.clone(), value.clone());
        }
    }
    e
}

/// The window's view of `pending`, oldest deadline first (none last).
fn views(dir: &Path, mut pending: Vec<PendingApproval>) -> Vec<ApprovalView> {
    pending.sort_by_key(|p| (p.deadline.is_none(), p.deadline));
    let (peers, _) = DataDir::new(dir).load_peers();
    let names: Vec<(String, String)> = peers
        .iter()
        .filter_map(|s| {
            let name = s
                .record
                .name
                .as_deref()
                .and_then(batonly_client::cards::clean_device_name)?;
            Some((s.record.device_id.as_str().to_owned(), name))
        })
        .collect();
    pending
        .into_iter()
        .map(|p| {
            let id = p.requester.as_str();
            let requester_name = names
                .iter()
                .find(|(peer, _)| peer == id)
                .map(|(_, name)| name.clone());
            let name_shared = requester_name
                .as_deref()
                .is_some_and(|name| name_is_shared(&names, id, name));
            view_of(p, requester_name, name_shared)
        })
        .collect()
}

/// The card's name and the person (C46,
/// [`batonly_connector::owner_window`]) for the store read (the look, while
/// the control socket is down), which leaves them out; over the socket the
/// running connector gives them. The card names are read from the data
/// directory's `connector.toml` and the owner's switches: an estimate of
/// what the running card lists. A skill they do not list stays unnamed.
fn name_cards(dir: &Path, pending: &mut [PendingApproval]) {
    if pending.is_empty() {
        return;
    }
    let cards = batonly_connector::owner_window::CardNames::from_config(dir);
    let people = batonly_connector::owner_window::People::read(dir);
    for p in pending.iter_mut() {
        p.card_name = cards
            .name(&p.agent_id, p.skill_id.as_deref())
            .map(str::to_owned);
        p.requester_kind = people.kinds.get(&p.requester).copied();
        p.requester_typed_name = people.typed_names.get(&p.requester).cloned();
    }
}

/// Whether a device other than `id` among `peers` (device ID and name) has
/// the name `name`, as the two are shown: plain, whatever the case or the
/// styled form of its letters.
fn name_is_shared(peers: &[(String, String)], id: &str, name: &str) -> bool {
    // As the window compares them (`nameKey`): compatibility forms and
    // quotation marks folded, then case and letters that look alike.
    let shown = |n: &str| crate::notices::name_key(n, NOTIFY_NAME);
    let mine = shown(name);
    !mine.is_empty()
        && peers
            .iter()
            .any(|(peer, theirs)| peer != id && shown(theirs) == mine)
}

/// One pending approval as the window shows it.
fn view_of(p: PendingApproval, requester_name: Option<String>, name_shared: bool) -> ApprovalView {
    ApprovalView {
        requester_name,
        name_shared,
        requester_id: p.requester.as_str().to_owned(),
        request: p,
    }
}

/// Untrusted text for a notification, as every notification of the app
/// has it ([`crate::notices::plain`]): one line without control, direction
/// or other invisible characters (A's task text arrives with them already
/// shown escaped), white space runs as one space, stacked marks limited,
/// at most `max` characters with `…` where it was cut.
fn plain(s: &str, max: usize) -> String {
    crate::notices::plain(s, max)
}

/// The system notice for one new card waiting for the owner (#1450, Dee,
/// 15 Dec): the title "Maya passed you a card" ("An iPhone …", "A friend
/// …"), the person from the connector's record (`person_name::start`: the
/// name the owner typed, else the kind), never a name the device sent
/// about itself nor a device code; the body is the card's name and nothing
/// else (none without one), never the friend's words, because a notice
/// can show on a locked screen.
fn notice_for(a: &ApprovalView) -> Notice {
    let who = person(a);
    Notice {
        title: format!("{who}{PASSED_YOU_A_CARD}"),
        body: a
            .request
            .card_name
            .as_deref()
            .map(|n| plain(n, NOTIFY_TEXT))
            .unwrap_or_default(),
        // Its key: taken away when the card is answered, and a click opens
        // the card while it waits (C71).
        target: Target::Card {
            key: crate::card_notice::key_for(&a.request.task_id),
        },
    }
}

/// The person who passed the card, as a sentence starts with them: the
/// name the owner typed (plain and short), else the kind, else "A friend"
/// (`person_name::start`), from the connector's record only.
fn person(a: &ApprovalView) -> String {
    let typed = a
        .request
        .requester_typed_name
        .as_deref()
        .map(|n| plain(n, NOTIFY_NAME));
    let kind = a
        .request
        .requester_kind
        .map(batonly_core::pairing::invite::JoinerKind::as_str);
    crate::person_name::start(typed.as_deref(), kind)
}

/// After the person in the one-card notice's title (Dee, 15 Dec).
const PASSED_YOU_A_CARD: &str = " passed you a card";

/// The one notice for `count` (two or more) cards that came at once (Dee,
/// 15 Dec): "3 cards are in your hand", "Open Batonly to answer them.". A
/// click opens "In your hand" while several of them wait.
fn summary_notice(count: usize, key: String) -> Notice {
    Notice {
        title: format!("{count}{CARDS_IN_YOUR_HAND}"),
        body: OPEN_TO_ANSWER.to_owned(),
        target: Target::Card { key },
    }
}

/// After the number in the several-cards notice's title (Dee, 15 Dec).
const CARDS_IN_YOUR_HAND: &str = " cards are in your hand";
/// The several-cards notice's body (Dee, 15 Dec).
const OPEN_TO_ANSWER: &str = "Open Batonly to answer them.";

/// The notices for the new waiting tasks `new`, each with the device it
/// is from: what the requesters' devices can raise is bounded per device
/// (`notices::Limiter`).
fn notices_for(new: &[&ApprovalView]) -> Vec<(Notice, crate::notices::Source)> {
    new.iter()
        .map(|a| {
            let source =
                crate::notices::approval_source(&a.requester_id, &person(a), &a.request.task_id);
            (notice_for(a), source)
        })
        .collect()
}

/// Whether `st` is a list read without a problem: what a card notice's
/// click and the notices' removal go by.
fn readable(st: &ApprovalsState) -> bool {
    st.available && st.problem.is_none()
}

/// Tell the window about `st` when it changed, and notify about new tasks
/// (one summary for the first list read, so a restart doesn't repeat every
/// waiting task). The look and the socket's events both come through here.
pub(crate) fn publish(app: &AppHandle, approvals: &Approvals, st: ApprovalsState) {
    // Until the list could be read, nothing counts as seen.
    let read = readable(&st);
    let new = if read {
        approvals.new_ones(&st.items, Timestamp::now())
    } else {
        Vec::new()
    };
    let mut shown = approvals
        .shown
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Through `background::notify`: the body is escaped where the
    // notification server reads markup, and a click opens the approvals.
    if shown.first && new.len() > 1 {
        let key = crate::card_notice::summary_key();
        let notice = summary_notice(new.len(), key.clone());
        approvals
            .cards
            .shown(&key, new.iter().map(|a| a.request.task_id.clone()));
        crate::background::notify(app, &notice);
    } else {
        let wanted = notices_for(&new);
        // Without the app's background state (never in the running app)
        // there is no limit to apply.
        let admitted = match app.try_state::<crate::background::Background>() {
            Some(bg) => bg.admit(wanted),
            None => wanted.into_iter().map(|(n, _)| n).collect(),
        };
        for notice in &admitted {
            if let Some(key) = crate::card_notice::key_of(&notice.target)
                && let Some(a) = new
                    .iter()
                    .find(|a| crate::card_notice::key_for(&a.request.task_id) == key)
            {
                approvals.cards.shown(key, [a.request.task_id.clone()]);
            }
            crate::background::notify(app, notice);
        }
    }
    if read {
        shown.first = false;
    }
    if shown.last.as_ref() != Some(&st) {
        // The tray's badge counts them too.
        if let Some(bg) = app.try_state::<crate::background::Background>() {
            bg.set_approvals(st.items.len());
        }
        let _ = app.emit_to(crate::windows::MAIN, APPROVALS_EVENT, &st);
        shown.last = Some(st);
    }
    drop(shown);
    // A card that was answered (passed, declined, or out of time) is no
    // longer listed: its notice goes; a click held while the list couldn't
    // be read opens now.
    if read && let Some(waiting) = approvals.waiting_ids() {
        crate::card_notice::after_read(app, &approvals.cards, &waiting);
    }
}

/// Watch for approvals while the app runs. The connector's events feed
/// the window while its control socket (or pipe) is up
/// ([`crate::control_client::spawn_follow`]), and the look at the task
/// store waits; otherwise the store is looked at every 3 s.
pub fn watch(app: AppHandle, approvals: Arc<Approvals>) {
    if !approvals.enabled && approvals.fixed.is_none() {
        return;
    }
    #[cfg(any(unix, windows))]
    if let Some(c) = approvals.control() {
        let sink = crate::control_client::AppSink {
            app: app.clone(),
            approvals: Arc::clone(&approvals),
        };
        crate::control_client::spawn_follow(Arc::clone(c), Arc::new(sink));
    }
    let _ = std::thread::Builder::new()
        .name("batonly-approvals".into())
        .spawn(move || {
            loop {
                let st = approvals.state();
                // The socket came up while the store was read: its list
                // is the newer one.
                #[cfg(any(unix, windows))]
                let skip = approvals.live_control().is_some();
                #[cfg(not(any(unix, windows)))]
                let skip = false;
                if !skip {
                    publish(&app, &approvals, st);
                }
                #[cfg(any(unix, windows))]
                if let Some(c) = approvals.control() {
                    // Live and quiet for 30 s: one call to see the
                    // connector is up; if not, `live` ends and the look
                    // scans again.
                    while c.wait_look(LOOK_EVERY) == crate::control_client::Look::Check {
                        if !tauri::async_runtime::block_on(c.confirm_live()) {
                            break;
                        }
                    }
                    continue;
                }
                std::thread::sleep(LOOK_EVERY);
            }
        });
}

#[cfg(test)]
mod name_cards_tests;

#[cfg(test)]
mod notice_tests;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn a_store_that_cannot_be_opened_reaches_the_window_without_its_path() {
        let path = Path::new("/secret/folder/tasks.sqlite");
        let text = batonly_core::sqlite_open::unopenable_text("task store", path);
        let shown = app_words(&text);
        assert_eq!(shown, batonly_core::sqlite_open::UNOPENABLE_APP_TEXT);
        assert!(!shown.contains("secret") && !shown.contains("tasks.sqlite"));
        assert_eq!(app_words(&"another line"), "another line");
    }

    pub(crate) fn view(id: &str, deadline: Option<&str>) -> ApprovalView {
        use batonly_connector::daemon::ApprovalKind;
        ApprovalView {
            request: PendingApproval {
                task_id: id.into(),
                requester: "A".repeat(43).parse().unwrap(),
                agent_id: "a".into(),
                skill_id: None,
                kind: ApprovalKind::TaskStart,
                message_id: "m1".into(),
                parts: Vec::new(),
                context: Vec::new(),
                wait_started: "2026-11-14T09:00:00Z".parse().unwrap(),
                text: String::new(),
                lines: 1,
                hidden: 0,
                unusual: 0,
                many_unusual: false,
                collapsed: Vec::new(),
                files: 0,
                ready: true,
                unseen: Vec::new(),
                view: "0".repeat(64),
                deadline: deadline.map(|d| d.parse().unwrap()),
                extraction_flag: None,
                starter: None,
                requester_withheld_24h: 0,
                reply_check_repeat: false,
                card_name: None,
                card_id: None,
                version: None,
                requester_kind: None,
                requester_typed_name: None,
            },
            requester_name: None,
            requester_id: "abcdefghij".into(),
            name_shared: false,
        }
    }

    /// A card notice's click is held while the list can't be read: before
    /// the first read, with no connector, or when the last read had a
    /// problem; a good read gives the waiting cards.
    #[test]
    fn the_waiting_cards_are_known_only_after_a_good_read() {
        let a = Approvals::new(false);
        let set = |st: ApprovalsState| {
            a.shown
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .last = Some(st);
        };
        assert_eq!(a.waiting_ids(), None, "never read");
        let good = ApprovalsState {
            available: true,
            running: true,
            problem: None,
            items: vec![view("t1", None)],
        };
        set(ApprovalsState {
            problem: Some("version".into()),
            ..good.clone()
        });
        assert_eq!(a.waiting_ids(), None, "a read with a problem");
        set(ApprovalsState::default());
        assert_eq!(a.waiting_ids(), None, "no connector found");
        set(good);
        assert_eq!(a.waiting_ids(), Some(vec!["t1".to_owned()]));
    }

    #[test]
    fn each_task_is_notified_once_and_not_after_its_deadline() {
        let a = Approvals::new(false);
        let now: Timestamp = "2026-11-14T10:00:00Z".parse().unwrap();
        let first = [view("t1", None), view("t2", Some("2026-11-15T10:00:00Z"))];
        assert_eq!(a.new_ones(&first, now).len(), 2);
        let again = [
            view("t1", None),
            view("t2", None),
            view("t3", None),
            view("late", Some("2026-11-14T09:00:00Z")),
        ];
        let new: Vec<_> = a
            .new_ones(&again, now)
            .iter()
            .map(|v| v.request.task_id.clone())
            .collect();
        assert_eq!(new, ["t3"]);
    }

    #[test]
    fn nothing_is_asked_while_the_connector_cannot_act() {
        let mut st = ApprovalsState::default();
        assert_eq!(not_ready_to_decide(&st), Some("no_connector"));
        st.available = true;
        assert_eq!(not_ready_to_decide(&st), Some("connector_not_running"));
        st.running = true;
        assert_eq!(not_ready_to_decide(&st), None);
    }

    #[test]
    fn untrusted_text_is_plain_and_short() {
        assert_eq!(plain("Mo\u{202e}m\n\u{7}", 10), "Mom");
        assert_eq!(plain("M\u{200b}o\u{E0041}m\u{feff}", 10), "Mom");
        assert_eq!(plain(&"x".repeat(100), 40).chars().count(), 40);
    }

    #[test]
    fn a_name_two_paired_devices_carry_is_flagged_whatever_its_dressing() {
        let peers = [
            ("dev-sam".to_owned(), "Sam's Mac".to_owned()),
            ("dev-other".to_owned(), "sam's\u{200b}   MAC".to_owned()),
            ("dev-kim".to_owned(), "Kim".to_owned()),
        ];
        assert!(name_is_shared(&peers, "dev-sam", "Sam's Mac"));
        assert!(name_is_shared(&peers, "dev-other", "sam's\u{200b}   MAC"));
        assert!(!name_is_shared(&peers, "dev-kim", "Kim"));
        // A name with nothing to show is no name.
        let blank = [
            ("a".to_owned(), "\u{200b}".to_owned()),
            ("b".to_owned(), " ".to_owned()),
        ];
        assert!(!name_is_shared(&blank, "a", "\u{200b}"));
        // Full-width and other styled forms of the same letters are the same name.
        let styled = [
            ("a".to_owned(), "Sam".to_owned()),
            ("b".to_owned(), "\u{ff33}\u{ff41}\u{ff4d}".to_owned()),
        ];
        assert!(name_is_shared(&styled, "a", "Sam"));
        // AD-03: letters of another script that look the same, and another
        // quotation mark, are the same name.
        let alike = [
            ("a".to_owned(), "Sam's Mac".to_owned()),
            ("b".to_owned(), "S\u{0430}m\u{2019}s Mac".to_owned()),
        ];
        assert!(name_is_shared(&alike, "a", "Sam's Mac"));
        assert!(name_is_shared(&alike, "b", "S\u{0430}m\u{2019}s Mac"));
    }

    #[test]
    fn one_device_can_raise_only_so_many_approval_notifications_a_minute() {
        use crate::notices::{DEVICE_LIMIT, Limiter};
        let many: Vec<ApprovalView> = (0..20).map(|i| view(&format!("t{i}"), None)).collect();
        let mut other = view("x", None);
        other.requester_id = "zyxwvutsrq".into();
        let mut limiter = Limiter::default();
        let at = Duration::from_secs(1);
        let new: Vec<&ApprovalView> = many.iter().chain(std::iter::once(&other)).collect();
        let shown = limiter.admit(at, notices_for(&new));
        // The device's limit, one notice that says so, and the other device's.
        assert_eq!(shown.len(), DEVICE_LIMIT + 2, "{shown:?}");
        let paused = &shown[DEVICE_LIMIT];
        assert_eq!(paused.title, "Notices paused");
        assert_eq!(
            paused.body,
            "A friend passed many cards within a minute, so Batonly stopped showing a notice for each one. The cards are in Batonly."
        );
        assert_eq!(paused.target, Target::Approvals);
        assert_eq!(
            shown.last().unwrap().target,
            Target::Card {
                key: crate::card_notice::key_for("x")
            }
        );
        // Nothing more from that device within the minute.
        let later = view("t99", None);
        assert_eq!(limiter.admit(at, notices_for(&[&later])), Vec::new());
    }

    #[test]
    fn a_connector_with_nothing_waiting_lists_nothing_and_a_stopped_one_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let cdir = dir.path().join("connector");
        std::fs::create_dir_all(&cdir).unwrap();
        // A real (empty) connector task store.
        drop(batonly_connector::store::TaskStore::open(&cdir.join("tasks.sqlite")).unwrap());
        let a = Approvals::at(dir.path());
        let st = a.state();
        assert!(st.available && !st.running, "{st:?}");
        assert_eq!((st.problem, st.items), (None, Vec::new()));
        // A read-only open of the store as this build makes it (whatever
        // its schema version) reads the file contents kept for approvals.
        let path = cdir.join("tasks.sqlite");
        let ro = batonly_connector::store::TaskStore::open_read_only(&path).unwrap();
        assert_eq!(ro.file_previews("t1").unwrap(), Vec::new());
        drop(ro);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let e = rt
            .block_on(a.decide("t1", true, Some("abc"), false, None))
            .unwrap_err();
        assert_eq!(e, DecideError::code("connector_not_running"));
    }

    /// The window gets the connector's view as it is, with who asked next
    /// to it: the codes and the `view` an approval names.
    #[test]
    fn the_window_gets_the_connectors_view_with_who_asked() {
        let mut v = view("t1", Some("2026-11-15T10:00:00Z"));
        v.requester_name = Some("Mom".into());
        let j = serde_json::to_value(&v).unwrap();
        assert_eq!(j["task_id"], "t1");
        assert_eq!(j["kind"], "task_start");
        assert_eq!(j["message_id"], "m1");
        assert_eq!(j["view"], "0".repeat(64));
        assert_eq!((&j["ready"], &j["unseen"]), (&json!(true), &json!([])));
        assert_eq!(j["wait_started"], "2026-11-14T09:00:00Z");
        assert_eq!(j["parts"], json!([]));
        assert_eq!(j["collapsed"], json!([]));
        assert_eq!(j["deadline"], "2026-11-15T10:00:00Z");
        assert_eq!(j["requester_name"], "Mom");
        assert_eq!(j["requester_id"], "abcdefghij");
        assert_eq!(j["name_shared"], false);
    }

    /// The shapes the window's types (`src/lib/types.ts`) are written to:
    /// parts with who they are from, earlier messages, the unseen list.
    #[test]
    fn parts_context_and_unseen_reach_the_window_in_the_shapes_it_reads() {
        use batonly_connector::daemon::{
            ApprovalKind, ApprovalPart, ContextMessage, FileContents, PartFrom, Unseen,
            UnseenReason,
        };
        let mut v = view("t1", None);
        v.request.kind = ApprovalKind::AnswerUnapprovedTask;
        v.request.parts = vec![
            ApprovalPart::Text {
                from: PartFrom::Requester,
                text: "Yes".into(),
                hidden: 0,
                unusual: 0,
                collapsed: Vec::new(),
            },
            ApprovalPart::File {
                from: PartFrom::Requester,
                name: Some("report.pdf".into()),
                media_type: Some("application/pdf".into()),
                total_bytes: Some(1024),
                shown_bytes: 0,
                contents: FileContents::Binary,
                text: None,
                hidden: 0,
                unusual: 0,
                collapsed: Vec::new(),
            },
        ];
        v.request.context = vec![ContextMessage {
            from: PartFrom::Agent,
            message_id: "m0".into(),
            parts: vec![ApprovalPart::Data {
                from: PartFrom::Agent,
                json: "{}".into(),
                hidden: 0,
                unusual: 0,
                collapsed: Vec::new(),
            }],
        }];
        v.request.unseen = vec![Unseen {
            part: 1,
            reason: UnseenReason::Binary,
        }];
        let j = serde_json::to_value(&v).unwrap();
        assert_eq!(j["kind"], "answer_unapproved_task");
        assert_eq!(
            j["parts"],
            json!([
                {"type": "text", "from": "requester", "text": "Yes", "hidden": 0, "unusual": 0},
                {"type": "file", "from": "requester", "name": "report.pdf",
                 "media_type": "application/pdf", "total_bytes": 1024, "shown_bytes": 0,
                 "contents": "binary", "hidden": 0, "unusual": 0},
            ])
        );
        assert_eq!(
            j["context"],
            json!([{"from": "agent", "message_id": "m0", "parts": [
                {"type": "data", "from": "agent", "json": "{}", "hidden": 0, "unusual": 0},
            ]}])
        );
        assert_eq!(j["unseen"], json!([{"part": 1, "reason": "binary"}]));
        // The five contents codes and the three reasons, as the window words them.
        let codes: Vec<_> = [
            FileContents::Text,
            FileContents::TextTruncated,
            FileContents::Binary,
            FileContents::Loading,
            FileContents::Unavailable,
        ]
        .iter()
        .map(|c| serde_json::to_value(c).unwrap())
        .collect();
        assert_eq!(
            codes,
            ["text", "text_truncated", "binary", "loading", "unavailable"]
        );
        assert_eq!(
            serde_json::to_value(UnseenReason::Truncated).unwrap(),
            "truncated"
        );
        assert_eq!(serde_json::to_value(PartFrom::Runtime).unwrap(), "runtime");
    }

    /// An approval names the view the window showed, and acknowledges
    /// unseen content only when B did; a denial names neither.
    #[test]
    fn an_approval_carries_the_view_shown_and_the_acknowledgement_only_when_given() {
        assert_eq!(
            decision("t1", true, Some("abc123"), false, Some("ignored")),
            json!({"op": "task.approve", "task": "t1", "view": "abc123", "confirmed": true})
        );
        assert_eq!(
            decision("t1", true, Some("abc123"), true, None),
            json!({"op": "task.approve", "task": "t1", "view": "abc123", "unseen_ack": true, "confirmed": true})
        );
        // No view: the connector refuses it (`view_required`).
        assert_eq!(
            decision("t1", true, None, false, None),
            json!({"op": "task.approve", "task": "t1", "confirmed": true})
        );
        assert_eq!(
            decision("t1", false, Some("abc123"), true, None),
            json!({"op": "task.deny", "task": "t1"})
        );
        // #407: a decline carries B's note when there is one.
        assert_eq!(
            decision("t1", false, None, false, Some("Not today.")),
            json!({"op": "task.deny", "task": "t1", "note": "Not today."})
        );
    }

    /// A refusal reaches the window as the connector's reason code.
    #[test]
    fn a_refusal_is_the_connectors_reason_code() {
        for reason in [
            "view_required",
            "view_changed",
            "files_not_shown",
            "unseen_not_acknowledged",
            "not_awaiting_approval",
        ] {
            let e = refusal(&json!({"ok": false, "error": "why", "reason": reason}));
            assert_eq!(e.code, reason);
            assert_eq!(e.params["message"], "why");
        }
        assert_eq!(refusal(&json!({"ok": false})), DecideError::code("refused"));
        // `code` first, else the mirrored `reason`; a `code` present but not
        // code-shaped does not fall back (#399).
        let code_of = |v: serde_json::Value| refusal(&v).code;
        assert_eq!(
            code_of(json!({"code": "view_changed", "reason": "view_required"})),
            "view_changed"
        );
        assert_eq!(code_of(json!({"code": "view_changed"})), "view_changed");
        assert_eq!(code_of(json!({"reason": "view_required"})), "view_required");
        assert_eq!(
            code_of(json!({"code": 7, "reason": "view_required"})),
            "view_required"
        );
        assert_eq!(
            code_of(json!({"code": "Not a code", "reason": "view_required"})),
            "refused"
        );
        // The connector's own parameters come with it.
        let e = refusal(
            &json!({"ok": false, "error": "why", "reason": "not_awaiting_approval",
            "params": {"state": "TASK_STATE_WORKING"}}),
        );
        assert_eq!(e.params["state"], "TASK_STATE_WORKING");
        let e = refusal(
            &json!({"ok": false, "error": "why", "reason": "files_not_shown", "params": {"files": 2}}),
        );
        assert_eq!(
            (e.code.as_str(), &e.params["files"]),
            ("files_not_shown", &json!(2))
        );
        assert_eq!(
            serde_json::to_value(DecideError::code("view_changed")).unwrap(),
            json!({"code": "view_changed", "params": {}})
        );
    }

    #[test]
    fn another_connector_version_is_a_problem_shown_not_hidden() {
        let dir = tempfile::tempdir().unwrap();
        let cdir = dir.path().join("connector");
        std::fs::create_dir_all(&cdir).unwrap();
        let path = cdir.join("tasks.sqlite");
        drop(batonly_connector::store::TaskStore::open(&path).unwrap());
        let c = rusqlite::Connection::open(&path).unwrap();
        c.pragma_update(None, "user_version", 999).unwrap();
        drop(c);
        let st = Approvals::at(dir.path()).state();
        assert!(
            st.problem.as_deref().is_some_and(|p| p.contains("newer")),
            "{st:?}"
        );
        // ... and the app didn't change it.
        let c = rusqlite::Connection::open(&path).unwrap();
        let v: i64 = c
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 999);
    }

    #[test]
    fn no_connector_means_no_approvals() {
        assert_eq!(Approvals::new(false).state(), ApprovalsState::default());
    }

    /// #387: a connector is set up by its config or its task store; only
    /// one with a task store has approvals to read.
    #[test]
    fn a_connector_is_set_up_by_config_or_store_and_read_only_with_a_store() {
        use discovery::{Found, Source};
        let dir = tempfile::tempdir().unwrap();
        let found = |set_up, running| Found {
            dir: dir.path().to_path_buf(),
            set_up,
            running,
            source: Source::Default,
            notes: Vec::new(),
        };
        assert_eq!(located(found(false, false)), None);
        assert_eq!(
            located(found(true, true)),
            Some((dir.path().to_path_buf(), true))
        );
        // Only a config: the Approvals button, nothing waiting, nothing read.
        std::fs::create_dir_all(dir.path().join("connector")).unwrap();
        std::fs::write(dir.path().join("connector").join("connector.toml"), b"").unwrap();
        let st = state_for(Ok(located(found(true, false))));
        assert!(st.available && !st.running, "{st:?}");
        assert_eq!((st.problem, st.items), (None, Vec::new()));
    }

    /// Both default folders hold a connector and none runs: the code is
    /// worded here, for the window, with both folders and no CLI advice.
    #[test]
    fn an_ambiguous_folder_is_a_problem_worded_by_the_app() {
        let e = DiscoveryError {
            code: discovery::DATA_DIR_AMBIGUOUS,
            params: json!({"legacy_dir": "/h/.config/batonly", "provider_dir": "/h/.config/batonly-provider"})
                .as_object()
                .unwrap()
                .clone(),
        };
        let st = state_for(Err(e));
        let p = st.problem.clone().unwrap();
        assert!(
            p.starts_with("Batonly cannot tell which folder your connector uses: both /h/.config/batonly and /h/.config/batonly-provider hold one."),
            "{p}"
        );
        assert!(
            !p.contains("--data-dir") && !p.contains("start the connector"),
            "{p}"
        );
        // A problem on a connector that is not running: nothing is decided.
        assert!(st.available && !st.running);
        assert_eq!(not_ready_to_decide(&st), Some("connector_not_running"));
        // A decision asked anyway: the same code, with the lookup's.
        let e = DiscoveryError {
            code: discovery::DATA_DIR_AMBIGUOUS,
            params: serde_json::Map::new(),
        };
        assert_eq!(
            serde_json::to_value(not_found_refusal(&e)).unwrap(),
            json!({"code": "connector_not_running", "params": {"lookup": "data_dir_ambiguous"}})
        );
    }

    /// The lookup's notes reach the app's log once per change, codes only.
    #[test]
    fn lookup_notes_are_logged_once_per_change_as_codes() {
        let a = Approvals::new(false);
        let note = |code| discovery::Coded {
            code,
            params: json!({"dir": "/secret/place"}).as_object().unwrap().clone(),
        };
        assert_eq!(a.notes_changed(&[]), None);
        let relative = [note(discovery::CONNECTOR_DIR_NOT_ABSOLUTE)];
        let line = a.notes_changed(&relative).unwrap();
        assert_eq!(
            line,
            "batonly: connector lookup: connector_dir_not_absolute"
        );
        assert!(!line.contains("/secret"));
        assert_eq!(a.notes_changed(&relative), None);
        let two = [
            note(discovery::CONNECTOR_DIR_NOT_ABSOLUTE),
            note(discovery::UNIT_DIR_NOT_SET_UP),
        ];
        assert_eq!(
            a.notes_changed(&two).as_deref(),
            Some("batonly: connector lookup: connector_dir_not_absolute, unit_dir_not_set_up")
        );
        // Gone again: nothing to log, and the next one is new.
        assert_eq!(a.notes_changed(&[]), None);
        assert!(a.notes_changed(&relative).is_some());
    }
}
