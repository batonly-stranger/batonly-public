//! A system dialog before each of the three trust decisions the web view
//! can ask for (AD-09): pairing with a device, trusting a paired device
//! again after a re-check, and approving a request as B. The page takes
//! one press; this dialog, in a window the page can't draw or answer, is
//! the real confirmation. Each question is built here from the backend's
//! own state (the words, the device, the request), never from the page's
//! arguments.

use std::fmt::Write as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use batonly_client::model::{ReverifyStage, ReverifyView};
use batonly_client::pairing::{PairRole, PairStage, PairingView};
use tauri::{AppHandle, Manager as _};

use crate::approvals::ApprovalView;
use crate::notices::{NAME_MAX, unquotable};

/// The code a command fails with when the system dialog was answered no
/// or closed: nothing was decided. (A decision just answered no fails with [`WAIT`].)
pub const NOT_CONFIRMED: &str = "not_confirmed";
/// The code `pair_decide` and `reverify_decide` fail with when "Yes, the
/// same" came after the six words left the screen in the backend (the other
/// side ended it, or a newer session took its place): no box was shown and
/// nothing was decided. Not `NOT_CONFIRMED`, as nobody pressed Cancel (C49
/// part 5, Dee).
pub const CHECK_ENDED: &str = "check_ended";
/// The code a command fails with when another system dialog of the app
/// is open: nothing was asked or decided.
pub const DIALOG_OPEN: &str = "dialog_open";
/// The code a command fails with when the same decision was answered no
/// less than [`AGAIN_AFTER`] ago: nothing was asked or decided.
pub const WAIT: &str = "confirm_wait";
/// The code a command fails with when its dialog was given up after
/// [`GIVE_UP_AFTER`]: whatever it is answered later, nothing changes.
pub const TIMED_OUT: &str = "confirm_timed_out";
/// The code a command fails with when the yes came too soon after the
/// dialog opened to have followed reading it: nothing was decided.
pub const TOO_FAST: &str = "confirm_too_fast";

/// A yes sooner than this after the dialog opened counts as no.
pub const READ_MIN: Duration = Duration::from_secs(1);
/// After a no, the same question isn't asked again for this long.
pub const AGAIN_AFTER: Duration = Duration::from_secs(3);
/// A dialog that never answers is given up after this long: its question
/// counts as no. Another dialog still waits until it has gone.
const GIVE_UP_AFTER: Duration = Duration::from_mins(5);
/// Most decisions remembered as just answered no.
const LAST_NO_MAX: usize = 16;

/// Whether this platform's dialog takes its message as a printf format:
/// rfd's GTK 3 backend (Linux and the BSDs), the one `Cargo.toml` pins for
/// `tauri-plugin-dialog` (a test checks it), as notification bodies are
/// markup there (`notices::BODY_IS_MARKUP`).
pub const MESSAGE_IS_FORMAT: bool = cfg!(all(unix, not(target_os = "macos")));

/// `text` as a dialog's message must be given it: where the message is a
/// printf format, every `%` doubled, so it is shown as it is (M1).
#[must_use]
pub fn message_text(text: &str, is_format: bool) -> String {
    if is_format {
        text.replace('%', "%%")
    } else {
        text.to_owned()
    }
}

/// One question for the system dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// What is decided (`pair:<session>:<device>`, `reverify:<device>:<session>`,
    /// `approval:<task>`): a no holds for it, whatever the words.
    pub target: String,
    pub title: &'static str,
    pub message: String,
    /// The button that says yes; the other is "Cancel".
    pub yes: &'static str,
}

// One system dialog of the app at a time (these questions, the restore
// question, the file picker, the close notice): a page can't stack them.
static DIALOG: AtomicBool = AtomicBool::new(false);

/// The app's one system dialog, held: released when dropped. Whoever shows
/// a dialog keeps it until the dialog is gone.
#[derive(Debug)]
pub struct DialogHold(());

impl Drop for DialogHold {
    fn drop(&mut self) {
        DIALOG.store(false, Ordering::SeqCst);
    }
}

/// Whether one of the app's system dialogs is open now.
#[must_use]
pub fn dialog_open() -> bool {
    DIALOG.load(Ordering::SeqCst)
}

/// Hold the app's one system dialog, or None while another is open.
#[must_use]
pub fn hold_dialog() -> Option<DialogHold> {
    // Lazily: a hold built and dropped for a refused attempt would release
    // the dialog someone else holds.
    (!DIALOG.swap(true, Ordering::SeqCst)).then(|| DialogHold(()))
}

/// How a question was answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Yes,
    /// Its other button, or closed.
    No,
    /// Yes, sooner than [`READ_MIN`] after it opened: taken as no.
    TooFast,
    /// Not asked: another dialog of the app is open.
    Busy,
    /// Not asked: the same decision was answered no less than
    /// [`AGAIN_AFTER`] ago.
    TooSoon,
    /// Given up after [`GIVE_UP_AFTER`]: a later answer changes nothing.
    TimedOut,
}

impl Answer {
    /// The code a command fails with, for anything but yes.
    #[must_use]
    pub fn refusal(self) -> Option<&'static str> {
        match self {
            Self::Yes => None,
            Self::No => Some(NOT_CONFIRMED),
            Self::TooFast => Some(TOO_FAST),
            Self::Busy => Some(DIALOG_OPEN),
            Self::TooSoon => Some(WAIT),
            Self::TimedOut => Some(TIMED_OUT),
        }
    }
}

/// What a press of `yes` (or not) `after` the dialog opened counts as.
#[must_use]
pub fn judge(yes: bool, after: Duration) -> Answer {
    match (yes, after < READ_MIN) {
        (false, _) => Answer::No,
        (true, true) => Answer::TooFast,
        (true, false) => Answer::Yes,
    }
}

/// A name the other side chose, as every question shows it: plain, unable
/// to close its quotes, and isolated (U+2068 … U+2069) so it can't turn
/// the words around it.
fn isolated(name: &str, max: usize) -> Option<String> {
    let n = unquotable(name, max);
    (!n.is_empty()).then(|| format!("“\u{2068}{n}\u{2069}”"))
}

/// The other device as every question names it: its name, or, for a device
/// with neither a name nor a kind, "a phone or computer" (Dee, C48: "a paired
/// device" never stands for a person). Never its ID or any code.
pub(crate) fn device(name: Option<&str>, _id: &str) -> String {
    match isolated(name.unwrap_or_default(), NAME_MAX) {
        Some(n) => n,
        None => "a phone or computer".to_owned(),
    }
}

/// Whether the other device has a name the question can use.
pub(crate) fn is_named(name: Option<&str>) -> bool {
    isolated(name.unwrap_or_default(), NAME_MAX).is_some()
}

/// `text` with its first letter capital, for a sentence that starts with a
/// device ("A phone or computer passed you a card").
pub(crate) fn sentence(text: &str) -> String {
    let mut c = text.chars();
    c.next()
        .map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

/// The six words, numbered 1 to 6, one to a line, and nothing else.
pub(crate) fn numbered_words(words: &[String]) -> String {
    words
        .iter()
        .enumerate()
        .map(|(i, w)| format!("{}. {w}", i + 1))
        .collect::<Vec<_>>()
        .join("\n")
}

/// What to do in a six-word box when the words were different (C49 part 5,
/// Dee): Cancel is a refusal that decides nothing, so the window is back at
/// the words, where its "No, different" is.
pub(crate) const IF_DIFFERENT: &str =
    "If the words were different, press Cancel, then “No, different”.";

/// The title of the pair dialog's and the re-check's six-word question
/// ([`pair_question`], [`reverify_question`]).
pub(crate) const SIX_WORDS_TITLE: &str = "Were the six words the same?";
/// The yes button of every six-word box (C15). Its other button is the
/// system's "Cancel" in the pair dialog and the re-check.
pub(crate) const SIX_WORDS_YES: &str = "Yes, the same";
/// The leaked-link line, when the link was answered by more than one device.
pub(crate) const LEAKED_LINE: &str = "This link was opened on more than one device, so someone else may have it. Press “Yes, the same” only if you are sure who you are reading the words with.";
/// What a yes does in the pairing box, for the one who opened the link
/// (C49 part 5, Dee).
pub(crate) const PAIR_YES_OPENED: &str = "If you say yes, you are let in and can pass cards to your friend's agent. If the words were different, press Cancel, then “No, different”.";
/// The same, for the one who made the link. No kind form: the pairing peer
/// carries no kind (Dee, 15 Dec).
pub(crate) const PAIR_YES_MADE: &str = "If you say yes, your friend is let in and can pass cards to your agent. If the words were different, press Cancel, then “No, different”.";

/// The question before "They match" in pairing session `id` with `peer`,
/// if that is the question the backend has open: words on screen now.
#[must_use]
pub fn pair_question(view: Option<&PairingView>, id: u64, peer: &str) -> Option<Question> {
    let view = view.filter(|v| v.id == id)?;
    let PairStage::Confirm { peer: p } = &view.stage else {
        return None;
    };
    if p.device_id != peer {
        return None;
    }
    // C49 part 5 (Dee): no device-sent name; the numbered words, then
    // (for a link more than one device opened) the leaked line, then what
    // a yes does for this side.
    let mut message = numbered_words(&p.words);
    if view.leaked {
        message.push_str("\n\n");
        message.push_str(LEAKED_LINE);
    }
    message.push_str("\n\n");
    message.push_str(match view.role {
        PairRole::Join => PAIR_YES_OPENED,
        PairRole::Show => PAIR_YES_MADE,
    });
    Some(Question {
        target: format!("pair:{id}:{peer}"),
        title: SIX_WORDS_TITLE,
        message,
        yes: SIX_WORDS_YES,
    })
}

/// The question before "They match" in re-check `session` with
/// `device_id`, if its words are on screen now.
#[must_use]
pub fn reverify_question(
    views: &[ReverifyView],
    device_id: &str,
    session: &str,
) -> Option<Question> {
    let v = views
        .iter()
        .find(|v| v.device_id == device_id && v.session == session)?;
    let ReverifyStage::Compare { words, .. } = &v.stage else {
        return None;
    };
    Some(Question {
        target: format!("reverify:{device_id}:{session}"),
        title: SIX_WORDS_TITLE,
        // C49 part 5 (Dee): no device-sent name.
        message: format!(
            "{}\n\nIf you say yes, your friend counts as checked. {IF_DIFFERENT}",
            numbered_words(words)
        ),
        yes: SIX_WORDS_YES,
    })
}

/// Most characters of the start of a request a question quotes.
const REQUEST_START_MAX: usize = 80;

/// The request `task_id` as the connector lists it, if it can be approved
/// now: listed, with the view the decision box (`card_box.rs`) or the
/// approve-and-allow question showed (`page_view`, the connector's name
/// for exactly what is on screen), and ready. The approval is then sent
/// with this item's own view. Otherwise the code the window words.
///
/// # Errors
///
/// `unknown_task`, `view_required`, `view_changed` or `files_not_shown`.
pub fn approval_target<'a>(
    items: &'a [ApprovalView],
    task_id: &str,
    page_view: Option<&str>,
) -> Result<&'a ApprovalView, &'static str> {
    let a = items
        .iter()
        .find(|a| a.request.task_id == task_id)
        .ok_or("unknown_task")?;
    let Some(page_view) = page_view.filter(|v| !v.is_empty()) else {
        return Err("view_required");
    };
    if a.request.view.is_empty() {
        return Err("view_required");
    }
    if !a.request.view.eq_ignore_ascii_case(page_view) {
        return Err("view_changed");
    }
    if !a.request.ready {
        return Err("files_not_shown");
    }
    Ok(a)
}

/// The words of a request, as the system question of "Approve and stop
/// asking" (`control_client::ops::allow_question`) shows it. A card's own
/// "Pass to my agent" asks no question (C47: the decision box).
///
/// The question before approving `a` as B, from the request the connector
/// lists, in Dee's words (C48): who passed what, the card's first words, and
/// only when they apply the hidden-text sentence and the part that could not
/// be shown. No counts, no skill code name, no place in a queue. (The title
/// is fixed text: a friend's name is in the message, never in a title.)
#[must_use]
pub fn approval_question(_items: &[ApprovalView], a: &ApprovalView) -> Question {
    use batonly_connector::daemon::{ApprovalKind, ApprovalPart};
    let who = device(a.requester_name.as_deref(), &a.requester_id);
    let (title, first, yes) = match a.request.kind {
        ApprovalKind::TaskStart => (
            "A card for your agent",
            format!("{} passed you a card", sentence(&who)),
            "Pass to my agent",
        ),
        ApprovalKind::Answer | ApprovalKind::AnswerUnapprovedTask => (
            "An answer for your agent",
            format!("{} answered your agent", sentence(&who)),
            "Pass to my agent",
        ),
        ApprovalKind::AgentAction => (
            "Your agent wants to go on",
            format!("Let your agent go on with {who}'s card?"),
            "Go on",
        ),
    };
    // The card's name: its skill as B's own app names it, else "Something
    // else" (C46 gives cards their own names).
    let card = a.request.skill_id.as_deref().map_or_else(
        || "Something else".to_owned(),
        |s| crate::notices::plain(s, NAME_MAX),
    );
    let start = a.request.parts.iter().find_map(|p| match p {
        ApprovalPart::Text { text, .. } => isolated(text, REQUEST_START_MAX),
        _ => None,
    });
    let mut message = format!("{first}\n\n{card}");
    if let Some(start) = start {
        let _ = write!(message, ": {start}");
    }
    if a.request.hidden > 0 || a.request.many_unusual {
        message.push_str(
            "\n\nThis task has hidden text that you cannot see. Decline it unless you know why.",
        );
    }
    if !a.request.unseen.is_empty() {
        message.push_str("\n\nPart of it couldn't be shown here. Your agent gets all of it.");
    }
    Question {
        target: format!("approval:{}", a.request.task_id),
        title,
        message,
        yes,
    }
}

/// The decisions lately answered no, and when: none is asked again for
/// [`AGAIN_AFTER`], whatever its words.
#[derive(Debug, Default)]
pub struct LastNo(Vec<(String, Instant)>);

impl LastNo {
    /// Whether `q`'s decision was answered no less than [`AGAIN_AFTER`]
    /// before `now`.
    #[must_use]
    pub fn holds(&self, q: &Question, now: Instant) -> bool {
        self.0.iter().any(|(target, at)| {
            *target == q.target && now.saturating_duration_since(*at) < AGAIN_AFTER
        })
    }

    /// `q` was answered `answer` at `now`. Only the latest [`LAST_NO_MAX`]
    /// still holding are kept.
    pub fn record(&mut self, q: &Question, answer: Answer, now: Instant) {
        self.0
            .retain(|(t, at)| *t != q.target && now.saturating_duration_since(*at) < AGAIN_AFTER);
        if matches!(answer, Answer::No | Answer::TooFast | Answer::TimedOut) {
            self.0.push((q.target.clone(), now));
        }
        let over = self.0.len().saturating_sub(LAST_NO_MAX);
        self.0.drain(..over);
    }
}

static LAST_NO: Mutex<LastNo> = Mutex::new(LastNo(Vec::new()));

fn locked(last: &Mutex<LastNo>) -> std::sync::MutexGuard<'_, LastNo> {
    last.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// How long after it was on screen a dialog was answered: from `opened`
/// (stamped on the main thread once the dialog was put up) to `answered`
/// (stamped in its callback). Not known to have opened: no time at all.
#[must_use]
pub fn read_for(opened: Option<Instant>, answered: Instant) -> Duration {
    opened.map_or(Duration::ZERO, |o| answered.saturating_duration_since(o))
}

/// What the dialog's callback, or the give-up timer, sends back. `H` is
/// the hold on the app's one dialog ([`DialogHold`]; a stand-in in tests).
pub enum Answered<H = DialogHold> {
    /// The dialog was answered (`yes` or not) at `at`. It hands back the
    /// app's one dialog, released only once the answer is recorded.
    Answer { yes: bool, at: Instant, hold: H },
    /// Nothing within [`GIVE_UP_AFTER`].
    GaveUp,
}

/// The first step of asking: the app's one dialog is taken first (`take`),
/// and only then is a recent no looked for (`just_refused`). A no is
/// recorded before its dialog is released ([`conclude`], [`late`]), so
/// whoever gets the dialog sees every no given before it was free. Looked
/// for first, a no given in between would be missed.
///
/// # Errors
///
/// [`Answer::Busy`] with another dialog open; [`Answer::TooSoon`] after a
/// recent no, the dialog released again.
pub fn enter<H>(
    take: impl FnOnce() -> Option<H>,
    just_refused: impl FnOnce() -> bool,
) -> Result<H, Answer> {
    let hold = take().ok_or(Answer::Busy)?;
    if just_refused() {
        drop(hold);
        return Err(Answer::TooSoon);
    }
    Ok(hold)
}

/// What `answered` counts as for `q`, put up at `shown_at`: recorded in
/// `last` at `now` first, and only then the app's one dialog released, so
/// a question asked the moment it is free already finds the no.
pub fn conclude<H>(
    q: &Question,
    answered: Answered<H>,
    shown_at: Option<Instant>,
    last: &Mutex<LastNo>,
    now: Instant,
) -> Answer {
    match answered {
        Answered::Answer { yes, at, hold } => {
            let result = judge(yes, read_for(shown_at, at));
            locked(last).record(q, result, now);
            drop(hold);
            result
        }
        Answered::GaveUp => {
            locked(last).record(q, Answer::TimedOut, now);
            Answer::TimedOut
        }
    }
}

/// A dialog given up earlier ([`Answered::GaveUp`]) has now gone, whatever
/// it was answered: that changes nothing, and counts as a no for `q` at
/// `now`, recorded before the app's one dialog is released.
pub fn late<H>(q: &Question, hold: H, last: &Mutex<LastNo>, now: Instant) {
    locked(last).record(q, Answer::No, now);
    drop(hold);
}

/// The dialog's callback hands its answer over: to the asker while it
/// still listens (the hold goes with it, released once the answer is
/// recorded), and otherwise, given up already, as a [`late`] no at `now`.
/// A place taken while the asker listened still delivers after it stopped:
/// [`stop_listening`] waits for it.
pub fn deliver<H>(
    answer: &tauri::async_runtime::Sender<Answered<H>>,
    q: &Question,
    yes: bool,
    at: Instant,
    hold: H,
    last: &Mutex<LastNo>,
    now: impl FnOnce() -> Instant,
) {
    match answer.try_reserve() {
        Ok(listening) => listening.send(Answered::Answer { yes, at, hold }),
        Err(_) => late(q, hold, last, now()),
    }
}

/// The asker has its answer and stops listening: from here [`deliver`]
/// finds nobody and records its own late no. An answer already handed
/// over, or on its way from a callback that took its place just before,
/// is waited for and counted as the [`late`] one, at `now` when it comes.
pub async fn stop_listening<H>(
    answered: &mut tauri::async_runtime::Receiver<Answered<H>>,
    q: &Question,
    last: &Mutex<LastNo>,
    now: impl Fn() -> Instant,
) {
    answered.close();
    // Ends once nothing is left and no place is still taken.
    while let Some(left) = answered.recv().await {
        if let Answered::Answer { hold, .. } = left {
            late(q, hold, last, now());
        }
    }
}

/// Ask `q` in a system dialog over the main window. Yes only for its yes
/// button, pressed at least [`READ_MIN`] after the dialog was put up.
/// Anything else is not yes: its other button, closing it, a dialog that
/// never answers within [`GIVE_UP_AFTER`] (the app's one dialog stays
/// held until it has gone), another dialog of the app open (`Busy`), or
/// the same decision answered no less than [`AGAIN_AFTER`] ago. Neither
/// rfd nor the dialog plugin can set a default button (rfd's
/// `MessageDialog` has no such option), so the time rule stands for one.
pub async fn ask<R: tauri::Runtime>(app: &AppHandle<R>, q: Question) -> Answer {
    ask_over(app, q, true).await
}

/// [`ask`], on a dialog of its own when not `over_window`: for a question
/// asked while the window may be hidden (a dialog hung on it would be too).
/// The tray's "Turn sharing off" asks none since C47 part C.
pub async fn ask_over<R: tauri::Runtime>(
    app: &AppHandle<R>,
    q: Question,
    over_window: bool,
) -> Answer {
    ask_inner(app, q, over_window, "Cancel").await
}

async fn ask_inner<R: tauri::Runtime>(
    app: &AppHandle<R>,
    q: Question,
    over_window: bool,
    no: &'static str,
) -> Answer {
    use std::sync::Arc;
    use tauri_plugin_dialog::{DialogExt as _, MessageDialogButtons, MessageDialogKind};
    let hold = match enter(hold_dialog, || locked(&LAST_NO).holds(&q, Instant::now())) {
        Ok(hold) => hold,
        Err(refused) => return refused,
    };
    let (answer, mut answered) = tauri::async_runtime::channel::<Answered>(2);
    let give_up = answer.clone();
    std::thread::spawn(move || {
        std::thread::sleep(GIVE_UP_AFTER);
        let _ = give_up.try_send(Answered::GaveUp);
    });
    let mut dialog = app
        .dialog()
        .message(message_text(&q.message, MESSAGE_IS_FORMAT))
        .title(q.title)
        .kind(MessageDialogKind::Warning)
        .buttons(MessageDialogButtons::OkCancelCustom(
            q.yes.to_owned(),
            no.to_owned(),
        ));
    if over_window && let Some(window) = app.get_webview_window("main") {
        dialog = dialog.parent(&window);
    }
    // The plugin starts the dialog from the main thread; the opening time
    // is taken there, right after that, and the answer's in the callback.
    // On macOS the dialog is on screen by then. On Windows and Linux rfd
    // puts the box up from a thread of its own, so the stamp comes slightly
    // before the dialog can be seen, and [`READ_MIN`] is that much shorter
    // there.
    let opened: Arc<Mutex<Option<Instant>>> = Arc::default();
    let asked = q.clone();
    dialog.show(move |yes| {
        let at = Instant::now();
        deliver(&answer, &asked, yes, at, hold, &LAST_NO, Instant::now);
    });
    let stamp = Arc::clone(&opened);
    let _ = app.run_on_main_thread(move || {
        *stamp
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
    });
    let got = answered.recv().await.unwrap_or(Answered::GaveUp);
    let shown_at = *opened
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let result = conclude(&q, got, shown_at, &LAST_NO, Instant::now());
    // Given up: the dialog's answer, whenever it comes, is a late no.
    stop_listening(&mut answered, &q, &LAST_NO, Instant::now).await;
    result
}

#[cfg(test)]
mod c49_box_tests;

#[cfg(test)]
mod tests {
    use batonly_client::pairing::{PairPeer, PairRole};

    use super::*;

    const ID: &str = "abcdefghijklmnopqrstuvwxyz012345";
    // The tests that take the app's one dialog, one at a time.
    static ONE_DIALOG: Mutex<()> = Mutex::new(());
    const L: char = '\u{2068}';
    const R: char = '\u{2069}';

    fn pairing(id: u64, stage: PairStage) -> PairingView {
        PairingView {
            id,
            role: PairRole::Show,
            stage,
            leaked: false,
            declined_one: false,
        }
    }

    fn confirm(name: Option<&str>) -> PairStage {
        PairStage::Confirm {
            peer: PairPeer {
                device_id: ID.into(),
                name: name.map(Into::into),
                relay_host: "relay.example".into(),
                words: ["apple", "river", "stone", "cloud", "maple", "tiger"]
                    .map(Into::into)
                    .to_vec(),
                code_version: 2,
            },
        }
    }

    #[test]
    fn pairing_asks_with_the_words_the_backend_shows_and_no_name() {
        let mut v = pairing(7, confirm(Some("Sam” x “y")));
        let q = pair_question(Some(&v), 7, ID).unwrap();
        assert_eq!(q.title, "Were the six words the same?");
        // C49 part 5 (Dee): the one who made the link.
        assert_eq!(
            q.message,
            "1. apple\n2. river\n3. stone\n4. cloud\n5. maple\n6. tiger\n\n\
             If you say yes, your friend is let in and can pass cards to your agent. \
             If the words were different, press Cancel, then “No, different”."
        );
        assert_eq!(q.yes, "Yes, the same");
        // No version label, no server, no device name or code to compare (C15, C48, C49 part 5).
        for bad in [
            "Safety words",
            "v2",
            "relay.example",
            "Pair with",
            "Sam",
            "Checking",
            "phone or computer",
        ] {
            assert!(!q.message.contains(bad), "{bad}: {}", q.message);
        }
        // The one who opened the link.
        v.role = PairRole::Join;
        assert!(
            pair_question(Some(&v), 7, ID)
                .unwrap()
                .message
                .ends_with("\n\nIf you say yes, you are let in and can pass cards to your friend's agent. If the words were different, press Cancel, then “No, different”.")
        );
        // S1: a link more than one device answered is said again here, before what a yes does.
        v.leaked = true;
        let leaked = pair_question(Some(&v), 7, ID).unwrap().message;
        assert!(leaked.contains(
            "6. tiger\n\nThis link was opened on more than one device, so someone else may have it. \
             Press “Yes, the same” only if you are sure who you are reading the words with.\n\nIf you say yes, you are let in"
        ), "{leaked}");
        // Another session, another device or no words on screen: nothing to ask about.
        assert!(pair_question(Some(&v), 8, ID).is_none());
        assert!(pair_question(Some(&v), 7, "other").is_none());
        assert!(pair_question(None, 7, ID).is_none());
        let waiting = pairing(7, PairStage::Connecting);
        assert!(pair_question(Some(&waiting), 7, ID).is_none());
        // A device without a name reads the same: no name in either form.
        let unnamed = pairing(7, confirm(None));
        assert_eq!(
            pair_question(Some(&unnamed), 7, ID).unwrap().message,
            q.message
        );
    }

    #[test]
    fn a_recheck_asks_only_for_its_session_with_words_on_screen() {
        let mut v: ReverifyView = serde_json::from_value(serde_json::json!({
            "device_id": ID,
            "name": "Kim",
            "session": "s1",
            "side": "initiator",
            "stage": "compare",
            "words": ["one", "two", "three", "four", "five", "six"],
            "code_version": 2,
        }))
        .unwrap();
        let q = reverify_question(std::slice::from_ref(&v), ID, "s1").unwrap();
        assert_eq!(q.title, "Were the six words the same?");
        assert!(!q.message.contains("Kim"));
        assert_eq!(
            q.message,
            "1. one\n2. two\n3. three\n4. four\n5. five\n6. six\n\n\
             If you say yes, your friend counts as checked. \
             If the words were different, press Cancel, then “No, different”."
        );
        assert!(reverify_question(std::slice::from_ref(&v), ID, "s2").is_none());
        assert!(reverify_question(std::slice::from_ref(&v), "other", "s1").is_none());
        v.stage = ReverifyStage::WaitingForPeer;
        assert!(reverify_question(&[v], ID, "s1").is_none());
    }

    #[test]
    fn an_approval_names_who_asked_and_identifies_the_request() {
        use batonly_connector::daemon::{
            ApprovalKind, ApprovalPart, PartFrom, Unseen, UnseenReason,
        };
        let mut a = crate::approvals::tests::view("t1", None);
        a.requester_name = Some("Leo".into());
        a.request.skill_id = Some("summarise".into());
        a.request.agent_id = "research".into();
        a.request.text = "Summarise the notes".into();
        a.request.lines = 1;
        a.request.files = 2;
        a.request.parts = vec![ApprovalPart::Text {
            from: PartFrom::Requester,
            text: format!("Summarise the notes{}", " and more".repeat(20)),
            hidden: 0,
            unusual: 0,
            collapsed: Vec::new(),
        }];
        let mut b = crate::approvals::tests::view("t2", None);
        b.requester_id.clone_from(&a.requester_id);
        let items = [a.clone(), b.clone()];
        let q = approval_question(&items, &a);
        let said = q.message.clone();
        // C48 (Dee): who passed what and its first words; no counts, no
        // agent name, no place in a queue, no "(no text)".
        assert!(
            said.starts_with(&format!(
                "“{L}Leo{R}” passed you a card\n\nsummarise: “{L}Summarise the notes and more"
            )),
            "{said}"
        );
        assert_eq!(q.yes, "Pass to my agent");
        for bad in [
            "characters",
            "attached file",
            "waiting from",
            "research",
            "(no text)",
            "invisible",
        ] {
            assert!(!said.contains(bad), "{bad}: {said}");
        }
        assert!(!said.contains("hidden text"), "{said}");
        let no_text = approval_question(&items, &b).message;
        assert!(!no_text.contains("(no text)"), "{no_text}");
        assert_eq!(approval_question(&items, &a).target, "approval:t1");
        a.request.kind = ApprovalKind::Answer;
        a.request.skill_id = None;
        let one = |a: &ApprovalView| approval_question(std::slice::from_ref(a), a).message;
        let said = one(&a);
        assert!(
            said.starts_with(&format!(
                "“{L}Leo{R}” answered your agent\n\nSomething else: "
            )),
            "{said}"
        );
        a.request.kind = ApprovalKind::AgentAction;
        let q = approval_question(std::slice::from_ref(&a), &a);
        assert!(
            q.message
                .starts_with(&format!("Let your agent go on with “{L}Leo{R}”'s card?"))
        );
        assert_eq!(q.yes, "Go on");
        // What can't be shown is the connector's word, not the page's.
        assert!(!one(&a).contains("couldn't be shown"));
        a.request.unseen = vec![Unseen {
            part: 0,
            reason: UnseenReason::Binary,
        }];
        assert!(one(&a).ends_with("Part of it couldn't be shown here. Your agent gets all of it."));
        // Hidden text is said only when there is some.
        a.request.unseen = Vec::new();
        a.request.hidden = 2;
        assert!(one(&a).contains(
            "This task has hidden text that you cannot see. Decline it unless you know why."
        ));
    }

    #[test]
    fn an_approval_is_bound_to_the_view_the_page_showed_and_must_be_ready() {
        let a = crate::approvals::tests::view("t1", None);
        let view = a.request.view.clone();
        let items = [a.clone()];
        assert_eq!(
            approval_target(&items, "t1", Some(&view)).map(|x| x.request.task_id.as_str()),
            Ok("t1")
        );
        assert_eq!(
            approval_target(&items, "t1", Some(&view.to_ascii_uppercase())).map(|_| ()),
            Ok(())
        );
        assert_eq!(
            approval_target(&items, "t9", Some(&view)).map(|_| ()),
            Err("unknown_task")
        );
        assert_eq!(
            approval_target(&items, "t1", None).map(|_| ()),
            Err("view_required")
        );
        assert_eq!(
            approval_target(&items, "t1", Some("")).map(|_| ()),
            Err("view_required")
        );
        assert_eq!(
            approval_target(&items, "t1", Some("1234")).map(|_| ()),
            Err("view_changed")
        );
        let mut not_ready = a.clone();
        not_ready.request.ready = false;
        assert_eq!(
            approval_target(std::slice::from_ref(&not_ready), "t1", Some(&view)).map(|_| ()),
            Err("files_not_shown")
        );
        let mut no_view = a;
        no_view.request.view = String::new();
        assert_eq!(
            approval_target(std::slice::from_ref(&no_view), "t1", Some(&view)).map(|_| ()),
            Err("view_required")
        );
    }

    #[test]
    fn a_percent_is_doubled_only_where_the_message_is_a_format() {
        assert_eq!(message_text("100% sure %s %n", true), "100%% sure %%s %%n");
        assert_eq!(message_text("100% sure %s", false), "100% sure %s");
        assert_eq!(message_text("no marks", true), "no marks");
        assert_eq!(MESSAGE_IS_FORMAT, crate::notices::BODY_IS_MARKUP);
    }

    /// The GTK backend is the one whose message is a format: the plugin is
    /// pinned to it, without the portal backend (which would show messages
    /// through zenity, unescaped).
    #[test]
    fn the_dialog_backend_is_pinned_to_gtk3() {
        let manifest = include_str!("../Cargo.toml");
        let line = manifest
            .lines()
            .find(|l| l.starts_with("tauri-plugin-dialog"))
            .expect("the dialog plugin");
        assert!(line.contains("default-features = false"), "{line}");
        assert!(line.contains("features = [\"gtk3\"]"), "{line}");
        assert!(!manifest.contains("xdg-portal"));
    }

    #[test]
    fn a_yes_right_after_the_dialog_was_put_up_counts_as_no() {
        assert_eq!(judge(true, Duration::from_millis(999)), Answer::TooFast);
        assert_eq!(judge(true, READ_MIN), Answer::Yes);
        assert_eq!(judge(false, Duration::from_secs(9)), Answer::No);
        assert_eq!(Answer::TooFast.refusal(), Some(TOO_FAST));
        assert_eq!(Answer::No.refusal(), Some(NOT_CONFIRMED));
        assert_eq!(Answer::Busy.refusal(), Some(DIALOG_OPEN));
        assert_eq!(Answer::Yes.refusal(), None);
        // From the moment it was put up to the answer's own stamp.
        let opened = Instant::now();
        assert_eq!(read_for(Some(opened), opened + READ_MIN), READ_MIN);
        // Answered before it is known to be up: no time at all.
        assert_eq!(read_for(None, opened + READ_MIN), Duration::ZERO);
        assert_eq!(read_for(Some(opened + READ_MIN), opened), Duration::ZERO);
    }

    fn question(target: &str) -> Question {
        Question {
            target: target.into(),
            title: "Approve this request?",
            message: "words".into(),
            yes: "Approve",
        }
    }

    /// A stand-in for the hold on the app's one dialog: when it is
    /// released, it notes whether `q`'s no was already recorded.
    struct Probe<'a> {
        q: &'a Question,
        last: &'a Mutex<LastNo>,
        at: Instant,
        recorded_at_release: &'a std::sync::OnceLock<bool>,
    }

    impl Drop for Probe<'_> {
        fn drop(&mut self) {
            let recorded = locked(self.last).holds(self.q, self.at);
            let _ = self.recorded_at_release.set(recorded);
        }
    }

    /// The no is recorded before the app's one dialog is free again, so a
    /// question asked the moment it is free already finds it. Releasing
    /// first fails this: the probe would find nothing recorded.
    #[test]
    fn a_no_is_recorded_before_the_dialog_is_released() {
        let q = question("approval:race");
        let t = Instant::now();
        for (yes, expected) in [(false, Answer::No), (true, Answer::TooFast)] {
            let last = Mutex::new(LastNo::default());
            let seen = std::sync::OnceLock::new();
            let hold = Probe {
                q: &q,
                last: &last,
                at: t,
                recorded_at_release: &seen,
            };
            let got = conclude(&q, Answered::Answer { yes, at: t, hold }, Some(t), &last, t);
            assert_eq!(got, expected);
            assert_eq!(
                seen.get(),
                Some(&true),
                "released before the no was recorded"
            );
        }
        // A yes records nothing, and still releases the dialog.
        let last = Mutex::new(LastNo::default());
        let seen = std::sync::OnceLock::new();
        let hold = Probe {
            q: &q,
            last: &last,
            at: t + READ_MIN,
            recorded_at_release: &seen,
        };
        let at = t + READ_MIN;
        let got = conclude(
            &q,
            Answered::Answer {
                yes: true,
                at,
                hold,
            },
            Some(t),
            &last,
            at,
        );
        assert_eq!(got, Answer::Yes);
        assert_eq!(seen.get(), Some(&false));
    }

    /// Given up, the decision holds and the dialog stays held (the give-up
    /// has no hold to release). Whatever the dialog is answered later, yes
    /// included, is a no at that later time, recorded before the release.
    #[test]
    fn a_dialog_answered_after_it_was_given_up_counts_as_a_no_then() {
        let q = question("approval:late");
        let t = Instant::now();
        let last = Mutex::new(LastNo::default());
        let gave_up = conclude(&q, Answered::<DialogHold>::GaveUp, Some(t), &last, t);
        assert_eq!(gave_up, Answer::TimedOut);
        assert_eq!(gave_up.refusal(), Some(TIMED_OUT));
        assert_eq!(Answer::TooSoon.refusal(), Some(WAIT));
        assert!(locked(&last).holds(&q, t));
        // Minutes later the give-up's own no has run out.
        let later = t + Duration::from_mins(2);
        assert!(!locked(&last).holds(&q, later));
        let seen = std::sync::OnceLock::new();
        let hold = Probe {
            q: &q,
            last: &last,
            at: later,
            recorded_at_release: &seen,
        };
        late(&q, hold, &last, later);
        assert_eq!(
            seen.get(),
            Some(&true),
            "released before the no was recorded"
        );
        assert!(locked(&last).holds(&q, later + Duration::from_millis(2_999)));
        assert!(!locked(&last).holds(&q, later + AGAIN_AFTER));
    }

    /// The callback's answer goes to an asker that listens, with the hold.
    /// With nobody listening any more it is a late no, recorded before
    /// the release.
    #[test]
    fn an_answer_goes_to_the_asker_or_is_a_late_no_once_it_stopped_listening() {
        let q = question("approval:deliver");
        let t = Instant::now();
        let last = Mutex::new(LastNo::default());
        let seen = std::sync::OnceLock::new();
        let probe = || Probe {
            q: &q,
            last: &last,
            at: t,
            recorded_at_release: &seen,
        };
        let (answer, mut answered) = tauri::async_runtime::channel::<Answered<Probe>>(2);
        deliver(&answer, &q, true, t, probe(), &last, || t);
        // Handed over: nothing recorded or released by the callback.
        assert_eq!(seen.get(), None);
        assert!(!locked(&last).holds(&q, t));
        let Ok(Answered::Answer {
            yes: true, hold, ..
        }) = answered.try_recv()
        else {
            panic!("the answer, with its hold");
        };
        std::mem::forget(hold);
        tauri::async_runtime::block_on(stop_listening(&mut answered, &q, &last, || t));
        assert!(!locked(&last).holds(&q, t));
        deliver(&answer, &q, true, t, probe(), &last, || t);
        assert_eq!(
            seen.get(),
            Some(&true),
            "released before the no was recorded"
        );
    }

    /// Given up with the dialog's answer already handed over, or with the
    /// callback between taking its place and handing it over: the asker
    /// waits for it, and it is a late no recorded before the release.
    /// Only looking at what is already there would miss the second.
    #[test]
    fn an_answer_on_its_way_at_the_give_up_is_still_a_late_no() {
        let q = question("approval:drain");
        let t = Instant::now();
        // Already handed over.
        let last = Mutex::new(LastNo::default());
        let seen = std::sync::OnceLock::new();
        let (answer, mut answered) = tauri::async_runtime::channel::<Answered<Probe>>(2);
        let hold = Probe {
            q: &q,
            last: &last,
            at: t,
            recorded_at_release: &seen,
        };
        deliver(&answer, &q, false, t, hold, &last, || t);
        tauri::async_runtime::block_on(stop_listening(&mut answered, &q, &last, || t));
        assert_eq!(
            seen.get(),
            Some(&true),
            "released before the no was recorded"
        );
        // Its place taken, handed over only after the asker stopped.
        let last = Mutex::new(LastNo::default());
        let seen = std::sync::OnceLock::new();
        let (answer, mut answered) = tauri::async_runtime::channel::<Answered<Probe>>(2);
        let hold = Probe {
            q: &q,
            last: &last,
            at: t,
            recorded_at_release: &seen,
        };
        let place = answer.try_reserve().expect("listening");
        std::thread::scope(|s| {
            s.spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                place.send(Answered::Answer {
                    yes: true,
                    at: t,
                    hold,
                });
            });
            tauri::async_runtime::block_on(stop_listening(&mut answered, &q, &last, || t));
        });
        drop(answered);
        assert_eq!(seen.get(), Some(&true), "its late no was not recorded");
        assert!(locked(&last).holds(&q, t));
    }

    /// The dialog is taken before a recent no is looked for. A no given
    /// while another dialog was up is recorded before that dialog is free,
    /// so here it is recorded as the dialog is taken: looked for before
    /// taking, it would be missed and the question asked again.
    #[test]
    fn the_dialog_is_taken_before_a_recent_no_is_looked_for() {
        let q = question("approval:entry");
        let t = Instant::now();
        let last = Mutex::new(LastNo::default());
        let got = enter(
            || {
                locked(&last).record(&q, Answer::No, t);
                Some(())
            },
            || locked(&last).holds(&q, t),
        );
        assert_eq!(got, Err(Answer::TooSoon));
        // Another dialog open: nothing is looked for, nothing asked.
        let busy = enter(|| None::<()>, || unreachable!("not looked for"));
        assert_eq!(busy, Err(Answer::Busy));
        // No recent no: the dialog is the asker's.
        assert_eq!(enter(|| Some(7), || false), Ok(7));
    }

    #[test]
    fn a_question_refused_as_too_soon_leaves_the_dialog_free() {
        let _one = ONE_DIALOG
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(
            enter(hold_dialog, || true).map(|_| ()),
            Err(Answer::TooSoon)
        );
        let free = hold_dialog().expect("released on too soon");
        // Held by another: busy, and that hold is left alone.
        assert_eq!(enter(hold_dialog, || false).map(|_| ()), Err(Answer::Busy));
        assert!(hold_dialog().is_none());
        drop(free);
    }

    #[test]
    fn the_app_shows_one_system_dialog_at_a_time() {
        let _one = ONE_DIALOG
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let first = hold_dialog().expect("free at first");
        // Refused, however often: a refused attempt doesn't free it.
        assert!(hold_dialog().is_none());
        assert!(hold_dialog().is_none());
        drop(first);
        let again = hold_dialog().expect("free once the first has gone");
        drop(again);
    }

    #[test]
    fn a_decision_is_not_asked_again_right_after_a_no_whatever_its_words() {
        let q = Question {
            target: "approval:t1".into(),
            title: "Approve this request?",
            message: "words".into(),
            yes: "Approve",
        };
        let reworded = Question {
            message: "other words".into(),
            ..q.clone()
        };
        let other = Question {
            target: "approval:t2".into(),
            ..q.clone()
        };
        let t = Instant::now();
        let mut last = LastNo::default();
        assert!(!last.holds(&q, t));
        last.record(&q, Answer::Yes, t);
        assert!(!last.holds(&q, t));
        last.record(&q, Answer::No, t);
        assert!(last.holds(&q, t + Duration::from_millis(2_999)));
        assert!(last.holds(&reworded, t));
        assert!(!last.holds(&q, t + AGAIN_AFTER));
        // Several at once.
        last.record(&other, Answer::TooFast, t);
        assert!(last.holds(&other, t) && last.holds(&q, t));
        // Busy asked nothing, so it holds nothing.
        let third = Question {
            target: "pair:1:x".into(),
            ..q.clone()
        };
        last.record(&third, Answer::Busy, t);
        assert!(!last.holds(&third, t));
        // At most so many are kept.
        for i in 0..40 {
            let qi = Question {
                target: format!("approval:x{i}"),
                ..q.clone()
            };
            last.record(&qi, Answer::No, t);
        }
        assert_eq!(last.0.len(), LAST_NO_MAX);
    }
}
