//! The decision box for one card (C47 part B, #1448; N10 and its § 2.7 in
//! docs/dev/phase2d-note-part2.md, as Sam approved Dee's drawing on 14 Dec).
//!
//! The main window shows friends' text, so it must not hold the yes for
//! every card. It only asks Rust to open the box ([`card_box_open`]). Rust
//! holds which card the box is for; the `decide` window reads that card
//! ([`decide_card`]) and decides it ([`decide_open_card`]), with no card
//! argument: a page in the box can decide only the card Rust opened it
//! for. Both commands are in `windows::WINDOW_ONLY` for `decide` and check
//! the caller's label first.
//!
//! "Pass to my agent" is the yes: no system question follows (the
//! "Approve this request?" question this replaces is gone). What the
//! question's code checked stays, here: the request is one the connector
//! lists, ready, and decided with the view Rust holds, which is the one the
//! box last read ([`decide_card`]). A press counts only [`READ_MIN`] after
//! the box read the card it holds: before the box has read it at all (it
//! was just opened, or opened again for another card, or the card changed),
//! or sooner than that, the press is ignored ([`TOO_FAST`]: neither yes nor
//! no). So even a hacked `main` that opens the box for another card while
//! the owner reads one cannot make a press decide a card the box has not
//! shown. Closing the box decides nothing.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use batonly_connector::daemon::{ApprovalKind, ApprovalPart, FileContents, PartFrom};
use batonly_core::types::Timestamp;
use serde::Serialize;
use tauri::{AppHandle, Manager, Runtime, State, Webview};

use crate::approvals::{self, ApprovalView, Approvals, DecideError};
use crate::windows::{self, Window};

/// A press sooner than this after the box opened, or after its card
/// changed, is ignored.
pub const READ_MIN: Duration = Duration::from_secs(1);

/// The press came too soon and was ignored. The box shows nothing for it.
pub const TOO_FAST: &str = "too_fast";
/// The box holds no card (it was decided, or another press is on its way).
pub const NO_CARD: &str = "no_card";
/// The box can't be opened for another card while a press is on its way.
pub const BUSY: &str = "busy";

/// Most characters of a friend's name in the box and its title.
const NAME_MAX: usize = crate::notices::NAME_MAX;
/// Most characters of a file's name: the whole name, as the model gets it,
/// up to what any file system allows.
const FILE_NAME_MAX: usize = 255;

/// A file's name as the box shows it: plain, and whole.
fn file_name(s: &str) -> String {
    crate::notices::plain(s, FILE_NAME_MAX)
}

/// The card the box is open for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Held {
    task_id: String,
    /// The view the box shows: the decision carries this one.
    view: String,
    /// When the box read this view ([`decide_card`]); `None` until it has.
    shown: Option<Instant>,
    /// The box shows the hidden-text sentence and part of the card can't
    /// be shown: "Pass to my agent" says so (`unseen_ack`).
    unseen_ack: bool,
    /// Which opening of the box this is: a box closed after the next one
    /// opened lets go of nothing.
    opening: u64,
    /// A press is on its way to the connector.
    deciding: bool,
}

/// Which card the decision box is open for, if any.
#[derive(Debug, Default)]
pub struct CardBox {
    held: Mutex<Option<Held>>,
    openings: AtomicU64,
}

/// A press the box may send: the card and how.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Press {
    task_id: String,
    view: String,
    unseen_ack: bool,
    opening: u64,
}

impl CardBox {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Held>> {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Holds `item` for a new opening of the box, not read yet. Refused
    /// while a press of the open box is on its way to the connector.
    fn hold(&self, item: &ApprovalView) -> Result<u64, &'static str> {
        let mut held = self.lock();
        if held.as_ref().is_some_and(|h| h.deciding) {
            return Err(BUSY);
        }
        let opening = self.openings.fetch_add(1, Ordering::SeqCst) + 1;
        *held = Some(Held {
            task_id: item.request.task_id.clone(),
            view: item.request.view.clone(),
            shown: None,
            unseen_ack: unseen_ack(item),
            opening,
            deciding: false,
        });
        Ok(opening)
    }

    /// The box read `item` at `now` (the card it holds, as the connector
    /// lists it now). The reading time starts when the box first reads a
    /// view: at the first read of an opening, or when the card changed.
    /// `Some(changed)`: whether the card changed since the box last read it
    /// (never at the first read of an opening, when the owner had read
    /// nothing yet). `None` when the box no longer holds `item`'s task (it
    /// was opened for another card meanwhile): nothing may be shown then.
    fn read(&self, item: &ApprovalView, now: Instant) -> Option<bool> {
        let mut held = self.lock();
        let h = held
            .as_mut()
            .filter(|h| h.task_id == item.request.task_id)?;
        let changed = h.view != item.request.view;
        if changed {
            h.view.clone_from(&item.request.view);
            h.unseen_ack = unseen_ack(item);
        }
        let read_before = h.shown.is_some();
        if changed || !read_before {
            h.shown = Some(now);
        }
        Some(changed && read_before)
    }

    /// The card changed under a press: nothing counts until the box has
    /// read it again.
    fn unread(&self) {
        if let Some(h) = self.lock().as_mut() {
            h.shown = None;
        }
    }

    /// A press is on its way to the connector.
    fn deciding(&self) -> bool {
        self.lock().as_ref().is_some_and(|h| h.deciding)
    }

    /// The task the box is open for.
    fn task(&self) -> Option<String> {
        self.lock().as_ref().map(|h| h.task_id.clone())
    }

    /// A press at `now`: refused while it is too soon or another press is
    /// on its way, else the press, marked on its way.
    fn press(&self, now: Instant) -> Result<Press, &'static str> {
        let mut held = self.lock();
        let h = held.as_mut().ok_or(NO_CARD)?;
        if h.deciding {
            return Err(NO_CARD);
        }
        match h.shown {
            Some(at) if now.saturating_duration_since(at) >= READ_MIN => {}
            _ => return Err(TOO_FAST),
        }
        h.deciding = true;
        Ok(Press {
            task_id: h.task_id.clone(),
            view: h.view.clone(),
            unseen_ack: h.unseen_ack,
            opening: h.opening,
        })
    }

    /// The press of `opening` did not go through: the box may be pressed
    /// again.
    fn unpress(&self, opening: u64) {
        if let Some(h) = self.lock().as_mut()
            && h.opening == opening
        {
            h.deciding = false;
        }
    }

    /// Lets go of the card of `opening` (decided, or its box closed).
    fn release(&self, opening: u64) {
        let mut held = self.lock();
        if held.as_ref().is_some_and(|h| h.opening == opening) {
            *held = None;
        }
    }
}

/// Part of the card can't be shown to the owner: the connector lists it,
/// or a file is not text (whatever the list says: the main window's check
/// before C47 failed closed the same way).
fn has_unseen(item: &ApprovalView) -> bool {
    !item.request.unseen.is_empty()
        || item.request.parts.iter().any(|p| {
            matches!(
                p,
                ApprovalPart::File {
                    contents: FileContents::Binary,
                    ..
                }
            )
        })
}

/// Whether "Pass to my agent" can go through: the connector says it shows
/// everything, there is something to read, and every file of the card is
/// text shown whole or not text at all (then it is acknowledged). Checked
/// here as well as by the connector, as the main window did before C47.
fn passable(item: &ApprovalView) -> bool {
    let r = &item.request;
    let something = r.parts.iter().any(|p| match p {
        ApprovalPart::Text { text, .. } => !text.trim().is_empty(),
        ApprovalPart::Data { .. } | ApprovalPart::File { .. } => true,
    });
    let files_shown = r.parts.iter().all(|p| match p {
        ApprovalPart::File { contents, text, .. } => match contents {
            FileContents::Text => text.is_some(),
            FileContents::Binary => true,
            _ => false,
        },
        _ => true,
    });
    r.ready && something && files_shown
}

/// Whether the card's own text has text a person can't see as it is
/// (invisible characters shown escaped, in what the friend wrote, the
/// earlier messages or the agent's asks, or in a file's name or type; or
/// more joiners and selectors than ordinary text needs), or a part can't be
/// shown. The box then shows the hidden-text sentence in its footer,
/// always in view, in its own words for the card. Hidden text inside a
/// file's text is [`hidden_files`]: it raises the sentence too, from the
/// start, whether or not the file is opened (Steerer and Dee, 14 Dec).
/// What counts is C54's to rule on; this is the connector's own measure.
fn has_hidden_own(item: &ApprovalView) -> bool {
    let r = &item.request;
    let in_text = |p: &ApprovalPart| match p {
        ApprovalPart::Text { hidden, .. } | ApprovalPart::Data { hidden, .. } => *hidden > 0,
        // A file's name and type are always in view, and the box shows them
        // without what can't be seen: hidden there counts as the card's own.
        ApprovalPart::File {
            name, media_type, ..
        } => [name, media_type]
            .into_iter()
            .flatten()
            .any(|s| s.chars().any(batonly_core::text::is_hidden)),
    };
    r.many_unusual
        || has_unseen(item)
        || r.parts.iter().any(in_text)
        || r.context.iter().flat_map(|m| m.parts.iter()).any(in_text)
}

/// The files whose text has hidden text (the connector's count for the
/// file, when its name and type have none: those count as the card's own),
/// by name.
fn hidden_files(item: &ApprovalView) -> Vec<String> {
    item.request
        .parts
        .iter()
        .filter_map(|p| match p {
            ApprovalPart::File {
                name,
                media_type,
                hidden,
                ..
            } if *hidden > 0
                && ![name, media_type]
                    .into_iter()
                    .flatten()
                    .any(|s| s.chars().any(batonly_core::text::is_hidden)) =>
            {
                Some(name.as_deref().map(file_name).unwrap_or_default())
            }
            _ => None,
        })
        .collect()
}

/// Whether the box shows the hidden-text sentence: the card's own hidden
/// text, a part it can't show, or hidden text in a file's text.
fn has_hidden(item: &ApprovalView) -> bool {
    has_hidden_own(item) || !hidden_files(item).is_empty()
}

/// "Pass to my agent" acknowledges what can't be shown: the box then always
/// shows the hidden-text sentence, with the files it can't show named, in
/// its footer next to the buttons (`has_unseen` makes `has_hidden` true).
fn unseen_ack(item: &ApprovalView) -> bool {
    has_hidden(item) && has_unseen(item)
}

/// A file on the card, as the box shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CardFile {
    /// Its name, plain (the friend chose it); empty if none was given.
    pub name: String,
    /// Its text as far as it can be shown, with invisible characters
    /// marked as in the card's text; `None` when it is not text.
    pub text: Option<String>,
    /// The connector counted hidden text in this file (its text, name or
    /// type). In its text it is named in the sentence ([`hidden_files`]),
    /// from the start; in its name or type it counts as the card's own.
    pub hidden: bool,
}

/// One part of the task's text, and who it is from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Said {
    pub from: PartFrom,
    pub text: String,
}

/// What the box shows of one card: every field of the friend's is plain
/// text, shown as text only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CardText {
    /// The friend's name, plain; `None` when there is none ("your friend").
    pub name: Option<String>,
    /// The card's name (the owner's own skill), plain; `None` for a card
    /// with no skill.
    pub card: Option<String>,
    /// What the box is asked to decide: a new card (`task_start`), the
    /// friend's answer to the agent's question, or the agent's own request.
    pub kind: ApprovalKind,
    /// What was said in the task before, in order, each with who said it
    /// (for an answer or the agent's own request).
    pub earlier: Vec<Said>,
    /// What the friend wrote in the message to decide, invisible characters
    /// marked.
    pub wrote: String,
    /// What others than the friend put in that message (the agent's
    /// request, its question), in order, each with who.
    pub asks: Vec<Said>,
    /// The connector's flag for a direct ask for the agent's instructions
    /// (#424), as its code; the box says it in words.
    pub extraction: Option<String>,
    /// The files on the card.
    pub files: Vec<CardFile>,
    /// The card's own text has hidden text, or a part can't be shown: the
    /// sentence speaks of "this card".
    pub hidden: bool,
    /// The files whose text has hidden text, by name: the sentence names
    /// them when the card's own text has none.
    pub hidden_files: Vec<String>,
    /// The files the box can't show (not text, not loaded, or longer than
    /// it shows), named just before the hidden-text sentence.
    pub cant_show: Vec<String>,
    /// "Pass to my agent" can go through ([`passable`]): `false` while
    /// files are loading, or when there is nothing to read.
    pub ready: bool,
    /// How long the card has left before it goes back to the friend, in
    /// milliseconds, worked out when the box reads it (never below 0);
    /// `None` when it never goes back by itself. The box says it in Dee's
    /// words, rounded down (`lib/decideBox.ts`).
    pub left_ms: Option<i64>,
    /// The card in the box changed since it was last read.
    pub changed: bool,
}

/// The card `item`, as the box shows it at `now`.
#[must_use]
pub fn card_of(item: &ApprovalView, changed: bool, now: Timestamp) -> CardText {
    let plain = |s: &str| crate::notices::plain(s, NAME_MAX);
    let name = item
        .requester_name
        .as_deref()
        .map(plain)
        .filter(|n| !n.is_empty());
    let card = item
        .request
        .skill_id
        .as_deref()
        .map(plain)
        .filter(|n| !n.is_empty());
    let words = |p: &ApprovalPart| match p {
        ApprovalPart::Text { from, text, .. } => Some((*from, text.clone())),
        ApprovalPart::Data { from, json, .. } => Some((*from, json.clone())),
        ApprovalPart::File { .. } => None,
    };
    let earlier: Vec<Said> = item
        .request
        .context
        .iter()
        .flat_map(|m| m.parts.iter())
        .filter_map(words)
        .map(|(from, text)| Said { from, text })
        .collect();
    let mut wrote = Vec::new();
    let mut asks = Vec::new();
    let mut files = Vec::new();
    let mut cant_show = Vec::new();
    for p in &item.request.parts {
        if let Some((from, text)) = words(p) {
            if from == PartFrom::Requester {
                wrote.push(text);
            } else {
                asks.push(Said { from, text });
            }
            continue;
        }
        match p {
            ApprovalPart::Text { .. } | ApprovalPart::Data { .. } => {}
            ApprovalPart::File {
                name,
                text,
                contents,
                hidden,
                ..
            } => {
                let name = name.as_deref().map(file_name).unwrap_or_default();
                if p.unseen_reason().is_some() {
                    cant_show.push(name.clone());
                }
                files.push(CardFile {
                    name,
                    text: match contents {
                        FileContents::Text | FileContents::TextTruncated => text.clone(),
                        _ => None,
                    },
                    hidden: *hidden > 0,
                });
            }
        }
    }
    let left_ms = item
        .request
        .deadline
        .map(|d| (d.unix_millis() - now.unix_millis()).max(0));
    CardText {
        name,
        card,
        kind: item.request.kind,
        earlier,
        wrote: wrote.join("\n\n"),
        asks,
        extraction: item.request.extraction_flag.clone(),
        files,
        hidden: has_hidden_own(item),
        hidden_files: hidden_files(item),
        cant_show,
        ready: passable(item),
        left_ms,
        changed,
    }
}

/// The box's window title, Dee's words: "Maya passed you a card".
#[must_use]
pub fn title(name: Option<&str>) -> String {
    match name {
        Some(n) => format!("{n} passed you a card"),
        None => "Your friend passed you a card".to_owned(),
    }
}

/// The box's size: small, as Dee drew it.
const SIZE: (f64, f64) = (460.0, 560.0);

/// Opens the decision box for `task_id`, one the connector lists now (a
/// card in the owner's hand: its "Open" in the main window). The box shows
/// that card only; opening it for another card replaces it, and nothing
/// pressed counts until the box has read the new card. Called from
/// `main`, which shows the cards; it decides nothing.
///
/// # Errors
///
/// See [`open_for`].
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub async fn card_box_open<R: Runtime>(
    app: AppHandle<R>,
    approvals: State<'_, std::sync::Arc<Approvals>>,
    task_id: String,
) -> Result<(), DecideError> {
    open_for(&app, &approvals, &task_id).await
}

/// Opens the decision box for `task_id` as the connector lists it now:
/// the one way the box is opened, for "Open" in `main`
/// ([`card_box_open`]) and for a click on the card's system notice
/// (`card_notice`, C71). It only shows the card.
///
/// # Errors
///
/// The window's codes: `no_connector`, `connector_not_running`,
/// `unknown_task` (the card no longer waits), `busy` (a press of the open
/// box is on its way), or `window_failed`.
pub async fn open_for<R: Runtime>(
    app: &AppHandle<R>,
    approvals: &std::sync::Arc<Approvals>,
    task_id: &str,
) -> Result<(), DecideError> {
    let st = approvals.current().await;
    if let Some(code) = approvals::not_ready_to_decide(&st) {
        return Err(DecideError::code(code));
    }
    let item = st
        .items
        .iter()
        .find(|i| i.request.task_id == task_id)
        .ok_or_else(|| DecideError::code("unknown_task"))?;
    show(app, item).map(drop)
}

/// Holds `item` and opens the `decide` window for it, through
/// [`windows::open`]: the box is always that window, never one a page made.
fn show<R: Runtime>(
    app: &AppHandle<R>,
    item: &ApprovalView,
) -> Result<tauri::WebviewWindow<R>, DecideError> {
    let boxed = app.state::<CardBox>();
    let was_open = app.get_webview_window(Window::Decide.label());
    let opening = boxed.hold(item).map_err(DecideError::code)?;
    let name = card_of(item, false, Timestamp::now()).name;
    let window = windows::open(app, Window::Decide, &title(name.as_deref()), SIZE)
        .map_err(|_| DecideError::code("window_failed"))?;
    let _ = window.set_title(&title(name.as_deref()));
    if was_open.is_some() {
        // The open box showed another card: it reads the new one.
        let _ = window.eval("location.reload()");
    }
    let handle = app.clone();
    window.on_window_event(move |e| {
        if matches!(e, tauri::WindowEvent::Destroyed) {
            handle.state::<CardBox>().release(opening);
        }
    });
    Ok(window)
}

/// The card the box is open for, as it shows it: `decide` only.
///
/// # Errors
///
/// `wrong_window`; `no_card`; the connector's state codes; `unknown_task`
/// when the card no longer waits.
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub async fn decide_card<R: Runtime>(
    webview: Webview<R>,
    approvals: State<'_, std::sync::Arc<Approvals>>,
    boxed: State<'_, CardBox>,
) -> Result<CardText, DecideError> {
    windows::require(&webview, Window::Decide)?;
    let task_id = boxed.task().ok_or_else(|| DecideError::code(NO_CARD))?;
    let a = std::sync::Arc::clone(&approvals);
    let st = a.current().await;
    if let Some(code) = approvals::not_ready_to_decide(&st) {
        return Err(DecideError::code(code));
    }
    let item = st
        .items
        .iter()
        .find(|i| i.request.task_id == task_id)
        .ok_or_else(|| DecideError::code("unknown_task"))?;
    // Opened for another card while this read waited: show nothing of this one.
    let changed = boxed
        .read(item, Instant::now())
        .ok_or_else(|| DecideError::code(NO_CARD))?;
    Ok(card_of(item, changed, Timestamp::now()))
}

/// "Pass to my agent" (`yes`) or "Decline" for the card the box is open
/// for: `decide` only, and no card argument. One press; no question
/// follows. The card's new state on success; the box then closes unless
/// the task ended at once (the page says why).
///
/// # Errors
///
/// `wrong_window`; [`TOO_FAST`] (ignored: nothing was decided); `no_card`;
/// the connector's state codes; `view_changed` (the box now holds the new
/// card: it reads it again); `files_not_shown` (also for a card that is
/// not [`passable`]); the connector's refusals.
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub async fn decide_open_card<R: Runtime>(
    webview: Webview<R>,
    approvals: State<'_, std::sync::Arc<Approvals>>,
    boxed: State<'_, CardBox>,
    yes: bool,
) -> Result<String, DecideError> {
    windows::require(&webview, Window::Decide)?;
    let press = boxed.press(Instant::now()).map_err(DecideError::code)?;
    let a = std::sync::Arc::clone(&approvals);
    let result = decide(&a, &boxed, &press, yes).await;
    match &result {
        Ok(state) => {
            boxed.release(press.opening);
            // Closes unless the task ended at once (the page says why).
            // `hold` refuses a new opening while this press was on its way,
            // so this window still shows the card just decided.
            if !ended_at_once(state, yes) {
                let _ = webview.window().destroy();
            }
        }
        Err(_) => boxed.unpress(press.opening),
    }
    result
}

/// "Close", the box's one button once the card is decided or gone ("Too
/// late. This card went back to Maya."): closes the box, which decides
/// nothing. `decide` only. Refused while a press is on its way.
///
/// # Errors
///
/// `wrong_window`, `busy`.
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub fn decide_close<R: Runtime>(
    webview: Webview<R>,
    boxed: State<'_, CardBox>,
) -> Result<(), DecideError> {
    windows::require(&webview, Window::Decide)?;
    if boxed.deciding() {
        return Err(DecideError::code(BUSY));
    }
    let _ = webview.window().destroy();
    Ok(())
}

/// Whether the connector ended the task as it took a "Pass to my agent"
/// (a deadline passed or the grant changed): the box stays to say so. A
/// Decline always ends it (`TASK_STATE_REJECTED`): that is what it does.
fn ended_at_once(state: &str, yes: bool) -> bool {
    yes && matches!(
        state,
        "TASK_STATE_REJECTED" | "TASK_STATE_CANCELED" | "TASK_STATE_FAILED"
    )
}

/// Sends `press`, as `yes` or no, from the list the connector has now.
async fn decide(
    a: &std::sync::Arc<Approvals>,
    boxed: &CardBox,
    press: &Press,
    yes: bool,
) -> Result<String, DecideError> {
    let st = a.current().await;
    if let Some(code) = approvals::not_ready_to_decide(&st) {
        return Err(DecideError::code(code));
    }
    if !yes {
        return a.decide(&press.task_id, false, None, false, None).await;
    }
    match crate::confirm::approval_target(&st.items, &press.task_id, Some(&press.view)) {
        Ok(item) if !passable(item) => Err(DecideError::code("files_not_shown")),
        Ok(item) => {
            let view = item.request.view.clone();
            a.decide(&press.task_id, true, Some(&view), press.unseen_ack, None)
                .await
        }
        Err("view_changed") => {
            // The box reads the new card before anything can be passed.
            boxed.unread();
            Err(DecideError::code("view_changed"))
        }
        Err(code) => Err(DecideError::code(code)),
    }
}

#[cfg(test)]
mod tests;
