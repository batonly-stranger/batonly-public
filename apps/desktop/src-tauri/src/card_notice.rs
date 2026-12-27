//! The system's notice for a card waiting for the owner (C71, #1534): it
//! goes away when the card is answered, and a click on it, also much later
//! from the system's list, opens the card.
//!
//! - Each card notice has a key: 32 hex digits of a hash of a random value
//!   of this run and the card's task ID ([`key_for`]). The key is all a
//!   notice carries back to the app, so the friend's task ID never becomes
//!   part of a link or a system tag; no one outside the app can work a key
//!   out; and a key opens a card only while that card waits.
//! - **Windows**: the notice is a toast of the app's own ([`windows`]),
//!   tagged with its key in one group, and removed from Windows' list
//!   through `ToastNotificationManager.History` when its card is answered.
//!   A click activates the link `batonly://card/<key>`: Windows starts the
//!   app with it, or hands it to the running copy (single-instance and
//!   deep-link plugins), also once the toast is in the Action Center.
//! - **macOS**: in the bundled app the notice goes through the system's
//!   newer notification centre (`UNUserNotificationCenter`),
//!   which can remove a delivered notice by its identifier and reports a
//!   click through its delegate, also one made much later from
//!   Notification Center. That code is the crate `batonly-mac-notices`,
//!   the only place its `unsafe` is allowed. A development build outside a bundle keeps the
//!   notification plugin (no removal there).
//! - **Linux**: the notification plugin, with an ID from the key, which it
//!   can close (`remove_active`).
//!
//! Every click comes through [`clicked`], whatever the system: it only
//! shows. It never passes, declines or changes a card. A key that names no
//! waiting card opens nothing and is logged without the key. When one card
//! of the notice waits, the click opens the decision box for it (C47's
//! `decide` window, opened by Rust through `card_box::open_for`); when
//! several of a summary notice's cards wait, it opens the waiting cards in
//! `main` (N10 § 2.7, Dee's rule). No other window listens for it.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use sha2::{Digest as _, Sha256};
use tauri::{AppHandle, Manager, Runtime};

use crate::notices::{Notice, Target};

#[cfg(windows)]
mod windows;

/// Hex digits in a key.
const KEY_LEN: usize = 32;
/// The link a card notice opens: `batonly://card/<key>`.
const LINK_HOST: &str = "card";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Clicks that open something open it at most this often: a page that
/// opens card links in a loop can't keep pulling the window forward.
const CLICK_EVERY: Duration = Duration::from_secs(3);

/// A random value of this run, part of every key: no one outside the app,
/// the friend who sent the card included, can work a key out, and an
/// earlier run's notice (removed at start on Windows and macOS) names no
/// card of this one.
fn salt() -> &'static [u8; 32] {
    static SALT: OnceLock<[u8; 32]> = OnceLock::new();
    SALT.get_or_init(|| {
        let mut s = [0u8; 32];
        if getrandom::fill(&mut s).is_err() {
            // No system randomness: keys are still unique to this process
            // and time, if guessable.
            let seed = format!("{:?}{}", Instant::now(), std::process::id());
            s.copy_from_slice(&Sha256::digest(seed.as_bytes()));
        }
        s
    })
}

fn hex_key(domain: &str, value: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt());
    h.update(domain.as_bytes());
    h.update([0]);
    h.update(value.as_bytes());
    let digest = h.finalize();
    let mut out = String::with_capacity(KEY_LEN);
    for b in &digest[..KEY_LEN / 2] {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// The key of the notice for the card with task ID `task_id`.
#[must_use]
pub fn key_for(task_id: &str) -> String {
    hex_key("batonly card notice", task_id)
}

/// The key of the one notice that sums up several waiting cards (the
/// first list read after a start).
#[must_use]
pub fn summary_key() -> String {
    hex_key("batonly card notice summary", "")
}

/// Whether `key` has a key's form: 32 lowercase hex digits.
#[must_use]
pub fn valid_key(key: &str) -> bool {
    key.len() == KEY_LEN && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The link a click on the notice with `key` opens.
#[cfg_attr(not(windows), allow(dead_code))]
#[must_use]
pub fn link_for(key: &str) -> String {
    format!("batonly://{LINK_HOST}/{key}")
}

/// The key in `url`, if it is a card notice's link exactly as the app
/// writes it ([`link_for`]): `batonly://card/` and a key, nothing before,
/// between or after (no user, port, query, fragment, escapes or dot
/// segments a URL parser would fold away). Any web page or program can open
/// such a link, so this is checked like any other input from outside the
/// app, and the key then only names a card that waits ([`clicked`]).
#[must_use]
pub fn key_from_link(url: &str) -> Option<String> {
    let key = url
        .strip_prefix("batonly://")?
        .strip_prefix(LINK_HOST)?
        .strip_prefix('/')?;
    valid_key(key).then(|| key.to_owned())
}

/// The ID the Linux notification plugin knows the notice with `key` by.
#[must_use]
pub fn plugin_id(key: &str) -> i32 {
    let n = u32::from_str_radix(key.get(..8).unwrap_or("0"), 16).unwrap_or(0);
    // Positive, and never 0 (the plugin's "no ID").
    i32::try_from(n & 0x7fff_ffff).unwrap_or(1).max(1)
}

/// What a click on a card notice opens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opens {
    /// The decision box for the card with this task ID, the one card of
    /// the notice that waits.
    Card(String),
    /// The waiting cards: several of the summary notice's cards wait.
    List,
    /// Nothing: no waiting card has this key.
    Nothing,
}

/// What a click on the notice with `key` opens, with `summary` the cards
/// the summary notice was about and `waiting` the task IDs of the cards
/// that wait now. One card of the notice waits: its box. Several (only a
/// summary notice is about several): the list. None: nothing.
#[must_use]
pub fn resolve(key: &str, summary: &[String], waiting: &[String]) -> Opens {
    let mut cards: Vec<&String> = if key == summary_key() {
        summary.iter().filter(|t| waiting.contains(t)).collect()
    } else {
        waiting.iter().filter(|t| key_for(t) == key).collect()
    };
    cards.dedup();
    match cards.as_slice() {
        [] => Opens::Nothing,
        [one] => Opens::Card((*one).clone()),
        _ => Opens::List,
    }
}

/// The card notices on screen or in the system's list, by key, each with
/// the cards it is about.
#[derive(Debug, Default)]
pub struct Tracker {
    shown: Mutex<HashMap<String, HashSet<String>>>,
}

/// A click that came while the list couldn't be read (before the first
/// read, when it may launch the app, or after a read with a problem): only
/// the newest is kept.
#[derive(Debug, Default)]
struct Held(Mutex<Option<String>>);

impl Held {
    fn hold(&self, key: &str) {
        *lock(&self.0) = Some(key.to_owned());
    }

    fn take(&self) -> Option<String> {
        lock(&self.0).take()
    }
}

static HELD: Held = Held(Mutex::new(None));

impl Tracker {
    /// The notice with `key`, about the cards `tasks`, was shown.
    pub fn shown(&self, key: &str, tasks: impl IntoIterator<Item = String>) {
        lock(&self.shown)
            .entry(key.to_owned())
            .or_default()
            .extend(tasks);
    }

    /// The cards the notice with `key` is about, while it is on screen or
    /// in the system's list.
    #[must_use]
    pub fn cards(&self, key: &str) -> Vec<String> {
        let mut cards: Vec<String> = lock(&self.shown)
            .get(key)
            .map(|c| c.iter().cloned().collect())
            .unwrap_or_default();
        cards.sort();
        cards
    }

    /// The keys of the notices none of whose cards waits any more, with
    /// `waiting` the task IDs that wait now: they are forgotten here, and
    /// the caller removes them.
    pub fn answered(&self, waiting: &[String]) -> Vec<String> {
        let waiting: HashSet<&str> = waiting.iter().map(String::as_str).collect();
        let mut shown = lock(&self.shown);
        let gone: Vec<String> = shown
            .iter()
            .filter(|(_, tasks)| !tasks.iter().any(|t| waiting.contains(t.as_str())))
            .map(|(k, _)| k.clone())
            .collect();
        for k in &gone {
            shown.remove(k);
        }
        gone
    }
}

/// The waiting cards' task IDs, while the last list read had no problem,
/// and the summary notice's cards.
fn waiting<R: Runtime>(app: &AppHandle<R>) -> Option<(Vec<String>, Vec<String>)> {
    let approvals = app.try_state::<std::sync::Arc<crate::approvals::Approvals>>()?;
    let waiting = approvals.waiting_ids()?;
    Some((waiting, approvals.card_notices().cards(&summary_key())))
}

/// A click on the card notice with `key` (from any system), or a
/// `batonly://card/<key>` link. Only shows: it opens the waiting card's
/// decision box, or the waiting cards for a summary notice several of
/// whose cards wait, and never answers one. While the list can't be read
/// (before the first read, while no connector is found, or when the last
/// read had a problem), the click waits for the next good read
/// ([`after_read`]).
pub fn clicked<R: Runtime>(app: &AppHandle<R>, key: &str) {
    if !valid_key(key) {
        batonly_core::elog!("batonly: a card notice link was refused (not a key)");
        return;
    }
    if !due(&LAST_CLICK, Instant::now()) {
        return;
    }
    if let Some(opens) = click(&HELD, key, waiting(app)) {
        open(app, &opens);
    }
}

/// What a valid, timely click on `key` opens now, with `read` the waiting
/// cards and the summary notice's cards when the list can be read; `None`
/// when it can't, and the click is held for the next good read.
fn click(held: &Held, key: &str, read: Option<(Vec<String>, Vec<String>)>) -> Option<Opens> {
    if let Some((waiting, summary)) = read {
        Some(resolve(key, &summary, &waiting))
    } else {
        held.hold(key);
        None
    }
}

/// When a click last opened something.
static LAST_CLICK: Mutex<Option<Instant>> = Mutex::new(None);

/// Whether a click may open something now (at most once per
/// [`CLICK_EVERY`]); `last` is when one last did.
fn due(last: &Mutex<Option<Instant>>, now: Instant) -> bool {
    let mut last = lock(last);
    if last.is_some_and(|t| now.saturating_duration_since(t) < CLICK_EVERY) {
        return false;
    }
    *last = Some(now);
    true
}

/// The list was read without a problem: open what a held click asked for,
/// and remove the notices whose cards were answered.
pub fn after_read<R: Runtime>(app: &AppHandle<R>, tracker: &Tracker, waiting: &[String]) {
    if let Some(opens) = held_opens(&HELD, tracker, waiting) {
        open(app, &opens);
    }
    for key in tracker.answered(waiting) {
        remove(app, &key);
    }
}

/// What the click held in `held` opens, now that the list was read: the
/// summary's cards are taken before answered notices are forgotten.
fn held_opens(held: &Held, tracker: &Tracker, waiting: &[String]) -> Option<Opens> {
    let key = held.take()?;
    Some(resolve(&key, &tracker.cards(&summary_key()), waiting))
}

fn nothing_opened() {
    batonly_core::elog!("batonly: a card notice link named no waiting card; nothing opened");
}

/// What a click opens while several of the notice's cards wait: "In your
/// hand" in `main` (#1450, Dee).
pub(crate) const LIST: Target = Target::Hand;

fn open<R: Runtime>(app: &AppHandle<R>, opens: &Opens) {
    match opens {
        Opens::Card(task_id) => {
            let app = app.clone();
            let task_id = task_id.clone();
            tauri::async_runtime::spawn(async move { open_box(&app, &task_id).await });
        }
        Opens::List => crate::background::open(app, LIST),
        Opens::Nothing => nothing_opened(),
    }
}

/// Opens the decision box for `task_id` through the one Rust function
/// that opens it. When the card no longer waits, nothing opens; when the
/// box can't open (the connector stopped, a press of the open box is on
/// its way, the window failed), the waiting cards open in `main` instead,
/// where the card is.
async fn open_box<R: Runtime>(app: &AppHandle<R>, task_id: &str) {
    let Some(approvals) = app
        .try_state::<std::sync::Arc<crate::approvals::Approvals>>()
        .map(|a| std::sync::Arc::clone(&a))
    else {
        return;
    };
    match crate::card_box::open_for(app, &approvals, task_id).await {
        Ok(()) => {}
        Err(e) if e.code == "unknown_task" => nothing_opened(),
        Err(_) => crate::background::open(app, Target::Approvals),
    }
}

/// Show the card notice with `key`. Returns `false` when this system has
/// no way of its own here, and the notification plugin shows it instead.
pub fn show<R: Runtime>(app: &AppHandle<R>, key: &str, notice: &Notice) -> bool {
    #[cfg(windows)]
    let own = windows::show(app, key, &notice.title, &notice.body);
    #[cfg(target_os = "macos")]
    let own = {
        let _ = app;
        batonly_mac_notices::show(key, &notice.title, &notice.body)
    };
    #[cfg(not(any(windows, target_os = "macos")))]
    let own = {
        let _ = (app, key, notice);
        false
    };
    own
}

/// Take the card notice with `key` out of the system's list (and off the
/// screen).
pub fn remove<R: Runtime>(app: &AppHandle<R>, key: &str) {
    #[cfg(windows)]
    windows::remove(app, key);
    #[cfg(target_os = "macos")]
    {
        let _ = app;
        batonly_mac_notices::remove(key);
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        use tauri_plugin_notification::NotificationExt;
        let _ = app.notification().remove_active(vec![plugin_id(key)]);
    }
}

/// When the app starts: on macOS set up the notification centre and its
/// click delegate (before any click of a launch can arrive); on Windows
/// and macOS remove the card notices of an earlier run, whose cards are
/// either answered or notified again once the list is read.
pub fn start<R: Runtime>(app: &AppHandle<R>) {
    #[cfg(windows)]
    windows::clear(app);
    #[cfg(not(any(windows, target_os = "macos")))]
    let _ = app;
    #[cfg(target_os = "macos")]
    {
        let handle = app.clone();
        batonly_mac_notices::start(Box::new(move |key: &str| clicked(&handle, key)));
    }
}

/// Whether `target` is a card notice's, and its key.
#[must_use]
pub fn key_of(target: &Target) -> Option<&str> {
    match target {
        Target::Card { key } => Some(key),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_32_hex_digits_and_hides_the_task_id() {
        let k = key_for("task-1");
        assert!(valid_key(&k), "{k}");
        assert_ne!(k, key_for("task-2"));
        assert_eq!(k, key_for("task-1"));
        assert!(!k.contains("task"));
        assert!(valid_key(&summary_key()));
        assert_ne!(summary_key(), key_for(""));
        for bad in [
            "",
            "ABCDEF0123456789abcdef0123456789",
            "g".repeat(32).as_str(),
            &"a".repeat(31),
            &"a".repeat(33),
        ] {
            assert!(!valid_key(bad), "{bad}");
        }
    }

    #[test]
    fn only_a_card_link_in_one_form_gives_a_key() {
        let k = key_for("t");
        assert_eq!(key_from_link(&link_for(&k)), Some(k.clone()));
        for bad in [
            format!("batonly://card/{k}?x=1"),
            format!("batonly://card/{k}#x"),
            format!("batonly://card/{k}/"),
            format!("batonly://card/{k}/x"),
            format!("batonly://card//{k}"),
            format!("batonly://cards/{k}"),
            format!("batonly://pair/{k}"),
            format!("batonly://user@card/{k}"),
            format!("batonly://card:1/{k}"),
            format!("https://card/{k}"),
            format!("batonly://card/{}", k.to_uppercase()),
            format!("batonly://card/{}", &k[..31]),
            format!("batonly://card/{k}0"),
            format!("batonly://card/%2e%2e/{k}"),
            format!("batonly://card/./{k}"),
            format!("BATONLY://card/{k}"),
            format!("batonly://CARD/{k}"),
            format!(" batonly://card/{k}"),
            format!("batonly://card/{k}\n"),
            format!("batonly:card/{k}"),
            "batonly://card/".to_owned(),
            "batonly://card".to_owned(),
            "not a link".to_owned(),
            format!("batonly://card/{k}{}", "0".repeat(200)),
        ] {
            assert_eq!(key_from_link(&bad), None, "{bad}");
        }
    }

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn one_waiting_card_opens_its_box() {
        let waiting = ids(&["a", "b"]);
        assert_eq!(
            resolve(&key_for("b"), &[], &waiting),
            Opens::Card("b".into())
        );
        // A summary notice one of whose cards still waits opens that box.
        assert_eq!(
            resolve(&summary_key(), &ids(&["a", "x"]), &waiting),
            Opens::Card("a".into())
        );
    }

    #[test]
    fn several_waiting_cards_open_the_list() {
        let waiting = ids(&["a", "b", "c"]);
        assert_eq!(
            resolve(&summary_key(), &ids(&["a", "b"]), &waiting),
            Opens::List
        );
    }

    #[test]
    fn a_card_that_no_longer_waits_opens_nothing() {
        let waiting = ids(&["a", "b"]);
        assert_eq!(resolve(&key_for("c"), &[], &waiting), Opens::Nothing);
        assert_eq!(resolve(&key_for("a"), &[], &[]), Opens::Nothing);
        assert_eq!(
            resolve(&summary_key(), &ids(&["x", "y"]), &waiting),
            Opens::Nothing
        );
        assert_eq!(resolve(&summary_key(), &[], &waiting), Opens::Nothing);
        assert_eq!(resolve(&summary_key(), &ids(&["a"]), &[]), Opens::Nothing);
    }

    #[test]
    fn a_click_while_the_list_cannot_be_read_is_held_for_the_next_good_read() {
        let held = Held::default();
        let t = Tracker::default();
        t.shown(&key_for("a"), ids(&["a"]));
        // The list can't be read: nothing opens, the click is held.
        assert_eq!(click(&held, &key_for("a"), None), None);
        // The next good read opens it, once.
        assert_eq!(
            held_opens(&held, &t, &ids(&["a"])),
            Some(Opens::Card("a".into()))
        );
        assert_eq!(held_opens(&held, &t, &ids(&["a"])), None);
        // Held, and the card was answered meanwhile: nothing.
        assert_eq!(click(&held, &key_for("a"), None), None);
        assert_eq!(held_opens(&held, &t, &[]), Some(Opens::Nothing));
        // Held summary, read before its answered notices are forgotten.
        t.shown(&summary_key(), ids(&["b", "c"]));
        assert_eq!(click(&held, &summary_key(), None), None);
        assert_eq!(held_opens(&held, &t, &ids(&["b", "c"])), Some(Opens::List));
        // A good read opens at once.
        assert_eq!(
            click(&held, &key_for("b"), Some((ids(&["b"]), Vec::new()))),
            Some(Opens::Card("b".into()))
        );
        assert_eq!(held.take(), None);
    }

    #[test]
    fn a_notice_is_removed_once_none_of_its_cards_waits() {
        let t = Tracker::default();
        t.shown("ka", ["a".to_owned()]);
        t.shown("sum", ["b".to_owned(), "c".to_owned()]);
        assert_eq!(
            t.answered(&["a".into(), "b".into(), "c".into()]),
            Vec::<String>::new()
        );
        assert_eq!(t.answered(&["b".into()]), vec!["ka".to_owned()]);
        assert_eq!(
            t.answered(&["b".into()]),
            Vec::<String>::new(),
            "removed once"
        );
        assert_eq!(t.answered(&[]), vec!["sum".to_owned()]);
    }

    #[test]
    fn a_click_before_the_list_is_read_is_held_once() {
        let t = Held::default();
        t.hold("k1");
        t.hold("k2");
        assert_eq!(t.take().as_deref(), Some("k2"));
        assert_eq!(t.take(), None);
    }

    #[test]
    fn clicks_open_at_most_once_every_three_seconds() {
        let last = Mutex::new(None);
        let t0 = Instant::now();
        assert!(due(&last, t0));
        assert!(!due(&last, t0 + Duration::from_secs(1)));
        assert!(due(&last, t0 + CLICK_EVERY));
    }

    #[test]
    fn a_plugin_id_is_positive() {
        assert!(plugin_id(&"f".repeat(32)) > 0);
        assert!(plugin_id(&"0".repeat(32)) > 0);
        assert_ne!(plugin_id(&key_for("a")), plugin_id(&key_for("b")));
    }
}
