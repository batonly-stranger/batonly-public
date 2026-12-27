//! `batonly://pair#…` links (#15), and card notices' `batonly://card/<key>`
//! links (C71, `card_notice.rs`): a pairing link opened from a browser,
//! a chat or the other device's screen comes to the app's pairing window.
//! It fills the form only if the user hasn't started on it, and never
//! starts pairing by itself: the user presses Pair and compares the six
//! words.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use tauri::{AppHandle, Emitter, Manager, Runtime, Url};
use zeroize::Zeroizing;

/// Event: a pairing link was opened; the window then takes it with
/// `take_pair_link` (no payload, so the link lives in one place).
pub const PAIR_LINK_EVENT: &str = "pair-link";
/// Tells the window that the link opened is this app's own invitation.
pub const OWN_LINK_EVENT: &str = "pair-own-link";

/// Longest link accepted (a real one is about 450 characters).
const MAX_LEN: usize = 4096;

/// Links opened in quick succession raise the window only once.
const FOCUS_EVERY: Duration = Duration::from_secs(3);

/// The newest link opened, until the window takes it; when the window was
/// last raised for one.
#[derive(Default)]
pub struct Pending {
    link: Mutex<Option<Zeroizing<String>>>,
    focused: Mutex<Option<Instant>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `url` as `batonly://pair#<payload>`, if it's a pairing link: scheme
/// `batonly`, host `pair`, no path beyond `/`, no query, a fragment.
#[must_use]
pub fn pair_link(url: &str) -> Option<String> {
    if url.len() > MAX_LEN {
        return None;
    }
    let u = Url::parse(url).ok()?;
    let fragment = u.fragment().filter(|f| !f.is_empty())?;
    let ok = u.scheme() == "batonly"
        && u.host_str() == Some("pair")
        && matches!(u.path(), "" | "/")
        && u.query().is_none()
        && fragment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    ok.then(|| format!("batonly://pair#{fragment}"))
}

/// Keep the newest pairing link among `urls` and tell the window. A card
/// notice's link (`batonly://card/<key>`, C71) goes to
/// [`crate::card_notice::clicked`], which only shows a card that waits.
pub fn opened<R: Runtime>(app: &AppHandle<R>, urls: &[String]) {
    if let Some(key) = urls
        .iter()
        .rev()
        .find_map(|u| crate::card_notice::key_from_link(u))
    {
        crate::card_notice::clicked(app, &key);
        return;
    }
    if urls.iter().any(|u| {
        Url::parse(u).is_ok_and(|u| u.scheme() == "batonly" && u.host_str() == Some("card"))
    }) {
        batonly_core::elog!("batonly: a card notice link was refused (not in its one form)");
    }
    let Some(link) = urls.iter().rev().find_map(|u| pair_link(u)) else {
        return;
    };
    let Some(p) = app.try_state::<Pending>() else {
        return;
    };
    // B's own invitation opened on B's own computer: refused, with a plain
    // message in the window (G9, #1179). The link is not kept.
    if crate::sharer_pair::is_own_link(&link) {
        crate::background::show_main(app);
        let _ = app.emit_to(crate::windows::MAIN, OWN_LINK_EVENT, ());
        return;
    }
    *lock(&p.link) = Some(Zeroizing::new(link));
    let raise = {
        let mut last = lock(&p.focused);
        let due = last.is_none_or(|t| t.elapsed() >= FOCUS_EVERY);
        if due {
            *last = Some(Instant::now());
        }
        due
    };
    if raise {
        // The window may be hidden (closed to the tray).
        crate::background::show_main(app);
    }
    let _ = app.emit_to(crate::windows::MAIN, PAIR_LINK_EVENT, ());
}

/// The link waiting for the window, if any (taken once).
#[must_use]
pub fn take<R: Runtime>(app: &AppHandle<R>) -> Option<String> {
    let p = app.try_state::<Pending>()?;
    let link = lock(&p.link).take()?;
    Some(link.as_str().to_owned())
}

#[cfg(test)]
mod tests {
    use super::pair_link;

    #[test]
    fn only_pairing_links_are_taken_in_one_form() {
        assert_eq!(
            pair_link("batonly://pair#eyJ2IjoxfQ").as_deref(),
            Some("batonly://pair#eyJ2IjoxfQ")
        );
        // A launcher that adds a slash: same link.
        assert_eq!(
            pair_link("batonly://pair/#eyJ2IjoxfQ").as_deref(),
            Some("batonly://pair#eyJ2IjoxfQ")
        );
        assert!(pair_link("batonly://task#x").is_none());
        assert!(pair_link("batonly://pair/x#y").is_none());
        assert!(pair_link("batonly://pair?x=1#y").is_none());
        assert!(pair_link("batonly://pair#").is_none());
        assert!(
            pair_link("https://batonly.ai/pair#x").is_none(),
            "web links need the site"
        );
        assert!(pair_link("batonly://pair#a%0Ab").is_none());
        assert!(pair_link(&format!("batonly://pair#{}", "a".repeat(5000))).is_none());
    }
}
