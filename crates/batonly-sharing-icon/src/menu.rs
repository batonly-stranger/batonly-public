//! When the icon shows, and what its menu holds.

use crate::state::Sharing;
use crate::switch::Item;

/// Menu id of "Open Batonly".
pub const OPEN: &str = "open";
/// Menu id of "Turn sharing off" (C52).
pub const SHARING_OFF: &str = "sharing_off";
/// Menu id of "See why…" (C52).
pub const SEE_WHY: &str = "see_why";

/// One line of the menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    /// The state line: shown, not clickable.
    Status(&'static str),
    /// A clickable item: its id and words.
    Item(&'static str, &'static str),
}

/// What a click does. Each only starts the app ([`crate::launch`]): the
/// icon itself turns nothing off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    OpenBatonly,
    /// "Turn sharing off": the app does what its own menu item does.
    TurnSharingOff,
    /// "See why…": the app opens Settings, Sharing, on the cause.
    SeeWhy,
}

/// The menu for `sharing`: the state line and the one item the app's own
/// menu has under it ([`crate::switch`], C52), then "Open Batonly". The
/// icon shows only while sharing runs, so there is no "Turn sharing on".
#[must_use]
pub fn entries(sharing: Sharing) -> Vec<Entry> {
    let reading = sharing.reading();
    let mut e = vec![Entry::Status(reading.line())];
    match reading.item(false, true) {
        Some(Item::TurnOff) => e.push(Entry::Item(SHARING_OFF, Item::TurnOff.words())),
        Some(Item::SeeWhy) => e.push(Entry::Item(SEE_WHY, Item::SeeWhy.words())),
        Some(Item::TurnOn) | None => {}
    }
    e.push(Entry::Item(OPEN, "Open Batonly"));
    e
}

/// The action of the menu id `id`, if it is one of ours.
#[must_use]
pub fn action(id: &str) -> Option<Action> {
    match id {
        OPEN => Some(Action::OpenBatonly),
        SHARING_OFF => Some(Action::TurnSharingOff),
        SEE_WHY => Some(Action::SeeWhy),
        _ => None,
    }
}

/// Whether the icon shows: only while the app is not running (the app's own
/// icon speaks then), and only once there is something to say.
#[must_use]
pub fn visible(app_running: bool, shown: Option<Sharing>) -> bool {
    !app_running && shown.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Sharing; 4] = [
        Sharing::On,
        Sharing::Starting,
        Sharing::OnNeedsRestart,
        Sharing::CantTell,
    ];

    #[test]
    fn the_menu_is_the_state_its_one_item_then_open() {
        assert_eq!(
            entries(Sharing::On),
            [
                Entry::Status("Sharing is on"),
                Entry::Item(SHARING_OFF, "Turn sharing off"),
                Entry::Item(OPEN, "Open Batonly"),
            ]
        );
        assert_eq!(entries(Sharing::OnNeedsRestart), entries(Sharing::On));
        assert_eq!(
            entries(Sharing::Starting),
            [
                Entry::Status("Sharing is starting"),
                Entry::Item(OPEN, "Open Batonly"),
            ]
        );
        assert_eq!(
            entries(Sharing::CantTell),
            [
                Entry::Status("Sharing isn't working"),
                Entry::Item(SEE_WHY, "See why\u{2026}"),
                Entry::Item(OPEN, "Open Batonly"),
            ]
        );
    }

    /// The same words as the app's own menu, for the same state: one
    /// answer ([`crate::switch`]), never a second copy.
    #[test]
    fn the_icon_says_what_the_apps_menu_says() {
        for s in ALL {
            let r = s.reading();
            let e = entries(s);
            assert_eq!(e[0], Entry::Status(r.line()), "{s:?}");
            let item = e[1..e.len() - 1]
                .iter()
                .map(|x| match x {
                    Entry::Item(_, w) | Entry::Status(w) => *w,
                })
                .next();
            assert_eq!(item, r.item(false, true).map(Item::words), "{s:?}");
        }
    }

    #[test]
    fn no_words_name_the_machinery() {
        for s in ALL {
            for e in entries(s) {
                let w = match e {
                    Entry::Status(w) | Entry::Item(_, w) => w.to_lowercase(),
                };
                for bad in ["install", "service", "connector"] {
                    assert!(!w.contains(bad), "{w:?} says {bad:?}");
                }
            }
        }
    }

    #[test]
    fn only_our_ids_do_something() {
        assert_eq!(action(OPEN), Some(Action::OpenBatonly));
        assert_eq!(action(SHARING_OFF), Some(Action::TurnSharingOff));
        assert_eq!(action(SEE_WHY), Some(Action::SeeWhy));
        // "Sharing settings…" is gone (C52): its id does nothing.
        assert_eq!(action("sharing_settings"), None);
        assert_eq!(action("quit"), None);
        assert_eq!(action(""), None);
    }

    #[test]
    fn it_shows_only_while_the_app_is_not_running_and_there_is_something_to_say() {
        assert!(visible(false, Some(Sharing::On)));
        assert!(visible(false, Some(Sharing::CantTell)));
        assert!(!visible(true, Some(Sharing::On)));
        assert!(!visible(false, None));
        assert!(!visible(true, None));
    }
}
