//! The one answer both icon menus give about sharing (C52, #1453): the
//! app's own tray (`apps/desktop/src-tauri/src/background.rs`) and this
//! icon. Five lines, each with at most one item (Dee, 13 and 15 Dec):
//!
//! | State | Line | Item |
//! | --- | --- | --- |
//! | on, or on and waiting for a restart | "Sharing is on" | "Turn sharing off" |
//! | off | "Sharing is off" | "Turn sharing on", where this computer can |
//! | switched on and not running, or can't be read | "Sharing isn't working" | "See why…" |
//! | starting | "Sharing is starting" | none |
//! | on, OpenClaw's gateway not answering (C87, the app's menu only) | "Waiting for OpenClaw" | "Turn sharing off" |
//! | on, the lockdown refusing the runtime (C61, the app's menu only) | "Sharing is paused." | "Turn sharing off" |
//!
//! A restart an update waits for is the update's business and is said
//! where updates are offered, not here. Plain code, no dependency: the
//! icon stays a crate with nothing of Batonly's in it.

/// What is known of sharing, from whichever menu reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    On,
    Starting,
    /// Running, and a restart is waiting (an update).
    OnNeedsRestart,
    /// Set up and switched on, but not running.
    NotRunning,
    /// Running, but OpenClaw's gateway has not answered for a while (C87, #1772): the app's menu says it. The
    /// standalone sharing icon never reads this from its state file.
    WaitingForOpenClaw,
    /// Running, and the lockdown refuses the runtime (C61, #1462): every card fails until the cause is gone. The
    /// app's menu says it; the standalone sharing icon never reads this from its state file.
    Paused,
    Off,
    /// The state can't be read, or reads as neither on nor off.
    CantTell,
}

/// The one item under the line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Item {
    /// One press, no question (C47 part C): it only narrows.
    TurnOff,
    /// Asks its question first (it widens).
    TurnOn,
    /// Opens Batonly on the cause and its fix (C50).
    SeeWhy,
}

impl Item {
    /// The item's words.
    #[must_use]
    pub fn words(self) -> &'static str {
        match self {
            Self::TurnOff => "Turn sharing off",
            Self::TurnOn => "Turn sharing on",
            Self::SeeWhy => "See why\u{2026}",
        }
    }
}

impl Reading {
    /// The state line, in the menu and the tooltip.
    #[must_use]
    pub fn line(self) -> &'static str {
        match self {
            Self::On | Self::OnNeedsRestart => "Sharing is on",
            Self::Starting => "Sharing is starting",
            Self::WaitingForOpenClaw => "Waiting for OpenClaw",
            Self::Paused => "Sharing is paused.",
            Self::NotRunning | Self::CantTell => "Sharing isn't working",
            Self::Off => "Sharing is off",
        }
    }

    /// The item under the line. `can_turn_on`: this computer can switch
    /// sharing on from the menu (not Linux, where it is turned on in a
    /// terminal: the line stands alone there). `can_turn_off`: there is a
    /// service to turn off.
    #[must_use]
    pub fn item(self, can_turn_on: bool, can_turn_off: bool) -> Option<Item> {
        match self {
            Self::On | Self::OnNeedsRestart | Self::WaitingForOpenClaw | Self::Paused => {
                can_turn_off.then_some(Item::TurnOff)
            }
            Self::Off => can_turn_on.then_some(Item::TurnOn),
            Self::NotRunning | Self::CantTell => Some(Item::SeeWhy),
            Self::Starting => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Reading; 8] = [
        Reading::On,
        Reading::Starting,
        Reading::OnNeedsRestart,
        Reading::NotRunning,
        Reading::WaitingForOpenClaw,
        Reading::Paused,
        Reading::Off,
        Reading::CantTell,
    ];

    #[test]
    fn four_lines_each_with_its_one_item() {
        let got: Vec<_> = ALL
            .iter()
            .map(|r| (r.line(), r.item(true, true).map(Item::words)))
            .collect();
        assert_eq!(
            got,
            [
                ("Sharing is on", Some("Turn sharing off")),
                ("Sharing is starting", None),
                ("Sharing is on", Some("Turn sharing off")),
                ("Sharing isn't working", Some("See why\u{2026}")),
                ("Waiting for OpenClaw", Some("Turn sharing off")),
                ("Sharing is paused.", Some("Turn sharing off")),
                ("Sharing is off", Some("Turn sharing on")),
                ("Sharing isn't working", Some("See why\u{2026}")),
            ]
        );
    }

    #[test]
    fn where_it_cannot_switch_on_the_off_line_stands_alone() {
        assert_eq!(Reading::Off.item(false, true), None);
        // Nothing to turn off: no item under "Sharing is on".
        assert_eq!(Reading::On.item(true, false), None);
        // "Turn sharing on" only ever under "Sharing is off".
        for r in ALL {
            if r != Reading::Off {
                assert_ne!(r.item(true, true), Some(Item::TurnOn), "{r:?}");
            }
        }
    }
}

#[cfg(test)]
#[path = "switch_waiting_tests.rs"]
mod waiting_tests;
