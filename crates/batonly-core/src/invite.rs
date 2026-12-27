//! Invite links (Phase 2D "Pass a card", handshake 3): the names and numbers
//! of [invite.md](../../../docs/protocol/invite.md), each in one place.
//! C6 (#1407) writes them down and nothing uses them yet: the relay part is
//! C7, the shared core C8, the owner's connector C12 to C14. A later issue
//! reads a value from here; it never writes the number again.
//!
//! `doc_tables_*` below fail when invite.md's `## Values` table and these
//! constants say different things.

use crate::pairing;

/// The link's `v` and the transcript's `handshake` for an invite link
/// (invite.md). The six-word handshake stays [`pairing::HANDSHAKE`].
pub const HANDSHAKE: u64 = 3;

/// Payload types of handshake 3 (invite.md § Messages).
pub mod kind {
    /// Friend to owner: the first message on a link.
    pub const REQUEST: &str = "invite.request";
    /// Owner to friend: the answer that lets the device in.
    pub const ACCEPT: &str = "invite.accept";
    /// Owner to friend: the answer that does not.
    pub const DECLINE: &str = "invite.decline";
    /// All three.
    pub const ALL: &[&str] = &[REQUEST, ACCEPT, DECLINE];
}

/// `invite_lifetime`: an invite link, and its relay token, last 24 hours
/// from when the link is made (N4; Sam's rule of 13 Dec: no other lifetime
/// is offered).
pub const LIFETIME_SECS: i64 = 24 * 60 * 60;

/// `clock_slack`: how far past its own clock the relay takes an invite
/// token's `expires_at`, and how long the owner keeps a record past it.
pub const CLOCK_SLACK_SECS: i64 = 5 * 60;

/// `invite_token_uses`: `max_uses` of an invite token.
pub const TOKEN_USES: u32 = 10;

/// `invite_tokens_per_device`: live invite tokens one device may hold at the
/// relay.
pub const TOKENS_PER_DEVICE: u32 = 20;

/// `pair_link_lifetime`: a six-word link. Sam, 14 Dec: stays 15 minutes.
/// It is [`pairing::LIFETIME_SECS`]; this name is for invite.md's table.
pub const PAIR_LINK_LIFETIME_SECS: i64 = pairing::LIFETIME_SECS;

/// `pair_token_uses`: `max_uses` of a six-word token, unchanged.
pub const PAIR_TOKEN_USES: u32 = pairing::MAX_USES;

/// `invite_accept_ttl`: `ttl` of `invite.accept`, 7 days.
pub const ACCEPT_TTL_SECS: u64 = 7 * 24 * 60 * 60;

/// `invite_decline_ttl`: `ttl` of `invite.decline`, 24 hours.
pub const DECLINE_TTL_SECS: u64 = 24 * 60 * 60;

/// The rows of invite.md's `## Values` table, in its words: the name and the
/// number of seconds or uses it stands for. `friend_idle_end` and
/// `friend_reissue_below` are in [`crate::friends`].
pub const VALUES: &[(&str, i64)] = &[
    ("invite_lifetime", LIFETIME_SECS),
    ("clock_slack", CLOCK_SLACK_SECS),
    ("invite_token_uses", TOKEN_USES as i64),
    ("invite_tokens_per_device", TOKENS_PER_DEVICE as i64),
    ("pair_link_lifetime", PAIR_LINK_LIFETIME_SECS),
    ("pair_token_uses", PAIR_TOKEN_USES as i64),
    ("invite_accept_ttl", ACCEPT_TTL_SECS.cast_signed()),
    ("invite_decline_ttl", DECLINE_TTL_SECS.cast_signed()),
    ("friend_idle_end", crate::friends::IDLE_END_SECS),
    ("friend_reissue_below", crate::friends::REISSUE_BELOW_SECS),
];

/// The invite codes of errors.md § Invite (handshake 3). Never sent as
/// `envelope.error`; each is logged, told to the device in `invite.decline
/// {reason}` where the table says so, or a local outcome on the friend's
/// side. C8 and C12 to C14 raise them.
pub mod code {
    pub const BAD_PROOF: &str = "invite.bad_proof";
    pub const WRONG_HANDSHAKE: &str = "invite.wrong_handshake";
    pub const UNKNOWN_LINK: &str = "invite.unknown_link";
    pub const ALREADY_PAIRED: &str = "invite.already_paired";
    pub const NOT_ADMITTED: &str = "invite.not_admitted";
    pub const RELAY_TOO_OLD: &str = "invite.relay_too_old";
    pub const TOO_MANY_LINKS: &str = "invite.too_many_links";
    pub const CLOCK_OFF: &str = "invite.clock_off";
    pub const NOT_CONNECTED: &str = "invite.not_connected";
    pub const RELAY_REFUSED: &str = "invite.relay_refused";
    pub const NOT_KEPT: &str = "invite.not_kept";
    pub const STOPPED: &str = "invite.stopped";
    pub const LINK_GONE: &str = "invite.link_gone";
    pub const LINK_USED: &str = "invite.link_used";
    pub const LINK_WITHDRAWN: &str = "invite.link_withdrawn";
    pub const REMOVED: &str = "invite.removed";
    pub const LINK_EXPIRED: &str = "invite.link_expired";
    pub const AGENT_BUSY: &str = "invite.agent_busy";
    pub const REPLACED: &str = "invite.replaced";
    pub const USED_UP: &str = "invite.used_up";
    pub const BAD_ACCEPT: &str = "invite.bad_accept";
    pub const APP_ONLY: &str = "invite.app_only";
    pub const SIX_WORDS_ON: &str = "invite.six_words_on";

    /// Every code above, in the table's order.
    pub const ALL: &[&str] = &[
        BAD_PROOF,
        WRONG_HANDSHAKE,
        UNKNOWN_LINK,
        ALREADY_PAIRED,
        NOT_ADMITTED,
        RELAY_TOO_OLD,
        TOO_MANY_LINKS,
        CLOCK_OFF,
        NOT_CONNECTED,
        RELAY_REFUSED,
        NOT_KEPT,
        STOPPED,
        LINK_GONE,
        LINK_USED,
        LINK_WITHDRAWN,
        REMOVED,
        LINK_EXPIRED,
        AGENT_BUSY,
        REPLACED,
        USED_UP,
        BAD_ACCEPT,
        APP_ONLY,
        SIX_WORDS_ON,
    ];
}

/// Words a person reads about a link that moved to another device (N3,
/// C14), Dee's, exactly. The one place for them: the owner's
/// swap notice (C46, C49) and the friend's page (C33 to C36) are to read them from
/// here and never write them again.
pub mod words {
    /// The owner's swap notice, its first sentence under the title (N3).
    pub const SWAP_OUT: &str = "It was opened on another device first, and that device is out now.";

    /// The owner's swap notice, the sentence that follows [`SWAP_OUT`] only
    /// when the removal stopped cards the device pushed out had passed
    /// (`invite.replaced`'s `out_passed` above 0); `None` for 0. The title
    /// and "Remove" do not change.
    #[must_use]
    pub fn swap_stopped(out_passed: u64) -> Option<String> {
        match out_passed {
            0 => None,
            1 => Some("1 card it had passed was stopped.".to_owned()),
            n => Some(format!("{n} cards it had passed were stopped.")),
        }
    }

    /// The friend's page on the device pushed out (`invite.replaced`), with
    /// "Use it here" ([`USE_IT_HERE`]).
    pub const REPLACED: &str = "This link was opened on another device.";

    /// [`REPLACED`], when that device had a card out: the removal ended it,
    /// so the page does not show it as still with the agent.
    pub const REPLACED_CARD_OUT: &str =
        "This link was opened on another device, so your card didn't go.";

    /// The one way forward on the pushed-out page.
    pub const USE_IT_HERE: &str = "Use it here";
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Dee's words for a link that moved, exactly, and the
    /// owner's whole notice for one card as she gave it.
    #[test]
    fn the_swap_words_are_dees() {
        use words::*;
        assert_eq!(swap_stopped(0), None);
        assert_eq!(
            swap_stopped(1).as_deref(),
            Some("1 card it had passed was stopped.")
        );
        assert_eq!(
            swap_stopped(2).as_deref(),
            Some("2 cards it had passed were stopped.")
        );
        assert_eq!(
            format!(
                "{SWAP_OUT} {} If the iPhone isn't who you sent the link to, remove it. Removing it ends the link too.",
                swap_stopped(1).unwrap()
            ),
            "It was opened on another device first, and that device is out now. 1 card it had passed was stopped. If the iPhone isn't who you sent the link to, remove it. Removing it ends the link too."
        );
        assert_eq!(REPLACED, "This link was opened on another device.");
        assert_eq!(
            REPLACED_CARD_OUT,
            "This link was opened on another device, so your card didn't go."
        );
        assert_eq!(USE_IT_HERE, "Use it here");
    }

    const INVITE_MD: &str = include_str!("../../../docs/protocol/invite.md");
    const ERRORS_MD: &str = include_str!("../../../docs/protocol/errors.md");

    /// The rows of the table under `## Values`: (name, value cell).
    fn value_rows() -> Vec<(&'static str, &'static str)> {
        let s = INVITE_MD.split("\n## Values\n").nth(1).expect("## Values");
        let s = s.split("\n## ").next().unwrap_or(s);
        s.lines()
            .filter(|l| l.starts_with("| `"))
            .map(|l| {
                let mut cells = l.split(" | ");
                let name = cells
                    .next()
                    .unwrap()
                    .trim_start_matches("| `")
                    .trim_end_matches('`');
                (name, cells.next().expect("a value cell"))
            })
            .collect()
    }

    /// The doc's number in the seconds or uses of the code. The doc says
    /// "24 hours", "5 minutes", "7 days", "10": read those four shapes.
    fn cell_number(cell: &str) -> i64 {
        let mut w = cell.split_whitespace();
        let n: i64 = w.next().unwrap().parse().expect("a number first");
        n * match w.next().map(|u| u.trim_end_matches('s')) {
            Some("minute") => 60,
            Some("hour") => 3600,
            Some("day") => 86_400,
            _ => 1,
        }
    }

    #[test]
    fn doc_tables_invite_values_are_the_constants() {
        let rows = value_rows();
        let names: Vec<&str> = rows.iter().map(|r| r.0).collect();
        let want: Vec<&str> = VALUES.iter().map(|v| v.0).collect();
        assert_eq!(names, want, "invite.md § Values and invite::VALUES differ");
        for ((name, cell), (_, value)) in rows.iter().zip(VALUES) {
            assert_eq!(cell_number(cell), *value, "{name}: {cell}");
        }
    }

    #[test]
    fn doc_tables_invite_codes_are_the_constants() {
        let s = ERRORS_MD
            .split("\n## Invite (handshake 3)\n")
            .nth(1)
            .expect("errors.md § Invite (handshake 3)");
        let s = s.split("\n## ").next().unwrap_or(s);
        let mut doc: Vec<&str> = s
            .lines()
            .filter_map(|l| l.strip_prefix("| `"))
            .filter_map(|l| l.split('`').next())
            .collect();
        let mut code: Vec<&str> = code::ALL.to_vec();
        doc.sort_unstable();
        code.sort_unstable();
        assert_eq!(doc, code);
    }

    #[test]
    fn the_codes_are_unique_and_invite_shaped() {
        let mut seen = std::collections::BTreeSet::new();
        for c in code::ALL {
            assert!(c.starts_with("invite."), "{c}");
            assert!(seen.insert(*c), "{c} twice");
        }
        for k in kind::ALL {
            assert!(k.starts_with("invite."), "{k}");
            assert!(!code::ALL.contains(k), "{k} is a message and a code");
        }
    }

    #[test]
    fn the_handshake_differs_and_the_link_is_longer_than_a_six_word_one() {
        assert_ne!(HANDSHAKE, pairing::HANDSHAKE);
        const { assert!(LIFETIME_SECS > PAIR_LINK_LIFETIME_SECS) };
    }
}
