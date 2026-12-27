//! What a friend gets and what a copy of the agent runs on (Phase 2D "Pass a
//! card"): Sam's values for the friend side, each in one place. C6 (#1407)
//! writes them down; the issues that use them (C13, C16, C17, C69) read them
//! from here: the connector (the grant at admission and its re-issue after
//! each card, the owner's region, Mode 2) and the proxy read them.

use crate::invite;

/// Sam, 14 Dec: the grant at admission ends 90 days after the friend's last
/// card (`friend_idle_end`, invite.md § Values; grant.md § The grant at
/// admission).
pub const IDLE_END_DAYS: i64 = 90;
/// [`IDLE_END_DAYS`] in seconds.
pub const IDLE_END_SECS: i64 = IDLE_END_DAYS * 86_400;

/// `friend_reissue_below`: the connector moves the grant's expiry forward when
/// a card arrives and less than this is left. Equal to [`IDLE_END_DAYS`], so
/// every card counts (Sam's rule: access lasts 90 days after the last card;
/// Steerer, 15 Dec 2026).
pub const REISSUE_BELOW_DAYS: i64 = 90;
/// [`REISSUE_BELOW_DAYS`] in seconds.
pub const REISSUE_BELOW_SECS: i64 = REISSUE_BELOW_DAYS * 86_400;

/// Sam, 14 Dec: Windows serves one friend at a time in Phase 2D (lifting it
/// is #1565, after the phase).
pub const WINDOWS_FRIENDS_AT_ONCE: u32 = 1;

/// Sam, 14 Dec: a second device may take an unused link's place before the
/// first card (invite.md § A second device). Not a choice for the owner or
/// the friend.
pub const SECOND_DEVICE_BEFORE_FIRST_CARD: bool = true;

/// Sam, 14 Dec: the spending limit, in US dollars, that the sign-in with
/// OpenRouter fills in on the new key (C69). It never resets.
pub const OPENROUTER_KEY_LIMIT_USD: u32 = 10;

/// A model a copy of the agent runs on, by OpenRouter's id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyModel {
    /// OpenRouter's model id.
    pub id: &'static str,
    /// The name an owner reads.
    pub name: &'static str,
}

/// Sam, 14 Dec: the first model a friend's card runs on.
pub const FIRST_MODEL: CopyModel = CopyModel {
    id: "anthropic/claude-haiku-5.5",
    name: "Claude Haiku 5.5",
};

/// Sam, 14 Dec: the second model, tried when the first is refused, and the
/// only one for an owner in [`FIRST_MODEL_UNAVAILABLE_REGIONS`].
pub const SECOND_MODEL: CopyModel = CopyModel {
    id: "deepseek/deepseek-v4.1-flash",
    name: "DeepSeek V4.1 Flash",
};

/// Owners in these places (ISO 3166-1 alpha-2: mainland China, Hong Kong,
/// Macau, Russia) get only [`SECOND_MODEL`]: the first company does not
/// serve them. Sam, 14 Dec.
pub const FIRST_MODEL_UNAVAILABLE_REGIONS: &[&str] = &["CN", "HK", "MO", "RU"];

/// The models for an owner in `region` (an ISO 3166-1 alpha-2 code; case and
/// surrounding spaces do not matter, so `"cn"` and `"CN "` are `CN`), in the order they are tried. Only the list: C16 decides how the
/// owner's place is found.
#[must_use]
pub fn models_for(region: Option<&str>) -> &'static [CopyModel] {
    const BOTH: &[CopyModel] = &[FIRST_MODEL, SECOND_MODEL];
    const SECOND_ONLY: &[CopyModel] = &[SECOND_MODEL];
    let region = region.map(|r| r.trim().to_ascii_uppercase());
    match region {
        Some(r) if FIRST_MODEL_UNAVAILABLE_REGIONS.contains(&r.as_str()) => SECOND_ONLY,
        _ => BOTH,
    }
}

/// The rows of docs/dev/connector.md § Phase 2D: friend-side values, in its
/// words: the name and the number it stands for.
pub const VALUES: &[(&str, i64)] = &[
    ("friend_idle_end_days", IDLE_END_DAYS),
    ("friend_reissue_below_days", REISSUE_BELOW_DAYS),
    ("windows_friends_at_once", WINDOWS_FRIENDS_AT_ONCE as i64),
    ("openrouter_key_limit_usd", OPENROUTER_KEY_LIMIT_USD as i64),
    ("invite_lifetime_hours", invite::LIFETIME_SECS / 3600),
    (
        "pair_link_lifetime_minutes",
        invite::PAIR_LINK_LIFETIME_SECS / 60,
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    const CONNECTOR_MD: &str = include_str!("../../../docs/dev/connector.md");

    fn section() -> &'static str {
        let s = CONNECTOR_MD
            .split("\n## Phase 2D: friend-side values\n")
            .nth(1)
            .expect("connector.md § Phase 2D: friend-side values");
        s.split("\n## ").next().unwrap_or(s)
    }

    #[test]
    fn doc_tables_friend_values_are_the_constants() {
        let rows: Vec<(&str, i64)> = section()
            .lines()
            .filter_map(|l| l.strip_prefix("| `"))
            .filter_map(|l| {
                let (name, rest) = l.split_once("` | ")?;
                let n = rest.split(" |").next()?.trim().parse().ok()?;
                Some((name, n))
            })
            .collect();
        assert_eq!(rows, VALUES);
    }

    #[test]
    fn doc_tables_models_are_the_constants() {
        let s = section();
        for m in [FIRST_MODEL, SECOND_MODEL] {
            assert!(s.contains(&format!("`{}`", m.id)), "{}", m.id);
            assert!(s.contains(m.name), "{}", m.name);
        }
        for r in FIRST_MODEL_UNAVAILABLE_REGIONS {
            assert!(s.contains(&format!("`{r}`")), "{r}");
        }
    }

    #[test]
    fn four_regions_get_only_the_second_model() {
        for r in ["CN", "HK", "MO", "RU"] {
            assert_eq!(models_for(Some(r)), &[SECOND_MODEL], "{r}");
        }
        assert_eq!(models_for(Some("TW")), &[FIRST_MODEL, SECOND_MODEL]);
        assert_eq!(models_for(None), &[FIRST_MODEL, SECOND_MODEL]);
        // Case and spaces never bypass the mainland restriction.
        for r in ["cn", "CN ", " Hk", "mo", "ru\t"] {
            assert_eq!(models_for(Some(r)), &[SECOND_MODEL], "{r:?}");
        }
    }

    #[test]
    fn the_reissue_point_is_not_past_the_idle_end() {
        const { assert!(REISSUE_BELOW_SECS <= IDLE_END_SECS) };
    }
}
