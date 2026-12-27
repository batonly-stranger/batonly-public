//! The relay URL the connector dials: the rule it must meet, and whether
//! it is the relay B's paired devices use.
//!
//! The connector's relay is `--relay`, else `relay` in `connector.toml`,
//! else the relay of the earliest pairing ([`chosen`]; [`super::Shared`]
//! makes the same choice while it runs). A link's relay is checked when
//! pairing ([`batonly_core::pairing::check_relay_url`]): `wss://`, or
//! `ws://` to this computer only. The connector's relay is held to the
//! same rule wherever it comes from, since the connector authenticates to
//! it: over `ws://` to another host the device's `auth` and who it
//! exchanges envelopes with, when and how much would cross the network in
//! cleartext (the envelopes themselves stay sealed end to end). The relay
//! client refuses such a URL too
//! ([`batonly_relay_client::client::ClientError::Cleartext`]); checking
//! here says which setting to fix, before the connector starts.
//!
//! What is shown of a relay URL is its scheme, host and port
//! ([`origin`]): never a user part, path or query, which may hold a
//! secret and end up in a log.

use batonly_core::pairing::{PeerRecord, parse_relay_url};
use batonly_relay_client::device_dir::StoredPeer;

use super::config::ConfigError;
use crate::notices::{clean_text, peer_label_of};

/// The rule, as the fix for a URL that breaks it.
pub const RULE: &str =
    "use a wss:// URL (ws:// is accepted only for 127.0.0.1, [::1] or localhost)";

/// `--relay`, as [`check`] and the warnings name it.
pub const FLAG: &str = "--relay";
/// `relay` in `connector.toml`, as [`check`] and the warnings name it.
pub const CONFIG_KEY: &str = "relay in connector.toml";
/// The relay in the peer files, as the checks name it.
const PAIRED: &str = "the paired devices' relay";

/// Check a relay URL B gave the connector; `what` names where it came from
/// ([`FLAG`], [`CONFIG_KEY`]).
///
/// # Errors
///
/// What is wrong with it, naming `what`, and the rule.
pub fn check(what: &str, url: &str) -> Result<(), ConfigError> {
    match refusal(what, url) {
        Some(why) => Err(ConfigError(format!("{why}; {RULE}"))),
        None => Ok(()),
    }
}

/// What is wrong with `url` as the connector's relay, naming `what`
/// (where it came from); `None` when it meets the rule.
fn refusal(what: &str, url: &str) -> Option<String> {
    parse_relay_url(url)
        .err()
        .map(|why| format!("{what} ({}): {why}", shown(url)))
}

/// `scheme://host[:port]` of a relay URL, for a line shown to B or
/// logged: no user part, path, query or fragment; hidden characters
/// dropped; cut to a length a terminal line holds. Text that is not a URL
/// is cut the same way (at the first `/`, `?` or `#`, after any `@`).
#[must_use]
pub fn origin(url: &str) -> String {
    // A scheme is letters, digits, `+`, `-` and `.`; a `://` after
    // anything else is part of a path or query.
    let (scheme, rest) = match url.split_once("://") {
        Some((s, rest))
            if !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) =>
        {
            (Some(s), rest)
        }
        _ => (None, url),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let text = match scheme {
        Some(s) => format!("{s}://{host}"),
        None => host.to_owned(),
    };
    clean_text(&text, 120).replace('"', "")
}

/// [`origin`], quoted.
fn shown(url: &str) -> String {
    format!("\"{}\"", origin(url))
}

/// Whether two relay URLs name the same relay: the same scheme, host and
/// port (443 for `wss://`, 80 for `ws://` when the URL gives none). A URL
/// that does not parse is the same only as itself.
fn same_relay(a: &str, b: &str) -> bool {
    match (parse_relay_url(a), parse_relay_url(b)) {
        (Ok(x), Ok(y)) => {
            let port = |u: &batonly_core::pairing::RelayUrl| {
                u.port.unwrap_or(if u.secure { 443 } else { 80 })
            };
            x.secure == y.secure && x.host == y.host && port(&x) == port(&y)
        }
        _ => a == b,
    }
}

/// How many devices a mismatch names; the rest are counted.
const NAMED: usize = 3;

/// Something about the connector's relay for B: what was found and what
/// to do about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// What was found.
    pub detail: String,
    /// What to do about it.
    pub fix: String,
}

impl Problem {
    /// One line for the connector's log.
    #[must_use]
    pub fn warning(&self) -> String {
        format!("{}. To fix it, {}", self.detail, self.fix)
    }

    /// One line for a start that is refused.
    #[must_use]
    pub fn error(&self) -> String {
        format!("{}; {}", self.detail, self.fix)
    }
}

/// The relay the connector will use, and where that comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chosen<'a> {
    /// Where the URL comes from: [`FLAG`], [`CONFIG_KEY`], or the peer
    /// files.
    pub from: &'static str,
    /// The URL.
    pub url: &'a str,
    /// B gave it (`--relay` or the config), rather than the peer files.
    pub given: bool,
}

/// The connector's relay: `flag` (`--relay`), else `config` (`relay` in
/// `connector.toml`), else the earliest pairing's; `None` when nobody is
/// paired and B named none.
#[must_use]
pub fn chosen<'a>(
    flag: Option<&'a str>,
    config: Option<&'a str>,
    peers: &'a [StoredPeer],
) -> Option<Chosen<'a>> {
    let given = |from, url| Chosen {
        from,
        url,
        given: true,
    };
    flag.map(|url| given(FLAG, url))
        .or_else(|| config.map(|url| given(CONFIG_KEY, url)))
        .or_else(|| {
            peers
                .iter()
                .min_by_key(|p| p.record.paired_at)
                .map(|p| Chosen {
                    from: PAIRED,
                    url: p.record.relay.as_str(),
                    given: false,
                })
        })
}

impl Chosen<'_> {
    /// Why the connector must not use this relay ([`check`]'s rule), if
    /// so. One from a peer file breaks it only if the file was written by
    /// something other than pairing, which refuses such a link; the relay
    /// client would refuse every connection to it.
    #[must_use]
    pub fn refusal(&self) -> Option<Problem> {
        let detail = refusal(self.from, self.url)?;
        let fix = if self.given {
            format!("{RULE}, or remove {} to use {PAIRED}", self.from)
        } else {
            "pair again on a wss:// relay, or set relay in connector.toml to one".to_owned()
        };
        Some(Problem { detail, fix })
    }

    /// Whether some paired devices paired on another relay than this one.
    /// A device sends to the relay in its pairing link, so the tasks of
    /// one that paired elsewhere never reach this connector, and nothing
    /// the connector sends reaches it. That is not refused: the same
    /// relay may answer at two addresses.
    #[must_use]
    pub fn mismatch(&self, peers: &[StoredPeer]) -> Option<Problem> {
        let elsewhere: Vec<&PeerRecord> = peers
            .iter()
            .map(|p| &p.record)
            .filter(|r| !same_relay(&r.relay, self.url))
            .collect();
        if elsewhere.is_empty() {
            return None;
        }
        let mut who: Vec<String> = elsewhere
            .iter()
            .take(NAMED)
            .map(|r| {
                format!(
                    "{} on {}",
                    peer_label_of(r.name.as_deref(), &r.device_id),
                    shown(&r.relay)
                )
            })
            .collect();
        if elsewhere.len() > NAMED {
            who.push(format!("{} more", elsewhere.len() - NAMED));
        }
        let detail = format!(
            "the connector uses the relay {} ({}), but {} paired device(s) paired on another: {}. A device sends its tasks to the relay it paired on, so theirs will not arrive here",
            shown(self.url),
            if self.given {
                self.from
            } else {
                "the relay of the earliest pairing"
            },
            elsewhere.len(),
            who.join(", ")
        );
        let fix = if self.given {
            format!(
                "remove {} to use {PAIRED}, or pair those devices again on this one (ignore this if both addresses are the same relay)",
                self.from
            )
        } else {
            "pair those devices again on this relay, or set relay in connector.toml to the one to use"
                .to_owned()
        };
        Some(Problem { detail, fix })
    }
}

/// A paired device's file for tests: pinned at `paired_at` on `relay`.
#[cfg(test)]
pub(super) fn test_peer(seed: u8, name: Option<&str>, relay: &str, paired_at: i64) -> StoredPeer {
    use batonly_core::crypto::{DeviceKey, EncKeyStatement, EncryptionSecret};
    use batonly_core::pairing::{Role, SafetyCode};
    use batonly_core::types::Timestamp;

    let key = DeviceKey::from_seed(&[seed; 32]);
    let at = Timestamp::from_unix_seconds(paired_at);
    StoredPeer {
        record: PeerRecord {
            device_id: key.device_id(),
            name: name.map(str::to_owned),
            enc_key: EncKeyStatement::sign(
                &key,
                &EncryptionSecret::generate().unwrap().public_key(),
                at,
            ),
            relay: relay.to_owned(),
            versions: vec![1],
            features: Vec::new(),
            paired_at: at,
            safety_code: SafetyCode::from_hash(&[0; 64]),
            safety_code_verified: true,
            safety_code_version: 2,
            safety_code_verified_at: None,
            role: Role::Inviter,
            own_device: false,
            joined_by_link: false,
        },
        last_seq_sent: 0,
        last_seq_received: 0,
        seen: Vec::new(),
        peer_paired_at_ms: None,
    }
}

#[cfg(test)]
mod tests {
    use super::test_peer as peer;
    use super::*;

    #[test]
    fn a_relay_url_must_be_wss_or_ws_to_this_computer() {
        for ok in [
            "wss://relay.batonly.ai/v1/ws",
            "wss://relay.example:8443/v1/ws",
            "ws://127.0.0.1:8787/v1/ws",
            "ws://[::1]:8787/v1/ws",
            "ws://localhost:8787/v1/ws",
        ] {
            assert_eq!(check(FLAG, ok), Ok(()), "{ok}");
        }
        for bad in [
            "ws://relay.example/v1/ws",
            "ws://10.0.0.1:8787/v1/ws",
            "ws://localhost.example/v1/ws",
            "ws://127.0.0.1.example/v1/ws",
            "ws://127.0.0.2:8787/v1/ws",
            "ws://localhost@relay.example/v1/ws",
            "http://relay.example/v1/ws",
            "https://relay.example/v1/ws",
            "relay.example",
            "",
        ] {
            let e = check(FLAG, bad).unwrap_err().0;
            assert!(e.starts_with("--relay (\""), "{e}");
            assert!(e.ends_with(RULE), "{e}");
        }
        // The reason and the setting are both named.
        assert_eq!(
            check(CONFIG_KEY, "ws://relay.example/v1/ws").unwrap_err().0,
            format!(
                "relay in connector.toml (\"ws://relay.example\"): ws:// is allowed only for a loopback host; {RULE}"
            )
        );
        // What is shown is one short line, whatever was typed.
        let e = check(FLAG, &format!("ws://x\n\u{202e}{}", "a".repeat(5000)))
            .unwrap_err()
            .0;
        assert!(e.len() < 400 && !e.contains(['\n', '\u{202e}']), "{e}");
    }

    /// A relay URL may carry a secret in its user part, path or query;
    /// messages and logs show where it points and nothing else.
    #[test]
    fn only_the_scheme_host_and_port_of_a_url_are_shown() {
        for (url, shown) in [
            ("wss://relay.batonly.ai/v1/ws", "wss://relay.batonly.ai"),
            (
                "wss://relay.example:8443/v1/ws?token=s3cret#f",
                "wss://relay.example:8443",
            ),
            ("ws://user:s3cret@relay.example/v1/ws", "ws://relay.example"),
            ("ws://[::1]:8787/v1/ws", "ws://[::1]:8787"),
            ("wss://relay.example?token=s3cret", "wss://relay.example"),
            ("wss://relay.example#s3cret", "wss://relay.example"),
            // Not URLs: cut the same way.
            ("relay.example/s3cret", "relay.example"),
            (
                "user:s3cret@relay.example/p?next=http://x/s3cret",
                "relay.example",
            ),
            ("://s3cret@relay.example/s3cret", ":"),
            ("", ""),
        ] {
            assert_eq!(origin(url), shown, "{url}");
        }
        for secret in [
            "ws://user:s3cret@relay.example/v1/ws",
            "ws://relay.example/v1/ws?token=s3cret",
            "ws://relay.example/s3cret/ws",
            "relay.example/s3cret",
        ] {
            let e = check(FLAG, secret).unwrap_err().0;
            assert!(!e.contains("s3cret"), "{e}");
            let peers = [peer(1, Some("Ann"), HOSTED, 100)];
            let c = chosen(Some(secret), None, &peers).unwrap();
            let p = c.refusal().unwrap();
            assert!(!p.error().contains("s3cret"), "{p:?}");
        }
        // The same for a mismatch, on both sides.
        let peers = [peer(
            1,
            Some("Ann"),
            "wss://u:s3cret@relay.example/s3cret?k=s3cret",
            100,
        )];
        let c = chosen(Some("wss://other.example/s3cret?k=s3cret"), None, &peers).unwrap();
        let m = c.mismatch(&peers).unwrap();
        assert!(!m.warning().contains("s3cret"), "{m:?}");
        assert!(m.detail.contains("\"wss://other.example\""), "{m:?}");
        assert!(m.detail.contains("\"wss://relay.example\""), "{m:?}");
    }

    const HOSTED: &str = "wss://relay.batonly.ai/v1/ws";

    #[test]
    fn the_relay_is_the_flag_then_the_config_then_the_earliest_pairing() {
        let peers = [
            peer(2, None, "wss://late.example/v1/ws", 200),
            peer(1, None, HOSTED, 100),
        ];
        let c = chosen(
            Some("wss://flag.example"),
            Some("wss://config.example"),
            &peers,
        )
        .unwrap();
        assert_eq!((c.from, c.url, c.given), (FLAG, "wss://flag.example", true));
        let c = chosen(None, Some("wss://config.example"), &peers).unwrap();
        assert_eq!(
            (c.from, c.url, c.given),
            (CONFIG_KEY, "wss://config.example", true)
        );
        let c = chosen(None, None, &peers).unwrap();
        assert_eq!((c.from, c.url, c.given), (PAIRED, HOSTED, false));
        assert_eq!(c.refusal(), None);
        assert_eq!(chosen(None, None, &[]), None);
    }

    /// Whatever the relay comes from, one that is `ws://` to another host
    /// is refused, with the fix for where it was set.
    #[test]
    fn a_cleartext_relay_is_refused_wherever_it_comes_from() {
        const CLEARTEXT: &str = "ws://relay.example/v1/ws";
        let peers = [peer(1, Some("Ann"), CLEARTEXT, 100)];
        let p = chosen(Some(CLEARTEXT), None, &[])
            .unwrap()
            .refusal()
            .unwrap();
        assert_eq!(
            p.error(),
            format!(
                "--relay (\"ws://relay.example\"): ws:// is allowed only for a loopback host; {RULE}, or remove --relay to use the paired devices' relay"
            )
        );
        let p = chosen(None, Some(CLEARTEXT), &[])
            .unwrap()
            .refusal()
            .unwrap();
        assert!(p.detail.starts_with("relay in connector.toml (\""), "{p:?}");
        assert!(p.fix.contains("remove relay in connector.toml"), "{p:?}");
        // A peer file (pairing refuses such a link; a file edited by hand).
        let p = chosen(None, None, &peers).unwrap().refusal().unwrap();
        assert_eq!(
            p.error(),
            "the paired devices' relay (\"ws://relay.example\"): ws:// is allowed only for a loopback host; pair again on a wss:// relay, or set relay in connector.toml to one"
        );
        // A good relay B names replaces it.
        assert_eq!(chosen(Some(HOSTED), None, &peers).unwrap().refusal(), None);
    }

    fn mismatch(given: Option<&str>, peers: &[StoredPeer]) -> Option<Problem> {
        chosen(given, None, peers)?.mismatch(peers)
    }

    #[test]
    fn the_same_relay_under_another_spelling_is_no_mismatch() {
        let peers = [
            peer(1, Some("Ann"), HOSTED, 100),
            peer(2, None, "wss://Relay.Batonly.AI:443/v1/ws", 200),
        ];
        assert_eq!(mismatch(None, &peers), None);
        for same in [
            HOSTED,
            "wss://relay.batonly.ai:443/v1/ws",
            "wss://RELAY.batonly.ai",
        ] {
            assert_eq!(mismatch(Some(same), &peers), None, "{same}");
        }
        // Nobody paired: nothing to differ from.
        assert_eq!(mismatch(Some(HOSTED), &[]), None);
        assert_eq!(mismatch(None, &[]), None);
    }

    #[test]
    fn an_override_other_than_the_pairing_relay_is_warned_about() {
        let peers = [
            peer(1, Some("Ann's \"Mac\"\n"), HOSTED, 100),
            peer(2, None, HOSTED, 200),
        ];
        for other in [
            "wss://relay.example/v1/ws",
            "wss://relay.example:8443/v1/ws",
            "ws://127.0.0.1:8787/v1/ws",
        ] {
            let m = mismatch(Some(other), &peers).unwrap();
            assert!(m.detail.contains(&shown(other)), "{m:?}");
            assert!(m.detail.contains("(--relay)"), "{m:?}");
            assert!(m.detail.contains("2 paired device(s)"), "{m:?}");
            assert!(m.detail.contains("\"Ann's Mac\" ("), "{m:?}");
            assert!(m.detail.contains(&shown(HOSTED)), "{m:?}");
            assert!(m.fix.starts_with("remove --relay"), "{m:?}");
            assert!(!m.warning().contains('\n'), "{m:?}");
        }
        let m = chosen(None, Some("wss://relay.example"), &peers)
            .unwrap()
            .mismatch(&peers)
            .unwrap();
        assert!(m.fix.starts_with("remove relay in connector.toml"), "{m:?}");
    }

    #[test]
    fn devices_paired_on_another_relay_than_the_earliest_are_warned_about() {
        let mut peers = vec![
            peer(2, Some("Late"), "wss://relay.example/v1/ws", 200),
            peer(1, Some("Early"), HOSTED, 100),
        ];
        let m = mismatch(None, &peers).unwrap();
        assert!(
            m.detail.starts_with(
                "the connector uses the relay \"wss://relay.batonly.ai\" (the relay of the earliest pairing), but 1 paired device(s)"
            ),
            "{m:?}"
        );
        assert!(m.detail.contains("\"Late\" ("), "{m:?}");
        assert!(!m.detail.contains("Early"), "{m:?}");
        assert!(m.fix.starts_with("pair those devices again"), "{m:?}");
        // Many: a few named, the rest counted.
        for n in 3..8 {
            peers.push(peer(n, None, "wss://relay.example/v1/ws", 300));
        }
        let m = mismatch(None, &peers).unwrap();
        assert!(m.detail.contains("6 paired device(s)"), "{m:?}");
        assert!(m.detail.contains(", 3 more."), "{m:?}");
    }
}
