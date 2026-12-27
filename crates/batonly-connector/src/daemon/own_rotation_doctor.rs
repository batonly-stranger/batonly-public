//! `connector doctor` on B's own device key change (#279, PR 4b;
//! `docs/protocol/provider-key-rotation.md` §§ 3.1, 3.2, 4.2 and 4.4). Read
//! only, from the wire store's two key change rows, with or without the
//! connector running. The rows:
//!
//! * a key change under way and what it waits for (a held requester: "the
//!   connector is serving no one: waiting for <peer>");
//! * a requester the relay refused the old ID's notice for (the thief may
//!   have rotated first): "A did not take this key change ...";
//! * a grant waiting to be re-issued, with the reason of the last try;
//! * the old ID that was not wiped on the relay (`old_id_not_purged`);
//! * a requester that has not applied the change after the notice's 7 days;
//! * the record of the last key change.
//!
//! Nothing is created, and no key is read.

use std::path::Path;

use batonly_core::pairing::own_rotation::OwnRotation;
use batonly_core::types::DeviceId;

use super::connector_dir;
use super::doctor::Check;
use super::own_rotation::{CORE_KEY, PeerStatus, Wrapper};
use super::own_rotation_ctl::phase_of;
use super::own_rotation_grants::JournalStatus;
use super::own_rotation_probe::not_applied_after;
use super::rotation_marks::META_KEY;

/// The check's name.
const NAME: &str = "Device key change";

/// The two rows, as text: `None` for one that is not there.
type Rows = (Option<String>, Option<String>);

/// Read the core row and the markers from the wire store of `data_dir`
/// without changing it.
fn read(data_dir: &Path) -> Result<Rows, String> {
    use rusqlite::OptionalExtension as _;
    let path = connector_dir(data_dir).join("wire.sqlite");
    if !path.exists() {
        return Ok((None, None));
    }
    // Tried again for a moment when the first read can't open the `-wal`
    // or `-shm` file beside a running connector (#1337).
    let q = |conn: &rusqlite::Connection| -> Result<Rows, rusqlite::Error> {
        let has_meta: bool = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta')",
            [],
            |r| r.get(0),
        )?;
        if !has_meta {
            return Ok((None, None));
        }
        let get = |key: &str| {
            conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| {
                r.get::<_, String>(0)
            })
            .optional()
        };
        Ok((get(CORE_KEY)?, get(META_KEY)?))
    };
    crate::sqlite_open::read_only(&path, &crate::sqlite_open::DEFAULT, q).map_err(|e| e.to_string())
}

/// [`checks`] at the present time.
#[must_use]
pub fn checks_now(data_dir: &Path) -> Vec<Check> {
    checks(
        data_dir,
        batonly_core::types::Timestamp::now().unix_millis(),
    )
}

/// The rows of `connector doctor` about B's key change, at `now_ms`.
#[must_use]
pub fn checks(data_dir: &Path, now_ms: i64) -> Vec<Check> {
    match read(data_dir) {
        Ok((core, wrap)) => {
            // The pins on disk, as `connector doctor`'s other rows read them.
            let (peers, _) = batonly_relay_client::device_dir::DataDir::new(data_dir).load_peers();
            let paired = |p: &DeviceId| peers.iter().any(|x| &x.record.device_id == p);
            rows(core.as_deref(), wrap.as_deref(), now_ms, &paired)
        }
        Err(e) => vec![Check::warn(
            NAME,
            format!("the key change record cannot be read: {e}"),
            "run the doctor again; if it keeps failing, the connector's wire store may be damaged",
        )],
    }
}

/// [`checks`] on the two rows' text; `paired` says whether a requester is
/// still paired here (the 7-day notice names no one who is not).
#[must_use]
pub fn rows(
    core: Option<&str>,
    wrap: Option<&str>,
    now_ms: i64,
    paired: &dyn Fn(&DeviceId) -> bool,
) -> Vec<Check> {
    let unreadable = |what: &str| {
        vec![Check::warn(
            NAME,
            format!("the key change {what} are not readable"),
            "`batonly connector doctor` cannot say where the key change stands; do not start another until it can",
        )]
    };
    let wrap: Wrapper = match wrap.map(serde_json::from_str) {
        None => Wrapper::default(),
        Some(Ok(w)) => w,
        Some(Err(_)) => return unreadable("markers"),
    };
    let core: Option<OwnRotation> = match core.map(serde_json::from_str) {
        None => None,
        Some(Ok(c)) => Some(c),
        Some(Err(_)) => return unreadable("record"),
    };
    let mut out = Vec::new();
    if let Some(core) = &core {
        under_way(&mut out, core, &wrap);
        refused_unknown(&mut out, core);
    }
    for r in wrap
        .journal
        .iter()
        .filter(|r| r.status == JournalStatus::Owed)
    {
        out.push(Check::warn(
            NAME,
            format!(
                "grant for {} waiting to be re-issued: {}",
                r.peer,
                r.error.as_deref().unwrap_or("not tried yet")
            ),
            "it is tried again on its own and nothing is widened to make it pass; until it settles, no grant is issued or changed for that device",
        ));
    }
    if wrap.wipe_failed || !wrap.not_purged.is_empty() {
        out.push(
            Check::warn(
                NAME,
                "the old ID was not wiped on the relay: it keeps its place on every requester's allowlist, so whoever holds the old key can still send to a requester that has not applied the change",
                "ask each such requester's user to remove the pair",
            )
            .with_code(super::doctor::OLD_ID_NOT_PURGED, Vec::new()),
        );
    }
    if let Some(core) = &core {
        for peer in not_applied_after(core, now_ms, paired) {
            out.push(Check::warn(
                NAME,
                format!(
                    "{peer} has not applied the key change and still trusts the old key; ask its user to remove the pair"
                ),
                format!("`batonly pair remove {peer}` on this computer takes it off for good"),
            ));
        }
    }
    if let Some(rec) = &wrap.device_record {
        let peers: Vec<String> = rec.peers.iter().map(|(p, o)| format!("{p}: {o}")).collect();
        let issued = rec.grants.iter().filter(|g| g.outcome == "issued").count();
        out.push(Check::pass(
            NAME,
            format!(
                "last change: {} -> {}, at {}{}; wipe of the old ID: {}; {} grant(s) replaced{}",
                rec.old,
                rec.new,
                batonly_core::types::Timestamp::from_unix_millis(rec.at),
                rec.confirmed_by
                    .as_deref()
                    .map_or_else(String::new, |c| format!(", confirmed by {c}")),
                rec.wipe,
                issued,
                if peers.is_empty() {
                    String::new()
                } else {
                    format!("; devices: {}", peers.join(", "))
                }
            ),
        ));
    }
    out
}

/// A key change that is not finished, and the devices it waits for.
fn under_way(out: &mut Vec<Check>, core: &OwnRotation, wrap: &Wrapper) {
    if core.is_promoted() {
        return;
    }
    let peers: Vec<PeerStatus> = core
        .peers()
        .iter()
        .map(|(peer, p)| PeerStatus {
            peer: peer.clone(),
            allowed: p.allowed,
            queued: p.queued,
            accepted: p.accepted,
            refused_unknown: p.old_id_refused_unknown,
            excluded: core.excluded().contains(peer),
        })
        .collect();
    let waiting: Vec<&PeerStatus> = peers.iter().filter(|p| !p.allowed && !p.excluded).collect();
    if waiting.is_empty() {
        out.push(Check::pass(
            NAME,
            format!("under way: {}", phase_of(wrap, &peers)),
        ));
        return;
    }
    let names: Vec<String> = waiting.iter().map(|p| p.peer.to_string()).collect();
    let ways: Vec<String> = waiting
        .iter()
        .map(|p| {
            // The core allows `identity exclude` only while the relay has not
            // taken the push to that device.
            if p.accepted {
                format!("`batonly pair remove {}`", p.peer)
            } else {
                format!("`batonly identity exclude {}`", p.peer)
            }
        })
        .collect();
    let detail = if wrap.serving_stopped {
        format!(
            "the connector is serving no one: waiting for {}",
            names.join(", ")
        )
    } else {
        format!("the key change is waiting for {}", names.join(", "))
    };
    out.push(Check::warn(
        NAME,
        detail,
        format!("to stop waiting: {}", ways.join(" or ")),
    ));
}

/// A requester the relay refused the old ID's notice for.
fn refused_unknown(out: &mut Vec<Check>, core: &OwnRotation) {
    for (peer, p) in core.peers() {
        if !p.old_id_refused_unknown || core.excluded().contains(peer) || core.applied(peer) {
            continue;
        }
        let way = if core.is_promoted() {
            format!("`batonly pair remove {peer}`")
        } else {
            format!("`batonly identity exclude {peer}`")
        };
        out.push(Check::warn(
            NAME,
            format!(
                "{peer} did not take this key change. Another key change may have reached it first: treat this as a possible compromise and compare words with its user"
            ),
            format!("If they don't match, run {way}, then pair again."),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::doctor::Status;

    fn id(last: char) -> DeviceId {
        format!("{}{last}", "A".repeat(42)).parse().unwrap()
    }

    #[test]
    fn no_rows_say_nothing() {
        let c = rows(None, None, 0, &|_| true);
        assert_eq!(c.len(), 0, "{c:?}");
    }

    #[test]
    fn unreadable_rows_warn_and_never_pass() {
        let c = rows(Some("garbage"), None, 0, &|_| true);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].status, Status::Warn);
        let c = rows(None, Some("garbage"), 0, &|_| true);
        assert_eq!(c[0].status, Status::Warn);
    }

    #[test]
    fn an_owed_grant_and_an_unwiped_old_id_are_named() {
        let w = Wrapper {
            wipe_failed: true,
            journal: vec![super::super::own_rotation_grants::JournalRow {
                peer: id('E'),
                old_grant: "o".into(),
                new_grant: "n".into(),
                status: JournalStatus::Owed,
                error: Some("mode3_not_ready".into()),
            }],
            ..Wrapper::default()
        };
        let c = rows(None, Some(&serde_json::to_string(&w).unwrap()), 0, &|_| {
            true
        });
        let texts: Vec<&str> = c.iter().map(|c| c.detail.as_str()).collect();
        assert!(
            texts
                .iter()
                .any(|t| t.contains("waiting to be re-issued: mode3_not_ready")),
            "{texts:?}"
        );
        assert!(
            c.iter().any(|c| c
                .code
                .as_ref()
                .is_some_and(|k| k.code == "old_id_not_purged")),
            "{texts:?}"
        );
        assert!(c.iter().all(|c| c.status == Status::Warn));
    }

    const AT: &str = "2026-11-20T00:00:00Z";

    /// A core row for one requester `peer` with the given flags.
    fn core(promoted: bool, flags: &[&str]) -> String {
        let on = |f: &str| flags.contains(&f);
        serde_json::json!({
            "old": id('A'),
            "new": id('E'),
            "at": AT,
            "registered": true,
            "peers": {id('I').to_string(): {
                "allowed": on("allowed"),
                "queued": on("queued"),
                "accepted": on("accepted"),
                "old_id_refused_unknown": on("refused"),
                "applied": on("applied"),
            }},
            "promoted": promoted,
        })
        .to_string()
    }

    fn at_ms() -> i64 {
        AT.parse::<batonly_core::types::Timestamp>()
            .unwrap()
            .unix_millis()
    }

    #[test]
    fn a_requester_that_refused_the_old_id_is_a_possible_compromise() {
        let c = rows(
            Some(&core(false, &["allowed", "queued", "refused"])),
            None,
            at_ms(),
            &|_| true,
        );
        let c: Vec<_> = c
            .iter()
            .filter(|c| c.detail.contains("did not take"))
            .collect();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].status, Status::Warn);
        assert!(c[0].detail.contains("possible compromise"));
        assert!(
            c[0].fix
                .contains(&format!("batonly identity exclude {}", id('I')))
        );
        // Once the change is over, the way out is the unpairing.
        let c = rows(
            Some(&core(true, &["allowed", "queued", "refused"])),
            None,
            at_ms(),
            &|_| true,
        );
        assert!(c.iter().any(|c| c.fix.contains("pair remove")));
    }

    #[test]
    fn a_held_requester_means_the_connector_serves_no_one() {
        let w = Wrapper {
            serving_stopped: true,
            ..Wrapper::default()
        };
        let c = rows(
            Some(&core(false, &[])),
            Some(&serde_json::to_string(&w).unwrap()),
            at_ms(),
            &|_| true,
        );
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].status, Status::Warn);
        assert!(
            c[0].detail.contains("serving no one: waiting for"),
            "{}",
            c[0].detail
        );
        // The relay took nothing yet for it: it may be left out.
        assert!(c[0].fix.contains("identity exclude"));
    }

    #[test]
    fn a_requester_that_has_not_applied_is_named_after_seven_days() {
        let day = 24 * 60 * 60 * 1000;
        let flags = ["allowed", "queued", "accepted"];
        let named = |now: i64, flags: &[&str]| {
            rows(Some(&core(true, flags)), None, now, &|_| true)
                .iter()
                .any(|c| c.detail.contains("has not applied the key change"))
        };
        assert!(!named(at_ms() + 6 * day, &flags));
        assert!(named(at_ms() + 8 * day, &flags));
        assert!(!named(
            at_ms() + 8 * day,
            &["allowed", "queued", "accepted", "applied"]
        ));
    }

    /// A requester that was unpaired meanwhile is not named: there is no one
    /// left to ask, and the probe skips it too.
    #[test]
    fn a_requester_that_is_no_longer_paired_is_not_named() {
        let day = 24 * 60 * 60 * 1000;
        let core = core(true, &["allowed", "queued", "accepted"]);
        let named = |paired: bool| {
            rows(Some(&core), None, at_ms() + 8 * day, &move |_| paired)
                .iter()
                .any(|c| c.detail.contains("has not applied the key change"))
        };
        assert!(named(true));
        assert!(!named(false));
    }
}
