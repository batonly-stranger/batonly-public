//! The control socket's list reads (#387 PR G1; ui-contract.md § 5.5):
//! `activity.list`, `peers.list` and `grants.list`, built from the same
//! library reads as the CLI's `connector activity`, `pair list --json` and
//! `grant list` ([`super::activity::activity`], `DataDir::load_peers` with
//! [`super::own_device::cleared_by_notes`], and [`super::grant_rows`] with
//! [`super::peers::sharing_grants`]).
//!
//! Read only: the task store is opened read-only (never migrated under the
//! running connector), the wire store is the socket's own connection, the
//! peer files and the meta reads open read-only. Run off the async threads.
//!
//! **Bounded.** Each list is capped, never paged: at most
//! [`OPEN_TASKS_MAX`] running and as many waiting tasks, `recent_limit` (at
//! most [`ACTIVITY_RECENT_MAX`]) ended ones, all three together at most
//! [`TASKS_MAX_BYTES`] of JSON, at most [`PEERS_MAX`] pairs and
//! [`GRANTS_MAX`] grants. What a cap leaves out is counted in `omitted`,
//! present only when something was.
//!
//! **Untrusted text** comes only here, never in an event: A's message
//! (`text`), the agent and skill IDs A named, the requester's label in
//! `activity.list`, and a device's `name` in `peers.list`
//! (ui-contract.md § Conventions, *Untrusted text*).

use std::path::Path;

use batonly_core::grant::Grant;
use batonly_core::types::Timestamp;
use batonly_relay_client::device_dir::DataDir;
use serde_json::{Map, Value, json};

use super::activity::{ActivityQuery, ActivityTask};
use super::wire::WireStore;

/// The most `activity.list` takes for `recent_limit`.
pub(crate) const ACTIVITY_RECENT_MAX: u64 = 200;
/// The most `activity.list` takes for `recent_hours` (30 days).
pub(crate) const ACTIVITY_HOURS_MAX: u64 = 720;
/// The most running tasks, and the most waiting ones, `activity.list`
/// lists (oldest first).
pub(crate) const OPEN_TASKS_MAX: usize = 200;
/// The most JSON the tasks of one `activity.list` take: waiting first, then
/// running, then recent. Well below the socket's 64 MiB of output.
pub(crate) const TASKS_MAX_BYTES: usize = 16 * 1024 * 1024;
/// The most pairs `peers.list` lists (oldest pair first).
pub(crate) const PEERS_MAX: usize = 256;
/// The most grants `grants.list` lists.
pub(crate) const GRANTS_MAX: usize = 256;

/// Up to `cap` of `items` in order, while their JSON fits in `budget`
/// (which is spent); the values and how many were left out.
pub(crate) fn capped(
    items: Vec<ActivityTask>,
    cap: usize,
    budget: &mut usize,
) -> Result<(Vec<Value>, usize), String> {
    let total = items.len();
    let mut out = Vec::new();
    for t in items.into_iter().take(cap) {
        let v = serde_json::to_value(&t).map_err(|e| e.to_string())?;
        let n = v.to_string().len();
        if n > *budget {
            break;
        }
        *budget -= n;
        out.push(v);
    }
    let omitted = total - out.len();
    Ok((out, omitted))
}

/// `activity.list`'s members (without `seq`): the library's `Activity`,
/// with `health` as counts only (as `status.get`'s: a set-aside row's kind
/// comes from a received payload, so names are not sent) and the lists
/// capped.
///
/// # Errors
///
/// A store cannot be read (the text is for the connector's log only).
pub(crate) fn activity(
    data_dir: &Path,
    query: ActivityQuery,
    now: Timestamp,
) -> Result<Map<String, Value>, String> {
    // The library builds a view (one peer file read) for no more than the
    // cap of each open list; the rest it only counts.
    let (a, w_over, r_over) =
        super::activity::activity_capped(data_dir, query, now, OPEN_TASKS_MAX)
            .map_err(|e| e.to_string())?;
    let mut budget = TASKS_MAX_BYTES;
    let (waiting, w_left) = capped(a.waiting, OPEN_TASKS_MAX, &mut budget)?;
    let (running, r_left) = capped(a.running, OPEN_TASKS_MAX, &mut budget)?;
    let (w_left, r_left) = (w_left + w_over, r_left + r_over);
    let (recent, e_left) = capped(a.recent, usize::MAX, &mut budget)?;
    let mut m = Map::new();
    m.insert("connector_running".into(), json!(a.connector_running));
    if let Some(t) = a.sharing_paused_since {
        m.insert("sharing_paused_since".into(), json!(t));
    }
    if let Some(h) = a.health {
        m.insert(
            "health".into(),
            json!({"restarts": h.restarts, "down": h.down.len(),
                "step_panics": h.step_panics, "poisoned": h.poisoned}),
        );
    }
    m.insert("running".into(), Value::Array(running));
    m.insert("waiting".into(), Value::Array(waiting));
    m.insert("recent".into(), Value::Array(recent));
    omitted(
        &mut m,
        &[("running", r_left), ("waiting", w_left), ("recent", e_left)],
    );
    Ok(m)
}

/// `omitted: {list: count}` for the lists a cap cut, if any was.
fn omitted(m: &mut Map<String, Value>, counts: &[(&str, usize)]) {
    let cut: Map<String, Value> = counts
        .iter()
        .filter(|(_, n)| *n > 0)
        .map(|(k, n)| ((*k).to_owned(), json!(n)))
        .collect();
    if !cut.is_empty() {
        m.insert("omitted".into(), Value::Object(cut));
    }
}

/// `peers.list`'s members (without `seq`): one row per pinned device,
/// oldest pair first, built from the reads `batonly pair list --json` makes
/// on B's side (its rows have no `browser_check`):
/// `peer`, `name` (untrusted, as stored; absent when none), `paired_at`,
/// `safety_code_verified` (the file's), `joined_by_link` (only when true:
/// an invite link let it in, and no words were compared), `browser_check`
/// (only with `joined_by_link`, and only while the six-word check is
/// offered in a browser: never in the beta, C40), `key_invalid`,
/// `own_device`,
/// `own_device_cleared_by` (a code, when a key change or *Doesn't match*
/// cleared the mark), and `pin` (what `peer.remove` names). Peer files
/// that can't be read are counted in `unreadable`; the reasons go to the
/// connector's log only (they name paths).
///
/// # Errors
///
/// The connector's store can't be read.
pub(crate) fn peers(data_dir: &Path, browser_check: bool) -> Result<Map<String, Value>, String> {
    let (stored, warnings) = DataDir::new(data_dir).load_peers();
    for w in &warnings {
        batonly_core::elog!("batonly-connector: control socket: peers.list: {w}");
    }
    let cleared = super::own_device::cleared_by_notes(data_dir).map_err(|e| e.to_string())?;
    // What the owner's computer keeps of a person (C49): its kind and the
    // name the owner typed.
    let people = super::owner_notices::people(data_dir);
    // Why a person is paused after a six-word check, and since when (C49).
    let paused = super::check_record::all(data_dir);
    let total = stored.len();
    let rows: Vec<Value> = stored
        .iter()
        .take(PEERS_MAX)
        .map(|p| {
            let r = &p.record;
            let mut row = Map::new();
            row.insert("peer".into(), json!(r.device_id));
            if let Some(n) = &r.name {
                row.insert("name".into(), json!(n));
            }
            row.insert("paired_at".into(), json!(r.paired_at));
            row.insert("safety_code_verified".into(), json!(r.safety_code_verified));
            // A device an invite link let in compared no words (N1).
            if r.joined_by_link {
                row.insert("joined_by_link".into(), json!(true));
                // C40: only while the check is offered in a browser, which
                // the beta does not (`six_words::BROWSER_SIX_WORD_CHECK`).
                if browser_check {
                    row.insert("browser_check".into(), json!(true));
                }
            }
            if !r.safety_code_verified
                && let Some((_, p)) = paused.iter().find(|(d, _)| *d == r.device_id)
            {
                row.insert(
                    "paused".into(),
                    json!({"said": p.said.as_str(), "at": p.at}),
                );
            }
            // "Checked with six words on 13 Dec": when the words last matched.
            if r.safety_code_verified {
                row.insert("checked_at".into(), json!(r.verified_at()));
            }
            if let Some((_, person)) = people.iter().find(|(d, _)| *d == r.device_id) {
                if let Some(k) = person.kind {
                    row.insert("kind".into(), json!(k.as_str()));
                }
                if let Some(n) = &person.name {
                    row.insert("typed_name".into(), json!(n));
                }
            }
            row.insert("key_invalid".into(), json!(r.enc_key_invalid()));
            row.insert("own_device".into(), json!(r.own_device));
            // The note is a second read: a mark made again between the two
            // would show as both marked and cleared. A marked device has
            // no cleared note to tell.
            if !r.own_device
                && let Some((_, by)) = cleared.iter().find(|(id, _)| *id == r.device_id)
            {
                row.insert("own_device_cleared_by".into(), json!(by.code()));
            }
            row.insert("pin".into(), super::peers::pin_value(Some(p)));
            Value::Object(row)
        })
        .collect();
    let mut m = Map::new();
    m.insert("peers".into(), Value::Array(rows));
    if !warnings.is_empty() {
        m.insert("unreadable".into(), json!(warnings.len()));
    }
    omitted(&mut m, &[("peers", total.saturating_sub(PEERS_MAX))]);
    Ok(m)
}

/// `row`'s grant as `sharing` read it, together with the revocations that
/// say its holder state: `row` was read before, and a revocation committed
/// in between would otherwise pair the old grant with the new state (#1126).
fn as_read_with<'a>(sharing: &'a crate::sharing::Grants, row: &'a Grant) -> &'a Grant {
    sharing
        .all()
        .iter()
        .find(|g| g.grant_id == row.grant_id)
        .unwrap_or(row)
}

/// `grants.list`'s members (without `seq`): each peer's current grant, as
/// `batonly grant list` reads them: `{peer, grant, agents: [{agent_id,
/// holder_state}]}` with the signed grant (`Grant::to_value`), or `{peer,
/// grant: null, unreadable_grant}` for one stored that does not parse.
/// `wire` is the socket's own connection.
///
/// # Errors
///
/// A store can't be read.
pub(crate) fn grants(
    data_dir: &Path,
    wire: &WireStore,
    now: Timestamp,
) -> Result<Map<String, Value>, String> {
    let mut m = Map::new();
    let Some(store) =
        super::task_store_read_only(&super::connector_dir(data_dir)).map_err(|e| e.to_string())?
    else {
        m.insert("grants".into(), json!([]));
        return Ok(m);
    };
    let rows = super::grant_rows(&store, wire).map_err(|e| e.to_string())?;
    let sharing = super::peers::sharing_grants(&store, wire, now).map_err(|e| e.to_string())?;
    // The grant each row shows is the one in the SAME snapshot the holder
    // state is read from: a `begin_revocation` between the two reads would
    // otherwise list the old grant (active, revision N) as `revoking`.
    let rows: Vec<_> = rows
        .into_iter()
        .map(|(peer, row)| {
            let row = row.map(|g| {
                sharing
                    .all()
                    .iter()
                    .find(|s| s.grant_id == g.grant_id)
                    .cloned()
                    .unwrap_or(g)
            });
            (peer, row)
        })
        .collect();
    let total = rows.len();
    let items: Vec<Value> = rows
        .into_iter()
        .take(GRANTS_MAX)
        .map(|(peer, row)| match row {
            Ok(g) => {
                let g = as_read_with(&sharing, &g);
                let state = super::status::holder_state(&sharing, g, now);
                let agents: Vec<Value> = g
                    .agents
                    .iter()
                    .map(|a| json!({"agent_id": a.agent_id.to_string(), "holder_state": state}))
                    .collect();
                json!({"peer": peer, "grant": g.to_value(), "agents": agents})
            }
            Err(id) => json!({"peer": peer, "grant": null, "unreadable_grant": id.to_string()}),
        })
        .collect();
    m.insert("grants".into(), Value::Array(items));
    omitted(&mut m, &[("grants", total.saturating_sub(GRANTS_MAX))]);
    Ok(m)
}

#[cfg(test)]
mod two_read_tests {
    use super::*;
    use crate::sharing::tests::{dev, grant};
    use batonly_core::grant::GrantStatus;

    /// A marked device carries no cleared note, even with one still stored
    /// (the two are read apart): never both. Unmarked, the note shows.
    #[test]
    fn a_marked_device_is_never_listed_as_cleared_too() {
        let dir = tempfile::tempdir().unwrap();
        let cdir = super::super::connector_dir(dir.path());
        std::fs::create_dir_all(&cdir).unwrap();
        let mut p = pin(5);
        let key = format!("own_device_cleared_by/{}", p.record.device_id);
        WireStore::open(&cdir.join("wire.sqlite"))
            .unwrap()
            .set_meta(&key, super::super::own_device::ClearedBy::KeyChange.code())
            .unwrap();
        for marked in [true, false] {
            p.record.own_device = marked;
            DataDir::new(dir.path()).save_peer(&p).unwrap();
            let m = peers(dir.path(), false).unwrap();
            let row = &m["peers"][0];
            assert_eq!(row["own_device"], marked, "{row}");
            assert_eq!(row.get("own_device_cleared_by").is_some(), !marked, "{row}");
        }
    }

    /// C40: `browser_check` is on a row only for a device an invite link
    /// let in, and only while the check is offered in a browser (never in
    /// the beta: the daemon passes `six_words::BROWSER_SIX_WORD_CHECK`).
    #[test]
    fn browser_check_is_listed_only_for_a_browser_friend_while_offered() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(super::super::connector_dir(dir.path())).unwrap();
        let mut link = pin(6);
        link.record.joined_by_link = true;
        link.record.safety_code_verified = false;
        let app = pin(7);
        DataDir::new(dir.path()).save_peer(&link).unwrap();
        DataDir::new(dir.path()).save_peer(&app).unwrap();
        for on in [false, true] {
            let m = peers(dir.path(), on).unwrap();
            let row = |d: &batonly_core::types::DeviceId| {
                m["peers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|r| r["peer"] == json!(d))
                    .unwrap()
                    .clone()
            };
            let l = row(&link.record.device_id);
            assert_eq!(l["joined_by_link"], true, "{l}");
            assert_eq!(l.get("browser_check").is_some(), on, "{l}");
            if on {
                assert_eq!(l["browser_check"], true, "{l}");
            }
            let a = row(&app.record.device_id);
            assert!(a.get("browser_check").is_none(), "{a}");
        }
    }

    fn pin(seed: u8) -> batonly_relay_client::device_dir::StoredPeer {
        let dk = batonly_core::crypto::DeviceKey::from_seed(&[seed; 32]);
        let at = Timestamp::from_unix_millis(1_700_000_000_000);
        batonly_relay_client::device_dir::StoredPeer {
            record: batonly_core::pairing::PeerRecord {
                device_id: dk.device_id(),
                name: None,
                enc_key: batonly_core::crypto::EncKeyStatement::sign(&dk, &[9_u8; 32], at),
                relay: "wss://relay.example".into(),
                versions: vec![1],
                features: Vec::new(),
                paired_at: at,
                safety_code: batonly_core::pairing::SafetyCode::from_hash(&[0; 64]),
                safety_code_verified: true,
                safety_code_version: 2,
                safety_code_verified_at: None,
                role: batonly_core::pairing::Role::Inviter,
                own_device: false,
                joined_by_link: false,
            },
            last_seq_sent: 0,
            last_seq_received: 0,
            seen: Vec::new(),
            peer_paired_at_ms: None,
        }
    }

    /// A grant revoked between the read of the rows and the read of the
    /// sharing state is listed as the revoked one, with its state.
    #[test]
    fn a_listed_grant_is_the_one_its_state_was_read_with() {
        let old = grant(&dev(1), &["research"], GrantStatus::Active);
        let mut new = old.clone();
        new.status = GrantStatus::Revoked;
        new.revision += 1;
        let sharing = crate::sharing::Grants::new(vec![new.clone()], [new.grant_id.clone()], []);
        assert_eq!(as_read_with(&sharing, &old).revision, new.revision);
        // One the state read does not hold stays as its row.
        let other = grant(&dev(2), &["research"], GrantStatus::Active);
        assert_eq!(as_read_with(&sharing, &other).grant_id, other.grant_id);
    }
}
