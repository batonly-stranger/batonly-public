//! Read-only views of the connector's files for B: recent cap ends
//! (`batonly connector events`) and a grant's audit log (`batonly grant
//! audit`).
//!
//! Both open the task store read-only and read the audit logs without
//! taking their locks ([`crate::audit::check`]), so they work whether the
//! connector runs or not and change nothing. Nothing here reaches A.

use std::path::{Path, PathBuf};

use batonly_core::grant::{Grant, GrantStatus};
use batonly_core::protocol::TaskReason;
use batonly_core::types::{DeviceId, Timestamp, Uuid7};
use batonly_relay_client::device_dir::DataDir;
use serde::Serialize;

use super::{DaemonError, connector_dir, setup};
use crate::audit::{self, AuditEvent};
use crate::notices;
use crate::store::TaskStore;

/// `<data dir>/connector/audit`: the grants' audit logs.
#[must_use]
pub fn audit_dir(data_dir: &Path) -> PathBuf {
    connector_dir(data_dir).join("audit")
}

/// The connector audit file ([`audit::connector_log_path`]) with its checked
/// records and the head the connector stored for it.
#[derive(Debug)]
pub struct ConnectorAudit {
    /// The file.
    pub path: PathBuf,
    /// The records that verify, and the first problem, if any. `None`: the
    /// file does not exist (no connector-wide starter change was made yet).
    pub check: Option<audit::AuditCheck>,
    /// The last record the connector wrote, from its task store.
    pub head: Option<audit::AuditHead>,
}

/// Read and verify the connector audit file (B's own; never exported).
/// Changes nothing.
///
/// # Errors
///
/// The file or the store could not be read.
pub fn connector_audit(data_dir: &Path) -> Result<ConnectorAudit, DaemonError> {
    let path = audit::connector_log_path(&connector_dir(data_dir));
    let id: Uuid7 = audit::CONNECTOR_LOG_ID
        .parse()
        .map_err(|_| DaemonError::Setup("the connector log id".to_owned()))?;
    let head = match open_store(data_dir)? {
        Some(s) => s.audit_head(&id).map_err(setup)?,
        None => None,
    };
    let check = if path.exists() {
        Some(
            audit::check(&path, &id)
                .map_err(|e| DaemonError::Setup(format!("{}: {e}", path.display())))?,
        )
    } else {
        None
    };
    Ok(ConnectorAudit { path, check, head })
}

/// The task store, read-only; `None` before the connector first ran.
fn open_store(data_dir: &Path) -> Result<Option<TaskStore>, DaemonError> {
    let path = connector_dir(data_dir).join("tasks.sqlite");
    if !path.exists() {
        return Ok(None);
    }
    TaskStore::open_read_only(&path).map(Some).map_err(setup)
}

/// A task a cap or key reason ended, from a grant's audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapEvent {
    /// When.
    pub ts: Timestamp,
    /// The task.
    pub task_id: String,
    /// The grant it ran under.
    pub grant_id: Uuid7,
    /// The device that sent it.
    pub peer: DeviceId,
    /// That device for people ([`notices::peer_label`]).
    pub peer_label: String,
    /// `cap_wall_clock`, `cap_spend`, `cap_turns`, `key_*` or
    /// `upstream_budget`.
    pub reason: TaskReason,
    /// The cap's value (seconds, USD or model requests), when recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<String>,
    /// Whether the runtime turn was stopped.
    pub runtime_stopped: bool,
    /// Whether the runtime may still be running the turn.
    pub runtime_may_continue: bool,
}

impl CapEvent {
    /// One line for people.
    #[must_use]
    pub fn line(&self) -> String {
        let runtime = if self.runtime_may_continue {
            "; the runtime may have kept running the turn"
        } else if self.runtime_stopped {
            ""
        } else {
            "; runtime not stopped"
        };
        format!(
            "{}  task …{} from {}: {} [{}]{runtime}",
            self.ts,
            notices::short_task(&self.task_id),
            self.peer_label,
            notices::cap_text(self.reason, self.limit.as_deref()),
            self.reason.as_str(),
        )
    }
}

/// What [`cap_events`] found.
#[derive(Debug, Clone, Default, Serialize)]
pub struct CapEvents {
    /// Newest first.
    pub events: Vec<CapEvent>,
    /// Audit logs that could not be read or do not verify; their records
    /// after the first problem are not in [`Self::events`].
    pub problems: Vec<String>,
}

/// The most recent `limit` tasks a cap or key reason ended, newest first,
/// from every grant's audit log (`cap_hit` records). Works with the
/// connector stopped.
///
/// # Errors
///
/// The task store cannot be read (or is another connector version's).
pub fn cap_events(data_dir: &Path, limit: usize) -> Result<CapEvents, DaemonError> {
    let Some(store) = open_store(data_dir)? else {
        return Ok(CapEvents::default());
    };
    let dir = audit_dir(data_dir);
    let mut out = CapEvents::default();
    for g in store.grants().map_err(setup)? {
        let path = audit::log_path(&dir, &g.grant_id);
        // Before the log: a head read after it could be newer than what
        // was read.
        let head = store.audit_head(&g.grant_id).map_err(setup)?;
        let checked = match audit::check(&path, &g.grant_id) {
            Ok(c) => c,
            Err(e) => {
                out.problems
                    .push(format!("grant {}: audit log: {e}", g.grant_id));
                continue;
            }
        };
        if let Some(p) = &checked.problem {
            out.problems.push(format!(
                "grant {}: {p}; see `batonly grant audit {}`",
                g.grant_id, g.grant_id
            ));
        } else {
            for p in anchor_problems(&g, &checked.records, head.as_ref()) {
                out.problems.push(format!(
                    "grant {}: {p}; see `batonly grant audit {}`",
                    g.grant_id, g.grant_id
                ));
            }
        }
        let label = notices::peer_label(Some(data_dir), &g.requester);
        out.events
            .extend(checked.records.into_iter().filter_map(|r| match r.event {
                AuditEvent::CapHit {
                    task_id,
                    reason,
                    runtime_stopped,
                    runtime_may_continue,
                    limit,
                } => Some(CapEvent {
                    ts: r.ts,
                    task_id,
                    grant_id: g.grant_id.clone(),
                    peer: g.requester.clone(),
                    peer_label: label.clone(),
                    reason,
                    limit,
                    runtime_stopped,
                    runtime_may_continue,
                }),
                _ => None,
            }));
    }
    out.events.sort_by_key(|e| std::cmp::Reverse(e.ts));
    out.events.truncate(limit);
    Ok(out)
}

/// What the verified records of the connector audit file lack, given what
/// the task store holds: the last head the connector wrote (`head`). A
/// missing or empty file with a stored head was deleted or emptied; the
/// record at the head's `seq` must be the stored one (a longer file is
/// checked there too, so a rewrite from an earlier record on shows). No
/// stored head and no records: nothing was ever written. A file and head
/// rewritten together by someone who can write both go unnoticed.
#[must_use]
pub fn connector_anchor_problems(
    records: &[audit::AuditRecord],
    head: Option<&audit::AuditHead>,
) -> Vec<String> {
    let Some(h) = head else {
        return Vec::new();
    };
    if records.is_empty() {
        return vec![format!(
            "the file is missing or empty, but the connector wrote up to record {}: it was deleted or emptied",
            h.seq
        )];
    }
    match records.iter().find(|r| r.seq == h.seq) {
        Some(r) if r.hash == h.hash => Vec::new(),
        Some(_) => vec![format!(
            "record {} is not the one the connector wrote there: the file was rewritten from there on, or replaced",
            h.seq
        )],
        None => vec![format!(
            "the file ends at record {} but the connector wrote up to record {}: records were cut from the end, or it was replaced",
            records.last().map_or(0, |r| r.seq),
            h.seq
        )],
    }
}

/// What the verified records of a grant's log lack, given what the task
/// store holds: the grant, and the last head the connector wrote to the
/// log (`head`, read before the log; audit CN-08). The log must not be
/// missing or empty, must hold the `grant_issued` record of the stored
/// revision when the grant is active, and its `revocation` record when it
/// is revoked, and must hold the stored head's record. Each miss means
/// records were cut from the end, the log was deleted, replaced or
/// rewritten, or (briefly) a revocation is still being written. A log and
/// stored head rewritten together by someone who can write both still go
/// unnoticed.
#[must_use]
pub fn anchor_problems(
    grant: &Grant,
    records: &[audit::AuditRecord],
    head: Option<&audit::AuditHead>,
) -> Vec<String> {
    if records.is_empty() {
        return vec![format!(
            "the log is missing or empty, but grant {} (revision {}) is stored: it was deleted or emptied",
            grant.grant_id, grant.revision
        )];
    }
    let mut problems = Vec::new();
    if let Some(h) = head {
        match records.iter().find(|r| r.seq == h.seq) {
            Some(r) if r.hash == h.hash => {}
            Some(_) => problems.push(format!(
                "record {} is not the one the connector wrote there: the log was rewritten from there on, or replaced",
                h.seq
            )),
            None => problems.push(format!(
                "the log ends at record {} but the connector wrote up to record {}: records were cut from the end, or it was replaced",
                records.last().map_or(0, |r| r.seq),
                h.seq
            )),
        }
    }
    let found = match grant.status {
        GrantStatus::Active => records.iter().any(
            |r| matches!(r.event, AuditEvent::GrantIssued { revision, .. } if revision == grant.revision),
        ),
        GrantStatus::Revoked => records.iter().any(
            |r| matches!(r.event, AuditEvent::Revocation { revision, .. } if revision == grant.revision),
        ),
    };
    if found {
        return problems;
    }
    let what = match grant.status {
        GrantStatus::Active => "grant_issued",
        GrantStatus::Revoked => "revocation",
    };
    problems.push(format!(
        "no {what} record for the stored revision {}: records were cut from the end of the log, or it was replaced",
        grant.revision
    ));
    problems
}

/// The grant whose audit log `batonly grant audit` reads.
#[derive(Debug, Clone)]
pub struct AuditTarget {
    /// The grant (its stored revision).
    pub grant: Grant,
    /// Its log file.
    pub path: PathBuf,
    /// The last head the connector wrote to the log, as the task store
    /// holds it (audit CN-08), read before the log is.
    pub head: Option<audit::AuditHead>,
    /// The same device's other grants (earlier ones, revoked), whose logs
    /// are read by naming their grant ID.
    pub others: Vec<Uuid7>,
}

/// Find the grant `query` names: a grant ID, or a device (a paired
/// device's name, its device ID or the start of it; a device no longer
/// paired by its ID or the start of it). For a device, its active grant,
/// else its most recently issued one.
///
/// # Errors
///
/// No connector store, no such grant or device, or a device with no grant.
pub fn audit_target(data_dir: &Path, query: &str) -> Result<AuditTarget, DaemonError> {
    let q = query.trim();
    let store = open_store(data_dir)?.ok_or_else(|| {
        DaemonError::Setup(format!(
            "no connector task store in {}; has the connector run here?",
            connector_dir(data_dir).display()
        ))
    })?;
    let grants = store.grants().map_err(setup)?;
    let dir = audit_dir(data_dir);
    if let Ok(id) = q.parse::<Uuid7>() {
        return grants
            .into_iter()
            .find(|g| g.grant_id == id)
            .map(|grant| {
                Ok(AuditTarget {
                    path: audit::log_path(&dir, &grant.grant_id),
                    head: store.audit_head(&grant.grant_id).map_err(setup)?,
                    grant,
                    others: Vec::new(),
                })
            })
            .ok_or_else(|| {
                DaemonError::Grant(format!("no grant {id}; see `batonly grant list`"))
            })?;
    }
    let device = match DataDir::new(data_dir).find_peer(q) {
        Ok(p) => p.record.device_id,
        Err(not_paired) => {
            // An unpaired device keeps its (revoked) grants and their logs.
            let mut ids: Vec<&DeviceId> = grants
                .iter()
                .map(|g| &g.requester)
                .filter(|r| r.as_str() == q || (q.len() >= 4 && r.as_str().starts_with(q)))
                .collect();
            ids.sort();
            ids.dedup();
            match ids.as_slice() {
                [one] => (*one).clone(),
                [] => return Err(DaemonError::Grant(not_paired.to_string())),
                _ => {
                    return Err(DaemonError::Grant(format!(
                        "{q:?} matches more than one device; use more of its device ID"
                    )));
                }
            }
        }
    };
    let mut mine: Vec<Grant> = grants
        .into_iter()
        .filter(|g| g.requester == device)
        .collect();
    // The active one first, then the most recently issued.
    mine.sort_by(|a, b| {
        (b.status == GrantStatus::Active)
            .cmp(&(a.status == GrantStatus::Active))
            .then(b.issued_at.cmp(&a.issued_at))
    });
    let mut it = mine.into_iter();
    let grant = it.next().ok_or(DaemonError::NoGrant(device))?;
    Ok(AuditTarget {
        path: audit::log_path(&dir, &grant.grant_id),
        head: store.audit_head(&grant.grant_id).map_err(setup)?,
        grant,
        others: it.map(|g| g.grant_id).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditLog;

    const EXAMPLE: &str = include_str!("../../../../docs/protocol/examples/grant.valid.json");

    /// A data directory with the example grant (active) and an earlier,
    /// revoked grant for the same device, and an audit log for each.
    fn setup() -> (tempfile::TempDir, Grant, Grant) {
        let dir = tempfile::tempdir().unwrap();
        let cdir = connector_dir(dir.path());
        std::fs::create_dir_all(audit_dir(dir.path())).unwrap();
        let store = TaskStore::open(&cdir.join("tasks.sqlite")).unwrap();
        let current = Grant::from_json(EXAMPLE).unwrap();
        let mut old = current.clone();
        old.grant_id = "019a7a3e-3000-7000-8000-000000000009".parse().unwrap();
        old.status = GrantStatus::Revoked;
        old.issued_at = "2026-11-01T00:00:00Z".parse().unwrap();
        store.put_grant(&current).unwrap();
        store.put_grant(&old).unwrap();
        let t = |s: &str| s.parse::<Timestamp>().unwrap();
        let cap = |task: &str, reason, limit: Option<&str>| AuditEvent::CapHit {
            task_id: task.into(),
            reason,
            runtime_stopped: true,
            runtime_may_continue: false,
            limit: limit.map(str::to_owned),
        };
        let mut log = AuditLog::open(
            &audit::log_path(&audit_dir(dir.path()), &current.grant_id),
            &current.grant_id,
            None,
        )
        .unwrap();
        log.append(
            t("2026-11-15T10:00:00Z"),
            AuditEvent::GrantIssued {
                revision: 3,
                replaces: None,
                rotated_from: None,
                at: None,
            },
        )
        .unwrap();
        log.append(
            t("2026-11-15T11:00:00Z"),
            cap(
                "019a7a3e-0000-7000-8000-00000000aaaa",
                TaskReason::CapWallClock,
                Some("3600"),
            ),
        )
        .unwrap();
        log.append(
            t("2026-11-15T13:00:00Z"),
            cap(
                "019a7a3e-0000-7000-8000-00000000cccc",
                TaskReason::CapTurns,
                Some("40"),
            ),
        )
        .unwrap();
        let mut log = AuditLog::open(
            &audit::log_path(&audit_dir(dir.path()), &old.grant_id),
            &old.grant_id,
            None,
        )
        .unwrap();
        log.append(
            t("2026-11-15T12:00:00Z"),
            cap(
                "019a7a3e-0000-7000-8000-00000000bbbb",
                TaskReason::CapSpend,
                Some("0.50"),
            ),
        )
        .unwrap();
        log.append(
            t("2026-11-15T12:30:00Z"),
            AuditEvent::Revocation {
                revision: old.revision,
                reason: String::new(),
                canceled_tasks: Vec::new(),
                replaced_by: None,
            },
        )
        .unwrap();
        (dir, current, old)
    }

    #[test]
    fn cap_events_are_newest_first_across_grants() {
        let (dir, current, old) = setup();
        let ev = cap_events(dir.path(), 10).unwrap();
        assert!(ev.problems.is_empty(), "{:?}", ev.problems);
        let got: Vec<(&str, TaskReason, Option<&str>, &Uuid7)> = ev
            .events
            .iter()
            .map(|e| {
                (
                    notices::short_task(&e.task_id),
                    e.reason,
                    e.limit.as_deref(),
                    &e.grant_id,
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (
                    "00000000cccc",
                    TaskReason::CapTurns,
                    Some("40"),
                    &current.grant_id
                ),
                (
                    "00000000bbbb",
                    TaskReason::CapSpend,
                    Some("0.50"),
                    &old.grant_id
                ),
                (
                    "00000000aaaa",
                    TaskReason::CapWallClock,
                    Some("3600"),
                    &current.grant_id
                ),
            ]
        );
        assert_eq!(ev.events[0].peer, current.requester);
        assert_eq!(ev.events[0].peer_label, "ORzrGjr8…");
        assert_eq!(
            ev.events[2].line(),
            "2026-11-15T11:00:00Z  task …00000000aaaa from ORzrGjr8…: wall-clock cap (3600 s) [cap_wall_clock]"
        );
        assert_eq!(cap_events(dir.path(), 1).unwrap().events.len(), 1);
    }

    #[test]
    fn a_broken_log_is_reported_and_its_verified_records_kept() {
        let (dir, current, _) = setup();
        let path = audit::log_path(&audit_dir(dir.path()), &current.grant_id);
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        let edited = lines[2].replace("\"40\"", "\"400\"");
        lines[2] = &edited;
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        let ev = cap_events(dir.path(), 10).unwrap();
        assert_eq!(ev.problems.len(), 1);
        assert!(ev.problems[0].contains("line 3"), "{:?}", ev.problems);
        assert!(ev.problems[0].contains("batonly grant audit"));
        assert_eq!(ev.events.len(), 2, "the edited record is not listed");
    }

    #[test]
    fn the_stored_grant_anchors_the_log_partly() {
        let (dir, current, old) = setup();
        let path = |g: &Grant| audit::log_path(&audit_dir(dir.path()), &g.grant_id);
        let records = |g: &Grant| audit::check(&path(g), &g.grant_id).unwrap().records;
        assert_eq!(
            anchor_problems(&current, &records(&current), None),
            Vec::<String>::new()
        );
        assert_eq!(
            anchor_problems(&old, &records(&old), None),
            Vec::<String>::new()
        );
        // The revocation cut from the end of the revoked grant's log.
        let text = std::fs::read_to_string(path(&old)).unwrap();
        let first = text.lines().next().unwrap().to_owned() + "\n";
        std::fs::write(path(&old), first).unwrap();
        let p = anchor_problems(&old, &records(&old), None);
        assert!(p[0].contains("no revocation record"), "{p:?}");
        // A newer revision than the log's grant_issued.
        let mut newer = current.clone();
        newer.revision = 4;
        let p = anchor_problems(&newer, &records(&current), None);
        assert!(p[0].contains("no grant_issued record"), "{p:?}");
        // The whole file deleted.
        std::fs::remove_file(path(&current)).unwrap();
        let p = anchor_problems(&current, &records(&current), None);
        assert!(p[0].contains("missing or empty"), "{p:?}");
        let ev = cap_events(dir.path(), 10).unwrap();
        assert_eq!(ev.problems.len(), 2, "{:?}", ev.problems);
    }

    /// Audit CN-08: the head the task store keeps anchors the whole log.
    #[test]
    fn the_stored_head_anchors_the_log() {
        let (dir, current, _) = setup();
        let path = audit::log_path(&audit_dir(dir.path()), &current.grant_id);
        let full = audit::check(&path, &current.grant_id).unwrap().records;
        let last = full.last().unwrap();
        let head = audit::AuditHead {
            seq: last.seq,
            hash: last.hash.clone(),
        };
        assert_eq!(
            anchor_problems(&current, &full, Some(&head)),
            Vec::<String>::new()
        );
        // The last record cut: the grant_issued record is still there, so
        // only the stored head tells.
        assert_eq!(
            anchor_problems(&current, &full[..2], None),
            Vec::<String>::new()
        );
        let p = anchor_problems(&current, &full[..2], Some(&head));
        assert!(
            p[0].contains("ends at record 2") && p[0].contains("up to record 3"),
            "{p:?}"
        );
        // A record at the head's place with another hash.
        let other = audit::AuditHead {
            seq: 3,
            hash: "0".repeat(64),
        };
        let p = anchor_problems(&current, &full, Some(&other));
        assert!(p[0].contains("record 3 is not the one"), "{p:?}");
        // Through the store, as `batonly grant audit` and the activity view
        // read it.
        let store = TaskStore::open(&connector_dir(dir.path()).join("tasks.sqlite")).unwrap();
        store
            .set_audit_head(&current.grant_id, Some(&head))
            .unwrap();
        assert_eq!(
            store.audit_head(&current.grant_id).unwrap(),
            Some(head.clone())
        );
        let t = audit_target(dir.path(), current.grant_id.as_str()).unwrap();
        assert_eq!(t.head, Some(head));
        let text = std::fs::read_to_string(&path).unwrap();
        let kept: String = text.lines().take(2).flat_map(|l| [l, "\n"]).collect();
        std::fs::write(&path, kept).unwrap();
        let ev = cap_events(dir.path(), 10).unwrap();
        assert_eq!(ev.problems.len(), 1, "{:?}", ev.problems);
        assert!(
            ev.problems[0].contains("cut from the end"),
            "{:?}",
            ev.problems
        );
        store.set_audit_head(&current.grant_id, None).unwrap();
        assert_eq!(store.audit_head(&current.grant_id).unwrap(), None);
    }

    #[test]
    fn no_connector_store_means_no_events() {
        let dir = tempfile::tempdir().unwrap();
        let ev = cap_events(dir.path(), 10).unwrap();
        assert!(ev.events.is_empty() && ev.problems.is_empty());
        assert!(audit_target(dir.path(), "ORzr").is_err());
    }

    #[test]
    fn the_target_is_a_grant_id_or_a_devices_active_grant() {
        let (dir, current, old) = setup();
        let by_id = audit_target(dir.path(), old.grant_id.as_str()).unwrap();
        assert_eq!(by_id.grant.grant_id, old.grant_id);
        assert_eq!(by_id.others, Vec::<Uuid7>::new());
        // Not paired (no peer file): the device ID or its start still finds it.
        for q in [current.requester.as_str(), "ORzrGjr8"] {
            let t = audit_target(dir.path(), q).unwrap();
            assert_eq!(t.grant.grant_id, current.grant_id, "{q}");
            assert_eq!(t.others, std::slice::from_ref(&old.grant_id));
            assert_eq!(
                t.path,
                audit::log_path(&audit_dir(dir.path()), &current.grant_id)
            );
        }
        assert!(audit_target(dir.path(), "019a7a3e-3000-7000-8000-00000000ffff").is_err());
        assert!(audit_target(dir.path(), "nobody").is_err());
        assert!(
            audit_target(dir.path(), "ORz").is_err(),
            "too short a prefix"
        );
    }
}
