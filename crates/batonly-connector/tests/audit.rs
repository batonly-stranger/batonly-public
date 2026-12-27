//! Audit log: append, reopen, verify, export and tamper detection.

mod common;

use std::path::PathBuf;

use batonly_connector::audit::{
    self, AuditError, AuditEvent, AuditHead, AuditLog, GENESIS, log_path,
};
use batonly_connector::policy::{
    AdmissionContext, ApprovalOutcome, Decision, Mode3Context, admit, resolve_pending_approval,
};
use batonly_core::protocol::TaskReason;
use batonly_core::types::{Timestamp, Uuid7};
use common::{grant, now, offer, request, scratch};
use serde_json::Value;
use sha2::Digest as _;

fn gid() -> Uuid7 {
    grant().grant_id
}

/// A log with four records: issue, an admission, an approval, a revocation.
#[allow(clippy::many_single_char_names)]
fn write_log(name: &str) -> (PathBuf, AuditHead, common::Scratch) {
    let dir = scratch(name);
    let path = log_path(&dir, &gid());
    let mut log = AuditLog::open(&path, &gid(), None).unwrap();
    assert!(log.head().is_none());
    let g = grant();
    let o = offer();
    let ctx = AdmissionContext {
        now: now(),
        open_tasks: 0,
        offer: &o,
        own_device: false,
        mode3: Mode3Context::default(),
        starter: batonly_connector::starter::StarterContext::default(),
    };
    let r = request();
    let a = admit(Some(&g), &r, &ctx);
    let t = |s: i64| Timestamp::from_unix_seconds(1_796_083_200 + s);
    log.append(
        t(0),
        AuditEvent::GrantIssued {
            revision: 3,
            replaces: None,
            rotated_from: None,
            at: None,
        },
    )
    .unwrap();
    log.append(t(1), AuditEvent::admission(&r, &a, "msg-1", Some("task-1")))
        .unwrap();
    let deadline = now().plus_seconds(3600);
    let ap = resolve_pending_approval(Some(&g), &r, &ctx, ApprovalOutcome::Denied, deadline);
    log.append(
        t(2),
        AuditEvent::approval("task-1", ApprovalOutcome::Denied, &ap),
    )
    .unwrap();
    let head = log
        .append(
            t(3),
            AuditEvent::Revocation {
                revision: 4,
                reason: "done".into(),
                canceled_tasks: vec!["task-1".into()],
                replaced_by: None,
            },
        )
        .unwrap();
    assert_eq!(log.head(), Some(&head));
    (path, head, dir)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn lines(path: &PathBuf) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(String::from)
        .collect()
}

fn write_lines(path: &PathBuf, lines: &[String]) {
    let mut text = lines.join("\n");
    text.push('\n');
    std::fs::write(path, text).unwrap();
}

#[test]
fn records_chain_and_verify() {
    let (path, head, _dir) = write_log("chain");
    assert_eq!(
        path.file_name().unwrap(),
        "019a7a3e-4000-7000-8000-000000000001.jsonl"
    );
    let records = audit::verify(&path, &gid(), Some(&head)).unwrap();
    assert_eq!(records.len(), 4);
    assert_eq!(head.seq, 4);
    assert_eq!(records[0].prev, GENESIS);
    for w in records.windows(2) {
        assert_eq!(w[1].prev, w[0].hash);
        assert_eq!(w[1].seq, w[0].seq + 1);
    }
    assert_eq!(records[3].hash, head.hash);
    let AuditEvent::Approval { reason, .. } = &records[2].event else {
        panic!()
    };
    assert_eq!(*reason, Some(TaskReason::ApprovalDenied));
    // The record format: kind and fields at the top level.
    let first: Value = serde_json::from_str(&lines(&path)[1]).unwrap();
    assert_eq!(first["kind"], "admission");
    assert_eq!(first["outcome"], "admitted");
    assert_eq!(first["mode"], 2);
    assert_eq!(first["ts"], "2026-12-01T00:00:01Z");
}

#[test]
fn reopen_continues_the_chain() {
    let (path, head, _dir) = write_log("reopen");
    let mut log = AuditLog::open(&path, &gid(), Some(&head)).unwrap();
    assert_eq!(log.head(), Some(&head));
    let next = log
        .append(
            now(),
            AuditEvent::GrantIssued {
                revision: 5,
                replaces: None,
                rotated_from: None,
                at: None,
            },
        )
        .unwrap();
    assert_eq!(next.seq, 5);
    let records = audit::verify(&path, &gid(), Some(&next)).unwrap();
    assert_eq!(records[4].prev, head.hash);
    // The old anchor still matches the record at its seq.
    audit::verify(&path, &gid(), Some(&head)).unwrap();
}

#[test]
fn missing_file_is_an_empty_log() {
    let dir = scratch("missing");
    let path = log_path(&dir, &gid());
    assert_eq!(audit::verify(&path, &gid(), None).unwrap().len(), 0);
    let anchor = AuditHead {
        seq: 1,
        hash: GENESIS.into(),
    };
    assert!(matches!(
        audit::verify(&path, &gid(), Some(&anchor)),
        Err(AuditError::Truncated {
            anchor: 1,
            found: 0
        })
    ));
}

#[test]
fn edited_record_is_detected() {
    let (path, _, _dir) = write_log("edit");
    let mut l = lines(&path);
    l[1] = l[1].replace("\"admitted\"", "\"rejected\"");
    write_lines(&path, &l);
    assert!(matches!(
        audit::verify(&path, &gid(), None),
        Err(AuditError::HashMismatch { line: 2 })
    ));
}

#[test]
fn edited_record_with_recomputed_hash_breaks_the_chain() {
    let (path, _, _dir) = write_log("rehash");
    let mut l = lines(&path);
    // Rewrite record 2 with a fresh, self-consistent hash: record 3's prev no longer matches.
    let mut v: Value = serde_json::from_str(&l[1]).unwrap();
    v["outcome"] = "rejected".into();
    v.as_object_mut().unwrap().remove("hash");
    let bytes = batonly_core::jcs::to_vec(&v).unwrap();
    let hash = hex(&sha2::Sha256::digest(&bytes));
    v["hash"] = hash.into();
    l[1] = serde_json::to_string(&v).unwrap();
    write_lines(&path, &l);
    assert!(matches!(
        audit::verify(&path, &gid(), None),
        Err(AuditError::BrokenChain { line: 3 })
    ));
}

#[test]
fn deleted_reordered_and_inserted_records_are_detected() {
    let (path, _, _dir) = write_log("delete");
    let orig = lines(&path);

    let mut l = orig.clone();
    l.remove(1);
    write_lines(&path, &l);
    assert!(matches!(
        audit::verify(&path, &gid(), None),
        Err(AuditError::Sequence {
            line: 2,
            expected: 2,
            found: 3
        })
    ));

    let mut l = orig.clone();
    l.swap(1, 2);
    write_lines(&path, &l);
    assert!(matches!(
        audit::verify(&path, &gid(), None),
        Err(AuditError::Sequence { line: 2, .. })
    ));

    let mut l = orig;
    let dup = l[1].clone();
    l.insert(2, dup);
    write_lines(&path, &l);
    assert!(matches!(
        audit::verify(&path, &gid(), None),
        Err(AuditError::Sequence { line: 3, .. })
    ));
}

#[test]
fn truncation_is_detected_with_the_anchor() {
    let (path, head, _dir) = write_log("truncate");
    let mut l = lines(&path);
    l.pop();
    write_lines(&path, &l);
    // Without the anchor a shorter chain is valid; with it, it is not.
    assert_eq!(audit::verify(&path, &gid(), None).unwrap().len(), 3);
    assert!(matches!(
        audit::verify(&path, &gid(), Some(&head)),
        Err(AuditError::Truncated {
            anchor: 4,
            found: 3
        })
    ));
    assert!(AuditLog::open(&path, &gid(), Some(&head)).is_err());
}

/// Review of #85, H1: a peer-chosen `grant_revision` beyond 2^53 − 1 has no
/// canonical form. Admission rejects the task, and logging that decision
/// returns an error instead of panicking; the log is untouched and usable.
#[test]
fn unhashable_event_is_an_error_not_a_panic() {
    let (path, head, _dir) = write_log("unhashable");
    let before = std::fs::read(&path).unwrap();
    let mut log = AuditLog::open(&path, &gid(), Some(&head)).unwrap();
    let g = grant();
    let o = offer();
    let ctx = AdmissionContext {
        now: now(),
        open_tasks: 0,
        offer: &o,
        own_device: false,
        mode3: Mode3Context::default(),
        starter: batonly_connector::starter::StarterContext::default(),
    };
    let mut r = request();
    r.grant_revision = 1 << 60;
    let a = admit(Some(&g), &r, &ctx);
    assert!(matches!(
        a.decision,
        Decision::Reject {
            reason: TaskReason::GrantUnknown,
            ..
        }
    ));
    // Bad params: the caller answers -32602 and logs no admission.
    assert_eq!(
        a.invalid_params.map(|e| e.code),
        Some(batonly_core::protocol::JSONRPC_INVALID_PARAMS)
    );
    // Logging it anyway is an error, not a panic.
    let a = admit(Some(&g), &r, &ctx);
    let err = log
        .append(now(), AuditEvent::admission(&r, &a, "msg-big", None))
        .unwrap_err();
    assert!(matches!(err, AuditError::Canonical(_)), "{err}");
    assert_eq!(log.head(), Some(&head));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let next = log
        .append(
            now(),
            AuditEvent::GrantIssued {
                revision: 4,
                replaces: None,
                rotated_from: None,
                at: None,
            },
        )
        .unwrap();
    assert_eq!(next.seq, head.seq + 1);
    drop(log);
    audit::verify(&path, &gid(), Some(&next)).unwrap();
}

/// Review of #85, L3: two handles must not both append and fork the chain.
#[test]
fn second_writer_is_locked_out() {
    let (path, head, _dir) = write_log("lock");
    let log = AuditLog::open(&path, &gid(), Some(&head)).unwrap();
    assert!(matches!(
        AuditLog::open(&path, &gid(), Some(&head)),
        Err(AuditError::Locked)
    ));
    drop(log);
    AuditLog::open(&path, &gid(), Some(&head)).unwrap();
}

/// #920: a lock that is let go within the wait (as a forked child's copy is,
/// at its exec) does not fail the open.
///
/// The holder thread is running before the open starts, and lets go 20 ms
/// after it is told the open is starting. A loaded runner can still wake it
/// only after the whole wait has run out (train 68, Windows): such a try
/// proves nothing, so it is run again. `Locked` after a let-go inside the
/// wait fails the test.
#[test]
fn a_lock_let_go_within_the_wait_is_taken() {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    // `LOCK_WAIT` in src/audit.rs.
    const WAIT: Duration = Duration::from_millis(250);
    for attempt in 0..5 {
        let (path, head, _dir) = write_log(&format!("lock-brief-{attempt}"));
        let log = AuditLog::open(&path, &gid(), Some(&head)).unwrap();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (go_tx, go_rx) = mpsc::channel();
        let holder = std::thread::spawn(move || {
            ready_tx.send(()).unwrap();
            go_rx.recv().unwrap();
            std::thread::sleep(Duration::from_millis(20));
            drop(log);
            Instant::now()
        });
        ready_rx.recv().unwrap();
        let started = Instant::now();
        go_tx.send(()).unwrap();
        let opened = AuditLog::open(&path, &gid(), Some(&head));
        let let_go = holder.join().unwrap().duration_since(started);
        match opened {
            Ok(_) => return,
            Err(AuditError::Locked) if let_go >= WAIT => {}
            Err(e) => panic!("let go after {let_go:?}, inside the wait: {e:?}"),
        }
    }
    panic!("the holder let go only after the wait, on every try");
}

/// #920: a lock held past the wait is still `Locked`, in a bounded time.
#[test]
fn a_lock_held_past_the_wait_is_still_locked() {
    let (path, head, _dir) = write_log("lock-held");
    let _log = AuditLog::open(&path, &gid(), Some(&head)).unwrap();
    let t = std::time::Instant::now();
    assert!(matches!(
        AuditLog::open(&path, &gid(), Some(&head)),
        Err(AuditError::Locked)
    ));
    assert!(t.elapsed() < std::time::Duration::from_secs(30));
}

#[test]
fn replaced_tail_is_detected_with_the_anchor() {
    let (path, head, _dir) = write_log("replace-tail");
    let mut l = lines(&path);
    l.pop();
    write_lines(&path, &l);
    // Append a different record 4 in place of the dropped one.
    let mut log = AuditLog::open(&path, &gid(), None).unwrap();
    log.append(
        now(),
        AuditEvent::GrantIssued {
            revision: 9,
            replaces: None,
            rotated_from: None,
            at: None,
        },
    )
    .unwrap();
    assert!(matches!(
        audit::verify(&path, &gid(), Some(&head)),
        Err(AuditError::AnchorMismatch { seq: 4 })
    ));
}

#[test]
fn torn_last_line_is_detected() {
    let (path, head, _dir) = write_log("torn");
    let text = std::fs::read_to_string(&path).unwrap();
    let torn = &text[..text.len() - 10];
    std::fs::write(&path, torn).unwrap();
    // The text check is strict.
    assert!(matches!(
        audit::verify_str(torn, &gid(), None),
        Err(AuditError::IncompleteLastLine)
    ));
    // Verify and export read the file as open does: the torn line is left
    // out, and the anchor catches the lost record.
    assert_eq!(audit::verify(&path, &gid(), None).unwrap().len(), 3);
    assert!(matches!(
        audit::verify(&path, &gid(), Some(&head)),
        Err(AuditError::Truncated {
            anchor: 4,
            found: 3
        })
    ));
    let mut out = Vec::new();
    audit::export(&path, &gid(), None, &mut out).unwrap();
    assert!(out.ends_with(b"\n"));
    assert_eq!(
        audit::verify_str(std::str::from_utf8(&out).unwrap(), &gid(), None)
            .unwrap()
            .len(),
        3
    );
}

/// Review of #85, L3: opening a log whose last write was torn cuts the torn
/// line off and carries on from the last complete record; with an anchor at
/// that record it verifies, with an anchor at the torn one it does not.
#[test]
fn open_recovers_from_a_torn_last_line() {
    let (path, head, _dir) = write_log("torn-recover");
    let complete = std::fs::read(&path).unwrap();
    let records = audit::verify(&path, &gid(), None).unwrap();
    let third = AuditHead {
        seq: 3,
        hash: records[2].hash.clone(),
    };
    // A crash while writing record 5: half a line after record 4.
    let mut torn = complete.clone();
    torn.extend_from_slice(b"{\"v\":1,\"seq\":5,\"ts\":");
    std::fs::write(&path, &torn).unwrap();
    let mut log = AuditLog::open(&path, &gid(), Some(&head)).unwrap();
    assert_eq!(log.head(), Some(&head));
    assert_eq!(std::fs::read(&path).unwrap(), complete);
    let next = log
        .append(
            now(),
            AuditEvent::GrantIssued {
                revision: 5,
                replaces: None,
                rotated_from: None,
                at: None,
            },
        )
        .unwrap();
    assert_eq!(next.seq, 5);
    drop(log);
    audit::verify(&path, &gid(), Some(&next)).unwrap();

    // Record 4 torn: the log falls back to record 3, which the anchor at 4 refuses.
    let mut cut = complete.clone();
    cut.truncate(complete.len() - 10);
    std::fs::write(&path, &cut).unwrap();
    assert!(matches!(
        AuditLog::open(&path, &gid(), Some(&head)),
        Err(AuditError::Truncated {
            anchor: 4,
            found: 3
        })
    ));
    // Nothing was cut when verification failed.
    assert_eq!(std::fs::read(&path).unwrap(), cut);
    let log = AuditLog::open(&path, &gid(), Some(&third)).unwrap();
    assert_eq!(log.head(), Some(&third));
}

#[test]
fn another_grants_log_is_rejected() {
    let (path, _, _dir) = write_log("wrong-grant");
    let other: Uuid7 = "019a7a3e-4000-7000-8000-000000000002".parse().unwrap();
    assert!(matches!(
        audit::verify(&path, &other, None),
        Err(AuditError::WrongGrant { line: 1 })
    ));
}

#[test]
fn garbage_line_is_malformed() {
    let (path, _, _dir) = write_log("garbage");
    let mut l = lines(&path);
    l.push("{\"not\": \"a record\"}".into());
    write_lines(&path, &l);
    assert!(matches!(
        audit::verify(&path, &gid(), None),
        Err(AuditError::Malformed { line: 5, .. })
    ));
}

#[test]
fn export_copies_a_verified_log() {
    let (path, head, _dir) = write_log("export");
    let mut out = Vec::new();
    let exported = audit::export(&path, &gid(), Some(&head), &mut out).unwrap();
    assert_eq!(exported, Some(head.clone()));
    assert_eq!(out, std::fs::read(&path).unwrap());
    // The export verifies on its own.
    let text = String::from_utf8(out).unwrap();
    assert_eq!(
        audit::verify_str(&text, &gid(), Some(&head)).unwrap().len(),
        4
    );

    // A tampered log is not exported.
    let mut l = lines(&path);
    l[0] = l[0].replace("\"revision\":3", "\"revision\":2");
    write_lines(&path, &l);
    let mut out = Vec::new();
    assert!(audit::export(&path, &gid(), None, &mut out).is_err());
    assert_eq!(out.len(), 0);
}

/// An edit to one line of a log.
type Edit = fn(&str) -> String;

/// The hash covers the record's canonical JSON, so these edits keep every
/// hash; `check` (B's view) wants the very line the connector wrote.
#[test]
fn check_refuses_lines_not_as_the_connector_wrote_them() {
    let (path, _, _dir) = write_log("canonical");
    let original = lines(&path);
    let edits: [(&str, Edit); 4] = [
        ("whitespace", |l| l.replacen(',', ", ", 1)),
        ("a duplicate key, the parser keeping the last", |l| {
            l.replacen('{', "{\"seq\":99,", 1)
        }),
        ("an escaped character", |l| {
            l.replacen("\"v\"", "\"\\u0076\"", 1)
        }),
        ("a line ending", |l| format!("{l}\r")),
    ];
    for (what, edit) in edits {
        let mut l = original.clone();
        l[1] = edit(&l[1]);
        write_lines(&path, &l);
        // The connector's own reading still accepts it ...
        assert_eq!(
            audit::verify(&path, &gid(), None).unwrap().len(),
            4,
            "{what}"
        );
        // ... B's check does not.
        let c = audit::check(&path, &gid()).unwrap();
        assert!(
            matches!(c.problem, Some(AuditError::NotCanonical { line: 2 })),
            "{what}: {:?}",
            c.problem
        );
        assert_eq!(c.records.len(), 1, "{what}");
    }
}

#[test]
fn check_returns_the_records_before_the_first_broken_link() {
    let (path, head, _dir) = write_log("check");
    let c = audit::check(&path, &gid()).unwrap();
    assert!(c.problem.is_none() && !c.torn_tail);
    assert_eq!(c.records.len(), 4);
    assert_eq!(c.head(), Some(head));

    // Record 3 edited: records 1 and 2 still verify, the problem is line 3.
    let mut l = lines(&path);
    l[2] = l[2].replace("\"denied\"", "\"approved\"");
    write_lines(&path, &l);
    let c = audit::check(&path, &gid()).unwrap();
    assert_eq!(c.records.len(), 2);
    assert!(matches!(
        c.problem,
        Some(AuditError::HashMismatch { line: 3 })
    ));
    assert_eq!(c.head().unwrap().seq, 2);

    // Bytes that are not UTF-8 are a broken line, not an unreadable file.
    let mut bytes = std::fs::read(&path).unwrap();
    let second = bytes.iter().position(|&b| b == b'\n').unwrap() + 2;
    bytes[second] = 0xff;
    std::fs::write(&path, &bytes).unwrap();
    let c = audit::check(&path, &gid()).unwrap();
    assert_eq!(c.records.len(), 1);
    assert!(matches!(
        c.problem,
        Some(AuditError::Malformed { line: 2, .. } | AuditError::HashMismatch { line: 2 })
    ));

    // A torn last line is reported, not a problem; a missing file is empty.
    let (path, _, _dir) = write_log("check-torn");
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    std::io::Write::write_all(&mut f, b"{\"v\":1,\"seq\":5").unwrap();
    let c = audit::check(&path, &gid()).unwrap();
    assert!(c.torn_tail && c.problem.is_none());
    assert_eq!(c.records.len(), 4);
    let c = audit::check(&path.with_extension("missing"), &gid()).unwrap();
    assert!(c.records.is_empty() && c.problem.is_none() && !c.torn_tail);
}

#[test]
fn cap_hits_carry_the_cap_value_and_old_records_still_verify() {
    let dir = scratch("cap-limit");
    let path = log_path(&dir, &gid());
    let mut log = AuditLog::open(&path, &gid(), None).unwrap();
    let t = Timestamp::from_unix_seconds(1_796_083_200);
    log.append(
        t,
        AuditEvent::CapHit {
            task_id: "task-1".into(),
            reason: TaskReason::CapSpend,
            runtime_stopped: true,
            runtime_may_continue: false,
            limit: Some("0.50".into()),
        },
    )
    .unwrap();
    // As a record from before `limit` existed: no such member.
    log.append(
        t,
        AuditEvent::CapHit {
            task_id: "task-2".into(),
            reason: TaskReason::KeyExpired,
            runtime_stopped: true,
            runtime_may_continue: false,
            limit: None,
        },
    )
    .unwrap();
    drop(log);
    let l = lines(&path);
    assert!(l[0].contains("\"limit\":\"0.50\""), "{}", l[0]);
    assert!(!l[1].contains("limit"), "{}", l[1]);
    assert_eq!(audit::verify(&path, &gid(), None).unwrap().len(), 2);
}
