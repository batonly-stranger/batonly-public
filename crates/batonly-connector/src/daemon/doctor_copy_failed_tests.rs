//! #1811, acceptance line 2 (Tess, 16 Dec): `batonly connector doctor`
//! never shows a failed copy as a pass. "PASS  Copies: failed 1" read as a
//! pass; with a failed copy the counts line fails, and each failed copy has
//! a failing line that names the copy and the cause, with its fix, in the
//! words the block already had.

use super::{Answer, Check, CopiesFacts, Status, copies_checks};
use crate::instances::store::{CarriedSkills, InstanceRecord, InstanceState, Payer};
use crate::instances::{Failure, FailureCode, InstanceId, RequesterId};
use batonly_core::types::Timestamp;

fn copy(state: InstanceState) -> InstanceRecord {
    let mut r = InstanceRecord::creating(
        InstanceId::mint(),
        RequesterId::mint(),
        "research",
        "018f0000-0000-7000-8000-000000000001".parse().unwrap(),
        Payer::Provider,
        CarriedSkills::default(),
        Timestamp::from_unix_seconds(1_000),
    );
    r.state = state;
    r.op = None;
    r
}

fn failed(code: FailureCode, detail: Option<&str>) -> InstanceRecord {
    let mut r = copy(InstanceState::Failed);
    r.failed = Some(Failure {
        code,
        params: detail
            .map(|d| serde_json::Map::from_iter([("detail_code".to_owned(), serde_json::json!(d))]))
            .unwrap_or_default(),
    });
    r
}

fn checks(records: &[InstanceRecord]) -> Vec<Check> {
    copies_checks(&CopiesFacts {
        per_requester: true,
        records,
        max_instance_mb: 1024,
        min_free_disk_mb: 2048,
        free_disk_mb: Some(50_000),
        running: false,
        runtime: None,
        answer: Answer::Given,
        gateway_down: false,
    })
}

fn named<'a>(c: &'a [Check], name: &str) -> Vec<&'a Check> {
    c.iter().filter(|c| c.name == name).collect()
}

/// One failed copy beside a ready one: no "Copies" pass, and a failing
/// "Copy failed" line naming the copy, its code and its detail.
#[test]
fn a_failed_copy_fails_and_its_line_names_the_copy_and_the_cause() {
    let bad = failed(FailureCode::RuntimeVerifyFailed, Some("start_failed"));
    let id = bad.instance_id.as_str().to_owned();
    let c = checks(&[copy(InstanceState::Ready), bad]);
    let counts = named(&c, "Copies");
    assert_eq!(counts.len(), 1);
    assert_eq!(counts[0].status, Status::Fail, "{:?}", counts[0]);
    assert_eq!(counts[0].detail, "failed 1, ready 1");
    let line = named(&c, "Copy failed");
    assert_eq!(line.len(), 1);
    assert_eq!(line[0].status, Status::Fail);
    assert_eq!(
        line[0].detail,
        format!("{id}: runtime_verify_failed (start_failed); it serves nothing")
    );
    assert_eq!(
        line[0].fix,
        format!("`batonly-connector instance retry {id}`; the log says why it failed")
    );
}

/// Each failed copy has its own failing line; a cause that can't be named
/// says "unknown"; an `instance_full` copy keeps its own fix.
#[test]
fn every_failed_copy_has_its_own_failing_line() {
    let full = failed(FailureCode::InstanceFull, None);
    let none = {
        let mut r = copy(InstanceState::Failed);
        r.failed = None;
        r
    };
    let c = checks(&[full.clone(), none.clone()]);
    assert_eq!(named(&c, "Copies")[0].status, Status::Fail);
    let lines = named(&c, "Copy failed");
    assert_eq!(lines.len(), 2);
    assert!(lines.iter().all(|l| l.status == Status::Fail));
    let of = |id: &str| lines.iter().find(|l| l.detail.starts_with(id)).unwrap();
    let f = of(full.instance_id.as_str());
    assert!(f.detail.contains("instance_full"), "{f:?}");
    assert!(f.fix.contains("max_instance_mb"), "{f:?}");
    let u = of(none.instance_id.as_str());
    assert!(u.detail.contains(": unknown; it serves nothing"), "{u:?}");
}

/// Without a failed copy the counts line still passes, and there is no
/// "Copy failed" line.
#[test]
fn without_a_failed_copy_the_counts_line_passes() {
    let c = checks(&[copy(InstanceState::Ready), copy(InstanceState::Retained)]);
    assert_eq!(named(&c, "Copies")[0].status, Status::Pass);
    assert_eq!(named(&c, "Copy failed").len(), 0);
    assert_eq!(named(&checks(&[]), "Copies")[0].status, Status::Pass);
}
