//! The docs' code tables against the code's lists, no more, no less: a
//! code added on one side and not the other fails here.

const ERRORS: &str = include_str!("../../../../docs/protocol/errors.md");
const UI_CONTRACT: &str = include_str!("../../../../docs/dev/ui-contract.md");
const INSTANCES: &str = include_str!("../../../../docs/protocol/instances.md");
const CONNECTOR: &str = include_str!("../../../../docs/dev/connector.md");

/// The text of `doc` under the heading line `heading` (`## …` or `### …`),
/// up to the next heading of any level.
fn section<'a>(doc: &'a str, heading: &str) -> &'a str {
    let s = doc
        .split(&format!("\n{heading}\n"))
        .nth(1)
        .unwrap_or_else(|| panic!("the doc has {heading}"));
    s.split("\n#").next().unwrap_or(s)
}

/// The first table of `text` after the line that starts with `marker`.
fn table_after<'a>(text: &'a str, marker: &str) -> Vec<&'a str> {
    let after = text
        .split(&format!("\n{marker}"))
        .nth(1)
        .unwrap_or_else(|| panic!("the doc has {marker}"));
    after
        .lines()
        .skip(1)
        .map(str::trim_start)
        .skip_while(|l| !l.starts_with('|'))
        .take_while(|l| l.starts_with('|'))
        .collect()
}

/// Every backticked name in the first column of `lines` (table rows; a
/// cell may list several, "`a`, `b`"). Rows whose first cell starts with
/// no backtick (the header, a "reused" row) give none.
fn first_column<'a>(lines: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    lines
        .into_iter()
        .filter_map(|l| l.trim_start().strip_prefix("| "))
        .filter(|l| l.starts_with('`'))
        .filter_map(|l| l.split_once(" |").map(|(cell, _)| cell))
        .flat_map(|cell| cell.split('`').skip(1).step_by(2))
        .collect()
}

fn sorted<'a>(v: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    let mut v: Vec<&str> = v.into_iter().collect();
    v.sort_unstable();
    v
}

/// errors.md § Connector warnings: the `provider` values are
/// [`SubscriptionProvider::ALL`](crate::runtime::subscription::SubscriptionProvider::ALL).
#[test]
fn doc_tables_warning_providers_are_the_subscription_providers() {
    use crate::runtime::subscription::SubscriptionProvider;
    let s = section(ERRORS, "## Connector warnings (B only)");
    assert_eq!(
        sorted(first_column(table_after(s, "`provider` values"))),
        sorted(SubscriptionProvider::ALL.iter().map(|p| p.as_str()))
    );
}

/// errors.md § Starter tooling codes: the grant's starter codes, the
/// `starter.*` ops' codes and `lapsed`.
#[test]
fn doc_tables_starter_tooling_codes_are_the_starter_codes() {
    let s = section(ERRORS, "## Starter tooling codes (B only)");
    assert_eq!(
        sorted(first_column(s.lines())),
        sorted(
            super::config::starter_code::ALL
                .iter()
                .chain(super::starter_ctl::code::ALL)
                .chain([&super::commands::CODE_LAPSED])
                .copied()
        )
    );
}

/// errors.md § Connector doctor codes, with `subscription_login_warning`
/// from § Connector warnings, are [`super::doctor::CODES`], the only
/// codes a check reports.
#[test]
fn doc_tables_doctor_codes_are_the_checks_codes() {
    use crate::runtime::subscription::SUBSCRIPTION_LOGIN_WARNING;
    let s = section(ERRORS, "## Connector doctor codes (B only)");
    let warnings = first_column(section(ERRORS, "## Connector warnings (B only)").lines());
    assert!(warnings.contains(&SUBSCRIPTION_LOGIN_WARNING));
    assert_eq!(
        sorted(
            first_column(s.lines())
                .into_iter()
                .chain([SUBSCRIPTION_LOGIN_WARNING])
        ),
        sorted(super::doctor::CODES.iter().copied())
    );
}

/// errors.md § Config backup codes are the codes of every
/// [`BackupError`](crate::config_backup::BackupError) (a new variant stops
/// `every` compiling until it is listed).
#[test]
fn doc_tables_config_backup_codes_are_the_backup_errors() {
    use crate::config_backup::BackupError;
    fn every() -> Vec<BackupError> {
        let all = vec![
            BackupError::Io(String::new()),
            BackupError::NoSuch(String::new()),
            BackupError::Running,
            BackupError::ChangedSince(String::new()),
            BackupError::Unreadable(String::new(), String::new()),
            BackupError::BadRecord(String::new()),
        ];
        for e in &all {
            match e {
                BackupError::Io(_)
                | BackupError::NoSuch(_)
                | BackupError::Running
                | BackupError::ChangedSince(_)
                | BackupError::Unreadable(..)
                | BackupError::BadRecord(_) => {}
            }
        }
        all
    }
    let s = section(ERRORS, "## Config backup codes (B only, #393)");
    let errors = every();
    assert_eq!(
        sorted(first_column(s.lines())),
        sorted(errors.iter().map(BackupError::code))
    );
}

/// instances.md § 4.1: the states table is
/// [`InstanceState::ALL`](crate::instances::store::InstanceState::ALL),
/// the failure codes table
/// [`FailureCode::ALL`](crate::instances::store::FailureCode::ALL), and
/// the `ended.reason` values
/// [`EndReason::ALL`](crate::instances::store::EndReason::ALL).
#[test]
fn doc_tables_instance_states_failures_and_end_reasons() {
    use crate::instances::store::{EndReason, FailureCode, InstanceState};
    fn index(c: FailureCode) -> usize {
        match c {
            FailureCode::DiskLow => 0,
            FailureCode::InstanceFull => 1,
            FailureCode::RuntimeWriteFailed => 2,
            FailureCode::RuntimeVerifyFailed => 3,
            FailureCode::SkillCopyFailed => 4,
            FailureCode::SkillsChangedOutside => 5,
            FailureCode::GatewayStartFailed => 6,
        }
    }
    let s = section(INSTANCES, "### 4.1 States");
    assert_eq!(
        sorted(first_column(table_after(s, "| State |"))),
        sorted(InstanceState::ALL.iter().map(|st| st.as_str()))
    );
    let failures: Vec<String> = FailureCode::ALL
        .iter()
        .enumerate()
        .map(|(i, c)| {
            assert_eq!(index(*c), i);
            serde_json::to_value(c)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(
        sorted(first_column(table_after(s, "**Failure codes**"))),
        sorted(failures.iter().map(String::as_str))
    );
    let why = s
        .split("\n**Why a copy isn't serving**")
        .nth(1)
        .expect("§ 4.1 says why a copy isn't serving");
    let reasons = why
        .split("`reason` is ")
        .nth(1)
        .and_then(|r| r.split(" (§ 6.1)").next())
        .expect("the reasons are listed");
    assert_eq!(
        sorted(reasons.split('`').skip(1).step_by(2)),
        sorted(EndReason::ALL.iter().map(|r| r.as_str()))
    );
}

/// ui-contract.md § 5.4: the event types are the ones the log emits
/// ([`super::events::TYPES`]), `resync` (written by the reader, not the
/// log) and the instance events not built yet (#425's status slice).
#[test]
fn doc_tables_event_types_are_the_logs() {
    const NOT_BUILT: [&str; 3] = ["instance.*", "guards.changed", "instances.*"];
    let s = section(UI_CONTRACT, "### 5.4 Events");
    let rows = table_after(s, "| `type` | IDs | `data` | Mark |");
    let not_built = rows
        .iter()
        .find(|l| l.starts_with("| `instance.*`"))
        .expect("the instance events row");
    assert!(not_built.contains("NEW (with #425"), "{not_built}");
    assert_eq!(
        sorted(first_column(rows)),
        sorted(
            super::events::TYPES
                .iter()
                .copied()
                .chain(["resync"])
                .chain(NOT_BUILT)
        )
    );
}

/// ui-contract.md § 5.5's table of the queue ops' params is
/// [`QUEUE_OPS`](crate::control::server::QUEUE_OPS): the same ops, each
/// member named in its row, and "none" exactly for the ops that take none.
#[cfg(any(unix, windows))]
#[test]
fn doc_tables_queue_op_params_are_the_sockets() {
    use crate::control::server::QUEUE_OPS;
    let rows = table_after(UI_CONTRACT, "**Params of the queue ops");
    let documented = first_column(rows.iter().copied());
    assert_eq!(
        sorted(documented),
        sorted(QUEUE_OPS.iter().map(|(op, _)| *op))
    );
    for (op, members) in QUEUE_OPS {
        let row = rows
            .iter()
            .find(|l| first_column([**l]).contains(op))
            .unwrap_or_else(|| panic!("{op} has a row"));
        let params = row.split(" | ").nth(1).unwrap_or("");
        if members.is_empty() {
            assert!(params.starts_with("none"), "{op}: {params}");
        }
        for (m, _) in *members {
            assert!(params.contains(&format!("`{m}`")), "{op}: {m} in {params}");
        }
    }
}

/// connector.md's table of OpenClaw refusal codes (and `agent_id_reserved`)
/// is the set of the connector's refusal code constants.
#[test]
fn doc_tables_openclaw_refusal_codes_are_the_connectors() {
    use crate::lockdown::{AGENT_ID_RESERVED, OPENCLAW_SESSIONS_VISIBLE};
    use crate::runtime::openclaw::{
        OPENCLAW_CRON_TARGETS_SHARED_AGENT, OPENCLAW_HOOK_PACKS_INSTALLED,
        OPENCLAW_PLUGINS_INSTALLED, OPENCLAW_RESTART_ONCE_MORE, OPENCLAW_SKILLS_NOT_APPROVED,
        OPENCLAW_VERSION_REFUSED, OPENCLAW_VERSION_UNKNOWN, OPENCLAW_VERSION_UNREVIEWED,
    };
    let rows = table_after(CONNECTOR, "  **OpenClaw refusal codes.**");
    assert_eq!(
        sorted(first_column(rows)),
        sorted([
            OPENCLAW_VERSION_UNREVIEWED,
            OPENCLAW_VERSION_REFUSED,
            OPENCLAW_VERSION_UNKNOWN,
            OPENCLAW_CRON_TARGETS_SHARED_AGENT,
            OPENCLAW_HOOK_PACKS_INSTALLED,
            OPENCLAW_SKILLS_NOT_APPROVED,
            OPENCLAW_PLUGINS_INSTALLED,
            OPENCLAW_RESTART_ONCE_MORE,
            OPENCLAW_SESSIONS_VISIBLE,
            AGENT_ID_RESERVED,
        ])
    );
}

/// connector.md § Switching skills on: the bullets are sorted by their bold
/// label, in byte order, so two pull requests adding one add it at
/// different places (`scripts/docs/sort_rows.py` sorts them).
#[test]
fn doc_tables_the_skill_switch_bullets_are_sorted() {
    let s = section(CONNECTOR, "### Switching skills on (Phase 2D, C19)");
    let labels: Vec<&str> = s
        .lines()
        .skip_while(|l| !l.starts_with("- "))
        .take_while(|l| l.starts_with("- ") || l.starts_with("  "))
        .filter_map(|l| l.strip_prefix("- **"))
        .map(|l| l.split_once("**").map_or(l, |(label, _)| label))
        .collect();
    assert!(labels.len() > 2, "no bullets under Switching skills on");
    for pair in labels.windows(2) {
        assert!(
            pair[0] < pair[1],
            "connector.md § Switching skills on: put the bullet **{}** before **{}** \
             (byte order of the bold labels; python3 -I scripts/docs/sort_rows.py)",
            pair[1],
            pair[0]
        );
    }
}
