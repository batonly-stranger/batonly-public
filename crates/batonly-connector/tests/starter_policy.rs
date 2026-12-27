//! 12q: the policy rules for starter tasks (starter-tasks.md § 4.2, rules 3
//! to 6s): who is a candidate, the caps, the credential, the allowance and
//! B's side, and the re-check stages.

mod common;

use batonly_connector::policy::{
    AdmissionContext, AgentOffer, ApprovalOutcome, Decision, Mode3Context, TaskRequest, admit,
    recheck_after_wait, resolve_pending_approval,
};
use batonly_connector::starter::StarterContext;
use batonly_core::grant::{AgentStarter, Caps, Grant};
use batonly_core::protocol::{JSONRPC_INVALID_PARAMS, TaskReason};
use batonly_core::types::Mode;
use common::{grant, now, offer, request};

/// B's side ready, 3 units left.
fn ready() -> StarterContext {
    StarterContext {
        configured: true,
        paused: false,
        key_failed: false,
        day_fits: true,
        churn_wait: false,
        remaining: 3,
        stored: false,
    }
}

fn ctx(offer: &AgentOffer, starter: StarterContext) -> AdmissionContext<'_> {
    AdmissionContext {
        now: now(),
        open_tasks: 0,
        offer,
        own_device: false,
        mode3: Mode3Context::default(),
        starter,
    }
}

/// The test grant with the agent on `modes` and `starter` 3 tasks of 0.25.
fn starter_grant(modes: &[Mode], tasks: u64) -> Grant {
    let mut g = grant();
    let a = &mut g.agents[0];
    a.modes = modes.to_vec();
    a.default_mode = modes[0];
    *a = a.clone().with_starter(Some(AgentStarter {
        tasks,
        spend_usd: "0.25".parse().unwrap(),
    }));
    g
}

/// A no-key Mode 1 request, as A sends a starter task.
fn mode1() -> TaskRequest {
    let mut r = request();
    r.mode = Mode::BHosts;
    r.caps = None;
    r.credential = None;
    r
}

fn reason(d: &Decision) -> Option<TaskReason> {
    match d {
        Decision::Reject { reason, .. } => Some(*reason),
        _ => None,
    }
}

fn caps_of(d: Decision) -> Caps {
    match d {
        Decision::Admit { effective_caps } | Decision::NeedsApproval { effective_caps, .. } => {
            effective_caps
        }
        Decision::Reject { reason, detail } => panic!("{reason:?} {detail}"),
    }
}

#[test]
fn a_candidate_is_admitted_with_the_unit_to_reserve() {
    let g = starter_grant(&[Mode::APaysTokens], 3);
    let o = offer();
    let a = admit(Some(&g), &mode1(), &ctx(&o, ready()));
    assert!(a.invalid_params.is_none());
    let sg = a.starter.clone().expect("a starter admission");
    assert_eq!((sg.of, sg.cap_usd.to_string().as_str()), (3, "0.25"));
    let caps = caps_of(a.decision);
    // The agent's starter spend, not the grant's $2.00; turns and wall clock
    // as for any task.
    assert_eq!(caps.spend_usd.unwrap().to_string(), "0.25");
    assert_eq!(caps.wall_clock_s, Some(3600));
    assert_eq!(caps.turns, Some(400));
}

#[test]
fn only_a_mode_1_task_on_a_starter_agent_with_mode_2_offered_is_a_candidate() {
    let o = offer();
    // (grant modes, starter tasks) -> is a candidate (reserves a unit).
    let cases: [(&[Mode], u64, bool); 7] = [
        (&[Mode::APaysTokens], 3, true),
        (&[Mode::APaysTokens, Mode::AHostsExecution], 3, true),
        (&[Mode::BHosts], 3, false),
        (&[Mode::BHosts, Mode::AHostsExecution], 3, false),
        (&[Mode::AHostsExecution], 3, false),
        (&[Mode::BHosts, Mode::APaysTokens], 3, false),
        (&[Mode::APaysTokens], 0, false),
    ];
    for (modes, tasks, candidate) in cases {
        let g = starter_grant(modes, tasks);
        let a = admit(Some(&g), &mode1(), &ctx(&o, ready()));
        assert_eq!(a.starter.is_some(), candidate, "{modes:?} {tasks}");
        if !candidate && !modes.contains(&Mode::BHosts) {
            // Any other no-grant Mode 1 task keeps `mode_not_allowed`.
            assert_eq!(reason(&a.decision), Some(TaskReason::ModeNotAllowed));
        }
    }
    // The connector must be able to run Mode 2: with no Mode 2 offered a
    // candidate is a plain Mode 1 task, `mode_not_allowed`.
    let g = starter_grant(&[Mode::APaysTokens], 3);
    let mut only1 = offer();
    only1.modes = [Mode::BHosts].into_iter().collect();
    let a = admit(Some(&g), &mode1(), &ctx(&only1, ready()));
    assert_eq!(reason(&a.decision), Some(TaskReason::ModeNotAllowed));
    // Another mode on a starter agent is no candidate and is judged as ever.
    let a = admit(Some(&g), &request(), &ctx(&o, ready()));
    assert!(a.starter.is_none());
}

#[test]
fn a_skill_refusal_comes_first_and_reserves_nothing() {
    let g = starter_grant(&[Mode::APaysTokens], 3);
    let o = offer();
    let mut r = mode1();
    r.skill_id = Some("shell".into());
    let a = admit(Some(&g), &r, &ctx(&o, ready()));
    assert_eq!(reason(&a.decision), Some(TaskReason::SkillDenied));
    assert!(a.starter.is_none());
    r.skill_id = Some("no-such-skill".into());
    let a = admit(Some(&g), &r, &ctx(&o, StarterContext::default()));
    assert!(reason(&a.decision).is_some());
    assert_ne!(reason(&a.decision), Some(TaskReason::StarterUsedUp));
}

#[test]
fn caps_follow_rule_5() {
    let g = starter_grant(&[Mode::APaysTokens], 3);
    let o = offer();
    let with = |spend: Option<&str>, turns: Option<u64>, wall: Option<u64>| {
        let mut r = mode1();
        r.caps = Some(Caps {
            spend_usd: spend.map(|s| s.parse().unwrap()),
            wall_clock_s: wall,
            turns,
        });
        admit(Some(&g), &r, &ctx(&o, ready())).decision
    };
    // Lower than the starter spend: kept.
    assert_eq!(
        caps_of(with(Some("0.10"), None, None))
            .spend_usd
            .unwrap()
            .to_string(),
        "0.10"
    );
    // Equal: kept. Higher: refused, even though the grant's cap is $2.00.
    assert_eq!(
        caps_of(with(Some("0.25"), None, None))
            .spend_usd
            .unwrap()
            .to_string(),
        "0.25"
    );
    assert_eq!(
        reason(&with(Some("0.26"), None, None)),
        Some(TaskReason::CapsExceedGrant)
    );
    // Turns and wall clock against the grant as usual.
    assert_eq!(
        reason(&with(None, Some(401), None)),
        Some(TaskReason::CapsExceedGrant)
    );
    assert_eq!(
        reason(&with(None, None, Some(3601))),
        Some(TaskReason::CapsExceedGrant)
    );
    let c = caps_of(with(None, Some(10), Some(60)));
    assert_eq!((c.turns, c.wall_clock_s), (Some(10), Some(60)));
    // The Mode 1 offer's caps (`mode1_caps`) do not strip them: the starter
    // session is always priced.
    let mut stripped = offer();
    stripped.mode1_caps = batonly_connector::policy::Mode1Caps {
        spend: false,
        turns: false,
        friends: false,
    };
    let a = admit(Some(&g), &mode1(), &ctx(&stripped, ready()));
    let c = caps_of(a.decision);
    assert_eq!(c.spend_usd.unwrap().to_string(), "0.25");
    assert_eq!(c.turns, Some(400));
}

#[test]
fn a_credential_on_a_candidate_is_invalid_params() {
    let g = starter_grant(&[Mode::APaysTokens], 3);
    let o = offer();
    let mut r = mode1();
    r.credential = request().credential;
    let a = admit(Some(&g), &r, &ctx(&o, ready()));
    let bad = a.invalid_params.expect("invalid params");
    assert_eq!((bad.code, bad.reason), (JSONRPC_INVALID_PARAMS, None));
    assert!(a.starter.is_none());
    assert!(reason(&a.decision).is_some());
}

#[test]
fn rule_6s_orders_used_up_before_unavailable_and_reserves_nothing_on_refusal() {
    let g = starter_grant(&[Mode::APaysTokens], 3);
    let o = offer();
    let run = |c: StarterContext| admit(Some(&g), &mode1(), &ctx(&o, c));
    let r = |c| reason(&run(c).decision);
    assert_eq!(r(ready()), None);
    // Nothing left wins over every unavailable cause.
    let none_left = StarterContext {
        remaining: 0,
        ..StarterContext::default()
    };
    assert_eq!(r(none_left), Some(TaskReason::StarterUsedUp));
    assert_eq!(
        r(StarterContext {
            remaining: 0,
            ..ready()
        }),
        Some(TaskReason::StarterUsedUp)
    );
    for c in [
        StarterContext {
            configured: false,
            ..ready()
        },
        StarterContext {
            paused: true,
            ..ready()
        },
        StarterContext {
            key_failed: true,
            ..ready()
        },
        StarterContext {
            day_fits: false,
            ..ready()
        },
        StarterContext {
            churn_wait: true,
            ..ready()
        },
        // The default context: unconfigured.
        StarterContext {
            remaining: 3,
            ..StarterContext::default()
        },
    ] {
        let a = run(c);
        assert_eq!(
            reason(&a.decision),
            Some(TaskReason::StarterUnavailable),
            "{c:?}"
        );
        assert!(a.starter.is_none());
    }
}

#[test]
fn the_concurrency_check_comes_after_6s_and_a_refusal_there_reserves_nothing() {
    let g = starter_grant(&[Mode::APaysTokens], 3);
    let o = offer();
    // At the grant's concurrency limit.
    let mut c = ctx(&o, ready());
    c.open_tasks = g.concurrent_tasks;
    let a = admit(Some(&g), &mode1(), &c);
    assert_eq!(reason(&a.decision), Some(TaskReason::ConcurrencyLimit));
    assert!(a.starter.is_none());
    // Out of allowance beats the concurrency answer.
    c.starter.remaining = 0;
    assert_eq!(
        reason(&admit(Some(&g), &mode1(), &c).decision),
        Some(TaskReason::StarterUsedUp)
    );
}

#[test]
fn an_ask_skill_waits_for_b_with_the_unit() {
    let g = starter_grant(&[Mode::APaysTokens], 3);
    let o = offer();
    let mut r = mode1();
    r.skill_id = Some("send-email".into());
    let a = admit(Some(&g), &r, &ctx(&o, ready()));
    assert!(
        matches!(a.decision, Decision::NeedsApproval { .. }),
        "{a:?}"
    );
    assert!(a.starter.is_some());
}

#[test]
fn a_re_check_never_reserves_and_needs_the_stored_starter_block() {
    let g = starter_grant(&[Mode::APaysTokens], 3);
    // The connector offers Mode 2 only: a no-key Mode 1 task is no longer
    // allowed unless its record says it is a starter task.
    let mut o = offer();
    o.modes = [Mode::APaysTokens].into_iter().collect();
    let stored = StarterContext {
        stored: true,
        ..StarterContext::default()
    };
    let req = mode1();
    let deadline = now().plus_seconds(100);
    // Approved and waited, WITHOUT the stored block: mode_not_allowed.
    let a = resolve_pending_approval(
        Some(&g),
        &req,
        &ctx(&o, StarterContext::default()),
        ApprovalOutcome::Approved,
        deadline,
    );
    assert_eq!(reason(&a.decision), Some(TaskReason::ModeNotAllowed));
    let a = recheck_after_wait(Some(&g), &req, &ctx(&o, StarterContext::default()), false);
    assert_eq!(reason(&a.decision), Some(TaskReason::ModeNotAllowed));
    // With the stored block, the very state of `remaining: 0` and
    // `configured: false` is not asked again: no re-reservation, no new
    // refusal, and no starter info for the caller.
    let a = resolve_pending_approval(
        Some(&g),
        &req,
        &ctx(&o, stored),
        ApprovalOutcome::Approved,
        deadline,
    );
    assert!(matches!(a.decision, Decision::Admit { .. }), "{a:?}");
    assert!(a.starter.is_none());
    let a = recheck_after_wait(Some(&g), &req, &ctx(&o, stored), false);
    assert!(matches!(a.decision, Decision::Admit { .. }), "{a:?}");
    assert!(a.starter.is_none());
    // The caps are the starter's.
    assert_eq!(caps_of(a.decision).spend_usd.unwrap().to_string(), "0.25");
    // A grant that grew `starter` since does not turn a plain Mode 1 record
    // into a starter task (the grant is the starter one in every call above;
    // the record is what decides).
    // A record with the block, after the grant dropped `starter`: refused
    // before it runs, `starter_unavailable`.
    let mut dropped = grant();
    dropped.agents[0].modes = vec![Mode::APaysTokens];
    dropped.agents[0].default_mode = Mode::APaysTokens;
    let a = recheck_after_wait(Some(&dropped), &req, &ctx(&o, stored), false);
    assert_eq!(reason(&a.decision), Some(TaskReason::StarterUnavailable));
}

#[test]
fn the_automatic_resubmission_stage_is_never_a_starter_candidate() {
    let g = starter_grant(&[Mode::APaysTokens], 3);
    let o = offer();
    let a =
        batonly_connector::policy::admit_auto_resubmission(Some(&g), &mode1(), &ctx(&o, ready()));
    assert!(a.starter.is_none());
    assert_eq!(reason(&a.decision), Some(TaskReason::ModeNotAllowed));
}
