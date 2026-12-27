//! Checks A's app runs before sending, mirroring B's admission order
//! (`task-lifecycle.md § Admission`), so A sees the problem at once instead of
//! after a round trip. B's connector still decides; these are a courtesy.
//! A's own Mode 2 rules (the spend cap is A's, within the grant and A's key
//! ceiling) are enforced for every caller by the requester itself
//! (`requester::own_caps`); the same check here only answers sooner.
//!
//! Most refusals are English text; the ones the app words itself are a
//! code and its parameters ([`SendProblem`], [`spend_present`]).

use batonly_core::types::Usd;

use crate::backend::BackendError;
use crate::model::{AgentSummary, Caps, Mode3OwnDevice, SendTaskRequest, reason};
use crate::requester::{
    KeyCeiling, SPEND_OVER_CEILING, a_pays_mode, over_ceiling_message, over_ceiling_params,
};

/// Inline text limit (`envelope.md § Size limits`, admission step 8).
pub const MAX_INLINE_TEXT_BYTES: usize = 32 * 1024;

fn usd_text(u: Option<&Usd>) -> &str {
    u.map_or("?", Usd::as_str)
}

/// Why a send is refused before anything is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendProblem {
    /// English text, shown to A as it is.
    Text(String),
    /// English text, shown to A as it is, with a fixed name for the check
    /// that refused (`kind`): app.log names it, never the text (C53).
    Named { kind: &'static str, text: String },
    /// The spend cap is above A's own ceiling per key: the app gets
    /// `spend_over_ceiling {field, value, limit}`, the CLI the same words
    /// as the requester's refusal.
    SpendOverCeiling { value: Usd, limit: Usd },
    /// A Mode 3 send to a pair that is not own-device on both devices
    /// (mode3.md § 14.2): the app gets `mode3_needs_own_device {missing}`.
    Mode3NeedsOwnDevice(Mode3OwnDevice),
}

impl std::fmt::Display for SendProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text(s) | Self::Named { text: s, .. } => f.write_str(s),
            Self::SpendOverCeiling { value, limit } => {
                f.write_str(&over_ceiling_message(value, limit))
            }
            Self::Mode3NeedsOwnDevice(own) => f.write_str(
                reason::explain_for(reason::MODE3_NEEDS_OWN_DEVICE, &own.params())
                    .unwrap_or("Mode 3 only works between your own devices."),
            ),
        }
    }
}

impl SendProblem {
    /// The check that refused, by a fixed name (a coded problem's code):
    /// for a log line that names the cause without the text, which may
    /// carry a name (C53, #1454).
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Text(_) => "text",
            Self::Named { kind, .. } => kind,
            Self::SpendOverCeiling { .. } => SPEND_OVER_CEILING,
            Self::Mode3NeedsOwnDevice(_) => reason::MODE3_NEEDS_OWN_DEVICE,
        }
    }

    /// This problem with the name `kind` if it is plain text.
    fn named(self, kind: &'static str) -> Self {
        match self {
            Self::Text(text) => Self::Named { kind, text },
            p => p,
        }
    }
}

impl From<String> for SendProblem {
    fn from(s: String) -> Self {
        Self::Text(s)
    }
}

impl From<&str> for SendProblem {
    fn from(s: &str) -> Self {
        Self::Text(s.to_owned())
    }
}

impl From<SendProblem> for BackendError {
    fn from(p: SendProblem) -> Self {
        match p {
            SendProblem::Text(s) | SendProblem::Named { text: s, .. } => Self::Invalid(s),
            SendProblem::SpendOverCeiling { value, limit } => Self::Coded {
                code: SPEND_OVER_CEILING,
                params: over_ceiling_params(&value, &limit),
            },
            SendProblem::Mode3NeedsOwnDevice(own) => Self::Coded {
                code: reason::MODE3_NEEDS_OWN_DEVICE,
                params: own.params(),
            },
        }
    }
}

/// Check the requested caps against the agent's maximum caps and, for
/// Mode 2, A's own key ceiling.
///
/// # Errors
///
/// The first cap that is missing, zero or too high.
pub fn check_caps(
    caps: &Caps,
    max: &Caps,
    mode: u8,
    ceiling: &KeyCeiling,
) -> Result<(), SendProblem> {
    match &caps.spend_usd {
        Some(spend) if spend.picodollars() == 0 => return Err("spend cap must be above $0".into()),
        // Admission step 5: Modes 2 and 3 need a spend cap (`caps_missing`).
        None if a_pays_mode(mode) => {
            return Err(format!(
                "mode {mode} is paid by you, so it needs your own spend cap, above $0 (at least $0.000001)"
            )
            .into());
        }
        _ => {}
    }
    if caps.wall_clock_s == Some(0) || caps.turns == Some(0) {
        return Err("caps must be above 0".into());
    }
    // Admission step 5: within the grant (`caps_exceed_grant`).
    let over = caps.exceeding(max).first().copied();
    // A's own ceiling, after B's limit (the requester's order).
    if over.is_none()
        && a_pays_mode(mode)
        && let Some(spend) = caps.spend_usd.as_ref().filter(|s| **s > ceiling.spend_usd)
    {
        return Err(SendProblem::SpendOverCeiling {
            value: spend.clone(),
            limit: ceiling.spend_usd.clone(),
        });
    }
    let text = match over {
        Some("spend_usd") => format!(
            "spend cap ${} is above B's limit of ${}: set it to that or less",
            usd_text(caps.spend_usd.as_ref()),
            usd_text(max.spend_usd.as_ref())
        ),
        Some("wall_clock_s") => format!(
            "time cap of {} s is above B's limit of {} s: set it to that or less",
            caps.wall_clock_s.unwrap_or_default(),
            max.wall_clock_s.unwrap_or_default()
        ),
        Some(_) => format!(
            "turn cap of {} is above B's limit of {}: set it to that or less",
            caps.turns.unwrap_or_default(),
            max.turns.unwrap_or_default()
        ),
        None => return Ok(()),
    };
    Err(text.into())
}

/// A send in a mode A pays for must carry A's own spend cap: refused as
/// `spend_cap_missing {field, mode}`, a code the app words (checked before
/// the rest of [`check_send`], which says the same in words).
///
/// # Errors
///
/// `BackendError::Coded` `spend_cap_missing`.
pub fn spend_present(req: &SendTaskRequest) -> Result<(), crate::backend::BackendError> {
    if a_pays_mode(req.mode) && req.caps.spend_usd.is_none() {
        let mut params = serde_json::Map::new();
        params.insert("field".into(), "caps.spend_usd".into());
        params.insert("mode".into(), req.mode.into());
        return Err(crate::backend::BackendError::Coded {
            code: crate::requester::SPEND_CAP_MISSING,
            params,
        });
    }
    Ok(())
}

/// Validate a send request against the agent's offer.
///
/// # Errors
///
/// A message for A describing the first problem found.
pub fn check_send(
    agent: &AgentSummary,
    ceiling: &KeyCeiling,
    req: &SendTaskRequest,
) -> Result<(), String> {
    check_send_at(agent, ceiling, req, crate::clock::now_ms())
}

/// [`check_send`] as a [`SendProblem`], whose [`SendProblem::kind`] names
/// the check that refused (the app's backend logs it, C53).
///
/// # Errors
///
/// The first problem found.
pub fn send_problem(
    agent: &AgentSummary,
    ceiling: &KeyCeiling,
    req: &SendTaskRequest,
) -> Result<(), SendProblem> {
    send_problem_at(agent, ceiling, req, crate::clock::now_ms())
}

/// [`check_send`] for a backend: the same checks in the same order, with
/// the refusals the app words itself as a code and its parameters
/// (`spend_over_ceiling {field, value, limit}`) and the rest as text.
///
/// # Errors
///
/// `BackendError::Coded` or `BackendError::Invalid`, for the first
/// problem found.
pub fn check_send_coded(
    agent: &AgentSummary,
    ceiling: &KeyCeiling,
    req: &SendTaskRequest,
) -> Result<(), BackendError> {
    send_problem_at(agent, ceiling, req, crate::clock::now_ms()).map_err(BackendError::from)
}

/// [`check_send`] at a given time (milliseconds since the epoch).
///
/// # Errors
///
/// A message for A describing the first problem found.
pub fn check_send_at(
    agent: &AgentSummary,
    ceiling: &KeyCeiling,
    req: &SendTaskRequest,
    now_ms: u64,
) -> Result<(), String> {
    send_problem_at(agent, ceiling, req, now_ms).map_err(|p| p.to_string())
}

/// The first problem with a send at `now_ms`, if any.
fn send_problem_at(
    agent: &AgentSummary,
    ceiling: &KeyCeiling,
    req: &SendTaskRequest,
    now_ms: u64,
) -> Result<(), SendProblem> {
    if agent.unverified {
        return Err(SendProblem::from(format!(
            "{}'s safety code changed; compare the new code with them and confirm it before sending tasks",
            agent.peer_name
        )
        ).named("unverified"));
    }
    if agent
        .grant_expires_at_ms
        .is_some_and(|e| i64::try_from(now_ms).unwrap_or(i64::MAX) >= e)
    {
        return Err(SendProblem::from(format!(
            "{}'s grant to you has expired; ask them to renew it",
            agent.peer_name
        ))
        .named("grant_expired"));
    }
    // Mode 3 runs only between a person's own devices, whatever the grant
    // and the card list: both devices must have marked the pair. Checked
    // before anything is uploaded or a key is minted (the requester
    // checks again).
    if req.mode == 3
        && let Some(own) = agent.mode3_own_device.filter(|own| !own.both())
    {
        return Err(SendProblem::Mode3NeedsOwnDevice(own));
    }
    // A card's first pass carries the friend's words in its gaps: its notes,
    // the text, may be empty, as the requester (`Requester::send_task`) and
    // B's connector (card.md, C18) take it, and as the friend's page sends
    // it (C53, #1454).
    let first_pass = req.card.as_ref().is_some_and(|c| c.gaps.is_some());
    if req.prompt.trim().is_empty() && !first_pass {
        return Err(SendProblem::from("write what you want the agent to do").named("empty_prompt"));
    }
    if req.prompt.len() > MAX_INLINE_TEXT_BYTES {
        return Err(SendProblem::from(format!(
            "the message is {} KiB; the limit is 32 KiB. Attach long text as a file",
            req.prompt.len().div_ceil(1024)
        ))
        .named("prompt_too_long"));
    }
    if let Some(skill) = req
        .skill_id
        .as_ref()
        .filter(|id| !agent.skills.iter().any(|s| &s.id == *id))
    {
        return Err(SendProblem::from(format!(
            "{} doesn't offer the skill \"{skill}\": choose one it lists",
            agent.name
        ))
        .named("skill_not_offered"));
    }
    // A free task (starter-tasks.md § 5): Mode 1, no key, on an agent that
    // offers Mode 2 only and still has a free task for this device. Its
    // spend cap is the free-task limit, not the grant's.
    // With none left, the send still passes here, so that the requester
    // decides: it pays once if the user turned "use my key automatically"
    // on (the requester's starter send), and otherwise refuses with
    // `starter_used_up`. The caps are the free task's either way.
    let free = (req.mode == 1 && !agent.modes.contains(&1) && agent.modes.contains(&2))
        .then_some(agent.starter.as_ref())
        .flatten();
    if free.is_none() && !agent.modes.contains(&req.mode) {
        return Err(SendProblem::from(format!(
            "{} doesn't allow mode {}: choose a mode it lists",
            agent.name, req.mode
        ))
        .named("mode_not_allowed"));
    }
    // None left and files: the automatic paid send is text only, so the
    // requester would refuse after the upload; say so before it.
    if free.is_some_and(|s| s.remaining() == 0) && !req.attachments.is_empty() {
        return Err(SendProblem::from(format!(
            "you have used all of {}'s free tasks; send the text without files, or pay with your own key",
            agent.name
        )
        ).named("free_used_with_files"));
    }
    match free {
        Some(s) => {
            let mut max = agent.max_caps.clone();
            max.spend_usd = s.spend_usd.parse().ok();
            check_caps(&req.caps, &max, req.mode, ceiling).map_err(|p| p.named("caps"))?;
        }
        None => check_caps(&req.caps, &agent.max_caps, req.mode, ceiling)
            .map_err(|p| p.named("caps"))?,
    }
    if !req.attachments.is_empty() && !agent.accepts_files {
        return Err(SendProblem::from(format!(
            "{} doesn't accept files: send it without them",
            agent.name
        ))
        .named("files_not_accepted"));
    }
    if let Some(big) = req
        .attachments
        .iter()
        .find(|a| agent.max_file_bytes > 0 && a.size > agent.max_file_bytes)
    {
        return Err(SendProblem::from(format!(
            "{} is larger than B's limit of {} MiB",
            big.name,
            agent.max_file_bytes / (1024 * 1024)
        ))
        .named("file_too_large"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Attachment, Skill};

    pub(crate) fn usd(s: &str) -> Usd {
        s.parse().unwrap()
    }

    pub(crate) fn c() -> KeyCeiling {
        KeyCeiling::default()
    }

    /// `skills_dropped` is left out of the JSON at 0, reads 0 when missing,
    /// and survives a round trip when set.
    #[test]
    fn skills_dropped_is_optional_in_the_summary_json() {
        let mut v = serde_json::to_value(agent()).unwrap();
        assert!(v.get("skills_dropped").is_none(), "omitted at 0");
        let back: AgentSummary = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(back.skills_dropped, 0, "missing reads 0");
        let mut a = agent();
        a.skills_dropped = 3;
        v = serde_json::to_value(&a).unwrap();
        assert_eq!(v["skills_dropped"], 3);
        let back: AgentSummary = serde_json::from_value(v).unwrap();
        assert_eq!(back.skills_dropped, 3);
    }

    pub(crate) fn agent() -> AgentSummary {
        AgentSummary {
            key: "peer/research".into(),
            peer_name: "Sam".into(),
            agent_id: "research".into(),
            name: "Research assistant".into(),
            description: String::new(),
            runtime: None,
            skills: vec![Skill {
                id: "summarise".into(),
                name: "Summarise".into(),
                description: String::new(),
                needs_approval: false,
            }],
            skills_dropped: 0,
            modes: vec![1, 2],
            default_mode: 2,
            max_caps: Caps {
                spend_usd: Some(usd("2.00")),
                wall_clock_s: Some(3600),
                turns: Some(400),
            },
            grant_expires_at_ms: Some(2_000_000_000_000),
            accepts_files: true,
            max_file_bytes: 1024,
            plain_chat_limited_by: None,
            plain_chat: batonly_core::grant::SkillPolicy::Ask,
            cancel_stops_runtime: false,
            unverified: false,
            mode3_own_device: None,
            mode3: None,
            mode3_card_problem: None,
            isolation: crate::model::Isolation::Shared,
            retention: None,
            kept_until: None,
            conversation_epoch: None,
            starter: None,
            cards: Vec::new(),
            card_revision: 0,
        }
    }

    /// A Mode 3 send is refused, with a code that says which device has
    /// not marked the pair, unless both have: before the rest of the
    /// request is looked at, whatever the modes list says.
    #[test]
    fn a_mode3_send_needs_both_devices_to_have_marked_the_pair() {
        let mut a = agent();
        a.modes = vec![1, 2, 3];
        for (this_device, other_device, missing) in [
            (false, true, "this_device"),
            (true, false, "other_device"),
            (false, false, "both"),
        ] {
            a.mode3_own_device = Some(Mode3OwnDevice {
                this_device,
                other_device,
            });
            match check_send_coded(&a, &c(), &req(3, Some("1"))).unwrap_err() {
                BackendError::Coded { code, params } => {
                    assert_eq!(code, "mode3_needs_own_device");
                    assert_eq!(
                        serde_json::Value::Object(params),
                        serde_json::json!({"missing": missing})
                    );
                }
                e => panic!("{e:?}"),
            }
            // Even with nothing else right about the request.
            let mut bad = req(3, None);
            bad.prompt = String::new();
            assert!(matches!(
                check_send_coded(&a, &c(), &bad),
                Err(BackendError::Coded {
                    code: "mode3_needs_own_device",
                    ..
                })
            ));
            // The CLI's words name the device.
            let text = check_send(&a, &c(), &req(3, Some("1"))).unwrap_err();
            assert!(text.contains("own devices"), "{text}");
            // Modes 1 and 2 are untouched by the mark.
            assert_eq!(check_send(&a, &c(), &req(1, None)), Ok(()));
            assert_eq!(check_send(&a, &c(), &req(2, Some("1"))), Ok(()));
        }
        // Both marked: this check passes (the rest still applies).
        a.mode3_own_device = Some(Mode3OwnDevice {
            this_device: true,
            other_device: true,
        });
        assert_eq!(check_send(&a, &c(), &req(3, Some("1"))), Ok(()));
    }

    pub(crate) fn req(mode: u8, spend: Option<&str>) -> SendTaskRequest {
        SendTaskRequest {
            agent_key: "peer/research".into(),
            skill_id: Some("summarise".into()),
            mode,
            caps: Caps {
                spend_usd: spend.map(usd),
                wall_clock_s: Some(600),
                turns: None,
            },
            prompt: "Summarise this".into(),
            attachments: vec![],
            follow_up_of: None,
            notices_shown_ms: None,
            mode3: None,
            card: None,
        }
    }

    #[test]
    fn accepts_a_good_request() {
        assert_eq!(check_send(&agent(), &c(), &req(2, Some("0.50"))), Ok(()));
        assert_eq!(check_send(&agent(), &c(), &req(1, None)), Ok(()));
    }

    /// A free task (starter-tasks.md § 5): Mode 1 with no key on an
    /// agent that offers Mode 2 only, while a free task is left, within
    /// the free-task spend limit rather than the grant's.
    #[test]
    fn a_free_task_passes_while_one_is_left_within_the_free_limit() {
        let free = |used| {
            let mut a = agent();
            a.modes = vec![2];
            a.starter = Some(crate::model::StarterStatus {
                used,
                of: 3,
                spend_usd: "0.25".into(),
            });
            a
        };
        let ok = |a: &AgentSummary, spend: Option<&str>| check_send(a, &c(), &req(1, spend));
        assert_eq!(ok(&free(2), None), Ok(()));
        assert_eq!(ok(&free(2), Some("0.25")), Ok(()));
        // Above the free limit, though inside the grant's $2.00.
        assert!(ok(&free(2), Some("0.26")).unwrap_err().contains("above"));
        // None left: it still passes here (#901), so that the requester
        // pays once with the opt-in on, or refuses `starter_used_up`; the
        // free limit is the cap either way.
        assert_eq!(ok(&free(3), None), Ok(()));
        assert_eq!(ok(&free(3), Some("0.25")), Ok(()));
        assert!(ok(&free(3), Some("0.26")).unwrap_err().contains("above"));
        // No free tasks at all: Mode 1 is not allowed.
        let mut none = agent();
        none.modes = vec![2];
        assert!(ok(&none, None).unwrap_err().contains("mode 1"));
        // An agent that allows Mode 1 keeps the grant's limits.
        let mut both = free(0);
        both.modes = vec![1, 2];
        assert_eq!(ok(&both, Some("1.00")), Ok(()));
    }

    #[test]
    fn an_agent_whose_safety_code_changed_is_refused() {
        let mut a = agent();
        a.unverified = true;
        assert!(
            check_send(&a, &c(), &req(1, None))
                .unwrap_err()
                .contains("safety code changed")
        );
    }

    #[test]
    fn modes_2_and_3_need_a_spend_cap_within_the_ceiling() {
        let mut a = agent();
        a.modes = vec![1, 2, 3];
        a.max_caps.spend_usd = Some(usd("5000"));
        for m in [2, 3] {
            assert!(
                check_send(&a, &c(), &req(m, None))
                    .unwrap_err()
                    .contains(&format!("mode {m} is paid by you"))
            );
            assert!(
                check_send(&a, &c(), &req(m, Some("0")))
                    .unwrap_err()
                    .contains("above $0")
            );
            assert!(
                check_send(&a, &c(), &req(m, Some("10.01")))
                    .unwrap_err()
                    .contains("your own ceiling of $10.00")
            );
            assert_eq!(check_send(&a, &c(), &req(m, Some("10"))), Ok(()));
        }
    }

    #[test]
    fn caps_above_the_grant_are_refused_by_value() {
        assert!(
            check_send(&agent(), &c(), &req(2, Some("2.01")))
                .unwrap_err()
                .contains("above B's limit of $2.00")
        );
        // "2" and "2.00" are the same amount.
        assert_eq!(check_send(&agent(), &c(), &req(2, Some("2"))), Ok(()));
        let mut r = req(1, None);
        r.caps.wall_clock_s = Some(3601);
        assert!(
            check_send(&agent(), &c(), &r)
                .unwrap_err()
                .contains("time cap")
        );
        let mut r = req(1, None);
        r.caps.turns = Some(401);
        assert!(
            check_send(&agent(), &c(), &r)
                .unwrap_err()
                .contains("turn cap")
        );
    }

    #[test]
    fn a_mode_2_spend_cap_above_as_ceiling_is_refused() {
        let mut a = agent();
        a.max_caps.spend_usd = Some(usd("5000"));
        let e = check_send(&a, &c(), &req(2, Some("10.01"))).unwrap_err();
        assert_eq!(
            e,
            "spend cap $10.01 is above your own ceiling of $10.00 per model key"
        );
        assert_eq!(check_send(&a, &c(), &req(2, Some("10"))), Ok(()));
        // For the app: a code with the field, the cap asked for and the
        // ceiling, in both modes A pays for.
        a.modes = vec![1, 2, 3];
        for m in [2, 3] {
            match check_send_coded(&a, &c(), &req(m, Some("10.01"))).unwrap_err() {
                BackendError::Coded { code, params } => {
                    assert_eq!(code, "spend_over_ceiling");
                    assert_eq!(
                        serde_json::Value::Object(params),
                        serde_json::json!({
                            "field": "caps.spend_usd",
                            "value": "10.01",
                            "limit": "10.00",
                        })
                    );
                }
                e => panic!("{e:?}"),
            }
        }
        assert!(check_send_coded(&a, &c(), &req(2, Some("10"))).is_ok());
        // Every other refusal stays text, and B's limit still comes first.
        assert!(matches!(
            check_send_coded(&agent(), &c(), &req(2, Some("20"))),
            Err(BackendError::Invalid(m)) if m.contains("B's limit")
        ));
        // B's limit is named first; Mode 1 has no key.
        assert!(
            check_send(&agent(), &c(), &req(2, Some("20")))
                .unwrap_err()
                .contains("B's limit")
        );
        let mut r = req(1, Some("20"));
        r.caps.spend_usd = Some(usd("2"));
        assert_eq!(check_send(&a, &c(), &r), Ok(()));
    }

    #[test]
    fn an_expired_grant_refuses_sending() {
        assert_eq!(
            check_send_at(&agent(), &c(), &req(1, None), 1_999_999_999_999),
            Ok(())
        );
        assert!(
            check_send_at(&agent(), &c(), &req(1, None), 2_000_000_000_000)
                .unwrap_err()
                .contains("expired")
        );
    }

    #[test]
    fn other_admission_checks() {
        let mut r = req(1, None);
        r.prompt = "   ".into();
        assert!(check_send(&agent(), &c(), &r).is_err());
        let mut r = req(3, None);
        r.caps.spend_usd = Some(usd("0.10"));
        assert!(
            check_send(&agent(), &c(), &r)
                .unwrap_err()
                .contains("mode 3")
        );
        let mut r = req(1, None);
        r.skill_id = Some("shell".into());
        assert!(check_send(&agent(), &c(), &r).is_err());
        let mut r = req(1, None);
        r.prompt = "x".repeat(MAX_INLINE_TEXT_BYTES + 1);
        assert!(
            check_send(&agent(), &c(), &r)
                .unwrap_err()
                .contains("32 KiB")
        );
        let mut r = req(1, None);
        r.attachments = vec![Attachment {
            path: "/tmp/a".into(),
            name: "a.pdf".into(),
            size: 2048,
            sha256: None,
        }];
        assert!(
            check_send(&agent(), &c(), &r)
                .unwrap_err()
                .contains("larger")
        );
    }

    /// #901: a free send with none left and files is refused before any
    /// upload; with one left, files are judged as before.
    #[test]
    fn a_free_send_with_files_and_none_left_is_refused_before_the_upload() {
        let free = |used| {
            let mut a = agent();
            a.modes = vec![2];
            a.accepts_files = true;
            a.starter = Some(crate::model::StarterStatus {
                used,
                of: 3,
                spend_usd: "0.25".into(),
            });
            a
        };
        let mut r = req(1, None);
        r.attachments = vec![Attachment {
            path: "/tmp/a".into(),
            name: "a.txt".into(),
            size: 1,
            sha256: None,
        }];
        assert!(
            check_send(&free(3), &c(), &r)
                .unwrap_err()
                .contains("without files")
        );
        assert_eq!(check_send(&free(2), &c(), &r), Ok(()));
    }
}

#[cfg(test)]
#[path = "validate_kind_tests.rs"]
mod kind_tests;
