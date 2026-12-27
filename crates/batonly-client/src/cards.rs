//! Verify an Agent Card and turn it, with A's grant, into what A is offered.
//!
//! Implements `agent-card.md § Signing`, "Verify (A's app, for a card)":
//!
//! - step 2: the JWS checks out against B's pinned device key
//!   ([`batonly_core::jws::verify`]);
//! - step 4: the compute extension's `provider` is that key, its `grant_id`
//!   is A's grant, and its `grant_revision` is not newer than the grant A holds;
//! - step 5: `supportedInterfaces[0].url` names B's device;
//! - step 6: where the card and the grant disagree, the grant wins, so A is
//!   offered only skills and modes both allow, within the grant's caps.
//!
//! Step 1 (it came in a `card.update` envelope from the pinned device) is the
//! envelope layer's job (#11). Step 4's `card_revision` check needs the cards
//! A already holds, so the caller's card store does it with [`card_revision`].

use batonly_core::grant::{AgentGrant, Grant, GrantStatus, SkillPolicy};
use batonly_core::jws::{self, DocumentType};
use batonly_core::text::is_hidden;
use batonly_core::types::{DeviceId, Mode, Timestamp};
use serde_json::Value;

use crate::model::{AgentSummary, Isolation, Mode3OwnDevice, Retention, Skill, StarterStatus};

const COMPUTE_EXT: &str = "https://batonly.ai/ext/compute/v1";
/// Longest agent name A keeps from a card, in bytes (UTF-8).
pub const MAX_NAME_BYTES: usize = 80;
/// Longest agent or skill description A keeps from a card, in bytes.
pub const MAX_DESCRIPTION_BYTES: usize = 500;
/// Longest skill name A keeps from a card, in bytes.
pub const MAX_SKILL_NAME_BYTES: usize = 80;
/// Most skills A keeps from a card.
pub const MAX_SKILLS: usize = 64;
/// What ends a cut card text.
const ELLIPSIS: &str = "\u{2026}";
/// Modes A's app implements in MVP; A MUST ignore a mode it does not implement.
/// Mode 3 counts only when its entry's `sandbox` is valid ([`mode3_sandbox`]).
const IMPLEMENTED_MODES: [u8; 3] = [1, 2, 3];

/// Why a card is not used. `code()` is the error A replies with.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CardError {
    #[error("Agent Card signature doesn't verify: {0}")]
    BadSignature(String),
    #[error("Agent Card has no Batonly compute extension")]
    NoComputeExtension,
    #[error("Agent Card is missing {0}")]
    Missing(&'static str),
    #[error("Agent Card doesn't match the pinned peer or grant: {0}")]
    Mismatch(&'static str),
    #[error("the grant doesn't share agent {0}")]
    AgentNotInGrant(String),
    #[error("no compute mode is allowed by both the card and the grant")]
    NoCommonMode,
    #[error("the grant was revoked")]
    GrantRevoked,
    #[error("the grant has expired")]
    GrantExpired,
}

impl CardError {
    /// The error to reply to B with (`errors.md § Documents`): `card.bad_signature`
    /// or `card.invalid`. `None` when the card is fine but A's grant is revoked or
    /// expired: that is A's state, not a fault in B's card, so there's no reply.
    #[must_use]
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::BadSignature(_) => Some("card.bad_signature"),
            Self::GrantRevoked | Self::GrantExpired => None,
            _ => Some("card.invalid"),
        }
    }
}

fn str_at<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

/// Most emoji joiners and selectors a card text keeps, whatever its
/// length ([`clean`]); a longer text keeps one per [`JOINERS_PER`] shown
/// characters. The limits of [`batonly_core::text::Revealed::is_unusual`].
const JOINERS_MIN: usize = batonly_core::text::UNUSUAL_MIN;
/// See [`JOINERS_MIN`].
const JOINERS_PER: usize = batonly_core::text::UNUSUAL_PER;

/// Whether `c` is drawn as something: not hidden, not whitespace.
fn visible(c: char) -> bool {
    !is_hidden(c) && !c.is_whitespace()
}

/// B's card text as A keeps it (untrusted, ui-contract.md § Conventions).
///
/// - Every character that draws nothing ([`is_hidden`]: controls, bidi
///   controls, zero-width and invisible characters, the BOM, soft hyphens,
///   variation selectors, Hangul fillers, tag characters) is dropped, so
///   text shown inside an isolate can't reorder what is around it, close
///   the isolate early or hide anything. Emoji survive as
///   [`batonly_core::text::reveal_hidden`] keeps them: one U+200D between
///   two shown characters, one U+FE0F right after a shown character; but
///   no more of them than [`JOINERS_MIN`], or one per [`JOINERS_PER`] shown
///   characters if that is more (the rest are dropped), so they can't
///   carry much hidden text either.
/// - A tab, a lone carriage return, a line or paragraph separator, and
///   (on one line, `one_line`) a line break become a space, so words don't
///   run together; a CRLF is a line break. Elsewhere more than two line
///   breaks in a row become two.
/// - Trimmed, and cut to at most `max` bytes at a character boundary,
///   ending in `…` when cut.
fn clean(text: &str, max: usize, one_line: bool) -> String {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Last {
        Other,
        Shown,
        Selector,
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len().min(max + 4));
    let mut last = Last::Other;
    let mut breaks = 0;
    let shown = chars.iter().filter(|c| visible(**c)).count();
    let mut joiners_left = JOINERS_MIN.max(shown / JOINERS_PER);
    for (i, &c) in chars.iter().enumerate() {
        let next = chars.get(i + 1).copied();
        let c = match c {
            '\r' if next == Some('\n') => continue,
            '\n' if !one_line => '\n',
            '\n' | '\r' | '\t' | '\u{2028}' | '\u{2029}' => ' ',
            c => c,
        };
        if c == '\n' {
            breaks += 1;
            if breaks <= 2 {
                out.push('\n');
            }
            last = Last::Other;
            continue;
        }
        if !is_hidden(c) {
            out.push(c);
            last = if c.is_whitespace() {
                Last::Other
            } else {
                Last::Shown
            };
            if !c.is_whitespace() {
                breaks = 0;
            }
            continue;
        }
        match (c, last) {
            ('\u{FE0F}', Last::Shown) if joiners_left > 0 => {
                joiners_left -= 1;
                out.push(c);
                last = Last::Selector;
            }
            ('\u{200D}', Last::Shown | Last::Selector)
                if joiners_left > 0 && next.is_some_and(visible) =>
            {
                joiners_left -= 1;
                out.push(c);
                last = Last::Other;
            }
            // Dropped: what came before still counts as the last shown.
            _ => {}
        }
    }
    let trimmed = out.trim();
    if trimmed.len() <= max {
        return trimmed.to_owned();
    }
    let mut end = max.saturating_sub(ELLIPSIS.len());
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    // A joiner or selector left at the cut joins nothing.
    let kept = trimmed[..end].trim_end_matches(|c: char| c.is_whitespace() || is_hidden(c));
    format!("{kept}{ELLIPSIS}")
}

/// A name from the card, cleaned ([`clean`], one line), or `fallback`
/// when nothing is left of it.
fn clean_name(text: Option<&str>, max: usize, fallback: &str) -> String {
    let name = clean(text.unwrap_or_default(), max, true);
    if name.is_empty() {
        clean(fallback, max, true)
    } else {
        name
    }
}

/// A device's name as A shows and keeps it ([`clean`], one line), cut to
/// the pairing rule's length in characters
/// ([`batonly_core::pairing::MAX_NAME_CHARS`]), not in bytes. `None` when
/// nothing is left of it (only zero-width or blank characters).
#[must_use]
pub fn clean_device_name(text: &str) -> Option<String> {
    let max = batonly_core::pairing::MAX_NAME_CHARS;
    // Room for the longest characters; cut to `max` characters below.
    let name = clean(text, max * 4, true);
    let name = if name.chars().count() > max {
        let kept: String = name.chars().take(max - 1).collect();
        let kept = kept.trim_end_matches(|c: char| c.is_whitespace() || is_hidden(c));
        format!("{kept}{ELLIPSIS}")
    } else {
        name
    };
    (!name.is_empty()).then_some(name)
}

/// Whether a card's skill ID is kept as it is: 1 to
/// [`MAX_SKILL_NAME_BYTES`] bytes of plain, visible text on one line.
fn skill_id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_SKILL_NAME_BYTES
        && clean(id, MAX_SKILL_NAME_BYTES, true) == id
}

fn compute_ext(card: &Value) -> Result<&Value, CardError> {
    card.pointer("/capabilities/extensions")
        .and_then(Value::as_array)
        .and_then(|exts| exts.iter().find(|e| str_at(e, "uri") == Some(COMPUTE_EXT)))
        .and_then(|e| e.get("params"))
        .ok_or(CardError::NoComputeExtension)
}

/// The skills `card` says the runtime loads for chat (Modes 1 and 2, #427):
/// those whose `params.skills.<id>.runs_in` explicitly includes `chat`. A
/// skill with no entry, and every skill on a card from a connector before
/// #427, is not counted as loaded (grant.md, Plain chat).
#[must_use]
pub fn loaded_chat_skills(card: &Value) -> Vec<String> {
    let Ok(ext) = compute_ext(card) else {
        return Vec::new();
    };
    let Some(skills) = ext.get("skills").and_then(Value::as_object) else {
        return Vec::new();
    };
    skills
        .iter()
        .filter(|(_, v)| {
            v.get("runs_in")
                .and_then(Value::as_array)
                .is_some_and(|w| w.iter().any(|x| x.as_str() == Some("chat")))
        })
        .map(|(id, _)| id.clone())
        .collect()
}

/// What a send with no skill takes under a grant (#444, #427): the policy,
/// and the loaded skill that made it stricter than the plain-chat policy
/// itself, if one did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainChatPolicy {
    /// The strictest of the plain-chat policy and each loaded skill's.
    pub policy: SkillPolicy,
    /// The loaded skill that set `policy` when it is stricter than the
    /// plain-chat policy (the first, by ID, among equally strict ones).
    pub limited_by: Option<String>,
}

/// The effective plain-chat policy for `agent` in Modes 1 and 2: the
/// strictest (`never` over `ask` over `auto`) of its plain-chat policy
/// (`plain_chat`, else `default_skill_policy`) and its grant policy for
/// every skill `card` lists as loaded for chat. With no card (or none that
/// lists a loaded skill) the plain-chat policy alone applies. Mode 3 loads
/// no skill text: pass `None` for it.
#[must_use]
pub fn plain_chat_effective(agent: &AgentGrant, card: Option<&Value>) -> PlainChatPolicy {
    let mut out = PlainChatPolicy {
        policy: agent.plain_chat_policy(),
        limited_by: None,
    };
    // Ties go to the first skill by ID (`>` keeps the first of equals), which
    // relies on `serde_json` keeping object keys sorted (no `preserve_order`
    // feature): `loaded_chat_skills` lists them in that order.
    for id in card.map(loaded_chat_skills).unwrap_or_default() {
        let p = agent.skill_policy(Some(&id));
        if p > out.policy {
            out = PlainChatPolicy {
                policy: p,
                limited_by: Some(id),
            };
        }
    }
    out
}

/// What a card says about B's copies of the agent (instances.md § 6.1),
/// read strictly: anything A can't use is no signal, never a guess.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceTerms {
    /// `isolation`: `per_requester`, or (missing or unknown) `shared`. As
    /// the card says it, whatever modes it offers (a Mode-3-only card
    /// carries the agent's own value too).
    pub isolation: Isolation,
    /// `retention`, for a `per_requester` card that offers Mode 1 or 2
    /// only (a Mode-3-only card has no copy, instances.md § 4.3). `None`
    /// (unknown: A promises no date) when the card leaves it or either
    /// field out, or states a value that isn't a whole number of days in
    /// `0..=`[`Retention::MAX_DAYS`].
    pub retention: Option<Retention>,
    /// `conversation_epoch`, under the same conditions as `retention`,
    /// and only exactly 12 lowercase hex digits.
    pub conversation_epoch: Option<String>,
}

impl InstanceTerms {
    /// What a card without the compute extension's fields says: shared.
    const SHARED: Self = Self {
        isolation: Isolation::Shared,
        retention: None,
        conversation_epoch: None,
    };

    fn from_ext(ext: &Value) -> Self {
        let isolation = Isolation::from_card(str_at(ext, "isolation"));
        // Only a card that offers Mode 1 or 2 has a copy to keep.
        let chat = ext
            .get("modes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|m| m.get("mode").and_then(Value::as_u64))
            .any(|m| matches!(m, 1 | 2));
        if isolation != Isolation::PerRequester || !chat {
            return Self {
                isolation,
                ..Self::SHARED
            };
        }
        Self {
            isolation,
            retention: retention_of(ext.get("retention")),
            conversation_epoch: ext
                .get("conversation_epoch")
                .and_then(Value::as_str)
                .filter(|e| is_epoch(e))
                .map(str::to_owned),
        }
    }
}

impl InstanceTerms {
    /// The terms for the modes A is actually offered (`modes`): a copy
    /// exists only for Modes 1 and 2, so with neither offered there is no
    /// retention date, whatever the card lists (instances.md § 4.3).
    #[must_use]
    fn offered(mut self, modes: &[u8]) -> Self {
        if !modes.iter().any(|m| matches!(m, 1 | 2)) {
            self.retention = None;
        }
        self
    }
}

/// [`InstanceTerms`] of a card (shared when it has no compute extension).
/// The card is one A already verified and stored.
#[must_use]
pub fn instance_terms(card: &Value) -> InstanceTerms {
    compute_ext(card).map_or(InstanceTerms::SHARED, InstanceTerms::from_ext)
}

/// `at` plus `days` days, as A writes times (RFC 3339 UTC); `None` past
/// year 9999, which RFC 3339 can't write ([`Timestamp::is_writable`]).
#[must_use]
pub fn plus_days(at: Timestamp, days: u32) -> Option<String> {
    let t = at.plus_seconds(i64::from(days) * 86_400);
    t.is_writable().then(|| t.to_string())
}

/// Whether `s` is a `conversation_epoch`: exactly 12 lowercase hex digits.
fn is_epoch(s: &str) -> bool {
    s.len() == 12 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `retention` as A takes it ([`InstanceTerms::retention`]): both fields,
/// each a whole number of days A accepts, or nothing.
fn retention_of(v: Option<&Value>) -> Option<Retention> {
    let obj = v?.as_object()?;
    let days = |key: &str| -> Option<u32> {
        obj.get(key)?
            .as_u64()
            .and_then(|d| u32::try_from(d).ok())
            .filter(|d| *d <= Retention::MAX_DAYS)
    };
    Some(Retention {
        after_revoke_days: days("after_revoke_days")?,
        after_expiry_days: days("after_expiry_days")?,
    })
}

/// B's free tasks for A on this agent (starter-tasks.md § 3.4): the grant's
/// `starter` policy for `of` and `spend_usd`, and the card's `starter.used`
/// for the count. The grant wins: with no policy in force
/// ([`AgentGrant::starter_policy`]: absent, `tasks` 0, or an agent that
/// isn't A-paid) the card's status is ignored. A card without a usable
/// count (no `starter`, or a `used` that isn't a whole number from 0 to
/// 100) gives `None` too: A has no hint and shows nothing, and B's
/// admission still decides. The caller has verified the card, which is
/// also the latest one A holds (highest `card_revision`), so a late card
/// never lowers the count.
fn starter_status(ext: &Value, agent_grant: &AgentGrant) -> Option<StarterStatus> {
    let policy = agent_grant.starter_policy()?;
    let used = ext
        .get("starter")?
        .get("used")?
        .as_u64()
        .filter(|u| *u <= batonly_core::grant::AgentStarter::MAX_TASKS)?;
    Some(StarterStatus {
        used: u32::try_from(used).ok()?,
        of: u32::try_from(policy.tasks).ok()?,
        spend_usd: policy.spend_usd.as_str().to_owned(),
    })
}

/// The card's `card_revision`, for the caller's "only newer cards" check.
#[must_use]
pub fn card_revision(card: &Value) -> Option<u64> {
    compute_ext(card)
        .ok()?
        .get("card_revision")
        .and_then(Value::as_u64)
}

/// Grant status and `agent-card.md` verify steps 4 (except `card_revision`
/// order) and 5. Returns the card's `agent_id`.
fn check_binding<'a>(
    card: &Value,
    ext: &'a Value,
    grant: &Grant,
    provider: &DeviceId,
    now: Timestamp,
) -> Result<&'a str, CardError> {
    // A revoked grant never becomes active again; an expired one offers nothing.
    if grant.status == GrantStatus::Revoked {
        return Err(CardError::GrantRevoked);
    }
    if grant.is_expired_at(now) {
        return Err(CardError::GrantExpired);
    }

    // Step 4: binding to the pinned device and A's grant.
    if ext.get("v").and_then(Value::as_u64) != Some(1) {
        return Err(CardError::Missing("compute extension v = 1"));
    }
    if card_revision(card).is_none() {
        return Err(CardError::Missing("card_revision"));
    }
    let agent_id = str_at(ext, "agent_id").ok_or(CardError::Missing("agent_id"))?;
    if str_at(ext, "provider") != Some(provider.as_str()) {
        return Err(CardError::Mismatch("provider is not the pinned device"));
    }
    if &grant.provider != provider {
        return Err(CardError::Mismatch("the grant is from another device"));
    }
    if str_at(ext, "grant_id") != Some(grant.grant_id.as_str()) {
        return Err(CardError::Mismatch("grant_id is not A's grant"));
    }
    let grant_revision = ext
        .get("grant_revision")
        .and_then(Value::as_u64)
        .ok_or(CardError::Missing("grant_revision"))?;
    if grant_revision > grant.revision {
        return Err(CardError::Mismatch(
            "made for a newer grant revision than A holds",
        ));
    }
    // Step 5: the interface URL names B's device and this agent.
    let url = card
        .pointer("/supportedInterfaces/0/url")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if url != format!("batonly:{}/agents/{agent_id}", provider.as_str()) {
        return Err(CardError::Mismatch(
            "supportedInterfaces[0].url does not name the provider",
        ));
    }

    Ok(agent_id)
}

/// Whether the card's Mode 3 entry says B holds the pair with this card's
/// requester as own-device (agent-card.md: `own_device`). Read only in
/// the Mode 3 entry, and only JSON `true` counts: an absent member or any
/// other value is false, and so is a card that lists Mode 3 more than
/// once without saying it in each entry. The caller checks the card's
/// signature ([`summarize`]).
///
/// This is B's word. It can hold Mode 3 back; it never sets A's own mark.
fn mode3_entry_own_device(ext: &Value) -> bool {
    let mut entries = ext
        .get("modes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|m| m.get("mode").and_then(Value::as_u64) == Some(3))
        .peekable();
    entries.peek().is_some() && entries.all(|m| m.get("own_device") == Some(&Value::Bool(true)))
}

/// `agent-card.md` verify steps 2, 4 and 5 and the grant's say on the
/// agent, without looking at what the card offers: the signature over the
/// card as received, its binding to the pinned `provider` and to A's
/// `grant`, and the agent being one the grant shares. Returns the card's
/// compute extension and its `agent_id`.
///
/// A card that passes is B's latest word on that agent even when it
/// offers no mode A's app can use ([`CardError::NoCommonMode`] comes
/// after this).
fn verify_bound<'a>(
    card: &'a Value,
    grant: &Grant,
    provider: &DeviceId,
    now: Timestamp,
) -> Result<(&'a Value, &'a str), CardError> {
    // Step 2: the signature, over the card as received.
    jws::verify(card, provider, DocumentType::AgentCard)
        .map_err(|e| CardError::BadSignature(e.to_string()))?;
    let ext = compute_ext(card)?;
    let agent_id = check_binding(card, ext, grant, provider, now)?;
    if grant.agent(agent_id).is_none() {
        return Err(CardError::AgentNotInGrant(agent_id.to_owned()));
    }
    Ok((ext, agent_id))
}

/// The agent a verified card is for: `card` is signed by the pinned
/// `provider`, bound to A's `grant`, and for an agent the grant shares
/// ([`verify_bound`]). It need not offer a mode A's app can use: this is
/// how A knows which agent's latest card it is when [`summarize`] refuses
/// it with [`CardError::NoCommonMode`].
///
/// # Errors
///
/// A [`CardError`]; the card is then not B's word on any agent.
pub fn verified_agent_id(
    card: &Value,
    grant: &Grant,
    provider: &DeviceId,
    now: Timestamp,
) -> Result<String, CardError> {
    verify_bound(card, grant, provider, now).map(|(_, agent_id)| agent_id.to_owned())
}

/// Whether the verified `card` says B holds the pair as own-device: the
/// card passes [`verify_bound`], the card and the grant both list Mode 3
/// for its agent, and the card's Mode 3 entry has `own_device: true`
/// ([`mode3_entry_own_device`]). No offered mode is needed, so it is read
/// the same from a card whose only mode is Mode 3.
///
/// Anything else is false: a card that doesn't verify, a revoked or
/// expired grant, no Mode 3, no member.
#[must_use]
pub fn verified_mode3_own_device(
    card: &Value,
    grant: &Grant,
    provider: &DeviceId,
    now: Timestamp,
) -> bool {
    let Ok((ext, agent_id)) = verify_bound(card, grant, provider, now) else {
        return false;
    };
    let grant_lists = grant
        .agent(agent_id)
        .is_some_and(|a| a.modes.contains(&Mode::AHostsExecution));
    grant_lists && mode3_entry_own_device(ext)
}

/// The modes offered for an agent: those the card and the grant both
/// list and A's app implements (`implemented`), and Mode 3 only when both
/// devices hold the pair as own-device (`own`, mode3.md § 14.2), whatever
/// the grant and the card say. Sorted, each once.
fn offered_modes(
    card_modes: &[u8],
    grant_modes: &[u8],
    implemented: &[u8],
    own: Option<Mode3OwnDevice>,
) -> Vec<u8> {
    let mut modes: Vec<u8> = card_modes
        .iter()
        .copied()
        .filter(|m| grant_modes.contains(m) && implemented.contains(m))
        .filter(|m| *m != 3 || own.is_some_and(Mode3OwnDevice::both))
        .collect();
    modes.sort_unstable();
    modes.dedup();
    modes
}

/// Verify `card` from the pinned `provider` against A's verified `grant`, and
/// build the offer. `now` decides whether the grant has expired (grant.md:
/// "A's app shows the grant as expired from the same moment by its own clock").
///
/// The offer is the one for a pair this device does **not** hold as
/// own-device: Mode 3 is never among its `modes`. [`summarize_for`] takes
/// this device's half.
///
/// # Errors
///
/// A [`CardError`]; the card must then not be used.
pub fn summarize(
    card: &Value,
    grant: &Grant,
    provider: &DeviceId,
    peer_name: &str,
    now: Timestamp,
) -> Result<AgentSummary, CardError> {
    summarize_for(card, grant, provider, peer_name, now, false)
}

/// [`summarize`], with whether this device holds the pair with `provider`
/// as own-device (`holds_own_device`:
/// [`crate::requester::Requester::holds_own_device`]). Mode 3 is offered
/// only when it does **and** the card's Mode 3 entry says B does;
/// `mode3_own_device` says which is missing.
///
/// # Errors
///
/// A [`CardError`]; the card must then not be used.
#[allow(clippy::too_many_lines)] // one linear read of the card
pub fn summarize_for(
    card: &Value,
    grant: &Grant,
    provider: &DeviceId,
    peer_name: &str,
    now: Timestamp,
    holds_own_device: bool,
) -> Result<AgentSummary, CardError> {
    // Steps 2, 4 and 5: the signature and the binding.
    let (ext, agent_id) = verify_bound(card, grant, provider, now)?;

    // Step 6: the grant wins.
    let agent_grant = grant
        .agent(agent_id)
        .ok_or_else(|| CardError::AgentNotInGrant(agent_id.to_owned()))?;
    let mut seen_skills = std::collections::HashSet::new();
    // Skills left out for a bad id or for the cap: counted, never named.
    let mut skills_dropped = 0usize;
    let mut skills: Vec<Skill> = card
        .get("skills")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|s| {
            let Some(id) = str_at(s, "id").filter(|id| skill_id_ok(id)) else {
                skills_dropped += 1;
                return None;
            };
            // A card listing a skill twice offers it once.
            if !seen_skills.insert(id) {
                return None;
            }
            let policy = agent_grant.skill_policy(Some(id));
            (policy != SkillPolicy::Never).then(|| Skill {
                id: id.to_owned(),
                name: clean_name(str_at(s, "name"), MAX_SKILL_NAME_BYTES, id),
                description: clean(
                    str_at(s, "description").unwrap_or_default(),
                    MAX_DESCRIPTION_BYTES,
                    false,
                ),
                needs_approval: policy == SkillPolicy::Ask,
            })
        })
        .collect();
    skills_dropped += skills.len().saturating_sub(MAX_SKILLS);
    skills.truncate(MAX_SKILLS);
    let skills_dropped = u32::try_from(skills_dropped).unwrap_or(u32::MAX);

    let grant_modes: Vec<u8> = agent_grant
        .modes
        .iter()
        .filter_map(|m| u8::try_from(Mode::number(*m)).ok())
        .collect();
    let card_modes: Vec<u8> = ext
        .get("modes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|m| m.get("mode").and_then(Value::as_u64))
        .filter_map(|m| u8::try_from(m).ok())
        .collect();
    // Mode 3 runs only between a person's own devices: this device's own
    // mark, and B's word in its signed card. Kept for display whether or
    // not A's app implements Mode 3.
    let mode3_own_device =
        (card_modes.contains(&3) && grant_modes.contains(&3)).then(|| Mode3OwnDevice {
            this_device: holds_own_device,
            other_device: mode3_entry_own_device(ext),
        });
    let mut modes = offered_modes(
        &card_modes,
        &grant_modes,
        &IMPLEMENTED_MODES,
        mode3_own_device,
    );
    // A Mode 3 entry without a valid `sandbox` offers A nothing to run:
    // ignored, as a mode A does not implement.
    let (sandbox, mode3_card_problem) = match mode3_sandbox_checked(card) {
        Ok(found) => (found, None),
        // Only a card that does list Mode 3 for a grant that allows it has
        // something to say about it.
        Err(code) => (
            None,
            (card_modes.contains(&3) && grant_modes.contains(&3)).then(|| code.to_owned()),
        ),
    };
    if sandbox.is_none() {
        modes.retain(|m| *m != 3);
    }
    if modes.is_empty() {
        return Err(CardError::NoCommonMode);
    }
    // Mode 3 runs B's tools on A's machine and spends A's money: never
    // preselected while another mode is offered (no implicit Mode 3).
    let preferred = u8::try_from(agent_grant.default_mode.number()).ok();
    let default_mode = preferred
        .filter(|m| modes.contains(m) && *m != 3)
        .or_else(|| modes.iter().copied().find(|m| *m != 3))
        .unwrap_or(modes[0]);
    // The offer as the card alone makes it; the app adds A's approval and
    // the machine's state ([`crate::requester::Requester::mode3_offer`]).
    let offer3 = sandbox.filter(|_| modes.contains(&3)).map(|(sb, rev)| {
        crate::mode3::view::Mode3Offer::new(
            &sb,
            rev,
            None,
            &crate::mode3::approval::Mode3Settings::default(),
            &crate::mode3::view::Mode3Env::default(),
        )
    });

    let terms = InstanceTerms::from_ext(ext).offered(&modes);
    // B deletes A's copy this long after the grant runs out.
    let kept_until = terms
        .retention
        .zip(grant.expires_at)
        .and_then(|(r, at)| plus_days(at, r.after_expiry_days));

    let limits = ext.get("limits").cloned().unwrap_or(Value::Null);
    let behaviour = ext.get("behaviour").cloned().unwrap_or(Value::Null);

    let plain = plain_chat_effective(agent_grant, Some(card));
    Ok(AgentSummary {
        key: format!("{}/{agent_id}", provider.as_str()),
        // The device's name is the other side's word too (AD-03): cleaned
        // and capped here, whatever the pairing record holds.
        peer_name: clean_device_name(peer_name).unwrap_or_else(|| provider.as_str().to_owned()),
        agent_id: agent_id.to_owned(),
        name: clean_name(str_at(card, "name"), MAX_NAME_BYTES, agent_id),
        description: clean(
            str_at(card, "description").unwrap_or_default(),
            MAX_DESCRIPTION_BYTES,
            false,
        ),
        runtime: ext
            .pointer("/runtime/kind")
            .and_then(Value::as_str)
            .map(|k| clean(k, MAX_SKILL_NAME_BYTES, true))
            .filter(|k| !k.is_empty()),
        skills,
        skills_dropped,
        plain_chat: plain.policy,
        plain_chat_limited_by: plain.limited_by,
        modes,
        default_mode,
        // The grant's caps for this agent (its own, falling back to the grant's).
        max_caps: agent_grant.max_caps(&grant.caps),
        grant_expires_at_ms: grant.expires_at.map(Timestamp::unix_millis),
        // Absent booleans are false: Batonly omits defaults before signing.
        accepts_files: limits
            .get("accepts_files")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        max_file_bytes: limits
            .get("max_file_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        cancel_stops_runtime: behaviour
            .get("cancel_stops_runtime")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        unverified: false,
        mode3_own_device,
        mode3: offer3,
        mode3_card_problem,
        isolation: terms.isolation,
        retention: terms.retention,
        kept_until,
        conversation_epoch: terms.conversation_epoch,
        starter: starter_status(ext, agent_grant),
        cards: card_offers(ext, card, agent_grant),
        card_revision: card_revision(card).unwrap_or(0),
    })
}

/// `cleaned` with one space kept at either end where `raw` had one: the
/// words of a sentence sit between its gaps ([`clean`] trims).
fn spaced(raw: &str, cleaned: &str) -> String {
    let lead = if raw.starts_with(char::is_whitespace) {
        " "
    } else {
        ""
    };
    let tail = if raw.ends_with(char::is_whitespace) && !cleaned.is_empty() {
        " "
    } else {
        ""
    };
    format!("{lead}{cleaned}{tail}")
}

/// The most skill cards kept from one Agent Card.
const MAX_CARDS: usize = 64;
/// The most parts of one card's sentence.
const MAX_SENTENCE_PARTS: usize = 32;

/// The skill cards of `card` the grant allows (C53), as the friend's page
/// reads them (`wire.mjs` `cardsMessage`): each entry of the compute
/// extension's `skills` with a `card.sentence` of words and at least one
/// gap, titled by the skill's name. Every text is cleaned and capped.
fn card_offers(
    ext: &Value,
    card: &Value,
    agent_grant: &AgentGrant,
) -> Vec<crate::model::CardOffer> {
    use crate::model::{CardOffer, SentencePart};
    let Some(skills) = ext.get("skills").and_then(Value::as_object) else {
        return Vec::new();
    };
    let names: std::collections::HashMap<&str, &str> = card
        .get("skills")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|s| Some((str_at(s, "id")?, str_at(s, "name")?)))
        .collect();
    let mut out = Vec::new();
    for (id, entry) in skills {
        if out.len() >= MAX_CARDS || !skill_id_ok(id) {
            continue;
        }
        if agent_grant.skill_policy(Some(id)) == SkillPolicy::Never {
            continue;
        }
        let Some(title) = names
            .get(id.as_str())
            .map(|n| clean_name(Some(n), MAX_SKILL_NAME_BYTES, id))
        else {
            continue;
        };
        let Some(parts) = entry.pointer("/card/sentence").and_then(Value::as_array) else {
            continue;
        };
        let mut sentence = Vec::new();
        let mut gaps = 0;
        let mut ok = parts.len() <= MAX_SENTENCE_PARTS;
        for p in parts {
            match (
                p.get("text").and_then(Value::as_str),
                p.get("gap").and_then(Value::as_str),
            ) {
                (Some(t), None) => sentence.push(SentencePart {
                    text: Some(spaced(t, &clean(t, MAX_DESCRIPTION_BYTES, true))),
                    gap: None,
                    word: None,
                }),
                (_, Some(g)) => {
                    gaps += 1;
                    sentence.push(SentencePart {
                        text: None,
                        gap: Some(clean(g, MAX_SKILL_NAME_BYTES, true)),
                        word: p
                            .get("word")
                            .and_then(Value::as_str)
                            .map(|w| clean(w, MAX_SKILL_NAME_BYTES, true)),
                    });
                }
                _ => ok = false,
            }
        }
        if !ok || gaps == 0 {
            continue;
        }
        out.push(CardOffer {
            id: id.clone(),
            title,
            sentence,
            allows_file: entry.pointer("/card/files").and_then(Value::as_bool) == Some(true),
        });
    }
    out
}

/// The `sandbox` of the card's Mode 3 entry, checked, with the card's
/// revision (agent-card.md § Mode 3): `None` when the card offers no Mode 3
/// or its entry isn't valid (A then ignores Mode 3 for this card). Parsed
/// by [`batonly_core::mode3::CardSandbox`], which B runs on its own card
/// before it publishes it. The card's signature is the caller's to check
/// ([`summarize_for`], [`verified_agent_id`]).
#[must_use]
pub fn mode3_sandbox(card: &Value) -> Option<(batonly_core::mode3::CardSandbox, u64)> {
    mode3_sandbox_checked(card).ok().flatten()
}

/// The fixed code for a card whose Mode 3 `sandbox` failed
/// [`batonly_core::mode3::CardSandbox::from_card`], one per
/// [`batonly_core::mode3::Mode3Error`] class. The error's own text carries
/// B's values (an image reference, a host name): it is never shown, logged
/// or kept, only this code.
#[must_use]
pub fn mode3_card_problem_code(e: &batonly_core::mode3::Mode3Error) -> &'static str {
    use batonly_core::mode3::Mode3Error as E;
    match e {
        E::Image(_) => "card_image_invalid",
        E::Egress(_) => "card_egress_invalid",
        E::DuplicateEgress(_) => "card_egress_duplicate",
        E::TooManyEgress => "card_egress_too_many",
        E::Resource(_) => "card_resources_invalid",
        E::Shape(_) => "card_sandbox_malformed",
        // Any other class (the enum grows): still a fixed code.
        _ => "card_sandbox_invalid",
    }
}

/// [`mode3_sandbox`], saying why a Mode 3 entry is ignored: `Ok(None)` when
/// the card lists no Mode 3 (or its extension can't be read), `Err(code)`
/// (a fixed code, never B's text) when it lists one that A can't use.
///
/// # Errors
///
/// `card_mode3_twice`, `card_sandbox_missing`, or a
/// [`mode3_card_problem_code`].
pub fn mode3_sandbox_checked(
    card: &Value,
) -> Result<Option<(batonly_core::mode3::CardSandbox, u64)>, &'static str> {
    let Ok(ext) = compute_ext(card) else {
        return Ok(None);
    };
    let Some(modes) = ext.get("modes").and_then(Value::as_array) else {
        return Ok(None);
    };
    let mut entries = modes
        .iter()
        .filter(|m| m.get("mode").and_then(Value::as_u64) == Some(3));
    let Some(entry) = entries.next() else {
        return Ok(None);
    };
    // Exactly one entry: a card that lists Mode 3 twice is ambiguous.
    if entries.next().is_some() {
        return Err("card_mode3_twice");
    }
    let sandbox = entry.get("sandbox").ok_or("card_sandbox_missing")?;
    let sandbox = batonly_core::mode3::CardSandbox::from_card(sandbox)
        .map_err(|e| mode3_card_problem_code(&e))?;
    let revision = ext
        .get("card_revision")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    Ok(Some((sandbox, revision)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example(name: &str) -> Value {
        let path = format!(
            "{}/../../docs/protocol/examples/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_str(
            &std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}")),
        )
        .unwrap()
    }

    fn provider() -> DeviceId {
        let card = example("agent-card.valid.json");
        str_at(compute_ext(&card).unwrap(), "provider")
            .unwrap()
            .parse()
            .unwrap()
    }

    /// 2026-11-12T14:02:11Z, before the example grant expires (2027-02-12).
    fn now() -> Timestamp {
        Timestamp::from_unix_seconds(1_794_492_131)
    }

    /// Re-sign a modified card with device B's public test seed (as mock.rs does).
    fn resign(mut card: Value) -> Value {
        let key = ed25519_dalek::SigningKey::from_bytes(&crate::mock::TEST_SEED_DEVICE_B);
        card.as_object_mut().unwrap().remove("signatures");
        let sig = jws::sign(&card, &key, DocumentType::AgentCard).unwrap();
        card["signatures"] = serde_json::json!([sig]);
        card
    }

    fn grant() -> Grant {
        Grant::verify(&example("grant.valid.json"), &provider()).unwrap()
    }

    /// A grant agent with `plain_chat` and `skills`, and a card listing
    /// `runs_in` per skill (not signed: the policy reads no signature).
    fn plain_chat_fixture(
        plain_chat: Option<&str>,
        default: &str,
        skills: &[(&str, &str)],
        runs_in: &[(&str, &[&str])],
    ) -> (AgentGrant, Value) {
        let mut a = serde_json::json!({
            "agent_id": "research",
            "skills": skills.iter().map(|(k, p)| ((*k).to_owned(), Value::from(*p))).collect::<serde_json::Map<_, _>>(),
            "default_skill_policy": default,
            "modes": [1],
            "default_mode": 1,
        });
        if let Some(p) = plain_chat {
            a["plain_chat"] = p.into();
        }
        let agent: AgentGrant = serde_json::from_value(a).unwrap();
        let per: serde_json::Map<String, Value> = runs_in
            .iter()
            .map(|(k, w)| ((*k).to_owned(), serde_json::json!({ "runs_in": w })))
            .collect();
        let card = serde_json::json!({"capabilities": {"extensions": [
            {"uri": COMPUTE_EXT, "params": {"skills": per}}
        ]}});
        (agent, card)
    }

    /// #444, #427: the policy of a send with no skill is the strictest of
    /// the plain-chat policy and each loaded chat skill's, and the loaded
    /// skill that made it stricter is named.
    #[test]
    fn plain_chat_is_the_strictest_of_plain_chat_and_the_loaded_skills() {
        use SkillPolicy::{Ask, Auto, Never};
        let p = |s: &str| match s {
            "auto" => Auto,
            "ask" => Ask,
            _ => Never,
        };
        for plain in ["auto", "ask", "never"] {
            for skill in ["auto", "ask", "never"] {
                let (agent, card) = plain_chat_fixture(
                    Some(plain),
                    "ask",
                    &[("tone", skill)],
                    &[("tone", &["chat"])],
                );
                let got = plain_chat_effective(&agent, Some(&card));
                assert_eq!(got.policy, p(plain).max(p(skill)), "{plain} x {skill}");
                let by_skill = p(skill) > p(plain);
                assert_eq!(
                    got.limited_by.as_deref(),
                    by_skill.then_some("tone"),
                    "{plain} x {skill}"
                );
            }
        }
    }

    #[test]
    fn only_skills_explicitly_loaded_for_chat_count() {
        // A skill with no entry, a Mode-3-only one, and an unlisted one
        // (default `never`) do not count; no card: plain chat alone.
        let (agent, card) = plain_chat_fixture(
            Some("auto"),
            "never",
            &[("a", "never"), ("b", "ask"), ("c", "ask")],
            &[("b", &["mode3"]), ("c", &["chat", "mode3"])],
        );
        let got = plain_chat_effective(&agent, Some(&card));
        assert_eq!(got.policy, SkillPolicy::Ask);
        assert_eq!(got.limited_by.as_deref(), Some("c"));
        assert_eq!(
            plain_chat_effective(&agent, None).policy,
            SkillPolicy::Auto,
            "Mode 3 and a card without skills load no skill text"
        );
        let old_card = serde_json::json!({"capabilities": {"extensions": [
            {"uri": COMPUTE_EXT, "params": {}}
        ]}});
        assert_eq!(
            plain_chat_effective(&agent, Some(&old_card)).policy,
            SkillPolicy::Auto
        );
        // A loaded skill the grant does not list takes `default_skill_policy`.
        let (agent, card) = plain_chat_fixture(Some("auto"), "never", &[], &[("x", &["chat"])]);
        let got = plain_chat_effective(&agent, Some(&card));
        assert_eq!(
            (got.policy, got.limited_by.as_deref()),
            (SkillPolicy::Never, Some("x"))
        );
    }

    /// A grant without `plain_chat` (before #444): `default_skill_policy`.
    #[test]
    fn an_absent_plain_chat_falls_back_to_the_default_skill_policy() {
        for d in ["auto", "ask", "never"] {
            let (agent, card) = plain_chat_fixture(None, d, &[], &[]);
            let got = plain_chat_effective(&agent, Some(&card));
            assert_eq!(got.policy, agent.default_skill_policy, "{d}");
            assert_eq!(got.limited_by, None);
        }
    }

    /// The summary carries the resolved policy for the app (U-2).
    #[test]
    fn the_summary_says_what_plain_chat_takes() {
        let s = summarize(
            &example("agent-card.valid.json"),
            &grant(),
            &provider(),
            "Sam",
            now(),
        )
        .unwrap();
        // The example grant has no `plain_chat` and `default_skill_policy`
        // `never`.
        assert_eq!(s.plain_chat, SkillPolicy::Never);
        assert_eq!(s.plain_chat_limited_by, None);
    }

    #[test]
    fn spec_example_card_verifies_and_summarizes() {
        let s = summarize(
            &example("agent-card.valid.json"),
            &grant(),
            &provider(),
            "Sam",
            now(),
        )
        .unwrap();
        assert_eq!(s.agent_id, "research");
        assert_eq!(s.name, "Research assistant");
        assert_eq!(s.runtime.as_deref(), Some("openclaw"));
        assert_eq!(s.modes, vec![1, 2]);
        assert_eq!(s.default_mode, 2);
        assert_eq!(
            s.max_caps
                .spend_usd
                .as_ref()
                .map(batonly_core::types::Usd::as_str),
            Some("2.00")
        );
        assert_eq!(
            s.max_caps.wall_clock_s,
            Some(3600),
            "the agent's own cap beats the grant's 14400"
        );
        assert!(s.accepts_files);
        assert!(!s.cancel_stops_runtime, "omitted default is false");
        let ids: Vec<_> = s
            .skills
            .iter()
            .map(|k| (k.id.as_str(), k.needs_approval))
            .collect();
        assert_eq!(
            ids,
            vec![
                ("summarise", false),
                ("web-research", false),
                ("send-email", true)
            ]
        );
        assert_eq!(card_revision(&example("agent-card.valid.json")), Some(5));
    }

    /// The starter example grant (`research`: Mode 2 only, 3 free tasks of
    /// $0.25), with `modes` and `tasks` set (`None` removes `starter`).
    /// Unsigned: the card reads no signature of the grant.
    fn starter_grant(modes: &Value, tasks: Option<u64>) -> Grant {
        let mut v = example("grant.starter.valid.json");
        v["agents"][0]["default_mode"] = modes[0].clone();
        v["agents"][0]["modes"] = modes.clone();
        match tasks {
            Some(n) => v["agents"][0]["starter"]["tasks"] = serde_json::json!(n),
            None => {
                v["agents"][0].as_object_mut().unwrap().remove("starter");
            }
        }
        Grant::from_value(&v).unwrap()
    }

    /// B's card for the starter example grant at `card_revision`, with
    /// `starter` in its compute extension (`None`: no such member), signed.
    fn starter_card(card_revision: u64, starter: Option<Value>) -> Value {
        let mut card = example("agent-card.valid.json");
        let params = card["capabilities"]["extensions"][0]["params"]
            .as_object_mut()
            .unwrap();
        params.insert(
            "grant_id".into(),
            example("grant.starter.valid.json")["grant_id"].clone(),
        );
        params.insert("grant_revision".into(), serde_json::json!(1));
        params.insert("card_revision".into(), serde_json::json!(card_revision));
        params.remove("starter");
        if let Some(s) = starter {
            params.insert("starter".into(), s);
        }
        resign(card)
    }

    fn starter_of(card: &Value, grant: &Grant) -> Option<StarterStatus> {
        summarize(card, grant, &provider(), "Sam", now())
            .unwrap()
            .starter
    }

    /// starter-tasks.md § 3.4: the status is the grant's `of` and
    /// `spend_usd` with the card's `used`; the grant wins over what the
    /// card says of them.
    #[test]
    fn the_starter_status_is_the_grants_policy_with_the_cards_count() {
        use serde_json::json;
        let grant = starter_grant(&json!([2]), Some(3));
        let card = starter_card(2, Some(json!({"used": 1, "of": 3, "spend_usd": "0.25"})));
        let s = starter_of(&card, &grant).unwrap();
        assert_eq!(
            s,
            StarterStatus {
                used: 1,
                of: 3,
                spend_usd: "0.25".into()
            }
        );
        assert_eq!(s.remaining(), 2);
        // `of` and `spend_usd` on the card are B's report of the grant's:
        // the grant's own are shown.
        let card = starter_card(2, Some(json!({"used": 1, "of": 9, "spend_usd": "9.00"})));
        let s = starter_of(&card, &grant).unwrap();
        assert_eq!((s.of, s.spend_usd.as_str()), (3, "0.25"));
        // Used up, and a count above `of` (a grant revision lowered it).
        for used in [3, 5, 100] {
            let card = starter_card(2, Some(json!({"used": used, "of": 3, "spend_usd": "0.25"})));
            let s = starter_of(&card, &grant).unwrap();
            assert_eq!((s.used, s.remaining()), (used, 0), "used {used}");
        }
        // Nothing used yet is a status, not "no status".
        let card = starter_card(2, Some(json!({"used": 0, "of": 3, "spend_usd": "0.25"})));
        assert_eq!(starter_of(&card, &grant).unwrap().remaining(), 3);
        // The summary carries it through JSON, and a summary stored
        // before it existed reads as none.
        let s = summarize(&card, &grant, &provider(), "Sam", now()).unwrap();
        let mut v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["starter"]["used"], 0);
        v.as_object_mut().unwrap().remove("starter");
        assert_eq!(
            serde_json::from_value::<AgentSummary>(v).unwrap().starter,
            None
        );
    }

    /// § 3.4: "A card with a status but a grant without `starter`: ignore
    /// (the grant wins)": no `starter`, `tasks` 0, or an agent that isn't
    /// A-paid (§ 2.2).
    #[test]
    fn a_card_status_without_a_grant_starter_is_ignored() {
        use serde_json::json;
        let card = starter_card(2, Some(json!({"used": 1, "of": 3, "spend_usd": "0.25"})));
        // (grant modes, grant tasks, the status is shown)
        for (modes, tasks, shown) in [
            (json!([2]), Some(3), true),
            (json!([2, 3]), Some(3), true),
            (json!([2]), None, false),
            (json!([2]), Some(0), false),
            (json!([1, 2]), Some(3), false),
        ] {
            let grant = starter_grant(&modes, tasks);
            assert_eq!(
                starter_of(&card, &grant).is_some(),
                shown,
                "{modes} {tasks:?}"
            );
        }
        // No card status, and a policy: no hint (B decides at admission).
        let grant = starter_grant(&json!([2]), Some(3));
        assert_eq!(starter_of(&starter_card(2, None), &grant), None);
    }

    /// A `used` that isn't a whole number from 0 to 100 gives no hint.
    #[test]
    fn a_starter_count_that_is_not_a_number_from_0_to_100_is_no_hint() {
        use serde_json::json;
        let grant = starter_grant(&json!([2]), Some(3));
        for bad in [
            json!(null),
            json!("1"),
            json!(-1),
            json!(101),
            json!(true),
            json!([1]),
            json!({}),
        ] {
            let card = starter_card(2, Some(json!({"used": bad, "of": 3, "spend_usd": "0.25"})));
            assert_eq!(starter_of(&card, &grant), None, "{bad}");
        }
        for not_an_object in [json!(null), json!(2), json!("2 of 3"), json!([2, 3])] {
            let card = starter_card(2, Some(not_an_object.clone()));
            assert_eq!(starter_of(&card, &grant), None, "{not_an_object}");
        }
        let card = starter_card(2, Some(json!({"of": 3, "spend_usd": "0.25"})));
        assert_eq!(starter_of(&card, &grant), None, "no used");
    }

    /// B's card text as A keeps it: every character that draws nothing
    /// out (emoji joiners and selectors kept where they join), breaks as
    /// spaces on one line, at most two line breaks in a row, trimmed, cut
    /// at a character boundary within the byte limit.
    #[test]
    fn card_text_is_cleaned_and_capped() {
        let rows: &[(&str, usize, bool, &str)] = &[
            ("Research assistant", 80, true, "Research assistant"),
            ("  padded \t ", 80, true, "padded"),
            ("two\nlines", 80, true, "two lines"),
            ("two\nlines", 500, false, "two\nlines"),
            ("crlf\r\nline", 500, false, "crlf\nline"),
            ("crlf\r\nline", 80, true, "crlf line"),
            // A lone carriage return is a break between words.
            ("lone\rcr", 500, false, "lone cr"),
            ("tab\there", 500, false, "tab here"),
            // Three or more line breaks become two.
            ("a\n\n\n\nb\n\n\nc\n\nd", 500, false, "a\n\nb\n\nc\n\nd"),
            ("a\n \n\n \nb", 500, false, "a\n \n b"),
            (
                "bell\u{7}del\u{7f}nul\u{0}c1\u{85}",
                80,
                true,
                "belldelnulc1",
            ),
            // Bidi: embeddings, overrides, isolates, marks.
            ("\u{202e}evil\u{202c}", 80, true, "evil"),
            ("a\u{2066}b\u{2069}c\u{2067}d\u{2068}e", 80, true, "abcde"),
            ("x\u{200e}y\u{200f}z\u{61c}", 80, true, "xyz"),
            ("p\u{2028}q\u{2029}r", 80, true, "p q r"),
            // Zero-width and invisible characters.
            ("z\u{200b}w\u{200c}j\u{2060}i\u{2064}o", 80, true, "zwjio"),
            ("f\u{206a}g\u{206f}h", 80, true, "fgh"),
            ("\u{feff}bom", 80, true, "bom"),
            ("soft\u{ad}hyphen", 80, true, "softhyphen"),
            ("ann\u{fff9}o\u{fffb}t", 80, true, "annot"),
            // Variation selectors (also the supplement), unless one U+FE0F
            // follows a shown character.
            ("v\u{fe00}s\u{e0100}t\u{e01ef}", 80, true, "vst"),
            ("\u{fe0f}lead", 80, true, "lead"),
            ("\u{2764}\u{fe0f}\u{fe0f}", 80, true, "\u{2764}\u{fe0f}"),
            // Hangul fillers.
            ("h\u{3164}a\u{115f}n\u{1160}g\u{ffa0}", 80, true, "hang"),
            // Tag characters spell hidden text (#152).
            ("ok\u{e0041}\u{e0042}", 80, true, "ok"),
            // Emoji: one joiner between shown characters, one selector after.
            (
                "\u{1f469}\u{200d}\u{1f4bb}\u{fe0f}",
                80,
                true,
                "\u{1f469}\u{200d}\u{1f4bb}\u{fe0f}",
            ),
            (
                "\u{1f3f3}\u{fe0f}\u{200d}\u{1f308}",
                80,
                true,
                "\u{1f3f3}\u{fe0f}\u{200d}\u{1f308}",
            ),
            // Joiners in a run, at the edges or next to a space go.
            ("a\u{200d}\u{200d}b", 80, true, "a\u{200d}b"),
            ("\u{200d}a\u{200d}", 80, true, "a"),
            ("a\u{200d} b", 80, true, "a b"),
            ("", 80, true, ""),
        ];
        for (text, max, one_line, want) in rows {
            assert_eq!(clean(text, *max, *one_line), *want, "{text:?}");
        }
        let long_ascii = "a".repeat(100);
        let cut_ascii = format!("{}\u{2026}", "a".repeat(77));
        // 'é' is 2 bytes: 40 of them are exactly 80 bytes, 41 aren't.
        let e40 = "\u{e9}".repeat(40);
        let e41 = "\u{e9}".repeat(41);
        let e41_cut = format!("{}\u{2026}", "\u{e9}".repeat(38));
        // A cut right after a joiner drops it.
        let joined = format!("{}\u{200d}\u{1f4bb}", "a".repeat(74));
        let joined_cut = format!("{}\u{2026}", "a".repeat(74));
        for (text, max, want) in [
            (long_ascii.as_str(), 80, cut_ascii.as_str()),
            (e40.as_str(), 80, e40.as_str()),
            (e41.as_str(), 80, e41_cut.as_str()),
            (joined.as_str(), 80, joined_cut.as_str()),
        ] {
            let got = clean(text, max, true);
            assert_eq!(got, want);
            assert!(got.len() <= max);
        }
        // Nothing left (controls, bidi, fillers): the ID.
        for name in [
            "\u{202e}\u{7}",
            "\u{3164}\u{3164}",
            "\u{115f}\u{ffa0}",
            "\u{200b}",
        ] {
            assert_eq!(
                clean_name(Some(name), 80, "research"),
                "research",
                "{name:?}"
            );
        }
        assert_eq!(clean_name(None, 80, "research"), "research");
    }

    /// Emoji joiners and selectors kept: at most 8, or one per 10 shown
    /// characters if that is more; the rest are dropped, so they can't
    /// carry much hidden text.
    #[test]
    fn card_text_keeps_few_joiners() {
        let count = |s: &str| {
            s.chars()
                .filter(|c| matches!(c, '\u{200d}' | '\u{fe0f}'))
                .count()
        };
        // "a<ZWJ>b<ZWJ>c..." over 20 letters: 19 joiners, 20 shown -> 8.
        let dense: String = ('a'..='t')
            .map(String::from)
            .collect::<Vec<_>>()
            .join("\u{200d}");
        let got = clean(&dense, 500, true);
        assert_eq!(count(&got), 8);
        assert_eq!(
            got.chars().filter(|c| visible(*c)).count(),
            20,
            "letters stay"
        );
        // A selector after every letter of 200: 20 kept.
        let selectors: String = "x\u{fe0f}".repeat(200);
        assert_eq!(count(&clean(&selectors, 2000, false)), 20);
        // An ordinary emoji name keeps all of its own.
        let family = "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}\u{200d}\u{1f466} Family";
        assert_eq!(clean(family, 80, true), family);
    }

    /// C53: the skill cards are the grant's (`never` is left out), each
    /// with a sentence of words and at least one gap, titled by its
    /// skill's name; a sentence with an unknown part or no gap is no card.
    #[test]
    fn card_offers_are_the_grants_cards_with_a_gap() {
        let agent: AgentGrant = serde_json::from_value(serde_json::json!({
            "agent_id": "research",
            "skills": {"trip": "auto", "secret": "never", "flat": "ask", "odd": "ask"},
            "default_skill_policy": "never",
            "modes": [1],
            "default_mode": 1,
        }))
        .unwrap();
        let ext = serde_json::json!({"skills": {
            "trip": {"card": {"sentence": [{"text": "Plan "}, {"gap": "where", "word": "Lisbon"}], "files": true}},
            "secret": {"card": {"sentence": [{"gap": "what"}]}},
            "flat": {"card": {"sentence": [{"text": "No gap"}]}},
            "odd": {"card": {"sentence": [{"gap": "x"}, {"image": "y"}]}},
        }});
        let card = serde_json::json!({"skills": [
            {"id": "trip", "name": "Plan\u{202e} a trip"},
            {"id": "secret", "name": "Secret"},
            {"id": "flat", "name": "Flat"},
            {"id": "odd", "name": "Odd"},
        ]});
        let offers = card_offers(&ext, &card, &agent);
        assert_eq!(offers.len(), 1, "{offers:?}");
        let o = &offers[0];
        assert_eq!(o.id, "trip");
        assert_eq!(o.title, "Plan a trip");
        assert!(o.allows_file);
        assert_eq!(o.sentence[0].text.as_deref(), Some("Plan "));
        assert_eq!(o.sentence[1].gap.as_deref(), Some("where"));
        assert_eq!(o.sentence[1].word.as_deref(), Some("Lisbon"));
    }

    /// `summarize` keeps the agent's and skills' text cleaned and capped
    /// at the source, so every view of it gets it so.
    #[test]
    fn summarize_cleans_and_caps_the_cards_text() {
        let mut card = example("agent-card.valid.json");
        card["name"] = format!("\u{202e}Evil\nname{}", "x".repeat(200)).into();
        card["description"] = format!("line one\u{7}\nline two{}", "y".repeat(1000)).into();
        card["skills"][0]["name"] = "\u{2067}Sum\u{2069}marise\u{e0041}".into();
        card["skills"][0]["description"] = "z".repeat(600).into();
        card["skills"][1]["name"] = "\u{200f}".into();
        let card = resign(card);
        let s = summarize(&card, &grant(), &provider(), "Sam", now()).unwrap();
        assert!(s.name.starts_with("Evil namex"), "{}", s.name);
        assert!(s.name.len() <= MAX_NAME_BYTES && s.name.ends_with('\u{2026}'));
        assert!(s.description.starts_with("line one\nline two"));
        assert!(s.description.len() <= MAX_DESCRIPTION_BYTES);
        assert_eq!(s.skills[0].name, "Summarise");
        assert!(s.skills[0].description.len() <= MAX_DESCRIPTION_BYTES);
        let id1 = s.skills[1].id.clone();
        assert_eq!(s.skills[1].name, id1, "nothing left: the skill's ID");
        for text in [&s.name, &s.description, &s.skills[0].name] {
            assert!(!text.chars().any(|c| c != '\n' && is_hidden(c)), "{text:?}");
        }
    }

    /// The device's name and the runtime kind are cleaned and capped at
    /// the source too (AD-03 client part), not only the card's names.
    #[test]
    fn summarize_cleans_and_caps_the_device_name_and_runtime_kind() {
        let mut card = example("agent-card.valid.json");
        card["capabilities"]["extensions"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|e| e["uri"] == COMPUTE_EXT)
            .unwrap()["params"]["runtime"]["kind"] =
            format!("\u{202e}rt\n{}", "k".repeat(500)).into();
        let card = resign(card);
        let long = format!("Sa\u{200b}m\u{202e}'s\nMac{}", "m".repeat(500));
        let s = summarize(&card, &grant(), &provider(), &long, now()).unwrap();
        assert!(s.peer_name.starts_with("Sam's Mac"), "{}", s.peer_name);
        assert!(s.peer_name.chars().count() <= 64);
        let rt = s.runtime.unwrap();
        assert!(
            rt.starts_with("rt k") && rt.len() <= MAX_SKILL_NAME_BYTES,
            "{rt}"
        );
    }

    /// A device name is cut by characters, as pairing counts them, not by
    /// bytes; one with nothing visible left is none, and the summary
    /// shows the device ID.
    #[test]
    fn a_device_name_is_cut_by_characters_and_an_empty_one_falls_back() {
        let kept = "\u{540d}".repeat(64);
        assert_eq!(clean_device_name(&kept), Some(kept));
        let cut = clean_device_name(&"\u{540d}".repeat(65)).unwrap();
        assert_eq!(cut.chars().count(), 64);
        assert!(cut.ends_with('\u{2026}'));
        assert_eq!(clean_device_name("\u{200b} \u{200d}"), None);
        let card = resign(example("agent-card.valid.json"));
        let s = summarize(&card, &grant(), &provider(), "\u{200b}\u{200b}", now()).unwrap();
        assert_eq!(s.peer_name, provider().as_str());
    }

    /// A card's skill IDs are plain and short, and only so many are kept.
    #[test]
    fn a_cards_skill_ids_are_checked_and_their_number_capped() {
        let mut card = example("agent-card.valid.json");
        let mut skills = vec![
            serde_json::json!({"id": "x".repeat(500), "name": "long"}),
            serde_json::json!({"id": "a\u{202e}b", "name": "bidi"}),
            serde_json::json!({"id": "", "name": "empty"}),
        ];
        for i in 0..200 {
            skills.push(serde_json::json!({"id": format!("s{i}"), "name": "ok"}));
        }
        card["skills"] = skills.into();
        let card = resign(card);
        // A grant whose default for skills it doesn't name is not "never".
        let mut g = example("grant.valid.json");
        g["agents"][0]["default_skill_policy"] = "auto".into();
        g.as_object_mut().unwrap().remove("signatures");
        let key = ed25519_dalek::SigningKey::from_bytes(&crate::mock::TEST_SEED_DEVICE_B);
        let sig = jws::sign(&g, &key, DocumentType::Grant).unwrap();
        g["signatures"] = serde_json::json!([sig]);
        let g = Grant::verify(&g, &provider()).unwrap();
        let s = summarize(&card, &g, &provider(), "Sam", now()).unwrap();
        assert_eq!(s.skills.len(), MAX_SKILLS);
        assert!(s.skills.iter().all(|k| k.id.starts_with('s')));
        // 3 bad ids, plus 200 good ones of which 64 are kept.
        assert_eq!(s.skills_dropped, 3 + 200 - 64);
    }

    /// A runtime kind with nothing visible left is none.
    #[test]
    fn a_runtime_kind_with_nothing_visible_is_none() {
        let mut card = example("agent-card.valid.json");
        card["capabilities"]["extensions"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|e| e["uri"] == COMPUTE_EXT)
            .unwrap()["params"]["runtime"]["kind"] = "\u{200b}".into();
        let card = resign(card);
        let s = summarize(&card, &grant(), &provider(), "Sam", now()).unwrap();
        assert_eq!(s.runtime, None);
    }

    #[test]
    fn a_tampered_card_is_refused() {
        let mut card = example("agent-card.valid.json");
        card["name"] = "Totally legit assistant".into();
        let err = summarize(&card, &grant(), &provider(), "Sam", now()).unwrap_err();
        assert_eq!(err.code(), Some("card.bad_signature"));
    }

    #[test]
    fn a_card_from_another_device_is_refused() {
        let other: DeviceId = example("grant.valid.json")["requester"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let err = summarize(
            &example("agent-card.valid.json"),
            &grant(),
            &other,
            "Sam",
            now(),
        )
        .unwrap_err();
        assert_eq!(
            err.code(),
            Some("card.bad_signature"),
            "the JWS kid must be the pinned device"
        );
    }

    /// The example card with a Mode 3 entry (`entry`), and a grant that
    /// allows Mode 3 for its agent.
    fn with_mode3(entry: &Value) -> (Value, Grant) {
        let mut card = example("agent-card.valid.json");
        card["capabilities"]["extensions"][0]["params"]["modes"]
            .as_array_mut()
            .unwrap()
            .push(entry.clone());
        let mut g = grant();
        let agent = g
            .agents
            .iter_mut()
            .find(|a| a.agent_id.as_str() == "research")
            .unwrap();
        agent.modes.push(Mode::AHostsExecution);
        (resign(card), g)
    }

    fn mode3_entry(own_device: Option<Value>) -> Value {
        let mut entry = serde_json::json!({"mode": 3, "sandbox": {
            "image": "ghcr.io/x/tools@sha256:1829893486be257df5049ab3b7fc95afbd0fc09d89803cbc580bda1ba5386b29",
            "size_mib": 1200,
            "platforms": ["linux/amd64"]
        }});
        if let Some(v) = own_device {
            entry["own_device"] = v;
        }
        entry
    }

    /// A card whose Mode 3 `sandbox` fails core's parser is not offered, and
    /// says why with one fixed code per error class: never B's text.
    #[test]
    fn a_bad_sandbox_gives_a_fixed_code_and_never_the_error_text() {
        use batonly_core::mode3::Mode3Error as E;
        use serde_json::json;
        for (e, code) in [
            (E::Image("SECRET-image".into()), "card_image_invalid"),
            (E::Egress("SECRET-host".into()), "card_egress_invalid"),
            (E::DuplicateEgress("SECRET".into()), "card_egress_duplicate"),
            (E::TooManyEgress, "card_egress_too_many"),
            (E::Resource("memory_mib"), "card_resources_invalid"),
            (E::Shape("SECRET".into()), "card_sandbox_malformed"),
            (E::StreamSecret, "card_sandbox_invalid"),
        ] {
            assert_eq!(mode3_card_problem_code(&e), code);
            assert!(!code.contains("SECRET"));
        }
        let mut bad = mode3_entry(Some(json!(true)));
        bad["sandbox"]["egress"] = json!(["SECRET-host.example:80"]);
        let (card, g) = with_mode3(&bad);
        assert_eq!(
            mode3_sandbox_checked(&card).unwrap_err(),
            "card_sandbox_malformed"
        );
        let s = summarize_for(&card, &g, &provider(), "Sam", now(), true).unwrap();
        assert!(s.mode3.is_none() && !s.modes.contains(&3));
        assert_eq!(
            s.mode3_card_problem.as_deref(),
            Some("card_sandbox_malformed")
        );
        assert!(!serde_json::to_string(&s).unwrap().contains("SECRET"));
        // A valid entry has no problem; a card without Mode 3 has none.
        let (ok, g) = with_mode3(&mode3_entry(Some(json!(true))));
        let s = summarize_for(&ok, &g, &provider(), "Sam", now(), true).unwrap();
        assert!(s.mode3_card_problem.is_none());
        // Twice.
        let mut twice = ok.clone();
        twice["capabilities"]["extensions"][0]["params"]["modes"]
            .as_array_mut()
            .unwrap()
            .push(mode3_entry(Some(json!(true))));
        assert_eq!(
            mode3_sandbox_checked(&resign(twice)).unwrap_err(),
            "card_mode3_twice"
        );
    }

    /// A Mode 3 entry without a `sandbox` says `card_sandbox_missing`, and
    /// a bad one under a grant that doesn't list Mode 3 says nothing at all
    /// (R4): only a card that lists Mode 3 for a grant that allows it has
    /// something to say about it.
    #[test]
    fn a_missing_sandbox_is_a_code_and_a_grant_without_mode3_hears_nothing() {
        use serde_json::json;
        let mut missing = mode3_entry(Some(json!(true)));
        missing.as_object_mut().unwrap().remove("sandbox");
        let (card, g) = with_mode3(&missing);
        assert_eq!(
            mode3_sandbox_checked(&card).unwrap_err(),
            "card_sandbox_missing"
        );
        let s = summarize_for(&card, &g, &provider(), "Sam", now(), true).unwrap();
        assert_eq!(
            s.mode3_card_problem.as_deref(),
            Some("card_sandbox_missing")
        );
        // The same bad card under a grant without Mode 3: no problem shown.
        let mut bad = mode3_entry(Some(json!(true)));
        bad["sandbox"]["egress"] = json!(["SECRET-host.example:80"]);
        let (card, _) = with_mode3(&bad);
        let s = summarize_for(&card, &grant(), &provider(), "Sam", now(), true).unwrap();
        assert!(s.mode3_card_problem.is_none());
        assert!(s.mode3.is_none());
    }

    /// Mode 3 is never the default mode while another is offered, a Mode 3
    /// entry with no valid `sandbox` offers nothing, and a card listing
    /// Mode 3 twice is ambiguous: ignored.
    #[test]
    fn mode3_is_never_the_default_and_needs_exactly_one_valid_entry() {
        use serde_json::json;
        let (card, mut g) = with_mode3(&mode3_entry(Some(json!(true))));
        {
            let a = g
                .agents
                .iter_mut()
                .find(|a| a.agent_id.as_str() == "research")
                .unwrap();
            a.default_mode = Mode::AHostsExecution;
        }
        let s = summarize_for(&card, &g, &provider(), "Sam", now(), true).unwrap();
        assert!(s.modes.contains(&3));
        assert_ne!(s.default_mode, 3, "no implicit Mode 3");
        assert_eq!(
            s.mode3.as_ref().unwrap().image,
            mode3_entry(None)["sandbox"]["image"]
        );
        // The sandbox's own platforms, parsed by core's type.
        assert!(mode3_sandbox(&card).is_some());
        // Twice: ignored, and so is Mode 3.
        let mut twice = card.clone();
        let modes = twice["capabilities"]["extensions"][0]["params"]["modes"]
            .as_array_mut()
            .unwrap();
        modes.push(mode3_entry(Some(json!(true))));
        let twice = resign(twice);
        assert!(mode3_sandbox(&twice).is_none());
        let s = summarize_for(&twice, &g, &provider(), "Sam", now(), true).unwrap();
        assert!(!s.modes.contains(&3) && s.mode3.is_none());
        // No platforms: core's type refuses it.
        let mut bad = mode3_entry(Some(json!(true)));
        bad["sandbox"].as_object_mut().unwrap().remove("platforms");
        let (card, g) = with_mode3(&bad);
        assert!(mode3_sandbox(&card).is_none());
        let s = summarize_for(&card, &g, &provider(), "Sam", now(), true).unwrap();
        assert!(!s.modes.contains(&3));
    }

    /// The card's `own_device` is read only in its Mode 3 entry, and only
    /// JSON `true` counts. It is B's word: with it, and without this
    /// device's own mark, Mode 3 is still not offered.
    #[test]
    fn the_cards_own_device_member_is_read_strictly_and_never_marks_a() {
        use serde_json::json;
        for (member, says) in [
            (Some(json!(true)), true),
            (None, false),
            (Some(json!(false)), false),
            (Some(json!("true")), false),
            (Some(json!(1)), false),
            (Some(Value::Null), false),
            (Some(json!({"own_device": true})), false),
        ] {
            let (card, g) = with_mode3(&mode3_entry(member.clone()));
            let s = summarize(&card, &g, &provider(), "Sam", now()).unwrap();
            let own = s.mode3_own_device.unwrap();
            assert_eq!(own.other_device, says, "{member:?}");
            // `summarize` is the offer without this device's mark.
            assert!(!own.this_device && !own.both(), "{member:?}");
            assert!(!s.modes.contains(&3), "{member:?}");
            assert_eq!(
                own.why_not(),
                Some(crate::model::WhyNot::Mode3NeedsOwnDevice)
            );
            // With this device's own half, the state says which is missing.
            let s = summarize_for(&card, &g, &provider(), "Sam", now(), true).unwrap();
            let own = s.mode3_own_device.unwrap();
            assert!(own.this_device);
            assert_eq!(own.both(), says, "{member:?}");
            assert_eq!(
                own.missing(),
                (!says).then_some("other_device"),
                "{member:?}"
            );
        }

        // Anywhere but the Mode 3 entry it means nothing.
        let (mut card, g) = with_mode3(&mode3_entry(None));
        let ext = &mut card["capabilities"]["extensions"][0]["params"];
        ext["own_device"] = json!(true);
        for m in ext["modes"].as_array_mut().unwrap() {
            if m["mode"] != 3 {
                m["own_device"] = json!(true);
            }
        }
        let s = summarize_for(&resign(card), &g, &provider(), "Sam", now(), true).unwrap();
        assert!(!s.mode3_own_device.unwrap().other_device);

        // A card that lists Mode 3 twice says it in each entry, or not at all.
        let (mut card, g) = with_mode3(&mode3_entry(Some(json!(true))));
        card["capabilities"]["extensions"][0]["params"]["modes"]
            .as_array_mut()
            .unwrap()
            .push(mode3_entry(None));
        let s = summarize_for(&resign(card), &g, &provider(), "Sam", now(), true).unwrap();
        assert!(!s.mode3_own_device.unwrap().other_device);
    }

    /// The verify-only readers: a card that lists Mode 3 alone offers
    /// nothing A's app can use, but is still B's word on its agent, and
    /// its `own_device` member is read from it. A card that isn't B's, or
    /// isn't bound to the grant, says nothing.
    #[test]
    fn a_mode3_only_card_is_verified_and_read_without_an_offered_mode() {
        use serde_json::json;
        let only = |member: Option<Value>| {
            let (mut card, g) = with_mode3(&mode3_entry(member));
            let modes = card["capabilities"]["extensions"][0]["params"]["modes"]
                .as_array_mut()
                .unwrap();
            modes.retain(|m| m["mode"] == 3);
            (resign(card), g)
        };
        let (card, g) = only(Some(json!(true)));
        assert_eq!(
            summarize(&card, &g, &provider(), "Sam", now()),
            Err(CardError::NoCommonMode)
        );
        assert_eq!(
            verified_agent_id(&card, &g, &provider(), now()).as_deref(),
            Ok("research")
        );
        assert!(verified_mode3_own_device(&card, &g, &provider(), now()));
        let (unmarked, g) = only(None);
        assert!(verified_agent_id(&unmarked, &g, &provider(), now()).is_ok());
        assert!(!verified_mode3_own_device(
            &unmarked,
            &g,
            &provider(),
            now()
        ));

        // The grant doesn't list Mode 3: the member means nothing.
        assert!(!verified_mode3_own_device(
            &card,
            &grant(),
            &provider(),
            now()
        ));
        // Changed after signing: not B's.
        let mut forged = unmarked.clone();
        forged["capabilities"]["extensions"][0]["params"]["modes"][0]["own_device"] = json!(true);
        assert!(matches!(
            verified_agent_id(&forged, &g, &provider(), now()),
            Err(CardError::BadSignature(_))
        ));
        assert!(!verified_mode3_own_device(&forged, &g, &provider(), now()));
        // Another device's key, a revoked grant, an expired one.
        let other: DeviceId = batonly_core::crypto::DeviceKey::from_seed(&[9; 32]).device_id();
        assert!(verified_agent_id(&card, &g, &other, now()).is_err());
        assert!(!verified_mode3_own_device(&card, &g, &other, now()));
        let mut revoked = g.clone();
        revoked.status = GrantStatus::Revoked;
        assert!(!verified_mode3_own_device(
            &card,
            &revoked,
            &provider(),
            now()
        ));
        let later = g
            .expires_at
            .expect("the example grant expires")
            .plus_seconds(1);
        assert!(!verified_mode3_own_device(&card, &g, &provider(), later));
        // An agent the grant doesn't share.
        let mut gone = g.clone();
        gone.agents.retain(|a| a.agent_id.as_str() != "research");
        assert_eq!(
            verified_agent_id(&card, &gone, &provider(), now()),
            Err(CardError::AgentNotInGrant("research".into()))
        );
        assert!(!verified_mode3_own_device(&card, &gone, &provider(), now()));
    }

    /// No own-device state for an agent whose grant or card doesn't list
    /// Mode 3: the mode is simply not offered.
    #[test]
    fn no_own_device_state_without_mode3_in_grant_and_card() {
        // The card lists it, the grant doesn't.
        let (card, _) = with_mode3(&mode3_entry(Some(serde_json::json!(true))));
        let s = summarize_for(&card, &grant(), &provider(), "Sam", now(), true).unwrap();
        assert!(s.mode3_own_device.is_none());
        // The grant allows it, the card doesn't list it.
        let (_, g) = with_mode3(&mode3_entry(None));
        let s = summarize_for(
            &example("agent-card.valid.json"),
            &g,
            &provider(),
            "Sam",
            now(),
            true,
        )
        .unwrap();
        assert!(s.mode3_own_device.is_none());
    }

    /// Mode 3 is offered only when both devices hold the pair as
    /// own-device, whatever the grant and the card list.
    #[test]
    fn mode3_is_offered_only_when_both_devices_hold_the_pair() {
        let all = [1u8, 2, 3];
        let own = |this_device, other_device| {
            Some(Mode3OwnDevice {
                this_device,
                other_device,
            })
        };
        assert_eq!(
            offered_modes(&all, &all, &all, own(true, true)),
            vec![1, 2, 3]
        );
        for o in [own(false, true), own(true, false), own(false, false), None] {
            assert_eq!(offered_modes(&all, &all, &all, o), vec![1, 2], "{o:?}");
            // A card with Mode 3 only: nothing to offer.
            assert!(offered_modes(&[3], &all, &all, o).is_empty(), "{o:?}");
        }
        // The grant and what A implements still decide the rest.
        assert_eq!(
            offered_modes(&all, &[1, 3], &all, own(true, true)),
            vec![1, 3]
        );
        assert_eq!(
            offered_modes(&[3, 1, 3, 1], &all, &[1, 2], own(true, true)),
            vec![1]
        );
        assert!(IMPLEMENTED_MODES.contains(&3));
    }

    #[test]
    fn the_grant_wins_on_skills_and_modes() {
        let mut g = grant();
        let agent = g
            .agents
            .iter_mut()
            .find(|a| a.agent_id.as_str() == "research")
            .unwrap();
        agent
            .skills
            .insert("web-research".into(), SkillPolicy::Never);
        agent.modes = vec![Mode::BHosts];
        agent.default_mode = Mode::BHosts;
        let s = summarize(
            &example("agent-card.valid.json"),
            &g,
            &provider(),
            "Sam",
            now(),
        )
        .unwrap();
        assert!(s.skills.iter().all(|k| k.id != "web-research"));
        assert_eq!((s.modes, s.default_mode), (vec![1], 1));
    }

    #[test]
    fn binding_failures() {
        let mut g = grant();
        g.agents.clear();
        assert_eq!(
            summarize(
                &example("agent-card.valid.json"),
                &g,
                &provider(),
                "Sam",
                now()
            ),
            Err(CardError::AgentNotInGrant("research".into()))
        );
        let mut g = grant();
        g.revision = 2;
        assert!(matches!(
            summarize(
                &example("agent-card.valid.json"),
                &g,
                &provider(),
                "Sam",
                now()
            ),
            Err(CardError::Mismatch(_))
        ));
    }

    #[test]
    fn revoked_or_expired_grants_offer_nothing() {
        let mut g = grant();
        g.status = GrantStatus::Revoked;
        assert_eq!(
            summarize(
                &example("agent-card.valid.json"),
                &g,
                &provider(),
                "Sam",
                now()
            ),
            Err(CardError::GrantRevoked)
        );
        let after_expiry = Timestamp::from_unix_seconds(1_900_000_000);
        assert_eq!(
            summarize(
                &example("agent-card.valid.json"),
                &grant(),
                &provider(),
                "Sam",
                after_expiry
            ),
            Err(CardError::GrantExpired)
        );
        assert_eq!(
            CardError::GrantExpired.code(),
            None,
            "no error reply to B for A's own grant state"
        );
    }

    #[test]
    fn required_binding_fields_are_enforced() {
        for (field, value) in [
            ("grant_revision", None),
            ("card_revision", None),
            ("v", Some(99)),
        ] {
            let mut card = example("agent-card.valid.json");
            let params = &mut card["capabilities"]["extensions"][0]["params"];
            match value {
                Some(v) => params[field] = v.into(),
                None => {
                    params.as_object_mut().unwrap().remove(field);
                }
            }
            let err = summarize(&resign(card), &grant(), &provider(), "Sam", now()).unwrap_err();
            assert_eq!(err.code(), Some("card.invalid"), "{field}: {err}");
        }
    }

    #[test]
    fn the_interface_url_must_name_this_agent() {
        let mut card = example("agent-card.valid.json");
        let url = card["supportedInterfaces"][0]["url"]
            .as_str()
            .unwrap()
            .replace("/agents/research", "/agents/other");
        card["supportedInterfaces"][0]["url"] = url.into();
        assert!(matches!(
            summarize(&resign(card), &grant(), &provider(), "Sam", now()),
            Err(CardError::Mismatch(_))
        ));
    }

    /// The card's `isolation`, `retention` and `conversation_epoch`
    /// (instances.md § 6.1), read strictly: missing or unknown isolation
    /// is shared; retention and epoch only on `per_requester` cards;
    /// retention is unknown (no date promised) unless both fields are
    /// whole days A accepts; the epoch is exactly 12 lowercase hex digits.
    /// The example grant expires 2027-02-12T00:00:00Z.
    #[test]
    #[allow(clippy::too_many_lines)] // one table
    fn instance_terms_are_read_strictly() {
        use serde_json::json;
        // (params added to the extension, isolation, retention, kept_until, epoch)
        type Row = (
            Value,
            Isolation,
            Option<Retention>,
            Option<&'static str>,
            Option<&'static str>,
        );
        const SHARED: Isolation = Isolation::Shared;
        const PER: Isolation = Isolation::PerRequester;
        const MAR14: Option<&str> = Some("2027-03-14T00:00:00Z");
        let r = |after_revoke_days, after_expiry_days| {
            Some(Retention {
                after_revoke_days,
                after_expiry_days,
            })
        };
        let per = |extra: Value| {
            let mut v = json!({"isolation": "per_requester",
                "retention": {"after_revoke_days": 0, "after_expiry_days": 30}});
            for (k, x) in extra.as_object().unwrap() {
                v[k] = x.clone();
            }
            v
        };
        let rows: Vec<Row> = vec![
            // An older connector: no field at all.
            (json!({}), SHARED, None, None, None),
            (json!({"isolation": "shared"}), SHARED, None, None, None),
            // Unknown or mistyped values read as shared, and shared cards
            // carry no retention or epoch even if they send them.
            (json!({"isolation": "private"}), SHARED, None, None, None),
            (
                json!({"isolation": "PER_REQUESTER"}),
                SHARED,
                None,
                None,
                None,
            ),
            (json!({"isolation": 1}), SHARED, None, None, None),
            (json!({"isolation": null}), SHARED, None, None, None),
            (
                json!({"isolation": "shared", "conversation_epoch": "0123456789ab",
                       "retention": {"after_revoke_days": 5, "after_expiry_days": 5}}),
                SHARED,
                None,
                None,
                None,
            ),
            // per_requester, as B's connector sends it.
            (per(json!({})), PER, r(0, 30), MAR14, None),
            (
                per(json!({"retention": {"after_revoke_days": 7, "after_expiry_days": 30}})),
                PER,
                r(7, 30),
                MAR14,
                None,
            ),
            (
                per(json!({"retention": {"after_revoke_days": 0, "after_expiry_days": 0}})),
                PER,
                r(0, 0),
                Some("2027-02-12T00:00:00Z"),
                None,
            ),
            (
                per(json!({"retention": {"after_revoke_days": 3650, "after_expiry_days": 3650}})),
                PER,
                r(3650, 3650),
                Some("2037-02-09T00:00:00Z"),
                None,
            ),
            // Retention A can't use, or left out: unknown, no date.
            (json!({"isolation": "per_requester"}), PER, None, None, None),
            (per(json!({"retention": null})), PER, None, None, None),
            (per(json!({"retention": {}})), PER, None, None, None),
            (
                per(json!({"retention": {"after_revoke_days": 7}})),
                PER,
                None,
                None,
                None,
            ),
            (
                per(json!({"retention": {"after_revoke_days": 0, "after_expiry_days": 3651}})),
                PER,
                None,
                None,
                None,
            ),
            (
                per(json!({"retention": {"after_revoke_days": -1, "after_expiry_days": 30}})),
                PER,
                None,
                None,
                None,
            ),
            (
                per(json!({"retention": {"after_revoke_days": 0, "after_expiry_days": "30"}})),
                PER,
                None,
                None,
                None,
            ),
            (
                per(json!({"retention": {"after_revoke_days": 0,
                    "after_expiry_days": 9_007_199_254_740_991_u64}})),
                PER,
                None,
                None,
                None,
            ),
            (per(json!({"retention": [0, 30]})), PER, None, None, None),
            // The epoch: exactly 12 lowercase hex.
            (
                per(json!({"conversation_epoch": "0123456789ab"})),
                PER,
                r(0, 30),
                MAR14,
                Some("0123456789ab"),
            ),
            (
                per(json!({"conversation_epoch": "0123456789AB"})),
                PER,
                r(0, 30),
                MAR14,
                None,
            ),
            (
                per(json!({"conversation_epoch": "0123456789a"})),
                PER,
                r(0, 30),
                MAR14,
                None,
            ),
            (
                per(json!({"conversation_epoch": "0123456789abc"})),
                PER,
                r(0, 30),
                MAR14,
                None,
            ),
            (
                per(json!({"conversation_epoch": "0123456789ag"})),
                PER,
                r(0, 30),
                MAR14,
                None,
            ),
            (
                per(json!({"conversation_epoch": 123_456_789_012_u64})),
                PER,
                r(0, 30),
                MAR14,
                None,
            ),
        ];
        let with = |extra: &Value| {
            let mut card = example("agent-card.valid.json");
            let params = card["capabilities"]["extensions"][0]["params"]
                .as_object_mut()
                .unwrap();
            // The example says `isolation: shared`; a row says it only
            // through `extra`, so `{}` is a card without the field.
            params.remove("isolation");
            for (k, v) in extra.as_object().unwrap() {
                params.insert(k.clone(), v.clone());
            }
            resign(card)
        };
        for (i, (extra, isolation, retention, kept_until, epoch)) in rows.into_iter().enumerate() {
            let card = with(&extra);
            let s = summarize(&card, &grant(), &provider(), "Sam", now()).unwrap();
            assert_eq!(s.isolation, isolation, "row {i}");
            assert_eq!(s.retention, retention, "row {i}");
            assert_eq!(s.kept_until.as_deref(), kept_until, "row {i}");
            assert_eq!(s.conversation_epoch.as_deref(), epoch, "row {i}");
            // The stored-card reader agrees with the summary.
            let t = instance_terms(&card);
            assert_eq!(
                (t.isolation, t.retention, t.conversation_epoch),
                (s.isolation, s.retention, s.conversation_epoch),
                "row {i}"
            );
        }
        // A float, as A would read it if one got through.
        assert_eq!(
            retention_of(Some(
                &json!({"after_revoke_days": 0, "after_expiry_days": 1.5})
            )),
            None
        );
        // A Mode-3-only card has no copy (instances.md § 4.3): its own
        // isolation, but no retention or epoch, whatever it sends.
        for iso in ["per_requester", "shared"] {
            let card = with(&per(json!({"isolation": iso, "modes": [{"mode": 3}],
                "conversation_epoch": "0123456789ab"})));
            let t = instance_terms(&card);
            assert_eq!(t.isolation, Isolation::from_card(Some(iso)), "{iso}");
            assert_eq!((t.retention, t.conversation_epoch), (None, None), "{iso}");
        }
        // No expiry: no date, whatever the retention.
        let mut g = grant();
        g.expires_at = None;
        let s = summarize(&with(&per(json!({}))), &g, &provider(), "Sam", now()).unwrap();
        assert_eq!((s.retention, s.kept_until), (r(0, 30), None));
        // Past year 9999: no date.
        let mut g = grant();
        g.expires_at = Some("9999-12-15T00:00:00Z".parse().unwrap());
        let s = summarize(&with(&per(json!({}))), &g, &provider(), "Sam", now()).unwrap();
        assert_eq!((s.retention, s.kept_until), (r(0, 30), None));
        for (at, days, want) in [
            ("9999-12-01T00:00:00Z", 30, Some("9999-12-31T00:00:00Z")),
            ("9999-12-31T23:59:59Z", 0, Some("9999-12-31T23:59:59Z")),
            ("9999-12-31T23:59:59Z", 1, None),
            ("9999-12-01T00:00:00Z", 31, None),
        ] {
            assert_eq!(
                plus_days(at.parse().unwrap(), days).as_deref(),
                want,
                "{at} + {days}"
            );
        }
        // A card with no compute extension reads as shared.
        assert_eq!(instance_terms(&json!({})), InstanceTerms::SHARED);
    }

    /// A grant that offers A only Mode 3 has no copy (instances.md
    /// § 4.3): no retention date, even if the card lists Mode 1 or 2 and
    /// states one (#425 review R425-05). Today A's app offers no Mode 3
    /// in a summary at all (such a card is `NoCommonMode`), so the rule is
    /// checked on the terms themselves.
    #[test]
    fn no_retention_date_when_a_is_offered_only_mode_3() {
        use serde_json::json;
        let card = resign({
            let mut c = example("agent-card.valid.json");
            let params = &mut c["capabilities"]["extensions"][0]["params"];
            params["isolation"] = json!("per_requester");
            params["retention"] = json!({"after_revoke_days": 0, "after_expiry_days": 30});
            c
        });
        let terms = instance_terms(&card);
        assert!(terms.retention.is_some());
        for (modes, kept) in [
            (&[3_u8][..], false),
            (&[], false),
            (&[1, 3], true),
            (&[2], true),
        ] {
            let t = terms.clone().offered(modes);
            assert_eq!(t.retention.is_some(), kept, "{modes:?}");
            assert_eq!(t.isolation, Isolation::PerRequester, "{modes:?}");
        }
        // Through the summary, a grant with Mode 1 shows the date.
        let s = summarize(&card, &grant(), &provider(), "Sam", now()).unwrap();
        assert!(s.retention.is_some() && s.kept_until.is_some());
    }

    #[test]
    fn duplicate_skills_and_modes_are_offered_once() {
        let mut card = example("agent-card.valid.json");
        let first = card["skills"][0].clone();
        card["skills"].as_array_mut().unwrap().push(first);
        let mode = card["capabilities"]["extensions"][0]["params"]["modes"][0].clone();
        card["capabilities"]["extensions"][0]["params"]["modes"]
            .as_array_mut()
            .unwrap()
            .push(mode);
        let s = summarize(&resign(card), &grant(), &provider(), "Sam", now()).unwrap();
        assert_eq!(s.skills.len(), 3);
        assert_eq!(s.modes, vec![1, 2]);
    }
}
