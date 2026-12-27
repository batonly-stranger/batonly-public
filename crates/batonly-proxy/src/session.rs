//! One Mode 2 task's proxy session: admission, the `max_tokens` clamp,
//! metering, reconciliation, the kill switch and usage records.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use batonly_core::grant::Caps;
use batonly_core::types::Timestamp;
use ed25519_dalek::SigningKey;
use serde_json::{Map, Value, json};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::money::{dollars_for_humans, format_pico, parse_pico_ceil};
use crate::price::ModelPrice;
use crate::privacy::{ByokSource, PrivacyEvent, PrivacyStage};
use crate::reason::Reason;
use crate::record::{self, ModelTotals, RecordInput, TaskRef, UsageRecord, UsageTotals};
use crate::routing::{CANCELLING_PROVIDERS, CancelRouting};
use crate::secret::Secret;

/// A's per-task model key, as received in the task's `credential`.
#[derive(Debug, Clone)]
pub struct Credential {
    /// The key. Never logged; `Debug` redacts it.
    pub api_key: Secret,
    /// When the key expires; requests at or after it are refused with
    /// `key_expired`.
    pub expires_at: Option<Timestamp>,
}

/// Who pays for a session's model calls (a usage record's `payer`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Payer {
    /// Mode 2: A's per-task key ([`SessionParams::credential`]). Needs a
    /// spend cap; the proxy owns the request's provider routing (cancelling
    /// providers, zero data retention, `max_price`) and maps key errors to
    /// cap and key reasons.
    #[default]
    Requester,
    /// Mode 1 (#284): B's own key, the one the pass-through proxy holds
    /// ([`crate::Passthrough`]); the session's `credential` is not used.
    /// The task's caps are counted and enforced as in Mode 2, a spend cap
    /// only where the model has a price. B's request routing is left as
    /// the agent sent it (no forced privacy routing, cancelling providers
    /// or `max_price`), upstream errors pass through unchanged (B's key is
    /// not A's: no key reasons), and BYOK on B's own account is B's
    /// business (not reported, never ends the task).
    Provider,
}

impl Payer {
    /// The usage record's `mode` and `payer`.
    #[must_use]
    pub fn mode_and_payer(self) -> (u64, &'static str) {
        match self {
            Self::Requester => (2, "requester"),
            Self::Provider => (1, "provider"),
        }
    }
}

/// Everything the proxy needs to run one task.
#[derive(Debug, Clone)]
pub struct SessionParams {
    /// Whose task this is, for the usage records.
    pub task: TaskRef,
    /// A's key (Mode 2). Ignored for [`Payer::Provider`], whose calls use
    /// B's key from [`crate::Passthrough`].
    pub credential: Credential,
    /// Who pays: Mode 2 ([`Payer::Requester`]) or Mode 1
    /// ([`Payer::Provider`]).
    pub payer: Payer,
    /// The task's effective caps. `spend_usd` is required in Mode 2; in
    /// Mode 1 it is optional, and only enforced for a model with a price.
    pub caps: Caps,
    /// When the task started (first `WORKING`). Defaults to now. Wall-clock
    /// is counted from here. After a restart (#43) the connector passes the
    /// persisted value together with `prior` and `prior_seq`.
    pub started_at: Option<Timestamp>,
    /// B's device key, which signs the usage records.
    pub signer: SigningKey,
    /// Usage carried over from earlier attempts or before a restart, since
    /// caps count across both ([grant.md §
    /// Caps](../../../docs/protocol/grant.md#caps)).
    pub prior: UsageTotals,
    /// The last usage record `seq` sent for this task before a restart (0
    /// for a new task). Records continue above it (each record's `seq` is
    /// one more than the last, up to the limit of `next_seq`), so A, which
    /// keeps the highest `seq`, does not ignore them.
    pub prior_seq: u64,
    /// The provider's OpenAI-compatible base URL for this task's key (from
    /// the credential's `base_url`); `None` uses the proxy's configured
    /// upstream. Checked like [`crate::ProxyConfig::upstream_base_url`].
    pub upstream_base_url: Option<String>,
    /// The model the shared profile is configured with, if known. Its listed
    /// price decides when what is left cannot buy even the smallest call,
    /// which ends the session at admission (M2-06); a request's own model
    /// never does. `None` (or a model with no price): no such end at
    /// admission, only [`Refusal::OverCap`].
    pub model: Option<String>,
    /// End the session when a call turns out to have gone through A's own
    /// provider key (`is_byok: true`, #524): for a task whose text must not
    /// reach A's provider account. The call is reported either way
    /// ([`SessionEvent::Privacy`]). Such a session also looks up every
    /// call's generation record (`GET /generation`, after
    /// [`crate::ProxyConfig::reconcile_delays`]), which shows BYOK attempts
    /// a response does not, and ends, failing closed, when a call's record
    /// can't be had ([`EndCause::ByokUnknown`]). Its final record waits
    /// for those lookups, bounded by
    /// [`crate::ProxyConfig::reconcile_wait`]; once the session has ended
    /// for BYOK, lookups still waiting are cancelled (counted as unknown).
    ///
    /// Detection lag: a BYOK attempt that only the generation record shows
    /// (it failed before a shared endpoint answered) is seen only after
    /// the first lookup delay (about 15 s by default), so the agent can
    /// make further calls until then.
    pub end_on_byok: bool,
    /// A starter task (12q, starter-tasks.md § 4.4): B pays ([`Payer::Provider`])
    /// on a Mode 2 proxy, with the proxy's own starter key
    /// ([`crate::ProxyConfig::starter_key`]) in place of `credential`, under
    /// the copy's Mode 2 routing (zero retention, `max_price`, cancelling
    /// providers) and a spend cap that is required. Errors on B's key reach
    /// the agent unchanged and are reported once as
    /// [`SessionEvent::StarterKeyFailed`]. `false` for every other session.
    pub starter: bool,
}

/// Why the proxy stopped serving a task without a cap or key reason. The
/// connector ends the task (`FAILED`, its own reason) and calls
/// [`crate::Session::stop`] for the final record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndCause {
    /// The agent dropped a stream whose cost upstream had not reported yet.
    /// Its true cost is reconciled before the final record.
    AgentDisconnected,
    /// A BYOK response reported only OpenRouter's fee, not the provider's
    /// charge, so the task's spend cannot be metered.
    ByokCostMissing,
    /// A call went through A's own provider key and the session was started
    /// with [`SessionParams::end_on_byok`] (#524).
    ByokSeen,
    /// In a session started with [`SessionParams::end_on_byok`], whether a
    /// call went through A's own provider key could not be found out: it
    /// had no generation ID, or its generation record could not be fetched
    /// in time (#524, fail closed).
    ByokUnknown,
}

/// What a session reports to the connector.
#[derive(Debug, Clone)]
pub enum SessionEvent {
    /// The proxy ended the task's model access for this reason. Upstream
    /// connections are already closed. The connector ends the task `FAILED`
    /// with it; the final usage record follows.
    CapHit(Reason),
    /// The proxy stopped serving the task for a cause that is not a spec
    /// reason; requests now get 403 `task_ended`. The connector should end
    /// the task and call `stop()`.
    Ended(EndCause),
    /// A signed usage record: interim (at most once per interval while
    /// spending) or final (exactly once).
    Usage(UsageRecord),
    /// A privacy event for B (#524): at the first sighting per model and
    /// kind, at once ([`PrivacyStage::First`], before the
    /// [`SessionEvent::Ended`] of a session it ends); a per-model summary
    /// just before the final usage record ([`PrivacyStage::Summary`]); and
    /// one per sighting after the final record ([`PrivacyStage::Late`]).
    Privacy(PrivacyEvent),
    /// A starter session's upstream refused B's starter key: 401, 402, or a
    /// 403 naming the key's limit or a budget. Sent once per session. The
    /// error itself still reaches the agent as it came (the turn fails), and
    /// the session goes on; the connector marks starter tasks unavailable
    /// until B acts.
    /// The reason and the HTTP status (401, 402 or 403) that gave it.
    StarterKeyFailed(Reason, u16),
    /// A friends' session (C16 part 4, [`crate::friends_key`]): the owner's
    /// key was refused upstream on this card, for the cause OpenRouter's
    /// structured fields name. Sent once per change on the card (the first
    /// refusal, and each refusal after an answered call); the error still
    /// reaches the agent as it came. The cause and the HTTP status (401,
    /// 402 or 403). The owner's notice reads [`crate::Proxy::friends_key_failed`].
    FriendsKeyFailed(crate::friends_key::FriendsKeyCause, u16),
    /// A friends' session: a model call on the owner's key was answered
    /// (a 2xx) on this card. Sent once per change on the card (the first
    /// answered call, and each one after a refusal).
    FriendsServed,
}

/// Why a request was not admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The session already ended, with this reason if it was a cap or key.
    Ended(Option<Reason>),
    /// This request hits a cap or key reason, which ends the session.
    Trip(Reason),
    /// This request does not fit in what is left of the spend cap (M2-06):
    /// it is refused and the session goes on; a turn that ends with no
    /// call charged since ends `cap_spend` ([`Session::complete`]).
    OverCap,
}

/// A's key now, and which of the session's keys calls still use (#195).
#[derive(Debug)]
pub(crate) struct Keys {
    credential: Credential,
    /// Bumped by each renewal.
    generation: u64,
    /// Per key generation: calls admitted with that key whose exchange or
    /// reconciliation has not finished.
    users: std::collections::BTreeMap<u64, usize>,
}

/// One use of a key generation by a call or its reconciliation; dropping
/// it ends the use. Clones count as uses of their own.
#[derive(Debug)]
pub(crate) struct KeyUse {
    keys: Option<Arc<Mutex<Keys>>>,
    generation: u64,
}

impl KeyUse {
    /// Take the session's key now, counted as in use until the guard drops.
    fn take(keys: &Arc<Mutex<Keys>>) -> (Credential, Self) {
        let mut k = lock(keys);
        let generation = k.generation;
        *k.users.entry(generation).or_default() += 1;
        let credential = k.credential.clone();
        drop(k);
        (
            credential,
            Self {
                keys: Some(keys.clone()),
                generation,
            },
        )
    }

    /// A use of no session (unit tests).
    #[cfg(test)]
    pub(crate) fn detached() -> Self {
        Self {
            keys: None,
            generation: 0,
        }
    }
}

impl Clone for KeyUse {
    fn clone(&self) -> Self {
        if let Some(keys) = &self.keys {
            *lock(keys).users.entry(self.generation).or_default() += 1;
        }
        Self {
            keys: self.keys.clone(),
            generation: self.generation,
        }
    }
}

impl Drop for KeyUse {
    fn drop(&mut self) {
        let Some(keys) = &self.keys else {
            return;
        };
        let mut k = lock(keys);
        if let Some(n) = k.users.get_mut(&self.generation) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                k.users.remove(&self.generation);
            }
        }
    }
}

/// What admission decided for one request.
#[derive(Debug)]
pub(crate) struct Admission {
    pub key: Secret,
    /// `key` in use while this call (or its reconciliation) runs.
    pub key_use: KeyUse,
    pub model: String,
    pub price: ModelPrice,
    /// Whether `price` is the model's list price. A Mode 1 call of a model
    /// with no known price (an endpoint that is not OpenRouter's) has a
    /// zero price: it is not clamped, not reconciled, and a cost its
    /// response does not report is unknown (`cost_source: "unknown"`).
    pub priced: bool,
    /// Estimated input cost, including the per-request fee.
    pub est_input_pico: u128,
    /// The clamped `max_tokens`, if any limit applies (in a Mode 1 task
    /// without a spend cap: the agent's own, unchanged).
    pub max_tokens: Option<u64>,
    /// Cut a stream off that writes far past `max_tokens`
    /// ([`Self::output_byte_limit`]): in a task with a spend cap, whose
    /// clamp it backs.
    pub cut_overrun: bool,
    /// `n`.
    pub choices: u64,
    /// The worst-case cost of this request: what it is charged if it ends
    /// without reporting usage, until reconciled. Its output part carries
    /// the [`OVERBILL_NUM`] margin over `max_tokens`.
    pub reserved_pico: u128,
    /// The session's request count with this one admitted (1 for the
    /// first): a charge for a request admitted after a
    /// [`Refusal::OverCap`] clears it (M2-06).
    pub seq: u64,
}

impl Admission {
    /// Bytes of streamed output (content, reasoning, tool arguments) above
    /// which the stream is cut off: about 1.5 × 4 bytes per allowed token.
    pub fn output_byte_limit(&self) -> Option<u64> {
        self.max_tokens
            .filter(|_| self.cut_overrun)
            .map(|m| m.saturating_mul(self.choices).saturating_mul(6))
    }

    /// The most a stream could have cost given what it delivered, counting
    /// one token per output byte received: at least the reservation.
    pub fn received_bound(&self, output_bytes: u64) -> u128 {
        let received = self
            .est_input_pico
            .saturating_add(u128::from(output_bytes).saturating_mul(self.price.output_per_token));
        received.max(self.reserved_pico)
    }
}

/// What one response used.
#[derive(Debug, Default)]
pub(crate) struct Charge {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_input_tokens: u64,
    pub reasoning_tokens: u64,
    pub cost_pico: u128,
    pub computed: bool,
    /// A BYOK response without the provider's charge.
    pub byok_unmetered: bool,
    /// The call went through A's own provider key (`is_byok: true`).
    pub byok: bool,
}

/// A reported amount in a usage object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reported {
    Absent,
    /// Present but malformed or out of range.
    Bad,
    Pico(u128),
}

fn reported_pico(v: Option<&Value>) -> Reported {
    let parsed = match v {
        None | Some(Value::Null) => return Reported::Absent,
        Some(Value::Number(n)) => parse_pico_ceil(&n.to_string()),
        Some(Value::String(s)) => parse_pico_ceil(s),
        Some(_) => None,
    };
    parsed.map_or(Reported::Bad, Reported::Pico)
}

impl Charge {
    /// A fixed amount, computed by the proxy.
    pub fn computed(pico: u128) -> Self {
        Self {
            cost_pico: pico,
            computed: true,
            ..Self::default()
        }
    }

    /// The request's maximum, for a response that never reported usage.
    pub fn maximum(adm: &Admission) -> Self {
        Self::computed(adm.reserved_pico)
    }

    /// From a response's `usage` object: the reported `usage.cost` when
    /// present (plus `cost_details.upstream_inference_cost`, the provider's
    /// charge, only when `is_byok` is true; otherwise the larger of the two,
    /// so a BYOK response with a missing flag still counts the provider's
    /// charge), else tokens × list price, else the maximum. A malformed or
    /// out-of-range cost charges the maximum.
    pub fn from_usage(usage: Option<&Value>, adm: &Admission) -> Self {
        let Some(u) = usage.filter(|u| u.is_object()) else {
            return Self::maximum(adm);
        };
        let n = |v: Option<&Value>| v.and_then(Value::as_u64);
        let input = n(u.get("prompt_tokens"));
        let output = n(u.get("completion_tokens"));
        let mut c = Self {
            input_tokens: input.unwrap_or(0),
            output_tokens: output.unwrap_or(0),
            cached_input_tokens: n(u.pointer("/prompt_tokens_details/cached_tokens")).unwrap_or(0),
            reasoning_tokens: n(u.pointer("/completion_tokens_details/reasoning_tokens"))
                .unwrap_or(0),
            ..Self::default()
        };
        let is_byok = u.get("is_byok").and_then(Value::as_bool) == Some(true);
        c.byok = is_byok;
        // Only a BYOK response bills the provider's charge on top of
        // `usage.cost` (OpenRouter's fee). Without BYOK, `usage.cost` is the
        // whole charge and `upstream_inference_cost` is the part of it that
        // went to the provider: adding it counted the call twice (#39).
        // Without an explicit `is_byok: true` the charge is the larger of the
        // two, which equals `usage.cost` for a normal response and still
        // counts the provider's charge if a BYOK response lost its flag.
        let upstream = reported_pico(u.pointer("/cost_details/upstream_inference_cost"));
        let upstream = match upstream {
            Reported::Bad if !is_byok => Reported::Absent,
            up => up,
        };
        match (reported_pico(u.get("cost")), upstream) {
            (Reported::Bad, _) | (Reported::Pico(_), Reported::Bad) => {
                c.cost_pico = adm.reserved_pico;
                c.computed = true;
            }
            (Reported::Pico(cost), Reported::Absent) if is_byok => {
                c.cost_pico = cost.max(adm.reserved_pico);
                c.computed = true;
                c.byok_unmetered = true;
            }
            (Reported::Pico(cost), up) => {
                let up = if let Reported::Pico(p) = up { p } else { 0 };
                c.cost_pico = if is_byok {
                    cost.saturating_add(up)
                } else {
                    cost.max(up)
                };
            }
            (Reported::Absent, _) if input.is_some() || output.is_some() => {
                let p = adm.price;
                c.cost_pico = u128::from(c.input_tokens)
                    .saturating_mul(p.input_per_token)
                    .saturating_add(u128::from(c.output_tokens).saturating_mul(p.output_per_token))
                    .saturating_add(p.per_request);
                c.computed = true;
                c.byok_unmetered = is_byok;
            }
            (Reported::Absent, _) => {
                c.cost_pico = adm.reserved_pico;
                c.computed = true;
            }
        }
        c
    }

    /// From an upstream error's `usage`: charged only when it reports a
    /// cost (an error without one spent nothing), as [`Self::from_usage`].
    /// A BYOK error that reports a cost of zero spent nothing either: it is
    /// not charged the maximum for want of the provider's charge, nor does
    /// it end the session for that (`byok_cost_missing`); it is only noted
    /// as BYOK. A response is still charged the maximum then.
    pub fn from_error_usage(usage: Option<&Value>, adm: &Admission) -> Self {
        let Some(u) = usage.filter(|u| u.get("cost").is_some_and(|c| !c.is_null())) else {
            return Self::default();
        };
        let mut c = Self::from_usage(Some(u), adm);
        if c.byok && c.computed && reported_pico(u.get("cost")) == Reported::Pico(0) {
            c.cost_pico = 0;
            c.computed = false;
            c.byok_unmetered = false;
        }
        c
    }
}

#[derive(Debug)]
struct State {
    totals: UsageTotals,
    seq: u64,
    /// Totals at the last record sent, to send interim records only while
    /// spending.
    last_sent: Option<UsageTotals>,
    /// Set once the session is ending: the cap or key reason, or `None`
    /// inside for a normal stop or an [`EndCause`].
    ending: Option<Ending>,
    final_record: Option<UsageRecord>,
    /// A request was refused [`Refusal::OverCap`] and no call admitted
    /// after it has been charged since ([`Session::refused_over_cap`]):
    /// the number of requests admitted before that refusal.
    over_cap: Option<u64>,
    /// The last call upstream did not answer with a result
    /// ([`Session::last_upstream_failure`]).
    upstream_failure: Option<crate::upstream::UpstreamFailure>,
    /// How many of them [`Session::take_upstream_failure`] has handed out.
    upstream_failures_taken: u64,
}

/// How a session is ending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ending(Option<Reason>);

/// Bytes added to the request size in the input estimate, for the fields
/// the proxy itself adds (`max_tokens`, `usage`, `stream_options`,
/// `provider.max_price`, `provider.zdr` and `provider.data_collection`, and
/// the provider routing of [`crate::CancelRouting`]).
pub const ADDED_BYTES: usize = 512;

/// Safety margin on the output side of a request's bound, as the fraction
/// `OVERBILL_NUM / OVERBILL_DEN` (×1.1). `max_tokens` is not a strict upper
/// bound on what a provider bills: live (spike #6, 2026-11-16) Amazon
/// Bedrock billed 757 completion tokens against `max_tokens` 700 (×1.081)
/// on a dropped stream, and Google AI Studio 707 against 700 (×1.01) on a
/// full one. The clamp sizes `max_tokens` so that ×1.1 of its output cost
/// still fits in what is left, and a request's reservation (its charge
/// when it ends without usage, until reconciled) counts its output at
/// ×1.1. So the provisional charge covers what those providers billed, and
/// the cap holds before `GET /generation` reconciles it (#226).
pub const OVERBILL_NUM: u128 = 11;
/// See [`OVERBILL_NUM`].
pub const OVERBILL_DEN: u128 = 10;

/// `pico` with the [`OVERBILL_NUM`] margin, rounded up.
pub(crate) fn with_overbill_margin(pico: u128) -> u128 {
    pico.saturating_mul(OVERBILL_NUM).div_ceil(OVERBILL_DEN)
}

/// Keys of the agent's `provider` object that only narrow routing and are
/// kept. Everything else (`order`, `sort`, `only`, `ignore`,
/// `allow_fallbacks`, `max_price`, …) is dropped: `max_price` is set from
/// the price the clamp used, `order` or `only` and `allow_fallbacks` from
/// [`crate::CancelRouting`], and `zdr` and `data_collection` are always
/// [`force_privacy`].
const KEPT_PROVIDER_KEYS: [&str; 2] = ["require_parameters", "quantizations"];

/// Set the `provider` fields every call carries, whatever the agent sent
/// (#524): only zero-data-retention endpoints (`zdr: true`), and none that
/// collect data for training (`data_collection: "deny"`). A request can
/// only add these (OpenRouter ORs `zdr` with A's account setting), so A
/// cannot turn them off for B's calls. They limit what the model provider
/// keeps, not what A's own account records ([`crate::privacy`]).
pub(crate) fn force_privacy(provider: &mut Map<String, Value>) {
    provider.insert("zdr".into(), true.into());
    provider.insert("data_collection".into(), "deny".into());
}

/// The smallest call `price` admits: no body beyond the fields the proxy
/// adds ([`ADDED_BYTES`]), one choice, one output token with the
/// [`OVERBILL_NUM`] margin.
fn smallest_call_pico(price: ModelPrice) -> u128 {
    u128::try_from(ADDED_BYTES.div_ceil(3))
        .unwrap_or(u128::MAX)
        .saturating_mul(price.input_per_token)
        .saturating_add(price.per_request)
        .saturating_add(with_overbill_margin(price.output_per_token))
}

/// Why a request did not fit in `remaining` (M2-06): `cap_spend`, which
/// ends the session, when what is left cannot buy even the smallest call at
/// the configured model's listed price (`session_price`); otherwise only
/// this request is refused ([`Refusal::OverCap`]). A request's own model
/// never decides it.
fn does_not_fit(remaining: u128, session_price: Option<ModelPrice>) -> Refusal {
    match session_price {
        Some(p) if remaining <= smallest_call_pico(p) => Refusal::Trip(Reason::CapSpend),
        _ => Refusal::OverCap,
    }
}

/// usage.md § Cap enforcement, item 5: clamp `req`'s `max_tokens` (and
/// reasoning budget) to what `remaining` buys after `est_input_cost`, with
/// the [`OVERBILL_NUM`] margin; the clamped value, or the refusal when not
/// even one token fits ([`does_not_fit`]).
fn clamp_to_budget(
    req: &mut Map<String, Value>,
    remaining: u128,
    est_input_cost: u128,
    price: ModelPrice,
    choices: u64,
    session_price: Option<ModelPrice>,
) -> Result<Option<u64>, Refusal> {
    if remaining <= est_input_cost {
        return Err(does_not_fit(remaining, session_price));
    }
    let output_budget = (remaining - est_input_cost).saturating_mul(OVERBILL_DEN) / OVERBILL_NUM;
    let allowed: u64 = output_budget
        .checked_div(price.output_per_token)
        .map_or(u64::MAX, |per_choice| {
            u64::try_from(per_choice / u128::from(choices)).unwrap_or(u64::MAX)
        });
    if allowed < 1 {
        return Err(does_not_fit(remaining, session_price));
    }
    let asked_completion = req.get("max_completion_tokens").and_then(Value::as_u64);
    let asked_tokens = req.get("max_tokens").and_then(Value::as_u64);
    let max_tokens = [
        asked_completion,
        asked_tokens,
        price.max_completion_tokens,
        Some(allowed),
    ]
    .into_iter()
    .flatten()
    .min()
    .filter(|&m| m != u64::MAX);
    if let Some(m) = max_tokens {
        if asked_completion.is_some() {
            req.insert("max_completion_tokens".into(), m.into());
        }
        if asked_tokens.is_some() || asked_completion.is_none() {
            req.insert("max_tokens".into(), m.into());
        }
    }
    clamp_reasoning(req, max_tokens);
    Ok(max_tokens)
}

/// Reasoning efforts OpenRouter turns into a share of `max_tokens`.
const BOUNDED_EFFORTS: [&str; 5] = ["none", "minimal", "low", "medium", "high"];

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Relative headroom on `max_price`, so float rounding of a decimal price
/// (`0.15` is stored as 0.1499…) can never put the ceiling below the
/// listed price and exclude every provider. 1 ppm of the price is far
/// below any real price step.
const MAX_PRICE_HEADROOM: f64 = 1.000_001;

/// A `max_price` value: the decimal amount as `f64`, rounded up.
///
/// Computed straight from the integer, with no text parse and so no failure
/// case. The conversion and the division each round to nearest, an error of
/// about 1e-16 relative, far below the 1 ppm headroom and the step up, so
/// the result is never below the true amount. Any `u128` gives a finite
/// value (at most about 3.4e26); the tests check this over the full range.
fn ceiling_f64(pico: u128) -> f64 {
    #[allow(clippy::cast_precision_loss)] // covered by the headroom above
    let x = pico as f64 / 1e12;
    if x == 0.0 {
        0.0
    } else {
        (x * MAX_PRICE_HEADROOM).next_up()
    }
}

/// USD per million tokens, as OpenRouter's `max_price` takes it.
fn per_million_f64(pico_per_token: u128) -> f64 {
    ceiling_f64(pico_per_token.saturating_mul(1_000_000))
}

fn usd_f64(pico: u128) -> f64 {
    ceiling_f64(pico)
}

/// The clamp assumed this model's list price: forbid dearer providers with
/// `provider.max_price`, keeping only the agent's narrowing options, route
/// to providers that stop billing when a stream is cut off
/// ([`CancelRouting`]), and ask for zero data retention and no data
/// collection ([`force_privacy`]). The proxy owns every routing field: the
/// agent's `order`, `only`, `ignore`, `sort`, `allow_fallbacks`, `zdr` and
/// `data_collection` never reach upstream.
fn route_provider(req: &mut Map<String, Value>, price: ModelPrice, routing: CancelRouting) {
    let mut provider = kept_provider_keys(req);
    force_privacy(&mut provider);
    provider.insert("max_price".into(), max_price_value(price));
    let cancelling: Vec<Value> = CANCELLING_PROVIDERS
        .iter()
        .map(|&p| Value::from(p))
        .collect();
    let key = match routing {
        CancelRouting::Prefer => "order",
        CancelRouting::Require => "only",
    };
    provider.insert(key.into(), cancelling.into());
    // Fallbacks on: with `order`, providers outside the list are tried
    // after it; with `only`, the next listed provider is. `false` would
    // pin the request to one provider.
    provider.insert("allow_fallbacks".into(), true.into());
    req.insert("provider".into(), Value::Object(provider));
}

/// The agent's `provider` fields that only narrow routing
/// ([`KEPT_PROVIDER_KEYS`]), the only ones of it kept.
pub(crate) fn kept_provider_keys(req: &Map<String, Value>) -> Map<String, Value> {
    let mut provider = Map::new();
    if let Some(Value::Object(p)) = req.get("provider") {
        for k in KEPT_PROVIDER_KEYS {
            if let Some(v) = p.get(k) {
                provider.insert(k.into(), v.clone());
            }
        }
    }
    provider
}

/// `provider.max_price` for `price`, as OpenRouter takes it.
pub(crate) fn max_price_value(price: ModelPrice) -> Value {
    json!({
        "prompt": per_million_f64(price.input_per_token),
        "completion": per_million_f64(price.output_per_token),
        "request": usd_f64(price.per_request),
    })
}

/// Mode 1 with a spend cap (#284): set `provider.max_price` to the list
/// price the clamp used, and nothing else of `provider` (no zero retention
/// or provider order on B's own calls). A lower ceiling the agent set is
/// kept.
fn cap_provider_price(req: &mut Map<String, Value>, price: ModelPrice) {
    let ours = [
        ("prompt", per_million_f64(price.input_per_token)),
        ("completion", per_million_f64(price.output_per_token)),
        ("request", usd_f64(price.per_request)),
    ];
    let provider = req.entry("provider").or_insert_with(|| json!({}));
    if !provider.is_object() {
        *provider = json!({});
    }
    let Some(p) = provider.as_object_mut() else {
        return;
    };
    let max = p.entry("max_price").or_insert_with(|| json!({}));
    if !max.is_object() {
        *max = json!({});
    }
    let Some(m) = max.as_object_mut() else {
        return;
    };
    for (k, v) in ours {
        let kept = m.get(k).and_then(Value::as_f64).filter(|a| *a <= v);
        m.insert(k.into(), kept.unwrap_or(v).into());
    }
}

/// usage.md § Cap enforcement, item 7: force usage reporting.
fn force_usage(req: &mut Map<String, Value>, stream: bool) {
    match req.get_mut("usage") {
        Some(Value::Object(u)) => {
            u.insert("include".into(), true.into());
        }
        _ => {
            req.insert("usage".into(), json!({"include": true}));
        }
    }
    if stream {
        match req.get_mut("stream_options") {
            Some(Value::Object(o)) => {
                o.insert("include_usage".into(), true.into());
            }
            _ => {
                req.insert("stream_options".into(), json!({"include_usage": true}));
            }
        }
    }
}

/// The owner's key on a friends' session: nothing reported yet.
const FRIENDS_KEY_UNKNOWN: u8 = 0;
/// The owner's key on a friends' session: last refused.
const FRIENDS_KEY_REFUSED: u8 = 1;
/// The owner's key on a friends' session: last answered.
const FRIENDS_KEY_ANSWERED: u8 = 2;

/// Clamp the agent's reasoning controls to the clamped `max_tokens`.
pub(crate) fn clamp_reasoning(req: &mut Map<String, Value>, max_tokens: Option<u64>) {
    let unbounded = |v: &Value| !v.as_str().is_some_and(|e| BOUNDED_EFFORTS.contains(&e));
    if req.get("reasoning_effort").is_some_and(unbounded) {
        req.remove("reasoning_effort");
    }
    let Some(Value::Object(r)) = req.get_mut("reasoning") else {
        if req.get("reasoning").is_some() {
            req.remove("reasoning");
        }
        return;
    };
    if r.get("effort").is_some_and(unbounded) {
        r.remove("effort");
    }
    let Some(limit) = max_tokens else {
        return;
    };
    if limit < 2 {
        req.remove("reasoning");
        return;
    }
    // Below max_tokens, so some of the budget is left for the answer.
    let cap = limit - 1;
    let asked = r.get("max_tokens").and_then(Value::as_u64);
    if r.contains_key("max_tokens") || !r.contains_key("effort") {
        r.insert("max_tokens".into(), asked.unwrap_or(cap).min(cap).into());
    }
}

pub(crate) struct SessionInner {
    pub(crate) task: TaskRef,
    /// This session's upstream base URL, if not the proxy's.
    pub(crate) base_url: Option<String>,
    /// [`SessionParams::model`].
    pub(crate) model: Option<String>,
    /// [`SessionParams::payer`].
    pub(crate) payer: Payer,
    caps: Caps,
    /// The spend cap; `u128::MAX` for a Mode 1 task without one.
    spend_cap_pico: u128,
    /// Whether the task has a spend cap (always in Mode 2).
    spend_capped: bool,
    signer: SigningKey,
    started_at: Timestamp,
    pub(crate) secret: Secret,
    /// The status of this session's refusals (a cap or key reason, the
    /// task ended): its profile's [`crate::IdleRefusal`] (400 for an
    /// OpenClaw copy, else 403).
    pub(crate) refusal_status: http::StatusCode,
    keys: Arc<Mutex<Keys>>,
    state: Mutex<State>,
    /// Held for the whole upstream exchange: one request in flight per task.
    pub(crate) in_flight: Arc<tokio::sync::Mutex<()>>,
    /// Cancelled when the session ends: aborts the upstream exchange and
    /// releases queued requests.
    pub(crate) cancel: CancellationToken,
    /// Aborted streams whose true cost is still being fetched.
    pending: watch::Sender<usize>,
    reconcile_wait: Duration,
    /// How calls are routed to providers that cancel (the proxy's setting).
    cancel_routing: CancelRouting,
    /// [`SessionParams::end_on_byok`].
    end_on_byok: bool,
    /// [`SessionParams::starter`].
    starter: bool,
    /// A friend's card on the owner's key (C16): the route the proxy had
    /// when the session started, kept for its whole life so no call of
    /// the card changes model ([`crate::friends`]).
    pub(crate) friends: Option<Arc<crate::friends::FriendsRoute>>,
    /// Whether [`SessionEvent::StarterKeyFailed`] was sent.
    starter_key_failed: std::sync::atomic::AtomicBool,
    /// What the owner's key last did on this friends' session, as last
    /// reported: [`FRIENDS_KEY_UNKNOWN`], [`FRIENDS_KEY_REFUSED`] or
    /// [`FRIENDS_KEY_ANSWERED`]. Each change is reported once, so a key
    /// that fails, works and fails again on one card is said each time.
    friends_key: std::sync::atomic::AtomicU8,
    /// The HTTP status that marked B's starter key failed (0: none), kept
    /// with the session so its end can say so whichever message is handled
    /// first.
    starter_key_status: std::sync::atomic::AtomicU16,
    /// BYOK calls per model (#524), reported with the final record.
    privacy: Mutex<BTreeMap<String, ModelPrivacy>>,
    /// Generation lookups for BYOK still running ([`ByokCheckGuard`]).
    byok_checks: watch::Sender<usize>,
    /// Cancelled when a session that ends on BYOK ends for it (not when it
    /// ends otherwise, so a stop or cap still gets every lookup's result):
    /// its lookups still waiting stop.
    pub(crate) byok_cancel: CancellationToken,
    events: mpsc::UnboundedSender<SessionEvent>,
}

/// Most provider names kept per model for a BYOK report.
const MAX_BYOK_PROVIDERS: usize = 8;

/// What one model's calls showed of A's own provider key (#524).
#[derive(Debug, Default)]
struct ModelPrivacy {
    /// Calls seen on A's own provider key.
    byok_calls: u64,
    /// The providers named for them.
    providers: BTreeSet<String>,
    /// Where the first was seen.
    source: Option<ByokSource>,
    /// One of them ended the session.
    byok_ended: bool,
    /// Calls whose BYOK status could not be found out (end-on-BYOK only).
    unknown_calls: u64,
    /// One of those ended the session.
    unknown_ended: bool,
    /// Generation lookups for BYOK still running.
    pending: usize,
}

/// One running generation lookup for BYOK; dropping it ends it.
pub(crate) struct ByokCheckGuard {
    session: Arc<SessionInner>,
    model: String,
}

impl ByokCheckGuard {
    pub(crate) fn session(&self) -> &Arc<SessionInner> {
        &self.session
    }
}

impl Drop for ByokCheckGuard {
    fn drop(&mut self) {
        if let Some(m) = lock(&self.session.privacy).get_mut(&self.model) {
            m.pending = m.pending.saturating_sub(1);
        }
        self.session
            .byok_checks
            .send_modify(|n| *n = n.saturating_sub(1));
    }
}

/// Decrements the pending-reconciliation count when dropped.
pub(crate) struct PendingGuard(Arc<SessionInner>);

impl PendingGuard {
    pub(crate) fn session(&self) -> &Arc<SessionInner> {
        &self.0
    }
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        self.0.pending.send_modify(|n| *n = n.saturating_sub(1));
    }
}

/// The next usage record `seq`, saturating at the largest integer a signed
/// document can carry (JCS, 2^53 - 1) rather than overflowing (#348).
/// The first record at the limit is accepted; every later one is ignored by
/// receivers (the asker drops a record whose `seq` is not higher; the
/// connector store refuses an equal one). The limit is reached after about
/// 2^53 records in one task, or when the stored `seq` passed in as
/// `prior_seq` (not clamped) is already huge. The connector's own
/// `final_record` adds one to the same counter and is tracked separately.
fn next_seq(seq: u64) -> u64 {
    seq.saturating_add(1)
        .min(batonly_core::jcs::MAX_SAFE_INTEGER)
}

impl SessionInner {
    pub(crate) fn new(
        params: SessionParams,
        spend_cap_pico: u128,
        reconcile_wait: Duration,
        cancel_routing: CancelRouting,
        events: mpsc::UnboundedSender<SessionEvent>,
    ) -> Self {
        Self {
            task: params.task,
            base_url: params.upstream_base_url,
            model: params.model,
            payer: params.payer,
            spend_capped: params.caps.spend_usd.is_some(),
            caps: params.caps,
            spend_cap_pico,
            signer: params.signer,
            started_at: params.started_at.unwrap_or_else(Timestamp::now),
            secret: Secret::generate(),
            refusal_status: http::StatusCode::FORBIDDEN,
            keys: Arc::new(Mutex::new(Keys {
                credential: params.credential,
                generation: 0,
                users: std::collections::BTreeMap::new(),
            })),
            state: Mutex::new(State {
                totals: params.prior,
                seq: params.prior_seq,
                last_sent: None,
                ending: None,
                final_record: None,
                over_cap: None,
                upstream_failure: None,
                upstream_failures_taken: 0,
            }),
            in_flight: Arc::new(tokio::sync::Mutex::new(())),
            cancel: CancellationToken::new(),
            pending: watch::Sender::new(0),
            reconcile_wait,
            cancel_routing,
            end_on_byok: params.end_on_byok,
            starter: params.starter,
            friends: None,
            starter_key_failed: std::sync::atomic::AtomicBool::new(false),
            friends_key: std::sync::atomic::AtomicU8::new(FRIENDS_KEY_UNKNOWN),
            starter_key_status: std::sync::atomic::AtomicU16::new(0),
            privacy: Mutex::new(BTreeMap::new()),
            byok_checks: watch::Sender::new(0),
            byok_cancel: CancellationToken::new(),
            events,
        }
    }

    pub(crate) fn totals(&self) -> UsageTotals {
        lock(&self.state).totals.clone()
    }

    /// [`Session::refused_over_cap`].
    pub(crate) fn refused_over_cap(&self) -> bool {
        lock(&self.state).over_cap.is_some()
    }

    /// A call got no result from upstream: remembered for
    /// [`Session::last_upstream_failure`] (the status and a class only).
    pub(crate) fn note_upstream_failure(
        &self,
        status: Option<u16>,
        class: crate::upstream::UpstreamErrorClass,
    ) {
        let mut st = lock(&self.state);
        let count = st.upstream_failure.map_or(0, |f| f.count).saturating_add(1);
        st.upstream_failure = Some(crate::upstream::UpstreamFailure {
            status,
            class,
            count,
        });
    }

    /// [`Session::last_upstream_failure`].
    pub(crate) fn last_upstream_failure(&self) -> Option<crate::upstream::UpstreamFailure> {
        lock(&self.state).upstream_failure
    }

    /// [`Session::take_upstream_failure`].
    pub(crate) fn take_upstream_failure(&self) -> Option<crate::upstream::UpstreamFailure> {
        let mut st = lock(&self.state);
        let f = st
            .upstream_failure
            .filter(|f| f.count > st.upstream_failures_taken)?;
        st.upstream_failures_taken = f.count;
        Some(f)
    }

    /// Whether the task has a spend cap (always in Mode 2).
    pub(crate) fn spend_capped(&self) -> bool {
        self.spend_capped
    }

    /// Whether the session is ending or ended.
    pub(crate) fn is_ending(&self) -> bool {
        lock(&self.state).ending.is_some()
    }

    /// The cap or key reason the session ended with, if any.
    pub(crate) fn end_reason(&self) -> Option<Reason> {
        lock(&self.state).ending.and_then(|e| e.0)
    }

    pub(crate) fn renew(&self, credential: Credential) {
        let mut k = lock(&self.keys);
        // The same key again (a repeated `credential.provide`) is no new
        // generation: calls on it are not on an earlier key.
        if k.credential.api_key != credential.api_key {
            k.generation += 1;
        }
        k.credential = credential;
    }

    /// Whether a call admitted with a key from before the latest renewal
    /// is still running, or its true cost is still being fetched with it.
    pub(crate) fn earlier_key_in_use(&self) -> bool {
        let k = lock(&self.keys);
        k.users.range(..k.generation).any(|(_, n)| *n > 0)
    }

    /// Register a reconciliation; the guard ends it.
    pub(crate) fn begin_reconcile(self: &Arc<Self>) -> PendingGuard {
        self.pending.send_modify(|n| *n += 1);
        PendingGuard(self.clone())
    }

    /// Wait until no reconciliation is pending.
    pub(crate) async fn reconciled(&self) {
        let mut rx = self.pending.subscribe();
        let _ = rx.wait_for(|n| *n == 0).await;
    }

    /// Time left before the wall-clock cap, if there is one.
    pub(crate) fn wall_clock_left(&self) -> Option<Duration> {
        let cap = self.caps.wall_clock_s?;
        let deadline = self.started_at.unix_millis().saturating_add(
            i64::try_from(cap)
                .unwrap_or(i64::MAX / 2)
                .saturating_mul(1000),
        );
        let left = deadline.saturating_sub(Timestamp::now().unix_millis());
        Some(Duration::from_millis(u64::try_from(left).unwrap_or(0)))
    }

    /// A human message for a refusal.
    pub(crate) fn message(&self, reason: Reason) -> String {
        match reason {
            Reason::CapSpend => format!(
                "Batonly: task spend cap of {} reached",
                dollars_for_humans(self.spend_cap_pico)
            ),
            Reason::CapTurns => format!(
                "Batonly: task turn cap of {} reached",
                self.caps.turns.unwrap_or(0)
            ),
            Reason::CapWallClock => format!(
                "Batonly: task wall-clock cap of {} s reached",
                self.caps.wall_clock_s.unwrap_or(0)
            ),
            Reason::KeyLimit => "Batonly: the model key's provider limit was reached".to_owned(),
            Reason::KeyExpired => "Batonly: the requester's model key expired".to_owned(),
            Reason::KeyRevoked => "Batonly: the requester's model key was revoked".to_owned(),
            Reason::UpstreamBudget => {
                "Batonly: the requester's provider budget is exhausted".to_owned()
            }
        }
    }

    /// Admit one request, already parsed into `req`, or refuse it. On
    /// success the request is rewritten and counted as a turn: in a task
    /// with a spend cap, clamped `max_tokens` and reasoning budget; in Mode
    /// 2, the proxy's provider routing (`provider.max_price` and the rest);
    /// for a model with a price, forced usage reporting. `price` is `None`
    /// only for a Mode 1 task without a spend cap whose model has no known
    /// price (the server refuses any other call without one): such a call
    /// goes as the agent sent it.
    pub(crate) fn admit(
        &self,
        req: &mut Map<String, Value>,
        model: &str,
        price: Option<ModelPrice>,
        session_price: Option<ModelPrice>,
        body_len: usize,
        stream: bool,
    ) -> Result<Admission, Refusal> {
        let now = Timestamp::now();
        // Counted as in use from here, so a renewal meanwhile can't see the
        // key as idle while this call is about to use it.
        let (credential, key_use) = KeyUse::take(&self.keys);
        let mut st = lock(&self.state);
        if let Some(Ending(r)) = st.ending {
            return Err(Refusal::Ended(r));
        }
        if credential.expires_at.is_some_and(|e| now >= e) {
            return Err(Refusal::Trip(Reason::KeyExpired));
        }
        if self.caps.turns.is_some_and(|t| st.totals.turns >= t) {
            return Err(Refusal::Trip(Reason::CapTurns));
        }
        if self.wall_clock_left().is_some_and(|d| d.is_zero()) {
            return Err(Refusal::Trip(Reason::CapWallClock));
        }
        debug_assert!(
            price.is_some() || !self.spend_capped,
            "a spend cap needs a price"
        );
        let priced = price.is_some();
        let price = price.unwrap_or(ModelPrice::ZERO);

        // usage.md § Cap enforcement, item 5:
        // allowed = floor((cap − spent − est_input_cost) ÷ (1.1 × output_price))
        // The fields the proxy adds below count too. The ×1.1 is the
        // overbilling margin (OVERBILL_NUM), so the reservation below still
        // fits in what is left.
        let est_bytes = body_len.saturating_add(ADDED_BYTES);
        let est_input_tokens = u128::try_from(est_bytes.div_ceil(3)).unwrap_or(u128::MAX);
        let est_input_cost = est_input_tokens
            .saturating_mul(price.input_per_token)
            .saturating_add(price.per_request);
        let choices = req.get("n").and_then(Value::as_u64).unwrap_or(1).max(1);
        let max_tokens = if self.spend_capped {
            let remaining = self.spend_cap_pico.saturating_sub(st.totals.cost_pico);
            let clamped = clamp_to_budget(
                req,
                remaining,
                est_input_cost,
                price,
                choices,
                session_price,
            );
            if matches!(clamped, Err(Refusal::OverCap)) {
                st.over_cap = Some(st.totals.requests);
                // Counted against the turns cap like a sent request, so
                // requests refused this way cannot repeat without bound.
                st.totals.turns = st.totals.turns.saturating_add(1);
            }
            clamped?
        } else {
            // Mode 1 without a spend cap: nothing to clamp to; the agent's
            // own limit only sizes the reservation.
            ["max_completion_tokens", "max_tokens"]
                .into_iter()
                .filter_map(|k| req.get(k).and_then(Value::as_u64))
                .min()
        };
        // Mode 2: the proxy's routing. Mode 1: B's own calls keep the
        // routing B's agent asked for, but a spend cap still bars
        // providers dearer than the price the clamp used (#284 review F6).
        match self.payer {
            // A friend's card on the owner's key (C16): zero retention and
            // the named endpoints, whatever the agent asked for.
            Payer::Provider if self.friends.is_some() => {
                if let Some(route) = &self.friends {
                    crate::friends::route_friends(req, route);
                }
            }
            Payer::Requester => route_provider(req, price, self.cancel_routing),
            // A starter task runs in the A-paid copy, whose contexts hold
            // A's zero-retention turns: it keeps the copy's routing.
            Payer::Provider if self.starter => route_provider(req, price, self.cancel_routing),
            Payer::Provider if self.spend_capped => cap_provider_price(req, price),
            Payer::Provider => {}
        }
        // `usage.include` is OpenRouter's, which a model with a price is
        // priced by; another endpoint may refuse a field it does not know.
        if priced {
            force_usage(req, stream);
        }
        // With the clamp's margin this is at most `remaining`: the
        // reservation never takes the meter past the cap.
        let reserved_pico = max_tokens.map_or(est_input_cost, |m| {
            est_input_cost.saturating_add(with_overbill_margin(
                u128::from(m)
                    .saturating_mul(u128::from(choices))
                    .saturating_mul(price.output_per_token),
            ))
        });

        // O10: one upstream request is one turn, counted when it is sent.
        st.totals.turns = st.totals.turns.saturating_add(1);
        st.totals.requests = st.totals.requests.saturating_add(1);
        let m = st.totals.by_model.entry(model.to_owned()).or_default();
        m.requests = m.requests.saturating_add(1);
        tracing::debug!(
            task_id = %self.task.task_id,
            model,
            max_tokens,
            reserved_usd = %format_pico(reserved_pico),
            "admitted upstream request"
        );
        Ok(Admission {
            key: credential.api_key,
            key_use,
            model: model.to_owned(),
            price,
            priced,
            est_input_pico: est_input_cost,
            max_tokens,
            cut_overrun: self.spend_capped,
            choices,
            reserved_pico,
            seq: st.totals.requests,
        })
    }

    /// Add one response's usage to the totals.
    pub(crate) fn charge(&self, adm: &Admission, c: &Charge) {
        if c.cost_pico > 0 {
            let mut st = lock(&self.state);
            if st.over_cap.is_some_and(|before| adm.seq > before) {
                st.over_cap = None;
            }
        }
        self.charge_model(&adm.model, c, adm.priced);
    }

    /// Add `c` to the totals. A cost the proxy computed for a call with no
    /// price (Mode 1 only) is not known at all: the record says `unknown`.
    fn charge_model(&self, model: &str, c: &Charge, priced: bool) {
        let mut st = lock(&self.state);
        let t = &mut st.totals;
        t.any_unknown |= c.computed && !priced;
        t.input_tokens = t.input_tokens.saturating_add(c.input_tokens);
        t.output_tokens = t.output_tokens.saturating_add(c.output_tokens);
        t.cached_input_tokens = t.cached_input_tokens.saturating_add(c.cached_input_tokens);
        t.reasoning_tokens = t.reasoning_tokens.saturating_add(c.reasoning_tokens);
        t.cost_pico = t.cost_pico.saturating_add(c.cost_pico);
        t.any_computed |= c.computed;
        let m: &mut ModelTotals = t.by_model.entry(model.to_owned()).or_default();
        m.input_tokens = m.input_tokens.saturating_add(c.input_tokens);
        m.output_tokens = m.output_tokens.saturating_add(c.output_tokens);
        m.cost_pico = m.cost_pico.saturating_add(c.cost_pico);
        tracing::debug!(
            task_id = %self.task.task_id,
            cost_usd = %format_pico(c.cost_pico),
            computed = c.computed,
            spent_usd = %format_pico(t.cost_pico),
            "metered upstream response"
        );
    }

    /// Replace an aborted stream's provisional charge with its true cost
    /// from `GET /generation`, up or down: the provider's record is what A
    /// is billed, whether or not upstream stopped when the stream was cut.
    /// The generation's token counts are added too (the provisional charge
    /// had none).
    pub(crate) fn reconcile_charge(
        &self,
        model: &str,
        provisional_pico: u128,
        generation: &Charge,
    ) {
        let total_pico = generation.cost_pico;
        let mut st = lock(&self.state);
        if st.final_record.is_some() {
            tracing::warn!(
                task_id = %self.task.task_id,
                provisional_usd = %format_pico(provisional_pico),
                total_usd = %format_pico(total_pico),
                "reconciled cost arrived after the final record"
            );
            return;
        }
        let adjust = |v: u128| {
            v.saturating_sub(provisional_pico)
                .saturating_add(total_pico)
        };
        let g = generation;
        let t = &mut st.totals;
        t.cost_pico = adjust(t.cost_pico);
        t.input_tokens = t.input_tokens.saturating_add(g.input_tokens);
        t.output_tokens = t.output_tokens.saturating_add(g.output_tokens);
        t.cached_input_tokens = t.cached_input_tokens.saturating_add(g.cached_input_tokens);
        t.reasoning_tokens = t.reasoning_tokens.saturating_add(g.reasoning_tokens);
        let m: &mut ModelTotals = t.by_model.entry(model.to_owned()).or_default();
        m.cost_pico = adjust(m.cost_pico);
        m.input_tokens = m.input_tokens.saturating_add(g.input_tokens);
        m.output_tokens = m.output_tokens.saturating_add(g.output_tokens);
        tracing::debug!(
            task_id = %self.task.task_id,
            provisional_usd = %format_pico(provisional_pico),
            total_usd = %format_pico(total_pico),
            spent_usd = %format_pico(t.cost_pico),
            "replaced a provisional charge with the reconciled cost"
        );
    }

    fn record(&self, st: &State, is_final: bool, cap_hit: Option<Reason>) -> UsageRecord {
        record::build(&RecordInput {
            task: &self.task,
            payer: self.payer,
            signer: &self.signer,
            caps: &self.caps,
            started_at: self.started_at,
            as_of: Timestamp::now(),
            seq: st.seq,
            is_final,
            cap_hit,
            totals: &st.totals,
        })
    }

    /// Send an interim record if the totals changed since the last one.
    pub(crate) fn maybe_interim(&self) {
        let mut st = lock(&self.state);
        if st.ending.is_some() || st.last_sent.as_ref() == Some(&st.totals) {
            return;
        }
        if st.last_sent.is_none() && st.totals == UsageTotals::default() {
            return;
        }
        st.seq = next_seq(st.seq);
        let rec = self.record(&st, false, None);
        st.last_sent = Some(st.totals.clone());
        let _ = self.events.send(SessionEvent::Usage(rec));
    }

    /// A friends' session (not a starter one): the owner's key was refused
    /// for `cause`. `owner_key`, the proxy's state of the key on every
    /// friend's card, is set at every refusal; the card's own
    /// [`SessionEvent::FriendsKeyFailed`] (its mark) is sent when the key
    /// last answered on this card or nothing was sent yet.
    pub(crate) fn note_friends_key_failed(
        &self,
        cause: crate::friends_key::FriendsKeyCause,
        status: u16,
        owner_key: &Mutex<Option<(crate::friends_key::FriendsKeyCause, u16)>>,
    ) {
        if !self.friends_card() {
            return;
        }
        *lock(owner_key) = Some((cause, status));
        if self.friends_key_changed(FRIENDS_KEY_REFUSED) {
            let _ = self
                .events
                .send(SessionEvent::FriendsKeyFailed(cause, status));
        }
    }

    /// A friends' session (not a starter one): a call on the owner's key
    /// was answered. `owner_key` is cleared at every answered call; the
    /// card's [`SessionEvent::FriendsServed`] (its mark goes) is sent when
    /// the key was last refused on this card or nothing was sent yet.
    pub(crate) fn note_friends_served(
        &self,
        owner_key: &Mutex<Option<(crate::friends_key::FriendsKeyCause, u16)>>,
    ) {
        if !self.friends_card() {
            return;
        }
        *lock(owner_key) = None;
        if self.friends_key_changed(FRIENDS_KEY_ANSWERED) {
            let _ = self.events.send(SessionEvent::FriendsServed);
        }
    }

    /// A friend's card on the owner's key: a session that is not a starter
    /// one. Every Mode 1 card is a friend's; the caller decides whether the
    /// key's refusals are read at all (`ProxyInner::owner_key_watched`),
    /// so a card without the friends' route counts too.
    fn friends_card(&self) -> bool {
        !self.starter
    }

    /// Whether the owner's key now does `now` on this card where it last
    /// did otherwise.
    fn friends_key_changed(&self, now: u8) -> bool {
        self.friends_key
            .swap(now, std::sync::atomic::Ordering::SeqCst)
            != now
    }

    /// B's starter key was refused upstream for `reason`
    /// ([`SessionEvent::StarterKeyFailed`]): reported once.
    pub(crate) fn note_starter_key_failed(&self, reason: Reason, status: u16) {
        if !self.starter {
            return;
        }
        // The status first, so a reader that sees the flag sees it too.
        let _ = self.starter_key_status.compare_exchange(
            0,
            status,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        );
        if !self
            .starter_key_failed
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            let _ = self
                .events
                .send(SessionEvent::StarterKeyFailed(reason, status));
        }
    }

    /// The status (401, 402 or 403) that marked B's starter key failed in
    /// this session, if any.
    pub(crate) fn starter_key_status(&self) -> Option<u16> {
        match self
            .starter_key_status
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            0 => None,
            s => Some(s),
        }
    }

    /// Whether the session ends on BYOK ([`SessionParams::end_on_byok`]).
    pub(crate) fn end_on_byok(&self) -> bool {
        self.end_on_byok
    }

    /// A call of `model` went through A's own provider key (#524), or one
    /// of its attempts did (`providers`: the providers named for it).
    /// Counted per model for the summary. The first per model is reported
    /// at once ([`PrivacyStage::First`]), so it survives a crash or a
    /// session dropped without a final record; one after the final record
    /// is reported too ([`PrivacyStage::Late`]). With
    /// [`SessionParams::end_on_byok`] it ends the session (a no-op if it is
    /// already ending), after the event.
    pub(crate) fn note_byok(&self, model: &str, source: ByokSource, providers: &[String]) {
        // Mode 1: B's own key, so BYOK is B's own provider account; but a
        // friend's card on it must not leave OpenRouter's zero-retention
        // routing (C16), so it is reported and ends the session as in Mode 2.
        if self.payer == Payer::Provider && self.friends.is_none() {
            return;
        }
        // Named by upstream: a few short names at most.
        let providers: Vec<String> = providers
            .iter()
            .take(MAX_BYOK_PROVIDERS)
            .map(|p| p.chars().take(64).collect())
            .collect();
        let ended = self.end_on_byok && self.begin_end(None);
        let first = {
            let mut p = lock(&self.privacy);
            let m = p.entry(model.to_owned()).or_default();
            m.byok_calls = m.byok_calls.saturating_add(1);
            for p in &providers {
                if m.providers.len() >= MAX_BYOK_PROVIDERS {
                    break;
                }
                m.providers.insert(p.clone());
            }
            m.source.get_or_insert(source);
            m.byok_ended |= ended;
            m.byok_calls == 1
        };
        if first {
            tracing::warn!(
                task_id = %self.task.task_id,
                model,
                source = source.as_str(),
                ends = self.end_on_byok,
                "a Mode 2 call went through the requester's own provider key (BYOK)"
            );
        }
        if let Some(stage) = self.sighting_stage(first) {
            let _ = self
                .events
                .send(SessionEvent::Privacy(PrivacyEvent::ByokSeen {
                    model: model.to_owned(),
                    providers,
                    calls: 1,
                    source,
                    task_ended: ended,
                    stage,
                }));
        }
        if ended {
            self.byok_cancel.cancel();
            self.send_ended(EndCause::ByokSeen);
        }
    }

    /// In a session that ends on BYOK: whether a call of `model` went
    /// through A's own provider key could not be found out (#524). Counted,
    /// reported like [`Self::note_byok`], and it ends the session (fail
    /// closed). A no-op in other sessions, which do not look up every call.
    pub(crate) fn note_byok_unknown(&self, model: &str) {
        if !self.end_on_byok {
            return;
        }
        let ended = self.begin_end(None);
        let first = {
            let mut p = lock(&self.privacy);
            let m = p.entry(model.to_owned()).or_default();
            m.unknown_calls = m.unknown_calls.saturating_add(1);
            m.unknown_ended |= ended;
            m.unknown_calls == 1
        };
        if first {
            tracing::warn!(
                task_id = %self.task.task_id,
                model,
                "could not find out whether a Mode 2 call went through the requester's own provider key; ending the task"
            );
        }
        if let Some(stage) = self.sighting_stage(first) {
            let _ = self
                .events
                .send(SessionEvent::Privacy(PrivacyEvent::ByokUnknown {
                    model: model.to_owned(),
                    calls: 1,
                    task_ended: ended,
                    stage,
                }));
        }
        if ended {
            self.byok_cancel.cancel();
            self.send_ended(EndCause::ByokUnknown);
        }
    }

    /// A generation lookup for BYOK of a call of `model` was cancelled
    /// because the session had ended for BYOK ([`Self::byok_cancel`]):
    /// counted as unknown in the summary, with no event of its own.
    pub(crate) fn note_byok_check_cancelled(&self, model: &str) {
        let mut p = lock(&self.privacy);
        let m = p.entry(model.to_owned()).or_default();
        m.unknown_calls = m.unknown_calls.saturating_add(1);
    }

    /// Whether a sighting is reported on its own, and as what: the first
    /// per model and kind, or any after the final record.
    fn sighting_stage(&self, first: bool) -> Option<PrivacyStage> {
        if lock(&self.state).final_record.is_some() {
            Some(PrivacyStage::Late)
        } else {
            first.then_some(PrivacyStage::First)
        }
    }

    /// Register a generation lookup for BYOK of a call of `model`; the
    /// guard ends it. The final record waits for it (bounded); admission
    /// does not.
    pub(crate) fn begin_byok_check(self: &Arc<Self>, model: &str) -> ByokCheckGuard {
        lock(&self.privacy)
            .entry(model.to_owned())
            .or_default()
            .pending += 1;
        self.byok_checks.send_modify(|n| *n += 1);
        ByokCheckGuard {
            session: self.clone(),
            model: model.to_owned(),
        }
    }

    /// The privacy summary for the final record, one per model and kind. A
    /// lookup still running counts as unknown.
    fn privacy_events(&self) -> Vec<PrivacyEvent> {
        let mut out = Vec::new();
        for (model, m) in lock(&self.privacy).iter() {
            if let Some(source) = m.source.filter(|_| m.byok_calls > 0) {
                out.push(PrivacyEvent::ByokSeen {
                    model: model.clone(),
                    providers: m.providers.iter().cloned().collect(),
                    calls: m.byok_calls,
                    source,
                    task_ended: m.byok_ended,
                    stage: PrivacyStage::Summary,
                });
            }
            let unknown = m
                .unknown_calls
                .saturating_add(u64::try_from(m.pending).unwrap_or(u64::MAX));
            if self.end_on_byok && unknown > 0 {
                out.push(PrivacyEvent::ByokUnknown {
                    model: model.clone(),
                    calls: unknown,
                    task_ended: m.unknown_ended,
                    stage: PrivacyStage::Summary,
                });
            }
        }
        out
    }

    /// Abort without a final record (the handle was dropped).
    pub(crate) fn abort(&self) {
        self.begin_end(None);
    }

    /// Stop serving for `cause`; requests now get 403 `task_ended`.
    /// Returns whether this call ended the session (it was not ending yet).
    pub(crate) fn end_for(&self, cause: EndCause) -> bool {
        // Mode 1: a BYOK response of B's own account without the
        // provider's charge is charged its maximum (as in Mode 2), but B's
        // own setup does not end B's task.
        if self.payer == Payer::Provider && cause == EndCause::ByokCostMissing {
            return false;
        }
        let first = self.begin_end(None);
        if first {
            self.send_ended(cause);
        }
        first
    }

    /// Report that the proxy ended the session for `cause`: once, by the
    /// caller that started the ending.
    fn send_ended(&self, cause: EndCause) {
        tracing::warn!(task_id = %self.task.task_id, ?cause, "proxy ended the task");
        let _ = self.events.send(SessionEvent::Ended(cause));
    }

    /// Mark the session as ending and abort its upstream exchange. The first
    /// reason wins. Returns whether this call started the ending.
    fn begin_end(&self, reason: Option<Reason>) -> bool {
        let first = self.mark_ending(reason);
        self.cancel.cancel();
        first
    }

    /// Mark the session as ending (new requests are refused) without
    /// aborting the exchange in flight. The first reason wins. Returns
    /// whether this call started the ending.
    fn mark_ending(&self, reason: Option<Reason>) -> bool {
        let mut st = lock(&self.state);
        if st.ending.is_none() {
            st.ending = Some(Ending(reason));
            true
        } else {
            false
        }
    }

    /// Write and send the final record, once. Call only when no upstream
    /// exchange is running (the in-flight lock is held or was waited for).
    fn finish(&self) -> UsageRecord {
        let mut st = lock(&self.state);
        if let Some(r) = &st.final_record {
            return r.clone();
        }
        let cap_hit = st.ending.and_then(|e| e.0);
        st.seq = next_seq(st.seq);
        let rec = self.record(&st, true, cap_hit);
        st.final_record = Some(rec.clone());
        st.last_sent = Some(st.totals.clone());
        drop(st);
        for p in self.privacy_events() {
            let _ = self.events.send(SessionEvent::Privacy(p));
        }
        let _ = self.events.send(SessionEvent::Usage(rec.clone()));
        rec
    }

    /// End the session for a cap or key reason found by the request that
    /// holds the in-flight lock: abort, report the reason, then the final
    /// record. No reconciliation can be pending (admission waits for it),
    /// but generation lookups for BYOK can (#524): the final record then
    /// waits for them, bounded by `reconcile_wait`, off the request's path,
    /// so its privacy summary has their results.
    pub(crate) fn trip_holding_lock(self: &Arc<Self>, reason: Reason) {
        if self.begin_end(Some(reason)) {
            self.report_cap_hit(reason);
        }
        if *self.byok_checks.borrow() == 0 {
            self.finish();
            return;
        }
        let s = self.clone();
        tokio::spawn(async move {
            s.settle(false).await;
            s.finish();
        });
    }

    /// Wait (bounded by `reconcile_wait`) for pending reconciliations, if
    /// `reconciliations`, and for generation lookups for BYOK.
    async fn settle(&self, reconciliations: bool) {
        let settled = async {
            if reconciliations {
                self.reconciled().await;
            }
            let mut checks = self.byok_checks.subscribe();
            let _ = checks.wait_for(|n| *n == 0).await;
        };
        if tokio::time::timeout(self.reconcile_wait, settled)
            .await
            .is_err()
        {
            tracing::warn!(task_id = %self.task.task_id, "final record sent before reconciliation finished");
        }
    }

    fn report_cap_hit(&self, reason: Reason) {
        if reason == Reason::KeyLimit {
            tracing::warn!(
                task_id = %self.task.task_id,
                "OpenRouter key limit fired before the proxy's own meter: anomaly"
            );
        } else {
            tracing::info!(task_id = %self.task.task_id, reason = reason.code(), "task cap hit");
        }
        let _ = self.events.send(SessionEvent::CapHit(reason));
    }

    /// End the session from outside a request (stop, timer): refuse new
    /// requests, give a request already in flight up to `grace` to finish
    /// by itself (so its true cost is metered rather than its maximum),
    /// then abort the upstream exchange, wait until its connection is closed
    /// and its cost charged, wait (bounded) for pending reconciliations, and
    /// send the final record.
    pub(crate) async fn end(
        &self,
        reason: Option<Reason>,
        report: bool,
        grace: Duration,
    ) -> UsageRecord {
        let first = self.mark_ending(reason);
        let idle = if grace.is_zero() {
            None
        } else {
            tokio::time::timeout(grace, self.in_flight.lock())
                .await
                .ok()
        };
        self.cancel.cancel();
        let _idle = match idle {
            Some(g) => g,
            None => self.in_flight.lock().await,
        };
        // Upstream connections are closed now; report after that.
        if first
            && report
            && let Some(r) = reason
        {
            self.report_cap_hit(r);
        }
        self.settle(true).await;
        self.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adm() -> Admission {
        Admission {
            key: Secret::new("k"),
            key_use: KeyUse::detached(),
            model: "m".into(),
            price: ModelPrice {
                input_per_token: 150_000,
                output_per_token: 600_000,
                per_request: 0,
                max_completion_tokens: None,
            },
            priced: true,
            est_input_pico: 1_000,
            max_tokens: Some(100),
            cut_overrun: true,
            choices: 1,
            reserved_pico: 60_001_000,
            seq: 1,
        }
    }

    fn session(cap_pico: u128) -> SessionInner {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let params = SessionParams {
            task: TaskRef {
                requester: batonly_core::types::DeviceId::from_verifying_key(
                    &signer.verifying_key(),
                ),
                grant_id: "019a7a3e-4000-7000-8000-000000000001".parse().unwrap(),
                task_id: "tsk_unit".into(),
                context_id: "019a7a3e-5c00-7000-8000-0000000000c1".into(),
                attempt: 1,
            },
            credential: Credential {
                api_key: Secret::new("k"),
                expires_at: None,
            },
            payer: Payer::Requester,
            // The cap the clamp uses is `cap_pico`; this only marks the
            // task as capped.
            caps: Caps {
                spend_usd: Some("1".parse().unwrap()),
                ..Caps::default()
            },
            started_at: None,
            signer,
            prior: UsageTotals::default(),
            prior_seq: 0,
            upstream_base_url: None,
            model: None,
            end_on_byok: false,
            starter: false,
        };
        let (tx, _rx) = mpsc::unbounded_channel();
        SessionInner::new(params, cap_pico, Duration::ZERO, CancelRouting::Prefer, tx)
    }

    #[test]
    fn the_reservation_with_its_margin_fits_in_what_is_left() {
        // #226: the clamp leaves room for the ×1.1 overbilling margin, so a
        // request's reservation (its provisional charge) never takes the
        // meter past the cap, and one more token would not fit.
        let price = ModelPrice {
            input_per_token: 150_000,
            output_per_token: 600_000,
            per_request: 7,
            max_completion_tokens: None,
        };
        for cap in [
            200_000_000_u128,
            1_000_000_000,
            1_234_567_891,
            PICO_PER_USD_TEST,
        ] {
            for n in [1_u64, 3] {
                let s = session(cap);
                let mut req = json!({"model": "m", "n": n}).as_object().unwrap().clone();
                let a = s
                    .admit(&mut req, "m", Some(price), None, 100, true)
                    .unwrap();
                let m = a.max_tokens.unwrap();
                assert!(a.reserved_pico <= cap, "cap {cap} n {n}");
                let output = |t: u64| u128::from(t) * u128::from(n) * price.output_per_token;
                assert_eq!(
                    a.reserved_pico,
                    a.est_input_pico + with_overbill_margin(output(m))
                );
                assert!(
                    a.est_input_pico + with_overbill_margin(output(m + 1)) > cap,
                    "the clamp is not needlessly tight: cap {cap} n {n}"
                );
                // The margin covers Bedrock's 757 billed against 700.
                assert!(with_overbill_margin(output(m)) * 700 >= output(m) * 757);
                assert_eq!(req["max_tokens"], m);
            }
        }
    }

    #[test]
    fn the_record_sequence_saturates_at_both_call_sites() {
        // #348: at the limit `seq` stays there; an overflow would panic at
        // signing.
        let max = batonly_core::jcs::MAX_SAFE_INTEGER;
        assert_eq!(next_seq(u64::MAX), max);
        assert_eq!(next_seq(max), max);
        let s = session(PICO_PER_USD_TEST);
        lock(&s.state).seq = max;
        assert_eq!(s.finish().seq, max);

        let s = session(PICO_PER_USD_TEST);
        {
            let mut st = lock(&s.state);
            st.seq = max;
            st.totals.turns = 1; // changed totals, so an interim record is sent
        }
        s.maybe_interim();
        assert_eq!(lock(&s.state).seq, max);
    }

    #[test]
    fn a_ceiling_is_finite_and_never_below_the_true_amount() {
        // #349: no failure case, so no fallback value.
        let mut amounts = vec![
            0_u128,
            1,
            7,
            150_000,
            600_000,
            1_234_567_891,
            (1 << 53) + 1,
            (1 << 60) + 12_345,
            u128::MAX,
        ];
        let mut k = 1_u128;
        while let Some(n) = k.checked_mul(10) {
            amounts.extend([n - 1, n, n + 1]);
            k = n;
        }
        for pico in amounts {
            let c = ceiling_f64(pico);
            assert!(c.is_finite() && c >= 0.0, "{pico}: {c}");
            // The nearest f64 to the true amount, which the exact decimal
            // text parses to.
            let exact: f64 = format_pico(pico).parse().unwrap();
            if pico == 0 {
                assert_eq!(c, 0.0);
            } else {
                // Above the amount by the 1 ppm headroom (so above the true
                // amount, not only its nearest f64): to within the rounding
                // of the conversion above 2^53 picodollars, where the amount
                // itself is not exact in an f64, and strictly beyond the
                // product (the step up) where it is. At most 2 ppm.
                if pico < (1 << 53) {
                    assert!(c > exact * 1.000_001, "{pico}: {c} too low vs {exact}");
                } else {
                    assert!(c >= exact * 1.000_000_9, "{pico}: {c} too low vs {exact}");
                }
                assert!(c <= exact * 1.000_002, "{pico}: {c} too high vs {exact}");
            }
        }
    }

    const PICO_PER_USD_TEST: u128 = 1_000_000_000_000;

    #[test]
    fn byok_charges_the_upstream_inference_cost() {
        let a = adm();
        let u = json!({"prompt_tokens": 10, "completion_tokens": 5, "cost": 0.000_001, "is_byok": true,
            "cost_details": {"upstream_inference_cost": 0.00002}});
        let c = Charge::from_usage(Some(&u), &a);
        assert_eq!(c.cost_pico, 21_000_000);
        assert!(!c.computed && !c.byok_unmetered);
        let missing = json!({"prompt_tokens": 10, "completion_tokens": 5, "cost": 0.000_001, "is_byok": true});
        let c = Charge::from_usage(Some(&missing), &a);
        assert!(c.byok_unmetered && c.computed);
        assert_eq!(c.cost_pico, a.reserved_pico);
    }

    #[test]
    fn a_zero_cost_byok_error_is_not_charged_the_maximum() {
        let a = adm();
        // Zero cost, no provider charge: nothing, but still BYOK.
        for cost in [json!(0), json!("0"), json!(0.0)] {
            let u =
                json!({"prompt_tokens": 3, "completion_tokens": 0, "cost": cost, "is_byok": true});
            let c = Charge::from_error_usage(Some(&u), &a);
            assert_eq!(c.cost_pico, 0, "{u}");
            assert!(c.byok && !c.byok_unmetered && !c.computed, "{u}");
            // A response with the same usage is still charged the maximum.
            let r = Charge::from_usage(Some(&u), &a);
            assert!(r.byok_unmetered && r.cost_pico == a.reserved_pico, "{u}");
        }
        // A cost above zero without the provider's charge: the maximum.
        let u = json!({"cost": 0.000_01, "is_byok": true});
        let c = Charge::from_error_usage(Some(&u), &a);
        assert!(c.byok_unmetered && c.computed);
        assert_eq!(c.cost_pico, a.reserved_pico);
        // Zero cost with the provider's charge: the provider's charge.
        let u = json!({"cost": 0, "is_byok": true,
            "cost_details": {"upstream_inference_cost": 0.000_02}});
        let c = Charge::from_error_usage(Some(&u), &a);
        assert_eq!(c.cost_pico, 20_000_000);
        assert!(!c.byok_unmetered && !c.computed);
        // No cost at all: nothing.
        for u in [
            json!({"is_byok": true}),
            json!({"cost": null, "is_byok": true}),
        ] {
            let c = Charge::from_error_usage(Some(&u), &a);
            assert_eq!(c.cost_pico, 0, "{u}");
            assert!(!c.byok && !c.byok_unmetered, "{u}");
        }
        assert_eq!(Charge::from_error_usage(None, &a).cost_pico, 0);
    }

    #[test]
    fn without_byok_the_upstream_part_is_not_added_again() {
        // Live OpenRouter (exit gate #39): a non-BYOK response carries
        // `cost` and `cost_details.upstream_inference_cost` with the same
        // amount; the key is billed `cost` once.
        let a = adm();
        let u = json!({"prompt_tokens": 10, "completion_tokens": 5, "cost": 0.000_02, "is_byok": false,
            "cost_details": {"upstream_inference_cost": 0.000_02}});
        let c = Charge::from_usage(Some(&u), &a);
        assert_eq!(c.cost_pico, 20_000_000);
        assert!(!c.computed);
        // A malformed upstream figure doesn't matter without BYOK either.
        let bad = json!({"prompt_tokens": 10, "completion_tokens": 5, "cost": 0.000_02,
            "cost_details": {"upstream_inference_cost": "abc"}});
        let c = Charge::from_usage(Some(&bad), &a);
        assert_eq!(c.cost_pico, 20_000_000);
        assert!(!c.computed);
        // A BYOK response that lost its flag: the provider's charge (larger
        // than OpenRouter's fee) still counts, not just the fee.
        let unflagged = json!({"prompt_tokens": 10, "completion_tokens": 5, "cost": 0.000_001,
            "cost_details": {"upstream_inference_cost": 0.000_02}});
        let c = Charge::from_usage(Some(&unflagged), &a);
        assert_eq!(c.cost_pico, 20_000_000);
    }

    #[test]
    fn malformed_or_huge_costs_charge_the_reservation() {
        let a = adm();
        for cost in [
            json!("abc"),
            json!(-1),
            json!(1e300),
            json!({"x": 1}),
            json!("1e99999"),
        ] {
            let u = json!({"prompt_tokens": 10, "completion_tokens": 5, "cost": cost});
            let c = Charge::from_usage(Some(&u), &a);
            assert_eq!(c.cost_pico, a.reserved_pico, "{u}");
            assert!(c.computed);
        }
        let ok = json!({"cost": "1e-5"});
        assert_eq!(Charge::from_usage(Some(&ok), &a).cost_pico, 10_000_000);
    }

    #[test]
    fn overflowing_token_counts_saturate() {
        let a = Admission {
            price: ModelPrice {
                input_per_token: u128::MAX / 2,
                output_per_token: u128::MAX / 2,
                per_request: u128::MAX,
                max_completion_tokens: None,
            },
            ..adm()
        };
        let u = json!({"prompt_tokens": u64::MAX, "completion_tokens": u64::MAX});
        let c = Charge::from_usage(Some(&u), &a);
        assert_eq!(c.cost_pico, u128::MAX);
        assert_eq!(a.received_bound(u64::MAX), u128::MAX);
    }

    #[test]
    fn max_price_rounds_up() {
        for (pico, exact) in [
            (150_000u128, 0.15f64),
            (600_000, 0.6),
            (37_500, 0.0375),
            (1, 1e-6),
        ] {
            let v = per_million_f64(pico);
            assert!(v > exact, "{v} <= {exact}");
            assert!(v < exact * 1.000_01, "{v} too high");
            // What goes on the wire, read back as a decimal, is above the price.
            let wire = serde_json::to_string(&v).unwrap();
            let back: f64 = wire.parse().unwrap();
            assert!(back >= v && back > exact, "{wire}");
        }
        assert_eq!(usd_f64(0).to_bits(), 0.0f64.to_bits());
    }

    #[test]
    fn reasoning_is_clamped_below_max_tokens() {
        let mut r = json!({"reasoning": {"max_tokens": 50_000, "effort": "ultra"}, "reasoning_effort": "xhigh"});
        let m = r.as_object_mut().unwrap();
        clamp_reasoning(m, Some(100));
        assert_eq!(r, json!({"reasoning": {"max_tokens": 99}}));
        let mut r = json!({"reasoning": {"effort": "high"}});
        clamp_reasoning(r.as_object_mut().unwrap(), Some(100));
        assert_eq!(r, json!({"reasoning": {"effort": "high"}}));
        let mut r = json!({"reasoning": {"enabled": true}});
        clamp_reasoning(r.as_object_mut().unwrap(), Some(100));
        assert_eq!(r, json!({"reasoning": {"enabled": true, "max_tokens": 99}}));
        let mut r = json!({"reasoning": {"max_tokens": 5}});
        clamp_reasoning(r.as_object_mut().unwrap(), Some(1));
        assert_eq!(r, json!({}));
        let mut r = json!({"reasoning": "lots"});
        clamp_reasoning(r.as_object_mut().unwrap(), Some(100));
        assert_eq!(r, json!({}));
    }
}
