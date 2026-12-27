//! Mode 2 privacy (#524): what the proxy does so that B's agent's text,
//! sent on A's key, is not kept by the model provider, and what it reports
//! when a call left OpenRouter's shared endpoints.
//!
//! - **Forced routing.** Every upstream call carries
//!   `provider.zdr: true` and `provider.data_collection: "deny"`, whatever
//!   the agent sent. OpenRouter then routes only to endpoints that neither
//!   retain prompts routinely nor train on them. A request can only add
//!   these, and A's account settings cannot take them off. They do **not**
//!   stop A's own account from recording the text (OpenRouter's Input &
//!   Output Logging, Broadcast) or a call going to A's own provider key
//!   (BYOK): the disclosure covers those.
//! - **Safety Retention.** `zdr: true` also allows OpenRouter's "Safety
//!   Retention" endpoints (the provider may keep prompts for abuse
//!   monitoring) unless A's account is set to "ZDR only", which B can't
//!   see and no request field sets. The model check below does not count
//!   them, so a model served only through them is refused; a call for a
//!   model that also has strict zero-retention endpoints can still land on
//!   one when A's account allows them.
//! - **Not covered by `zdr`.** OpenRouter's plugins, server tools (web
//!   search and others) and presets run outside its zero-retention routing;
//!   the proxy refuses requests that ask for them. OpenRouter also screens
//!   all traffic, ZDR included, for CSAM and may keep flagged content.
//! - **Model check.** [`crate::Proxy::check_zero_retention`] asks whether a
//!   model has a usable zero-retention endpoint (OpenRouter's public list,
//!   `GET <base>/endpoints/zdr`), at or under its list price (the proxy's
//!   `max_price`), so B learns before a grant that every call would be
//!   refused. Where the agent's calls carry tools (a shared OpenClaw agent,
//!   or any Mode 3 agent), the model also needs one such endpoint that
//!   supports tool calling; a Hermes shared agent, which is allowed no
//!   tool, does not.
//! - **BYOK seen.** A response, an upstream error or a generation record
//!   with `is_byok: true` (on the call or on one of its
//!   `provider_responses[]`) means the call, or an attempt of it, went to
//!   A's own provider account, outside OpenRouter's endpoints. The proxy
//!   reports the first one per model at once ([`PrivacyEvent::ByokSeen`],
//!   [`PrivacyStage::First`]), so the evidence survives a crash or a
//!   session dropped without a final record, and a per-model summary
//!   (calls, providers) with the final record ([`PrivacyStage::Summary`]).
//!   A session started with [`crate::SessionParams::end_on_byok`] ends at
//!   the first one, and also looks up every call's generation record,
//!   ending when it can't ([`PrivacyEvent::ByokUnknown`]).

use std::collections::BTreeSet;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::money::parse_pico_ceil;
use crate::price::ModelPrice;
use crate::routing::{CANCELLING_PROVIDERS, CancelRouting};

/// A call went through the asker's own provider key (BYOK).
pub const BYOK_SEEN: &str = "mode2_byok_seen";
/// Whether a call went through the asker's own provider key could not be
/// found out (a session that ends on BYOK only).
pub const BYOK_UNKNOWN: &str = "mode2_byok_unknown";
/// The model has no zero-retention endpoint within its list price.
pub const MODEL_WITHOUT_ZERO_RETENTION: &str = "mode2_model_without_zero_retention";
/// OpenRouter's model list does not list the model.
pub const MODEL_NOT_LISTED: &str = "mode2_model_not_listed";
/// Whether the model has a zero-retention endpoint could not be found out.
pub const ZERO_RETENTION_UNKNOWN: &str = "mode2_zero_retention_unknown";
/// Every code above (errors.md § Mode 2 privacy lists the same set; a
/// test compares them).
pub const ALL: &[&str] = &[
    MODEL_WITHOUT_ZERO_RETENTION,
    MODEL_NOT_LISTED,
    ZERO_RETENTION_UNKNOWN,
    BYOK_SEEN,
    BYOK_UNKNOWN,
];

/// Where the BYOK flag was seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByokSource {
    /// A response's `usage.is_byok`.
    Response,
    /// The generation record (`GET /generation`): of a call reconciled
    /// after it was cut off, or of any call in a session that ends on BYOK.
    Generation,
    /// An upstream error's body (`error.metadata`).
    Error,
}

impl ByokSource {
    /// `response`, `generation` or `error`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Response => "response",
            Self::Generation => "generation",
            Self::Error => "error",
        }
    }
}

/// When a [`PrivacyEvent`] is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyStage {
    /// At the first sighting per model and kind, as it happens: `calls` is
    /// 1 and `providers` those named for that call.
    First,
    /// With the final usage record: the model's totals.
    Summary,
    /// After the final record: a lookup that finished late (one call).
    Late,
}

impl PrivacyStage {
    /// `first`, `summary` or `late`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::First => "first",
            Self::Summary => "summary",
            Self::Late => "late",
        }
    }
}

/// A privacy event of one session, for B (never sent to A): one per model
/// and kind at its first sighting ([`PrivacyStage::First`]), a per-model
/// summary just before the final usage record ([`PrivacyStage::Summary`]),
/// and one per sighting after it ([`PrivacyStage::Late`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivacyEvent {
    /// Calls of `model` went through A's own provider key: what B's agent
    /// sent went to A's provider account, under that account's logging,
    /// not to OpenRouter's zero-retention endpoints.
    ByokSeen {
        /// The model the calls asked for.
        model: String,
        /// The providers named for them, if any.
        providers: Vec<String>,
        /// How many calls.
        calls: u64,
        /// Where the flag was first seen.
        source: ByokSource,
        /// Whether one of them ended the session
        /// ([`crate::SessionParams::end_on_byok`]).
        task_ended: bool,
        /// When the event is sent.
        stage: PrivacyStage,
    },
    /// In a session that ends on BYOK, whether calls of `model` went
    /// through A's own provider key could not be found out (no generation
    /// ID, or its record could not be fetched in time).
    ByokUnknown {
        /// The model the calls asked for.
        model: String,
        /// How many calls.
        calls: u64,
        /// Whether one of them ended the session (fail closed).
        task_ended: bool,
        /// When the event is sent.
        stage: PrivacyStage,
    },
}

impl PrivacyEvent {
    /// The machine-readable code ([`BYOK_SEEN`], [`BYOK_UNKNOWN`]).
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::ByokSeen { .. } => BYOK_SEEN,
            Self::ByokUnknown { .. } => BYOK_UNKNOWN,
        }
    }

    /// The parameters, for views to word the event.
    #[must_use]
    pub fn params(&self) -> Value {
        match self {
            Self::ByokSeen {
                model,
                providers,
                calls,
                source,
                task_ended,
                stage,
            } => json!({"model": model, "providers": providers, "calls": calls,
                "source": source.as_str(), "task_ended": task_ended, "stage": stage.as_str()}),
            Self::ByokUnknown {
                model,
                calls,
                task_ended,
                stage,
            } => json!({"model": model, "calls": calls, "task_ended": task_ended,
                "stage": stage.as_str()}),
        }
    }
}

/// Where the proxy learns which models have a zero-retention endpoint.
#[derive(Debug, Clone, Default)]
pub enum ZeroRetentionSource {
    /// OpenRouter's public list of zero-retention endpoints,
    /// `GET <upstream base URL>/endpoints/zdr` (no key is sent).
    #[default]
    OpenRouter,
    /// A fixed set of model IDs that have one (tests and fixed setups).
    Fixed(BTreeSet<String>),
}

/// Why Mode 2 is refused for a model.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ZeroRetentionError {
    /// No usable zero-retention endpoint serves the model at or under its
    /// list price: every asker-paid call would be refused upstream.
    #[error(
        "model {model:?} has no zero-retention endpoint on OpenRouter at its listed price{}, so Mode 2 calls (which always ask for zero data retention) would all be refused; set [mode2] model to one that has one",
        if *cancelling_only { " from a provider that stops billing when a stream is cut off ([mode2] cancel_routing = \"require\")" } else { "" }
    )]
    NoEndpoint {
        /// The model.
        model: String,
        /// Only cancelling providers' endpoints counted
        /// ([`CancelRouting::Require`]).
        cancelling_only: bool,
    },
    /// The model has a usable zero-retention endpoint, but none that
    /// supports tool calling (`tools` and `tool_choice` among its supported
    /// parameters), and the agent's calls carry tools (asked for with
    /// `tools_needed`): each would fail with no endpoint left.
    #[error(
        "model {model:?} has a zero-retention endpoint on OpenRouter at its listed price{}, but none that supports tool calling, so the agent's calls, which send tools (a shared OpenClaw agent, or Mode 3), would all fail with no endpoint; set [mode2] model to one that has a zero-retention endpoint with tools",
        if *cancelling_only { " from a provider that stops billing when a stream is cut off ([mode2] cancel_routing = \"require\")" } else { "" }
    )]
    NoToolEndpoint {
        /// The model.
        model: String,
        /// Only cancelling providers' endpoints counted
        /// ([`CancelRouting::Require`]).
        cancelling_only: bool,
    },
    /// OpenRouter's model list (`GET /models`) does not list the model, or
    /// lists it without a readable per-token price (a router model priced
    /// per call): its calls would be refused (no list price), so Mode 2
    /// can't serve it.
    #[error(
        "model {model:?} is not in OpenRouter's model list (or is listed without a fixed per-token price), so Mode 2 calls for it would all be refused; set [mode2] model to a model OpenRouter lists (its exact ID, such as \"openai/gpt-4o-mini\")"
    )]
    ModelNotListed {
        /// The model.
        model: String,
    },
    /// The list or the model's list price could not be had.
    #[error(
        "could not check whether model {model:?} has a zero-retention endpoint on OpenRouter ({why}); try again when OpenRouter can be reached"
    )]
    Unknown {
        /// The model.
        model: String,
        /// What went wrong, for people.
        why: String,
    },
}

impl ZeroRetentionError {
    /// The machine-readable code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoEndpoint { .. } | Self::NoToolEndpoint { .. } => MODEL_WITHOUT_ZERO_RETENTION,
            Self::ModelNotListed { .. } => MODEL_NOT_LISTED,
            Self::Unknown { .. } => ZERO_RETENTION_UNKNOWN,
        }
    }

    /// The parameters, for views to word the refusal.
    #[must_use]
    pub fn params(&self) -> Value {
        match self {
            Self::NoEndpoint {
                model,
                cancelling_only,
            } => json!({ "model": model, "cancelling_only": cancelling_only }),
            Self::NoToolEndpoint {
                model,
                cancelling_only,
            } => json!({ "model": model, "cancelling_only": cancelling_only, "tools": true }),
            Self::ModelNotListed { model } | Self::Unknown { model, .. } => {
                json!({ "model": model })
            }
        }
    }
}

/// Largest `/endpoints/zdr` answer read (the live list was about 1 MiB on
/// 2026-11-20).
pub const ZERO_RETENTION_LIST_MAX_BYTES: usize = 8 * 1024 * 1024;

/// OpenRouter's `GET /endpoints/zdr` answer, the fields the check reads.
/// Unknown fields are skipped, and so are entries that can't be read
/// ([`Self::parse`]).
#[derive(Debug, Clone, Default)]
pub struct ZeroRetentionList {
    /// The endpoints that could be read.
    pub data: Vec<ZeroRetentionEndpoint>,
    /// The models named by entries that could not be read: for them, no
    /// usable endpoint is not a definitive "none" ([`Self::verdict`]).
    pub unreadable_models: std::collections::BTreeSet<String>,
}

/// One endpoint of [`ZeroRetentionList`].
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ZeroRetentionEndpoint {
    /// The model it serves (live list, 2026-11-20).
    #[serde(default)]
    pub model_id: Option<String>,
    /// The model, under the name an older answer used.
    #[serde(default)]
    pub model: Option<String>,
    /// The endpoint's slug, `provider[/variant][/region][/tier]`: its first
    /// segment is the provider slug that `provider.only` and
    /// [`crate::CANCELLING_PROVIDERS`] use.
    #[serde(default)]
    pub tag: Option<String>,
    /// The provider's display name (`Azure`).
    #[serde(default)]
    pub provider_name: Option<String>,
    /// Its prices, USD per token as decimal strings (or numbers).
    #[serde(default)]
    pub pricing: Option<ZeroRetentionPricing>,
    /// OpenRouter's health status: 0 is up; below 0 it is degraded or
    /// down (live: -2, -5).
    #[serde(default)]
    pub status: Option<i64>,
    /// A "Safety Retention" endpoint: the provider may keep prompts for
    /// abuse monitoring. `zdr: true` uses it unless A's account (or a
    /// guardrail) is set to "ZDR only", which B can't see.
    #[serde(default)]
    pub safety_retention: Option<bool>,
    /// The request parameters it supports (live list, 2026-11-26: `tools`
    /// and `tool_choice` are among them for an endpoint that takes tools).
    #[serde(default)]
    pub supported_parameters: Option<Vec<String>>,
}

/// The prices of a [`ZeroRetentionEndpoint`].
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ZeroRetentionPricing {
    /// Per input token.
    #[serde(default)]
    pub prompt: Option<Value>,
    /// Per output token.
    #[serde(default)]
    pub completion: Option<Value>,
}

impl ZeroRetentionEndpoint {
    /// The model it serves.
    #[must_use]
    pub fn model_name(&self) -> Option<&str> {
        self.model_id.as_deref().or(self.model.as_deref())
    }

    /// The provider slug: the first segment of `tag`, lowercased.
    #[must_use]
    pub fn provider_slug(&self) -> Option<String> {
        let tag = self.tag.as_deref()?;
        let slug = tag.split('/').next().unwrap_or_default();
        (!slug.is_empty()).then(|| slug.to_ascii_lowercase())
    }

    /// Whether it supports tool calling: `tools` and `tool_choice` are
    /// among its supported parameters (the `supports_tool_choice` object is
    /// not read: the live list shows `true` entries without `tools`, as for
    /// `openai/gpt-4o-mini`'s Azure endpoint). An entry without the field (an older
    /// answer) counts: OpenRouter filters by tool support itself, and this
    /// only spares B a grant whose every call fails.
    pub(crate) fn takes_tools(&self) -> bool {
        self.supported_parameters.as_ref().is_none_or(|p| {
            ["tools", "tool_choice"]
                .iter()
                .all(|t| p.iter().any(|q| q == t))
        })
    }

    fn price(&self, field: fn(&ZeroRetentionPricing) -> Option<&Value>) -> Option<u128> {
        match self.pricing.as_ref().and_then(field) {
            Some(Value::String(s)) => parse_pico_ceil(s),
            Some(Value::Number(n)) => parse_pico_ceil(&n.to_string()),
            _ => None,
        }
    }

    /// Within the proxy's `max_price` for the model: prompt and completion
    /// prices at or under the list price. The listed prices are compared
    /// as they are; `pricing.discount` is not applied (which price
    /// OpenRouter's `max_price` filter compares is not documented). An
    /// entry without readable prices counts as within: OpenRouter applies
    /// the ceiling itself; this only spares B a grant whose every call is
    /// refused.
    fn within(&self, list: ModelPrice) -> bool {
        let ok = |p: Option<u128>, ceiling: u128| p.is_none_or(|p| p <= ceiling);
        ok(self.price(|p| p.prompt.as_ref()), list.input_per_token)
            && ok(self.price(|p| p.completion.as_ref()), list.output_per_token)
    }

    /// Whether a call the proxy sends can use this endpoint and keep B's
    /// text out of retention: it is up (`status` not below 0), keeps no
    /// prompts even for abuse monitoring (`safety_retention: false`; an
    /// entry without the field does not count), is
    /// within the list price, and under `require` is a cancelling
    /// provider's.
    pub(crate) fn usable(&self, list: ModelPrice, routing: CancelRouting) -> bool {
        self.status.is_none_or(|s| s >= 0)
            && self.safety_retention == Some(false)
            && self.within(list)
            && (routing == CancelRouting::Prefer
                || self
                    .provider_slug()
                    .is_some_and(|p| CANCELLING_PROVIDERS.contains(&p.as_str())))
    }
}

impl ZeroRetentionList {
    /// Read an `/endpoints/zdr` answer. An entry that can't be read (a
    /// field of an unexpected type) or names no model is skipped, so one
    /// odd entry does not fail the check for every model; the model it
    /// names, if any, is kept in [`Self::unreadable_models`].
    ///
    /// # Errors
    ///
    /// Not the expected list, for people: not JSON, no `data` array, no
    /// usable entry, or no entry with a boolean `safety_retention` field.
    /// The last guards against a renamed field: Safety Retention endpoints
    /// would then count as zero-retention without notice, so the list is
    /// treated as unknown instead.
    pub fn parse(body: &[u8]) -> Result<Self, &'static str> {
        #[derive(Deserialize)]
        struct Raw {
            data: Vec<Value>,
        }
        let raw: Raw =
            serde_json::from_slice(body).map_err(|_| "the answer is not the expected list")?;
        if raw.data.is_empty() {
            return Err("the list is empty");
        }
        let mut data = Vec::new();
        let mut unreadable_models = std::collections::BTreeSet::new();
        for raw in raw.data {
            let named = ["model_id", "model"]
                .iter()
                .find_map(|k| raw.get(*k).and_then(Value::as_str))
                .map(str::to_owned);
            match serde_json::from_value::<ZeroRetentionEndpoint>(raw) {
                Ok(e) if e.model_name().is_some() => data.push(e),
                _ => unreadable_models.extend(named),
            }
        }
        if data.is_empty() {
            return Err("none of the list's entries could be read");
        }
        if !data.iter().any(|e| e.safety_retention.is_some()) {
            return Err(
                "the list's entries have no `safety_retention` field, so Safety Retention endpoints can't be told apart",
            );
        }
        Ok(Self {
            data,
            unreadable_models,
        })
    }

    /// [`Self::serves`], told apart from a list that can't say: no usable
    /// endpoint for `model` while an entry naming it could not be read is
    /// not a definitive "none".
    ///
    /// # Errors
    ///
    /// Why it can't say, for people.
    pub fn verdict(
        &self,
        model: &str,
        list: ModelPrice,
        routing: CancelRouting,
    ) -> Result<bool, String> {
        if self.serves(model, list, routing) {
            Ok(true)
        } else if self.unreadable_models.contains(model) {
            Err(
                "an entry for the model in OpenRouter's zero-retention list could not be read"
                    .to_owned(),
            )
        } else {
            Ok(false)
        }
    }

    /// Whether `model` has an endpoint [`Self::serves`] counts that also
    /// supports tool calling.
    #[must_use]
    pub fn serves_tools(&self, model: &str, list: ModelPrice, routing: CancelRouting) -> bool {
        self.data
            .iter()
            .any(|e| e.model_name() == Some(model) && e.usable(list, routing) && e.takes_tools())
    }

    /// Whether `model` has an endpoint a Mode 2 call can use: up, with no
    /// Safety Retention (`safety_retention: false`), at or under `list` (its list price, the proxy's
    /// `max_price`), and, under [`CancelRouting::Require`], from a
    /// provider in [`CANCELLING_PROVIDERS`].
    #[must_use]
    pub fn serves(&self, model: &str, list: ModelPrice, routing: CancelRouting) -> bool {
        self.data
            .iter()
            .any(|e| e.model_name() == Some(model) && e.usable(list, routing))
    }
}

/// Whether an OpenRouter object (a generation record, an error or its
/// `metadata`) shows a call or an attempt on A's own provider key:
/// `is_byok: true` on it, or on any of its `provider_responses[]` (a BYOK
/// attempt that failed before a shared endpoint answered). The providers
/// named for it, if it does.
#[must_use]
pub fn byok_in(v: &Value) -> Option<Vec<String>> {
    let name = |o: &Value| {
        ["provider_name", "provider"]
            .iter()
            .find_map(|k| o.get(*k).and_then(Value::as_str))
            .map(str::to_owned)
    };
    let byok = |o: &Value| o.get("is_byok").and_then(Value::as_bool) == Some(true);
    let mut seen = false;
    let mut providers = Vec::new();
    if byok(v) {
        seen = true;
        providers.extend(name(v));
    }
    for r in v
        .get("provider_responses")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if byok(r) {
            seen = true;
            providers.extend(name(r));
        }
    }
    seen.then_some(providers)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// errors.md § Mode 2 privacy lists exactly [`ALL`].
    #[test]
    fn the_documented_privacy_codes_are_the_ones_used() {
        const DOC: &str = include_str!("../../../docs/protocol/errors.md");
        let section = DOC
            .split("\n## Mode 2 privacy (B only)\n")
            .nth(1)
            .expect("errors.md has the Mode 2 privacy section");
        let section = section.split("\n## ").next().unwrap_or(section);
        let mut documented: Vec<&str> = section
            .lines()
            .filter_map(|l| l.strip_prefix("| `"))
            .filter_map(|l| l.split_once("` |").map(|(c, _)| c))
            .collect();
        documented.sort_unstable();
        let mut codes = ALL.to_vec();
        codes.sort_unstable();
        assert_eq!(documented, codes);
    }

    const LIST: ModelPrice = ModelPrice {
        input_per_token: 150_000,
        output_per_token: 600_000,
        per_request: 0,
        max_completion_tokens: None,
    };

    /// Entries of OpenRouter's live `GET /api/v1/endpoints/zdr` answer
    /// (2026-11-20), unchanged but for the selection.
    const LIVE: &str = include_str!("../tests/fixtures/openrouter-endpoints-zdr.json");

    /// The list with `v`'s entries, plus one for another model that has
    /// the `safety_retention` field (a list needs it on some entry).
    fn list(v: &Value) -> ZeroRetentionList {
        let mut v = v.clone();
        v["data"]
            .as_array_mut()
            .unwrap()
            .push(json!({"model_id": "zz/other", "safety_retention": false}));
        ZeroRetentionList::parse(v.to_string().as_bytes()).unwrap()
    }

    fn per_token(prompt: &str, completion: &str) -> ModelPrice {
        ModelPrice {
            input_per_token: parse_pico_ceil(prompt).unwrap(),
            output_per_token: parse_pico_ceil(completion).unwrap(),
            per_request: 0,
            max_completion_tokens: None,
        }
    }

    #[test]
    fn the_live_list_is_read_with_its_safety_retention_status_and_prices() {
        let l = ZeroRetentionList::parse(LIVE.as_bytes()).unwrap();
        assert_eq!(l.data.len(), 9);
        let prefer = CancelRouting::Prefer;
        let require = CancelRouting::Require;
        // Azure serves gpt-4o-mini at its list price: Azure cancels too.
        let mini = per_token("0.00000015", "0.0000006");
        assert!(l.serves("openai/gpt-4o-mini", mini, prefer));
        assert!(l.serves("openai/gpt-4o-mini", mini, require));
        // Gemini 4 Neon is listed only through Vertex Safety Retention
        // endpoints (`safety_retention: true`): Google may keep prompts for
        // abuse monitoring, so it does not count.
        let neon = &l.data[1];
        assert_eq!(neon.safety_retention, Some(true));
        assert_eq!(neon.provider_slug().as_deref(), Some("google-vertex"));
        let neon_list = per_token("0.000003", "0.000015");
        assert!(!l.serves("google/gemini-4-neon", per_token("1", "1"), prefer));
        assert!(!l.serves("google/gemini-4-neon", neon_list, prefer));
        // Gemma 4 has a Vertex Safety Retention endpoint and two others,
        // both dearer than its list price ($0.09 / $0.30 per M: DeepInfra's
        // completion price, Parasail's both), so nothing is left; at a
        // higher ceiling DeepInfra (cancelling) and Parasail count, Vertex
        // still does not.
        let gemma = "google/gemma-4-26b-a4b-it";
        assert!(!l.serves(gemma, per_token("0.00000009", "0.0000003"), prefer));
        let roomy = per_token("0.0000002", "0.0000005");
        assert!(l.serves(gemma, roomy, prefer));
        assert!(l.serves(gemma, roomy, require), "deepinfra/fp8 cancels");
        // Tencent's endpoint (discount 0.5, compared at its listed price)
        // is no cancelling provider's: refused under `require` only.
        let hy = per_token("0.000000035", "0.0000001405");
        assert!(l.serves("tencent/hy4-flash", hy, prefer));
        assert!(!l.serves("tencent/hy4-flash", hy, require));
        assert_eq!(
            l.data[6].pricing.as_ref().unwrap().prompt,
            Some(json!("0.000000035"))
        );
        // A model whose only endpoint is down (`status` -2) has none.
        assert_eq!(l.data[8].status, Some(-2));
        assert!(!l.serves("openai/gpt-oss-safeguard-20b", per_token("1", "1"), prefer));
    }

    #[test]
    fn a_model_with_a_zero_retention_endpoint_at_its_price_passes() {
        let l = list(&json!({"data": [
            {"model_id": "openai/gpt-4o-mini", "provider_name": "Azure", "tag": "azure",
             "pricing": {"prompt": "0.00000015", "completion": "0.0000006"}, "safety_retention": false},
            {"model_id": "other/model", "pricing": {"prompt": "0", "completion": "0"}},
        ]}));
        assert!(l.serves("openai/gpt-4o-mini", LIST, CancelRouting::Prefer));
        assert!(!l.serves("google/gemini", LIST, CancelRouting::Prefer));
    }

    #[test]
    fn only_dearer_zero_retention_endpoints_do_not_count() {
        // The proxy's `max_price` is the list price: an endpoint above it
        // is never used.
        let l = list(&json!({"data": [
            {"model_id": "m", "pricing": {"prompt": "0.000000165", "completion": "0.00000066"}},
        ]}));
        assert!(!l.serves("m", LIST, CancelRouting::Prefer));
        // Unreadable prices: left to OpenRouter's own ceiling.
        let l = list(
            &json!({"data": [{"model": "m", "pricing": {"prompt": "?"}, "safety_retention": false}]}),
        );
        assert!(l.serves("m", LIST, CancelRouting::Prefer));
    }

    #[test]
    fn safety_retention_and_down_endpoints_do_not_count() {
        for (entry, counts) in [
            (json!({"model_id": "m", "safety_retention": true}), false),
            (json!({"model_id": "m", "safety_retention": false}), true),
            (
                json!({"model_id": "m", "status": -1, "safety_retention": false}),
                false,
            ),
            (
                json!({"model_id": "m", "status": 0, "safety_retention": false}),
                true,
            ),
            (
                json!({"model_id": "m", "status": 1, "safety_retention": false}),
                true,
            ),
            // No `status` (an older answer): up.
            (json!({"model_id": "m", "safety_retention": false}), true),
            // No `safety_retention`, or not a boolean: it may be Safety
            // Retention, so it does not count.
            (json!({"model_id": "m"}), false),
            (json!({"model_id": "m", "safety_retention": null}), false),
        ] {
            let l = list(&json!({ "data": [entry] }));
            assert_eq!(
                l.serves("m", LIST, CancelRouting::Prefer),
                counts,
                "{entry}"
            );
        }
    }

    #[test]
    fn require_counts_only_cancelling_providers_by_their_slug() {
        for (tag, counts) in [
            (Some("azure"), true),
            (Some("deepinfra/fp8/priority"), true),
            (Some("Together"), true),
            (Some("google-vertex/global"), false),
            (Some("amazon-bedrock"), false),
            (Some(""), false),
            (None, false),
        ] {
            let mut e =
                json!({"model_id": "m", "provider_name": "Azure", "safety_retention": false});
            if let Some(t) = tag {
                e["tag"] = json!(t);
            }
            let l = list(&json!({ "data": [e] }));
            assert_eq!(
                l.serves("m", LIST, CancelRouting::Require),
                counts,
                "{tag:?}"
            );
            assert!(l.serves("m", LIST, CancelRouting::Prefer), "{tag:?}");
        }
    }

    #[test]
    fn an_unexpected_list_is_an_error_not_a_refusal() {
        for body in [
            json!({}),
            json!({"data": "x"}),
            json!({"data": []}),
            json!({"data": [{"name": "Azure | openai/gpt-4o-mini"}]}),
            json!({"data": [{"model_id": 7}]}),
            json!({"data": [{"model_id": "m", "status": "up"}]}),
            // No entry says whether it is Safety Retention (a renamed
            // field): unknown, not every endpoint counted.
            json!({"data": [{"model_id": "m"}, {"model_id": "n", "status": 0}]}),
            json!({"data": [{"model_id": "m", "safety_retention": null}]}),
            json!({"data": [{"model_id": "m", "is_safety_retention": true}]}),
            // Only an entry that can't be read has it.
            json!({"data": [{"model_id": "m"}, {"model_id": 7, "safety_retention": false}]}),
        ] {
            assert!(
                ZeroRetentionList::parse(body.to_string().as_bytes()).is_err(),
                "{body}"
            );
        }
        assert!(ZeroRetentionList::parse(b"not json").is_err());
    }

    #[test]
    fn entries_that_cant_be_read_are_skipped() {
        let l = ZeroRetentionList::parse(
            json!({"data": [
                {"model_id": 7, "safety_retention": false},
                {"model_id": "m", "status": "up", "safety_retention": false},
                {"model_id": "m", "safety_retention": "yes"},
                {"name": "no model", "safety_retention": false},
                "not an object",
                {"model_id": "m", "tag": "azure", "safety_retention": false},
                {"model_id": "n", "tag": "google-vertex", "safety_retention": true},
            ]})
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(l.data.len(), 2);
        assert!(l.serves("m", LIST, CancelRouting::Prefer));
        assert!(!l.serves("n", LIST, CancelRouting::Prefer));
        assert_eq!(
            l.unreadable_models.iter().collect::<Vec<_>>(),
            vec!["m"],
            "only entries naming a model by a string"
        );
        // A usable endpoint is enough, whatever else could not be read.
        assert_eq!(l.verdict("m", LIST, CancelRouting::Prefer), Ok(true));
        assert_eq!(l.verdict("n", LIST, CancelRouting::Prefer), Ok(false));
    }

    #[test]
    fn a_skipped_entry_naming_the_model_makes_none_unknown() {
        let l = ZeroRetentionList::parse(
            json!({"data": [
                // The model's only entry can't be read: it might be usable.
                {"model_id": "m", "tag": "azure", "status": "up", "safety_retention": false},
                {"model": "o", "pricing": "free", "safety_retention": false},
                {"model_id": "n", "tag": "google-vertex", "safety_retention": true},
            ]})
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        let prefer = CancelRouting::Prefer;
        assert!(!l.serves("m", LIST, prefer));
        assert!(l.verdict("m", LIST, prefer).is_err());
        assert!(l.verdict("o", LIST, prefer).is_err(), "named by `model`");
        // No unreadable entry names it: a definitive none.
        assert_eq!(l.verdict("n", LIST, prefer), Ok(false));
        assert_eq!(l.verdict("x", LIST, prefer), Ok(false));
    }

    #[test]
    fn byok_is_seen_on_the_record_or_any_provider_attempt() {
        assert_eq!(byok_in(&json!({"is_byok": false})), None);
        assert_eq!(byok_in(&json!({})), None);
        assert_eq!(
            byok_in(&json!({"is_byok": true, "provider_name": "OpenAI"})),
            Some(vec!["OpenAI".to_owned()])
        );
        // A BYOK attempt that failed, then a shared endpoint answered.
        let rec = json!({"is_byok": false, "provider_name": "Azure", "provider_responses": [
            {"provider_name": "OpenAI", "status": 429, "is_byok": true},
            {"provider_name": "Azure", "status": 200, "is_byok": false},
        ]});
        assert_eq!(byok_in(&rec), Some(vec!["OpenAI".to_owned()]));
        assert_eq!(
            byok_in(&json!({"provider_responses": [{"is_byok": true}]})),
            Some(vec![])
        );
    }

    #[test]
    fn a_zero_retention_endpoint_must_support_tools_for_the_check() {
        let tools = json!(["temperature", "tools", "tool_choice"]);
        for (params, serves, with_tools) in [
            // Tool-capable zero-retention endpoint: passes.
            (Some(tools.clone()), true, true),
            // Zero retention but no tool support: it serves, not with tools.
            (Some(json!(["temperature", "seed"])), true, false),
            (Some(json!(["tools"])), true, false),
            (Some(json!(["tool_choice"])), true, false),
            // No field (an older answer): left to OpenRouter.
            (None, true, true),
        ] {
            let mut e = json!({"model_id": "m", "safety_retention": false});
            if let Some(p) = &params {
                e["supported_parameters"] = p.clone();
            }
            let l = list(&json!({ "data": [e] }));
            let prefer = CancelRouting::Prefer;
            assert_eq!(l.serves("m", LIST, prefer), serves, "{params:?}");
            assert_eq!(l.serves_tools("m", LIST, prefer), with_tools, "{params:?}");
        }
        // Under `require`, the tool-capable endpoint must itself be a
        // cancelling provider's: Bedrock's tools do not make up for Azure's
        // missing ones.
        let l = list(&json!({"data": [
            {"model_id": "m", "tag": "azure", "safety_retention": false, "supported_parameters": ["seed"]},
            {"model_id": "m", "tag": "amazon-bedrock", "safety_retention": false, "supported_parameters": tools},
        ]}));
        let require = CancelRouting::Require;
        assert!(l.serves("m", LIST, require));
        assert!(!l.serves_tools("m", LIST, require));
        assert!(l.serves_tools("m", LIST, CancelRouting::Prefer));
        // No zero-retention endpoint at all: neither.
        let l = list(&json!({"data": [
            {"model_id": "m", "safety_retention": true, "supported_parameters": tools},
        ]}));
        assert!(!l.serves("m", LIST, CancelRouting::Prefer));
        assert!(!l.serves_tools("m", LIST, CancelRouting::Prefer));
        // A tool-capable endpoint that is not usable does not make up for a
        // usable one without tools.
        let l = list(&json!({"data": [
            {"model_id": "m", "safety_retention": false, "supported_parameters": ["seed"]},
            {"model_id": "m", "safety_retention": true, "supported_parameters": tools},
        ]}));
        assert!(l.serves("m", LIST, CancelRouting::Prefer));
        assert!(!l.serves_tools("m", LIST, CancelRouting::Prefer));
        // The live list: gpt-4o-mini's only zero-retention endpoint (Azure)
        // lists no tools (#757); DeepSeek's has them.
        let l = ZeroRetentionList::parse(LIVE.as_bytes()).unwrap();
        let mini = per_token("0.00000015", "0.0000006");
        assert!(l.serves("openai/gpt-4o-mini", mini, CancelRouting::Prefer));
        assert!(!l.serves_tools("openai/gpt-4o-mini", mini, CancelRouting::Prefer));
        let ds = per_token("1", "1");
        assert!(l.serves_tools("deepseek/deepseek-v4.1-flash", ds, CancelRouting::Prefer));
    }

    #[test]
    fn codes_and_params() {
        let e = ZeroRetentionError::NoEndpoint {
            model: "m".into(),
            cancelling_only: false,
        };
        assert_eq!(e.code(), "mode2_model_without_zero_retention");
        assert_eq!(e.params(), json!({"model": "m", "cancelling_only": false}));
        assert!(!e.to_string().contains("cancel_routing"));
        let e = ZeroRetentionError::NoToolEndpoint {
            model: "m".into(),
            cancelling_only: false,
        };
        assert_eq!(e.code(), "mode2_model_without_zero_retention");
        assert_eq!(
            e.params(),
            json!({"model": "m", "cancelling_only": false, "tools": true})
        );
        assert!(e.to_string().contains("none that supports tool calling"));
        let e = ZeroRetentionError::NoEndpoint {
            model: "m".into(),
            cancelling_only: true,
        };
        assert!(
            e.to_string().contains("cancel_routing = \"require\""),
            "{e}"
        );
        let e = ZeroRetentionError::Unknown {
            model: "m".into(),
            why: "x".into(),
        };
        assert_eq!(e.code(), "mode2_zero_retention_unknown");
        assert_eq!(e.params(), json!({"model": "m"}));
        let e = ZeroRetentionError::ModelNotListed { model: "m".into() };
        assert_eq!(e.code(), "mode2_model_not_listed");
        assert_eq!(e.params(), json!({"model": "m"}));
        assert!(
            e.to_string().contains("not in OpenRouter's model list"),
            "{e}"
        );
        assert!(!e.to_string().contains("reached"), "{e}");
        let p = PrivacyEvent::ByokSeen {
            model: "m".into(),
            providers: vec!["OpenAI".into()],
            calls: 2,
            source: ByokSource::Generation,
            task_ended: true,
            stage: PrivacyStage::Summary,
        };
        assert_eq!(p.code(), "mode2_byok_seen");
        assert_eq!(
            p.params(),
            json!({"model": "m", "providers": ["OpenAI"], "calls": 2, "source": "generation", "task_ended": true, "stage": "summary"})
        );
        let p = PrivacyEvent::ByokUnknown {
            model: "m".into(),
            calls: 1,
            task_ended: false,
            stage: PrivacyStage::First,
        };
        assert_eq!(p.code(), "mode2_byok_unknown");
        assert_eq!(
            p.params(),
            json!({"model": "m", "calls": 1, "task_ended": false, "stage": "first"})
        );
        assert_eq!(PrivacyStage::Late.as_str(), "late");
    }
}
