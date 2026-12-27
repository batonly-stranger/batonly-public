//! Friends' cards on the owner's key (C16 part 1, N17 of the Phase 2D
//! note): how a metered Mode 1 proxy whose calls serve friends
//! ([`crate::Passthrough::friends`]) routes them so that what a friend
//! writes goes only to endpoints that neither keep nor train on it.
//!
//! - **The models.** Batonly picks them, the owner never does
//!   ([`FRIENDS_MODELS`], from [`batonly_core::friends`]; Sam, 14 Dec
//!   2026). The connector passes the ones for the owner's region
//!   ([`batonly_core::friends::models_for`]: mainland China, Hong Kong,
//!   Macau and Russia get only the second, an unknown region both).
//! - **The start check** ([`crate::Proxy::plan_friends`]): a model is a
//!   candidate only if OpenRouter lists a price for it and it has at least
//!   one strict zero-retention endpoint (up, not "Safety Retention", with
//!   tool calling where the agent sends tools). Then one small test call on
//!   the owner's key with the first candidate, and only if OpenRouter
//!   refuses that model for itself (the owner's region, say), or never
//!   answers for it ([`START_CALL_TRIES`]), the next one the same way. The
//!   route holds the one model kept; one that was never served is kept only
//!   when none was, unconfirmed, and checked again at the hourly refresh. Every call names
//!   only that model, with no fallback list, so no other model ever answers
//!   a call. The model can change only at the start check and at the hourly
//!   refresh ([`crate::Proxy::refresh_friends`], which runs the whole start
//!   check again only once the route has been cleared); each session keeps
//!   the route it started with, so no card changes model halfway.
//! - **Every call** ([`route_friends`]) carries `provider.zdr: true` and
//!   `provider.data_collection: "deny"` (the Mode 2 rule), and
//!   `provider.only` naming the endpoints the start check found
//!   ([`FriendsRoute::endpoints`]), because `zdr` alone still allows the
//!   "Safety Retention" endpoints. An endpoint is named only when the model
//!   has no Safety Retention (or unreadable) endpoint under the same name.
//! - **The cost limit**: the clamp and `provider.max_price` use the
//!   model's list prices ([`FriendsRoute::price`]). A session on such a
//!   proxy needs a spend cap ([`crate::ProxyError::CapsMissing`]).
//! - **BYOK** (a call on the owner's own provider key at OpenRouter, which
//!   is outside OpenRouter's routing) ends the session, as in Mode 2.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};

use crate::price::ModelPrice;
use crate::privacy::{ZeroRetentionEndpoint, ZeroRetentionList};

/// The models friends' cards may run on, in the order they are tried:
/// [`batonly_core::friends::FIRST_MODEL`] then
/// [`batonly_core::friends::SECOND_MODEL`] (Sam, 14 Dec 2026), whose ids are
/// kept there only. The second is used from zero-retention hosts only, never
/// its maker's own endpoint, which keeps prompts.
pub const FRIENDS_MODELS: [&str; 2] = [
    batonly_core::friends::FIRST_MODEL.id,
    batonly_core::friends::SECOND_MODEL.id,
];

/// The test call's prompt at start: one word back, so it costs a fraction
/// of a cent. It carries nothing of the owner's or a friend's.
pub const START_CALL_PROMPT: &str = "Reply with the word OK.";

/// The test call's output limit: small, and not below the floor some
/// providers set on `max_tokens` (16), so no endpoint refuses the call for
/// its body rather than for the model.
pub const START_CALL_MAX_TOKENS: u64 = 16;

/// How many times the start check sends a model's test call while it gets
/// no answer (a timeout, a rate limit or a server error), before it treats
/// the model as unconfirmed.
pub const START_CALL_TRIES: u32 = 3;

/// The wait before the next try, times the tries so far.
pub const START_CALL_RETRY_AFTER: std::time::Duration = std::time::Duration::from_millis(500);

/// How often a running connector reads OpenRouter's lists again for the
/// route ([`crate::Proxy::refresh_friends`]): an endpoint that starts
/// keeping text, or goes, leaves the route within this time.
pub const REFRESH_EVERY: std::time::Duration = std::time::Duration::from_secs(3600);

/// How long a route is kept while the lists can't be read; past it no
/// friend's card starts until they can.
pub const ROUTE_MAX_AGE: std::time::Duration = std::time::Duration::from_hours(24);

/// Whether a route last confirmed at `at` may still start a card at `now`:
/// younger than `max_age` ([`ROUTE_MAX_AGE`] outside tests).
#[must_use]
pub fn route_fresh(
    at: std::time::Instant,
    now: std::time::Instant,
    max_age: std::time::Duration,
) -> bool {
    now.saturating_duration_since(at) < max_age
}

/// A refusal code: a call of a friends' proxy while no route is set (the
/// start check has not run, or found no model it may use).
pub const FRIENDS_ROUTE_UNSET: &str = "friends_route_unset";

/// What every call of a friend's card is sent with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriendsRoute {
    /// The models, in the order they are tried (at least one). [`plan`]
    /// may keep several candidates; the route the start check sets
    /// ([`crate::Proxy::plan_friends`]) holds one, the model every call
    /// names ([`route_friends`]).
    pub models: Vec<String>,
    /// The endpoint names (`provider.only`): strict zero-retention
    /// endpoints of the models, none of them Safety Retention for any of
    /// them. Sorted.
    pub endpoints: Vec<String>,
    /// The ceiling: on each part the dearest of the models' list prices
    /// (with one model, its own).
    pub price: ModelPrice,
}

/// Why the start check kept no model.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FriendsRouteError {
    /// None of the models has a listed price and a strict zero-retention
    /// endpoint (with tools where needed).
    #[error(
        "none of the models for friends' cards ({}) has an endpoint on OpenRouter that keeps nothing, at its listed price{}; friends' cards are not served on the owner's key until the hourly check finds one",
        .models.join(", "),
        if *.tools { ", with tool calling" } else { "" }
    )]
    NoModel {
        /// The models looked at.
        models: Vec<String>,
        /// Whether endpoints with tool calling were needed.
        tools: bool,
    },
    /// OpenRouter refused every kept model at the test call.
    #[error(
        "OpenRouter refused every model for friends' cards at the start check ({}); friends' cards are not served on the owner's key until the hourly check finds one",
        .models.join(", ")
    )]
    AllRefused {
        /// The models refused.
        models: Vec<String>,
    },
    /// The price list or the zero-retention list could not be had, at
    /// the start check or at an hourly refresh.
    #[error(
        "could not check the models for friends' cards ({why}); Batonly checks again every hour, and friends' cards are served on the owner's key only on a route checked within the last 24 hours"
    )]
    Unknown {
        /// What went wrong, for people.
        why: String,
    },
}

/// Every code of friends' cards (errors.md § Friends' cards on the
/// owner's key lists the same set; a test compares them).
pub const ALL_CODES: [&str; 4] = [
    FRIENDS_ROUTE_UNSET,
    "friends_model_without_zero_retention",
    "friends_models_refused",
    "friends_route_unknown",
];

impl FriendsRouteError {
    /// The machine-readable code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoModel { .. } => "friends_model_without_zero_retention",
            Self::AllRefused { .. } => "friends_models_refused",
            Self::Unknown { .. } => "friends_route_unknown",
        }
    }
}

/// The ceiling of `prices`: the dearest on each part.
#[must_use]
pub fn ceiling(prices: &[ModelPrice]) -> ModelPrice {
    let mut out = ModelPrice::ZERO;
    for p in prices {
        out.input_per_token = out.input_per_token.max(p.input_per_token);
        out.output_per_token = out.output_per_token.max(p.output_per_token);
        out.per_request = out.per_request.max(p.per_request);
        out.max_completion_tokens = match (out.max_completion_tokens, p.max_completion_tokens) {
            // The smaller limit: a clamp to it suits every kept model.
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
    }
    out
}

/// An endpoint a friend's call may use under `ceiling`: up, strict (no
/// Safety Retention), at or under the ceiling, with tools when `tools`.
fn strict(e: &ZeroRetentionEndpoint, ceiling: ModelPrice, tools: bool) -> bool {
    e.usable(ceiling, crate::CancelRouting::Prefer) && (!tools || e.takes_tools())
}

/// Whether endpoint name `tag` covers `other`: the same name, or one under
/// it (`google-vertex` covers `google-vertex/global`), as `provider.only`
/// may match a provider's every endpoint by its first name.
fn covers(tag: &str, other: &str) -> bool {
    let (tag, other) = (tag.to_ascii_lowercase(), other.to_ascii_lowercase());
    other == tag || other.strip_prefix(&tag).is_some_and(|r| r.starts_with('/'))
}

/// The route for `models` (in order, each with its list price, `None`
/// when OpenRouter lists none) on `list`: the models that have at least
/// one strict endpoint under the ceiling of the priced ones, and the
/// endpoints [`FriendsRoute::endpoints`] may name. A pure function of its
/// inputs, so the start check and its tests read the same rule.
///
/// # Errors
///
/// [`FriendsRouteError::NoModel`] when no model is kept.
pub fn plan(
    list: &ZeroRetentionList,
    models: &[(String, Option<ModelPrice>)],
    tools: bool,
) -> Result<FriendsRoute, FriendsRouteError> {
    let priced: Vec<(&str, ModelPrice)> = models
        .iter()
        .filter_map(|(m, p)| p.map(|p| (m.as_str(), p)))
        .collect();
    // A model with an entry the check can't place (unreadable, or one
    // that may keep text and names no endpoint) is not used: no name could
    // be shown to leave that entry out (fail closed).
    let unplaceable = |m: &str| {
        list.unreadable_models.contains(m)
            || list.data.iter().any(|e| {
                e.model_name() == Some(m)
                    && e.safety_retention != Some(false)
                    && e.tag.as_deref().is_none_or(str::is_empty)
            })
    };
    let mut kept: Vec<(&str, ModelPrice)> = priced
        .iter()
        .copied()
        .filter(|(m, _)| !unplaceable(m))
        .collect();
    // Dropping a model can lower the ceiling, which can leave another
    // without an endpoint: repeat until nothing changes (at most once per
    // model).
    loop {
        let top = ceiling(&kept.iter().map(|(_, p)| *p).collect::<Vec<_>>());
        let before = kept.len();
        kept.retain(|(m, _)| {
            list.data
                .iter()
                .any(|e| e.model_name() == Some(m) && strict(e, top, tools))
        });
        if kept.len() == before {
            break;
        }
    }
    if kept.is_empty() {
        return Err(FriendsRouteError::NoModel {
            models: models.iter().map(|(m, _)| m.clone()).collect(),
            tools,
        });
    }
    let price = ceiling(&kept.iter().map(|(_, p)| *p).collect::<Vec<_>>());
    let names: BTreeSet<&str> = kept.iter().map(|(m, _)| *m).collect();
    let of_kept = |e: &&ZeroRetentionEndpoint| e.model_name().is_some_and(|m| names.contains(m));
    // Names under which some kept model has an endpoint that may keep text
    // (Safety Retention, or no readable answer): never named.
    let loose: Vec<&str> = list
        .data
        .iter()
        .filter(of_kept)
        .filter(|e| e.safety_retention != Some(false))
        .filter_map(|e| e.tag.as_deref())
        .collect();
    let endpoints: BTreeSet<String> = list
        .data
        .iter()
        .filter(of_kept)
        .filter(|e| strict(e, price, tools))
        .filter_map(|e| e.tag.clone())
        .filter(|t| !t.is_empty() && !loose.iter().any(|l| covers(t, l) || covers(l, t)))
        .collect();
    // Every kept model still needs one named endpoint of its own.
    let served = |m: &str| {
        list.data.iter().any(|e| {
            e.model_name() == Some(m)
                && strict(e, price, tools)
                && e.tag.as_ref().is_some_and(|t| endpoints.contains(t))
        })
    };
    let models: Vec<String> = kept
        .iter()
        .filter(|(m, _)| served(m))
        .map(|(m, _)| (*m).to_owned())
        .collect();
    if models.is_empty() {
        return Err(FriendsRouteError::NoModel {
            models: names.iter().map(|m| (*m).to_owned()).collect(),
            tools,
        });
    }
    if models.len() < kept.len() {
        // A model lost its last endpoint to another's loose one: plan again
        // without it, so the ceiling and the names are its own.
        let again: Vec<(String, Option<ModelPrice>)> = kept
            .iter()
            .filter(|(m, _)| models.iter().any(|k| k == m))
            .map(|(m, p)| ((*m).to_owned(), Some(*p)))
            .collect();
        return plan(list, &again, tools);
    }
    Ok(FriendsRoute {
        models,
        endpoints: endpoints.into_iter().collect(),
        price,
    })
}

/// The `provider` object of a friend's call: the agent's narrowing keys
/// (`kept`), zero retention and no data collection, the named endpoints,
/// fallbacks among them, and the ceiling as `max_price`.
fn provider_object(kept: Map<String, Value>, route: &FriendsRoute) -> Value {
    let mut provider = kept;
    crate::session::force_privacy(&mut provider);
    provider.insert("only".into(), json!(route.endpoints));
    // Fallbacks on: the next named endpoint is tried; none outside `only`.
    provider.insert("allow_fallbacks".into(), true.into());
    provider.insert(
        "max_price".into(),
        crate::session::max_price_value(route.price),
    );
    Value::Object(provider)
}

/// Rewrite a friend's call for `route`, whatever the agent sent: the
/// route's model alone (a fallback list the agent sent is removed, so no
/// other model answers), and the routing of [`provider_object`]. The
/// agent's other `provider` fields (`order`, `ignore`, `sort`, `zdr`, …)
/// never reach upstream.
pub(crate) fn route_friends(req: &mut Map<String, Value>, route: &FriendsRoute) {
    let kept = crate::session::kept_provider_keys(req);
    req.insert("model".into(), route.models[0].clone().into());
    req.remove("models");
    req.insert("provider".into(), provider_object(kept, route));
}

/// The readiness probe of a friends' proxy: the route's model and the same
/// routing.
pub(crate) fn route_probe(req: &mut Map<String, Value>, route: &FriendsRoute) {
    req.insert("model".into(), route.models[0].clone().into());
    req.insert("provider".into(), provider_object(Map::new(), route));
}

/// The body of the start's test call for `model` on `route`.
#[must_use]
pub fn start_call_body(model: &str, route: &FriendsRoute) -> Value {
    json!({
        "model": model,
        "messages": [{"role": "user", "content": START_CALL_PROMPT}],
        "max_tokens": START_CALL_MAX_TOKENS,
        "stream": false,
        "usage": {"include": true},
        "provider": provider_object(Map::new(), route),
    })
}

/// How the start's test call for one model ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartCall {
    /// Answered: the model serves this owner.
    Served,
    /// Refused for the model itself (the owner's region, no endpoint left,
    /// a model OpenRouter no longer offers): the model is dropped.
    Refused(u16),
    /// Refused for the owner's key ([`crate::upstream::starter_key_failure`]:
    /// a removed key, no credit, the key's limit). Not the model's fault:
    /// nothing is dropped and no further model is tried.
    KeyFailed(crate::Reason),
    /// Not answered, or a server error or rate limit: nothing is learnt and
    /// nothing is dropped.
    Unknown,
}

impl StartCall {
    /// From the upstream answer's status and body, read by the sorter the
    /// owner's key already has for its own failures; any other 4xx but a
    /// timeout (408) or rate limit (429) is the model's refusal.
    #[must_use]
    pub fn of(status: http::StatusCode, body: &[u8]) -> Self {
        if status.is_success() {
            return Self::Served;
        }
        if let Some(r) = crate::upstream::starter_key_failure(status, body) {
            return Self::KeyFailed(r);
        }
        match status.as_u16() {
            408 | 429 => Self::Unknown,
            s @ 400..=499 => Self::Refused(s),
            _ => Self::Unknown,
        }
    }
}

#[cfg(test)]
mod tests;
