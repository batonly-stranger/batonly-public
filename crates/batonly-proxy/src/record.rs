//! Metered totals and the signed usage record
//! ([usage.md § Usage record](../../../docs/protocol/usage.md#usage-record)).

use std::collections::BTreeMap;

use batonly_core::grant::Caps;
use batonly_core::jws::{self, DocumentType};
use batonly_core::types::{DeviceId, Timestamp, Uuid7};
use ed25519_dalek::SigningKey;
use serde_json::{Map, Value, json};

use crate::money::format_pico;
use crate::reason::Reason;
use crate::session::Payer;

/// Totals for one model.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModelTotals {
    /// Upstream requests sent.
    pub requests: u64,
    /// Input tokens.
    pub input_tokens: u64,
    /// Output tokens.
    pub output_tokens: u64,
    /// Cost in picodollars.
    pub cost_pico: u128,
}

/// What a task has used so far through the proxy. Cumulative since the task
/// started.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsageTotals {
    /// Upstream model requests sent (O10: one request is one turn).
    pub turns: u64,
    /// Upstream requests sent; equal to `turns` for this proxy.
    pub requests: u64,
    /// Input tokens.
    pub input_tokens: u64,
    /// Output tokens.
    pub output_tokens: u64,
    /// Cached input tokens.
    pub cached_input_tokens: u64,
    /// Reasoning tokens.
    pub reasoning_tokens: u64,
    /// Cost in picodollars: the sum of `usage.cost`, or computed.
    pub cost_pico: u128,
    /// Whether any request's cost was computed (tokens × list price, or the
    /// request's maximum) rather than reported by the provider.
    pub any_computed: bool,
    /// Whether any request's cost could not be had at all: a Mode 1 call
    /// of a model with no known price whose response reported no cost
    /// (#284). Its tokens are counted; its cost is counted as zero.
    pub any_unknown: bool,
    /// Breakdown by model ID.
    pub by_model: BTreeMap<String, ModelTotals>,
}

impl UsageTotals {
    /// `provider_reported`, `computed`, or (Mode 1 only) `unknown`.
    #[must_use]
    pub fn cost_source(&self) -> &'static str {
        if self.any_unknown {
            "unknown"
        } else if self.any_computed {
            "computed"
        } else {
            "provider_reported"
        }
    }
}

/// Who a task belongs to: the fields of a usage record the connector knows
/// and the proxy does not.
#[derive(Debug, Clone)]
pub struct TaskRef {
    /// A's device ID.
    pub requester: DeviceId,
    /// The grant the task runs under.
    pub grant_id: Uuid7,
    /// The task ID.
    pub task_id: String,
    /// The A2A context ID.
    pub context_id: String,
    /// The attempt number, from 1.
    pub attempt: u64,
}

/// A signed usage record.
#[derive(Debug, Clone)]
pub struct UsageRecord {
    /// Sequence number within the task, from 1.
    pub seq: u64,
    /// Whether this is the task's final record.
    pub is_final: bool,
    /// The reason that ended the task, if one did.
    pub cap_hit: Option<Reason>,
    /// The totals it states.
    pub totals: UsageTotals,
    /// The signed document, as sent in a `usage.record` envelope.
    pub document: Value,
}

pub(crate) struct RecordInput<'a> {
    pub task: &'a TaskRef,
    pub payer: Payer,
    pub signer: &'a SigningKey,
    pub caps: &'a Caps,
    pub started_at: Timestamp,
    pub as_of: Timestamp,
    pub seq: u64,
    pub is_final: bool,
    pub cap_hit: Option<Reason>,
    pub totals: &'a UsageTotals,
}

fn new_uuid7() -> Uuid7 {
    uuid::Uuid::now_v7()
        .hyphenated()
        .to_string()
        .parse()
        .expect("uuid writes a lowercase hyphenated UUIDv7")
}

pub(crate) fn build(input: &RecordInput<'_>) -> UsageRecord {
    let t = input.totals;
    let by_model: Vec<Value> = t
        .by_model
        .iter()
        .map(|(model, m)| {
            json!({
                "model": model,
                "requests": m.requests,
                "input_tokens": m.input_tokens,
                "output_tokens": m.output_tokens,
                "cost_usd": format_pico(m.cost_pico),
            })
        })
        .collect();
    let mut model = Map::new();
    model.insert("requests".into(), t.requests.into());
    model.insert("input_tokens".into(), t.input_tokens.into());
    model.insert("output_tokens".into(), t.output_tokens.into());
    model.insert("cached_input_tokens".into(), t.cached_input_tokens.into());
    model.insert("reasoning_tokens".into(), t.reasoning_tokens.into());
    model.insert("cost_usd".into(), format_pico(t.cost_pico).into());
    model.insert("cost_source".into(), t.cost_source().into());
    // Mode 1 (#284): B's model is B's own business; the totals say what
    // A's task cost B, not on what.
    if !by_model.is_empty() && input.payer == Payer::Requester {
        model.insert("by_model".into(), by_model.into());
    }
    let (mode, payer) = input.payer.mode_and_payer();
    let wall_clock_s =
        u64::try_from((input.as_of.unix_millis() - input.started_at.unix_millis()).max(0) / 1000)
            .unwrap_or(0);
    let mut doc = json!({
        "v": 1,
        "record_id": new_uuid7().as_str(),
        "provider": DeviceId::from_verifying_key(&input.signer.verifying_key()).as_str(),
        "requester": input.task.requester.as_str(),
        "grant_id": input.task.grant_id.as_str(),
        "task_id": input.task.task_id,
        "context_id": input.task.context_id,
        "attempt": input.task.attempt,
        "mode": mode,
        "payer": payer,
        "seq": input.seq,
        "final": input.is_final,
        "started_at": input.started_at.to_string(),
        "as_of": input.as_of.to_string(),
        "wall_clock_s": wall_clock_s,
        "turns": t.turns,
        "model": Value::Object(model),
        "caps": serde_json::to_value(input.caps).expect("caps serialise"),
        "cap_hit": input.cap_hit.map(Reason::code),
        "signatures": [],
    });
    let sig = jws::sign(&doc, input.signer, DocumentType::UsageRecord)
        .expect("a usage record has a canonical form");
    doc["signatures"] = json!([sig]);
    UsageRecord {
        seq: input.seq,
        is_final: input.is_final,
        cap_hit: input.cap_hit,
        totals: t.clone(),
        document: doc,
    }
}

/// Everything a usage record is built from, for the connector to sign one
/// without a running session: the final record of a Mode 2 task that never
/// started (rejected, canceled before it ran), or whose session the
/// connector lost in a crash ([usage.md § Usage
/// record](../../../docs/protocol/usage.md#usage-record)).
#[derive(Debug, Clone, Copy)]
pub struct RecordParts<'a> {
    /// Whose task.
    pub task: &'a TaskRef,
    /// Who paid: Mode 2 or Mode 1.
    pub payer: Payer,
    /// B's device key.
    pub signer: &'a SigningKey,
    /// The attempt's effective caps.
    pub caps: &'a Caps,
    /// First `WORKING`, or the task's creation if it never ran.
    pub started_at: Timestamp,
    /// When the totals were taken.
    pub as_of: Timestamp,
    /// The record's `seq`.
    pub seq: u64,
    /// Whether it is the final record.
    pub is_final: bool,
    /// The reason that ended the task, if a cap or key reason did.
    pub cap_hit: Option<Reason>,
    /// The totals.
    pub totals: &'a UsageTotals,
}

/// Sign a usage record from its parts.
#[must_use]
pub fn sign_record(parts: &RecordParts<'_>) -> UsageRecord {
    build(&RecordInput {
        task: parts.task,
        payer: parts.payer,
        signer: parts.signer,
        caps: parts.caps,
        started_at: parts.started_at,
        as_of: parts.as_of,
        seq: parts.seq,
        is_final: parts.is_final,
        cap_hit: parts.cap_hit,
        totals: parts.totals,
    })
}

impl UsageTotals {
    /// The totals a usage record states, read back from its document (to
    /// carry them across a connector restart, #43). Missing or malformed
    /// fields read as zero: the document is one this connector signed.
    #[must_use]
    pub fn from_record(doc: &Value) -> Self {
        let n = |p: &str| doc.pointer(p).and_then(Value::as_u64).unwrap_or(0);
        let pico = |v: Option<&Value>| {
            v.and_then(Value::as_str)
                .and_then(crate::money::parse_pico_ceil)
                .unwrap_or(0)
        };
        let mut by_model = BTreeMap::new();
        for m in doc
            .pointer("/model/by_model")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(id) = m.get("model").and_then(Value::as_str) else {
                continue;
            };
            let g = |k: &str| m.get(k).and_then(Value::as_u64).unwrap_or(0);
            by_model.insert(
                id.to_owned(),
                ModelTotals {
                    requests: g("requests"),
                    input_tokens: g("input_tokens"),
                    output_tokens: g("output_tokens"),
                    cost_pico: pico(m.get("cost_usd")),
                },
            );
        }
        Self {
            turns: n("/turns"),
            requests: n("/model/requests"),
            input_tokens: n("/model/input_tokens"),
            output_tokens: n("/model/output_tokens"),
            cached_input_tokens: n("/model/cached_input_tokens"),
            reasoning_tokens: n("/model/reasoning_tokens"),
            cost_pico: pico(doc.pointer("/model/cost_usd")),
            any_computed: doc.pointer("/model/cost_source").and_then(Value::as_str)
                == Some("computed"),
            any_unknown: doc.pointer("/model/cost_source").and_then(Value::as_str)
                == Some("unknown"),
            by_model,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totals_round_trip_through_a_record() {
        let signer = SigningKey::from_bytes(&[7; 32]);
        let task = TaskRef {
            requester: DeviceId::from_verifying_key(
                &SigningKey::from_bytes(&[8; 32]).verifying_key(),
            ),
            grant_id: new_uuid7(),
            task_id: "t1".into(),
            context_id: "c1".into(),
            attempt: 1,
        };
        let mut totals = UsageTotals {
            turns: 3,
            requests: 3,
            input_tokens: 100,
            output_tokens: 50,
            cached_input_tokens: 1,
            reasoning_tokens: 2,
            cost_pico: 123_456_789,
            any_computed: true,
            any_unknown: false,
            by_model: BTreeMap::new(),
        };
        totals.by_model.insert(
            "m".into(),
            ModelTotals {
                requests: 3,
                input_tokens: 100,
                output_tokens: 50,
                cost_pico: 123_456_789,
            },
        );
        let now = Timestamp::now();
        let rec = sign_record(&RecordParts {
            task: &task,
            payer: Payer::Requester,
            signer: &signer,
            caps: &Caps::default(),
            started_at: now,
            as_of: now,
            seq: 4,
            is_final: true,
            cap_hit: Some(Reason::CapSpend),
            totals: &totals,
        });
        assert_eq!(UsageTotals::from_record(&rec.document), totals);
        assert_eq!(rec.document["cap_hit"], "cap_spend");
        assert_eq!(rec.document["seq"], 4);
    }
}
