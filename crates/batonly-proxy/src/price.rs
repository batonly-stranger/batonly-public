//! Model prices, used to clamp `max_tokens` before a request is sent and to
//! compute a cost when a response does not report one.

use std::collections::HashMap;

use serde_json::Value;

use crate::money::parse_pico_ceil;

/// One model's list price, in picodollars.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelPrice {
    /// Per input (prompt) token. From OpenRouter, the higher of the prompt
    /// and cache-write prices.
    pub input_per_token: u128,
    /// Per output (completion) token. When the provider prices reasoning
    /// separately, the higher of the two.
    pub output_per_token: u128,
    /// Fixed fee per request.
    pub per_request: u128,
    /// The model's largest `max_tokens`, if known.
    pub max_completion_tokens: Option<u64>,
}

impl ModelPrice {
    /// No price: what a Mode 1 call of a model with no known price is
    /// metered at (`cost_source: "unknown"` where its response reports no
    /// cost).
    pub const ZERO: Self = Self {
        input_per_token: 0,
        output_per_token: 0,
        per_request: 0,
        max_completion_tokens: None,
    };

    /// A price from USD per million tokens, for tests and fixed tables.
    #[must_use]
    pub fn per_million(input_usd_per_m: u128, output_usd_per_m: u128) -> Self {
        // $1 per million tokens = 10^12 / 10^6 pico per token.
        Self {
            input_per_token: input_usd_per_m * 1_000_000,
            output_per_token: output_usd_per_m * 1_000_000,
            per_request: 0,
            max_completion_tokens: None,
        }
    }
}

/// Where the proxy gets prices.
#[derive(Debug, Clone)]
pub enum PriceSource {
    /// A fixed table keyed by model ID. Models not in it are refused.
    Fixed(HashMap<String, ModelPrice>),
    /// OpenRouter's public model list at `<upstream base URL>/models`,
    /// cached for up to an hour ([usage.md § Cap
    /// enforcement](../../../docs/protocol/usage.md#cap-enforcement), item 5).
    OpenRouter,
}

/// Parse OpenRouter's `GET /models` response into a price table. Models
/// with a missing, negative or malformed prompt or completion price (such
/// as the `openrouter/auto` router, priced `"-1"`) are left out, so
/// requests for them are refused.
#[must_use]
pub fn parse_openrouter_models(body: &Value) -> HashMap<String, ModelPrice> {
    let mut out = HashMap::new();
    let Some(models) = body.get("data").and_then(Value::as_array) else {
        return out;
    };
    for m in models {
        let Some(id) = m.get("id").and_then(Value::as_str) else {
            continue;
        };
        let pricing = m.get("pricing");
        let price = |field: &str| -> Option<u128> {
            match pricing.and_then(|p| p.get(field)) {
                Some(Value::String(s)) => parse_pico_ceil(s),
                Some(Value::Number(n)) => parse_pico_ceil(&n.to_string()),
                _ => None,
            }
        };
        let (Some(input), Some(output)) = (price("prompt"), price("completion")) else {
            continue;
        };
        let reasoning = price("internal_reasoning").unwrap_or(0);
        let max_completion_tokens = m
            .get("top_provider")
            .and_then(|t| t.get("max_completion_tokens"))
            .and_then(Value::as_u64)
            .filter(|&n| n > 0);
        out.insert(
            id.to_owned(),
            ModelPrice {
                // A cache write costs more than a plain input token; the
                // agent can trigger one, so price input at the higher.
                input_per_token: input.max(price("input_cache_write").unwrap_or(0)),
                output_per_token: output.max(reasoning),
                per_request: price("request").unwrap_or(0),
                max_completion_tokens,
            },
        );
    }
    out
}

/// [`parse_openrouter_models`] at each model's worst case, for a proxy that
/// serves friends' cards (C16), whose spend limit must hold whatever the
/// call: input at the highest of the prompt and both cache-write prices
/// (`input_cache_write`, `input_cache_write_1h`), output at the highest of
/// the completion and reasoning prices, and each of them at the highest of
/// every tier in `pricing.overrides` (OpenRouter's long-prompt prices) too.
/// A model whose `overrides` is not a list of objects, or one of whose
/// price fields is there but can't be read (or is negative), is left out:
/// it can't be priced, so it is not used.
#[must_use]
pub fn parse_openrouter_models_worst(body: &Value) -> HashMap<String, ModelPrice> {
    const INPUT: [&str; 3] = ["prompt", "input_cache_write", "input_cache_write_1h"];
    const OUTPUT: [&str; 2] = ["completion", "internal_reasoning"];
    let mut out = HashMap::new();
    let Some(models) = body.get("data").and_then(Value::as_array) else {
        return out;
    };
    // The highest of `fields` in `p`; `Err` when one is there and unreadable.
    let highest = |p: &Value, fields: &[&str]| -> Result<u128, ()> {
        let mut most = 0;
        for f in fields {
            let v = match p.get(*f) {
                None | Some(Value::Null) => continue,
                Some(Value::String(s)) => parse_pico_ceil(s),
                Some(Value::Number(n)) => parse_pico_ceil(&n.to_string()),
                Some(_) => None,
            };
            most = most.max(v.ok_or(())?);
        }
        Ok(most)
    };
    for m in models {
        let Some(id) = m.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(pricing) = m.get("pricing").filter(|p| p.is_object()) else {
            continue;
        };
        // The base prices must be there, as for every proxy.
        let base = |f: &str| pricing.get(f).is_some_and(|v| !v.is_null());
        if !base("prompt") || !base("completion") {
            continue;
        }
        let tiers: Vec<&Value> = match pricing.get("overrides") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(a)) if a.iter().all(Value::is_object) => a.iter().collect(),
            Some(_) => continue,
        };
        let mut input = 0;
        let mut output = 0;
        let mut request = 0;
        let mut readable = true;
        for p in std::iter::once(pricing).chain(tiers) {
            match (
                highest(p, &INPUT),
                highest(p, &OUTPUT),
                highest(p, &["request"]),
            ) {
                (Ok(i), Ok(o), Ok(r)) => {
                    input = input.max(i);
                    output = output.max(o);
                    request = request.max(r);
                }
                _ => readable = false,
            }
        }
        if !readable {
            continue;
        }
        let max_completion_tokens = m
            .get("top_provider")
            .and_then(|t| t.get("max_completion_tokens"))
            .and_then(Value::as_u64)
            .filter(|&n| n > 0);
        out.insert(
            id.to_owned(),
            ModelPrice {
                input_per_token: input,
                output_per_token: output,
                per_request: request,
                max_completion_tokens,
            },
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_openrouter_model_list() {
        let body = json!({"data": [
            {"id": "openai/gpt-4o-mini",
             "pricing": {"prompt": "0.00000015", "completion": "0.0000006", "request": "0"},
             "top_provider": {"max_completion_tokens": 16384}},
            {"id": "openrouter/auto", "pricing": {"prompt": "-1", "completion": "-1"}},
            {"id": "x/thinker", "pricing": {"prompt": "0.000001", "completion": "0.000002", "internal_reasoning": "0.000004", "input_cache_write": "0.00000125"}},
            {"id": "x/no-price"}
        ]});
        let t = parse_openrouter_models(&body);
        assert_eq!(t.len(), 2);
        assert_eq!(
            t["openai/gpt-4o-mini"],
            ModelPrice {
                input_per_token: 150_000,
                output_per_token: 600_000,
                per_request: 0,
                max_completion_tokens: Some(16384)
            }
        );
        assert_eq!(t["x/thinker"].output_per_token, 4_000_000);
        assert_eq!(t["x/thinker"].input_per_token, 1_250_000);
        assert_eq!(
            ModelPrice::per_million(1, 2).output_per_token,
            parse_pico_ceil("0.000002").unwrap()
        );
    }

    #[test]
    fn the_worst_case_takes_every_tier_and_cache_price() {
        let body: Value =
            serde_json::from_str(include_str!("friends/models-2026-12-15.json")).unwrap();
        let t = parse_openrouter_models_worst(&body);
        // Haiku 5.5 on 15 Dec: the long-prompt tier's 1-hour cache write
        // ($1/M) and completion ($2.5/M), not the base $0.10 / $0.50.
        let haiku = t["anthropic/claude-haiku-5.5"];
        assert_eq!(haiku.input_per_token, parse_pico_ceil("0.000001").unwrap());
        assert_eq!(
            haiku.output_per_token,
            parse_pico_ceil("0.0000025").unwrap()
        );
        assert_eq!(haiku.max_completion_tokens, Some(128_000));
        let base = parse_openrouter_models(&body)["anthropic/claude-haiku-5.5"];
        assert!(haiku.input_per_token > base.input_per_token);
        // No tiers: the base prices.
        let ds = t["deepseek/deepseek-v4.1-flash"];
        assert_eq!(ds.input_per_token, parse_pico_ceil("0.00000005").unwrap());
        assert_eq!(ds.output_per_token, parse_pico_ceil("0.00000048").unwrap());
    }

    #[test]
    fn a_tier_that_cant_be_read_leaves_the_model_out() {
        let p = |pricing: Value| json!({"data": [{"id": "x/m", "pricing": pricing}]});
        let ok = json!({"prompt": "0.000001", "completion": "0.000002"});
        assert!(parse_openrouter_models_worst(&p(ok)).contains_key("x/m"));
        for bad in [
            json!({"prompt": "0.000001", "completion": "0.000002", "overrides": {"prompt": "1"}}),
            json!({"prompt": "0.000001", "completion": "0.000002", "overrides": ["x"]}),
            json!({"prompt": "0.000001", "completion": "0.000002",
                "overrides": [{"min_prompt_tokens": 1, "prompt": "abc"}]}),
            json!({"prompt": "0.000001", "completion": "0.000002", "input_cache_write_1h": "-1"}),
            json!({"prompt": "-1", "completion": "-1"}),
            json!({"completion": "0.000002"}),
        ] {
            assert!(
                parse_openrouter_models_worst(&p(bad.clone())).is_empty(),
                "{bad}"
            );
        }
    }
}
