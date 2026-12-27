//! Provider routing for Mode 2 calls (#226): send them to OpenRouter
//! providers that stop generating, and billing, when the proxy cuts a
//! stream off.
//!
//! Spike #6 (2026-11-16, live) dropped streams mid-answer: `openai` and
//! `deepinfra` cancelled and billed only what they had generated;
//! `amazon-bedrock` and `google-ai-studio` kept generating and billed close
//! to the full answer, once past `max_tokens`. So when the proxy aborts a
//! stream (kill switch, wall-clock cap, the agent hanging up, an overrun),
//! A saves money only on a provider that cancels. OpenRouter's streaming docs list which
//! providers do ("Stream cancellation", checked 2026-11-16).
//!
//! The proxy owns the request's routing fields: whatever the agent sent in
//! `provider.order`, `only`, `ignore`, `sort` or `allow_fallbacks` is
//! dropped and replaced (see `session::route_provider`).

use serde::{Deserialize, Serialize};

/// OpenRouter provider slugs (`GET /api/v1/providers`) that OpenRouter's
/// streaming docs list as supporting stream cancellation, as of
/// 2026-11-16, in the order the proxy prefers them. `openai` and
/// `deepinfra` were also measured to cancel (spike #6). Providers on that
/// list without a current slug (seven, such as Recursal and Lepton) are
/// left out. A provider not on this list is treated as not cancelling,
/// including new ones, until checked.
pub const CANCELLING_PROVIDERS: &[&str] = &[
    "openai",
    "anthropic",
    "azure",
    "deepinfra",
    "together",
    "fireworks",
    "novita",
    "deepseek",
    "xai",
    "cohere",
    "friendli",
    "chutes",
    "cloudflare",
    "liquid",
    "infermatic",
    "avian",
    "mancer",
];

/// How strictly Mode 2 calls are routed to [`CANCELLING_PROVIDERS`].
///
/// Either way the cap holds: a call is clamped and reserved at its full
/// `max_tokens` (with a margin), whether or not its provider cancels. What
/// routing changes is what A pays for a call the proxy aborts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CancelRouting {
    /// `provider.order` = the cancelling providers, with fallbacks: they
    /// are tried first, and a model none of them serves (at its listed
    /// price) still runs elsewhere. Such a call, if aborted, may be billed
    /// up to its full length, within the cap.
    #[default]
    Prefer,
    /// `provider.only` = the cancelling providers: a model none of them
    /// serves at its listed price is refused (HTTP 404
    /// `no_cancelling_provider`), never routed to a provider that keeps
    /// billing after an abort.
    Require,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_non_cancelling_providers_are_not_listed() {
        for p in [
            "amazon-bedrock",
            "google-ai-studio",
            "google-vertex",
            "groq",
            "mistral",
        ] {
            assert!(!CANCELLING_PROVIDERS.contains(&p), "{p}");
        }
        assert!(CANCELLING_PROVIDERS.contains(&"openai"));
        assert!(CANCELLING_PROVIDERS.contains(&"deepinfra"));
    }

    #[test]
    fn parses_from_config_words() {
        let r: CancelRouting = serde_json::from_str("\"require\"").unwrap();
        assert_eq!(r, CancelRouting::Require);
        assert_eq!(CancelRouting::default(), CancelRouting::Prefer);
        assert!(serde_json::from_str::<CancelRouting>("\"off\"").is_err());
    }
}
