/**
 * Sam's choice B (C44 follow-up): an owner whose agent uses a personal subscription sign-in may share, behind an honest
 * warning with "Use an API key instead" and "Continue". It replaces the own-devices tick box and the stop on the first
 * turn-on and in ShareAgain. Pressing "Continue" is the owner's answer, saved as the own-devices record was (its
 * providers), so the warning shows again only for a new provider or a new setup.
 *
 * Every word here is Dee's. The provider codes are the connector's (`SubscriptionProvider::as_str`,
 * crates/batonly-connector/src/runtime/subscription.rs). Dee: the six other codes get the "provider not known" text.
 */
import { OWN_CONTINUE, OWN_USE_KEY } from "./ownDevices";

/** Every provider code the connector's check can name. */
export const SUBSCRIPTION_PROVIDERS = [
  "anthropic_claude",
  "github_copilot",
  "google_gemini",
  "minimax_portal",
  "nous_portal",
  "openai_codex",
  "other_oauth",
  "qwen_portal",
  "xai_grok",
] as const;
export type SubscriptionProviderCode = (typeof SUBSCRIPTION_PROVIDERS)[number];

export const SUBSCRIPTION_WARNING_TITLE = "Your friends' cards will use your own account";

export const SUBSCRIPTION_WARNING_CLAUDE =
  "Your agent is signed in with your own Claude account, so your friends' cards will use it. Anthropic's rules don't allow other people to use your account, and you could lose it. Batonly can't check or change that. With an API key the cards use the key, not your account.";

/**
 * Dee: shown for `openai_codex`. The connector names one code for a ChatGPT or a Codex sign-in, and this text is true
 * for both (a Codex sign-in is a ChatGPT account).
 */
export const SUBSCRIPTION_WARNING_CHATGPT =
  "Your agent is signed in with your own ChatGPT account, so your friends' cards will use it. OpenAI's rules don't allow other people to use your account, and you could lose it. Batonly can't check or change that. With an API key the cards use the key, not your account.";

export const SUBSCRIPTION_WARNING_BOTH =
  "Your agent is signed in with your own Claude and ChatGPT accounts, so your friends' cards will use them. Anthropic's and OpenAI's rules don't allow other people to use your account, and you could lose them. Batonly can't check or change that. With an API key the cards use the key, not your accounts.";

export const SUBSCRIPTION_WARNING_NOT_KNOWN =
  "Your agent is signed in with your own subscription, so your friends' cards will use it. The company that sells it may not allow other people to use your account, and you could lose it. Batonly can't check or change that. With an API key the cards use the key, not your account.";

/** Steerer's ruling, Dee's mixed forms: Claude and/or ChatGPT with another code. */
export const SUBSCRIPTION_WARNING_CLAUDE_AND_OTHER =
  "Your agent is signed in with your own Claude account and another subscription, so your friends' cards will use them. Anthropic's rules don't allow other people to use your account, and the other company's may not either. You could lose them. Batonly can't check or change that. With an API key the cards use the key, not your accounts.";

export const SUBSCRIPTION_WARNING_CHATGPT_AND_OTHER =
  "Your agent is signed in with your own ChatGPT account and another subscription, so your friends' cards will use them. OpenAI's rules don't allow other people to use your account, and the other company's may not either. You could lose them. Batonly can't check or change that. With an API key the cards use the key, not your accounts.";

export const SUBSCRIPTION_WARNING_BOTH_AND_OTHER =
  "Your agent is signed in with your own Claude and ChatGPT accounts and another subscription, so your friends' cards will use them. Anthropic's and OpenAI's rules don't allow other people to use your account, and the other company's may not either. You could lose them. Batonly can't check or change that. With an API key the cards use the key, not your accounts.";

/** The two buttons, in Dee's order: "Use an API key instead", then "Continue". */
export const SUBSCRIPTION_WARNING_USE_KEY = OWN_USE_KEY;
export const SUBSCRIPTION_WARNING_CONTINUE = OWN_CONTINUE;

/**
 * The warning for these providers (as `subscriptionProviders` gives them). Claude (`anthropic_claude`) and ChatGPT
 * (`openai_codex`, a ChatGPT or Codex sign-in) are named; any other code, an unreadable one included, is "another
 * subscription". Only other codes (or none) get the "provider not known" text.
 */
export function subscriptionWarningText(providers: string[]): string {
  const claude = providers.includes("anthropic_claude");
  const chatgpt = providers.includes("openai_codex");
  const other = providers.some((p) => p !== "anthropic_claude" && p !== "openai_codex");
  if (claude && chatgpt) return other ? SUBSCRIPTION_WARNING_BOTH_AND_OTHER : SUBSCRIPTION_WARNING_BOTH;
  if (claude) return other ? SUBSCRIPTION_WARNING_CLAUDE_AND_OTHER : SUBSCRIPTION_WARNING_CLAUDE;
  if (chatgpt) return other ? SUBSCRIPTION_WARNING_CHATGPT_AND_OTHER : SUBSCRIPTION_WARNING_CHATGPT;
  return SUBSCRIPTION_WARNING_NOT_KNOWN;
}
