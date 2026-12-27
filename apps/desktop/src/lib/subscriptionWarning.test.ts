import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  SUBSCRIPTION_PROVIDERS,
  SUBSCRIPTION_WARNING_BOTH,
  SUBSCRIPTION_WARNING_BOTH_AND_OTHER,
  SUBSCRIPTION_WARNING_CHATGPT,
  SUBSCRIPTION_WARNING_CHATGPT_AND_OTHER,
  SUBSCRIPTION_WARNING_CLAUDE,
  SUBSCRIPTION_WARNING_CLAUDE_AND_OTHER,
  SUBSCRIPTION_WARNING_CONTINUE,
  SUBSCRIPTION_WARNING_NOT_KNOWN,
  SUBSCRIPTION_WARNING_TITLE,
  SUBSCRIPTION_WARNING_USE_KEY,
  subscriptionWarningText,
} from "./subscriptionWarning";

// Sam's choice B (C44 follow-up), Dee's exact words.
describe("the subscription warning's words (Dee)", () => {
  it("has Dee's title and buttons", () => {
    expect(SUBSCRIPTION_WARNING_TITLE).toBe("Your friends' cards will use your own account");
    expect(SUBSCRIPTION_WARNING_USE_KEY).toBe("Use an API key instead");
    expect(SUBSCRIPTION_WARNING_CONTINUE).toBe("Continue");
  });

  it("has Dee's text for each case", () => {
    const tail = " Batonly can't check or change that. With an API key the cards use the key, not your account.";
    expect(SUBSCRIPTION_WARNING_CLAUDE).toBe(
      "Your agent is signed in with your own Claude account, so your friends' cards will use it. Anthropic's rules don't allow other people to use your account, and you could lose it." + tail,
    );
    expect(SUBSCRIPTION_WARNING_CHATGPT).toBe(
      "Your agent is signed in with your own ChatGPT account, so your friends' cards will use it. OpenAI's rules don't allow other people to use your account, and you could lose it." + tail,
    );
    expect(SUBSCRIPTION_WARNING_BOTH).toBe(
      "Your agent is signed in with your own Claude and ChatGPT accounts, so your friends' cards will use them. Anthropic's and OpenAI's rules don't allow other people to use your account, and you could lose them. Batonly can't check or change that. With an API key the cards use the key, not your accounts.",
    );
    expect(SUBSCRIPTION_WARNING_NOT_KNOWN).toBe(
      "Your agent is signed in with your own subscription, so your friends' cards will use it. The company that sells it may not allow other people to use your account, and you could lose it." + tail,
    );
  });

  it("has Dee's mixed forms (Steerer's ruling)", () => {
    const tail = " Batonly can't check or change that. With an API key the cards use the key, not your accounts.";
    expect(SUBSCRIPTION_WARNING_CLAUDE_AND_OTHER).toBe(
      "Your agent is signed in with your own Claude account and another subscription, so your friends' cards will use them. Anthropic's rules don't allow other people to use your account, and the other company's may not either. You could lose them." + tail,
    );
    expect(SUBSCRIPTION_WARNING_CHATGPT_AND_OTHER).toBe(
      "Your agent is signed in with your own ChatGPT account and another subscription, so your friends' cards will use them. OpenAI's rules don't allow other people to use your account, and the other company's may not either. You could lose them." + tail,
    );
    expect(SUBSCRIPTION_WARNING_BOTH_AND_OTHER).toBe(
      "Your agent is signed in with your own Claude and ChatGPT accounts and another subscription, so your friends' cards will use them. Anthropic's and OpenAI's rules don't allow other people to use your account, and the other company's may not either. You could lose them." + tail,
    );
  });

  it("never says the own-devices sentence, asks for a tick, or says \"through Codex\" (Dee)", () => {
    const src = readFileSync(new URL("./subscriptionWarning.ts", import.meta.url), "utf8");
    expect(src).not.toContain("through Codex");
    expect(src).not.toContain("These are my own devices");
    expect(src).not.toContain("I understand and accept the risk");
  });
});

describe("the warning's structure", () => {
  it("covers exactly the connector's provider codes", () => {
    const rust = readFileSync(new URL("../../../../crates/batonly-connector/src/runtime/subscription.rs", import.meta.url), "utf8");
    const body = rust.slice(rust.indexOf("pub fn as_str(self)"), rust.indexOf("pub const ALL"));
    const codes = [...body.matchAll(/=> "([a-z_]+)",/g)].map((m) => m[1]).sort();
    expect([...SUBSCRIPTION_PROVIDERS]).toEqual(codes);
  });

  it("picks Claude, ChatGPT (openai_codex) or both; only other codes get the not-known text", () => {
    expect(subscriptionWarningText(["anthropic_claude"])).toBe(SUBSCRIPTION_WARNING_CLAUDE);
    expect(subscriptionWarningText(["openai_codex"])).toBe(SUBSCRIPTION_WARNING_CHATGPT);
    expect(subscriptionWarningText(["anthropic_claude", "openai_codex"])).toBe(SUBSCRIPTION_WARNING_BOTH);
    const others = SUBSCRIPTION_PROVIDERS.filter((p) => p !== "anthropic_claude" && p !== "openai_codex");
    expect(others).toHaveLength(7);
    for (const p of others) expect(subscriptionWarningText([p])).toBe(SUBSCRIPTION_WARNING_NOT_KNOWN);
    expect(subscriptionWarningText(["github_copilot", "xai_grok"])).toBe(SUBSCRIPTION_WARNING_NOT_KNOWN);
    expect(subscriptionWarningText(["unknown"])).toBe(SUBSCRIPTION_WARNING_NOT_KNOWN);
    expect(subscriptionWarningText([])).toBe(SUBSCRIPTION_WARNING_NOT_KNOWN);
  });

  it.each([
    ["Claude and another code", ["anthropic_claude", "github_copilot"], SUBSCRIPTION_WARNING_CLAUDE_AND_OTHER],
    ["Claude and an unreadable code", ["anthropic_claude", "unknown"], SUBSCRIPTION_WARNING_CLAUDE_AND_OTHER],
    ["ChatGPT and another code", ["google_gemini", "openai_codex"], SUBSCRIPTION_WARNING_CHATGPT_AND_OTHER],
    ["ChatGPT and two other codes", ["openai_codex", "qwen_portal", "xai_grok"], SUBSCRIPTION_WARNING_CHATGPT_AND_OTHER],
    ["Claude, ChatGPT and another code", ["anthropic_claude", "nous_portal", "openai_codex"], SUBSCRIPTION_WARNING_BOTH_AND_OTHER],
  ])("a mix, %s, gets Dee's mixed form", (_name, providers, words) => {
    expect(subscriptionWarningText(providers)).toBe(words);
  });
});
