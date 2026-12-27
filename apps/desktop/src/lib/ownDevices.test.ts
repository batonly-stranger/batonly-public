import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { needsConfirmation, subscriptionProviders } from "./ownDevices";
import type { CheckLine } from "./shareSetup";

const sub = (provider: unknown): CheckLine => ({ code: "subscription_login_warning", status: "warn", params: { provider } });
const pass: CheckLine = { code: "runtime_release", status: "pass", params: {} };
const rec = (providers: string[]) => ({ providers, confirmed_at: 1_800_000_000, agent_version: "1", app_version: "0.9.1" });

describe("which providers the check names", () => {
  it("is empty when there is no subscription line (also in Mode 2, where the connector never sets it)", () => {
    expect(subscriptionProviders([pass])).toEqual([]);
    expect(subscriptionProviders(null)).toEqual([]);
    expect(needsConfirmation([pass], null)).toBe(false);
  });
  it("lists them sorted without repeats, and only plain codes", () => {
    expect(subscriptionProviders([sub("openai_codex"), sub("anthropic_claude"), sub("openai_codex")])).toEqual([
      "anthropic_claude",
      "openai_codex",
    ]);
    expect(subscriptionProviders([sub("<b>x</b>"), sub(7)])).toEqual(["unknown"]);
  });
});

describe("asking again", () => {
  const lines = [sub("openai_codex")];
  it("asks with no record, and not when the same provider was confirmed", () => {
    expect(needsConfirmation(lines, null)).toBe(true);
    expect(needsConfirmation(lines, rec(["openai_codex"]))).toBe(false);
  });
  it("asks again for a changed or an added provider", () => {
    expect(needsConfirmation(lines, rec(["anthropic_claude"]))).toBe(true);
    expect(needsConfirmation([sub("openai_codex"), sub("anthropic_claude")], rec(["openai_codex"]))).toBe(true);
  });
});

describe("the tick box is gone (Sam's choice B)", () => {
  it("has no own-devices sentence and no tick", () => {
    const src = readFileSync(new URL("./ownDevices.ts", import.meta.url), "utf8");
    expect(src).not.toContain("These are my own devices under my own account");
    expect(src).not.toContain("I understand and accept the risk");
  });
});
