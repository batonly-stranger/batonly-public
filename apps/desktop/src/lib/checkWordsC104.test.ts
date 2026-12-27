import { describe, expect, it } from "vitest";
import { checkWords, CHECK_FALLBACK } from "./checkWords";
import { failReasons } from "./shareSetup";

// C104 (#1847): the "Sharing can't start yet" box names these two causes in Dee's words (17 Dec), not the generic line.
const PEERS =
  "Your OpenClaw is set up to talk to other agents that Batonly didn't add, perhaps from an earlier setup. Batonly leaves them alone, so sharing can't start while they are there. Tell us with “Send feedback” in Settings.";
const NO_RUNTIME =
  "Batonly's own sharing settings on this computer are missing a part, so sharing can't start. Tell us with “Send feedback” in Settings.";

// C104 (#1847), Dee, 17 Dec: OpenClaw's auth setting. The next step is only the feedback sentence (changing it needs
// a terminal or a file edit).
const AUTH_MODE =
  "Your OpenClaw is set to check who connects to it in a way Batonly can't share on. Batonly shares only when OpenClaw uses its usual sign-in key. Tell us with “Send feedback” in Settings.";
const AUTH_PROFILES =
  "Your OpenClaw's AI account is set up in a way Batonly can't share yet. Tell us with “Send feedback” in Settings.";

describe("C104 check words, OpenClaw auth", () => {
  it("names each auth cause with its own words", () => {
    expect(checkWords("openclaw_gateway_auth_mode", {})).toBe(AUTH_MODE);
    expect(checkWords("openclaw_auth_profiles", {})).toBe(AUTH_PROFILES);
  });

  it("puts no setting name, mode value or path in either box", () => {
    for (const t of [AUTH_MODE, AUTH_PROFILES]) {
      expect(t).not.toMatch(/gateway|\.mode|token|auth\.|openclaw\.json|\//i);
    }
  });

  it("says the cause, not the generic sentence, and says it once when two lines carry it", () => {
    const line = (check: string) => ({ check, status: "fail" as const, code: "openclaw_gateway_auth_mode", params: {} });
    expect(failReasons([line("Lockdown"), line("OpenClaw gateway settings")])).toEqual([AUTH_MODE]);
  });

  it("keeps the generic sentence for a code with no words", () => {
    expect(checkWords("openclaw_auth_unknown", {})).toBe(CHECK_FALLBACK);
  });
});

describe("C104 check words", () => {
  it("names a leftover peer, and no peer", () => {
    expect(checkWords("openclaw_foreign_peers", {})).toBe(PEERS);
    expect(checkWords("openclaw_foreign_peers", { peers: "old-friend" })).not.toContain("old-friend");
  });

  it("names a connector.toml with no [runtime] section", () => {
    expect(checkWords("connector_runtime_missing", {})).toBe(NO_RUNTIME);
  });

  it("keeps the generic sentence for a cause with no code", () => {
    expect(checkWords("no_such_code", {})).toBe(CHECK_FALLBACK);
  });

  it("puts the cause, not the generic sentence, in the box's reasons", () => {
    const lines = [
      { check: "OpenClaw config", status: "fail" as const, code: "openclaw_foreign_peers", params: {} },
      { check: "Connector config", status: "fail" as const, code: "connector_runtime_missing", params: {} },
    ];
    expect(failReasons(lines)).toEqual([PEERS, NO_RUNTIME]);
  });
});
