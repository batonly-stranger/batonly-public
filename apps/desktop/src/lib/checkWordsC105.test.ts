import { describe, expect, it } from "vitest";
import { checkWords, CHECK_FALLBACK } from "./checkWords";
import { failReasons } from "./shareSetup";

// C105 (#1851): a refusal of the shared OpenClaw agent (the doctor's Lockdown line) is said by its part, in Dee's
// words (17 Dec, #1851), never the generic sentence; no setting, agent, path or file is named.
const FEEDBACK = "Tell us with “Send feedback” in Settings.";
const AGAIN = `Turn sharing off and on again so Batonly sets this agent up again. If it still happens, tell us with “Send feedback” in Settings.`;
const WORDS: Record<string, string> = {
  entry: `OpenClaw has a setting on the agent Batonly shares that Batonly didn't put there, so sharing is paused. ${AGAIN}`,
  lookup:
    "Your own agents in OpenClaw could use the web lookup Batonly sets up for your friends, so sharing is paused. Turn sharing off and on again so Batonly puts its settings back. If it still happens, tell us with “Send feedback” in Settings.",
  switch:
    "A setting that Batonly turns off in OpenClaw while you share was turned back on, so sharing is paused until it's off again. Turn sharing off and on again so Batonly turns it off again. If it still happens, tell us with “Send feedback” in Settings.",
  gateway: `OpenClaw has a setting outside the agent Batonly shares that Batonly won't share next to, so Batonly can't share your agent while it's set this way. ${FEEDBACK}`,
  folder: `One of your own agents in OpenClaw uses the same folder on this computer as the agent Batonly shares, so sharing can't start. ${FEEDBACK}`,
  folder_link: `The folder Batonly keeps for the agent it shares is reached through a link to another place on this computer, so Batonly can't share your agent from it. ${FEEDBACK}`,
  folder_spelling: `OpenClaw's settings name the folder of the agent Batonly shares differently from how Batonly wrote it, so sharing is paused. ${AGAIN}`,
  dreaming_files:
    "The folder Batonly keeps for the agent it shares has files OpenClaw wrote there, so sharing is paused. Turn sharing off and on again. Batonly clears these files when sharing starts. If it still happens, tell us with “Send feedback” in Settings.",
  folder_missing:
    "The folder Batonly keeps for the agent it shares is gone, so sharing is paused. Turn sharing off and on again. If it still happens, tell us with “Send feedback” in Settings.",
};

describe("C105 check words", () => {
  it("says each part in Dee's words", () => {
    for (const [part, words] of Object.entries(WORDS)) {
      expect(checkWords("openclaw_shared_agent_refused", { part }), part).toBe(words);
    }
  });

  it("gives a part it has no words for, or none, the generic sentence", () => {
    for (const part of [undefined, "", "constructor", "__proto__", "toString", 3]) {
      expect(checkWords("openclaw_shared_agent_refused", { part })).toBe(CHECK_FALLBACK);
    }
  });

  it("keeps the generic sentence for a code with no words", () => {
    expect(checkWords("no_such_code", { part: "entry" })).toBe(CHECK_FALLBACK);
  });

  it("puts the cause, not the generic sentence, in the box's reasons", () => {
    const lines = [{ check: "Lockdown", status: "fail" as const, code: "openclaw_shared_agent_refused", params: { part: "switch" } }];
    expect(failReasons(lines)).toEqual([WORDS.switch]);
  });
});
