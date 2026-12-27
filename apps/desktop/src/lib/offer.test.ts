// C44: the last line under "Copy invite link" follows the key and the program, and "Your name" cuts at 30 and
// leaves which names are taken to the connector's rule.
import { describe, expect, it } from "vitest";

import {
  FRIENDS_GET,
  HERMES_NEEDS_KEY,
  NAME_MAX,
  OWN_ACCOUNT,
  PAID_BY_KEY,
  cutName,
  lastLine,
  nameBlank,
  subscriptionLine,
} from "./offer";

describe("the last line", () => {
  it("follows the key for both programs", () => {
    for (const runtime of ["openclaw", "hermes"] as const) {
      expect(lastLine({ runtime, keySaved: true, subscriptions: ["openai_codex"] })).toBe(`${FRIENDS_GET} ${PAID_BY_KEY}`);
    }
    expect(lastLine({ runtime: "hermes", keySaved: false, subscriptions: [] })).toBe(`${FRIENDS_GET} ${HERMES_NEEDS_KEY}`);
    expect(lastLine({ runtime: "openclaw", keySaved: false, subscriptions: [] })).toBe(`${FRIENDS_GET} ${OWN_ACCOUNT}`);
  });

  it("is Dee's exact sentences", () => {
    expect(lastLine({ runtime: "openclaw", keySaved: false, subscriptions: [] })).toBe(
      "Friends get only what is switched on. Their tasks run on your computer and use your own AI account.",
    );
    expect(lastLine({ runtime: "hermes", keySaved: false, subscriptions: [] })).toBe(
      "Friends get only what is switched on. Their tasks run on your computer and need an AI key, which you add once.",
    );
    expect(lastLine({ runtime: "hermes", keySaved: true, subscriptions: [] })).toBe(
      "Friends get only what is switched on. Their tasks run on your computer and are paid from your OpenRouter credit.",
    );
  });

  it("is the personal-subscription sentence, with the plan's own name, for OpenClaw with one known plan and no key", () => {
    // "Friends get only what is switched on." always stands first (Dee, 15 Dec).
    expect(lastLine({ runtime: "openclaw", keySaved: false, subscriptions: ["openai_codex"] })).toBe(
      "Friends get only what is switched on. Friends' tasks will use your personal ChatGPT subscription.",
    );
    expect(subscriptionLine("Claude")).toBe("Friends' tasks will use your personal Claude subscription.");
    // Two plans, or a plan without a name here: the approved line, which stays true.
    for (const subscriptions of [["anthropic_claude", "openai_codex"], ["other_oauth"]]) {
      expect(lastLine({ runtime: "openclaw", keySaved: false, subscriptions })).toBe(`${FRIENDS_GET} ${OWN_ACCOUNT}`);
    }
    // Hermes without a key needs one, whatever the check found.
    expect(lastLine({ runtime: "hermes", keySaved: false, subscriptions: ["openai_codex"] })).toBe(
      `${FRIENDS_GET} ${HERMES_NEEDS_KEY}`,
    );
  });
});

describe("Your name", () => {
  it("cuts at 30 characters, counting an emoji as one", () => {
    expect(NAME_MAX).toBe(30);
    expect(cutName("a".repeat(45))).toBe("a".repeat(30));
    expect([...cutName("🎉".repeat(40))].length).toBe(30);
    expect(cutName("Sam")).toBe("Sam");
  });

  it("keeps Save off only while nothing but spaces is in the field", () => {
    for (const t of ["", "   ", "\t "]) expect(nameBlank(t)).toBe(true);
    // Everything else goes to the connector's rule: emoji and every language are taken there.
    for (const t of ["Sam", "\u{1F468}\u200D\u{1F469}\u200D\u{1F467}", "\u200B", "\u0646\u06CC\u06A9\u200C\u0646\u0627\u0645"]) {
      expect(nameBlank(t)).toBe(false);
    }
  });

  it("cuts by characters, so a joined emoji keeps its parts up to 30", () => {
    const family = "\u{1F468}\u200D\u{1F469}\u200D\u{1F467}";
    expect(cutName(`Sam ${family}`)).toBe(`Sam ${family}`);
  });
});
