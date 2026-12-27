import { describe, expect, it } from "vitest";
import { CODEX_INSTALLED_LINE, checkWords } from "./checkWords";
import { REMOVE_OFFER_ONE, REMOVE_OFFER_THEM, removeOfferLine } from "./shareStart";

// C105 (#1851, Dee, 16 Dec, decision B): the first message after a fresh OpenClaw setup says what is refused, that it is
// normal and that Batonly changed nothing, for one setting and for two or more (no number); its next step says what to
// press. Codex installed keeps its own line.
const w = (p: Record<string, string>) => checkWords("openclaw_settings_refused", { plugins: "", others: "0", ...p });

describe("the first message after a new OpenClaw setup", () => {
  it("one setting", () => {
    expect(w({ removable: "tools.profile", others: "1" })).toBe(
      "A new OpenClaw setup turns on a setting that Batonly won't share an agent next to. This is normal after setting up OpenClaw, and Batonly hasn't changed anything.",
    );
    expect(removeOfferLine(1)).toBe(REMOVE_OFFER_ONE);
  });

  it("two settings (the Codex entry and tools.profile: what Tess sees)", () => {
    expect(w({ removable: "plugins.entries.codex,tools.profile", plugins: "codex", others: "1" })).toBe(
      "A new OpenClaw setup turns on some settings that Batonly won't share an agent next to. This is normal after setting up OpenClaw, and Batonly hasn't changed anything.",
    );
    expect(removeOfferLine(2)).toBe(REMOVE_OFFER_THEM);
  });

  it("three settings (a non-interactive onboard): the same plural, no number", () => {
    expect(w({ removable: "plugins.entries.codex,skills.install,tools.profile", plugins: "codex", others: "1" })).toBe(
      "A new OpenClaw setup turns on some settings that Batonly won't share an agent next to. This is normal after setting up OpenClaw, and Batonly hasn't changed anything.",
    );
    expect(removeOfferLine(3)).toBe(REMOVE_OFFER_THEM);
  });

  it("Codex installed keeps its own line", () => {
    expect(w({ codex_installed: "true", removable: "plugins.entries.codex,tools.profile", plugins: "codex" })).toBe(CODEX_INSTALLED_LINE);
  });
});
