import { describe, expect, it } from "vitest";
import { mode3ReasonWords } from "./mode3Words";

const W = "\u2068Device “Studio”\u2069";
const t = (reason: string | null, missing?: string) => {
  const reason_params: Record<string, string> = {};
  if (missing) reason_params.missing = missing;
  return { reason, reason_params, peer_name: "Studio" };
};

describe("mode3ReasonWords", () => {
  it("says what happened and what to do for each Mode 3 reason, in Dee's words (C51, 15 Dec)", () => {
    expect(mode3ReasonWords(t("sandbox_unavailable"))).toContain("then send it again");
    expect(mode3ReasonWords(t("mode3_mismatch"))).toBe(
      `${W} changed how it runs tools after this task was made, so the task wasn't run. The new settings have to be approved again before you send the task again. This is set up in a terminal for now.`,
    );
    expect(mode3ReasonWords(t("mode3_not_own_device"))).toBe(
      `Running tools on this computer works only between your own devices, and ${W} hasn't marked this computer as yours. Mark it on ${W}, then send again. This is set up in a terminal for now.`,
    );
  });

  it("names the mark that is missing", () => {
    expect(mode3ReasonWords(t("mode3_needs_own_device", "this_device"))).toBe(
      `Running tools on this computer works only between your own devices, and this computer hasn't marked ${W} as yours. Mark it here, then send again. This is set up in a terminal for now.`,
    );
    expect(mode3ReasonWords(t("mode3_needs_own_device", "other_device"))).toBe(
      `Running tools on this computer works only between your own devices, and ${W} hasn't marked this computer as yours. Mark it on ${W}, then send again. If it is marked there already, ${W} also has to share running tools with this computer; the mark shows here only after that. This is set up in a terminal for now.`,
    );
    for (const missing of ["both", undefined]) {
      expect(mode3ReasonWords(t("mode3_needs_own_device", missing))).toBe(
        "Running tools on this computer works only between your own devices, and the two haven't both been marked as yours. Mark each one on the other, then send again. This is set up in a terminal for now.",
      );
    }
  });

  it("where the device has no name the first sentence starts with 'The other device'", () => {
    const s = mode3ReasonWords({ reason: "mode3_mismatch", reason_params: {}, peer_name: "" })!;
    expect(s.startsWith("The other device changed how it runs tools after this task was made")).toBe(true);
    expect(mode3ReasonWords({ reason: "mode3_not_own_device", reason_params: {}, peer_name: "" })).toContain("and the other device hasn't marked this computer as yours. Mark it on the other device, then");
  });

  it("holds no command, no 'sandbox' and no 'mode' in the three refusals", () => {
    for (const [r, m] of [["mode3_mismatch"], ["mode3_not_own_device"], ["mode3_needs_own_device", "this_device"], ["mode3_needs_own_device", "other_device"], ["mode3_needs_own_device"]] as [string, string?][]) {
      const s = mode3ReasonWords(t(r, m))!;
      expect(s, `${r} ${m}`).not.toMatch(/`|batonly |sandbox|\bmode\b/i);
    }
  });

  it("uses the device's name and no protocol letters", () => {
    for (const r of ["sandbox_unavailable", "mode3_mismatch", "mode3_not_own_device", "mode3_needs_own_device"]) {
      const s = mode3ReasonWords(t(r, "other_device"))!;
      expect(s).toContain("Studio");
      expect(s).not.toMatch(/\b[AB]'s\b/);
    }
  });

  it("is silent for other reasons", () => {
    expect(mode3ReasonWords(t("approval_denied"))).toBeNull();
    expect(mode3ReasonWords(t(null))).toBeNull();
  });
});
