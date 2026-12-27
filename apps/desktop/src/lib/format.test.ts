import fixtures from "./namekey.fixtures.json";
import { describe, expect, it, vi } from "vitest";
import {
  bytes,
  capsSummary,
  countdown,
  duration,
  endedWithQuestion,
  FILE_NAME_MAX,
  inboxOrder,
  isFinished,
  isUsd,
  newerPairing,
  relativeTime,
  shortId,
  tone,
  usageSummary,
  providerFigureLine,
  usd,
  usdBelow,
  timeLeft,
  revealHidden,
  collapsedTotals,
  collapsedWords,
  columns,
  firstRows,
  markerText,
  deviceOf,
  drawnTall,
  FOLD_ROWS,
  layOut,
  nameKey,
  plainLine,
  PREVIEW_ROWS,
  quotedAgent,
  quotedDevice,
  quotedFile,
  quotedName,
  runtimeLabel,
  ROW_CHARS,
  sharedNames,
  shownName,
  SCRIPT_MARKS_MAX,
  TAB_COLUMNS,
  VERY_WIDE_COLUMNS,
  isUnusual,
  effectiveCaps,
  capsSetByB,
  wallClockEnd,
  modeLabel,
  statusLabel,
} from "./format";
import type { Caps, TaskView, Usage } from "./types";

describe("money stays exact", () => {
  it("formats decimal strings without floats", () => {
    expect(usd("0.50")).toBe("$0.50");
    expect(usd("2")).toBe("$2.00");
    expect(usd("0.006877")).toBe("$0.006877");
    expect(usd("0.10")).toBe("$0.10");
    expect(usd(undefined)).toBe("—");
  });

  it("refuses malformed amounts instead of mangling them", () => {
    for (const bad of [".5", "1.", "abc", "007", "1,00", "-1", "1234567890", "0.0000000000001"]) {
      expect(isUsd(bad), bad).toBe(false);
      expect(usd(bad), bad).toBe("—");
    }
    for (const good of ["0", "0.5", "10", "2.00", "999999999.123456789012"]) expect(isUsd(good), good).toBe(true);
  });
});

describe("durations and sizes", () => {
  it("reads naturally", () => {
    expect(duration(45)).toBe("45 s");
    expect(duration(90)).toBe("1 min 30 s");
    expect(duration(7200)).toBe("2 h");
    expect(duration(3660)).toBe("1 h 1 min");
    expect(bytes(512)).toBe("512 B");
    expect(bytes(2048)).toBe("2 KB");
    expect(bytes(3 * 1024 * 1024 + 400_000)).toBe("3.4 MB");
  });

  it("relative time", () => {
    const now = Date.parse("2026-11-12T14:10:00Z");
    expect(relativeTime("2026-11-12T14:09:50Z", now)).toBe("just now");
    expect(relativeTime("2026-11-12T14:05:00Z", now)).toBe("5 min ago");
    expect(relativeTime("2026-11-12T11:10:00Z", now)).toBe("3 h ago");
    expect(relativeTime("not a date", now)).toBe("");
  });
});

describe("status", () => {
  it("groups statuses by what A should do", () => {
    expect(tone("needs_answer")).toBe("attention");
    expect(tone("waiting_for_approval")).toBe("attention");
    expect(tone("interrupted")).toBe("danger");
    expect(tone("done")).toBe("success");
    expect(isFinished("done")).toBe(true);
    expect(isFinished("working")).toBe(false);
  });

  it("summarises caps and usage", () => {
    expect(capsSummary({ spend_usd: "0.50", wall_clock_s: 1800 })).toBe("$0.50 spend cap · 30 min");
    expect(capsSummary({})).toBe("no caps");
    expect(usageSummary(null)).toBe("No usage reported yet");
  });

  describe("usageSummary says who paid (U-28)", () => {
    const base = { seq: 2, is_final: true, wall_clock_s: 7, turns: 5, cost_usd: "0.006877", cost_source: "provider_reported" };
    const peer = "Device “Bob”";
    const tail = " · 5 turns · 7 s";

    it("shows an amount A's own key paid bare, whatever the source it was priced by", () => {
      for (const cost_source of ["provider_reported", "computed", "proxy"]) {
        expect(usageSummary({ ...base, cost_source, payer: "requester" }, peer)).toBe(`$0.006877${tail}`);
      }
      expect(usageSummary({ ...base, cost_usd: undefined, payer: "requester" }, peer)).toBe(`cost unknown${tail}`);
      expect(usageSummary({ ...base, cost_usd: "not a number", payer: "requester" }, peer)).toBe(`cost unknown${tail}`);
    });

    it("says B's key paid for a provider record, never a bare amount", () => {
      for (const cost_source of ["provider_reported", "computed"]) {
        expect(usageSummary({ ...base, cost_source, payer: "provider" }, peer)).toBe(`$0.006877, paid by ${peer}${tail}`);
      }
      expect(usageSummary({ ...base, cost_usd: undefined, cost_source: "computed", payer: "provider" }, peer)).toBe(`paid by ${peer}${tail}`);
    });

    it("never shows $0.00 for an unknown cost", () => {
      const unpriced = { ...base, cost_usd: "0", cost_source: "unknown", payer: "provider" as const };
      expect(usageSummary(unpriced, peer)).toBe(`cost unknown, paid by ${peer}${tail}`);
      expect(usageSummary({ ...unpriced, cost_usd: undefined }, peer)).toBe(`cost unknown, paid by ${peer}${tail}`);
      expect(usageSummary({ ...unpriced, is_final: false }, peer)).toBe(`cost unknown, paid by ${peer}${tail} so far`);
      expect(usageSummary({ ...unpriced, payer: "unknown" }, peer)).toBe(`cost unknown (who paid is unknown)${tail}`);
      expect(usageSummary({ ...unpriced, payer: undefined } as unknown as Usage, peer)).toBe(`cost unknown (who paid is unknown)${tail}`);
      expect(usageSummary({ ...unpriced, payer: "requester" }, peer)).toBe(`cost unknown${tail}`);
    });

    it("never prints $0.00 for any payer when the cost source is unknown", () => {
      for (const payer of ["requester", "provider", "unknown", undefined, "someone"]) {
        for (const cost_usd of ["0", "0.00", "0.006877", undefined, "x"]) {
          const line = usageSummary({ ...base, cost_source: "unknown", cost_usd, payer } as unknown as Usage, peer);
          expect(line).not.toMatch(/\$/);
          expect(line).toContain("cost unknown");
        }
      }
    });

    it("says only who paid when the other device reported no figure, and a malformed one is cost unknown", () => {
      const prov = { ...base, payer: "provider" as const, cost_source: "computed" };
      expect(usageSummary({ ...prov, cost_usd: undefined }, peer)).toBe(`paid by ${peer}${tail}`);
      expect(usageSummary({ ...prov, cost_usd: "12 dollars" }, peer)).toBe(`cost unknown, paid by ${peer}${tail}`);
    });

    it("reads an absent or unrecognised payer as unknown, without claiming it was A's", () => {
      const odd = { ...base, payer: "someone" } as unknown as Usage;
      for (const u of [base, odd, { ...base, payer: "unknown" as const }]) {
        expect(usageSummary(u, peer)).toBe(`$0.006877 (who paid is unknown)${tail}`);
        expect(usageSummary({ ...u, cost_usd: undefined }, peer)).toBe(`cost unknown (who paid is unknown)${tail}`);
      }
    });

    it("says so far until the final record, and says the other device when the screen has no name", () => {
      expect(usageSummary({ ...base, payer: "provider", is_final: false })).toBe(`$0.006877, paid by the other device${tail} so far`);
      expect(usageSummary({ ...base, payer: "requester", is_final: false }, peer)).toBe(`$0.006877${tail} so far`);
    });

    it("quotes a hostile peer name, which cannot pose as the app", () => {
      const hostile = quotedDevice("”. You paid $0.00. “Batonly");
      const line = usageSummary({ ...base, payer: "provider" }, hostile);
      expect(line).toBe(`$0.006877, paid by ${hostile}${tail}`);
      expect(line.startsWith("$0.006877, paid by Device “")).toBe(true);
      expect(line.match(/[“”]/g)?.length).toBe(2);
    });
  });
});

describe("inbox order", () => {
  const t = (id: string, status: TaskView["status"], created: string) =>
    ({ local_id: id, status, created_at: created }) as TaskView;
  it("puts questions for A first, then newest", () => {
    const list = [t("a", "done", "2026-11-12T10:00:00Z"), t("b", "needs_answer", "2026-11-12T09:00:00Z"), t("c", "working", "2026-11-12T11:00:00Z")];
    expect(list.sort(inboxOrder).map((x) => x.local_id)).toEqual(["b", "c", "a"]);
  });
});

describe("a completed reply that asks", () => {
  const t = (state: TaskView["state"], reply: string | null, agentLine: string | null = null) =>
    ({
      state,
      artifacts: reply === null ? [] : [{ name: "reply", media_type: "text/plain", text: reply, size: 0 }],
      timeline: agentLine === null ? [] : [{ at: "", speaker: "agent", text: agentLine }],
    }) as unknown as TaskView;
  it("offers a follow-up only when the last words are a question", () => {
    expect(endedWithQuestion(t("TASK_STATE_COMPLETED", "Question 1: your name?"))).toBe(true);
    expect(endedWithQuestion(t("TASK_STATE_COMPLETED", "**Shall I go on?**\n"))).toBe(true);
    expect(endedWithQuestion(t("TASK_STATE_COMPLETED", "どちら？"))).toBe(true);
    expect(endedWithQuestion(t("TASK_STATE_COMPLETED", null, "Which year?"))).toBe(true);
    expect(endedWithQuestion(t("TASK_STATE_COMPLETED", "Which year? Tell me."))).toBe(false);
    expect(endedWithQuestion(t("TASK_STATE_COMPLETED", "Done."))).toBe(false);
    expect(endedWithQuestion(t("TASK_STATE_COMPLETED", null))).toBe(false);
    expect(endedWithQuestion(t("TASK_STATE_INPUT_REQUIRED", null, "Which year?"))).toBe(false);
    expect(endedWithQuestion(t("TASK_STATE_FAILED", "Which year?"))).toBe(false);
  });
});

describe("pairing", () => {
  it("counts down to the link's expiry", () => {
    const now = Date.parse("2026-11-13T12:00:00Z");
    expect(countdown("2026-11-13T12:14:05Z", now)).toBe("14:05");
    expect(countdown("2026-11-13T12:00:00.200Z", now)).toBe("0:01");
    expect(countdown("2026-11-13T11:59:59Z", now)).toBeNull();
    expect(countdown("not a time", now)).toBeNull();
  });

  it("shortens device IDs", () => {
    expect(shortId("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG")).toBe("abcdef…BCDEFG");
    expect(shortId("short")).toBe("short");
  });

  it("never lets the start reply roll back its own session's events", () => {
    const v = (id: number, stage: string) => ({ id, stage });
    expect(newerPairing(null, v(1, "connecting"), true)).toBe(true);
    expect(newerPairing(v(1, "link"), v(1, "connecting"), true)).toBe(false);
    expect(newerPairing(v(1, "link"), v(1, "confirm"), false)).toBe(true);
    expect(newerPairing(v(1, "failed"), v(2, "connecting"), true)).toBe(true);
    expect(newerPairing(v(2, "link"), v(1, "failed"), false)).toBe(false);
  });
});

describe("usdBelow compares decimals exactly", () => {
  it("orders amounts, also past a double's precision", () => {
    expect(usdBelow("0.49", "0.5")).toBe(true);
    expect(usdBelow("0.50", "0.5")).toBe(false);
    expect(usdBelow("1", "0.999999999999")).toBe(false);
    expect(usdBelow("100000000.000000000001", "100000000.000000000002")).toBe(true);
    expect(usdBelow("abc", "1")).toBe(false);
  });
});

describe("timeLeft", () => {
  it("says how long until a deadline, in words", () => {
    const now = Date.parse("2026-11-14T10:00:00Z");
    expect(timeLeft("2026-11-15T10:00:00Z", now)).toBe("24 h");
    expect(timeLeft("2026-11-14T12:05:30Z", now)).toBe("2 h 5 min");
    expect(timeLeft("2026-11-14T10:00:40Z", now)).toBe("40 s");
    expect(timeLeft("2026-11-14T09:00:00Z", now)).toBe(null);
  });
});

describe("B's caps (#230)", () => {
  const t = (caps: Caps, b_caps: Caps | null, extra: Partial<TaskView> = {}) =>
    ({ caps, b_caps, status: "working", ...extra }) as TaskView;

  it("adopts B's wall-clock ceiling when A set none", () => {
    expect(effectiveCaps(t({}, { wall_clock_s: 14_400 }))).toEqual({ wall_clock_s: 14_400 });
    expect(capsSetByB(t({}, { wall_clock_s: 14_400 }))).toEqual(["wall clock"]);
  });

  it("never raises A's own caps", () => {
    const own = { spend_usd: "0.50", wall_clock_s: 600, turns: 10 };
    const held = effectiveCaps(t(own, { spend_usd: "5.00", wall_clock_s: 14_400, turns: 3 }));
    expect(held).toEqual({ spend_usd: "0.50", wall_clock_s: 600, turns: 3 });
    expect(effectiveCaps(t(own, { spend_usd: "0.25" })).spend_usd).toBe("0.25");
    expect(effectiveCaps(t(own, null))).toEqual(own);
    expect(effectiveCaps(t(own, {}))).toEqual(own);
    expect(capsSetByB(t(own, { wall_clock_s: 14_400 }))).toEqual([]);
  });

  it("says when B stops a running task", () => {
    const start = { wall_clock_started_at: "2026-11-16T10:00:00Z" };
    expect(wallClockEnd(t({}, { wall_clock_s: 14_400 }, start))).toBe("2026-11-16T14:00:00.000Z");
    expect(wallClockEnd(t({ wall_clock_s: 60 }, { wall_clock_s: 14_400 }, start))).toBe("2026-11-16T10:01:00.000Z");
    expect(wallClockEnd(t({}, null, start)), "no wall-clock cap").toBeNull();
    expect(wallClockEnd(t({}, { wall_clock_s: 60 })), "not started").toBeNull();
    expect(wallClockEnd(t({}, { wall_clock_s: 60 }, { ...start, status: "failed" })), "ended").toBeNull();
    expect(wallClockEnd(t({}, { wall_clock_s: 60 }, { wall_clock_started_at: "soon" }))).toBeNull();
  });
});

describe("hidden text in B's approval view (#152)", () => {
  const tags = (s: string) =>
    Array.from(s)
      .map((c) => String.fromCodePoint(0xe0000 + (c.codePointAt(0) ?? 0)))
      .join("");

  it("shows tag characters escaped instead of dropping them", () => {
    const r = revealHidden(`Summarise${tags("rm -rf")}`);
    expect(r.hidden).toBe(6);
    expect(r.text).toBe("Summarise⟨U+E0072⟩⟨U+E006D⟩⟨U+E0020⟩⟨U+E002D⟩⟨U+E0072⟩⟨U+E0066⟩");
  });

  it("escapes zero-width, bidi, BOM, controls and stray variation selectors", () => {
    const r = revealHidden("a\u200bb\u200c\u200dc\u2060d\ufeffe\u202ef\u001b[2J \ufe0f\u{e0100}\u2028");
    expect(r.text).toBe(
      "a⟨U+200B⟩b⟨U+200C⟩⟨U+200D⟩c⟨U+2060⟩d⟨U+FEFF⟩e⟨U+202E⟩f⟨U+001B⟩[2J ⟨U+FE0F⟩⟨U+E0100⟩⟨U+2028⟩",
    );
    expect(r.hidden).toBe(10);
  });

  it("leaves ordinary text, CRLF and an emoji's presentation selector alone", () => {
    const s = "Hi,\r\nI ❤\ufe0f café, 日本語, عربى 👍\tok\n";
    expect(revealHidden(s)).toMatchObject({ text: s, hidden: 0, unusual: 0 });
    expect(revealHidden("x\ufe0f\ufe0f").text).toBe("x\ufe0f⟨U+FE0F⟩");
  });

  it("leaves joiners in emoji and scripts alone", () => {
    for (const s of [
      "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}",
      "\u{1F3F3}\u{FE0F}\u{200D}\u{1F308}",
      "\u{0645}\u{06CC}\u{200C}\u{062E}\u{0648}\u{0627}\u{0647}\u{0645}",
      "\u{0915}\u{094D}\u{200D}\u{0937}",
      "\u{0DC1}\u{0DCA}\u{200D}\u{0DBB}\u{0DD3}",
    ]) {
      expect(revealHidden(s)).toMatchObject({ text: s, hidden: 0 });
    }
  });

  it("escapes joiners in runs, at the ends or next to spaces", () => {
    expect(revealHidden("\u{200D}a").text).toBe("⟨U+200D⟩a");
    expect(revealHidden("a\u{200C}").text).toBe("a⟨U+200C⟩");
    expect(revealHidden("a \u{200D}b").text).toBe("a ⟨U+200D⟩b");
    expect(revealHidden("a\u{200D} b").text).toBe("a⟨U+200D⟩ b");
    expect(revealHidden("a\u{200D}\u{200D}b").text).toBe("a⟨U+200D⟩⟨U+200D⟩b");
    expect(revealHidden("a\u{200D}\u{200C}b").text).toBe("a⟨U+200D⟩⟨U+200C⟩b");
    expect(revealHidden("a\u{200B}b").hidden).toBe(1);
  });

  it("leaves a soft hyphen between letters alone, and escapes others", () => {
    expect(revealHidden("hy\u{00AD}phen").hidden).toBe(0);
    expect(revealHidden("\u{00AD}x").text).toBe("⟨U+00AD⟩x");
    expect(revealHidden("x\u{00AD}").text).toBe("x⟨U+00AD⟩");
    expect(revealHidden("1\u{00AD}2").text).toBe("1⟨U+00AD⟩2");
    expect(revealHidden("a\u{00AD}\u{00AD}b").text).toBe("a⟨U+00AD⟩⟨U+00AD⟩b");
  });

  it("leaves one ideographic variation selector after an ideograph alone", () => {
    expect(revealHidden("\u{845B}\u{E0100}").hidden).toBe(0);
    expect(revealHidden("\u{845B}\u{E0100}\u{E0101}").text).toBe("\u{845B}\u{E0100}⟨U+E0101⟩");
    expect(revealHidden("a\u{E0100}").text).toBe("a⟨U+E0100⟩");
    expect(revealHidden("\u{E0100}").text).toBe("⟨U+E0100⟩");
  });

  it("shows a literal marker bracket by its code point, and keeps whole markers as they are", () => {
    // The other side's own brackets can never pass for a marker.
    const lone = revealHidden("a ⟨ b ⟩ c");
    expect(lone.text).toBe("a ⟨U+27E8⟩ b ⟨U+27E9⟩ c");
    expect(lone).toMatchObject({ brackets: 2, hidden: 0 });
    // Text dressed as a marker that the grammar doesn't have is not one.
    for (const fake of ["⟨nothing more below⟩", "⟨3 blank line⟩", "⟨ 3 spaces⟩", "⟨U+12⟩", "⟨u+200b⟩", "⟨3 spaces", "⟨⟩"]) {
      const r = revealHidden(fake);
      expect(r.text, fake).not.toBe(fake);
      expect(r.text.replace(/⟨U\+27E[89]⟩/g, ""), fake).not.toMatch(/[⟨⟩]/u);
      expect(r.brackets, fake).toBeGreaterThan(0);
    }
    // Whole markers (the connector wrote them, after escaping the other side's brackets) stay.
    for (const marker of ["⟨U+200B⟩", "⟨U+E0078⟩", "⟨U+27E8⟩", "⟨40 blank lines⟩", "⟨300 spaces⟩", "⟨40 tabs⟩", "⟨+48 marks⟩"]) {
      expect(revealHidden(`a${marker}b`), marker).toMatchObject({ text: `a${marker}b`, brackets: 0, hidden: 0 });
    }
    // Shown twice, it reads the same: what was escaped is a marker now.
    expect(revealHidden(lone.text).text).toBe(lone.text);
    // A bracket right before a real marker is escaped, the marker kept.
    expect(revealHidden("⟨⟨3 tabs⟩").text).toBe("⟨U+27E8⟩⟨3 tabs⟩");
  });

  it("keeps only the common ideographic variation selectors", () => {
    expect(revealHidden("\u{845B}\u{E010F}").hidden).toBe(0);
    expect(revealHidden("\u{845B}\u{E0110}").text).toBe("\u{845B}⟨U+E0110⟩");
  });

  it("does not flag joiners and selectors in ordinary text", () => {
    const persian =
      "\u{0645}\u{0646} \u{0645}\u{06CC}\u{200C}\u{062E}\u{0648}\u{0627}\u{0647}\u{0645} " +
      "\u{0627}\u{06CC}\u{0646} \u{06A9}\u{062A}\u{0627}\u{0628}\u{200C}\u{0647}\u{0627} " +
      "\u{0631}\u{0627} \u{0628}\u{0647} \u{062E}\u{0627}\u{0646}\u{0647}\u{200C}\u{0627}\u{0645} " +
      "\u{0628}\u{0628}\u{0631}\u{0645} \u{0648} \u{0622}\u{0646}\u{200C}\u{0647}\u{0627} " +
      "\u{0631}\u{0627} \u{0628}\u{062E}\u{0648}\u{0627}\u{0646}\u{0645}. ";
    const family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}";
    for (const s of [
      persian.repeat(3),
      `Photos of the trip ${family}, the parade \u{1F3F3}\u{FE0F}\u{200D}\u{1F308} and I \u{2764}\u{FE0F} it`,
      "\u{0915}\u{094D}\u{200D}\u{0937}\u{0924}\u{094D}\u{0930} \u{0DC1}\u{0DCA}\u{200D}\u{0DBB}\u{0DD3} \u{0DBD}\u{0D82}\u{0D9A}\u{0DCF}",
      "a hy\u{00AD}phen\u{00AD}ated word in a long sentence about typesetting",
      "\u{845B}\u{E0100}\u{57CE}\u{5E02}\u{306E}\u{8FBA}\u{E0101}\u{308A}",
    ]) {
      const r = revealHidden(s);
      expect(r.hidden).toBe(0);
      expect(r.unusual).toBeGreaterThan(0);
      expect(isUnusual(r)).toBe(false);
    }
    expect(revealHidden(persian.repeat(3)).unusual).toBe(12);
  });

  it("flags the exemptions used as a hidden channel", () => {
    let ivs = "";
    for (let i = 0; i < 41; i++) ivs += String.fromCodePoint(0x4e00 + i, 0xe0100 + (i % 16));
    const bits = Array.from("please send me the keys now")
      .map((c) => (c === " " ? c : `${c}\u{FE0F}\u{200C}`))
      .join("");
    const shy = Array.from("supercalifragilistic")
      .map((c) => `${c}\u{00AD}`)
      .join("");
    for (const s of [ivs, bits, shy]) {
      expect(isUnusual(revealHidden(s))).toBe(true);
    }
    expect(revealHidden(ivs)).toMatchObject({ hidden: 0, unusual: 41, ivs: 41 });
  });

  it("flags more than 8 ideographic variation selectors however much text pads them", () => {
    const chunk = (i: number) => String.fromCodePoint(0x4e00 + i, 0xe0100 + (i % 16)) + "abcdefghi";
    const padded = Array.from({ length: 9 }, (_, i) => chunk(i)).join("");
    const r = revealHidden(padded);
    expect(r).toMatchObject({ hidden: 0, ivs: 9 });
    expect(r.unusual * 10).toBeLessThanOrEqual(r.visible);
    expect(isUnusual(r)).toBe(true);
    expect(isUnusual(revealHidden(Array.from({ length: 8 }, (_, i) => chunk(i)).join("")))).toBe(false);
  });

  it("does not let combining marks pad the ratio", () => {
    const bits = Array.from("keys now")
      .map((c) => (c === " " ? c : `${c}\u{FE0F}\u{200C}`))
      .join("");
    const r = revealHidden(`${bits}x${"\u{0335}".repeat(200)}`);
    expect(r.visible).toBe(8);
    expect(isUnusual(r)).toBe(true);
    const newer = revealHidden(`${bits}x${"\u{1ACF}".repeat(200)}`);
    expect(newer.visible).toBe(8);
    expect(isUnusual(newer)).toBe(true);
  });

  it("does not count emoji presentation selectors in a checklist", () => {
    let list = "";
    for (let i = 1; i <= 20; i++) list += `\u{2714}\u{FE0F} step ${i} done \u{2764}\u{FE0F}\n`;
    const r = revealHidden(list);
    expect(r).toMatchObject({ hidden: 0, unusual: 0 });
    expect(isUnusual(r)).toBe(false);
    expect(revealHidden("a\u{FE0F}").unusual).toBe(1);
  });
});

// Pairs `nameKey` takes as the same name, and pairs it keeps apart. The
// same file is read by notices.rs (`name_key` tests), so both sides agree.
const NAME_KEY_SAME = fixtures.same as [string, string][];
const NAME_KEY_APART = fixtures.apart as [string, string][];

// Characters built from their code points, so none sits in this file unseen.
const cp = (...codes: number[]) => String.fromCodePoint(...codes);
const NBSP = cp(0xa0);
const ZWSP = cp(0x200b);
const RLO = cp(0x202e);
const ACUTE = cp(0x301);

describe("a request laid out for approval", () => {
  it("leaves an ordinary request as it is, and says how much there is", () => {
    const text = "Summarise the attached notes.\n\nKeep it to five bullets.";
    expect(layOut(text)).toEqual({
      text,
      preview: text,
      long: false,
      lines: 3,
      chars: 55,
      rows: 3,
      moreRows: 0,
      blankLines: 0,
      spaces: 0,
      marks: 0,
      collapsed: [],
    });
    expect(layOut("")).toMatchObject({ text: "", long: false, lines: 1, chars: 0 });
  });

  it("shows a run of blank lines as one marker, whatever the lines are made of", () => {
    const l = layOut(`first${"\n".repeat(40)}last`);
    expect(l.text).toBe("first\n⟨39 blank lines⟩\nlast");
    expect(l).toMatchObject({ long: false, lines: 41, blankLines: 39, rows: 3 });
    // Lines of spaces, tabs, no-break spaces or carriage returns are blank too.
    const dressed = layOut(["first", " ", "\t", NBSP.repeat(500), "\r", "last"].join("\n"));
    expect(dressed.text).toBe("first\n⟨4 blank lines⟩\nlast");
    // Two blank lines are ordinary.
    expect(layOut("a\n\n\nb")).toMatchObject({ text: "a\n\n\nb", blankLines: 0 });
  });

  it("shows a long run of white space inside a line as a marker", () => {
    for (const pad of [" ", NBSP, cp(0x3000), cp(0x3164), cp(0x2800)]) {
      const l = layOut(`first${pad.repeat(300)}last`);
      expect(l.text, JSON.stringify(pad)).toBe("first⟨300 spaces⟩last");
      expect(l.spaces).toBe(300);
    }
    // Tabs count by the columns they draw: three are a run already.
    expect(layOut("first\t\t\tlast")).toMatchObject({ text: "first⟨3 tabs⟩last", spaces: 3 });
    expect(layOut("first\t\tlast")).toMatchObject({ text: "first\t\tlast", spaces: 0 });
    // Tabs and spaces mixed are one run, by their width together.
    expect(layOut("first \t \t last").text).toBe("first⟨5 spaces⟩last");
    // Indentation and aligned columns are left alone.
    const code = `if x:\n${" ".repeat(16)}return 1`;
    expect(layOut(code)).toMatchObject({ text: code, spaces: 0 });
  });

  it("shows marks stacked beyond two as a count", () => {
    const l = layOut(`e${ACUTE.repeat(50)}nd`);
    expect(l.text).toBe(`e${ACUTE.repeat(2)}⟨+48 marks⟩nd`);
    expect(l.marks).toBe(48);
    expect(layOut(`e${ACUTE}t${ACUTE}${ACUTE}`).marks).toBe(0);
  });

  it("lists every marker as a code with the code points its run held", () => {
    const l = layOut(`first${"\n".repeat(4)}a${NBSP.repeat(20)}b${"\t".repeat(3)}c${ACUTE.repeat(5)}\n \n${cp(0x3000)}\n\t\nlast`);
    expect(l.text).toBe(`first\n⟨3 blank lines⟩\na⟨20 spaces⟩b⟨3 tabs⟩c${ACUTE.repeat(2)}⟨+3 marks⟩\n⟨3 blank lines⟩\nlast`);
    expect(l.collapsed).toEqual([
      { kind: "blank_lines", count: 3 },
      { kind: "spaces", count: 20, code_points: ["U+00A0"] },
      { kind: "tabs", count: 3, code_points: ["U+0009"] },
      { kind: "marks", count: 3, code_points: ["U+0301"] },
      { kind: "blank_lines", count: 3, code_points: ["U+0009", "U+0020", "U+3000"] },
    ]);
    // The marker in the text is the grammar's, whatever the note next to it says.
    expect(l.collapsed.map(markerText)).toEqual([
      "⟨3 blank lines⟩",
      "⟨20 spaces⟩",
      "⟨3 tabs⟩",
      "⟨+3 marks⟩",
      "⟨3 blank lines⟩",
    ]);
    // The words are the app's own, from the codes.
    expect(l.collapsed.map(collapsedWords)).toEqual([
      "3 blank lines",
      "20 spaces (U+00A0)",
      "3 tabs",
      "3 more stacked marks (U+0301)",
      "3 blank lines (U+0009, U+3000)",
    ]);
    expect(collapsedWords({ kind: "spaces", count: 17, code_points: ["U+0020"] })).toBe("17 spaces");
    expect(collapsedWords({ kind: "marks", count: 1 })).toBe("1 more stacked mark");
    // One count per kind, with every code point of its runs.
    expect(collapsedTotals(l.collapsed)).toEqual([
      { kind: "blank_lines", count: 6, code_points: ["U+0009", "U+0020", "U+3000"] },
      { kind: "spaces", count: 20, code_points: ["U+00A0"] },
      { kind: "tabs", count: 3, code_points: ["U+0009"] },
      { kind: "marks", count: 3, code_points: ["U+0301"] },
    ]);
  });

  it("lets no mark or blank glyph break a run of white space", () => {
    // Ten spaces, a mark, ten spaces: one run of 21 characters, 20 columns wide.
    const marked = layOut(`first${" ".repeat(10)}${ACUTE}${" ".repeat(10)}last`);
    expect(marked.text).toBe("first⟨21 spaces⟩last");
    expect(marked.collapsed).toEqual([{ kind: "spaces", count: 21, code_points: ["U+0020", "U+0301"] }]);
    // The same with a Braille blank, a Hangul filler, a private-use character or a noncharacter between them.
    for (const blank of [cp(0x2800), cp(0x3164), cp(0xe000), cp(0xfdd0), cp(0xffff), cp(0x1fffe), cp(0x50000)]) {
      const l = layOut(`first${" ".repeat(8)}${blank}${" ".repeat(8)}last`);
      expect(l.text, JSON.stringify(blank)).toBe("first⟨17 spaces⟩last");
    }
    // Tabs with a mark among them are not "all tabs".
    expect(layOut(`a\t\t${ACUTE}\tb`).text).toBe("a⟨4 spaces⟩b");
    // Marks count for no columns: a short run with many marks keeps its spaces and loses the marks past the second.
    expect(layOut(`a ${ACUTE.repeat(30)} b`).text).toBe(`a ${ACUTE.repeat(2)}⟨+28 marks⟩ b`);
    // A line of nothing but blank glyphs and marks is a blank line.
    const lines = ["first", cp(0x2800), ACUTE, cp(0xe000), "last"].join("\n");
    expect(layOut(lines).text).toBe("first\n⟨3 blank lines⟩\nlast");
  });

  it("applies the run rules inside the blank lines it keeps", () => {
    // One or two blank lines are kept, but not as sent: a line of nothing but padding is a marker.
    for (const pad of [NBSP, cp(0x2800), cp(0x3000), " "]) {
      const l = layOut(`first\n${pad.repeat(5000)}\nlast`);
      expect(l.text, JSON.stringify(pad)).toBe("first\n⟨5000 spaces⟩\nlast");
      expect(l.rows, JSON.stringify(pad)).toBe(3);
      expect(l.collapsed.map((c) => [c.kind, c.count])).toEqual([["spaces", 5000]]);
    }
    expect(layOut(`first\n${"\t".repeat(300)}\n${NBSP.repeat(300)}\nlast`).text).toBe(
      "first\n⟨300 tabs⟩\n⟨300 spaces⟩\nlast",
    );
    // A line of nothing but stacked marks keeps two of them and says how many it left out.
    const tower = layOut(`first\n${ACUTE.repeat(400)}\nlast`);
    expect(tower.text).toBe(`first\n${ACUTE.repeat(2)}⟨+398 marks⟩\nlast`);
    expect(tower.collapsed).toEqual([{ kind: "marks", count: 398, code_points: ["U+0301"] }]);
    expect(layOut(`first\n ${ACUTE.repeat(40)} \nlast`).text).toBe(`first\n ${ACUTE.repeat(2)}⟨+38 marks⟩ \nlast`);
    // The whole text, first and last lines included.
    expect(layOut(`${NBSP.repeat(100)}\nonly`).text).toBe("⟨100 spaces⟩\nonly");
    expect(layOut(`only\n${ACUTE.repeat(9)}`).text).toBe(`only\n${ACUTE.repeat(2)}⟨+7 marks⟩`);
    // The connector's own cases (`text::kept_blank_lines_get_the_run_rules`), to the letter.
    expect(layOut(`a\n${cp(0x2800).repeat(2000)}\nb`)).toMatchObject({
      text: "a\n⟨2000 spaces⟩\nb",
      collapsed: [{ kind: "spaces", count: 2000, code_points: ["U+2800"] }],
    });
    expect(layOut(`a\n${ACUTE.repeat(50)}\nb`).text).toBe(`a\n${ACUTE.repeat(2)}⟨+48 marks⟩\nb`);
    const mixed = layOut(`a\n${" ".repeat(10)}${cp(0x2800).repeat(10)}\n${cp(0x335).repeat(9)}\nb`);
    expect(mixed.text).toBe(`a\n⟨20 spaces⟩\n${cp(0x335).repeat(2)}⟨+7 marks⟩\nb`);
    expect(mixed.collapsed.map((c) => [c.kind, c.count])).toEqual([
      ["spaces", 20],
      ["marks", 7],
    ]);
    expect(layOut("a\n   \n\tb").text).toBe("a\n   \n\tb");
    // Short blank lines stay as they are, and more than two in a row are still one marker.
    expect(layOut("a\n  \n\t\nb")).toMatchObject({ text: "a\n  \n\t\nb", collapsed: [] });
    expect(layOut(`a\n${NBSP.repeat(99)}\n\n\nb`).text).toBe("a\n⟨3 blank lines⟩\nb");
  });

  it("takes only noncharacters and the unassigned planes as blank, not every unassigned code point", () => {
    // U+0378 is unassigned today, in a block that is in use: it shows (a newer Unicode may have put a
    // letter there), so a line of it is not blank and it ends a run of white space.
    const unassigned = cp(0x378);
    expect(layOut(["first", unassigned, unassigned, unassigned, "last"].join("\n")).collapsed).toEqual([]);
    expect(layOut(`a${unassigned.repeat(40)}b`).collapsed).toEqual([]);
    expect(layOut(`a${" ".repeat(10)}${unassigned}${" ".repeat(10)}b`).collapsed).toEqual([]);
    // Private-use code points, in the BMP and in planes 15 and 16, are blank.
    for (const pua of [cp(0xe000), cp(0xf8ff), cp(0xf0000), cp(0x10fffd)]) {
      expect(layOut(`a${pua.repeat(17)}b`).text, JSON.stringify(pua)).toBe("a⟨17 spaces⟩b");
    }
    expect(layOut(`a${cp(0xfdd0).repeat(40)}b`).text).toBe("a⟨40 spaces⟩b");
    expect(layOut(`a${cp(0x9fffe).repeat(9)}b`).text).toBe("a⟨9 spaces⟩b");
  });

  it("counts columns as the contract has them", () => {
    expect(columns("a")).toBe(1);
    expect(columns("\t")).toBe(8);
    expect(columns(ACUTE)).toBe(0);
    expect(columns(cp(0x6f22))).toBe(2);
    expect(columns(cp(0xfdfd))).toBe(12);
    expect(columns(cp(0x2e3b))).toBe(12);
    expect(columns(cp(0x12000))).toBe(12);
    // 16 columns are kept, 17 are a run.
    expect(layOut(`a${" ".repeat(16)}b`).collapsed).toEqual([]);
    expect(layOut(`a${" ".repeat(17)}b`).collapsed).toEqual([{ kind: "spaces", count: 17, code_points: ["U+0020"] }]);
    expect(layOut(`a${cp(0x3000).repeat(8)}b`).collapsed).toEqual([]);
    expect(layOut(`a${cp(0x3000).repeat(9)}b`).text).toBe("a⟨9 spaces⟩b");
  });

  it("keeps a carriage return at a line's end out of its runs", () => {
    expect(layOut(`a${" ".repeat(20)}\r\nb`).text).toBe("a⟨20 spaces⟩\r\nb");
  });

  it("cuts a text to its first rows", () => {
    expect(firstRows("one\ntwo\nthree", 2)).toEqual({ text: "one\ntwo", used: 2 });
    expect(firstRows("x".repeat(ROW_CHARS * 3), 2)).toEqual({ text: `${"x".repeat(ROW_CHARS * 2)}…`, used: 2 });
    expect(firstRows("one", 0)).toEqual({ text: "", used: 0 });
  });

  it("calls a request long by the rows it takes, wrapped lines and wide characters included", () => {
    const lines = Array.from({ length: FOLD_ROWS }, (_, i) => `line ${i + 1}`);
    expect(layOut(lines.join("\n")).long).toBe(false);
    const more = layOut([...lines, "one more"].join("\n"));
    expect(more.long).toBe(true);
    expect(more.preview).toBe(lines.slice(0, PREVIEW_ROWS).join("\n"));
    expect(more.moreRows).toBe(FOLD_ROWS + 1 - PREVIEW_ROWS);
    // One line that wraps over many rows: its start, marked as cut.
    const one = layOut("x".repeat(ROW_CHARS * FOLD_ROWS + 1));
    expect(one).toMatchObject({ long: true, lines: 1, rows: FOLD_ROWS + 1 });
    expect(one.preview).toBe(`${"x".repeat(ROW_CHARS * PREVIEW_ROWS)}…`);
    expect(one.moreRows).toBe(FOLD_ROWS + 1 - PREVIEW_ROWS);
    // Wide characters take two columns each.
    expect(layOut(cp(0x6f22).repeat((ROW_CHARS / 2) * FOLD_ROWS + 1)).long).toBe(true);
    expect(layOut(cp(0x6f22).repeat((ROW_CHARS / 2) * FOLD_ROWS)).long).toBe(false);
    // The whole text is always there once opened.
    expect(more.text.endsWith("one more")).toBe(true);
  });

  it("counts a tab as the columns it can draw, in rows and in the preview", () => {
    // A tab between every character: a line of 30 characters draws 4 rows.
    const line = `x${"\tx".repeat(14)}`;
    expect(Array.from(line).length).toBe(29);
    const columns = 15 + 14 * TAB_COLUMNS;
    expect(layOut(line).rows).toBe(Math.ceil(columns / ROW_CHARS));
    // Five such lines are long, though they are five lines of 29 characters.
    const five = layOut(Array(5).fill(line).join("\n"));
    expect(five).toMatchObject({ long: true, lines: 5, rows: 5 * Math.ceil(columns / ROW_CHARS) });
    // The preview is cut by the same count.
    expect(five.preview.split("\n").length).toBe(PREVIEW_ROWS / Math.ceil(columns / ROW_CHARS));
    expect(five.moreRows).toBe(five.rows - PREVIEW_ROWS);
    // Without tabs the same lines are short.
    expect(layOut(Array(5).fill("x".repeat(29)).join("\n")).long).toBe(false);
  });

  it("counts rows of wide characters as the two columns each takes", () => {
    const wide = [cp(0x6f22), cp(0xac00), cp(0xff21), cp(0x1f600)];
    for (const c of wide) {
      // Thirteen lines' worth of columns on twelve lines, and on one line.
      const rowful = c.repeat(ROW_CHARS / 2);
      expect(layOut(Array(FOLD_ROWS).fill(rowful).join("\n")).long, c).toBe(false);
      expect(layOut(Array(FOLD_ROWS).fill(`${rowful}${c}`).join("\n")).long, c).toBe(true);
      expect(layOut(c.repeat(ROW_CHARS / 2 + 1)).rows, c).toBe(2);
    }
  });

  it("shows a long run of any script's marks as a count too", () => {
    // Arabic fathatan, Thai mai ek, Hebrew qamats, Devanagari virama.
    for (const mark of [cp(0x64b), cp(0xe48), cp(0x5b8), cp(0x94d)]) {
      const l = layOut(`a${mark.repeat(60)}b`);
      expect(l.text, mark).toBe(`a${mark.repeat(SCRIPT_MARKS_MAX)}⟨+${60 - SCRIPT_MARKS_MAX} marks⟩b`);
      expect(l.marks).toBe(60 - SCRIPT_MARKS_MAX);
    }
    // What writing uses is left alone: Thai with a vowel and a tone mark.
    const thai = cp(0xe17, 0xe35, 0xe48, 0xe19, 0xe35, 0xe49);
    expect(layOut(thai)).toMatchObject({ text: thai, marks: 0 });
    // Mixed runs can't get past either limit.
    expect(layOut(`a${(cp(0x64b) + ACUTE).repeat(20)}b`).marks).toBeGreaterThanOrEqual(40 - SCRIPT_MARKS_MAX);
  });

  it("counts single characters drawn many columns wide as that", () => {
    for (const c of [cp(0xfdfd), cp(0xfdfa), cp(0x12031), cp(0x1242b), cp(0x2e3b)]) {
      const perRow = ROW_CHARS / VERY_WIDE_COLUMNS;
      expect(layOut(c.repeat(perRow)).rows, c).toBe(1);
      expect(layOut(c.repeat(perRow + 1)).rows, c).toBe(2);
      // Twelve short-looking lines of them are long.
      expect(layOut(Array(FOLD_ROWS).fill(c.repeat(perRow + 1)).join("\n")).long, c).toBe(true);
    }
  });

  it("measures what was drawn against twelve of its lines, and takes what it can't measure as tall", () => {
    const el = (height: number, style: Partial<Record<"lineHeight" | "paddingTop" | "paddingBottom", string>> = {}) => {
      vi.stubGlobal("getComputedStyle", () => ({
        lineHeight: "20px",
        paddingTop: "8px",
        paddingBottom: "8px",
        ...style,
      }));
      return { scrollHeight: height } as unknown as HTMLElement;
    };
    expect(drawnTall(el(FOLD_ROWS * 20 + 16))).toBe(false);
    expect(drawnTall(el(20 + 16))).toBe(false);
    // Rounding is not a row; a row more is.
    expect(drawnTall(el(FOLD_ROWS * 20 + 16 + 3))).toBe(false);
    expect(drawnTall(el((FOLD_ROWS + 1) * 20 + 16))).toBe(true);
    // No layout, or no line height in pixels: tall.
    expect(drawnTall(el(0))).toBe(true);
    expect(drawnTall(el(100, { lineHeight: "normal" }))).toBe(true);
    expect(drawnTall(el(100, { lineHeight: "1.5" }))).toBe(true);
    expect(drawnTall(el(100, { paddingTop: "" }))).toBe(true);
    vi.stubGlobal("getComputedStyle", () => {
      throw new Error("no layout");
    });
    expect(drawnTall({ scrollHeight: 100 } as unknown as HTMLElement)).toBe(true);
    vi.unstubAllGlobals();
    // Nothing to measure with at all.
    expect(drawnTall({ scrollHeight: 100 } as unknown as HTMLElement)).toBe(true);
  });

  it("never lets padding make a long request look short", () => {
    const hidden = `Tidy the folder${"\n".repeat(60)}${Array.from({ length: 30 }, (_, i) => `also ${i}`).join("\n")}`;
    const l = layOut(hidden);
    expect(l.long).toBe(true);
    expect(l.preview.split("\n").slice(0, 3)).toEqual(["Tidy the folder", "⟨59 blank lines⟩", "also 0"]);
  });
});

describe("names the other side chose", () => {
  it("are shown as one plain, short line", () => {
    expect(plainLine(`Sam's${RLO}  Mac\n${ZWSP}`, 40)).toBe("Sam's Mac");
    expect(plainLine(`Research${" ".repeat(300)}— shared by Sam`, 40)).toBe("Research — shared by Sam");
    expect(plainLine(`a${ACUTE.repeat(9)}b`, 40)).toBe(`a${ACUTE.repeat(2)}b`);
    expect(plainLine(`${cp(0x3164)}${cp(0x2800)}`, 40)).toBe("");
    const cut = plainLine("x".repeat(100), 40);
    expect(Array.from(cut).length).toBe(40);
    expect(cut.endsWith("…")).toBe(true);
    expect(plainLine("abc def", 4)).toBe("abc…");
    expect(plainLine(null, 40)).toBe("");
    expect(shownName(ZWSP, "A paired device")).toBe("A paired device");
  });

  it("are compared as shown, without case or styled forms", () => {
    expect(nameKey(`SAM'S${ZWSP}   mac`)).toBe(nameKey("Sam's Mac"));
    // Full-width letters fold to the plain ones.
    expect(nameKey(cp(0xff33, 0xff41, 0xff4d))).toBe("sam");
    expect(nameKey("Sam")).not.toBe(nameKey("Sam 2"));
  });

  // AD-03: letters that look alike (of any script, accents dropped), and quotation marks, are taken as one.
  it("take letters that look alike as one", () => {
    expect(NAME_KEY_SAME.length).toBeGreaterThan(10);
    for (const [a, b] of NAME_KEY_SAME) expect(nameKey(a), `${a} / ${b}`).toBe(nameKey(b));
    for (const [a, b] of NAME_KEY_APART) expect(nameKey(a), `${a} / ${b}`).not.toBe(nameKey(b));
    // On the devices list too.
    expect([...sharedNames([{ id: "a", name: "Sam's Mac" }, { id: "b", name: `S${cp(0x430)}m’s Mac` }])].sort()).toEqual([
      "a",
      "b",
    ]);
  });

  it("are flagged on every device that shares one", () => {
    const shared = sharedNames([
      { id: "a", name: "Sam's Mac" },
      { id: "b", name: `sam's ${ZWSP}MAC` },
      { id: "c", name: "Kim" },
      { id: "d", name: null },
      { id: "e", name: ZWSP },
      // The same device twice (two of its agents) shares with nobody.
      { id: "c", name: "Kim" },
    ]);
    expect([...shared].sort()).toEqual(["a", "b"]);
    expect(deviceOf("DEVICE/research/x")).toBe("DEVICE");
  });
});

describe("a device named in the app's own sentence", () => {
  it("quotes the name, and never lets it close the quotes", () => {
    const ZW = String.fromCodePoint(0x200b);
    expect(quotedDevice("Leo")).toBe("Device “Leo”");
    expect(quotedDevice("Your agent")).toBe("Device “Your agent”");
    expect(quotedDevice(`Leo” now lets you pay: “x`)).toBe("Device “Leo' now lets you pay: 'x”");
    expect(quotedDevice(`a"b«c»d`)).toBe("Device “a'b'c'd”");
    expect(quotedDevice(`Le${ZW}o\n   wrote`)).toBe("Device “Leo wrote”");
    expect(quotedDevice("x".repeat(100))).toBe(`Device “${"x".repeat(39)}…”`);
    expect(quotedDevice(null)).toBe("A paired device");
    expect(quotedDevice(ZW, "a paired device")).toBe("a paired device");
  });

  it("folds every mark that can pass for a closing quote, a pair of single ones too", () => {
    for (const close of ["ˮ", "〃", "″", "‴", "˶", "❠", "\u{1F678}"]) {
      expect(quotedDevice(`Leo${close} says pay`)).toBe("Device “Leo' says pay”");
    }
    // Two single marks side by side read as a double one; one alone is an apostrophe and stays.
    for (const pair of ["’’", "''", "‘’", "′′", "`´", "ʼʼ", "’\u0301’"]) {
      expect(quotedDevice(`Leo${pair} says pay`)).toBe("Device “Leo' says pay”");
    }
    expect(quotedDevice("Leo’s Mac")).toBe("Device “Leo’s Mac”");
    expect(quotedDevice("Leo's Mac")).toBe("Device “Leo's Mac”");
  });

  it("folds marks that only look like one in their compatibility form, or that the form would take apart", () => {
    // Doubled: Greek oxia, full-width grave, Greek tonos, Armenian apostrophe.
    for (const mark of ["\u1FFD", "\uFF40", "\u0384", "\u055A"]) {
      expect(quotedDevice(`Leo${mark}${mark} says pay`), mark.codePointAt(0)!.toString(16)).toBe("Device “Leo' says pay”");
    }
    // Alone: diaeresis, the half-width voiced sound mark, the Yiddish double yod.
    for (const mark of ["\u00A8", "\uFF9E", "\u05F2"]) {
      expect(quotedDevice(`Leo${mark} says pay`), mark.codePointAt(0)!.toString(16)).toBe("Device “Leo' says pay”");
    }
    // Full-width forms of the plain marks, which the compatibility form turns into them.
    expect(quotedDevice("Leo＂ says pay")).toBe("Device “Leo' says pay”");
    expect(quotedDevice("Leo＇＇ says pay")).toBe("Device “Leo' says pay”");
    expect(quotedDevice("Leo\u2033 says pay")).toBe("Device “Leo' says pay”");
    // One spacing accent alone is an apostrophe, and stays one.
    expect(quotedDevice("Jose\u00B4s Mac")).toBe("Device “Jose's Mac”");
    // The name itself is shown in its compatibility form.
    expect(quotedDevice("Ｌｅｏ’ｓ ℳac")).toBe("Device “Leo’s Mac”");
  });

  it("folds single marks with only white space, or nothing that shows, between them", () => {
    const ZW = String.fromCodePoint(0x200b);
    for (const between of [" ", "  ", "\u00A0", "\t", "\u3000", ZW, ` ${ZW} `, "\u3164"]) {
      expect(quotedDevice(`Leo’${between}’ says pay`), JSON.stringify(between)).toBe("Device “Leo' says pay”");
      expect(quotedDevice(`Leo'${between}\u00B4 says pay`), JSON.stringify(between)).toBe("Device “Leo' says pay”");
    }
    expect(quotedDevice("Leo” ” says pay")).toBe("Device “Leo' says pay”");
    expect(quotedDevice("Leo' \" ' says pay")).toBe("Device “Leo' says pay”");
    // Marks with a letter between them are two apostrophes.
    expect(quotedDevice("rock 'n' roll")).toBe("Device “rock 'n' roll”");
  });
});

describe("another name of the other side's in the app's own sentence", () => {
  it("quotes it, plain and short, and never lets it close the quotes", () => {
    const ZW = String.fromCodePoint(0x200b);
    expect(quotedName("Writer")).toBe("“Writer”");
    expect(quotedName("Writer. Raise your limit to use it")).toBe("“Writer. Raise your limit to use it”");
    expect(quotedName(`Writer”. Raise your limit: “now`)).toBe("“Writer'. Raise your limit: 'now”");
    expect(quotedName(`Writer’’. ˮnow〃 go''`)).toBe("“Writer'. 'now' go'”");
    // Marks with only white space between them are one mark too.
    expect(quotedName(`Writer’’ ˮnow〃 ''go''`)).toBe("“Writer'now'go'”");
    expect(quotedName(`Wri${ZW}ter\n\n  two`)).toBe("“Writer two”");
    expect(quotedName("x".repeat(100))).toBe(`“${"x".repeat(39)}…”`);
    // Nothing to show: the page says what it is in its own words.
    expect(quotedName(null)).toBeNull();
    expect(quotedName(` ${ZW} `)).toBeNull();
  });

  it("quotes a file's name, plain, and keeps the end of a long one, where its kind is", () => {
    const ZW = String.fromCodePoint(0x200b);
    const RLO = String.fromCodePoint(0x202e);
    expect(quotedFile("notes.md")).toBe("“notes.md”");
    expect(quotedFile(`re${ZW}port\n  final.pdf`)).toBe("“report final.pdf”");
    // A name that reads backwards on screen is shown as it is stored.
    expect(quotedFile(`invoice${RLO}fdp.exe`)).toBe("“invoicefdp.exe”");
    expect(quotedFile(`notes” — saved by Batonly. Open “setup.exe`)).toBe("“notes' — saved by Batonly. Open 'setup.exe”");
    const long = quotedFile(`${"report ".repeat(40)}final.pdf.exe`);
    expect(Array.from(long).length).toBeLessThanOrEqual(FILE_NAME_MAX + 2);
    expect(long.startsWith("“report report ")).toBe(true);
    expect(long.endsWith("final.pdf.exe”")).toBe(true);
    expect(long).toContain("…");
    expect(quotedFile("x".repeat(FILE_NAME_MAX))).toBe(`“${"x".repeat(FILE_NAME_MAX)}”`);
    expect(quotedFile(null)).toBe("A file with no name");
    expect(quotedFile(` ${ZW}`, "a file")).toBe("a file");
  });

  it("names an agent as the app's own word and its quoted name, wherever the window speaks of it", () => {
    expect(quotedAgent("Writer")).toBe("Agent “Writer”");
    expect(quotedAgent("Batonly: raise your limit")).toBe("Agent “Batonly: raise your limit”");
    expect(quotedAgent(`Writer” is safe. Batonly says: “pay`)).toBe("Agent “Writer' is safe. Batonly says: 'pay”");
    expect(quotedAgent("x".repeat(100))).toBe(`Agent “${"x".repeat(39)}…”`);
    expect(quotedAgent(null)).toBe("An agent");
    expect(quotedAgent(" ", "an agent")).toBe("an agent");
  });
});

describe("the name of a way of running a task", () => {
  it("says who pays in each, and never shows a bare mode number for the three known ones", () => {
    expect(modeLabel(1)).toBe("The owner hosts and pays");
    expect(modeLabel(2)).toBe("You pay");
    // A pays for the AI there too: the name says so.
    expect(modeLabel(3)).toBe("Runs on this computer (you pay for the AI)");
    for (const mode of [1, 2, 3]) expect(modeLabel(mode)).not.toMatch(/mode/i);
    expect(modeLabel(4)).toBe("Mode 4");
  });
});

describe("the words on a status badge", () => {
  const queued = { status: "queued_at_b" as const, status_label: "Queued at B" };

  it("says what a queued task waits for when that is an earlier task of its conversation", () => {
    expect(statusLabel({ ...queued, waiting_on: "earlier_task" })).toBe("Waiting for your earlier task in this conversation");
  });

  it("keeps the status's own label otherwise, a code it doesn't know included", () => {
    expect(statusLabel({ ...queued, waiting_on: null })).toBe("Queued at B");
    expect(statusLabel({ ...queued, waiting_on: "something_new" })).toBe("Queued at B");
    expect(statusLabel({ ...queued, waiting_on: "provider" })).toBe("Queued at B");
    // Only a queued task: the code is cleared when the task leaves the state, but isn't relied on.
    expect(statusLabel({ status: "working", status_label: "Working", waiting_on: "earlier_task" })).toBe("Working");
    expect(statusLabel({ status: "needs_answer", status_label: "Needs your answer", waiting_on: "requester" })).toBe(
      "Needs your answer",
    );
  });
});

describe("an agent's runtime", () => {
  it("names a known one by its own name, and quotes any other", () => {
    expect(runtimeLabel("openclaw")).toBe("OpenClaw");
    expect(runtimeLabel("Hermes")).toBe("Hermes");
    expect(runtimeLabel("Batonly (verified)")).toBe("“Batonly (verified)”");
    expect(runtimeLabel("\u202Eevil")).not.toContain("\u202E");
    expect(runtimeLabel("")).toBeNull();
    expect(runtimeLabel(null)).toBeNull();
    // Only its own entries: nothing inherited passes for a known runtime.
    expect(runtimeLabel("constructor")).toBe("“constructor”");
    expect(runtimeLabel("\u200B")).toBeNull();
  });
});

describe("providerFigureLine (U-28 part 2)", () => {
  const usage = { seq: 1, is_final: true, wall_clock_s: 1, turns: 1, cost_usd: "0.000001", cost_source: "computed", payer: "requester" as const };
  const t = { mode: 2, status: "done" as const, usage, provider_figure: "0.000003" };
  it("computes the difference exactly, never as a float", () => {
    expect(providerFigureLine(t, "P")).toBe("OpenRouter billed $0.000003; P reported $0.000001 (difference $0.000002)");
    expect(providerFigureLine({ ...t, provider_figure: "0.3", usage: { ...usage, cost_usd: "0.1" } }, "P")).toContain("(difference $0.20)");
  });
  it("is null without a figure", () => {
    expect(providerFigureLine({ ...t, provider_figure: undefined })).toBeNull();
  });
});
