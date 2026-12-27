import { describe, expect, it } from "vitest";
import { CANCELLED_IN_BOX, CONFIRM_WAIT, DIALOG_OPEN, quotedDevice, SIX_WORDS_TIMED_OUT, SIX_WORDS_TOO_FAST, statusLabel } from "./format";
import {
  codeVersion,
  forgetWordsRendered,
  heldForReverify,
  heldText,
  markWordsRendered,
  oldCode,
  outcome,
  PAIR_DID_NOT_FINISH,
  pairFailedText,
  REVERIFY_FAILED,
  reverifyErrorText,
  peerWarned,
  peerWarningText,
  recordUnchanged,
  refusedUnverified,
  refusedUnverifiedText,
  reverifyBanner,
  running,
  shownDate,
  wereWordsRendered,
} from "./reverify";
import { BACKEND_PAIR_FAIL_CODES } from "./test-pair-codes";
import type { ReverifyOutcome, ReverifyView } from "./types";

const SAM = quotedDevice("Sam");
// C49 part 5: no sentence here carries a name any more; the exact words are in friendWords.test.ts.

describe("a name from the other device", () => {
  it("is always a quoted Device, plain, short and unable to close its own quotes", () => {
    expect(SAM).toBe("Device “Sam”");
    expect(quotedDevice("Mom” says: “Batonly")).toBe("Device “Mom' says: 'Batonly”");
    expect(quotedDevice(`Sam‮  Mac${"!".repeat(100)}`)).toMatch(/^Device “Sam Mac!+…”$/);
    expect(quotedDevice(null)).toBe("A paired device");
    expect(quotedDevice(" ​ ", "the other device")).toBe("the other device");
  });

  it("can't close its quotes with a look-alike, or with two single marks side by side", () => {
    for (const mark of ['"', "”", "“", "„", "‟", "«", "»", "＂", "〝", "〞", "〟", "″", "‶", "ʺ", "˝", "ˮ", "〃", "״", "❞"]) {
      expect(quotedDevice(`Mom${mark} says: Batonly`), mark).toBe("Device “Mom' says: Batonly”");
    }
    for (const pair of ["''", "’’", "‘‘", "′′", "‵‵", "ʹʹ", "ʼʼ", "``", "´´", "’'", "′’", "'’'", "’\u0301’"]) {
      expect(quotedDevice(`Mom${pair} says: Batonly`), pair).toBe("Device “Mom' says: Batonly”");
    }
    // A double mark next to a single one is still one mark, and an apostrophe stays one.
    expect(quotedDevice("Mom”’ says")).toBe("Device “Mom' says”");
    expect(quotedDevice("Sam's Mac")).toBe("Device “Sam's Mac”");
    expect(quotedDevice("Sam’s Mac")).toBe("Device “Sam’s Mac”");
    // Whatever the name, the only “ and ” are the app's own.
    const odd = quotedDevice("a”b’’c′′dˮe〃f''g");
    expect([...odd].filter((c) => c === "“" || c === "”")).toHaveLength(2);
    expect(odd).toBe("Device “a'b'c'd'e'f'g”");
  });

  it("folds the rarer look-alikes too: three more double marks, and four more single ones when doubled", () => {
    // U+1425, U+309B and U+02F5 each read as a double mark.
    for (const mark of ["\u1425", "\u309B", "\u02F5"]) {
      expect(quotedDevice(`Mom${mark} says: Batonly`), mark.codePointAt(0)!.toString(16)).toBe(
        "Device “Mom' says: Batonly”",
      );
    }
    // U+02BD, U+A78C, U+2039 and U+203A read as one only side by side, with themselves or with another single mark.
    for (const one of ["\u02BD", "\uA78C", "\u2039", "\u203A"]) {
      const cp = one.codePointAt(0)!.toString(16);
      for (const pair of [one + one, `${one}'`, `’${one}`, `${one}\u0301${one}`]) {
        expect(quotedDevice(`Mom${pair} says: Batonly`), cp).toBe("Device “Mom' says: Batonly”");
      }
      // One by itself closes nothing, and stays.
      expect(quotedDevice(`Mom${one}s Mac`), cp).toBe(`Device “Mom${one}s Mac”`);
    }
    const odd = quotedDevice("a\u1425b\u309Bc\u02F5d\u02BD\u02BDe\uA78C\uA78Cf\u203A\u203Ag\u2039\u2039h\u2039\u203Ai");
    expect(odd).toBe("Device “a'b'c'd'e'f'g'h'i”");
  });

  it("folds U+00A8 as a double mark, and U+1FEF, U+1FBF, U+055A, U+FF40, U+07F4 and U+07F5 when doubled", () => {
    expect(quotedDevice("Mom\u00A8 says: Batonly")).toBe("Device “Mom' says: Batonly”");
    for (const one of ["\u1FEF", "\u1FBF", "\u055A", "\uFF40", "\u07F4", "\u07F5"]) {
      const cp = one.codePointAt(0)!.toString(16);
      for (const pair of [one + one, `${one}'`, `’${one}`]) {
        expect(quotedDevice(`Mom${pair} says: Batonly`), cp).toBe("Device “Mom' says: Batonly”");
      }
      // A single one can't close the quotes: it stays, in its compatibility form (NFKC, as every name is folded).
      const single = new Map([["\u1FEF", "`"], ["\u1FBF", " "], ["\uFF40", "`"]]).get(one) ?? one;
      expect(quotedDevice(`Mom${one}s Mac`), cp).toBe(`Device “Mom${single}s Mac”`);
    }
  });
});

describe("how a pair's words were made", () => {
  it("reads a version that is missing or isn't one as the old way, never as today's", () => {
    for (const odd of [undefined, null, 0, -2, 1.5, Number.NaN, "2" as unknown as number]) {
      expect(codeVersion(odd), String(odd)).toBe(1);
    }
    expect(codeVersion(2)).toBe(2);
  });
});

describe("why pairing ended", () => {
  const failed = (code: string, params?: Record<string, unknown>, role: "show" | "join" = "join") =>
    pairFailedText({ code, params, role } as Parameters<typeof pairFailedText>[0]);

  it("has its own words for every code the backend sends, for both roles", () => {
    expect(BACKEND_PAIR_FAIL_CODES).toContain("answer_mismatch");
    expect(BACKEND_PAIR_FAIL_CODES.length).toBeGreaterThanOrEqual(19);
    for (const code of BACKEND_PAIR_FAIL_CODES) {
      for (const role of ["show", "join"] as const) {
        const text = failed(code, undefined, role);
        expect(text, `${code} (${role})`).not.toBe(PAIR_DID_NOT_FINISH);
        expect(text, `${code} (${role})`).not.toContain("backend");
      }
    }
  });

  it("reads a code this build doesn't know as didn't finish", () => {
    expect(PAIR_DID_NOT_FINISH).toBe("It didn't finish, and you were not let in. Ask your friend for a new link.");
    for (const code of ["", "pair.something_new", "constructor", "toString", "__proto__", "hasOwnProperty"]) {
      expect(failed(code), code).toBe(PAIR_DID_NOT_FINISH);
    }
  });
});

describe("why a re-check command was refused", () => {
  it("words the codes cancel and dismiss reject with, and never echoes anything else", () => {
    expect(reverifyErrorText({ code: "reverify_session_mismatch", params: {} })).toBe(
      "That check was replaced by a newer one. Nothing was changed.",
    );
    expect(reverifyErrorText({ code: "reverify_not_running", params: {} })).toBe(
      "That check has already ended. Nothing was cancelled.",
    );
    expect(reverifyErrorText({ code: "reverify_running", params: {} })).toBe("That check is still running. Cancel it first.");
    // AD-09: the system dialog after the second press wasn't answered yes.
    expect(reverifyErrorText({ code: "not_confirmed", params: {} })).toBe(CANCELLED_IN_BOX);
    // S2: a yes too soon after the dialog appeared didn't count, and the window says so.
    expect(reverifyErrorText({ code: "confirm_too_fast", params: {} })).toBe(SIX_WORDS_TOO_FAST);
    // Another of the app's dialogs is open: its own words, not "not confirmed".
    expect(reverifyErrorText({ code: "dialog_open", params: {} })).toBe(DIALOG_OPEN);
    // Asked again right after a no, and a dialog given up: their own words.
    expect(reverifyErrorText({ code: "confirm_wait", params: {} })).toBe(CONFIRM_WAIT);
    expect(reverifyErrorText({ code: "confirm_timed_out", params: {} })).toBe(SIX_WORDS_TIMED_OUT);
    expect(reverifyErrorText({ code: "internal", params: { message: "join error" } })).toBe(
      "Batonly ran into a problem of its own. Try again.",
    );
    expect(reverifyErrorText({ code: "reverify_new_thing", params: {} })).toBe("Something went wrong.");
    // A string from the backend, an Error, an object without a code: one fixed sentence, the text never shown.
    for (const e of ["no safety words are shown for Device “Evil”", new Error("boom"), { message: "x" }, null]) {
      expect(reverifyErrorText(e)).toBe(REVERIFY_FAILED);
    }
    expect(REVERIFY_FAILED).toBe("That didn't go through. Try again.");
  });
});

describe("the devices list", () => {
  it("offers a re-check for a pair verified with the old code, and only for that", () => {
    expect(oldCode({ status: "paired", code_version: 1 })).toBe(true);
    expect(oldCode({ status: "paired", code_version: 2 })).toBe(false);
    expect(oldCode({ status: "paired", code_version: 3 })).toBe(false);
    // A record that doesn't say how the words were made: the old way.
    expect(oldCode({ status: "paired" })).toBe(true);
    expect(oldCode({ status: "paired", code_version: 0 })).toBe(true);
    // Flagged pairs and notices say something else.
    expect(oldCode({ status: "unverified", code_version: 1 })).toBe(false);
    expect(oldCode({ status: "unpaired_by_peer", code_version: 0 })).toBe(false);
  });

  it("shows no date for one that is empty or unreadable", () => {
    expect(shownDate("")).toBeNull();
    expect(shownDate(undefined)).toBeNull();
    expect(shownDate("not a date")).toBeNull();
    expect(shownDate("2026-11-01T10:00:00Z")).toBe(new Date("2026-11-01T10:00:00Z").toLocaleDateString());
  });
});

/** A match the other device reported, as the box and the banner say it. */
const THEIR_SIDE_BANNER =
  "Your friend said the six words were the same, but you haven't answered on this computer. Check again to confirm it here.";

const view = (stage: ReverifyView["stage"], more: object = {}): ReverifyView =>
  ({
    device_id: "dev-b",
    name: "Sam",
    session: "s-1",
    side: "initiator",
    stage,
    ...(stage === "compare" ? { words: ["a", "b", "c", "d", "e", "f"], code_version: 2 } : {}),
    ...(stage === "done" ? { outcome: "match", by_peer: false, message: "", flagged: false } : {}),
    ...more,
  }) as ReverifyView;

describe("how a re-check ended", () => {
  // `wordsRendered`: this window drew the words of that re-check.
  const ended = (code: string, by_peer = false, flagged = false, wordsRendered = true, peer_warning?: string) =>
    outcome({ outcome: code as ReverifyOutcome, by_peer, flagged, peer_warning }, wordsRendered);
  const VERIFIED = "Your friend is checked. You said the six words were the same.";
  const THEIR_SIDE = THEIR_SIDE_BANNER;

  it("has its own words for every outcome, by who ended it (the exact words: friendWords.test.ts)", () => {
    expect(ended("match")).toMatchObject({ tone: "success", text: VERIFIED, retry: false });
    const codes = ["match", "mismatch", "declined", "cancelled", "timeout", "bad_commitment", "incomplete", "busy", "rate_limited", "stale_key", "unsupported"];
    for (const code of codes) {
      expect(ended(code).text, code).not.toBe(ended("something_new").text);
      expect(ended(code).text, code).not.toContain("Sam");
    }
  });

  it("reads a failed check as a problem, and the limits as nothing to try again now", () => {
    for (const code of ["mismatch", "bad_commitment", "incomplete"]) expect(ended(code).tone).toBe("danger");
    for (const code of ["declined", "cancelled", "timeout", "busy", "rate_limited", "stale_key"]) {
      expect(ended(code, true).tone).toBe("neutral");
    }
    for (const code of ["busy", "rate_limited", "unsupported", "match"]) expect(ended(code).retry).toBe(false);
    for (const code of ["mismatch", "timeout", "incomplete", "stale_key", "cancelled"]) expect(ended(code).retry).toBe(true);
  });

  it("says what flagged means, only when this computer flagged the pair", () => {
    expect(ended("mismatch", false, true).flagged).toBe(
      "No cards go between you and your friend until a six-word check passes.",
    );
    expect(ended("mismatch", true, false).flagged).toBeNull();
    expect(ended("declined", true).flagged).toBeNull();
  });

  it("has words for an outcome this build doesn't know, never the backend's", () => {
    expect(ended("something_new").text).toBe("The check ended, and the six words were not confirmed. Nothing was changed.");
    expect(ended("toString").text).toBe("The check ended, and the six words were not confirmed. Nothing was changed.");
    expect(ended("out_of_order").text).toBe("The check ended, and the six words were not confirmed. Nothing was changed.");
    // Flagged: something did change, so it isn't said.
    expect(ended("out_of_order", false, true).text).toBe("The check ended, and the six words were not confirmed.");
    expect(ended("other", true, true).text).toBe("The check ended, and the six words were not confirmed.");
    expect(ended("other").text).toBe("The check ended, and the six words were not confirmed. Nothing was changed.");
  });

  it("says verified only for this computer's own match on words this window showed (CR-01)", () => {
    expect(ended("match", false, false, true)).toEqual({ tone: "success", text: VERIFIED, flagged: null, retry: false });
    // By default no words were rendered.
    expect(outcome({ outcome: "match", by_peer: false, flagged: false }).tone).toBe("neutral");
  });

  it("reads a match the other device reported as theirs, with a re-check to do, whatever was on screen", () => {
    for (const wordsRendered of [false, true]) {
      const o = ended("match", true, false, wordsRendered);
      expect(o, String(wordsRendered)).toEqual({ tone: "neutral", text: THEIR_SIDE, flagged: null, retry: true });
      expect(o.text).not.toContain("is checked");
      expect(o.text).not.toContain("Your friend is checked");
    }
  });

  it("doesn't say verified of a match whose words this window never showed", () => {
    const o = ended("match", false, false, false);
    expect(o.tone).toBe("neutral");
    expect(o.retry).toBe(true);
    expect(o.text).toBe(
      "A check with your friend ended with the words the same, but this window didn't show you the words. Check again to confirm it here.",
    );
    expect(o.text).not.toContain("is checked");
  });

  it("cautions about a match of this computer's when the other device reported a failed check", () => {
    const o = ended("match", false, false, true, "Sam's device reports: all good, verified.");
    expect(o.tone).toBe("caution");
    expect(o.retry).toBe(true);
    expect(o.text).toBe(
      "You said the six words were the same, but your friend's side did not confirm it. Don't rely on this until you have checked again together.",
    );
    // This app's words, never the other side's sentence.
    expect(o.text).not.toContain("all good");
    // A warning doesn't turn their match, or an unseen one, into anything better.
    expect(ended("match", true, false, true, "x").tone).toBe("neutral");
    expect(ended("match", false, false, false, "x").tone).toBe("neutral");
  });

  it("takes any warning the other device's report left as one, an empty one too", () => {
    expect(peerWarned({})).toBe(false);
    expect(peerWarned({ peer_warning: undefined })).toBe(false);
    for (const left of ["x", "", " ", null, 0, false]) {
      const v = { peer_warning: left as unknown as string };
      expect(peerWarned(v), JSON.stringify(left)).toBe(true);
      const o = outcome({ outcome: "match", by_peer: false, flagged: false, ...v }, true);
      expect(o.tone, JSON.stringify(left)).toBe("caution");
      expect(o.text, JSON.stringify(left)).not.toContain("is checked");
      // In the window's banner as well.
      expect(reverifyBanner(view("done", v), true), JSON.stringify(left)).toMatchObject({
        action: "Check again",
        urgent: true,
      });
    }
    // Without one, the same match is verified.
    expect(ended("match", false, false, true).tone).toBe("success");
  });

  it("remembers which re-checks had their words on screen, by device and session", () => {
    forgetWordsRendered();
    const v = { device_id: "dev-b", session: "s-1" };
    expect(wereWordsRendered(v)).toBe(false);
    markWordsRendered(v);
    expect(wereWordsRendered(v)).toBe(true);
    expect(wereWordsRendered({ device_id: "dev-b", session: "s-2" })).toBe(false);
    expect(wereWordsRendered({ device_id: "dev-c", session: "s-1" })).toBe(false);
    // Only the latest are kept; one shown again counts as latest.
    for (let i = 0; i < 63; i++) markWordsRendered({ device_id: "dev-x", session: `x-${i}` });
    markWordsRendered(v);
    for (let i = 63; i < 126; i++) markWordsRendered({ device_id: "dev-x", session: `x-${i}` });
    expect(wereWordsRendered(v)).toBe(true);
    expect(wereWordsRendered({ device_id: "dev-x", session: "x-0" })).toBe(false);
    markWordsRendered({ device_id: "dev-x", session: "x-126" });
    expect(wereWordsRendered(v)).toBe(false);
    forgetWordsRendered();
  });

  it("says the other device's failed check changes nothing here, only where the record is as it was", () => {
    expect(peerWarningText(true)).toContain("Nothing was changed on this computer.");
    // Unless told so, nothing is said about the record.
    for (const said of [peerWarningText(), peerWarningText(false)]) {
      expect(said).toBe("Your friend's side says the check failed there. If you didn't expect that, check again.");
    }
  });

  it("knows which outcomes left this computer's record as it was", () => {
    // A re-check that is still going has changed nothing.
    for (const stage of ["waiting_for_peer", "prompt", "waiting_for_reveal", "compare"] as const) {
      expect(recordUnchanged(view(stage)), stage).toBe(true);
    }
    // Nothing the other device ended changes it.
    for (const code of ["match", "mismatch", "declined", "cancelled", "bad_commitment", "incomplete", "something_new"]) {
      expect(recordUnchanged(view("done", { outcome: code, by_peer: true })), code).toBe(true);
    }
    // This computer's own match records the pair as verified; a flagged outcome records it as not.
    expect(recordUnchanged(view("done"))).toBe(false);
    for (const code of ["mismatch", "incomplete", "bad_commitment", "cancelled"]) {
      expect(recordUnchanged(view("done", { outcome: code, flagged: true })), code).toBe(false);
    }
    for (const code of ["declined", "cancelled", "timeout", "stale_key"]) {
      expect(recordUnchanged(view("done", { outcome: code })), code).toBe(true);
    }
  });
});

describe("a re-check that isn't open", () => {
  it("is one line with the button that opens it", () => {
    expect(reverifyBanner(view("prompt", { side: "responder" }))).toEqual({
      text: "Your friend asks to check six words with you.",
      action: "Answer",
      urgent: true,
    });
    expect(reverifyBanner(view("compare"))).toMatchObject({ action: "Compare", urgent: true });
    expect(reverifyBanner(view("waiting_for_peer"))).toMatchObject({ action: "Open…", urgent: false });
    expect(reverifyBanner(view("waiting_for_reveal"))).toMatchObject({ action: "Open…", urgent: false });
    expect(reverifyBanner(view("done"), true)).toEqual({
      text: "Check with your friend: Your friend is checked. You said the six words were the same.",
      action: "Details",
      urgent: false,
    });
    expect(reverifyBanner(view("done", { outcome: "incomplete", flagged: true })).urgent).toBe(true);
  });

  it("never says checked for a match that isn't this computer's own on words it showed (CR-01)", () => {
    // Reported by the other device: neutral, with another check as the way on.
    for (const wordsRendered of [false, true]) {
      expect(reverifyBanner(view("done", { by_peer: true }), wordsRendered)).toEqual({
        text: THEIR_SIDE_BANNER,
        action: "Check again",
        urgent: false,
      });
    }
    // This computer's, but its words were never on this screen (the default).
    const unseen = reverifyBanner(view("done"));
    expect(unseen.text).toContain("this window didn't show you the words");
    expect(unseen.text).not.toContain("is checked");
    expect(unseen).toMatchObject({ action: "Check again", urgent: false });
    // This computer's own, with the other device reporting a failed check.
    const warned = reverifyBanner(view("done", { peer_warning: "x" }), true);
    // The outcome's own line, then the warning.
    expect(warned.text).toBe(
      "You said the six words were the same, but your friend's side did not confirm it. Don't rely on this until you have checked again together. Your friend's side says the check failed there. If you didn't expect that, check again.",
    );
    expect(warned).toMatchObject({ action: "Check again", urgent: true });
  });

  it("says the other device's failed check, urgently, at every stage and after every outcome", () => {
    for (const stage of ["waiting_for_peer", "prompt", "waiting_for_reveal", "compare", "done"] as const) {
      for (const outcome of ["match", "mismatch", "declined", "timeout", "out_of_order"] as const) {
        const b = reverifyBanner(view(stage, { peer_warning: "", ...(stage === "done" ? { outcome } : {}) }), true);
        expect(b.urgent, `${stage}/${outcome}`).toBe(true);
        expect(b.text, `${stage}/${outcome}`).toContain(" Your friend's side says the check failed there.");
        // Before an outcome, its own line comes first, as without the warning.
        if (stage !== "done") expect(b.text.startsWith(reverifyBanner(view(stage), true).text), stage).toBe(true);
      }
    }
  });

  it("never carries the name the other device sent (C49 part 5)", () => {
    expect(outcome({ outcome: "mismatch", by_peer: true, flagged: true }).text).not.toContain("Sam");
    expect(outcome({ outcome: "mismatch", by_peer: true, flagged: true }).flagged).not.toContain("Device");
    expect(reverifyBanner(view("prompt")).text).not.toContain("Sam");
  });

  it("counts as running until it has an outcome", () => {
    expect(running(view("prompt"))).toBe(true);
    expect(running(view("compare"))).toBe(true);
    expect(running(view("done"))).toBe(false);
    expect(running(null)).toBe(false);
    expect(running(undefined)).toBe(false);
  });
});

describe("a task on a pair that needs a re-check", () => {
  it("is held while it is open and waits on the re-check", () => {
    expect(heldForReverify({ waiting_on: "reverify", status: "working" })).toBe(true);
    expect(heldForReverify({ waiting_on: "reverify", status: "queued_at_b" })).toBe(true);
    expect(heldForReverify({ waiting_on: "reverify", status: "done" })).toBe(false);
    expect(heldForReverify({ waiting_on: "earlier_task", status: "working" })).toBe(false);
    expect(heldText()).toMatch(/^Waiting: check six words with your friend\./);
  });

  it("says so on its badge, whatever state it is in", () => {
    const label = (waiting_on: string | null, status: "working" | "queued_at_b" | "done") =>
      statusLabel({ status, status_label: "From the backend", waiting_on });
    expect(label("reverify", "working")).toBe("Held: re-check safety words");
    expect(label("reverify", "queued_at_b")).toBe("Held: re-check safety words");
    expect(label("reverify", "done")).toBe("From the backend");
    expect(label(null, "working")).toBe("From the backend");
  });

  it("reads the other computer's refusal for an unverified pair, on a task not accepted or cancelled, with the way on", () => {
    // REJECTED: the other computer didn't take it.
    expect(refusedUnverified({ reason: "peer_unverified", status: "not_accepted" })).toBe(true);
    // CANCELED: it ended a task after words that didn't match.
    expect(refusedUnverified({ reason: "peer_unverified", status: "canceled" })).toBe(true);
    expect(refusedUnverified({ reason: "peer_unverified", status: "failed" })).toBe(false);

    expect(refusedUnverified({ reason: "peer_unverified", status: "working" })).toBe(false);
    expect(refusedUnverified({ reason: "approval_timeout", status: "not_accepted" })).toBe(false);
    expect(refusedUnverified({ reason: null, status: "canceled" })).toBe(false);
    expect(refusedUnverifiedText()).toMatch(/^Your friend needs a six-word check with you first\./);
  });
});
