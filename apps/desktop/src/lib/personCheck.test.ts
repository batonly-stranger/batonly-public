import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { ConnectorReverifyCheck } from "./api";
import { personName } from "./personName";
import {
  CUT_OFF,
  FAILED,
  LIMIT_LINES,
  NEITHER_ANSWERED,
  NOT_NOW,
  NOT_CHECKED_HELP,
  OPEN_WORDS,
  bareKind,
  boxTitle,
  boxView,
  checkRow,
  greyLine,
  noCheckInBrowser,
  pausedLine,
  thisForm,
  type PersonRow,
} from "./personCheck";

const maya = personName({ typedName: "Maya", kind: "iphone" });
const phone = personName({ kind: "iphone" });
const friend = personName(null);
const check = (c: Partial<ConnectorReverifyCheck>): ConnectorReverifyCheck => ({
  session: "s1",
  side: "initiator",
  stage: "done",
  words_shown: false,
  peer_warned: false,
  at: "2026-12-15T06:00:00Z",
  ...c,
});
const said = (c: Partial<ConnectorReverifyCheck>, p = maya, again = false, wasPaused = false) => boxView(check(c), p, again, wasPaused);

describe("the six-word box (C49 part 4b): Dee's words, each name form", () => {
  it("names the person as the dialog does: Maya, this iPhone, your friend", () => {
    expect(thisForm(maya)).toBe("Maya");
    expect(thisForm(phone)).toBe("this iPhone");
    expect(thisForm(personName({ kind: "windows" }))).toBe("this Windows computer");
    expect(thisForm(friend)).toBe("your friend");
    expect(boxTitle(maya)).toBe("Check Maya with six words");
    expect(boxTitle(phone)).toBe("Check this iPhone with six words");
    expect(boxTitle(friend)).toBe("Check your friend with six words");
  });

  it("waits for the friend, with Cancel", () => {
    const w = said({ stage: "waiting_for_peer" });
    expect(w.lines).toEqual(["Waiting for Maya. Ask Maya to open Batonly and press “Accept”. The six words show on both screens then."]);
    expect(w.buttons).toEqual(["cancel"]);
    expect(said({ stage: "waiting_for_peer" }, phone).lines[0]).toBe(
      "Waiting for this iPhone. Ask the person using this iPhone to open Batonly and press “Accept”. The six words show on both screens then.",
    );
    expect(said({ stage: "waiting_for_peer" }, friend).lines[0]).toBe(
      "Waiting for your friend. Ask your friend to open Batonly and press “Accept”. The six words show on both screens then.",
    );
  });

  it("a friend who came in by a link answers on your agent's page with “Check now” (C40, Dee, 16 Dec)", () => {
    const byLink = (c: Partial<ConnectorReverifyCheck>, p = maya) => boxView(check(c), p, false, false, true);
    for (const stage of ["waiting_for_peer", "prompt", "waiting_for_reveal"] as const) {
      expect(byLink({ stage }).lines).toEqual([
        "Waiting for Maya. Ask Maya to open your agent's page and press “Check now”. The six words show on both screens then.",
      ]);
    }
    expect(byLink({ stage: "waiting_for_peer" }, phone).lines[0]).toBe(
      "Waiting for this iPhone. Ask the person using this iPhone to open your agent's page and press “Check now”. The six words show on both screens then.",
    );
    expect(byLink({ stage: "waiting_for_peer" }, friend).lines[0]).toBe(
      "Waiting for your friend. Ask your friend to open your agent's page and press “Check now”. The six words show on both screens then.",
    );
    expect(boxView(null, maya, false, false, true).lines[0]).toContain("open your agent's page and press “Check now”");
    // Dee: these stay as they are for both kinds of friend.
    expect(byLink({ outcome: "timeout" }).lines).toEqual(["Maya didn't accept in time. Nothing was changed."]);
    expect(byLink({ outcome: "declined" }).lines).toEqual(["Maya didn't accept the check. Nothing was changed."]);
    expect(byLink({ stage: "compare", words: ["a", "b", "c", "d", "e", "f"] }).lines).toEqual(
      said({ stage: "compare", words: ["a", "b", "c", "d", "e", "f"] }).lines,
    );
  });

  it("shows the six words only while they are compared, with Yes and No", () => {
    const words = ["apple", "river", "stone", "cloud", "maple", "tiger"];
    const c = said({ stage: "compare", words });
    expect(c.lines).toEqual(["Checking Maya. Read these six words to each other. Are they the same?"]);
    expect(c.words).toEqual(words);
    expect(c.buttons).toEqual(["yes", "no"]);
    expect(said({ stage: "compare", words }, maya, true).lines[0]).toBe("Checking Maya again. Read these six words to each other. Are they the same?");
    expect(said({ stage: "compare", words }, phone).lines[0]).toBe("Checking this iPhone. Read these six words to each other. Are they the same?");
    expect(said({ stage: "compare", words }, friend).lines[0]).toBe("Checking your friend. Read these six words to each other. Are they the same?");
    expect(said({ outcome: "match", words_shown: true }).words).toBeNull();
  });

  it("a match: checked, and 'can pass cards again' only for a paused person", () => {
    expect(said({ outcome: "match", words_shown: true }).lines).toEqual(["Maya is checked. You said the six words were the same."]);
    expect(said({ outcome: "match", words_shown: true }, maya, true, true).lines).toEqual([
      "Maya is checked. You said the six words were the same.",
      "Maya can pass cards again.",
    ]);
    expect(said({ outcome: "match", words_shown: true }, phone, true, true).lines).toEqual([
      "This iPhone is checked. You said the six words were the same.",
      "It can pass cards again.",
    ]);
    expect(said({ outcome: "match", words_shown: true }, friend, true, true).lines).toEqual([
      "Your friend is checked. You said the six words were the same.",
      "Your friend can pass cards again.",
    ]);
    // A match on words this check never showed, or the other side's: not told as checked.
    expect(said({ outcome: "match", words_shown: false }).lines).toEqual([FAILED]);
    expect(said({ outcome: "match", words_shown: true, by_peer: true }).lines).toEqual([FAILED]);
  });

  it("different: who said so, the paused line, Check again and Close", () => {
    const line = "Maya is paused and can pass no cards until a check passes. If it does not pass, press Remove.";
    const owner = said({ outcome: "mismatch", words_shown: true });
    expect(owner.lines).toEqual(["Maya is paused. You said the six words were different.", line]);
    expect(owner.buttons).toEqual(["again", "close"]);
    expect(said({ outcome: "mismatch", by_peer: true }).lines).toEqual(["Maya is paused. Maya said the six words were different.", line]);
    expect(said({ outcome: "mismatch", by_peer: true }, phone).lines).toEqual([
      "This iPhone is paused. The person using it said the six words were different.",
      "This iPhone is paused and can pass no cards until a check passes. If it does not pass, press Remove.",
    ]);
    expect(said({ outcome: "mismatch", by_peer: true }, friend).lines[0]).toBe("A friend is paused. Your friend said the six words were different.");
    expect(said({ outcome: "mismatch" }, phone).lines).toEqual([
      "This iPhone is paused. You said the six words were different.",
      "This iPhone is paused and can pass no cards until a check passes. If it does not pass, press Remove.",
    ]);
    expect(said({ outcome: "mismatch" }, friend).lines).toEqual([
      "Your friend is paused. You said the six words were different.",
      "Your friend is paused and can pass no cards until a check passes. If it does not pass, press Remove.",
    ]);
    expect(pausedLine(maya)).toBe(line);
  });

  it("failed, cut off, timed out, declined", () => {
    expect(said({ outcome: "bad_commitment" })).toMatchObject({ lines: [FAILED], buttons: ["again", "close"] });
    expect(FAILED).toBe("The check failed. Nothing was confirmed.");
    expect(said({ outcome: "incomplete", by_peer: true })).toMatchObject({ lines: [CUT_OFF], buttons: ["again", "close"] });
    expect(CUT_OFF).toBe("The check was cut off before it finished. Nothing was confirmed.");
    expect(said({ outcome: "timeout" }).lines).toEqual(["Maya didn't accept in time. Nothing was changed."]);
    expect(said({ outcome: "timeout" }, phone).lines).toEqual(["The person using this iPhone didn't accept in time. Nothing was changed."]);
    expect(said({ outcome: "timeout" }, friend).lines).toEqual(["Your friend didn't accept in time. Nothing was changed."]);
    expect(said({ outcome: "timeout", words_shown: true }).lines).toEqual([NEITHER_ANSWERED]);
    expect(NEITHER_ANSWERED).toBe("Neither of you answered in time. Nothing was confirmed.");
    expect(said({ outcome: "declined", by_peer: true }).lines).toEqual(["Maya didn't accept the check. Nothing was changed."]);
    expect(said({ outcome: "declined", by_peer: true }, phone).lines).toEqual(["The person using this iPhone didn't accept the check. Nothing was changed."]);
    expect(said({ outcome: "declined", by_peer: true }, friend).lines).toEqual(["Your friend didn't accept the check. Nothing was changed."]);
    // Ends that pause nobody (Dee, 15 Dec; none records the pair unchecked).
    for (const outcome of ["busy", "rate_limited", "stale_key", "out_of_order", "error"]) {
      expect(said({ outcome }), outcome).toMatchObject({ lines: [NOT_NOW], buttons: ["again", "close"] });
    }
    expect(NOT_NOW).toBe("The check couldn't be done just now. Nothing was changed.");
    // An end this app does not know may have paused: never "Nothing was changed".
    expect(said({ outcome: "something_new" }).lines).toEqual([FAILED]);
  });

  it("the owner's own Cancel closes the box; the friend's takes it back as a decline or a cut-off", () => {
    expect(said({ outcome: "cancelled" }).closes).toBe(true);
    expect(said({ outcome: "cancelled", by_peer: true }).lines).toEqual(["Maya didn't accept the check. Nothing was changed."]);
    expect(said({ outcome: "cancelled", by_peer: true, words_shown: true }).lines).toEqual([CUT_OFF]);
  });

  it("the friend's own check of this computer is not this box's", () => {
    expect(said({ side: "responder", stage: "prompt" }).buttons).toEqual(["close"]);
    expect(boxView(null, maya, false, false).buttons).toEqual(["close"]);
  });
});

const row = (r: Partial<PersonRow>): PersonRow => ({ peer: "dev1", paired_at: "2026-12-13T10:00:00Z", ...r });

describe("the person's page (C49 part 4b)", () => {
  it("the grey line: the bare kind only beside a typed name", () => {
    expect(greyLine(row({ typed_name: "Maya", kind: "iphone" }))).toBe("iPhone · Joined on 13 Dec");
    expect(greyLine(row({ kind: "iphone" }))).toBe("Joined on 13 Dec");
    expect(greyLine(row({ typed_name: "Maya" }))).toBe("Joined on 13 Dec");
    expect(bareKind("android_phone")).toBe("Android phone");
    expect(bareKind("toaster")).toBeNull();
    // Dee's form, three letters, never "Sept".
    expect(greyLine(row({ paired_at: "2026-09-13T10:00:00Z" }))).toBe("Joined on 13 Sep");
  });

  it("the limits are the code's (60 min, US$0.50, two at once, 90 days from admission)", () => {
    expect(LIMIT_LINES).toEqual([
      "Each card can run for up to 60 minutes.",
      "Each card can cost you up to US$0.50.",
      "Two cards at a time.",
      "Access ends 90 days after joining.",
    ]);
    const rs = readFileSync(new URL("../../../../crates/batonly-connector/src/daemon/invite_admit.rs", import.meta.url), "utf8");
    expect(rs).toMatch(/ADMISSION_WALL_CLOCK_S: u64 = 3600;|ADMISSION_WALL_CLOCK_S: u64 = 3_600;/);
    expect(rs).toMatch(/ADMISSION_CONCURRENT: \w+ = 2;/);
  });

  it("the six-word row: not checked, checked, paused by cause", () => {
    expect(checkRow(row({}))).toEqual({ text: "Not checked", action: "check", under: NOT_CHECKED_HELP });
    expect(NOT_CHECKED_HELP).toBe("You read six words to each other, to make sure it's really the person you invited.");
    expect(checkRow(row({ safety_code_verified: true, checked_at: "2026-12-14T09:00:00Z" }))).toEqual({
      text: "Checked with six words on 14 Dec",
      action: null,
      under: "",
    });
    const line = "Maya is paused and can pass no cards until a check passes. If it does not pass, press Remove.";
    const paused = (s: string, r: Partial<PersonRow> = { typed_name: "Maya" }) => checkRow(row({ ...r, paused: { said: s, at: "2026-12-15T08:00:00Z" } }));
    expect(paused("owner")).toEqual({ text: "You said the six words were different on 15 Dec", action: "check_again", under: line });
    expect(paused("friend")?.text).toBe("Maya said the six words were different on 15 Dec");
    expect(paused("friend", { kind: "iphone" })?.text).toBe("The other side said the six words were different on 15 Dec");
    expect(paused("failed")?.text).toBe("The six-word check failed on 15 Dec");
    expect(paused("cut_off")?.text).toBe("The six-word check was cut off on 15 Dec");
    expect(paused("changed")).toEqual({ text: "Maya's device changed on 15 Dec", action: "check", under: line });
    expect(paused("changed", { kind: "iphone" })?.text).toBe("This iPhone changed on 15 Dec");
    expect(paused("changed", {})?.text).toBe("Your friend's device changed on 15 Dec");
    expect(paused("owner", {})?.under).toBe("Your friend is paused and can pass no cards until a check passes. If it does not pass, press Remove.");
  });

  it("a friend who joined in a browser has no six-word row", () => {
    expect(checkRow(row({ joined_by_link: true }))).toBeNull();
    expect(checkRow(row({ joined_by_link: true, browser_check: false }))).toBeNull();
    expect(noCheckInBrowser({ joined_by_link: true })).toBe(true);
    expect(noCheckInBrowser({})).toBe(false);
  });

  it("with the check offered in a browser (C40, never in the beta), a browser friend has the row anyone has", () => {
    const r = { typed_name: "Maya", joined_by_link: true, browser_check: true };
    expect(noCheckInBrowser(r)).toBe(false);
    expect(checkRow(row(r))).toEqual(checkRow(row({ typed_name: "Maya" })));
    const paused = { said: "friend", at: "2026-12-15T08:00:00Z" };
    expect(checkRow(row({ ...r, paused }))).toEqual(checkRow(row({ typed_name: "Maya", paused })));
    expect(checkRow(row({ ...r, paused }))?.text).not.toContain("browser");
    // `browser_check` alone, on an app friend, changes nothing.
    expect(checkRow(row({ typed_name: "Maya", browser_check: true }))).toEqual(checkRow(row({ typed_name: "Maya" })));
  });
});

describe("Dee's open forms (the Steerer: this fails while any is empty)", () => {
  it("every OPEN_ form has its words", () => {
    const empty = Object.entries(OPEN_WORDS)
      .filter(([, w]) => w === "")
      .map(([k]) => k);
    expect(empty, `waiting on Dee: ${empty.join(", ")}`).toEqual([]);
  });
});
