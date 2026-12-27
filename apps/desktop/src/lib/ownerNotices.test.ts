import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { CARD_STOPPED, CHECK_AGAIN, CHECK_WITH_SIX_WORDS, LEFT_NO_NAME, NAME_EMPTY, NAME_HIDDEN, SWAP_OUT, nameProblem, clockTime, noticeView, readNotices, swapStopped, type NoticeRow } from "./ownerNotices";

const row = (r: Partial<NoticeRow>): NoticeRow => ({ notice: "n1", what: "joined", peer: "dev1", ...r });
const text = (r: Partial<NoticeRow>) => {
  const v = noticeView(row(r));
  return v ? [v.title, ...v.lines].filter((x) => x !== null).join(" ") : null;
};

describe("the owner's notices (C49 part 3): Dee's words, each name form", () => {
  it("joined: with the time the link was copied, and without it", () => {
    const at = "2026-12-15T06:05:00Z";
    const t = clockTime(at);
    expect(t).toMatch(/^\d\d:\d\d$/);
    expect(text({ kind: "iphone", copied_at: at })).toBe(`An iPhone joined. With the link you copied at ${t}.`);
    expect(text({ kind: "iphone" })).toBe("An iPhone joined.");
    expect(text({})).toBe("A friend joined.");
    expect(text({ name: "Maya", kind: "iphone" })).toBe("Maya joined.");
    expect(noticeView(row({}))?.actions).toEqual(["add_name", "remove"]);
  });

  it("the swap has its own title, and the kind's own last sentence", () => {
    expect(text({ what: "replaced", kind: "iphone", out_passed: 0 })).toBe(
      "The link moved to an iPhone. It was opened on another device first, and that device is out now. If the iPhone isn't who you sent the link to, remove it. Removing it ends the link too.",
    );
    expect(text({ what: "replaced", kind: "mac", out_passed: 2 })).toBe(
      "The link moved to a Mac. It was opened on another device first, and that device is out now. 2 cards it had passed were stopped. If the Mac isn't who you sent the link to, remove it. Removing it ends the link too.",
    );
    expect(text({ what: "replaced", out_passed: 1 })).toBe(
      "The link moved to another device. It was opened on another device first, and that device is out now. 1 card it had passed was stopped. If you don't know who has it now, remove it. Removing it ends the link too.",
    );
    // A typed name is not the swap's: only the kind of the device now in.
    expect(text({ what: "replaced", name: "Maya", kind: "iphone" })).toContain("The link moved to an iPhone.");
    expect(noticeView(row({ what: "replaced" }))?.actions).toEqual(["remove"]);
  });

  it("the swap's sentences are the ones batonly_core::invite::words keeps", () => {
    const rs = readFileSync(new URL("../../../../crates/batonly-core/src/invite.rs", import.meta.url), "utf8");
    expect(rs).toContain(`pub const SWAP_OUT: &str = "${SWAP_OUT}";`);
    expect(rs).toContain(`1 => Some("${swapStopped(1)}".to_owned())`);
    expect(rs).toContain('n => Some(format!("{n} cards it had passed were stopped."))');
    expect(swapStopped(0)).toBeNull();
    expect(swapStopped(null)).toBeNull();
  });

  it("a used link: who it let in, and only Remove", () => {
    const first = "Someone tried a link that's already been used.";
    expect(text({ what: "link_used", name: "Maya", kind: "windows" })).toBe(
      `${first} It let in Maya. If that isn't who you sent it to, remove Maya.`,
    );
    expect(text({ what: "link_used", kind: "windows" })).toBe(
      `${first} It let in a Windows computer. If that isn't who you sent it to, remove it.`,
    );
    expect(text({ what: "link_used" })).toBe(`${first} It let in a friend. If that isn't who you sent it to, remove them.`);
    expect(noticeView(row({ what: "link_used" }))?.actions).toEqual(["remove"]);
    // The holder was removed meanwhile: nobody to name or remove.
    const gone = noticeView(row({ what: "link_used", peer: undefined }));
    expect(gone?.lines).toEqual([first]);
    expect(gone?.actions).toEqual([]);
  });

  it("left: quiet, no button, and the stopped card only when one was", () => {
    expect(text({ what: "left", name: "Maya" })).toBe("Maya left. Maya needs a new link from you to come back.");
    expect(text({ what: "left", kind: "iphone" })).toBe("An iPhone left. It needs a new link from you to come back.");
    expect(text({ what: "left", kind: "iphone", stopped: true })).toBe(
      `An iPhone left. It needs a new link from you to come back. ${CARD_STOPPED}`,
    );
    expect(CARD_STOPPED).toBe("The card your agent was working on was stopped.");
    expect(noticeView(row({ what: "left" }))?.actions).toEqual([]);
    expect(text({ what: "left" })).toBe("A friend left. They need a new link from you to come back.");
    expect(LEFT_NO_NAME).toBe("A friend left. They need a new link from you to come back.");
    expect(text({ what: "left", stopped: true })).toBe(`${LEFT_NO_NAME} ${CARD_STOPPED}`);
  });

  it("out after a key change this computer could not take on", () => {
    expect(text({ what: "key_changed", name: "Maya" })).toBe(
      "Maya is out. Maya's device changed in a way Batonly couldn't check. Maya needs a new link from you to come back.",
    );
    expect(text({ what: "key_changed", kind: "iphone" })).toBe(
      "An iPhone is out. It changed in a way Batonly couldn't check, and needs a new link from you to come back.",
    );
    expect(text({ what: "key_changed" })).toBe(
      "A friend is out. Their device changed in a way Batonly couldn't check. They need a new link from you to come back.",
    );
    expect(text({ what: "key_changed", stopped: true })).toContain(CARD_STOPPED);
  });

  it("paused, by cause and name form", () => {
    const p = (said: string, r: Partial<NoticeRow> = {}) => text({ what: "paused", said, ...r });
    expect(p("friend", { name: "Maya" })).toBe("Maya is paused. Maya said the six words were different.");
    expect(p("friend", { kind: "iphone" })).toBe("An iPhone is paused. The person using it said the six words were different.");
    expect(p("friend")).toBe("A friend is paused. Your friend said the six words were different.");
    expect(p("failed", { name: "Maya" })).toBe("Maya is paused. The six-word check failed.");
    expect(p("failed", { kind: "iphone" })).toBe("An iPhone is paused. The six-word check failed.");
    expect(p("failed")).toBe("A friend is paused. The six-word check failed.");
    expect(p("cut_off", { name: "Maya" })).toBe("Maya is paused. The six-word check was cut off.");
    expect(p("cut_off", { kind: "iphone" })).toBe("An iPhone is paused. The six-word check was cut off.");
    expect(p("cut_off")).toBe("A friend is paused. The six-word check was cut off.");
    expect(p("changed", { name: "Maya" })).toBe(
      "Maya is paused. Maya's device changed, so Batonly needs a six-word check before it takes Maya's cards.",
    );
    expect(p("changed", { kind: "iphone" })).toBe(
      "An iPhone is paused. It changed, so Batonly needs a six-word check before it takes its cards.",
    );
    expect(p("changed")).toBe(
      "A friend is paused. Their device changed, so Batonly needs a six-word check before it takes their cards.",
    );
    // Part 4b: each opens the six-word box; after a key move it is "Check with six words" (maybe never checked).
    for (const said of ["friend", "failed", "cut_off"]) expect(noticeView(row({ what: "paused", said }))?.actions).toEqual(["six_words_again"]);
    expect(noticeView(row({ what: "paused", said: "changed" }))?.actions).toEqual(["six_words"]);
    expect(CHECK_AGAIN).toBe("Check again");
    expect(CHECK_WITH_SIX_WORDS).toBe("Check with six words");
    // A cause this app does not know is not said wrong.
    expect(noticeView(row({ what: "paused", said: "owner" }))).toBeNull();
  });

  it("never shows a device code or a name the device gave", () => {
    const all = readNotices({
      notices: ["joined", "replaced", "link_used", "key_changed", "paused"].map((what, i) =>
        row({ notice: `n${i}`, what, peer: "ZmFrZWRldmljZWlk", kind: "iphone", said: "failed" }),
      ),
    });
    expect(all).toHaveLength(5);
    for (const v of all) expect([v.title, ...v.lines].join(" ")).not.toContain("ZmFrZWRldmljZWlk");
  });

  it("Add name: the owner's name box's rules", () => {
    expect(nameProblem("   ")).toBe(NAME_EMPTY);
    expect(NAME_EMPTY).toBe("Type a name first.");
    expect(nameProblem("Ma\u200Bya")).toBe(NAME_HIDDEN);
    expect(nameProblem("Ma\u202Eya")).toBe(NAME_HIDDEN);
    expect(NAME_HIDDEN).toBe("This name has hidden characters. Type it again by hand.");
    expect(nameProblem(" Maya ")).toBeNull();
    expect(nameProblem("Zoë")).toBeNull();
  });

  it("a typed name changes only the name in the words, never the notice, its actions or whom they act on", () => {
    for (const what of ["joined", "link_used", "left", "key_changed", "paused"]) {
      const plain = noticeView(row({ what, kind: "iphone", said: "failed" }))!;
      const named = noticeView(row({ what, kind: "iphone", said: "failed", name: "Maya" }))!;
      expect([named.id, named.peer, named.actions], what).toEqual([plain.id, plain.peer, plain.actions]);
      expect(named.lines.join(" "), what).toContain("Maya");
    }
    // The swap names only the kind of the device now in: a typed name never changes it.
    expect(noticeView(row({ what: "replaced", kind: "iphone", name: "Maya" }))).toEqual(
      noticeView(row({ what: "replaced", kind: "iphone" })),
    );
  });

  it("reads the list defensively", () => {
    expect(readNotices(null)).toEqual([]);
    expect(readNotices({ notices: "x" })).toEqual([]);
    expect(readNotices({ notices: [null, 3, { what: "joined" }, row({ what: "unknown" })] })).toEqual([]);
  });
});
