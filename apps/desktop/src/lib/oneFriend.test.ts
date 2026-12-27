// C17 (#1418): what a press of "Copy invite link" shows first, and the Windows box's words.
import { describe, expect, it } from "vitest";
import { ONE_FRIEND_LINE, atCopyInvite, diskLowNotice, spaceToFree, windowsLentBox, windowsLentNotice, type CopyInviteFacts } from "./oneFriend";

const facts = (over: Partial<CopyInviteFacts>): CopyInviteFacts => ({
  runtime: "openclaw",
  windows: false,
  keySaved: false,
  someoneHasAccess: false,
  ...over,
});

describe("one friend at a time (C17)", () => {
  it("this issue's sentence is Dee's, exactly, and the last line of OpenClaw's key box", () => {
    expect(ONE_FRIEND_LINE).toBe("Without a key, your agent serves one friend at a time.");
  });

  it("OpenClaw with no key: the first friend's link is copied at once; with a person in, the key box comes first", () => {
    expect(atCopyInvite(facts({}))).toEqual({ show: "copy" });
    expect(atCopyInvite(facts({ someoneHasAccess: true }))).toEqual({ show: "key_box", runtime: "openclaw" });
    // Every press, until a key is saved (Dee, 13 Dec): the answer does not remember a "Not now".
    expect(atCopyInvite(facts({ someoneHasAccess: true }))).toEqual({ show: "key_box", runtime: "openclaw" });
    expect(atCopyInvite(facts({ someoneHasAccess: true, keySaved: true }))).toEqual({ show: "copy" });
  });

  it("the first friend removed: the link is copied at once, with no box", () => {
    expect(atCopyInvite(facts({ someoneHasAccess: false }))).toEqual({ show: "copy" });
  });

  it("Hermes: the key box before the first link; after a key, every link at once", () => {
    for (const someoneHasAccess of [false, true]) {
      expect(atCopyInvite(facts({ runtime: "hermes", someoneHasAccess }))).toEqual({ show: "key_box", runtime: "hermes" });
      expect(atCopyInvite(facts({ runtime: "hermes", someoneHasAccess, keySaved: true }))).toEqual({ show: "copy" });
    }
  });

  it("Windows: never the OpenClaw key box; with a person in, the Windows box, key or no key, for both programs", () => {
    for (const runtime of ["openclaw", "hermes"] as const) {
      for (const keySaved of [false, true]) {
        const got = atCopyInvite(facts({ runtime, windows: true, keySaved, someoneHasAccess: true }));
        if (runtime === "hermes" && !keySaved) expect(got).toEqual({ show: "key_box", runtime: "hermes" });
        else expect(got).toEqual({ show: "windows_lent" });
        expect(got).not.toEqual({ show: "key_box", runtime: "openclaw" });
      }
    }
    expect(atCopyInvite(facts({ windows: true }))).toEqual({ show: "copy" });
  });

  it("the Windows box: Dee's title, one line naming who has access, and one OK", () => {
    const lead = "On Windows, your agent serves one friend at a time for now. To lend it to someone else, remove";
    expect(windowsLentBox({ typedName: "Maya", kind: "iphone" })).toEqual({
      title: "Your agent is already lent",
      lines: [`${lead} Maya first.`],
      close: "OK",
    });
    expect(windowsLentBox({ kind: "iphone" }).lines).toEqual([`${lead} the iPhone first.`]);
    expect(windowsLentBox(null).lines).toEqual([`${lead} your friend first.`]);
    expect(windowsLentBox({ kind: "toaster" }).lines).toEqual([`${lead} your friend first.`]);
  });

  it("the Windows notice: who could not join by kind, who has access by name, kind or neither", () => {
    const tail = "On Windows it serves one friend at a time for now.";
    expect(windowsLentNotice("iphone", { typedName: "Maya", kind: "mac" })).toBe(
      `An iPhone couldn't join, because your agent is lent to Maya. ${tail}`,
    );
    expect(windowsLentNotice("iphone", { kind: "iphone" })).toBe(`An iPhone couldn't join, because your agent is lent to an iPhone. ${tail}`);
    expect(windowsLentNotice("mac", null)).toBe(`A Mac couldn't join, because your agent is lent to a friend. ${tail}`);
    expect(windowsLentNotice(null, null)).toBe(`A friend couldn't join, because your agent is lent to a friend. ${tail}`);
  });

  it("the size to free: rounded up to a whole or half GB, and under 1 GB about 500 MB", () => {
    expect(spaceToFree(1)).toBe("about 500 MB");
    expect(spaceToFree(512)).toBe("about 500 MB");
    expect(spaceToFree(513)).toBe("about 1 GB");
    expect(spaceToFree(1024)).toBe("about 1 GB");
    expect(spaceToFree(1025)).toBe("about 1.5 GB");
    expect(spaceToFree(1948)).toBe("about 2 GB");
    expect(spaceToFree(2049)).toBe("about 2.5 GB");
  });

  it("too little space: the joining waits; Mac, Windows with its drive, and the kind or a friend", () => {
    expect(diskLowNotice("iphone", 1948, "windows", "C:")).toBe(
      "An iPhone is waiting to get in, because this computer is short of free space. Free up about 2 GB on drive C:, then check again.",
    );
    expect(diskLowNotice("iphone", 1948, "mac", null)).toBe(
      "An iPhone is waiting to get in, because this Mac is short of free space. Free up about 2 GB, then check again.",
    );
    expect(diskLowNotice(null, 300, "mac", null)).toBe(
      "A friend is waiting to get in, because this Mac is short of free space. Free up about 500 MB, then check again.",
    );
    // It never says what the space is for.
    for (const os of ["mac", "windows", "other"]) expect(diskLowNotice("iphone", 2000, os, "C:")).not.toMatch(/copy/i);
  });
});
