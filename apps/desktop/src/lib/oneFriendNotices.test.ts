// C17 (#1418): the owner's notices for a person who could not join, in Dee's words (13 Dec), from `notices.list`.
import { describe, expect, it } from "vitest";
import { ADD_AI_KEY, COPY_INVITE_LINK } from "./oneFriend";
import { noticeView, readNotices, type NoticeRow } from "./ownerNotices";

const row = (r: Partial<NoticeRow>): NoticeRow => ({ notice: "wait.r1.1", what: "lent", because: "key", kind: "iphone", ...r });
const lines = (r: Partial<NoticeRow>) => noticeView(row(r))?.lines ?? null;

describe("one friend at a time: the owner's notices (C17)", () => {
  it("lent, with no key: the kind of device, the sentence, and one action", () => {
    expect(lines({})).toEqual([
      "An iPhone couldn't join. Your agent serves one friend at a time. Add an AI key to let a second friend in.",
    ]);
    expect(lines({ kind: "android_phone" })?.[0]).toMatch(/^An Android phone couldn't join\. /);
    expect(lines({ kind: "mac" })?.[0]).toMatch(/^A Mac couldn't join\. /);
    const v = noticeView(row({}));
    expect(v?.actions).toEqual(["add_ai_key"]);
    expect(v?.peer).toBeNull();
  });

  it("never a device and never a typed name: only the kind", () => {
    const v = noticeView(row({ peer: "dev1", name: "Maya" }));
    expect(v?.lines[0]).toMatch(/^An iPhone couldn't join\./);
    expect(v?.peer).toBeNull();
    // A kind this app does not know is not said wrong.
    expect(noticeView(row({ kind: "toaster" }))).toBeNull();
    expect(noticeView(row({ kind: null }))).toBeNull();
  });

  it("after a key: the person can open the link again, or it ran out", () => {
    expect(lines({ lifted: "can_join" })).toEqual(["A second friend can join now. Ask them to open the link again."]);
    expect(lines({ lifted: "link_ran_out" })).toEqual([
      "A second friend can join now. Their link has run out, so send them a new one.",
    ]);
    expect(noticeView(row({ lifted: "can_join" }))?.actions).toEqual([]);
    // "Copy invite link" comes with the press itself (C44 part 2); its words are kept for it.
    expect(COPY_INVITE_LINK).toBe("Copy invite link");
    expect(ADD_AI_KEY).toBe("Add an AI key");
    expect(noticeView(row({ lifted: "link_ran_out" }))?.actions).toEqual([]);
    expect(noticeView(row({ lifted: "later" }))).toBeNull();
  });

  it("Windows: who it is lent to, and no action; can_join only after the first person was removed", () => {
    expect(lines({ because: "windows", lent_to: "dev1", lent_to_name: "Maya", lent_to_kind: "mac" })).toEqual([
      "An iPhone couldn't join, because your agent is lent to Maya. On Windows it serves one friend at a time for now.",
    ]);
    expect(lines({ because: "windows" })?.[0]).toContain("is lent to a friend.");
    expect(noticeView(row({ because: "windows" }))?.actions).toEqual([]);
    expect(lines({ because: "windows", lifted: "can_join" })).toEqual(["A second friend can join now. Ask them to open the link again."]);
    expect(noticeView(row({ because: "other" }))).toBeNull();
  });

  it("too little space: the joining waits, with Check again; no figure, no notice", () => {
    const d = (r: Partial<NoticeRow>) => noticeView(row({ what: "disk_low", because: null, ...r }));
    expect(d({ need_mb: 1948, os: "mac" })?.lines).toEqual([
      "An iPhone is waiting to get in, because this Mac is short of free space. Free up about 2 GB, then check again.",
    ]);
    expect(d({ need_mb: 1948, os: "windows", drive: "C:" })?.lines[0]).toContain("Free up about 2 GB on drive C:, then check again.");
    expect(d({ need_mb: 1948, os: "mac" })?.actions).toEqual(["check_again"]);
    expect(d({ need_mb: 1948, os: "mac" })?.peer).toBeNull();
    expect(d({ need_mb: 1948, os: "windows", drive: "C:" })?.lines).toEqual([
      "An iPhone is waiting to get in, because this computer is short of free space. Free up about 2 GB on drive C:, then check again.",
    ]);
    // The person is not in yet, so has no name: never a typed name or a device, even if a row carried one.
    expect(d({ need_mb: 1948, os: "mac", peer: "dev1", name: "Maya" })?.lines[0]).toMatch(/^An iPhone is waiting to get in, /);
    expect(d({ need_mb: 1948, os: "mac", peer: "dev1", name: "Maya" })?.peer).toBeNull();
    expect(d({ need_mb: 1948, os: "mac", kind: null })?.lines).toEqual([
      "A friend is waiting to get in, because this Mac is short of free space. Free up about 2 GB, then check again.",
    ]);
    expect(d({})).toBeNull();
    expect(readNotices({ notices: [row({ what: "disk_low", need_mb: 100, os: "mac" })] })).toHaveLength(1);
  });
});
