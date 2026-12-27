// C49 part 4c (#1450, Dee, 15 Dec): a paused friend who joined in a browser, where no six-word check is possible yet.
// The line shows only for a paused person with `joined_by_link` (no path pauses a browser friend today: a browser
// never moves its device key), and offers "Remove" only, never "Check again" or "Check with six words".
import { describe, expect, it } from "vitest";
import { noticeView, readNotices } from "./ownerNotices";
import { browserPaused, checkRow, type PersonRow } from "./personCheck";
import { personName } from "./personName";

const MAYA =
  "Maya is paused. A six-word check isn't possible in a browser yet, so Maya needs a new link from you. Remove Maya, then copy a new link.";
const IPHONE =
  "An iPhone is paused. A six-word check isn't possible in a browser yet, so the person using it needs a new link from you. Remove this iPhone, then copy a new link.";
const FRIEND =
  "A friend is paused. A six-word check isn't possible in a browser yet, so your friend needs a new link from you. Remove them, then copy a new link.";

describe("the paused browser friend's line", () => {
  it("is Dee's, with a typed name, a kind, or neither", () => {
    expect(browserPaused(personName({ typedName: "Maya", kind: "iphone" }))).toBe(MAYA);
    expect(browserPaused(personName({ kind: "iphone" }))).toBe(IPHONE);
    expect(browserPaused(personName({ kind: "windows" }))).toBe(
      "A Windows computer is paused. A six-word check isn't possible in a browser yet, so the person using it needs a new link from you. Remove this Windows computer, then copy a new link.",
    );
    expect(browserPaused(personName({}))).toBe(FRIEND);
  });

  it("the page: the line, with no action, only for a paused browser friend", () => {
    const base: PersonRow = { peer: "dev1", typed_name: "Maya", paired_at: "2026-12-13T10:00:00Z", joined_by_link: true };
    expect(checkRow(base)).toBeNull();
    for (const said of ["changed", "friend", "failed", "cut_off", "owner"]) {
      expect(checkRow({ ...base, paused: { said, at: "2026-12-15T10:00:00Z" } })).toEqual({ text: MAYA, action: null, under: "" });
    }
    // A friend in the Batonly app keeps the six-word row and its check.
    const app = checkRow({ ...base, joined_by_link: false, paused: { said: "changed", at: "2026-12-15T10:00:00Z" } });
    expect(app?.action).toBe("check");
    expect(app?.text).not.toContain("browser");
  });

  it("the notice: the line and Remove only, for a browser friend; Check with six words for an app friend", () => {
    const row = { notice: "n1", what: "paused", said: "changed", peer: "dev1", kind: "iphone", at: "2026-12-15T10:00:00Z" };
    expect(noticeView(row, true)).toEqual({ id: "n1", title: null, lines: [IPHONE], actions: ["remove"], peer: "dev1" });
    expect(noticeView(row)?.actions).toEqual(["six_words"]);
    const list = { notices: [row, { ...row, notice: "n2", peer: "dev2" }] };
    const views = readNotices(list, new Set(["dev2"]));
    expect(views.map((v) => v.actions)).toEqual([["six_words"], ["remove"]]);
    expect(views[1]?.lines).toEqual([IPHONE]);
  });

  it("only a paused notice changes: a browser friend's other notices stay as they are", () => {
    const joined = { notice: "j1", what: "joined", peer: "dev1", kind: "iphone" };
    expect(noticeView(joined, true)).toEqual(noticeView(joined));
  });
});
