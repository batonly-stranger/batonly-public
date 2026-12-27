// C16 part 4 (#1417): the owner's notices about friends' cards, from the connector's status warnings.
import { describe, expect, it } from "vitest";
import { KEY_CAUSES, ROUTE_UNSET_NOTICE, friendsNotices } from "./friendsNotice";

const key = (cause: string) => ({ warnings: [{ code: "friends_key_failed", params: { cause, status: 402 } }] });

describe("the owner's notices about friends' cards (C16 part 4)", () => {
  it("each cause of a refused key has Dee's notice and one action", () => {
    expect(friendsNotices(key("no_credit"))).toEqual([
      {
        id: "friends_key_failed:no_credit",
        text: "You have no OpenRouter credit. Friends' cards come back not done until you add some.",
        button: "Add credit",
        action: { kind: "page", page: "credits" },
      },
    ]);
    expect(friendsNotices(key("limit"))[0]).toMatchObject({
      text: "The spending limit on your OpenRouter key is reached. Friends' cards come back not done until you raise it.",
      button: "Raise the limit",
      action: { kind: "page", page: "keys" },
    });
    expect(friendsNotices(key("revoked"))[0]).toMatchObject({
      text: "OpenRouter no longer accepts your key. Friends' cards come back not done until you add a new one.",
      button: "Add a new key",
      action: { kind: "change_key" },
    });
    expect(friendsNotices(key("unnamed"))[0]).toMatchObject({
      text: "Your OpenRouter key can't spend any more. Friends' cards come back not done until you add credit or raise the key's limit.",
      button: "Open OpenRouter",
      action: { kind: "page", page: "openrouter" },
    });
    for (const c of KEY_CAUSES) expect(friendsNotices(key(c))).toHaveLength(1);
  });

  it("the price list has Dee's notice with \"Check again\"", () => {
    expect(ROUTE_UNSET_NOTICE).toEqual({
      text: "Batonly couldn't check what AI models cost, so friends' cards come back not done until it can.",
      button: "Check again",
      action: { kind: "check_again" },
    });
    expect(friendsNotices({ warnings: [{ code: "friends_route_unset", params: {} }] })[0]?.id).toBe("friends_route_unset");
  });

  it("both show, in the connector's order; nothing else shows", () => {
    const both = { warnings: [{ code: "starter_key_failed", params: { status: 401 } }, { code: "friends_route_unset" }, key("limit").warnings[0]] };
    expect(friendsNotices(both).map((n) => n.id)).toEqual(["friends_route_unset", "friends_key_failed:limit"]);
    for (const s of [null, undefined, {}, { warnings: "x" }, key("toString"), key("other"), { warnings: [null, 3] }])
      expect(friendsNotices(s)).toEqual([]);
  });
});
