// C53 (#1454): Dee's words for "Use a friend's agent", word for word, with and without a name.
import { describe, expect, it } from "vitest";
import { boxName, endingOf, removeBox, removeLink, UNDER_FIELD, UNFINISHED } from "./friendsAgentWords";

describe("Dee's words", () => {
  it("Remove (C97 #1812): the link, with and without a name, by the one name rule", () => {
    expect(removeLink({ name: "Sam", joined_by_link: true })).toBe("Remove Sam's agent…");
    expect(removeLink({ name: "Sam", joined_by_link: false })).toBe("Remove your friend's agent…");
    expect(removeLink({ name: null, joined_by_link: true })).toBe("Remove your friend's agent…");
    expect(UNFINISHED).toBe(
      "Your cards aren't fully gone from this computer yet. A piece may be open in another program. Close it, then press “Finish removing”.",
    );
  });

  it("the lines under the field", () => {
    expect(UNDER_FIELD["invite.not_a_link"]).toBe(
      "That isn't an invite link. Copy the whole link your friend sent and paste it here.",
    );
    expect(UNDER_FIELD["invite.own_link"]).toBe(
      "That is a link you made on this computer. It is for a friend and doesn't open here.",
    );
    expect(UNDER_FIELD["invite.other_relay"]).toContain("different Batonly service");
    expect(UNDER_FIELD["invite.own_unknown"]).toMatch(/^Batonly can't open this link yet\./);
  });

  it("link_used and used_up: the app's sentence and \"Paste another link\"", () => {
    expect(endingOf("invite.link_used", "Sam")).toEqual({
      text: "This link has already let someone in. If that was you in a browser, your cards are there. Keep using it there, or ask Sam for a new link to use in this app.",
      pasteAnother: true,
    });
    expect(endingOf("invite.used_up", null)).toEqual({
      text: "This link no longer works. Ask your friend for a new one.",
      pasteAnother: true,
    });
  });

  it("the other endings are the page's own, and the browser's own are never shown", () => {
    expect(endingOf("invite.replaced", "Sam")).toEqual({
      title: "This link was opened on another device",
      button: "Use it here",
      pasteAnother: false,
    });
    expect(endingOf("invite.link_expired", null)).toEqual({
      title: "This link has run out",
      text: "Ask your friend for a new one.",
      pasteAnother: false,
    });
    expect(endingOf("no_link", null)).toBeNull();
    expect(endingOf("link.bad", null)).toBeNull();
    expect(endingOf("something.else", null)).toBeNull();
  });

  it("the name rule: a name shows only when it came with an invite link the person opened, never for an own device", () => {
    expect(boxName({ name: "Sam", joined_by_link: true })).toBe("Sam");
    expect(boxName({ name: "Sam", joined_by_link: false })).toBeNull();
    expect(boxName({ name: "Sam" })).toBeNull();
    expect(boxName({ name: "Sam", joined_by_link: true, own_device: true })).toBeNull();
  });

  it("a friend's agent, with and without a name, told or not (Dee, 16 Dec, word for word)", () => {
    expect(removeBox({ name: "Sam", joined_by_link: false })).toEqual({
      title: "Remove your friend's agent?",
      text: "Your friend's side is told, the agent takes no more cards from you, and your open cards with it end. To use the agent again, you need a new link from your friend. Your cards with it are removed from this computer.",
      afterwards: "Your friend's agent is removed, and your cards with it are gone from this computer.",
    });
    expect(removeBox({ name: "Sam", joined_by_link: true })).toEqual({
      title: "Remove Sam's agent?",
      text: "Sam's side is told, the agent takes no more cards from you, and your open cards with it end. To use the agent again, you need a new link from Sam. Your cards with it are removed from this computer.",
      afterwards: "Sam's agent is removed, and your cards with it are gone from this computer.",
    });
    expect(removeBox({ key_invalid: true }).text).toBe(
      "This computer forgets it. Your friend's side isn't told and may still list you, so ask your friend to remove you too. To use the agent again, you need a new link from your friend. Your cards with it are removed from this computer.",
    );
    expect(removeBox({ name: "Sam", joined_by_link: true, key_invalid: true }).text).toBe(
      "This computer forgets it. Sam's side isn't told and may still list you, so ask Sam to remove you too. To use the agent again, you need a new link from Sam. Your cards with it are removed from this computer.",
    );
  });

  it("an own device: its own form, never a name, whatever the flag says", () => {
    expect(removeBox({ name: "Sam", joined_by_link: true, own_device: true })).toEqual({
      title: "Remove this device?",
      text: "The other device is told, and this computer sends it nothing more. If that device also uses this computer's agent, that stays until you remove it on “My agent”. What this computer sent it and got back is removed from this computer.",
      afterwards: "The device is removed, and what this computer sent it and got back is gone from this computer.",
    });
    expect(removeBox({ own_device: true, key_invalid: true }).text).toBe(
      "This computer forgets it. The other device isn't told and may still list this computer, so remove this computer there too. If that device also uses this computer's agent, that stays until you remove it on “My agent”. What this computer sent it and got back is removed from this computer.",
    );
  });
});
