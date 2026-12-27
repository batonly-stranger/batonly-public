import { describe, expect, it } from "vitest";
import { LOOKUPS_ON_QUESTION, LOOKUPS_PAUSED_LINE, lookupsPausedLine } from "./lookupWords";

describe("the lookup switch's words (C27, Dee 15 Dec)", () => {
  it("shows the paused line only while the switch is on and lookups are paused", () => {
    expect(lookupsPausedLine({ on: true, paused: "vpn" })).toBe(
      "Paused while your VPN carries all of this computer's traffic. To use lookups, turn on split tunneling in your VPN, or turn the VPN off.",
    );
    expect(lookupsPausedLine({ on: true, paused: "offline" })).toBe("Paused while this computer is offline.");
    expect(lookupsPausedLine({ on: true, paused: "cannot_check" })).toBe(
      "Paused because Batonly can't check where web pages lead on this network right now. It tries again by itself.",
    );
    for (const off of [
      { on: false, paused: "vpn" },
      { on: "true", paused: "vpn" },
      { on: true, paused: null },
      { on: true, paused: "" },
      { on: true },
      null,
      undefined,
    ]) {
      expect(lookupsPausedLine(off)).toBeNull();
    }
  });

  it("reads a code it does not know as the 'any other cause' line, never as a key of the object", () => {
    expect(lookupsPausedLine({ on: true, paused: "a_later_code" })).toBe(LOOKUPS_PAUSED_LINE.cannot_check);
    expect(lookupsPausedLine({ on: true, paused: "toString" })).toBe(LOOKUPS_PAUSED_LINE.cannot_check);
    expect(lookupsPausedLine({ on: true, paused: "__proto__" })).toBe(LOOKUPS_PAUSED_LINE.cannot_check);
  });

  it("asks before lookups go on again, in both versions", () => {
    expect(LOOKUPS_ON_QUESTION.withoutSearch).toEqual({
      question: "Let friends' cards open web pages?",
      text: "Your agent will open public web pages when a friend's card needs them. Batonly refuses addresses on this computer and your home network.",
      turnOn: "Turn on",
      cancel: "Cancel",
    });
    expect(LOOKUPS_ON_QUESTION.withSearch).toEqual({
      question: "Let friends' cards look things up online?",
      text: "Your agent will search the web and open public pages when a friend's card needs them. Batonly refuses addresses on this computer and your home network.",
      turnOn: "Turn on",
      cancel: "Cancel",
    });
  });
});
