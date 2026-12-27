import { describe, expect, it } from "vitest";
import {
  OPEN_BUSY,
  OPEN_FAILED,
  OPEN_GONE,
  OPEN_NOT_WORKING,
  OPEN_OFF,
  OPEN_OFF_LINUX,
  needsSharingState,
  openCardLine,
} from "./openCardLine";

// C46 (#1447): Dee's final sentences of 17 Dec, word for word, one per refusal of `card_box_open`.
const refusal = (code: string) => ({ code, params: {} });

describe("openCardLine", () => {
  it("keeps Dee's words exactly", () => {
    expect(OPEN_OFF).toBe("Sharing is off, so this card can't open. Turn sharing on, then press Open again.");
    expect(OPEN_NOT_WORKING).toBe("Sharing isn't working, so this card can't open. Do what the box above says, then press Open again.");
    expect(OPEN_OFF_LINUX).toBe("Sharing is off, so this card can't open. Turn it on in a terminal, then press Open again.");
    expect(OPEN_BUSY).toBe("Batonly is busy with another step. Wait a moment, then press Open again.");
    expect(OPEN_GONE).toBe("This card isn't waiting any more, so it can't be opened.");
    expect(OPEN_FAILED).toBe("Batonly couldn't open this card. Press Open again, and if it keeps happening, quit Batonly and open it again.");
  });

  it("says 'not running' by what My agent's switch shows", () => {
    const e = refusal("connector_not_running");
    expect(needsSharingState(e)).toBe(true);
    expect(openCardLine(e, { reading: "off", linux: false })).toBe(OPEN_OFF);
    expect(openCardLine(e, { reading: "off", linux: true })).toBe(OPEN_OFF_LINUX);
    for (const reading of ["not_running", "on", null] as const) {
      expect(openCardLine(e, { reading, linux: false }), String(reading)).toBe(OPEN_NOT_WORKING);
      expect(openCardLine(e, { reading, linux: true }), String(reading)).toBe(OPEN_NOT_WORKING);
    }
    // Not read at all: the switch's box is what shows then (a failed read is "Sharing isn't working.").
    expect(openCardLine(e)).toBe(OPEN_NOT_WORKING);
  });

  it.each([
    ["busy", OPEN_BUSY],
    ["unknown_task", OPEN_GONE],
    ["window_failed", OPEN_FAILED],
    // Dee: no line of its own; only for the moment after sharing was taken off this computer.
    ["no_connector", OPEN_FAILED],
  ])("words %s as Dee gave it, with no state read", (code, line) => {
    expect(needsSharingState(refusal(code))).toBe(false);
    expect(openCardLine(refusal(code))).toBe(line);
  });

  it("never leaves a refusal unsaid: another code, or no code at all, gets the window's line", () => {
    expect(openCardLine(refusal("something_new"))).toBe(OPEN_FAILED);
    expect(openCardLine(new Error("x"))).toBe(OPEN_FAILED);
    expect(openCardLine("text")).toBe(OPEN_FAILED);
  });

  it("names no code, connector or service in what the owner reads", () => {
    for (const line of [OPEN_OFF, OPEN_OFF_LINUX, OPEN_NOT_WORKING, OPEN_BUSY, OPEN_GONE, OPEN_FAILED]) {
      expect(line).not.toMatch(/connector|service|_|request/i);
    }
  });
});
