// Dee's waiting lines on "What should your agent offer?", after Sam's decision of 16 Dec: a skill switched on later
// does not reach friends already in, so the on-line speaks of people invited from now on.

import { describe, expect, it } from "vitest";

import { WAITING_OFF, WAITING_ON } from "./offer";

describe("the waiting lines", () => {
  it("are Dee's words", () => {
    expect(WAITING_ON).toBe("People you invite from now on get it when your agent is next free.");
    expect(WAITING_OFF).toBe("Friends can still use it until your agent is next free.");
  });
});
