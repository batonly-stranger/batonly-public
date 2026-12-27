import { describe, expect, it } from "vitest";
import { pairedPeople, teamsCardWanted, TEAMS_PEOPLE_AT } from "./teamsCard";
import type { PeerView } from "./types";

type P = Pick<PeerView, "status" | "own_device">;
const people = (n: number, over: Partial<P> = {}): P[] => Array.from({ length: n }, () => ({ status: "paired", ...over }));

describe("the Teams card's trigger", () => {
  it("holds at five paired people and not at four", () => {
    expect(TEAMS_PEOPLE_AT).toBe(5);
    expect(teamsCardWanted(people(4))).toBe(false);
    expect(teamsCardWanted(people(5))).toBe(true);
    expect(teamsCardWanted(people(6))).toBe(true);
    expect(teamsCardWanted([])).toBe(false);
  });

  it("counts a pair that stands, not an unverified one or a notice that the other device unpaired", () => {
    const rows: P[] = [
      ...people(3),
      { status: "unverified" },
      { status: "safety_code_changed" },
      { status: "unpaired_by_peer" },
      { status: "unpair_unconfirmed" },
    ];
    expect(pairedPeople(rows)).toBe(3);
    expect(teamsCardWanted(rows)).toBe(false);
  });

  it("holds when a second device of the user's own account is shown, and that device is not one of the people", () => {
    expect(teamsCardWanted([{ status: "paired", own_device: true }])).toBe(true);
    expect(pairedPeople([{ status: "paired", own_device: true }, ...people(4)])).toBe(4);
    // Four people and an own device: the own device is the trigger, not the fifth person.
    expect(teamsCardWanted([...people(4), { status: "paired", own_device: true }])).toBe(true);
    // An own-device mark on a pair that does not stand is not shown as a second device.
    expect(teamsCardWanted([{ status: "unverified", own_device: true }])).toBe(false);
    expect(teamsCardWanted([{ status: "paired", own_device: false }])).toBe(false);
  });
});
