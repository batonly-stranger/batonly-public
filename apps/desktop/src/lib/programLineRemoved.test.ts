import { describe, expect, it } from "vitest";
import type { ConnectorState, SavedHermes } from "./api";
import { savedLine, sharingRemoved } from "./hermesPick";
import { openclawLine } from "./openclawSaved";

const conn = (state: string): ConnectorState => ({ state, setup: null, source: null, notes: [] }) as unknown as ConnectorState;
const hermes: SavedHermes = { folder: "/x", chosen: true, gone: true, verdict: "not_allowed_anyone", warning: null, refused_from: "0.10.0" };

// C49 (#1450): after sharing is stopped and removed, nothing about the agent program stays on screen (Tess saw "The
// OpenClaw program ... is no longer there" then).
describe("no line about the agent program once sharing is removed (C49)", () => {
  it("says nothing while sharing is not set up", () => {
    for (const state of ["not_set_up", "no_service", "not_installed"]) {
      const c = conn(state);
      expect(sharingRemoved(c), state).toBe(true);
      expect(openclawLine({ openclaw: true, problem: "program_missing", refused: true }, c), state).toBeNull();
      expect(savedLine(hermes, c, true), state).toBeNull();
    }
  });
  it("still says it while sharing is set up, stopped or running, or not known", () => {
    for (const c of [conn("installed_stopped"), conn("running"), null]) {
      expect(sharingRemoved(c)).toBe(false);
      expect(openclawLine({ openclaw: true, problem: "program_missing", refused: true }, c)).not.toBeNull();
      expect(savedLine(hermes, c, true)).not.toBeNull();
    }
  });
});
