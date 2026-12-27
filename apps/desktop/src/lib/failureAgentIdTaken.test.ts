import { describe, expect, it } from "vitest";
import { failureFor } from "./failure";

// Item 1051: Dee's words (16 Dec) for `share_agent_id_taken`, with Try again. The old closing, "Remove that agent in
// OpenClaw, or give it another name", must not come back: deleting the agent leaves a mark in OpenClaw, and the app
// offers no other name.
describe("share_agent_id_taken", () => {
  const f = failureFor("share_agent_id_taken");

  it("has Dee's title and cause, exactly", () => {
    expect(f.code).toBe("share_agent_id_taken");
    expect(f.title).toBe("Sharing can't start yet");
    expect(f.cause).toBe(
      "Your OpenClaw already has an agent called shared-agent, perhaps from an earlier setup of Batonly on this computer. This Batonly doesn't know it, so it leaves it alone, and nothing is shared. Please don't delete it in OpenClaw, because Batonly couldn't use that name again afterwards. If you moved or removed Batonly's folder, put it back and try again. Otherwise, tell us with “Send feedback” in Settings.",
    );
  });

  it("has the Try again button and no Copy details", () => {
    expect(f.fix).toEqual({ action: "try_again", label: "Try again" });
    expect(f.unknown).toBe(false);
  });

  it("no longer tells the owner to remove the agent or rename it", () => {
    expect(f.cause).not.toContain("Remove that agent");
    expect(f.cause).not.toContain("another name");
    expect(f.cause).not.toContain("check again");
  });
});
