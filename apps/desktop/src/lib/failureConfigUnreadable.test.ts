import { describe, expect, it } from "vitest";
import { failureFor } from "./failure";
import { CHECK_AGAIN } from "./checkWords";

// C44 part 3b: Dee's words for `share_openclaw_config_unreadable` ("Share your agent"), with Check again and Copy details.
describe("share_openclaw_config_unreadable", () => {
  it("has Dee's words, Check again and Copy details", () => {
    const f = failureFor("share_openclaw_config_unreadable");
    expect(f.code).toBe("share_openclaw_config_unreadable");
    expect(f.title).toBe("Sharing can't start yet");
    expect(f.cause).toBe(
      "Batonly couldn't read OpenClaw's settings, so it changed nothing. This account may not be allowed to open them, or they may be damaged. Check that OpenClaw itself still works, then try again. If it keeps happening, copy the details for whoever helps you.",
    );
    expect(f.fix).toEqual({ action: "check_again", label: CHECK_AGAIN });
    expect(f.unknown).toBe(true); // "Copy details" is offered next to the button
  });
});
