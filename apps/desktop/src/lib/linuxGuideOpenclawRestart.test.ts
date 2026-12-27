import { describe, expect, it } from "vitest";
import { LINUX_GUIDE } from "./linuxGuide";

// Item 1102 (Dee, 17 Dec): the OpenClaw gateway keeps looking for its AI account where it was when it started,
// so the guide's first-setup step says to start OpenClaw again after setting it up or changing its AI account.
const STEP =
  "Set sharing up. OpenClaw has to be installed and working first. If you set up OpenClaw or changed its AI account since it last started, start OpenClaw again first. OpenClaw keeps looking for its AI account where it was when it started, so until then your friends' cards can come back not done.";

describe("the Linux guide's set-up step (item 1102)", () => {
  it("says the whole of Dee's sentence after 'installed and working first', in the OpenClaw set-up step", () => {
    const steps = LINUX_GUIDE.sections.flatMap((s) => s.steps);
    const found = steps.filter((st) => st.text.includes("OpenClaw has to be installed and working first."));
    expect(found).toHaveLength(1);
    expect(found[0]?.text).toBe(STEP);
    expect(found[0]?.command).toBe("batonly connector init --runtime openclaw --agent shared");
  });

  it("says it once in the guide", () => {
    const all = JSON.stringify(LINUX_GUIDE);
    expect(all.split("start OpenClaw again first").length - 1).toBe(1);
  });
});
