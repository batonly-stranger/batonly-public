import { describe, expect, it } from "vitest";
import { GATEWAY_LINE_NO_COPIES, GATEWAY_NOTE, gatewayLine } from "./gatewayLine";
import { checkWords } from "./checkWords";

// C87 (#1772, Dee 17 Dec): with copies the line is the doctor's line for this cause, word for word.
describe("gatewayLine", () => {
  it("is the check's own line with the retry when copies are on", () => {
    expect(gatewayLine(true)).toBe(checkWords("openclaw_gateway_not_answering", { copies_retry: "true" }));
    expect(gatewayLine(true)).toBe(
      "OpenClaw isn't answering, so the cards your friends pass wait until it does. If it was just started, it may still be starting: wait a moment, then check again. If it stays like this, start OpenClaw again. Batonly tries again by itself every 2 minutes.",
    );
  });
  it("is the shortened sentence without copies", () => {
    expect(gatewayLine(false)).toBe(GATEWAY_LINE_NO_COPIES);
    expect(GATEWAY_NOTE).toBe("openclaw_not_answering");
  });
});
