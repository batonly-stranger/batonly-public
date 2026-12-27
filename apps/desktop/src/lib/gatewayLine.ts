// C87 (#1772): the state line on "My agent" while OpenClaw's gateway has not answered for a while, in place of
// "Sharing is on". Dee's words (17 Dec). With the friends' copies on it is the check's own line for this cause
// (`openclaw_gateway_not_answering` with its retry, C99: one sentence for one cause); without them the cards do not
// wait (a card's start fails), so the line says nothing of waiting or of trying again by itself.
import { checkWords } from "./checkWords";

/** The note of `connector_state` (`OPENCLAW_NOT_ANSWERING` in `connector_service.rs`); `params.copies`. */
export const GATEWAY_NOTE = "openclaw_not_answering";

/** Without copies for friends (Dee confirms this shortened sentence before the pull request). */
export const GATEWAY_LINE_NO_COPIES =
  "OpenClaw isn't answering. If it was just started, it may still be starting: wait a moment, then check again. If it stays like this, start OpenClaw again.";

/** The line for a gateway that does not answer, with the friends' copies on or off. */
export function gatewayLine(copies: boolean): string {
  return copies ? checkWords("openclaw_gateway_not_answering", { copies_retry: "true" }) : GATEWAY_LINE_NO_COPIES;
}
