// "Use a friend's agent" (C53, #1454): a press of "Pass to your friend's agent" that failed leaves one line in app.log
// (`friend_pass_failed`), so a press that does nothing on screen still says why. A code only: never a card's words, a
// file's name, an ID or a key. Writing the line never fails the page.

import { api } from "./api";

/** The codes the page itself gives (the channel's are its own, `friendChannel.ts`). */
export const PASS_NOTES = {
  /** The page's ID for the card could not be made. */
  idFailed: "id_failed",
  /** The press threw in the page before the card was sent. */
  pageError: "page_error",
  /** The press ended with nothing sent and no gap marked empty. */
  notSent: "pass_not_sent",
} as const;

/** One app.log line for a failed press, `code` only. */
export function notePassFailed(code: string) {
  try {
    void api.friendPassFailed(code).catch(() => {});
  } catch {
    // Nothing to tell: the line is a trace, never a failure of its own.
  }
}
