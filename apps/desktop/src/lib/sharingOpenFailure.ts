// #1842: a press that opens the `sharing` window and could not. Said with the words that already exist
// (`failureFor`, lib/failure.ts: a code nobody has words for gets the screen's own "Batonly couldn't finish this" and
// "Copy details"), never dropped. `window_failed` is what `sharing_open` answers when the window can't be made.
import { failureFor, type Failure } from "./failure";
import { failureCode } from "./vitals";

export function openFailure(e: unknown): Failure {
  return failureFor(failureCode(e), { fix: "try_again" });
}
