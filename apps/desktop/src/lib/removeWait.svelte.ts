/**
 * C100 (#1818): what the window says while a removal runs, which can take a minute or two when the friend has a copy
 * of the agent to end and erase. Dee's words (17 Dec). The system question is answered first (Rust, `connector_unpair`);
 * `connector-unpair-started` comes after the owner's yes, and the call's end clears it.
 */
import { api } from "./api";

/** Under the person's title, where the owner typed a name for them (the name as the page shows it). */
export function removingLine(typedName: string | null): string {
  return typedName
    ? `Removing ${typedName} and erasing ${typedName}'s cards. This can take a minute or two.`
    : "Removing this friend and erasing their cards. This can take a minute or two.";
}

/** The friends list row, in grey, until the removal ends. */
export const ROW_REMOVING = "Removing…";

/** The device whose removal is running after the owner's yes, if any. */
export const removal = $state<{ peer: string | null }>({ peer: null });

/** Removals whose call is in flight (asked, maybe not yet answered on the system question). */
const inFlight = new Set<string>();

let listening = false;

/** Listen once for the start of a removal. */
export function watchRemoval(): void {
  if (listening) return;
  listening = true;
  void Promise.resolve()
    .then(() =>
      api.onUnpairStarted((peer) => {
        // An event with no call in flight (a late one, after the call ended) shows nothing.
        if (inFlight.has(peer)) removal.peer = peer;
      }),
    )
    .catch(() => {
      listening = false;
    });
}

/** The removal call of `peer` begins (the system question may still be open: nothing is said yet). */
export function removalBegan(peer: string): void {
  inFlight.add(peer);
}

/** The removal call of `peer` ended, done or not. */
export function removalEnded(peer: string): void {
  inFlight.delete(peer);
  if (removal.peer === peer) removal.peer = null;
}
