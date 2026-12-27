// "Use a friend's agent" (C53, #1454): the words of the app's own parts of the view, Dee's (16 Dec), word for word.
// The list, the card table and the glove keep the friend's page's own words (friend-page/src, with the app forms of
// `place.mjs`). Without a name: "your friend" / "your friend's agent". Names are untrusted text: shown as text only.

import { linkEnding } from "../../../friend-page/src/list/link-endings.mjs";
import { displayName } from "../../../friend-page/src/list/owner-name.mjs";

export const FIELD_LABEL = "Paste the invite link your friend sent";
export const OPEN = "Open";
/** Shown under the field after the first second of joining (one grey line). */
export const OPENING = "Opening your friend's agent…";
export const PASTE_ANOTHER = "Paste another link";
export const REMOVE = "Remove";
export const CANCEL = "Cancel";
export const FINISH_REMOVING = "Finish removing";
export const UNFINISHED =
  "Your cards aren't fully gone from this computer yet. A piece may be open in another program. Close it, then press “Finish removing”.";
/** The owner's name as the page shows it (shortened), or null. */
const shown = (name: string | null | undefined) => displayName(name ?? null) as string | null;

/** What a Remove box knows of the pair (`PeerView`'s own fields). */
export interface RemovedPair {
  name?: string | null;
  joined_by_link?: boolean;
  own_device?: boolean;
  key_invalid?: boolean;
}

/**
 * The one name rule for both Remove boxes (C97 #1812, Dee 16 Dec): a name that came with an invite link the person
 * opened (`joined_by_link`) is shown; any other name (sent by the other device) is not, in a title or a sentence.
 */
export function boxName(p: RemovedPair): string | null {
  return p.joined_by_link === true && p.own_device !== true ? shown(p.name) : null;
}

/** "Remove Sam's agent…" / "Remove your friend's agent…": the small grey link after "Terms" (the same name rule). */
export function removeLink(p: RemovedPair): string {
  const n = boxName(p);
  return n ? `Remove ${n}'s agent…` : "Remove your friend's agent…";
}

/**
 * The Remove box, the same in the Devices dialog and on the friend's page in the app (C97 #1812, Dee 16 Dec, word for
 * word): its title, its text, and the line afterwards. An own device has its own form, never a name. The sentence about
 * "My agent" always shows: the app cannot tell whether sharing has a pair with that device (its sharing pairs with the
 * other device's app, whose device ID is not the one pinned here).
 */
export function removeBox(p: RemovedPair): { title: string; text: string; afterwards: string } {
  if (p.own_device === true) {
    const myAgent = "If that device also uses this computer's agent, that stays until you remove it on “My agent”.";
    const sent = "What this computer sent it and got back is removed from this computer.";
    return {
      title: "Remove this device?",
      text: p.key_invalid
        ? `This computer forgets it. The other device isn't told and may still list this computer, so remove this computer there too. ${myAgent} ${sent}`
        : `The other device is told, and this computer sends it nothing more. ${myAgent} ${sent}`,
      afterwards: "The device is removed, and what this computer sent it and got back is gone from this computer.",
    };
  }
  const n = boxName(p);
  const last = "Your cards with it are removed from this computer.";
  if (n) {
    return {
      title: `Remove ${n}'s agent?`,
      text: p.key_invalid
        ? `This computer forgets it. ${n}'s side isn't told and may still list you, so ask ${n} to remove you too. To use the agent again, you need a new link from ${n}. ${last}`
        : `${n}'s side is told, the agent takes no more cards from you, and your open cards with it end. To use the agent again, you need a new link from ${n}. ${last}`,
      afterwards: `${n}'s agent is removed, and your cards with it are gone from this computer.`,
    };
  }
  return {
    title: "Remove your friend's agent?",
    text: p.key_invalid
      ? `This computer forgets it. Your friend's side isn't told and may still list you, so ask your friend to remove you too. To use the agent again, you need a new link from your friend. ${last}`
      : `Your friend's side is told, the agent takes no more cards from you, and your open cards with it end. To use the agent again, you need a new link from your friend. ${last}`,
    afterwards: "Your friend's agent is removed, and your cards with it are gone from this computer.",
  };
}

/** Under the field, gone at the next change of the field: the app's own refusals of a pasted link. */
export const UNDER_FIELD: Record<string, string> = {
  "invite.not_a_link": "That isn't an invite link. Copy the whole link your friend sent and paste it here.",
  "invite.own_link": "That is a link you made on this computer. It is for a friend and doesn't open here.",
  "invite.other_relay":
    "This link is for a different Batonly service than the one this app uses, so it can't be opened here. Ask your friend how to open it.",
  "invite.own_unknown":
    "Batonly can't open this link yet. It first has to make sure the link isn't one you made yourself, and it can't while sharing on this computer is off. Turn sharing on, then paste the link again.",
};

/**
 * How an attempt ended, in the app (Dee): the page's link endings word for word, except `link_used` and `used_up`,
 * which have the app's own sentence and "Paste another link" (not both at once: the swap, C14, stands).
 * `no_link` and `link.bad` are the browser's own (the app's field says what is not a link): never shown here.
 * @returns `{title?, text?, button?, pasteAnother}` or null for a code with no words (nothing shown)
 */
export function endingOf(code: string, name: string | null | undefined) {
  const n = shown(name);
  if (code === "invite.link_used") {
    const who = n ?? "your friend";
    return {
      text: `This link has already let someone in. If that was you in a browser, your cards are there. Keep using it there, or ask ${who} for a new link to use in this app.`,
      pasteAnother: true,
    };
  }
  if (code === "invite.used_up") {
    return { text: `This link no longer works. Ask ${n ?? "your friend"} for a new one.`, pasteAnother: true };
  }
  if (code === "no_link" || code === "link.bad") return null;
  const e = linkEnding(code, name ?? null) as { title?: string; text?: string; button?: string } | null;
  return e ? { ...e, pasteAnother: false } : null;
}
