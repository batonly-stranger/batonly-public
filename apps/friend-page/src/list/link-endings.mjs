// How a link ends on the friend's page (C51, #1452; C39, #1440). Dee's words, exactly, with "Sam" and "Sam's agent"
// in their no-name forms ("your friend", "your friend's agent"; capitalised at the start).
//
// C39 (Dee, 15 Dec): each of these states has its own title and sentence. Where her C51 sentence had two halves, the
// first half became the title and the second stayed as the sentence; no word is new. Titles have no full stop.
// - A used link and a browser that lost its key look the same to the page (phase2d-note-part1.md § N9, Safari), so
//   `invite.link_used` (the owner's answer to a device that does not hold a spent link) and `invite.used_up` (the
//   relay's: the link's uses are gone) show one screen, "This link no longer works", and no button. Dee's C51 sentence
//   for `invite.link_used` alone ("If that was you on another device, use that device ...") is no longer shown.
// - `invite.removed` is also the screen when the owner's computer takes the access back later (`grant.revoke`).
// - `invite.replaced` has a title and no sentence; its button "Use it here" is in the model and drawn by C14 (#1415).
// - `link.bad` (a link the page cannot read) and `no_link` (the page opened without a link) are the page's own codes,
//   always "your friend": the page learnt no name.
// - `invite.agent_busy` and `invite.bad_accept` keep their one sentence (C17, C51): C39 gave them no title.
// `invite.app_only` is worded in strings.mjs.
//
// Placeholders: `{Who}` / `{who}` (the owner, or "your friend") and `{Agent}` / `{agent}` (the owner's agent).

import { displayName } from './owner-name.mjs';

const USED = Object.freeze({ title: 'This link no longer works', cause: 'Ask {who} for a new one.' });

/** Every code the friend's page ends on, but `invite.app_only` (strings.mjs). Sorted. */
export const LINK_ENDINGS = Object.freeze({
  'invite.agent_busy': Object.freeze({ cause: '{Agent} is lent to someone else right now. {Who} has a notice about it. Open this link again later.' }),
  'invite.bad_accept': Object.freeze({ cause: "This link couldn't be checked, so nothing was opened. Ask {who} for a new one." }),
  'invite.link_expired': Object.freeze({ title: 'This link has run out', cause: 'Ask {who} for a new one.' }),
  'invite.link_used': USED,
  'invite.link_withdrawn': Object.freeze({ title: '{Who} took this link back', cause: 'Ask {who} for a new one if you need it.' }),
  'invite.removed': Object.freeze({ title: "{Agent} isn't lent to you any more", cause: 'Ask {who} for a new link if you need it.' }),
  'invite.replaced': Object.freeze({ title: 'This link was opened on another device', button: 'Use it here' }),
  'invite.used_up': USED,
  'link.bad': Object.freeze({ title: "This link can't be opened", cause: 'It is incomplete or too old. Ask your friend to send it again, or to copy a new one.' }),
  'no_link': Object.freeze({ title: "Open your friend's link", cause: 'This page opens from the invite link a friend sent you. Open that link to get started.' }),
});

/**
 * The words of an ending, with the owner's name as the list writes it, or null for a code that is not one of these.
 * @param {string|null|undefined} code
 * @param {string|null|undefined} ownerName
 * @returns {{title?: string, text?: string, button?: string}|null}
 */
export function linkEnding(code, ownerName, table = LINK_ENDINGS) {
  if (typeof code !== 'string' || !Object.hasOwn(table, code)) return null;
  const e = table[code];
  const owner = displayName(ownerName);
  const forms = {
    who: owner ?? 'your friend',
    Who: owner ?? 'Your friend',
    agent: owner ? `${owner}'s agent` : "your friend's agent",
    Agent: owner ? `${owner}'s agent` : "Your friend's agent",
  };
  // One pass, so a name that holds "{who}" is never expanded again.
  const fill = (s) => s.replace(/\{(who|Who|agent|Agent)\}/g, (_, k) => forms[k]);
  const out = {};
  if (e.title) out.title = fill(e.title);
  if (e.cause) out.text = fill(e.cause);
  if (e.button) out.button = e.button;
  return out;
}
