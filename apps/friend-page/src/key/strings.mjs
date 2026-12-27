// The words of "Forget this browser" (C32, #1433; Dee, 13 Dec, in the issue). Nothing else is written here. The
// owner's name is data: it goes into textContent, never into markup.

import { displayName } from '../list/owner-name.mjs';

export const FORGET_LINK = 'Forget this browser';
export const FORGET = 'Forget';
export const CANCEL = 'Cancel';
export const FORGOTTEN = 'Your cards are gone from this browser. You can close this page.';

export function confirmText(ownerName = null) {
  const name = displayName(ownerName) ?? ''; // a long name is shortened for display (C33)
  return `This removes your cards from this browser. To come back you need a new link from ${name || 'your friend'}.`;
}
