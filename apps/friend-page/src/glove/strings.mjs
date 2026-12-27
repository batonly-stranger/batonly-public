// The words on the glove tags (C35). The friend's own glove always reads "You". The agent's reads "<Name>'s agent",
// or "Agent" when the owner's name is not known; the owner's reads "<Name>", or "Your friend" when it is not
// (Dee, 14 Dec). Nothing else is written here. The name is data: it goes into textContent, never into markup.

import { displayName } from '../list/owner-name.mjs';

export function tagText(side, ownerName = null) {
  const name = displayName(ownerName) ?? ''; // a long name is shortened for display (C33)
  if (side === 'friend') return 'You';
  if (side === 'agent') return name ? `${name}'s agent` : 'Agent';
  if (side === 'owner') return name || 'Your friend';
  throw new Error(`unknown side: ${side}`);
}
