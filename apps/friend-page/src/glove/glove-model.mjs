// The pass (C35), with no page needed: where the card is, how a slide counts, what the card does while the finger
// is on it. Pure logic; the drawing is glove-view.mjs, the numbers are tokens.mjs.

import { SLIDE } from './tokens.mjs';

export const SIDES = Object.freeze(['friend', 'agent', 'owner']);

// Who holds the card and which face is up. 'f' is the front (the sentence), 'b' the back (the piece).
// On the way back the card turns over once: a card that comes back to the friend shows its back.
export function createHold({ holder = 'friend', face = 'f' } = {}) {
  const state = { holder, face };
  return {
    state: () => ({ ...state }),
    // `face` may be given for a card that must come back as it was ("Take it back").
    moveTo(to, face) {
      if (!SIDES.includes(to)) throw new Error(`unknown side: ${to}`);
      const from = state.holder;
      state.holder = to;
      state.face = face ?? (to === 'friend' ? 'b' : 'f');
      return { from, to, turned: to === 'friend' && from !== 'friend' && state.face === 'b' };
    },
    // The same hand, the other face up (C36: a card back with its piece is passed back with "Ask for a change" and
    // waits in the friend's hand front side up). No move, so no turn.
    setFace(face) {
      if (face !== 'f' && face !== 'b') throw new Error(`unknown face: ${face}`);
      state.face = face;
    },
  };
}

// What the card does under a finger that has moved `dy` pixels (negative is up) from where it started.
// Returns null before the drag has started (less than SLIDE.startPx of movement).
export function dragFrame(dy, slide = SLIDE) {
  if (!Number.isFinite(dy) || Math.abs(dy) < slide.startPx) return null;
  const y = dy > 0 ? dy * slide.resist : dy;
  const p = Math.min(1, Math.max(0, -y / slide.shrinkOverPx));
  return { y, scale: 1 - slide.shrink * p };
}

// Does letting go at `dy` count as a pass? Only a slide up, and only more than SLIDE.passPx.
export function countsAsPass(dy, slide = SLIDE) {
  return Number.isFinite(dy) && dy < -slide.passPx;
}
