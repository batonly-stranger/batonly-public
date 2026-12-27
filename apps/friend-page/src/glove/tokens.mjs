// Every colour, distance and timing of the glove and the pass (C35), in ONE place. Dee's values of 14 Dec, from
// the reference page and the handover (eighth version, sections 4 and 5). "A starting point, not a specification":
// Dee signs off the final timings. Change a value here and nowhere else (no CSS file holds a colour or a time).
//
// Colour sets: outline / pale fill / the name on the tag (the Lilac set, Sam, 12 Dec). `off` is every hand while the
// owner's computer is off. The button, links and gaps are purple #5546e8 (card.css, C34); the rest is black and white.

export const COLOURS = Object.freeze({
  friend: Object.freeze({ line: '#da5f96', pale: '#fde3ee', name: '#ad4f79' }),
  agent: Object.freeze({ line: '#6f60e8', pale: '#e9e5ff', name: '#5b50b8' }),
  owner: Object.freeze({ line: '#d87434', pale: '#ffe9d7', name: '#ab5f2f' }),
  off: Object.freeze({ line: '#c7c7cc', pale: '#f4f4f6', name: '#6e6e73' }),
});

// The slide. A drag starts after `startPx` of movement. A card let go more than `passPx` above where it started
// is a pass; short of that it goes back. Sliding up shrinks the card: scale = 1 - shrink * min(1, up / shrinkOverPx).
// Sliding down is resisted: movement times `resist`.
export const SLIDE = Object.freeze({ startPx: 6, passPx: 70, shrink: 0.58, shrinkOverPx: 235, resist: 0.2 });

export const EASE = Object.freeze({
  thumb: 'cubic-bezier(.3,.7,.3,1)',
  card: 'cubic-bezier(.45,.05,.25,1)',
  words: 'ease',
  rise: 'cubic-bezier(.2,.9,.3,1.1)',
});

// Milliseconds. The giving thumb opens at once; the card crosses after a short pause; the receiving thumb closes
// `thumbCloseAgentMs` after a pass (to the agent's or owner's glove) or `thumbCloseFriendMs` after the way back.
export const TIMINGS = Object.freeze({
  thumbMs: 300,
  crossMs: 950, // on the way back the card turns 180 degrees about its vertical axis during the same move
  crossDelayMs: 100,
  thumbCloseAgentMs: 950,
  thumbCloseFriendMs: 850,
  wordsFadeMs: 300, // the words under the card (C36)
  wordsDelayMs: 750,
  riseMs: 500, // a new card rising into the hand: from 70 px lower, at 0.94 scale, transparent
});

// The card held by the other side: 42% of its size, tilted -3 degrees. The thumb turns 92 degrees anticlockwise
// about (56, 64) in the glove's 100 by 100 box to hold the card.
export const HELD_FAR = Object.freeze({ scale: 0.42, tiltDeg: -3 });
export const THUMB = Object.freeze({ holdDeg: -92, originX: 56, originY: 64 });
