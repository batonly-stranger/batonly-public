// Draws the glove (C35): one shape for every hand, a round palm, three short fingers and a thumb (Dee's drawing).
// Two layers, so a held card sits between them: the BACK (palm and fingers) is behind the card, the FRONT (the thumb)
// lies on the card's face. Empty, the card is elsewhere and the whole glove shows. Plain DOM and SVG, no framework.
//
// No raw HTML, no inline style attribute, no outside address: SVG is built with createElementNS, colours and times
// are set with style.setProperty (CSSOM, which the page's content policy allows). To a screen reader the glove and
// its tag are decoration (aria-hidden); the words on screen say who has the card (C41).

import { COLOURS, THUMB } from './tokens.mjs';
import { tagText } from './strings.mjs';

const SVG = 'http://www.w3.org/2000/svg'; // an XML namespace name, not an address the page loads

// Dee's shapes, in a 100 by 100 box: three short fingers, a round palm, a thumb.
const FINGERS = 'M39.20,47.51 L32.94,21.82 A9.20,9.20 0 0 0 14.89,25.29 L18.60,51.47 A10.50,10.50 0 1 0 39.20,47.51 Z M56.99,45.49 L55.59,15.55 A9.60,9.60 0 0 0 36.41,15.55 L35.01,45.49 A11.00,11.00 0 1 0 56.99,45.49 Z M73.40,51.47 L77.11,25.29 A9.20,9.20 0 0 0 59.06,21.82 L52.80,47.51 A10.50,10.50 0 1 0 73.40,51.47 Z';
const PALM = { cx: 46, cy: 60, r: 30 };
const THUMB_PATH = 'M65.19,75.21 L90.64,54.35 A12.00,12.00 0 0 0 76.91,34.75 L48.61,51.53 A14.50,14.50 0 1 0 65.19,75.21 Z';
const PALM_CUT = 'M17.09,52.00 A30,30 0 1 0 74.91,52.00 Z'; // the part of the palm the thumb's outline must not cross

let maskCount = 0;

export function mountGlove(container, { side, ownerName = null, flip = false, small = false, off = false, held = false } = {}) {
  const doc = container.ownerDocument;
  const svg = (tag, attrs = {}, ...kids) => {
    const n = doc.createElementNS(SVG, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
    for (const k of kids) n.append(k);
    return n;
  };
  const html = (tag, cls, text) => {
    const n = doc.createElement(tag);
    n.setAttribute('class', cls);
    if (text !== undefined) n.textContent = text;
    return n;
  };

  const root = html('div', `glove${small ? ' small' : ''}${flip ? ' flip' : ''}`);
  root.setAttribute('aria-hidden', 'true');

  const back = svg('svg', { class: 'glove-layer back', viewBox: '0 0 100 100', focusable: 'false' },
    svg('g', { class: 'line', 'stroke-width': '6.8', 'stroke-linejoin': 'round' },
      svg('path', { d: FINGERS }), svg('circle', { ...PALM })),
    svg('g', { class: 'pale' }, svg('path', { d: FINGERS }), svg('circle', { ...PALM })));

  const maskId = `glove-palm-${++maskCount}`;
  const mask = svg('mask', { id: maskId, maskUnits: 'userSpaceOnUse', x: -30, y: -30, width: 160, height: 160 },
    svg('rect', { x: -30, y: -30, width: 160, height: 160, fill: '#fff' }), svg('path', { d: PALM_CUT, fill: '#000' }));
  const thumb = (cls, attrs) => svg('g', { class: `th ${cls}` }, svg('path', { d: THUMB_PATH, ...attrs }));
  const front = svg('svg', { class: 'glove-layer front', viewBox: '0 0 100 100', focusable: 'false' },
    svg('defs', {}, mask),
    svg('g', { mask: `url(#${maskId})` }, thumb('line', { 'stroke-width': '6.8', 'stroke-linejoin': 'round' })),
    thumb('pale', {}));
  for (const g of front.querySelectorAll('.th')) {
    g.style.setProperty('transform-origin', `${THUMB.originX}px ${THUMB.originY}px`);
  }

  const tag = html('div', 'glove-tag');
  root.append(back, front, tag);
  container.append(root);

  let current = { side, ownerName, off, held };
  function paint() {
    const set = COLOURS[current.off ? 'off' : current.side];
    root.style.setProperty('--glove-line', set.line);
    root.style.setProperty('--glove-pale', set.pale);
    root.style.setProperty('--glove-name', set.name);
    tag.textContent = tagText(current.side, current.ownerName);
    root.toggleAttribute('data-held', current.held);
    root.dataset.side = current.side;
  }
  paint();

  return {
    element: root,
    // thumb closes on the card (held) or lets go (not). `delayMs` is how long the thumb waits first.
    setHeld(held, delayMs = 0) {
      root.style.setProperty('--thumb-delay', `${delayMs}ms`);
      current = { ...current, held };
      paint();
    },
    setOff(off) { current = { ...current, off }; paint(); },
    setOwnerName(ownerName) { current = { ...current, ownerName }; paint(); },
    destroy() { root.remove(); },
  };
}
