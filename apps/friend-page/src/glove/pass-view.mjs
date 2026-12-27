// The table two hands share (C35): the friend's glove at the bottom, the other side's at the top, the card between.
// A slide up (past SLIDE.passPx) or `pass()` (the button; C34's "Pass to ..." calls it) carries the card across:
// the giving thumb opens, the card crosses, the receiving thumb closes. On the way back the card turns over once.
// With reduced motion every time is 0: the card and thumbs change place at once.
//
// The card's two faces are empty containers, `faces.front` and `faces.back`: C34 draws the sentence in one, C37 the
// piece in the other. The slide-and-button rules are here; whether a card MAY go (an empty gap) is the caller's:
// `beforePass()` returns false to refuse, and then the card goes back.
//
// mountPass(container, {ownerName, other: 'agent'|'owner', beforePass, onPass, matchMedia})
//   onPass({from, to, turned}) is called once the card has been given to `to`.

import { TIMINGS, EASE, HELD_FAR } from './tokens.mjs';
import { countsAsPass, createHold, dragFrame } from './glove-model.mjs';
import { mountGlove } from './glove-view.mjs';

export function mountPass(container, { ownerName = null, other = 'agent', beforePass = () => true, onPass = () => {}, matchMedia = globalThis.matchMedia?.bind(globalThis) } = {}) {
  const doc = container.ownerDocument;
  const win = doc.defaultView;
  const div = (cls) => { const n = doc.createElement('div'); n.setAttribute('class', cls); return n; };

  const stage = div('pass-stage');
  const far = div('slot far');
  const near = div('slot near');
  const crd = div('crd');
  const front = div('face ft');
  const back = div('face bk');
  crd.append(front, back);
  stage.append(far, crd, near);
  container.append(stage);

  const farGlove = mountGlove(far, { side: other, ownerName, flip: true });
  const nearGlove = mountGlove(near, { side: 'friend', ownerName });
  stage.setAttribute('data-other', other);
  stage.style.setProperty('--hs', String(HELD_FAR.scale));
  stage.style.setProperty('--tilt', `${HELD_FAR.tiltDeg}deg`);
  stage.style.setProperty('--e-thumb', EASE.thumb);
  stage.style.setProperty('--e-card', EASE.card);
  stage.style.setProperty('--e-rise', EASE.rise);
  stage.style.setProperty('--e-words', EASE.words);

  const mq = matchMedia ? matchMedia('(prefers-reduced-motion: reduce)') : null;
  const reduced = () => !!mq?.matches;
  function times() {
    const z = reduced();
    const ms = (v) => `${z ? 0 : v}ms`;
    stage.style.setProperty('--t-thumb', ms(TIMINGS.thumbMs));
    stage.style.setProperty('--t-cross', ms(TIMINGS.crossMs));
    stage.style.setProperty('--t-cross-delay', ms(TIMINGS.crossDelayMs));
    stage.style.setProperty('--t-rise', ms(TIMINGS.riseMs));
    stage.style.setProperty('--t-words', ms(TIMINGS.wordsFadeMs));
    stage.style.setProperty('--t-words-delay', ms(TIMINGS.wordsDelayMs));
  }
  times();
  mq?.addEventListener?.('change', times);

  const hold = createHold();
  let dragging = false;
  // Reading the piece (#1791): once the card has turned over into the friend's hand, the table lays it out flat, as
  // wide as the table and as tall as the piece, and the page scrolls, not the card (glove.css, data-reading).
  let readTimer = null;
  let slideOn = true; // off for a card whose front is taller than its face: one finger scrolls it (C41; Dee, 15 Dec)

  function paint() {
    const { holder, face } = hold.state();
    stage.setAttribute('data-hold', holder === 'friend' ? 'friend' : 'far');
    stage.setAttribute('data-face', face);
    const closeFor = (side) => (reduced() ? 0 : side === 'friend' ? TIMINGS.thumbCloseFriendMs : TIMINGS.thumbCloseAgentMs);
    // the giving thumb opens at once (0 ms wait); the receiving thumb closes after the card has crossed
    const nearHeld = holder === 'friend' && !dragging;
    nearGlove.setHeld(nearHeld, nearHeld ? closeFor('friend') : 0);
    // only the face that is up can be reached by keyboard or screen reader: turned over, the back is read in place of
    // the front (C41). `inert` does both; aria-hidden says the second to any reader that does not apply inert.
    front.toggleAttribute('inert', face !== 'f');
    back.toggleAttribute('inert', face !== 'b');
    if (face === 'f') { front.removeAttribute('aria-hidden'); back.setAttribute('aria-hidden', 'true'); }
    else { back.removeAttribute('aria-hidden'); front.setAttribute('aria-hidden', 'true'); }
    farGlove.setHeld(holder === other, holder === other ? closeFor(other) : 0);
    const reading = holder === 'friend' && face === 'b' && !dragging;
    if (!reading) {
      if (readTimer !== null) { win.clearTimeout?.(readTimer); readTimer = null; }
      stage.removeAttribute('data-reading');
    } else if (!stage.hasAttribute('data-reading') && readTimer === null) { // a repaint meanwhile keeps the timer
      // after the card has crossed and turned (at once with reduced motion)
      readTimer = win.setTimeout(() => {
        readTimer = null;
        const now = hold.state();
        if (now.holder === 'friend' && now.face === 'b' && !dragging) stage.setAttribute('data-reading', '');
      }, reduced() ? 0 : TIMINGS.crossDelayMs + TIMINGS.crossMs);
    }
  }
  paint();

  function give(to, face) {
    const from = hold.state().holder;
    if (from === to) return false;
    const { turned } = hold.moveTo(to, face);
    paint();
    return { from, to, turned };
  }

  // The button and the slide both come here.
  function pass(to = other) {
    if (hold.state().holder !== 'friend') return false;
    if (beforePass() === false) return false;
    const moved = give(to);
    if (moved) onPass(moved);
    return !!moved;
  }

  // The engine's word on who holds the card (the card comes back, "Take it back", ...). A card is never in two hands.
  function setHolder(to, face) {
    const now = hold.state();
    if (now.holder === to) {
      if (face && now.face !== face) { hold.setFace(face); paint(); }
      return;
    }
    give(to, face);
  }

  let drag = null;
  const onDown = (e) => {
    if (hold.state().holder !== 'friend' || !slideOn || stage.hasAttribute('data-reading')) return;
    drag = { y: e.clientY, id: e.pointerId, on: false };
  };
  const onMove = (e) => {
    if (!drag) return;
    const frame = dragFrame(e.clientY - drag.y);
    if (!frame) return;
    if (!drag.on) {
      drag.on = true;
      dragging = true;
      stage.classList.add('drag');
      try { crd.setPointerCapture(drag.id); } catch { /* the card still follows the window's events */ }
      paint();
    }
    crd.style.setProperty('--ty', `${frame.y}px`);
    crd.style.setProperty('--sc', frame.scale.toFixed(3));
  };
  // ends a drag; returns true if one had started
  const endDrag = () => {
    const on = drag?.on;
    drag = null;
    if (!on) return false;
    dragging = false;
    stage.classList.remove('drag');
    crd.style.removeProperty('--ty');
    crd.style.removeProperty('--sc');
    return true;
  };
  const rollBack = () => {
    paint(); // the card goes back and the thumb closes again
    // the tap that ends a drag must not also press a button under the finger
    suppressClick = true;
    win.setTimeout(() => { suppressClick = false; }, 0);
  };
  const onEnd = (e) => {
    if (!drag) return;
    const dy = e.clientY - drag.y;
    if (!endDrag()) return;
    if (countsAsPass(dy) && pass()) return;
    rollBack(); // let go short of the distance (or refused)
  };
  // A cancelled gesture is not a release: the card goes back, nothing is passed.
  const onCancel = () => {
    if (endDrag()) rollBack();
  };
  let suppressClick = false;
  const onClick = (e) => { if (suppressClick) { e.stopPropagation(); e.preventDefault(); } };

  crd.addEventListener('pointerdown', onDown);
  crd.addEventListener('click', onClick, true);
  win.addEventListener('pointermove', onMove);
  win.addEventListener('pointerup', onEnd);
  win.addEventListener('pointercancel', onCancel);

  return {
    faces: { front, back },
    pass,
    setHolder,
    holder: () => hold.state().holder,
    // A new card rising into the hand.
    enter() {
      if (reduced()) return;
      stage.classList.add('enter');
      win.setTimeout(() => stage.classList.remove('enter'), TIMINGS.riseMs + 60);
    },
    setOff(off) { farGlove.setOff(off); },
    // The slide on or off; the button still passes. Off, the face scrolls under one finger (glove.css).
    setSlide(on) {
      slideOn = !!on;
      stage.toggleAttribute('data-no-slide', !slideOn);
    },
    setOwnerName(name) { farGlove.setOwnerName(name); nearGlove.setOwnerName(name); },
    destroy() {
      if (readTimer !== null) win.clearTimeout?.(readTimer);
      win.removeEventListener('pointermove', onMove);
      win.removeEventListener('pointerup', onEnd);
      win.removeEventListener('pointercancel', onCancel);
      mq?.removeEventListener?.('change', times);
      stage.remove();
    },
  };
}
