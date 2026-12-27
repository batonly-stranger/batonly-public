// The pass on a tiny fake page (no packages): slide and button agree, a cancelled gesture passes nothing, only the
// face that is up can be reached, and the name tags read right.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mountPass } from '../pass-view.mjs';
import { tagText } from '../strings.mjs';
import { COLOURS, TIMINGS } from '../tokens.mjs';

class Node_ {
  constructor(doc, tag) {
    this.ownerDocument = doc; this.tag = tag; this.attrs = new Map(); this.kids = []; this.listeners = {};
    this.vars = new Map(); this.classes = new Set(); this.dataset = {}; this.text = '';
    this.style = { setProperty: (k, v) => this.vars.set(k, v), removeProperty: (k) => this.vars.delete(k) };
    const self = this;
    this.classList = { add: (c) => self.classes.add(c), remove: (c) => self.classes.delete(c) };
  }
  setAttribute(k, v) { this.attrs.set(k, String(v)); }
  getAttribute(k) { return this.attrs.get(k) ?? null; }
  hasAttribute(k) { return this.attrs.has(k); }
  removeAttribute(k) { this.attrs.delete(k); }
  toggleAttribute(k, on) { if (on) this.attrs.set(k, ''); else this.attrs.delete(k); }
  append(...k) { this.kids.push(...k); }
  remove() {}
  addEventListener(t, f) { (this.listeners[t] ||= []).push(f); }
  removeEventListener(t, f) { this.listeners[t] = (this.listeners[t] || []).filter((x) => x !== f); }
  querySelectorAll() { return []; }
  setPointerCapture() {}
  set textContent(v) { this.text = v; }
  get textContent() { return this.text; }
  fire(t, e) { for (const f of this.listeners[t] || []) f(e); }
  find(pred, out = []) { if (pred(this)) out.push(this); for (const k of this.kids) k.find?.(pred, out); return out; }
}

function setup(opts = {}) {
  const win = new Node_(null, 'window');
  win.setTimeout = (f) => { win.timers.push(f); };
  win.timers = [];
  const doc = { defaultView: win, createElement: (t) => new Node_(doc, t), createElementNS: (_, t) => new Node_(doc, t) };
  win.ownerDocument = doc;
  const container = new Node_(doc, 'container');
  const passes = [];
  const view = mountPass(container, { onPass: (m) => passes.push(m), matchMedia: () => ({ matches: false }), ...opts });
  const stage = container.kids[0];
  const crd = stage.find((n) => n.classes.size === 0 && n.getAttribute('class') === 'crd')[0];
  const gloves = stage.find((n) => (n.getAttribute('class') || '').startsWith('glove ') || n.getAttribute('class') === 'glove');
  const [far, near] = gloves; // stage order: far slot first, near slot last
  return { win, view, stage, crd, passes, far, near, container };
}
const delay = (g) => g.vars.get('--thumb-delay');
const held = (g) => g.hasAttribute('data-held');
const slide = (s, dy, up = 'pointerup') => {
  s.crd.fire('pointerdown', { clientY: 500, pointerId: 1 });
  s.win.fire('pointermove', { clientY: 500 + dy });
  s.win.fire(up, { clientY: 500 + dy });
};

test('S1: slide and button open the giving thumb at the same time (no wait) and leave the same state', () => {
  const a = setup(); slide(a, -120);
  const b = setup(); b.view.pass();
  assert.equal(a.passes.length, 1); assert.equal(b.passes.length, 1);
  assert.equal(delay(a.near), '0ms'); assert.equal(delay(b.near), delay(a.near));
  assert.equal(held(a.near), held(b.near)); assert.equal(held(a.near), false);
  assert.equal(delay(a.far), `${TIMINGS.thumbCloseAgentMs}ms`); assert.equal(delay(b.far), delay(a.far));
});

test('S1: while the card is being dragged the giving thumb has opened at once', () => {
  const s = setup();
  s.crd.fire('pointerdown', { clientY: 500, pointerId: 1 });
  s.win.fire('pointermove', { clientY: 400 });
  assert.equal(held(s.near), false); assert.equal(delay(s.near), '0ms');
});

test('S2: a cancelled gesture past the threshold passes nothing and rolls back', () => {
  for (const clientY of [380, 0]) {
    const s = setup();
    s.crd.fire('pointerdown', { clientY: 500, pointerId: 1 });
    s.win.fire('pointermove', { clientY: 380 });
    s.win.fire('pointercancel', { clientY });
    assert.equal(s.passes.length, 0); assert.equal(s.view.holder(), 'friend');
    assert.equal(held(s.near), true); assert.equal(s.stage.classes.has('drag'), false);
    assert.equal(s.crd.vars.has('--ty'), false); assert.equal(s.crd.vars.has('--sc'), false);
    s.win.fire('pointerup', { clientY: 380 }); // a late release does nothing
    assert.equal(s.passes.length, 0);
  }
});

test('S2: a real release past the threshold still passes', () => {
  const s = setup(); slide(s, -120);
  assert.equal(s.passes.length, 1); assert.equal(s.view.holder(), 'agent');
});

test('S3: only the face that is up is reachable (inert on the other)', () => {
  const s = setup();
  const { front, back } = s.view.faces;
  assert.equal(front.hasAttribute('inert'), false); assert.equal(back.hasAttribute('inert'), true);
  s.view.pass();
  assert.equal(front.hasAttribute('inert'), false); assert.equal(back.hasAttribute('inert'), true);
  s.view.setHolder('friend'); // comes back turned: the back is up
  assert.equal(back.hasAttribute('inert'), false); assert.equal(front.hasAttribute('inert'), true);
});

test('D1: name tags, all three gloves, with and without the owner name', () => {
  assert.equal(tagText('friend'), 'You'); assert.equal(tagText('friend', 'Sam'), 'You');
  assert.equal(tagText('agent', 'Sam'), "Sam's agent"); assert.equal(tagText('agent'), 'Agent');
  assert.equal(tagText('agent', ''), 'Agent');
  assert.equal(tagText('owner', 'Sam'), 'Sam'); assert.equal(tagText('owner'), 'Your friend');
  assert.equal(tagText('owner', null), 'Your friend');
  assert.throws(() => tagText('nobody'));
});

test('D1: the glove on the page shows the tag', () => {
  const s = setup({ ownerName: 'Sam' });
  const tags = s.stage.find((n) => n.getAttribute('class') === 'glove-tag').map((n) => n.textContent);
  assert.deepEqual(tags, ["Sam's agent", 'You']);
});

test('D2: the off glove tag name is #6e6e73 and its outline stays #c7c7cc', () => {
  assert.equal(COLOURS.off.name, '#6e6e73'); assert.equal(COLOURS.off.line, '#c7c7cc');
});

test('#1791: once the card has turned over into the friend\'s hand it lies flat to be read; nothing slides from there', () => {
  const s = setup();
  s.view.pass();
  assert.equal(s.stage.hasAttribute('data-reading'), false);
  s.view.setHolder('friend'); // comes back turned: the back is up
  assert.equal(s.stage.hasAttribute('data-reading'), false, 'not before the card has crossed and turned');
  for (const f of s.win.timers.splice(0)) f();
  assert.equal(s.stage.hasAttribute('data-reading'), true);
  slide(s, -120); // a slide on the piece being read passes nothing (the page scrolls)
  assert.equal(s.passes.length, 1);
  assert.equal(s.stage.hasAttribute('data-reading'), true);
  s.view.setHolder('agent'); // the card goes again (the engine's word)
  s.view.setHolder('friend'); // and comes back: its timer is waiting
  s.view.pass(); // "Pass it again" and the like still pass by the button, before that timer fires
  assert.equal(s.passes.length, 2);
  assert.equal(s.stage.hasAttribute('data-reading'), false);
  for (const f of s.win.timers.splice(0)) f();
  assert.equal(s.stage.hasAttribute('data-reading'), false, 'a timer of the last turn does not lay the card flat again');
});

test('#1791: the front up in the friend\'s hand is never laid flat', () => {
  const s = setup();
  for (const f of s.win.timers.splice(0)) f();
  assert.equal(s.stage.hasAttribute('data-reading'), false);
});
