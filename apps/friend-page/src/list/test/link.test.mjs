// The invite link as the page reads it (C33): the payload, the checks, the address bar, the wait to be shown.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { LinkError, checkLink, readLink, scrubAddress, whenShown } from '../link.mjs';
import { NOW, PAGE_RELAY, hashOf, makeWin, payload } from './harness.mjs';

const b64u = (s) => Buffer.from(s, 'utf8').toString('base64url');
const code = (f) => { try { f(); } catch (e) { assert.ok(e instanceof LinkError); return e.code; } return null; };

test('the protocol example invite link reads', () => {
  const p = JSON.parse(readFileSync(new URL('../../../../../docs/protocol/examples/pairing-payload.invite.valid.json', import.meta.url), 'utf8'));
  const l = readLink(hashOf(p));
  assert.equal(l.v, 3);
  assert.equal(l.device_id, p.device_id);
  assert.equal(l.name, 'Sam');
  assert.equal(l.expiresMs, Date.parse(p.expires_at));
  assert.equal('features' in l, false, 'only what the page uses is kept');
});

test('no fragment is no link', () => {
  assert.equal(readLink(''), null);
  assert.equal(readLink('#'), null);
});

test('v is checked first: a six-word link (v 2) or any other is not an invite', () => {
  assert.equal(code(() => readLink(hashOf(payload({ v: 2 })))), 'link.unsupported');
  assert.equal(code(() => readLink(hashOf({ v: 4 }))), 'link.unsupported');
  assert.equal(code(() => readLink(hashOf({ v: 2, secret: 1 }))), 'link.unsupported');
});

test('a payload that does not fit is malformed, never half read', () => {
  const bad = [
    '#!!!',
    `#${b64u('not json')}`,
    `#${b64u('[3]')}`,
    hashOf(payload({ type: 'other' })),
    hashOf(payload({ versions: [2] })),
    hashOf(payload({ relay: 7 })),
    hashOf(payload({ device_id: 'shared-hermes-pc' })),
    hashOf(payload({ enc_pk: 'short' })),
    hashOf(payload({ secret: undefined })),
    hashOf(payload({ expires_at: 'tomorrow' })),
    hashOf(payload({ name: '' })),
    hashOf(payload({ name: 'x'.repeat(65) })),
    hashOf(payload({ name: 5 })),
    `#${'A'.repeat(3000)}`,
  ];
  for (const h of bad) assert.equal(code(() => readLink(h)), 'link.malformed', h.slice(0, 40));
});

test('no name, or only spaces: null, and the page says "your friend"', () => {
  assert.equal(readLink(hashOf(payload({ name: undefined }))).name, null);
  assert.equal(readLink(hashOf(payload({ name: '   ' }))).name, null);
});

test('checkLink: the page clock decides "run out"; nothing else is looked at then', () => {
  const l = readLink(hashOf(payload()));
  assert.deepEqual(checkLink(l, { pageRelay: PAGE_RELAY, now: NOW }), { ok: true, relayUrl: 'wss://relay.batonly.ai/v1/ws' });
  assert.deepEqual(checkLink(l, { pageRelay: PAGE_RELAY, now: l.expiresMs }), { ok: false, code: 'invite.link_expired' });
  assert.deepEqual(checkLink(l, { pageRelay: PAGE_RELAY, now: l.expiresMs + 1 }), { ok: false, code: 'invite.link_expired' });
});

test('checkLink: a link for another relay works only in the app (N7, N12)', () => {
  for (const relay of ['wss://relay.example.org/v1/ws', 'wss://relay.example:444/v1/ws', 'ws://127.0.0.1:9000/v1/ws', 'wss://relay.example/other']) {
    const l = readLink(hashOf(payload({ relay })));
    assert.deepEqual(checkLink(l, { pageRelay: PAGE_RELAY, now: NOW }), { ok: false, code: 'invite.app_only' }, relay);
  }
});

test('checkLink: a link that claims to live longer than any link can is refused', () => {
  const l = readLink(hashOf(payload({ expires_at: '2026-12-17T12:00:00Z' })));
  assert.deepEqual(checkLink(l, { pageRelay: PAGE_RELAY, now: NOW }), { ok: false, code: 'link.malformed' });
  const edge = readLink(hashOf(payload({ expires_at: '2026-12-16T12:05:00Z' })));
  assert.equal(checkLink(edge, { pageRelay: PAGE_RELAY, now: NOW }).ok, true, '24 hours and the clock slack');
});

test('scrubAddress: the fragment leaves the address bar and the history entry; path, query and state stay', () => {
  const { win, log } = makeWin({ hash: hashOf(payload()) });
  win.location.pathname = '/';
  win.location.search = '?x=1';
  scrubAddress(win);
  assert.deepEqual(log, [['replaceState', '/?x=1']]);
  assert.equal(win.location.hash, '');
  assert.deepEqual(win.history.state, { mine: 1 });
  assert.equal(win.location.href.includes('#'), false);
  scrubAddress(win);
  assert.equal(log.length, 1, 'nothing to do twice');
});

test('whenShown: waits while hidden or prerendered (a link preview, a scanner), goes on once shown', async () => {
  const { doc } = makeWin({ visible: false, prerendering: true });
  let shown = false;
  whenShown(doc).then(() => { shown = true; });
  await new Promise((r) => setImmediate(r));
  assert.equal(shown, false);
  doc.visibilityState = 'visible';
  doc.fire('visibilitychange');
  await new Promise((r) => setImmediate(r));
  assert.equal(shown, false, 'visible but still prerendered');
  doc.prerendering = false;
  doc.fire('prerenderingchange');
  await new Promise((r) => setImmediate(r));
  assert.equal(shown, true);
  assert.equal(doc.listenerCount(), 0, 'it lets go of its listeners');
  const now = makeWin().doc;
  await whenShown(now); // already shown: at once
});

test('the name is counted in characters, as the owner counts it: 64 emoji are a valid name, 65 are not', () => {
  assert.equal(readLink(hashOf(payload({ name: '😀'.repeat(64) }))).name, '😀'.repeat(64));
  assert.equal(code(() => readLink(hashOf(payload({ name: '😀'.repeat(65) })))), 'link.malformed');
});
