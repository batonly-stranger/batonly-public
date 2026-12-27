// Coming back (C39, #1440) on the real engine: the page's own channel, core, keys and relay connection against the
// owner's real connector daemon (crates/batonly-connector/examples/friend_page_owner.rs), as engine-e2e.mjs runs them.
//
//   cargo build --locked -p batonly-connector --example friend_page_owner
//   apps/friend-page/core-wasm/build.sh
//   node --test apps/friend-page/tests/engine-coming-back-e2e.mjs
//
// What ends a friend's access reaches the page as the code its screen is drawn from (list/link-endings.mjs), and a
// friend who comes back with a new key (lost browser data, another browser) gets in as N17 decided: a new device, by
// a new link, and nothing of the old one.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { friendPage, joined } from './engine-harness.mjs';

const refusedWith = (code) => (g) => g.find((m) => m.type === 'refused' && m.code === code);
const refusedAny = (codes) => (g) => g.find((m) => m.type === 'refused' && codes.includes(m.code));

test('the owner takes the access back (grant.revoke): the page ends on removed, and nothing more is sent', async () => {
  const w = await joined();
  try {
    const [{ peer }] = await w.friendPeer();
    const r = await w.owner.ask({ op: 'call', name: 'grant.revoke', params: { peer, reason: '' } });
    assert.equal(r.ok, true, JSON.stringify(r));
    await w.friend.until('removed', refusedWith('invite.removed'));
    const before = w.friend.got.length;
    w.pass('after-revoke');
    await w.friend.until('the pass refused on the page', (g) => g.slice(before).find((m) => m.type === 'error' && m.replyTo === 'after-revoke'));
    assert.equal(w.friend.got.slice(before).find((m) => m.replyTo === 'after-revoke').code, 'not_joined');
  } finally {
    await w.stop();
  }
});

test('the owner removes the friend (peer.remove): the page ends on removed', async () => {
  const w = await joined();
  try {
    const [f] = await w.friendPeer();
    await w.removeFriend(f);
    await w.friend.until('removed', refusedWith('invite.removed'));
  } finally {
    await w.stop();
  }
});

test('a lost key: the used link ends on the used-link screen; with a new link the new device gets in as N17 decided', async () => {
  const w = await joined();
  const pages = [];
  try {
    // The friend's first card spends the link (N3).
    await w.owner.ask({ op: 'script', do: 'complete', text: 'Day one: the river.' });
    w.pass('first');
    await w.friend.until('the first card back', w.friend.state('first', 'done'));
    const [old] = await w.friendPeer();

    // The browser lost its data: a new key, on the same link. One screen covers it and a used link.
    const lost = await friendPage(w.ready);
    pages.push(lost);
    lost.channel.send({ type: 'hello' });
    await lost.until('the used-link answer', refusedAny(['invite.link_used', 'invite.used_up']));
    // The page ends on that screen and stops its channel (list/page.mjs), before the friend opens a new link in it.
    lost.channel.stop();

    // A new link from the owner: the new key is a new device, a new friend to the owner (N17). While the old device
    // holds the agent, it is lent to someone else (C17), and the owner has a notice.
    const link = await w.newLink();
    const fresh = await friendPage(link, { browser: lost.browser });
    pages.push(fresh);
    fresh.channel.send({ type: 'hello' });
    await fresh.until('lent to someone else', refusedWith('invite.agent_busy'));
    fresh.channel.stop();

    // The owner removes the old device (the browser that lost its key); the friend opens the new link again: in.
    await w.removeFriend(old);
    const back = await friendPage(link, { browser: lost.browser });
    pages.push(back);
    back.channel.send({ type: 'hello' });
    const cards = await back.until('the list of cards', (g) => g.find((m) => m.type === 'cards' && m.cards.length > 0));
    assert.equal(cards.ownerName, 'Sam');
    const now = await w.friendPeer();
    assert.deepEqual(now.map((p) => p.peer).includes(old.peer), false, 'the old device is gone');
    // Nothing of the old device's cards comes to the new one.
    back.channel.send({ type: 'list_tasks' });
    const tasks = await back.until('its tasks', (g) => g.find((m) => m.type === 'tasks'));
    assert.deepEqual(tasks.tasks, []);
  } finally {
    for (const p of pages) p.channel.stop();
    await w.stop();
  }
});

test('removed, then a new link in the same browser: the page joins again on its own key', async () => {
  const w = await joined();
  let back;
  try {
    const [f] = await w.friendPeer();
    await w.removeFriend(f);
    await w.friend.until('removed', refusedWith('invite.removed'));
    w.friend.channel.stop();

    back = await friendPage(await w.newLink(), { browser: w.friend.browser });
    back.channel.send({ type: 'hello' });
    const cards = await back.until('the list of cards', (g) => g.find((m) => m.type === 'cards' && m.cards.length > 0));
    assert.equal(cards.ownerName, 'Sam');
  } finally {
    back?.channel.stop();
    await w.stop();
  }
});

test('a second device opens the link before the first card: the first page ends on replaced, not removed', async () => {
  const w = await joined();
  let second;
  try {
    second = await friendPage(w.ready);
    second.channel.send({ type: 'hello' });
    await second.until('the second device in', (g) => g.find((m) => m.type === 'cards' && m.cards.length > 0));
    await w.friend.until('replaced', refusedWith('invite.replaced'));
    assert.equal(w.friend.got.some((m) => m.type === 'refused' && m.code === 'invite.removed'), false, 'never shown as removed');
  } finally {
    second?.channel.stop();
    await w.stop();
  }
});

test('the harness opens one live page per browser, as a real browser lets one tab hold the relay connection', async () => {
  const w = await joined();
  try {
    await assert.rejects(friendPage(w.ready, { browser: w.friend.browser }), /a page of this browser is still open/);
    w.friend.channel.stop();
    const again = await friendPage(w.ready, { browser: w.friend.browser });
    again.channel.stop();
  } finally {
    await w.stop();
  }
});
