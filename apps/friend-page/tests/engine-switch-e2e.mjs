// The owner's switches on the real engine (item 865): the page's own channel, core, keys and relay connection against
// the owner's real connector daemon (crates/batonly-connector/examples/friend_page_owner.rs), as engine-e2e.mjs runs
// them.
//
//   cargo build --locked -p batonly-connector --example friend_page_owner
//   apps/friend-page/core-wasm/build.sh
//   node --test apps/friend-page/tests/engine-switch-e2e.mjs
//
// The friend holds the grant at admission. The owner switching a card off, then "Something else" off, re-issues it
// as its next revision without them, and the open page drops the row and plain questions with no reload. Switch-on
// never widens a live grant (Sam, 16 Dec 2026): switching on again re-issues nothing. Its own file: every test here
// starts from a fresh join, since the tests in engine-e2e.mjs change the grant from the app (`grant.issue`), and a
// grant the owner issued is never re-issued by a switch.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { joined } from './engine-harness.mjs';

const AGENT = 'shared';
const SKILL = 'trip-planner';

/** The next `cards` message after `before` that `ok` holds of. */
const cardsAfter = (before, ok) => (g) => g.slice(before).find((m) => m.type === 'cards' && ok(m));

test('the owner switches the card off, then Something else: the open page drops both, with no reload', async () => {
  const w = await joined();
  try {
    assert.ok(w.trip(), JSON.stringify(w.cards));
    assert.equal(w.cards.somethingElse, true);

    let before = w.friend.got.length;
    let r = await w.owner.ask({ op: 'call', name: 'skill.switch_off', params: { agent: AGENT, skill: SKILL } });
    assert.equal(r.ok, true, JSON.stringify(r));
    const off = await w.friend.until('the cards without the trip planner', cardsAfter(before, (m) => !m.cards.some((c) => c.id === SKILL)));
    assert.equal(off.somethingElse, true);

    before = w.friend.got.length;
    r = await w.owner.ask({ op: 'call', name: 'sharing.something_else_off', params: { agent: AGENT } });
    assert.equal(r.ok, true, JSON.stringify(r));
    await w.friend.until('the cards without Something else', cardsAfter(before, (m) => m.somethingElse === false));

    // On again: switch-on never widens a live grant (Sam, 16 Dec 2026). The grant stays the one switched off.
    const peer = (await w.friendPeer())[0].peer;
    const held = async () => {
      const grants = await w.owner.ask({ op: 'call', name: 'grants.list', params: {} });
      return grants.result.grants.map((g) => g.grant).find((g) => g.requester === peer && g.status === 'active');
    };
    const closed = await held();
    for (const [name, params] of [['skill.switch_on', { agent: AGENT, skill: SKILL }], ['sharing.something_else_on', { agent: AGENT }]]) {
      r = await w.owner.ask({ op: 'call', name, params });
      assert.equal(r.ok, true, JSON.stringify(r));
    }
    await new Promise((ok) => setTimeout(ok, 1500));
    const after = await held();
    assert.equal(after.revision, closed.revision, 'switching on widened the grant');
    assert.equal(after.agents[0].plain_chat, 'never');
  } finally {
    await w.stop();
  }
});
