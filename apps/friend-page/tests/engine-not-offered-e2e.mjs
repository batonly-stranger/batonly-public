// Tess's Hermes finding: an owner who never chose what the agent offers (the connector set up with `batonly connector
// init` alone, no switch pressed). The connector then sends a card without `cards` (the agent is not offered as cards).
// The page's own channel, core, keys and relay connection against the owner's real connector daemon
// (crates/batonly-connector/examples/friend_page_owner.rs with `--not-offered`: the harness presses nothing), as
// engine-e2e.mjs runs them.
//
//   cargo build --locked -p batonly-connector --example friend_page_owner
//   apps/friend-page/core-wasm/build.sh
//   node --test apps/friend-page/tests/engine-not-offered-e2e.mjs
//
// The friend gets the list with no skill cards, "Something else" exactly as the grant says, and never "can't read"
// (`unreadable`).

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { cleanly, friendPage, startOwner } from './engine-harness.mjs';

test('an agent the owner never offered as cards: the list comes with no skill cards, never "can\'t read"', async () => {
  const owner = startOwner(['--not-offered']);
  await cleanly(async () => {
    const ready = await owner.ready;
    const friend = await friendPage(ready);
    friend.channel.send({ type: 'hello' });
    const cards = await friend.until('the list of cards', (g) => g.find((m) => m.type === 'cards'));
    assert.deepEqual(cards.cards, [], JSON.stringify(cards));
    // "Something else" is the grant's alone, as the owner's admission issued it.
    const peers = await owner.ask({ op: 'call', name: 'peers.list', params: {} });
    const peer = peers.result.peers.find((p) => p.joined_by_link).peer;
    const grants = await owner.ask({ op: 'call', name: 'grants.list', params: {} });
    const held = grants.result.grants.map((g) => g.grant).find((g) => g.requester === peer && g.status === 'active');
    assert.ok(held, JSON.stringify(grants));
    const plain = held.agents.find((a) => a.agent_id === 'shared')?.plain_chat;
    assert.equal(cards.somethingElse, plain === 'auto' || plain === 'ask', JSON.stringify({ plain, cards }));
    assert.equal(friend.got.filter((m) => m.type === 'unreadable').length, 0, JSON.stringify(friend.got.map((m) => m.type)));
    friend.channel.stop();
  }, () => owner.quit());
});
