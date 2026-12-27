// The causes on the owner's key (C67 part two, #1468; C16, C28): the friend's card on the real engine ends on the
// slip of each, with the owner's connector running friends' cards on the owner's key as it does (a metered Mode 1
// proxy, friends' cards on) against the OpenRouter stand-in (the harness's `--proxy`). The agent's model call is
// made by the harness on the agent's profile token while the fake runtime holds the card, as the agent makes it.
//
//   cargo build --locked -p batonly-connector --example friend_page_owner
//   apps/friend-page/core-wasm/build.sh
//   node --test apps/friend-page/tests/engine-key-e2e.mjs
//
// `friends_route_unknown` is not here: the connector never sends it (only `friends_route_unset`, mode2.rs); the
// page reads it as the same slip (wire.mjs causeOf, hands/moment.mjs).

import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';

import { joined } from './engine-harness.mjs';

let world;

before(async () => {
  world = await joined(['--proxy']);
});

after(async () => {
  await world?.stop();
});

// The agent's model call, once the card's session on the owner's key is open: the page shows the card worked on
// when the task is WORKING, a moment before the runtime has it and the proxy serves its session.
async function modelCall() {
  for (let i = 0; ; i++) {
    const call = await world.owner.ask({ op: 'model_call' });
    if (call.body?.error?.code !== 'task_ended') return call;
    assert.ok(i < 100, `the card's session never opened: ${JSON.stringify(call)}`);
    await new Promise((r) => setTimeout(r, 50));
  }
}

// First: no route is set until the start check runs (the harness leaves it to the test).
test('friends_route_unset: a card with no route on the owner\'s key is refused before it starts', async () => {
  const { owner, friend, pass, notDone } = world;
  pass('k-route');
  const t = await friend.until('not done', notDone('k-route'));
  assert.equal(t.cause.code, 'friends_route_unset');
  assert.ok(await owner.ask({ op: 'plan_route' }), 'the start check set a route');
});

test('friends_key_failed: OpenRouter refuses the owner\'s key on the card, and the card ends FAILED', async () => {
  const { owner, friend, pass, notDone } = world;
  await owner.ask({ op: 'script', do: 'block' });
  pass('k-key');
  await friend.until('working', friend.state('k-key', 'working'));
  await owner.ask({ op: 'owner_key', disabled: true });
  try {
    const call = await modelCall();
    assert.equal(call.status, 401, JSON.stringify(call));
    // The runtime holds the card a moment after the proxy serves its session: the release waits for it (a release
    // before it changed nothing, and the card stayed open into the next test).
    const r = await owner.ask({ op: 'release', do: 'fail' });
    assert.ok(r.released >= 1, JSON.stringify(r));
    const t = await friend.until('not done', notDone('k-key'));
    assert.equal(t.cause.code, 'friends_key_failed');
  } finally {
    await owner.ask({ op: 'owner_key', disabled: false });
  }
});

test('limit_cost: a call past the card\'s spend ends the card on that slip (the task reason cap_spend)', async () => {
  const { owner, friend, pass, notDone } = world;
  await owner.ask({ op: 'script', do: 'block' });
  pass('k-cost');
  await friend.until('working', friend.state('k-cost', 'working'));
  // The proxy fits each call to what is left of the card's spend (0.50 at admission), so the agent's calls go on
  // until the cap ends the session; the stand-in charges each about 0.04.
  let call = await modelCall();
  for (let i = 0; call.status === 200; i++) {
    assert.ok(i < 50, 'the spend cap never ended the card');
    call = await modelCall();
  }
  // A call that alone does not fit what is left is refused (413) and the session goes on: the agent then ends its
  // turn, and a turn that ends on that refusal ends the card on the cap (as the connector's mode2_e2e tests).
  if (call.status === 413) {
    assert.equal(call.body.error.code, 'request_over_cap', JSON.stringify(call));
    const r = await owner.ask({ op: 'release', do: 'complete', text: 'Half a plan.' });
    assert.ok(r.released >= 1, JSON.stringify(r));
  } else {
    assert.equal(call.status, 403, JSON.stringify(call));
  }
  // The end waits for the proxy's cost and BYOK lookups of the card's calls (`GET /generation`, first after 15 s:
  // batonly-proxy ProxyConfig::reconcile_delays), which the stand-in answers (not BYOK, the call's cost): about 15 s.
  // Unanswered, both gave up together a minute later and the BYOK one could end the card first (agent_failed).
  const t = await friend.until('not done', notDone('k-cost'), 150_000);
  assert.equal(t.cause.code, 'limit_cost');
});
