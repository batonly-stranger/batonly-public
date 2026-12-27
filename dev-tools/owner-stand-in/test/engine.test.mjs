// BATONLY-DEV-ONLY-STAND-IN: development and test tool; never part of a released page or app.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createStandIn, momentOf } from '../engine.mjs';

// A stand-in in manual mode, joined, with everything it says collected in `got`.
function setup(opts = {}) {
  const si = createStandIn({ stepMs: null, ...opts });
  const got = [];
  si.subscribe((m) => got.push(m));
  si.send({ type: 'hello' });
  const last = (type) => got.filter((m) => m.type === type).at(-1);
  const task = (id = 't1') => last('task').task.id === id ? last('task').task : got.filter((m) => m.type === 'task' && m.task.id === id).at(-1).task;
  const pass = (id = 't1', cardId = 'trip-plan', extra = {}) => si.send({ type: 'pass_card', id, cardId, ...extra });
  return { si, got, last, task, pass, c: si.control };
}

test('join: presence and the list of cards, with the owner name', () => {
  const { got } = setup();
  assert.equal(got[0].type, 'presence');
  assert.equal(got[0].reachable, true);
  assert.equal(got[1].type, 'cards');
  assert.equal(got[1].ownerName, 'Sam');
  assert.ok(got[1].cards.length >= 3);
  assert.equal(got[1].somethingElse, true);
  assert.ok(got[1].cards.some((c) => c.allowsFile) && got[1].cards.some((c) => !c.allowsFile));
  assert.ok(got[1].cards.some((c) => c.sentence.some((p) => p.gap && p.value === '')), 'a card with an empty gap');
});

test('no owner name: the page reads "your friend"', () => {
  const { got } = setup({ ownerName: null });
  assert.equal(got[1].ownerName, null);
});

test('computer off at the first open: presence only, then the list by itself when it is back', () => {
  const si = createStandIn({ stepMs: null });
  si.control.setComputerOn(false);
  const got = [];
  si.subscribe((m) => got.push(m));
  si.send({ type: 'hello' });
  assert.deepEqual(got.map((m) => m.type), ['presence']);
  assert.equal(got[0].reachable, false);
  si.control.setComputerOn(true);
  assert.deepEqual(got.map((m) => m.type), ['presence', 'presence', 'cards']);
});

test('sharing off at the first open looks the same to the page as computer off', () => {
  const si = createStandIn({ stepMs: null });
  si.control.setSharingOn(false);
  const got = [];
  si.subscribe((m) => got.push(m));
  si.send({ type: 'hello' });
  assert.deepEqual(got.map((m) => m.type), ['presence']);
  assert.equal(got[0].sharingOn, false);
});

test('moment 1, the agent has it, then back with you: done (version 1)', () => {
  const { task, pass, c } = setup();
  pass();
  assert.equal(momentOf(task()), 'agent_has_it');
  assert.equal(task().hand, 'agent');
  c.advance('t1');
  const t = task();
  assert.equal(momentOf(t), 'back_done');
  assert.equal(t.hand, 'friend');
  assert.equal(t.versions.length, 1);
  assert.equal(t.versions[0].n, 1);
  assert.equal(t.versions[0].title, 'Your trip plan');
  assert.ok(t.versions[0].text.length > 0);
  assert.equal(typeof t.versions[0].tookSeconds, 'number');
  assert.equal(typeof t.versions[0].webPages, 'number');
});

test('moment 2, the owner has it, when the owner asked to see each task', () => {
  const { task, pass, c } = setup();
  c.setAskEachTask(true);
  pass();
  assert.equal(momentOf(task()), 'owner_has_it');
  assert.equal(task().hand, 'owner');
  assert.equal(c.approve('t1'), true);
  assert.equal(momentOf(task()), 'agent_has_it');
});

test('declined: not done, the cause is a code, no words from the owner', () => {
  const { task, pass, c } = setup();
  c.setAskEachTask(true);
  pass();
  c.decline('t1');
  const t = task();
  assert.equal(momentOf(t), 'back_not_done');
  assert.deepEqual(t.cause, { code: 'declined' });
});

test('moment 3, still with you: computer off, then it goes over by itself', () => {
  const { task, pass, c } = setup();
  c.setComputerOn(false);
  pass();
  assert.equal(momentOf(task()), 'still_with_you');
  assert.equal(task().reason, 'owner_off');
  assert.equal(task().hand, 'friend');
  c.setComputerOn(true);
  assert.equal(momentOf(task()), 'agent_has_it');
});

test('still with you: sharing off has its own reason', () => {
  const { task, pass, c } = setup();
  c.setSharingOn(false);
  pass();
  assert.equal(task().reason, 'sharing_off');
  c.setSharingOn(true);
  assert.equal(momentOf(task()), 'agent_has_it');
});

test('still with you: paused after a six-word check; it stays until unpaused', () => {
  const { task, pass, c } = setup();
  c.setPaused(true);
  pass();
  assert.equal(task().reason, 'paused');
  c.setComputerOn(false);
  c.setComputerOn(true);
  assert.equal(momentOf(task()), 'still_with_you', 'a computer coming back does not lift the pause');
  c.setPaused(false);
  assert.equal(momentOf(task()), 'agent_has_it');
});

test('a card the agent was working on is ended when the computer goes off: stopped before it finished', () => {
  const { task, pass, c } = setup();
  pass();
  c.setComputerOn(false);
  assert.equal(momentOf(task()), 'back_not_done');
  assert.deepEqual(task().cause, { code: 'agent_stopped' });
  assert.equal(task().hand, 'friend');
});

test('same for sharing switched off', () => {
  const { task, pass, c } = setup();
  pass();
  c.setSharingOn(false);
  assert.deepEqual(task().cause, { code: 'agent_stopped' });
});

test('a pause ends a card the agent had, with the paused cause', () => {
  const { task, pass, c } = setup();
  pass();
  c.setPaused(true);
  assert.deepEqual(task().cause, { code: 'paused' });
});

test('moment 4, back with you: one question; the answer gets the piece', () => {
  const { task, pass, c, si } = setup();
  c.setScenario('question');
  pass();
  c.advance('t1');
  const t = task();
  assert.equal(momentOf(t), 'back_one_question');
  assert.equal(t.hand, 'friend');
  assert.ok(t.question.length > 0);
  si.send({ type: 'answer', id: 't1', text: 'In May' });
  assert.equal(momentOf(task()), 'agent_has_it');
  c.advance('t1');
  assert.equal(momentOf(task()), 'back_done');
  assert.equal(task().versions.length, 1);
});

test('moment 6, back with you: not done, with a cause code', () => {
  const { task, pass, c } = setup();
  c.setScenario('fail', 'limit_time');
  pass();
  c.advance('t1');
  assert.equal(momentOf(task()), 'back_not_done');
  assert.deepEqual(task().cause, { code: 'limit_time' });
});

test('ask for a change: Version 2, and Version 1 stays', () => {
  const { task, pass, c, si } = setup();
  pass();
  c.advance('t1');
  si.send({ type: 'ask_change', id: 't1', note: 'shorter please' });
  assert.equal(momentOf(task()), 'agent_has_it');
  assert.equal(task().versions.length, 1, 'Version 1 is still there while Version 2 is made');
  c.advance('t1');
  const t = task();
  assert.equal(momentOf(t), 'back_done');
  assert.deepEqual(t.versions.map((v) => v.n), [1, 2]);
  assert.match(t.versions[1].text, /shorter please/);
  assert.notEqual(t.versions[0].text, t.versions[1].text);
});

test('a change asked for while the computer is off waits, and goes by itself', () => {
  const { task, pass, c, si } = setup();
  pass();
  c.advance('t1');
  c.setComputerOn(false);
  si.send({ type: 'ask_change', id: 't1', note: 'x' });
  assert.equal(momentOf(task()), 'still_with_you');
  c.setComputerOn(true);
  c.advance('t1');
  assert.equal(task().versions.length, 2);
});

test('piece kinds: long, and as a file', () => {
  const a = setup();
  a.c.setPieceKind('long');
  a.pass();
  a.c.advance('t1');
  assert.ok(a.task().versions[0].text.split('\n').length > 40);
  const b = setup();
  b.c.setPieceKind('file');
  b.pass('t1', 'summarise');
  b.c.advance('t1');
  assert.equal(b.task().versions[0].file.name, 'summary.txt');
});

test('take it back, in every moment where the card is not in the friend\'s hand', () => {
  for (const make of [
    (x) => x.pass(), // agent has it
    (x) => { x.c.setAskEachTask(true); x.pass(); }, // owner has it
    (x) => { x.c.setComputerOn(false); x.pass(); }, // still with you
    (x) => { x.c.setScenario('question'); x.pass(); x.c.advance('t1'); }, // one question
  ]) {
    const x = setup();
    make(x);
    x.si.send({ type: 'take_back', id: 't1' });
    assert.equal(momentOf(x.task()), 'taken_back');
    assert.equal(x.task().hand, 'friend');
  }
});

test('a taken-back card is not worked on later', () => {
  const { task, pass, c, si } = setup();
  c.setComputerOn(false);
  pass();
  si.send({ type: 'take_back', id: 't1' });
  c.setComputerOn(true);
  assert.equal(momentOf(task()), 'taken_back');
});

test('something else: one box of words', () => {
  const { task, pass, c } = setup();
  pass('t1', 'something-else', { text: 'Name a good book' });
  c.advance('t1');
  assert.equal(task().versions[0].title, 'Your answer');
});

test('something else switched off is refused', () => {
  const { got, pass, c } = setup();
  c.setSomethingElse(false);
  pass('t1', 'something-else', { text: 'x' });
  assert.equal(got.at(-1).code, 'unknown_card');
});

test('refusals: bad message, unknown card, duplicate, unknown task, wrong state, empty gap, not joined', () => {
  const { got, si, pass } = setup();
  const code = () => got.at(-1).code;
  si.send({ type: 'nonsense' });
  assert.equal(code(), 'bad_message');
  pass('t1', 'no-such-card');
  assert.equal(code(), 'unknown_card');
  si.send({ type: 'take_back', id: 'nope' });
  assert.equal(code(), 'unknown_task');
  pass('t1');
  pass('t1');
  assert.equal(code(), 'duplicate_task');
  si.send({ type: 'answer', id: 't1', text: 'x' });
  assert.equal(code(), 'bad_state');
  pass('t2', 'reply-draft');
  assert.equal(code(), 'gap_empty');
  pass('t3', 'reply-draft', { gaps: { tone: 'formal' } });
  assert.equal(got.at(-1).type, 'task');
  const fresh = createStandIn({ stepMs: null });
  const out = [];
  fresh.subscribe((m) => out.push(m));
  fresh.send({ type: 'pass_card', id: 'x', cardId: 'trip-plan' });
  assert.equal(out[0].code, 'not_joined');
});

test('list_tasks gives every task, for a returning friend', () => {
  const { got, pass, si } = setup();
  pass('a');
  pass('b', 'summarise');
  si.send({ type: 'list_tasks' });
  assert.deepEqual(got.at(-1).tasks.map((t) => t.id), ['a', 'b']);
});

test('nothing sent to the friend carries a device code, byte size, file type or cost', () => {
  const { got, pass, c } = setup();
  pass();
  c.advance('t1');
  const text = JSON.stringify(got);
  for (const bad of ['device', 'bytes', 'cost', 'usd', 'turns', 'text/plain', 'shared-hermes']) {
    assert.ok(!text.includes(bad), `found ${bad}`);
  }
});

test('timed steps: with stepMs the agent finishes by itself', async () => {
  const si = createStandIn({ stepMs: 5 });
  const got = [];
  si.subscribe((m) => got.push(m));
  si.send({ type: 'hello' });
  si.send({ type: 'pass_card', id: 't1', cardId: 'trip-plan' });
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(got.at(-1).task.state, 'done');
  si.control.close();
});
