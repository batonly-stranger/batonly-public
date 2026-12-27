// The owner's computer and the friend's page for the tests on the real engine (C67 part two, #1468): the owner
// harness (crates/batonly-connector/examples/friend_page_owner.rs) driven over its stdin, and the page's own channel
// (src/engine), its real core (the shipped .wasm), its relay connection and its keys, in Node. Used by
// engine-e2e.mjs and engine-key-e2e.mjs. Nothing here ships.

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { createInterface } from 'node:readline';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { memoryBrowser } from '../core-wasm/browser-test/memory-store.mjs';
import { loadCore } from '../src/lib/core/core.js';
import { realChannels } from '../src/engine/real-channel.mjs';
import { readLink } from '../src/list/link.mjs';
import { RelayConnection } from '../src/relay/connection.mjs';

const page = resolve(fileURLToPath(new URL('..', import.meta.url)));
const repo = resolve(page, '../..');
const ownerBin = process.env.OWNER_BIN || join(repo, 'target/debug/examples/friend_page_owner');
const WASM = join(page, 'src/lib/core/batonly_core.wasm');
const WAIT_MS = 30_000;
// How often grantWith issues again after the grant moved on by itself (see there).
const GRANT_RETRIES = 3;

/**
 * Runs `body`, then `cleanup` whatever happened. A failure of `body` stays the one reported: a failing `cleanup` after
 * it is added to it, never put in its place (a clean-up that fails because the test stopped half way hid the cause of
 * merge-train/128's failure).
 */
export async function cleanly(body, cleanup) {
  let failed;
  let value;
  try {
    value = await body();
  } catch (e) {
    failed = e;
  }
  try {
    await cleanup();
  } catch (e) {
    if (!failed) throw e;
    throw new AggregateError([failed, e], `${failed.message} (and the clean-up after it failed: ${e.message})`);
  }
  if (failed) throw failed;
  return value;
}

// ---------------------------------------------------------------- the owner's computer

export function startOwner(args = []) {
  const child = spawn(ownerBin, args, { stdio: ['pipe', 'pipe', 'inherit'] });
  const lines = createInterface({ input: child.stdout });
  const answers = new Map();
  let n = 0;
  let readyLine;
  const ready = new Promise((ok, fail) => {
    readyLine = ok;
    child.once('exit', (code) => fail(new Error(`the owner harness stopped (${code})`)));
  });
  lines.on('line', (line) => {
    const v = JSON.parse(line);
    if (v.ready) return readyLine(v);
    answers.get(v.id)?.(v);
    answers.delete(v.id);
  });
  const ask = (c) => new Promise((ok, fail) => {
    const id = `c${++n}`;
    answers.set(id, (v) => (v.ok ? ok(v.result) : fail(new Error(`${c.op}: ${v.error}`))));
    child.stdin.write(`${JSON.stringify({ id, ...c })}\n`);
  });
  return {
    ready,
    ask,
    quit() {
      if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve();
      child.stdin.write('{"op":"quit"}\n');
      return new Promise((ok) => child.once('exit', ok));
    },
  };
}

// ---------------------------------------------------------------- the friend's page

// The browsers with a page still open (its channel not stopped). In a real browser one tab holds the relay connection
// (relay/connection.mjs, the Web Lock RELAY_LOCK) and the list stops its channel when it ends (list/page.mjs); here the
// connection has no lock, so two live pages of one browser, one key, would take the relay from each other and the
// owner's answers would go to whichever held it (merge-train/138: "the list of cards; got []"). One at a time.
const livePages = new WeakSet();

/**
 * A friend's page on the link `ready.link`. `browser`: the same browser again (its store and keys), for a page opened
 * again in it (C39), once the page before it is stopped (`channel.stop()`); a new one by default, which is a new device
 * with a new key.
 */
export async function friendPage(ready, { browser = memoryBrowser() } = {}) {
  if (livePages.has(browser)) {
    throw new Error('a page of this browser is still open: stop its channel first (a real browser lets one tab hold the relay connection)');
  }
  const bytes = await readFile(WASM);
  const linkRelay = readLink(`#${ready.link.split('#')[1]}`);
  const pageRelay = new URL(ready.relay).origin.replace(/^http/, 'ws');
  const open = realChannels({
    loadCore: () => loadCore(bytes),
    openStore: browser.openStore,
    locks: browser.locks,
    pageRelay,
    // The harness's relay serves its file store at its own address (memory backend, C38).
    fileStore: pageRelay.replace(/^ws/, 'http'),
    kind: 'mac',
    connect: (o) => new RelayConnection({
      ...o,
      onState: (st) => { if (process.env.E2E_DEBUG) console.error('relay', JSON.stringify(st)); },
      env: { locks: null, document: null, window: null },
    }),
    onFailed: (e) => console.error('the page\'s channel did not start:', e),
    onDrop: (where, e) => { if (process.env.E2E_DEBUG) console.error('dropped', where, e?.code ?? e); },
  });
  const opened = open({ link: linkRelay, relayUrl: linkRelay.relay });
  livePages.add(browser);
  const channel = {
    ...opened,
    stop() {
      livePages.delete(browser);
      return opened.stop();
    },
  };
  const got = [];
  const waiters = new Set();
  channel.subscribe((m) => {
    got.push(m);
    for (const w of [...waiters]) w();
  });
  const until = (what, f, ms = WAIT_MS) => new Promise((ok, fail) => {
    const check = () => {
      const v = f(got);
      if (v) { waiters.delete(check); clearTimeout(t); ok(v); }
    };
    const t = setTimeout(() => {
      waiters.delete(check);
      const shown = got.map((m) => (m.type === 'task' ? `task:${m.task.id}:${m.task.state}` : m.type === 'error' ? `error:${m.replyTo}:${m.code}` : m.type));
      fail(new Error(`timed out waiting for ${what}; got ${JSON.stringify(shown)}`));
    }, ms);
    waiters.add(check);
    check();
  });
  const taskOf = (id) => (g) => g.filter((m) => m.type === 'task' && m.task.id === id).at(-1)?.task;
  const state = (id, s) => (g) => { const t = taskOf(id)(g); return t?.state === s ? t : null; };
  return { channel, got, until, taskOf, state, link: linkRelay, browser };
}

// ---------------------------------------------------------------- one owner, one joined page

/** Starts the owner harness with `args`, joins its link from the page and waits for the list of cards. */
export async function joined(args = []) {
  const owner = startOwner(args);
  const ready = await owner.ready;
  const friend = await friendPage(ready);
  friend.channel.send({ type: 'hello' });
  const cards = await friend.until('the list of cards', (g) => g.find((m) => m.type === 'cards' && m.cards.length > 0));
  const trip = () => cards.cards.find((c) => c.id === 'trip-planner');
  const pass = (id, words = 'two days in Porto', notes = ['We like walking.']) => {
    const card = trip();
    const gap = card.sentence.find((p) => 'gap' in p);
    friend.channel.send({ type: 'pass_card', id, cardId: card.id, gaps: gap ? { [gap.gap]: words } : {}, notes });
  };
  const notDone = (id) => (g) => { const t = friend.taskOf(id)(g); return t?.state === 'not_done' ? t : null; };

  // The owner narrows the friend's grant from the app (`grant.issue`, as the app's own grant editor sends it): the
  // grant at admission (invite_admit.rs `admission_spec`) with `over` changed. The page takes the new revision and the
  // cards that come with it.
  //
  // A card the friend passed moves the grant on by itself a moment later (grant_reissue.rs: its access then ends 90
  // days after that card, a new revision). One that lands between reading the grant and issuing the change makes the
  // issue a change to a revision that is gone, refused as the owner's app would see it (daemon base_mismatch: "the
  // grant changed since you ran this"). Only that refusal, with the grant really moved on, is issued again on the new
  // revision, at most GRANT_RETRIES times, each said in the test's output; any other answer fails at once.
  // `beforeIssue(held)` runs once, between the first read and the first issue (the test of that race).
  async function peerOf() {
    const peers = await owner.ask({ op: 'call', name: 'peers.list', params: {} });
    return peers.result.peers.find((p) => p.joined_by_link).peer;
  }
  async function heldGrant(peer) {
    const grants = await owner.ask({ op: 'call', name: 'grants.list', params: {} });
    const held = grants.result.grants.map((g) => g.grant).find((g) => g.requester === peer && g.status === 'active');
    assert.ok(held, `the friend holds an active grant: ${JSON.stringify(grants)}`);
    return held;
  }
  function specOver(held, over) {
    return {
      skills: { 'trip-planner': 'auto' }, default_skill_policy: 'never', plain_chat: 'auto', modes: [1],
      wall_clock_s: 3600, spend_usd: '0.50', concurrent_tasks: 2, wait_s: 86400, unnamed_skills: 'unlisted', ...over,
      base_grant_id: held.grant_id, base_revision: held.revision,
    };
  }
  // `grant.issue` of `over` on the grant held now, as is: `{ r, held }` (the test of a lapse reads `r`).
  async function issueGrant(over) {
    const peer = await peerOf();
    const held = await heldGrant(peer);
    const r = await owner.ask({ op: 'call', name: 'grant.issue', params: { peer, spec: specOver(held, over) } });
    return { r, held };
  }
  async function grantWith(over, { beforeIssue } = {}) {
    const peer = await peerOf();
    let before;
    let retries = 0;
    for (let hook = beforeIssue; ; hook = undefined) {
      const held = await heldGrant(peer);
      if (hook) await hook(held);
      // It waits for a `cards` message after this issue. The page's cards carry no revision, so one sent for the
      // grant's own move just before can still be the one taken.
      before = friend.got.length;
      const r = await owner.ask({ op: 'call', name: 'grant.issue', params: { peer, spec: specOver(held, over) } });
      if (r.ok) break;
      const now = await heldGrant(peer);
      const moved = now.grant_id !== held.grant_id || now.revision !== held.revision;
      const stale = typeof r.error === 'string' && /since you ran this/.test(r.error);
      assert.ok(moved && stale && retries < GRANT_RETRIES, JSON.stringify(r));
      retries += 1;
      console.log(`grantWith: retry ${retries}: the grant moved from revision ${held.revision} to ${now.revision} `
        + `before the issue (${r.error})`);
    }
    await friend.until('the cards of the new grant', (g) => g.slice(before).find((m) => m.type === 'cards'));
    return retries;
  }

  // The owner's and the relay's clocks, each as its offset from real time (ms).
  const clocks = () => owner.ask({ op: 'clocks' });

  // `body` with the owner's clock `ms` ahead (negative: behind), then put back to exactly where it was, whatever
  // `body` did; a failure of `body` is never hidden by one of putting it back.
  async function ownerMoved(ms, body) {
    return withClock('owner_ms', 'advance_owner', ms, body);
  }
  async function relayMoved(ms, body) {
    return withClock('relay_ms', 'advance_relay', ms, body);
  }
  async function withClock(which, op, ms, body) {
    const start = (await clocks())[which];
    await owner.ask({ op, ms });
    return cleanly(body, async () => {
      const at = (await clocks())[which];
      await owner.ask({ op, ms: start - at });
      assert.equal((await clocks())[which], start, `${which} put back`);
    });
  }

  /** A new invite link from the owner's computer, as the app makes one (C39: "Ask Sam for a new link"). */
  async function newLink() {
    const made = await owner.ask({ op: 'call', name: 'invite.make', params: {} });
    assert.equal(made.ok, true, JSON.stringify(made));
    const l = await owner.ask({ op: 'call', name: 'invite.link', params: { invite: made.result.invite } });
    assert.equal(l.ok, true, JSON.stringify(l));
    return { ...ready, link: l.result.link };
  }

  /** The friends' devices as the owner's computer lists them (`peers.list`): `{peer, pin}` each. */
  async function friendPeer() {
    const peers = await owner.ask({ op: 'call', name: 'peers.list', params: {} });
    return peers.result.peers.filter((p) => p.joined_by_link).map((p) => ({ peer: p.peer, pin: p.pin }));
  }

  /** "Remove" on a friend, as the app sends it (`peer.remove` with the pin it listed, confirmed). */
  async function removeFriend(f) {
    const r = await owner.ask({ op: 'call', name: 'peer.remove', params: { peer: f.peer, pin: f.pin } });
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.result.outcome === 'paired_again', false, JSON.stringify(r));
    return r.result;
  }

  return {
    owner, ready, friend, cards, trip, pass, notDone, grantWith, issueGrant, clocks, ownerMoved, relayMoved, newLink,
    friendPeer, removeFriend,
    async stop() {
      friend.channel.stop();
      await owner.quit();
    },
  };
}
