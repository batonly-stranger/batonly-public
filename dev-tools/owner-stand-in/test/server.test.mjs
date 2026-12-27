// BATONLY-DEV-ONLY-STAND-IN: development and test tool; never part of a released page or app.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createStandIn } from '../engine.mjs';
import { createServer } from '../server.mjs';

const SERVER = fileURLToPath(new URL('../server.mjs', import.meta.url));

async function start() {
  const si = createStandIn({ stepMs: null });
  const server = createServer(si);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (path, body, headers = {}) =>
    fetch(base + path, { method: 'POST', body: JSON.stringify(body), headers: { 'content-type': 'application/json', ...headers } });
  return { si, server, base, post, stop: () => { server.closeAllConnections(); server.close(); } };
}

test('the page can join, pass a card and read the piece over HTTP and events', async () => {
  const { base, post, si, stop } = await start();
  const ac = new AbortController();
  const res = await fetch(base + '/events', { signal: ac.signal });
  const reader = res.body.getReader();
  const seen = [];
  let buf = '';
  const readUntil = async (n) => {
    while (seen.length < n) {
      const { value } = await reader.read();
      buf += new TextDecoder().decode(value);
      let i;
      while ((i = buf.indexOf('\n\n')) >= 0) {
        const chunk = buf.slice(0, i);
        buf = buf.slice(i + 2);
        if (chunk.startsWith('data: ')) seen.push(JSON.parse(chunk.slice(6)));
      }
    }
  };
  await post('/message', { type: 'hello' });
  await post('/message', { type: 'pass_card', id: 't1', cardId: 'trip-plan' });
  await post('/control', { action: 'advance', id: 't1' });
  await readUntil(4);
  assert.deepEqual(seen.map((m) => m.type), ['presence', 'cards', 'task', 'task']);
  assert.equal(seen.at(-1).task.state, 'done');
  assert.equal(si.control.state().tasks.length, 1);
  ac.abort();
  stop();
});

test('control: an unknown action and a bad body are refused, and Object keys do not leak', async () => {
  const { post, stop } = await start();
  assert.equal((await post('/control', { action: 'constructor' })).status, 400);
  assert.equal((await post('/control', { action: 'nope' })).status, 400);
  assert.equal((await post('/control', { action: 'scenario', name: 'bogus' })).status, 400);
  assert.equal((await post('/message', { type: 'zzz' })).status, 200); // refused inside, as an error event
  stop();
});

test('CORS: only pages from this computer', async () => {
  const { base, stop } = await start();
  const ok = await fetch(base + '/state', { headers: { origin: 'http://localhost:5173' } });
  assert.equal(ok.headers.get('access-control-allow-origin'), 'http://localhost:5173');
  const no = await fetch(base + '/state', { headers: { origin: 'https://example.com' } });
  assert.equal(no.headers.get('access-control-allow-origin'), null);
  stop();
});

test('the control panel opens', async () => {
  const { base, stop } = await start();
  const html = await (await fetch(base + '/')).text();
  assert.match(html, /DEV ONLY/);
  stop();
});

test('it will not listen beyond this computer, nor run in production', () => {
  const a = spawnSync(process.execPath, [SERVER, '--host', '0.0.0.0'], { encoding: 'utf8' });
  assert.equal(a.status, 1);
  assert.match(a.stderr, /this computer only/);
  const b = spawnSync(process.execPath, [SERVER], { encoding: 'utf8', env: { ...process.env, NODE_ENV: 'production' } });
  assert.equal(b.status, 1);
  assert.match(b.stderr, /development tool/);
});

test('a POST that is not application/json is refused with 415 and changes nothing', async () => {
  const { base, si, stop } = await start();
  for (const type of ['text/plain', 'application/x-www-form-urlencoded', 'multipart/form-data; boundary=x', undefined]) {
    for (const path of ['/control', '/message']) {
      const headers = type ? { 'content-type': type } : {};
      const res = await fetch(base + path, { method: 'POST', body: JSON.stringify({ action: 'computerOff', type: 'hello' }), headers });
      // fetch gives a string body text/plain by default, so `undefined` is checked as text/plain too
      assert.equal(res.status, 415, `${path} ${type}`);
    }
  }
  assert.equal(si.control.state().computerOn, true);
  assert.equal(si.control.state().joined, false);
  // with a charset it is still accepted
  const ok = await fetch(base + '/control', { method: 'POST', body: '{"action":"computerOff"}', headers: { 'content-type': 'Application/JSON; charset=utf-8' } });
  assert.equal(ok.status, 200);
  stop();
});

test('every JSON answer, /state included, is no-store', async () => {
  const { base, stop } = await start();
  assert.equal((await fetch(base + '/state')).headers.get('cache-control'), 'no-store');
  assert.equal((await fetch(base + '/nope')).headers.get('cache-control'), 'no-store');
  stop();
});
