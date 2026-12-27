#!/usr/bin/env node
// BATONLY-DEV-ONLY-STAND-IN: development and test tool; never part of a released page or app.
//
// A thin HTTP wrapper round engine.mjs, on this computer only:
//   GET  /events    server-sent events: every message the owner's computer sends (JSON per `data:` line)
//   POST /message   one message from the friend's page (JSON body)
//   POST /control   an owner-side lever: {"action": "computerOff"} (see ACTIONS)
//   GET  /state     the stand-in's settings and tasks, for debugging
//   GET  /          a small control panel, to show each moment by hand
//
// node dev-tools/owner-stand-in/server.mjs [--port 8787] [--step-ms 1500|manual] [--owner-name Sam|none]

import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { createStandIn } from './engine.mjs';
import { PANEL_HTML } from './panel.mjs';

// Every lever the control panel and POST /control offer.
export const ACTIONS = {
  computerOn: (c) => c.setComputerOn(true),
  computerOff: (c) => c.setComputerOn(false),
  sharingOn: (c) => c.setSharingOn(true),
  sharingOff: (c) => c.setSharingOn(false),
  pause: (c) => c.setPaused(true),
  unpause: (c) => c.setPaused(false),
  askEachTask: (c, a) => c.setAskEachTask(a.on !== false),
  scenario: (c, a) => c.setScenario(a.name, a.cause),
  pieceKind: (c, a) => c.setPieceKind(a.kind),
  ownerName: (c, a) => c.setOwnerName(a.name || null),
  somethingElse: (c, a) => c.setSomethingElse(a.on !== false),
  approve: (c, a) => c.approve(a.id),
  decline: (c, a) => c.decline(a.id),
  advance: (c, a) => (a.id ? c.advance(a.id) : c.advanceAll()),
  reset: (c) => c.reset(),
};

const MAX_BODY = 64 * 1024;
const LOOPBACK = new Set(['127.0.0.1', '::1', 'localhost']);

// Only pages served from this computer may talk to the stand-in.
function allowedOrigin(origin) {
  if (!origin) return null;
  try {
    const u = new URL(origin);
    return LOOPBACK.has(u.hostname) || u.hostname === '[::1]' ? origin : null;
  } catch {
    return null;
  }
}

function isJson(contentType) {
  return typeof contentType === 'string' && contentType.split(';')[0].trim().toLowerCase() === 'application/json';
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const parts = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(new Error('too big')); req.destroy(); return; }
      parts.push(c);
    });
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(parts).toString('utf8') || '{}')); } catch (e) { reject(e); }
    });
    req.on('error', reject);
  });
}

export function createServer(standIn) {
  const clients = new Set();
  standIn.subscribe((msg) => {
    for (const res of clients) res.write(`data: ${JSON.stringify(msg)}\n\n`);
  });

  const server = http.createServer(async (req, res) => {
    const origin = allowedOrigin(req.headers.origin);
    if (origin) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Headers', 'content-type');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    }
    const json = (code, body) => {
      res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(JSON.stringify(body));
    };
    const { pathname } = new URL(req.url, 'http://localhost');
    try {
      if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
      if (req.method === 'GET' && pathname === '/') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        return res.end(PANEL_HTML);
      }
      if (req.method === 'GET' && pathname === '/events') {
        res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store', connection: 'keep-alive' });
        res.write(': stand-in\n\n');
        clients.add(res);
        req.on('close', () => clients.delete(res));
        return;
      }
      if (req.method === 'GET' && pathname === '/state') return json(200, standIn.control.state());
      // Only application/json: text/plain and form types need no CORS preflight, so a page the
      // developer visits could otherwise write to the stand-in blind.
      if (req.method === 'POST' && !isJson(req.headers['content-type'])) {
        return json(415, { ok: false, error: 'content-type must be application/json' });
      }
      if (req.method === 'POST' && pathname === '/message') {
        standIn.send(await readJson(req));
        return json(200, { ok: true });
      }
      if (req.method === 'POST' && pathname === '/control') {
        const a = await readJson(req);
        const run = Object.hasOwn(ACTIONS, a.action) ? ACTIONS[a.action] : null;
        if (!run) return json(400, { ok: false, error: 'unknown action' });
        const result = run(standIn.control, a);
        return json(200, { ok: true, result: result ?? null });
      }
      json(404, { ok: false, error: 'not found' });
    } catch (e) {
      json(400, { ok: false, error: String(e.message || e) });
    }
  });
  server.on('close', () => { for (const res of clients) res.end(); clients.clear(); });
  return server;
}

function arg(argv, name, dflt) {
  const i = argv.indexOf(name);
  return i >= 0 && argv[i + 1] !== undefined ? argv[i + 1] : dflt;
}

export function main(argv) {
  if (process.env.NODE_ENV === 'production') {
    console.error('The owner stand-in is a development tool. It refuses to run with NODE_ENV=production.');
    process.exit(1);
  }
  const host = arg(argv, '--host', '127.0.0.1');
  if (!LOOPBACK.has(host)) {
    console.error(`The owner stand-in listens on this computer only (127.0.0.1 or ::1), not on ${host}.`);
    process.exit(1);
  }
  const port = Number(arg(argv, '--port', '8787'));
  const step = arg(argv, '--step-ms', '1500');
  const name = arg(argv, '--owner-name', 'Sam');
  const standIn = createStandIn({
    stepMs: step === 'manual' ? null : Number(step),
    ownerName: name === 'none' ? null : name,
  });
  const server = createServer(standIn);
  server.listen(port, host, () => {
    console.log(`Owner stand-in (dev only) on http://${host}:${server.address().port}/  (control panel at that address)`);
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main(process.argv.slice(2));
