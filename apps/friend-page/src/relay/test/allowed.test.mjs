// Only the relay the page was built for (N12).
import { test } from "node:test";
import assert from "node:assert/strict";
import { relayIdOf, relayUrlFor } from "../allowed.mjs";
import { Backoff } from "../backoff.mjs";

const PAGE = "wss://relay.batonly.ai";

test("the page's own relay, written either way, dials /v1/ws on it", () => {
  for (const link of ["wss://relay.batonly.ai/v1/ws", "wss://relay.batonly.ai", "wss://relay.batonly.ai/", "wss://RELAY.batonly.ai:443/v1/ws"]) {
    assert.equal(relayUrlFor(link, PAGE), "wss://relay.batonly.ai/v1/ws", link);
  }
  assert.equal(relayUrlFor("wss://staging.example:2096/v1/ws", "wss://staging.example:2096"), "wss://staging.example:2096/v1/ws");
  assert.equal(relayUrlFor("ws://127.0.0.1:9000/v1/ws", "ws://127.0.0.1:9000"), "ws://127.0.0.1:9000/v1/ws");
});

test("any other relay is refused before anything is dialled", () => {
  for (const link of [
    "wss://mine.example/v1/ws",
    "wss://relay.batonly.ai.evil.example/v1/ws",
    "wss://evil.example/v1/ws#relay.batonly.ai",
    "wss://relay.batonly.ai@evil.example/v1/ws",
    "wss://user@relay.batonly.ai/v1/ws",
    "wss://relay.example:8443/v1/ws",
    "ws://relay.batonly.ai/v1/ws",
    "https://relay.batonly.ai/v1/ws",
    "wss://relay.batonly.ai/v1/stream",
    "wss://relay.batonly.ai/v1/ws?x=1",
    "wss://relay.batonly.ai/v1/ws#",
    "ws://127.0.0.1:9000/v1/ws",
    "",
    "not a url",
  ]) {
    assert.throws(() => relayUrlFor(link, PAGE), { code: "relay.not_for_page" }, link);
  }
  assert.throws(() => relayUrlFor("ws://10.0.0.1/v1/ws", "ws://10.0.0.1"), { code: "relay.bad_url" }, "a page build for plain ws off loopback");
});

test("relay_id is the dialled host without the port", () => {
  assert.equal(relayIdOf("wss://relay.batonly.ai/v1/ws"), "relay.batonly.ai");
  assert.equal(relayIdOf("wss://staging.example:2096/v1/ws"), "staging.example");
  assert.equal(relayIdOf("ws://127.0.0.1:9000/v1/ws"), "127.0.0.1");
  assert.equal(relayIdOf("ws://[::1]:9000/v1/ws"), "::1");
});

test("backoff: doubles to the maximum, jittered into [w/2, w), and starts over after a stable connection", () => {
  const b = new Backoff({ min: 500, max: 30_000, stableFor: 30_000, random: () => 0.999999 });
  const waits = [];
  for (let i = 0; i < 8; i++) waits.push(b.wait());
  assert.deepEqual(waits.map((w) => Math.round(w / 100) * 100), [500, 1000, 2000, 4000, 8000, 16_000, 30_000, 30_000]);
  b.connectionEnded(30_000);
  assert.ok(b.wait() < 500);
  const low = new Backoff({ min: 500, max: 30_000, stableFor: 30_000, random: () => 0 });
  assert.equal(low.wait(), 250);
  assert.equal(low.wait(5_000), 5_000, "never below the relay's retry_after");
  assert.equal(low.wait(), 5_000, "and the next grows from it");
});

test("backoff: a connection up at least as long as the next wait does not double it", () => {
  const b = new Backoff({ min: 1_000, max: 60_000, stableFor: 30_000, random: () => 0.999999 });
  b.wait();
  b.wait();
  b.connectionEnded(5_000);
  assert.equal(Math.round(b.wait() / 100) * 100, 4_000);
  assert.equal(Math.round(b.wait() / 100) * 100, 4_000);
  assert.equal(Math.round(b.wait() / 100) * 100, 8_000);
});
