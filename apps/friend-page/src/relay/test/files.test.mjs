// A friend's file to and from the relay's file store (C38): only the page's own store, the exact size, no redirect.
//   node --test "apps/friend-page/src/relay/test/*.test.mjs"
import { test } from "node:test";
import assert from "node:assert/strict";
import { download, storeUrl, upload } from "../files.mjs";

const STORE = "https://files.example";

test("only an address on the page's own file store is fetched", () => {
  assert.equal(storeUrl("https://files.example/v1/blobs/b?sig=1", STORE).pathname, "/v1/blobs/b");
  for (const bad of [
    "https://other.example/v1/blobs/b", "http://files.example/v1/blobs/b", "https://files.example:444/x",
    "https://user:pw@files.example/x", "javascript:alert(1)", "not an address",
  ]) {
    assert.throws(() => storeUrl(bad, STORE), (e) => e.code === "relay.bad_url", bad);
  }
});

test("upload: one PUT of the sealed bytes, no credentials, no redirect; a refusal or no answer is relay.transfer", async () => {
  const seen = [];
  const fetch = async (url, init) => { seen.push({ url, ...init }); return new Response(null, { status: 200 }); };
  const bytes = new Uint8Array(56);
  await upload({ url: `${STORE}/u`, method: "PUT" }, bytes, { fileStore: STORE, fetch });
  assert.deepEqual([seen[0].url, seen[0].method, seen[0].body, seen[0].redirect, seen[0].credentials], [`${STORE}/u`, "PUT", bytes, "error", "omit"]);
  await assert.rejects(upload({ url: `${STORE}/u` }, bytes, { fileStore: STORE, fetch: async () => new Response(null, { status: 403 }) }), (e) => e.code === "relay.transfer" && !e.message.includes(STORE));
  await assert.rejects(upload({ url: `${STORE}/u` }, bytes, { fileStore: STORE, fetch: async () => { throw new TypeError("offline"); } }), (e) => e.code === "relay.transfer");
  await assert.rejects(upload({ url: `${STORE}/u`, method: "POST" }, bytes, { fileStore: STORE, fetch }), (e) => e.code === "relay.bad_request");
  await assert.rejects(upload({ url: "https://evil.example/u" }, bytes, { fileStore: STORE, fetch }), (e) => e.code === "relay.bad_url");
  assert.equal(seen.length, 1);
});

test("download: exactly the size the relay gave; longer or shorter is relay.transfer", async () => {
  const body = (n) => async () => new Response(new Uint8Array(n).fill(7), { status: 200 });
  const got = await download({ url: `${STORE}/d`, size: 60 }, { fileStore: STORE, fetch: body(60) });
  assert.equal(got.byteLength, 60);
  assert.equal(got[59], 7);
  await assert.rejects(download({ url: `${STORE}/d`, size: 60 }, { fileStore: STORE, fetch: body(61) }), (e) => e.code === "relay.transfer");
  await assert.rejects(download({ url: `${STORE}/d`, size: 60 }, { fileStore: STORE, fetch: body(59) }), (e) => e.code === "relay.transfer");
  await assert.rejects(download({ url: `${STORE}/d`, size: 60 }, { fileStore: STORE, fetch: async () => new Response(null, { status: 404 }) }), (e) => e.code === "relay.transfer");
  await assert.rejects(download({ url: `${STORE}/d` }, { fileStore: STORE, fetch: body(1) }), (e) => e.code === "relay.bad_request");
});
