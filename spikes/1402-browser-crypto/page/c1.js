// Spike #1402 (C1): the checks the throwaway page runs in each browser.
// Throwaway proof code; nothing here ships. Runs in a browser (index.html)
// and in Node (node-check.mjs), which has the same WebCrypto.

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();

export const b64u = {
  enc(bytes) {
    const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let s = "";
    for (const x of u8) s += String.fromCharCode(x);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  },
  dec(s) {
    const t = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
    return Uint8Array.from(t, (c) => c.charCodeAt(0));
  },
};

// The wasm module: one JSON-in, JSON-out entry point.
export async function loadCore(bytes) {
  let mem;
  const { instance } = await WebAssembly.instantiate(bytes, {
    env: {
      bc_random(ptr, len) {
        try {
          // getRandomValues takes at most 65536 bytes at a time.
          for (let off = 0; off < len; off += 65536) {
            const n = Math.min(65536, len - off);
            globalThis.crypto.getRandomValues(new Uint8Array(mem.buffer, ptr + off, n));
          }
          return 0;
        } catch {
          return 1;
        }
      },
    },
  });
  const x = instance.exports;
  mem = x.memory;
  return function call(req) {
    const input = enc.encode(JSON.stringify(req));
    const p = x.bc_in(input.length);
    new Uint8Array(x.memory.buffer, p, input.length).set(input);
    x.bc_call();
    const out = new Uint8Array(x.memory.buffer, x.bc_out_ptr(), x.bc_out_len());
    const ans = JSON.parse(new TextDecoder().decode(out));
    if (!ans.ok) throw new Error(ans.error);
    return ans.out;
  };
}

// PKCS#8 wrappers of a raw 32-byte private key (RFC 8410).
const PKCS8 = {
  Ed25519: "302e020100300506032b657004220420",
  X25519: "302e020100300506032b656e04220420",
};
function pkcs8(alg, raw) {
  const pre = PKCS8[alg].match(/../g).map((h) => parseInt(h, 16));
  return new Uint8Array([...pre, ...raw]);
}

async function rejects(p) {
  try {
    await p;
    return false;
  } catch {
    return true;
  }
}

// Deep equality, ignoring member order (the core sorts object members).
const sorted = (v) =>
  Array.isArray(v) ? v.map(sorted)
  : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sorted(v[k])]))
  : v;
const eq = (a, b) => JSON.stringify(sorted(a)) === JSON.stringify(sorted(b));

async function section(report, name, fn) {
  try {
    await fn();
  } catch (e) {
    report(`section ${name}`, false, `threw: ${(e && e.name) || ""} ${(e && e.message) || e}`.trim());
  }
}

// Everything but persistence across a reload. `report(name, ok, detail)`.
export async function runChecks(call, report) {
  // 1. The repo's test vectors through batonly-core built for wasm.
  for (const c of call({ op: "vectors" })) report(`core: ${c.name}`, c.ok);

  const V = call({ op: "vector_inputs" });
  // Shared between sections; a section that throws is reported and the
  // rest still run (one missing algorithm must not hide the others).
  let ed, x, edPub, xPub, myId;
  const ts = Date.now();
  const payload = { ...V.payload, seq: 1 };

  // 2. Keys the page can use but not copy: generated non-extractable.
  for (const [alg, usages] of [["Ed25519", ["sign", "verify"]], ["X25519", ["deriveBits"]]]) {
    await section(report, `2. ${alg} keys the page can use but not copy`, async () => {
      const pair = await subtle.generateKey({ name: alg }, false, usages);
      const k = pair.privateKey;
      report(`webcrypto: ${alg} key made non-extractable`, k.extractable === false);
      report(`webcrypto: ${alg} private key refuses pkcs8 export`, await rejects(subtle.exportKey("pkcs8", k)));
      report(`webcrypto: ${alg} private key refuses jwk export`, await rejects(subtle.exportKey("jwk", k)));
      const wrapper = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["wrapKey"]);
      report(
        `webcrypto: ${alg} private key refuses wrapKey`,
        await rejects(subtle.wrapKey("pkcs8", k, wrapper, { name: "AES-GCM", iv: new Uint8Array(12) })),
      );
      const pub = new Uint8Array(await subtle.exportKey("raw", pair.publicKey));
      report(`webcrypto: ${alg} public key exports raw (32 bytes)`, pub.length === 32);
      if (alg === "Ed25519") {
        ed = pair;
        edPub = pub;
        myId = b64u.enc(pub);
      } else {
        x = pair;
        xPub = pub;
      }
    });
  }

  // 3. The envelope vector, signed by WebCrypto with an imported
  await section(report, "3. The envelope vector, signed by WebCrypto with an imported", async () => {
    //    non-extractable copy of the vector's sender key.
    const vecEd = await subtle.importKey("pkcs8", pkcs8("Ed25519", b64u.dec(V.sender_seed)), { name: "Ed25519" }, false, ["sign"]);
    report("webcrypto: imported Ed25519 key is non-extractable", vecEd.extractable === false);
    const split = call({
      op: "seal_split", from: V.from, to: V.to, rpk: V.rpk, plaintext: V.plaintext,
      id: V.envelope.h.id, ts: V.envelope.h.ts, ttl: V.envelope.h.ttl, esk: V.esk, nonce: V.nonce,
    });
    report("split seal: ciphertext matches the vector byte for byte", split.ct === V.envelope.ct && eq(split.h, V.envelope.h));
    const vsig = b64u.enc(await subtle.sign({ name: "Ed25519" }, vecEd, b64u.dec(split.to_sign)));
    const sameSig = vsig === V.envelope.sig;
    // RFC 8032 signatures are deterministic; Safari's are randomised (MDN), so
    // a different signature is fine as long as strict verification accepts it.
    report("info: Ed25519 signature equals the vector's (RFC 8032 deterministic)", true, sameSig ? "yes" : "no: randomised signing");
    const vVerifies = call({ op: "verify", device_id: V.from, ctx: "batonly-envelope-v1", msg: b64u.enc(b64u.dec(split.to_sign).slice("batonly-envelope-v1\n".length)), sig: vsig });
    report("webcrypto: vector signature passes strict Ed25519 in the core", vVerifies === true);
    const vEnv = JSON.stringify({ h: split.h, ct: split.ct, sig: vsig });
    let opened;
    try {
      opened = call({ op: "open_core_as_a", envelope: vEnv });
    } catch (e) {
      opened = String(e);
    }
    report("core envelope::open accepts the WebCrypto-signed vector envelope", eq(opened, V.payload), eq(opened, V.payload) ? "" : String(opened));

  });
  // 4. Opening the vector with an imported non-extractable X25519 key.
  await section(report, "4. Opening the vector with an imported non-extractable X25519 key", async () => {
    const vecX = await subtle.importKey("pkcs8", pkcs8("X25519", b64u.dec(V.recipient_sk)), { name: "X25519" }, false, ["deriveBits"]);
    const epk = await subtle.importKey("raw", b64u.dec(V.envelope.h.epk), { name: "X25519" }, true, []);
    const vss = b64u.enc(await subtle.deriveBits({ name: "X25519", public: epk }, vecX, 256));
    report("webcrypto: X25519 deriveBits equals the vector's shared secret", vss === V.shared_secret);
    const vOpen = call({ op: "open_with_ss", envelope: V.envelope_text, ss: vss, rpk: V.rpk });
    report("split open: vector payload recovered", eq(vOpen, V.payload));

  });
  // 5. Round trips with the generated (never exportable) keys.
  await section(report, "5. Round trips with the generated (never exportable) keys", async () => {
    // 5a. Core seals to the page's X25519 key; the page opens it.
    const toMe = call({ op: "seal_core", rpk: b64u.enc(xPub), to: myId, ts, payload }).envelope;
    const h = JSON.parse(toMe).h;
    const epk2 = await subtle.importKey("raw", b64u.dec(h.epk), { name: "X25519" }, true, []);
    const ss2 = b64u.enc(await subtle.deriveBits({ name: "X25519", public: epk2 }, x.privateKey, 256));
    report("round trip: core seal -> WebCrypto key opens it", eq(call({ op: "open_with_ss", envelope: toMe, ss: ss2, rpk: b64u.enc(xPub) }), payload));
  });
  await section(report, "5b. WebCrypto-signed envelope and relay auth (Ed25519 only)", async () => {
    // 5b. The page seals and signs with its own key; core's open accepts it.
    const s2 = call({ op: "seal_split", from: myId, to: V.device_a, rpk: V.rpk, plaintext: b64u.enc(enc.encode(JSON.stringify(payload))), id: "019a7a3e-5c00-7000-8000-0000000000c1", ts, ttl: 3600 });
    const sig2 = b64u.enc(await subtle.sign({ name: "Ed25519" }, ed.privateKey, b64u.dec(s2.to_sign)));
    let o2;
    try {
      o2 = call({ op: "open_core_as_a", envelope: JSON.stringify({ h: s2.h, ct: s2.ct, sig: sig2 }) });
    } catch (e) {
      o2 = String(e);
    }
    report("round trip: WebCrypto-signed envelope -> core envelope::open", eq(o2, payload), eq(o2, payload) ? "" : String(o2));
    // 5c. A relay-auth style signature, and a tampered one.
    const authMsg = enc.encode('{"device_id":"' + myId + '","nonce":"n","relay_id":"relay.example","ts":1}');
    const ctxMsg = new Uint8Array([...enc.encode("batonly-relay-auth-v1\n"), ...authMsg]);
    const asig = new Uint8Array(await subtle.sign({ name: "Ed25519" }, ed.privateKey, ctxMsg));
    report("relay auth: WebCrypto signature passes strict Ed25519 in the core", call({ op: "verify", device_id: myId, ctx: "batonly-relay-auth-v1", msg: b64u.enc(authMsg), sig: b64u.enc(asig) }) === true);
    asig[5] ^= 1;
    report("relay auth: a tampered signature is refused", call({ op: "verify", device_id: myId, ctx: "batonly-relay-auth-v1", msg: b64u.enc(authMsg), sig: b64u.enc(asig) }) === false);

  });
  // 6. A low-order (all-zero) public key: the core refuses it; WebCrypto must too.
  await section(report, "6. A low-order (all-zero) public key: the core refuses it; WebCrypto must too", async () => {
    const zero = await subtle.importKey("raw", new Uint8Array(32), { name: "X25519" }, true, []).catch(() => null);
    if (!x) {
      report("info: X25519 low-order check not run", true, "no WebCrypto X25519 in this browser");
      return;
    }
    const lowOrderRefused = zero === null || (await rejects(subtle.deriveBits({ name: "X25519", public: zero }, x.privateKey, 256)));
    report("webcrypto: X25519 with a low-order public key is refused", lowOrderRefused);

  });
  // 7. Speed of the split route (seal + sign, derive + open), 50 rounds.
  await section(report, "7. Speed of the split route (seal + sign, derive + open), 50 rounds", async () => {
    const t0 = performance.now();
    for (let i = 0; i < 50; i++) {
      const sp = call({ op: "seal_split", from: myId, to: myId, rpk: b64u.enc(xPub), plaintext: b64u.enc(enc.encode(JSON.stringify(payload))), id: "019a7a3e-5c00-7000-8000-0000000000c2", ts, ttl: 3600 });
      const sg = b64u.enc(await subtle.sign({ name: "Ed25519" }, ed.privateKey, b64u.dec(sp.to_sign)));
      const ep = await subtle.importKey("raw", b64u.dec(sp.h.epk), { name: "X25519" }, true, []);
      const ss = b64u.enc(await subtle.deriveBits({ name: "X25519", public: ep }, x.privateKey, 256));
      call({ op: "open_with_ss", envelope: JSON.stringify({ h: sp.h, ct: sp.ct, sig: sg }), ss, rpk: b64u.enc(xPub) });
    }
    const per = (performance.now() - t0) / 50;
    report("speed: one seal+sign+open round", per < 100, `${per.toFixed(2)} ms`);
  });
  return { ed, x, myId, xPub: xPub && b64u.enc(xPub) };
}

// Persistence: keep the keys in IndexedDB, then (after a reload) use them.
function idb() {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open("batonly-c1-spike", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("keys");
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
async function idbDo(mode, fn) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction("keys", mode);
    const req = fn(tx.objectStore("keys"));
    tx.oncomplete = () => resolve(req.result);
    tx.onerror = () => reject(tx.error);
  });
}
export const store = {
  put: (k, v) => idbDo("readwrite", (s) => s.put(v, k)),
  get: (k) => idbDo("readonly", (s) => s.get(k)),
  clear: () => idbDo("readwrite", (s) => s.clear()),
};

// Each key is stored under its own entry: a value the browser cannot keep
// must not take the other key down with it.
export async function keep(report, kept) {
  await store.put("meta", { myId: kept.myId, xPub: kept.xPub });
  for (const k of ["ed", "x"]) {
    if (!kept[k]) continue;
    try {
      await store.put(k, kept[k].privateKey);
      const back = await store.get(k);
      report(`persistence: ${k === "ed" ? "Ed25519" : "X25519"} key reads back from IndexedDB on the same page`, !!back && back.extractable === false, back === null ? "read back: null" : "");
    } catch (e) {
      report(`persistence: ${k === "ed" ? "Ed25519" : "X25519"} key stored in IndexedDB`, false, String(e));
    }
  }
}

export async function checkStored(call, report, had) {
  const meta = await store.get("meta");
  if (had.ed) {
    const edKey = await store.get("ed");
    report("persistence: Ed25519 key read back after a reload", !!edKey, edKey === null ? "read back: null" : "");
    if (edKey) {
      report("persistence: Ed25519 key still non-extractable and refuses export after the reload", edKey.extractable === false && (await rejects(subtle.exportKey("pkcs8", edKey))));
      const msg = enc.encode("after reload");
      const sig = await subtle.sign({ name: "Ed25519" }, edKey, new Uint8Array([...enc.encode("batonly-c1\n"), ...msg]));
      report("persistence: the kept Ed25519 key still signs (strict verify in the core)", call({ op: "verify", device_id: meta.myId, ctx: "batonly-c1", msg: b64u.enc(msg), sig: b64u.enc(sig) }) === true);
    }
  }
  if (had.x) {
    const xKey = await store.get("x");
    report("persistence: X25519 key read back after a reload", !!xKey, xKey === null ? "read back: null" : "");
    if (xKey) {
      report("persistence: X25519 key still non-extractable and refuses export after the reload", xKey.extractable === false && (await rejects(subtle.exportKey("pkcs8", xKey))));
      const payload = { v: 1, seq: 2, type: "a2a.event", body: { a2a_version: "1.0", note: "after reload" } };
      const env = call({ op: "seal_core", rpk: meta.xPub, to: meta.myId, ts: Date.now(), payload }).envelope;
      const epk = await subtle.importKey("raw", b64u.dec(JSON.parse(env).h.epk), { name: "X25519" }, true, []);
      const ss = b64u.enc(await subtle.deriveBits({ name: "X25519", public: epk }, xKey, 256));
      report("persistence: the kept X25519 key still opens envelopes", eq(call({ op: "open_with_ss", envelope: env, ss, rpk: meta.xPub }), payload));
    }
  }
}
