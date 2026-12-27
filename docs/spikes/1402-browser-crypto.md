# Spike #1402 (C1): Batonly's cryptography in real browsers

Issue: workshop issue 1402 (Phase 2D, Gate). Code: [`spikes/1402-browser-crypto/`](../../spikes/1402-browser-crypto/). Run on 14 Dec 2026, 04:20 to 04:42 CST (final runs 04:40 to 04:42), on one Mac (macOS 27.0.1, Apple silicon) against `develop` at `b69ced83`. Decides the protocol half of N13 and feeds N8, C30 and C32.

## Answer

1. **Use the existing Rust core, built for WebAssembly (N13).** `batonly-core` builds for `wasm32-unknown-unknown` with no change to its code. In every browser tried, it passed the repo's envelope, pairing, blob and JCS test vectors: 27 checks, the outputs compared byte for byte (the large blob case by its SHA-256). This is a subset of the core's own vector tests; [the list](#how-the-page-tests-it) says what was left out. The spike build is 388 KB, or 170 KB gzipped. That includes the embedded vectors and the `test-vectors` feature, so it is not a shippable build. No TypeScript copy of the protocol is needed.
2. **The device key (Ed25519) can be a key the page can use but not copy, in every browser we promise (N8).** It is made with WebCrypto as non-extractable and kept in IndexedDB. Tested working in Chrome, Firefox, desktop Safari and iPhone Safari 17.0 to 27.0. After a reload of the same tab it is still there, still refuses export, and still signs. A browser restart, or iOS closing Safari, was not tested. The core's strict Ed25519 check (`verify_strict`) accepted every signature made in the test. The core's own `envelope::open` accepts envelopes signed this way. "Cannot be copied" means script in the page cannot export it. The browser still keeps the key in its profile on disk, and [N8](#what-this-means-for-n8-for-the-note-to-state-plainly) says what script can still do with it.
3. **The encryption key (X25519) cannot be like that on Safari.** iPhone Safari 17.0 and 18.3 have no WebCrypto X25519. Every Safari that does have it (iPhone 18.6, 26.0, 26.2, 27.0; macOS 27.0.1) gives back `null` when an X25519 key is read from IndexedDB, so the key is lost at the next page load. This matches [WebKit bug 312279](https://bugs.webkit.org/show_bug.cgi?id=312279), filed in April 2026 against Safari 26.4. A web search on 14 Dec showed it with no fix; the bug page itself was not read. Chrome and Firefox keep the key.
4. **Recommendation:** use the Rust core in wasm for everything except the device key's signing. That key is a non-extractable WebCrypto key in IndexedDB. Keep the X25519 secret in the wasm core, stored as bytes in IndexedDB, on **every** browser: one path, no per-browser split (Sam's simple-defaults rule, 13 Dec). It rotates on the existing 30-day rule, but in a browser only while the page is open. Revisit once WebKit fixes 312279.
5. **Oldest versions that work** with that recommendation (Ed25519 in WebCrypto is the gate; X25519 is not needed from WebCrypto):

   | Browser | Oldest | How we know |
   | --- | --- | --- |
   | Safari on iPhone | 17.0 | **Tested** (iOS 17.0.1 simulator) |
   | Safari on Mac | 17.0 | Documentation (MDN). Tested only 27.0.1 |
   | Chrome (desktop and Android) | 137 | Documentation (MDN). Tested only desktop 158 |
   | Edge | 137 | Documentation (MDN; same engine as Chrome). Not tested |
   | Firefox | 129 | Documentation (MDN). Tested only 162 |

## What was tested for real, and what was only read

The counts are real checks only. The `info:` rows in the result files record facts and cannot fail; they are not counted.

| Browser | Where | Result |
| --- | --- | --- |
| Chrome 158 (headless) | this Mac | 57 of 57 checks pass |
| Firefox 162 (headless) | this Mac | 57 of 57 pass |
| Safari 27.0.1 | this Mac | 53 of 55: X25519 lost in IndexedDB |
| Mobile Safari 27.0 | iOS 27.0 simulator (iPhone 17) | 53 of 55: X25519 lost in IndexedDB |
| Mobile Safari 26.2 | iOS 26.2 simulator (iPhone 17) | 53 of 55: same |
| Mobile Safari 26.0 | iOS 26.0 simulator (iPhone 17) | 53 of 55: same |
| Mobile Safari 18.6 | iOS 18.6 simulator (iPhone 16) | 53 of 55: same |
| Mobile Safari 18.3 | iOS 18.3 simulator (iPhone 16) | 43 of 47: no WebCrypto X25519 at all (the 4 failures are the 4 groups that need it) |
| Mobile Safari 17.0 | iOS 17.0.1 simulator (iPhone 15) | 43 of 47: same as 18.3 |

Each browser's full results are in [`spikes/1402-browser-crypto/results/`](../../spikes/1402-browser-crypto/results/).

**Not tested on a real device.** No iPhone or Android phone was used. The iPhone results come from Apple's simulator, which runs the same WebKit version as the iOS version named, but built for the Mac rather than phone hardware. Storage behaviour, such as when data is deleted, may differ on a phone. **Android Chrome and Edge were not run at all**: there is no Android emulator and no Edge on this Mac. Both use Chrome's engine (Chromium), and MDN gives them the same versions as Chrome. That is documentation, not a test. The acceptance list asks for a run on a real iPhone and an Android phone. That run is still open: it needs someone with each phone to open the page through an `https` tunnel (WebCrypto needs a secure context). See [Still open](#still-open).

**Read only, not tested:**
- **Version tables:** MDN's browser-compat-data for `SubtleCrypto` (fetched 14 Dec 2026). Ed25519: Chrome 137, Firefox 129, Safari 17. X25519: Chrome 133, Firefox 130, Safari 17. Android Chrome, Edge and iOS Safari follow their parent browser. The X25519 entry for Safari 17 is **wrong** by our test: iOS 17.0 and 18.3 refuse X25519; 18.6 has it. Igalia reports it reached Safari Technology Preview 211 in January 2025, so probably Safari 18.4.
- **Safari's storage cap:** Safari deletes a site's IndexedDB after seven days of Safari use without a visit to the site. Web apps added to the Home Screen are exempt (WebKit blog, "Full Third-Party Cookie Blocking and More", March 2020).
- **Randomised signatures:** Safari's Ed25519 signatures are randomised, not deterministic (MDN note). Our test is consistent with that but does not prove it. Chrome and Firefox reproduced the vector's signature byte for byte. Safari's signature differed from the vector's and still passed the strict check.

## How the page tests it

The page loads the core (wasm) and runs eight groups of checks. Then it stores the keys in IndexedDB, reloads, uses the stored keys again, and sends the results to the local server.

1. **The vectors, in the core,** built for wasm. These checks pass:
   - The envelope seals byte for byte, and `envelope::open` opens it.
   - The pairing proofs, commitment, code hash and safety code match, for pairing and for re-verification.
   - Every blob case seals byte for byte (the two-chunk case by the SHA-256 of its whole ciphertext) and opens.
   - The JCS canonical cases match, the rejected cases are refused, and non-canonical base64url is refused.

   These core tests were left out: the pairing run through the session state machines, the wordlist's hash, the encryption key statement example, and the property tests.
2. **Keys the page can use but not copy:** WebCrypto makes non-extractable Ed25519 and X25519 keys. Each refuses `exportKey` (`pkcs8`, `jwk`) and `wrapKey`. Their public halves export.
3. **The envelope vector, split:** the spike's `seal_split` seals without the sender's private key and hands back the bytes to sign. A non-extractable WebCrypto copy of the vector's sender key signs them. The ciphertext matches the vector byte for byte, and the core's `envelope::open` accepts the result.
4. **Opening, split:** WebCrypto's `deriveBits` with a non-extractable X25519 key gives the vector's shared secret. The spike's `open_with_ss` opens the envelope with it.
5. **Round trips with fresh keys:** the core's own `seal` to the page's WebCrypto X25519 key, which opens it. An envelope signed by the page's WebCrypto Ed25519 key passes the core's `envelope::open`. A relay sign-in signature passes `verify_strict`, and a tampered one is refused.
6. **Low-order key:** WebCrypto refuses an all-zero X25519 public key, as the core does. It is not run where WebCrypto has no X25519.
7. **Speed:** one seal, sign, derive and open takes 0.4 to 1.4 ms. The core loads and compiles in under 100 ms.
8. **What IndexedDB keeps,** one key type at a time, then the reload.

The wasm build needs no wasm-bindgen. getrandom's `custom` backend calls one import, which the page backs with `crypto.getRandomValues`. The entry point is JSON in, JSON out. C30 can choose wasm-bindgen instead; it changes nothing here.

## The two routes compared

| | **Rust core in wasm** (recommended) | TypeScript version |
| --- | --- | --- |
| Correctness | The same code as the app and the connector, checked by the same vectors. Passed them in every browser tried | A second implementation of the envelope, padding, JCS rules, strict JSON (duplicate members), pairing proofs, safety codes and chunked blobs, to keep in step by hand |
| Primitives | Already in the core (BLAKE2b, XChaCha20-Poly1305, X25519, Ed25519 `verify_strict`) | WebCrypto lacks BLAKE2b and XChaCha20-Poly1305, so a third-party library is needed in the page. "Strict" Ed25519 differs between libraries, which is a quiet way to accept what the app refuses |
| Size | 170 KB gzipped for the spike build (with its test vectors and the wordlist). A trimmed build will be smaller; not measured | Probably smaller. Not measured |
| Keys outside the code | Needs a small change in the core (below) | Same need |
| Work | Build set-up, a thin binding, and the core change for C32 | All of the protocol again |

The TypeScript route's only real gain is size, and 170 KB is acceptable for a page loaded once per visit. Not recommended.

## What the core needs for C32

WebCrypto is asynchronous and lives outside wasm, so the core cannot call it in the middle of `seal`. The spike shows the split works. It uses its own partial copies of sealing and opening (`seal_split` and `open_with_ss` in `wasm/src/lib.rs`). Key derivation, AAD, signed bytes and padding match the core. The copies leave out the core's other checks:
- `seal_split` skips the `ts` and `ttl` range checks, and accepts randomness from the caller.
- `open_with_ss` skips the core's checks on shape, size, version, recipient, pairing, freshness, replay, an all-zero secret and duplicate JSON members.

So they are proof code only. A split API in the core must keep every check of `seal_inner` and never take randomness from the caller. An open from a shared secret must run all of `open_parsed`'s steps.

These core functions take a `&DeviceKey` today:


- **Sealing:** `envelope::seal` and `seal_payload` (they sign). The core needs an API that returns the envelope without its signature, plus the bytes to sign, and then attaches the signature.
- **The encryption key statement and its rotation:** `EncKeyStatement::sign`, `EncKeyRing::with_current`, `generate`, `rotate_to` and `maintain` (they sign the statement). This covers the friend's first statement and each 30-day rotation.
- **Device key rotation:** `pairing::Rotation` and `own_rotation` (they sign with both the old and the new key). If the friend's page ever rotates its device key, this needs the same split. Otherwise the page can leave it out.
- **Pairing sessions:** the session constructors in `pairing/session.rs` take a `&DeviceKey`, but only for its device ID. Passing the ID is enough.
- **Relay sign-in:** already a plain signature over known bytes; the page signs it with WebCrypto.
- **Opening** needs no change if, as recommended, the X25519 secret lives in the wasm core. Keeping it in WebCrypto where it persists (Chrome, Firefox) would need an open that takes a shared secret instead of a ring. The spike's `open_with_ss` shows that works, but it is a second path and is not recommended now.

Signatures from Safari are randomised. Nothing in the protocol depends on signatures being repeatable: a retry reuses the stored envelope or seals afresh with new randomness anyway. So this needs no change.

## What this means for N8 (for the note to state plainly)

- **Script in the page cannot export the device key** (tested). But any script running in the page can **use** it for anything the key signs, and some effects outlast the page:
  - It can sign in to the relay as the friend, and send and sign messages.
  - It can sign a new encryption key statement for a key of its own. The owner's side then seals to the attacker until the next rotation (threat model R9, EN-1).
  - It can sign a device key rotation, which can cut the friend off until they are invited again (EN-2).
  - The key stays in IndexedDB, so script that runs again on a later visit can use it again.
- **The guarantee has limits that were not tested:**
  - It holds only if the key was made before any injected script ran. Script present at that moment can ask for an exportable key instead.
  - The browser still keeps the key's material in its profile on disk. Anything that can read the person's files may be able to get it, as with the desktop app's key files today (R12).
- **The encryption key can be copied** by script in the page, because it is ordinary bytes in the page's memory and in IndexedDB. That includes the retired keys still kept. Anyone who copies them and also captures envelopes, which the relay operator can, reads everything sealed to those keys. This is **not** bounded to 30 days. In a browser the key rotates only while the page is open, so a friend who rarely visits keeps one key a long time (threat model EN-1 says rotation does not bound the exposure in practice). The desktop app has the same exposure through its key files (R12). What is new is that the page is where script could be injected (N7: its own address and strict security headers).
- **Safari may delete the keys** after seven days of Safari use without a visit to the site (documented, not tested). The friend then has to be invited again. A friend who adds the page to the Home Screen is exempt.
- `navigator.storage.persist()` was refused in headless Chrome (fresh profile) and in Safari. Firefox asked the person (unanswered in a headless run). The page cannot count on it.

## Still open

- **Real phones:** run the page on a real iPhone and a real Android phone. Run `./run.sh`, then open `https://<tunnel>/page/?label=<phone>` through an `https` tunnel to port 8402 (WebCrypto needs a secure context; `localhost` counts, another host over `http` does not).
- **Edge:** not run. Same engine as Chrome.
- **Oldest versions:** we tested the newest Chrome and Firefox only. Their oldest versions (137 and 129) come from MDN.
- **WebKit bug 312279:** watch it. Once Safari keeps X25519 keys in IndexedDB, the encryption key can also become one the page cannot copy, on Safari 18.4 and later.
