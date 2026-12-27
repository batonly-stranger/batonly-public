# Brief for an outside cryptography review

This is the scope for an independent review of Batonly's cryptography and key handling. It is written so a reviewer can price the work from this page and the documents it points to. All paths are in this repository.

Batonly lets one person (the **friend**, or A) send a task to an AI agent that runs on another person's computer (the **owner**, or B). The two computers never connect directly. Both dial out to a **relay** that stores and forwards sealed messages. The relay is not trusted with content. There are no accounts: a device's identity is its Ed25519 public key.

The code is open source. It is before 1.0, and the first public release has not happened yet. The review is planned for just after it, so what you review is what people can install.

## 1. What we ask you to review

Five areas, and a sixth (Mode 2 key handling) in 1.6. For each: the documents that define it, the formats that are frozen, and the code and tests that exist today.

### 1.1 The sealed messages (envelope v1)

One message from one device to another: signed with the sender's Ed25519 device key, sealed to the recipient's X25519 key. Includes the large-file encryption that rides with it.

| | |
| --- | --- |
| Defined in | [docs/protocol/envelope.md](../protocol/envelope.md) (format, sealing, signing, padding, receiving order, replay, delivery); [docs/protocol/pairing.md § Device identity](../protocol/pairing.md#device-identity) (the keys and the signed encryption-key statement); [docs/protocol/agent-card.md § Signing](../protocol/agent-card.md#signing) (JWS for stored documents) |
| Frozen formats | Envelope wire version `1`, `alg` `x25519-blake2b-xchacha20poly1305`; the key derivation label `batonly-envelope-v1`; signature context `batonly-envelope-v1`; the padding buckets; blob encryption `chunked-xchacha20poly1305-v1` (header `BTYB`, 64 KiB chunks); the encryption-key statement (`batonly-enc-key-v1`); the schemas under [docs/protocol/schemas/](../protocol/schemas/) |
| Code | `crates/batonly-core/src/envelope.rs`, `envelope/receiver.rs`, `envelope/strict.rs`; `crates/batonly-core/src/blob.rs`; `crypto.rs` and `crypto/` (key storage: `keystore.rs`, `os_store.rs`, `device_store.rs`, `pending.rs`); `jcs.rs`, `jws.rs`; the relay's own check of the outer envelope in `crates/batonly-relay/src/envelope.rs` |
| Tests and vectors | [docs/protocol/examples/envelope.vector.json](../protocol/examples/envelope.vector.json), `blob.vector.json`, `jcs.vector.json`, `envelope.valid.json` / `envelope.invalid.json` (with `.expect.json`), `enc-key-statement.*.json`; Rust tests `crates/batonly-core/tests/envelope_vector.rs`, `envelope_props.rs`, `blob_vector.rs`, `jcs_vector.rs`, `enc_key_statement.rs`, and `crates/batonly-core/src/envelope/tests.rs`; the same vectors are checked independently with libsodium by [docs/protocol/validate.py](../protocol/validate.py) |

### 1.2 Pairing and its safety code

Two devices meet through a link or QR code and compare six words, so that nobody in the middle swapped keys. This is handshake `2`: a commit-then-reveal short authentication string (SAS), with proofs that bind the relay address.

| | |
| --- | --- |
| Defined in | [docs/protocol/pairing.md](../protocol/pairing.md) (payload, handshake, safety code, aborts, re-verifying a pair, key rotation, unpairing); [docs/protocol/provider-key-rotation.md](../protocol/provider-key-rotation.md) (a device replacing its own device key); [docs/security/key-rotation-runbook.md](key-rotation-runbook.md) |
| Frozen formats | Handshake version `2`; safety-code version `2` (six words, 66 bits, from `BLAKE2b-512("batonly-sas-v2" …)`); commitment and proof labels (`batonly-sas-commit-v2`, `batonly-pair-request-v2`, `batonly-pair-accept-v2`, `batonly-pair-relay-token-v1`); the pairing link: `https://batonly.ai/pair#<payload>` and `batonly://pair#<payload>`; the BIP-39 English word list, [docs/protocol/wordlists/bip39-english.txt](../protocol/wordlists/bip39-english.txt) (SHA-256 `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`); the pair record and its safety-code fields |
| Code | `crates/batonly-core/src/pairing.rs` and `pairing/` (`payload.rs`, `session.rs`, `safety.rs`, `reverify.rs` and `reverify/`, `rotation.rs`, `own_rotation.rs` and `own_rotation/`); the relay-facing side in `crates/batonly-relay-client/src/pairing.rs`; the app's link entry in `apps/desktop/src-tauri/src/deep_link.rs` |
| Tests and vectors | [docs/protocol/examples/pairing.vector.json](../protocol/examples/pairing.vector.json) (fixed keys and nonces to token, proofs, commitment and words); `pairing-payload.*.json`; `crates/batonly-core/tests/pairing_vector.rs`, `pairing_session.rs`; unit tests under `crates/batonly-core/src/pairing/reverify/` |

### 1.3 How a device signs in to the relay

The relay sends a random nonce; the device answers with an Ed25519 signature over its ID, the nonce, the relay's name and the time. There are no accounts, passwords or tokens. The relay also issues short-lived pairing tokens derived from the pairing secret, and checks who may push to whom.

| | |
| --- | --- |
| Defined in | [docs/protocol/relay.md](../protocol/relay.md): § Device auth, § Who is asking, § push (including the pairing-token rules), § peers.allow, § pair.open and pair.close, § Browsers, § Limits, § What the relay can and cannot see |
| Frozen formats | Relay protocol `v1`, WebSocket subprotocol `batonly.relay.v1`; auth signature context `batonly-relay-auth-v1`; the client and server frame schemas ([relay-client-frame](../protocol/schemas/relay-client-frame.schema.json), [relay-server-frame](../protocol/schemas/relay-server-frame.schema.json)); the relay's SQLite store schema (`SCHEMA_VERSION` in `crates/batonly-relay/src/mailbox/sqlite.rs`) |
| Code | Device side: `crates/batonly-relay-client/src/client.rs`, `frames.rs` (`auth_signing_input`). Server side, read for how it verifies and what it lets through: `crates/batonly-relay/src/conn.rs`, `rate.rs`, `ip_limits.rs`, `mailbox/` |
| Tests | `crates/batonly-relay/tests/protocol.rs`, `pairing.rs`, `browsers.rs`, `abuse_limits.rs`, `conn_limits.rs`, `review.rs`; one example frame per operation in [docs/protocol/examples/](../protocol/examples/) (`relay-client-frame.*.json`, `relay-server-frame.*.json`) |

The relay is out of scope as a service (section 2). We ask you to review the **authentication protocol and the trust the relay is given**, not how it is run.

### 1.4 Getting in by a link (handshake 3)

New in the last development phase. An **invite link** lets whoever opens it first become the owner's friend without comparing six words. We accepted this trade on purpose (a leaked live link lets a stranger in until the owner removes them), and bounded it. We want you to tell us whether the bounds hold and whether the handshake does what it claims.

| | |
| --- | --- |
| Defined in | [docs/protocol/invite.md](../protocol/invite.md) (link, handshake 3, owner's answer table, second device, "not admitted" rule, old links); [docs/protocol/grant.md § The grant at admission](../protocol/grant.md#the-grant-at-admission-phase-2d); [docs/protocol/pairing.md § Handshake versions](../protocol/pairing.md#handshake-versions); the design note [docs/dev/phase2d-note-part1.md](../dev/phase2d-note-part1.md) (N1 to N15: why each choice was made); the threat rows `PC-1` to `PC-15` in [docs/security/threat-model.md](threat-model.md) |
| Frozen formats | Link `v: 3`; relay token label `batonly-invite-relay-token-v3`; proof labels `batonly-invite-request-v3` and `batonly-invite-accept-v3`; transcript `purpose: "invite"`; the three payload types `invite.request`, `invite.accept`, `invite.decline` (closed bodies, schema [payload.schema.json](../protocol/schemas/payload.schema.json)); invite lifetime 24 hours, token uses 10 |
| Code | `crates/batonly-core/src/pairing/invite.rs` and `invite/handshake.rs`; `crates/batonly-core/src/invite.rs`; the owner's side in `crates/batonly-connector/src/invites/` and `crates/batonly-connector/src/daemon/` (invite admission); the friend's side in an app, `crates/batonly-client/src/requester/` (`invite_join`); the relay's invite tokens in `crates/batonly-relay/src/conn.rs` and `mailbox/` |
| Tests and vectors | [docs/protocol/examples/invite.vector.json](../protocol/examples/invite.vector.json) (handshake-3 values, and the handshake-2 values that must be refused); `crates/batonly-core/tests/invite_handshake.rs`; `payload-invite*.json`, `pairing-payload.invite.valid.json`, `relay-client-frame.pair-open-invite*.json`; `crates/batonly-connector/tests/daemon_e2e*` and `crates/batonly-connector/src/invites/tests.rs` (admission, not-admitted gate, second device, removal) |

### 1.5 The friend's page in the browser

A friend can take part from a web page with no install. The page makes and keeps the friend's keys in the browser, seals and opens messages with the same protocol core compiled to WebAssembly, and joins on an invite link carried in the URL fragment. The page is static files; its server holds no keys.

| | |
| --- | --- |
| Defined in | [docs/dev/friend-page.md](../dev/friend-page.md); the design note N7 to N14 ([docs/dev/phase2d-note-part1.md](../dev/phase2d-note-part1.md)); [docs/spikes/1402-browser-crypto.md](../spikes/1402-browser-crypto.md) (what the browsers were tested for); threat rows `PC-4` to `PC-13`, asset `AF`, in [docs/security/threat-model.md](threat-model.md); [docs/protocol/relay.md § Browsers](../protocol/relay.md#browsers) |
| What to look at | How the Ed25519 device key is held (a WebCrypto key made with `extractable: false`, so the page can use it and cannot copy it) and how the X25519 key and its 30-day change are kept in the page's IndexedDB; the content-security policy and response headers (Trusted Types, no inline script, no third-party code, no service worker); the link fragment (never sent to a server, removed from the address bar after it is stored); "Forget this browser"; the WebAssembly build and its single `unsafe` interface; the page's own origin; reproducible builds |
| Code | `apps/friend-page/src/key/` (README in that folder), `apps/friend-page/src/relay/`, `apps/friend-page/src/engine/`; the protocol core for the browser in `apps/friend-page/core-wasm/` (`src/lib.rs`, `src/abi.rs`, `src/invite.rs`); headers and policy in `apps/friend-page/deploy/headers.mjs` |
| Tests | `apps/friend-page/src/key/test/` (including `policy.test.mjs`, which checks the page source against the content policy); `apps/friend-page/deploy/headers.test.ts`; `apps/friend-page/core-wasm/tests/refusals.expect.json` and `core-wasm/browser-test/` (the core's checks in Node, Chromium, Firefox and WebKit); `apps/friend-page/tests/` (end-to-end page tests: `engine-e2e.mjs`, `engine-key-e2e.mjs`, `browser.mjs`) |

### 1.6 Mode 2: the key a friend lends for one task

The sixth item, because it is key handling. In "Mode 2" the friend pays for a task: the friend's app mints a spend-capped model-provider key (OpenRouter) and sends it to the owner's computer inside a sealed message; the owner's connector holds it and uses it through a local proxy that enforces the cap.

| | |
| --- | --- |
| Defined in | [docs/protocol/usage.md § Mode 2 credential](../protocol/usage.md#mode-2-credential) and § Cap enforcement; the rows `M2-1` to `M2-14` in [docs/security/threat-model.md](threat-model.md); [docs/dev/key-storage.md](../dev/key-storage.md) |
| Code | Minting side: `crates/batonly-client/src/credentials.rs`, `credentials/management_key.rs`. Holding side: `crates/batonly-proxy/src/` (`secret.rs`, `session.rs`, `upstream.rs`), `crates/batonly-connector/src/mode2.rs` and `mode2/`, `crates/batonly-connector/src/redact.rs` |
| Tests | `crates/batonly-client/tests/credentials.rs`, `management_key.rs`, `mode2_leftovers.rs`, `mode2_own_caps.rs`; `crates/batonly-proxy/tests/proxy.rs`, `redaction.rs`, `profiles.rs`; `crates/batonly-connector/tests/mode2_e2e.rs` |

One thing to know before you read: our documents do not agree on where the owner's computer keeps this key. [usage.md](../protocol/usage.md#mode-2-credential) says "in memory and its OS key store"; [docs/mvp-decisions.md](../mvp-decisions.md) says memory only, and a task record in `crates/batonly-connector/src/store.rs` holds only the credential's ID and a key-store reference. We will settle this before the review starts, and we ask you to treat the code as the truth, not either document.

## 2. What is out of scope

- **Envelope v2 and forward secrecy.** Envelope v1 has no forward secrecy, on purpose (section 4, question 1). A v2 with a ratchet or periodic rekeying is planned after the first public release (issue #303). **Do not review a v2 design.** Do tell us whether v1 as shipped is acceptable without it, and what a v2 must fix first.
- **The relay as a service.** How the hosted relay is deployed, run, monitored, rate-limited in production, backed up or paid for; its object storage and CDN set-up; self-hosting guides. In scope is only the authentication protocol and the trust the relay is given (1.3).
- **Server-side deployments** of the friend's page (static hosting, DNS, deploy credentials). In scope is what the page does in the browser and the policy it ships; out is the hosting account.
- **The apps' non-cryptographic code**: the desktop app's screens and wording, the connector's scheduling, task lifecycle, grants and policy, the sandbox and runtimes, the Mode 3 compute offload and its SSH tunnel (SSH's own key exchange is used as is), the updater and release signing, CI and the build pipeline.
- **Prompt injection and agent safety** (task text turning the owner's agent against the owner). This is the main threat in the threat model, but it is not cryptography.
- **Dependencies' internals.** We use libsodium-compatible primitives from Rust crates (`ed25519-dalek`, X25519, BLAKE2b, XChaCha20-Poly1305). We ask you to review how we use them, not to audit them.
- **The operating system's key store** (Keychain, Credential Manager, Secret Service) beyond how we call it and what we fall back to.
- **Traffic analysis** of relay metadata (who talks to whom, when, sizes). It is documented ([relay.md § What the relay can and cannot see](../protocol/relay.md#what-the-relay-can-and-cannot-see)) and accepted; padding and header choices are in scope only as far as they affect confidentiality of content.

A short list of what we have already read ourselves is in [docs/security/threat-model.md](threat-model.md), which also lists the risks we accept (`R1` to `R20`, in § Residual risks). Please read it so you do not spend time re-finding them.

## 3. What exists to help you

- **The specification.** [docs/protocol/](../protocol/README.md) is the contract; [README.md](../protocol/README.md) there has the glossary and versioning policy. [errors.md](../protocol/errors.md) lists every error code the cryptographic checks produce.
- **Our threat model.** [docs/security/threat-model.md](threat-model.md): trust boundaries, per-component threats with the controls we claim and the gaps we know, and the residual risks we accept. The envelope rows are `EN-1` to `EN-7`, pairing `PR-*`, the relay `RL-*`, blobs `BL-*`, Mode 2 `M2-*`, and the new link and page rows `PC-1` to `PC-15`.
- **Decisions and their reasons.** [docs/mvp-decisions.md](../mvp-decisions.md) (identity and forward secrecy: the row "Identity is the device key…"; the security compromises section; the accepted-risk list; the Phase 2D section for the invite link and the friend's page). The `Decided (owner, …)` paragraphs inside the protocol documents give the reason behind each choice.
- **Test vectors.** [docs/protocol/examples/](../protocol/examples/): `envelope.vector.json`, `blob.vector.json`, `jcs.vector.json`, `pairing.vector.json`, `invite.vector.json`, `card.vector.json`, `stream.vector.json`, `vitals.vector.json`, and more than 100 valid and invalid example files with expected error codes. [docs/protocol/validate.py](../protocol/validate.py) checks them with libsodium and JSON Schema, in Python, as a second implementation (`requirements.txt` in the same folder).
- **Tests.** `cargo test -p batonly-core` (the vectors, property tests and handshakes), `cargo test -p batonly-relay`, `cargo test -p batonly-relay-client`, `cargo test -p batonly-client`; for the friend's page, `pnpm test` in `apps/friend-page` and the browser jobs described in `apps/friend-page/core-wasm/README.md`.
- **Earlier work.** An isolated adversarial audit of the whole system by an independent automated reviewer was done during development; its findings are folded into the threat model (see its "Review" sections). It was **not** a human cryptographer's review, and this brief does not ask you to rely on it. Spikes with the evidence for early choices are in [docs/spikes/](../spikes/) (`1402-browser-crypto.md` for the browser, `6-capped-keys.md` for Mode 2 keys).
- **Reporting.** Security reports go by [SECURITY.md](../../SECURITY.md). We can give a reviewer private access to a build and, if useful, a test relay.

## 4. The questions we most want answered

In priority order. For each we would like a plain answer: sound, sound with changes, or not sound, and why.

1. **Envelope v1 without forward secrecy.** Given what [envelope.md § Encryption](../protocol/envelope.md#encryption) says (a stolen encryption key opens everything captured that was sealed to it, for as long as that key was in use and possibly more through old copies; key rotation gives no dependable time bound), is it acceptable to ship v1 as the launch format? Is the stolen-key risk described honestly in [mvp-decisions.md](../mvp-decisions.md) and the threat model (`EN-1`, `R1`, `R9`)? What would you require before a v2, and what is the cheapest change that makes the exposure meaningfully smaller?
2. **The construction itself.** Is the sealing sound: ephemeral X25519, a BLAKE2b key-derivation over (shared secret, `epk`, `rpk`) with a label, XChaCha20-Poly1305 with the canonical header as associated data, and a separate Ed25519 signature over header and ciphertext (sign after encrypt)? Anything wrong with the canonicalisation (JCS of the header as received), the strict-verification rule, the padding scheme, the replay and ordering rules, or the order of checks in § Receiving? Are the context strings enough to keep one signature from being valid for another purpose?
3. **Pairing and the safety code.** Does the commit-then-reveal code give the strength we claim (about 2^-66 per attempt for six words, against someone who also holds the link and its secret)? Is the transcript binding right (both IDs, both keys, names, relay URL, token)? Are the abort, re-verification, rate-limit and key-rotation rules free of downgrade or race paths? Is the old handshake-1 refusal and its compatibility rule safe?
4. **The relay's device authentication.** Is signing a server nonce, relay name and time enough to stop replay at another relay and against a hostile relay? Does the relay's rule for who may push (allowlists and pairing tokens) hold up when a token is a general push credential? What can a malicious or curious relay operator learn or do beyond what [relay.md](../protocol/relay.md#what-the-relay-can-and-cannot-see) lists?
5. **The invite link.** Is handshake 3 sound, given that the link's secret is the only thing the friend proves? Do the bounds hold (one device at a time, second device replaces the first before the first card, 24 hours, the grant at admission and nothing more, the owner refusing every envelope from a device it has not admitted)? Is separating the invite and six-word handshakes by label and by record enough? Is it right that a link rewritten in transit cannot be detected without the six words (`PC-8`)?
6. **The friend's page.** Does keeping the device key non-extractable and the rest in IndexedDB give the friend the protection we claim, given a page that is changed or injected (`PC-6`, `PC-9`)? Is the content policy and header set complete for the browsers listed? Is the link fragment and its removal from the address bar handled safely, including previews, prerender, history sync and the "Use it here" take-back? Does "Forget this browser" leave nothing behind?
7. **Key handling for Mode 2 and device secrets.** How the friend's capped model key is minted, sent, held, used and released, and what an owner's computer or malware on it can do with it (`M2-*`, `R4`). Where device keys and encryption keys are kept (OS key store, a file fallback (`0600` on macOS and Linux; on Windows no mode is set, see [key-storage.md](../dev/key-storage.md)), rotation files, backups) and whether anything leaks them (logs, error messages, crash dumps, config).
8. **Anything else you find** in the five areas, including ways our documents and our code disagree. Please say which of these you think a first public release should wait for.

## 5. What we ask you to deliver, and how

**Step 1: a short scope-and-price reply, before any work starts.** One or two pages that tell us:

1. which of the questions in section 4 you will answer, and any you would add or leave out;
2. which parts of the code you will read, and what you will run (vectors, tests, a build);
3. the price, as a fixed fee or a range with its basis (days and rate), and what is not included (for example, a re-test after our fixes);
4. when you can start, how long the review takes, and when the report is due;
5. who will do the work and what they have reviewed before (public reports are welcome);
6. any access you need from us.

We read the reply and answer within a few working days. We are comparing a small number of reviewers and will say so.

**Step 2: a written report**, in a form we can publish as it is, or with parts held back for a short time if a finding needs a fix first. It should contain:

- a summary an engineer outside the project can read in five minutes: what was reviewed (with commit hashes), what was not, and the overall answer;
- one section per question in section 4, with a plain answer and the reasoning;
- each finding with a severity, where it is (file and line, or document and section), how to reproduce or argue it, and what to change; mark clearly which are bugs in code, which are design choices, and which are differences between documents and code;
- anything you could not check and why;
- a way to re-check after we fix: either a re-test is part of the price, or you say what you would re-read.

**How we work together.** We answer questions within a working day. Send findings that are serious as soon as you have them, by the route in [SECURITY.md](../../SECURITY.md), without waiting for the report. We will fix what you find on a branch you can read, and, with your agreement, publish the report together with what we changed. The frozen formats (section 1) stay as they are while the review runs; if you tell us one must change, we will tell you before the first public release is built on it.

**Contact for this brief:** use the address in [SECURITY.md](../../SECURITY.md).
