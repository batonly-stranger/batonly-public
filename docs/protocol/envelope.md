# Envelopes

An envelope is one message from one device to another, signed by the sender's device key and sealed to the recipient's encryption key. The relay stores and forwards envelopes; it can read the header but not the payload. Schema: [schemas/envelope.schema.json](schemas/envelope.schema.json) (outer) and [schemas/payload.schema.json](schemas/payload.schema.json) (inner). Test vector: [examples/envelope.vector.json](examples/envelope.vector.json).

## Format

```json
{
  "h": {
    "v": 1,
    "id": "019a7a3e-5c00-7000-8000-000000000001",
    "from": "<sender device ID, 43 chars>",
    "to": "<recipient device ID, 43 chars>",
    "ts": 1762956120000,
    "ttl": 259200,
    "alg": "x25519-blake2b-xchacha20poly1305",
    "rkid": "<recipient encryption key ID, 11 chars>",
    "epk": "<ephemeral X25519 public key, 43 chars>",
    "nonce": "<24-byte nonce, 32 chars>"
  },
  "ct": "<base64url ciphertext>",
  "sig": "<base64url Ed25519 signature, 86 chars>"
}
```

| Header field | Type | Meaning |
| --- | --- | --- |
| `v` | integer | Wire version. `1`. |
| `id` | UUIDv7 string | Envelope ID, minted by the sender. Unique per sender for all time. A retry of the same envelope reuses it; anything else is a new envelope with a new `id`. The time a UUIDv7 embeds has no meaning here: receivers MUST NOT use it (`ts` is the envelope's time), and a sender MAY use an ID it minted earlier, such as its outbox entry's. |
| `from` | device ID | Sender. MUST equal the device the relay session authenticated ([relay.md](relay.md#push)). |
| `to` | device ID | Recipient. Exactly one device in MVP. (Phase 3 multi-device sends one envelope per recipient device; the header does not change.) |
| `ts` | integer, ms since epoch | When the sender created the envelope. |
| `ttl` | integer, seconds, 60 ≤ ttl ≤ 2,592,000 | How long the envelope is useful. Recipients reject it after `ts + ttl`; the relay deletes it no later than that ([TTL](#ttl)). |
| `alg` | string | `x25519-blake2b-xchacha20poly1305`, the only value in v1. |
| `rkid` | string | Key ID of the recipient X25519 key used: base64url of the first 8 bytes of BLAKE2b-256 of the raw 32-byte public key (11 chars). Lets the recipient pick the key across rotations. |
| `epk` | base64url, 32 bytes | Ephemeral X25519 public key, fresh per envelope. |
| `nonce` | base64url, 24 bytes | Random XChaCha20-Poly1305 nonce, fresh per envelope. |

The header is deliberately small, and its field set is **closed in v1**: since the relay sees every header field, adding one needs a new wire version, and receivers reject a header with unknown fields (`envelope.malformed`). The envelope object itself is closed too: exactly `h`, `ct` and `sig`, since anything else would travel unsigned. Duplicate members, at any depth of the envelope or the decrypted payload, are `envelope.malformed`. **Task ID, context ID, sequence number and message type are inside the ciphertext**, so the relay learns who talks to whom and when, but not about which task or what kind of message ([relay.md § What the relay sees](relay.md#what-the-relay-can-and-cannot-see)). This differs from #10 and #11's first sketch ("de-dup by task ID + sequence", "envelope schema: sender, recipient, task ID, sequence"): the relay de-dups by `(from, id)` and the recipient orders by the inner `seq`.

## Encryption

**Decision for MVP: one-shot signed sealed envelopes, built from libsodium primitives. No Noise handshake.**

Why not Noise XX per pair: XX is an interactive three-message handshake that needs both peers online at the same time, and Batonly's defining case is the opposite. A's laptop is asleep when B's result is written, and B's connector may be offline when A sends. An interactive handshake would either block delivery until both are online or need a stored-handshake variant, which is a different protocol. The design's "libsodium sealed envelopes per message (Noise XX handshake per pair)" mixed two models; this spec keeps the first. The cost: **v1 has no forward secrecy.** Anyone who obtains a device's X25519 encryption private key can decrypt every envelope sealed to that key that they captured, including the blob keys inside them, and so any blob ciphertext they also kept. TLS to the relay stops a network observer from capturing envelopes; the relay operator can capture them, since deleting envelopes on ack is the relay's own promise. The sender's ephemeral key is discarded after sealing, so a sender's stolen keys open nothing that sender sent. Mode 3 tool traffic runs over SSH inside the stream ([mode3.md](mode3.md)), and SSH's own key exchange is forward secret.

Rotating the X25519 key ([pairing.md § Device identity](pairing.md#device-identity)) does **not** put a dependable time limit on that exposure. Earlier versions of this spec gave one (30 days of use plus 14 days of retention); the implementation does not hold to it:

- A device rotates its key only while the app or connector is running (at start, then daily for B's connector and hourly for A's app while it runs), and not while its clock is behind the newest time in its key ring. Until it rotates, the same key stays current and keeps opening envelopes, however old it is.
- The secrets are kept in an owner-only file rather than the OS key store ([threat model R12](../security/threat-model.md#residual-risks-the-owner-accepts-for-mvp)), so backups and file-system snapshots can keep a retired secret long after the device deleted it.
- After a rotation, a device keeps its previous key for decryption until every peer paired before the rotation has been seen sealing to the new one, for up to 45 days ([pairing.md § Key rotation](pairing.md#key-rotation)). A peer that stays offline therefore extends the time the previous key can open captured envelopes.
- Whoever holds a device's Ed25519 device key can act as that device, including publishing a new encryption key, until its peers unpair it ([threat model R9](../security/threat-model.md#residual-risks-the-owner-accepts-for-mvp)). Rotation does not limit that case at all.

In short: a stolen encryption key opens everything captured that was sealed to it, for as long as that key was in use, and possibly more through old copies.

**Decided (owner, 2026-11-12):** the recommendation is adopted. add forward secrecy later with signed one-time prekeys (X3DH style, which works with offline peers) or MLS when multi-device lands (#44). Recommendation: ship sealed envelopes with 30-day encryption key rotation in MVP, and decide prekeys vs MLS in Phase 3 together with multi-device.

**Decided (owner, 2026-11-19, #303):** v1 is the launch format, without forward secrecy. Forward secrecy (an envelope v2 with a ratchet or periodic ephemeral rekeying, with version negotiation and a migration path from v1) is planned after the first public release.

### Sealing

Sender, with recipient X25519 public key `rpk` (pinned at pairing) and plaintext payload `P`:

1. `p = pad(UTF8(JSON(payload)))` ([Padding](#padding)).
2. Generate an ephemeral X25519 key pair `(esk, epk)`.
3. `ss = X25519(esk, rpk)`. Abort if `ss` is all zeros (libsodium `crypto_scalarmult` returns −1).
4. `k = BLAKE2b-256("batonly-envelope-v1" || 0x00 || ss || epk || rpk)`, unkeyed (`crypto_generichash`, 32-byte output).
5. `nonce` = 24 random bytes.
6. Build the header `h` with `epk`, `nonce` and `rkid` set.
7. `ct = XChaCha20-Poly1305-IETF-Encrypt(key=k, nonce=nonce, aad=JCS(h), plaintext=p)` (`crypto_aead_xchacha20poly1305_ietf_encrypt`). The 16-byte tag is appended to `ct`, as libsodium does.
8. Sign ([Signing](#signing)).

Recipient: verify the signature first, then derive `k` with its secret key `rsk` as `ss = X25519(rsk, epk)` and the same hash (with its own `rpk`), and decrypt with `aad = JCS(h)`. Any failure drops the envelope ([Receiving](#receiving)).

`JCS(h)` is the RFC 8785 canonical form of the header object exactly as received. Because the header holds only integers and ASCII strings, it is the header serialised with keys sorted by code point and no whitespace. Implementations MUST canonicalise the received header object, not a re-serialisation of a typed struct that could drop or reorder unknown fields.

## Signing

Batonly uses two signature forms with the same Ed25519 device key:

- **Context-prefixed raw signatures** for transport objects: `sig = Ed25519-Sign(sk, ctx || 0x0A || m)`, where `ctx` is an ASCII context string that differs per use, so a signature for one purpose never verifies for another.
- **JWS over canonical JSON** for stored documents (Agent Card, grant, usage record): [agent-card.md § Signing](agent-card.md#signing).

The envelope signature is:

```
sig = Ed25519-Sign(sk_from, "batonly-envelope-v1" || 0x0A || JCS(h) || 0x0A || ASCII(ct))
```

where `ct` is the base64url string as it appears in the envelope. The signature covers the header (so `from`, `to`, `id`, `ts`, `ttl` and the key material cannot be changed) and the ciphertext. Since `from` is the sender's public key, anyone, the relay included, can check it without a lookup.

Verifiers MUST use strict Ed25519 verification (reject non-canonical `S` and small-order `A` or `R`; `ed25519-dalek`'s `verify_strict`, libsodium's `crypto_sign_verify_detached`).

The signature is over ciphertext, so it proves "device `from` sent these bytes to `to`" to anyone holding the envelope, but only the recipient learns what the bytes said. Documents that must be provable to a third party (usage records, grants) are signed again inside with JWS.

## Padding

Before encryption the plaintext is padded to the next size bucket with ISO/IEC 7816-4 padding (a `0x80` byte, then zeros; libsodium `sodium_pad`). Buckets: 256 B, 1 KiB, 4 KiB, 16 KiB, 64 KiB, 256 KiB − 16. The padded plaintext is always at least one byte longer than the JSON. Receivers MUST reject any other padding as `envelope.malformed`: the padded plaintext must be exactly one bucket long, be the smallest bucket that holds the JSON and the `0x80` byte, and end in `0x80` followed only by zeros. Unpadding then strips the trailing zeros and the `0x80`.

**Decided (owner, 2026-11-12):** the recommendation is adopted. padding costs at most 4× bandwidth on small messages, which are a few hundred bytes. Recommendation: pad in MVP; it hides the difference between a status flip, an `input-required` question and a result from the relay at almost no cost.

## Size limits

| Limit | Value | Enforced by |
| --- | --- | --- |
| Header (JCS) | ≤ 1 KiB | relay, recipient |
| Ciphertext, decoded | ≤ 262,144 bytes (256 KiB, tag included) | sender, relay |
| Whole relay frame | ≤ 393,216 bytes | relay |
| Inline text in one A2A message from A, summed over `text` parts, UTF-8 bytes | ≤ 32,768 | A's app; connector rejects above |
| Inline `raw` parts | not allowed across the relay; files go as blobs | A's app, connector |
| Inline result text from B, summed over a task's artifacts in one event, measured as JSON-escaped text | ≤ 131,072 | connector moves larger artifacts to blobs |
| A task's result from B: artifacts, parts (all artifacts together), artifact IDs, artifact and file names, media types, and the artifacts as JSON | ≤ 32 artifacts, ≤ 64 parts, ≤ 128 / 256 / 256 / 127 bytes, ≤ 204,800 bytes (the artifacts and parts are the runtime's own: the note that follows is one artifact and one part more, so at most 33 and 65) | connector: the rest is left out and a last artifact (`batonly-left-out`) says how many parts, in words and as `left_out` in its part's metadata ([task-lifecycle.md § Results](task-lifecycle.md#results-files-and-usage)); an overlong ID becomes `result-<n>`, a name is cut, a media type dropped; control characters in names and media types become U+FFFD. A status message from the runtime (the agent's question) is cut the same way to 204,800 bytes, a last text part saying how many parts were left out (`left_out` again; a message keeps at most 64 parts with that part). `GetTask` and `ListTasks` apply both cuts to what is stored, with the same room, so they give a result or a question exactly as its event did, and the final task event, the question's event, and every task A reads always fit one envelope |

The 32 KiB inline text limit exists because OpenClaw silently cuts peer text at 64 KiB and adds its own wrapper text (spike #1), and Hermes requests are capped at 1 MiB. With a limit under half of OpenClaw's, the connector can pass A's text to either runtime unchanged. Larger input is sent as a blob, and the connector decides how to hand it to the runtime (file URL on loopback, or chunked turns), since neither runtime accepts file parts over A2A ([task-lifecycle.md § Files](task-lifecycle.md#results-files-and-usage)).

**Decided (owner, 2026-11-12):** the recommendation is adopted. recommendation is to adopt these numbers. A smaller envelope maximum (64 KiB) is also workable but pushes more results into blobs.

There is no chunking of envelopes. Anything that would exceed a limit goes to a blob.

## Large payloads and blobs

A blob is a payload encrypted client-side with its own random key, uploaded to object storage through the relay's pre-signed URLs ([relay.md § Blobs](relay.md#blobs)), and referenced from an A2A `Part` inside an envelope. The relay and the storage provider see only ciphertext, its size, the uploader and the readers.

**Encryption** (`alg: "chunked-xchacha20poly1305-v1"`): a random 32-byte key per blob, and XChaCha20-Poly1305 (the AEAD envelopes use) over plaintext chunks of 65,536 bytes. The stored object is a 24-byte header followed by the sealed chunks:

```
header  = "BTYB" || 0x01 || prefix                 prefix: 19 random bytes
nonce_i = prefix || be32(i) || final_i             i from 0; final_i = 0x01 on the last chunk, else 0x00
chunk_i = XChaCha20-Poly1305-Encrypt(key, nonce_i, aad = header, plaintext chunk i)   ciphertext || 16-byte tag
```

Every chunk but the last holds exactly 65,536 plaintext bytes; the last holds 0 to 65,536 (an empty blob is one empty final chunk). The object is therefore exactly `24 + 16 × max(1, ⌈size / 65,536⌉) + size` bytes, and that is the `size` the uploader gives `blob.put`. Because the index and the final flag are in the nonce and the header is the associated data, reordered, dropped, duplicated or appended chunks, a stream cut at a chunk boundary, and a swapped header all fail authentication.

A reader MUST, before handing any content on: check the reference (below); check the downloaded object is exactly the length the formula gives for `size` (and stop reading there); check the magic; open every chunk, trying the final flag only on the last; then check the plaintext's length equals `size` and its SHA-256 equals `sha256`. A streaming reader treats output as provisional until all of this has passed (write to a temporary file and keep it only then). Test vector: [examples/blob.vector.json](examples/blob.vector.json), which `validate.py` checks with libsodium and the Rust tests check against `batonly-core`.

**Decided (#12, 2026-11-12; owner accepted 2026-11-13):** this replaces the `crypto_secretstream_xchacha20poly1305` format the draft named. Secretstream would have meant a second AEAD construction (HChaCha20 rekeying and an in-band tag byte) built by hand from ChaCha20 and Poly1305 primitives, since the Rust workspace has no secretstream crate; the format above reuses the XChaCha20-Poly1305 implementation envelopes already use, gives the same truncation, reordering and extension guarantees with the chunk index and final flag bound in the nonce, and has a ciphertext length that is a function of the plaintext length, which the relay's exact-size upload URLs need. libsodium implements it with `crypto_aead_xchacha20poly1305_ietf_*` alone.

**Reference**, as an A2A v1.0 `Part` (schema [blob-ref.schema.json](schemas/blob-ref.schema.json), example [blob-ref.valid.json](examples/blob-ref.valid.json)):

```json
{
  "url": "batonly-blob:019a7a3e-6000-7000-8000-0000000000b1",
  "filename": "report.pdf",
  "mediaType": "application/pdf",
  "metadata": {
    "https://batonly.ai/ext/task/v1": {
      "blob": {
        "id": "019a7a3e-6000-7000-8000-0000000000b1",
        "size": 1048576,
        "sha256": "<base64url SHA-256 of the plaintext>",
        "key": "<base64url 32-byte key>",
        "alg": "chunked-xchacha20poly1305-v1",
        "chunk": 65536,
        "expires_at": "2026-11-19T14:02:00Z"
      }
    }
  }
}
```

| Field | Meaning |
| --- | --- |
| `url` | `batonly-blob:` and the blob ID. Never a fetchable URL: a reader gets the download URL from its own relay (`blob.get`), so a peer cannot point it anywhere. |
| `filename`, `mediaType` | Untrusted hints from the sender, sealed with the reference. The receiver sanitises the name (threat model AP-1) and decides what to do with the bytes. A's app keeps a result file's name only for a document, image, audio or video extension on its allow list and saves every other file with `.txt` added (#605; [ui-contract.md § Opening rule](../dev/ui-contract.md)). |
| `blob.id` | The `blob_id` the relay assigned in `blob.put`; equals the `url` suffix. |
| `blob.size`, `blob.sha256` | Plaintext length and SHA-256 (base64url), checked after decryption. |
| `blob.key` | The content key. Never logged, never sent to the relay or the storage provider, never passed to a runtime. |
| `blob.alg`, `blob.chunk` | `chunked-xchacha20poly1305-v1` and `65536`; anything else is refused. |
| `blob.expires_at` | When the relay deletes the blob (the `expires_at` its `blob.put` answer gave). A reader asking after that gets `relay.not_found`. |

The key travels only inside the sealed envelope. B's connector strips Batonly metadata and blob keys before anything reaches the runtime. A blob part carries no `text`, `raw` or `data`. Default blob lifetime is 7 days (the relay's `limits.blob_max_ttl`, which caps any longer request); the uploader deletes the blob after the recipient has acked the envelope that references it and fetched the blob, or lets it expire. A sender needing it longer (the connector's 30-day result retention, [task-lifecycle.md](task-lifecycle.md#results-files-and-usage)) uploads it again with a new ID and key.

**Decided (owner, 2026-11-12):** the recommendation is adopted. chunk size, quotas and the upload API belong to #12. Recommendation: keep the reference format and encryption above fixed in v1 and let #12 decide storage, quotas and URL lifetimes. (#12 changed the encryption, as recorded above, and kept the reference format, with the new `alg` value.)

## Inner payload

The decrypted, unpadded plaintext is one JSON object:

```json
{
  "v": 1,
  "seq": 42,
  "type": "a2a.request",
  "reply_to": "019a7a3e-5c00-7000-8000-000000000001",
  "body": { }
}
```

| Field | Meaning |
| --- | --- |
| `v` | Wire version, `1`. |
| `seq` | Per-pair sequence: a counter the sender keeps for each recipient device, starting at 1 and increasing by 1 for each new envelope to that recipient. A retry of the same envelope reuses its `seq`. The sender persists the counter before sending. |
| `type` | Payload type (table below). |
| `reply_to` | Optional. Envelope `id` this answers. |
| `body` | Type-specific. |

| `type` | Direction | `body` |
| --- | --- | --- |
| `a2a.request` | A → B | `a2a_version` (`"1.0"`), `extensions` (A2A extension URIs, as the `A2A-Extensions` header would carry), `rpc` (a JSON-RPC 2.0 request object, verbatim A2A v1.0), and for `SendMessage` only, `task` (the [Batonly task sidecar](task-lifecycle.md#submitting-a-task)). |
| `a2a.response` | B → A | `rpc`: the JSON-RPC 2.0 response for an `a2a.request`, matched by JSON-RPC `id`. |
| `a2a.event` | B → A | `a2a_version`, `event`: an A2A v1.0 `StreamResponse` (`{"task": …}`, `{"statusUpdate": …}`, `{"artifactUpdate": …}` or `{"message": …}`). B pushes events for every task without A subscribing. |
| `card.update` | B → A | `cards` (signed Agent Cards), `removed` (agent IDs no longer shared). |
| `card.list` | A → B | `{}`. B answers with `card.update` and `reply_to`. |
| `grant.issue` | B → A | `grant`: a signed [grant](grant.md), new or a new revision. |
| `grant.revoke` | B → A | `grant`: the grant's next revision with `status: "revoked"`, signed; `reason` (required): free text for A's user, `""` if B gave none ([grant.md § Revocation](grant.md#revocation)). |
| `usage.record` | B → A | `record`: a signed [usage record](usage.md). |
| `credential.provide` | A → B | Exactly one of `task_id` or `message_id` (the `SendMessage` `messageId`, when A does not know the task ID yet), and `credential` ([usage.md § Mode 2 credential](usage.md#mode-2-credential)). |
| `credential.request` | B → A | `task_id`, `reason` (`missing`, `expiring`), `credential_id` (of the expiring key; required when `reason` is `expiring`, optional otherwise), and optionally `needed_by` (RFC 3339 time by which A should send the new key). |
| `credential.release` | B → A | `task_id`, `credential_id`, `reason`: B has stopped using the key and closed its upstream connections; A deletes it. |
| `pair.request`, `pair.nonce`, `pair.reveal`, `pair.accept`, `pair.confirm`, `pair.decline`, `pair.remove` | both | [pairing.md](pairing.md#messages). `pair.remove` may carry `reason: "replaced"` for a device whose invite link moved to another device ([invite.md § A second device](invite.md#a-second-device-n3)). |
| `pair.verify.request`, `pair.verify.nonce`, `pair.verify.reveal`, `pair.verify.result` | both | Re-verifying the safety code of an existing pair ([pairing.md § Re-verifying an existing pair](pairing.md#re-verifying-an-existing-pair)). |
| `invite.request` | friend → owner | Getting in on an invite link, handshake 3 ([invite.md § Messages](invite.md#messages)): `token`, `enc_key`, `kind`, `versions`, `features`, `proof`. Closed. |
| `invite.accept`, `invite.decline` | owner → friend | The owner's answer: `token`, `enc_key`, `name`, `versions`, `features`, `proof`; or `token`, `reason` ([invite.md § The owner's answer](invite.md#the-owners-answer)). |
| `identity.update` | both | New encryption key or rotated device key ([pairing.md § Rotation](pairing.md#key-rotation)). |
| `envelope.error` | both | `ref` (envelope `id`), `code` ([errors.md](errors.md#envelope-layer)), `detail`. Sent only to an authenticated sender, never in reply to an `envelope.error`. |
| `peer.ping`, `peer.pong` | both | `{}`. End-to-end liveness check, for diagnostics and the gate test. |
| `tunnel.request` | B → A | `task_id`, `client_key` (B's per-attempt Ed25519 SSH public key, raw 32 bytes, base64url). B is ready to run a Mode 3 task and asks for its sandbox ([mode3.md § 2.2](mode3.md#22-tunnel-payload-types)). |
| `tunnel.offer` | A → B | `task_id`, `tunnel_id` (UUIDv7, new for every attempt), `prev_tunnel_id` (only when the attempt reuses a kept sandbox), `stream_secret` (32 random bytes, base64url; secret), `host_key` (the sandbox sshd's Ed25519 public key, raw 32 bytes, base64url), `expires_at` (the sandbox's hard end). |
| `tunnel.close` | both | `task_id`, `tunnel_id` (absent when no offer exists: B's `start_timeout`, or A refusing a request; required for `unreachable` and `sandbox_lost`), `reason` (`task_ended`, `start_timeout`, `unreachable`, `sandbox_lost`, `error`), and `detail` with `error` only. |
| `mode2.llm.*` | — | Reserved for the route-through-A Mode 2 variant. |

The A2A version and extensions go in the body because there is no HTTP request between A and B to carry the `A2A-Version` and `A2A-Extensions` headers. JSON-RPC `id` values are UUIDv7 strings, unique per sender.

## TTL

The sender sets `ttl` per payload type. **Decided (owner, 2026-11-12):** the recommendation is adopted. recommended defaults, all configurable by the app and clamped by the relay's maximum:

| Payload | Default `ttl` | Why |
| --- | --- | --- |
| `a2a.request` with `SendMessage` | 72 h | B's machine may be off over a weekend; past that, A should decide again |
| other `a2a.request`, `credential.*`, `card.list` | 24 h | |
| `a2a.response`, `a2a.event`, `usage.record`, `card.update`, `grant.*`, `identity.update` | 7 days | A's laptop may sleep for days; the connector also keeps results for re-fetch ([task-lifecycle.md](task-lifecycle.md#results-files-and-usage)) |
| `a2a.event` that is a heartbeat (`beat` in its Batonly metadata) | 5 min | It says only that a turn ran a moment ago; it must not wait at the relay for days. A missing one is a `seq` hole that holds nothing up ([task-lifecycle.md § Heartbeat and turn end](task-lifecycle.md#heartbeat-and-turn-end)) |
| `pair.remove` | 7 days | Unpairing is not part of the pairing window; the other machine may be off for days (#15) |
| other `pair.*` | 15 min | Matches the pairing window |
| `invite.request` | From `ts` to the link's `expires_at`, at most a day | It waits for an owner whose computer is off, and never outlives the link ([invite.md § Messages](invite.md#messages)) |
| `invite.accept` | 7 days | Travels with the `grant.issue` it comes before; a friend's browser may be closed for days |
| `invite.decline` | 24 h | A deliberate exception to the 1-hour rule below, so a page closed overnight still learns why it was refused |
| `peer.ping`, `peer.pong`, `envelope.error` | 1 h | |
| `tunnel.request` | `start_window_s` − 5 min (55 min by default) | A request B has stopped waiting for is useless ([mode3.md § 5](mode3.md#5-when-as-machine-sleeps)) |
| `tunnel.offer` | 10 min | A destroys a sandbox no stream attached to within 10 minutes of the offer |
| `tunnel.close` | 7 days | |

A sender MAY use a shorter `ttl` for what a peer draws from it. B's connector gives at most 1 h to a JSON-RPC error answer (the small one to a request over the requester's budget included), and to everything a peer with no grant that is active and unexpired draws from it (answers, `envelope.error`, grants and cards sent in reaction); a JSON-RPC result for a peer with such a grant keeps the 7 days, since A learns a task's ID from the answer to its `SendMessage` ([connector.md § The wire outbox](../dev/connector.md#the-wire-outbox)). The handshake-3 answers keep the `ttl`s in the table: `invite.accept` goes to a device that holds the grant just issued at admission, and `invite.decline` is the exception named there.

`ttl` is in the cleartext header, so the relay sees which of these rows an envelope falls in (RL-02, [relay.md § What the relay can and cannot see](relay.md#what-the-relay-can-and-cannot-see)); a heartbeat's 5 minutes, about once a minute, show it that one of B's tasks for A is running. One `ttl` for every payload, with each type's real lifetime sealed inside the payload and enforced by the recipient, would hide it; that is a wire change both sides must make together, not done yet ([mvp-decisions.md](../mvp-decisions.md#security-compromises-from-the-threat-model) S10).

When the relay expires an envelope it leaves a durable `expired` notice in the sender's mailbox ([relay.md § Receipts and notices](relay.md#receipts-and-notices)).

## Receiving

The recipient processes each delivered envelope in this order, and stops at the first failure:

1. Size and JSON shape (`envelope.malformed`). The values of `h.v` and `h.alg` are checked in step 2, not here.
2. `h.v` supported (`envelope.unsupported_version`), and `h.alg` is an algorithm this device supports, in v1 only `x25519-blake2b-xchacha20poly1305` (`envelope.unsupported_alg`). An unknown `alg` is rejected here, never passed to decryption.
3. `h.to` is this device (`envelope.misrouted`).
4. `h.from` is a paired device, or the envelope is a pairing message this device admits provisionally from a not-yet-paired peer (`envelope.unknown_sender` otherwise). Exactly these ([pairing.md § Messages](pairing.md#messages)): on an inviter whose local pairing session is open, `pair.request` from any sender while it still takes joiners, and `pair.reveal`, `pair.confirm` and `pair.decline` from a joiner whose `pair.request` passed the proof check; on a joiner, `pair.nonce`, `pair.accept` and `pair.decline` from the inviter named in the link. For an invite link (handshake 3, [invite.md](invite.md)): on the owner, `invite.request` from any sender, whose `token` names an invite record it holds, until that record is deleted at expiry, and only that; on the friend's side, `invite.accept` and `invite.decline` from the owner named in the link, with its `token`. **Nothing else is admitted from a device that is not paired, whatever token carried it at the relay**: a relay token lets any envelope through ([relay.md § push](relay.md#push), rule 6), and a removed or pushed-out device is not paired ([invite.md § Not admitted](invite.md#not-admitted-n4)). The local session stays open until the pair is complete or the session ended, whatever the state of the relay token: the inviter calls `pair.close` on its user's *Match*, and the joiner's `pair.confirm` or `pair.decline` arrives after that.
5. Signature verifies against `h.from` (`envelope.bad_signature`).
6. `h.ts` ≤ now + 5 min and now ≤ `h.ts + h.ttl·1000` + 5 min (`envelope.expired`, `envelope.from_future`).
7. `(h.from, h.id)` not seen before (`envelope.replay`). A replay is acked and dropped silently: it is the normal result of at-least-once delivery.
8. `h.rkid` names a current or recently retired key of this device (`envelope.stale_key`).
9. Decrypts (`envelope.decrypt_failed`, including an `epk` that gives an all-zero X25519 shared secret) and unpads (`envelope.malformed`, [Padding](#padding)).
10. Payload parses, `v` supported, `type` known (`envelope.malformed`, `envelope.unknown_type`).
11. Commit the payload and the `(from, id)` and `seq` bookkeeping to durable storage in one transaction, then **ack to the relay**, then act on the payload.

A provisionally admitted sender (step 4) is never treated as paired for replies, on either side, until its pair is complete. Every failure after step 5 except a replay is treated as `envelope.unknown_sender`, and the recipient never replies to a device it has not paired with, not even with `envelope.error` or `identity.update`. The only exception is the pairing handshake itself: to a provisionally admitted peer a device sends the handshake's own messages (`pair.nonce`, `pair.reveal`, `pair.accept`, `pair.confirm`, `pair.decline`; for an invite, `invite.accept` and `invite.decline`, and only to a sender whose `invite.request` passed the proof check) and nothing else. If step 5 fails the sender is not authenticated, so the recipient drops the envelope, acks it so it is not redelivered forever, and logs it, with no reply. After step 5 the recipient MAY reply with `envelope.error`. On `envelope.stale_key` it MUST reply with its current key in an `identity.update`, so the sender can re-seal the payload in a new envelope.

## Replay protection

- The **seen set** holds `(from, id)` for every accepted envelope until `ts + ttl` + 5 min, after which step 6 rejects the envelope anyway. Since the maximum TTL is 30 days, the set is bounded.
- Freshness: step 6 with a 5-minute skew allowance. Devices SHOULD keep their clock in sync; a relay `hello` carries the relay's time so a device can warn about skew ([relay.md](relay.md#connection)).
- The relay cannot replay an envelope into a different conversation: `to`, `from` and `id` are signed and in the AEAD associated data.
- The **sequence** `seq` is not used for replay rejection (the seen set does that), but for ordering and gap detection, below.

## Delivery semantics

**At-least-once, end to end, with idempotent processing, so each envelope takes effect once.**

- The sender keeps each envelope in a durable outbox until the relay answers `push` with `ok` (including `duplicate: true`). After a disconnect it re-pushes unconfirmed envelopes with the same `id`, `seq` and bytes. It never re-seals a retry, with one exception: an envelope too old for the relay's clock window (`relay.clock_skew`, [relay.md § push](relay.md#push) rule 5), which can no longer be pushed as it is, MAY be sealed again with the same payload, `id` and `seq` and the same end (`ts + ttl` of the first seal): `ttl` is the seconds left, rounded up, and `ts` is that end minus `ttl`, less than a second before now. It is still the same envelope: the relay checks the clock before it stores or de-dups anything, so a copy refused for its clock left no trace, and if an earlier copy was stored (its answer lost with the connection) the relay answers `ok` with `duplicate: true`, which the sender takes as done. Every copy ends at the same moment, so the recipient's seen set, which keeps an `id` until its envelope's end plus 5 minutes, holds it for as long as step 6 would let any copy through, and a repeat is dropped at step 7 like any other. B's connector does this for every envelope that waited 10 minutes or more ([connector.md § The wire outbox](../dev/connector.md#the-wire-outbox)). A's side: an envelope that waited so long that its `ts` is more than 14 minutes from the sender's clock (the relay takes 15, [relay.md § push](relay.md#push)) MAY be sealed again under the same `id` and `seq` with a new `ts` and the same expiry (`ttl` shortened to match). The relay and the recipient de-dup by `(from, id)` for that lifetime, so it still takes effect once. A `pair.remove` is sealed again to the encryption key its recipient had when it was queued (kept with it, since the sender forgets the recipient at once). One that can't be sealed again (its payload not kept, its lifetime over) is dropped, logged, and reported to what sent it; it must never hold back envelopes to other recipients. The sender SHOULD NOT drop one before it has read what waited for it at the relay on that connection: the relay may hold both the envelope (its `ok` lost) and the recipient's answer to it. A copy sealed again may meet a relay that no longer remembers the `id` (its de-dup entry may be kept for less than the lifetime once the recipient acked) and be stored, refused or expired as a new envelope: the recipient drops the repeat at step 7, and the sender MUST NOT take such a refusal or expiry as "never delivered" once the recipient has answered what the envelope asked.
- The relay de-dups pushes by `(from, id)` while it holds the envelope and for at most an hour after the envelope leaves the mailbox, by an ack, a purge or its expiry on the relay ([relay.md § push](relay.md#push)); a copy pushed after that is stored again, and a recipient that committed the first copy drops it at step 7. It stores the envelope in the recipient's mailbox (`queued`), sends it to the recipient when online (`delivered`), and deletes it when the recipient acks it (`acked`) or when it expires (`expired`). An unacked `delivered` envelope goes back to `queued` when the recipient's connection closes, and is sent again on the next connection.
- The recipient acks only after step 11's commit. It may receive an envelope more than once and drops repeats at step 7.
- Above the envelope layer, A2A gives a second guard: B's connector de-dups `SendMessage` by A2A `messageId` (per sender device), so if A's app crashes and re-sends the same message in a new envelope, no second task starts. A's app treats a second `a2a.event` for a state it already has as a no-op.
- A relay ack is not an end-to-end receipt. It means the recipient device stored the envelope. End-to-end confirmation comes from the A2A response or event the peer sends back.

## Ordering

- **The relay keeps each mailbox in arrival order and delivers in that order, but correctness MUST NOT depend on it.** A retry after a reconnect can overtake an earlier envelope.
- The recipient orders a sender's envelopes by `seq`. For task state, it applies events in `seq` order: an `a2a.event` for a task with a lower `seq` than the last applied event for that task does not change the task's state (it may still add an artifact the recipient lacks). A terminal state is never replaced by a non-terminal one.
- **Gaps:** if the recipient sees `seq` jump (for example 41 then 43), envelope 42 is late or expired. It waits up to 60 s for it, then carries on. A's app, after a gap, reconciles any non-terminal task with `GetTask` ([task-lifecycle.md § Reconciliation on A's side](task-lifecycle.md#reconciliation-on-as-side)).
- The connector sends each task's events in state order and does not use A2A artifact `append` chunks across the relay: every `artifactUpdate` carries a whole artifact (`append: false`, `lastChunk: true`), so out-of-order artifact events cannot corrupt a result.
