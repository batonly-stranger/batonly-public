# Batonly protocol, version 1

**Status: draft for review (#36).** Spec revision `1.0.0-draft.1`, wire version `v: 1`. This directory is the contract that the relay (#10), envelopes (#11), pairing (#9), blob store (#12), connector (#13, #14, #43, #72, #73), Mode 2 proxy and caps (#17, #18) and A's desktop app (#15, #16) build on. When code and this spec disagree, the code is wrong or the spec gets a PR first.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119.

## Documents

| File | What it defines | Main consumers |
| --- | --- | --- |
| [envelope.md](envelope.md) | Envelope header, encryption, signing, inner payload, replay protection, ack and de-dup, delivery and ordering, size limits, blob references | #11, #10, #12, #14, #15 |
| [relay.md](relay.md) | Relay WebSocket API: device auth, push, deliver, fetch, ack, peer allowlist, pairing tokens, blobs, rate limits, metadata the relay sees | #10, #38, #12 |
| [pairing.md](pairing.md) | Device identity, QR / link payload, safety code, pairing handshake, key rotation | #9, #13 |
| [invite.md](invite.md) | **Phase 2D (#1406); the link (C12) and handshake 3 in the shared core (C8) are built, the rest is specified, not built yet:** invite links that let their holder in without six words: handshake 3 (`invite.request`, `invite.accept`, `invite.decline`), the link's lifetime and single use, a second device before the first card, the refusal of every device not admitted, the kind of device, old links and clients, and the one table of the invite values | C7, C8, C12 to C15, C30 to C33, C39 |
| [card.md](card.md) | **Phase 2D (#1466), specified; built in the engine by C18 and C23, the rest not yet:** what a friend passes: the card in the Agent Card (the sentence with gaps, the card's file switch, the agent's lookups switch), what the friend's side sends (the words for each gap, never finished text), how the connector builds the words and what it refuses, versions of a piece, a question, "Ask me before each task", and the one table of the card values | C18, C20 to C23, C25, C34 onward |
| [task-lifecycle.md](task-lifecycle.md) | Task state machine (A2A states plus mailbox delivery states), cancel, input-required vs auth-required, timeouts, results and files, restart reconciliation | #14, #43, #72, #73, #15, #16 |
| [grant.md](grant.md) | Grant schema, how A presents it on each task, update and revocation | #13, #9, #16 |
| [agent-card.md](agent-card.md) | Agent Card extension (compute modes, caps, limits, sandbox reserved), JWS signing and verification | #13, #15 |
| [usage.md](usage.md) | Usage record, Mode 2 credential hand-off and the cap-enforcement contract | #17, #18, #15 |
| [mode3.md](mode3.md) | **Approved, Phase 2 (#362); Mode 3A (own devices) is implemented and was run live on 26 and 27 Nov 2026: Hermes with macOS A and with Windows A, OpenClaw end paths only; see the Mode 3A live test note (not published) for what each leg covered and Gate status for what is open; Mode 3B (other people) is later:** Mode 3, A hosts execution: `tunnel.*` messages, the relay stream, the sandbox, A asleep, admission, outputs, usage | #20, #22, #54, #21 |
| [instances.md](instances.md) | **Proposed (#425), not yet implemented:** an isolated, persistent copy of the shared agent per requester, carrying B's approved skills (#427); per-person requester key, lifecycle, sweep and resource guards; who pays set per grant (#405); the card's `isolation` field (already sent, always `shared`, with its schema); a local no-op policy hook | #425, #405, #387 |
| [starter-tasks.md](starter-tasks.md) | **Decided, not yet implemented:** starter tasks: B pays for a requester's first tasks on an A-paid agent (`agents[].starter`), counting, Mode 1 caps on B's starter key in the A-paid copy, fallback, the daily starter budget | #15, #16, #17, #18, #284, #387, #425 |
| [provider-key-rotation.md](provider-key-rotation.md) | **Decided, Phase 2 (#279), not built yet:** B's connector rotating its own device key: the steps and their markers, the switch order (6a to 6e), the start-up rules and the resume table, the relay wipe of the old ID and what it buys, grants revoked with the old key and re-issued under the new one, tasks ended with `provider_key_rotated` | #279, #13, #15 |
| [errors.md](errors.md) | One table of error codes and task reasons across relay, envelope and task layers | everyone |
| [schemas/](schemas/) | JSON Schemas (draft 2020-12) | everyone |
| [examples/](examples/) | At least one valid and one invalid example per schema (and for the whole Agent Card), with real signatures made from fixed test keys. Each `<name>.invalid.json` has a `<name>.invalid.expect.json` listing the errors it must produce | everyone |
| [wordlists/](wordlists/) | The BIP-39 English wordlist the safety code uses ([pairing.md § Safety code](pairing.md#safety-code)), unchanged from the BIP; checked by SHA-256 | everyone |
| [validate.py](validate.py) | Checks every example against its schema (each invalid example must fail with exactly the errors its expect file lists), and verifies every example signature (including the relay `auth` example), the envelope, pairing and invite test vectors, the card vector and the BIP-39 wordlist | CI (`protocol-spec` job) |

Run the check with:

```sh
uv run --with jsonschema --with pynacl python docs/protocol/validate.py
```

`--write` regenerates the signatures and the envelope, pairing and invite test vectors from the fixed test seeds after an example is edited. CI runs the check (`protocol-spec` in [.github/workflows/ci.yml](../../.github/workflows/ci.yml)) on pushes to `develop`, `main` and the phase branches (`feature/phase[0-9]*`), and on pull requests into `develop`, `main` and `feature/**` branches.

## Layering

```
+-----------------------------------------------------------------------+
| A2A v1.0 JSON-RPC objects (SendMessage, GetTask, Task, StreamResponse) |
| + Batonly control messages (grant.*, card.*, usage.*, credential.*)    |   inner payload, plaintext JSON
+-----------------------------------------------------------------------+
| Sealed envelope: Ed25519-signed, X25519 + XChaCha20-Poly1305 sealed    |   end to end, device to device
+-----------------------------------------------------------------------+
| Relay WSS frames: auth, push, deliver, ack, peers, pair, blob          |   device to relay, TLS
+-----------------------------------------------------------------------+
```

1. **Relay transport** ([relay.md](relay.md)). Each device keeps one outbound WebSocket (TLS) to its relay, authenticated by a challenge signed with its Ed25519 device key. The relay stores envelopes in a per-device mailbox until the recipient acks them. It routes on device IDs only.
2. **Sealed envelopes** ([envelope.md](envelope.md)). Each envelope is encrypted to the recipient device's X25519 key and signed by the sender's Ed25519 key. The relay sees the header (sender, recipient, message ID, timestamp, TTL, key IDs) and the ciphertext length. Task IDs, sequence numbers, message types and content are inside the ciphertext.
3. **Payloads** ([envelope.md § Inner payload](envelope.md#inner-payload), [task-lifecycle.md](task-lifecycle.md)). Inside the envelope, A's app and B's connector exchange A2A v1.0 JSON-RPC requests, responses and stream events verbatim, plus a small set of Batonly control messages. A2A is spoken *to* B's connector, which speaks A2A again (or ACP later) to the local runtime on `localhost`. The runtime never sees the envelope, the grant, A's model key or the Batonly sidecar.

Documents that are signed and may be stored or forwarded (Agent Card, grant, usage record) use JWS over RFC 8785 canonical JSON, the scheme A2A v1.0 defines for Agent Cards ([agent-card.md § Signing](agent-card.md#signing)). Transport objects (envelope, relay auth, encryption key statements, key rotation) use a context-prefixed raw Ed25519 signature ([envelope.md § Signing](envelope.md#signing)).

## Glossary

| Term | Meaning |
| --- | --- |
| **A** (requester) | The person sending a task, and by extension A's desktop app or CLI. |
| **B** (provider) | The person whose agent does the work, and by extension B's connector daemon. |
| **Device** | One install of Batonly (A's app or B's connector) with its own Ed25519 signing key and X25519 encryption key, created on install. A device is the unit the relay routes to. |
| **Device ID** | The base64url (no padding) encoding of the device's raw 32-byte Ed25519 public key: 43 characters. Self-certifying: anyone can verify a signature from the ID alone. |
| **User identity** | Who a person is to their peers. **In MVP a user has exactly one device, and the user identity is that device's key.** Phase 3 (#44) makes the first device's key the identity key and has it certify more devices; every place this spec names a device ID as a party (grant, card, usage) is where a user identity goes then. |
| **Pair** | Two devices that completed [pairing](pairing.md): each has pinned the other's keys and allowlisted it on the relay. |
| **Grant** | B's signed policy for one A: which agents and skills, which compute modes, caps, expiry ([grant.md](grant.md)). B's connector holds the authoritative copy. |
| **Agent** | One shared agent profile on B's runtime (OpenClaw agent or Hermes profile), described to A by an Agent Card. |
| **Agent Card** | An A2A v1.0 AgentCard for one agent under one grant, carrying the Batonly extension and signed by B's device key ([agent-card.md](agent-card.md)). |
| **Task** | An A2A v1.0 Task. Its ID is minted by B's connector. Its states are A2A's; Batonly adds none ([task-lifecycle.md](task-lifecycle.md)). |
| **Context** | An A2A context ID, chosen by A's app when a conversation starts. All tasks of one conversation, including resubmissions, share it. |
| **Envelope** | One signed and sealed message from one device to another ([envelope.md](envelope.md)). |
| **Mailbox** | The relay's durable per-device queue of envelopes waiting for that device to ack them ([relay.md](relay.md)). |
| **Delivery state** | Per envelope, at the relay: `queued` → `delivered` → `acked`, or `expired`. Independent of task state. |
| **Blob** | A large payload (file, long text, large result) encrypted client-side and stored in object storage, referenced from an envelope ([envelope.md § Blobs](envelope.md#large-payloads-and-blobs)). |
| **Compute mode** | Where reasoning, tools and token spend sit: 1 B hosts, 2 A pays tokens, 3 A hosts execution, 4 clone to A. **MVP implements modes 1 and 2.** Mode 3 fields are reserved and optional; mode 4 is not modelled. |
| **Cap** | A hard per-task limit: spend (USD), wall-clock (seconds), turns ([grant.md § Caps](grant.md#caps)). |
| **Usage record** | A signed statement from B's connector of tokens, cost and time a task used ([usage.md](usage.md)). |
| **Connector** | B's daemon: relay client, policy, approvals, Mode 2 proxy, audit log, runtime adapters. |
| **Relay** | The WSS server and mailbox both devices dial out to. Hosted free default or self-hosted, same binary. |

## Conventions

- **JSON** everywhere, UTF-8, no BOM. Object keys are ASCII. **Signed documents and the envelope header contain no JSON floats:** integers (within ±2^53) and strings only. Money is a decimal string (`"0.0068778"`, USD). With that rule, RFC 8785 canonical JSON is simply "keys sorted, no whitespace, minimal string escaping", which every language can produce.
- **Canonical JSON input rules.** Parsers read numbers strictly, so every implementation canonicalises the same documents: an integer is within ±(2^53 − 1); `-0`, any number with a fraction or exponent (`1.0`, `1e2`), `NaN` and `Infinity` are rejected, never rounded or normalised. Strings escape only `"`, `\` and U+0000 to U+001F (with `\b`, `\f`, `\n`, `\r`, `\t` where they apply, otherwise lowercase `\u00xx`); everything else, U+007F and non-ASCII included, is written as raw UTF-8, and a lone surrogate is an error. A peer value outside these rules (for example a `grant_revision` above 2^53 − 1 in a task sidecar) is invalid params, `-32602`. [examples/jcs.vector.json](examples/jcs.vector.json) lists canonical forms and rejected inputs that [validate.py](validate.py) and the Rust tests both check.
- **Binary** values are base64url without padding (RFC 4648 §5) in JSON, and decoders MUST be strict: no padding, no characters outside the alphabet, and zero trailing bits, so each value has exactly one encoding.
- **Timestamps** in documents are RFC 3339 UTC with a `Z` suffix and whole seconds or milliseconds (`2026-11-12T14:02:00Z`). The envelope header's `ts` is an integer of milliseconds since the Unix epoch, for cheap comparison.
- **IDs** minted by Batonly (message, envelope, record, grant IDs) are UUIDv7 strings, lowercase, hyphenated. A2A task IDs are opaque strings minted by B's connector; A MUST NOT parse them.
- **A2A JSON** follows A2A v1.0's ProtoJSON rules: camelCase fields, enums as their proto names (`TASK_STATE_FAILED`, `ROLE_USER`). Batonly's own documents use snake_case. Where this spec writes a state as `failed` it means `TASK_STATE_FAILED` on the wire.
- **Extension metadata** in A2A objects lives under the key of the extension URI, as A2A's extension guide recommends: `metadata["https://batonly.ai/ext/task/v1"] = { ... }` ([agent-card.md § Extensions](agent-card.md#extensions)).

## Versioning policy

1. **One wire version, an integer.** Every envelope header, inner payload and Batonly document carries `"v": 1`. Every relay frame belongs to the WebSocket subprotocol `batonly.relay.v1`. The spec revision (`1.0.0-draft.1`) tracks the documents, not the wire.
2. **Within version 1, changes are additive only.** New optional fields, new payload types, new reason codes and new enum values for *open* enums (reason codes, error codes, features) may be added. Receivers MUST ignore unknown fields, and the JSON Schemas allow them (`additionalProperties` is not false) except where a field set is closed for security, which the schema then states. Closed enums (compute mode numbers, skill policies, delivery states, A2A task states) never gain values within a version.
3. **Unknown things:** an unknown payload `type` gets an `envelope.unknown_type` error reply ([errors.md](errors.md)) and is acked, never retried. An unknown `reason` is shown with the A2A state it came with. An unknown relay `op` gets `relay.bad_request`.
4. **Breaking change means version 2.** A device advertises the wire versions it speaks in its pairing payload and relay `auth` (`versions: [1]`). Senders use the highest version both peers share. A relay advertises its versions in `hello`. A device MUST NOT send a version its peer did not advertise. The pairing link's own `v` is the pairing handshake version, separate from the wire version ([pairing.md § Handshake versions](pairing.md#handshake-versions)).
5. **Features within a version** are named strings advertised in pairing and in the Agent Card (`features`), for optional capabilities such as `blob.v1` or `mode2.via-a`. A sender uses a feature only when the peer advertised it.
6. **A2A version.** A's app and B's connector speak A2A **1.0** to each other. The A2A version and active A2A extensions travel in the inner payload in place of the `A2A-Version` and `A2A-Extensions` HTTP headers ([envelope.md § Inner payload](envelope.md#inner-payload)). The connector negotiates v1.0 or v0.3 with each local runtime on its own; v0.3 never crosses the relay.
7. **Changing this spec.** Through a PR to `docs/protocol/` into the active feature branch. A change to a shared contract is announced on #36 and on every dependent issue (#74, rule 7), and a decision that changes the design also updates `docs/design-proposal.md` in the same PR.

## MVP scope

- One device per user. Multi-device (#44) is Phase 3; fields that will change are noted where they appear.
- Compute modes 1 and 2. Mode 3 fields (`sandbox`, sandbox seconds, file manifests by sandbox path) are reserved and optional. Mode 4 is out of scope.
- Mode 2 proxy speaks OpenAI Chat Completions with OpenRouter capped keys. Other formats (#41) and the route-through-A variant are reserved.
- One relay per device.
- No relay push notifications to phones (Phase 3). A's app raises its own desktop notification when it fetches a finished task.

## Decisions

The owner reviewed these on 2026-11-12 and adopted every recommendation below, including task-start-only approvals (O8) and one Mode 2 task at a time per shared profile (O22). Each is marked **Decided** in place. Change one only through a PR that updates this table and the section it points to.

| # | Decision | Adopted | Where |
| --- | --- | --- | --- |
| O1 | Encryption: one-shot signed sealed envelopes now, Noise XX per pair not used in MVP | Sealed envelopes now, with no forward secrecy; add it with a prekey or ratchet scheme, or MLS, after the first public release (#303, decided 2026-11-19) | [envelope.md](envelope.md#encryption) |
| O2 | X25519 encryption key separate from the Ed25519 signing key, rotated every 30 days | Separate key, signed by the device key, rotated every 30 days with the old one kept 14 days. Rotation is not forward secrecy and does not bound what a stolen key exposes ([envelope.md § Encryption](envelope.md#encryption)) | [pairing.md](pairing.md#device-identity) |
| O3 | Plaintext padding to size buckets | Pad to buckets (256 B → 256 KiB) in MVP | [envelope.md](envelope.md#padding) |
| O4 | Size limits: 256 KiB per envelope, 32 KiB inline text per message, blobs above | Adopt these numbers | [envelope.md](envelope.md#size-limits) |
| O5 | Default and maximum mailbox TTL | Requests 72 h, events 7 days; relay max 14 days | [envelope.md](envelope.md#ttl), [relay.md](relay.md#limits) |
| O6 | Free hosted relay rate limits and quotas | Numbers in relay.md | [relay.md](relay.md#limits) |
| O7 | Metadata key for Batonly data in A2A objects: extension URI vs a short key | Extension URI (`https://batonly.ai/ext/task/v1`), as A2A recommends | [agent-card.md](agent-card.md#extensions) |
| O8 | Mid-task `auth-required` approvals for individual tool calls | MVP approves at task start only; mid-task when a runtime exposes a hook | [task-lifecycle.md](task-lifecycle.md#auth-required-b-approves) |
| O9 | Is time spent waiting for A's input or B's approval counted against the wall-clock cap | Yes, wall-clock is elapsed time since acceptance | [grant.md](grant.md#caps) |
| O10 | What a "turn" is | One upstream model request through the Mode 2 proxy; not enforced in Mode 1 | [grant.md](grant.md#caps) |
| O11 | Default timeouts for input-required and approval waits | 24 h each, grant-configurable | [task-lifecycle.md](task-lifecycle.md#timeouts) |
| O12 | Agent Card interface URL scheme and binding | `batonly:` URL with binding `JSONRPC` | [agent-card.md](agent-card.md#card-shape) |
| O13 | Mode 2 key minted at send time (A may then sleep) vs on request from B | Mint at send time, with on-request renewal | [usage.md](usage.md#mode-2-credential) |
| O14 | Route-through-A Mode 2 variant in MVP | Reserve the message types, build after the exit gate | [usage.md](usage.md#route-through-a-reserved) |
| O15 | Interim usage record cadence | Every 60 s while spending, and on every terminal state | [usage.md](usage.md#when-records-are-sent) |
| O16 | Safety code wordlist | BIP-39 English, 6 words (66 bits) | [pairing.md](pairing.md#safety-code) |
| O17 | Connector result retention for A to re-fetch | 30 days after terminal state (erased at once at an unpair, instances.md § 4.6) | [task-lifecycle.md](task-lifecycle.md#results-files-and-usage) |
| O18 | Blob store details (#12): chunk size, quotas, upload protocol | Defaults in envelope.md; #12 owns the rest. #12 set them in [relay.md § Blobs](relay.md#blobs) and changed the encryption from secretstream to chunked XChaCha20-Poly1305 (owner accepted 2026-11-13) | [envelope.md](envelope.md#large-payloads-and-blobs) |
| O19 | Relay receipts to the sender (`delivered`, `acked`) | Best effort to an online sender only; `expired` notices are durable | [relay.md](relay.md#receipts-and-notices) |
| O20 | Using `TASK_STATE_AUTH_REQUIRED` for "waiting for B", which A2A defines as the client needing to authenticate | Keep it (the design's choice), with a status message saying who acts | [task-lifecycle.md](task-lifecycle.md#auth-required-b-approves) |
| O21 | Caps in Mode 1, where no proxy sits in the model path | Enforce wall-clock only in Phase 1; optional proxy with B's own key later. **Changed in #284 (owner, 2026-11-20):** where Mode 1 goes through the connector's proxy (Hermes), `turns` and, for a priced model, `spend_usd` are enforced on B's key too. OpenClaw: per-requester copies are capped like Hermes's (each B-paid copy on the Mode 1 proxy with its own profile token, instances.md § 5.4) once #425 PR 6 wires them; until then the legacy OpenClaw shared agent uses B's default model, wall clock only | [grant.md](grant.md#caps), [usage.md](usage.md#mode-1-caps) |
| O22 | Attributing model calls to tasks when one shared profile serves several Mode 2 tasks | One Mode 2 task at a time per profile token (per instance once #425's copies ship; the legacy shared agent is one profile); per-task profile clones later. Since #284 also one Mode 1 task at a time where Mode 1 goes through the proxy | [usage.md](usage.md#cap-enforcement) |
