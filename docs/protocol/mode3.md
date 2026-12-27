# Mode 3: A hosts execution

**Status: approved by the owner (2026-11-18), Phase 2 epic #362; B's side serves Mode 3A for the Hermes and the OpenClaw runtime (see § 7.7, Implementation status).** A connector serves Mode 3 for an agent only once B has set it up (§ 7.1); everything else is rejected with `mode_not_allowed` ([task-lifecycle.md § Admission](task-lifecycle.md#admission)). The owner's decisions on the open questions are in § 13; the remaining **proposed** items are implementation choices that #20 and #22 verify. Revision 3 folds in two adversarial reviews, the B-side review and a Kimi3 review (PR #363).

**Scope (owner, 2026-11-21): Mode 3A only.** This version of the spec defines and permits Mode 3 only between two devices that belong to the same person, each of which carries that person's own-device mark for the pair: **Mode 3A** (§ 14). Mode 3 with another person's device, **Mode 3B**, is reserved: no device offers, sends, admits or serves it, and § 14.5 lists what it needs first. §§ 1–12 apply to Mode 3A as written; § 14 relaxes none of them except the one point named in § 14.

For #20 (SandboxProvider), #22 (tool tunnel), #54 (hardening), #21 (cloud backend: not planned, owner 2026-12-01; Mode 3 runs only in a local Microsandbox on A's own machine). Background: [design § How Mode 3 works](../design-proposal.md#how-mode-3-works-a-hosts-execution), [spike #4](../spikes/4-microsandbox.md), [spike #5](../spikes/5-ssh-backend.md).

## Summary

In Mode 3, B's agent reasons on B's machine with model tokens paid by A (the Mode 2 credential, [usage.md](usage.md#mode-2-credential)), and every tool it runs goes to a microVM sandbox on A's machine. The runtime's own SSH terminal backend reaches the sandbox through B's SSH wrapper (§ 7.3) and an end-to-end encrypted byte stream that the relay splices between A and B. B's machine runs no tool processes for the task, and output files are on A's side from the start.

```
B's machine                                   relay                     A's machine
┌──────────────────────────────┐      ┌────────────────┐      ┌────────────────────────────────┐
│ runtime (per-task agent or   │      │                │      │ A's app                        │
│ profile, SSH backend)        │      │  mailbox:      │      │  SandboxProvider               │
│   └ ssh wrapper (one master) │      │  envelopes     │      │    microVM: tools only         │
│       └ ProxyCommand ─ unix ─┼─┐    │                │    ┌─┼─→  (no secrets, egress list)  │
│ connector: tunnel end (B) ◀──┼─┴───▶│  stream splice ├◀───┴─┼── tunnel end (A)               │
└──────────────────────────────┘      └────────────────┘      └────────────────────────────────┘
```

Three channels:

1. **Envelopes** (existing mailbox): the task, its sidecar, and the tunnel's setup and lifecycle messages.
2. **The stream** (new relay feature): an opaque, ordered, resumable byte pipe between the two tunnel ends, carrying exactly **one SSH connection** at a time (§ 3, § 7.3).
3. **SSH** inside the stream: B pins the sandbox's host key, and A's backend accepts only the per-attempt client keys of live attempts (§ 4.1).

## 1. Who does what

| Step | A's app | B's connector |
| --- | --- | --- |
| Offer | Offers Mode 3 only for a pair that is own-device on both devices (§ 14.2) | Lists Mode 3 in the Agent Card only while the Mode 3 template passes its checks and B has approved it (§ 7.1); the entry says whether B holds the pair as own-device (§ 14.2) |
| Send | A approves the image, resources and egress list, and sees "keep this computer awake" (§ 5); sends the task with a `mode3` sidecar block and the Mode 2 credential | Admission (§ 6), then *ask B* if the skill needs it |
| Start | On `tunnel.request`: pulls the image, creates the sandbox, installs B's public key, copies A's input files in, answers `tunnel.offer` | After admission and approval: generates the per-task SSH key, sends `tunnel.request`; on the offer, builds the per-task agent or profile (§ 7.2) and starts the SSH master over the stream |
| Run | Serves the stream; holds a no-idle-sleep assertion | Runs the task; every tool goes through the wrapper |
| End | Copies `/home/batonly/work/out/` (§ 8), then destroys the sandbox, or keeps it paused for a resubmission (§ 4.4) | Sends the terminal event; tears down (§ 7.6) |

The sandbox is created **only when B is ready to run the task**, not when A sends it, so a task that waits days for B's machine, an *ask B* approval or a queue costs A nothing in the meantime (review C3).

## 2. Wire messages

### 2.1 The `mode3` sidecar block

A's `a2a.request` for a Mode 3 task carries `task.mode: 3`, the Mode 2 `credential`, and:

```json
"mode3": {"image": "ghcr.io/batonly/mode3-base@sha256:<64 hex>", "platform": "linux/arm64",
          "resources": {"vcpus": 2, "memory_mib": 2048, "disk_mib": 8192},
          "egress": ["api.github.com:443"], "keep_s": 3600}
```

What A approved: the card's image (always an explicit index digest, § 4.2), A's platform, resources no larger than the card's, egress a subset of the card's list, and `keep_s` (0–86,400; how long A keeps a stopped sandbox for a resubmission, § 4.4). B checks it against the card at admission (§ 6). Input files in Mode 3 don't travel as blobs: A puts them into the sandbox at start, in `/home/batonly/work/in/` (§ 4.4), and the message names them by those paths in a text part. Admission rule 9's check of file contents for hidden characters therefore can't run on B in Mode 3; A's app runs it before copying, and the gap on B is accepted.

### 2.2 `tunnel.*` payload types

Reserved in [envelope.md](envelope.md#inner-payload) until now:

| `type` | Direction | `body` | TTL |
| --- | --- | --- | --- |
| `tunnel.request` | B → A | `task_id`, `client_key` (B's Ed25519 **public** key for this attempt, 32 bytes, base64url) | `start_window_s` minus 5 min (§ 5) |
| `tunnel.offer` | A → B | `task_id`, `tunnel_id` (new for every attempt), `prev_tunnel_id` (only when the attempt reuses a kept sandbox, § 4.4), `stream_secret`, `host_key` (the sandbox's SSH host key, Ed25519, 32 bytes, base64url; § 4.1), `expires_at` (the sandbox's hard end, § 4.4) | 10 min |
| `tunnel.close` | both | `task_id`, `tunnel_id`, `reason`: `task_ended`; `start_timeout` (B: no offer within the start window); `unreachable` (B: the stream was detached for 60 s during a turn, § 5); `sandbox_lost` (A: the sandbox crashed or was destroyed); `error` (either side, with `detail`) | 7 days |

Rules:

- **Own-device pairs only, checked first.** A device sends `tunnel.request` or `tunnel.offer`, and acts on a `tunnel.*` message it receives, only while it holds the pair with the other device as own-device (§ 14.2). This rule is applied before the others below. From a pair a device does not hold as own-device a `tunnel.*` message is dropped and logged, and nothing is answered: a late `tunnel.request` gets no answer, and the `tunnel.close` (`task_ended`) answer below is only for a pair that is held. The `tunnel.close` of a teardown is still sent when the device has just stopped holding the pair. A makes the check at every `tunnel.request`, not once per task, so it also covers a resubmission B starts by itself. A checks again at every stream attach (a new `conn`), and at startup before it re-attaches to or resumes a sandbox (§ 4.4); a failed check is handled as the withdrawal of § 14.2.
- **Bound to the task's sender.** B accepts a `tunnel.offer` only from the device that sent the task, for a `task_id` whose request is still open, and A accepts a `tunnel.request` only from the task's provider. `tunnel_id` (UUIDv7, minted by A) is new for every attempt and never reused; B drops an offer whose `tunnel_id` it has seen before.
- **One sandbox per request** (review P7): A answers at most one `tunnel.request` per `task_id`; a repeat gets the same offer again. A refuses (`tunnel.close`, `task_ended`) a request for a task that A has already seen end, cancelled, or closed. If no stream attaches within 10 minutes of the offer (its TTL), A destroys the sandbox.
- **B generates the client key** and sends only the public half, so the private key never leaves B (review C4, C13). The SSH user is the constant `batonly` and the work directory the constant `/home/batonly/work`; no string A sends reaches a config or command line on B, and both keys travel as raw 32-byte values that each side encodes into OpenSSH format itself (review P10).
- **`stream_secret`**: 32 random bytes from A. Both ends derive the stream IDs and keys from it (§ 3). It is kept in the OS key store, referenced from the task record, and never logged or passed to a runtime.
- Outputs need no message: they are the regular files under `/home/batonly/work/out/` (§ 8).
- **`detail` is a code, not a message.** The `detail` of a `tunnel.close` with reason `error` is one of a closed set of short codes its sender defines. It never carries text from the sandbox backend, a registry, name resolution or the guest: what A's machine resolved or reached is not B's to learn, and the other way round. The schema and `batonly-core` enforce the pattern `^[a-z][a-z0-9_]{0,63}$`. A sends `pull_failed`, `image_too_large`, `disk_full`, `backend_error`, `input_refused`, `no_attach`, `churn_limit`, `persist_failed`, `deadline`, `copy_failed` or `no_sandbox_slot` (every sandbox slot of A stayed taken until the request's TTL ran out); B sends `gateway_failed`, `home_check_failed`, `ssh_failed`, `master_lost`, `limit_exceeded` or `internal` (lists in `batonly_core::mode3::detail`). A receiver logs an unknown but well-formed code escaped, treats it as `error` and never shows it as text.

## 3. The stream (relay feature)

The mailbox can't carry an SSH session: pushes are limited to 60/min per device and 20 MiB/hour ([relay.md § Limits](relay.md#limits)), and each envelope is sealed and stored. The stream is a separate relay feature: a spliced, byte-counted pipe between two allowlisted devices, in which the relay sees only ciphertext.

### 3.1 Connections and rendezvous

- A relay that supports streams advertises `"stream"` in `"features"` (with `"blobs"` after it when it has a blob backend) and `limits.stream_*` in `hello`. Without it, A's app doesn't offer Mode 3 and the connector doesn't list it.
- **Where the endpoint is.** The relay also advertises `stream_url` in `hello`: a `wss://` URL whose host is the paired relay's host or a subdomain of the same registrable domain (for example `stream.relay.batonly.ai`, served without Cloudflare, § 13). An end refuses any other host. Without a public-suffix list, an end accepts: the relay's host (any port) or a subdomain of it; and, only when the relay's host has exactly three labels, also the host's parent domain and its subdomains (`relay.sample.example` and `staging.sample.example` allow `stream.sample.example`). A relay host of four or more labels gets no parent allowance, because on shared hosting (`x.eastus.cloudapp.azure.com`) the parent domain belongs to other tenants. An IP address matches only itself, and `ws://` is allowed only between loopback addresses (development). The pairing proofs bind the relay URL ([pairing.md § The relay URL](pairing.md#the-relay-url)), and `hello` arrives over TLS from that relay, so this keeps the stream on the relay the pair chose; a lying relay can only deny service, since stream content is end-to-end encrypted.
- Each tunnel end opens a **separate WebSocket** to `/v1/stream` and authenticates with its device key as on the main connection ([relay.md § Device auth](relay.md#device-auth)). It then sends:

  ```json
  {"op": "stream.open", "rid": "1", "sid": "<b64u 32 bytes>", "peer": "<peer device ID>"}
  ```

  **The one-live-connection rule** of [relay.md § Connection](relay.md#connection) (close code 4009) **doesn't apply** to `/v1/stream`: stream connections never close the mailbox connection or each other.

- **One SSH connection per stream.** B's wrapper shares one SSH master per task (§ 7.3), so the stream carries one connection. When that connection ends (the master dies, either end restarts), the next one is a **new stream** with the next connection number `conn` (0, 1, 2, …), and A starts a fresh SSH server process for it (§ 4.1).
- **Agreeing on `conn`** (review P6): both ends persist the current `conn` with the tunnel record. B opens `conn + 1` only to replace `conn`, never skipping a number. A always waits on both `conn` and `conn + 1`; when `conn + 1` attaches, A retires `conn`: it ends that connection's SSH server process and kills the guest sessions it started. An end advances `conn` only after persisting it: A refuses (RST) a `conn + 1` it can't persist and keeps `conn`.
- `sid = BLAKE2b-256(key=stream_secret, "batonly-stream-id-v1" || 0x00 || tunnel_id (16 bytes) || be32(conn))`. A new `conn` gives a new `sid`; the relay never learns `tunnel_id` or `conn`.
- The relay pairs the two connections whose `sid` matches, where each names the other as `peer` and each is on the other's allowlist. Then it sends `{"op":"stream.attached"}` to both. If one end's connection closes, it sends `{"op":"stream.detached"}` to the other and keeps that end waiting for a reconnect. The relay answers the same way whether or not the peer exists or allowed the sender: it waits up to `stream_rendezvous_s`, then closes with `relay.stream_timeout`, so the stream endpoint can't be used to probe the pairing graph.
- **Duplicates:** a newer connection for the same `(device, sid)` replaces the older one (a half-open socket after a network change).
- **Revocation:** when either side removes the other from its allowlist (`peers.remove`, unpairing), the relay closes their streams at once.

### 3.2 Frames and encryption

After `stream.attached`, both ends send **binary** WebSocket frames, which the relay forwards unchanged. The construction reuses the blob encryption's primitive (XChaCha20-Poly1305, [envelope.md § Large payloads and blobs](envelope.md#large-payloads-and-blobs)), not `crypto_secretstream`, which #12 rejected (review C7).

- **Key per direction and connection:** `k = BLAKE2b-256(key=stream_secret, "batonly-stream-key-v1" || 0x00 || tunnel_id || be32(conn) || sender device ID (32 raw bytes))`.
- **Frame:** `nonce (24 random bytes) || XChaCha20-Poly1305(k, nonce, aad = "batonly-stream-v1" || sid, plaintext = inner)`. A fresh random nonce for every frame, retransmissions included, so a nonce never repeats.
- **Inner frame:** `type (1 byte) || offset (u64) || ack (u64) || payload`. `offset` and `ack` are unsigned 64-bit integers in big-endian byte order, like every other integer in the protocol (`be32(conn)`). `offset` means something only in DATA and FIN: a sender puts 0 in ACK, RESUME and RST, and a receiver ignores it there. Every frame's `ack` is the bytes the sender has delivered to its local socket. An inner frame with an unknown `type`, DATA with no payload or more than 65,536 bytes, or another type with a payload is a protocol error (RST):

  | `type` | Meaning |
  | --- | --- |
  | `1` DATA | `payload` (1 to 65,536 bytes) is the sender's bytes starting at `offset` |
  | `2` ACK | No payload. Sent when the receiver has had 256 KiB or 1 s of unacknowledged data, and as keepalive every 15 s in each direction |
  | `3` RESUME | No payload. The first frame each end sends after every `stream.attached`: `ack` is the bytes it has received |
  | `4` FIN | The sender's side of the SSH connection closed cleanly at `offset` |
  | `5` RST | The connection is dead; both ends close it and the next one uses `conn + 1` |

- **Normative checks** (reviews C8, P5):
  - DATA that starts at or below the receiver's next expected offset is trimmed to its new bytes (possibly none, a duplicate); DATA that starts above it is a protocol error (RST).
  - `ack` is monotonic and never beyond what the peer has sent; a lower `ack` is ignored, a higher one is RST. Acks travel only inside the encryption, so the relay can't forge them.
  - A frame that doesn't decrypt is treated as a transport failure: the end drops its WebSocket and resumes after its reconnect backoff (§ 3.3), rather than RST, so the relay can't kill a session by flipping a bit; repeated failures within one connection (3) end it with RST.
  - Each end always keeps reading its WebSocket, so ACK and control frames flow even while its local socket is back-pressured. "Received" means delivered to the local socket; an end buffers at most `stream_buffer` of received but undelivered bytes.
- **Test vector:** [examples/stream.vector.json](examples/stream.vector.json) (stream IDs, keys and sealed frames), which [validate.py](validate.py) checks with libsodium and the Rust tests check against `batonly-relay-client`.

### 3.3 Resuming after a drop

Relay connections drop: Cloudflare closes long-lived WebSockets about 10 times per device-hour (#181), Wi-Fi changes, the relay restarts. SSH can't survive a dropped TCP stream, so the stream layer hides drops **within one connection** (`conn`):

- Each end keeps sent but unacknowledged bytes, up to `stream_buffer` (8 MiB). When the buffer is full, it stops reading from its local socket, which back-pressures SSH.
- After a drop, each end reconnects with the same `sid`. After `stream.attached`, each end first sends RESUME (its `ack` is the bytes it has received) and **sends no DATA until it has the peer's RESUME**. It then retransmits from the larger of the peer's last ACK and the peer's RESUME `ack`, with fresh nonces, and then sends FIN again if it had sent one. The link opens on the first RESUME after an attach; a RESUME that arrives while the link is open counts only for its `ack`, exactly like an ACK (lower is ignored, beyond what the end has sent is RST), and changes nothing else: no retransmission, no reset of either side.
- **Frames before the peer's RESUME are dropped.** After an attach, an end drops every frame other than RESUME and RST until the peer's RESUME arrives: no DATA is taken, no `ack` applied, no check run. They are from the previous attach. The relay pairs the new connection before the peer has read `stream.attached` (and, when a newer connection replaces an older one, sends `stream.detached` and `stream.attached` together), so frames the peer sent in that gap reach the new connection ahead of its RESUME. They may start past the receiver's next byte, which would otherwise be a gap (RST). The peer sends them again after RESUME. An RST is honoured at any time, also before RESUME (a restarted end, below). An end also sends its own RESUME first even when the peer's RESUME has already arrived.
- **The RESUME the link opens on may be for the peer's previous attach** (#22, found by stress tests). When A's relay connection drops and A reconnects before B has read `stream.detached` and `stream.attached`, a RESUME B sends in answer to an earlier `stream.attached` (and B's frames after it) reaches A's new connection ahead of B's RESUME for the new attach. A opens on the earlier one; B's RESUME for this attach then arrives while A's link is open, which is why a RESUME while open is only an ACK (above). This loses and duplicates nothing: every frame carries offsets and `ack`, and those rules hold whichever RESUME the link opened on. The peer's DATA after either RESUME starts at or below the receiver's next byte (it restarts from an `ack` the receiver sent, never beyond what it received) and is trimmed. Frames the peer dropped while waiting for this end's RESUME were all sent before that RESUME, and this end resends everything unacknowledged after its link opens on each attach. A RESUME while open never triggers a retransmission, so a replayed one costs one frame and changes nothing.
- **One RESUME for several waiting attaches (SHOULD).** After a long stall with its WebSocket kept open (the machine asleep), an end's socket can hold several rounds of `stream.detached`, `stream.attached` and the peer's RESUME, because the peer reconnected meanwhile (each time after 45 s of silence). If the end answered each `stream.attached` with a RESUME, all of them would reach the peer's newest connection: harmless (the later ones count as ACKs, above) but wasted. So on `stream.attached` an end SHOULD first handle every relay message already waiting on its socket, and then send one RESUME, for the last attach. This is an efficiency measure, not needed for correctness (it once was, while a later RESUME was RST).
- **A replayed RESUME.** The relay can replay an earlier RESUME of the same connection (like any earlier frame: frames have no counter). After an attach, the link may then open on the replayed one, which is the case above; while open, it is an ACK with an old `ack`, ignored. The relay cannot read, alter or inject bytes, and it can already stall any connection by dropping or delaying its frames ([relay.md § What the relay can and cannot see](relay.md#what-the-relay-can-and-cannot-see)). There is no attach counter in RESUME.
- **Detecting a dead or stalled link:** an end that receives nothing (no DATA, ACK or keepalive) for 45 s treats the link as detached, closes its WebSocket and reconnects. That covers the relay throttling a stream (§ 3.4) and B's own network going down, when no `stream.detached` can reach it. The rule applies only while attached: before `stream.attached`, and after `stream.detached` while the relay holds the end's place, the end receives no stream frames by design. It then sends a WebSocket ping every 15 s and reconnects after 45 s without any answer from the relay (the relay reads and answers pings while an end waits), and it ends the connection, as dead, after a give-up time without an open link (600 s by default; the caller may set its own). The give-up time counts from the last frame the end received from the peer while the link was open (or from the peer's last RESUME, or the start), not from `stream.attached`: a peer that attaches but never sends RESUME doesn't hold the connection open. Likewise, while it waits for the peer's RESUME, only that RESUME or an RST counts as hearing from the peer for the 45 s rule; other frames are stale (above) and don't reset it. A `relay.stream_timeout` (rendezvous or hold over) re-opens at once, unless it came on a relay connection that was up less than the client's backoff-reset time (60 s); then, like every other reconnect, it waits for the backoff (up to 30 s), and a `relay.rate_limited` for its `retry_after_ms`.
- **Clean close.** A connection has ended cleanly when the end has sent its FIN and the peer has acknowledged every byte before it, and the end has received the peer's FIN, delivered every byte before it, and sent an `ack` covering them. The end then keeps its WebSocket for 2 s, so its last ACK reaches the peer, and closes it; a resume in those 2 s resends RESUME and FIN. An end whose application ends the connection in any other state sends RST. When the application drops a connection whose two FINs are through and whose received bytes were all delivered, the end first waits (up to 30 s) for the peer to acknowledge its last bytes, and sends RST only if that fails. An end whose application drops the connection while it is detached keeps reconnecting for up to 10 s (never past its give-up time) to send the RST once attached; if that fails, the peer learns of the end through its own 45 s and give-up rules, or through `conn + 1` attaching.
- The buffer is in memory only. If either end's process restarts, its connection is gone: the restarting end MUST send RST as its first frame on the new attach (instead of RESUME) and MUST NOT resume a connection whose state it lost, or the peer notices through the 45 s silence rule; nothing else reliably catches an end that reuses a `conn` with fresh state (a RESUME while open is only an ACK; a fresh end is caught only when an `ack` or offset doesn't fit, beyond what was sent or past a gap); B's connector then starts its master as `conn + 1` at once (§ 7.5), and A, waiting on `conn` and `conn + 1`, accepts it (§ 3.1). Persisting buffers wouldn't save the SSH session, since the SSH server process and the ssh client connection are gone too (review C2).
- The relay holds a detached end's place for `stream_hold_s` (300 s); after that, the end must `stream.open` again. Re-opens that time out are not violations for close code 4008.

### 3.4 Limits (advertised in `hello`)

| Limit | Default | At the limit |
| --- | --- | --- |
| `stream_max_open` | 8 per device (A holds two per task: `conn` and `conn + 1`) | `relay.rate_limited` on `stream.open` |
| `stream_opens_per_peer_per_hour` | 300 per device toward each peer | `relay.rate_limited` on `stream.open` |
| `stream_bytes_per_hour` | 2 GiB per device, and 1 GiB per device pair, so one A can't use up B's share | The relay slows the stream (stops reading), never closes it |
| `stream_rate` | 4 MiB/s per stream | Same: back-pressure |
| `stream_idle_s` | 900 s with no frames; keepalives (§ 3.2) count | Closed |
| `stream_rendezvous_s` | 120 s for a new `sid` | `relay.stream_timeout` |
| `stream_hold_s` | 300 s for a detached end | The end re-opens |

Stream reconnects authenticate like any connection, but they don't count against `auth_per_hour`: each `stream.open` counts against the device's `stream_opens_per_peer_per_hour` for that peer ([relay.md § Streams](relay.md#streams-mode-3)), so a peer that keeps a device's streams reconnecting uses up only their own pair's budget, never the device's mailbox connection or its streams with other peers. The relay's new error (`relay.stream_timeout`) goes into [errors.md](errors.md).

**What the relay sees:** the two device IDs, when each stream is open, and byte counts and timing in each direction. That is more than the mailbox shows (tool activity patterns), and it goes into [relay.md § What the relay can and cannot see](relay.md#what-the-relay-can-and-cannot-see). **Deployment note:** the stream endpoint may be served on a host that bypasses Cloudflare, which removed the drops in #181's direct test; § 3.3 is still required.

## 4. The sandbox (A's side, SandboxProvider)

### 4.1 Interface

Modelled on the E2B API (#20): `create(spec) → handle`, `exec`, `files.read/write`, `stop`, `destroy`, and a `deadline` the provider enforces itself. Backend: Microsandbox, local on A's own machine: macOS on Apple Silicon and Windows x86_64 (Linux A: no date, it needs a KVM machine (#942)). There is no cloud sandbox backend, and Mode 3 is not offered on Intel Macs (owner, 2026-12-01, #21); the E2B notes below are kept as design history, not promised. **Amended (owner, 2026-11-18): the SSH server is the backend's own, on the host.** Microsandbox serves one SSH transport per sandbox from the host over stdin and stdout (`msb ssh serve <sandbox> --stdio`) and runs each session in the guest through its own agent. A's tunnel end runs one such process per connection (`conn`), with a fixed inactivity timeout, pipes the stream into it, and ends it when the connection is retired; so no `sshd` and no network listener exist inside the guest, and nothing listens on A's network interfaces. Behaviour A relies on, checked on msb 0.7.14 (2026-11-18) and re-checked by a contract test on every Microsandbox version A ships:
- **Pinned versions:** A's app runs only the msb versions on its tested list (`TESTED_MSB_VERSIONS` in `batonly-sandbox`, today 0.7.14 and 0.7.15, the latter pending its first green Windows live run; CI's `MSB_VERSION` must be one of them). At startup the provider reads `msb --version` and refuses any other version, so Mode 3 isn't offered and A's app says why; it reads it again before each create and each SSH connection, so an msb upgraded while A's app runs is caught. The host-side SSH server runs the `msb` whose version the provider checked. A version goes on the list only after the live contract tests (`crates/batonly-sandbox/tests/msb_live.rs`: the egress checks of § 4.3 and the forwarding checks below) pass on it (the one exception, 0.7.15, is listed pending its first green Windows live run).
- **No forwarding:** local (`-L`, to a TCP port or a Unix socket), stdio (`-W`) and remote (`-R`, TCP or Unix socket) forwarding are refused ("administratively prohibited"), no agent is forwarded, no X11 display is set up, and subsystems other than `sftp` (which runs in the guest) are refused, so B can't reach A's host or network through the server. The contract test asks for each with B's own client (OpenSSH) and checks that a TCP port and a Unix socket on A's host see no connection; `tun` forwarding isn't covered, because OpenSSH asks for it only when it can open a tun device itself (root). A's tunnel end can't filter any of this: it relays the SSH stream between B's client and the server, and that stream is encrypted end to end. So if a version allows any of them, it doesn't go on the tested list: A's app stays on the older version, or Mode 3 isn't offered.
- **Users:** B's client chooses the guest user, and any user that exists in the guest can log in, `root` included. The guest is B's (§ 4.2), so this is accepted: `batonly` is the convention B's runtime uses, not a boundary.
- **Host key:** one per sandbox (kept in the sandbox's own state); the offer's `host_key` is that sandbox's key.
- **Client keys:** Microsandbox keeps one authorised-keys file per home, read on every connection. A writes it itself, holding exactly the keys of live attempts: it adds B's per-attempt key just before sending the offer, removes it when the attempt ends (and before a resubmission's new key goes in), and rewrites the file from its live attempts at startup. Access stays per sandbox because A's tunnel end alone decides which sandbox each connection is served from.
- **`scp`:** the SFTP subsystem sends no exit status, so `scp` in its default SFTP mode reports a failure after a successful copy; B's wrapper runs `scp -O` (the legacy protocol, which needs `scp` in the image; the Batonly base image has `scp` and `tar`, which Hermes's file sync also needs).

(Not planned since 2026-12-01, #21.) How an E2B backend would serve SSH (its ports go through an HTTP proxy) would be a #21 check; it must give the same guarantees, for example by relaying the bytes through its exec channel to a server that only it controls.

### 4.2 Image

- The card always names an **explicit image index digest** (`sandbox.image`). A B that wants the Batonly base image (`ghcr.io/batonly/mode3-base`, Debian slim with git, Python and Node) pins that image's digest in its card too, so A and B never depend on each other's app version (review C12).
- The pull is made by the backend (Microsandbox's own registry client; an E2B backend, not planned (#21), would pull on its side), by digest only, never a tag; the digest gives integrity. Registries redirect layer downloads to a CDN, so redirects are allowed, but every address the pull connects to must be public: no `localhost`, private, link-local or metadata ranges (review C14, P13). Checked for Microsandbox (#20, msb 0.7.14): its registry client honours the proxy variables and fails closed, so A's app runs each pull through its own filtering `CONNECT` proxy on `127.0.0.1` (a per-pull credential, port 443 only) that resolves each name itself, refuses it if any address is not public or in one of A's own networks (every subnet of A's interfaces, on IPv6 the whole /64, which covers A's own public addresses), and connects to the address it checked, so a name can't be rebound in between. **Remaining limit:** public address space routed privately (a VPN, a campus network) can't be detected; a registry name pointing there gets a blind TCP connection and TLS handshake attempt, nothing more; `NO_PROXY` and A's other proxy settings are removed for the pull. `create` never pulls (`--pull never`): the pull is a separate step A's app takes only after approval (`batonly-sandbox`, `pull` module).
- The card carries the image's uncompressed size (`sandbox.size_mib`); the pull stops if it exceeds that or `disk_mib`. A's app enforces it twice: the proxy cuts the download past the limit (with a sixteenth plus 1 MiB of slack for manifests and TLS), and the growth of Microsandbox's image cache is watched during the pull, so a layer that decompresses far beyond its download is stopped too (slack: a quarter plus 64 MiB for the filesystem format's overhead). The cache is measured every 250 ms, so a fast unpack (about 1 GB/s) can overshoot by roughly 250 MB before msb is killed. Every pull that doesn't succeed kills msb, waits for it, removes the image and deletes everything it added to the cache (partial downloads included); pulls on one Microsandbox home run one at a time.
- A's app never runs `msb registry login` in its Microsandbox home: msb would send those credentials to whichever registry a card names.
- The approval view shows the registry host, the size from the card (no registry request is made before approval), and that **pulling will reveal A's IP address to that registry**, which the relay otherwise hides. A new card revision that changes the image needs A's approval again. The approval belongs to the pair with B's device and to that image: it is kept through A's own key rotation and while the grant or the card lists no Mode 3 for the agent, allows nothing meanwhile (every send still needs the grant's mode, both own-device marks of § 14 and a card with the same image and the approved egress), and is deleted when the pair is gone (A unpairs, B removes the pair, or B's device key is replaced) and by A's own `batonly agent mode3 revoke`.
- `platform`: the sandbox runs natively, without emulation. Apple Silicon and Windows ARM need `linux/arm64`; Windows x86_64 needs `linux/amd64` (as would E2B, which is not planned, #21). If the card's `platforms` don't include A's, A's app doesn't offer Mode 3 for that agent.
- The image runs isolated with no mounts of A's files. A hostile image can use A's CPU, memory, disk and approved egress, and nothing else, short of a VM escape. Images hold tool dependencies only, no secrets.
- **The guest is B's, not A's to trust** (review P9). The provider replaces the image's entrypoint with its own init, mounts the image `nosuid`, and runs only its own agent (the SSH server is on the host, § 4.1); but B's image still defines the guest's files, so A never relies on anything inside the guest for its own safety: the deadline and the copy limits run on the host, and the copy treats everything the guest returns as untrusted bytes (§ 4.4, § 8).

### 4.3 Resources, user and egress

- `resources` in the card is B's request. A's app takes the smaller of it and A's own settings (default 2 vCPU, 2 GiB memory, 8 GiB disk), sizes the VM per task (macOS doesn't return freed guest memory, spike #4), and limits how many sandboxes run at once across all peers (default 2).
- **The agent runs as `batonly`, not root,** with no `sudo`, in the fixed work directory `/home/batonly/work` (inputs in `in/`, outputs in `out/`), which Hermes uses as its `cwd`; OpenClaw's own layout sits under it (§ 7.2). This limits mistakes, not a hostile image (above).
- **Egress: deny by default.** Allowed: the `mode3.egress` list (`host:443` entries) and nothing else; no general DNS rule ([design § sandbox configuration](../design-proposal.md#choosing-the-sandbox-the-docker--cubesandbox-question)). LAN, router and cloud-metadata addresses are always blocked. Egress names under reserved or special-use suffixes (`.local`, `.internal`, `.lan`, `.home.arpa` and the rest of `LOCAL_SUFFIXES` in `batonly-core`) are refused when the card and the `mode3` block are checked. That name rule is defence in depth; the address rule is enforced at connect time, in two layers (amended 2026-11-19; facts checked on msb 0.7.14):
  - **Microsandbox, by name.** Only listed names resolve in the guest, through msb's resolver on the host, whose DNS rebinding protection (on by default; A never passes `--no-dns-rebind-protection`) drops loopback, private, link-local, CGNAT, unique-local and IPv4-mapped answers. A guest connection to a listed name is let through only to an address msb's resolver gave for that name (forcing another address gets a `403`), and msb connects to that address without resolving the name again.
  - **A's egress proxy, by address.** msb's idea of "public" isn't A's: it connects to A's own public addresses (an allowed name answering with A's global IPv6 address reached a server on A's machine), NAT64 addresses that lead to private IPv4 ones, and Azure's host endpoint. So every sandbox with egress is created with `--proxy` pointing at A's egress proxy, a loopback-only `CONNECT` proxy in A's app (`batonly-sandbox::egress`), and logs in to it with a credential of its own (`--http-connect-username` and `--http-connect-password-env`; msb refuses credentials in the URL and keeps only the variable's name). msb sends each allowed connection there as `CONNECT <address>:443`, after its own checks. The proxy accepts port 443, address literals and known sandboxes' credentials only (at most 64 open tunnels per sandbox, closed after 10 minutes with no bytes), refuses the address unless it is public (the same rule as the image pull, § 4.2) and outside every network of A's interfaces (NAT64 addresses judged by the IPv4 address inside), listed again for each connection so a laptop that moves is judged against its current networks, and connects to exactly that address. Refusals are kept per sandbox and logged at most once a minute per sandbox and reason. If the proxy isn't running, the connection fails: msb never falls back to a direct one. A DNS change after approval (rebinding) therefore can't reach a non-public address: whatever address msb is given, the proxy checks it for that connection.
  - The proxy URL is fixed when the sandbox is created, so the proxy keeps its port across restarts of A's app (`egress-proxy-port` in Microsandbox's home) and each sandbox's credential is kept in a 0600 file. If the port is taken when A's app starts again, the proxy listens elsewhere and a kept sandbox would send its traffic to whatever now holds the old port, so the provider stops every kept sandbox whose proxy address, user name or credential doesn't match the running proxy (at startup, and before any exec, copy, resume or SSH connection) and refuses it for good. While A's app isn't running, a kept sandbox's connections go to whatever listens on its proxy port; only a process of A's own user could take it then. Public address space that A's network routes privately (a VPN, a campus network) can't be told apart from the internet.
  - **Windows: no egress yet.** Windows uses the relaxed allowlist (upstream #1983), which matches resolved addresses. Its behaviour through the proxy has only been seen on macOS (`--net-strict=false`), never on Windows, and the live contract tests run on macOS only. Until Microsandbox fixes its upstream bug (#1983) and a Windows run then proves it (#20), the provider refuses to create a sandbox with egress on the relaxed profile and says why; Mode 3 with an empty egress list still works there. The proxy's listener doesn't set `SO_EXCLUSIVEADDRUSE` (that needs `unsafe`, which the workspace forbids); Windows then lets only a process of the same user bind the port too.
  - The live contract test covers both layers on every tested msb version. (E2B, which would need its own check, is not planned, #21.)
- **Windows A: documented limits, not fixed** (owner, 2026-12-01, #20). (1) No internet access from the sandbox: a Mode 3 task with egress is refused on Windows (`egress_unavailable`) until Microsandbox fixes its upstream bug (#1983) and a Windows run then proves the egress checks (the bullet above); tasks with no egress work. (2) Keep the laptop plugged in with the lid open: Windows Modern Standby can still suspend the machine and drop the network while a turn runs, which the keep-awake request does not prevent, so the attempt ends `sandbox_unavailable` and can be resubmitted on wake. (3) A Linux A backend for Mode 3, and its CI leg, are a separate issue with no date (#942): they need a machine with KVM. Mode 3A in the beta is macOS on Apple Silicon and Windows x86_64.
- **No secrets in the sandbox.** Model calls happen on B, so the sandbox needs no key, and the Windows TLS-interception limit (no secret injection) doesn't block Mode 3.
- **Short paths, outside `/tmp`** (amended, owner, 2026-11-18): the provider keeps Microsandbox's home at `~/.batonly/msb`, a 0700 directory owned by A's user. Its runtime sockets live under it (the longest measured is the home plus 56 bytes; their names are hashes, not sandbox names), so the home must stay within 40 bytes against the 104-byte Unix socket limit (found on the CI runner). On macOS that allows user names of up to 20 characters. Not `/tmp`: macOS clears it at reboot, which would lose a kept sandbox (§ 4.4), and a predictable name there lets another local user block it. If the home path would be too long, A's app doesn't offer Mode 3 and says why. On Windows it is under `%LOCALAPPDATA%\batonly\msb`.

### 4.4 Lifecycle

| Event | Sandbox |
| --- | --- |
| A sends the task | Nothing created |
| `tunnel.request` arrives (first attempt) | Created; `batonly` user with B's public key; input files copied into `in/`; host-side deadline set; `tunnel.offer` sent |
| No stream attaches within 10 minutes of the offer (its TTL) | Destroyed (review P7) |
| A turn runs | Running |
| `INPUT_REQUIRED` or `AUTH_REQUIRED` mid-task | Kept running; no turn runs, so the stream may detach without consequence (§ 5) |
| A's app restarts | Kept (Microsandbox runs it detached); the app re-attaches by name; B's master reconnects as `conn + 1` |
| Task ends `COMPLETED`, `CANCELED`, `REJECTED`, or `FAILED` without `resubmittable` | Guest processes stopped and `out/` copied (§ 8), then destroyed |
| Task ends `FAILED` with `resubmittable: true` (B lost the turn: A unreachable, B restarted) | `out/` is copied as partial results (§ 8), then the VM is paused with the hypervisor and **kept for `keep_s`** (default 3600 s) for a resubmission. Paused, not stopped: a forced stop can lose the guest's unsynced writes |
| Resubmission in the chain (`resubmit_of`, same `mode3` block) | The kept sandbox is resumed. Before B's new key goes in, A ends every SSH server process for the sandbox, kills every guest process (as in § 8) and removes the old attempt's key (review P12), then sends a new offer with a new `tunnel_id`, `prev_tunnel_id` and a new `stream_secret`. A resubmission that changes the `mode3` block, or arrives after `keep_s`, gets a new sandbox |
| `tunnel.close` from B | Acted on only once the task's terminal event has arrived, or 60 s after it with a `seq` gap (review P8) |
| A ticked "keep the sandbox after a failure" (§ 8) when sending the task | Paused and kept 24 hours after the failure. The 24 hours are in the deadline from creation, since Microsandbox can't extend `--max-duration` later |
| Host-side deadline | Destroyed. `deadline` = creation + `wall_clock_s` + `keep_s` + 10 min (+ 24 h with the inspection keep). It is enforced on the host, not in the guest: by A's app, by a host timer (launchd or systemd) that outlives the app, by Microsandbox's `--max-duration` (which stops the VM from the host, paused time included), and, for an E2B backend (not planned, #21), by E2B's own `timeout` (review P9). Microsandbox only stops the VM at its limit, so A's own sweep (at startup and every 10 minutes) removes the stopped sandbox and its disk |
| A's app finds a sandbox with no live task or chain | Destroyed at startup |

Not planned (owner, 2026-12-01, #21): there is no E2B backend. Had there been, its maximum sandbox lifetime (1 hour on the free tier, 24 hours on paid plans) would bound Mode 3's wall-clock cap there.

## 5. When A's machine sleeps

Tools run on A, so a Mode 3 turn can't progress while A's machine sleeps. This is the opposite of Modes 1 and 2, where A's laptop may sleep through the whole task.

**Decided (owner, 2026-11-18): keep awake; short drops are invisible; a long drop during a turn ends the attempt, and A resubmits it into the same sandbox on wake.**

1. **Keep awake.** While a Mode 3 turn runs, A's app holds a no-idle-sleep power assertion (macOS `PreventUserIdleSystemSleep`, Windows `ES_SYSTEM_REQUIRED`) and shows "Mode 3 task running: keep this computer awake and on power". It asks for confirmation if A starts one on battery. The assertion can't stop sleep on lid close or a manual sleep. On Windows, Modern Standby can still suspend the machine with the display off; keep the laptop plugged in with the lid open (a documented limit, not fixed: owner, 2026-12-01, #20).
2. **Short drops are invisible.** The stream resumes within one connection (§ 3.3), so relay drops and Wi-Fi changes don't reach SSH.
3. **A long drop during a turn ends the attempt, so it doesn't burn A's tokens.** If the stream stays detached for 60 s while a turn is running, B stops the turn (both runtimes' cancel stops them) and ends the task `FAILED`, reason `sandbox_unavailable`, with `resubmittable: true` and `side_effects_possible: true`, and sends `tunnel.close` (`unreachable`). Otherwise the runtime would see tool timeouts and keep reasoning and retrying at A's expense.
4. **Resubmit on wake.** A's sandbox is paused and kept for `keep_s` (§ 4.4). When A's app is back, it offers A's user to resubmit (or resubmits once without asking, if A's user turned on "resubmit Mode 3 tasks on wake"); B's connector never resubmits a `sandbox_unavailable` task itself, since A may still be asleep. Either way it uses the existing resubmission rules ([task-lifecycle.md § Resubmission](task-lifecycle.md#resubmission)): the progress summary and `side_effects_possible` tell the next attempt what already happened, and A kills the old attempt's processes before the new key goes in, so background jobs aren't left running beside a re-run (review P11). These are ordinary resubmissions, counted like any other.
5. **No turn, no deadline.** While the task waits in `INPUT_REQUIRED` or `AUTH_REQUIRED`, no turn runs and the stream may stay detached for as long as the wait lasts (the 24 h input wait included). When the next turn starts, B's master reconnects (as `conn + 1` if the old connection was lost); if A doesn't attach within 60 s, step 3 applies.
6. **Start window.** B sends `tunnel.request` when it is ready to run, possibly days after A sent the task. If no offer arrives within `start_window_s` (default 1 h), the task ends `FAILED`, `sandbox_unavailable` (resubmittable), with `tunnel.close` (`start_timeout`). A Mode 3 task therefore needs A awake when B starts it and while its turns run.

**Alternatives:** (a) fail without a resubmission path: simplest, but every long Wi-Fi outage loses the task's sandbox; (b) pause inside the task and re-run the turn in place (revision 2): rejected, because it re-ran side effects without the resubmission safeguards and kept B's resources tied up indefinitely; (c) offer Mode 3 only from always-on hosts (a desktop, a server, the cloud backend): safest, but most of A's machines are laptops. A cloud sandbox that would survive A's laptop sleeping is not planned (owner, 2026-12-01, #21).

## 6. Admission (B's connector)

Changes to [task-lifecycle.md § Admission](task-lifecycle.md#admission):

- **Rule 4 (mode allowed)** for Mode 3 also requires: the card lists Mode 3, which means the template passes its checks and its content hash still matches B's approval, **re-checked now** (§ 7.1); and the relay advertises `stream`. Otherwise `mode_not_allowed`.
- **Rule 4, second part (own device), checked first for a Mode 3 task, before the first part's template and relay checks and before rule 4a:** B holds the pair with the task's sender as own-device (§ 14.2). Otherwise `mode3_not_own_device`, whatever the grant and the card say. That reason is for a verified pair without the mark: a pair B does not treat as verified, or whose pinned key can't be used, keeps `peer_unverified` or `peer_key_unusable`. B checks again when a task that waited is about to start, when it sends `tunnel.request` and before every turn; a pair B stops holding in between ends the task (§ 14.2).
- **New rule 4a (Mode 3 parameters):** the `mode3` block is present and consistent with the card: the image digest equals the card's, the platform is in `platforms`, resources are within the card's, egress is a subset of the card's, `keep_s` is within 0–86,400 and the grant's `mode3.max_keep_s` if set. Otherwise `mode3_mismatch`.
- **Rules 5 and 6** (caps, credential) apply to Mode 3 as to Mode 2: `spend_usd` above zero, credential present. Their wording changes from "Mode 2" to "Modes 2 and 3". **Decided (owner, 2026-11-18):** no Mode 3 with B-paid tokens in Phase 2.
- **Rule 7 (concurrency)** also covers B's connector-wide `[mode3] max_concurrent` and its per-peer share (§ 7.7), so one A can't hold every Mode 3 slot: `concurrency_limit`.

After admission (and *ask B* approval, if any), and only then, B creates the tunnel record, generates the key, sends `tunnel.request` and starts the start window (§ 5). The task stays `SUBMITTED` until the offer has arrived and the per-task agent or profile is built; it becomes `WORKING` when the turn reaches the runtime, as today, and the wall clock starts there. If B's connector restarts while waiting for the offer, it doesn't send a second request. **As built (12e PR 3c):** it doesn't keep waiting either: the attempt's home and gateway belonged to the process that is gone, so the connector ends the attempt (`tunnel.close`, `error`), fails the task `sandbox_unavailable` (resubmittable, `side_effects_possible: false`) and A resubmits; an offer that arrives later finds no attempt and is dropped. The offer is checked when it arrives: from the task's sender, for this task, well-formed keys. A bad offer is ignored and logged; the start window then decides.

New task reasons for [errors.md](errors.md#task-reasons): `mode3_mismatch`, `mode3_not_own_device`, `sandbox_unavailable`.

## 7. B's side: per-task agent or profile, SSH and hardening

B's connector turns one approved Mode 3 template into a short-lived runtime agent or profile per task attempt. It points the agent's tools at the tunnel through an SSH client the connector controls, checks that nothing can run on B, and removes everything when the attempt ends. Background:
- [spike #5](../spikes/5-ssh-backend.md): per-agent and per-profile SSH backends, hot add, and the seeding and sync-back findings;
- #54;
- the installed runtimes (OpenClaw 2026.11.3, Hermes `b5f15a6d`) and OpenSSH 10.3, checked with `ssh -G` and `ssh -v` (reviews, 2026-11-18).

### 7.1 Opting in: the Mode 3 template and what A will see

Mode 3 is off for an agent until B enables it. The card lists Mode 3 only while the template passes these checks:

- **One template per agent**, separate from the Mode 1/2 shared agent: an OpenClaw template workspace (`batonly-shared/mode3/openclaw/<id>/`) or a Hermes template home (`batonly-shared/mode3/hermes/<id>/`), in a namespace of their own so no agent's Mode 1/2 workspace can collide with a template (the shared-agent id `mode3` is reserved). The connector builds each attempt's agent or profile from it, never from B's own agent or profile.
- **Only publishable content.** Both runtimes copy part of the agent into A's sandbox, so whatever is in the template is shown to A:
  - OpenClaw seeds `SOUL.md`, `USER.md`, `AGENTS.md`, `IDENTITY.md` and the skills the entry lists (the workspace's approved skills only, since #588; `workspaceAccess: "none"`, spike #5, OpenClaw finding 5).
  - Hermes uploads the profile's `skills/` tree and its `cache/` (`iter_cache_files`), plus any `terminal.credential_files` and skill-registered credential files (Hermes finding 6).
- **The template checks** (exact shape, as for the Phase 1 lockdown):
  - **Workspace contents:** the workspace holds only the four bootstrap files and `skills/`. There is no `MEMORY.md`, notes, `.git` or anything else, even though OpenClaw doesn't copy those today: a runtime update could.
  - **Skills:** the workspace skills are exactly B's approved list, by name and content hash.
  - **Hermes:**
    - no `cache/`;
    - no `memories/`;
    - no `terminal.credential_files`, and no skill that registers credential files;
    - an empty `terminal.env_passthrough`;
    - no `mcp_servers`.
  - **Where to write:** `AGENTS.md` (OpenClaw) and the profile's system prompt (Hermes) carry the fixed Mode 3 note that the connector adds: inputs are in `/home/batonly/work/in/` and results go to `/home/batonly/work/out/` (§ 8).
- **B names the sandbox.** The image (by index digest), its size, its platforms, the resources B asks for and the egress list are B's own setting for the agent: `[agents.mode3.sandbox]` in `connector.toml` ([connector.md](../dev/connector.md#mode-3-setup-and-limits)). They go into the card's Mode 3 entry as they are ([agent-card.md](agent-card.md#the-batonly-compute-extension)); A approves them on its side (§ 4.2, § 4.3). Without them the card lists no Mode 3 for the agent.
- **B approves what A will see.** `batonly connector mode3 enable <agent>` (also `batonly-connector agent mode3 enable`) prints the files and skills that will reach A's sandbox with their sizes, then what each file says (the first 20 lines, every line with `--full`; the approval covers whole files, and the prompt says when text was cut; control and invisible characters shown as `?`; files checked against the hash being approved, again after B answers), and asks B to confirm. The connector records the template's content hash with the approval. If the hash changes (B edited a file), Mode 3 is withdrawn from the card until B approves again, and admission re-checks it for every task (§ 6).
- **The card says whether the pair is own-device.** The Mode 3 entry of the card B issues to a peer carries `own_device: true` only while B holds the pair with that peer as own-device (§ 14.2), and B re-issues the card when that changes. What a peer says about itself never changes what B lists.

### 7.2 The attempt: key, tunnel record and runtime config

Nothing for Mode 3 exists on B until the task is admitted (§ 6) and, if the skill needs it, approved by B. Then, for each attempt (the first, and each resubmission), in this order:

1. **Write-ahead record and key.** The connector generates the attempt's Ed25519 key pair and persists the tunnel record in the state `requested`. The record holds:
   - the per-attempt names below;
   - `prev_tunnel_id` for a resubmission;
   - the last connection number `conn`, persisted at every change (§ 3.1).

   This happens before anything outside the connector's database exists, so a crash at any later step leaves something the orphan sweep (§ 7.6) can find. The private key is written `0600` into the attempt's data directory `<data>/mode3/<task_id>/` (`0700`), because `ssh` needs it as a file. The sockets live in a short directory instead (§ 7.3).
2. **`tunnel.request`.** It carries the public half (§ 2.2; on a resubmission A links the kept sandbox with `prev_tunnel_id` in its offer), and it starts the start window (§ 5). A Hermes attempt may start its per-attempt gateway now (step 4), because that takes 10 s or more. Nothing in the gateway can reach a sandbox before the offer arrives.
3. **The offer.** A valid `tunnel.offer` comes from the task's sender, for this attempt, with a well-formed 32-byte `host_key`. On it, the connector:
   - stores `stream_secret` in the OS key store (§ 2.2);
   - writes `known_hosts` as one line: `rh-<attempt> ssh-ed25519 <base64 of the OpenSSH wire encoding of host_key>`, which it encodes itself;
   - moves the record to `offered`.

   The SSH user is always `batonly` and the working directory is always `/home/batonly/work` (§ 4.3). Nothing A sends is used as a user name, a host name or a path on B.
4. **The per-attempt agent or profile.**
   - **OpenClaw:** one `config.patch` (with `baseHash`) writes a free slot agent (below):
     - `workspace` is a fresh copy of the approved template workspace;
     - `skills` lists exactly the approved template's skill names (sorted, distinct, `[]` when none; #588), so OpenClaw gives the slot agent only those skills and not any of B's managed, personal or bundled ones;
     - `sandbox` is `{mode: "all", backend: "ssh", scope: "session", workspaceAccess: "none"}`;
     - `ssh` has `target` `batonly@rh-<attempt>`, `workspaceRoot` `/home/batonly/work/oc`, `command` the connector's SSH wrapper (§ 7.3), `strictHostKeyChecking: true` and `updateHostKeys: false`, and **no key material**. OpenClaw writes `identityData` and `knownHostsData` SecretRefs to files in its own temp directory (2026.11.3 `writeSecretMaterial`), so SecretRefs wouldn't keep the key off disk, and they would put it in the config that `config.get` returns;
     - `tools` is the allowlist with the deny list (§ 7.4), `elevated` off;
     - `model` is the Mode 2 proxy model with a per-attempt profile token: the slot's own provider, `models.providers.batonly-mode3-<k>` for `rh-slot-<k>`, is the proxy keyed with a token minted for the attempt alone and registered with the proxy as a profile of its own (as for Hermes below), and the slot's model is `batonly-mode3-<k>/<model>`. The provider is written in the same `config.patch` as the entry and removed in the one that writes the slot idle (`models` is a hot reload in OpenClaw 2026.11.3 and does not restart the A2A channel). The long-lived Mode 2 profile token never reaches a slot. The read-back refuses a slot provider that is not the pool's current one, anything else in the config that names one (B's own agent, a fallback, an alias), and the attempt's token anywhere else in the file.

     **OpenClaw's remote layout** is `<workspaceRoot>/<runtimeId>/workspace` (and `…/agent`), with the agent's working roots (`workdirRoots`) limited to those two. OpenClaw's `preprovisionedWorkdir`, which would make the workspace exactly `/home/batonly/work`, is reachable only through its worker placement code, not through agent config. So `in/` and `out/` are outside OpenClaw's working roots. **#22 must verify** that `exec` with absolute paths and the file tools can still read `/home/batonly/work/in/` and write `/home/batonly/work/out/`. If the file tools refuse paths outside `workdirRoots`, the fallback is to ask OpenClaw upstream for a configurable workdir. The connector never relies on predicting `runtimeId`.
   - **Hermes:** a throwaway `HERMES_HOME` at `<data>/mode3/<task_id>/hermes/`, built from the template home, with:
     - a cleared environment: `HOME` and `TMPDIR` inside that home, no `SSH_AUTH_SOCK`, and `home_mode: profile`. This keeps Hermes's own state inside the home. It does **not** stop `ssh` from reading B's `~/.ssh/config`, because `ssh` finds `~` from the passwd entry, not `$HOME`; the wrapper does that (§ 7.3);
     - `API_SERVER_KEY`, a per-attempt peer token and the attempt's own Mode 2 proxy token in the gateway's environment, not in the home: the home's `.env` is a header line with no key (Hermes loads `.env` over its environment on every turn, so the check refuses any key there), and no file in the home holds a secret. The proxy token is minted for the attempt alone and registered with the proxy as a profile of its own, never the long-lived profile token, and it is removed when the attempt ends, so it is worthless afterwards (#454 item 4, audit M3-07);
     - a profile whose `config.yaml` has `terminal.backend: ssh`, `ssh_host: rh-<attempt>`, `ssh_user: batonly`, `ssh_key` (the attempt's key file), `cwd: /home/batonly/work`, an empty `env_passthrough`, and the toolset allowlist (§ 7.4);
     - its own gateway process, supervised like the shared one: spawn record, own process group, stopped with the connector. Its ports are picked before it starts, so **after every gateway start** (crash restarts included) the supervisor shows that the A2A port is that start's own: a connection to `127.0.0.1:<port>` must be accepted by the start's process group (read from the OS). Until it is, the supervisor's gate stays closed, and the check before every submit refuses (audit M3-09). The connector submits to the literal `127.0.0.1`. If it ever sends `API_SERVER_KEY` to the API server's port, that port needs the same check first.

     A separate process with a throwaway home, deleted when the attempt ends, keeps the attempt away from B's own profiles (spike #5, Hermes finding 7: Hermes's sync-back wrote into another profile). **No file from the sandbox reaches this home either**, because the gateway trusts it: it reads its config, `.env`, `SOUL.md`, skills, plugins and hooks there, and project context files from its working directory, which is the home. (Hermes still records its own data there: transcripts, `state.db`, logs, tool output included.) Four Hermes paths would copy sandbox files in or parse them on B, and all are closed:
     - its SSH backend copies the remote `~/.hermes` back into the home when it retires an environment. The wrapper refuses that copy-back and any Hermes call whose output or error stream is a file (§ 7.3), so the sync-back fails; `terminal.sync_back_max_bytes: -1` also makes Hermes skip extracting any download. The upload of the approved skills to the sandbox still runs;
     - a reply that names a sandbox file as media would be fetched into `cache/documents/`. The gateway runs with media delivery strict (`HERMES_MEDIA_DELIVERY_STRICT=1` and `gateway.strict: true`), which turns that fetch off;
     - a tool result over Hermes's size threshold, or a model step's results over its turn budget, would be saved whole in `cache/spillover/`; a terminal command's output over Hermes's capture limit would be teed to `cache/terminal-output/`; a command too large to run inline would be saved as a script in `cache/blocked-scripts/`. The connector writes an empty regular file at each of those paths, so Hermes can't make the directory; it then keeps the output in the sandbox's temp directory or truncates it. The check refuses the home if one of those files is gone or not empty;
     - the `file` toolset's `read_file` would fetch a document-like sandbox file and parse it in the gateway process; the toolset is off (§ 7.4).

     Before every gateway start and every turn the connector also checks the whole home (§ 7.2 step 5). A per-task profile inside B's shared gateway is **not** allowed while the cross-profile bug stands.
5. **Read-back and start.** The connector reads the config back (`config.get` for OpenClaw, the files for Hermes) and compares it with what it wrote. For Hermes this is the check that runs before every gateway start and every turn: `config.yaml` and `.env` byte for byte as written (the config marks every first-touch hint as seen, so Hermes never rewrites it), and `config.yaml` also read strictly (no YAML tags, anchors, aliases, repeated keys or YAML 1.1 boolean-like plain values, which Hermes's YAML 1.1 reader could read differently) with exactly the connector's keys, types and values; any `config.yaml` copy Hermes keeps in `backups/config/` equal to it; `SOUL.md` and every template file with the bytes B approved; and the whole home holding only the paths the connector writes and the pinned Hermes creates (an allowlist of names and patterns, each with its type), with no symbolic link, FIFO, device or multiply linked file anywhere, and the places Hermes loads code, instructions or input from (`hooks/`, `plugins/`, `memories/`, `checkpoints/`, `lsp/`, `pending_messages/`, `pairing/`, `cache/documents/`, `cron/output/`) empty. Nothing may hold profiles, a credential pool, a dependency environment (`installs/<key>/facts.json`), jobs or project context files. A Hermes version that creates something new fails closed until it is reviewed. The attempt's gateway starts only on the reviewed Hermes commit from a checkout without local changes, and Mode 3 has no opt-in for another one (`allow_unreviewed_runtime_version` covers the shared gateway of Modes 1 and 2 only). Before every start the connector checks the release first, before it touches the home, and the home last, right before it starts the process; until a gateway process has been started on the home, the home must hold exactly what the connector built (the gateway's log, `gateway.log`, is created at build time so the check expects it and a failed first start can be retried, #590). If a key-copy entry (`auth.json*`, `config.yaml.*`, `.env.*`, `state-snapshots/`) is present in an attempt's home, the start is refused naming the entries (#590). `backups/` is exempt: the pinned Hermes writes `backups/config/config.yaml.good.<time>` on every successful config load, and the prespawn check already verifies every file there byte-for-byte against the connector's config. For OpenClaw slots, the read-back also queries `skills.status` for the slot agent and verifies that the skills the gateway resolves are exactly the approved list (each from the workspace copy, with no extra workshop or bundled skill; #588). It runs the effective-policy checks (§ 7.4), starts the SSH master (§ 7.3) as connection `conn`, moves the record to `running`, and submits the turn. The turn's message names A's input files by their paths in `/home/batonly/work/in/`, and tells the agent to write its results as regular files to `/home/batonly/work/out/` (the template carries the same rule, § 7.1). The connector reports no manifest: A copies `out/` (§ 8).

**OpenClaw slots (built in 12e PR 4, tested against a fake gateway only; not yet run on a real OpenClaw: #22's gate and the live test verify them).** The connector submits over OpenClaw's A2A channel. That channel serves only the agents in `channels.a2a.exposeAgents`, and a change to that list restarts the channel, which makes OpenClaw forget every running task. So:
- **A fixed pool.** Slot agents `rh-slot-0` … `rh-slot-<n−1>` (`n` = `[mode3] max_concurrent`) are exposed and bound once, at start. Per attempt, only the slot's `agents.entries` changes, which hot-reloads without touching the channel (spike #5, OpenClaw finding 1).
- **A slot is rewritten only when its previous session has really ended.** The connector confirms this in the transcript (no active run, the same check as a stop, `chat.history`), because OpenClaw resolves the SSH target per turn and a rewrite moves a running session to the new attempt's sandbox (finding 2). A slot whose session hasn't ended, after a stop and its timeout, is **quarantined**: it isn't used again until the session ends or the gateway restarts.
- **Fresh session keys.** Every attempt gets a fresh session key (`contextId`), never reused, so a new attempt can't land in an old session's transcript or remote workspace.
- **A send that left and never showed a session costs the slot until the gateway restarts** (accepted for Mode 3A): the turn is recorded before it is sent, so a send OpenClaw refused and one with no clear answer leave the slot quarantined until a new gateway process is seen (the session may still show late). A send that **never left the connector** (its own rate limiter or size limit stopped it, or it could not be encoded) is classified "not sent": no turn can exist, so the record and the slot's turn state go back to what they were before the submit and the slot is freed at release. If that record cannot be rewritten, the send is treated as a refused one and the slot stays quarantined. With two slots, two sends that left and never showed stop OpenClaw Mode 3 until the gateway restarts.
- **A turn goes to the slot as the slot's own A2A peer** (a peer and a `match.peer` binding per slot, with a token only the connector holds), one turn in flight per slot. What the agent said reaches A only once the turn's message is seen in the slot's own session, the gateway process is the one the turn was sent to, and the session's effective tools are within the allowlist (§ 7.4): OpenClaw's A2A task does not say which agent ran it. A send that got no clear answer counts as in flight until a new gateway process is seen, and a slot whose attempt's session never showed after a submit (the send was refused, or its outcome is unknown) is not reused on that gateway process either: both stay quarantined until a new one is seen.
- **Peer changes still restart the channel.** Adding or removing a requester's A2A peer (pairing, a new grant, a revoke) rewrites `channels.a2a`, and the restart drops every running OpenClaw task, Mode 3 ones included: an attempt running then ends under the restart rules (§ 10), and the wiring handles its admission and teardown.

The alternative to slots is to submit Mode 3 turns through the gateway's operator RPC instead of A2A. Hermes has no such issue: each attempt has its own gateway and port, and `rh-<attempt>` names are never reused.

### 7.3 The connector-owned SSH client

Neither runtime's SSH defaults are safe on B:
- **Hermes** passes no `-F` and no `IdentitiesOnly`, so it offers B's ssh-agent and default keys to the sandbox. It also adds `-o StrictHostKeyChecking=accept-new`, which writes to B's `~/.ssh/known_hosts` (spike #5, Hermes finding 4).
- **Both runtimes:** any `ssh` without `-F` reads B's `~/.ssh/config` and `/etc/ssh/ssh_config`. Their `IdentityFile`, `CertificateFile`, `KnownHostsCommand` and `Match exec`, and macOS's default `SendEnv LANG LC_*`, then apply wherever the command line doesn't set the option first.

So there are two kinds of `ssh` for an attempt.

**The master: started by the connector, never by a runtime.**
- **Command:** `ssh -F <attempt config> -M -N -f rh-<attempt>`, with a config the connector writes. The `-F` means neither B's nor the system's config is read.
- **The config sets:**
  - `User batonly`;
  - `IdentityFile` (the attempt's key), `IdentitiesOnly yes`, `IdentityAgent none`, `PKCS11Provider none`;
  - `UserKnownHostsFile` (the attempt's file), `GlobalKnownHostsFile /dev/null`, `KnownHostsCommand none`, `StrictHostKeyChecking yes`, `HostKeyAlias rh-<attempt>`, `UpdateHostKeys no`;
  - `ForwardAgent no`, `ForwardX11 no`, `ClearAllForwardings yes`, `PermitLocalCommand no`;
  - no `SendEnv` or `SetEnv`;
  - `ControlPath` (below), `ControlPersist yes`;
  - `ServerAliveInterval 30`, `ServerAliveCountMax 4` (120 s). That outlasts the stream's 45 s dead-link detection plus a reconnect (§ 3.3), so SSH doesn't drop a connection the stream layer is about to resume;
  - `ProxyCommand <connector> tunnel attach <attempt> <token>`.
- **The token** is a per-master random value that `tunnel attach` checks against the record. Only a master the connector started can reach the stream.

**Runtime calls: the SSH wrapper.**
- **Where it plugs in:**
  - OpenClaw: `sandbox.ssh.command`. OpenClaw 2026.11.3 runs it as `<command> -F <its temp config> -T -o RequestTTY=no openclaw-sandbox <cmd>`. The command is a bare program run in the gateway's own environment, so the connector names a launcher it writes at start, `<data>/mode3-launch/batonly-ssh` (a `0700` script in a `0700` directory): it sets `BATONLY_DATA_DIR` to the connector's data directory, clears the Hermes binding variables and execs the wrapper. It is the same for every slot and attempt and decides nothing: the wrapper checks the data directory, the `-F` file, the slot binding and every argument as for any call.
  - Hermes: the first `ssh` on the per-attempt gateway's `PATH`, plus an `scp` shim. `scp` runs `/usr/bin/ssh` by absolute path, so the shim adds `-S <wrapper>`.
- **Finding the attempt.** `sandbox.ssh.command` is `argv[0]` only, so the wrapper is one program for every slot.
  - OpenClaw: it reads `HostName` from the `-F` file OpenClaw passes (`rh-<attempt>`, from `target`).
  - Hermes: it reads `ssh_host`.

  It then checks that the attempt is `running` and, for OpenClaw, that it is the current attempt of a slot. A call for any other attempt fails.
- **Argument allowlist.** The wrapper parses the runtime's arguments against an allowlist: `-T`, `-tt`, `-p`, `-i` (only the attempt's key), `-F` (only OpenClaw's temp file), a fixed set of `-o` keywords, the host, and the remote command. It rejects `-M`, `-S`, `-J`, `-W`, `-L`, `-R`, `-D`, `-w`, `-o ProxyCommand`/`ProxyJump`/`LocalCommand`/`Match`, and anything unknown (exit 255).
- **The `-O` commands** `exit` and `stop` from a runtime (Hermes's idle cleanup) get success and never reach the master; any other `-O` is rejected.
- **Vetting OpenClaw's `-F` file.** The file must have exactly the keywords OpenClaw 2026.11.3 generates: `Host`, `HostName`, `Port`, `BatchMode`, `ConnectTimeout`, `ServerAliveInterval`, `ServerAliveCountMax`, `StrictHostKeyChecking`, `UpdateHostKeys`, `User`, `UserKnownHostsFile`, `IdentityFile`, `CertificateFile`, `IdentitiesOnly`. `Include`, `Match` or anything else fails the call. A new OpenClaw version that changes the file fails closed, and the contract suite catches it.
- **What it runs:** `/usr/bin/ssh -F /dev/null -o ControlMaster=no -o ControlPath=<path> -o ProxyCommand="<refuse>" -o KnownHostsCommand=none -o PKCS11Provider=none <the security options above as -o> <runtime's arguments> -- rh-<attempt> <command>`, for both runtimes. `<refuse>` is `/bin/sh -c 'echo …; exit 1'`: it prints an error and fails, and it names no program a record or an install directory could change.
  - OpenClaw's `-F` file is only vetted (to learn the attempt and refuse hostile contents), never handed to `ssh`, so it can't change between the vetting and `ssh` reading it.
  - With a live master, the call is a session on it.
  - Without one, `ssh` falls back to a direct connection through `ProxyCommand` (confirmed with `ssh -v`). `<refuse>` always fails, so the call fails instead of opening a second connection. That error tells the runtime the tool call failed; the connector restarts the master as soon as it exits (§ 7.5), so later calls in the same turn work again.
- **A minimal environment** (audit M3-11). The wrapper's `ssh` and `scp` don't inherit the runtime's environment. Each gets only `PATH` (the system directories), `SHELL=/bin/sh` (for the `ProxyCommand`) and, for `ssh`, the runtime's `TERM` when it is a plain terminal name. `scp` also gets the data directory and the bound attempt, which the wrapper it runs as its `ssh` needs. There is no `SSH_AUTH_SOCK` (the calls use `IdentityAgent=none`) and no `HOME` (`ssh` finds `~` from the passwd entry, and reads no config file but `/dev/null`).
- **Per-call limits (§ 9).** Each call has a wall-clock timeout (`[mode3] call_timeout_s`, default 600 s) and an output cap (`[mode3] call_output_bytes`, default 64 MiB, stdout and stderr together). Beyond either, the wrapper kills the session and fails the call.
- **No sandbox file comes back to B's disk.** By shape matching on the commands the pinned Hermes builds, a Hermes call whose program is `tar` runs only as exactly the upload (`tar xf - --no-overwrite-dir -C <quoted …/.hermes>`, which unpacks on the sandbox); the sync-back's `tar cf - … .hermes` and any other `tar` are refused. Independent of the command text, a Hermes call whose stdout or stderr is a regular file is refused: a call's output reaches the runtime only through a pipe, as a tool result. The `scp` shim refuses downloads.
- **The `scp` operand rule is defence in depth, not a boundary** (audit M3-10). The shim keeps local operands inside the attempt's home, but it checks a path that `scp` then opens again, and it sees only `scp`. Hermes's bulk upload is its own local `tar` piped into an `ssh` call, and what that `tar` reads never passes the wrapper. In Mode 3A, what a Hermes attempt can read on B is not bounded by an OS sandbox around its gateway; that sandbox is required before Mode 3B (§ 14.5, #454).
- **Short socket paths.** `ControlPath` and the attempt's other sockets live in `/tmp/bt-<8 random chars>/`, created by the connector with `mkdir` mode `0700`. If the name exists, it picks another. It checks the owner, and removes the directory when the attempt ends. A path under `<data>/mode3/<uuid>/` is about 87 bytes, and `ssh` appends about 17 bytes for its temporary socket name, over macOS's 104-byte limit, where `ssh` refuses (review P4). macOS's periodic `/tmp` cleaner can remove an old file there (an idle master's `master.log`) but not the sockets; if the directory itself goes, calls fail closed: the wrapper checks it before every call.
- **The `scp` shapes are pinned** (#454 item 5, audit M3-13). The shim accepts exactly the shapes of the pinned Hermes's `scp` calls (`tools/environments/ssh.py` `_scp_upload`: `scp [-o ControlPath=<path>] [-P <port>] [-i <key>] <source> <user>@<host>:<path>`): `-o` only with `ControlPath`, `-P` only with a port number, `-i`, and no other option. `-q` and `-B`, which `scp` would pass on to the wrapper's `ssh` as `-q` and `-oBatchmode=yes`, are refused, so the shim and the wrapper's `ssh` allowlist agree: every call the shim accepts, run through the system `scp` as the shim runs it, makes an `ssh` call the wrapper accepts (a test checks this for every option letter). A Hermes version that changes its `scp` call fails closed.
- **Windows B.** Win32 OpenSSH has no `ControlMaster` (Hermes itself turns multiplexing off on Windows), so a Windows B can't keep the stream to one connection. **Decided (owner, 2026-11-18):** defer Mode 3 with B on Windows to after Phase 2. A Windows B doesn't list Mode 3.

### 7.4 Zero tool processes on B

**What "zero" means.** For the attempt, B runs only:
- the runtime's own process: the OpenClaw gateway, or the per-attempt Hermes gateway;
- the master and the `ssh`/`scp` clients the wrapper starts;
- the connector's `tunnel attach`, and `/bin/sh` as the wrapper's refusing `ProxyCommand`;
- Hermes's local `tar`, which packs files it syncs to the sandbox.

No tool runs on B: no shell, no interpreter, no file access to B's disk on the agent's behalf, no network fetch from B on the agent's behalf, no MCP server, no browser, and no message to anyone but A.

**How it is enforced.** Each runtime gets an explicit allowlist, plus a deny list kept as a second line in case a runtime update widens a group. Both are checked before every turn and on every readiness check.

**OpenClaw**
- `sandbox.mode: "all"`, so no session of the agent runs on the host. `tools.elevated` is off, because elevated exec runs on the gateway host and bypasses the sandbox (spike #5, OpenClaw finding 7).
- **Allowed:** `exec`, `process`, `read`, `write`, `edit`, `apply_patch`, `ls`.
- **Denied by name:**
  - the Phase 1 owner-only list;
  - `web_fetch`, `web_search` and `browser`, which fetch from B's network;
  - `image` and `pdf`, which read host files;
  - `message`, `cron`, `sessions_spawn` and subagents;
  - hooks, plugins and every MCP server.
- **Checked through:**
  - `openclaw sandbox explain --agent <slot>`, which must report mode `all`, backend `ssh` and elevated not allowed;
  - the agent's effective tool catalog (`tools.catalog`), which must equal the allowlist.

**Hermes**
- `terminal.backend: ssh`.
- **Allowed:** the `terminal` toolset only: `terminal` and `process` (`process_manage`). Each of them must run in the terminal environment, and the gate checks that for each one.
- **Denied:**
  - the `file` toolset (`read_file`, `write_file`, `patch`, `search_files`). Its tools do part of their work in the gateway process on B: `read_file` fetches a document-like file (a database, an office document, a PDF and the like) from the sandbox and parses it on B, and `write_file`/`patch` parse what they read back. Hermes has no setting that turns this off and disables tools only a toolset at a time, so the agent reads and writes files with `terminal`, in the sandbox, where the output is text;
  - `skill_view` and `skill_manage`, which read and write B's disk;
  - `browser_*`, `web_extract`, `vision_analyze`;
  - `delegate_task`, `mixture_of_agents`;
  - `cron`, `send_message`;
  - hooks and any local code-execution tool;
  - every MCP server: the config has no `mcp_servers`.

  #22 confirms these tool names against the pinned Hermes version.
- **Checked through** the effective tool list the Phase 1 adapter already reads, which must equal the allowlist.

**Fail closed.** If the master or the stream is down, a tool call fails (the wrapper's refusing `ProxyCommand`). It never falls back to the host. The gate tests this on the pinned runtime releases; it is run again when the pin moves, not for each upstream release ([scope.md](../dev/scope.md), rule 1).

**How it is checked (the exit gate, narrowed by the owner on 2026-12-01, #362):** the promise is that, on the pinned runtime release, the connector configures and checks before every turn that tools run only in A's sandbox (the pre-turn checks: `sandbox explain`, the tool catalog equal to the allowlist, Hermes's effective tools), proven by the Mode 3A live canary test (the Mode 3A live test note, not published, run 26 Nov). The Linux leg below is optional: it runs when a Linux B host exists, and the gate does not wait for it.
- **Linux leg (optional):** the runtime runs under execve tracing (`strace -f -e trace=execve`, or eBPF). A Mode 3 task calls **every allowed tool**. The test fails on any `execve` other than:
  - the runtime's own binaries;
  - `ssh`/`scp` through the wrapper;
  - `tunnel attach`, and `/bin/sh` as the refusing `ProxyCommand`;
  - Hermes's sync `tar`.
- **macOS leg:** the same task, with `ps` sampling of the runtime's process groups. Sampling misses short-lived processes; the Linux leg, when it runs, closes that gap. Until then the canaries below carry the proof.
- **Canaries, on both legs:**
  - B holds a random file the sandbox doesn't have, and the agent's `cat` of it must fail;
  - `hostname` must print the sandbox's name;
  - no file the task writes may appear on B;
  - B's `~/.ssh/config` holds a canary `IdentityFile`, `SendEnv` and `KnownHostsCommand`, and none of them may take effect (`ssh -v` log).
- **Denied tools:** each denied tool is asked for by name, and the runtime must refuse it.
- **Fail closed:** with the master stopped and the stream held down, an `exec` errors and nothing new runs on B. With `-M` or `-o ProxyCommand=…` in a runtime call, the wrapper refuses.

These tests run for OpenClaw and Hermes on their pinned versions only; a newer release is not supported until the pin moves, and a failing `latest` contract leg means "not supported yet" ([scope.md](../dev/scope.md), rules 1 and 2). Spike #5 didn't verify file tools over SSH, so the gate exercises each one, including absolute paths into `in/` and `out/` (§ 7.2).

### 7.5 The local end of the tunnel, detaches and input-required

- **A Unix socket, in the short `0700` directory.** `tunnel attach` (the master's `ProxyCommand`) connects the master's stdin and stdout to the attempt's stream end. Nothing listens on a TCP port. There is no loopback TCP fallback: on macOS a loopback listener can't check the connecting user (no peer credentials for TCP), so any local process or user could occupy or probe it.
- **One connection.** `tunnel attach` accepts one live connection per attempt: the master's, with its token. When the master exits, B's end sends RST and closes that stream. The connector starts the next master as `conn + 1` (§ 3.1) and persists the new `conn` before attaching. Resume (§ 3.3) never spans connections.
- **Detached while a turn runs.** When B's end has been detached for 60 s while a turn runs (`stream.detached`, or 45 s of silence (§ 3.3), with no reattach; the 60 s count from the last frame B received from A while the link was open, so when silence revealed the detach, its 45 s are part of the 60), the connector:
  - stops the turn: OpenClaw `sessions.abort`, Hermes cancel, the same stop as for a cancel;
  - ends the task `FAILED`, `sandbox_unavailable`, `resubmittable: true`, `side_effects_possible: true`;
  - tears down (§ 7.6).

  A keeps the sandbox, paused, for `keep_s` and resubmits on wake (§ 5). The resubmission is a new attempt with a new `tunnel_id`, `prev_tunnel_id` and a new key (§ 7.2). The connector stops the master in that teardown, so it doesn't wait for SSH's own 120 s `ServerAlive` limit.
- **Input-required.** While the task is `INPUT_REQUIRED`, no turn runs, and the stream may drop without consequence. The per-attempt agent or profile, the key and the socket stay. When A answers, the connector checks the master before submitting the next turn (`ssh -O check`). If the master is gone, it starts a new one as `conn + 1`.
- **Restart on exit, and check before every turn.** The connector restarts the master as soon as it exits, mid-turn included, and checks it again before every turn. A tool call never starts a master itself (§ 7.3). Restarts are bounded:
  - they back off: 1 s, 2 s, 4 s, then 8 s between tries;
  - more than 5 masters that each fail within 30 s of starting end the attempt `FAILED`, `sandbox_unavailable` (`tunnel.close` `error`). That covers a host-key mismatch, an authentication failure and an SSH server that refuses, none of which a retry fixes;
  - restarts stop as soon as teardown begins (§ 7.6).

  The detach rule above still applies while the master is down.

### 7.6 Teardown and the orphan sweep

- **At the end of an attempt** (any terminal state, cancel, revoke, cap, the 60 s detach rule, the start window, the pair no longer being own-device (§ 14.2), or `tunnel.close` from A), in this order:
  1. Stop the turn (as today).
  2. Send the terminal `a2a.event`. Outputs need nothing from B: they are the regular files under `/home/batonly/work/out/` by convention (§ 8).
  3. Send `tunnel.close` with the matching reason.
  4. Stop the master (`ssh -F <attempt config> -O exit`, from the connector) and close the stream.
  5. Free the runtime side. OpenClaw: unbind the slot for the wrapper, write it idle (which removes its provider and so the attempt's model token from the config), stop and delete its sessions, then free the slot only once its session has really ended (§ 7.2), and quarantine it otherwise. The attempt's workspace is deleted only once the slot is confirmed idle; until then the entry OpenClaw may still run names it. Hermes: stop the per-attempt gateway's process group.
  6. Delete the attempt's data directory (key, `known_hosts`, throwaway home or workspace) and its `/tmp/bt-*` socket directory. A directory that still holds its runtime side (a Hermes home or spawn record, or an OpenClaw workspace) is left for the sweep, and its record keeps its place in the concurrency count until then. Remove `stream_secret` from the OS key store. Keep only `tunnel_id` and `prev_tunnel_id` in the record, for the audit log.
- **Orphan sweep**, at connector start (before serving) and every 10 minutes. It tears down, as above, everything whose attempt isn't live:
  - a slot that isn't free (a quarantined slot is written idle if it isn't yet, and freed once its sessions are gone and the recovery window has passed);
  - an OpenClaw attempt workspace no slot's entry names any more;
  - a `<data>/mode3/*` directory;
  - a `/tmp/bt-*` directory owned by B's user and named in a record;
  - a per-attempt Hermes spawn record;
  - a record still in `requested` or `offered`.

  The sweep signals only process groups from the connector's own spawn records, never a pid that merely looks like Hermes (the supervisor rule). The sandbox needs no cleanup from B: A destroys it (§ 4.4).
- **When the connector stops** (decided, owner, 2026-12-01, #803): live attempts are not torn down at stop. The tunnel is cut with the connector, so no tool runs: a tool call fails closed (§ 7.4). A per-attempt Hermes gateway, or the OpenClaw turn in its slot, can stay alive until the next start's orphan sweep, with the attempt's key and home on B's disk; the sweep removes what is left, and the tasks end as § 10 says. That next-start sweep is enough, and no teardown on stop is built.
- **Untested:** removing agents and profiles (spike #5, open items). #22 checks that freeing a slot hot-reloads without disturbing other agents, and that a stopped per-attempt Hermes gateway leaves nothing behind.

### 7.7 B's limits

| Limit | Default | At the limit |
| --- | --- | --- |
| `[mode3] max_concurrent` | 2 per connector | `concurrency_limit` (§ 6, rule 7). It also bounds per-attempt Hermes gateways and OpenClaw slots. A task that is not terminal counts, and so does every sandbox of a terminal task until its files, socket directory and keys are removed (one slot per task); a resubmission's predecessor counts the same way |
| `[mode3] max_per_peer` | 1 | `concurrency_limit`: one requester can't take every Mode 3 slot |
| `[mode3] max_stream_bytes` | 1 GiB per direction, per attempt, over all its connections | The connection is closed and no later master is admitted; the task ends `FAILED`, `tunnel.close` `error` with `limit_exceeded` (§ 9) |
| `[mode3] call_timeout_s` | 600 s per tool call | The wrapper kills the call, and the runtime sees a failed tool call |
| `[mode3] call_output_bytes` | 64 MiB per tool call, stdout and stderr together | Same |

**Implementation status.** B's side of Mode 3A is served for the **Hermes** runtime (12e PR 3c) and for the **OpenClaw** runtime (12e PR 4). Nothing is served by default. A connector serves Mode 3 for an agent only when all of these hold, and each one missing leaves Mode 3 out of the agent's card and refused at admission:

- the runtime is Hermes or OpenClaw with the Mode 2 proxy (`[mode2]`), on macOS or Linux, with the `batonly-ssh` wrapper beside the connector (the attempt host exists). OpenClaw only at the reviewed release, 2026.11.3: a connector with `allow_unreviewed_runtime_version = true` serves no Mode 3, and the release the CLI and the running gateway report is checked again when a slot is assigned and before every turn;
- the agent has a sandbox in `connector.toml` (`[agents.mode3.sandbox]`, § 7.1) that passes the card's checks. An OpenClaw connector serves one shared agent, and only that agent can have Mode 3;
- B enabled the agent's template for the connector's runtime (`batonly connector mode3 enable <agent>`) and it is unchanged, checked when the connector starts for the card and again for every task (§ 6). A template for the other runtime leaves Mode 3 off;
- the grant names mode 3 for the agent (`batonly grant issue <A> --mode 3`; never a default), and B's connector issues such a grant only for agents that meet the three points above;
- B holds the pair as own-device (§ 14.2). A peer B does not hold gets the card's Mode 3 entry without `own_device` and is refused `mode3_not_own_device`, whatever its grant says.

The daemon's `MODE3_SERVED` constant (`daemon/mod.rs`) is the one place Mode 3 can be switched off for every agent of a build; it is `true`.

**OpenClaw** (12e PR 4). The slot agents and their peers are written into B's OpenClaw config only when an agent is set up as above; otherwise the config is what it was. The attempt host then runs an attempt as for Hermes, with these differences:

- **Start.** Nothing of the attempt is in OpenClaw's config before A's offer. After it the host registers the attempt's proxy profile, starts the SSH master, marks the tunnel running, and only then assigns a slot: the workspace from the approved template, the entry and its provider in one patch, the read-back (file and `config.get`), `sandbox explain`, `tools.catalog`, `skills.status` and the workshop check. Any of them failing writes the slot idle again and ends the attempt.
- **Before every submit** the host checks the reviewed release, the adapter's own readiness (the lockdown of the file and of the running config, slots included) and the slot's whole read-back again, on top of the checks every Mode 3 turn has (own device, record `running`, master up, the relay's stream).
- **Never the shared agent.** The task's turns go through an adapter of its own that sends only as the slot's peer; the router refuses a Mode 3 task with no attempt, and the shared OpenClaw adapter refuses a Mode 3 submission by itself. A restart never resumes an attempt: the pool quarantines every slot a previous process left, the first sweep writes it idle and removes its provider, and the task ends as § 6 says without a lookup on the shared agent.
- **End.** A cancel that is still stopping the turn is waited for first, with the tunnel already cut (as for Hermes): its stop goes through the attempt's own adapter to the slot's session. Then the adapter is dropped, the master stopped, the slot released (§ 7.6 step 5), the tunnel record ended, and the proxy profile ended.
- **Not run on a real OpenClaw.** Everything above is tested against a fake gateway. The slot contract stage (`tests/contract_openclaw_slots.rs`, the pinned release, no model call) checks the slot's entry and provider on a real gateway, but it has not been run with this change: not locally, and no CI workflow runs it (`runtime-contract.yml` runs `contract_openclaw` only). That one `config.patch` may carry the entry together with its provider, and that a change under `models` is a hot reload that leaves the A2A channel and the gateway process alone, are read from the pinned release's source (its reload rules and its model-reference check), not observed. If the gateway refuses the patch, the attempt ends `gateway_failed` with the slot written idle; writing the provider and the entry in two patches is the fallback, not built. That an aborted run leaves its A2A task final (what frees a slot after a cancel without a gateway restart) is shown only by the fake. Whether OpenClaw's file tools reach `/home/batonly/work/in/` and `out/` (§ 7.2) and the zero-tool-process trace (§ 7.4) are for #22's gate and the live test.

The attempt host (`mode3/host.rs`), for Hermes:

- **Start (§ 7.2).** After admission and approval, `begin_attempt` sends `tunnel.request`; the host then waits for the offer within the start window, builds the attempt's home with a per-attempt proxy profile (`AttemptProxy::register`), starts the attempt's gateway, binds the attach socket with `bind_limited` and `[mode3] max_stream_bytes`, starts the SSH master, marks the tunnel running and only then submits the turn. The relay's `hello` decides whether Mode 3 is available at all: the `stream` feature and a `stream_url` that passes `check_stream_url` against the relay URL, kept for as long as that connection lasts.
- **Before every submit** (the first and any retry), B checks again that it holds the pair as own-device (else `CANCELED`, `mode3_not_own_device`), `AttemptHome::check_before_turn` runs with the port-ownership proof (M3-09), the master must be up, the tunnel record `running` and the relay's stream still offered, and the submit goes only through an adapter holding the gateway's gate. A Mode 3 task never runs in B's own runtime path: the orchestrator submits one only through the router that sends it to its own attempt, and with no host, no router or no attempt it fails closed.
- **Ends.** A peer's `tunnel.close`, the start window, the 60 s detach rule, the master giving up or reaching `max_stream_bytes`, and a task that was canceled or finished all go through one teardown per attempt, at any moment of the attempt (while the first turn is being submitted too). For a canceled task the teardown cuts the tunnel at once, then waits (at most 40 s: OpenClaw's stop takes up to 20 s plus up to 20 s to settle; the core's `cancel_timeout` is 45 s) for the cancel to finish stopping the turn through the attempt's gateway before it stops that gateway (on OpenClaw, before it releases the attempt's slot), so the stop is not refused by a gateway that is already draining and A is told what the stop achieved (#764). Likewise, when B's connector is itself ending the task (a key expiry or cap kill, #802), the attempt notices the end within about a second (it polls the task each second), cuts the tunnel and then waits, at most 120 s (past the proxy's 100 s wait for an aborted call's cost), for that end to be recorded before it sends `tunnel.close` and ends the proxy profile; past that it goes on, and the kill's reason stands. A failure ends the task `FAILED` with `sandbox_unavailable` (resubmittable; `side_effects_possible` as § 6 says). A restart ends a Mode 3 task that was `WORKING` as `interrupted`, without asking B's own runtime about it, and one still waiting for its attempt as `sandbox_unavailable` (§ 6); B never resubmits one by itself and never resumes an attempt a previous process began.
- **A relay reconnect** keeps the stream transport when the relay and its `stream_url` are unchanged, so the open streams of running attempts (connections of their own) keep their state and the 60 s rule does not fire for it. A `hello` without a usable stream withdraws the transport.
- **Order of teardown.** The host stops the master and the gateway and removes the home *before* it ends the tunnel record, because ending the record deletes the attempt's directory, which is the gateway's home. An attempt directory that still holds a home or the gateway's spawn record (the home's teardown failed or timed out, or a previous process left it) is never deleted with the record: it stays, the record keeps its slot, and the sweep stops the recorded gateway and checks it is gone before it removes the directory. Steps 3 to 6 of § 7.6 are otherwise the same, and the tunnel is closed before the proxy profile is ended.
- **Credential release** for a Mode 3 task is sent after the attempt's proxy session ended.
- **A's key** is renewed and ends the task as in Mode 2 ([usage.md § Mode 2 credential](usage.md#mode-2-credential), O13), from admission on: while the task waits for its attempt (the start window, which A's own renewal bound covers through the delivery allowance) as while its turn runs. Under 10 minutes left B sends `credential.request` (`expiring`); a renewal A sends is taken into the attempt's proxy session. Past `expires_at` with none, the task ends `FAILED` `key_expired` (resubmittable): the proxy session and the turn (through the attempt's adapter) are stopped, the terminal event and then `credential.release` are sent, and the attempt is torn down as any ended task's is (`tunnel.close` `task_ended`, the tunnel before the proxy profile). A Mode 3 task never asks for a `missing` key: it is admitted with one, B never resubmits it and a restart ends it (§ 6), so a proxy without its key fails the task `sandbox_unavailable` instead of drawing a fresh key from A: before any attempt is built (no `tunnel.request`) when the key is already gone at the start, or at the turn's start. Once B is ending the task (a key expiry, a cap) no turn of it starts or is sent, and the attempt's teardown waits for that end to be recorded before `tunnel.close` and the proxy profile's end. A renewal replaces only a key the proxy still holds: a lost key stays lost (B does not ask, and a key A sends anyway is released `not_needed`). No attempt is begun on a key within 10 minutes of its end: the task stays `SUBMITTED` and asks for a renewal, and ends `key_expired` if none comes. The wall clock is unchanged: it starts at the first `WORKING` (§ 6), and A never renews a key past it.

Decided not to build for Mode 3A (owner, 2026-12-01): the grant's maximum resources (#801: not enforced in Mode 3A, where the sandbox runs on A's own machine at A's cost and A approves its resources; the card's `resources` bound a request; required before Mode 3B, § 14.5), and a teardown of live attempts when the connector stops (#803: the next start's sweep removes what is left, and the tasks end as above; § 7.6). The `scp` shapes (M3-13) are live: the shim enforces them on every call.

A per-attempt Hermes gateway takes 10 s or more to start (spike #5). The connector starts it while waiting for the offer, so that time counts against the start window, not the wall clock, which starts at the first `WORKING` (§ 6).

## 8. Outputs

The runtime's output files are already in A's sandbox. Copying them out is where a hostile B, a hostile image or a prompt-injected agent can attack A's machine, so A's app trusts nothing in the guest (threat model AP-1; reviews C5, C6, P8, P9).

- **Fixed location, no manifest.** Outputs are the regular files under `/home/batonly/work/out/`. B's runtime is told so in the task's instructions (§ 7.2). Neither runtime reports output paths, so a list from B would have no reliable source, and a fixed location also can't race with the sandbox's destruction (review P8).
- **Stop everything in the guest, then copy** (amended, owner, 2026-11-18; Microsandbox can't copy from a paused VM or read a stopped one's disk from the host). In order: A refuses new attaches for the tunnel, ends every SSH server process for the sandbox (`conn` and `conn + 1`), then runs `kill -9 -1` as guest root, which ends every guest process except Microsandbox's own init and agent (checked on msb 0.7.14). This is for a consistent copy, not for A's safety: the commands run the image's own `sh` and tools, which B controls.
- **The guest's answers are untrusted bytes.** A lists `out/` and reads each file through the backend's agent as a byte stream (for Microsandbox, `exec` as root, read by A with its own limits), never with a copy command that writes to a host path. A guest that cheats can only return wrong bytes or wrong names for B's own outputs; names, sizes and destinations on A's disk are decided on the host.
- **Listing:** `find out -maxdepth 8 -type f -print0`, read with caps of 1 MiB of listing, 256 entries and 255 bytes per name; names with a newline or outside `out/` are dropped. Each file is then read by its path from that listing only; a read that exits non-zero, comes back short or runs out of time is a failed file, and its `exec` is killed.
- **Limits on the bytes A actually reads,** enforced while reading: 1 GiB per file, 4 GiB and 256 files per task, 10 minutes for the whole copy. A file over a limit is cut off, discarded and reported.
- **Host names** are sanitised by the AP-1 rules (no `..`, no absolute paths, no Windows reserved names, `:` streams or trailing dots, case-fold collisions renamed) into the task's output folder.
- **Result-file allow list:** each saved file name then goes through the same allow list as A2A result files ([ui-contract.md § 2.7](../dev/ui-contract.md), `results::result_name`): a name whose extension is not on the list gets `.txt` added and is marked `renamed` (`mode3/outputs.rs`).
- **Every end copies:** `COMPLETED`, `FAILED` and `CANCELED` alike; partial outputs of a failed or cancelled attempt are labelled as such. Then A destroys the sandbox, or keeps it paused for a resubmission (§ 4.4). A can tick "keep the sandbox after a failure" (paused, 24 hours) to inspect it; off by default.

Text results still travel in A2A artifacts as today.

## 9. Usage and caps

- **Model spend** works as in Mode 2: the per-task Mode 2 proxy profile and attribution apply to the per-task agent or profile, and B's usage record carries `mode: 3` and model spend only.
- **Sandbox seconds** are A's cost and are measured by A's app, never reported by B. `sandbox_s` in the usage record stays unused. A's app shows them with the task.
- **No sandbox bill:** Mode 3 runs in a local Microsandbox on A's own machine, at no charge from Batonly or a sandbox vendor. An E2B backend for Intel Macs (billed per second to A) is not planned (owner, 2026-12-01, #21).
- **Caps:** `wall_clock_s` covers the task; the sandbox's host-side `deadline` bounds it even if A's app disappears. `spend_usd` and `turns` as in Mode 2. The grant gets an optional `mode3` block (`max_keep_s`) and the caps table gets its Mode 3 row ([grant.md](grant.md)). **As built:** the block carries `max_keep_s` (`batonly grant issue --max-keep-s`), and the card's `resources` are what bounds a request (§ 6, rule 4a). **The grant's maximum resources are not enforced in Mode 3A** (owner, 2026-12-01, #801): the sandbox runs on A's own machine at A's cost, and A approves its image, resources and egress (§ 4.2, § 14.4), so a limit from B guards nobody there. It is required before Mode 3B (§ 14.5).
- **B's protection from A:** a malicious A can return huge tool output or stall tool calls. The wrapper's per-call timeout (§ 7.3) and the runtimes' own output truncation bound each call, and the connector caps each attempt's stream at `[mode3] max_stream_bytes` (default 1 GiB per direction); beyond it the task ends `FAILED`. The per-peer share of `max_concurrent` (§ 7.7) and the relay's per-pair byte limit (§ 3.4) stop one A from crowding out B's other requesters.

## 10. Restarts and failures

| Event | Result |
| --- | --- |
| Relay or network drop | Resumes within the connection (§ 3.3); SSH doesn't notice |
| A asleep or offline for 60 s during a turn | The attempt ends `FAILED`, `sandbox_unavailable`, resubmittable, `side_effects_possible: true`; A's sandbox is kept for `keep_s`; A resubmits on wake (§ 5) |
| A asleep during `INPUT_REQUIRED` or `AUTH_REQUIRED` | Nothing happens; the next turn reconnects (§ 5) |
| No offer within `start_window_s` | `FAILED`, `sandbox_unavailable`, resubmittable; the attempt is torn down (§ 7.6): its record, key, directory and any early-started Hermes gateway |
| A's app restarts | Its SSH server processes are gone (RST). B's master starts `conn + 1`; tool calls in flight fail, and the runtime sees a tool error |
| B's connector restarts | Its stream end and socket close, so every `ssh` in flight fails (exit 255), and the Mode 2 proxy, which runs in the connector, drops the turn's model calls too. The task then follows [task-lifecycle.md § On restart](task-lifecycle.md#on-restart) (reattach, or `FAILED` `interrupted`, resubmittable). A resubmission, which only A asks for, reuses A's kept sandbox (§ 4.4) with a new tunnel and B's new key |
| B's machine sleeps | A's end treats the stream as detached after 45 s (§ 3.3) and keeps waiting on `conn` and `conn + 1`. B, on waking, finds its turn's tool calls failed and the 60 s rule (§ 5) applies on its side. A's sandbox lives to its deadline at most |
| Resubmission (A's request; B never resubmits a Mode 3 task by itself) | The same sandbox if kept (§ 4.4), with a new `tunnel_id`, `stream_secret` and B key; otherwise a new sandbox |
| Sandbox crashes, or A destroys it | A sends `tunnel.close` (`sandbox_lost`); B ends the task `FAILED`, `sandbox_unavailable`, resubmittable, `side_effects_possible: true`; a resubmission gets a new sandbox |
| Cancel (either side) | As today; A copies `out/` (§ 8); both ends tear down |

## 11. Threat model changes

To add to [docs/security/threat-model.md](../security/threat-model.md):

- **Relay metadata:** stream timing and volumes reveal tool activity (§ 3.4).
- **Egress is A's view too:** strict egress relies on Microsandbox's TLS interception, so A's machine sees the sandbox's HTTPS in plain text, and an image that pins its own CA bundle fails; B should know this when it publishes a card. Windows's relaxed allowlist matches resolved IP addresses, so a shared CDN address widens egress. The DNS route is still not proven closed (spike #4's NXDOMAIN caveat).
- **A's machine runs B-chosen code:** a hostile image or B's agent's commands run in A's microVM. The guest is treated as B's (§ 4.2): the non-root user limits mistakes only; the protection is the microVM, the egress list, no mounts, resource limits, and the host-side deadline and copy limits. The residual risks are a VM escape (upstream Microsandbox) and a bug in Microsandbox's host-side SSH server, which parses B's bytes on A's host as A's user (§ 4.1).
- **Image pulls:** B chooses the registry, so pulls connect only to public addresses, are capped by the card's size and A's disk limit, and reveal A's IP to that registry, which the approval view says before any request is made (§ 4.2).
- **A's network used by B's agent:** limited to the approved egress list, and only at public addresses outside A's own networks, checked for each connection by A's egress proxy (§ 4.3).
- **Outputs reaching A's disk:** the AP-1 rules plus § 8's rules: SSH server processes ended and guest processes stopped first, guest answers treated as untrusted bytes, names and limits decided on the host.
- **A sees B's persona and skills** (existing Mode 3 row, #54; § 7.1 makes B approve exactly what is shown).
- **A to B:** tool output is untrusted input to B's agent (existing PI rows), and a malicious A can flood or stall B's runtime (§ 9). No file from the sandbox reaches B's disk or a parser on B: Hermes's sync-back is refused by the wrapper (§ 7.3), its media fetch is off, oversized tool output can't be saved in the home, and the `file` toolset is off (§ 7.2 step 4, § 7.4), and the attempt home is checked as a whole before every gateway start and every turn (§ 7.2 step 5).
- **Offer and request fields** are raw keys and fixed names; no string A sends reaches a config or command line on B (§ 2.2), and B's own SSH configuration files are kept out of the runtime's SSH calls (§ 7.3).
- **Stream abuse:** bounded by the allowlist, § 3.4 and B's per-attempt byte cap. The stream endpoint answers identically whether or not a peer exists.
- **Own devices only (Mode 3A):** each device takes part in Mode 3 only on its own user's mark for the pair (§ 14.2), so in the rows above the other device belongs to the same person. The controls in those rows stay as written (§ 14.4): they also bound code and content the agent meets inside the sandbox, a registry, an egress host or the relay, and an own device that is lost or taken over. A mark set for someone else's device removes the assumption for that pair; the rule the UI carries (§ 14.3) and the withdrawal (§ 14.2) are the controls, and § 14.5 lists what is not yet built against a hostile peer.
- **A lost or taken-over own device** keeps its pairing, its grants and its mark until the user withdraws the mark or unpairs it from the other device, which needs nothing from the lost one (§ 14.2).
- **A restored or copied peer store** brings back the pair record as it was, the mark included. The verification rules still apply to it (§ 14.2). A user who withdrew a mark and later restores an older store must withdraw it again.
- **Key handling:** B's per-task private key never leaves B (a `0600` file in the `0700` task directory, which SSH needs, deleted at the end of the attempt). `stream_secret` is kept in the OS key store on both sides, referenced from the task record, never in checkpoints or logs.

## 12. What changes elsewhere (with the implementation)

- `payload.schema.json`: the `mode3` sidecar block; `tunnel.request`, `tunnel.offer`, `tunnel.close`.
- `relay-client-frame.schema.json` / `relay-server-frame.schema.json`: `stream.open`, `stream.attached`, `stream.detached`; `hello.features`, `hello.stream_url` and `limits.stream_*` (with `stream_hold_s`).
- `agent-card-extension.schema.json`: `sandbox` moves from reserved to defined; `image` and `size_mib` required; `tool_tunnel` stays `ssh` only (the `mcp` value waits for #23).
- `relay.md`: the stream endpoint, the one-connection exemption, the metadata table.
- `envelope.md`: the `tunnel.*` rows and their TTLs.
- `agent-card.md`: Mode 3 no longer reserved; the example with `size_mib`.
- `task-lifecycle.md` § Submitting a task: the `mode3` sidecar block; `credential` in Modes 2 and 3.
- `README.md` § Versioning: relay features advertised in `hello` (new); today features are advertised only in pairing and the Agent Card.
- `task-lifecycle.md`: rule 4 and new rule 4a, "Modes 2 and 3" in rules 5 and 6, rule 7's connector-wide and per-peer limits, rule 9's Mode 3 gap, removal of "Mode 3 is reserved", the Mode 3 restart line (sandbox kept for `keep_s`), A's "resubmit on wake" option for `sandbox_unavailable` (B's automatic resubmission stays limited to `interrupted` and `runtime_not_ready`), and `side_effects_possible` allowed with `sandbox_unavailable` as with `interrupted`.
- `grant.md`: the optional `mode3` block and the caps table's Mode 3 row. `usage.md`: `mode: 3`, `sandbox_s` unused.
- `errors.md`: `mode3_mismatch`, `sandbox_unavailable`, `relay.stream_timeout`.
- `design-proposal.md` § How Mode 3 works: steps 1–7 to match this spec (sandbox created on B's request, the card's pinned image, the stream instead of a tunnel port, no SecretRefs, `out/` instead of a manifest of remote paths, keep for resubmission).
- Test vectors for the `sid` and stream-key derivations and for one encrypted frame.
- **Mode 3A (§ 14).** In this spec change: `pairing.md` § Own devices and the pair record's `own_device`; `agent-card.md` and `agent-card-extension.schema.json`: `own_device` in the Mode 3 entry; `errors.md`: `mode3_not_own_device` and A's local `mode3_needs_own_device`; `grant.md`: a grant never marks a pair. With the implementation: `task-lifecycle.md`: the own-device part of admission rule 4, and the same check in "Grant and pair, again at the start"; the pattern for `detail` in `payload.schema.json` and the code lists (§ 2.2, done); `ui-contract.md`: the mark's commands and state, and the wording for `mode3_needs_own_device`; `docs/security/threat-model.md`: the Mode 3A rows of § 11.

## 13. Owner decisions (2026-11-18)

The owner adopted every recommendation:

1. **A asleep** (§ 5): keep awake; a 60 s drop during a turn ends the attempt, and A resubmits into the kept sandbox on wake.
2. **Base image** (§ 4.2): Batonly publishes `mode3-base`, and a B that uses it pins its digest in the card.
3. **Mode 3 with B-paid tokens** (§ 6): not in Phase 2.
4. **Windows B** (§ 7.3): Mode 3 with B on Windows is deferred until after Phase 2. A on Windows is unaffected.
5. **Follow-up messages in the same context:** each new task gets a new sandbox in Phase 2.
6. **Keeping a failed task's sandbox** for inspection (§ 8): off by default. The `keep_s` window for resubmission is separate (default 1 hour).
7. **Stream endpoint:** served on a host that bypasses Cloudflare, as in #181's direct test, with § 3.3's resume still required; revisited with #301 before public launch.
8. **Stream limits** (§ 3.4): the defaults as written.

**Added (owner, 2026-11-21):**

9. **Own devices first.** Mode 3 ships as Mode 3A, between a person's own devices, marked on both (§ 14). Mode 3B, with another person's device, comes later and stays reserved until § 14.5 is done.

## 14. Mode 3A (own devices) and Mode 3B (reserved)

**Decided and approved (owner, 2026-11-21):** the split into Mode 3A and Mode 3B, the mechanism below, and what moves to Mode 3B (§ 14.5). One point in Mode 3A differs from §§ 1–12: B's per-attempt Hermes gateway runs with no OS sandbox around it (§ 7.3), which is required before Mode 3B (§ 14.5). Hermes works through the terminal toolset only; § 7.4 listed the file toolset as well when this was approved and has been narrowed to the terminal toolset since, so on that point Mode 3A is §§ 1–12 as written. One confirmation on each device sets the mark.

### 14.1 Terms

- **Mode 3A (cross-device):** Mode 3 between two devices of the same person. Both devices carry that person's own-device mark for the pair (§ 14.2). It is the only Mode 3 this version of the spec defines and permits.
- **Mode 3B:** Mode 3 with a device that belongs to someone else, who may be hostile. Reserved. A device MUST NOT offer, send, admit or serve a Mode 3 task for a pair that is not own-device, and no setting, grant or card turns that off.
- On the wire both are `mode: 3`; there is no separate mode number. What tells them apart is the mark, which each device checks for itself.

Batonly has no accounts and no sign-in, so keys can't show that two devices belong to one person: it is something only that person can say, on each device, about the other. User identity keys (#44, Phase 3) may later take the mark's place.

### 14.2 The own-device mark

The mark is `own_device` in the pair record ([pairing.md § Own devices](pairing.md#own-devices), which has the rules). In short:

- it is set and cleared only by this device's own user, in a separate and deliberate confirmation, at any time after pairing; it is never a default and never part of the pairing dialog;
- nothing received ever sets it: not a message, a grant, an Agent Card or a pairing link, and not the other device having marked this one;
- it can be set only on a pair whose safety words were compared with the version 2 code, and it has no effect while the pair is unverified;
- it is cleared when the device accepts a device key rotation for the pair, and when its user answers *Doesn't match* in a re-verification. A cleared mark is never set again by the app or by anything received: after a re-verification matches, the user sets it again with a new confirmation;
- it is gone when the pair is, from the moment `pair.remove` is sent or accepted.

A device **holds a pair as own-device** while its record has `own_device` true and the device treats the pair as verified with the version 2 code. A re-check that is owed but not yet written to the record counts as unverified, and so does a pin whose encryption key can't be used ([pairing.md § Own devices](pairing.md#own-devices) says when a re-check is owed). Mode 3A between A and B needs both devices to hold the pair as own-device. Each device enforces its own half and never relies on the other's:

| | A's app | B's connector |
| --- | --- | --- |
| Offer | Offers Mode 3 for an agent only when A holds the pair as own-device **and** B's latest verified card has `own_device: true` in its Mode 3 entry (below). Otherwise the mode is shown as unavailable, with A's local reason `mode3_needs_own_device` and which of the two is missing | Puts `own_device: true` into the Mode 3 entry of the card it issues to a peer only while it holds that pair as own-device; re-issues the card when that changes |
| Send, admit | Sends a Mode 3 task or resubmission only when both are true, checked before it mints a key. A Mode 3 task that is queued or waiting on A (not yet sent, or waiting for A's sandbox approval) ends as A's own outcome with `mode3_needs_own_device` when either stops being true, and no key is minted | Admission rule 4, second part (§ 6): `mode3_not_own_device` |
| Tunnel | Answers a `tunnel.request` and serves a stream only for a pair it holds as own-device. It checks at every `tunnel.request`, at every stream attach (a new `conn`), and at startup before it re-attaches to or resumes a sandbox (§ 2.2, § 4.4); a failed check is handled as the withdrawal below | Sends `tunnel.request` and starts a turn only for one, checked again at both |

**B's card can hold A back, never move it forward.** `own_device` in the Mode 3 entry ([agent-card.md](agent-card.md#the-batonly-compute-extension)) is signed by B with the rest of the card. A's app uses it for two things: to tell "the other device has not marked this pair yet" apart from "Mode 3 is not offered", and to refuse, since A neither offers nor sends Mode 3 while B's latest verified card lacks it. Refusing on the peer's word fails closed, so it is allowed; acting on it is not. The member never sets or changes A's own mark and never raises a prompt or a notification on A. It is read only in the Mode 3 entry, and only JSON `true` counts: an absent member or any other value means false. No message carries A's mark to B: a claim by the peer is nothing B may act on, so none is defined.

**Old clients are never eligible.** A B that predates this section never sends the member and rejects Mode 3 with `mode_not_allowed`; an A that predates it ignores the member and does not implement Mode 3. A record written before the field existed reads as unmarked. This holds because the mark check lands in the same change that removes B's blanket Mode 3 refusal: no build admits Mode 3 without it.

**The mark is not authorisation.** What A may do is still decided only by B's grant: Mode 3 among the agent's `modes`, the caps, and B's enabled template (§ 7.1). The mark changes nothing in Modes 1 and 2.

**Withdrawing.** Either device's user can clear the mark at any time and needs nothing from the other device to do it. From that moment the device no longer holds the pair as own-device, and Mode 3A between the two ends at once:

- **On B:** every open Mode 3 task from that peer ends `CANCELED` with `mode3_not_own_device` (one that has not started is ended instead of started), with the teardown of § 7.6, and B re-issues its cards to that peer without `own_device`.
- **On A:** A cancels every open Mode 3 task to that peer as its user's cancel (§ 10), with `mode3_needs_own_device` as A's own outcome for it, closes its tunnel ends, and destroys the sandboxes after the copy of § 8, kept ones included. A Mode 3 task to that peer that is still queued or waiting on A (not yet sent, or waiting for A's sandbox approval) ends as A's own outcome with `mode3_needs_own_device`: nothing is sent for it and no key is minted. A `tunnel.request` that arrives later is dropped (§ 2.2).
- **The same whenever a device stops holding the pair as own-device for another reason:** it stops treating the pair as verified (a re-check owed, a *Doesn't match*, a failed or incomplete re-verification), the pinned key can't be used, a device key rotation is accepted, or the pair is unpaired. On B every open Mode 3 task from that peer ends, running ones included, with that event's own reason (`peer_unverified`, `peer_key_unusable`, `peer_key_rotated`, `peer_unpaired`), which wins over `mode3_not_own_device`. On A the steps above apply as for a withdrawal, the cancel being sent where A can still send to that peer; a task that A's unpairing or the peer's key rotation ends keeps that A-local reason (`peer_unpaired`, `peer_key_rotated`).
- An accepted device key rotation and a *Doesn't match* also clear the mark on the device where they happen (above), and unpairing drops it with the record; a failed or incomplete re-verification leaves it in the record, without effect until a re-verification matches.
- A withdrawal leaves the pairing, the grant and Modes 1 and 2 untouched. Marking the pair again is a new confirmation.

### 14.3 What the UI must say

The wording is the apps' ([ui-contract.md](../dev/ui-contract.md)). The confirmation on each device MUST convey these facts before the mark is set:

1. **Whose device.** The mark is for a device that is yours: one you own and control. Never mark a device that belongs to someone else, whoever asks and whatever the reason.
2. **What it allows.** Mode 3 between the two devices, once both have marked each other. The other device's agent then gets a sandbox on this device: it runs its tools there and uses this device's processor, memory, disk and the network destinations you approve. In the other direction, this device's agent runs its tools in a sandbox on the other device, and the skill files approved for that agent are copied there.
3. **Why it matters.** Between your own devices Batonly leaves out protections it would need against another person's device.
4. **Both devices, separately.** The mark is needed on both devices, and each asks for its own confirmation. The other device having marked this one changes nothing here.
5. **Undoing it.** Either device can withdraw the mark at any time, which stops running Mode 3 tasks between the two at once. If a marked device is lost, stolen, sold or given away, withdraw the mark or unpair it on the other device.

Also:

- the confirmation names the peer as the pair record does (untrusted text) and shows when its safety words were last compared; it is not offered for a pair that is unverified or verified with the old code, which is re-verified first;
- a marked pair is shown as marked wherever the pair is listed, on both devices, with the control to withdraw;
- the confirmation is refused, with the reason shown, while the app can't read the pair's record or its own store: it fails closed, like the rest of the pin handling;
- when a device key change clears the mark, the app tells its user that the mark was cleared by the key change, and that it can be set again once the safety words have been compared for the new key;
- a re-verification prompt, and the screen that shows its safety words, say that the pair is marked as an own device, because *Doesn't match* clears the mark; when it does, the app says so;
- the app never asks its user to mark a pair because of something the other device sent. "The other device has marked this one" is shown only as a state of the pair.

### 14.4 What applies unchanged in Mode 3A

Everything in §§ 1–12 except the one point named at the top of § 14: no OS sandbox around B's per-attempt Hermes gateway. Hermes's toolset is the terminal toolset, as § 7.4 says. None of the following is relaxed for an own-device pair:

- **the sandbox** (§ 4): the microVM with no mounts of A's files, the image pulled by digest through A's pull proxy with its size caps, the resource limits, deny-by-default egress through A's egress proxy, the tested Microsandbox versions and their forwarding checks, the host-side deadline;
- **A's approval** of the image, resources and egress, again for a new image (§ 4.2, § 5);
- **outputs** read as untrusted bytes, with names and limits decided on the host (§ 8);
- **approved files only:** B's template checks and B's approval of exactly what reaches A's sandbox (§ 7.1);
- **the locked-down attempt home,** checked as a whole before every gateway start and every turn, and no sandbox file on B's disk (§ 7.2);
- **the connector-owned SSH client,** zero tool processes on B and the exit gate that proves it (§ 7.3, § 7.4);
- **caps and limits:** the task's caps, B's limits, the per-call limits and the stream limits (§ 3.4, § 7.7, § 9);
- **the tunnel rules:** bound to the task's sender, one sandbox per request, a key per attempt, `detail` as a code, the stream's encryption and resume (§ 2.2, § 3).

They stay because the other device's owner is not all they guard against. Code and content the agent meets inside the sandbox, a registry or an egress host, the relay, and an own device that is lost or taken over are all still there in Mode 3A.

### 14.5 Required before Mode 3B

Mode 3B stays reserved until every row is done and the owner has approved a revision of this spec that defines it. The list may grow.

| ID | Required before 3B |
| --- | --- |
| M3-01 (remaining part; #454 item 2), with M3-10 and CN-14 | B's per-attempt Hermes gateway runs under an OS sandbox: writes only in the attempt's directory, and the files it can read and the programs it can start are limited too (§ 7.3) |
| M3-05 (remaining part) | A accepts an attempt's client key for that attempt's sandbox only (§ 4.1), and pins the Microsandbox it runs by more than its version text |
| #397, #54 | B's template approval shows the contents of what A will see, and what OpenClaw seeds into A's sandbox is cut down to what the task needs (§ 7.1) |
| § 7.2 (OpenClaw slots) | A review of slot release and quarantine as a boundary between different people's tasks |
| § 7.2 (OpenClaw slots) | **Built (#776 item 8):** a "not sent" path for a slot's turn: a send that never left the connector (its rate limiter, the size limit) does not cost the slot. Still open for a hostile peer: a send that left and was refused or got no answer holds the slot until the gateway restarts (§ 7.2), which one requester could repeat on every slot |
| #588 (remaining part) | What OpenClaw copies into the sandbox besides the approved skills: the four workspace bootstrap files, and anything OpenClaw itself seeds (verify that nothing else reaches the sandbox when the entry's skills list limits it) |
| RL-01 follow-ups (§ 3.4) | A cap on stream connections per attempt at both tunnel ends, on top of § 3.4's per-peer limit |
| #801 (§ 9) | The grant's maximum resources for a Mode 3 sandbox, carried in the grant's `mode3` block and enforced at admission, so B can bound what another person's task asks of a sandbox (not enforced in Mode 3A, where A runs the sandbox on its own machine and approves its resources) |
| — | An adversarial review of the wired implementation, with a hostile peer on each side |

### 14.6 Design notes

- **Chosen: a mark in each device's own pair record, plus one member in B's signed card.** No new payload type, no change to the pairing handshake or the relay. Each device's part in Mode 3 depends on its own user's statement and on nothing else, which is the property that matters: a dishonest peer can claim anything, so a claim from the peer adds no safety, only a way to nudge the user.
- **Rejected: a flag confirmed in the pairing exchange** (a member of the handshake transcript, so the safety words cover it). It needs a new handshake version, since old and new devices would build different transcripts and fail each other's proofs. It can't mark or unmark an existing pair without pairing again. And it puts the decision into the pairing dialog, where one *Match* would carry two meanings.
- **Rejected: a grant field.** A grant is signed by B alone and re-issued without A's user doing anything, so it is one side's say-so; and it would mix what a device is with what it may do.
- **A device key rotation clears the mark, and so does *Doesn't match*.** A rotation treats the old key as possibly compromised, and a *Doesn't match* is the user saying this may not be the device they paired. The mark is the most privileged statement a user makes about a device, so it is made again after the next matching re-verification and never carried over.
- **Rejected: a separate signed statement** that the two devices exchange (a new `pair.*` payload, or a signed document like the grant). It adds a payload type and a stored document, lets a peer's message put a claim in front of this device's user, and proves only that the peer's key signed it. B's card already ties the one thing A displays to B's pinned key.
