# Phase 3 and 4 starting points: what Phase 2 changed under each open issue

Written 5 Dec 2026 against the phase branch tip (`feature/phase2-compute-offload`, through merged PR #1065). One note per open Phase 3 or 4 issue: what exists now to build on, what Phase 2 decided or cut that constrains it, and a first step. The code paths, docs and PR numbers were looked up on the tip; where a claim could not be checked it says so. "Phase 2 changed nothing under this" means exactly that. This is a reading aid, not a decision: the issues and their owner comments stay the source of truth.

## #19 Signed releases and auto-update

Phase 1 shipped the minisign-signed `SHA256SUMS` and `batonly update` (#84, #125, #131, #192, #206). Phase 2 added a standby signing key (2 Dec, `docs/dev/releases.md`, emergency rotation #684), the signing time in the trusted comment, a beta feed (#508, #558) and a stapled `.dmg` (#264). The open part is the owner's credentials: Apple secrets and Windows Authenticode (#262), both for the first public release. First step: read the Owner setup section of `docs/dev/releases.md`, then run the real release.

## #20 SandboxProvider interface with the Microsandbox backend

Mostly built. `crates/batonly-sandbox` has `trait SandboxProvider` (`src/lib.rs`), `msb.rs`, `egress.rs`, `ssh.rs`, `spec.rs` and `pull.rs`. Windows: the profile is #948, owner-only access lists #949, a Windows live CI leg on msb 0.7.15 is #983. The fake-backed Mode 3A harness is #692 and a manual live job is #736. Constraints (`docs/dev/scope.md`, issue comments): no cloud sandbox, no Mode 3 on Intel Macs (#21) or Linux (#942); on Windows the sandbox has no internet access yet. First step: read the issue checklist against `crates/batonly-sandbox/src/lib.rs` and close or split what is done.

## #23 Mode 3 fallback: remote-exec MCP server

Phase 2 changed nothing under this. It moved to Phase 3 on 20 Nov because OpenClaw and Hermes use their native SSH backend (#22). On 1 Dec the owner trimmed it to one generic MCP shim (shell and file read/write) in A's sandbox; per-agent work to switch built-in tools off is cut, and "built-in tools can be turned off and stay off" became a requirement of the runtime support suite (`docs/dev/scope.md`, rule 3). ACP runtimes may ship in Modes 1 and 2 first. First step: wait for the ACP adapter (#40), then add the shim inside `crates/batonly-sandbox`.

## #24 Phone companion: push and approvals

Phase 2 changed nothing under this. It was cut from Phase 2 into Phase 3 on 4 Dec. No APNs or FCM code is on the tip; the references are `docs/design-proposal.md` line 476 ("Phone (Phase 3)"), README prose and the threat model's line on push notifications through APNs / FCM (`docs/security/threat-model.md`). `docs/mvp-decisions.md` says B gets no push for a cap hit. First step: settle with #16 and #44 which approvals the phone shows, then write the push design.

## #26 Self-hostable relay single binary

The relay is built; the open work is a single-binary packaging and acceptance pass. `crates/batonly-relay` has `main.rs`, a SQLite mailbox and blob backends (S3 and memory). Deployment docs: `docs/self-hosting.md` (#505) and `docs/dev/relay-deploy.md` (private relay-operations repository). The relay's licence is the Business Source License 1.1, with AGPL-3.0-only four years after each version is first published (R17, R18); it replaces the planned AGPL licensing split (#327). First step: walk `docs/self-hosting.md` on a clean machine and list the gaps against the issue's checklist.

## #27 Document direct mode (Rank 3)

Phase 2 changed nothing in the docs. The 1 Dec audit decision trimmed it to one paragraph (README or the self-hosting guide) that links the runtimes' own A2A docs and lists what is lost without Batonly: offline delivery, approvals, caps, Modes 2 to 4. The Tailscale how-to and any "supported path" wording are cut ("possible without Batonly; not supported by us"). First step: add that paragraph to `docs/self-hosting.md`.

## #29 Mode 4: signed agent bundles and exporter

Phase 2 changed nothing under this; no bundle or scrubber code is on the tip (Mode 4 appears only in grant types and protocol text). Constraints from the 1 Dec trim: one Batonly bundle format (signed manifest, file allowlist, a scrubber that scans for credential-shaped strings), B signs and A verifies, importers only for Hermes and OpenClaw; exporters for Agent Plugins, Claude Code and Letta are cut. Versioning, update notices and yanking stay open (comment of 18 Nov). First step: write the manifest and signature spec in `docs/protocol/`, reusing the existing signing code.

## #30 Orchestrate several of B's agents in one task

Phase 2 changed nothing under this. The orchestrator (`crates/batonly-connector/src/orchestrator/`) runs one task against one agent, Mode 3 included; there is no routing across agents. It is a Phase 4 item (`docs/design-proposal.md` line 488) and depends on #14. First step: decide how sub-task results are aggregated over the existing envelope and blob types.

## #31 Opt-in public agent directory

Phase 2 changed nothing under this. By the 18 Nov decision (#327) the directory service, reputation and abuse handling live in a separate private repo; this repo gets only client-side code and a documented client API (`docs/LICENSING.md`). Depends on #13. First step: write the client API doc, with no server code.

## #32 Paid tasks

Phase 2 changed nothing under this. Payments, escrow and disputes are proprietary and live in the private repo (#327), and it depends on #31. First step: an evaluation write-up of AP2, x402 and Stripe Connect, outside this repo's server code.

## #40 Connector: ACP adapter with Claude Code and Codex support

No ACP adapter was built in Phase 2, but it set the contract. `docs/dev/scope.md` rule 3 defines the runtime support suite: a truthful end state, cancel stops the turn, built-in tools can be turned off, the model endpoint comes from config without B's credentials, permission requests carry a title or the command, the session reports its model, and the runtime says when it is ready. Today the suite is `crates/batonly-connector/tests/contract_*.rs` and `.github/workflows/runtime-contract.yml`; publishing it as a protocol-level suite "comes with the ACP adapter". The 1 Dec trim cut the Codex quirk mapping, stale-CLI detection and Gemini; Goose (#28) is not built. First step: rewrite the issue checklist to the keep list, then build the generic ACP client in the connector.

## #41 Mode 2: extra model API formats

Phase 2 added Mode 2 privacy (#524, PR #537) in `crates/batonly-proxy`: forced zero-retention routing, a model check at grant time and a BYOK record. The proxy still serves Chat Completions only (header comment of `lib.rs`). The 1 Dec trim keeps Anthropic Messages and OpenAI Responses only while Claude Code and Codex stay in #40; each needs per-format metering, cap enforcement and the zero-retention and deny rules, and a reached cap or revoked key gets a 4xx, never a 5xx. Gemini and Codex quirks are cut. First step: wait for #40, then add the Responses and Messages handlers beside the Chat Completions path.

## #44 Multi-device identity: link B's phone to B's identity

Phase 2 changed nothing under this. The design is in `docs/design-proposal.md` (the first device's key becomes the identity key); `docs/protocol/envelope.md` defers prekeys versus MLS to Phase 3 "together with multi-device (#44)"; `docs/mvp-decisions.md` lists the identity key as the Phase 3 follow-up for a lost B key. Own-key rotation now exists (#220 via #617; #279 via #929 and #953), and fan-out and device lists would build on it. First step: settle #304 first, because #44 depends on it.

## #280 Hosted relay: terms of service, privacy policy, retention, abuse process

Phase 2 changed nothing under this; no hosted-relay terms or privacy-policy document exists (the beta's first-run terms screen, `apps/desktop/src-tauri/src/terms.rs`, is a different thing). The compromise row S5 in `docs/mvp-decisions.md` fires only when the hosted relay opens beyond invited users. Technical retention facts are in `docs/self-hosting.md` and the staging relay's operations guide (private relay-operations repository). First step: take the retention numbers from the issue, check them against the relay code, then write the policy.

## #290 Seen-set as one JSON row with a 100k cap; key rotation skipped when the clock is behind

Phase 2 changed nothing under the seen-set: `ReceiverState { seen: SeenSet }` is still in `crates/batonly-core/src/envelope/receiver.rs` and the requester stores it through `crates/batonly-client/src/store.rs`. Nearby: numbered migrations for the connector wire store (#295) and the desktop store (#293); whether the client store has an equivalent was not checked. First step: read `receiver.rs` and #295, then move the seen-set into an indexed table.

## #291 Stream file blobs; per-grant Mode 1 file opt-in

Phase 2 added file turns but not streaming: #198 (files from A as text up to 1 MiB on OpenClaw and Hermes) on top of the blob store (#109). `docs/dev/connector.md` (the file path section) describes the checks against the Agent Card limits and the 63 KiB inline budget. No per-grant Mode 1 file opt-in exists on the tip. First step: add the per-grant flag to the grant schema (`docs/protocol/grant.md`) before raising any limits.

## #301 Review the Cloudflare setup before public launch

Phase 2 changed nothing in the Cloudflare setup; it added evidence and tooling: log timestamps and relay disconnect classification (#233, #181), the staging relay behind Cloudflare (#119), relay monitoring (#215). The drop rate (about 10 per device-hour) is recorded as accepted for the MVP in `docs/mvp-decisions.md`. First step: re-run `relay_churn` against the origin and through Cloudflare, as the issue says; that needs the owner's Cloudflare access.

## #302 External cryptography review of envelope v1

Phase 2 changed nothing under this. The issue comment of 19 Nov records the decision to use an isolated adversarial audit by an independent agent (report kept confidential) instead. `docs/protocol/envelope.md` carries a "Decided (owner, 2026-11-19, #303)" paragraph and `docs/security/threat-model.md` exists. The row in `docs/mvp-decisions.md` still says "subject to an external crypto review"; confirm with the owner whether the issue now closes on the audit before editing that row. First step: that confirmation.

## #303 Envelope v2 with forward secrecy

Phase 2 changed nothing in the protocol: `docs/protocol/envelope.md` records v1 as the launch format (owner, 19 Nov), and the issue was moved to Post-launch on 2 Dec. What Phase 2 added that a ratchet must respect: the 30-day encryption-key rotation and own-key rotation (#220, #279). First step: the prekeys-versus-MLS decision named in `envelope.md`, together with #44.

## #304 Decide on a user identity key above device keys

Phase 2 changed nothing under the decision. `docs/mvp-decisions.md` records "no user identity key above" the device key; the 18 Nov decision makes one connecting ceremony for people who both ask and share a launch requirement. Own-key rotation shipped (#617, #929, #953), so a device key can be replaced without a full re-pairing. First step: decide whether the key is needed for the launch ceremony, using `docs/dev/phase2-summary.md` and the #386 UX gap P1.

## #406 A can ask B for access, a skill or a higher limit (P7)

Phase 2 changed nothing under this; it was cut to Post-launch (owner decisions of 18 and 20 Nov and 2 Dec). `docs/dev/ui-contract.md` section 4 says the app offers a ready-made message to send through the owner's own channel until then. First step: specify the `access.request` payload in `docs/protocol/` and the B card in `ui-contract.md`; the grant re-issue it would reuse was not checked on the tip.

## #429 Relay fair-use knobs and byte metrics

Cut from Phase 2 by a proposal on the issue (batonly-l): the limits come from an unmeasured cost model (#327), and the 25 s `peers.list` call keeps the 90 s idle timeout away, so a longer interval needs a WebSocket ping first. On the tip: stream and push byte limits in `crates/batonly-relay/src/config.rs` and per-IP limits (#186); no per-device daily download or per-pair daily cap. First step: replace the cost-model numbers with staging measurements, then add the limits as config defaults.

## #470 Connector: keep B's secrets in the OS key store

Phase 2 delivered the shared part: the device and encryption keys and the management key in the OS key store (#461), design in `docs/dev/key-storage.md` ("B's connector does not opt in"), `set_key_store_preference` in `crates/batonly-relay-client/src/device_dir.rs`. By the 1 Dec trim, part 1 (connector keys, headless fallback, doctor message) stays and part 2 (files read by the runtimes) is cut to a documented runtime requirement. PR #1060 (part 1) is open. First step: read #1060 and its review.

## #490 Relay: optional device access control for private relays

Not merged: no `devices_file` or `[access]` on the tip. By the 1 Dec trim only the `[access] devices_file` allowlist stays, checked after signature verification and before the device row is inserted; pruning inactive rows moved to the D7 idle-expiry decision (#561). A branch `feat/490-relay-access-devices` exists with `crates/batonly-relay/src/access.rs` and `tests/access.rs`, and no PR. First step: open the PR from that branch once it has its review.
