# What Batonly tests, and what it does not

Batonly is the conduit between A and B and their agent runtimes (OpenClaw, Hermes, and others later). It tests and fixes **its own guarantees**. It is not an auditor or fixer of the runtimes, the models or the model providers, and it does not chase, at its own cost, every way they fall short of what we would like.

Decided by the owner on 1 Dec 2026, on the three scope audits of that day (Phase 2; Phases 3 and 4; the first public release and unassigned issues). The decision rows are in [mvp-decisions.md § Scope rule, 1 Dec 2026](../mvp-decisions.md#scope-rule-1-dec-2026-owner).

## What we test

These are Batonly's own promises. A bug in any of them is ours to fix, with a test.

- **Pairing and identity.** Pairing links, the safety words, re-verification of a pair, the own-device mark, and device-key rotation (A's, #220; B's, #279).
- **Cryptography.** Envelope v1, file blobs, the Mode 3 stream frames, and the signatures on Agent Cards, grants and usage records. The protocol test vectors (`docs/protocol/validate.py`) check them.
- **The relay.** Mailbox and de-dup, the allowlist, streams, blobs, its limits, and the self-host binary.
- **Grants and admission.** Modes, caps, `grant revoke` as the kill switch, one requester per shared agent or a copy per requester (#425), and Mode 3A between own devices only.
- **Spend caps.** The Mode 2 proxy (capped per-task keys, metering, the zero-retention and deny settings it forces), key expiry and renewal, the wall clock, starter tasks, and the cap across a resubmission tree.
- **Privacy of data in transit and in our own files.** End-to-end encryption, the data directory and its permissions, the key store, our own logs and the log export.
- **Our own lockdown of what we start.** The config the connector writes for the shared agent (the template), the exact-shape lockdown check, the live checks, the refusal of runtime versions nobody reviewed, the Mode 3 sandbox and tunnel, and "zero tool processes on B" in Mode 3A on the pinned runtime releases (proven by the pre-turn checks and the live canary test; no execve-level proof yet, since the optional Linux leg needs a Linux B host, [mode3.md § 7.4](../protocol/mode3.md#74-zero-tool-processes-on-b)).
- **Installers, the updater and signing.** Signed releases, key rotation, update channels and reproducible builds.
- **Our own words.** Product text says what is true, including the limits listed below.

## What we do not test

These are the runtime's, the model's or the provider's behaviour. We write them down as limits or runtime requirements; we do not build checks or workarounds for them.

- **Runtime releases other than the pin.** A newer OpenClaw or Hermes is "not supported yet" until we move the pin (rule 1). We do not review each upstream release as it comes out.
- **The runtime's own security.** We do not audit OpenClaw's or Hermes's code. We control what our template turns on and off, and the lockdown refuses any other shape. What the runtime does inside that shape is the runtime's.
- **Whether a model keeps a secret.** A model can repeat, paraphrase, translate or role-play a shared skill's text. The promise for Modes 1 and 2 is that **the skill files are never handed over; a model may still repeat or paraphrase them**. Batonly does not check or withhold replies (#846 was cut on 1 Dec 2026).
- **Whether a model uses a tool well**, for example whether it calls `skills_read`. Our tool descriptions and workspace text are ours; the model's choices are not.
- **A provider's accounting**, such as OpenRouter's `byok_usage` (#311). Our cap holds without it.
- **Runtime quirks.** When a runtime or model does something we dislike, we add a line to [connector.md](connector.md) or a `connector doctor` warning. We build a workaround only when one of our own written promises would otherwise be false, and first ask whether narrowing the promise is cheaper.
- **Local malware, or a full compromise of A's or B's OS account.** Out of scope, as the [threat model](../security/threat-model.md) says.
- **Sandboxes we do not run, and OS or upstream limits.** Mode 3 runs in a local Microsandbox on A's own machine; there is no cloud sandbox and no Mode 3 on Intel Macs (#21). No Mode 3 on a Linux A yet (no date; it needs a KVM machine, #942). On Windows, no internet access from the sandbox until Microsandbox fixes its upstream bug (#1983) and a Windows run then proves the egress checks, and the laptop must stay plugged in with the lid open (Modern Standby); both are documented limits, not fixed (#20).
- **Other vendors' terms, one by one** (#52). One rule covers every subscription-backed agent instead.

## The four standing rules

1. **Serve pinned, reviewed runtime versions only.** The connector serves the pinned OpenClaw release and the pinned Hermes commit, and refuses others unless B opts in with `allow_unreviewed_runtime_version` ([openclaw-defaults.md](openclaw-defaults.md)). Moving the pin is a deliberate, scheduled task, done with the steps in [Reviewing a new release](openclaw-defaults.md#reviewing-a-new-release). It is not a reaction to npm `latest` or to Hermes's default branch.
2. **No automatic "latest breaks the adapter" chasing.** The `latest` contract legs are informational. A failing newer version means "not supported yet", not a Batonly bug. The weekly job files no issue for a `latest` leg: a failure there shows as a warning on the run, to read when we choose to move the pin; nobody is assigned to fix it. A failing **pinned** leg is ours, and the weekly job still files its issue.
3. **A runtime must pass the published support test suite at a pinned version before Batonly supports it, and passing it is the vendor's job** (or the community's). Today the suite is the runtime contract tests (`crates/batonly-connector/tests/contract_*.rs`, [connector.md § Runtime contract tests](connector.md#runtime-contract-tests)); publishing it as a protocol-level suite comes with the ACP adapter (#40). A runtime, at that version, must:
   1. report a truthful end state (a failed model call is `failed`, not a normal end);
   2. stop a turn on cancel;
   3. let the connector turn off its built-in shell and file tools by config, and keep them off (needed for the shared-agent lockdown and for Mode 3);
   4. take its model endpoint from config, without sending B's own credentials to it;
   5. send permission requests with enough for B to decide (a title or the command);
   6. report which model a session uses;
   7. say when it is ready to run turns.

   A runtime that fails one of these is not supported at that version. We do not write per-runtime code to make up for it. A finding against a runtime is sorted the same way: if it is in our template or lockdown, we fix it; if it is runtime behaviour, we write it down as a runtime requirement or a limit and accept it.
4. **Upstream reports are off by default.** File one only if a runtime bug breaks one of our own guarantees and the upstream fix is cheap. Otherwise the workaround, the narrowed promise or the doc line is the answer, and no session time goes into upstream reports unless the owner asks.

## Built but dormant

Some merged code was built for promises that have since been narrowed. It stays in the code, unwired, and is **dormant, not promised**: no doc or product text may present it as a guarantee, and nobody extends it without a new owner decision.

- **The reply check (#846):** the detector (#862) and A's side (#871); the reason codes `reply_withheld` and `reply_check_unavailable` ([errors.md](../protocol/errors.md)); the `reply_withheld` audit record and the app fields in [ui-contract.md](ui-contract.md). No connector sets any of them.
- **The `latest` contract legs:** they still run in CI, but they are informational (rule 2) and no issue is filed from them.
- **The W4 execve checker (Linux):** merged and kept as an optional exit-gate leg, run when a Linux B host exists; the gate does not wait for it ([mode3.md § 7.4](../protocol/mode3.md#74-zero-tool-processes-on-b)).

## Who to ask

- **Is this ours?** Ask the owner on the issue before building. If the answer changes a written promise, narrow the promise in the same PR and add a row to [mvp-decisions.md](../mvp-decisions.md).
- **Product wording** about these limits goes through the UX study (#386).
- **Changing these rules** needs an owner decision, recorded in mvp-decisions.md, and a PR to this page.
