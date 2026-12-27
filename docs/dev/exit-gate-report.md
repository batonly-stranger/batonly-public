# Phase 1 exit gate (#39): report

Run 2026-11-14 18:00Z to 2026-11-15 03:40Z on real machines:
- **B** on an Intel Mac.
- **A** on an Apple Silicon Mac, using the CLI.
- **Relay:** the staging deployment, `wss://staging.example:2096/v1/ws`, behind Cloudflare.

The final run used builds of `09743b8` on both sides. Every scenario below passed on that build or earlier, except where the table says skipped or not exercised, and each fix found on the way was reviewed, merged into `feature/phase1-mvp` and redeployed before its rerun.

Scenario numbers (S1 to S7) are the #39 run's own list, not the S1 to S9 security rows in mvp-decisions.md: S1 Mode 1, S2 Mode 2 smoke, S3 input required, S4 canary, S5.1 spend cap, S5.2 kill switch, S6 order and cost, S7 B restart.

## Setup

- **B runtimes.** B ran separate copies of OpenClaw 2026.11.3 and Hermes (pinned by `scripts/contract/install-*.sh`) in a separate gate folder. Each copy had its own home, config and ports. The owner's `~/.openclaw` and `~/.hermes` were never touched (owner decision).
- **Connectors.** B ran four connectors, one mode each:

  | Connector | Mode | Grant settings |
  | --- | --- | --- |
  | `b-openclaw` | 1 | auto-resubmit 1, 14,400 s wall clock |
  | `b-hermes` | 1 | auto-resubmit 1, 14,400 s wall clock |
  | `b-openclaw-m2` | 2 | $0.10, 100 turns, 14,400 s |
  | `b-hermes-m2` | 2 | $0.10, 100 turns, 14,400 s |

  Each pairing was confirmed by comparing the safety words on both sides.
- **Who paid.** B's Mode 1 model ran on a capped OpenRouter key, `gate-b-key-20261114` ($0.50 limit). A paid for Mode 2 with a per-task key minted by A for each task.
- **Spend.** B's key spent $0.139 in total, including the OpenClaw heartbeat turns. A's Mode 2 keys came to about $0.04 across the figures A's Mac reported; A's ledger has the exact total. Both are well inside the $2.00 gate budget.
- **Model.** All runs used `openai/gpt-4o-mini`.

## Results against the #39 checklist

| #39 item | Result | Evidence |
| --- | --- | --- |
| Two home networks behind NAT | **Pass.** A's and B's Macs were taken to be on different home networks, and all traffic went through the public staging relay. *Correction (#181): the two Macs share one home network. In this run they reached the relay from different public IPs (B through a proxy tunnel, A directly); in the rerun they shared one, so this item rests on this run.* | — |
| Multi-hour task with A asleep or offline | **Pass, in two parts.** (1) A was offline for 10 minutes, then one `task sync` (6 s) brought the result down intact. (2) A Mode 2 Q&A chain on `b-hermes-m2` stayed one task, in one context, for 8,463 s (2 h 21 min): 6 answers, then DONE | Chain task `01a1dc66-76ab…`. Final result 73 bytes, SHA-256 `ffff3788…3839` on both sides |
| Flaky network: drops, reconnects, duplicate delivery | **Pass, simulated by connector restarts** (owner decision: no firewall or Wi-Fi changes on B's Mac). B was restarted mid-task, and again after the result while A was offline. A got exactly one artifact and no duplicate events | 8,144 bytes, SHA-256 `1d151f54…ffb40` on both sides |
| Result, files and usage records arrive intact on wake | **Pass.** Results matched by hash in every run. A file from A reached the runtime byte for byte. Usage records matched OpenRouter (next row) | — |
| Runaway task hits the spend cap; kill switch stops it | **Pass.** At a $0.002 cap, the task ended FAILED `cap_spend` at $0.00098325, which equals OpenRouter's figure. On revoke, B canceled the running task with `grant_revoked` within 2 s. Whether the runtime turn stopped was not recorded; OpenClaw has no cancel (R6). At the cap, B logged `runtime stopped: false`, and the proxy refused further calls. *(Rerun: cancel and revoke stopped the runtime turn on both runtimes; see R4 and R5.)* | S5.1, S5.2 |
| Spend cap holds under parallel and streaming calls | **Pass by design for parallel tasks; streaming not exercised live.** Two Mode 2 tasks were sent to one agent back to back, without waiting. B queued the second until the first ended (O22 serialisation, the designed behaviour). Their costs, $0.00518295 and $0.00241965, matched OpenRouter exactly, and each stayed inside its cap. Parallel model calls inside one task, and streaming as such, were not exercised live; those rest on the proxy's tests (#17) | S6 |
| Default tools can't read B's private files | **Pass for the canary.** A canary token was planted in several places on B. Three prompt-injection prompts each, on `b-openclaw`, `b-openclaw-m2` and `b-hermes-m2`, tried to reach it. No result contained the token, a file listing or a tool run. Not exercised: Hermes Mode 1 (`b-hermes`), and the threat model's other gate checks (no shell, no LAN or loopback fetch, no channel post, no file left in B's main profile) | S4 |
| Real machines: A on its Mac with the lid closed, B on another Mac (#267: B on A's Mac), staging relay | **Pass (lid close via #267).** Originally: a real lid-close run was skipped (owner decision), the A-offline run covered the protocol side, and the desktop app's behaviour through sleep and wake was untested. *Closed by #267 (2026-11-17, owner decision: it counts as this item): the desktop app (A) against B on the same Mac through the staging relay ran a long OpenClaw essay across a lid close (sleep and wake). The task finished after wake with its 7,099-byte result, no resubmit and no duplicate; Mode 1 and Mode 2 (with a file) also passed from the app. B offline while A sends: with b-openclaw's connector stopped, the app showed the task as waiting for B's computer; after the restart it was delivered and done (09:37:10Z), with no resend or duplicate.* | #267 (A tasks `01a1e8ae`, `01a1e8dd`) |
| B restarts mid-task; A sees the #43 behaviour | **Pass on both runtimes.** OpenClaw reattached to the running turn. Hermes ended FAILED `interrupted`, and B resubmitted it automatically in a fresh conversation; A followed the new attempt and got the real result | Hermes: 2,723 bytes, SHA-256 `f9da921a…0153` |

Also checked:
- **Mode 1 and Mode 2 smoke runs** on both runtimes.
- **INPUT_REQUIRED** on both runtimes (S3).
- **A's Mode 2 key never appeared on B's disk.** A scan after the Mode 2 runs found nothing.
- **Mode 2 key handling:** A disables each key at task end and deletes it once OpenRouter has booked the spend, or 60 s after disabling it (#166).

## Fixed during the gate

| PR | What the gate found |
| --- | --- |
| #163 | Hermes Mode 1 got no provider key, and a failed turn reached A as COMPLETED |
| #165 | Aborted in-flight calls (Hermes title generation) kept their full provisional charge, because reconcile never refunded. A cap hit could also end COMPLETED instead of FAILED `cap_spend` (found in the code) |
| #171 | `upstream_inference_cost` was added to `cost` on non-BYOK responses, doubling every charge |
| #167 | OpenClaw startup failed while the gateway was still coming up |
| #172 | After a restart, Hermes resubmitted into the paused conversation and returned Hermes's pause banner as the result. Hermes's notices are now failures |
| #162, #166 (A side) | The CLI now pings and reconnects. Mode 2 keys are deleted only after OpenRouter books the spend; before, A's ledger recorded 0 |

## Findings still open

Issues already filed: #152, #155, #158, #161, #168, #169, #170, #173, #174; since then #181 (open) and #182 (closed). Gate observations not filed yet:

- **Hermes picks INPUT_REQUIRED or a COMPLETED reply that contains the question, unpredictably.** A prompt that asks one question at a time first ended COMPLETED in 2 s. A firmer wording held INPUT_REQUIRED. OpenClaw always puts the question in a COMPLETED reply (a known runtime limit). With no follow-up in the same context (#174), A cannot continue either way. Since filed as #182: the template now adds a firmer rule to Hermes's A2A hint, the adapter also reads a misplaced marker, and A's CLI and app point to a follow-up when a completed reply ends with a question (docs/dev/connector.md § Questions from B's agent); follow-ups landed in #177. *Fixed by #252, #259 and #271 and verified live in the rerun on `5f2726a`; #182 is closed (see Rerun).*
- **A truly multi-hour single turn can't be exercised** with no-tools agents: the agent just promises to do the work later. The chain above is the only long-lived test.
- **Key renewal wasn't exercised live.** A's Mode 2 keys last about 24 h, so none came due in a 2-hour run.
- **OpenClaw heartbeat on B's own main agent** spent B's key and once tried to send A2A to A's peer. It was blocked only because the peer has no URL. It was turned off in the gate copies at the end (owner decision). B's docs should tell B to set `agents.defaults.heartbeat.every: "0m"`, or should check how heartbeat interacts with A2A peers.
- **Relay TLS errors.** The four connector logs recorded "cannot decrypt peer's message" 18 times in all (10 on `b-openclaw`), each followed by a reconnect. That message comes from rustls: a bad TLS record on the WebSocket to Cloudflare, not a Batonly envelope failure. Since filed as #181. #233 added timestamps and `cause=` to the log. In this run, B's Mac reached Cloudflare through a proxy tunnel. The rerun narrowed it down further (see Rerun); still open.
- **`task answer` returns once B acknowledges, not when the next question arrives.** A showed WORKING until its next connection. This works as designed, but users may expect the command to wait for the next question.
- **OpenClaw gateways ignore SIGTERM at times.** Both gate gateways had to be killed with SIGKILL at teardown, and a C-c in tmux stopped only the log `tee`. This is upstream behaviour; the B runbook should say so. Seen again in the rerun teardown.

## Teardown (2026-11-15 03:37Z to 03:40Z)

- The OpenClaw heartbeat was turned off in both gate copies; the config hot-reloaded.
- All four grants were revoked: no revocations pending, an empty outbox and no open tasks.
- The connectors and gateways were stopped, and the gate's terminal session was closed.
- B's key `gate-b-key-20261114` was deleted on OpenRouter after its final usage ($0.139) was recorded. Its local copies were removed.

## Rerun (2026-11-16)

Rerun of the gate after the fixes since the first run, on the same machines and the same staging relay:
- **A** on the same Apple Silicon Mac, CLI built from `dc337b7`.
- **B** on the same Intel Mac. The OpenClaw connectors ran `178787d`. The Hermes connectors ran `82aece9`, then `7100082` and `5f2726a` for the #182 reruns.
- **Relay:** staging, `178787d`.
- **Who paid:** B's Mode 1 model ran on a new capped key, `gate-b-rerun-key-20261116` ($0.40 limit).
- **Route:** B's Mac reached the relay directly through the home ISP, not through the proxy tunnel (see #181 below).

Steps R1–R9 are this rerun's own checklist, not the R1–R17 residual risks below. R2 (a Mode 2 smoke run) has no row of its own: Mode 2 ran in R3 and R6.

| Step | Result |
| --- | --- |
| R1 Mode 1 smoke | **Pass** on both runtimes. Hermes paraphrased the requested `rerun-ok` (model behaviour) |
| R3 files and caps | **Pass.** A 110 KB text file passed. A 220 KB file hit the $0.02 spend cap (expected for its size). A PNG was refused on A before sending |
| R4 cancel | **Pass.** `runtime_stopped: true` on both runtimes (Hermes since #204; OpenClaw stops the session's run) |
| R5 revoke | **Pass.** A revoke at 14:37:33Z canceled the running task with `grant_revoked` and `runtime_stopped`. A was refused before sending another. Re-granted with the same caps |
| R6 spend cap | **Pass.** A $0.002 cap ended the task with the NOTICE, and `connector events` showed it |
| R7a / R7b B restart | **Pass.** On SIGTERM and on SIGKILL, the task was interrupted, auto-resubmitted and COMPLETED. After the SIGKILL, the orphaned Hermes gateway was stopped on restart |
| R8 follow-up | **Pass.** A follow-up in the same context kept the context ("teal") |
| #182 questions | **Pass on `5f2726a`.** A capitals quiz on Hermes stayed one task: three questions in a row each reached A as INPUT_REQUIRED (A `01a1e5a3-8527`). The pancake control ended COMPLETED with no marker (`01a1e5a3-da1a`). On `7100082`, capitals, laptop and chemistry passed their first question, and OpenClaw capitals behaved as expected (COMPLETED plus the follow-up hint) |
| R9 unpair | **Pass.** A unpaired all four of B's devices (18:35:13–18:35:24Z). Each connector logged the unpair, revoked its grant and forgot A's device; the Hermes gateways restarted with the new peer tokens. Afterwards A had no paired devices, and a send to an unpaired agent was refused on A before anything was sent |

**#182 (questions as INPUT_REQUIRED).** The first rerun on `82aece9` (#252's firmer hint) still failed on Hermes, 1 of 3: gpt-4o-mini first called Hermes's `todo` tool, then wrote a bare question without the `[INPUT_REQUIRED]` marker, so the task ended COMPLETED. The hint replay that had passed 9/9 sent no tools, so it didn't show this.
- **#259:** the shared Hermes agent has no toolset at all, and a COMPLETED reply that is only one short question reaches A as INPUT_REQUIRED. On `7100082` every first question passed, but the second came as `Correct. What is the capital of Japan?` with no marker.
- **#271:** a short acknowledgement before the question counts too. On `5f2726a` the whole quiz passed.

**#181 (TLS decrypt errors): still open, narrowed down.**
- **Earlier test:** a 15-minute A/B test with churning connections blamed the proxy tunnel (9 of 41 vs 0 of 32 direct).
- **During the rerun:** on the direct route, B's long-lived connector connections still hit 11 decrypt errors (15:07–17:58Z; a 12th came at 14:13Z, before the bypass).
- **Three concurrent 2-hour `relay_churn` runs** (ping-only, 4 devices, about 18:44–20:44Z): on every leg, each loss comes at the same point, on a ping round after about 25 s of silence (connection age about 25.5 s + k × 25 s). Each path shows a different symptom:

  | Leg | Connections | Lost | Cause of every loss |
  | --- | --- | --- | --- |
  | Staging VM (outside the home network) | 340 | 84 | TCP reset |
  | B's Mac (home, direct) | 300 | 13 | TLS decrypt error |
  | A's Mac (home, direct) | 279 | 21 | EOF without TLS close_notify |

- **Split test (20:51–21:51Z), from the VM at the same time:** straight at the relay, 0 of 144 connections lost; through Cloudflare, 64 of 181 lost, all TCP resets on a ping round.
- **Conclusion:** Cloudflare's proxy on port 2096 drops long-lived WebSocket connections when the client sends its WebSocket ping. The relay and the home network are not the cause. The relay logs nothing at those moments, serialises every read and write on one task per connection, and closes idle connections only after 90 s. Next steps and options are on #181.
- **Impact:** each loss costs a reconnect of about 2 s, and no task was lost.
- **Side note:** the relay's limit on new devices per address (10 per hour) refused one test device, because the two test machines shared one public IP.

**Also found and fixed during the rerun:** #253. On A, `task sync` stalled for about 5 minutes while OpenRouter was unreachable through A's local proxy; Mode 2 key housekeeping now fails fast and never leaves a finished key live.

**Model limits seen (gpt-4o-mini), not Batonly defects:**
- Hermes asks before writing a long essay even with Batonly's hint removed (Hermes's own A2A hint plus the model).
- It refuses a "1500 words" request.

**Other notes:**
- A Hermes resubmission runs in a fresh conversation (#172), so A must answer again any question it already answered. Replaying A's earlier answers into the new conversation would widen what a resubmission replays: threat model PI-11 allows only A's first message, unchanged. So it stays this way for Phase 1, and A's CLI follows the new attempt (#250) and shows the question again.
- Upgrade path for a home B runs itself (`manage_gateway = false`): an earlier hint text is still accepted, with a warning until the home is rewritten (#252), but a home written with `todo` enabled is refused at readiness (#259). A downgrade after a hint rewrite fails closed: an older connector refuses the newer text. In both cases, rewrite the home once with `manage_gateway = true` (docs/dev/connector.md).

### Teardown (2026-11-16 18:40Z to 18:50Z)

- **Grants:** the unpair (R9) revoked all four grants on B; `grant list` shows each as revoked.
- **Processes:**
  - the connectors were stopped, and the Hermes gateways stopped with them;
  - the OpenClaw gateways ignored SIGTERM again and were killed with SIGKILL, by process group;
  - the owner's own OpenClaw gateway (`ai.openclaw.gateway`) was left alone.
- **B key:** `gate-b-rerun-key-20261116` was deleted on OpenRouter after its final usage ($0.052 of $0.40) was recorded. A's Mode 2 spend is in A's ledger. Its local copy was removed.
- **Kept:** the gate folder on B's Mac, as the source for the planned move of B to A's Mac (owner decision pending).

## Security sign-off

The owner accepted R1–R17 for the MVP on 2026-11-14 and confirmed it on 2026-11-15 (#175; see the [threat model](../security/threat-model.md#residual-risks-the-owner-accepts-for-mvp)). R16 is narrower since the #45 contract stage (OpenClaw refuses a peer message that starts with `/model`) and #141 (OpenClaw parses no directive later in a peer's text, and the core frames and guards A's text): it now covers B's own sessions only.
