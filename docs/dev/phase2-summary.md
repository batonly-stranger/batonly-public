# Phase 2 completion report (draft)

Draft by batonly-j, 4 Dec 2026, from the phase tip `6cbe9dfb` (merge of #1036, 4 Dec 2026 12:31Z); nothing here is a decision until the owner has read it.

Sources are the repository at that tip and GitHub (issues, PRs, Actions runs) read on 4 Dec 2026 around 14:30Z. Nothing was built or run for this page. "No evidence found" means the row's claim could not be backed by an issue, PR, test or doc.

## 1. Summary

Phase 2 adds Mode 3A: B's agent still thinks on B's machine, but every tool it runs goes to a Microsandbox on A's own machine through the relay's stream endpoint and a connector-owned SSH client, so B runs no tool process for the task (epic #362, [mode3.md](../protocol/mode3.md)). Mode 3A is limited to a person's own devices; Mode 3 between different people (3B) comes later (#54 closing comment, mode3.md § 14.5). Around it the phase hardened Modes 1 and 2 (a spend cap on B's own key, #284; a forced zero-retention setting on A's Mode 2 keys, #524), pairing and identity (A's and B's own device-key rotation, #220 and #279), grants (#391, #392, #444, #409), the connector's control API for the desktop app (#387, mostly merged), one agent copy per requester (#425, built, last batch not yet merged), and the private-beta release path (beta channel, feedback, download page, #404; signing-key rotation, #263). On 1 Dec the owner narrowed the scope to Batonly's own guarantees ([scope.md](scope.md)) and cut five issues of this milestone.

Milestone "Phase 2: Compute offload" (number 3) holds 94 issues: 78 closed as done, 5 closed as not planned, 11 open. The tip `6cbe9dfb` has a CI run queued (47335003987); the last finished run on the branch, at `f4e52b70`, is green (47322073575: 15 jobs passed, 2 skipped). The newest merged PR, #1036, passed every check it ran.

## 2. What shipped, by area

The PR column lists the merged PRs (all into `feature/phase2-compute-offload`) that the issue's closing comments name. They were matched against the merged-PR list, not re-read diff by diff. Three closed issues (#320, #321, #322) are parents that were split into single issues on 18 Nov; they have no PR of their own.

### Mode 3 sandbox and tunnel (6)

| Issue | What | Closing PRs / evidence |
| --- | --- | --- |
| #22 | SSH tool tunnel through the relay; Mode 3A implemented and run live 26-27 Nov | #369, #370, #375, #378, #380, #384, #402, #410, #412, #420, #432, #451, #457, #469, #481, #504, #506; stale doc text fixed in #909; hand close workshop issue 22, comment 7298087107 |
| #54 | What B's agent exposes to and accepts from A's sandbox (3A part; the rest moves to 3B) | #370, #378, #480, #688; test `real_hermes_attempt_against_a_hostile_sandbox` (connector `tests/mode3_hermes_home.rs`); workshop issue 54, comment 7209376526 |
| #454 | Hermes Mode 3 wiring prerequisites from the attempt-home hardening | #720, #730, #746 |
| #588 | OpenClaw slots: an exact skills list per slot entry | #688 |
| #590 | Hermes Mode 3 follow-ups (CI path filter, first-start retry, key-copy check) | #591, #691, #730 |
| #802 | A's key renewal and expiry timers cover a Mode 3 task | #937; test `a_held_mode3_attempt_begins_once_its_key_is_renewed` |

### Mode 1/2 spend and privacy (13)

| Issue | What | Closing PRs / evidence |
| --- | --- | --- |
| #284 | Mode 1: a per-task spend cap on B's own model key, via the local proxy | #622, #639; tests in `crates/batonly-proxy/tests/mode1.rs` |
| #524 | Mode 2: the proxy forces zero retention and deny on the asker's OpenRouter account | #537 |
| #525 | Connector warns when B's runtime uses a personal subscription login | #539 |
| #613 | Mode 2: key requests for unknown tasks are pruned when there is no provider (finding M2-08 follow-up) | #620 |
| #625 | Mode 2: the first key's budget counts the other resubmissions of the task | #743, #800, #805 |
| #811 | Mode 2: an undecodable task record is skipped when the tree is counted | #934 |
| #519 | Finding M2-06 follow-up | #663, #667 |
| #364 | Flaky proxy reconciliation test fixed | #498 |
| #347 | `CredentialProvider::usage` checks the `batonly-` key-name prefix | #607 |
| #348 | Proxy: `seq` uses `saturating_add` | #609 |
| #349 | Proxy: `ceiling_f64` no longer falls back to `f64::MAX` | #609 |
| #352 | A no longer stores a cap as 0.4999… where B has 0.5 | #804 |
| #359 | Fake runtime and the OpenRouter URL override limited to debug builds | #804, #809, #815; CI job "release profile refuses the fake runtime" |

### Pairing, identity and key rotation (15)

| Issue | What | Closing PRs / evidence |
| --- | --- | --- |
| #220 | A rotates its own device key (`batonly identity rotate`) | #617, #649, #656, #682, #712, #713, #772 |
| #958 | #279 A-side follow-ups (allowlist of a pinned peer's old key, settle note, unverified-key grant notice) | #973 |
| #446 | Connector resends after a peer's key change; announces a CLI-rotated key | #681 |
| #390 | B-side unpair, and a command for a safety-code mismatch after rotation | #626 |
| #329 | Pairing cleanup calls get a timeout | #581 |
| #330 | `pair.decline` sent to queued joiners on cancel or timeout | #462, #471 |
| #331 | A joiner can decline or cancel before the inviter accepts | #581 |
| #332 | `link_deadline` = min(expiry, relay token expiry) | #581 |
| #333 | Split-brain after an inviter persist failure | #816, #817 |
| #334 | `set_permissions` on an existing `peers/` folder | #579, #615 |
| #335 | `parse_relay_url` treats `?`/`#` the same for ws and wss | #581 |
| #585 | Relay calls in the pairing session loop are bounded and cancellable | #581, #806, #817, #836 |
| #521 | Windows: removing a peer no longer fails while the peer file is open | #546 |
| #572 | Connector: a per-peer byte budget for drawn payloads | #587, #666 |
| #320 | Parent of #329 to #335 (split 18 Nov) | no PR (parent) |

### Grants, connector commands and the control API (12)

| Issue | What | Closing PRs / evidence |
| --- | --- | --- |
| #391 | `connector init` no longer shares everything on auto by default | #430 |
| #392 | Re-issuing a grant no longer widens fields B did not mention | #430 |
| #398 | Grants listed by the person's name, not device ID | #430 |
| #444 | A plain-chat setting separate from `default_skill_policy` | #598, #616, #624, #627 |
| #409 | An expired grant frees the agent (one-requester rule) | #900, #979, #982; tests `an_expired_grant_frees_the_agent_and_the_next_requester_starts_clean` (`daemon_e2e.rs`), `an_expired_grant_releases_its_copy_without_cleaning_a_shared_agent` (`copies_e2e.rs`) |
| #399 | Connector errors and refusals as stable codes | #889, #893, #898, #938, #976, #985, #988, #1001, #1002, #1014, #1031 |
| #336 | B-side single-task cancel (`batonly connector stop <task>`) | #415 |
| #289 | Cancels and revokes no longer wait behind slow inbox/command work | #834, #849, #877, #896, #899, #913, #917, #918, #965, #996; the closer notes "not re-verified" (workshop issue 289, comment 7402955455) |
| #394 | `connector init` writes an OpenClaw config that starts | #421 |
| #396 | Desktop app and connector no longer clash on the default data folder | #833, #835 |
| #561 | "Erase my relay data" in the app, CLI and connector | #582, #592, #719 |
| #321 | Parent of #336, #337 (split 18 Nov) | no PR (parent) |

### Runtimes and connector internals (21)

| Issue | What | Closing PRs / evidence |
| --- | --- | --- |
| #427 | Shared skills load in Modes 1/2 on both runtimes (was a launch blocker) | #594 |
| #449 | OpenClaw: a second task in one conversation reaches a final state | #549 |
| #438 | Hermes self-run gateway: full fix for finding HM-01 | #511 |
| #573 | Hermes on Windows: port-rule follow-ups | #611 |
| #575 | A runner clock step no longer reads as a new Hermes gateway | #583 |
| #358 | `batonly-shared/` and its Hermes folder made 0700 | #607 |
| #338 | Housekeeping no longer lists task states by hand | #778 |
| #340 | A's upload record written inside the send transaction | #778 |
| #342 | `RelayBlobs::put` clock | #778 |
| #343 | `seq` de-dup re-verified | #778, #807 |
| #345 | Connector installs a tracing subscriber | #778 |
| #350 | `reconciling` flag gets a drop guard | #778 |
| #353 | `key_wait_timers` checks `installing` inside the closure | #778 |
| #354 | `SubmitOutcomeUnknown` interrupt wording | #807 |
| #513 | Finding CN-08 follow-up | #661, #667 |
| #514 | Finding CN-09 follow-up | #661, #667 |
| #515 | Finding CN-15 follow-up | #661, #667, #668 |
| #516 | Finding OC-06 follow-up | #663, #667 |
| #517 | Finding OC-07 follow-up | #663, #667, #669 |
| #518 | Finding HM-07 follow-up | #664, #667 |
| #322 | Parent of #338 to #359 (split 18 Nov) | no PR (parent) |

### Desktop app (4)

| Issue | What | Closing PRs / evidence |
| --- | --- | --- |
| #434 | Task buttons driven by the backend's `actions`/`why_not` | #441, #551 |
| #417 | A housekeeping renewal during a management-key save cannot mint with the old key | #718 |
| #634 | Store fields checked, card names capped and cleaned (AD-02, AD-03 client parts) | #717 |
| #721 | AD-03 client leftovers | #741 |

### Releases and updater (2)

| Issue | What | Closing PRs / evidence |
| --- | --- | --- |
| #207 | A signing time in the trusted comment (limits replay of an old manifest) | #854, #867, #874, #890, #909 |
| #263 | Emergency rotation of the release signing key (CLI and desktop) | #854, #867, #874, #961, #969 |

### CI and tests (4)

| Issue | What | Closing PRs / evidence |
| --- | --- | --- |
| #726 | Remaining unguarded signal sites in tests, CLI and the tunnel server | #733 |
| #357 | A `create_new` test that passed trivially | #807 |
| #355 | `SubmitOutcomeUnknown` covered beyond a unit test | #807 |
| #351 | A restart race test no longer relies on a 100 ms sleep | #778 |

### Docs and legal (1)

| Issue | What | Closing PRs / evidence |
| --- | --- | --- |
| #337 | grant.md and task-lifecycle.md no longer describe a B tray that does not exist | #415 |

No legal issue is in this milestone. The legal texts (privacy, beta terms) were handled outside it; no evidence found in the milestone.

## 3. What was cut or deferred, and why

| Item | Decision | Who decided (link) | Reason | Risk stated |
| --- | --- | --- | --- | --- |
| Scope rule: test only our own guarantees; stop chasing OpenClaw/Hermes product issues | Adopted | Owner, 1 Dec, via batonly1 (#597 (workshop issue 597, comment 7316780913)); [scope.md](scope.md) | Batonly is the conduit, not the runtimes' reviewer | Narrowed promises, listed in scope.md |
| #846 reply check (with #845, #873, #632) | Cut, not planned | Owner, 1 Dec (#424 (workshop issue 424, comment 7316848328)) | Claim narrowed: "the skill files are never handed over; a model may still repeat or paraphrase them" | A model may repeat skill text; detector #862/#871 stays dormant (scope.md § Built but dormant) |
| #282 shared-agent tool review (S1) | Cut, not planned | Owner, 1 Dec (workshop issue 282, comment 7319707129) | Web and vision stay off as a product rule (#910); re-check-on-change (#911) closed unmerged | A runtime changed under a running connector is noticed at the next check, not at once; pinned-version rule makes it low |
| #311 OpenRouter `byok_usage` spike | Cut, not planned | Owner, 1 Dec (workshop issue 311, comment 7316831108) | Our cap does not depend on the provider's accounting | No overspend; a BYOK user's finished key may stay disabled up to 5 min |
| #599 Hermes port gate on an async worker | Cut, not planned | Owner, 1 Dec (workshop issue 599, comment 7316832890) | Performance refactor with no symptom (4 ms median, #897) | Reopen on a measured Windows stall |
| #801 Mode 3 grant maximum resources | Cut; "required before Mode 3B" | Owner, 1 Dec (#597 7316780913); state workshop issue 801, comment 7316855757 | 3A is own devices only | Branch parked unpushed on the test machine |
| #803 Mode 3 teardown when B's connector stops | Cut | Owner, 1 Dec (#597 7316780913); state workshop issue 803, comment 7316857283 | Scope decision of 1 Dec; no separate reason found on the issue | No risk line found on the issue; branch kept unpushed |
| #20 trim: Linux A leg, Modern Standby keep-awake, Windows egress | Cut or documented as limits | Owner, 1 Dec (workshop issue 20, comment 7316841408) | Needs a KVM host; OS limit; upstream Microsandbox bug | No egress on Windows; laptop must stay plugged in, lid open |
| #942 Mode 3 Linux backend | Cut from Phase 2 | batonly1, 4 Dec (workshop issue 942, comment 7411824606) | No KVM machine; not needed for the private beta | No Mode 3 on Linux A |
| #362 trim: `latest` legs and per-release contract re-run out of the exit gate; W4 Linux execve leg optional | Trimmed | Owner, 1 Dec (workshop issue 362, comment 7316847331) | Pinned runtimes only | No execve-level proof yet (scope.md) |
| #264 trim: Windows repro check in CI, Linux aarch64 | Cut or moved | Owner, 1 Dec (workshop issue 264, comment 7316843675) | Waits for the public release; nobody asked for aarch64 | No risk line found on the issue |
| #395 trim: macOS Computer Name override | Cut; doctor warning and a doc line instead | Owner, 1 Dec (workshop issue 395, comment 7316893928) | Would work around OpenClaw internals | The computer name can reach A's agent on macOS |
| #424 trim: output check and related | Cut; flag and wording stay | Owner, 1 Dec (7316848328) | As #846 | As #846 |
| #360 open boxes | Trimmed to a read-first note | Owner, 1 Dec (workshop issue 360, comment 7316846374) | Process note, not work | None |
| #21 E2B / cloud sandbox, CubeSandbox | Deferred; not planned since 1 Dec | Owner, 20 Nov (#360 (workshop issue 360, comment 7017044223)) | Cloud backend out of the exit gate | No Mode 3 on Intel Macs |
| #23 remote-exec MCP shim | Moved to Phase 3 | Owner, 20 Nov (same comment) | Not needed for Mode 3A | No evidence found of a stated risk |
| #327 licences and CLA; #323 docs scrub | Cut from Phase 2, to the first public release | batonly1, 4 Dec (workshop issue 327, comment 7411833540, workshop issue 323, comment 7411836047) | Public-release work | Commit-author email history waits for the public flip (#989 7413688391) |
| #406 access request; #987 | Post-launch | #406: owner, 2 Dec, per batonly-k (#989 (workshop issue 989, comment 7414058764)); #987: cut proposal (#989 (workshop issue 989, comment 7413918260)) | New protocol message needed | No safety or money effect (as stated) |
| #968 bundle the CLI with the desktop app | CUT PROPOSAL, not decided | batonly-j, 4 Dec (#989 (workshop issue 989, comment 7413921555)) | #1039 covers the service from the app | App-only users fetch the CLI from the release archive |
| #786 keyed context tombstone and the rest | Cut | Owner, 1-2 Dec, as quoted on #425 (workshop issue 425, comment 7367952363) | No evidence found of the owner's own comment here | No evidence found |

## 4. Still open in the milestone, and the plan

| Issue | Why open | Plan (newest comment) |
| --- | --- | --- |
| #20 Microsandbox backend | Windows live runs on the Windows test machine: W2 done (6 of 7), W3 and W4 not run; W4 needs the owner's yes to copy two helper scripts | workshop issue 20, comment 7402907518; R4 cleanup has a close proposal (workshop issue 20, comment 7400917290) and also rides in open PR #1041 |
| #264 release builds | `.dmg` stapling merged (#995) but never run: needs Apple certificates | Close proposal as implemented (workshop issue 264, comment 7413502037) |
| #279 B rotates its own key | PR 4a merged as #1035; live runs 1, 3, 4, 5 PASS on `1dfb4b91` | Run 2: no evidence found; the 7-day notice was not run; finding (1) no doctor warning for the excluded state (workshop issue 279, comment 7411408275) |
| #360 setup note | Kept open on purpose until the phase PR opens | Owner, 1 Dec (7316846374) |
| #362 epic | Exit gate on the 26-27 Nov live evidence; § 7.4 is already pinned-only in mode3.md | Three checklist items look ready to tick (workshop issue 362, comment 7404493118); open references #20, #279, #290, #291, #404 |
| #387 control API | H1+H2 config ops in review; G3 desktop service is PR #1039 (2 blocking review items) | Close after H1+H2 and G3 merge; file G2, G4, G5, G6 as follow-ups; G7 stays under #20 (workshop issue 387, comment 7413145005) |
| #395 data-folder privacy | Alias (#904) and doctor row are on the tip | Close proposal (workshop issue 395, comment 7402562175) |
| #404 private beta channel | Built (#508, #999); the rest is owner steps | Close proposal; move owner steps to their own issue (workshop issue 404, comment 7400282941) |
| #405 who pays, per grant | Folded into #425 | Close by hand when PR #1034 (batch 11b) merges (workshop issue 405, comment 7414330821) |
| #424 skill extraction | Desktop shows `extraction_flag`; the owner's close condition is met | Close proposal (workshop issue 424, comment 7402563180) |
| #425 agent copy per requester | J1, J2, J3 (6 of 6 at `4793a50e`, PR #1040) and J4 green; J5 partial | Close by hand when #1034 merges (workshop issue 425, comment 7414329501) |

Open PRs into the phase branch at the time of writing: #1045, #1043, #1042, #1041, #1040, #1039, #1038, #1037, #1034, #1024, and #494 (marked "do not merge until the flip").

## 5. What waits on the owner

The full list is [beta.md § What waits on the owner](beta.md#what-waits-on-the-owner). In short:

- **Before the first beta tag:** the Apple Developer account, Developer ID certificate and App Store Connect key as `release` secrets; the first release run as the notarization test (#264); bringing the release tooling to `main` through `develop`; cutting `release/beta` and tagging; protecting the `beta` tag and branch; the download page's host and the invite list (#404). Windows signing (#262) blocks the public release, not the beta.
- **Live runs that need a yes:** the Mode 3A Windows leg on the Windows test machine (spend and a time window), and the exit gate run (#362).
- **Decisions held:** residuals S10, S11, S12 in [mvp-decisions.md](../mvp-decisions.md); opening the hosted relay beyond invited users (S5).

Added from GitHub, not in beta.md:

- W4 on the Windows test machine needs an explicit yes to copy two helper scripts (#20 7402907518).
- Whether to merge or park #861 was put to the owner on 1 Dec (#362 7316847331); #861 is now closed. No evidence found of the owner's answer.
- The close proposals on #264, #395, #404, #424 and #968 are for batonly1 to decide, per their comments; none asks the owner directly.
- Deleting `feature/phase1-mvp` is "one command for Sam" (#360 7316846374).

## 6. Test and CI evidence

### CI jobs

`ci.yml` jobs on the newest merged PR (#1036, run 47328343363): fmt, changes, cargo-deny, protocol-spec, release scripts (channels), blob store vs S3 (versitygw), relay server stays out of the apps, release profile refuses the fake runtime, desktop UI, clippy + test (ubuntu-latest), clippy + test (windows-latest), clippy + test (macos-arm64), merge gate: all pass. sandbox (msb live), sandbox (msb live, windows) and Mode 3 orchestration (msb live) were skipped (they run only on sandbox changes, `changes` job).

Last 20 CI runs on the phase branch: 1 success (`f4e52b70`), 1 failure (`686de135`: ubuntu leg, `a_stale_pair_remove_after_pairing_again_while_b_runs_is_ignored`, the flake that #1036 addresses), 1 queued (tip), the rest cancelled by newer pushes. `windows-cache.yml` runs were skipped.

`runtime-contract.yml` legs (openclaw/hermes × pinned/latest, hermes pinned on Windows, report breakage): the newest finished run (47335711788, PR branch of #1040) passed openclaw pinned and latest and hermes pinned; Windows was skipped. Other workflows: `advisories.yml`, `release.yml`, `publish-update.yml`, the staging relay's workflow, `staging-smoke.yml`, `staging-uptime.yml` (not checked here).

Test counts were not taken here (no builds allowed).

### Tests that guard the main guarantees

| Guarantee | Tests (file) | Job |
| --- | --- | --- |
| Mode 3: tools only in A's sandbox | `the_orchestrator_runs_real_sandboxes_end_to_end` (`crates/batonly-client/tests/mode3_orchestration_live.rs`); `ssh_through_the_relay_and_the_tunnel_end_into_msb` (`mode3_tunnel_end_live.rs`); `real_hermes_attempt_against_a_hostile_sandbox` (`crates/batonly-connector/tests/mode3_hermes_home.rs`); `a_hostile_config_file_cannot_change_the_security_options` (`mode3_ssh_config.rs`) | Mode 3 orchestration (msb live); clippy + test |
| Sandbox lifecycle, egress, SSH forwarding refused | `lifecycle_egress_and_files`, `egress_reaches_public_addresses_only`, `ssh_serve_refuses_every_kind_of_forwarding` and others (`crates/batonly-sandbox/tests/msb_live.rs`) | sandbox (msb live), sandbox (msb live, windows) |
| Zero tool processes on B | Pre-turn checks plus the live canary run (the Mode 3A live test note, not published, 26-27 Nov); W4 execve checker (#868) is optional and unrun (no Linux host) | Live, by hand |
| Spend caps | `parallel_requests_queue_and_never_overspend`, `upstream_ignoring_max_tokens_overspends_by_at_most_one_request` (`crates/batonly-proxy/tests/proxy.rs`); `a_mode1_task_stops_at_its_spend_cap_on_bs_key` (`mode1.rs`); `crates/batonly-connector/tests/mode2_e2e.rs` | clippy + test |
| Grants and admission | `an_expired_grant_frees_the_agent_and_the_next_requester_starts_clean` (`daemon_e2e.rs`); `copies_e2e.rs`; `revocation.rs`; `policy.rs` | clippy + test |
| Lockdown of what we start | `crates/batonly-connector/tests/lockdown.rs`; `contract_*.rs` runtime contract suites | clippy + test; runtime-contract |
| Envelope and crypto | `vector_seals_byte_for_byte_and_opens` (`crates/batonly-core/tests/envelope_vector.rs`); `envelope_props.rs`, `blob_vector.rs`, `pairing_vector.rs`, `jcs_vector.rs`; `docs/protocol/validate.py` | clippy + test; protocol-spec |
| Docs match code | `error_codes_match_errors_md` (`crates/batonly-core/src/envelope/tests.rs`); `the_wipe_and_wait_constants_are_the_ones_the_spec_quotes` (`daemon_e2e.rs`); `spec_*_examples_parse` (`crates/batonly-relay-client/src/frames.rs`); desktop `sendError.test.ts` ("as errors.md does") | clippy + test; desktop UI |
| Release build has no fake runtime | `crates/batonly-connector/tests/release_gate.rs` | release profile refuses the fake runtime |
| Log redaction | `a_canary_of_every_logged_form_is_gone_from_the_output`, `dropping_any_one_rule_lets_its_canary_through` (`crates/batonly-cli/src/logs/tests.rs`) | clippy + test |

### Not run, and known limits

- **Real Windows host:** the control API's Windows pipe passed only on the hosted Windows CI leg (#988), never on a real host as a second user (#387 G7, W4). W3 (Mode 3A Windows leg on a later tip) was not run (#20 7402907518). The Windows leg itself passed end to end on 26-27 Nov (the Mode 3A live test note, not published).
- **Signing:** the `.dmg` stapling and the macOS signing path have never run end to end (no certificates, #264). Windows builds are unsigned (#262).
- **Linux:** no Mode 3 on a Linux A; the W4 execve leg is unrun (scope.md).
- **#425 on real runtimes:** J5 is partial (#425 7413140041).
- **#279:** live run 2 and the 7-day notice: no evidence found of a run.
- **Open follow-ups:** #986 (two `daemon_e2e` tests fail once each under full-suite load); #951 (CI hook follow-ups, still open although the pipeline reports PR #1016 merged for it, #989 comment by pipeline); open flake PRs #1042, #1043.
- **Not built per [ui-contract.md](ui-contract.md):** § 5.11 B journeys still to write (sharing, grants and caps, approvals, Mode 3 template approval, revocation, spend, connector health, Mode 3 attempts on B); PR C2 service `disable`/`enable` (§ 5); #387 G2 skills ops, G4 pairing as B over the socket, G5 CLI on the socket, G6 Windows service install.
- **Dormant code:** the reply check (#862, #871), the `latest` contract legs, the W4 checker ([scope.md § Built but dormant](scope.md#built-but-dormant)).

### Where the repo docs disagree with GitHub

- [beta.md](beta.md) line 19 says "the person who shares an agent cannot rotate theirs yet"; #1035 (B rotates its own key) is merged on the tip.
- [mvp-decisions.md](../mvp-decisions.md) row "B's connector cannot rotate its own device key" is not struck through although #1035 is merged (#279 is still open).
- beta.md § Decisions the owner still holds lists #395 and #424 as open decisions; the owner decided both on 1 Dec (#395 7316893928, #424 7316848328), and both now carry close proposals.
- beta.md § Live runs lists J1 to J5 as needing a yes; GitHub shows J1 to J4 green and J5 partial (#425 7413140041). It lists five key-rotation runs; four are posted.
- [releases.md § Follow-ups](releases.md#follow-ups) still lists `.dmg` notarization and stapling (#264) and the key-rotation tasks of #263; #995 merged the stapling and #263 closed on 2 Dec.
- the Mode 3A live test note, not published still marks `tests/mode3_orchestration_live.rs` and its CI job as planned; both exist on the tip.

## 7. Sources

- Issues: epic #362, #360, the boards #597 and #989, and every issue in milestone 3 (`gh issue list --milestone "Phase 2: Compute offload" --state all`), with their newest comments.
- PRs: `gh pr list --state merged` (475 merged into the phase branch), open PRs into it, checks of #1036.
- Actions: `gh run list --branch feature/phase2-compute-offload --limit 20`; runs 47314614514, 47322073575, 47328343363, 47335711788.
- Repo docs: [scope.md](scope.md), [beta.md](beta.md), [releases.md](releases.md), [ui-contract.md](ui-contract.md) § 3 and § 5, [mvp-decisions.md](../mvp-decisions.md), [mode3.md](../protocol/mode3.md) § 7.4, the Mode 3A live test note, not published, the key rotation live test note, not published.
- Workflows: `.github/workflows/ci.yml`, `runtime-contract.yml`.
