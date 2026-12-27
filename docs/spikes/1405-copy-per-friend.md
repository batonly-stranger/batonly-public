# C4: a copy of the agent for each friend (#1405)

Check for workshop issue 1405 (Phase 2D, C4), for C16 and C17. Reproduction: [`spikes/1405-copy-per-friend/`](../../spikes/1405-copy-per-friend/). Run on 14 Dec 2026, 06:40 to 07:10 CST, on a Mac (macOS 27.0.1, Apple silicon), on the tip of `feature/phase2d-pass-a-card` (`a36f8387`). It reads the C64 note's N17 ([`phase2d-note-part2.md`](../dev/phase2d-note-part2.md), PR 1551), and the plan's C4, C16 and C17 entries and fact 4.

## Answer

- **Mac, OpenClaw 2026.11.3 and Mac, pinned Hermes (`b5f15a6d`): copies work.** All three suites for copies pass on the real programs: 25 stages, no failure. Each friend reaches only their own copy, a hostile second friend cannot get the first friend's text by any route the suites try, and a purge leaves no byte of a friend's text behind.
- **Windows, both programs: not tested here, and still refused in the code.** #668 is closed and the data folder is now owner-only, but nobody switched off the three refusals that waited for it. Lifting them is about 2 builder-days plus a run on a real Windows computer. **Recommendation: in this phase Windows serves one friend at a time (C17), and the lift is its own small issue.**
- **OpenClaw login.** OpenClaw itself could let a copy use the owner's sign-in, but Batonly deliberately does not let it. A copy is fixed to Batonly's gate with no fallback model, so that the cost limit and the zero-retention routing hold. **Keep the AI key as C16 has it.**
- **Moving an owner who already shares to copies is not built.** It is refused today. C16 has to build it (below). The simplest safe way is to make the friend a fresh copy and delete the old shared agent's state at once.
- **The cost of a copy:**
  - OpenClaw: no new process, about 0.1 MiB of workspace and 1.4 to 9 MiB of OpenClaw state after a few cards. It is ready within milliseconds.
  - Hermes: about 9.6 to 11.2 MiB on disk. While it runs, one gateway of 295 to 340 MiB of memory, which takes 6 to 14 s to start.
- **One OpenClaw behaviour C16 must say plainly.** Letting a friend in or removing one restarts OpenClaw's A2A channel. That ends every other friend's card that is running at that moment. The slip "Sam's agent stopped before it finished. Pass the card again." already covers it. We do not chase it (below).

## What was tested for real, and what was only read

| | OpenClaw 2026.11.3 | Hermes `b5f15a6d` (pinned) |
| --- | --- | --- |
| **Mac** | **Tested.** `contract_openclaw_instances`: 9 stages pass, 7 min ([results](../../spikes/1405-copy-per-friend/results/openclaw-instances.txt)) | **Tested.** `contract_hermes_instances`: 10 stages pass ([results](../../spikes/1405-copy-per-friend/results/hermes-instances.txt)). `contract_hermes_copies_served`, copies served through a real connector: 6 stages pass, 3 min ([results](../../spikes/1405-copy-per-friend/results/hermes-served.txt)). The docs say this second suite had never been run on a real gateway; this is its first run |
| **Windows 11** | **Only read.** No Windows computer is mine to change. The copies suites are Unix-only, and `per_requester` is refused at config load | **Only read**, as for OpenClaw |

How it was run:
- Both programs were installed with the repo's own install scripts into a temporary folder. Nothing was installed globally, and `~/.openclaw` and `~/.hermes` were not read or written.
- The suites use the repo's fake model, so no AI key was used and nothing was spent.
- `sample-copy-disk.sh` measured each copy's folders every 2 s while the suites ran. It followed the main test of each suite (the one that makes the copies), not the two small tests beside it.
- `run.sh` repeats the whole thing in one go. The steps in it were run one by one with the same commands; `run.sh` itself was only checked with `bash -n` and shellcheck, not run end to end.

What the suites prove, on the Mac, for both programs:
- **Each friend reaches only their own copy.** OpenClaw: by exact bindings, and a peer that belongs to no copy lands in the dead end `rh-none` with no model call. Hermes: one gateway per copy, and the other copy's tokens get `401`.
- **The hostile second friend.** It asked for the first friend's planted text by every route the suites have: 31 model calls on OpenClaw, 6 routes on Hermes, 6 more through the real connector. None carried the text.
- **Skills per copy.** Each copy sees only the skills its grant allows (#427).
- **Owner-paid copies run through the gate.** OpenClaw: a task on the owner's key went through the Mode 1 proxy, with both calls counted. A refused call does not lock the copy out. A cost refusal is not retried.
- **Purge.** After it, no byte of the friend's text is left under OpenClaw's state folder or the workspaces, or under the connector's data folder (Hermes).
- **Revoke while a card runs** ends it as `grant_revoked` (Hermes, through the connector).
- **Restart.** After a connector restart, both Hermes copies serve again without a retry.

## C4's five questions

### 1. Each of the four

See the table. On the Mac both programs work today, switched on by hand (`isolation = "per_requester"` with one payer). On Windows both are refused (next point).

### 2. Windows: can the refusal be lifted, and what does it take

**What was done.** #668 (PR #949) made the connector's data folder owner-only, for this user and `SYSTEM`. It is set when the folder is made, and set again on an existing folder at start (`device_dir.rs`, `private_dir`). Its entries are inherited, so a new copy's folder made under it is owner-only too.

**What still refuses.** Nobody lifted the three refusals that waited for #668:
- `daemon/config.rs` (`check_isolation`, code `per_requester_windows_acl`);
- `daemon/mod.rs` (the second check);
- `runtime/hermes/instances/mod.rs` (`PER_REQUESTER_ON_WINDOWS = false`, code `hermes_copies_windows_acl`).

**What lifting takes.** About 2 builder-days, from the code:
1. Switch the three refusals off.
2. **Folders made before #949.** Setting the data folder's list does not rewrite folders that already exist under it (`acl.rs`). An older install's `batonly-shared/` or `batonly-shared/instances/` can keep a list that others can read. Before a copy is made, the copies' folders have to be checked and, if needed, made owner-only (`ensure_owner_only_dir`). Today copies on Windows get a plain `create_dir` (`instances/paths.rs`, `make_private_dir`).
3. **Tests that run on Windows.** The privacy and link tests for copies are Unix-only: 81 `cfg(unix)` in the OpenClaw copies tests, plus `instances/paths.rs` and `tombstone.rs`. They need a Windows version. The tombstone key file's mode is not checked on Windows; with an owner-only folder that is acceptable, and the docs should say so.
4. **OpenClaw's archive read cache.** On Windows a purge does not find or clear it yet (instances.md § 4.4, an accepted residual there), so a removed friend's text can stay in it. The lift has to clear it, or the residual is named on the skipped list for Windows.
5. **One real Windows run** of the Hermes and OpenClaw copies suites. Hermes's process handling on Windows (`pool.rs`, `probes.rs`) has never been run with copies. That needs the Windows runner, which is not mine to touch: Bob or Sam schedule it.

**Where OpenClaw keeps a copy's state on Windows.** A copy's workspace is always under the connector's folder (`<data>/connector/batonly-shared/rh-req-…`; `daemon/config.rs` gives OpenClaw the connector folder as the workspace root), so the owner-only list covers it. OpenClaw's own state for the copy (`agents/<copy>/`) is in OpenClaw's state folder, outside that list. That is the same place as the shared agent's state today, so copies are no less private than sharing is now.

**Recommendation.** For this phase, Windows serves one friend at a time, with C17's sentence. The lift becomes its own issue of about 2 days plus a Windows run, so C16 does not wait for it. One open point for Bob and Dee: on Windows an OpenClaw owner must not see the key box. Its line "Each friend gets their own copy" would not be true there, so C17's sentence comes in its place.

### 3. OpenClaw: the owner's login, or a key

**Read, in OpenClaw 2026.11.3's own documents** (`docs/concepts/multi-agent.md`, `docs/auth-credential-semantics.md`). Each OpenClaw agent has its own sign-in store. An agent with no sign-in of its own reads through to the shared store, so a copy could technically run on the owner's OpenClaw login.

**Batonly prevents that on purpose.** A copy's model is fixed to its own loopback provider at Batonly's gate, with `fallbacks: []` (`runtime/openclaw/instances.rs`, `instance_entry`). A fallback could otherwise be the owner's own model. The copy entry is written whole, so nothing falls through to the owner's defaults (instances.md § 2.3). The lockdown checks this, and the suite's "B-paid copy" stage confirms that the owner's key is nowhere in OpenClaw's config.

**Why the login is not used.** It would lose three things:
- the cost limit for each card (fact 5);
- the zero-retention routing that C16 adds (N17, F2);
- telling each copy's spending apart.

The first friend already runs on the login, with the time limit only. **So a copy needs an AI key that the owner gives Batonly, as C16 has it.**

**What the owner does** (C16's box):
1. Make an OpenRouter account and add credit (US$5 at least).
2. Make a key, and optionally set a limit on it.
3. Paste the key once, or later use "Sign in with OpenRouter" (C69).

The key goes in the existing owner-only key file. The suite ran an owner-paid copy through the real Mode 1 proxy, with the fake model standing in for OpenRouter. A real OpenRouter key was not used.

### 4. Moving an owner who already shares

**Until C16 part 3 it was refused.** `daemon/copies.rs` refused a start with `per_requester` on an agent that still has a live grant from its shared days: "after 6c's migration lands, or revoke first". The move (6c) was designed in instances.md § 6.3 but never built. **C16 builds it.**

**Built in C16 part 3** (instances.md § 6.3, "As built"): steps 1 to 3 below, except that the shared agent's workspace stays (only the connector writes it; the agent may not write files), and Hermes's shared state is not removed yet.

At the restart that takes the key, the recommended way is:
1. Switch the agent to copies, and make a **fresh** copy for the friend who holds it, under their existing grant. Nothing is carried over from the shared agent, so their history starts fresh. C16's line "It starts fresh" is true.
2. A card that is running ends with the slip and can be passed again. A card that is waiting runs in the new copy. This is § 6.3's rule; the channel restarts at that moment anyway.
3. **Delete the old shared agent's state at once:** its OpenClaw agent folder and its workspace. Do not keep it for 30 days, as § 6.3 proposed: the app has no export step, and N17 wants removal at once. This is safe, because by the one-person rule only that friend, and friends already removed, ever used the shared agent (unless `multiple_requesters` was ever switched on by hand; the app never does).

**Do not rely on OpenClaw deleting sessions one at a time** to erase the first friend. This was seen for real in the canary stage. After `sessions.delete`, OpenClaw keeps each transcript as a `sessions/*.jsonl.deleted.<time>.zst` archive, and the friend's text was still in the agent's database. Only deleting the agent's whole folder (the copy purge) removed it.

When the **first OpenClaw friend** (the one without a copy) is removed, N17 needs two erases. The same delete of the whole shared state covers their history in OpenClaw. Their cards in the task store need the unpair's erase extended to them, because today it covers only tasks linked to copies (N17; instances.md § 4.6).

### 5. Time to make a copy, and disk

Measured on the Mac. The maximum seen during the suites ([disk](../../spikes/1405-copy-per-friend/results/)):

| | OpenClaw | Hermes |
| --- | --- | --- |
| Make a copy | Ready at once: a copy's token was accepted 1.6 to 5.2 ms after the config write (hot reload) | The home is written at the grant. The first card waits while its gateway starts: **5.6 to 13.6 s** here (instances.md recorded 12 to 55 s on a loaded machine) |
| But | Adding the friend's peer restarts OpenClaw's A2A channel, which ends **every** friend's running card (below) | Affects no other friend |
| Disk per copy | Workspace 84 to 104 KiB, plus OpenClaw's state for the copy, **1.4 to 9.1 MiB** after a few cards; it grows with conversations | **9.6 to 11.2 MiB** (the whole home, with Hermes's 44 bundled skills) |
| Memory | Nothing new: the owner's one gateway | **295 to 338 MiB** per copy while it runs. Stopped after 15 min idle; at most 4 run at once (`hermes_max_running`), the others wait |
| Limits Batonly already has | `max_instance_mb` 1 GiB per copy; no new copy below `min_free_disk_mb` 2 GiB free (`disk_low`, C17's "too little disk space") | The same, plus 1 GiB free memory before a gateway starts |

## Where a copy runs, what it shares, what it must not, and what "Remove" deletes

**Where it runs.** Always on the owner's computer, never on a server of ours (N17, N27):
- **OpenClaw:** an entry inside the owner's one OpenClaw gateway. Its workspace is `<data>/connector/batonly-shared/rh-req-…`, and its state is in OpenClaw's state folder (`agents/rh-req-…/`).
- **Hermes:** a home of its own (`<data>/connector/batonly-shared/instances/hermes/rh-req-…/`) with one gateway process of its own.

**What a copy shares with the owner's own agent.**
- The owner's user account and computer. Copies keep friends apart from each other, not from the computer (instances.md § 10.3).
- OpenClaw only:
  - the gateway process and its config file. A bug in OpenClaw's own session scoping would cross copies; that is accepted in § 10.3;
  - the gateway-wide switches that turn memory off (#428).
- The skill texts the owner approved. Each is copied in and checked by its hash.
- The owner's AI account, but only through Batonly's key file and gate. The copy never holds the key.

**What it must not share** (each is in the code today; C16's review should keep it so):
- the owner's sign-in or a fallback model: the model is fixed, with no fallbacks;
- the owner's sessions, memory, workspace or `~/.hermes`: copies are written fresh and never copied from the shared entry or home;
- another copy's tokens;
- a copy ID used again;
- the memory-sharing switch: the app never writes `multiple_requesters`, and the connector refuses it together with copies.

**What "Remove" must delete.** Map "Remove" to the **unpair** path, not to a revoke. Both purge the copy, but only an unpair also erases the friend's cards from the task store at once (instances.md § 4.6). A revoke keeps them for 30 days (O17), which N17 does not want. An unpair also deletes the keyed hash that a revoke keeps to say "the conversation starts over".

The unpair deletes:
- **OpenClaw:** the copy's entry, binding, peer and provider, its workspace and `agents/<copy>/`, and OpenClaw's archive read cache.
- **Hermes:** the copy's home and the records beside it.
- **Both:** the friend's tasks linked to their copy, with their messages and results, in the task store, with `secure_delete` on and the store's log truncated.

Not at once, by today's rules (instances.md § 4.6): result files go with the blob sweep, within about an hour; a task that was still running goes about a minute after it ends; tasks of an earlier copy keep the normal 30 days.

Tested here: after the purge, none of the friend's text is left anywhere on either program. What stays holds no content:
- OpenClaw's config backups (`openclaw.json.bak*`) keep the copy's old entry and two tokens that no longer work;
- OpenClaw's state database names the copy's ID, which is never used again. The other friend's copy also named it here, because the suite's hostile friend typed it in their own cards; that is the other friend's own text.

**For the first OpenClaw friend** (no copy), delete the shared agent's state and extend the task-store erase to their cards, as in point 4.

## Recommendation for C16 and C17

**C16:**
1. Build copies as N17 says, on the Mac (and Linux) for both programs. Nothing found here stands in the way.
2. "Remove" uses the unpair path.
3. The move from sharing to copies creates a fresh copy and deletes the shared agent's state at once (point 4). That delete, with the task-store erase extended to tasks that have no copy, is also how the first OpenClaw friend is erased.
4. On Hermes, a card shows "waiting" for up to about a minute while its copy's gateway starts. C16 already has "shows as waiting, not as failed".
5. **OpenClaw channel restart.** Letting a friend in or removing one ends other friends' running cards. The slip already says the true thing. Nothing more is built for it in this phase.

**C17:**
1. Windows serves one friend at a time, for both programs, until a separate lift issue (point 2) has passed a real Windows run.
2. Too little disk space uses the existing `disk_low` refusal.
3. On Windows, C17's sentence takes the place of the OpenClaw key box. Dee words it if anything more is needed.

## Skipped list: proposed lines

Each is OpenClaw's own behaviour, which we do not chase:
- **OpenClaw: a new or removed friend interrupts the others' running cards.** A change to `channels.a2a.peers` restarts the A2A channel (instances.md § 3.3, seen again here). We accept it, with the slip "Sam's agent stopped before it finished." Submitting through OpenClaw's operator RPC instead would avoid it, but that is out of scope.
- **OpenClaw: deleting one session keeps its transcript.** `sessions.delete` leaves a `*.jsonl.deleted.*` archive (seen here). Batonly never relies on it to erase a friend: it deletes the whole agent folder instead (the copy purge, or the shared agent's state at the move).

No line is needed for Hermes: nothing in Hermes stood in the way.
