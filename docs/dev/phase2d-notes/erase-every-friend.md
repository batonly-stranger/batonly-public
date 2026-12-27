# Erase every friend at each exit (C16, #1417)

Sam decided on 15 Dec 2026 that removing a friend erases what they wrote, for every friend, the first OpenClaw friend (no copy) included. The friend terms promise it at three exits: Remove, the end of access (90 days) and "Forget this browser". This note is the builder's record of part A (the code and its tests) and part B (each exit run end to end on a real OpenClaw shared agent, the threat model and `docs/dev/connector.md`; at the end).

## The one erase

`Shared::erase_friend` (`crates/batonly-connector/src/daemon/erase_friend.rs`) is the one erase. It is called from two places:

- `retire_peer_inner` (`daemon/peers.rs`), for an unpair whose reason is `peer_unpaired` and whose copies are forgotten, before the pin is forgotten. Remove (`unpair_by_user`) and "Forget this browser" (the friend's `pair.remove`) both end there. So do `unpair_replaced`, `unpair_undone` and an unreadable unpairing record finished by the tick, including one a relay erase wrote.
- `unpaired_then_paired_again` (`daemon/peers.rs`), when the tick finishes an unpair after the device was paired again: it erases the old pairing's grants only.
- `erase_ended_access`, run by each expiry pass after `free_expired_agents`, for the end of access.

It works by the friend's grants, every grant stored for the device, in any state. A grant ID is never shared between friends, so no other friend's task can match. It reads no other device's grants. When the device was paired again before the unpair finished, the erase takes only the grants issued before the new pin (`repaired_at`), and it does not touch the device's other sessions in the shared agent (`whole_peer` is set only while the device is not paired). What it erases:

| Store | What goes | When |
|---|---|---|
| Task store | the friend's tasks (messages, results, attachments, status messages), their events, queued messages, contexts and starter units, then the write-ahead log is truncated | at once for finished tasks; a running task goes about a minute after it ends (the sweep reads `erased_grants`) |
| Wire store | the envelopes of those tasks (inbox rows and kept outbox payloads), then the log is truncated | at an unpair when the pin is forgotten (`forget_peer`, as before); at the end of access in the erase itself |
| Wire store | the card sentence records `cardsentence/<grant>/…` | at once |
| Blob store | the files the finished tasks referenced, local copy first, then the relay's | at once (at most 10 s in total at the relay, so the erase never holds `grant_ops` long); the blob sweep catches what fails |
| Copy | the friend's copy, purged | at an unpair by the copies' unpair (as before); at the end of access in the expiry pass, not kept `after_expiry_days` |
| Shared OpenClaw agent | the friend's own sessions: `sessions.delete` for each session whose key names the friend's peer, then the transcript `<session>.jsonl` and the archives `<session>.jsonl.deleted.*` in `agents/<agent>/sessions/`, and the session's entry in `sessions.json` if one is left | noted (`friend_erase_sessions/<device>`) and done by the expiry pass, at most 30 s a try; a failed try waits 1 minute, doubling up to 1 hour, and only the first failure is logged |

The table `erased_grants (grant_id, at)` is migration 14 of the task store, a one-way door. A task on an erased grant is erased only if it was created at or before the erase, so a grant renewed later keeps its later cards. Its rows are never pruned (one short row per erased grant). If the owner's clock is set back after an erase, a task created then on the same grant has an earlier `created_at` and is erased too.

## The end of access

Before this change nothing happened at the end of access: the grant expired, the friend stayed paired, their tasks waited for the 30-day sweep, and a copy was kept `after_expiry_days`. Now (Sam and Steerer, 15 Dec 2026) the pin stays, no `pair.remove` is sent, and the expiry pass erases a friend:

- who was let in by an invite link (`joined_by_link` on the pin);
- whose current grant is active by status and past its `expires_at`;
- who has no card still open (a running card, or one waiting for input, is never cut off: the erase waits for the next pass after it ends);
- whose grant was not erased since that expiry.

Their copy is purged first (`Copies::unpair`), then the erase runs.

The card of a friend let in by a link now carries `retention.after_expiry_days: 0` (`LINK_FRIEND_AFTER_EXPIRY_DAYS`, the one place the number is kept). Other cards keep `[instances] retain_after_expiry_days`. No words change: no screen shows the number today. The desktop app carries `kept_until` in its types but renders nothing from it, and the friend's page (C30 to C33) is not built.

## The residual

**OpenClaw's agent database.** OpenClaw keeps turn text in the shared agent's own `agents/<agent>/agent/openclaw-agent.sqlite` (instances.md § 3.1; spike #1405 § 4). The erase does not edit it (Steerer, 15 Dec 2026), and it does not delete the agent's folder while the agent serves: that database can also hold the owner's sign-in for the agent (`auth_profile_store`). So a removed first OpenClaw friend's text stays there. The test `tests/daemon_e2e/erase_every_friend.rs` shows exactly that: after each exit, the friend's marker words are in one file only, the fake gateway's stand-in for that database. What a real gateway keeps there is in part B below.

**A crash in the middle.** The session note is written before the shared agent is touched and kept until the whole erase works. If the connector stops between `sessions.delete` and the file removal, the next try finds no session to read an ID from, so the archives `<session>.jsonl.deleted.*` of that try stay on disk.

**`sessions.json` race.** The index is rewritten atomically, and the rewrite is dropped if the file changed after it was read. A write by the gateway in the short window between that check and the rename is lost; the gateway rebuilds its entries on the next turn.

**A legacy Hermes shared agent.** It is not reached: the Hermes adapter keeps the default `erase_friend_sessions`, which does nothing. Every Hermes friend in Phase 2D has a copy, which is purged.

## Paths that end a friend, and which call the erase

| Path | Calls the erase | Why |
|---|---|---|
| Remove (`unpair_by_user`) | yes | exit 1 |
| "Forget this browser" (`pair.remove` from the device) | yes | exit 3, same path as Remove |
| End of access (grant at admission expires) | yes, for friends let in by a link | exit 2 |
| `unpair_replaced` (the link moved to another device before a card), `unpair_undone` (an admission undone) | yes | they unpair the same way; the device passed no card |
| An unreadable unpairing record finished by the tick (a relay erase's too) | yes | it finishes an unpair |
| An unpair finished after the device was paired again (`unpaired_then_paired_again`) | yes, the old pairing's grants only | it finishes the old unpair |
| `batonly grant revoke` | no | not an exit: the cards stay 30 days (O17), the copy as `after_revoke_days` says |
| A key rotation (the old key forgotten, `peer_key_rotated`) | no | the friend goes on under the new key |
| B's erase of its relay data (`relay erase`, #561) | no | it promises that local task history stays |
| `instance reset` | no | it restarts a conversation, the friend stays |
| An own device's unpair | no | an own device is not a friend |
| The end of access for a friend paired with six words | no | their card still says `after_expiry_days` |

## Tests

- `crates/batonly-connector/tests/daemon_e2e/erase_every_friend.rs`: the first OpenClaw friend, on the OpenClaw adapter against the fake gateway with a real state directory, one test per exit. These run on Unix only (`#[cfg(unix)]`, like the rest of the fake-gateway tests). A second friend shares the agent (`multiple_requesters`). Afterwards every file under the owner's data directory is read byte by byte: no marker of the first friend's card or file is left, and the second friend's is still there. Under OpenClaw's state directory the first friend's markers are left only in the stand-in agent database; the second friend's session still holds theirs.
- `crates/batonly-connector/tests/copies_e2e/erase_every_friend.rs`: a friend with a copy, one test per exit. The copy is purged and the second friend's copy is kept. No marker of the friend's card is left in any file of the owner's data directory. The card of a friend let in by a link says `after_expiry_days: 0`.
- `crates/batonly-connector/src/store/erase_friend/tests.rs`: the task store's erase by grant, a running task taken by the sweep once it ends, and a later task on a renewed grant kept.
- `crates/batonly-connector/src/daemon/erase_friend/tests.rs`: the grants an erase takes, the friend's only, and after a re-pair only those issued before the new pin.
- `crates/batonly-connector/src/runtime/openclaw/erase_friend/tests.rs`: the transcript, archive and index removal touches only the friend's session files.

## Part B: each exit on a real OpenClaw

`crates/batonly-connector/tests/contract_openclaw/erase.rs` runs the three exits on the pinned OpenClaw (2026.11.3), through a real daemon and the shared agent:

- Remove, "Forget this browser" (the device's `pair.remove` over the relay) and the end of access, each for its own friend.
- A second friend (C) on the same agent, served once and checked after every exit.
- The fake model echoes each turn, so the friend's marker is in OpenClaw's reply too.
- CI runs it in the `openclaw (pinned)` leg of `runtime-contract.yml`, as shard 6 of `openclaw_contract` (#840). On the reviewed release the union check over `PINNED_STAGES` fails a run that does not reach it. That leg also runs when `daemon/erase_friend*` changes. In CI it takes about 2.5 min (150 s in run 49649472033).
- It passed on 15 Dec 2026 on this computer (macOS, arm64), in about a minute.

What the real gateway does, measured after each exit:

- **Batonly's data folder.** No byte of the friend's marker is left.
- **No session files.** OpenClaw 2026.11.3 writes no file in `agents/<agent>/sessions/` (the folder can be there, empty): a shared agent's sessions, transcripts and index live in the agent's database. So the transcript, archive and `sessions.json` removal of part A finds nothing there on this release. It stays for a release or setup that writes those files, as the fake gateway does.
- **The deleted transcript is archived in the database.** The erase's `sessions.delete` does remove the session: no row OpenClaw reads as text holds the friend's words afterwards. But OpenClaw moves the whole transcript into a `session_transcript_archives` row with reason `deleted`, zstd-compressed (decompressed by hand: the friend's marker is in it).
  - OpenClaw drops such rows only when the session store's disk use passes its high-water mark (oldest first; `pruneAllSessionTranscriptArchivesToHighWater`), or at a full offline history reset (`deleteAllSessionTranscriptArchivesInTransaction`). There is no time limit.
- **The peer name stays.** The A2A `conversations` row keeps the friend's peer name (`bt-…`, derived from their device ID), with no text.
- **Bytes in the file.** The marker's bytes stay in `openclaw-agent.sqlite` and its `-wal`, until SQLite reuses the pages or checkpoints the log.
- **The test asserts this exactly, on the pinned release.** The rows still naming the friend are `conversations` and `session_transcript_archives`; at least one deleted-transcript archive is the friend's; `sessions/` holds no file; no other file under OpenClaw's state folder holds the marker. C's session is never archived as deleted. A pin moved to a release that keeps more, or keeps it elsewhere, fails there; another release only prints what it keeps. That the archive holds the words, and when OpenClaw drops archives, were checked by hand (decompressed; read from OpenClaw's source): the test has no zstd decoder.
- **Not done: a whole-folder delete.** Deleting the agent's folder when the removed friend was its only user is not done. The folder is the shared agent itself, which goes on serving the owner's next friend, and its database can hold the owner's sign-in. The friend's words are gone from every place Batonly controls.

The threat model (PD-3, PD-6, R10, N2) and `docs/dev/connector.md` (§ Erase of a friend's words) name this residual: what the erase removes, and what stays in OpenClaw.
