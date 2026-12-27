# C25: a friend's file, used for one card

Phase 2D, issue #1426, from N22 ([phase2d-note-part2.md § 8](../phase2d-note-part2.md#8-n22-a-friends-file)) and C3 ([1404-friend-files.md](../../spikes/1404-friend-files.md)). Connector side only: the friend's page ("+ Add a file", C38), sealing in the browser (C68) and the relay's upload limit (C10) are their own issues.

## What is built

- **The switch.** `card.files_on` (dialog, from the `sharing` window, N10) and `card.files_off` (never) set "Friends can add a file" on one card of a skill switched on (`owner_skills::set_card_files`). A skill not switched on, a bad name, or an agent not offered as cards is refused, and the switch never makes the owner's record by itself. Moved out of `PLANNED`, into the lane table, `CONFIRM_POLICY`, the control socket's parameters and ui-contract.md's three tables. `sharing.files_on` and `sharing.files_off` stay in `PLANNED`: no decision names an agent-wide file switch, so they look like a second name for `card.files_*`, left for C60.
- **Kinds and size.** Text documents only (`runtime::files::media_types`), at most `card_file_bytes` (16,384 bytes, "about 5 pages"), one file a first pass (C18's admission and rule 8). New in C25: the start checks the file again against `cards::card_file_limits` before it is fetched and the agent sees it, and the Agent Card of an agent offered as cards advertises no `file_turn_bytes`.
- **Cost.** A card's file always fits in the friend's one message on both programs (OpenClaw 63 KiB, Hermes 16 KiB), so it never needs `[files] mode1_file_turns`, the setting that spends the owner's account with no limit of its own. Nothing in the app sets it. Every later message of the card's conversation carries at most those 16 KiB again.
- **One card.** The file goes to the agent once, in the runtime conversation of the card it was added to. "Ask for a change" runs there and carries no file. The friend's next card and "Something else" run in conversations of their own; another device can't name the card (C21) and its tasks never run in that conversation.
- **Nothing under `batonly-shared/`.** The file's text travels in the message; the connector writes nothing of it to disk, so no later friend's message can name it for OpenClaw to load (C3, "The workspace part is ours").
- **A piece that is a file** comes back as a sealed file part with its name and kind, readable by that friend only (`ForReader`), and deleted with the card.

## When the file is gone from the owner's computer

As N22 says, and tested:
- the connector writes the file nowhere on disk: the start downloads it into memory and puts its text in the message to the agent;
- the task store: the card's message holds the file's reference (with the key that opens it at the relay). With "Ask me before each task" the store also holds the text the owner is shown, only while the card waits for the owner (it is deleted when the card leaves that wait). The reference goes with the card 30 days after the card ends, whether done, declined, stopped, timed out or failed (a card refused at the door goes after 1 day) (`purge_expired`), or at once when a friend with a copy is removed (`end_requester`), from the store's file, its log and its shared-memory file;
- the friend's copy: its folder, where the agent program keeps the conversation, goes at removal; with Hermes, a copy's session store idle for 30 days is swept (HM-07), also while its gateway is stopped;
- not covered here, as N22 says: OpenClaw keeps a copy's history until removal or reset. **The first OpenClaw friend has no copy**: today's erase at removal picks a requester's tasks through its copy, so that friend's cards (with the file's reference) stay in the task store until their 30 days end, and their sessions in the shared agent stay, until C16 extends the erase (phase2d-note-part2.md § 3). C16's acceptance lines do not name that erase; it is the note's.

## Skipped

OpenClaw's own loading of a picture named by path in a friend's message: one line in [skipped-upstream.md](../skipped-upstream.md). The one line the owner sees about it ("With OpenClaw, a friend who knows the exact name of a picture in OpenClaw's own folders could have your agent look at it.") belongs to the screen that lists what sharing does not cover, not to C25.

## Tests

- `daemon::owner_skills_ops::tests::files_c25`: the two ops and their refusals.
- `daemon::card::tests::files_c25`: the Agent Card's limits for a card agent, with file turns on by hand.
- `instances::tests::friend_file_c25`: the shown text goes when the card leaves the wait; the reference goes at 30 days, and at removal (store and copy folder); another friend's kept.
- `runtime::hermes::profile::tests::friend_file_c25`: a stopped Hermes home's session store (the same `sweep_stopped` the copy pool runs for each stopped copy) with the file's text is kept within 30 days and swept when idle past them.
- `tests/friend_file_c25.rs`: one card's conversation only; a piece that is a file; nothing under `batonly-shared/` (the OpenClaw adapter against the fake gateway, Unix).
