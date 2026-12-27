# C80 (#1743) group 2, part 2: the reason sentences say "the other computer"

Written 17 Dec 2026 by Bob's builder. Part 2 of three, Refs #1743. Stacked on PR 1891 (part 1), at its head d1be5ae6; it uses part 1's rule and constant. Read [c80-other-computer-words-1.md](c80-other-computer-words-1.md) first: no sentence shows a name the other device sent about itself (`PeerRecord.name`, `session.rs:69-72`), so the words are fixed.

## What changed

All 51 sentences of `reason::explain` and `reason::explain_for` in `crates/batonly-client/src/model.rs` (the strings the CLI, the desktop's old-reason fallback and the tray print for a task's `reason`) lost B:

- "B has to approve this task before it starts." → "The other computer has to approve this task before it starts."
- "B's computer …", "B's agent …", "B's connector …", "B's safety code …", "B's limit …", "B's free tasks …" → "The other computer …", "The other computer's agent …", and so on; "the other computer" mid-sentence; "B ends it once it accepts" → "It ends it once it accepts"; "B has paused sharing for now. Try again once B resumes." → "… Try again once it resumes."; "B never saw it" → "It never saw it".
- The constants `SEND_ABANDONED_WAITED`, `UNDELIVERED_ROTATED` and `SEND_ABANDONED_ROTATED` too.
- The grant notice (`GrantNotice::text`, `own_caps.rs`, printed by `batonly task sync`): "{name} changed the grant they give you: …" is now "The other computer changed the grant it gives you: …" (it showed the announced name, or the device ID without one).
- "Ask them to share again" is kept as it was (the person who shares), as the issue said no new words except the frame.

The tests that quote the sentences changed with them (`model.rs`, `requester/outbox.rs`, the desktop's `notices.rs` test of the "refused" cause), and the docs that quote them (`docs/protocol/errors.md`, `docs/dev/ui-contract.md`). New test: `crates/batonly-client/tests/other_computer_reasons.rs` goes through every code with every `by`, `cause` and `missing` and fails on a lone A or B.

## Not in part 2

- `settle.rs` (737, 1074), `requester.rs`, `resubmit.rs`, `validate.rs`, `own_caps.rs` are part 3; the free-task notes and the other items of 2a come after.
- Texts that only describe the connector's side stay (`B's agent failed the task` in `declineNote.ts` matches the connector's own status text; the connector crate's own strings are out of scope).
- The status messages the other connector sends (shown as its words) are not ours.

## Real-machine: none
