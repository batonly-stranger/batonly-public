# C80 (#1743) group 2, part 1: "the other computer", not B

Written 17 Dec 2026 by Bob's builder. Part 1 of three: the task lines in `batonly task` and the status labels. Refs #1743.

## Dee's rule (17 Dec) and what it changes in the issue

The issue said to print the paired computer's real name ("<name>'s computer"). The name is `PeerRecord.name`: the display name the OTHER device announced in the pairing handshake, untrusted text (`crates/batonly-core/src/pairing/session.rs:69-72`; read into the task as `TaskView.peer_name` at `crates/batonly-client/src/requester.rs:1622-1626`). Dee's rule is that no sentence shows a name the other device sent about itself, so these strings print **"the other computer"** (possessive "the other computer's") in sentences, always. I found no small check that the name is the owner's typed name-step value (it is not tied to it in the handshake code), so there is no exception.

The words go through one place, `batonly_client::model::{peer_words, peer_words_of, peer_computer}` and the constant `THE_OTHER_COMPUTER`, with one switch (`SHOW_PEER_NAME`, `false`) if a name this person typed is ever kept.

**What the issue's acceptance lines must now say (Petra):** "build with the real name" becomes "print 'the other computer' / 'the other computer's' where B or A stood for the paired computer; never a letter, and never the name the other device announced."

## Where each string family prints, and where its name would come from

All from the other device (`peer_name`), so all print the fixed phrase:

- `DisplayStatus::label` and `label_for` (`model.rs`): "Waiting for the other computer", "Queued at the other computer", "Waiting for the other computer to approve", "Declined by the other computer"; stored in `TaskView.status_label` by `refresh_status`.
- `task.rs`: the status line (`[the other computer stops it at …]`, `[the other computer's agent may still finish it; …]`), the caps line (`set by the other computer's connector`), the follow lines ("Waiting for the other computer to resubmit it", "your answer is queued; the other computer hasn't taken it yet"), `task show` ("The other computer's ID:", "Ends by: … the other computer's connector stops it then"), and the usage line ("paid by the other computer").
- `PAID_BY_PEER_FALLBACK` is now the same phrase (it was "B"); `summary_for` still takes a name from a caller that has one (the saved result summary, `results.rs`, and the desktop's `notices.rs`), not changed here.

## Not touched in part 1

- Left for parts 2 and 3: the `model.rs` reason sentences with their tests, `settle.rs`, `requester.rs`, `resubmit.rs`, `validate.rs`, `own_caps.rs`.
- Fixed late in part 1 (review): `still_running` (`task.rs`, the "may still finish the interrupted turn" refusal) now says "The other computer says its agent may still finish …" through `peer_words`, like the status line; and `batonly task sync`'s per-device line (it printed the device's announced name or "(no name)") says "the other computer" (`sync_peer_line`, with a test).
- Printed lines in `task.rs` outside the issue's list that still name the other device (a name it sent, or a letter); deferred to part 2 or 3 and to Dee (item 2a of #1743): the status line `Agent:   {} on {}` and the task list's peer-name column (`task show`, `task list`: `clean_name(&t.peer_name)`), `free_task_line`, `plain_chat_notice` and `ask_skill_notice` (the send-time lines for a free task, a plain question and a skill), the free-task notes in `task_notes` ("Studio paid for it", "used all of Studio's free tasks"), `AUTO_PAY_COPY` (the `task auto-pay` help), and the key-ceiling note ("unless B asks for a new key").
- The desktop shows `status_label` from the client, so its status pills change with this PR (its tests feed their own label text and do not depend on it; `src-tauri/src/background.rs`'s tray line test was updated). `results.rs`'s saved summary and the desktop's `notices.rs` still print a name for "paid by".

## Real-machine: none

Text only; no Mac or Windows check.
