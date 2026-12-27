# Three timed lines per card, and F2 and F3 (Tess's 152 s Windows card)

Tess could not place 63 s of a 152 s card: the connector log had no line for when the agent answered or when the result went to the relay. Every line below is one `elog!`, in the style of the card lines that exist, with no card content, name or key: the task's short ID (the last 12 characters), the runtime's kind, a fixed word, numbers.

## The three lines (C101)

1. `task <id>: turn started (<runtime kind>), <a> s after the card was taken` (`orchestrator/card_timing.rs`, from `submit_and_drive`, just before the turn goes to the runtime; `<a>` is the time since the task was made). Every turn goes through that one function: the first start, A's answer, B's approval of an answer.
2. `task <id>: agent answered (<how>) after <n> ms` (`on_update`, once per runtime state that ends or hands back the turn). `<how>` is a fixed word: `completed`, `failed, <task reason code>`, `input required`, `rejected`, `canceled`, `not found`. The clock is the orchestrator's, so a fake clock gives the test its numbers.
3. `task <id>: result sent (<bytes> bytes) in <n> ms` (`daemon/relay.rs log_result_sent`, when the relay takes the envelope), and `task <id>: result not taken by the relay after <n> ms (<code>)` when it refuses. Only the `a2a.event` of a task that ends it or carries its answer (a final status, or an artifact: `wire.rs event_is_final`, read from the stored payload's shape and the state's name only). Its time runs from the moment the envelope was sealed (the result ready) to the relay's answer, so it includes any wait in the outbox (a held peer, a connection that was down). The outbox row now carries the task ID and that flag (`OutboxRow::task_id`, `final_event`).

No other card-end summary line existed, so none is duplicated.

## F2: an erased friend's sessions leave the journal

`effective_for_some_session` (the live check) asked `tools.effective` about the newest journaled sessions, which included sessions of friends that were erased, and a failing check clears `live_ok_at` so every status poll asked again. `erase_friend_sessions` (`erase_friend.rs`) now has the journal forget each session OpenClaw let go of (`Journal::forget_sessions`, durable); a session whose delete failed stays, to be tried again. A live friend's sessions are asked as before. Tests: `journal_erase_tests.rs`.

## F3: slow live check, the turn's way in, a held card

- `OpenClaw live check took <n> ms (<k> sessions asked)` when the check takes 5 s or more (`check_live`).
- In OpenClaw `submit`, right after `provision_peer` (not changed): `task <id>: turn sent to OpenClaw (peer token new: yes|no, ready after <b> s)`. The wait since the card was taken is on the connector's "turn started" line (the adapter does not know when the card was taken).
- `task <id>: held, the runtime is warming up|not available (the readiness check took <n> ms)` when readiness holds a `SUBMITTED` card (`drive.rs`), the runtime's own text never. "Warming up" is said once for each hold.

## Tests

`tests/unpair_e2e/card_timing_lines.rs` (a real in-process relay and the fake runtime: the three lines for one card, in order, with numbers, and none of the card's text), `orchestrator/card_timing_tests.rs`, `daemon/wire_final_event_tests.rs`, `runtime/openclaw/journal_erase_tests.rs`.
