# C53: a card with no note passes from the app, and a failed send names its cause in app.log (#1454)

Found by Tess on a Mac (17 Dec): every press of "Pass to your friend's agent" to a Linux owner (friends' copies on the owner's OpenRouter key) logged only `batonly: use a friend's agent: pass failed: send_failed`, and nothing left the Mac. `send_failed` is the page's name for a `send_task` refusal that carries no code: only `BackendError::Coded` reaches the page with a code (`lib.rs` `impl From<BackendError> for CmdError`), so `UnknownAgent`, `Invalid` (every plain-text check and every `RequesterError` that is not coded), `WrongState`, `Other` and `Refused` all reach it as text. The app wrote nothing else.

## What app.log gets now

A fixed name, never the error's text (the text can carry a name, a path or the card's words): one line from `send_task` for every failure, and one more from the backend where it names the check or the requester's failure:

| Line | Where | What it names |
| --- | --- | --- |
| `batonly: send_task: send refused: <kind>` | `relay_backend.rs` `prepare` | the check that refused before anything is sent (`validate::send_problem`, `SendProblem::kind`): `unverified`, `grant_expired`, `empty_prompt`, `prompt_too_long`, `skill_not_offered`, `mode_not_allowed`, `free_used_with_files`, `caps`, `files_not_accepted`, `file_too_large`, or a coded problem's code |
| `batonly: send_task: requester failed: <kind>` | `relay_backend.rs` `send_invalid` (the send, the minting send, the send with files, the key ceiling) | the requester's failure by its variant (`RequesterError::kind`): `data_dir`, `store`, `relay`, `invalid`, `seal`, `redeliver`, or a coded error's code |
| `batonly: send_task failed: <kind>` | `lib.rs` `send_task` (`send_failure.rs`) | every failure of the command: `files_picked`, `attachments`, `attachments_stopped`, `send_stopped` (the send panicked off the main thread), or the backend's error by its code or variant (`BackendError::kind`): `unknown_agent`, `unknown_task`, `invalid`, `wrong_state`, `other`, or the code of a `Refused` or `Coded` error |

A refused check so writes two lines (`send refused: skill_not_offered`, then `send_task failed: invalid`; a coded problem names its code in both), and so does a requester failure. What A sees is unchanged: the same text, the same codes.

## The cause on Tess's Mac: a card with no note (fixed here)

A card passed from "Use a friend's agent" with its gaps filled and no note has an empty text: the app's channel sends the friend's page's own shape (`wire.mjs` `passBody`): the gaps in `card` and, as text, only the notes. B's connector builds the agent's words from the sentence and the gaps, then the note (card.md; `cards.rs` `build_words`), and its gate admits a first pass with no text part (`orchestrator/inbound.rs`, C18). The app's requester takes it too (`Requester::send_task`: "a first pass of a card carries the friend's words in its gaps: its notes may be empty") and then sends no text part. Only the app's own pre-check, `validate.rs` `send_problem_at`, refused it, as `write what you want the agent to do`, which reached the page as text and was logged `send_failed`.

**The change (security-sensitive: a validation relaxation in the app).** `send_problem_at` takes the requester's rule: an empty or blank prompt now passes only when the request carries a card with gaps (`card.gaps` present: a card's first pass). An empty prompt with no card, or with a card that only asks for a change (`change_of`, no gaps), is refused as before (`empty_prompt`). Nothing changes in the requester, B's gate or the protocol, and every other check (skill, mode, caps, the gaps' own checks at B) runs as before. The request that leaves is byte for byte the friend's page's.

**Not built: the sentence in the text.** Building the text from the card's sentence would have sent B's agent the sentence twice: B's connector writes the sentence itself and adds the friend's text after it as the note.

## Not changed here

- The page still logs `send_failed` for a refusal with no code (`friendChannel.ts`, in #1930); the lines above name it.

## Tests

- `crates/batonly-client/src/validate_kind_tests.rs`: each named check, with the text A sees unchanged; a card's first pass with no note (and with one) passes; an empty prompt without a card, and a change with no words, are still `empty_prompt`.
- `apps/desktop/src/lib/friendCardPrompt.test.ts`: the page mounted as the app mounts it; a card with no note leaves with the gaps in `card` and an empty prompt, and with a note, the note as the prompt.
- `apps/desktop/src-tauri/src/send_failure_tests.rs`: every `BackendError` and `RequesterError` named by code or kind, and the line holds no text.
