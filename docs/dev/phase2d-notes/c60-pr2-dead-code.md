# C60 PR 2 (#1461): unreachable dead code, notes

PR 2 of the five in the C60 audit (#1461, comment 7796956084, read at `b70e29cfc`): the screens nothing can open.
Nothing that a person can reach in the app changed.

## What went, and what replaced it

| Removed | Inventory row | Why it was unreachable | Replacement, shown working |
|---|---|---|---|
| `components/SendDialog.svelte` (the old "New task" box), its mount in `App.svelte` and its state (`sending`, `resendOf`, `resendBasis`, `onSent`) | A9 | Nothing set `sending = true` since C53 | "Use a friend's agent" (`FriendsAgent`), C53: #1753 and #1803, merged 16 Dec |
| `components/Inbox.svelte` (the old task list) | A13 | Nothing imported it | Owner side: C46, #1656, #1661, #1675; friend side: C53, #1753, #1803 |
| `components/TaskDetail.svelte` (the old task page) | A13 | Nothing imported it | Same as Inbox |
| `components/StatusBadge.svelte` | A13 | Only Inbox and TaskDetail imported it | Same as Inbox |
| `components/PayInstead.svelte` | B4 | Only TaskDetail imported it | None needed: B4 is the later "a friend pays" step. The inventory left B4 to Bob ("either way"); Bob chose remove |

Kept, because something still imports it: `lib/payInstead.ts` (`AutoPaySetting`, B3, imports it; its test
`lib/payInstead.test.ts` stays).

## Tests

248 tests went with the removed screens (2,288 front-end tests before, 2,040 after, all passing):

| File | Before | After |
|---|---|---|
| `resend.svelte.test.ts` (file removed) | 117 | 0 |
| `freeTasks.svelte.test.ts` (Send dialog, task page, Pay instead; the auto-pay setting stays) | 51 | 11 |
| `keyLimits.svelte.test.ts` (the "Use $X" way out and the Send dialog's grant notices) | 60 | 41 |
| `plainChat.svelte.test.ts` (file removed) | 15 | 0 |
| `usageLine.svelte.test.ts` (file removed) | 15 | 0 |
| `consent.svelte.test.ts` ("the Send dialog", "A's task view") | 89 | 76 |
| `ownDeviceLink.svelte.test.ts` (file removed) | 10 | 0 |
| `renamedResults.svelte.test.ts` (file removed) | 10 | 0 |
| `reverify.svelte.test.ts` ("a task on a pair that needs a re-check") | 149 | 142 |
| `billing.dom.test.ts` ("setting up paying for AI from the Send dialog") | 22 | 20 |

`sheetsSmallScreen.svelte.test.ts` loses `SendDialog` from its list of sheets (its count is unchanged).

New: `components/c60NoNewTaskBox.svelte.test.ts` (7 tests). The real App, with a shared agent present, shows no
"New task" box after any press in its side list, and "Use a friend's agent" opens the friend's page. None of the five
files exists, and no source file imports one. `App.svelte` keeps no `sending` or `resendOf`. With all five files put
back and `sending` set to true, all seven fail; with only the old box back, the screen test and its two source tests
fail.

## Searched before and after

`git grep` over the whole repository (every crate, the front end, docs, tests and scripts) for `Inbox`, `TaskDetail`,
`StatusBadge`, `PayInstead`, `payInstead` and `SendDialog`:

- No Tauri command, `api.ts` wrapper, `guard.md`, `errors.md` or threat-model row is removed: this PR removes screens
  only, so the command lists are unchanged. The Rust `Target::Inbox` in `notices.rs` and the engine's `record::Inbox`
  are other things with the same name.
- Changed: `docs/dev/glossary.md` (the removed files' lines), `apps/desktop/README.md` (what `src/components/` holds),
  the comment at the top of `OwnDeviceGuide.svelte`.
- Left as they are: the line references to `TaskDetail.svelte`, `SendDialog.svelte` and `Inbox.svelte` in
  `docs/dev/ui-contract.md` (they describe the UI the contract was written against), the inventory and the notes of
  earlier PRs (records); the `where` text of `mode3_mismatch` in `lib/failureWords.ts`, which names the old task page
  (C51's catalogue; it goes with the sentence when the friend's page shows Mode 3 failures); the `attach.rs` row of
  `apps/desktop/README.md`, which describes the Rust side's file picks.

## Left with no caller by this removal (not removed here)

For Bob, for a later C60 PR. The inventory says each Rust command is decided after the new screens call what they need.

- `api.ts` wrappers with no caller outside tests: `answer`, `cancel`, `explainReason`, `forgetPicks`, `forgetRestore`,
  `pickFiles`, `restoreFiles`, `resubmit`, `revealResults`, `send`, `sendAgainYouPay`.
- Library files with no importer outside tests: `lib/abandoned.ts`, `lib/actions.ts`, `lib/billingCheck.svelte.ts`,
  `lib/declineNote.ts`, `lib/renamed.ts`, `lib/sendError.ts`, `lib/sharingWords.ts`. Per the inventory, `actions.ts` has
  safety-state lines that C53 must keep.
- `components/OwnDeviceGuide.svelte` (C58): only the old task page opened it.
