# C60 PR 5: put away what is kept for later (#1461)

The "keep for later" rows (B) of the C59 inventory (`docs/dev/phase2d-unused-code-inventory.md` § 3), as the C60 audit
on #1461 lists them. "Put away" is the inventory's own meaning: no screen reaches it, it still compiles, and its tests
still run. The way is the one the inventory names: stop mounting the component and stop exposing the Tauri command
(take it out of `generate_handler!`), with the files left in place.

## What is put away (count: 3 screens off every screen, 2 banners and 1 Settings part removed, 14 commands unregistered)

| Row | What no screen opens now | How |
| --- | --- | --- |
| B1 | `KeyLimitsSheet` (and `ProviderBudget` inside it) | Its mount in `App.svelte` and Settings' "Spending limit per task … Change…" line are gone. Commands `key_limits`, `set_key_limits`, `preview_key_limits` unregistered |
| B2 | `BillingSheet` | Its mount in `App.svelte`, Settings' "AI billing … Set up… / Change…" line, and the two banners whose "Fix" opened it (`billing-banner`, `billing-late-banner`) are gone; the window no longer reads `ai_billing_status`. The six `ai_billing_*` commands unregistered |
| B3 | `AutoPaySetting` | Its one mount in `SettingsDialog.svelte` is gone (the row says so). `auto_pay`, `set_auto_pay` unregistered |
| B5 | starter, the app part | `send_again_you_pay` unregistered (with `auto_pay`, `set_auto_pay`, all of `starter.rs`'s commands are out). `lib/starter.ts` stays: `resend.ts` and `sendError.ts` use its pure helpers. The engine, the proxy and the CLI are not touched (the row says so) |
| B6 | own devices | `mark_own_device`, `unmark_own_device` unregistered (no front-end caller). **`share_own_devices` stays registered:** the row assumed `ShareAgain` would be removed (A4), but Petra ruled on 17 Dec that `ShareAgain` stays as the live "Turn sharing on" screen, and its subscription warning reads and records the owner's yes with `share_own_devices` (`ShareAgain.svelte:325`, `:373`). Taking it away would break that screen |

Not here: B4 (`PayInstead`, `payInstead.ts`), which C60's dead-code PR takes with `TaskDetail`. `SendDialog` and
`TaskDetail` still import `BillingSheet` and `KeyLimitsSheet`, but neither can be opened (`SendDialog`'s `sending` is
never set; nothing imports `TaskDetail`); the dead-code PR removes them.

Each of the 14 commands is also out of `APP_COMMANDS` (`app_commands.rs`), out of `capabilities/main.json` and out of
the AP-5 list in `docs/security/threat-model.md`, which the tests hold equal to the handler list. Each command stays a
`#[tauri::command]` in its file with `#[allow(dead_code)]` and a "C60 (#1461): put away" note; rustc treats an allowed
item as used, so what only it calls stays without warnings. The two page-opening billing commands also allow
`clippy::unused_async` (it was quiet while they were registered).

**The key file (Petra's ruling, 17 Dec).** The self-review found that the AI billing banner was the only place a
saved management key that can't be used (a key file other users can read) was said. Dee did not accept the engine's
sentence (a shell command and a path) in the main window, and Petra ruled: no alert in the main window for a key
nothing there uses (the plain warnings keep leaving it out, `without_key_warning`), and instead Batonly sets
`<data dir>/openrouter-mgmt` to owner-only (600) at start, by itself, with an `app.log` line and no question
(`key_file_mode.rs`, called in `setup` before the backend starts, relay backend only). The mode is set through the open
file, only if it is still the plain file looked at; a symlink is not followed; nothing but the mode changes. Where it
can't be set (another user's file, a read-only disk) only a line is logged. Windows: nothing (no such mode). The
engine is not touched. Deleting or revoking the unused key is on Petra's later list. The log lines:

- `batonly: management key file <path> could be read by other users (mode 644): set to owner-only (600)`
- `batonly: management key file <path> can be read by other users (mode 644) and could not be set to owner-only: <why>`
- `batonly: management key file <path> is not a plain file: its mode is left alone`
- `batonly: management key file <path> could not be looked at, its mode is left alone: <why>`

No replacement is needed: the new design does not use these (inventory § 3), so nothing new has to be shown working
first. What reads the stored key and ceiling inside Rust (`send_task`'s key-save turn, the ceiling check, the starter
admission) is unchanged.

## Tests

- Removed: 2. `lib.rs` `the_key_problem_is_left_to_the_billing_banner` (it named the banner that is gone; the same
  check, that the key's problem raises no alert, is now `key_file_mode_tests.rs`
  `a_key_that_cant_be_used_raises_no_alert`). `keyLimits.svelte.test.ts` "has a line in Settings that says the limit,
  and one that says it has to be set again" checked the Settings line that is gone. The other Settings tests lost only
  the `onBilling`, `onKeyLimits` props (`firstrun`, `keyLimits`, `relayErase`, `rotation`, `settingsSharing`,
  `settingsSmallScreen`, `shareDevices`).
- Added, new files: `apps/desktop/src/components/c60PutAway.svelte.test.ts` (4: no billing banner and no billing read
  in the window; Settings opened from the window has no AI billing, spending limit or automatic pay; Settings alone
  reads nothing put away; no reachable file imports a put-away component; all four fail on the code before this
  change), `apps/desktop/src-tauri/src/put_away_tests.rs` (4: none of the 14 is registered or listed, none is granted
  by a capability file, each is still a command in its file with the note, `share_own_devices` stays) and
  `apps/desktop/src-tauri/src/key_file_mode_tests.rs` (6, unix: a readable file becomes 600 with its log line and
  keeps its content; the start step sets the data folder's file; no file is nothing to do; a symlink is not followed;
  another user's file is only logged; a key that can't be used raises no alert).
- The put-away code's own tests still run and pass: vitest `billing.dom.test.ts`, `keyLimits.svelte.test.ts`,
  `freeTasks.svelte.test.ts` (mounts `AutoPaySetting` directly), `billing.test.ts`, `billingCheck.svelte.test.ts`,
  `keyLimits.test.ts`, `ownDevices.test.ts`, `payInstead.test.ts`, `starter.test.ts` (9 files, 192 tests); Rust
  `billing::` 19, `key_limits::` 2, `starter::` 1, `own_devices::` 7.

## Commands run (17 Dec, on this branch)

- `pnpm check` (svelte-check, `--fail-on-warnings`): 0 errors, 0 warnings.
- `pnpm test` (vitest): 172 files, 2,291 tests passed.
- `cargo clippy --locked -p batonly-desktop --all-targets`: nothing in `apps/desktop`.
- `cargo test --locked -p batonly-desktop`: 844 passed.
- The key-file step (`key_file_mode.rs` and its tests) came after that run, under the Mac load rule of 17 Dec 15:21
  (no local cargo): it is built and tested by CI only.
- The tests that read the edited docs: `cargo test -p batonly-connector --lib -- doc_methods doc_tables planned_ops`
  (17), `-p batonly-core --lib -- friends` (5), `-p batonly-client --lib -- pairing` (42): all passed.

## Callers, grepped before and after

`git grep -nE "ai_billing_|key_limits|auto_pay|send_again_you_pay|share_own_devices|mark_own_device"` over all
crates, the front end, docs and test mocks: 615 lines before, 576 after. The only files that changed are
`app_commands.rs` (15 to 1: `share_own_devices`, which stays), `lib.rs` (23 to 9: the 14 handler entries; the
functions, their tests and `share_own_devices`' entry stay), `threat-model.md` (19 to 5 plus the new dated entry) and `ui-contract.md`
(39 to 42: the put-away notes). The engine, CLI and client crates (`batonly-client` own-device and starter code,
`batonly-cli` `host.rs`, `task.rs`) are unchanged, as the rows say. `BillingSheet` is imported only by `PayInstead`,
`SendDialog`, `TaskDetail` and its test; `KeyLimitsSheet` by `SendDialog`, `TaskDetail` and its test;
`AutoPaySetting` by its test only.

## Docs

Each note at its topic: `ui-contract.md` § 0.1, § 2.9.2, § 2.12.4, § 2.12.5; `threat-model.md` AP-5's summary line
and a dated entry (2026-12-17) after the last 2026-12-16 one; `connector.md`'s `openrouter-mgmt` row; the desktop
`README.md`'s AI billing paragraph.
