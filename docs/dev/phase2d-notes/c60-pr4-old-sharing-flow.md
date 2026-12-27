# C60 PR 4: the old sharing flow (#1461), notes

PR 4 of the five C60 pull requests (the split in the C60 audit on #1461, 17 Dec). Petra shrank it on 17 Dec: each
item goes only where a search shows no live caller; anything still used stays, with the reason. Petra's rulings the
same day: `ShareAgain` stays (it is the live "Turn sharing on" sheet; a later list), and `PairDialog` stays.

## What was removed

| Item | Why it could go | Replaced by |
|---|---|---|
| `stepFailureUnknown` in `lib/shareFlow.ts` | No caller anywhere (app, tests, docs, Rust), and none since C50 (#1570) added it | Nothing: it never had a caller. A failed step's words come from `flowErrorText` and `againErrorText`, which stay |

Tests removed with it: 0 (it had none).

## What stayed, and why

| Item | Live caller |
|---|---|
| `ShareLeftOver.svelte` | `ShareAgain.svelte:28` imports it and mounts it on "Sharing is on" (`:461`). `ShareAgain` stays (Petra) and is not edited here |
| `ShareSetupCheck.svelte` | `ShareAgain.svelte:17` imports it ("Is everything ready?", `:444`; item 895's "Show these settings" opens it from the sharing window) |
| `ShareHermesPick.svelte` | `ShareWhere.svelte:8`. `ShareWhere` is live: "Show Batonly where it is" on "My agent" when nothing was found (`MyAgentStart.svelte:248` -> `App.svelte` `handOver("where")` -> `:925`) |
| `lib/shareFlow.ts`, every other export | Each has a caller in a live screen, in `lib/`, or in the same file. Some are called only inside the file or by tests, and stay under the rule (tests count as callers): `SHARE_PLATFORMS`, `SHARE_ENTRY_ENABLED`, `TURN_ON_NOT_NOW`, `OTHER_ACCOUNT_PROGRAM`, `NO_MODEL_KEY` and `flowErrorText` (inside the file and in tests; `flowErrorText` also feeds the failure-words contract test), `WatchEnd` and `SharingReading` (inside the file) |
| `lib/shareFlowApi.ts`, all twelve members | `keepSharing`, `paired`, `needsRewrite`, `trouble`, `restart`, `sharing`: `ShareAgain`; `devices`: `AiKeySetting`; `clearLeftOver`: `ShareLeftOver`; `canSetUpAgain`, `showsSharing`: `App`, `MyAgentStart`; `startError`: `ShareAgain`, `SharingSwitch`, `TermsSharing`; `remove`: `ShareRemove` |
| `lib/shareSetup.ts`, every export | Each has a live caller, is used inside the file, or (`verdictHint`, `problemWords`, `setupErrorText`) is called by tests, which the rule counts: `setupErrorText` feeds the failure-words contract test (`lib/failureWords.test.ts:56`) |
| `share_setup.rs`, all seven commands | All in the handler list (`lib.rs`) and `app_commands.rs`, and each has a live front-end caller: `share_detect` (`MyAgentStart` via `shareSetupApi.detect`), `share_key_save` (`AiKeyBox`), `share_check` (`ShareAgain`), `share_openclaw_remove_defaults` and `share_openclaw_restore_settings` (`ShareSetupCheck`), `share_openclaw_put_back` and `share_openclaw_put_back_failed` (`PutBackLine`). Every `pub(crate)` item is used by another module or inside the file |

## The old door is closed

`components/oldSharingFlowClosed.svelte.test.ts` (new, 8 cases with the macOS and Windows rows) mounts the real
`App` and shows:

- the old screens (`ShareEntry`, `ShareSetup`, `ShareSetupFound`, `ShareInvite`, `ShareDone`, `ShareOwnDevices`) are
  gone and `App.svelte` neither imports nor mounts any of them; the share screens the main window can show are
  exactly `where`, `devices`, `again`, `on`, `remove`;
- the door's old "setup" answer opens the `sharing` window (`turn_on`), and a computer never set up gets the `sharing`
  window from "My agent": none of the old screens' test ids shows (ids read from the screens' last versions, none used
  by a live screen), none of the old link and grant `api` calls is made, and no `share_create` or `connector_install`
  is sent;
- what stays works: "Turn sharing on" with sharing switched off opens `ShareAgain`, and "What your agent offers"
  while sharing runs opens the `sharing` window on its offer screen.

A check that it catches a reopened door: adding `"setup"` back to `App.svelte`'s share states fails it.

## Searches

Before and after, over `apps/`, `crates/`, `docs/` and the test mocks: `git grep -w stepFailureUnknown` found only
its definition before and, after, only this note. The component, export and command searches above were run the same way.
