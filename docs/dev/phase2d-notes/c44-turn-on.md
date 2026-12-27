# C44 part 3b: the first turn-on, in the sharing window (#1445)

What part 3b builds, and the rulings it rests on. Part 2 adds "Copy invite link" (after C16's key box); part 4 adds the
lookups.

## What changed

- **One way to set sharing up.** `sharing_turn_on` (`apps/desktop/src-tauri/src/turn_on.rs`) is the only command that
  creates the connector's setup or installs the service. It is in `WINDOW_ONLY` for `sharing`, checks the window's
  label, then the terms, and takes no path, program or agent from the page. `share_create` and `connector_install` are
  gone; `connector_keep_sharing` from `main` refuses `turn_on_in_sharing_window`, with nothing asked, whenever turning
  on would write the service unit (`keep_sharing_from_main`). Switching on or starting a unit that is there is as before.
- **One question before anything is written** (Steerer's ruling (a)): "Turn sharing on?", Dee's short text, built from
  the same constants as the main window's turn-on (`BACK_ON_TITLE`, `BACK_ON_WORDS`, `BACK_ON_NOBODY_WORDS`). Its yes
  covers the setup, the check and the install; the install's own question is no longer shown.
- **The fixed agent ID** `shared-agent` is used only for a setup the app makes now. A place that is set up already is
  never made again, so an ID made before is never renamed. A new OpenClaw setup is refused before the question when
  OpenClaw already has an agent with that ID (as OpenClaw normalises IDs; `config_agent_with_id`), or when its config
  can't be read: `patch` replaces `agents.entries.<id>` whole, and nothing of the owner's is written over. Hermes is
  Batonly's own profile folder (`batonly-shared/hermes/<id>`), so nothing is checked for it. No marker proves an entry
  is Batonly's, so Batonly never takes one over (Petra sizes a marker separately).
- **No AI key question in 3b.** A Hermes share with no key passes the check when `model_key_not_set` is its only failing
  line (`turn_on::passed`) and runs until part 2 asks for the key.
- **Program choice.** Rust picks from a fresh detection, OpenClaw first, then Hermes (`pick`, as `PROGRAM_ORDER` and
  `canShare`). Nothing ready is `share_nothing_ready`, with the program found but not ready, if any.
- **Subscription warning (G21), Steerer's ruling A, Sam's choice B.** For OpenClaw, a subscription sign-in found by the
  check, with providers not in the record, stops before the install (`stop_for`): the subscription warning (Dee's
  words, no tick box); Continue presses again, which asks "Turn sharing on?" again ("This is the last step. …") before
  anything installs. A set-up place checks first, so the warning comes before any question there. Hermes never shows
  it. (Until the follow-up this was an own-devices screen behind a switch, `OWN_DEVICES_ON_TURN_ON`, off, with a stop
  line in its place; both are gone. See `c44-subscription-warning.md`.)

## The sharing window

- "Share your agent" (`ShareStart.svelte`, words in `lib/shareStart.ts`): Dee's title and sentence, Sam's background
  line (`BACKGROUND_LINE`), one button "Turn sharing on". Nothing is asked when it opens. The question's own ends that
  are not a yes (Cancel, too fast, another question open, too soon, no answer) leave the screen as it was.
- Which program (C44 part 2b, `c44-part2b.md`): with both programs found and sharing never set up, Dee's grey line
  under "Turn sharing on" names the program it sets up, with a link to the other. For people, right after the step
  that turns sharing on for the first time, Dee's line: "Batonly shares one agent program, OpenClaw or Hermes. It is
  chosen the first time you turn sharing on, and this version can't change it afterwards."
- While sharing starts, the main window's lines: `STARTING_WATCH_LINE` while it reads the offer screen every
  `SHARING_WATCH.everyMs` for up to `SHARING_WATCH.forMs`, then `startFailure` ("Sharing is taking a while", Check
  again). It then still reads every `ON_RECHECK_MS` (15 s) while it shows that, and goes on once sharing answers
  (C106, `c106-share-window-stale.md`). A check that does not pass is `needsFixingFailure` with the failing lines' own sentences (`failReasons`).
- Dee's words for `share_nothing_ready` (per program, or neither) and `share_agent_id_taken` are in `lib/failure.ts`.
  `share_openclaw_config_unreadable` has Dee's words ("Sharing can't start yet", "Check again" and "Copy details"). The details carry the code only, not which of the two causes (can't open, not valid) it was.
- Once sharing answers, the window shows "What should your agent offer?".

## The main window

- "My agent" with an agent ready and not shared opens the `sharing` window on "Share your agent"
  (`sharing_open("turn_on")`). So does the old door to the setup (the pair dialog's button, a state the door can't
  place). "Show Batonly where it is" (nothing found) keeps the Hermes folder choice (`ShareWhere.svelte` with
  `ShareHermesPick`, its words unchanged); a choice that passes opens the sharing window too.
- "Turn sharing on" for a share that is switched off stays in the main window (`ShareAgain`). When turning on would
  install, it opens the sharing window and closes (`TURN_ON_IN_SHARING_WINDOW`); `ShareInvite`'s keep step does the same.
- Removed: `ShareSetup.svelte` (its found, name and check steps) and `ShareSetupFound.svelte`. Kept until part 2:
  `ShareInvite`, "Pair someone", `INVITE_HELP`, `ShareAgain`, `ShareRemove`, `ShareDevices`; old `batonly://` links
  still open the pair dialog.

## Tests

- Rust: `turn_on::tests` (order, refusals, no create or install without the yes, the second yes, OpenClaw only,
  the window lists), `connector_service::tests::from_main` (main can't install), `windows::tests` (window-only),
  `config_agent_with_id_tests`.
- Vitest: `shareStart.svelte.test.ts`; the entry-path, My agent and pair-dialog tests were changed for the new route.
  Tests of the removed screens went with them (`shareSetup`, `shareOwnDevices`, and the vitals of setup screens 1 to 3).

## Subscription sign-in (G21)

- Sam's choice B (C44 follow-up, `c44-subscription-warning.md`): a subscription sign-in shows the subscription warning
  on the first turn-on and in `ShareAgain` (turning a switched-off share back on). The interim stop ("Sharing needs an
  AI key for now.") and its switch `OWN_DEVICES_ON_TURN_ON` are gone. In `ShareAgain` the warning is the page's:
  `connector_keep_sharing` runs no check.
- A check that can't run stops the turn-on in both places (Randy): on "Share your agent" as the command's error, in
  `ShareAgain` in the same box (the code's words, or the general ones with "Try again"). `ShareAgain` used to go on
  without it (G28e-N2).
- On a new setup the setup itself (`connector.toml`) is written before the stop: the check needs it. Nothing is
  installed or started (Randy's ruling: accepted; `turn_on::tests::a_subscription_stop_leaves_no_service_installed`).
- Tests: `turn_on::tests::own_devices_on_*`, `the_warning_is_on_the_path_for_openclaw_only`,
  `hermes_and_an_api_key_go_on_without_the_warning`, `shareStart.svelte.test.ts`,
  `shareAgainSubscription.svelte.test.ts`, `shareFlow.svelte.test.ts`.

## Open

- The install inside `sharing_turn_on` answers its own question with yes, so the line its question added when the
  app's checks found something about where Batonly is kept ("If sharing stops after you update Batonly, turn it on
  again.", e.g. a Homebrew Cellar copy) is no longer shown on the first turn-on. The refusals for a disk image,
  Downloads or a translocated copy are unchanged. Words for this belong to Dee.
- Windows: `install_after_turn_on` (the sign-in task path) has unit tests only on macOS-shaped hosts; it waits for the
  Windows pass on a real computer (G18).
- Focus: when "Turn sharing on" gives way to the starting line, and after Cancel on the second question after the subscription warning,
  focus is not moved back to a control.
