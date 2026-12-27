# C106 (#1853): the main window follows the connector's state

Written 16 Dec 2026 by Bob's builder. The main window said "Sharing is off. Nobody can pass you a card until you turn it on." while the connector ran and served cards: `MyAgentStart` and `SharingSwitch` read `connector_state` once (on mount), and "Turn sharing on" hands over to the `sharing` window and closes at once, so the main window's one read came before the install.

## What changed

- `SharingSwitch` and `MyAgentStart` listen to `api.onConnectorState` (the Rust watcher's `connector-state-updated`, the same helper `AiKeySetting` uses) and read again on each event. They let go of the listener on destroy (also when the listener was still being set up at destroy).
- Last event wins. `SharingSwitch` numbers its reads and only the newest sets what is shown. `MyAgentStart` keeps its one-read-at-a-time guard; an event during a read marks "read once more", and the older answer is dropped. An event read is quiet (`look(true)`), so the page does not blank.
- `spawn_follow`/`follow` (`control_client.rs`) logs `batonly: connector socket: running` once the live connection is set. `ended` is now logged each time it happens (it follows a `running`); failure codes are still logged once per change. No test or doc listed these lines.

## Why a reopened window said off too (Tess, run 49753573265)

Closing the main window only hides it (`background.rs` `close_requested`, `window.hide`), and the tray's open is `show_main` (show, unminimize, focus): the same page and the same two components come back with the read they made at the first mount, before the install. Settings mounts a new switch each time it opens, so it read on. Both read the same `connector_state`; there is no second source and no cache. `sharingState` maps `running`, `starting` and `needs_restart` to on. The log line `connector socket: starting` is the follow loop's `Unreached::Starting`, logged once per change; before the new `running` line a healthy connection logged nothing after it.

So the two components also read again when the window gets the focus (at most once in 2 s), in case an event did not reach a hidden window.

An event or focus re-read reads the connector's state only (`reads.running`, `reads.setUpOff`), never `reads.detect`: Rust runs one detection at a time (`share_detect_busy`), and the `sharing` window's open and `sharing_turn_on` run it too. The detection runs on the first look, on a press ("Check again", a turn-off), and when a shown on or off turns into neither (taken off this computer). A re-read that fails or can't tell keeps what is shown (`SharingSwitch` keeps its screen on a failed read, except for `no_connector`). Since the Mac run on tip 72d82dc8 (Tess, 17 Dec), a state re-read that failed (refused past #1885's two read places, or too slow) is also tried again every 2 s, up to 15 times in a row (`lib/rereadLater.ts`); a new event or focus gives the tries back. Never during a turn-off, and never the detection.

## Other places that read the state once (main window)

- Tray: already live. `OpenclawSavedNotice`, `HermesSavedNotice`: read on focus and on a timer. `FriendsNotice`: its own status read. `SettingsDialog`: holds `SharingSwitch`, fixed by this change. Devices dialog: reads no sharing state.
- `App.svelte` `shareDoor`: reads when pressed, so it is fresh.
- Not fixed: `TermsSharing` (the "turn sharing off" part of the terms screen, `TermsScreen.svelte`, and inside `ShareAgain`) and `ShareAgain` (the "Turn sharing on" screen, drawn over the main window in `App.svelte`) read once per screen. They are not the state line of "My agent"; adding a listener there needs care with the turn-off message they keep.

## Tess, on a Mac build

Turn sharing on from the main window. The window must flip to "Sharing is on." without opening Settings.

## Starting is not on (Petra, #1853; Tess, Mac, PR 1902 build 87425bbe, 17 Dec)

While the connector is starting (waiting on the keychain prompt, say), `sharingState` reads `starting` as on, so the main window said "Sharing is on." about a minute before the tray, which said "Sharing is starting". `SharingSwitch` and Settings' state line (`TermsSharing`) now say the tray's words, "Sharing is starting." (`STARTING_LINE`, `lib/sharingSwitch.ts`), and "Sharing is on." only once the state is `running`. A start that fails or a keychain prompt that is denied reads as not running ("Sharing isn't working."), never on. `sharingState` is unchanged (the tray and the other readers keep it). Tests: `components/sharingStarting.svelte.test.ts`.

Petra's Must (same day; Tess, Windows, 1902 and 232 MSIs): right after the app starts, and right after "Turn sharing on", the sign-in task runs but its socket does not answer yet, so the state reads `connect_failed`. The window said "Sharing isn't working. Batonly can't tell whether sharing is on.", and the "Turn sharing on" screen said "Sharing state unknown". `socketNotUpYet` (`lib/shareFlow.ts`: `connect_failed` while the service manager says the task runs) is now starting too:
- `SharingSwitch` and Settings' line say "Sharing is starting."; the switch does so for at most the start watch (`SHARING_WATCH.forMs`, 2 minutes), then "Sharing isn't working.".
- `shareFlowApi.sharing` answers `starting`, so the "Turn sharing on" screen watches it as it does `starting`. `troubleOf` no longer calls it unknown.
- `connect_failed` with no task running is unchanged.

The tray follows the same rule (Tess, Windows, 1909 MSI: 12 s after a restart the tray said "Sharing isn't working" while the window said starting). `tell_tray` keeps a clock of reads in a row that are `connect_failed` while the task runs (`not_up_for`, any other state resets it, a failed read moves nothing), and `tray_line_after` says the tray's own "Sharing is starting" for them within `START_WATCH` (2 minutes), then "Sharing isn't working". Tests: `connector_service/tray_starting_tests.rs`. The window's clock moves only with a read that is shown, whichever line it gives (Randy's review: an older look whose answer is dropped, or a gateway or waiting line in between, no longer leaves an old clock behind).
