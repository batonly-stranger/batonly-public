# `window_failed`: its own words (#1842, Dee 16 Dec)

"Batonly couldn't open the sharing window. Try again, and if it keeps happening, quit Batonly and open it again."

Buttons: "Try again" and "Copy details". The title is the screen's own "Batonly couldn't finish this" (Dee gave none). In `apps/desktop/src/lib/failure.ts` (`window_failed`); shown through `lib/sharingOpenFailure.ts` (`openFailure`) by the six sites fixed in #1842: `App.svelte` (four), `ShareKeyStep`, `AiKeySetting`, `ShareAgain`, `OwnerNoticeList`, `FriendsNotice`.

Callers that keep their own handling of a failed `sharing_open`: `MyAgentStart.svelte` (`offers`, `failureFor` directly: the same words, "Try again" and "Copy details", in its own box); `SharingSwitch.svelte` (`failureFor` directly, but a failure with "Copy details" shows its fixed `ON_FAILED` line, "Batonly couldn't turn sharing on. Try again.", so the new words do not reach the switch); `SixWordsSwitch.svelte` (its own `failedPressLine`).

The quit clause rests on one fact: quitting the app does not stop sharing for friends already in. On exit the app only withdraws an unfinished pairing invitation (`sharer_pair.rs` `withdraw_on_exit`, called from `lib.rs` `RunEvent::ExitRequested | Exit`); nothing on that path stops the connector service (launchd, systemd, or the Windows sign-in task): it is not stopped by app exit. The Settings line says the same: "It stays on while Batonly's window is closed and after you restart the computer." (`lib/sharingSwitch.ts` `ON_STAYS`).

Since the Windows blank-window fix (#1842), `sharing_open` also answers `window_failed` when a new window's page has not said it is ready within 10 s (the window is closed): the same words and "Try again", where a blank window stayed before. On "Is everything ready?" (`ShareAgain`, the step Tess pressed) that is the box; on `SharingSwitch` it is the `ON_FAILED` line above.

`window_failed` is also the code of `card_box_open` and `sharing_open_first` (the `decide` and first-open windows). Where those callers show the code through `failureFor`, they get these words ("the sharing window"); today only the `sharing_open` callers do.
