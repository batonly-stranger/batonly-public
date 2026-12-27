# C89 (#1777): the key-store error says what to do, in Dee's words

Should line: the key-store error the owner can see no longer tells them to delete their keys or data folder; it says in Dee's words what to do, matching the doctor and connector.md, and docs/dev/key-storage.md says the same (found by the C17 investigation, 17 Dec).

## What changed

- **App (Mac and Windows).** New code `key_store_identity_gone` (the connector refused to start; `start_error.rs`) and `app_key_store_identity_gone` (the app's own start; `warnings_view`, via `take_key_store_failure`). `failureFor` in `lib/failure.ts` gives Dee's Mac or Windows words (`identityGoneCause`), by the webview's user agent (or `opts.platform`). The raw line, which named a file, no longer reaches the screen from the window.
- **Terminal and docs.** `KeyStoreError::IdentityMissing` says: restore the key store from a backup; do not delete `keys/key-location.key` or the data folder, because that makes a new identity and every pairing is lost. The same in the doctor's key-storage row, connector.md and key-storage.md (three places there). "re-pair: delete ..." is gone everywhere it appeared.
- **Tests (new files).** `crates/batonly-core/tests/key_store_words.rs` (the message, and a scan of shipped code and docs/dev for any "delete" of the key record or the data folder that is not a "do not"), `apps/desktop/src/lib/failureKeyStoreIdentityGone.test.ts` (words per platform), `key_store_identity_gone_tests.rs` and `start_error_identity_gone_tests.rs` in src-tauri.

## For Bob and Petra

- **The app's own window has no "Check again" button.** Its red box (`start-failure`) offers "Copy details" only, so Dee gave it its own step (17 Dec): put the backup back, quit and open Batonly again, and if the box comes back press “Copy details” and tell us with “Send feedback” in Settings. Settings is reachable while the box shows: it is a banner in the main window (App.svelte), with the Settings button and the sidebar usable. The connector-start surfaces (`SharingSwitch`, etc.) have "Check again" and keep her first step.
- **The "paused" variant is not built.** C61's pause (PR #1928) is not on the tip. It drops in where a start error is shown while sharing was running: first line "Sharing is paused." and the cause without ", so sharing can't start" (`identityGoneCause` in `lib/failure.ts` would take a `paused` flag, as the other paused causes do).
- The "Forgetting a device's items" section of key-storage.md still says to remove the data directory after an uninstall; that is a deliberate removal, not a fix for lost keys, and its words changed only to avoid the scan.
- Linux gets the Mac words in the app (the app runs on Mac and Windows only).
