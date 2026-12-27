# C106 (#1853): a denied keychain prompt stops the connector until sharing is turned on

Written 17 Dec 2026 by Bob's builder (Petra's ruling, Should; Tess, Mac, merge-train/235).

After the owner pressed Deny at the connector's keychain prompt, the prompt came back about every minute. The connector's start failed and it exited with an error; its LaunchAgent restarts any failed exit (`KeepAlive` `SuccessfulExit = false`, `ThrottleInterval` 30 s, `service.rs`), and each start read the key store again.

- **The code.** `batonly-core` tells the denied prompt apart: the keychain store passes `errSecUserCanceled` (-128) on as a platform failure holding the Security framework's error (`os_store.rs`, `KEY_STORE_CANCELED`, `key_store_canceled`). A locked keychain and every other failure keep their text.
- **The stop.** On that code, `batonly connector run` (and the `batonly-connector` program) logs the error, writes the `keychain-denied` marker in the connector folder (`daemon/keychain_denied.rs`) and exits 0, which launchd does not restart. A later run that finds the marker (the next login) exits 0 at once without reading the key store. Mac only.
- **Asking again.** Turning sharing on (the service's install, start, turn on or restart, from the app or the command line) removes the marker first, so that start asks once more. If the owner never turns sharing on again, nothing runs: by design.
- **The window.** The connector's start error answers `key_store_canceled` (from the log line, or from the marker alone), and the switch says "Sharing isn't working." with Dee's words and a "Turn sharing on" button.
- **Tests.** `os_store_canceled_tests.rs`, `daemon/keychain_denied_tests.rs`, `start_error_keychain_tests.rs`, `components/keychainDenied.svelte.test.ts`.
