# C89 (#1777): the app's start, after a denied keychain prompt, says Dee's words

Written 17 Dec 2026 by Bob's builder (Petra's ruling, Should; Tess, Mac, merge-train/235). Stacked on 1915 (C106), which gives the code.

After the owner pressed Deny at the keychain prompt while the app started, the main window's red box showed the raw error ("device identity: OS key store: platform failure: User canceled the operation. (if the keychain is locked, ... set BATONLY_KEY_STORE=file)").

- **Telling the cases apart.** The code can: PR 1915 gives the denied prompt (`errSecUserCanceled`, -128) its own code, `key_store_canceled` (`os_store.rs`, `is_key_store_canceled`). This change does not classify again. A locked keychain and every other key-store failure do not carry it and keep their line as before.
- **Where.** The app's failed start is `Unavailable`, whose line is the window's warning. `warnings_view` (`apps/desktop/src-tauri/src/lib.rs`) takes a line with the code out of `lines` and answers `failure: "app_key_store_canceled"`. The raw line stays in app.log (`elog!`).
- **The box.** `App.svelte` shows `FailureBox` for that code, with no title, Dee's cause and next step as one text (`failure.ts`, `app_key_store_canceled`), and "Copy details" as the one button (the box has no other, so no "Try again"). "Copy details" copies the code only (`failureDetails`), as for every failure: the raw error is in app.log, not on the clipboard.
- **Dee's facts.** After Deny, quitting and opening again brings the prompt back; the prompt's buttons are “Always Allow”, “Deny” and “Allow”.
- **Not here.** The connector's denial is C106 (its next step is "Turn sharing on", and "batonly" in lower case).
- **Tests.** `components/appKeychainDenied.svelte.test.ts` (the mapping, the words, no title, one button, the locked case stays unknown) and `lib.rs`' `a_denied_keychain_prompt_is_a_code_and_a_locked_one_keeps_its_line`.
