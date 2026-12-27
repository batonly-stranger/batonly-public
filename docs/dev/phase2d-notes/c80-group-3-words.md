# C80 (#1743) group 3: the strings with no person or device known

Written 17 Dec 2026 by Bob's builder. Dee's words, as sent. Refs #1743.

## The rule (Dee)
"B" becomes "your". "A" becomes "the person who passed the card" in errors the owner reads, and "the sender's side" in log notes. The two roles on one computer become "Batonly's sharing" and "`batonly task`". Config key names, flags and codes stay as they are. "until 6b" comes out. No device name is printed.

## The twelve (and one of the same family)
1 and 2 (`requester.rs`, `relay_backend.rs`): "Batonly's sharing already uses {path}. To pass cards from this computer too, give `batonly task` a folder of its own with --data-dir."
3 (`daemon/mod.rs`): "`batonly task` is already using {path}. Sharing and `batonly task` need separate folders: start one of them with --data-dir and another folder."
4 (`config.rs`): "[starter] needs api_key_file (the file holding your OpenRouter key) or api_key_env (the name of a variable that holds it). Batonly never picks a key for you."
5, 6 (`config.rs`): the `[mode2]` with OpenClaw and Hermes errors. 7 (`config.rs`): "A limit of ${s} per task is too small for any mode {} task (the smallest limit the sender's key can carry is $0.000001). Set a larger --spend, or leave it out." ("task", as the `--spend` help says.) 8, 9 (`config.rs`): "(your key stays with it)" and "the file holding your OpenRouter key". 10, 11, 12 (`daemon/refusals.rs`): the three log notes with "the sender's side".
Same fault, same words: the log line in `daemon/stale.rs` ("the sender's side reads its open tasks again with GetTask").

## Callers and tests
Changed with the words: the `config.rs` and `grant_offer.rs` tests that assert "admits no mode N task" (now "too small for any mode N task") and the `daemon_e2e.rs` test of the shared folder ("connector is running" is now "sharing already uses"). New: `crates/batonly-connector/tests/c80_group3_words.rs` checks that Dee's twelve texts are in the code and that the old words are gone. No doc quotes these texts; `docs/dev/connector.md` describes the log notes by role and is left as it is.

## Real-machine: none
