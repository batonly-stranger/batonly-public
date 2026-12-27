# Windows: friends' cards are paid by the owner's own OpenClaw sign-in (item 1039)

Written 16 Dec 2026 by Bob's builder (worker bob-2d-win-guide-doctor). Tess (real Windows 11, tip 4ad63a36) found that `isolation = "per_requester"` is refused on Windows, and `[runtime.model]` with OpenClaw needs it, so the OpenRouter key for friends does not exist there. The owner's OpenClaw must be signed in with its own account.

## The facts in code

- `isolation = "per_requester"` on Windows: `ConnectorConfig::load` runs `check_isolation` (`daemon/config.rs`), which refuses it, so the connector does not start. A second refusal is `check_copies_served` (`daemon/mod.rs`). Internal name `per_requester_windows_acl`, #668.
- `[runtime.model]` on a shared OpenClaw agent is refused on every system (internal name `mode_not_served`).
- Windows serves one friend at a time (`WINDOWS_FRIENDS_AT_ONCE`, `batonly-core/src/friends.rs`). Two hand-set exceptions, `[sharing] multiple_requesters` and `[mode2]`, are accepted and have no words.

## Words (all Dee's, 16 Dec 2026)

- The pack paragraph "How friends' cards are paid on Windows", at the top of section C of `c56-windows-pack.md`. It is for the tester, not shown to owners; no app guide gets a Windows part.
- Two stop messages, one constant each for the text and the fix in `daemon/config.rs` (`PER_REQUESTER_WINDOWS_STOP` and `_FIX`, `SHARED_OPENCLAW_MODEL_STOP` and `_FIX`). The config load error carries the text, and the doctor's `Connector config` FAIL prints that error as its detail, so the words reach it already (the Windows one with `[agent <id>]` at the end). PR B (this one) gives the doctor line its own fix and code (`stop_message`, `windows_copies_refused`, `shared_openclaw_model`) and drops the agent id from it.
- Doctor case (a), only when OpenClaw has no AI account entries at all: a WARNING (Steerer, 16 Dec: files can't rule out a token in the gateway's own environment; it stays out of the app's setup check `ok`) with Dee's words "Batonly can't find an AI account in your OpenClaw settings. If your friend's cards don't get done, OpenClaw may need one: on Windows, Batonly can't give your friend a model of its own." A personal subscription gets no new line (the first turn-on warning covers it); anything not known gets no line; an API key gets nothing here (C85's line covers it).

## PR B: the detector and the doctor lines

- `openclaw_has_no_account` (`runtime/subscription/no_account.rs`, tests in `no_account_tests.rs`) is true only when it is certain: no subscription found, nothing not checked, a primary model on a hosted provider that needs an account (`NEEDS_ACCOUNT`; never a local model, a cloud login, the Mode 2 proxy or a runtime with its own login), no auth profile in the config or any store the agent reads, no `models.providers` entry for that provider, no variable at all in OpenClaw's `.env` files or `env`, and none that OpenClaw reads for it in this process. It reads shapes only, never a key. Any limit of `detect_openclaw` (a token only in the gateway's own process environment, for Anthropic, GitHub Copilot, MiniMax and Chutes) is doubt, so false (Randy's review of 1583d6a7). The remaining gap: another provider's key set only there. Found by the PR B review: a first version took local models and Bedrock/Vertex logins as "no account"; it now does not.
- The doctor's `OpenClaw account` WARN (`openclaw_no_account`) is added only on Windows with OpenClaw; a subscription, an API key (C85's line) or anything uncertain adds nothing.
- App sentences for all three new codes are in `checkWords.ts`, tested against the Rust text.

## Fix-forward after Tess's real Windows 11 run (train 211)

The doctor's `Connector config` line showed the cause text with ` [agent shared]` and the generic fix. Cause: `ConnectorConfig::load` puts the file's path before the message (`<path>: <message>`), and `stop_message` looked for the message at the start of the error (`starts_with`), so it never matched on a real load; the unit tests had fed it the bare message. It now looks for the message inside the error, the doctor line is the constant text alone (no path, no `[agent <id>]`) and the fix is Dee's sentence alone. `daemon/doctor_stop_message_tests.rs` feeds it the error as the load makes it, and loads real files (the Windows one only on Windows).
