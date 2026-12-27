# `share_agent_id_taken` words (item 1051, Dee, 16 Dec)

The refusal: a new OpenClaw setup (no connector setup in this data folder yet) finds an agent whose ID is `shared-agent` in OpenClaw's own config (`turn_on.rs`, `openclaw_taken`, which uses `config_agent_with_id`; it matches any agent in the config, as OpenClaw normalises IDs). Nothing is asked or written.

Why the old closing ("Remove that agent in OpenClaw, or give it another name, then check again") was dropped: `openclaw agents delete shared-agent` leaves a deleted mark in OpenClaw, and the connector's re-add by plain config edit stays fenced (item 1050). The app also offers no other name: `SHARED_AGENT_ID` is fixed in `turn_on.rs` and no screen or `connector.toml` setting changes it.

The words are in `lib/failure.ts`, exactly as Dee gave them, with the button "Try again" (`try_again`) and no "Copy details". "perhaps from an earlier setup" and not "probably": the ID can also be taken by an agent the owner made themselves. The last sentence is Dee's option (b): "Otherwise, tell us with “Send feedback” in Settings." It is words only (no button on this box); "Send feedback" is the label of the Settings entry and the sheet it opens (`SettingsDialog.svelte`, `FeedbackSheet.svelte`).

Left out on purpose (Dee): a rename (the app does not offer one) and removing the entry and adding it back by the documented call (a terminal step, for the help answer).

Tests: `lib/failureAgentIdTaken.test.ts`; `components/shareStart.svelte.test.ts` checks the same words on the screen.
