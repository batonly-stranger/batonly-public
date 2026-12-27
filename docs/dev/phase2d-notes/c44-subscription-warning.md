# C44 follow-up: the subscription warning (Sam's choice B)

Status: built on top of PR #1685 (C44 part 3b). Acceptance: the last line of #1445.

When OpenClaw uses a personal subscription sign-in, friends' cards run on that sign-in. Turning sharing on says so
once, honestly, with "Use an API key instead" and "Continue". The own-devices tick box and the interim stop are gone.

## What the owner sees (Dee's words)

- The screen (`SubscriptionWarning.svelte`, words in `lib/subscriptionWarning.ts`) replaces the own-devices screen on
  every path: the first turn-on ("Share your agent", `ShareStart.svelte`) and turning sharing on again
  (`ShareAgain.svelte`).
  - Title: "Your friends' cards will use your own account".
  - One text, picked by the providers the check names: Claude, ChatGPT (`openai_codex`), or both; each of those with
    another code has Dee's mixed form ("… and another subscription …", Steerer's ruling). Other codes only (one or
    more, or an unreadable one) get the "provider not known" text.
  - Buttons, in order: "Use an API key instead", then "Continue". "Continue" can be pressed at once.
- No tick box, no "I understand and accept the risk", and the sentence "These are my own devices under my own
  account, not two people sharing one account." appears nowhere (tests check both).
- "Continue" is the owner's answer, saved as before (its providers; the agent version is left empty) in the
  own-devices record. On the first turn-on it presses again and the second question follows ("Turn sharing on?" /
  "This is the last step. …"); the record is written only after that yes. In `ShareAgain` the record is written on
  "Continue", then `connector_keep_sharing(true)` asks its own question; a Cancel there keeps the record (as before
  this change), so the warning does not show again for that provider.
- "Use an API key instead": back on "Share your agent" with `OWN_USE_KEY_BACK`. A record that can't be saved:
  `OWN_NOT_SAVED`, and the owner may go on.
- The terminal prints once, as a share starts on such a sign-in, Dee's line
  (`runtime/subscription.rs` `SHARE_ON_SUBSCRIPTION`, printed by `daemon/mod.rs` `wait_runtime_ready` after the check's
  own lines). It does not block: a sign-in never blocks the connector
  (`daemon/mod.rs` `a_subscription_login_does_not_block_readiness`).
- Unchanged: the sharing screen's "Friends' tasks will use your personal ChatGPT subscription.", the six Mode 3
  sentences, the Beta Terms.

## Rulings

- **Hermes: no screen.** The Hermes shared home allows only `openrouter` (key required) or `custom`
  (`hermes/profile.rs`), removes `auth.json`, and detection reads only that home (`daemon/model_login.rs`). Rust stops
  only for OpenClaw (`turn_on::stop_for(openclaw, …)`).
- **Once.** Shown again only for a provider not in the record. Turning sharing off and on does not show it again;
  "Stop sharing and remove" clears the record (`connector_service.rs` `remove` calls `own_devices::clear`), so it comes
  back after that, as it does for a new setup.

## Decided

- Mixed (Steerer): Claude and/or ChatGPT with another code gets Dee's mixed form, one per case, word for word, each
  with its own test. Two or more other codes only keep the "provider not known" text.

- ChatGPT or Codex (Dee): the connector names one code, `openai_codex`, for both, so it gets the ChatGPT text, which is
  true for both (a Codex sign-in is a ChatGPT account). The Codex text is not in the code.

## Removed

- Rust `turn_on::OWN_DEVICES_ON_TURN_ON` and the `subscription` answer; the page's copy of the switch,
  `subscriptionStopLine`, `ShareOwnDevices.svelte`, `OWN_TITLE`, `OWN_BOX`, `ownIntro`, `confirmedLine`,
  `providerWords`, `vendorWords`.
