# C60 part 1 (#1461): the six old pairing commands, and the usage counts they left quiet

The follow-up line of #1461's acceptance: once C44 part 2 had merged (#1739: ShareInvite, ShareDone and `INVITE_HELP`
gone; "What your agent offers" opens the sharing window), the six commands it left with no caller go.

## What is removed

- **The six commands**, from `sharer_pair.rs`, the handler list (`lib.rs`), `app_commands.rs` and
  `capabilities/main.json`: `sharer_pair_invite`, `sharer_pair_state`, `sharer_pair_decide`, `sharer_pair_cancel`,
  `sharer_grant_choices`, `sharer_grant`. With them the code only they reached: the invite and its link copy, the
  state read and its view, the decide and its six-word box (`match_question`; `confirm::ask_with_no`,
  `SIX_WORDS_SENTENCE` and `SIX_WORDS_NO`, which only that box used), the grant step (`Paired`, the offer, the
  choices), the terms gate helper and the withdrawal count the invite read.
- **Their wrappers** in `lib/api.ts` (and `SharerGrantChoice`, `SharerGrantChoices`), and the mocks of three Svelte
  tests (`myAgentPageOffers`, `pairingWordsApp`, `shareEntryPath`).
- **Their docs**: the rows in ui-contract.md (and the three in its terms-gate list), the old box's row in guard.md
  (now a "Gone (C60)" row, as the doc does for other removed boxes), the app's own codes `no_pairing_open` and
  `link_unavailable` and the whole § Sharer grant codes in errors.md (with their `FAILURE_WORDS` entries; the
  connector's `pair.*` rows stay), and the command list under AP-5 in the threat model.
- **Their tests**: 44 Rust tests in `sharer_pair.rs`, and the gate checks of the three in
  `connector_service/tests.rs` and `own_rotation.rs` (those two tests stay, without the three names).

## What stays, and what it does now

- **The start clean-up** (`end_left_over_at_start`, `sharer_pair_clear_left_over`): it reads the connector and ends an
  invitation an earlier run left open. It works as before.
- **The own-link check** (`is_own_link`, from the `batonly://` handler and the join screen) and **the withdrawal on
  close, update install and exit** (`withdraw_on_close`, `withdraw_before_update`, `withdraw_on_exit`): they act on
  the invitation `sharer_pair_invite` opened and recorded. Nothing in this version opens one, so they find nothing to
  do. Inert code kept by design (C60 says they stay; the lead's choice A, 17 Dec); a later phase may remove it. A
  comment on the record's type says so, and the 17 tests that stay build the record directly. The
  sharing window's own-link check is the connector's `invite.own_link` (`own_sharer`), which C60 does not touch.

## The replacement, shown working

- The link: "Copy invite link" in the sharing window (`offer_invite_copy`, `invite.make`), C44 part 2, #1739
  (merged); "Pair someone" became "What your agent offers" and opens that window.
- The six-word check: the connector's own check at admission (C15, #1416, merged), and the pair dialog's box for an
  incoming pair link (`PairDialog`, `pair_decide`, unchanged here).
- The grant: the grant at admission (N6, C15, #1416, merged).

## The usage counts

`setup_step_reached` (all six steps), `setup_completed`, `setup_failed` and `pair_completed` came from the old setup
and pair screens; since C44 part 2 nothing sends them (the window has no caller of `vitals_note`; steps 1 to 3 and
`setup_failed` went quiet with C44 part 3b already). Choice: **written as no longer sent from this version**, in
self-hosting.md § `[vitals]` (where the owner reads the summary) and the `vitals_note` row of ui-contract.md. No new
send point. The kinds stay in the protocol vector, the relay and `vitals.rs`, so older apps are still counted.

## Tests

- New: `old_pairing_gone_tests.rs` (5): Tauri refuses each of the six in every window with the real capability files
  (while `sharer_pair_clear_left_over` still reaches `main`); none is registered, listed, granted or defined; no
  production code sends `pair.invite` or `pair.decide` or builds the invitation record; the front end names none of
  them outside its tests; what stays is still wired.
- Removed: 44 (above). Kept in `sharer_pair.rs`: 17, three of them rewritten to build the record directly.
