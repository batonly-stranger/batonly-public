# Item 895, part 3: "Show these settings" on "Sharing can't start yet"

Tess's finding 5: after a first "Turn sharing on", the doctor refused settings OpenClaw's own setup left
(`plugins.entries.codex`, `skills.install`). "Share your agent" said "Sharing can't start yet" with only "Check
again", which looped: the "Remove them…" offer lives in main's "Is everything ready?" (`ShareAgain` at its check,
`ShareSetupCheck`), and the commands that remove the settings are `main`'s only (`share_openclaw_remove_defaults`,
`share_openclaw_restore_settings`).

## Steerer's (ii)

- One new command, `sharing_show_check`: `sharing` window only (`WINDOW_ONLY`, label check), no arguments. It brings
  `main` to the front with the fixed `Target::ShareCheck`; `main` opens `ShareAgain` at its check, which runs the check
  only (nothing turned on) and offers "Remove them…" behind its own system question and backup. It changes nothing.
- `Target::ShareCheck` is never taken from a notification (`notices::target_of` drops it), and it waits while one of the
  app's system questions is open (`take_target_unless_asking`), as Settings, Sharing does. With another dialog or a share
  screen open in `main`, the window only comes to the front.
- The removal commands stay `main`'s only: no IPC change to them.

## Dee's words

- "Show these settings" first (the primary button), "Check again" beside it, quieter. Shown whenever the failing check
  has an `openclaw_settings_refused` line.
- The cause gets one last sentence, "Batonly can remove them for you, and asks before it does.", only where "Is
  everything ready?" offers the removal (the same rule as its "Remove them…": no Codex installed, and settings in
  `removableSettings`). Elsewhere the text stays as it is and the button still opens that screen, which says what to do.

## Tests

- Rust: `turn_on::show_check_tests` (the window, no arguments, order, nothing of the setup called; no notification
  carries the target; it waits while a question is open).
- Page: `shareStartShowSettings.svelte.test.ts` (words, order and styles of the two buttons, the sentence only for
  removable settings, not offered for another failing check, `resolveTarget` for `share_check`).
