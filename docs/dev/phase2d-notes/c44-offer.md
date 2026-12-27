# C44: "What should your agent offer?" (#1445), notes

What the first part builds and the readings it took. The design is the issue's acceptance lines and Dee's words; this page records only what the code had to decide.

## Parts

1. **The screen** (this part): `apps/desktop/src-tauri/src/offer.rs`, `OfferScreen.svelte`, `OfferNameBox.svelte`, words in `src/lib/offer.ts`. It is shown in the `sharing` window when `main` asks for `sharing_open("offer")`. Nothing in `main` asks for it yet: the one way in is part 3.
2. "Copy invite link", with the AI key box of C16 (Hermes: each press until a key is saved; OpenClaw: while one person already has access), and the line "The link lets one person in and works for 24 hours." built behind a switch that is off until Sam decides.
3. One way in: the two doors leave the main window, the agent is found and checked before the screen, the program order and the quiet link, the Linux line (`LinuxShareGuide`, C58).
4. The lookup switch, after C74 (#1622) has merged.

## Readings

- **"Something else" and "Ask me before each task" before the owner chose.** The connector keeps `null` until a switch is pressed (C19). The screen shows `null` as on for "Something else" (the grant at admission lets plain questions in, C13) and as off for "Ask me before each task".
- **A skill that needs tools.** "Can't be offered yet" is in grey where the switch would be, and "Needs tools on your computer." is the line under the name, as Dee drew the refused row (Dee, 15 Dec: right as built; "yet" stays on this row only).
- **The personal-subscription sentence** takes the place of the second sentence only; "Friends get only what is switched on." always stands first (Dee, 15 Dec). It is used for OpenClaw with no AI key, when the last health check named exactly one plan the app has a name for: `openai_codex` is "ChatGPT", `anthropic_claude` is "Claude". Two plans, or another one, keep the approved line, which stays true. The codes come from the last check this run of the app made (`share_check`); part 3 runs the check before the screen opens.
- **An AI key is saved** when Hermes's `[runtime.model]` has `friends = true`, which only the key box writes (C16 part 1). OpenClaw has no key in this part. Part 2 reads C16's own key status instead.
- **"Taken from this computer"** shows only while the name is the computer's (`invite.name`'s `from: computer`); a chosen name drops it (Dee).
- **"Your name"** takes at most 30 characters (a longer paste is cut at 30), counted as characters, not UTF-16 units. Which names are taken is exactly the connector's rule, `batonly_core::pairing::name_ok`, called, not re-implemented (Dee, 15 Dec): emoji with joiners or variation selectors and names in every language (a Persian zero-width non-joiner, Hindi) are taken whole. A name it refuses is told apart only for its line: nothing drawn (only spaces or only hidden characters) is "Type a name first."; a direction mark or a control character is "This name has hidden characters. Type it again by hand." (`offer::name_to_save`). "Save" is off only while the field holds nothing but spaces.

## Words still open

`OPEN_WAITING` (a switch not yet applied, C19), `OPEN_READ_FAILED`, `OPEN_SWITCH_FAILED`, `OPEN_NAME_SAVE_FAILED`: empty, and the screen leaves their lines out.
