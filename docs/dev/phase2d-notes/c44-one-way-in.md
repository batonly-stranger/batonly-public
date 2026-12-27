# C44 part 3a: one way in to sharing (#1445)

What part 3a builds, and the readings and decisions it rests on. Part 3b moves the setup itself into the `sharing`
window; part 2 adds "Copy invite link".

## What changed

- The main window has no "Pair a device" button (header and empty state) and no "Share an agent from this computer"
  (`ShareEntry.svelte`, removed). A pairing link opened from outside still opens the pair dialog.
- No shipped text names a removed button (Randy's S1 on #1664). The friend's empty main window, with no device paired,
  says Dee's "No agent is shared with this app. A friend's invite link opens in your browser, and you pass your cards
  there." The pairing step's first sentence is Dee's "They open it on their computer, where Batonly is installed."
  Eight more lines that said to choose "Share an agent from this computer" now say Dee's "open “My agent”"
  wording: `grantErrorText` `pair_ended`, `SETTINGS_OFF_WORDS.intro`, the two restart refusals, the "Sharing is off"
  line, `devicesErrorText` while sharing isn't responding, `savedLine`'s "To try again", and `REMOVE_WORDS.again`. Only
  where "Turn sharing on" is certain is it named. Sharing started outside the app may not show it, so that refusal
  says "turn sharing on there". The pair dialog keeps its own "Share an agent from this computer" button.
- "My agent" (`MyAgentStart.svelte`, words in `lib/myAgent.ts`) is C46's `emptyAgent`. Until C46 it is a strip above the
  main window's list and task, shown with or without a task selected, and it is read again whenever a share screen or
  Settings closes. It reads only;
  every step that widens still happens in today's screens, with their system questions.
- The `sharing` window opens by itself on "What should your agent offer?" only the first time `main` finds sharing
  running (or starting, or not readable: state 1 below) while nobody is paired (`sharing_open_first`, `first_open.rs`, the `sharing_opened_once` setting).
- Starting a share that is installed and switched off asks Dee's "Turn sharing on?" (`turn_on_question`); installing
  keeps "Keep sharing when the app is closed?".

## States of "My agent", in order

1. Sharing runs, is starting, or can't be told (`showsSharing`): "No cards right now…" and "What your agent offers".
2. Set up and switched off (`canSetUpAgain`), or set up here or from a terminal with no service running (`share_detect`
   `set_up`, `existing`): "Sharing is off…" and "Turn sharing on", which opens today's "Turn sharing on" screen.
3. A program with an agent ready (`shareable`) and no sharing set up: the same line and button as 1, which open
   today's setup until part 3b (Dee: this case has no screen of its own).
4. A program found and none ready: "OpenClaw isn't set up yet" or "Hermes isn't set up yet", its text, and "Check
   again". Batonly does not set the program up.
5. Nothing found: "No agent found on this computer", its text, "Check again", and "Show Batonly where it is", which
   opens today's setup, where the hand pick is (acceptance: hand-picking only where Batonly found none).
6. A read that fails: C50's one screen, with "Check again".

The fixed order when both programs are ready is OpenClaw, then Hermes (`PROGRAM_ORDER`).

Reading (4): `share_detect` cannot tell "no agent in the program" from the other reasons a program can't be shared
(a version Batonly does not run, a missing Node). Each of these shows Dee's "isn't set up yet" screen in 3a. Part 3b's
silent check gives the other causes C50's screen.

## Decisions

- **Since C44 part 2:** `OFFERS_OPENS_WINDOW` is gone, not left on. "What your agent offers" always opens the
  `sharing` window on the offer screen, and "Pair someone" on "Sharing is on" does too (`c44-part2.md`).
- One switch decides where "What your agent offers" goes: `OFFERS_OPENS_WINDOW` (`lib/myAgent.ts`). It covers
  MyAgentStart's button and the same button on C46's My agent page (`App.svelte` `offers`). Part 2 turns it on in the
  change that puts "Copy invite link" on the offer screen. MyAgentStart stays above `<main>` and is not put into C46's
  `emptyAgent` slot in 3a. 3a was built before C46's page existed, and moving it changes C46's layout, so it is left
  for part 3b.
- Until part 2, "What your agent offers" with sharing running opens today's "Sharing is on" (where "Pair someone" makes
  the link, with its restart and can't-tell views), not the `sharing` window (`OFFERS_OPENS_WINDOW`). Otherwise the owner
  could not invite anyone from the app between 3a and part 2. Dee accepted this on two conditions: the words stay "What
  your agent offers", and part 2 switches the button in the same change that puts "Copy invite link" on the offer
  screen.
- Who has access, for the first open, is the page's read of `connector_peers`. A list that can't be read, or that has
  rows the connector could not read, counts as somebody, so the window then does not open by itself. A window that
  could not open (before C44 part 1 puts `"offer"` in `sharing_open`'s closed list, which is why 3a needs part 1 merged
  first) takes the first-open mark back. A card can't exist without access, so "no card exists" needs no read of its own.
- "Turn sharing on?" says "again" only when a device is paired in the connector's `peers` folder. Its socket is down
  while sharing is off, so the folder is read from disk, and an unreadable folder counts as paired. The folder is the
  connector's own (on Mac and Linux `~/.config/batonly-provider`; on Windows the connector's data folder that its
  sign-in task records). An old setup that shares `~/.config/batonly` with the app counts the
  app's own pairings too.
- Dee accepted both edge cases of telling the boxes apart by the installed service. A share removed and set up again
  is asked "Keep sharing when the app is closed?" again, and one installed from a terminal is asked "Turn sharing on?".
