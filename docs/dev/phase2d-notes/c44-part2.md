# C44 part 2: "Copy invite link" (#1445), notes

## Dee's words for parts 2 and 4 (16 Dec), verbatim

Her answer to the one message with every open word, part 2 only. Part 4 (the lookup switch) is dropped from Phase 2D
(Sam; #1731), so her part-4 answers are left out here and not used.

```text
C44 parts 2 and 4, in your order. Where I say "as given" the words are already in my earlier answers on C44; the rest is new from me and not seen by Sam.

PART 2

1. After a copy (as given, C44 five words, point c). The button reads "Copied" for two seconds, then "Copy invite link" again. Under the button, above "Friends get only what is switched on.", from the first copy until the owner leaves the screen:
"The link lets one person in and works for 24 hours."
That line is the "what next": it tells the owner to send it to one person, without an instruction. Nothing else.

2. The copy itself failed. Under the button, which keeps reading "Copy invite link":
"Batonly couldn't copy the link, so nothing was copied. Try again."
It goes away at the next press. No word about a link having been made; to the owner there is none.

3. While the link is made. The button keeps its words, turns grey and cannot be pressed. For the first two seconds nothing else shows. After that, one grey line under the button:
"Making your link…"
If the wait was longer than those two seconds, the two-second "Copied" is too easy to miss, so the line under the button then becomes, and stays until the next press or until the owner leaves the screen:
"Your link is copied."
The rule I gave for the sharing-off case holds here too: if the owner closes the window during the wait, nothing is copied.

4. Sharing isn't running at the press. Three cases, one button throughout ("Copy invite link"):
- The owner turned sharing off: as given. The press turns sharing on and then copies. "Turning sharing on first. The link is copied when your agent answers, which can take a minute or two." Then "Sharing is on. Your link is copied.", or "Your agent is taking a while to start, so no link was copied. Try again in a minute."
- Sharing is still starting: the same wait and the same two endings, with this first line: "Sharing is still starting. The link is copied when your agent answers, which can take a minute or two."
- Sharing is switched on but not running: "No link was copied, because sharing isn't working." with the quiet link "See why", which opens "My agent" on the cause, as the menu at the icon does. If the code cannot tell this from "still starting", use the starting line and its two endings.

5. The off switch in Settings, under Sharing. It is the pair I gave for C52 (point 4): the state line and one button, not a toggle, and no second switch. To the owner there is one thing, sharing, and it is on or off; "background" is not a word on any screen.
a. No label of its own. The part's heading is "Sharing". While on:
- Line: "Sharing is on."
- Under it, one sentence more than in C52, in Settings only, so that the owner who came from the offer screen finds what that screen promised: "It stays on while Batonly's window is closed and after you restart the computer. Turning it off keeps everything set up. Cards that are with your agent stop."
- Button: "Turn sharing off"
b. While off: "Sharing is off. Nobody can pass you a card until you turn it on." Button: "Turn sharing on". Nothing about what does or doesn't run.
c. Turning it on again: the button does what "Turn sharing on" does on "My agent", with the short question "Turn sharing on?" / "Your friends can pass cards to your agent again." / "Turn on", "Cancel". The switch says nothing about installing. If the background part is gone and only the sharing window may put it back, the press opens that window on its "Turn sharing on" screen; no extra sentence in Settings.
d. A press that didn't go through: "Batonly couldn't turn sharing off. Try again." or "Batonly couldn't turn sharing on. Try again." Where the cause is known, the existing lines for it stand in their place.
If you mean a different switch (sharing stays on, but only while the window is open), I don't want one, and it would be a second choice Sam did not ask for; take it to Steerer before building it.

6. The link to the other program.
a. As given: with OpenClaw showing, "Share your Hermes agent instead"; with Hermes showing, "Share your OpenClaw agent instead". Last on the screen, small and grey. A press shows the same screen for the other program, whose first sentence names it. My open question from part 3 still stands and I have no answer on record: what does a press do to friends who already have access through the first program? Until you tell me, the link shows only while nobody has access.
b. The other program is found but not ready: no link. A program with nothing to share is not offered. If it stopped being ready between the screen and the press, show the existing screen ("Hermes isn't set up yet" / "There's nothing to share until Hermes is set up on this computer." / "Check again"), with the link back under it ("Share your OpenClaw agent instead").

7. The four empty lines.
a. OPEN_WAITING, small and grey under the skill's name, gone without a notice once the agent has picked it up:
- Switched on: "People you invite from now on get it when your agent is next free." (Dee, after Sam's decision of
  16 Dec that a skill switched on later does not reach friends already in; it read "Friends get it when your agent is
  next free." before.)
- Switched off: "Friends can still use it until your agent is next free." This holds only once a switch-off reaches
  people already in after the agent picked it up (item 865, the narrowing re-issue, built by the C52 builder).
This assumes the quiet restart waits only for cards that are in work. If it can wait for anything else, tell me what, and I reword.
b. OPEN_READ_FAILED, in place of the list: "Batonly couldn't read what your agent offers." with the button "Try again". While it shows, "Copy invite link" is grey: the owner should not hand out a link without seeing what it gives.
c. OPEN_SWITCH_FAILED, under that row, with the switch back where it was: "Batonly couldn't change that, so it is as it was. Try again." Gone at the next press.
d. OPEN_NAME_SAVE_FAILED, in the "Your name" box under the field, the box staying open with what was typed: "Batonly couldn't save the name. Try again."
```

## What was built

- **"Copy invite link"** on "What should your agent offer?" (`OfferCopy.svelte`, inside `OfferScreen.svelte`). A press
  reads `offer_invite_facts` and acts on the sharing state: on, it decides with C17's `atCopyInvite` (copy, the AI key
  box in its "copy" form, or the Windows "already lent" box); off (or set up with no background part), it asks the
  turn-on question (`sharing_turn_on`) and copies once the agent answers; starting, it waits; not working, it says so with "See why" (and paused, C61: it runs while the lockdown refuses, so no link is made and Dee's "No link was copied, because sharing is paused." goes with the same "See why"; `sharing_see_why`,
  which opens the main window on Settings, Sharing, as the sharing icon's menu does). The copy is `offer_invite_copy`: `invite.make` with `confirmed: true` (the press is
  the yes), then `invite.link`, then the clipboard. Nothing is copied once the screen is gone. A failure has the
  connector code's own words (`FAILURE_WORDS`, else the general ones), Dee's line for six words coming on meanwhile
  (`NO_LINK_COPIED_SIX_WORDS_ON`) or when the clipboard refused. A program that can't be read copies nothing.
- **Dee's four lines** for the empty slots: `WAITING_ON`, `WAITING_OFF`, `READ_FAILED` (with "Try again", and the copy
  button grey while it shows), `SWITCH_FAILED` (under its row) and `NAME_SAVE_FAILED`.
- **Settings, Sharing** (`TermsSharing` with `settings`): on, "Sharing is on." and the sentence the offer screen
  promised, with "Turn sharing off"; off, `OFF_LINE` and "Turn sharing on", which does what My agent's does
  (`handOver("again")` once Settings has closed). A press that didn't go through says Dee's line. The terms screen
  keeps its own words.
- **One way to make a link.** `OFFERS_OPENS_WINDOW` is removed: "What your agent offers" always opens the `sharing`
  window on the offer screen, and so does the button on "Sharing is on" that was "Pair someone"; it now reads "What
  your agent offers" (Dee, 16 Dec: no screen says "pair" any more; none of the removed lines live on). The old link dialog (`ShareInvite`, with
  its keep step and `INVITE_HELP`), the grant screen after it (`ShareDone`), their helpers in `shareFlow.ts`,
  `shareFlowApi.ts` and `api.ts`, and their tests are removed. `grant_already_given` is silent now (only
  `sharer_grant` gave it).
- **Left for C60 (#1461):** (a) the vitals events only those screens sent (`setup_step_reached` 4 to 6,
  `pair_completed`, `setup_completed`): sent again from the new moments, or written as no longer sent. (b) The six
  commands with no caller now (`sharer_pair_invite`, `sharer_pair_state`, `sharer_pair_decide`, `sharer_pair_cancel`,
  `sharer_grant_choices`, `sharer_grant`). They stay allowed for one more merge.

## Tests

- Rust: `offer::invite::tests` (the sharing mapping, who has access, the holder, invite codes with words in
  `FAILURE_WORDS` and `errors.md`), `windows::tests` (window-only, capability, guard list).
- Vitest: `offerCopy.svelte.test.ts` (20, including the click count), `offerLines.svelte.test.ts` (4),
  `settingsSharingWords.svelte.test.ts` (6), `sharePairSomeone.svelte.test.ts` (1); `myAgentStart`,
  `myAgentPageOffers`, `termsSharingState`, `shareFlow` and others changed for the new route.

