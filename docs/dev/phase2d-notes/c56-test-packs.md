# C56: test packs for the new flows (#1457), notes

Builder's notes. The packs are in `docs/dev/`:

| File | For |
| --- | --- |
| [c56-mac-pack.md](../c56-mac-pack.md) | the owner on a Mac |
| [c56-windows-pack.md](../c56-windows-pack.md) | the owner on Windows 11 |
| [c56-friend-pack.md](../c56-friend-pack.md) | a friend in a browser (iPhone, Android, laptop) |
| [c56-linux-list.md](../c56-linux-list.md) | the Linux list (X11 and Wayland) |
| [c56-evidence-template.md](../c56-evidence-template.md) | one sheet for all four |

They follow the shape of the G18 packs (`g18-mac-pack.md`, `g18-windows-pack.md`): a table of steps with "Do this", "You should see", a **Presses** column (the click count the pack expects; the tester writes their own), Pass and Fail boxes and a screenshot name. They cover the phase's flows, not the install of G18, which stays its own pack.

## Where each acceptance line of #1457 is

| Acceptance line | Where |
| --- | --- |
| A Mac pack, a Windows pack and a friend pack, with click counts and an evidence template | the three packs, the "Presses" column, `c56-evidence-template.md` |
| Every line of the exit gate, and a leaked link, lost browser data, a declined card, a refused file, a blocked lookup | owner packs A to K; friend pack F18 (leaked), F19 (lost data), F20 (declined), F21 (file), F22 (lookup) |
| Three checks on every new screen (no device code; the piece is the largest thing on the back of a card; six words on, both sides see the same screen and are asked once) | "Checks on every new screen", K1 to K3; owner step 24, friend step F24 |
| No letter stands for a person; "Pass to my agent" and "Decline" one press each, no question; no counts and the hidden-text sentence only when hidden text; the icon's menu in each state; the waiting-card notice in the card's words | K4 to K8; owner steps 16 to 20, 26, 27 |
| The notice checks (none while the window is in front; leaves the list when answered; nothing at the icon outlives the card; a click opens "In your hand", closed to the icon and minimised) | N1 to N4; owner steps 27 to 33; Linux L8 to L15 |
| A short Linux list, with the session said | `c56-linux-list.md` (run once on X11, once on Wayland) |
| A second friend with OpenClaw (key box, "Not now", one press, the first friend's move with a card out); Hermes (key box before the first link, once, "Not now") | owner section B (steps 8 to 11) and C (steps 12 to 15) |

## Flows I could not write, because their issue is not merged

Merged means a merged pull request into `feature/phase2d-pass-a-card` at the tip I started from (6612b0331). The step still stands in the pack, marked **[after #n]**, with the words the code has today; it is not "not written", it is "cannot pass yet". The ones with nothing to quote are listed second.

| Flow | Issue, and what is open | Steps that wait |
| --- | --- | --- |
| The whole friend's page working against a real owner (join by link, a card in your hand, the pass, whose hand it is in, a question comes back, a piece, take it back, the owner off) | **C67 #1468** (join the page to the real engine): the page opened without a link shows "Open your friend's link" (C39); every screen is built and tested against the stand-in only | friend pack F1 to F18, F19a to F20, F22 to F25 |
| Close the page, and coming back; lost browser data; dead links | **C39 #1440** | F17a, F17b, F17d, F19 |
| A friend's file ("+ Add a file"), and a refused file | **C38 #1439** (C25 and C68, the sides under it, are merged) | F21; owner M39, M40 |
| A card is back while the page is open | **C43 #1444** | reload instead (F9 to F12) |
| Real phones, screen readers, supported browsers | **C41 #1442** | F4 (screen reader part) |
| The real address | **C42 #1443** | all friend steps use the test address |
| "Copy invite link" and "Save and copy invite link" (the AI key box's copy form), the owner's switch-on, copy, send | **C44 part 2 (#1445)**; today the link comes from "Pair someone", then "Copy the link" | owner M5, M8 to M14 |
| The lookup switch "Can look things up online" on the offer screen | **C44 part 4 (#1445)**, after C74 (merged) | owner M35, M36, M38 |
| One way in, with setup inside the sharing window | **C44 part 3b (#1445)** | Linux and owner setup lines |
| The sentence for a withdrawn link on the friend's page | **C51 #1452** (PR 1684, open) | F24 |
| The owner's words for a paused browser friend, with "Remove" | **C49 #1450** (`ownerNotices.ts` still has the old sentence) | F25, M24c, W24c |
| The friend's side of the six-word check in the app | **C53 #1454**. The check is app to app only (Sam, 15 Dec, on #1441/C40): no check for a browser friend, and with the switch on no link is made | M24, W24, M34, W34 |
| The person's page and the check box's endings ("Check with six words", "Not checked", "Check again"); the line under a "Not checked" row (an empty OPEN_ constant until Dee gives it) | **C49 part 4 (#1450)**. Part 3 (PR 1669, owner's notices in the main window) merged while I wrote, and its words are in steps M6, M7, M24a to M24c, M25, M25d | the "Check with six words" parts of M24a, M24c |
| One sharing switch; "Turn sharing off?" with its sentence; "Remove everyone's access"; the icon's menu offering the right switch in the Off state | **C52 #1453** | owner M25c, M26 (Off state), Linux L14, L16, L17 |
| "One friend at a time", said plainly (Windows) | **C17 #1418** | Windows W12 to W15 |
| The Linux guide behind "How to set it up" | **C58 #1459** | Linux L2 |
| The closed-app sharing icon on Linux | **#1348** | Linux L18 |

Written and not waiting on anything unmerged, so they can be run when the build is in hand: owner step M25b and the owner's side of M25a (C13 PR 1674 and C16 part A PR 1670, both merged; the friend's side of M25a waits for #1468: see phase2d-notes/access-after-last-card.md and erase-every-friend.md), A (offer screen, name, the owner's notices of part 3), B (the key box's Settings row), D (the decision box: Pass, Decline, hidden text), E, F (the six-word switch), G (leaked link, with the friend page's step after C67), H (notice and icon steps), K (the owner's key and price-list notices); the Linux terminal steps L3 to L7 (C72) and the notice steps L8 to L13.

## Findings from reading the code (not fixed here, not mine to fix)

1. **The waiting-card notice is not built in Dee's words.** `approvals.rs` (`notice_for`) still says "A task waits for your approval" and "<who> asks to use <card>", with a possible "Device …" code. Dee's words (15 Dec, accepted by Sam on 13 Dec) are in steps M27, W27 and L9; those steps and K1/K4/K8 fail until the app uses them.
2. **Click:** Dee confirms today's behaviour: one card opens its own box; several open the main window on "In your hand" (the code opens the approvals list in `main`; check it is "In your hand").
3. **The tray has no "Turn sharing on"** (C52 #1453).
4. **No "Copy invite link" in the app yet** (C44 part 2).
5. **The friend page shell is still the first screen of C29.**
6. **Open constants on the friend page:** none. `badLink` shipped with C67 (#1468); `OPEN_FORGET_UNFINISHED` and `OPEN_FORGET_TRY_AGAIN` (`list/strings.mjs`) carry Dee's words of 15 Dec since C39 part A (#1440), with the grey line `FORGET_CLEAR_SITE_DATA`, and the page's lost-data screen uses them (F19).

## Words

No sentence in the packs is mine. Each quoted sentence comes from one of: `apps/friend-page/src/{list,glove,card,hands,key}/strings.mjs`, `apps/desktop/src/lib/{offer,myAgent,ownerCards,decideBox,approval,aiKey,sixWords,lookupWords,friendsNotice,webSearch}.ts`, `apps/desktop/src-tauri/src/{approvals,background}.rs`, `crates/batonly-sharing-icon/src/state.rs`, `crates/batonly-core/src/invite.rs` (`words`), `docs/protocol/errors.md` § Invite and `docs/protocol/invite.md` (the stopped-link sentence, C51 #1452), Dee's mail of 15 Dec (the paused-browser-friend sentence and the owner's matching words, **[after #1450]**), `crates/batonly-connector/src/runtime/openclaw/onboard_defaults.rs`, `docs/dev/phase2d-notes/c49-notices.md` (Dee's words for the check box, for the steps marked after #1450). Names in examples ("Sam", "Maya") stand for a real name; the code writes "your friend" without one. Where the code has no words yet, the step says "write what you see". No open constant was added; there is nothing to test.

## Issue numbers

C39 is #1440 (the page finds the card again). C40 is #1441 (the six-word check in the browser; not offered in the beta). C53 is #1454.

## Words for a browser friend (Dee, 15 Dec)

A link stopped because the six-word switch is on: the page can only tell "withdrawn", so the pack checks the sentence of errors.md § Invite and invite.md (**[after #1452]**: C51, PR 1684 open, is what puts it on the page) "<name> took this link back. Ask <name> for a new one if you need it."; Dee's sentence for this exact cause applies only if a build can tell it apart. A paused browser friend: one sentence for every cause ("Sam's agent can't take cards from this browser any more. Ask Sam for a new link."), not in the code yet (steps F25, M24c, W24c). By Bob's fact of 15 Dec no path pauses a browser friend with a "no" or failed check; a step that reaches it is a finding.
