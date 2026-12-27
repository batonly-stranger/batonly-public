# C56: the friend-in-a-browser test pack (about 40 minutes)

Issue #1457 (C56). For Tess, with a phone or a laptop and one owner at a Mac or Windows PC (the owner's computer is "the owner's computer" below). You need no terminal. Do the steps in order, press Pass or Fail, keep the screenshot under the name in the last column, and write what you see in a copy of [c56-evidence-template.md](c56-evidence-template.md).

**Words.** Most quoted sentences are quoted from the code (`apps/friend-page/src/*/strings.mjs` and `apps/desktop/src/lib/*`). Some are not in the code yet, and the step says so: the stopped-link sentence of F24 is quoted from `docs/protocol/errors.md` and `docs/protocol/invite.md` (**[after #1452]**), and Dee's words of 15 Dec for F25, M24c, W24c are quoted from her mail (**[after #1450]** or "not in the code yet"); a step that fails on a build without them is a finding. The full source list is in [phase2d-notes/c56-test-packs.md](phase2d-notes/c56-test-packs.md) (Words). Where the owner's name is meant, the code says "Sam" in its examples; a real run shows the name the owner typed, and with none, "your friend" or "your friend's agent". Words around the quotes (the "Do this" column) are for you, not for users.

## Check before you start: what is not built yet

A step marked **[after #n]** cannot pass until that issue is merged. If it is still open on the day, tick neither box and write "not run: after #n".

| Mark | What is missing | Steps |
| --- | --- | --- |
| **[after #1468]** | C67: the friend's page is joined to the real engine. Opened without a link, the page shows the title "Open your friend's link" and "This page opens from the invite link a friend sent you. Open that link to get started." (Dee, 15 Dec, C39); the list of cards, the card, the glove and the six moments are built and tested against the owner's stand-in only. Until C67, every step that needs a real link from an owner's computer waits. | every step marked so (F1 to F18, F19a to F20, F22 to F25) |
| **[after #1439]** | C38: "+ Add a file" in the browser. | F21 |
| **[after #1452]** | C51: the sentence a friend's page shows for a withdrawn link ("Sam took this link back. Ask Sam for a new one if you need it."; PR 1684 is open). | F24 |
| **[after #1450]** | C49: the owner's words for a paused browser friend ("A six-word check isn't possible in a browser yet…", with "Remove"). | F25 (the owner steps M24c and W24c carry the same words) |
| **[after #1440]** | C39: coming back (the card found again, lost browser data, removed access, dead links). | F17a, F17b, F17d, F19 |
| **[after #1442]** | C41: real fingers, screen readers, supported browsers. | F4 (screen reader part) |
| **[after #1443]** | C42: the page at its real address. Until then the test address (`https://batonly-friend-page-test.pages.dev`, if Sam has set it up) or the helper's own address is used. | all |
| **[after #1444]** | C43: knowing a card is back while the page is open. Until then press the browser's reload. | F9 to F12 (press the browser's reload meanwhile) |

The helper writes the address of the page under test on the evidence sheet.

## What the helper prepares

- The owner's computer: a Mac or a Windows 11 PC with Batonly, OpenClaw or Hermes already working, sharing on, one skill switched on (so there are two cards: that skill and "Something else"), and the owner's name typed ("Friends see you as …"). A second owner's computer is not needed.
- On the owner's computer: "Ask me before each task" **off** except for F10, F12b, F17c and F20, which need it **on** (the helper switches it for those steps).
- Two browsers or two phones for the second-device steps (F18). Real devices, not a desktop browser's phone mode.
- The "Always check new people with six words" switch is **off** except in F24.
- The owner copies the link with "Pair someone", then "Copy the link" (today's screen "Send this link to the other person"; the button "Copy invite link" is the owner packs' step and waits for #1445). The link is sent to you by a channel the helper picks (a note to yourself, a chat). Do not post it anywhere public.

**Screenshots.** Phone: the system's screenshot. Laptop: the system's screenshot tool. Cover the link and the owner's name if it is a real name before you attach one.

**Stop and write it down** if you ever see: a long code or ID (letters and digits, such as `a1b2c3…`), a letter standing for a person (such as "A" or "B"), a technical error message, a key, or the link itself in the address bar after the page opened.

## Checks on every new screen

On every screen in this pack that you pass for the first time, look for these. Tick them in the evidence sheet's "Checks" column (the code is the first column). A fail names the step and the screen.

| Code | Check | Source |
| --- | --- | --- |
| K1 | **No device code is shown to a person.** No hex string, no ID, no "Device …" label. | Dee, 13 Dec |
| K2 | **The piece is the largest thing on the back of a card.** Bigger than the version line, "Save", "Ask for a change", and any note. | Dee, 13 Dec |
| K3 | **With the six words switched on, both sides see the same screen and are asked once.** Both show the same six words; each side is asked once whether they match; no second question follows. (App to app only; the check is not offered in a browser, Sam 15 Dec. Run in owner steps M24 and W24; F24 checks that a browser friend is not offered it.) | Dee, 13 Dec; Sam: "Yes, add them" |
| K4 | **No letter stands for a person** on any screen, slip or notification. | Dee, 13 Dec |
| K5 | "Pass to my agent" and "Decline" are one press each with no question after. (Owner side; you see the effect in F7, F10, F12a, F20; the owner steps are M16 to M20 and W16 to W20.) | Dee |
| K6 | A card in the owner's hand shows no counts; the hidden-text sentence shows only for a card that holds hidden text. (Owner side, M16, M17, M20, W16, W17, W20.) | Dee |
| K7 | The icon's menu offers the right switch in each of its states. (Owner side, owner packs.) | Dee |
| K8 | The notification for a waiting card is in the card's words. (Owner side, owner packs.) | Dee |

K5 to K8 are for the owner's computer, and the owner packs carry their steps. They are listed here because the issue says each pack checks them; here you only look for them at the places marked.

## A. The link (about 8 minutes)

| Step | Do this | You should see, and where | Presses | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- | --- |
| F1 **[after #1468]** | Open the link on your phone (Safari on iPhone, Chrome on Android) or a laptop browser. | The list: "Sam's agent" as the heading (or "Your friend's agent" with no name), "What can it do for you?", one card for each switched-on skill, "Something else", and at the bottom "Nothing to install. Sam can see what you send." and "Terms". A small dot by the agent's name. No sign-in, no account, no words to compare. Run K1, K4. | 1 (opening the link) | ☐ | ☐ | f01 |
| F2 **[after #1468]** | Look at the address bar. | The link's secret part is gone from the address bar once the page is shown. It does not stay in the history entry. | 0 | ☐ | ☐ | f02 |
| F3 **[after #1468]** | Press "Terms". | A new tab opens the terms page. Close it; the list is still there. | 2 | ☐ | ☐ | f03 |
| F4 **[after #1468]** | With a screen reader on (VoiceOver or TalkBack), move over the dot by the agent's name. | The dot is not read. The agent's state is said only by the line when it is off ("Sam's agent is off right now."), which is read once when it comes. **[after #1442]** for the full screen-reader pass. | 0 | ☐ | ☐ | f04 |

## B. A card in your hand and the pass (about 8 minutes)

| Step | Do this | You should see, and where | Presses | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- | --- |
| F5 **[after #1468]** | Press a card. | The card opens, with "‹ All cards" to go back. Each gap in the sentence is a button that a screen reader says as "<word>, change". Under the card: "Pass to Sam's agent", "or slide the card up", and, on your first card, "By passing this card you agree to the Terms." with "Terms" as a link. Run K1, K4. | 1 | ☐ | ☐ | f05 |
| F6 **[after #1468]** | Press "Pass to Sam's agent" without writing anything in a gap. | "Fill this in" under the gap, in grey. Nothing is passed. | 1 | ☐ | ☐ | f06 |
| F7 **[after #1468]** | Press a gap, pick another word, then press "Pass to Sam's agent". | The card goes over by the button: the card slides from your glove to the agent's glove. The glove tags read "You" and "Sam's agent" (or "Agent" with no name). Under the card, the heading "Sam's agent has it" and "You can close this page. The card comes back here." (or, with a title for the piece, "You can close this page. <title> comes back here."). | 2 (word, Pass) | ☐ | ☐ | f07 |
| F8 **[after #1468]** | Go back to the list. Open "Something else". Press Pass with the box empty. Then write a request and press "Pass to Sam's agent". | The box is labelled "What do you need?". With nothing written: "Write what you need first." After writing, the card is passed as in F7. | 3 | ☐ | ☐ | f08 |
| F8a **[after #1468]** | Open a card, then slide it up instead of pressing the button. Repeat once with the system's reduced-motion switch on. | The card goes over as in F7. With reduced motion on, nothing moves and nothing is lost: the card is still passed. | 0 buttons (a slide) | ☐ | ☐ | f08a |

## C. Whose hand it is in (about 8 minutes)

The six moments (#1437). Each heading is checked against the owner's window at the same time: the owner's computer must say the same thing (owner packs, "In your hand", "With your agent", "Finished today").

| Step | Do this | You should see, and where | Presses | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- | --- |
| F9 **[after #1468]** | Just after F7, before the agent answers, look at the page. | "Sam's agent has it" ("Ask me before each task" off). The owner's window shows the card under "With your agent". | 0 | ☐ | ☐ | f09 |
| F10 **[after #1468]** | Pass a card while the owner has "Ask me before each task" on (the helper switches it on first). | "Sam has it" and "It starts when Sam says yes. You can close this page." The owner's window shows the card under "In your hand". | 0 | ☐ | ☐ | f10 |
| F11 **[after #1468]** | A card to the agent that the agent answers with a question. | The heading "Back with you: one question", and "Sam's agent asks" with the question. A box to answer and "Pass it back". | 2 (write, Pass it back) | ☐ | ☐ | f11 |
| F12 **[after #1468]** | Let a card finish. | The heading "Back with you". The card is turned over: the piece. The owner's window lists the card under "Finished today" with "Done". | 0 | ☐ | ☐ | f12 |
| F12a **[after #1468]** | A card that does not finish (the owner presses "Stop" on "With your agent", or the owner declines it). | The heading "Back with you: not done" with a slip. Owner stopped it: "Sam's agent stopped before it finished. Pass the card again." and the button "Pass it again". Owner declined: "Sam declined." with no words from the owner. | 1 | ☐ | ☐ | f12a |
| F12b **[after #1468]** | Take a card back: pass a card with "Ask me before each task" on, and before the owner answers press "Don't send it" (in "Still with you"), or "Take it back" once the card is with the agent. | The card comes back front side up and its words can be changed. The owner's window no longer lists it (or lists it as "Finished today", "Stopped", "<name> took it back."). | 1 | ☐ | ☐ | f12b |

## D. The piece (about 6 minutes)

| Step | Do this | You should see, and where | Presses | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- | --- |
| F13 **[after #1468]** | Look at the back of the finished card. Run K1, K2, K4. | The piece is the largest thing. Under it: "Version 1 · From Sam's agent", "Save", "Ask for a change", and, if the agent looked things up, "Sam's agent read 2 web pages." (or "…read 1 web page."), and "Done in 12 minutes." (the time the card took). With a lookup paused: "Sam's agent can't look things up online right now." in place of the web-pages line, never "read 0 web pages". | 0 | ☐ | ☐ | f13 |
| F14 **[after #1468]** | Press "Save". | The browser saves the piece. Write what it saved and where. | 1 | ☐ | ☐ | f14 |
| F15 **[after #1468]** | Press "Ask for a change", write a note ("Your note" is the slip's label), press "Pass it back". | The card is with the agent again: "Sam's agent has it". When it returns: "Version 2 of 2 · From Sam's agent" and the first part of the line is a button that shows Version 1 ("Version 1 of 2, show version 2" is what a screen reader says on Version 1). It is the same piece, a second version, not a new card. | 3 | ☐ | ☐ | f15 |

## E. The owner's computer is off, and the page is closed (about 6 minutes)

| Step | Do this | You should see, and where | Presses | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- | --- |
| F16 **[after #1468]** | The owner turns sharing off (tray, "Turn sharing off"; one press, no question) or quits their computer. Reload the list. | The list as last kept, with "Sam's agent is off right now." at the top (a first open that has no cards yet says "Connecting to Sam's agent. This usually takes less than a minute.", and after 90 seconds "Sam's agent is off right now. This page keeps trying, so you can leave it open."); on an open card "Sam's agent is off right now. The card goes over by itself when it is back on." The other glove is grey. The card stays with you. | 0 | ☐ | ☐ | f16 |
| F17 **[after #1468]** | The owner turns sharing back on. | The card goes over by itself. No press. | 0 | ☐ | ☐ | f17 |
| F17a **[after #1440]** | Pass a card, close the page, open the link again on the same device. | The list shows "Your cards" at the top, with the card's row: the glove, the card's name and where it is, such as "Back with you · 2 hours ago" (or "With Sam's agent · since 14:20" while the agent has it), and "Pieces stay here for 30 days. Save one to keep it longer." under a card back with its piece. The heading over the cards to pick reads "What else can it do for you?". With exactly this one card in your hand, the page opens on it, and "Back" shows the list with the row. Tapping the row opens the card and its piece (Dee, 15 Dec, C39). | 1 (open the link) | ☐ | ☐ | f17a |
| F17b **[after #1440]** | Leave a card unanswered for 3 days while the owner's computer stays off (the helper may use the test clock if one exists; otherwise "not run"). | "Sam's agent was off for 3 days, so this card didn't go." | 0 | ☐ | ☐ | f17b |
| F17d **[after #1440]** | On Safari (iPhone, iPad or Mac), pass a card and wait for its piece; then open another card's piece, and reload the page and open a piece again. | Under the first piece's "Save" and "Ask for a change", with no button: "Safari clears this page if you don't open it for a week. Then you'd need a new link from Sam. "Save" keeps a piece on this device." It does not show again, on another piece or after the reload. In Chrome or Firefox (any device), it never shows. | 1 (pass a card) | ☐ | ☐ | f17d |
| F17c **[after #1468]** | Pass a card, and wait more than a day with "Ask me before each task" on and no answer from the owner (the helper may use the test clock; otherwise "not run"). | "Sam didn't get to this card within a day, so it didn't go." with "Pass it again". | 1 | ☐ | ☐ | f17c |

## F. What can go wrong (about 12 minutes)

The five extra cases of the issue: a leaked link, lost browser data, a declined card, a file that is refused, and a lookup that is blocked.

| Step | Do this | You should see, and where | Presses | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- | --- |
| F18 **[after #1468]** | **A leaked link.** Open the same link on a second device. | The second device is let in, and the first device's page shows the title "This link was opened on another device" (Dee, 15 Dec, C39; "Use it here" comes with C14) and one way forward: "Use it here". The owner's window shows the notice "It was opened on another device first, and that device is out now." with "Remove". Run K1, K4. | 1 ("Use it here") | ☐ | ☐ | f18 |
| F19 **[after #1440]** | **Lost browser data.** Clear this site's data in the browser, then open the page without the link. | The page shows no list of cards and no way to pass one. If the removal was stopped before it finished, at the next start: "Your cards aren't fully gone from this browser yet. The removal was stopped before it finished." (Dee, 15 Dec), a button "Finish removing", and in grey under it "If that doesn't work, clear this site's data in your browser's settings." After "Finish removing" works: "Your cards are gone from this browser. You can close this page." Write the exact words you see. | 0 | ☐ | ☐ | f19 |
| F19a **[after #1468]** | A link that has run out. Open an old link (the helper has one from a previous day) or a link the owner has withdrawn. | An old link: the title "This link has run out" and "Ask Sam for a new one." A withdrawn link: the title "Sam took this link back" and "Ask Sam for a new one if you need it." (Dee, 15 Dec, C39). Nothing is sent. | 1 | ☐ | ☐ | f19a |
| F19c **[after #1468]** | A link that is cut short or made by another version. Open it with the end cut off. | The title "This link can't be opened" and "It is incomplete or too old. Ask your friend to send it again, or to copy a new one." (Dee, 15 Dec, C39). Always "your friend"; no button. | 1 | ☐ | ☐ | f19c |
| F19b **[after #1468]** | A link that works only in the app. | "This link only works in the Batonly app. Ask Sam how to get it." | 1 | ☐ | ☐ | f19b |
| F20 **[after #1468]** | **A declined card.** The owner presses "Decline" on the card (F10's card). | The heading "Back with you: not done" and "Sam declined." No words from the owner on it. | 0 | ☐ | ☐ | f20 |
| F21 **[after #1439]** | **A file that is refused.** Add a file that is too big, or not a text document. | The card does not go with that file. Write the exact words you see. Too long: "This file is too long. Sam's agent takes a text document of up to about 5 pages. Choose a shorter one."; a photo: "Sam's agent can't read photos yet. Choose a text file."; another kind: "Sam's agent can read only plain text files for now. Choose a text file." (C38). A file that comes back over the page's limit: "<file name> is too big to open on this page. Ask Sam to send it another way." (or "This file is too big…" with no name). | 2 | ☐ | ☐ | f21 |
| F22 **[after #1468]** | **A lookup that is blocked.** With "Can look things up online" on for a card, pass a card whose words ask the agent to open an address on the owner's computer or home network (the helper gives the exact words, for example `http://127.0.0.1/`). | The line "Sam's agent read 0 web pages." never shows. Write exactly what the piece says and whether anything from that address is in it. (The refusal itself is tested by the connector; here you see only what a friend sees.) | 2 | ☐ | ☐ | f22 |
| F23 **[after #1468]** | **Forget this browser.** On the list press "Forget this browser", then "Cancel", then again and "Forget". | A question: "This removes your cards from this browser. To come back you need a new link from Sam." Cancel changes nothing. "Forget" ends in "Your cards are gone from this browser. You can close this page." The owner's computer then erases what that friend wrote, as for Remove: their cards, files, events, relay files and copy (owner steps M25b and W25b). | 4 | ☐ | ☐ | f23 |

## G. With the six words switched on (about 5 minutes)

| Step | Do this | You should see, and where | Presses | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- | --- |
| F24 **[after #1468]** | **The six-word check is not offered in a browser** (Sam, 15 Dec, #1441). The owner switches on "Always check new people with six words" (Settings). | No link is made while it is on (the owner reads "No link was copied, because "Always check new people with six words" is on."). A link made before is stopped: open it on a device that has never been in. The page turns it away at admission and shows no six words. The page can only tell that the link was withdrawn (the same answer as for a removed link), so it shows the sentence of errors.md and invite.md (**[after #1452]**, C51 PR 1684, not in the code at this head): "Sam took this link back. Ask Sam for a new one if you need it." (no name: "Your friend took this link back. Ask your friend for a new one if you need it."). Dee's sentence for the exact cause, "Sam now lets new people in only with the Batonly app, so this link no longer works. Ask Sam how to join." (no name: "Your friend now lets new people in only with the Batonly app, so this link no longer works. Ask your friend how to join."), applies only if a build tells the page this cause apart; write which of the two you see. Write exactly what you see. A browser friend who is already in stays in. | 1 | ☐ | ☐ | f24 |
| F25 **[after #1468]** | **A paused friend.** The owner's computer pauses you (the helper changes your browser key, as when browser data is cleared and you are let in again; owner step M24c). Open the list and a card. | Dee's words (15 Dec; **not in the code yet**), the same at the top of the list, under "Still with you" and on the slip of a card the pause ended: "Sam's agent can't take cards from this browser any more. Ask Sam for a new link." (no name: "Your friend's agent can't take cards from this browser any more. Ask your friend for a new link."). No "Pass it again" shows. It names no cause. The owner's window says (**[after #1450]**, not in the code yet): "Maya is paused. A six-word check isn't possible in a browser yet, so Maya needs a new link from you. Remove Maya, then copy a new link." with "Remove". **A pause after a six-word "no" or a failed or cut-off check should not be reachable for a browser friend**; if any step makes it so, report it to Bob. | 1 | ☐ | ☐ | f25 |

## H. Reduced motion, and the three browsers

Do F7 and F8a once on each: iPhone Safari, Android Chrome, a laptop browser (Chrome, Firefox or Safari). Write the browser and version on the evidence sheet. A fail names the browser.

## Evidence

Fill in [c56-evidence-template.md](c56-evidence-template.md). Count your presses in the "Presses" column. If your count is higher than the one in this pack, write it down; it is a finding, not a fail.
