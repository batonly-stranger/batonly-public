# C41: phones and computers, screen readers, supported browsers (#1442)

Built on the C36 table (#1437). The full account is `apps/friend-page/src/devices/README.md`. In short:

- **Supported browsers.** N8's floor: Chrome, Edge and Android Chrome 137, Firefox 129, Safari and iOS 17.0. A browser
  below it gets Dee's one sentence (15 Dec), plain text in `index.html`: shown by CSS alone in the oldest browsers,
  and by `browserFits` (the first thing `main.ts` does) in the rest. The page is then not drawn, and the link is not
  used up (it is spent only by a card passed, `invite.md`). A browser new enough with WebAssembly switched off (an
  iPhone in Lockdown Mode) gets Dee's safety-setting sentence instead: her case (a), since the page can tell them
  apart (it makes the Ed25519 key).
- **Screen readers.** One polite live region per table says the words on screen when the moment changes
  (`hands/announce.mjs`); the gloves stay `aria-hidden`; the face not up is `inert` and `aria-hidden`.
- **Fingers and widths.** Buttons take a finger over at least 44 px square (Steerer, 15 Dec); the list's "Terms" and
  "Forget this browser" keep their small type, their areas grow, and they never overlap (Dee). A touch slide on the
  card's face now passes: the face's own scroll box had cancelled it (`glove.css`, `touch-action`). A front taller
  than its face scrolls under one finger, with the slide and its hint off and the Pass button kept (Dee).
- **A refused pass** comes back with its cause on the pale red slip, or "Sam's agent didn't take this card, and the
  page can't tell why.", announced once (Dee).
- **Light only**, **contrast** checked (all text 4.5:1 or more), **reduced motion** tested in browsers.
- **Tests.** `src/devices/test/` and `src/hands/test/announce.test.mjs` (plain Node, CI's `relay-deps` job, with the
  other friend-page Node tests), and `pnpm test:devices` in three browsers (CI's `friend page` job).

Open for Dee and Sam:

- A refused answer ("Pass it back") or take-back still shows no words: its button can be pressed again (C36).
- A card held by the agent is `inert` (C36), so a screen reader does not read its words while it is away. The moment's
  heading and line say who has it.
- Not run here: the iPhone Simulator and the Android emulator (this machine's `simctl` did not answer), and a real
  phone. Sam passes his one card by sliding it on a phone with a home bar before the merge into `develop`.
