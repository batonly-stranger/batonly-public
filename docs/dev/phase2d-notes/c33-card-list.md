# C33 (#1434): the link opens the list of cards

Note text for the phase notes (part two gathers these at the end of the phase).

- **Built:** the friend's page reads the invite link from the fragment, waits until the page is shown to a person
  (visible, not prerendered; N14), stores the link (secret included, N9) and only then takes it out of the address bar
  and the history entry. A run-out link and a link for another relay end at once with Dee's sentence and send
  nothing. The list of cards, the "off" sentence for a first open, the kept list with "Sam's agent is off right now."
  for a friend already in, the link running out while the page waits, the dot, the owner's name rules ("your friend"
  without one), "Terms" (`/terms`, a new tab) and "Forget this browser" on the list only.
  `apps/friend-page/src/list/` (its README has the details).
- **Built against the owner stand-in (C66):** the page speaks the stand-in's `hello`, `presence` and `cards`. The
  real channel (keys, relay, handshake 3, `card.update`) is C67's; the page's core does not export handshake 3 yet.
  `startList` is not called from the page's shell until then.
- **Long names (Dee via C44, 15 Dec):** a name over 30 characters is shortened to 29 and an ellipsis wherever the page
  shows it (list, card, back of a card, glove tags, Forget); display only. Checked at 320 px in three browsers
  (`pnpm test:narrow`).
- **The dot (Dee, 15 Dec):** no words; hidden from screen readers; never grey without the off line; the off line is a
  polite live region, read once when it comes and not when it goes.
- **Not built, by the note:** Dee's first-tap screen. N14 found no tap needed, so nothing went back to Sam. If C67 or
  the real-phone runs (C57) show a mail or chat app that spends links in a way N3 does not absorb, it comes back.
- **Open words (Dee):** the screen for a Forget whose wipe did not finish at a page start, and its "try again"
  (C32 asks C33 for them); a link the page cannot read shows the page's first screen meanwhile.
