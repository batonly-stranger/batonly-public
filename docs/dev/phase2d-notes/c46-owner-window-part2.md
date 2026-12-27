# C46 part 2: the owner's window, sorted by whose hand each card is in (#1447)

- The list at the side: "My agent" (first, chosen when the app opens), the people, "Use a friend's agent" (the task
  list, as before), "Settings".
- A person is named in one place, `apps/desktop/src/lib/personName.ts` (`personName`): the name the owner typed, else
  the kind of device in Dee's two forms ("An iPhone" / "the iPhone"), else "A friend" / "your friend". C49's notices
  and person page import it.
- "My agent" shows "In your hand", "With your agent" and "Finished today" (`apps/desktop/src/lib/ownerCards.ts`). A
  group with nothing in it is not shown; with all three empty, one line stands in their place. Before anyone has
  access and before any card came in, the page is C44's (`emptyAgent`).
- "Pass to my agent" and "Decline" are never in this window: "Open" brings up the card's own box (C47, N10). "Stop"
  ends the agent's work only (`task.stop`), one press, no question.
- A stopped card's cause line stands only where the connector's reason names that cause; otherwise "Stopped" stands
  alone. The cost and time limits in the line are the card's own caps, which the grant at admission takes from its
  named constants.
- The three small gloves are the friend's page's glove (`mountGlove`), a picture hidden from screen readers.
- No red warning when nothing is paired on the requester side.

## When the approvals list cannot be read (follow-up)

- Dee's line stands at the top of "In your hand": "Batonly can't show the
  cards waiting for your answer right now." with "Check again" beside it.
  It shows the group even when it has no card (the one exception to "a
  group with nothing in it is not shown"), and the page then shows its
  groups, not C44's start. Not a banner and not a notice. It goes away by
  itself when the list reads again. A "Check again" that fails too
  changes nothing. The old Approvals button's "(!)" comes back nowhere.
- The source is the one the old button used: `approvals.problem` (with
  `approvals.available`).
- The line is left out only when both facts are known: "Ask me before
  each task" reads off and the count of waiting cards reads zero. Both
  come from the new `main` command `owner_hand` (`owner_hand.rs`), from
  the connector's `skill.list` for the shared agent. A fact that could not
  be read is `null` and is never taken as off or as zero; the line then
  shows. That includes every refusal of `skill.list`: a runtime with no
  skills of its own to offer, a record that can't be read, or
  `too_many_requests` under load (it is a slow row).
- `skill.list` is not a pure read: the connector checks the switched-on
  skills' sources first, which can withdraw one whose source changed (it
  only narrows), and takes the skills' lock. So the window asks it only
  while the list cannot be read: at each change of the approvals state,
  once a minute, and at "Check again". The reading is forgotten once the
  list reads, so the next problem starts from "unknown" (the line shows
  until the facts are read).
- `ask_each_task: null` (the owner never chose) reads as off, as the
  switch screen shows it.
- The count is every task of the shared agent waiting for the owner,
  whichever grant let it in. So a card held by a grant made by hand in
  the CLI with `ask` is counted, and cannot read zero. A card for another
  agent in `connector.toml` is not counted; the app shares one agent.
- A screen reader reads the line once as it arrives (`role="status"` on
  the sentence; the button is beside it, not inside).
