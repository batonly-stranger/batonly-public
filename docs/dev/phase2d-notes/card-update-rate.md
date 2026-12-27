# Card update rate (#1597)

A friend's request that finds its card stale makes the connector send a
`card.update` (`Shared::send_cards_for_request`). While the cards sealed to
that friend's device are unchanged (same fingerprints, nothing withdrawn),
at most one goes in `CARD_UPDATE_REACT_EVERY` (60 s, `daemon/refusals.rs`).
A changed card goes at once. The check builds the cards unsigned
(`card::build_unsigned`) with no revision counter taken, so a refused send
bumps no counter and signs nothing. The window is in memory (a restart
clears it) and starts only when a card is sealed.

Not covered: a `card.list` (its own 10 s bound, `CARD_LIST_EVERY`), and a
send the relay's flow control drops (no window starts; the cards stay
different from the sent ones, so the next request tries again).
