# Access lasts 90 days after the friend's last card (C13, #1414)

Sam decided on 14 Dec 2026 (Question S3) that a friend let in by an invite link keeps access until they have passed no card for 90 days (`friend_idle_end`, `docs/protocol/invite.md` § Values). Before this change the grant at admission simply ended 90 days after admission. This note is the builder's record of the change.

## The rule

- The grant at admission ends `friend_idle_end` (90 days) after it is issued, as before.
- When a card is taken on that grant and less than `friend_reissue_below` is left, the connector re-issues the grant with the expiry moved to 90 days after that card. `friend_reissue_below` is 90 days, equal to `friend_idle_end`, so every card counts: a card at day 29 keeps the access to day 119, one at day 89 to day 179. (It was 60 days in `invite.md`; Sam's rule is 90 days after the last card, so Steerer set it to 90 on 15 Dec 2026.)
- A card counts once the agent started on it: its record has `started_at`, set at its first `WORKING` and never cleared. A card refused (at admission or by the owner), one still waiting for the owner's approval, and one cancelled, timed out or failed while it waited never started, so it never counts, whatever state it ended in. Otherwise a friend could keep access open by sending cards and cancelling them before the owner answers (Randy, #1674). A card waiting for approval counts once approved and started, at the next pass. A card cancelled after it started was taken, and counts.
- So access ends 90 days after the last card taken, or 90 days after admission with none.
- **The cost of every card counting:** each card taken brings one grant revision, signed, stored and sent to the friend's device, at most one per expiry pass (about a minute) per friend. A friend who passes cards all day gets up to one small revision a minute.
- At the end the end of access runs: the friend's words are erased and their copy purged, the pin kept (C16, `docs/dev/phase2d-notes/erase-every-friend.md`).
- Only friends let in by a link (`joined_by_link` on the pin), and only an end this rule set: 90 days after the revision was issued (the grant at admission, or an owner's re-issue with 90 days), or the end the last extension recorded (`access_end/<grant>` in the wire store). An expiry the owner sets otherwise is kept and never moved; a re-issue that keeps the expiry (#392, such as a change of cards) keeps it moving.

The two values are kept in one place, `batonly_core::friends` (`IDLE_END_DAYS`, `REISSUE_BELOW_DAYS`). `invite_admit::FRIEND_IDLE_END_DAYS` is now read from there.

## How it is built

`crates/batonly-connector/src/daemon/grant_reissue.rs`. Each expiry pass (about once a minute), before an expired grant's agent is freed or a friend erased, looks at every link friend's live grant with an expiry. `TaskStore::last_card_since` (`src/store/last_card.rs`) reads the newest card taken on the grant in its last `friend_reissue_below` (all its 90 days). When there is one and 90 days after it is later than the current end, the grant is re-issued:

- **Expiry only.** The next revision of the same grant, with only `expires_at` and `issued_at` new; everything else is copied from the live revision, so nothing widens (#392). The revision is signed and published as any issue (`publish_grant`), so the friend's device gets it.
- **The issue's checks.** As `issue_grant_noting`: no change while the owner's device key changes, a key nothing can be sealed to, an unpairing pending, an unverified pair, or an issue overtaken by a revoke. Under `grant_ops` the live grant is read again, and only the revision that was read is extended; an owner's change meanwhile is the next pass's to look at.
- **At most a pass late.** The expiry moves within about a minute of the card. A card is admitted only under a grant still in force, so a card just before the end is counted by the next pass even when it runs after the end: the re-issue comes first in the pass, before anything is freed or erased.
- **A failed extension holds the erase.** When an extension is due but cannot be made now (the owner's device key changing, an unpairing pending, the store unreadable), the end-of-access erase skips that friend in that pass, and the next pass tries again. `free_expired_agents` still frees an expired grant's shared agent in that pass; a later extension publishes the grant again. A failure is logged at most once an hour per friend.
- **The record.** `access_end/<grant>` is written after an extension and deleted with the friend's erase. If writing it fails, the new end is not one the rule recognises, so it is not moved again: the friend's access then ends at that end.

## Tests

- `crates/batonly-connector/tests/copies_e2e/access_after_last_card.rs`, on a set clock:
  - a card with one day left (the friend's day 89) moves the end to 90 days after the card, by a revision that changes only the expiry and reaches the friend's device; 90 days with no card end the access, the end of access erases the friend's words, and the pin stays;
  - a card on day 0 of the grant at admission moves the end to 90 days after it;
  - a card on the friend's day 29 keeps the access to day 119;
  - a card on a grant whose end the owner set moves nothing.
  The relay refuses envelopes more than 15 minutes from its clock, so the friend's day 89 (or 29) is set up without moving B's clock: a grant ending in a day (or 61 days) with the record an earlier extension leaves. Only the 90 days with no card, which send nothing, move the clock.
- `crates/batonly-connector/src/daemon/grant_reissue/tests.rs`: when the end moves and when it does not (day 0, 29 and 89 each to 90 days later; a card from before the grant's last 90 days on an end set later, no card, a revoked grant, no expiry), which ends the rule set, and that the re-issue changes only the expiry.
- `crates/batonly-connector/src/store/last_card/tests.rs`: the last card started on the grant counts; one refused, waiting for the owner, cancelled or failed while it waited, or only submitted does not, whatever it ended in; one cancelled after it started does; another grant's does not.

## Not in this change

- No owner-visible or friend-visible words. The owner's quiet notice at the 90-day end (C13, C49) and the friend's page sentence (C30 to C33) are other issues.
- A friend paired with six words keeps the grant the owner issued.
