# A grant from this computer's earlier identity (C17, #1418)

Found by Tess on Windows, 17 Dec 2026. The connector's key store lost the device identity (a Windows password reset), and the connector made a new one at its next start. The grants, pins and retry rows in the data directory stayed. A grant issued under the old identity names the old device ID as `provider`, and the connector can no longer sign anything for it. This note is the builder's record of the fix.

## What went wrong

- **Endless retry.** Removing a friend revokes its grant. The revocation signs a revoked revision first (`plan_revocation`, then `Grant::sign`), and that fails with `GrantError::WrongSigner`, because the key now loaded is not the grant's provider. It fails before anything is written, so the grant stays active. `revoke_or_retry` (`daemon/peers.rs`) then queued a `revoke_retry/<grant>` row, and every tick tried again, failed the same way and logged "will retry".
- **"Lent to someone else".** While that row was queued and the grant active, `sharing_grants` counted the grant as held. So with one friend at a time, `invite_agent_busy` told every next friend that the agent was lent to someone else.
- **The old terms again.** If the owner invited that friend again, invite admission saw the old grant as the friend's live grant (`holds_live_grant`). It issued nothing new and sent the old grant again. An issue would also have built on the old grant (`draft_issue`'s `previous`), and the old grant ID still passed admission (`policy.rs`, step 1).

The removed friend could not reach the agent even before this fix, for other reasons. Its pin was forgotten, its runtime token dropped and its relay allowlist entry gone (the new device ID has none). This change keeps all of that, and the new tests check it.

## The fix

A grant of an earlier identity is one that is **active** and whose `provider` is not this computer's device ID now (`Shared::of_old_identity`). It is never revoked the usual way. Instead it is ended as far as it can be, once, like a grant whose row does not parse (audit CN-10, `end_unreadable_grant`):

- `TaskStore::set_aside_grant_of_old_identity` (`store.rs`) moves the row to `set_aside` and deletes it from `grants` and `pending_revocations`. A grant of the current identity, a revoked grant, or a row that does not read is never moved. Both set-asides share `set_aside_grant_if`.
- `Orchestrator::end_grant_of_old_identity` (`orchestrator/control.rs`) does the following under the admission lock: it checks the grant again (active, another provider, this requester), marks its open tasks `CANCELED`, and sets the row aside. Then it stops the tasks, tells A how each ended and releases the audit log. It writes **one** log line naming the grant, the requester and the old device ID. A is sent no `grant.revoke`, because nothing can be signed for it, and A pinned the old identity, whose mailbox nobody reads.
- `revoke_or_retry` has a `WrongSigner` arm that calls this, drops the runtime token and deletes any `revoke_retry/` row. No retry is queued. It also notes the cards it stopped for a swap waiting to hear (C14), as a revocation does. If another revocation of the grant runs in this process (an operator's `grant revoke`, which fails the same way), the retry is queued as before, and the next pass ends the grant. If the ending fails (a store error), the arm falls through to the usual retry. A `revoke_retry/` row an older build left (Tess's computer) is finished the same way at the next pass. `retry_failed_revocations` calls `revoke_or_retry`, which now hits the new arm.
- **Friends not removed.** The safety pass (`retry_revocations`, every tick) first ends every active grant of an earlier identity (`end_grants_of_old_identity`, `daemon/peers.rs`). That covers a friend nobody removed, whose old grant otherwise held the agent until it expired, so every new friend was told it was lent (Petra's ruling, 17 Dec: in this PR). Each grant is ended once, with the same one log line, its token dropped and any `revoke_retry/` row deleted. The friend keeps its pin. It pinned the old identity and can't reach this one, so it gets a grant again only by pairing again. The pass skips while this computer's own key change (#279) has a record, or when that record can't be read. If another revocation of the grant runs in this process, the next pass looks again.
- After that the store holds no row for the grant. So `sharing_grants` does not count it, the next friend is not told the agent is lent, and admission refuses a request naming it as `grant_unknown`.
- **Invited again.** `holds_live_grant` (invite admission) does not count a grant of an earlier identity as live, so admission issues a new grant from the link's terms. `draft_issue` (issue and `grant.preview`) does not build on it, so the new grant has a new ID and revision 1. `issue_grant_noting` ends it (`end_grant_of_old_identity`) once `draft_issue`'s checks pass, as it ends an unreadable grant. `publish_grant` can still refuse the new grant after that, and then the friend holds no grant until the next issue. That fails closed. So the old grant ID is never admitted again, also when the owner never removed the friend.

**This computer's own key change (#279) is not affected.** Its step 6a revokes every grant that is not revoked, with the old key, while that key is still loaded. So after the swap, no active grant names the old key. Before the swap, the loaded key is still the provider. The new path only acts on an active grant whose provider differs from the current key, and it checks that again under the admission lock.

## The `pair.remove` every 2 s

The finding asked what queues the `pair.remove` again every 2 s. The end-to-end test reproduces Tess's state with real pairing over the in-process relay. Before and after the removal it found nothing that seals or pushes a `pair.remove` again:

- At its start under the new identity, the connector seals `identity.update` (its encryption key statement, `daemon/enc_key.rs`) to every pin. The friend allowlisted only the old device ID, so the relay refuses it (`relay.not_allowed`), and the friend's envelopes are held back with a growing wait (`refusals`, 5 s first).
- The removal seals B's own `pair.remove` once, under the envelope ID its `unpairing/` row keeps (`send_pair_remove` never seals an ID already in the outbox). It drops what was still queued for the friend, `identity.update` included.
- At the relay loop's next pass after the hold (about 25 s in the test), the `pair.remove` is pushed and refused, and the push drops it with its record (`daemon/relay.rs`). The log shows one "the relay refused a pair.remove envelope" line and one "dropped a pair.remove envelope" line, then nothing for that friend.

What did repeat every 2 s was the failed revocation: the safety pass (`safety`, `daemon/mod.rs`) sleeps one tick (2 s by default) and runs `retry_failed_revocations` each time, with the "revoking the grant of …: …; will retry" line. This change stops it. So the 2 s repeat in Tess's log was most likely that line. If her log on the fixed build still shows a `pair.remove` line more than once for one removal, the seq numbers in those lines tell whether it is one envelope pushed again or new ones sealed, and that goes back to the lead builder.

## Not changed

- An operator's `grant revoke` of such a grant still fails with the signing error. It is not a removal, and what the CLI would say is owner text, which is not ours to write. Petra put it on the later list (17 Dec).

## Tests

- `crates/batonly-connector/src/daemon/old_identity_grant_tests.rs`: a real daemon whose `keys` folder is emptied between two starts.
  - A friend who was not removed has its old grant ended once by the first safety pass after the start: the token is dropped, the pin is kept, later passes do nothing, and the next friend is not told the agent is lent. A grant of the current identity is never touched.
  - The other cases store the old grant again after that first pass, as when a removal or an invite reaches it first. Removing the friend sets the grant aside, with no retry, no revocation pending, the token dropped and the pin forgotten. Later passes do nothing, and the next friend is not told the agent is lent.
  - A `revoke_retry/` row an older build left is finished at the next pass, once.
  - Invited again after a removal, or without one, the friend gets a new grant ID, revision 1, the new provider and the new link's skill policy, not the old grant's. The old grant row is gone. `grant.preview` builds on nothing.
  - The store's set-aside moves only an active grant of another identity.
- `crates/batonly-connector/tests/unpair_e2e/old_identity_c17.rs`: the same over the in-process relay with real pairing. The old grant is ended by the passes right after the start, and after the friend's removal there is no retry row and at most one `pair.remove` is sealed. The removed friend's envelope to the new identity is dropped, and no task runs.
