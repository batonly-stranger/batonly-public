# C92 (#1791): the friend's page learns of its removal before the copy is purged

**Finding (Tess, Pixel 11 Chrome, 17 Dec).** After the owner removed a friend who had a copy, the friend's page kept its old words for 2.5 minutes, then said "offers nothing on this link", and only a reload said "isn't lent any more". Her owner log: remove 11:41:32.706Z, copy suspended 11:41:32.865, purging 11:42:32.191, purged 11:44:14.011, erased 11:44:14.125; the page said "offers nothing" at 11:44:03.

**Cause.** The friend's page ends on `pair.remove` (`owner-channel.mjs`; a `grant.revoke` with reason `peer_unpaired` is skipped). `retire_peer_inner` (`peers.rs`) revoked the grant, then ended the copy (`c.unpair`: a 60 s suspended wait and a purge of about 1 min 41 s), and only then sealed and sent `pair.remove` (`send_pair_remove`).

**What moves.** In `retire_peer_inner` the order is now: revoke the grant (and end the Mode 3 tasks), drop what an earlier ending queued, flush the revocation (`flush_and_wait`), seal and send `pair.remove` (`send_pair_remove`; only for an unpairing by B's user — the device's own `pair.remove` seals nothing back, `tell` is `None`), flush it, then the copy block as before. `send_pair_remove` still drops what is unpushed for the peer except its own envelope (`drop_unpushed_except`); it runs after the revoke flush, never before.

**What does not move.** The copy's suspend and purge, `erase_unpaired`, the forgetting of the pin, the relay allowlist removal, the `!forget || !copies_ended` early return (it returns the same `told`, now computed earlier), the `keep` envelope passed to `forget_peer`, and the retry rules for a `pair.remove` held back (`Sealing::Later`). The grant is revoked and its runtime token dropped before the message is sealed (a revocation that fails still drops the token and is retried), so the friend can reach nothing of the agent after the removal is sent; admission still refuses the device's tasks until the unpairing finishes. A purge that fails keeps the pin and the row as before, but the removal was already sent before the purge, so a purge failure does not undo it (the removal is the owner's decision, not conditional on the purge).

**What the friend may now see.** The `pair.remove` is sent while the copy still exists. Anything the copy end queues for the friend afterwards is dropped by `forget_peer` unless already pushed, as for any ending.

**No page change, no new message or flag.** "Offers nothing" is still not terminal on the page (`list-model.mjs`); with `pair.remove` first the page never reaches it in between.

**Tests.** `crates/batonly-connector/tests/unpair_e2e/remove_order_c92.rs`: a friend with a held copy purge (`FakeInstanceRuntime` `Fault::Block` on `Purge`) is removed; before the purge goes on, the friend has the `pair.remove` and has forgotten the owner, the copy is still listed, the `grant.revoke` was sealed before the `pair.remove`; after the release the copy and the pin are gone and one `pair.remove` was sealed. It fails (times out) on the old order. The existing `unpair_e2e`, `daemon_e2e` and `copies_e2e` and the `daemon::peers` lib tests pass.

**Docs.** `docs/dev/connector.md` ("When you unpair A") states the order. `docs/protocol/instances.md` and `pairing.md` state no order between the message and the copy's end; the threat model has no row on it (read the removal rows: RT-15, RT-16, CN-12 are not about the order).

**Not covered here.** The real-machine run (Tess, Linux owner with copies, a joined friend).
