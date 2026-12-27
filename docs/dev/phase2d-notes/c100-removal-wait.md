# C100 (#1818): an invite link right after a removal; the removal's wait

**Finding.** `batonly invite make` is instant after a removal (Tess: 0.41 s after the remove returned on Linux with a copy, 0.37 s on the Mac). The 28 to 37 s was the removal itself with a per-requester copy: 79 s in her Linux log (suspended, then 15 s to purging, then 63 s purging, then purged). `invite.make` takes no `grant_ops` (`invites_ctl.rs invite_make`), which the copy's end holds (`peers.rs retire_peer_inner`, `copies.rs unpair`); the purge makes no relay call. The copy step is the connector's calls to OpenClaw: each `config patch` or gateway call is its own `openclaw` CLI process.

**Patches.** A removal makes two config patches, not three: the peer at the suspend (`remove_token`) and entry, binding and provider at the purge. The purge's `drop_peer` patches only a peer the config still names, so it makes none after the suspend. Test: `runtime/openclaw/instances/tests/removal_patches.rs`. No removal commit follows from it.

**What this adds (words are Dee's, 17 Dec).**
- `batonly pair remove` says once, when the copy step starts: "Removing the friend's copy of your agent and erasing their cards. This can take a minute or two." (no name; a removal without a copy says nothing). The connector notes the step in the wire store (`copy_end/<device>`, `peers.rs note_copy_end`) and the CLI reads it (`unpair_copy_step_started`).
- The app, after the owner's yes on the system question (`connector_unpair` sends `connector-unpair-started {peer}`): the person's page shows in grey under the title "Removing Maya and erasing Maya's cards. This can take a minute or two." (the name the owner typed) or "Removing this friend and erasing their cards. This can take a minute or two." (no typed name), and the friends list row says "Removing…" in grey; the Remove button stays disabled; the results are unchanged. The system question stays a system dialog. Closing the window does not cancel the removal: it is queued in the connector, a separate process.
- Per-call timing in the log: a relay call of 5 s or more (`relay.rs bounded_as`: its name and the device ID) and an OpenClaw CLI call of 5 s or more (`control.rs run`: its words and the `rh-req-` copy, no other argument), and an invite link that waited 5 s or more for the relay connection.
- Test: `tests/unpair_e2e/invite_after_removal.rs`, an invite made straight after a removal.

**Not built.** Ending the copy in the background (a removal that returns after the suspend): issue #1888.
