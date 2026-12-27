# The relay deletes a computer's record after 12 months (C77, #1666)

Sam's decision of 15 Dec 2026: the relay deletes a computer's record by
itself 12 months after it last connected. `crates/batonly-relay/src/app_cleanup.rs`
removes a device of the apps (no `Origin` at its first `auth`) whose last
sign-in on `/v1/ws` is `APP_SILENT_DAYS` (365) days old or more, on each
sweep, through the same purge as `device.purge` and the browser cleanup
(`purge_in` in `mailbox/sqlite.rs`). Browser devices keep their 14- and
180-day rules (`browser_cleanup.rs`). The protocol text is
[relay.md § Devices of the apps](../../protocol/relay.md#devices-of-the-apps-12-months).

Edges:

- A device that is online is skipped, and each removal checks in its own
  transaction that the device has not signed in since it was read. An
  `auth` that found the device just before it was removed gets
  `relay.unavailable` and close 1000, and the next `auth` registers it again.
- A row with no sign-in on record (`signed_in_at` 0: a row from before
  sign-ins were recorded, or one an older relay inserted) counts from the
  first sweep that finds it, never from earlier.
- A device that is online is not removed: a sweep that finds it silent
  records now as its last sign-in (the relay records a sign-in only at
  `auth`), so a short drop after a connection of more than 12 months does
  not remove it.
- A relay clock that jumps forward by more than 365 days removes every
  device of the apps that is offline. The relay has no other clock to
  check against; the browser rules have the same limit.

A returning computer signs in with the same key (it lives in the
computer's key store) and the relay makes its record again. No pair is
lost: each side puts back the verified paired devices its relay allowlist
lacks on each connection (`resend_missing_allows`, #489), and `peers.allow`
takes a device the relay has no record of. So a friend whose side connected
at any time after the removal has the computer back on its allowlist
before it returns: nothing is refused. Only a friend that has not connected
since the removal refuses the returning computer's pushes
(`relay.not_allowed`) until its next connection. The sender holds those
envelopes and retries them with a growing wait (5 s doubling to 5
minutes), sealed again under the same ID before they leave the relay's
15-minute clock window. The connector keeps trying them until the friend
takes them or their lifetime ends (it seals nothing new for that friend
after an hour of refusals or 500 waiting); the desktop app and the CLI
drop what waits for a friend after an hour of refusals or 500 waiting.
The removal deletes the computer from every other device's allowlist
(`purge_in`), so a friend that never connects again has no relay entry
naming it; the friend keeps the pair in its own store. On that friend's
next connection, `resend_missing_allows` adds the computer back, and if the
computer is still removed then, that makes a relay entry naming a device
the relay has no record of. Such an entry lets nothing in until that key
signs in again.
The tests in `crates/batonly-relay/tests/app_devices.rs` show both cases at
the relay; the connector's own run of `resend_missing_allows` is
`the_connector_allows_a_paired_device_again_when_the_relay_lost_it`
(`crates/batonly-connector/tests/daemon_e2e.rs`).
