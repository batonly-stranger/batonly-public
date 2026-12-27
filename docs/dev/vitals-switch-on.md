# Usage counts: switching the collector on (and off) in production

The collector (`[vitals]`, `POST /v1/vitals`) is **off** on the production and staging relays. Until it is on, an app whose user said yes lists each event as "refused by the server". Settings: [self-hosting.md, `[vitals]`](../self-hosting.md#vitals).

## Before `enabled = true` on the production relay

All nine, each written down with the date:

1. **Sam's own yes** for the production change, with the time.
2. `[vitals] enabled = true` reaches the relay's `relay.toml` (in the operations repo) by a pull request with a fresh review. Leave `db` unset: the file is then `/var/lib/batonly-relay/relay.db.vitals`, readable by the relay's account only.
3. **A Cloudflare rate rule** for `POST /v1/vitals` per address exists and was tried (Sam's hands). It is the only per-address limit on this route.
4. What the Cloudflare zone keeps for that path is known and written down: no log export carrying the address, no request-body logging.
5. Nothing else in front writes an access line, and the relay's journal shows no line for a test event.
6. The vitals file is in no backup and no disk snapshot that lives longer than 90 days. `db` is not the path of any other database.
7. batonly.ai/privacy carries the text of [vitals-privacy-notice.md](../security/vitals-privacy-notice.md), Cloudflare included, and the date it was compared with that file and the app's consent screen is recorded.
8. Tried on staging first: one accepted event, seen with `batonly-relay vitals`, and the stored file searched by hand for the sender's address.
9. The switch-off step below is understood by whoever runs the relay.

## Switching it off

The 90-day deletion runs only on a running relay with `[vitals]` on. So, when it is switched off (or the relay is retired):

1. Set `enabled = false` (or remove `[vitals]`) and restart the relay.
2. **Delete the vitals file** and its `-wal` and `-shm` companions.
3. Delete any snapshot or copy of the disk that holds it, at the latest 90 days after the last event.
