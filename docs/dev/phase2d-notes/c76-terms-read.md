# C76 (#1663): release fixes from the terms read

Builder's record, 15 Dec 2026. The words are Dee's, and the three pages are Sam's.

## Words

Done, as Dee gave them: the in-app question, the yes button and the Settings title (`apps/desktop/src/lib/vitals.ts:10, 22, 26`, with `vitals.svelte.test.ts:218`), and `docs/security/vitals-privacy-notice.md` (heading, opening paragraph, the last paragraph's "Events already received carry no name and no account, and are deleted after 90 days.", and the Beta Terms line). The 90 days is in the code: `crates/batonly-relay/src/config.rs:409` (default `retention_days: 90`, `:421-422` refuses more), the hourly pruner `crates/batonly-relay/src/server.rs:1112` calling `Store::prune`, `crates/batonly-relay/src/vitals.rs:15`, and its test `vitals.rs:899-900`.

Copyright: Sam answered (item 807) that the app names Rehatch Inc. Both lines (`apps/desktop/src-tauri/tauri.conf.json:33` and `NOTICE:2`) now say "Copyright 2026 Rehatch Inc", Dee's form; the open point in `release.json` is taken out.

Still in the earlier words (Dee decides, later or here): `vitals.ts:14, 15, 19, 21` and `vitals-privacy-notice.md:12, 13, 15, 17` ("a pairing you started", "the people you pair with", the IP address sentences).

## Facts a to j

Checked against the code at the phase tip `a68bcb68b` plus the merges since (re-checked 15 Dec after Randy's review of the first version of this note). Three statements in the first version were wrong and are corrected here.

CONFIRMED from code or docs by the builder:

- **a. Erase on Remove, "Forget this browser" and after 90 days, for every friend: TRUE.** The erase PRs #1670, #1674 and #1690 have merged. Access ends 90 days after the last card: `FRIEND_IDLE_END_DAYS` is `crates/batonly-connector/src/daemon/invite_admit.rs:89` (from `batonly_core::friends::IDLE_END_DAYS`); `grant_reissue.rs` uses `batonly_core::friends::IDLE_END_SECS`. The wording was approved in PR #1704.
- **b. A card travels on the locked path: TRUE now.** C67 is merged (#1687, #1695): the friend page opens the list of cards on the real owner channel, the sealed one (`apps/friend-page/src/App.svelte:18-23` starts it; the channel opens in `apps/friend-page/src/engine/real-channel.mjs:44`; the owner's key seals each message in `apps/friend-page/src/engine/owner-channel.mjs:93-96`).
- **g. The relay's record of a computer: the first wording, "never removed by itself", is FALSE; the 12 months are TRUE.** The relay removes a computer's record 365 days after it last signed in (C77, #1666, merged: `crates/batonly-relay/src/app_cleanup.rs:49`, called from `server.rs:651`; `docs/self-hosting.md:591`; `docs/protocol/relay.md`). So Dee's sentence in her list ("never removed by itself") must not stand, and the three pages, which say 12 months, are right. "Stop sharing and remove" does NOT touch the relay's record: it stops sharing and removes the sign-in file on this computer, keeping Batonly's folder, pairings and grants (`REMOVE_WORDS` in `apps/desktop/src/lib/shareFlow.ts:382`; the button is `apps/desktop/src/components/SettingsDialog.svelte:192-195`). What removes the record at once is "Erase my data on the server" (the button at `SettingsDialog.svelte:197-203`; `device.purge`, `docs/protocol/relay.md:185-187`; also `batonly relay erase`). A hand removal by the operator of the relay is not documented in `docs/self-hosting.md`; that part is for the owner of the relay (OPEN, below).
- **i. An invite link works once and for 24 hours; access ends after 90 days without a card: CONFIRMED, with a nuance.** 24 hours: `crates/batonly-core/src/pairing/invite.rs:41-44` (`LIFETIME_SECS`) and `docs/protocol/invite.md:17`. "Once" means one holder at a time, spent on the first card (`crates/batonly-connector/src/invites/record.rs:274-281`), and a second device may take an unused link's place before the first card (`crates/batonly-connector/src/invites/mod.rs:65-67`, the constant at `:67`, Sam's rule of 14 Dec; the test `invites/tests.rs:394-436`, its assertion at `:434`). The page sentence should keep "once" as "one person at a time; used up by the first card". The 90 days: see a.
- **h. The country the relay server runs in: PARTLY.** The file bucket is in `ca-west-1` (Calgary, Canada; the relay's `relay.toml` in the operations repo). The relay host itself is not named in the repo.

PARTLY confirmed (the repo shows the code; the live setting needs the owner):

- **c. A file is kept at most 8 days and deleted after 3.** The relay's `retention.json` (operations repo) says 8 and 3, and `apps/friend-page/scripts/terms.test.ts` checks them against the relay's code, the production `relay.toml` and the backup script. The two bucket rules behind them are set by hand (#1646, still open): the owner of the bucket must confirm them.
- **d, e. No cookie and no script of ours, on the friend page and the three pages: TRUE for our files** (`apps/friend-page/scripts/check-dist.mjs` fails a build that reads or sets a cookie or reaches for another origin; same build, same headers file). Whether Cloudflare sets a cookie on the live address is not checkable here.
- **f. The server that receives the usage counts keeps no log with internet addresses.** The collector is in the repo and says so: it reads only the body and `Content-Type`, never the client's address, writes no log line about a request, and its store holds no address (`crates/batonly-relay/src/vitals.rs:11-16`; tests `crates/batonly-relay/tests/vitals.rs:276-332`). Not shown by the repo: the logs of the machine in front of it (the web server, Cloudflare). Note for Dee: the relay's connection log does keep a device's IP address for at most 7 days (`docs/self-hosting.md:597`); that is the relay for pairs, not the usage counts.

OPEN for Steerer (the owner of the machines or the mailbox must answer; not checkable from the repo):

- **f (live part).** The logs of the machine in front of the usage-counts collector, and Cloudflare's.
- **g (by hand).** That someone can remove a computer's record by hand on the relay.
- **h.** The country of the relay host.
- **j.** Mail to security@batonly.ai reaches a person (also on C42's list).
- **c, d, e (live parts).** The two bucket rules (#1646), and Cloudflare's cookies and headers on the live addresses.
