# C87 (#1772): the line for a gateway that does not answer

Dee's words (17 Dec), the app, the tray and the terminal:
- With the friends' copies on: "OpenClaw isn't answering, so the cards your friends pass wait until it does. If it was just started, it may still be starting: wait a moment, then check again. If it stays like this, start OpenClaw again. Batonly tries again by itself every 2 minutes." (the check's own line, `checkWords.ts`, C99).
- Without copies: "OpenClaw isn't answering. If it was just started, it may still be starting: wait a moment, then check again. If it stays like this, start OpenClaw again." (Dee confirms this shortened sentence).
- Button "Check again" (only); tray: "Waiting for OpenClaw".

Why the cards claim is only with copies: without copies `orchestrator/drive.rs` gives an unavailable runtime `start_retries` (3) tries, one per tick, then fails the task (`runtime_unavailable`); with copies the copies' start is tried again every 2 minutes and the friend's card waits.

How it is known (one path): the status board's readiness gets a code `openclaw_gateway_not_answering` (`runtime_status`, with `copies`); while the board says so the ticker writes `daemon/gateway_down` (wire store meta), asks readiness again (10 s, 10 s, then every 30 s, one look at a time) and removes the record when the gateway answers. The app's `connector_state` and `batonly connector service status` read the record read-only: only fresh, and only after 25 s (the app's check waits as long, `APP_GATEWAY_WAIT`), so a normal start of OpenClaw does not flash the line.

"Check again" re-reads the connector state now; there is no op that makes the ticker look now (a new op was ruled out), so the line goes back within the next look (at most 30 s) and the switch re-reads every 30 s.

Not done / to see on a real machine: a Mac with OpenClaw stopped under a running connector (line after about 25 s, with copies on and off), then started (line gone by itself, no message); the tray text; `batonly connector service status` on Linux.
