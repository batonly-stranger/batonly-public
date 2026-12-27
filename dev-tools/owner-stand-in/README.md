<!-- BATONLY-DEV-ONLY-STAND-IN -->
# Owner stand-in (development and test only)

A small stand-in for the owner's computer, so the friend's page (C33 to C37) can be built and shown
before the real engine is joined to it (C67). **It is never shipped.** `scripts/ci/check-stand-in-stays-out.sh`
fails the build if anything outside this folder names it, or if a build output holds it.

Plain Node, no packages to install (Node 24 or newer). Not security-sensitive: it touches no shipped code, holds no
secret, and listens on this computer only.

## Use

```sh
node dev-tools/owner-stand-in/server.mjs            # http://127.0.0.1:8787/
node dev-tools/owner-stand-in/server.mjs --step-ms manual --owner-name none
(cd dev-tools/owner-stand-in && npm test)
```

Open `http://127.0.0.1:8787/` for a control panel with a button for each moment. The page talks to it by
`GET /events` (what the owner's computer sends, as server-sent events), `POST /message` (what the page sends)
and nothing else. For a test with no network, `import { createStandIn } from './engine.mjs'` and call
`send()` / `subscribe()` directly.

By default the agent takes 1.5 seconds per step (`--step-ms`). `manual` holds every card until you press
"Next step now" (or call `control.advance(id)`), which is how a moment is held still to be looked at.

## What each moment needs

| Moment (C36 / C37) | How to show it |
| --- | --- |
| The list of cards | `hello`. With "Computer off" or "Sharing off" first: only the presence message, and the list follows by itself when it is back |
| Agent has it | Pass a card (manual stepping holds it here) |
| Owner has it | "Ask before each task: on", then pass a card |
| Still with you | "Computer off", "Sharing off" or "Pause", then pass a card; reason is `owner_off`, `sharing_off` or `paused` |
| Back with you: one question | "Ask one question", pass a card, "Next step now". Answer with `answer` |
| Back with you (the piece) | Pass a card, "Next step now" |
| Version 2 | `ask_change` on a finished card, "Next step now" |
| Back with you: not done | "Fail" (or a time or cost limit), or "Computer off" while the agent has the card (`agent_stopped`), or Decline (`declined`) |
| The four slips of C36's follow-up | `control.endWith(id, code)` with `approval_timeout`, `waited_too_long`, `friends_key_failed` or `friends_route_unset` |
| Take it back | `take_back` in any moment where the card is not in the friend's hand |
| Long piece, piece as a file (its name and kind only; the stand-in does not answer `open_file` (C38), so the page never has the file's text) | "Long piece", "Piece as a file" |
| No owner name | "No name": the page then says "your friend" |

## Where things are

- `messages.mjs`: **every message shape, name, state and cause code, and the check of what the page sends.** When C5 and C65
  write the protocol down, change this file; nothing else knows a field name.
- `engine.mjs`: the state machine (whose hand a card is in). `fixtures.mjs`: the made-up cards and pieces.
- `server.mjs`, `panel.mjs`: the thin HTTP wrapper and the control panel.

The first version follows Dee's pictures, not the protocol (nothing here is the protocol). When the real engine
is joined (C67), every difference is fixed on the side that was wrong, and this stand-in is corrected too.
