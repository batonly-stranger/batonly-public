# C67: the friend's page joined to the real engine (#1468)

Part one: the page's side of the join. The page's real owner channel (`apps/friend-page/src/engine/`), the core's
handshake-3 ops for the friend's side (`core-wasm/src/invite.rs`), the kind of device, and every difference found
between the stand-in (C66) and the real engine, fixed on the side that was wrong, with the stand-in corrected.

## Differences found, and which side was wrong

| # | The stand-in (and the page built on it) | The real engine | Fixed on |
| --- | --- | --- | --- |
| 1 | A gap is one of a list of options | A gap is the friend's own words (at most 500 characters), with the owner's hint and starting word, no options (card.md) | The page: a free gap opens a text box (`card-view.mjs`, `typeGap`); the empty gap shows the owner's hint. Options still work for a card that has them. The stand-in gets a card of the real shape (`trip-planner`) |
| 2 | A gap is keyed by a name | Gaps are words in the sentence's order; two may share a hint | The channel keys each gap by its place (`g0`, `g1`, ...) and sends the words in order |
| 3 | A pass carries any number of notes | At most one text part (card.md) | The channel sends the notes as one note, a blank line between them |
| 4 | The owner's name in the link is kept trimmed | Handshake 3's transcript binds the name byte for byte (invite.md § Notation) | The page: the link keeps `wire_name` beside the shown `name`, and the handshake uses it (a trimmed one fails the owner's proof check; a test shows it) |
| 5 | A card is one task with its versions | Each version is a task of its own in the same conversation (`card_id`, `version`) | The channel: one page task per conversation; each completed task is the next version |
| 6 | Causes are the page's own codes | The engine's `reason`, with `code` beside it as a metadata member, not under `params`: today `friends_key_failed` and `friends_route_unset` (C16); `limit_time` and `limit_cost` with C28 (#1429, not merged; the reasons `cap_wall_clock` and `cap_spend` give the same slips meanwhile). `friends_route_unknown` is read as the issue names it; the connector only logs it today | The channel maps them (`causeOf`); the stand-in has the table (`REAL_CAUSE` in `messages.mjs`), and a test checks each stand-in cause against it |
| 7 | `presence` says the computer and sharing are on or off | Nothing says so: a `card.update` that comes back means the agent can be reached; nothing back within 4 seconds means off (N5). A card ended `sharing_paused` says sharing went off | The channel: `presence` on each `card.update`, and off on `sharing_paused`. The page cannot tell an agent that goes off while the list shows, until a card says so (accepted: N5's "it knows the agent is off because nothing comes back") |
| 8 | `paused` comes with `presence` | A browser friend is paused only by the owner; a card refused or ended `peer_unverified` says so | The channel: `presence {paused: true}` on such an end |
| 9 | The stand-in has `friends_route_unset` only | The issue names `friends_route_unknown` too (errors.md: a log code of the connector today) | The stand-in: `ROUTE_UNKNOWN`, so the page's slip is tested |
| 10 | The device's kind was never sent | `invite.request` `kind`, closed list | `kind.mjs` (below) |

Found by the self-review and fixed here: an answer lives 72 hours like every `SendMessage` (envelope.md § TTL); a
join the relay refused for any reason is made again at the next hello, so it never waits on nothing; the pass's
wait is stored before its envelope is pushed; versions are ordered by the engine's `version`, not by arrival; an
older Agent Card than the one held is ignored; `ListTasks` is read page by page.

## The kind of device (Dee, 15 Dec)

Sure means two signals agree, or one that has no other reading: `(iPhone;` or `(iPad;` in the user agent; `CrOS`;
`Windows NT`; `Macintosh` with no touch at all; Linux with no touch at all; Android with Chrome's `Mobile` mark and the
browser's own client hint (`userAgentData.mobile`) agreeing. Everything else is `other` ("A web browser" to the
owner): Firefox on Android (no client hints), a desktop-mode request on a phone or a tablet (it says `Macintosh` or
`X11; Linux` with a touch screen), an iPod touch, nothing known. No guess by screen size.

## A link the page cannot read (badLink)

By the Steerer's word on #1468, a link that is cut short or made by another version now ends the page on Dee's
sentence "This link is incomplete or too old to open. Ask your friend to send it again, or to copy a new one." It
always says "your friend" and has no button. It shows only when nothing else goes on: a kept list or a stored link
still waiting carries on as before. Since C39 (Dee, 15 Dec) it is the title "This link can't be opened" and the
sentence "It is incomplete or too old. Ask your friend to send it again, or to copy a new one." (`list/link-endings.mjs`,
code `link.bad`; `link-endings.test.mjs` checks the words).

## The grant on the page (Randy, PR 1687)

The page takes a grant as the app does: the core's `Grant::accept` (op `grant_accept`), so a grant for another device,
a revoked grant sent as an issue, an older revision or a revoked grant made active again is refused, and `grant.revoke`
is handled (the revoked grant is kept, the list has no cards, nothing more is sent under it). `Grant::accept` does not
read `expires_at`: the page checks it on its own clock when a grant comes and each time it uses one. An Agent Card
replaces the held one only with a higher `card_revision` for the same agent and grant, and one made for a newer grant
revision than the page holds waits for that grant (agent-card.md § Signing, Verify, step 4). A revoked grant has no
words yet: the list shows no cards; what the friend reads then is part of C39. Since C39 part B the channel ends on
`invite.removed` at a revoke, drops the pair, and the page shows the removed screen (`list/README.md`, How it ends).

## Part two: the page on the real engine

`App.svelte` starts the page (`src/shell.mjs`, `startPage`): the list (C33) on the real channel
(`src/engine/real-channel.mjs`: the core loaded from the shipped `.wasm`, the store, the friend's key made or loaded,
then `openOwnerChannel`), a `list_tasks` at every start so a reload knows where its cards are, and the table
(`mountHands`, with `readAgreed(store)`) when a row is pressed; a `ListTasks` answer updates the open card. The first
screen stays only when there is no link. The page's build imports the core's `.wasm` by address, so the friend page
job builds it first (`core-wasm/build.sh`, never committed). The address check of the build (`scripts/check-dist.mjs`)
now lets the two extension identifiers the page names in messages by (`https://batonly.ai/ext/task/v1` and
`.../compute/v1`, never fetched), exactly; and `relay/allowed.mjs` no longer writes a URL scheme in a refusal's detail.

### The owner harness

`crates/batonly-connector/examples/friend_page_owner.rs`, an example (dev only, never built into the connector, the
app or the page): a real relay in memory on 127.0.0.1, with a mailbox that records every envelope stored exactly as
pushed, and the owner's real connector daemon on the fake runtime, with the skill `trip-planner` switched on as a card
and "Something else" on. It makes an invite link and then takes one command per line on stdin: a control socket op of
the owner's app, what the agent does with the next card, the owner's and the relay's clocks (real time plus an offset),
the owner's computer off and on, and what the relay stored. `clocks` answers both offsets, so a test puts each clock
back exactly where it found it (`ownerMoved`, `relayMoved` in `engine-harness.mjs`; after each test both are checked to
be 0). The control socket stamps a command with real time and the queue judges its age on the owner's clock, so a
confirmed command sent while the owner's clock is set back is dated after now and lapses (merge-train/128). With `--proxy` the owner's computer runs friends' cards on
its own key as the connector does (C16): the metered Mode 1 proxy with friends' cards on, against the OpenRouter
stand-in (`MockOpenRouter`), no route until a test sets one, and the agent's model call made on the agent's profile
token. The only setting changed from the connector's is the proxy's wait to go quiet between two cards (30 s, zero
here).

### The tests on the real engine

`apps/friend-page/tests/engine-e2e.mjs` and `engine-key-e2e.mjs` (Node, `node --test`; shared code in
`engine-harness.mjs`): the page's own channel, core, keys and relay connection against the harness.

| Test | What ends it |
| --- | --- |
| join | The link lets the page in; the owner's cards come, named as the owner named them |
| pass, question, change, take it back | Done with the piece; the question and the answer; Version 2; taken back |
| sealed | Every envelope the relay stored is the closed header (`v`, `id`, `from`, `to`, `ts`, `ttl`, `alg`, `rkid`, `epk`, `nonce`), the ciphertext (`ct`, padded to a bucket) and the signature (`sig`), and nothing else, and none of the friend's words, the card, the skill, a task ID or a message type |
| `grantWith`, the grant moved on | A card moves the grant on by itself (its access then ends 90 days after it) between `grantWith`'s read and its `grant.issue`: the issue is refused ("the grant changed since you ran this") and `grantWith` issues it again on the new revision. It does so only on that refusal with the grant really moved, at most 3 times, each retry in the test's output |
| the owner's clock set back | A confirmed `grant.issue` sent with the owner's clock 290 s behind is refused `lapsed`, and goes through once the clock is put back |
| `approval_timeout` | The owner asks before each card and the grant's wait (300 s, the least) passes: the owner's clock is moved on 290 s and real time does the rest (the test fails if it ends in under 5 s) |
| `limit_time` | The task reason `cap_wall_clock` (a grant of 3 s; the test fails if it ends in under 2.5 s) |
| `waited_too_long` | The owner's computer is off and the relay's clock passes 72 hours: the relay's expired notice |
| `friends_route_unset` | No route is set: the proxy refuses the card before it starts |
| `friends_key_failed` | OpenRouter refuses the owner's key on the agent's call; the card ends FAILED |
| `limit_cost` | The agent's calls reach the card's spend (0.50): the task reason `cap_spend`. The end waits for the proxy's cost lookups of the calls, which the stand-in never answers (about a minute) |

`friends_route_unknown` is not produced: the connector never sends it (only `friends_route_unset`); the page reads it
as the same slip, and the stand-in's test covers that slip.

The browser test on the joined page (C55, #1456): `apps/friend-page/tests/browser-joined.mjs`. The built test page, in
Chromium, Firefox and WebKit, joins the harness's link, lists the card, opens it on the table, fills each gap with the
friend's own words, passes it (the owner's agent, on the fake runtime, completes it with a set piece) and waits for the
piece on the back of the card, and the piece is that text. Throughout: every request goes to the page's own origin or
its relay, no content-policy report, no script error, no cookie and no service worker. The page is `dist/test` with its
relay address (in the bundle and the policy's `connect-src`) replaced by the harness's loopback relay in a copy, since a
page joins only on its own relay. WebKit applies the policy's `upgrade-insecure-requests` to a loopback WebSocket, so
there the test carries the page's socket to the relay through Playwright, frame for frame.

The two text checks (`tests/page-words.mjs`, tested by `tests/page-words.test.mjs`) run over the page's visible text and
its accessible names (an ARIA snapshot: labels and names) on the list, the card's front, the card after Pass and the
piece, and fail the test when:

- the device code of either side appears (both are read from the `from` and `to` of the envelopes the relay stored);
- a letter stands for a person: "B" alone as a word anywhere; "A" alone where it cannot be the word "a" (at the end of
  a line or sentence, before punctuation or "'s", or in "for A", "to A", "A's"). "A card ..." is allowed. The rest is
  left to the check by eye in C56 (Sam, 13 Dec: "Yes, add them"; the rule is Bob's of 13 Dec).

The same letter check runs in Node over the page's table of words (`page-words.test.mjs`: the top-level strings of the
hands (moments), list, card and piece word modules and the tags, with an owner's name and without; the cause slips of
`card-causes.mjs`, the announcements, and the strings of `devices` and `key` are not in it). Not covered by the browser test: a refusal,
a question or a take-back on screen (the Node tests on the real engine cover those moves), and the first screen without
a link.

CI: `friend-page-core` runs the test in Chromium and Firefox on GitHub-hosted macOS (WebKit there cannot keep the
page's key, see `friend-page-webkit`); `friend-page-webkit` runs it in WebKit (Playwright's WebKitGTK on Linux), which
stands for Safari's engine. Real Safari is checked by hand by Tess (`docs/dev/ci-runners.md`). Both jobs run on every
pull request that touches the page (the `code` output of the changes job, not a quick PR). The test runs on macOS and
Linux only (the harness path has no `.exe`).

### Differences found in part two, and which side was wrong

| # | The page | The real engine | Fixed on |
| --- | --- | --- | --- |
| 11 | While it joined by a link, the page opened the owner's answer with the six-word kinds (`joining_inviter`, `pair.*`) | The owner answers with `invite.accept` or `invite.decline`, which only the invite list (`FRIEND_FROM_OWNER`) admits before the pair is saved | The core's `open` takes `joining_owner` (never with `joining_inviter`), and the channel passes it. The stand-in does not open envelopes, so nothing changes there |

No other difference: every cause above reached its slip by the mapping part one made (`causeOf`).

## Still open

- The sentences of a refused join (`refused {code}`) are C39's: drawn since C39 part B (`list/README.md`, How it
  ends).
- A channel that cannot start (no core, no store) is not shown: `startPage` passes no `onFailed`, as no words exist
  for it yet; a page whose start fails shows, without a link, the no-link screen (C39), and with a link nothing (`App.svelte`).
