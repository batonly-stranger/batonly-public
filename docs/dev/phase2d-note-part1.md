# Phase 2D design and threat-model note, part one: getting in, the link, the friend's page

For #1401 (C0), Phase 2D "Pass a card" (milestone 11, epic #1400). Written 14 Dec 2026 (CST) against `develop` at `b69ced83`. Part two (#1465, C64: cards, friends, files, lookups) is [phase2d-note-part2.md](phase2d-note-part2.md). The plan this answers is Petra's phase plan, sections 3, 4, 16 and 17; the issues on GitHub are the contract.

**Status: draft for review.** It needs Randy's READY and SECURITY: READY before the code that depends on it (C5, C7, C8, C9, C11 to C15, C29 to C33, C39, C40, C42). Its draft threat-model rows are in [threat-model.md § Phase 2D](../security/threat-model.md#phase-2d-pass-a-card-draft-rows-c0-and-c64) (IDs `PC-1` to `PC-15`), and its draft decision rows in [mvp-decisions.md § Phase 2D](../mvp-decisions.md#phase-2d-pass-a-card-drafts-from-the-note-c0-and-c64). Questions for Sam and Dee are at the end; nothing in them is decided here.

**What this part settles:** N1 to N9 and N12 to N16, each with the choice, what is given up and what a reviewer checks, and N27 (the backend stays minimal) for each. N10, N11 (not used) and N17 to N26 are part two's.

**C1's result is folded in** (#1402, the browser cryptography check, reported 14 Dec 04:35 CST; its pull request follows). It settles N13's protocol half and the key storage in N8. What C1 tested on real software: Chrome 158, Firefox 162 and Safari 27.0.1 on macOS, and Mobile Safari in the iOS simulator at 17.0, 18.3, 18.6, 26.0, 26.2 and 27.0. Android Chrome and Edge were not run (Chromium, from documentation only); the real-phone runs (C57) cover Android Chrome.

## Contents

- [What the code says today](#what-the-code-says-today)
- [The admission in one picture](#the-admission-in-one-picture)
- [N1. Invite links that let the holder in](#n1-invite-links-that-let-the-holder-in)
- [N2. Getting in without the words](#n2-getting-in-without-the-words)
- [N3. A link opened by two devices](#n3-a-link-opened-by-two-devices)
- [N4. Link lifetime](#n4-link-lifetime)
- [N5. The owner's computer off](#n5-the-owners-computer-off)
- [N6. What a new friend gets by itself](#n6-what-a-new-friend-gets-by-itself)
- [N7. Trust in the web page's code](#n7-trust-in-the-web-pages-code)
- [N8. The friend's key in a browser](#n8-the-friends-key-in-a-browser)
- [N9. Coming back](#n9-coming-back)
- [N12. The relay facing browsers](#n12-the-relay-facing-browsers)
- [N13. The stack for the friend's page](#n13-the-stack-for-the-friends-page)
- [N14. Link previews and the first screen](#n14-link-previews-and-the-first-screen)
- [N15. Names](#n15-names)
- [N16. What does not change](#n16-what-does-not-change)
- [N27. The backend stays minimal, decision by decision](#n27-the-backend-stays-minimal-decision-by-decision)
- [Where part one and part two touch](#where-part-one-and-part-two-touch)
- [What each issue takes from this note](#what-each-issue-takes-from-this-note)
- [Questions for Sam and Dee](#questions-for-sam-and-dee)

## What the code says today

Read in the code and the protocol documents on `b69ced83`. Plan section 3 holds; these are the facts this part leans on, with where they are.

1. **The link.** `https://batonly.ai/pair#<payload>`: the payload is base64url JSON in the fragment, never sent to a web server. It carries `v` (handshake version, `2`), the relay URL, the inviter's device ID and encryption key, a 32-byte secret, `expires_at` and the inviter's `name` ([pairing.md § Pairing payload](../protocol/pairing.md#pairing-payload)). The desktop app opens `batonly://pair#…` links by itself and refuses the `https` form as an opened link ([ui-contract.md](ui-contract.md), `pair-link`; universal links are #265, not built); a link of either form pasted into its join field works.
2. **The handshake.** Handshake 2 is a commit-then-reveal exchange of five messages (`pair.request`, `pair.nonce`, `pair.reveal`, `pair.accept`, `pair.confirm`), each with a 15-minute `ttl`, a 2-minute deadline for the reveal, and six words both people compare. The request and accept proofs are MACs keyed with the link's secret over a transcript that binds both device IDs, both encryption keys, both names, the relay URL and the session ([pairing.md § Handshake](../protocol/pairing.md#handshake)). Every abort needs a new link.
3. **One joiner per link.** A second device that passes the proof check before anyone is accepted ends the whole session as leaked ([pairing.md § One joiner per link](../protocol/pairing.md#one-joiner-per-link)).
4. **The relay's pairing token.** The relay stores the token `T` itself (a keyed hash of the secret, `mailbox/sqlite.rs`), never the secret. `pair.open` takes `expires_at` at most 15 minutes ahead (`PAIR_TOKEN_MAX_MS`, `crates/batonly-relay/src/conn.rs`) and `max_uses` 1 to 5; every push that rides on the token uses one, and an unknown sender with no token, or a spent one, gets `relay.not_allowed`, the same answer as for an unknown recipient ([relay.md § pair.open and pair.close](../protocol/relay.md#pairopen-and-pairclose)). 
5. **The first grant is offered, not automatic** (#9, 15 Nov; [mvp-decisions.md](../mvp-decisions.md), "B's first grant is offered at pairing"). "Pairing is not authorisation. What A may do is decided only by the grant" ([pairing.md § What pairing establishes](../protocol/pairing.md#what-pairing-establishes)).
6. **Grant defaults today.** Mode 1, plain chat `auto`, approved skills `auto`, other listed skills `ask`, 3600 s of wall clock per task, at most 2 tasks at once, expiry 90 days (`DEFAULT_EXPIRES_DAYS`, `crates/batonly-cli/src/connector.rs`) ([connector.md § B: grant and revoke](connector.md#b-grant-and-revoke)).
7. **The relay and browsers.** The relay checks no `Origin` header (nothing in `crates/batonly-relay/src` reads one). It closes a connection with no traffic for 90 s (`idle_ms`, `config.rs`); clients are expected to send WebSocket pings every 30 s, which a page's script cannot do. New devices are limited to 10 an hour per IP address (IPv6 per /64). Device entries are never cleaned up unless the device calls `device.purge`.
8. **What waits at the relay.** A new task (`a2a.request` with `SendMessage`) lives 72 hours; answers, grants and `identity.update` 7 days; `pair.*` 15 minutes ([envelope.md § TTL](../protocol/envelope.md#ttl), whose schema allows up to 30 days). The relay holds no envelope longer than its own maximum, `max_ttl`, 14 days by default ([relay.md § Limits](../protocol/relay.md#limits), decision O5). When an envelope expires unread, the sender gets an `expired` notice ([relay.md § Receipts and notices](../protocol/relay.md#receipts-and-notices)).
9. **Keys.** Each device has an Ed25519 device key (its identity) and an X25519 encryption key that changes every 30 days, the old one kept 14 days ([pairing.md § Device identity](../protocol/pairing.md#device-identity)).
10. **The comparison screen** labels the words "Safety words · v2" and shows the relay host beside them (pairing.md, step 6).

## The admission in one picture

The flow this note decides, for the default (no six words). B is the owner's computer (the connector), J the friend's browser.

```
Owner presses "Copy invite link"
  B: makes secret S, invite record (24 h), pair.open {token T, expires_at +24 h, max_uses 10}
  link: https://batonly.ai/pair#<payload v:3>        (fragment: never sent to a server)

Friend opens the link
  batonly.ai/pair  --HTTP 302, no script-->  https://pair.example/   (fragment kept by the browser)
  J: reads the fragment, stores it, strips it from the address bar
  J: makes its keys (non-extractable), connects to relay.example, auth, peers.allow(B)
  J -> B  invite.request  (pair_token T; proof = MAC_S(transcript); J's key statement; device kind)
          waits at the relay until the link's expires_at if B is off

B (when on): proof ok, invite live, agent can take this friend?
  yes -> peers.allow(J), invite.accept (proof, B's key statement, name), grant.issue (N6 default),
         card list; the owner's app shows "An iPhone joined" with Remove
  no  -> invite.decline {reason}
J: checks the accept proof and B's key against the link, saves the pair, shows the cards
First card J passes -> the link is spent (N3)
```

## N1. Invite links that let the holder in

**The choice.** Holding a live invite link is enough to get in: whoever opens it first becomes a friend of the owner's agent, with what N6 gives, without the owner doing anything and without six words. This is the accepted trade-off, in writing: **a link read on its way to the friend lets a stranger in until the owner removes them.** What limits the damage:

- **One device holds the link** (N3). A second device can take an unused link's place only before the first device has passed a card; after that the link is spent and any other device is refused, and the owner is told.
- **A lifetime of 24 hours** for a link nobody opened (N4). "Remove everyone's access" ends every link at once, opened or not (C52), and "Remove" on a device ends the link it holds (N3).
- **Only what N6 gives:** the cards switched on, "Something else" if on, a time limit per card, two cards at once, Mode 1 only. The link carries no authority of its own; the grant does (N16).
- **The notice with "Remove".** Every device that gets in shows on the owner's side at once, by its kind ("An iPhone joined"), with "Remove", which ends its access at once (C49: revoke, unpair, relay allowlist entry removed).
- **The owner's bill** is bounded as N6 says.

What a link holder gets beyond that, even without passing a card: the owner's device ID, the owner's encryption key and the owner's chosen name (they are in the link); once in, the grant, the list of cards switched on, and whether the owner's agent is on right now; and the knowledge that the owner uses Batonly. The secret in the link lets the holder compute the relay token and the request proof; it is not a key to anything after the link is spent.

**What is given up.** The commit-then-reveal comparison's protection against a link read or rewritten on its way (threat-model PR-1, PR-2; residual R8 is no longer "users compare the code" for the default). A rewritten link that names another device sends the friend to someone else's agent under the owner's name (N15, PC-8). People who need that protection have the six words ("Always check new people with six words", C15), which stay exactly as today.

**What the link must not do.** It must not be useful after its device is in. The connector refuses every later `invite.request` on a spent link, and the relay's token lives no longer than the link.

**A reviewer checks:**
- The connector admits only on a valid request proof for a live, unspent link, and the grant it issues is exactly N6's (C13 test: nothing in the request can widen it).
- The link's secret is kept like the other secrets on the owner's computer and is never logged (C12); it is deleted when the link's record is (N4).
- The joined notice reaches the owner's app for every admission, including one that happens while the app is closed (it waits in the notice list; C49).
- "Remove" ends access in one step on the connector, whatever state the device is in (C14 test).

**N27:** no new server. The link and its record live on the owner's computer; the relay keeps only the relay token (derived from the secret) it keeps today.

## N2. Getting in without the words

**The choice: a shorter exchange, not today's without the comparison.** A new handshake version, **3**, purpose `invite`, of two messages, `invite.request` (friend to owner) and `invite.accept` (owner to friend), with `invite.decline` for a refusal. It reuses handshake 2's transcript and proofs with new labels:

```
transcript = {"handshake": 3, "purpose": "invite",
              "inviter": b64u(I), "inviter_enc_pk": b64u(<from the link>), "inviter_name": <from the link, or "">,
              "joiner":  b64u(J), "joiner_enc_pk":  b64u(<J's signed statement>), "joiner_kind": <closed enum, N15>,
              "relay": <the link's relay URL, byte for byte>, "token": b64u(T)}
request proof = BLAKE2b-256(key=S, "batonly-invite-request-v3" || 0x00 || JCS(transcript))
accept proof  = BLAKE2b-256(key=S, "batonly-invite-accept-v3"  || 0x00 || JCS(transcript))
T             = BLAKE2b-256(key=S, "batonly-invite-relay-token-v3")
```

**Each link is bound to its handshake.** An invite link's relay token is derived under its own label, so the secret of a six-word link (handshake 2) opens no invite token at the relay, and the reverse. The owner's computer also records the handshake with each link and drops an `invite.*` message on a six-word link and a `pair.*` message on an invite link, unanswered. So a six-word link caught on its way cannot be used to get in without the words.

The owner checks the request proof in constant time and the friend's key statement; the friend checks the accept proof, that the accept's name equals the link's name exactly, and that the owner's key statement matches the link's `enc_pk`, as in handshake 2 step 8. Envelopes are signed by the device keys as always, so the friend is pinned to the owner's device named in the link, and the owner to the device that proved it held the link.

`invite.request` lives until the link's `expires_at` (at most 24 hours), not 15 minutes, so it can wait at the relay while the owner's computer is off (N5). `invite.accept` lives 7 days, like `grant.issue`, which it travels with, because a friend's browser may be closed for days. `invite.decline` lives 24 hours: this is a deliberate exception to the rule that a peer with no live grant draws answers of at most 1 hour ([envelope.md § TTL](../protocol/envelope.md#ttl)), so that a page closed overnight still learns why it was refused. A repeated request from a device that **still holds** the link is answered again with the same accept; a request from any device that does not hold it is judged afresh by N3's table, and a device the owner removed always gets a decline. C5 writes the messages, the codes and the vectors down.

**Why not today's five messages without the words.** The nonce, the reveal and their 2-minute deadline exist only to make six words strong; without words they protect nothing. They also need both computers online inside 15 minutes, which cannot work with a link that lives a day and an owner whose computer may be off. The shorter exchange runs through the mailbox at whatever pace the two computers come online.

**How old and new versions tell each other apart.** The link's `v` is the version check, as today:
- A link with `v: 3` is an invite. Today's apps refuse it before sending anything, with "This link needs a newer version of Batonly" (pairing.md § Handshake versions), which is true.
- A link with `v: 2` is the six-word pairing, unchanged. New owners make it only in the strict mode (C15).
- No new owner makes a `v: 3` link against a relay that refuses a 24-hour token: an old self-hosted relay answers `pair.open` with `relay.bad_request`, and the owner's screen says plainly that the server needs an update before invite links work (C7, C12). The hosted relay is updated first.
- An old connector never receives an `invite.request`, because only a new connector makes `v: 3` links.

**The six-word check where the owner asks for it (C15, C40).** It is handshake 2, unchanged on the wire, with a link that lives 15 minutes as today (both people need to be there to compare words anyway; Sam's decision on Question S2). After both sides answer "Yes, the same", N6's grant is issued at once: the owner's yes to the words is the owner's yes to the friend, and the "offered, not automatic" prompt does not follow. Where the yes on each side comes from is part two's N10 (the app's own box).

**Can Batonly check the version and the server itself, so a person compares only the six words? Yes, both.** Dee needs to know this before C15's screen is built: **a person compares the six words and nothing else.**
- **The version.** The words are computed over a transcript that names the handshake version, and the link's `v` is checked before anything is sent. A device that ran another version would show other words, so the "v2" label adds nothing that the words do not already check. Handshake 1 never shipped publicly. The label goes from both screens.
- **The server.** The relay URL is in the transcript and in both proofs. If the two devices were on different relays, the proofs fail, and with valid proofs the words still differ. So the comparison already catches a changed server; showing the host asked the person to do the check a second time. The host goes from the comparison screen; it stays in the pair's details and in "Copy details". The friend's page in addition connects only to the hosted relay (N12).

**What is given up.** In the default, no check against a link rewritten in transit (N1). In the strict mode, nothing: the words cover what the label and the host did.

**A reviewer checks:**
- The transcript binds both keys, the relay URL, the owner's name, the friend's kind and the token, and the labels are new (`-v3`), so a handshake-2 proof can never pass as a handshake-3 one or the reverse (C5 vectors).
- A six-word link's secret cannot open an invite token, and the owner's computer drops messages of the other handshake on each link (C8 test).
- The friend's side refuses an accept whose name or key differs from the link (C8 tests).
- A `v: 2` link still pairs exactly as today, and a joiner cannot get in on a strict link without both sides' Match (C8).
- The comparison screens show six numbered words and no version label or server name (C15, C40).

**N27:** inside the rule. The exchange is two envelopes through the existing relay.

## N3. A link opened by two devices

**The choice.** A link lets in one device at a time, and it is **spent when that device passes its first card.** Until then the link still belongs to whoever opens it last:

| What happens | What the owner's side does | What each page says (Dee's words, 14 Dec) |
| --- | --- | --- |
| First device opens the link | Admits it (N2), grant per N6; notice "An iPhone joined" with "Remove" | The list of cards |
| A second device opens the link **before the first passed a card** | Removes the first (grant revoked, unpaired, `pair.remove` sent) and admits the second. The first had passed nothing, so nothing of it is lost. **Every swap is raised to the owner as a new notice, which replaces that link's earlier notice** ("An iPhone joined", or an earlier swap), so the owner sees one line per link. It names only the device now in: "The link moved to an iPhone." Under it: "It was opened on another device first, and that device is out now. If the iPhone isn't who you sent the link to, remove it. Removing it ends the link too." Action: "Remove" | Second: the list of cards. First: "This link was opened on another device." with one button, "Use it here", which takes the link back the same way while no card has been passed |
| A device opens the link **after the first passed a card** | Refuses it (`invite.decline {reason: "link_used"}`). Notice: "Someone tried a link that's already been used." Under it: "It let in a Windows computer. If that isn't who you sent it to, remove it." (with a typed name: "It let in Maya. If that isn't who you sent it to, remove Maya."). Action: "Remove", on the device that holds the link. The device that tried is refused and not named | "This link has already let someone in. If that was you on another device, use that device. Otherwise, ask Sam for a new link." |
| The owner's agent serves one friend at a time and someone else holds it (C17) | Refuses with `agent_busy`, and the link is **not spent**: it stays good for the rest of its 24 hours | Dee's sentence in C17 |
| The device that holds the link opens it again | The same accept again | Its list |
| The owner presses "Remove" on the device that holds a link, or "Remove everyone's access" | The device is removed **and its link is withdrawn**, whether or not a card was passed, so neither that device nor anyone else can take the link again | The removed page: "Sam's agent isn't lent to you any more. Ask Sam for a new link if you need it." A later device: "Sam took this link back. Ask Sam for a new one if you need it." |

Why this rule:
- **It keeps the first screen tap-free safely** (N14): a link-preview robot or a mail scanner that runs the page before the friend gets in for a moment, then loses the link to the real friend without anyone losing anything. One that runs after the friend (a scanner that opens links when they are clicked, or a re-scan) pushes the friend out, and the friend takes it back with "Use it here".
- **It fits the most common honest case**, a friend who opens the link on a phone and later on a laptop before using it: the laptop gets in.
- **A leak stays visible.** A stranger who wants anything must pass a card, which spends the link; the real friend is then refused with a true sentence and tells the owner, and the owner has already seen the stranger's joined notice.

Why not the alternatives: ending everything when a second device appears (today's rule) punishes the honest phone-then-laptop case and turns every scanner into a lost link; refusing every second device lets a scanner lock out the real friend.

**What counts as passing a card** is what the owner's computer has received: the first task under the device's grant. A card the first device sent that had not reached the owner's computer when a second device took the link is refused with the code for a removed device, and the first page shows the "opened on another device" sentence for it.

**What a second device costs.** Each attempt uses one of the relay token's uses: **10** for an invite token (N4; 5 today). Scanners use them too. A link whose uses are gone is refused by the relay; the page then says: "This link no longer works. Ask Sam for a new one."

**What is given up.** Before the first card, two devices can push each other out; the relay token's uses bound how often, and a scanner or a leaker can spend them, so a friend may need a new link. An honest friend who uses two devices needs a second link for the second one. The friend's page has a second way forward ("Use it here"), shown only after the first failed.

**A reviewer checks:**
- The replacement removes the first device completely before the second is admitted, can only happen while the first has passed no card, and raises a new notice every time, replacing that link's earlier one (C14 tests: two devices at once, a second device minutes later, a second device after the first passed a card, a second device after the first was removed, a pushed-out device taking the link back).
- "Remove" and "Remove everyone's access" withdraw a link that a device holds, so a removed device cannot come back on it (C14, C52).
- A link refused only for `agent_busy` lets the same person in after the owner adds a key (C17 test).
- Every outcome has its own code, and the page's sentence follows the code (C14, C39).

**N27:** inside the rule; all of it is the owner's connector and existing relay calls.

## N4. Link lifetime

**The choice.** A link is single use (N3) and lives **24 hours** from when it is made. No longer or shorter lifetime is offered (Sam's rule of 13 Dec).

- **The relay** accepts `pair.open` for an invite with `expires_at` up to 24 hours ahead (plus 5 minutes for clocks) and `max_uses` up to 10; the 15-minute limit stays for six-word links, which say so with a flag in `pair.open` (C5 names it). The relay keeps what it keeps today: the token (derived from the secret, so the relay never learns the secret), its owner device, `expires_at` and the uses left, in its own data file, deleted at expiry or `pair.close`. One device may hold at most **20** live invite tokens (C7); with the existing 10 `pair.open` an hour, that bounds the relay's storage per device. **This note overrides two lines of C7:** its title says 7 days, and the limit is 24 hours; and its acceptance says a link is gone at the relay on first admission and on withdrawal, while here the relay token stays open until expiry (next point) and it is the owner's computer that refuses a spent or withdrawn link. **It also overrides the standing protocol text, which C5 amends in the same pull request:** [relay.md § pair.open and pair.close](../protocol/relay.md#pairopen-and-pairclose) ("at most 15 minutes ahead", `max_uses` 1 to 5, and "Completing pairing SHOULD close it", which for an invite token becomes "the inviter leaves it open until expiry") and [relay.md § push](../protocol/relay.md#push), rule 6 (which must say that a pairing token admits any envelope from any sender, so the recipient's own refusal below is what bounds it). C7 is built against the amended text, never against the old one.
- **The owner's computer** keeps an invite record from the moment the link is copied until it expires: the secret, `expires_at`, its state (open, held by a device, spent, withdrawn) and which device holds it. It is held by the background service across a closed window, sleep and restart (C12), and protected like the other secrets on that computer; nothing of it is logged. The record is deleted at expiry (the secret first). After expiry, the friend's page tells an expired link apart by itself, from `expires_at` in the link.
- **The relay token stays open until expiry, also after the link is spent or withdrawn**, so that a later device's request still reaches the owner, who answers with its own reason (`link_used`, `link_withdrawn`). That is what makes "the owner took the link back" and "a second device opened the link" distinct, true sentences (C14, C39): the relay's own refusal cannot tell them apart by design (RL-6).
- **An open token is a general push credential, not an `invite.request` channel.** The relay checks only the token (relay.md § push, rule 6), not what the envelope is. So for up to 24 hours, and within the token's 10 uses, anyone holding a link, spent or withdrawn or not, can push **any** envelope to the owner's computer: a task, an answer, a grant reply, anything. **The owner's computer refuses every envelope from a device it has not admitted** (no pair record and no live grant from this link's admission), whatever its type, before anything in it is read beyond the header and the signature: it opens and answers an `invite.request` only, and only by N3's table; every other type from such a sender is dropped unanswered and logged, as envelope.md § Receiving, rule 4 already requires for an unpaired sender. Being allowed by the token at the relay is never being admitted. The same holds for a device that was removed or pushed out (N3): its pair record is gone, so everything it sends is dropped. C8 and C13 build this refusal for every envelope type and test it with a spent link, a withdrawn link and a removed device, each pushing a task, an answer and an `invite.request`. What the pushes can cost: at most 10 envelopes per token into the owner's mailbox, within the relay's per-sender share of it (`mailbox_items_per_sender`).

**How a link ends before its time.** The owner sees no list of links (Sam, 13 Dec, "Yes, drop it"). "Remove everyone's access" withdraws every link, opened or not, and removes everyone who is in (C52). "Remove" on one device withdraws the link it holds, if any (N3). The background service can withdraw one link (used by the terminal's "stop" for a pasted link, C12); no screen offers it.

**What is given up.** A link sent to the wrong place cannot be ended alone from the app; it ends after 24 hours or with "Remove everyone's access" (Sam's accepted trade, plan section 11, point 17). The relay holds a token for up to 24 hours instead of 15 minutes.

**A reviewer checks:**
- The relay refuses an invite token longer than the limit and keeps the 15-minute limit for six-word tokens; it never holds a token past its expiry (C7 tests).
- The link is spent at the first card, withdrawn by "Remove everyone's access" and gone at expiry, and each is tested (C7, C12, C14).
- The invite record is owner-only, its secret never appears in a log, a crash report or "Copy details" (C12).
- Every envelope type from a device that is not admitted is dropped on the owner's computer, whatever token carried it; only `invite.request` is answered (C8, C13 tests).
- relay.md § pair.open and § push rule 6 are amended to match this section before C7 merges (C5).
- An older app and connector keep working against the new relay (C7).

**N27:** inside the rule: the relay's own data file already holds tokens (plan section 16, "Friends added by link").

## N5. The owner's computer off

**Two cases.** The friend's page says "Sam's agent is off right now" in both, also when only sharing is off (Dee, 13 Dec); it never says "Sam's computer is off".

**1. A friend opens the link for the first time while the computer is off, or while sharing is off.** The page cannot show the cards (fact 7): they are on the owner's computer. **While sharing is off, the owner's computer holds an `invite.request` unanswered** (it neither admits nor declines), so the page waits exactly as if the computer were off, and the request is judged when sharing is on again, if the link is still live.
- The page makes its keys, joins the relay and sends `invite.request`, which waits at the relay until the link's `expires_at` (N2).
- It shows "Sam's agent is off right now. The cards show here when it is back on." and waits. It knows the agent is off because nothing comes back; it does not need to tell "off" from "sharing off".
- When the owner's computer comes on, it admits the friend (N3) and sends the accept, the grant and the card list, which wait at the relay for 7 days. If the page is open, the cards appear by themselves. If the friend closed it, they appear the next time the friend opens the link in the same browser, because the page keeps its keys and its waiting request (N9).
- If the link's 24 hours run out first, the page stops waiting: "This link has run out. Ask Sam for a new one." (C33). The owner's computer refuses a request it reads after `expires_at`, by its own clock, so the two sides agree.

**2. A card passed while the computer is off.** The card is "Still with you" and goes over by itself when the agent is back on.
- **It waits 72 hours**, today's lifetime for a new task (`a2a.request` with `SendMessage`, envelope.md § TTL), not the relay's 14-day maximum: past three days the friend should decide again, as A does in the app today. The relay's receipt tells the page when the owner's computer received it ("Sam's agent has it"); its `expired` notice tells the page when the 72 hours ran out.
- **When the wait runs out**, the card stays in the friend's hand, front side up, with one slip, "Sam's agent was off for 3 days, so this card didn't go.", and "Pass it again". Nothing reached the owner, so nothing is shown on the owner's side.
- A card that the agent was already working on when sharing went off does not wait: it comes back with "Sam's agent stopped before it finished. Pass the card again." (C36, C50).

**What is given up.** A card is not held longer than 72 hours, even though the relay could hold 14 days.

**A reviewer checks:** the request's `ttl` never outlives the link; the page's "still with you" state ends at the relay's `expired` notice or its own clock past `ts + ttl`, whichever comes first; the page never shows a card as with the agent before the relay's receipt (C36).

**N27:** inside the rule; waiting is the relay's mailbox, as today.

## N6. What a new friend gets by itself

**The choice: this replaces "offered, not automatic" (15 Nov).** A device admitted on a link gets a grant at once, issued by the owner's connector with no question, and it is exactly this:

| Part of the grant | Value | Notes |
| --- | --- | --- |
| Agent | The one agent the owner shares | One agent per owner in this design |
| Skills | Each card the owner switched on is listed, `auto` (or `ask` while "Ask me before each task" is on, part two N24). Skills not switched on are not listed and are not loaded into the shared agent; the grant's `default_skill_policy` is `never`, so a task naming one is refused | Not `ask`: a skill the owner did not switch on is not offered at all. No loaded skill is ever `never`, so the strictest-of rule for plain questions (grant.md § Plain chat) does not refuse them. What a card is and what bounds it is part two's N18 |
| Plain questions | `auto` if "Something else" is on, else `never` | "Something else" starts on (Sam) |
| Who pays | The owner: Mode 1 only. A task that asks for Mode 2 or 3 is refused with a plain reason (C13) | "Only the owner pays" |
| Time limit | 3600 s of wall clock per card (today's default) | Cards with a priced model also have the spend limit of part two's N17 |
| At once | 2 cards | "Two cards at once" |
| Daily limit | None | Sam, 12 Dec |
| How long | Until the friend has passed no card for **90 days**: the connector moves the grant's expiry forward by an expiry-only re-issue (#392) when a card arrives and fewer than 60 days are left | Today's 90 days, counted from the last card instead of from joining. Sam's decision of 14 Dec 2026 (Question S3) |
| Switches changed later | A card switched on or off later changes every friend's grant by re-issue; nothing the friend sends can widen it | C13, C19 |

**When access ends** (90 quiet days, "Remove", "Remove everyone's access", "Forget this browser"), the page shows one sentence: "Sam's agent isn't lent to you any more. Ask Sam for a new link if you need it." The owner gets one quiet notice, with no action, for the 90-day case only: "Maya hasn't passed a card in 90 days, so Maya's access ended." (without a name: "An iPhone hasn't passed a card in 90 days, so its access ended."); the other three are the owner's or the friend's own act.

**What bounds the owner's bill when a stranger gets in on a leaked link.**
- Per card: the time limit (1 hour). With a key the owner gave Batonly (every Hermes friend; every OpenClaw friend after the first), also the spend limit per card, which holds for a model with a price on OpenRouter's list, and the key's own limit at OpenRouter (C69 presets one; Sam sets the figure, part two N17).
- Over time: at most 2 cards at once and no daily limit, so the ceiling is about 48 card-hours a day **until the owner presses Remove**. The joined notice is the detection; there is nothing else.
- The weakest case is an OpenClaw owner's first friend on the owner's own login: there is no spend limit (fact 5), only the time limit and whatever limits the owner's own plan has. That is the accepted trade (Sam: no daily limit; plan section 12, "A link read on its way").
- **With lookups on:** opening a page costs the owner nothing; web search spends on the owner's search account. What bounds that is part two's N21.

**What is given up.** The owner's look at what a new friend gets before the friend gets it, which "offered, not automatic" gave. What replaces it: the owner chose what is switched on before copying the link, and the notice with "Remove" comes at once.

**A reviewer checks:**
- The grant issued at admission is built only from the owner's switches and these defaults; the request carries nothing the grant reads (C13).
- Mode 2 and Mode 3 are never in it, and a task asking for them is refused with its code (C13).
- The re-issue that extends the expiry changes only the expiry (#392's rule: nothing widens) (C13 test).
- The strict-mode pairing issues the same grant after both sides' match, with no prompt (C15).

**N27:** inside the rule; grants are signed and kept on the owner's computer, as today.

## N7. Trust in the web page's code

**The problem.** Whoever serves the page can serve code that uses the friend's key and reads everything the page shows. In a browser, what can reach the page's stored keys is decided by its **origin** (scheme and host), not by its path: anything else under `https://batonly.ai` could read what a page at `https://batonly.ai/pair` keeps.

**The choice: the friend's page lives on an origin of its own, and `batonly.ai/pair` passes the friend on to it with a plain HTTP redirect.**
- The link people share stays `https://batonly.ai/pair#<payload>` (Sam, 13 Dec).
- `https://batonly.ai/pair` answers with an HTTP `302` to the page's own address, set by the static host's redirect rule. It serves no HTML and no script. The browser carries the fragment over the redirect by itself (RFC 9110 § 10.2.2), and the fragment never reaches either server. C42 checks this on every browser we promise.
- The page's address: **`https://pair.example/`** (recommended; the builders set it up, C42). It serves the friend's page and nothing else, ever. Its storage (IndexedDB and `localStorage`), keys included, belongs to that origin alone, so nothing on `batonly.ai` or another subdomain can read it. Cookies are not separated that way, so **the page never reads or sets a cookie**, and **the main site and every other subdomain must never set a cookie with `Domain=batonly.ai`** (one that would reach the page's address); C42 checks the main site for it.
- Why not the other option (the page's code at `batonly.ai/pair` and nothing else under `batonly.ai` running scripts): that rule would bind every future change to the whole website (the terms page, release notes, the published release keys) and would fail silently the first time anyone adds a script there.

**The rules for the page's origin** (C29 builds them; a CI check fails if a header is missing):

| Header | Value |
| --- | --- |
| `Content-Security-Policy` | `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self' wss://relay.example <the file store's host, N12>; manifest-src 'none'; worker-src 'none'; frame-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; require-trusted-types-for 'script'; trusted-types svelte-trusted-html; upgrade-insecure-requests` |
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains; preload` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Cross-Origin-Resource-Policy` | `same-origin` |
| `Referrer-Policy` | `no-referrer` |
| `X-Content-Type-Options` | `nosniff` |
| `Permissions-Policy` | every feature off (camera, microphone, geolocation, payment, usb, and the rest) |
| `Cache-Control` | `no-cache` for the HTML; content-hashed file names for the rest |

- **`connect-src 'self'`** (C29, C30): the core's `.wasm` file is fetched from the page's own origin, so the browser compiles it while it downloads; that origin serves only the build's hashed static files, so `'self'` lets the page read nothing new. **`'wasm-unsafe-eval'`** in `script-src` (not `'unsafe-eval'`) is what compiling WebAssembly needs; it allows no JavaScript `eval`, and it is an accepted part of this policy (N13).
- **Trusted Types** (C29): Svelte 5 writes its compiled templates through one policy of its own, `svelte-trusted-html`; `trusted-types` allows that name and no other, and the page's source may not use `{@html}` or write raw HTML (a build check). The values of this table live in one place, `apps/friend-page/deploy/headers.mjs`, with the addresses in `apps/friend-page/deploy/targets.mjs` ([friend-page.md](friend-page.md)).
- **No third-party code** at run time: no scripts, fonts, analytics, cookies, embedded frames or error reporters. Svelte's own code is bundled and is part of the reviewed build (N13). The test address gets the same headers, with its own host in `connect-src`.
- **No service worker** (`worker-src 'none'`): one would keep old code alive in the friend's browser after a fix, and could be planted to outlive a bad deploy.
- **Pinned, reproducible builds.** Dependencies pinned by lockfile; the build prints the hash of every file; two builds from the same commit give the same hashes (C29).
- **Who may deploy, and how.** A hand-started GitHub workflow from a protected environment deploys only a build made by CI from a commit on `main` (or the phase branch for the test address), and checks the deployed files against the build's hashes. Only Sam may start it: Sam's decision of 14 Dec 2026 (Question S4). The credentials for the static host live only in that environment. A written release and roll-back procedure, an uptime check, and a daily check that fetches the live files and compares them with the released hashes, are C42's; both checks run in GitHub's own workflows.
- **Self-hosted relays.** The page talks to the hosted relay only (N12). A friend of an owner on a self-hosted relay uses the app; for such a link the page says: "This link only works in the Batonly app. Ask Sam how to get it." This stays out of scope (plan section 13).

**What is still trusted, and what is given up.** Whoever controls the static host, the `batonly.ai` DNS zone or the deploy credentials can serve a page that uses the friend's key while it is open and reads every card and piece the page shows. The checks above detect a changed page; they do not prevent one. The redirect host can also read the link's secret if it serves script in place of the redirect; that is the same as a leaked link (N1), and it cannot read a friend's stored key. The outside review of the page (#302) is linked.

**A reviewer checks:**
- `batonly.ai/pair` returns a redirect with no body that runs, and the fragment arrives on every promised browser (C42).
- The headers on both addresses match this table exactly, enforced by a CI check (C29), and the page loads nothing from any other origin (C29: a test with a network log).
- The deploy workflow cannot deploy a build that CI did not make, and its credentials are not available to pull requests (C42).

**N27:** inside the rule: static files on a host that sets headers, and one redirect rule (plan section 16, "The friend's page with strict security headers").

## N8. The friend's key in a browser

**The choice.**
- **The device key (Ed25519: identity, relay sign-in, envelope signatures) is a key the page can use but not copy.** It is made as a WebCrypto key with `extractable: false` and kept as a `CryptoKey` in the page origin's IndexedDB. C1 showed it works in every browser tested, still refuses export after a reload, and that the core's strict check accepts its signatures. Safari's Ed25519 signatures are randomised; nothing in the protocol depends on a signature being repeatable. **Oldest browsers** (from C1, by documentation): Chrome, Edge and Android Chrome 137, Firefox 129, Safari and iOS 17.0. An older browser gets C41's one sentence ("too old"); there is no fallback that stores the device key as bytes.
- **The encryption key (X25519) is kept as bytes, inside the core, on every browser.** It cannot be a key the page cannot copy on Safari: iOS 17.0 and 18.3 have no WebCrypto X25519, and every Safari that has it (iOS 18.6 to 27.0, macOS 27.0.1) gives back nothing when the key is read from IndexedDB after a reload (open WebKit bug 312279), so the key would be lost. Chrome and Firefox could do it, but two ways of keeping one key is two things to test and review. So, on every browser, the X25519 secret is made and used inside the WebAssembly core, and kept as bytes in the page origin's IndexedDB, never in `localStorage`, a cookie, the address bar or a log. Opening an envelope stays in the core as it is today. Wrapping the bytes with a further browser key is not done: it would only guard against someone reading the browser's files on disk, who could read the cards and pieces kept beside them anyway.
- **What C32 needs from the core** (from C1): signing happens in WebCrypto, which is asynchronous and outside the WebAssembly core, so the core gains a "seal, then attach the signature" call for envelopes and accepts an outside signer for the encryption key's signed statement.
- **The 30-day change.** The page changes its encryption key when it opens and the key is older than 30 days, publishes the signed statement to the owner (`identity.update`, 7-day `ttl`), and keeps the old key 14 days, as other devices do. Like other devices, it changes only while it runs.
- **What else the page keeps** is N9's.
- **The page asks the browser to keep its data** (`navigator.storage.persist()`) after the friend is in; a refusal changes nothing else.

**What an injected script could still do**, if one ran in the page's origin (a bad deploy, N7, or a hole in the page), said plainly:
- **The encryption key: it can read the X25519 secret and carry it away.** With it, anyone who also has the sealed envelopes (the relay operator, or someone who recorded them) can read every message sealed to that key while it is current, and for the 14 days the old key is kept after a change. The 30-day change limits how long one stolen key keeps working for new messages; it is not forward secrecy (as for every device, threat model EN-1).
- **The device key: it can use it while it runs, and cannot carry it away.** While the page is open it can sign as the friend: send cards, answer questions, sign in to the relay. Once the page is closed, it cannot sign as the friend anywhere else.
- In either case, while the page is open it can read every card and piece the page holds or fetches, and delete the page's data. "Remove" on the owner's side ends what the device can do anywhere, and the owner's computer stops sealing anything to its keys.

**What is given up.** A friend's identity is bound to one browser profile on one device: there is no export, no backup and no second device (accounts are out of scope, plan section 13). The encryption key can be copied by script running in the page, on every browser, which is weaker than the device key (threat model PC-9).

**A reviewer checks:** the device key is created with `extractable: false` and no code path exports it (C32 test: an export after a reload fails); the X25519 bytes never leave the core except to and from IndexedDB, and nothing writes key material anywhere else; the rotation keeps the old key 14 days and deletes it after, and the owner accepts the new statement (C32).

**N27:** inside the rule; keys stay in the friend's browser.

## N9. Coming back

**The choice.** Opening the same link again on the same device and browser finds the friend's cards. The page recognises it by the owner's device ID in the link, which matches the pair it already holds; it does not use the link's secret again.

**What the page keeps in the browser** (IndexedDB of the page's origin, nothing on a server):

| What | How long |
| --- | --- |
| The keys (N8) and the pair: the owner's device ID, pinned key statement, name, relay | Until the friend's access ends or "Forget this browser" |
| The link payload (so a closed page still gets in later, N5, and "Use it here" and a retry after `agent_busy` work, N3) | Until the first card is passed, a final refusal (`link_used`, `link_withdrawn`, `link_expired`, removed) arrives, or the link expires; the secret is deleted then. `agent_busy` is not final: the page keeps the payload and sends a fresh request when the friend opens the link again |
| The grant and the card list, as last received | Refreshed whenever the owner's computer sends them |
| Each card that is out or back: its words, its state, its pieces and versions | 30 days after it came back, like the owner's own copy (C37, C39) |
| The envelope bookkeeping (sequence numbers, the seen set, the outbox) | As the protocol requires |

So the list of cards and the cards that came back show from the browser's own copy while the owner's computer is off (C33).

**Safari on iPhone deletes a site's data after 7 days without a visit.** With it go the keys, so that browser is a new device, and the only way in for a new device is a new link. The page cannot prevent it (adding the page to the Home Screen would keep a separate store and would not carry the old one over). So:
- After the first piece, on Safari only, the page says once, with no button, and never again: "Safari clears this page if you don't open it for a week. Then you'd need a new link from Sam. "Save" keeps a piece on this device." (C39).
- When it has happened, the page sees a used link and no keys. It cannot tell that from a link used by someone else, and does not try: one screen covers both, and says to ask the owner for a new link (C39).
- On the owner's side, the old device stops answering; it is cleaned up by the relay rule in N12, and what the owner sees about the person who comes back on a new key is part two's N17.

**What is given up.** No way back without the owner, by design (no accounts).

**A reviewer checks:** the page uses only the stored pair to come back, and re-sends a request only after `agent_busy` or for "Use it here"; the link's secret is deleted from the browser at the first card, a final refusal or expiry; "Forget this browser" wipes every store of the origin (C32, C39).

**N27:** inside the rule.

## N12. The relay facing browsers

**Which web addresses may connect.** The relay gains a setting, `browser_origins`, a list of exact origins: `https://pair.example` and the test address on the hosted relay, empty by default (so a self-hosted relay refuses browsers until its operator decides otherwise). A WebSocket upgrade that carries an `Origin` header not in the list is refused with HTTP 403 before `auth`. A connection with no `Origin` (the apps and the connector) is treated as today. The `Origin` header is not proof of anything to a program that is not a browser; it stops other web pages from using their visitors' browsers to talk to the relay, and it lets the relay apply browser rules below.

**The keepalive.** A page's script cannot send WebSocket pings. The relay sends a ping every 30 s on a browser connection, which every browser answers by itself, and counts the answer as traffic, so the 90-second idle rule holds without a new operation and without using the control-message allowance (C9). A page in a background tab that the phone suspends loses its connection; the page reconnects and catches up when it is shown again (C31).

**Limits per network address.** The limits before `auth` stay as they are. New devices from browsers have their own count: **30 an hour per IPv4 address, 10 an hour per IPv6 /64**, beside the apps' 10 an hour, because many phones share one IPv4 address behind a carrier's address translation. These are defaults of the relay's configuration (C9, C11).

**Files both ways.** A browser uploads and downloads sealed files through the same pre-signed URLs as the apps. The file store's cross-origin rule allows `GET` and `PUT` from `browser_origins` only, and the page's `connect-src` names the file store's host. The page fetches a URL only if it is `https` and its host is that file store's host, so a hostile relay cannot point it elsewhere (as BL-5 for the apps). Which kinds and sizes a friend may upload is part two's N22.

**Throwaway devices.** Every browser that joins is a new device on the relay, and the relay keeps device entries for ever today. The relay records whether a device's first `auth` came over a connection with an allowed `Origin` (a browser device), and removes a **browser device**, with its mailbox, allowlist, tokens and files, when either holds (C11):
- no other device has had it on its allowlist for **14 days** (it never got in, was removed, or was replaced, N3; 14 days is the relay's longest hold, so a request still waiting for an owner who is away is not cut short), or
- it has not signed in for **180 days**.

The page allows its owner again (`peers.allow`) each time it connects, so a removal by the second rule loses only what a friend who stayed away half a year would have lost anyway.

**What is given up.** The relay keeps a little more per device (the browser flag) and does a cleanup it did not do before. The flag rests on the `Origin` header, which a program that is not a browser chooses: leaving it out gets the apps' limits and no cleanup (today's state), adding it gets the browser limits and the cleanup.

**A reviewer checks:** an upgrade with a foreign `Origin` is refused before any device state is created; app connections are unaffected (C9); the file store refuses other origins (C10); the cleanup removes only browser devices and removes all of their data (C11).

**N27:** inside the rule: counting and cleanup stay inside the relay and its data file (plan section 16, "Limits per friend, and devices that come and go").

## N13. The stack for the friend's page

**The choice (the interface half), as plan section 17 recommends:** Svelte 5 with Vite and TypeScript, the same versions as the desktop app, built to static files. No SvelteKit, no router, no server rendering, no service worker. The hands and the pass are plain drawing and motion in the browser, with no animation library. No third-party code at run time beyond Svelte itself. Browser tests use a real-browser tool in CI only, and nothing of it ships.

**The protocol half, decided on C1's result (#1402): the existing Rust core built for WebAssembly, not a TypeScript copy.** C1 built it unchanged, and it passed the repo's envelope, pairing, blob and canonical-form (JCS) vectors in every browser tested; the spike's build is about 170 KB compressed. The core does sealing, opening, the canonical form, the message format and holds the X25519 key (N8). The device key's signatures come from WebCrypto through the core's new "seal, then attach the signature" call (N8). The relay connection and the friend's side of the flows are written in TypeScript (Bob's size check: those parts of the Rust code do not run in a browser).

**What is given up.** A framework's code is in the page and has to be trusted with the friend's key (N7's review covers it). With WebAssembly, the page needs `'wasm-unsafe-eval'` in its content policy, and the first load is about 170 KB larger.

**A reviewer checks:** the built page has no dependency outside the lockfile and no network fetch except the relay and the file store (C29); the core in the browser passes every repo vector in CI (C30).

**N27:** inside the rule: static files only.

## N14. Link previews and the first screen

**What happens to a link today.** The secret is in the fragment, and a fragment is never sent to a server. A chat app's preview server, a mail server's link scanner or a preview made by fetching the address therefore get `https://batonly.ai/pair` and a redirect, with no secret, and cannot get in. The only robots that can are the ones that **run the page in a real browser with the full address**, as some mail security products do.

**The choice: the page joins as soon as a real browser shows it, and the design keeps its first screen with no tap.** What makes that safe is N3: a device that got in but passed no card does not hold the link, so a robot that runs the page before the friend gets in for a moment and loses the link to the real friend when the friend opens it, with nothing lost; one that runs after the friend pushes the friend out, and the friend's page takes it back with "Use it here". Scanners can spend the token's 10 uses; then the friend needs a new link. In addition:
- The page starts joining only when it is visible and not being prerendered (`document.visibilityState` is `visible` and `document.prerendering` is false).
- It takes the payload out of the address bar and the history entry (`history.replaceState`) as soon as it has stored it (C33).
- A robot that gets in shows on the owner's side as a joined device (often "A Windows computer" or "A Linux computer"); it disappears from the owner's list when the real friend takes the link. If the friend never opens the link, the robot stays on the list until the owner removes it or the 90 days of N6 end; it never passes a card.

**No tap is needed, so nothing goes back to Dee or Sam for this.** If C67 or the real-phone runs (C57) show a promised mail or chat app that spends links in a way N3 does not absorb, this comes back to Sam with Dee's fallback screen (C33).

**What is given up.** A robot can briefly be a joined device, and the owner may see its notice before the friend's.

**A reviewer checks:** the join cannot start from a hidden or prerendered page; the payload is gone from the address bar; a test runs the page headless (as a scanner would), then opens it as a person, and the person ends with the link and the robot removed (C33, C14).

**N27:** inside the rule.

## N15. Names

None of the three names is checked by anyone. What each is, and what stands there when it is missing:

| Name | Where it comes from | Can be made to say | When missing |
| --- | --- | --- | --- |
| **The owner's name** on the friend's page ("Sam") | The owner's computer: the user's first name, which the owner can change ("Friends see you as Sam", C44). It travels in the link and is bound into the transcript, and every later card list carries it, signed by the owner's device | **A changed link:** someone who changes only the name breaks the proofs, and the join fails. Someone who replaces the whole link (device, key and name) sends the friend to their own agent under any name they like: the friend's page cannot tell (PC-8, N1's trade). A name the owner changes later reaches friends already in through the next signed card list | "your friend", "your friend's agent", "your friend's computer" everywhere on the page (C33) |
| **The kind of device** ("An iPhone") | What the friend's browser says about itself, reduced by the page to one value of a closed list (`iphone`, `ipad`, `android_phone`, `android_tablet`, `mac`, `windows`, `linux`, `chromebook`, `other`), sent in `invite.request` as `joiner_kind`. **The page sends no free text about itself**, and the connector never shows anything the device sent as a person's name (C13) | Any value on the list: a hint, not a fact. The owner's notice says what the device claims, nothing more | `other` shows as "A web browser" ("A web browser joined", and "A web browser" on the list of people). Never "Device" or a code |
| **A person's name** ("Maya") | Only what the owner typed with "Add name" (C49). It stays on the owner's computer and is never sent to anyone | Only what the owner typed | The kind of device |

A device code never stands in for a name on any screen of the owner's or the friend's; it may be in "Copy details" and in logs (plan section 2).

**A reviewer checks:** the connector rejects a `joiner_kind` outside the list; no screen shows text received from a friend's device as a name; the friend's page shows no device code anywhere (C13, C33, C49).

**N27:** inside the rule; no accounts or profiles anywhere (plan section 16, "The owner's name, a person's name").

## N16. What does not change

- **The lockdown** of the shared agent: part one adds no tool, no runtime setting and no file to the shared agent, and changes nothing the lockdown checks. (Part two's N21 makes the one reviewed exception for the lookup tool.)
- **Permissions are the only thing that authorises.** A link, a join, a device kind and a card's name authorise nothing. What a friend may do is decided only by the grant N6 describes, checked on the owner's computer for every card, as today ([pairing.md](../protocol/pairing.md#what-pairing-establishes): "Pairing is not authorisation").
- **The program-file permission check** stays as built, with no hardening (Sam).
- **The six-word pairing** stays, unchanged on the wire, as the strict mode (N2).
- **OpenClaw and Hermes.** No decision in part one touches OpenClaw or Hermes: the link, the admission, the page, the relay and the names are all Batonly's own code. **Nothing is on the skipped list from part one.** If one of them turns out to be in the way of a part-one item, the item is skipped for that agent program with one line on the list (C58), and nothing of theirs is fixed.

**A reviewer checks:** no part-one pull request changes the lockdown, the template, the program-file check or the runtime adapters.

## N27. The backend stays minimal, decision by decision

The rule (Sam, 12 Dec): one relay server plus static files for the friend's page; no app server; no database server (the relay's own data files and the existing file store are fine).

| Decision | What it adds on our side | Inside the rule? |
| --- | --- | --- |
| N1 Links that let the holder in | Nothing: the link and its record live on the owner's computer | Yes |
| N2 The shorter exchange | Two new envelope types through the existing relay | Yes |
| N3 Two devices | Nothing on our side | Yes |
| N4 Link lifetime | Longer-lived pairing tokens in the relay's own data file; at most 20 per device | Yes |
| N5 Computer off | Nothing new: the relay's mailbox and receipts | Yes |
| N6 What a friend gets | Nothing: grants live on the owner's computer | Yes |
| N7 The page's code | Static files on a host that sets headers, at `pair.example`; one redirect rule at `batonly.ai/pair` | Yes; static host and redirect rule only |
| N8 Keys | Nothing: in the friend's browser | Yes |
| N9 Coming back | Nothing: in the friend's browser | Yes |
| N12 Relay and browsers | An origin list, a server ping, browser limits and a cleanup, all inside the relay; a cross-origin rule on the existing file store | Yes |
| N13 Stack | Static files only | Yes |
| N14 Link previews | Nothing | Yes |
| N15 Names | Nothing: the owner's name travels in the link and in signed messages | Yes |
| N16 What does not change | Nothing | Yes |

Nothing in part one comes back to Sam under this rule.

## Where part one and part two touch

The full list is in [part two](phase2d-note-part2.md#where-part-one-and-part-two-touch). Part one's side of it:

1. **N6 and N18.** N6 gives the friend the cards switched on as skills; what a card is, and what bounds a card as a label, is N18.
2. **N6 and N21.** The bound on the owner's bill with lookups on is N21's.
3. **N6 and N17.** The spend limit per card and the key's own limit come from N17 (the model and the preset figure are Sam's).
4. **N3, N4 and C17.** A link refused only because the agent serves one friend at a time is not spent (decided here); copies, and the friend who comes back on a new key on the owner's side, are N17's.
5. **N2 and N10.** The comparison screen shows six words only (decided here); where each side's yes comes from (the app's own box) is N10's, and the screen text follows it.
6. **N12 and N22.** Which origin may upload and download files is decided here; kinds and sizes are N22's.
7. **N6 and N24.** A skill is `ask` instead of `auto` while "Ask me before each task" is on; how long a card waits in the owner's hand is N24's.

## What each issue takes from this note

| Issue | Takes |
| --- | --- |
| C5 (#1406) | N2's handshake 3 messages, transcript, labels and `ttl`s; the decline reasons of N3 and N4 (`link_used`, `link_withdrawn`, `link_expired`, `agent_busy`) and the replaced-device removal; `joiner_kind`'s list (N15); **the amendment of relay.md § pair.open and pair.close (24 hours and 10 uses for invite tokens, the six-word flag, "SHOULD close" replaced for invite tokens) and § push rule 6 (a token admits any envelope; the recipient refuses non-admitted senders), N4**; the decision rows of this part |
| C7 (#1408) | N4: 24 hours (not 7 days), up to 10 uses, 20 live tokens per device, the flag that keeps 15 minutes for six-word tokens, tokens open until expiry (not gone at admission or withdrawal) |
| C8 (#1409) | N2 and N3 in the shared core; N4's refusal of every envelope from a non-admitted device, with its tests |
| C9 (#1410) | N12: `browser_origins`, the server ping, browser limits per address |
| C10 (#1411) | N12: the file store's cross-origin rule and the URL host check |
| C11 (#1412) | N12: the browser flag and the two cleanup rules |
| C12 (#1413) | N4: the invite record and its states; N15: the owner's name |
| C13 (#1414) | N6's grant; N15's kind; N4's refusal of every envelope from a non-admitted device on the connector, with its tests |
| C14 (#1415) | N3's table, including a notice for every swap and the withdrawal of a held link on "Remove" |
| C15 (#1416) | N2: six words only, handshake 2 unchanged, N6's grant after the match |
| C29, C42 (#1430, #1443) | N7: the origin, the redirect, the headers, the deploy |
| C30, C31, C32 (#1431 to #1433) | N13 (the Rust core for WebAssembly) and N8 (WebCrypto device key, X25519 as bytes in the core, the seal-then-sign call and the outside signer); N12's reconnect; the oldest browsers for C41 |
| C33 (#1434) | N5 case 1, N14 |
| C36 (#1437) | N5 case 2 |
| C39 (#1440) | N3's page sentences, N9 |
| C40 (#1441) | N2's comparison screen |
| C54 (#1455) | The `PC` rows |

## Questions for Sam and Dee

Nothing below is decided by this note. Each has a recommendation; the note is written so that the recommended answer needs no change to it.

**For Sam: settled.** Sam answered on 14 Dec 2026, each as recommended: S1 yes (a second device may take an unused link's place before the first card), S2 yes (six-word links live 15 minutes), S3 90 days after the friend's last card, S4 only Sam puts the friend's page live. The questions as they were asked:

- **S1. A second device before the first card (N3, N14).** A link is spent at the first card, not at the first join; until then a second device that opens the link takes its place. This is what lets the first screen stay without a tap. It changes no screen Sam approved, but it means a stranger who opens a leaked link can push out a friend who has not passed a card yet, and the reverse, each time with a notice to the owner; and the pushed-out page gets a second way forward, "Use it here", shown only after the first failed. **Recommended: yes, as written.**
- **S2. Six-word links live 15 minutes (N2).** With "Always check new people with six words" on, a link lives 15 minutes, as today, because both people have to be there to compare the words. Other links live 24 hours. **Recommended: yes**, so that the six words stay exactly the pairing that exists. The other way is a 24-hour six-word link, which needs a changed handshake and new tests (about 1.5 builder-days on C8 and C15).
- **S3. How long a friend's access lasts (N6).** Today a permission ends 90 days after it was given. Recommended: **90 days after the friend's last card**, so a friend who uses the agent is never cut off, and a forgotten device ends by itself. The other way is 90 days from joining, after which the friend needs a new link.
- **S4. Who may put a new version of the friend's page live (N7).** Recommended: **the same person who may publish a release (Sam)**, through a protected GitHub environment, with the build's hashes checked. The other way is to let Bob start it as well, which is faster for fixes and widens who can change the code that holds friends' keys.

**For Dee: settled.** Dee gave her words on 14 Dec, and they are in the sections above. Where a page names the owner, the version without a name reads "your friend" and "Ask your friend". D6: the comparison screen is C15's (six numbered words, "Read these six words to each other. Are they the same?", "Yes, the same" and "No, different"), with no "v2" and no server name; the host stays in the pair's details and in "Copy details". D7: no sentence; the page does not explain its own address. Dee left one point to the security review: whether each swap must be kept as its own entry rather than replacing the link's earlier notice. As she asked, the points were:

- **D1.** The sentences for the device that is pushed out of a link before its first card, with its one way forward "Use it here", and for a second device that comes after the first card (N3). Facts: the first had passed nothing; the second is told the link has already let someone in.
- **D2.** The owner's notice when a device tries a link that is already spent, and the notice for each swap when a second device takes an unused link's place (N3).
- **D3.** The slip for a card that waited 72 hours for an agent that stayed off (N5): the card stays with the friend, front side up, with "Pass it again".
- **D4.** What the owner's side calls a device whose kind is `other` (N15). Not "Device" and not a code.
- **D5.** The one Safari line after the first piece (N9). Fact: Safari forgets the page after 7 days without a visit; "Save" keeps a piece; coming back then needs a new link.
- **D6.** The comparison screen no longer shows "v2" or the server's name; a person compares the six words only (N2).
- **D7.** The friend's address bar shows `pair.example` after the link is opened (N7).
