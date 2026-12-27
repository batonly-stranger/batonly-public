# C60 PR 3: old windows and notices (#1461), notes

Item 3 of the C60 split (the inventory comment on #1461, read against `b70e29cfc`). It covers ApprovalsDialog and
approvalsWindow.ts, PeersDialog, ShareDevices and shareDevices.ts, GrantNoticeList, AgentNoticeList and their libs.
Each was to go only once its replacement (the C46/C49 checkpoint) is in the merged code and shown working.

**Outcome: nothing is removed in this phase.** Petra ruled on 17 Dec (option C) that ApprovalsDialog stays, because its
replacement lacks two things the window says (below). None of the other items has a replacement in the tip. This file
is the record for the later list.

## What stays, and why

| Item | Replacement in the tip | Why it stays | What it needs |
| --- | --- | --- | --- |
| `components/ApprovalsDialog.svelte`, `lib/approvalsWindow.ts` (the Approvals window) | In part: "In your hand" on "My agent" (`MyAgentPage.svelte`, C46, #1656 and #1661) lists each waiting card with **Open**, which opens the card's own box (`DecideBox.svelte`, `card_box.rs`). The box comes from C47 part B (#1588, commit `26a284d9b`, merge `b65a1f315`). It makes the decision and carries the stale-approval guard (`view_changed`; the guard paragraph of `guard.md`), the hidden-text sentence and the #424 note. C47 part A (#1583) is only the guard's frame (manifest, capabilities, label check). | Two gaps, below: the refusal words for an Open that fails, and the same-name warning. Petra, 17 Dec. | Both gaps closed in the replacement |
| `components/PeersDialog.svelte` (Devices) | None | It is still the only home of this computer's key-change lines (`keyChangeNotices`, inventory S2). From the main window it is the way in for two banners. A changed safety code ("Re-check…", `App.svelte:767-774`) opens it, and so does a key that can't be used ("Remove…", `:785-793`). An unchecked key is not one of them: its banner's "Re-check…" (`:776-783`) and the re-check banners (`:758-766`) open `ReverifyDialog` directly (`recheck`, `:142-163`). It also removes a pair, the owner's own devices included ("Remove this device?", `friendsAgentWords.ts` `removeBox`). C97 (issue #1812, PR #1830) still builds on it. The friend's page (`FriendsAgent.svelte`, C53) has "Remove", but no key-change line. | A new home for S2 |
| `components/ShareDevices.svelte`, `lib/shareDevices.ts` (the Sharing list) | None | It is C49's own Sharing list. A person's row opens their page (`PersonPage`, #1698; only for rows that are not own devices and not unlisted, `ShareDevices.svelte:197-204`). It is the place to remove one of the owner's own devices from sharing's own pairs ("Remove this device"). The Devices dialog's "Remove this device?" removes the app's pair with that device, which is a different pair (`removeBox`: the app cannot tell whether sharing has a pair with it). It opens from Settings' "See who has access" and from `ShareAgain`, which stays (Petra, 17 Dec). `ShareAgain` also imports `looksLikeOwnMark` from `shareDevices.ts`. | A replacement for the list, and ShareAgain's later list |
| `components/GrantNoticeList.svelte`, `lib/grantNotices.svelte.ts` | None | The friend's notice that an owner's re-issued grant now offers more (a way of running the friend pays for, a higher or lifted spend maximum; M2-01). It is live today. `App.svelte` makes the `GrantNotices` reader (`:9`, `:534`), refreshes it (`:664`, `:691`, `:724`; `grant_notices` through `grantNotices.svelte.ts:137` and `api.ts:594`) and mounts the list as a banner at the top (`:830-835`). `SendDialog` (C60 item 2) also mounts it. None of the screens C46, C49 and C53 added (`MyAgentPage`, `PersonPage`, `CheckBox`, `FriendsAgent`, `OwnerNoticeList`) reads `grant_notices`. | A new home in the friend's app |
| `components/AgentNoticeList.svelte`, `lib/agentNotices.svelte.ts` | None | The friend's notice that an agent now runs as one shared copy (#425, #651), a privacy notice. It is live today. `App.svelte` makes the `AgentNotices` reader (`:10`, `:536-537`), refreshes it (`:633`, `:665`, `:692`; `list_agent_notices` through `agentNotices.svelte.ts:113` and `api.ts:399`) and mounts the list as a banner at the top (`:836-840`). `TaskDetail` (C60 item 2) imports `startsFreshHint` from the lib. None of the screens C46, C49 and C53 added reads `list_agent_notices`. | A new home in the friend's app |

The owner's notices that are merged do not carry the two friend-side notices above. They are C49's `OwnerNoticeList` and the system notices in `notices.rs`, and `FriendsNotice` from C16 part 4 (#1417, commit `2b56e11fb`).

## The two gaps in the Approvals replacement

1. **A failed Open says nothing.** "In your hand" calls the box with an empty catch: `App.svelte:893`,
   `onOpenCard={(id) => void api.cardBoxOpen(id).catch(() => {})}`, there since C46 part 2 (`13d2874fc`, #1661).
   `card_box_open` refuses with `connector_not_running`, `no_connector`, `unknown_task`, `busy` or `window_failed`
   (`card_box.rs` `open_for`). Today the owner meets this by pressing Open on "My agent" while the connector is
   stopped: nothing opens and nothing is said. The Approvals window words the same refusal (`refusalWords` in
   `lib/approval.ts`), but in the old vocabulary ("connector", "request"). `DecideBox.svelte` uses that vocabulary too
   (`:12`, `:91`, `:130`). So the new page needs Dee's words. This is a fault in C46 itself, passed to Petra on 17 Dec.
   It is not fixed here: Dee's words for it are built in PR #1922.
2. **The same-name warning.** The Approvals window shows the start and end of the device ID
   (`shortId(requester_id)`) next to the requester's name and, when
   `name_shared` is set, "Another device paired with you uses the same name. The name is chosen on the other device:
   tell them apart by the ID next to it." The box heads the card "From <the name the device sent>" (`card_of` in
   `card_box.rs`, `boxWords.from` in `lib/decideBox.ts`), with neither the ID nor the warning. No other screen reads
   `name_shared`. Petra counts it as a security statement.

**For when the window goes.** Rust names the `approvals` open target from four places: the tray's "Review approvals…"
line (`background.rs`, while cards wait), the paused card notice (`notices.rs` `paused_notice`), the "Notifications
paused" notice when the notice held back was a card's (`notices.rs`), and a card notice whose box can't open
(`card_notice.rs` `open_box`: connector stopped, busy, window failed). That last one lands exactly where gap 1 bites.
The removal was built and tested on 17 Dec and is kept unpushed on the local branch
`batonly-bot/bob-2d-c60-pr3-approvals-later` (`14cd94850`). It changes no Rust. In TypeScript it maps the target to
`hand` (`lib/background.ts` `resolveTarget`), removes `turnOnFromApprovals` and `TURN_ON_NOT_NOW`, removes 101 vitest
cases with the window and adds 4. The builder's local run went from 2288 to 2191, all passing. That run was not
repeated in review.

## Callers, searched

The whole workspace (all crates, `apps/desktop/src`, `apps/desktop/src-tauri`, docs, the test mocks) was searched for
each item's names. At `b70e29cfc` the code that imports, mounts or opens them is what the table names. In `App.svelte`
those are the imports, the mounts, the readers and refreshes above, `showPeers` and `share = "devices"`. One Rust doc
comment names a Svelte file of these: `crates/batonly-client/src/requester/peers.rs:108-112` (`key_change_not_them`)
says the Devices row (`PeersDialog.svelte`) gives the same advice. It is a comment only, with no call.

## Real machine

Nothing changes on screen in this PR (docs only).
