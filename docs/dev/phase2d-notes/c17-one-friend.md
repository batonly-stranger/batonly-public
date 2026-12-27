# C17: where a copy cannot be made, one friend at a time, said plainly

Issue #1418 (C17), milestone "Phase 2D: Pass a card". Written 15 Dec 2026 by Bob's builder (worker bob-2d-c17-one-friend). It records what this PR builds, what it leaves to C44 part 2, and the decisions it rests on. The words a person reads are Dee's, quoted in #1418; the words not given yet are empty `OPEN_` constants.

## What it builds

- **The link is not used up.** A device refused because the agent serves one friend at a time and someone else holds it gets `invite.decline {agent_busy}` (invite.md § The owner's answer, row 6). The link stays *open*: nobody holds it, and it works for the rest of its lifetime. `daemon_e2e_c17` shows it end to end, both ways the agent comes free: sharing starts again serving several friends (a key), or the owner removes the person it was lent to (no key, and on Windows the only way). Either way the same device opening the same link is let in.
- **The owner's notice, `lent`** (`daemon/one_friend.rs`, on C49's notices). One per link, naming only the kind of device that asked (N3: the device refused is not named), the person the agent is lent to (`lent_to`, with the kind and the typed name kept for that paired device), and `because`: `key` (an AI key lets a second friend in, C16) or `windows` (no copies on Windows in this phase, #1565).
- **When the agent comes free.** Each tick, a `lent` notice whose agent is free for that person (every agent serves several friends, or the person it was lent to holds it no more and nobody else does) gets `lifted`, as a new notice with an ID of its own: `can_join` while its link still works and nobody holds it, `link_ran_out` once its lifetime is over or it was ended. A `can_join` whose agent is taken again goes back to `lent`, naming the new holder. The link's `joined` (or `replaced`) notice takes its place when that person gets in.
- **Too little free space, `disk_low`.** The copy of the agent is made with the grant at admission (`invite_admit.rs`, `finish_admission`, the `issue_grant` call; the copies refuse `disk_low` at `copies.rs`, `grant_error`), so it is the person's **joining** that waits, not a card: they cannot get in until there is space. The admission is undone and tried again every minute for as long as the link lives (`Tried::Wait`, not counted against the 10 tries), and the owner gets one `disk_low` notice per link with `need_mb` (the minimum free space less what is free), `os`, and on Windows the `drive`. "Check again" is the queued op `notice.check_again {notice}`: the waiting request is tried at the next pass. The notice goes when that person gets in. On Windows no copy is made in this phase, so the Windows form is built and unit-tested but cannot be reached until #1565.
- **Told once per link.** Each cause is raised once per link and kind of device (a mark beside the notices, gone with the link's record): asking again while still lent adds no notice, nor brings back one the owner closed.
- **The friend's page.** The model has an `agent_busy` event and Dee's sentence, "Sam's agent is lent to someone else right now. Sam has a notice about it. Open this link again later." (with no name: "Your friend's agent … Your friend has a notice about it. …"). The page stops waiting, as for a link that ran out, but keeps the link (only `link_expired` forgets it), so opening it again asks again. C67 maps the real `invite.decline {agent_busy}` onto this event.
- **The press of "Copy invite link"** (`apps/desktop/src/lib/oneFriend.ts`, `atCopyInvite`): what shows first, decided in one place. OpenClaw with no key and a person in: the key box ("copy" form). Hermes with no key: the key box, before the first link. Windows with a person in: the Windows box, never the OpenClaw key box (Hermes with no key still gets its key box first, as above). Otherwise the link is copied at once.

## What C44 part 2 must call

The press itself is C44 part 2 (not built). At each press it calls `atCopyInvite({runtime, windows, keySaved, someoneHasAccess})` and shows what it returns, before any link is made or copied:

- `runtime` from `ai_key_status`'s runtime *before* `offered` (which hides OpenClaw on Windows), `windows` from the build, `keySaved` from `ai_key_status.saved`, `someoneHasAccess` from a live grant in `grants.list` (removed people not counted).
- `key_box`: `AiKeyBox` in its `copy` form. "Not now" makes and copies no link; the next press asks `atCopyInvite` again and gets the box again until a key is saved.
- `windows_lent`: `windowsLentBox({typedName, kind})` of the person who has access: title "Your agent is already lent", one line, one button "OK". No link is copied, and the next press opens the same box.
- `copy`: `invite.make`, `invite.link`, then the clipboard, with no box.
- The `link_ran_out` notice's "Copy invite link" (`COPY_INVITE_LINK`) comes with that press; until then that notice shows with Close only.

## The words (Dee, 13 Dec, and design record section 6.5 "On Windows, with either program")

All in `oneFriend.ts`; `ownerNotices.ts` turns `notices.list` rows into them.

- `lent`, `because: key`: "An iPhone couldn't join. Your agent serves one friend at a time. Add an AI key to let a second friend in.", with "Add an AI key" (the key box's `save` form: nothing to copy, the button reads "Save").
- `lent`, `because: windows`: "An iPhone couldn't join, because your agent is lent to Maya. On Windows it serves one friend at a time for now." No action. Who could not join by kind (else "A friend"); who has access by typed name, else kind ("an iPhone"), else "a friend".
- `lifted: can_join`: "A second friend can join now. Ask them to open the link again." (on Windows only after the first person was removed). `lifted: link_ran_out`: "A second friend can join now. Their link has run out, so send them a new one."
- `disk_low`: "An iPhone is waiting to get in, because this Mac is short of free space. Free up about 2 GB, then check again." On Windows "this computer" and "on drive C:"; elsewhere "this computer". The size rounds up to a whole or half GB, and under 1 GB "about 500 MB". One action, "Check again". It never says what the space is for. There is no named form ("Maya is waiting…"): the person is not in yet, and the notice keeps no peer and no typed name (`one_friend.rs` `notice_put_waiting`: `peer: None`, `name: None`; `owner_notices.rs` `list` takes a name only from a paired peer or a `left`/`key_changed` notice), so even someone removed and invited again is named by kind. "A friend" when the kind is unknown.
- The Windows box: "Your agent is already lent"; "On Windows, your agent serves one friend at a time for now. To lend it to someone else, remove Maya first." ("the iPhone", "your friend"); "OK".

## Not done here

- Lifting the Windows refusal is #1565, after this phase.
- The friend's page keeps the link after `agent_busy`, but while that page stays open its expiry timer is stopped with the rest (as for every ending); the link's secret then goes at the next page start. C67 wires the event.
- "this computer" on Linux for `disk_low` is the Windows sentence's own words without the drive; Dee wrote the Mac and Windows forms.
