# C53: Pass in the app's web view (#1454)

Found by Tess on a Mac (two builds, 17 Dec): in the app's "Use a friend's agent", pressing "Pass to your friend's agent" on a filled card did nothing (mouse, Enter and Space alike), and app.log had no line. The same page passed in a browser. The release app has no web inspector, so the cause could not be read there.

## The cause the test shows

- The press runs `card-view.mjs`'s click handler, which calls `tryPass(card, draft, newId())` before anything moves (`hands-view.mjs` `pressPass`, then `pass-view.mjs` `pass`, then `passed`, which draws the card moving and sends `pass_card`).
- The app gave the page `newId = () => crypto.randomUUID()` (`friendPage.ts`, and `friendChannel.ts` for a pass with no ID). `crypto.randomUUID` is there only in a secure context. Where the app's web view is not one, `newId()` throws in the click handler, the card never moves, nothing is sent, and the error is reported only to the web view's console.
- A refused send would look different: `passed()` draws the card moving before it sends, and a refusal puts the card back with a slip (below). Tess saw nothing move.
- `friendPassInApp.test.ts` mounts the page as `FriendsAgent.svelte` does (`mountFriendPage` on `openFriendChannel`, the real `api`; only Tauri's `invoke` and `listen` are replaced) with no `crypto.randomUUID` and `isSecureContext` false. With the old `newId` the press sends nothing; with the new one it sends `send_task`.

## The ID now

- `pageId.ts` `newPageId`: a version 4 UUID (the form `randomUUID` gives) from 16 bytes of `crypto.getRandomValues`, which every context has; 122 random bits, never `Math.random`.
- It is the default of `mountFriendPage` and `openFriendChannel`. The page uses it for a card it passes (the `pass_card` message's `id`) and a file it seals (`seal_file`'s `id`).
- What it names: in the app, the card between the page and the app's channel, in the same web view (`friendChannel.ts` `pageIdOf`, `contextOf`). No request to Rust carries it; `send_task` has no ID of the page's. It stays unguessable, as before, though nothing outside the web view could use it.
- Not changed: the friend's page in a browser (`shell.mjs` `startPage`) still uses `crypto.randomUUID`; a page served over HTTPS is a secure context.

## A failed press leaves a line

One line in app.log per failed press, a code only, never the card's words, a file name, an ID or a key: `batonly: use a friend's agent: pass failed: <code>`. The command is `friend_pass_failed` (`friend_pass.rs`); Rust writes any code that is not 1 to 64 lowercase ASCII letters, digits or `_` as `other`.

| Code | Where | When |
| --- | --- | --- |
| `id_failed` | `friendPage.ts` | The page's ID for the card could not be made |
| `page_error` | `friendPage.ts` | An error reached the window (`error` event) between the press and a 0 ms timer after it: from the press, or from anything else that ran in that time |
| `pass_not_sent` | `friendPage.ts` | The press ended with no `pass_card` sent and no gap or own words marked empty (`aria-invalid`): `pass-view.mjs` `pass` or `hands-view.mjs` `beforePass` gave up. No press of a person's gets there today: once the card is away its Pass area is hidden |
| the app's code | `friendChannel.ts` | `send_task` refused (its `code`, or `send_failed`), `not_joined` (no agent of this owner), `unknown_card` |

A press is followed from its click (heard in capture on the page's root, before the button's own handler) until a timer of 0 ms after it; of the page's own codes only the first of a press is written, and the channel writes its own code of the same pass, so one press can leave two lines. An empty gap is said on the gap itself, so it writes nothing. A pass the app took is never written as failed: an error in the page's listener after it is not the pass's.

## A send that fails, on the card

Unchanged and tested: when `send_task` refuses, the channel answers the page with `error` (`replyTo` the pass's ID), and the card table (`hands-view.mjs` `receive`, `error` while the card is `sent`) puts the card back in the friend's hand with the red slip of the card-causes table (`moment.mjs` `refusalSlip`). A code the table has no slip for shows "Sam's agent didn't take this card, and the page can't tell why." (or "Your friend's agent ..." with no name). Pass can be pressed again. No words of this PR's.

## Not covered

Places a press can still end with no line on the card:

- A `send_task` that never answers (the app's `ready` read of the agents, or the send itself, hangs): the card stays in its `sent` moment with no line, for as long as the app does not answer. Needs words and a time; not in this PR.
- An error thrown after the page's handlers are done (in a promise) is not followed: the page's pass is synchronous up to `send`, and the channel's own failures are logged by the channel.
- `tryPass` returning nothing for a reason other than an empty gap marks no gap; it is logged as `pass_not_sent`, with no line on the card.
- The slide (dragging the card up) is not followed as a press. It makes the card's ID too (`hands-view.mjs` `beforePass`), so with an ID that cannot be made a slide would end with no line; with `newPageId` the ID is made.

## Tests

- `apps/desktop/src/lib/friendPassInApp.test.ts`: the web view with no `randomUUID` and no secure context; the ID's form; a press sends `send_task` with the card's words; the old `randomUUID` ID stops the press (`id_failed`); `id_failed`, `page_error` and `pass_not_sent` once each with no card words (`pass_not_sent` by a scripted click on the hidden button); the Pass area hidden after a pass the app took, so no second `send_task`; no line for an empty gap or for a page listener's error after a pass that went; a refused send shows the slip, Pass sends again, and app.log gets the code.
- `apps/desktop/src-tauri/src/friend_pass_tests.rs`: the line names a plain code as it is and anything else as `other`.
