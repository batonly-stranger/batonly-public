# C53: a card reopened from All cards shows what the friend asked (#1454)

Found by Tess (Linux app, 17 Dec, tip build b70e29cf): "All cards" listed "Back with you: not done · 2 minutes ago", but
the opened card's box ("What do you need?") was empty.

## Cause

The friend's page keeps what the friend typed (card words and a piece's "Ask for a change") in one set of drafts for as
long as it runs, and gives the same set to every table it opens (`apps/friend-page/src/shell.mjs`, `drafts` and
`pieceDrafts`). The card's front is drawn from that draft (`card-model.mjs`, `view`). The app's mount
(`apps/desktop/src/lib/friendPage.ts`) gave `mountHands` neither, so each open got a new, empty draft.

## Fix

`mountFriendPage` makes the two sets once and passes them to every table, as the page's shell does. No new words. Two
small `.d.mts` files give `createDrafts` and `createPieceDrafts` their types for the app.

## Not changed

- The words are kept in memory for as long as the list is mounted, as on the page. A browser reload loses them on the
  page; closing the friend's list or restarting the app loses them in the app. The app's task history (`TaskView.prompt`)
  is not read back into the box.
- Test: `apps/desktop/src/lib/friendReopenedCard.test.ts`.
