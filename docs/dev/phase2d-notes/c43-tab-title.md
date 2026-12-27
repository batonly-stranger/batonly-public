# C43 notes: knowing a card is back while the page is open

Issue #1444 (note N26). One pull request.

- `apps/friend-page/src/tab-title.mjs`, called from `shell.mjs` `hear` (the page's one channel listener). A `task` message that moves a task from `working` or `awaiting_owner` to `done`, `question` or `not_done` is "a card is back". If the tab is hidden (`document.visibilityState`) the tab's title becomes the words; when the tab is visible again (`visibilitychange`), or the page stops (Forget, link ran out), the page's own title ("Batonly") comes back.
- A reload's `tasks` answer only records where each task is: a card that was back before the page opened is not news. A visible tab never changes its title (the card is on screen).
- Asked for nothing and sent nothing: no `Notification`, no service worker, no push, no sound, no request. A closed page runs no code. `test/tab-title.test.mjs` reads the source for those names.
- Words (Dee, 15 Dec): "Back with you · Batonly" (`OPEN_TAB_TITLE`): the news first, since a narrow tab cuts the end off; no owner name; the same for done, one question and not done, and for two cards or more, with no number. No words are open.
- The test directory `apps/friend-page/src/test/` has its own CI step (`ci.yml`, next to the engine's).
- Not in this PR: the friend pack (`docs/dev/c56-friend-pack.md`, F9 to F12 say "press reload meanwhile") is Dee's and Sam's to update now that the tab title is built.
- `waiting` ("Still with you") is not "away": that card never left the friend's hands, so it is not "back" when it moves on (self-review, 15 Dec).
