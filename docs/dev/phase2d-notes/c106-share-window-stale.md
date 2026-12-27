# C106 (#1853): the Share window does not stay on "taking a while"

Written 17 Dec 2026 by Bob's builder (Petra's ruling, Should; Tess, Windows, merge-train/235).

On Windows the connector can take longer than the 2-minute start watch (`SHARING_WATCH`). Once the watch ran out, the "Turn sharing on" screen (`ShareAgain`) and the `sharing` window's "Share your agent" (`ShareStart`) said "Sharing is taking a while. It may still be starting. Check again in a minute." and read nothing more. The sheet stayed like that after the connector was up.
- `ShareAgain`: after a watch that ran out, the existing quiet re-read (every `ON_RECHECK_MS`, 15 s) keeps running while the screen stays open. An "on" answer turns the screen to "Sharing is on." by itself, and the timed-out words go; other answers change nothing.
- `ShareStart`: the same re-read (every 15 s) of the offer screen's read. Once that read answers, the screen goes on as after a settled wait.
- "Check again", a press, or the screen's end stops it. No new words. Tests: `components/shareStale.svelte.test.ts`.
