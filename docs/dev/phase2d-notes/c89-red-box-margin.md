# C89 (#1777): the red boxes at the top of the main window have the banners' inner margin

Written 17 Dec 2026 by Bob's builder (Tess, Mac, screenshot `1917-deny-words-m36.png`: the text of the box with Dee's keychain words started flush at the left edge). Stacked on 1917.

`FailureBox` draws no padding of its own (its parents give it), and `App.svelte` placed its two boxes straight in the window's column: the start failure (`start-failure`, C89) and the failed open of the `sharing` window (`sharing-open-failed`, #1842). Both now sit in `.failure-slot`, `padding: 8px 16px`, the same inner margin as `.error-banner`. Other places that use `FailureBox` sit in padded containers and are unchanged.

Test: `components/redBoxMargin.svelte.test.ts` (both boxes are in the slot; the slot's padding is the banner's).
