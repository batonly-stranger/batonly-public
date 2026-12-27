# C107 (#1855): the Settings sheet on a small Mac screen

Written 16 Dec 2026 by Bob's builder. Tess (Mac, 1024x768): the Settings sheet ran below the bottom of the window, Escape and a click outside did nothing, and "Close" was off the screen.

## Sheet or window?

The sheet. The main window is 1100x720 (`tauri.conf.json`, minimum 760x480) and stays inside the screen, but `SettingsDialog.svelte` had `max-height: 90vh` with nothing that scrolls: the content (`.body`, Close last inside it) was taller than the sheet and spilled past it, and in the real webview no scrolling happened.

## What changed

- The sheet is a column with `max-height: min(90vh, calc(100dvh - 32px))` and `overflow: hidden`; `.body` (the content) scrolls (`overflow-y: auto`); the row with "Close" is outside it and always in view.
- Escape closes the sheet from wherever the keyboard is in it (`escapeCloses`), unless a question open inside it (a nested `dialog`) takes the key. No new words.
- `scrollIntoView` on the Sharing heading still works: it scrolls `.body`.

## Not done

The same `max-height: 90vh` with no scrolling part is in `SendDialog`, `RelayEraseSheet`, `BillingSheet`, `PairDialog`, `ShareDevices`, `FeedbackSheet`, `PeersDialog`, `VitalsConsent`, `KeyLimitsSheet` and `RotationSheet`. Settings is the longest; the others are shorter, but a 480-high window may cut them too. A click outside the sheet still does nothing (a modal is closed by Escape or "Close").

## Tess, on a Mac build

At 1024x768 (and a window made shorter): open Settings. The content scrolls inside the sheet, "Close" stays at the bottom, and Escape closes it.
