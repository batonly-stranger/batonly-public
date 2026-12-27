# C107 follow-up: every sheet fits a small window

Written 16 Dec 2026 by Bob's builder. Refs #1855. Steerer: a small-screen owner is never trapped in any sheet. Builds on PR 1865 (Settings); this branch is on 1865's head until it lands.

## One shared piece

- `app.css`: `dialog.sheet[open]` is at most `min(90vh, 100dvh - 32px)` high and scrolls (`overflow-y: auto`); inside it, the `.row-end` or `.buttons` row that is a direct child of the sheet, its `.body`, its `form` or a `.note` is `position: sticky; bottom: 0`, so the buttons stay in view (this covers `PairDialog`'s first view, `KeyLimitsSheet`'s confirm row and `BillingSheet`'s "Save without checking"). Rows inside a card of their own (the per-device rows in `PeersDialog` and the per-approval rows in `ApprovalsDialog`) are not sticky: they scroll with their card, and Escape still closes the sheet. Each sheet keeps its own width and look; the shared rule only wins on height and scrolling.
- `lib/sheet.ts` `escapeCloses` (`onkeydown` of the `<dialog>`): Escape from anywhere in the sheet asks the sheet first (it sends the same cancelable `cancel` the browser does) and closes it only if nobody refused; a question open on top (a nested `dialog`) and IME composition keep their Escape. `SettingsDialog` uses it too (its own scrolling body and fixed Close row from 1865 stay).

All 15 dialogs of the app that say a `max-height: 90vh` (searched over the whole of `apps/desktop/src`; `sheetsSmallScreen.svelte.test.ts` fails if a new one appears without the class): 14 are `dialog.sheet` with the shared Escape: `SendDialog`, `RelayEraseSheet`, `BillingSheet`, `PairDialog`, `ShareDevices`, `FeedbackSheet`, `PeersDialog`, `VitalsConsent`, `KeyLimitsSheet`, `RotationSheet`, and (added after Randy's review of 36be1047) `ShareRemove`, `ShareAgain`, `ReverifyDialog`, `ApprovalsDialog`; the 15th, `SettingsDialog` (PR 1865), has its own scrolling body and fixed Close row and uses the same Escape. Not in the 15 because they say no 90vh and are short: `CheckBox` (the six-word check), `ShareWhere`, and the small Linux question inside `SharingSwitch`; `DecideBox` is a window of its own, not a sheet. The old `max-height: 90vh` lines in the 14 are still there, overridden by the shared rule (kept so the test above can find a sheet that lacks the class).

## Escape while something is in flight

- Already refused in their own `oncancel` (unchanged): `RelayEraseSheet` (erasing), `BillingSheet` (locked while a save, test or removal runs), `ShareDevices` (busy), `KeyLimitsSheet` (counting or saving), `RotationSheet` (start or resume).
- Already refused: `ShareRemove` (busy) and `ShareAgain` (busy and not checking), unchanged.
- Refused now, same rule as those: `FeedbackSheet` (a preview or send under way), `PeersDialog` (a removal or the finish under way), `SendDialog` (the send under way), `ReverifyDialog` (an accept or decline under way), `ApprovalsDialog` (an approval being answered). Before, the native Escape closed them mid-action.
- Keep their own meaning of closing: `PairDialog` (closing withdraws the open link and ends the session, as its Cancel does, also while a device's request is being decided (`deciding`); that is unchanged), `VitalsConsent` (Escape answers nothing; it asks again next time).
- Unsaved input: `SendDialog` and `FeedbackSheet` lose what was typed on Escape, as they already did on the native Escape; not changed.

## Tess, on a Mac at 1024x768 (and a window dragged short)

For each sheet you can open (also the three full screens: "Share an agent" turn-on, "Take sharing off this computer" and the re-check of safety words; and New task, Edit and send again, Paired devices, Pair a device, Devices, Send feedback, the billing, key-limits and rotation sheets from Settings, "Your data", the first-run vitals question): the sheet is never taller than the window, it scrolls, its buttons (Close, Cancel, Send, ...) stay in view at the bottom (not the rows inside a device's or an approval's own card, which scroll with it), and Escape closes it, except in the middle of a save or send, where it waits. Layout cannot be checked by CI (happy-dom has no layout).
