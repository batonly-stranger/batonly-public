# C56 evidence sheet

One sheet per machine, pack and run. Used by [c56-mac-pack.md](c56-mac-pack.md), [c56-windows-pack.md](c56-windows-pack.md), [c56-friend-pack.md](c56-friend-pack.md) and [c56-linux-list.md](c56-linux-list.md). Copy it, fill it in, attach it and the screenshots to #1458 (C57).

| | |
| --- | --- |
| Pack (Mac, Windows, friend, Linux) | |
| Date | |
| Tester | |
| Machine or phone (model) | |
| System and version (Linux: also X11 or Wayland, and the desktop) | |
| Browser and version (friend pack) | |
| Batonly version | |
| Agent and version (OpenClaw or Hermes) | |
| Commit of the build | |
| Page address under test (friend pack) | |
| Helper | |

## Steps

Result is `pass`, `fail` or `not run: after #n` (say why). Screenshot names are the step's name in the pack (`m01`, `w01`, `f01`, `l01`). "Presses" is how many presses (clicks or taps) **you** used; if it is more than the pack says, write it down: it is a finding. "Checks" lists the codes you looked for on that screen (K1 to K8, N1 to N4) and whether each held.

| Step | Result | Presses | Checks (K1 held, K4 held, …) | Screenshot | For a fail: the exact words on screen, and what you did just before |
| --- | --- | --- | --- | --- | --- |
| | | | | | |
| | | | | | |
| | | | | | |
| | | | | | |

(Add one row per step.)

## The three checks on every new screen

For each pack, say here whether each held on **every** new screen you passed. If one failed, name the step.

- K1, no device code is shown to a person:
- K2, the piece is the largest thing on the back of a card (friend pack):
- K3, with the six words on, both sides see the same screen and are asked once (app to app only; the check is not offered in a browser):

## The other checks

- K4, no letter stands for a person on any screen, slip or notification:
- K5, "Pass to my agent" and "Decline" are one press each, no question after:
- K6, no counts in an owner's card; the hidden-text sentence only for a card that holds hidden text:
- K7, the icon's menu offers the right switch in each state:
- K8, the notice for a waiting card is in the card's words (write the words you saw):
- N1, none sent while the window is in front:
- N2, it leaves the system's list when its card is answered:
- N3, nothing at the icon outlives the card:
- N4, a click in the list opens "In your hand" (closed to the icon; minimised):

## Before you attach anything

- No key, token, link, or six words visible.
- No real name or private folder visible.
- If something shows by mistake, do not attach that picture; describe it in words.

## Overall

- Passed: ___  Failed: ___  Not run: ___
- Anything confusing, slow or surprising, in your own words:
