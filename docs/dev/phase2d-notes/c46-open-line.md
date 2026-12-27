# C46: the line for a failed Open in "In your hand" (#1447, Should), notes

Found by the C60 PR 3 builder on 17 Dec: "In your hand" called the card box with an empty catch
(`App.svelte`, `onOpenCard={(id) => void api.cardBoxOpen(id).catch(() => {})}`, since C46 part 2, #1661), so an Open
that could not open the box opened nothing and said nothing.

## What it does

- A refused Open shows one line under that card (`MyAgentPage.svelte`, `openLines`), in the grey of the other state
  lines (`class="state"`, `role="status"`), and none under the other cards.
- The line goes at the next press of Open on that card, before its answer; an answer to an older press says nothing
  (`App.svelte` `openCard`, a press count per card).
- The words are Dee's final sentences of 17 Dec (#1447), word for word, in `lib/openCardLine.ts`.

| Refusal (`card_box_open`) | What My agent shows | Line |
| --- | --- | --- |
| `connector_not_running` | Sharing switched off, Mac or Windows ("Turn sharing on") | "Sharing is off, so this card can't open. Turn sharing on, then press Open again." |
| `connector_not_running` | Sharing switched off, Linux ("use a terminal") | "Sharing is off, so this card can't open. Turn it on in a terminal, then press Open again." |
| `connector_not_running` | Anything else: "Sharing isn't working." with its box, above the cards | "Sharing isn't working, so this card can't open. Do what the box above says, then press Open again." |
| `busy` | | "Batonly is busy with another step. Wait a moment, then press Open again." |
| `unknown_task` (the card no longer waits, for any reason) | | "This card isn't waiting any more, so it can't be opened." |
| `window_failed`, `no_connector`, any other | | "Batonly couldn't open this card. Press Open again, and if it keeps happening, quit Batonly and open it again." |

## The facts behind the words (checked in code at `b70e29cfc`)

- **Which "not running" sentence.** The refusal is the same code for every case, so after a `connector_not_running`
  the app reads `connector_state` and `sharingState`, the same reading My agent's switch is drawn from
  (`SharingSwitch.svelte` `look`): "off" is the switched-off line (Linux by `platformOf`), anything else, or a read
  that fails, the not-working line, as the switch then shows its "Sharing isn't working." box. That box is in
  `MyAgentStart`, which `App.svelte` draws above the page with the cards, so "the box above" holds. One edge: a state
  that reads "on" (for example still starting) while the approvals read says not running also gets the not-working
  line, though the switch may say "Sharing is on." for that moment; so may a running connector with OpenClaw's gateway
  note, where the switch shows the gateway line instead of the box. Both are short moments where the approvals read
  and the service read disagree.
- **Never set up.** No card can be in "In your hand": with no connector the approvals state is the default, with no
  items (`approvals.rs` `state_for`, test `no_connector_means_no_approvals`). `no_connector` answers only between
  sharing being taken off this computer and the next read of the list (about 3 s), and gets the window's line (Dee:
  no line of its own).
- **The quit clause.** Quitting Batonly doesn't stop sharing (PR 1868; `ON_STAYS` in `lib/sharingSwitch.ts`).
- `window_failed` is not worded through `failureFor`: its words there name "the sharing window"
  (`failureWindowFailed.test.ts` holds that), so this line has its own.

## Tests

New (22): `lib/openCardLine.test.ts` (Dee's words exactly; each code; the not-running sentence by reading and platform; any
other code gets a line; no code or connector words) and `components/openCardLine.svelte.test.ts` (through the real
App: each refusal gives its line under the pressed card only, grey; the not-running line for switched off on Mac,
Windows and Linux, for stopped, and for a state that can't be read; the line goes at the next press and stays gone
when the box opens; a second refusal says its own case, with the first line gone at the press; a slow refusal of an
older press says nothing; a successful Open says nothing). Removed: none.

## Real machine

Mac and Windows. Tess: stop sharing, let a card wait in "In your hand", press Open: one grey line under the card says
why. Turn sharing on and press Open again: the line goes and the box opens.
