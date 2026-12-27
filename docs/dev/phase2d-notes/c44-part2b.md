# C44 part 2b (#1445): which program a first turn-on sets up

Steerer's ruling B (16 Dec): an owner with both OpenClaw and Hermes is not made to choose, but can choose the other
program before sharing is set up for the first time. No switch of an existing setup and no new connector call; a real
switch is follow-up #1741.

## What the owner sees

- Dee's ruling of 16 Dec (her 6b changed, since the program can't be changed after the first setup): (1) both programs
  FOUND, ready or not, and sharing never set up: the line and the link; (2) a press with the named program not ready:
  that program's "… isn't set up yet", with the line and link kept under it; (3) one program found, or set up: neither.
- On "Share your agent" (`ShareStart.svelte`), only when BOTH programs are found and sharing has never been set up on
  this computer, one small grey line under "Turn sharing on" (Dee, 16 Dec, `PROGRAM_LINE` and `PROGRAM_LINK` in
  `lib/shareStart.ts`): "This shares your OpenClaw agent, and this version can't change that later." with the link
  "Share your Hermes agent instead"; with Hermes first, the mirror. The clause "and this version can't change that
  later" goes when #1741 builds a switch.
- A press on the link changes only that line: no question, the screen stays. It also clears a failure the last press
  left (that failure was about the other program). The link is disabled while a press is under way. When the press on
  the link clears a failure, the keyboard stays on the link.
- After a press that did not turn sharing on and got past the refusals that come before any setup (a check that did
  not pass, the subscription warning, a failed install), the screen reads the line again: the setup may exist by then,
  and Rust ignores the program once set up, so the line goes rather than name a program that would not be used.
  `share_nothing_ready` and the question's own non-yes (Cancel…) keep it.
- "Turn sharing on" then sets up the program the line names: the page passes it whenever the line shows, also when the
  link was never pressed, so the button does what the line says even if the first program stopped being ready.
- With one program found (or none), or once set up: no line, no link, and the press names no program (Rust's order,
  OpenClaw then Hermes, as before).
- Dee's 6b: a chosen program that is no longer ready when the button is pressed is that program's own failure
  (`share_nothing_ready.hermes`, "Hermes isn't set up yet"; `.openclaw` uses `openclaw_config_missing`'s words), nothing
  asked. The line stays under the failure, so the owner can choose back.
- No link on "What should your agent offer?": that screen shows only once sharing is set up.
- Docs line (Dee), right after the step that turns sharing on for the first time: "Batonly shares one agent program,
  OpenClaw or Hermes. It is chosen the first time you turn sharing on, and this version can't change it afterwards."
  It is in `c44-turn-on.md`; the Linux guide's line goes through the C58 builder. Why it can't change: "Take sharing off
  this computer" keeps the sharing folder, and a set-up folder is never made again (`share_already_set_up`).

## How

- The set-up check is the existing one: `share_setup::locate()`'s `set_up` (the sharing folder holds the connector's
  config), the same test `share_setup::create` refuses on and `sharing_turn_on` already skips the setup by.
- `sharing_programs` (new, `sharing` window only, `WINDOW_ONLY` and label check, terms gate because it starts the
  programs' version checks as `share_detect` does): null when set up, before any detection; else `turn_on::programs`
  on a fresh `share_detect`: `{shares, other}` when both are found (found as `nothing_ready` counts it: an answer that
  is not null, ready or not), `shares` being `pick`'s choice (OpenClaw when neither is ready). A failed read (for
  example `share_detect_busy`) shows no line.
- `sharing_turn_on` takes `program` (`openclaw`, `hermes` or absent; any other value does not deserialise). It counts
  only where `!place.set_up`, and `turn_on::pick_for` checks it against the press's own fresh detection: ready, it is
  set up; not ready, `share_nothing_ready` naming it, and the other program is never taken in its place. A set-up place
  ignores it, so a script in the web view can at most pick which of two ready programs a FIRST setup uses, still
  behind the one question; it can't change an existing setup's program.
- A press waits for the page's `sharing_programs` read, so the two detections never run together (`detect` refuses a
  second one with `share_detect_busy`).

## Tests

- Rust: `turn_on::program_tests` (choice only while ready, the line only with both found, the two names only, the
  read's window, terms and set-up order, the choice only before a setup); `windows::tests` lists the command.
- Page: `shareStartProgram.svelte.test.ts` (Dee's words, both orders, no line with one program or a failed or odd read,
  the link asks nothing, the press passes the line's program, waiting for the read, 6b, the line read again after a
  stop past the question, focus after choosing back, the link while busy).
