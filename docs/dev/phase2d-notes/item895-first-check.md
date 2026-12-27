# Item 895, part 1: the first "Turn sharing on" checks the setup it just made

Tess's finding 5 (Mac, fresh `openclaw onboard`): "Turn sharing on" on "Share your agent" ended on "Batonly couldn't
finish this / It can't tell why", with the code `share_not_set_up` in the details.

## Cause

`turn_on::sharing_turn_on` reads the sharing folder once, before anything is made (`share_setup::locate`, `set_up`
false on a computer with no setup yet). After the one question, the create step makes the setup. But the check step
was given that same place, still saying "not set up", and `share_setup::check` refuses such a place
(`share_not_set_up`) before it runs the doctor. So the first press on every computer without a setup ended there:
nothing was checked or installed. The turn-on tests pass stand-in steps, so they never saw it.

## Fix

- The check step gets its place from `turn_on::place_for_check`: read again after a create (`share_setup::locate`), and
  used as it is when the place was set up before the press. Tests: `turn_on::first_setup_tests` (both cases, a failed
  read, and the command's order: the create, then the place read again, then the check).
- Dee's words for `share_not_set_up` on "Share your agent" only (`share_not_set_up.turn_on` in `lib/failure.ts`, through
  `turnOnFailureCode`): "Sharing couldn't be set up" / "Batonly didn't finish setting sharing up on this computer.
  Nothing is shared. Try again." with "Try again" and "Copy details". With the fix it should be reached only when the
  folder vanishes between the create and the check. The setup screens keep "Sharing isn't set up on this computer yet.
  Go back and set it up first." (Dee). Test: `shareStartNotSetUp.svelte.test.ts`.

## Next (item 895)

- "Show these settings" on "Sharing can't start yet" when the doctor refuses OpenClaw's own leftover settings: opens
  main's "Is everything ready?" (ShareAgain), which offers "Remove them…" (decision (b); no IPC change).
- The fixed folders for OpenClaw and Node.js on a Mac (`~/node/bin` and others), and Dee's "Batonly can't find OpenClaw".
