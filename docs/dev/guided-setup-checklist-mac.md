# Guided setup checklist: clean Mac (G18, #1190)

For the person running the test. Plain words, one thing per step. The wording on screen may differ slightly until G11 to G13 are final; if a line is different, write down the exact words you see. Companion files: `guided-setup-live-test.md` (the table and the rules for the whole run) and `guided-setup-checklist-windows.md`.

**Before you start (the steerer does this, the tester never opens a terminal).**
- A Mac with macOS 13 or later and a fresh user, nothing of Batonly installed, no Batonly folder, no login item.
- OpenClaw 2026.11.3 installed, and for part H the pinned Hermes. Use a capped `batonly-` test key only.
- The signed build to test, as `Batonly.dmg`. Which build: see "Which build" in `guided-setup-live-test.md`.
- A second paired device, **A**, that can send a task.
- A way to take screenshots. Crop or blur anything that shows a key, a token or your real folder names.

For every step write: machine, build number, pass or fail, the screenshot, and for a fail the exact words on screen. Post them on #1190.

## Part A. Install and open (G5, G10)

1. Open `Batonly.dmg` and open Batonly straight from the disk image, without dragging it anywhere. Start "Share an agent" and go as far as "Keep sharing" (part D).
   - You should see: the app opens. When you reach the "Keep sharing" choice, it is refused with a plain sentence telling you to move Batonly to Applications (write down the exact words).
   - Fail if: sharing is switched on from the disk image.
2. Quit the app. Drag Batonly to Applications. Open it from there.
   - You should see: the app opens with no warning about an unknown developer.

## Part B. Find the agent (G2, G11, G12)

3. With **nothing** installed (the steerer prepares this first): choose "Share an agent from this computer".
   - You should see: plain words saying nothing was found, and no way to go on. No code, no folder path.
4. With OpenClaw installed: choose it again.
   - You should see: OpenClaw, its version, and "Ready to share". Take a screenshot.
   - Also when Batonly was opened from Finder and OpenClaw came from npm with Homebrew's Node.js (#1351). If it says Batonly could not find OpenClaw or Node.js "in the usual places", write down where they are.
5. With a version Batonly refuses (the steerer swaps it in): you should see "not supported yet" and no way to override it.
6. With both OpenClaw and Hermes: you should see both, and you must pick one.
7. Name screen: type a name. Try an empty name and a very long one.
   - You should see: an empty name is not accepted; a long one is stopped with a plain sentence.
   - Remember the name. A will show the agent as `shared-` and its letters and digits (for "Test Mac": `shared-test-mac`), not the name as typed.
8. Hermes only: the key screen. Paste the capped test key and save.
   - You should see: the key is accepted and is never shown again, not even in part.

## Part C. The check (G12)

9. Run the check.
   - You should see: every line in plain words. No code, no path, no word from a log.
10. If a line fails, press "Check again" after fixing it.
    - You should see: the line changes to a pass.

## Part D. Keep sharing, pair, grant (G10, G9, G13)

11. "Keep sharing when the app is closed": choose "Keep sharing". While Hermes warms up (about 20 s) it says "Sharing is starting… This can take a minute or two. This screen updates by itself." and then shows the link by itself (#1385).
    - You should see: a macOS notice "Background Items Added" for Batonly. Screenshot it.
12. The link and the six words: copy the link to A. A opens it.
    - You should see: the same six words on both screens. Choose "They match" on both.
13. Try once more with a bad pairing: start again, and on one side choose "They don't match".
    - You should see: the pairing ends with plain words and a way to start again. It must not wait forever.
14. The grant screen: choose what A may do, then continue.
    - You should see: "Sharing is on" and a line that sharing pauses while the Mac sleeps or you are signed out.
15. From A, send a task.
    - You should see: the task finishes as **Done** and the result arrives on A.

## Part E. Close, sign out, restart (G5, G6, G10)

16. Quit Batonly (close the window, and also quit it from the menu). From A, send a second task.
    - You should see: the task is **Done** with the app closed.
17. Sign out of the Mac and sign in. Do not open Batonly. Send a task from A.
    - You should see: **Done**. No password or Keychain prompt appeared.
18. Restart the Mac. Sign in. Do not open Batonly. Send a task from A.
    - You should see: **Done**, and again **no Keychain prompt**.
19. Open System Settings, Login Items. Switch the Batonly item **off**. Open Batonly.
    - You should see: the app says sharing is **off**. It must not show an error. Screenshot the setting and the app.
    - Switch it back on in Settings, then in the app turn "Keep sharing" on again.

## Part F. "Stop sharing" (G6)

20. In the app choose "Turn off" for sharing.
    - You should see: sharing reads "off". A sends a task and it is refused.
21. Sign out and in. Check again.
    - You should see: still off. It must stay off until you turn it on.
22. Restart the Mac, sign in. Still off.
23. Turn it on again, send a task from A: **Done**.

## Part G. Update, and removal (G10, G16)

24. Update the app with the app's own updater, while sharing is on: the steerer publishes a signed entry with a higher version for the run on the beta channel's feed (the way releases are published, see `releases.md`, "The feed host"; the tester arranges nothing), and you choose "Install and restart" in the app.
    - You should see: sharing keeps its setting; there is only one connector running (the app shows one, and Activity Monitor shows one "batonly").
24a. Then do it the hand way once: copy a second build over the app yourself (or delete the app and install it again), then open it.
    - You should see: sharing is **off** until you turn it on again. This is intended: a hand-made replacement counts as reinstalling. It must read "off", not an error. Turn it on again and send a task from A: **Done**.
25. "Take sharing off this computer". Read the confirmation, then confirm.
    - You should see: nothing of Batonly running afterwards (Activity Monitor, and no Batonly item in Login Items). The screen names the place where the data folder is left. **Keep that folder.** Your own agents are untouched.
26. Set up again from the start (parts B to D). Then, **with sharing on**, drag the app to the Trash. Do not empty the Trash. Sign out and in.
    - You should see: nothing is running (Activity Monitor). Put the app back and check it opens.
27. A connector made earlier from the command line (the steerer prepares one): open the app.
    - You should see: the app does not offer to create another. It says: "Set up from the command line; it keeps using that copy of batonly".

## Part H. Hermes (G3, G8)

28. Repeat parts B to D with Hermes, including saving the key (step 8). Send a task from A.
    - You should see: **Done**. The key is stored in an owner-only file; the steerer checks this afterwards from the data folder (not on screen).

## Part I. Things that should never happen

At any point, fail the run if you see: a code, a file path, a command, a technical error message, a key or token, an administrator or password prompt, or a message that says "Nothing was shared" when something was.

## Cover map

| Item | Steps |
| --- | --- |
| G2 find | 3 to 6 |
| G3 / G8 Hermes key, setup commands | 8, 28 |
| G5 bundled program, no Keychain prompt | 17, 18 |
| G6 turn off across sign-in, Login Items | 19 to 22 |
| G9 pairing from the window | 12, 13 |
| G10 keep sharing, app location, update | 1, 11, 24 |
| G11 to G13 screens and words | 3 to 15 |
| G16 removal and Trash guard | 25, 26 |
