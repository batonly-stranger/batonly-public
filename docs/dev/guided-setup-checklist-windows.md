# Guided setup checklist: clean Windows B (G18, #1190)

For the person running the test. Plain words, one thing per step. On Windows the app offers OpenClaw and Hermes, as on a Mac (owner's decision of 11 Dec 2026, #1356). Hermes has run on a real Windows computer once (10 Dec 2026); OpenClaw not yet (#1355): write down everything you see for it. Companion files: `guided-setup-live-test.md` and `guided-setup-checklist-mac.md`.

**Before you start (the steerer does this).**
- Windows B with a standard user (not the administrator account) and no Batonly installed or left over: no Batonly folder, no scheduled task named for Batonly.
- OpenClaw 2026.11.3 installed. Use a capped `batonly-` test key only.
- For a Hermes run: the pinned Hermes installed in a folder inside the person's own user folder, and that folder's `bin` first in the user PATH (as `g18-windows-pack.md` § "Share Hermes from Windows" says). A model key for Hermes (a capped test key).
- The signed installer to test. Which build: see "Which build" in `guided-setup-live-test.md`.
- A second paired device, **A**, that can send a task.
- Screenshots; crop or blur keys, tokens and real folder names.

Write for every step: machine, build number, pass or fail, the screenshot, and for a fail the exact words on screen. Post them on #1190.

## Part A. Install (G5, G16w)

1. Run the installer as the ordinary user.
   - You should see: no administrator prompt for sharing, and Batonly opens.

## Part B. Find, name, check (G2, G11, G12)

2. Nothing installed: "Share an agent from this computer" shows plain "nothing found" words. No code, no path.
3. With OpenClaw installed: it shows OpenClaw, the version and its verdict. A version Batonly refuses reads "not supported yet" with no override.
4. Give a name (empty and very long names are stopped in plain words). Remember it.
5. Run the check. Every line is plain words; "Check again" works after a fix. No code or path shows.
6. With Hermes installed (a Hermes run, in a new account that never had Batonly sharing): the app shows Hermes with "version" and its number and "Ready to share" (and OpenClaw too, if it is installed: then pick Hermes). After you name it, press "Set up" and answer "Set up sharing?" with "Set up", it asks "Hermes needs its model key"; a second Batonly window opens with the key box (C47); paste the key there, press "Save key" (no question follows), then "Continue", which closes that window. The key is not shown again. With only OpenClaw installed, no Hermes choice shows.

## Part C. Keep sharing, pair, grant (G7, G9, G10w, G13)

7. "Keep sharing": choose it.
   - You should see: no administrator prompt and **no console window** appears, ever.
8. Copy the link to A. Both screens show the same six words. "They match" on both.
9. Try once with "They don't match" on one side: the pairing ends in plain words with a way to start again.
10. Grant, then "Sharing is on" with the line that sharing pauses while this computer sleeps or you are signed out.
11. From A, send a task: **Done**.
12. Send a long task from A, then stop it from A: it ends as **Interrupted**.

## Part D. Close, sign out, battery (G7)

13. Close Batonly. From A, send a task: **Done**.
14. Sign out and in. Do not open Batonly. Send a task: **Done**, with no window showing.
15. Restart Windows, sign in, do not open Batonly. Send a task: **Done**.
16. Unplug the power (laptop) and sign out and in: sharing still starts on battery. Send a task: **Done**.

## Part E. "Stop sharing" (G7, G10w)

17. In the app turn sharing off. A's task is refused.
18. Sign out and in. Still off. Restart Windows, still off.
19. Turn it on again; task from A: **Done**.

## Part F. Update, install over, uninstall (G10w, G16w)

20. With sharing on, run a newer signed installer of the same kind over it. The installer stops sharing first (closing the running app, which stops sharing cleanly), replaces the files and starts sharing again. No "file in use" message, and no Windows Installer error 1722.
21. After the update, sharing keeps its setting and only one copy runs (Task Manager shows one `batonly`).
22. A connector made earlier from the command line (the steerer prepares this): the app does not offer to create another and shows "Set up from the command line; it keeps using that copy of batonly".
23. Uninstall Batonly from Settings. Then sign out and in.
    - You should see: no Batonly task in Task Scheduler and nothing running, no Batonly entry in Services, no Batonly folder in Program Files, and no `AppData\Local\BatonlyConnector` folder (sharing was on, so there was a task to remove). Your own agents are untouched. Your data folders stay (`.config\batonly` and `.config\batonly-provider` in your user folder, see "What uninstalling leaves" in `connector.md`); keep them as evidence. A box saying the sign-in task could not be removed is a failure (#1318): write down its words.

## Things that should never happen

Fail the run on: a code, path, command or technical message on screen; a key or token; an administrator prompt; a console window; "Nothing was shared" when something was.

## Cover map

| Item | Steps |
| --- | --- |
| G2 find | 2, 3 |
| G7 sign-in task, no window, battery, stop | 7, 12 to 16 |
| G10w switch and update order | 17 to 21 |
| G9 pairing from the window | 8, 9 |
| G11 to G13 screens and words | 2 to 11 |
| G16w installer and uninstaller | 20, 23 |
