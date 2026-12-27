# G18: the Windows real-machine test pack (about 45 minutes)

For the person at the Windows computer. You never type a command. Do the steps in order, tick Pass or Fail, and save the screenshot under the name in the last column. Write your answers in a copy of `g18-evidence-template.md` and attach it to #1190.

This is the short run. The longer list is `guided-setup-checklist-windows.md`; the rules for the whole run are in `guided-setup-live-test.md`. On Windows the app offers OpenClaw and Hermes (#1356). **OpenClaw on Windows has not been tried on a real computer yet (#1355): this run is its first try.** Write down everything you see, also what looks right. If at step 5 OpenClaw is not listed, or is listed with "version unknown", "Not supported yet" or "Batonly couldn't tell which version this is", write down the words on the screen and its version (in a terminal, the helper runs `openclaw --version`), then stop this OpenClaw run and report it on #1355. The Hermes run does not depend on it. Hermes has its own run below ("Share Hermes from Windows").

## What the helper prepares (not part of your 45 minutes)

- A Windows computer with two accounts: **you** (an ordinary account, not an administrator) and **Second** (another ordinary account). You know an administrator's password.
- No Batonly installed or left over, in either account.
- OpenClaw 2026.11.3 for both accounts, signed in with a subscription. Only a capped `batonly-` test key where a key is asked for.
- The build as an installer, and a newer build as a second installer. Which builds: `guided-setup-live-test.md`.
- A second computer, **A**, with Batonly, that can send a task.
- One approved skill in your shared OpenClaw setup, so that there are two choices at step 10a. The helper approves it on this fresh install, between steps 8 and 10, as in **S1** below.

**Three Windows tools you will open from the Start menu** (type the name, click it):
- **Task Scheduler**: click "Task Scheduler Library". Batonly's entry starts with "Batonly Connector".
- **Task Manager**: open "Details". Batonly's background program is `batonly-connectorw.exe`.
- **File Explorer**: to look at folders.

**Screenshots.** Press Windows-Shift-S and drag around the window. Before you attach one, cover any key, link, six words, or folder name that shows your real name.

**Stop and write it down** if you ever see: a black console window, even for a moment; a technical error message from Batonly; a key or token.

## A. Install and first run (7 minutes)

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 1 | Run the first installer. Type the administrator's password when Windows asks. | It installs without errors. Windows may warn that the publisher is unknown; say so in your notes. Task Scheduler Library has no Batonly entry yet: the installer registers none, the first "Turn on" does (#1319). | ☐ | ☐ | w01 |
| 2 | Open Batonly. Read the first screen before ticking anything. | "Before you start". "Continue" cannot be pressed until the box is ticked. The sentence by the box names no country. | ☐ | ☐ | w02 |
| 3 | Tick the box and press "Continue". | The main window with "Share an agent from this computer". | ☐ | ☐ | w03 |
| 4 | When asked about usage counts, press "No thanks". | The question closes and does not come back. | ☐ | ☐ | w04 |

## B. Find, check, keep sharing, pair (12 minutes)

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 5 | Press "Share an agent from this computer". | OpenClaw and its version. (Hermes shows too only where the helper installed it: the Hermes run below.) | ☐ | ☐ | w05 |
| 6 | Name it "Test PC", set up, and wait for the check. | Plain sentences, then "Everything is ready." | ☐ | ☐ | w06 |
| 7 | At "about your sign-in", tick "These are my own devices…" and continue. | "Continue" stays off until the box is ticked. | ☐ | ☐ | w07 |
| 8 | Read "Keep sharing when the app is closed", press "Keep sharing" and say yes to the question. | **One** way on (no "Only while the app is open"). The question is "Keep sharing when the app is closed?" with "Turn on" and "Cancel", also on a computer where an earlier installation left a switched-off task. Its last lines name `batonly-connectorw.exe` and a sign-in task "for your Windows account"; with that switched-off task they name the data folder instead of the program: write down which. **Fail** if the question says "install", "download" or "service", or shows a number starting `S-1-` (#1319). No second administrator prompt. No console window. If "Keep sharing" shows "Sharing is starting… This can take a minute or two. This screen updates by itself." first (Hermes takes about 20 s to warm up), do **not** press again: it goes on to the link by itself (#1385). **Fail** if any line says "Nothing was shared" or "couldn't finish this step" while that happens, or the link does not come within about two minutes without a line that says so (then "Sharing was turned on in the background, but it was not ready within two minutes…"). Write down roughly how long it took. | ☐ | ☐ | w08 |
| 9 | Open Task Scheduler and double-click the Batonly entry. Look at "General". | One Batonly entry, its name ending in a long number that starts `S-1-`. It runs as you. "Run only when user is logged on" is selected. "Run with highest privileges" is **not** ticked. | ☐ | ☐ | w09 |
| 10 | Pair with A and compare the six words; press "They match" on both. | The words are the same. Then "What can they do?". | ☐ | ☐ | w10 |
| 10a | Look at "What can they do?" before touching anything. | Two choices: "Chat, and the 1 skill you approved, without asking" and "Chat only, anything else asks you first". **Neither is already picked** and "Share" cannot be pressed. Under them one line of limits, such as "Each task can run up to … minutes… The grant ends after … days.", and "Your choice applies to every agent Batonly shares from this computer with this device…". | ☐ | ☐ | w10a |
| 10b | Pick the first choice and press "Share". Read the system question, then say **no**. | A question titled "Issue this grant?" that begins "Give … a grant?", lists "What changes:" and ends with the device ID. **No line about starter tasks or money.** After no: "Nothing was shared. Your computer asked you to confirm and didn't get a yes. To share, choose again and answer yes." | ☐ | ☐ | w10b |
| 10c | Pick again, press "Share", and press "Issue grant". | "Sharing is on", and "Sharing pauses while this computer sleeps or you are signed out.". If "Almost there" shows first, it says "Sharing is starting… This can take a minute or two. This screen updates by itself." Do **not** press "Check again": within about two minutes it turns to "Sharing is on" by itself (#1321). Write down roughly how long it took. If two minutes pass first, it says "Batonly couldn't confirm within two minutes that sharing is on…" (never "not running" or "off"): press "Check again" once and write down what it says. | ☐ | ☐ | w10c |
| 11 | On A, send a small task. | **Done** with an answer. | ☐ | ☐ | w11 |
| 12 | Close Batonly. Sign out of Windows and in again. Do not open Batonly. On A, send a task. | **Done**. No window appeared at sign-in. Task Manager shows exactly one `batonly-connectorw.exe`. | ☐ | ☐ | w12 |

## C. Stop and switch off (6 minutes)

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 13 | On A, send a long task. While it runs, open Settings in Batonly on this computer and, under Sharing, press "Turn sharing off". | On A the task ends as **Interrupted** within about a minute. In Task Manager no `batonly-connectorw.exe` and none of the agent's programs are left. | ☐ | ☐ | w13 |
| 14 | Sign out and in. On A, send a task. | Still off: the task is refused, and Task Manager shows no `batonly-connectorw.exe`. | ☐ | ☐ | w14 |
| 15 | Press "Share an agent from this computer", then "Turn sharing on", and say yes to the question. On A, send a task. | "Sharing is on." Then **Done**, with no new pairing. If "Almost there" shows first, it says "Sharing is starting… This can take a minute or two. This screen updates by itself." Do **not** press "Check again": within about two minutes it turns to "Sharing is on" by itself (#1321). Write down roughly how long it took. If two minutes pass first, it says "Batonly couldn't confirm within two minutes that sharing is on…" (never "not running" or "off"): press "Check again" once and write down what it says. | ☐ | ☐ | w15 |
| 15a | With sharing on, ask A to send a task that needs your approval (to a skill you set to ask). Do not answer it. In Settings, under Sharing, press "Turn sharing off". Then press "Approvals" in the main window and read the line at the top. Press "Turn sharing on" there, turn it on, wait for "Sharing is on", open "Approvals" again and approve. | At the top: "Sharing isn't running on this computer, so decisions can't take effect now." and a button "Turn sharing on". **No** word about a terminal, a command, `batonly`, PATH or downloading anything (#1315). The button closes Approvals and opens "Turn sharing on". After the approval the task is **Done** on A. (If Approvals shows nothing waiting once sharing is off, write that down: the line shows only while a request waits.) | ☐ | ☐ | w15a |

## D. Update (6 minutes)

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 16 | With sharing on, run the newer installer and type the administrator's password. | It finishes without "file in use" and without asking to restart Windows. **If it stops with an error, copy its exact words, turn sharing off, run it again, and mark this step Fail.** | ☐ | ☐ | w16 |
| 17 | Do not open Batonly. Look at Task Manager, then send a task from A. | Exactly one `batonly-connectorw.exe`, and **Done**. | ☐ | ☐ | w17 |

## E. The second account (5 minutes)

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 18 | Switch user to **Second** (do not sign out). Open Batonly, tick the box, set up and press "Keep sharing". | It works. Second's Task Scheduler shows its own Batonly entry, with a different number. | ☐ | ☐ | w18 |
| 19 | In **Second**, open Settings, "Sharing", "Take sharing off this computer…", press "Take it off". Switch back to yourself and send a task from A. | Yours is untouched: **Done**, and your Batonly entry is still in Task Scheduler. Then sign **Second** out. | ☐ | ☐ | w19 |

## E2. Choosing the Hermes program (extra, 6 minutes, #1342; in the Hermes run below)

Run these in the new account of "Share Hermes from Windows" (below), not in the main account: that one already shares from section B, and a second setup is refused. Steps 19a to 19c come right after its step 80, on the same screen; 19d after its step 84. The pinned Hermes is the one that run installs (`C:\Users\Hermes\hermes-pinned`); the helper adds a second copy in `C:\hermes-open` (a new folder made directly in `C:\`, which every signed-in account can change).

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 19a | Press "Share an agent from this computer", then "Choose the Hermes program…". | The system's file window, showing programs (`.exe`, `.cmd`, `.bat`). If Hermes is in `%LOCALAPPDATA%\hermes`, it is in the list already, with its folder. | ☐ | ☐ | w19a |
| 19b | Pick `C:\Users\Hermes\hermes-pinned\bin\hermes.exe`. | "Checking this program…", then "Ready to share". | ☐ | ☐ | w19b |
| 19c | Choose again and pick `C:\hermes-open\bin\hermes.exe`. | "Batonly won't run this program: anyone using this computer can change it or its folder." It is not run. | ☐ | ☐ | w19c |
| 19d | After step 84 (set up with the first one, sharing on): Settings, Sharing. | "Hermes program" with its folder. "Choose the Hermes program…" asks "Use this Hermes program?" first; Cancel changes nothing. | ☐ | ☐ | w19d |

## F. Who can read the keys (3 minutes)

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 20 | In File Explorer click This PC, Local Disk (C:), Users, your name, `.config`. Right-click `batonly-provider`, Properties, "Security". | Only you, SYSTEM and Administrators are listed. No "Users", "Everyone" or "Authenticated Users". | ☐ | ☐ | w20 |
| 21 | Do the same for the folder Batonly is installed in (Local Disk (C:), Program Files, Batonly). | "Users" can read and run, but not modify or write. | ☐ | ☐ | w21 |

## G. Delete by hand, then uninstall (6 minutes)

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 22 | Leave sharing switched on. Close Batonly. In Task Manager, right-click `batonly-connectorw.exe`, "End task". Delete the Batonly folder in Program Files (administrator password). Sign out and in. | Nothing of Batonly runs and no error window appears. In Task Scheduler note the entry's "Last Run Result", and look again after five minutes. | ☐ | ☐ | w22 |
| 23 | Run the newer installer again (administrator password). Sign out and in. Send a task from A. | Sharing did **not** come back: the task is refused. "Share an agent from this computer" opens "Turn sharing on". Press it and say yes. | ☐ | ☐ | w23 |
| 24 | Turn sharing on, then uninstall Batonly from Windows Settings, Apps. Sign out and in. | No Batonly entry in Task Scheduler (click "Task Scheduler Library"), no `batonly-connectorw.exe` in Task Manager, no Batonly entry in Services, and no Batonly folder in Program Files. In your user folder, `AppData\Local\BatonlyConnector` is gone (it stays only when there was no task to remove). Your data folders, `.config\batonly` and `.config\batonly-provider`, are still there. OpenClaw still works. If a box said the sign-in task could not be removed, write its words down and keep `AppData\Local\BatonlyConnector\installer.log` (#1318). If it named an account, write down that name and the one Task Scheduler shows for the task (its General tab, "When running the task, use the following user account"): they should be the same, also when you sign in with a Microsoft account. | ☐ | ☐ | w24 |

## H. Remove sharing and set it up again (extra, 8 minutes; do it before step 24)

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 25 | With sharing on, open Settings, "Sharing", "Take sharing off this computer…". Press the Enter key once. | "Cancel" is the highlighted button: the screen closes and **nothing changes**. | ☐ | ☐ | w25 |
| 26 | Open it again, read it, press "Take it off". | Before: your agent is not touched, Batonly keeps its folder, nothing in it is deleted. After: "Sharing is removed" and "Batonly's folder stays here:" with a path that starts `~`, not your name. No Batonly entry in Task Scheduler, no `batonly-connectorw.exe`. If Batonly cannot read after the removal that sharing is off, the heading is "Batonly's sign-in task is removed" with a line saying so: write that down. | ☐ | ☐ | w26 |
| 27 | Press "Done", then "Share an agent from this computer". | "Turn sharing on", with "This step makes no pairing…"; "Cancel" is the highlighted button. | ☐ | ☐ | w27 |
| 28 | Press "Turn sharing on", say yes to the system question, then send a task from A. | "Sharing is on" with the paired devices listed, one Batonly entry in Task Scheduler, no link or six words asked for, and **Done** on A. No console window. If "Almost there" shows first, it says "Sharing is starting… This can take a minute or two. This screen updates by itself." Do **not** press "Check again": within about two minutes it turns to "Sharing is on" by itself (#1321). Write down roughly how long it took. If two minutes pass first, it says "Batonly couldn't confirm within two minutes that sharing is on…" (never "not running" or "off"): press "Check again" once and write down what it says. | ☐ | ☐ | w28 |
| 29 | At a new pairing, press "Close" on "What can they do?" without sharing; send a task from A. | The task does not run. The device is still paired. To share: Settings, "Sharing", "See who has access", remove the device; then "Share an agent from this computer" and "Pair someone". **Write down whether you can do that.** | ☐ | ☐ | w29 |

**Evidence.** For each step above, write one line on the evidence sheet: the step number, Pass or Fail, the words you actually saw if they differ, and the screenshot name.

## I. Update from the app and other update states (extra, 20 minutes)

Set sharing up again first if section H removed it. Do these before step 24.

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 30 | With sharing on and a task just finished, open Batonly. At the banner press "Install and restart" and type the administrator's password. | No `batonly-connectorw.exe` before the installer's progress bar appears, no "file in use" box. The app restarts as the new version; sharing is **on** and a task from A is **Done**. The helper notes which account and `%USERPROFILE%` the installer's start step ran with. | ☐ | ☐ | w30 |
| 31 | Settings, "Sharing", press "Turn sharing off". Press "Install and restart". | The new version starts; sharing is still off, no `batonly-connectorw.exe`, a task from A is refused. Sign out and in: still off. | ☐ | ☐ | w31 |
| 32 | Start "Install and restart" and (a) say **No** at the permission prompt; (b) again, cancel the installer half way; (c) again from a standard account with no administrator password; (d) again, typing **another** administrator's password. | Write down for each whether sharing is back, the words shown, and whether the helper finds an update note. Expected: (a), (b), (c) sharing is back and the version unchanged; (d) the update installs and sharing is back. | ☐ | ☐ | w32 |
| 33 | The helper starts a connector by hand on the same data folder (`batonly connector run`). Press "Install and restart". | The update is refused; write down the words. Nothing says sharing is off while that connector runs, and a task from A is **Done**. Close it and update again: it works. | ☐ | ☐ | w33 |
| 34 | The helper makes the installer unable to start. Press "Install and restart". | No update. Sharing is back (a task from A is **Done**). Write down the words. | ☐ | ☐ | w34 |
| 35 | Update from a copy run from: (a) Downloads; (b) a mapped drive; (c) `\\server\share`; (d) a junction to a share; (e) `%TEMP%`; (f) a removable drive; (g) with Downloads moved to another disk. | Write down for each whether it is allowed and the words. Expected: a place that does not stay is refused and sharing stays on in the old version. | ☐ | ☐ | w35 |
| 36 | The helper places a stale `restart-after-update` note with the Batonly entry disabled. Run the newer installer by hand. | Nothing starts; sharing is still off. Enable the entry (still not running) and run the installer again: write down whether it starts. | ☐ | ☐ | w36 |
| 37 | With sharing on, press "Install and restart" and open Batonly a second time from the Start menu. | One Batonly window and one `batonly-connectorw.exe`, no error box. The helper copies the "started" lines from the log. | ☐ | ☐ | w37 |
| 38 | Open Batonly while the installer's progress bar is still up. | Write down any "file in use" box or restart request, and which version serves the next task from A. Sharing comes back. | ☐ | ☐ | w38 |
| 39 | Press "Install and restart", say **No**, open Batonly again. Repeat, disabling the Batonly entry in Task Scheduler between the "No" and opening it. | First: sharing is back. Second: nothing starts and the words end "Sharing stays off, as you set it." Write both down. | ☐ | ☐ | w39 |
| 40 | Settings, "Sharing", press "Turn sharing off", close Batonly, then run the newer installer by hand. | Sharing is still off afterwards, no `batonly-connectorw.exe`, a task from A is refused. Sign out and in: still off. | ☐ | ☐ | w40 |
| 41 | With the helper: (a) make the polite stop fail, then update from the app; (b) let it stop but make the install's start fail. Do each with the entry enabled, and again disabled while the update waits. | (a) "Sharing could not be stopped before the update, so the update was not installed. Turn sharing off in Batonly, then try the update again." (b) "The update was installed, but sharing could not be started again. Quit and open Batonly, then turn sharing on." Sharing comes back only with the entry enabled. The helper records the answer of `schtasks /Run` on a running and on a disabled entry. | ☐ | ☐ | w41 |

## Share Hermes from Windows (extra run, 15 minutes, #1356)

This run repeats Sam's first real one (10 Dec 2026, #1321): Hermes shared from a Windows computer. It has run there once so far, so write down everything you see. It needs a fresh start: a Windows account that has **never** had Batonly sharing. Do not delete Batonly's folder in an account that had it to get one: that folder holds who you paired with and your keys.

**The helper prepares, before you start** (needs a terminal and an administrator's password):
- Make a **new** ordinary Windows account for this run, for example **Hermes**, and sign in to it once. Batonly is already installed on the computer (step 1); this account has never opened it.
- In that account, install the pinned Hermes with `scripts/contract/install-hermes.sh pinned <folder>` from Git Bash, into a folder inside the account's own user folder, for example `C:\Users\Hermes\hermes-pinned`. Not a new folder made directly in `C:\`: every signed-in account can change what is in one. The path must have no space in it, and the script refuses to install while a personal Hermes runs in the same account.
- Put that folder's `bin` (for example `C:\Users\Hermes\hermes-pinned\bin`) first in this account's **user** PATH (Start menu, "Edit environment variables for your account"). Then sign out and in, so that Batonly sees it.
- Have a capped test model key ready for Hermes. Never a personal key.

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 80 | In the new account, open Batonly. As in steps 2 to 4: read "Before you start", tick the box, press "Continue", and answer "No thanks" to the usage counts. Then press "Share an agent from this computer". | "What this computer has": **Hermes**, "version" and its number, "Ready to share", and the folder it was found in, `In C:\Users\Hermes\hermes-pinned\bin` (#1342). If OpenClaw is installed too, it is listed as well, with "Both are here. Pick the one to share." No code. If Hermes is not listed, write down the words on the screen and stop: Batonly does not see the PATH (choosing the program by hand is tested in E2, not here). | ☐ | ☐ | wh80 |
| 81 | If OpenClaw is listed too, pick Hermes. Press "Next". Under "What to call it" type "Hermes PC", press "Set up", and answer the question "Set up sharing?" with "Set up". | "One more thing": "Hermes needs its model key", with "Not now" and "Add the key". A second Batonly window opens at once with the key box (C47): a field "Model key" and the buttons "Not now" and "Save key". | ☐ | ☐ | wh81 |
| 82 | In the second window, paste the test model key and press "Save key". Then press "Continue" in that window. | No question follows. "The key is saved." That window closes, the main window comes to the front and the setup goes on there. The key itself is not shown, then or on any later screen. | ☐ | ☐ | wh82 |
| 83 | Wait for the check ("Is everything ready?") and press "Continue". At "Keep sharing when the app is closed" press "Keep sharing" and answer the question "Keep sharing when the app is closed?" with "Turn on". | "Everything is ready.", then, after "Keep sharing", "Send this link to the other person" (if "Sharing is starting…" shows first, it goes on to the link by itself, #1385). | ☐ | ☐ | wh83 |
| 84 | Pair with A and issue the grant, as in steps 10 to 10c (this account is not paired with A yet). The choices under "What can they do?" may differ from step 10a: pick the first one. | "Sharing is on". If "Almost there" shows first, while Hermes warms up, it says "Sharing is starting… This can take a minute or two. This screen updates by itself." Do not press "Check again": it turns to "Sharing is on" by itself. If two minutes pass first, it says "Batonly couldn't confirm within two minutes that sharing is on. …": write that down. | ☐ | ☐ | wh84 |
| 85 | On A, find the new agent and send it a small task. | A lists it as **shared-hermes-pc**: Batonly makes this name from "Hermes PC" (small letters, `-` for spaces, `shared-` in front); A does not see "Hermes PC" yet. The task is **Done** with an answer, within a few minutes. | ☐ | ☐ | wh85 |
| 86 | Settings, "Sharing", press "Turn sharing off". On A, send another task. | Sharing is off; A's task does not run (it waits or fails, as A shows it). Task Manager, "Details": no `batonly-connectorw.exe` of this account. | ☐ | ☐ | wh86 |

**Not in this run:** Mode 3 (a shared agent working in the other person's sandbox) cannot be served from Windows yet, with Hermes or OpenClaw.

**Evidence.** As above: one line for each step, with the words you saw if they differ, and the Hermes version the screen showed. Afterwards the helper may remove the extra account; its Batonly folder goes with it.

## J. Update edge cases, who has access, and new terms (extra, 10 minutes)

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 42 | **W21.** On an account that never set up sharing, the helper stops Task Scheduler (or blocks `schtasks`). Press "Install and restart". | The update goes through. If it does not, write down the words. | ☐ | ☐ | w42 |
| 43 | **W22.** With sharing on, update from the app while the helper removes the installation mark before the installer's start step. Open the app afterwards. | No message, and sharing is off (the task removed itself): "Share an agent from this computer" opens "Turn sharing on". If Batonly was opened within about 10 seconds, the message "Sharing was stopped for an update and may not have started again…" may show instead. Write down which. | ☐ | ☐ | w43 |
| 44 | Settings, "Sharing", "See who has access", one device with access. Double-click on the **lower edge** of "End its access…". | Nothing is ended: at most the question is showing. | ☐ | ☐ | w44 |
| 45 | **M-F1.** The helper prepares two rows reading "A device Batonly can't show the details of". Click "End its access…" on one, then the other. Then, with the question open, remove another device. | The highlighted button is the second row's "Keep access"; the column does not change width; the list does not jump. The question goes away when the other device is removed. | ☐ | ☐ | w45 |
| 46 | The helper makes the connector stop answering just after you press "Yes, end its access". | "Batonly can't tell whether that device's access was ended…" (or, with sharing stopped, "Sharing isn't running, so nothing has changed yet…"). Never "was ended". Press "Check again" afterwards. | ☐ | ☐ | w46 |
| 47 | With sharing on, quit Batonly; the helper sets the accepted terms in `desktop-settings.json` back to `2026-11-24`. Open it, do not tick the box, press "Turn sharing off", then "Remove sharing…" and "Take it off". | "Sharing is turned off.", then "Sharing is removed". No Batonly entry in Task Scheduler. Nothing on that screen sets up, pairs or shares. If Batonly cannot read after the removal that sharing is off, the heading is "Batonly's sign-in task is removed" with a line saying so: write that down. | ☐ | ☐ | w47 |
| 48 | **M-F12.** With the keyboard only: in "See who has access", press Enter on a device's "Remove this device…" and say yes to the system question, so that the list is read again while the connector reports the change. Try three times. | The row goes away. Write down where focus ends: on "Close", on another row, or nowhere (Enter does nothing and Tab goes back into the screen). Focus is never on a "Yes" button. | ☐ | ☐ | w48 |
| 49 | **W17.** With sharing on, press "Install and restart" and, while it downloads and installs, press "Share an agent from this computer", then "Pair someone" (if the window still lets you). Then try again, saying **No** at the permission prompt, and open Batonly. | No link appears while the update runs. After the "No" and reopening, inviting works. | ☐ | ☐ | w49 |
| 50 | **W18.** With the helper: two sharing folders present and the Batonly task installed; the helper removes the app's record of the task. Press "Install and restart". Repeat with the task removed too. | First: refused, "Batonly can't tell which sharing folder on this computer is in use, so the update was not installed. Ask for help." Second: the update goes on. | ☐ | ☐ | w50 |
| 51 | **W19.** The helper changes the task by hand (its run level). Press "Install and restart", say **No** at the prompt, open Batonly, close it and open it again. | The message about sharing appears once, not again at the second start. Write down its words. | ☐ | ☐ | w51 |
| 52 | **W23.** Sharing on from a folder of its own; the helper removes the app's record of the task and stops Task Scheduler while the connector runs. Press "Install and restart". | Refused with "Batonly can't tell which sharing folder on this computer is in use…". A task from A is still **Done**. | ☐ | ☐ | w52 |
| 53 | **W24.** The app's record of the task is present; the helper moves the connector folder away and stops Task Scheduler. Press "Install and restart" twice. | Refused both times: "Batonly can't check whether sharing starts by itself on this computer, so the update was not installed. Ask for help." Once Task Scheduler runs again the answer changes: write it down. The helper puts the folder back. | ☐ | ☐ | w53 |
| 54 | **M-F4.** At a new pairing press "They match" here and on A, then at once close the Batonly window (not Quit). Open it again, then Settings, "Sharing", "See who has access". | A is either not listed, or listed with no access. Write down what the pairing screen said, and whether it told you that A was paired. | ☐ | ☐ | w54 |
| 55 | **M-F10.** In "See who has access", with a device that has a long name, press "End its access…", then "Keep access". | The names and the other rows do not jump or wrap differently when the question appears or goes. | ☐ | ☐ | w55 |
| 56 | **M-F11.** The helper prepares enough devices that the list scrolls. Press "End its access…" on a lower row, scroll away, and wait until the question goes by itself. | The list stays where you scrolled it. Nothing is ended. | ☐ | ☐ | w56 |
| 57 | **W-A2-2.** With sharing on, the helper makes the connector end so that it sits in its 30 s wait before the next run. At once press "Install and restart". | Write down whether sharing is off after the update (expected: off, with no message), and that signing out and in starts it again. | ☐ | ☐ | w57 |
| 58 | **W-A2-3.** With sharing on and running, the helper replaces the sign-in task with one that is not Batonly's, leaving this account's program running. Press "Install and restart". | The installation fails with Windows Installer's own message, and the old version still runs. Write down the words. | ☐ | ☐ | w58 |
| 59 | **W-S1** (accepted, G28c-S1). Open Settings, "Sharing", and press "Turn sharing off" once. | Sharing turns off at that one press, with no question. Write down whether anything offered to undo. This is the accepted behaviour; it only takes access away. | ☐ | ☐ | w59 |

**Evidence.** As above: one line for each step, with the words you saw if they differ.

## K. The tray icon, and what shows that sharing is on (extra, 12 minutes)

Windows puts a new tray icon under the **^** arrow next to the clock, and only you can bring it out: Batonly can't (#1316). Do these with sharing on. Step 60 only shows the notice on the first close since Batonly was installed in this account; if it was closed before, write that down and go on.

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 60 | Close the Batonly window with its **X** (not Quit). | A notice "Batonly keeps running" that names the notification area, says Windows may hide the icon under the ^ arrow next to the clock, and has a button "Open taskbar settings". It also says that when you quit Batonly while sharing is on, a separate sharing icon usually shows it, that taskbar settings may list it as "Batonly sharing" or as batonly-sharing, and to check open Batonly, Settings, Sharing. Nothing says Batonly can show the icon itself. Press "Open taskbar settings". | ☐ | ☐ | w60 |
| 61 | Find Batonly's icon: next to the clock, or under the **^** arrow. Rest the pointer on it, then right-click it. In the taskbar settings that step 60 opened, under "Other system tray icons" (Windows 10: "Select which icons appear on the taskbar"), turn Batonly on, and look again. | The tip under the pointer has a second line "Sharing is on". The menu has "Sharing is on" and "Turn sharing off". Write down where the icon was before you turned it on, and that it is next to the clock afterwards. | ☐ | ☐ | w61 |
| 62 | In the icon's menu press "Turn sharing off". Open the menu again. | No question follows (C47: it only narrows). Within about a minute, the menu says "Sharing is off" with "Turn sharing on" under it (C52) instead of "Turn sharing off", the tip says "Sharing is off", and no `batonly-connectorw.exe` in Task Manager. While sharing is starting or can't be read, the menu says "Sharing is starting" or "Sharing isn't working", never a stale "on" or "off": write down any such line. Turn sharing on again in Batonly before step 63. | ☐ | ☐ | w62 |
| 63 | With sharing on, right-click the icon and press "Quit Batonly". Wait 5 seconds, then look next to the clock and under the **^** arrow. | A second icon, Batonly's picture, appears within a few seconds: the **sharing icon**. Resting the pointer on it shows "Batonly: sharing is on". A Windows notification says "Batonly is sharing in the background. To see its icon, select the up arrow next to the clock. To check whether sharing is on, open Batonly, Settings, Sharing." (Not shown if you already put this icon on the taskbar.) Write down where the icon was. | ☐ | ☐ | w63 |
| 64 | Click the sharing icon (left or right). Then, in the taskbar settings from step 60, under "Other system tray icons", turn on the entry for the sharing icon. Write down its name in that list: it should be **Batonly sharing** (if it is batonly-sharing, note it: the version resource did not reach Windows). Quit nothing; just look. | The menu has exactly three lines: "Sharing is on" (grey, not clickable), "Turn sharing off" and "Open Batonly" (C52; before it, "Open Batonly" and "Sharing settings…"). **Press nothing here**: "Turn sharing off" is the C56 pack's W26d. After turning its entry on, the icon is next to the clock. | ☐ | ☐ | w64 |
| 65 | In the sharing icon's menu press "Open Batonly". (Its "See why…", shown only while sharing isn't working, is the C56 pack's W26e.) | Batonly's main window opens; the sharing icon disappears within about a second, and only Batonly's own icon is left. | ☐ | ☐ | w65 |
| 66 | Quit Batonly once more, so the sharing icon shows. Sign out of Windows and sign in again; wait one minute. Then open Batonly, Settings, Sharing, and turn sharing off there. | After signing in, the sharing icon comes back by itself (first "Sharing is starting", then "Sharing is on"); no notification this time unless you quit Batonly. After turning sharing off, the sharing icon goes away and Batonly stays open. No icon is not how you check: Settings, Sharing says "off". | ☐ | ☐ | w66 |
| 67 | With sharing on and Batonly quit (sharing icon showing), run the installer of the next build (an update), then uninstall Batonly from Windows Settings, Apps. | Neither asks you to close a program or to restart because of `batonly-sharing.exe`. After the update the sharing icon comes back while sharing is on. After uninstalling, no Batonly icon is left, and Task Manager, "Details", lists no `batonly-sharing.exe`. | ☐ | ☐ | w67 |

**Evidence.** As above: one line for each step, with the words you saw if they differ. If the sharing icon showed "Sharing isn't working" at any time, write down when.

## L. Two ways to pair in the app: only one leads to a shared agent (extra, 8 minutes, #1341)

The real case from #1314. Do it with sharing on and A **not** paired with this computer yet: before you start, remove A in "See who has access", and on A remove every device with this computer's name (Devices, "Remove…"). A has Batonly on macOS or Windows, and no other paired device and no agent shared with it (otherwise A's lines name the other devices too).

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 70 | **The wrong way.** In the main window press "Pair a device" and choose "Make a link". Read before pressing anything else. | Under the heading: "Pairing lets this computer use an agent that another computer shares with you. Usually the link comes from that computer's sharing screen." Under "I have a link": "Paste the link the other computer made." Under the choices: "A link from here doesn't let the other computer use an agent. To share an agent, use “Share an agent” from this computer." and a button "Share an agent from this computer". No command anywhere. Nothing stops you from going on. | ☐ | ☐ | w70 |
| 71 | Press "Make link" anyway and send the link to A. On A: "Pair a device", "I have a link", paste it, "Pair". Compare the six words, press "Yes, the same" on both and say yes to the system question. Then on A read the main window (no task selected) and "Devices". | Here, beside the link: "Open this link in Batonly on the other computer." and the same "A link from here doesn't let…" line. On A the pairing ends as a success, and then: "No agent is shared with you yet. You're paired with “<this computer's name>”, but it shares no agent with you now.", "Was the link made on its sharing screen? If not, ask its owner for one from there, or how they share." and "If it was, ask its owner to choose what to share with you." "New task" stays off. In A's "Devices" the row for this computer says "Shares no agent with you now". Write down what each screen said. | ☐ | ☐ | w71 |
| 72 | **The right way.** Here press "Share an agent from this computer", then "Pair someone". Read the line under "Send this link to the other person". Send the link to A, open it on A the same way as in step 71, compare the words, press "They match" here and "They match…" on A (say yes to its system question), then pick a choice, "Share" and "Issue grant" as in the steps before. | "They open it in Batonly on their computer with Pair a device, then I have a link. This is the pairing that lets their computer use an agent from this one. The link works once, and only while this window is open." On A the buttons are named exactly that: "Pair a device", then "I have a link". | ☐ | ☐ | w72 |
| 73 | On A, open "Devices", then look at the main window. Send a small task. | Two devices with this computer's name, told apart: one says "Shares 1 agent with you" (or the number you shared), the other "Shares no agent with you now", and both say that another paired device uses the same name. The "No agent is shared with you yet" lines are gone and "New task" works. The task is **Done**. Afterwards A may remove the device that shares none. | ☐ | ☐ | w73 |

**Evidence.** As above: one line for each step, with the words you saw if they differ.

## For the helper: approve a skill on a fresh install (S1, needs a terminal)

Done once, after step 8 (sharing kept on) and before step 10. Only with the program the installer put on the computer: no `batonly-connector.exe`, no other copy (#1324).

| Step | Check | Expected |
| --- | --- | --- |
| S1 | Note what the install folder (Program Files, Batonly) holds: `batonly.exe` and `batonly-connectorw.exe` are there, and no `batonly-connector.exe`. Put a one-file skill at `C:\Users\<name>\.config\batonly-provider\connector\shared-skills\<agent>\tone\SKILL.md` (frontmatter `name: tone` and a one-line `description`), list it in that agent's entry of `connector.toml` (`skills = [{ id = "tone", name = "Calm tone" }]`), then in a terminal run `& "C:\Program Files\Batonly\batonly.exe" connector skills approve <agent>` and answer `y`; then `... connector skills status <agent>`, then `... connector service restart` (it restarts the folder the service records; with the default setup that is the same folder). | `approve` prints the skill in full, asks, and says "Approved 1 skill(s) for <agent>."; `status` prints `loaded: tone (…)` and exits 0; no error mentions `batonly-connector`. Step 10a then shows "the 1 skill you approved". If `approve` is not a command of `batonly.exe`, **fail S1 and report at once**: shared skills cannot be used on this build. |

## For the helper: the sign-in task and installer checks from the G7b reviews

Needs a terminal and two ordinary accounts. Record each on the evidence sheet.

| Step | Check | Expected |
| --- | --- | --- |
| M5 | **Do this one first: it decides how Batonly counts other accounts' programs.** With account B's sharing running in a background session (switch user): (a) from your own account without administrator rights, try Stop, turn off, remove, `service restart` and resume (an update from the app); (b) install, update and uninstall three ways: you with an administrator's password typed in, an administrator through the Windows prompt, and from an elevated prompt. | (a) All succeed for your own sharing, B's keeps running, and your log has the "left alone" line. Note what owner and session of B's program read as. (b) Record for each: refused or not, which account and `%USERPROFILE%` the installer's steps ran with, where `installer.log` is, whether the warning box shows and on which desktop. |
| M1 | The mark after an installer run, after an update from the app, after uninstall, after uninstall and install, and after deleting the folder by hand and running the installer again. | `install-mark.ini` and the two values under `HKLM\Software\Batonly\Installer` agree. An update keeps the mark byte for byte and sharing stays on. Uninstall removes all three. The last two give a new mark. |
| M2 | You share. Uninstall and reinstall with an administrator's typed password; again by another administrator signed in on their own. Then sign in. | Nothing serves, the task and record are gone, the log says why; your switch brings sharing back. |
| M3 | A zip copy: (a) unpacked by you, sharing on, deleted and unpacked again; (b) unpacked by an administrator into a folder you cannot write: try `service install`, and Start and Turn on in the app; then someone with rights puts a mark there and you switch on; then delete and unpack again. | (a) Off at the next sign-in. (b) All refuse with the sentence about the installation mark and register nothing; with a mark there you can switch on; after the new unpack, off at your next sign-in. |
| M4 | Update to this build from one without the mark, with sharing on. | Sharing is off at the next start, with a log line only. Note what you see. |
| M6 | An elevated uninstall while B's connector runs. | Note how long B's keeps serving, what is left on disk, whether Windows asks for a restart; after a reinstall B's task removes itself. |
| M7 | Keep the windowless program alive after the task is ended (for example start it by hand). | Stop, turn off and remove report the failure; nothing says "off" while it lives. |
| M8 | The installer as SYSTEM, and as an administrator's account from a service or remote shell, quiet and not quiet, with a connector running. | Refused in every case, and no box is left waiting where nobody can close it. |
| M9 | Keep the real `/Query /XML` taken right after install and `service-task.registered`; try start, switch on and restart on each Windows version and code page; edit the command in Task Scheduler. | All work; the edit is refused and names the element; installing again heals. |
| M10 | An install folder reached through a junction above it; a junction at the program folder at install time; a junction or link put at the recorded path afterwards; a copy in a synced (placeholder) folder. | The first two: followed, the task names the real path. The third: refused at start. The fourth: refused; note the words. |
| M11 | `icacls` on `batonly-connectorw.exe` after an installer run and after a zip copy. | Keep sharing accepts both. |
| M12 | Read the built `.msi`: the two searches, where the mark is set and its condition, the mark file row, `--installer stop [BATONLY_STOP_UI] [BATONLY_CLOSE_APP]` (the `UILevel` only with `BATONLY_APP_UPDATE`, else 2; the close-app flag `0` only with `BATONLY_APP_UPDATE`, else 1; #1494, #1943) and `--installer remove [UILevel]`, message 1722's words; the `UILevel` of the app's update, a double-click, `/qn` and `/qb`. | As in `connector-task.wxs`. |
| M13 | Make the program end with 1 (hold the service lock across a sign-in); separately make the mark file unreadable. | Note whether Task Scheduler runs it again after a minute and how often, whether sharing comes up by itself, and how many log lines the unreadable mark leaves. |
| M14 | After an installer run: read `install-mark.ini` as an ordinary account and compare with the `install-mark=` line of the record; then empty the mark file by hand and switch sharing on. | Readable; the line is the hex of the file. Note what you are told for the empty file (G7c writes a new one where it can). |
| M15 | Start your own connector by hand from an elevated prompt on the same data folder, then Stop in the app. | Reported as still running, never as stopped. |
| M16 | `msiexec` with `/passive`, `/qb` and `/qn` as an administrator's account from a remote shell or a scheduled job (not SYSTEM) while someone shares; the same as SYSTEM. | Fails with the reason in `installer.log` and returns; no box is left waiting. Note where the log lands. Before G7c, `/passive` and `/qb` wait on a box nobody can close. |
| M17 | Two administrators: one installs or updates from their own desktop while you share in a background session. | It goes through; your connector runs on with the old files until you sign out. Note any restart request. Your next sign-in serves (update) or removes its task (reinstall). |

## For the helper: the sharing icon (#1316)

Needs a terminal, Process Explorer (Sysinternals) and a second ordinary account. Record each on the evidence sheet.

| Step | Check | Expected |
| --- | --- | --- |
| I1 | With the sharing icon showing, in Process Explorer open `batonly-sharing.exe`, "Handles". Also its "Environment" tab. | Its only pipe is its input; the only file it holds in `.config\batonly-provider` is the empty `connector\sharing-icon.lock`; no key file, store or log is open. The environment holds only SystemRoot, windir, USERPROFILE, LOCALAPPDATA, TEMP and TMP. Its parent is `batonly-connectorw.exe`. |
| I2 | Freeze the icon (Process Explorer, "Suspend") for 30 seconds, then resume it. Meanwhile send a task from A. | The task from A is served as usual. After resuming, the icon shows the state again. |
| I3 | Kill `batonly-sharing.exe` four times within a minute (Task Manager, "End task"). | It comes back three times, then stays away; sharing keeps serving; the connector log says the icon ended too often and when it tries again. It comes back about 10 minutes after the first of those ends. |
| I4 | Rename `batonly-sharing.exe` in the install folder (as an administrator), sign out and in. | Sharing serves as usual; no icon; one log line. Rename it back. |
| I5 | Suspend the icon (as in I2) and run the installer of the next build while it is suspended. | The installer does not fail and asks nothing about `batonly-sharing.exe`: the stop step ends it within about 5 seconds. Note any restart request. |
| I6 | Second account B shares and has quit Batonly (its sharing icon shows in its session); switch to your account and update or uninstall. | B's sharing icon is not ended by your installer's stop step (only its own account's are). Note whether Windows asks to restart because B's files are in use, as it may for B's `batonly-connectorw.exe` today. |
| I8 | Right-click `batonly-sharing.exe` in the install folder, Properties, Details. Also Task Manager, "Details", its "Description" column. | File description "Batonly sharing", Product name "Batonly", File and Product version the crate's version (0.1.0.0 for now), no company. Task Manager's description is "Batonly sharing". |
| I7 | From a terminal: start `batonly-sharing.exe --data-dir <your batonly-provider folder>` while the real icon runs. | It ends by itself after about 5 seconds with code 3; only one sharing icon is ever shown. |

## For the helper, after the run (needs a terminal; not part of your 45 minutes)

These come from the two security reviews of the sign-in task. Record each on the same evidence sheet. After each, save the task's XML export, its "Last Run Result", the process list and the connector log, with the account number blanked.

**Most important: M5 above, then h1, h6, h7 and h14.**

| Step | Check | Expected |
| --- | --- | --- |
| h1 | Right after step 8, `schtasks /Query /TN "Batonly Connector (<account id>)" /XML`. Paste the real output into a test in `service/tests_windows.rs`. Also keep the output and exit code of `/Query /FO CSV /NH` and of `/End` on a task that is not running, and note the encoding. | The account is still `S-1-…` in the trigger and under Principals, and the app does not say the task was changed. If it became a name, **report at once**. |
| h1a | Right after install, on each Windows version at hand: `service start` and `service restart`. Keep the exported XML and list every element under `Settings` that `service-task.xml` does not hold. | Both succeed and the app shows no problem with the task. |
| h2 | A data folder with a space; a profile name with non-English letters; the default install folder with its space. | Install, stop, switch off and remove all work. A `C:\Program.exe` is never started. No `\\?\` in the task's program. |
| h2a | An account whose name has a non-English letter, with the console code page (i) holding the letter, (ii) lacking it, (iii) double-byte, (iv) 65001 (`chcp`). | Install, Start, Switch on and an update all work. If one is refused, installing again must heal it. |
| h3 | On battery, idle and back, after three days. | Still running. |
| h4 | Make the connector ignore the polite stop, then stop it. | After 60 s the task is ended, the log says so, no child program is left, and only then does the app say stopped. |
| h5 | `batonly connector run` in a terminal, then Stop in the app. | It is stopped politely; if it does not stop, the app says a connector is still running and does not say off. |
| h6 | Install, update and uninstall as an ordinary account with an administrator's password typed in. Note which account **and which `%USERPROFILE%`** the installer's steps ran with. | With the app open and sharing, the update asks the app to close, which stops sharing, then replaces the files and starts it again; a connector that cannot be stopped still refuses the installer and says why. Afterwards nobody else's task or files are touched. |
| h7 | Leftover task, both ways: (a) delete only `batonly.exe`, sign out and in; (b) uninstall and install again **with an administrator's password**, then sign in as the sharing account; (c) the same with a zip copy unpacked to the same folder twice. | (a) the task removes itself. (b) and (c) sharing stays off until the switch is used. |
| h8 | Update or uninstall while another account's connector runs in the background (switch user). | Not blocked by the other account; note exactly what is shown. |
| h9 | An installation run as SYSTEM while a connector runs. | Refused; no task of anyone is changed. |
| h10 | `msiexec /x` from another administrator while your task exists. | Your task and files are untouched. |
| h11 | Switch off from the command line, sign out and in, then `service restart` and `batonly update`. | Still off. |
| h12 | Cancel an installation half way, then update. | A connector you had stopped is not started. |
| h13 | Install to a folder directly under `C:\`. | Keep sharing is refused because others can change that folder. |
| h14 | The installer itself: build the bundle (`light.exe`) and read the `.msi` sequence table. | The installer's actions, their order and conditions are as in `connector-task.wxs`. |
| h15 | `icacls` on the install folder, the data folder, `connector\`, `connector\service-task.xml`, `connector\service.lock`, `%LOCALAPPDATA%\BatonlyConnector`. | Nobody but you, SYSTEM and Administrators can write. |
| h15a | The owner of the install folder and of `batonly-connectorw.exe` after an installer run, after an update, after a zip unpacked by an ordinary account and from an elevated window; then a folder another account made and closed. | Keep sharing is accepted in the first four and refused in the last. A junction at the install folder is refused. |
| h16 | Look for keys in the task XML, `service-task.xml`, the record, the restart note and the log. | No key and no variable value. |
| h17 | A terminal with `HOME` set elsewhere: install the service, then use the app. A terminal with `SystemRoot` unset. `BATONLY_TEST_SERVICE_TOOL_DIR` set with the release build. | The same task is found; `schtasks.exe` is found; the variable is ignored. |
| h18 | Two accounts, and one takes the other's task name first. | The owner is refused; note what they see. |
| h19 | A Microsoft account and, if there is one, a work or school account. | Steps 8 and 9 behave the same. |
