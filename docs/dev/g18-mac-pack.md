# G18: the Mac real-machine test pack (about 45 minutes)

For the person at the Mac. You never need a terminal. Do the steps in order, tick Pass or Fail, and save the screenshot under the name in the last column. Write your answers in a copy of `g18-evidence-template.md` and attach it to #1190.

This is the short run. The longer list with every error case is `guided-setup-checklist-mac.md`; the rules for the whole run are in `guided-setup-live-test.md`.

## Check before you start: what is not on the phase branch yet

Written against the phase branch. A step marked **[waits: …]** cannot pass until that work is merged. If it is still open on the day, tick neither box and write "not run".

| Mark | What is missing |
| --- | --- |
| **[waits: name]** | The name you type is not kept yet, so the other computer does not show it. Noted on #1264. |

## What the helper prepares (not part of your 45 minutes)

- A Mac with **macOS 13 or later** and a new user account: no Batonly, no Batonly folder, no Login Item for it.
- OpenClaw 2026.11.3, signed in with a Claude or ChatGPT subscription (for step 10). Use only a capped `batonly-` test key where a key is asked for.
- The signed build as `Batonly.dmg`, and a newer signed build on the test update feed (for step 23). Which builds: `guided-setup-live-test.md`.
- A second computer, **A**, with Batonly, that can send a task.
- One approved skill in the shared OpenClaw setup, so that there are two choices at step 14a. The helper approves it on this fresh install, between steps 12 and 13, as in **S1** below.
- For section H only: a second new user account with Hermes at the pinned commit (`HERMES_PINNED` in `scripts/contract/versions.env`, installed in that account with `scripts/contract/install-hermes.sh pinned ~/hermes-pinned`, a folder inside its own user folder, never `/opt` or another shared one), and a second capped `batonly-` test key. Check it first: in that account, `hermes --version` must name the pinned commit's install folder. The app opened from Finder or Launchpad looks for `hermes` only in the system folders, not on your shell's PATH: if step 34 does not offer Hermes, write that down and ask the helper; do not mark it a fail of the version check. A newer Hermes shows "Not supported yet" (#1312), which is expected, not a fail of section H.

**Screenshots.** Press Shift-Command-4, then Space, then click the window. Before you attach one, cover any key, link, six words, or folder name that shows your real name.

**Stop and write it down** if you ever see: a technical error message, a code like `service_manager_failed`, a key or token, a request for an administrator password, or a message that says nothing was shared when something was. System questions from Batonly may name a folder; that is expected.

## For the helper: approve a skill on a fresh install (S1, needs a terminal)

Done once, after step 12 (sharing kept on) and before step 13. Only with the program inside the app: the app carries `Contents/MacOS/batonly` and no `batonly-connector` (#1324).

| Step | Check | Expected |
| --- | --- | --- |
| S1 | Put a one-file skill at `~/.config/batonly-provider/connector/shared-skills/<agent>/tone/SKILL.md` (frontmatter `name: tone` and a one-line `description`), list it in that agent's entry of `connector.toml` (`skills = [{ id = "tone", name = "Calm tone" }]`), then run `/Applications/Batonly.app/Contents/MacOS/batonly connector skills approve <agent>` and answer `y`; then `... connector skills status <agent>`, then `... connector service restart` (it restarts the folder the service records; with the default setup that is the same folder). | `approve` prints the skill in full, asks, and says "Approved 1 skill(s) for <agent>."; `status` prints `loaded: tone (…)` and exits 0; no error mentions `batonly-connector`. Step 14a then shows "the 1 skill you approved". If `approve` is not a command of the app's `batonly`, **fail S1 and report at once**. |

## A. Install and first run (5 minutes)

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 1 | Open `Batonly.dmg`. Drag Batonly to Applications. Open it from Applications. | The app window opens. No warning about an unknown developer. | ☐ | ☐ | m01 |
| 2 | Read the first screen before ticking anything. | "Before you start". The button "Continue" cannot be pressed until the box is ticked. | ☐ | ☐ | m02 |
| 3 | Read the sentence beside the box. | It ends: "Using Batonly is legal where I live, I'm legally allowed to use it, and I'm not on a sanctions list." No country is named. | ☐ | ☐ | m03 |
| 4 | Tick the box, press "Continue". | The main window. A button "Share an agent from this computer". | ☐ | ☐ | m04 |
| 5 | A question about usage counts appears. Press "No thanks". | Title "Help improve Batonly?", a list of what is sent, and "Never sent:". After "No thanks" it closes and does not come back. | ☐ | ☐ | m05 |

## B. Find, name, check (8 minutes)

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 6 | Press "Share an agent from this computer". | "What this computer has": OpenClaw, its version, and "Ready to share". | ☐ | ☐ | m06 |
| 7 | Press "Next". Leave the name empty, then type "Test Mac". Press "Set up"; say yes to the system question. **[waits: name]** | "What to call it". An empty name is not accepted. The question names Batonly's folder. | ☐ | ☐ | m07 |
| 8 | Wait for the check. | "Is everything ready?" Every line is an ordinary sentence marked "Ready", "Worth a look" or "Needs fixing", then "Everything is ready." No code, no file path. | ☐ | ☐ | m08 |
| 9 | If a line fails, do what it says and press "Check again". If all passed, just press "Check again" once. | The lines are checked again; a fixed line now passes. | ☐ | ☐ | m09 |
| 10 | Press "Continue". | "Your friends' cards will use your own account", with "Use an API key instead" and "Continue". No tick box; "Continue" can be pressed at once. Press "Continue". | ☐ | ☐ | m10 |
| 11 | Only after "Use an API key instead": paste the capped test key and save. (Hermes is section H.) | A system question that does **not** show the key. After yes, the key is never shown again, not even in part. | ☐ | ☐ | m11 |

## C. Keep sharing and pair (8 minutes)

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 12 | Read "Keep sharing when the app is closed". Then press "Keep sharing" and say yes to the system question. | **One** way on: "Keep sharing" and "Cancel". There is no "Only while the app is open". The question is "Keep sharing when the app is closed?" with "Turn on". **Fail** if the question says "install", "download" or "service" (#1319). macOS shows "Background Items Added". If "Keep sharing" shows "Sharing is starting… This can take a minute or two. This screen updates by itself." first (Hermes takes about 20 s to warm up), do **not** press again: it goes on to the link by itself (#1385). **Fail** if any line says "Nothing was shared" or "couldn't finish this step" while that happens, or the link does not come within about two minutes without a line that says so (then "Sharing was turned on in the background, but it was not ready within two minutes…"). Write down roughly how long it took. | ☐ | ☐ | m12 |
| 13 | Press "Copy the link" and send it to A. A opens it in Batonly. | "Send this link to the other person", then six words on both screens. | ☐ | ☐ | m13 |
| 14 | Compare the six words aloud. Press "They match" on both. | The words are the same. Then "What can they do?". | ☐ | ☐ | m14 |
| 14a | Look at "What can they do?" before touching anything. | Two choices: "Chat, and the 1 skill you approved, without asking" and "Chat only, anything else asks you first". **Neither is already picked** and "Share" cannot be pressed. Under them one line of limits, such as "Each task can run up to … minutes… The grant ends after … days.", and "Your choice applies to every agent Batonly shares from this computer with this device…". | ☐ | ☐ | m14a |
| 14b | Pick the first choice and press "Share". Read the system question, then say **no**. | A question titled "Issue this grant?" that begins "Give … a grant?", lists "What changes:" and ends with the device ID. **No line about starter tasks or money.** After no: "Nothing was shared. Your computer asked you to confirm and didn't get a yes. To share, choose again and answer yes." | ☐ | ☐ | m14b |
| 15 | Pick again, press "Share", and press "Issue grant". | "Sharing is on", and "Sharing pauses while this Mac sleeps or you are signed out.". If "Almost there" shows first, it says "Sharing is starting… This can take a minute or two. This screen updates by itself." Do **not** press "Check again": within about two minutes it turns to "Sharing is on" by itself (#1321). Write down roughly how long it took. If two minutes pass first, it says "Batonly couldn't confirm within two minutes that sharing is on…" (never "not running" or "off"): press "Check again" once and write down what it says. | ☐ | ☐ | m15 |
| 16 | On A, send a small task. | On A it finishes as **Done** with an answer. | ☐ | ☐ | m16 |

## D. Closed, signed out, asleep (10 minutes)

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 17 | Click the Batonly icon at the top of the screen and choose "Quit Batonly" (closing the window is not enough). On A, send a task. | **Done** on A with the app closed. | ☐ | ☐ | m17 |
| 18 | Log out of the Mac and log in. Do not open Batonly. Send a task from A. | **Done**. No password or Keychain question appeared. | ☐ | ☐ | m18 |
| 19 | Put the Mac to sleep. Send a task from A. Wait one minute, then wake the Mac. | Nothing finishes while it sleeps. After waking it finishes as **Done**, or A says plainly that your computer did not pick it up. It never hangs. | ☐ | ☐ | m19 |

## E. The switch, across a log-out and an update (8 minutes)

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 20 | Open Batonly, then Settings. Under Sharing press "Turn sharing off". | "Sharing is turned off." A task from A does not run. | ☐ | ☐ | m20 |
| 21 | Log out and in. Do not open Batonly. Send a task from A. | Still off: the task does not run. | ☐ | ☐ | m21 |
| 22 | Press "Share an agent from this computer", then "Turn sharing on". Send a task from A. | A system question, then "Sharing is on." **Done** on A, with no new pairing. If "Almost there" shows first, it says "Sharing is starting… This can take a minute or two. This screen updates by itself." Do **not** press "Check again": within about two minutes it turns to "Sharing is on" by itself (#1321). Write down roughly how long it took. If two minutes pass first, it says "Batonly couldn't confirm within two minutes that sharing is on…" (never "not running" or "off"): press "Check again" once and write down what it says. | ☐ | ☐ | m22 |
| 22a | With sharing on, ask A to send a task that needs your approval (to a skill you set to ask). Do not answer it. In Settings, under Sharing, press "Turn sharing off". Then press "Approvals" in the main window and read the line at the top. Press "Turn sharing on" there, turn it on, wait for "Sharing is on", open "Approvals" again and approve. | At the top: "Sharing isn't running on this computer, so decisions can't take effect now." and a button "Turn sharing on". **No** word about a terminal, a command, `batonly`, PATH or downloading anything (#1315). The button closes Approvals and opens "Turn sharing on". After the approval the task is **Done** on A. (If Approvals shows nothing waiting once sharing is off, write that down: the line shows only while a request waits.) | ☐ | ☐ | m22a |
| 23 | Open Batonly with sharing on. At the banner "Batonly … is available (you have …)" press "Install and restart". | The app restarts as the new version (Settings, About, "App version"). Sharing is still on. A task from A is **Done**. Activity Monitor shows one "batonly". | ☐ | ☐ | m23 |
| 24 | Open System Settings, General, Login Items. Switch the Batonly item off, then open Batonly. Afterwards switch it back on. | A task from A does not run. "Share an agent from this computer" opens "Turn sharing on". No error message. | ☐ | ☐ | m24 |

## F. Counts and feedback (3 minutes)

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 25 | Settings, "Usage counts". Open "What was sent". | "Off. Nothing is sent." and "Nothing has been sent yet." | ☐ | ☐ | m25 |
| 26 | Switch it on, choose "Quit Batonly" from its icon, open it again, then open "What was sent" again. | "On." and at least one line saying the app opened. No names, folders, task text or keys in any line. | ☐ | ☐ | m26 |
| 27 | Settings, "Send feedback". Write one sentence, press "Show what will be sent". Do not press "Open GitHub" unless you want to post it. | Your text, the version and channel, the system and CPU type. Nothing else. | ☐ | ☐ | m27 |

## G. Remove (5 minutes)

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 28 | With sharing on, drag Batonly from Applications to the Trash. Do not empty it. Log out and in. | Activity Monitor shows no "batonly". A task from A does not run. | ☐ | ☐ | m28 |
| 29 | Put Batonly back in Applications and open it. | It opens with no error. A task from A does not run until you turn sharing on: "Share an agent from this computer" opens "Turn sharing on". | ☐ | ☐ | m29 |
| 30 | Turn sharing on. Open Settings, "Sharing", "Take sharing off this computer…". Read the screen, then press the Return key once. | The title "Take sharing off this computer". "Cancel" is the highlighted button, so Return closes the screen and **nothing changes**: A can still send a task. | ☐ | ☐ | m30 |
| 30a | Open it again and read all of it. | It says sharing stops and the file that starts it when you log in is removed, with no "service" (#1319); "Your agent (OpenClaw or Hermes) is not touched…"; Batonly keeps its folder "with who you paired with, what you allowed them, and a model key file if you saved one"; "Nothing in that folder is deleted."; and what happens if you delete the app. | ☐ | ☐ | m30a |
| 30b | Press "Take it off". | "Sharing is removed", "The file that starts sharing when you log in is removed from this computer.", "Batonly's folder stays here:" with a path that starts `~` and does **not** show your name. No "batonly" in Activity Monitor, no Batonly item in Login Items. Your own agent still works. If Batonly cannot read after the removal that sharing is off, the heading is "The file that starts sharing is removed" with a line saying so: write that down. | ☐ | ☐ | m30b |
| 30c | Press "Done", then "Share an agent from this computer". | "Turn sharing on": "Batonly's sharing folder on this computer is already set up…" and "This step makes no pairing and reads or copies no key…". Buttons "Turn sharing on" and "Cancel"; "Cancel" is the highlighted one. It also says where access is ended: "Once sharing is on, … See who has access". | ☐ | ☐ | m30c |
| 30d | Press "Turn sharing on" and say yes to the system questions. Then send a task from A. | "Sharing is on", then the paired devices by name and a button "Pair someone". No link and no six words were asked for. **Done** on A. | ☐ | ☐ | m30d |

## If there is time (not in the 45 minutes)

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 31 | Restart the Mac with sharing on. Log in, do not open Batonly, send a task from A. | **Done**. No Keychain question. | ☐ | ☐ | m31 |
| 32 | Open Batonly straight from the disk image and go as far as "Keep sharing" and press it. | It is refused: "Batonly is running from a place it can't keep sharing from. Move it to a folder that stays (Applications on a Mac, Program Files on Windows), open it from there and try again." | ☐ | ☐ | m32 |
| 33 | On a user with a 0.9.0 command-line setup (the helper prepares it), open the new app, press "Share an agent from this computer" and go on to "Set up". | "This computer already has a sharing setup, so Batonly left it as it is." Nothing is rewritten. (This step expects the 0.9.0 connector to be running: start it with `batonly connector run` first. If it is stopped, the window offers "Turn sharing on" instead; do not press it in this step.) | ☐ | ☐ | m33 |

## H. Sharing Hermes: the model key (extra, 8 minutes, second account)

Opened from Finder, the app does not find a Hermes in `~/hermes-pinned` by itself (it is not on the app's `PATH` nor in a usual folder): it is chosen with "Choose the Hermes program…". If you also run H2, do its steps 38a to 38d first, on the same first screen; otherwise, in step 34, press "Choose the Hermes program…" and pick `~/hermes-pinned/bin/hermes` before you choose Hermes.

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 34 | In the second account: accept the first screen, press "Share an agent from this computer", choose Hermes, name it and press "Set up" (yes to the question). | "One more thing", then "Hermes needs its model key", with "Not now" and "Add the key". A second Batonly window opens at once with the key box (C47): "Hermes needs its model key", a "Model key" box, "Not now", and "Save key" (cannot be pressed while the box is empty). | ☐ | ☐ | m34 |
| 35 | In the second window, press "Not now". | That window closes. In the main window, the check screen, with the line "Hermes needs its model key before sharing can start, and Batonly doesn't have it yet. Add the key, then check again." and a button "Add the key". It does **not** say everything is ready. | ☐ | ☐ | m35 |
| 36 | Press "Close", then "Share an agent from this computer" again and go through to "Set up". | You can get back to the key: the check screen with "Add the key". **If you instead see "Turn sharing on" (#1276), press it, mark Fail, and write down what it says: for Hermes with no key it is expected to refuse with "Ask for help".** | ☐ | ☐ | m36 |
| 37 | Press "Add the key". The second Batonly window opens again with the key box. Paste the test key there and press "Save key". | No question follows. That window says "The key is saved." and shows "Continue". The key is nowhere on any screen. | ☐ | ☐ | m37 |
| 38 | In the second window, press "Continue". | That window closes and the main window comes to the front. The check runs again and the key line is gone. | ☐ | ☐ | m38 |

## H2. Choosing the Hermes program (extra, 8 minutes, second account, #1342)

Steps 38a to 38d come first, on the first screen of section H (before its step 34); 38e to 38h come after its step 38. The pinned Hermes is the one section H uses (`~/hermes-pinned`, not on the `PATH`); the helper adds a second copy in `/Users/Shared/hermes-open` with its folder open to everyone (`chmod 777`). Open Batonly from Finder, not from a terminal.

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 38a | Press "Share an agent from this computer". | Hermes is listed, and under it each Hermes found with "In" and its folder, its version and what Batonly says; long folders wrap and can be read whole. "Choose the Hermes program…" is below. | ☐ | ☐ | m38a |
| 38b | Press "Choose the Hermes program…". | The system's file window opens in a folder of a Hermes found (or a usual folder); you can go to `~/hermes-pinned/bin` (press Shift-Command-. to show folders that begin with a dot). | ☐ | ☐ | m38b |
| 38c | Pick `~/hermes-pinned/bin/hermes`. | "Checking this program…", then "Ready to share". Hermes can be picked. | ☐ | ☐ | m38c |
| 38d | Press "Choose the Hermes program…" again and pick `/Users/Shared/hermes-open/bin/hermes`. | "Batonly won't run this program: anyone using this computer can change it or its folder." It is not run (the helper checks that nothing new appeared in that copy's home). | ☐ | ☐ | m38d |
| 38e | After step 38, keep sharing ("Keep sharing", and yes to its question). Open Settings, Sharing. | "Hermes program" with "In" and the `~/hermes-pinned/bin` folder, and "Choose the Hermes program…". | ☐ | ☐ | m38e |
| 38f | In Settings press "Choose the Hermes program…" and pick the same program again. | The question "Use this Hermes program?" with "Use it" and "Cancel". Press Cancel: nothing changes. Then again, "Use it": "Saved. Sharing starts again with this program." A task from A finishes. | ☐ | ☐ | m38f |
| 38g | The helper makes `~/hermes-pinned/bin` group-writable for `staff` (`chmod g+w`). Wait a minute, then click another window and the Batonly window again (it looks again when it comes to the front, at most once a minute, and every 10 minutes while it stays there). | "Another account on this computer may be able to change your Hermes program. From version 0.10.0 on, Batonly won't share it while that is so. …" Sharing goes on. After the helper undoes it, the line goes away by itself the next time the window looks (wait a minute, then bring it to the front again). | ☐ | ☐ | m38g |
| 38h | The helper makes `~/hermes-pinned/bin` writable by everyone (`chmod o+w`) and restarts sharing. | Sharing stops; the window says "Batonly won't start sharing: anyone using this computer can change your Hermes program or its folder. …" with "Choose the Hermes program…". The helper undoes it; choose the program again: sharing starts again with no other step. | ☐ | ☐ | m38h |

## H3. Finding OpenClaw from Finder (extra, 10 minutes, #1351)

The helper installs Node.js 26 with Homebrew and OpenClaw 2026.11.3 with npm (`npm i -g openclaw@2026.11.3`) in a fresh account, and opens Batonly from Finder (not from Terminal). Write down `which openclaw`, `head -1 "$(which openclaw)"` and `node --version` from Terminal first.

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 38i | Press "Share an agent from this computer". | OpenClaw, its version and "Ready to share" (before #1351 it was not listed). | ☐ | ☐ | m38i |
| 38j | Go on to "Set up". The helper opens `connector.toml`. | `openclaw_bin` names `/opt/homebrew/bin/openclaw` and `node_bin` `/opt/homebrew/bin/node`. Sharing starts and a task from A runs. | ☐ | ☐ | m38j |
| 38k | The helper makes `/opt/homebrew/bin/node` unreachable (renames it), then turns sharing off and on. | The main window: "Batonly won't start sharing: the Node.js that OpenClaw was set up to run on is no longer there. …". No other Node.js is started. The helper undoes it. | ☐ | ☐ | m38k |
| 38l | Only with the OpenClaw app (Homebrew cask) installed: look again. | OpenClaw is listed from `~/.openclaw/bin` (started as itself); write down what you saw and the first line of that file. | ☐ | ☐ | m38l |
| 38m | (Item 895.) In another fresh account, the helper unpacks the Node.js 26 download into `~/node`, puts `~/node/bin` on `PATH` in `~/.zshrc` only, runs `npm i -g openclaw@2026.11.3` and `openclaw onboard`, and links nothing into `/usr/local/bin`. Open Batonly from Finder and look as in 38i, then go on as in 38j. | OpenClaw is found (not "OpenClaw isn't set up yet"). `connector.toml` names `openclaw_bin` `~/node/bin/openclaw` and `node_bin` `~/node/bin/node`. Sharing starts. | ☐ | ☐ | m38m |

## I. Closing the grant screen (extra, 5 minutes, needs a fresh pairing)

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 39 | Go as far as "What can they do?", then press "Close" without sharing. On A, send a task. | Nothing was granted: the task does not run. The device is still paired. To share: open the Sharing screen, remove the device, pair it again. **Write down whether you can do that.** | ☐ | ☐ | m39 |
| 40 | Pair again as far as "What can they do?", pick a choice, press "Share". While "Issue this grant?" is up, choose "Quit Batonly" from the icon at the top of the screen (or close the Batonly window), then press "Issue grant" if the question is still there. | Nothing is granted: a task from A does not run. If the question stops you from doing either, write "cannot be done by hand" and tick neither box. | ☐ | ☐ | m40 |

**Evidence.** For each step above, write one line on the evidence sheet: the step number, Pass or Fail, the words you actually saw if they differ, and the screenshot name.

## J. More update states, a terminal-made service, and Escape (extra, 10 minutes)

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 41 | With sharing on and running, ask the helper to stop the connector without turning sharing off (`batonly connector service stop`). Open Batonly and install the newer build from the banner. | The app restarts as the new version (Settings, About). A task from A does not run. "Share an agent from this computer" opens "Turn sharing on": press it and say yes, and a task from A is then **Done**. | ☐ | ☐ | m41 |
| 41a | Settings, "Sharing", press "Turn sharing off". Install the newer build from the banner. | The app restarts as the new version. Sharing is still off and a task from A does not run. Log out and in: still off. | ☐ | ☐ | m41a |
| 41b | Ask the helper to make the connector ignore the polite stop for more than a minute. With sharing on, install the newer build from the banner. | The update is **not** installed (About shows the old version): "Sharing could not be stopped before the update, so the update was not installed. Turn sharing off in Batonly, then try the update again." Sharing is still on and a task from A is **Done**. Write down whether the words match. | ☐ | ☐ | m41b |
| 42 | Ask the helper to set up a service from the terminal (`batonly connector service install`, then start). Then: (a) drag Batonly to the Trash, wait a minute, log out and in; (b) put it back in Applications and open it; (c) install the newer build from the banner. | After each of (a), (b), (c) the helper's `launchctl print gui/<uid>/ai.batonly.connector` still shows the terminal-made job and its plist is still in `~/Library/LaunchAgents`: Batonly did not remove, rewrite or switch it off. Write down what the app says about sharing. | ☐ | ☐ | m42 |
| 43 | With sharing on, open Settings, "Sharing", "Take sharing off this computer…". Press Escape once. Open it again, press "Take it off", and while "Removing…" is up press and hold Escape. | The first Escape closes the screen and nothing changes. During the removal the screen stays, "Removing…" finishes and the done line appears; then Escape closes it. If the held Escape closed it early, mark Fail. | ☐ | ☐ | m43 |
| 44 | (Optional.) With a sharing folder but no paired device (the helper cancels a pairing at the six words), use "Take sharing off this computer…", then press "Share an agent from this computer". | "Turn sharing on". Press it and say yes: "Nobody is paired with this computer yet. To share your agent, pair someone now." and a "Pair someone" button. | ☐ | ☐ | m44 |

## K. Who has access, and new terms over an existing share (extra, 10 minutes)

Steps 50 and 51 need sharing set up again if step 43 or 44 removed it.

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 45 | **M-1.** With sharing on, press "Install and restart" at the banner. While it installs, press "Share an agent from this computer", then "Pair someone" (if the window still lets you), and leave a confirmation question open if one appears. | The app restarts within a few seconds. Afterwards no invitation is open (the helper checks the connector's state). | ☐ | ☐ | m45 |
| 46 | Settings, "Sharing", "See who has access", with one device that has access. Double-click on the **lower edge** of "End its access…". | Nothing is ended: at most the question "Keep access / Yes, end its access" is showing. Repeat three times, in a short list. | ☐ | ☐ | m46 |
| 47 | **M-F1.** The helper prepares two rows reading "A device Batonly can't show the details of". Click "End its access…" on one, then on the other. | The highlighted button is the **second** row's "Keep access". The column does not change width when the question appears. With the list scrolled, the list does not jump. | ☐ | ☐ | m47 |
| 48 | With a question open on one device, remove another device. | The question goes away. | ☐ | ☐ | m48 |
| 49 | Ask the helper to make the connector stop answering just after you press "Yes, end its access". | The screen does not say the access was ended: "Batonly can't tell whether that device's access was ended. Check again in a moment to see where it stands." (If sharing had already stopped: "Sharing isn't running, so nothing has changed yet…".) Press "Check again" once the helper has restored it, and write down what it says. | ☐ | ☐ | m49 |
| 50 | With sharing on, quit Batonly. The helper sets the accepted terms in `desktop-settings.json` back to version `2026-11-24`. Open Batonly. Do **not** tick the box. Press "Turn sharing off". | The first screen, and under it "Sharing is set up on this computer. You can turn it off or remove it without accepting the terms." Then "Sharing is turned off." A task from A does not run. There is no way to set up, pair or share from this screen. | ☐ | ☐ | m50 |
| 51 | Still without ticking the box, press "Remove sharing…", then "Take it off". | "Sharing is removed". No Batonly item in Login Items. If Batonly cannot read after the removal that sharing is off, the heading is "The file that starts sharing is removed" with a line saying so: write that down. | ☐ | ☐ | m51 |
| 52 | **M-F12.** With the keyboard only: in "See who has access", press Return on a device's "Remove this device…" and say yes to the system question, so that the list is read again while the connector reports the change. Try three times. | The row goes away. Write down where focus ends: on "Close", on another row, or nowhere (Return does nothing and Tab goes back into the screen). Focus is never on a "Yes" button. | ☐ | ☐ | m52 |
| 53 | **M-F4.** At a new pairing press "They match" here and on A, then at once close the Batonly window (not Quit). Open it again, then Settings, "Sharing", "See who has access". | A is either not listed, or listed with no access. Write down what the pairing screen said, and whether it told you that A was paired. | ☐ | ☐ | m53 |
| 54 | **M-F10.** In "See who has access", with a device that has a long name, press "End its access…", then "Keep access". | The names and the other rows do not jump or wrap differently when the question appears or goes. | ☐ | ☐ | m54 |
| 55 | **M-F11.** The helper prepares enough devices that the list scrolls. Press "End its access…" on a lower row, scroll away, and wait until the question goes by itself. | The list stays where you scrolled it. Nothing is ended. | ☐ | ☐ | m55 |
| 56 | **M-S1** (accepted, G28c-S1). Open Settings, "Sharing", and press "Turn sharing off" once. | Sharing turns off at that one press, with no question. Write down whether anything offered to undo. This is the accepted behaviour; it only takes access away. | ☐ | ☐ | m56 |

**Evidence.** As above: one line for each step, with the words you saw if they differ.

## L. Two ways to pair in the app: only one leads to a shared agent (extra, 8 minutes, #1341)

The real case from #1314. Do it with sharing on and A **not** paired with this Mac yet: before you start, remove A in "See who has access", and on A remove every device with this Mac's name (Devices, "Remove…"). A has Batonly on macOS or Windows, and no other paired device and no agent shared with it (otherwise A's lines name the other devices too).

| Step | Do this | You should see, and where | Pass | Fail | Screenshot |
| --- | --- | --- | --- | --- | --- |
| 70 | **The wrong way.** In the main window press "Pair a device" and choose "Make a link". Read before pressing anything else. | Under the heading: "Pairing lets this computer use an agent that another computer shares with you. Usually the link comes from that computer's sharing screen." Under "I have a link": "Paste the link the other computer made." Under the choices: "A link from here doesn't let the other computer use an agent. To share an agent, use “Share an agent” from this computer." and a button "Share an agent from this computer". No command anywhere. Nothing stops you from going on. | ☐ | ☐ | m70 |
| 71 | Press "Make link" anyway and send the link to A. On A: "Pair a device", "I have a link", paste it, "Pair". Compare the six words, press "Yes, the same" on both and say yes to the system question. Then on A read the main window (no task selected) and "Devices". | Here, beside the link: "Open this link in Batonly on the other computer." and the same "A link from here doesn't let…" line. On A the pairing ends as a success, and then: "No agent is shared with you yet. You're paired with “<this Mac's name>”, but it shares no agent with you now.", "Was the link made on its sharing screen? If not, ask its owner for one from there, or how they share." and "If it was, ask its owner to choose what to share with you." "New task" stays off. In A's "Devices" the row for this Mac says "Shares no agent with you now". Write down what each screen said. | ☐ | ☐ | m71 |
| 72 | **The right way.** Here press "Share an agent from this computer", then "Pair someone". Read the line under "Send this link to the other person". Send the link to A, open it on A the same way as in step 71, compare the words, press "They match" here and "They match…" on A (say yes to its system question), then pick a choice, "Share" and "Issue grant" as in the steps before. | "They open it in Batonly on their computer with Pair a device, then I have a link. This is the pairing that lets their computer use an agent from this one. The link works once, and only while this window is open." On A the buttons are named exactly that: "Pair a device", then "I have a link". | ☐ | ☐ | m72 |
| 73 | On A, open "Devices", then look at the main window. Send a small task. | Two devices with this Mac's name, told apart: one says "Shares 1 agent with you" (or the number you shared), the other "Shares no agent with you now", and both say that another paired device uses the same name. The "No agent is shared with you yet" lines are gone and "New task" works. The task is **Done**. Afterwards A may remove the device that shares none. | ☐ | ☐ | m73 |

**Evidence.** As above: one line for each step, with the words you saw if they differ.
