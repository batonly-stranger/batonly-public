# C56: the Linux list (about 40 minutes, two sessions)

Issue #1457 (C56). A short list that stands beside the Mac and Windows packs. For Tess on Ubuntu with Batonly, OpenClaw working, and a friend in a browser (the friend pack's first steps).

**Which session this list is for.** Ubuntu's default session is **Wayland**, where the icon, the notices and the dock behave differently from **X11**. Tess's pass of 13 Dec was on X11 only. Run the list **twice**, once logged in to "Ubuntu" (Wayland) and once to "Ubuntu on Xorg" (X11), and write the session on the evidence sheet. Find it with `echo $XDG_SESSION_TYPE` (the helper may do this) or in Settings, About. A step that behaves differently on the two writes both results.

**Words.** Every sentence in quotation marks is quoted from the code. Words outside the quotes are for testers. In the examples "Maya" is the friend's typed name. If a sentence you see is not the one here, write what you see.

## Check before you start: what is not built yet

| Mark | What is missing |
| --- | --- |
| **[after #1459]** | C58: "How to set it up" is the Linux guide. Today it opens nothing (the guide's screen is empty by design until C58). |
| **[after #1453]** | C52: one sharing switch, the sentence in "Turn sharing off?", sharing off staying off after sign-in as one switch, "Remove everyone's access". |
| **[after #1348]** | The sharing icon while the app is closed on Linux (today the closed-app icon is Windows only). |
| **[after #1445, part 3b]** | C44 part 3b: setup in the sharing window. |
| **[after #1468]** | C67: the friend's page joined to the engine, for every step that needs a friend's card. |

Merged and in this list: C44 part 1 and part 3a (#1445), C72 (#1571), C71 (#1534; the notice's removal on Linux uses the notification plugin's `remove_active`).

## What the helper prepares

- Ubuntu 24.04 or later, on a real machine (not a container), with a graphical login. OpenClaw 2026.11.x, working, with a fresh `openclaw onboard` (so it holds the setup settings that step L5 removes: `tools.profile`, a codex entry and, after a non-interactive onboard, `skills.install`). Hermes is not needed.
- The Batonly app for Linux, and the **terminal** (the one place the Linux owner sets sharing up for now; Sam: "Terminal for now, said in one plain line").
- The system's notification service running (GNOME's by default). The helper writes down the desktop and its version.

## Checks (same as the packs')

| Code | Check |
| --- | --- |
| K1 | No device code is shown to a person. |
| K4 | No letter stands for a person on any screen, slip or notification. |
| K7 | The icon's menu offers the right switch in each state. |
| N1 | No notice is sent while the window is in front. |
| N2 | A notice leaves the system's list when its card is answered. |
| N3 | Nothing at the icon outlives the card. |
| N4 | A click on the notice in the list opens "In your hand", with the window closed to the icon and with it minimised. |

## The list

| Step | Do this | You should see, and where | Presses | X11 | Wayland | Screenshot |
| --- | --- | --- | --- | --- | --- | --- |
| L1 | Open Batonly. Press "My agent" in the list at the side. | On Linux, with no sharing set up: "Sharing is off. To turn it on, use a terminal." and a link "How to set it up" (C52's switch, Linux's). **That one line and its link stand in place of the sharing screen**; no button turns sharing on. There is no "Share an agent from this computer" button and no setup screen. Run K1, K4. | 1 | ☐ | ☐ | l01 |
| L2 | Press "How to set it up". | **[after #1459]** The guide opens inline. Today it opens nothing; write "nothing opened". | 1 | ☐ | ☐ | l02 |
| L3 **(helper step, in a terminal)** | In a terminal run `batonly connector doctor`. | The checks are listed as ordinary lines. If OpenClaw has the setup settings from its own onboarding, the line names the terminal step `batonly connector remove-openclaw-settings` in its fix. | 0 | ☐ | ☐ | l03 |
| L4 **(helper step, in a terminal)** | Run `batonly connector remove-openclaw-settings` and answer **n**. | The names of the settings, then the question "Remove these OpenClaw settings?" (or "Remove this OpenClaw setting?" for one), with "While you share, your own OpenClaw agents lose the optional tools that plugins add. Batonly puts them back when you stop. Batonly keeps a copy of your OpenClaw settings first." (when `tools.profile` is not among them: "It is left over from OpenClaw's setup, and nothing you use changes. Batonly keeps a copy of your OpenClaw settings first." for one setting, "They are left over from OpenClaw's setup, and nothing you use changes. Batonly keeps a copy of your OpenClaw settings first." for more). It asks **once** (y/N). With **n** nothing changes. | 1 | ☐ | ☐ | l04 |
| L5 **(helper step, in a terminal)** | Run it again and answer **y**. | The settings are removed, and the terminal names the copy it kept. `batonly connector config list` lists the copy. `batonly connector doctor` passes the line. Nothing else of OpenClaw changed. | 1 | ☐ | ☐ | l05 |
| L6 | **A second run with something else refused**, or with Codex installed (the helper sets it up). | It removes nothing and asks nothing. With Codex installed: "This OpenClaw has Codex installed, and Batonly can't keep Codex away from a shared agent. Uninstall Codex in OpenClaw, or share from a separate OpenClaw, then check again. Batonly hasn't changed anything." | 0 | ☐ | ☐ | l06 |
| L7 | Set sharing up in the terminal as the guide says (the helper). Open "My agent". | With sharing on: "No cards right now. When a friend passes one, it shows here." and "What your agent offers". Press it; "What should your agent offer?" opens with the switches. Run K1, K4. | 2 | ☐ | ☐ | l07 |
| L8 | **The notice checks.** Have a friend pass a card with "Ask me before each task" on. First with the Batonly window **in front** (click into it): N1. | No system notice is sent. | 0 | ☐ | ☐ | l08 |
| L9 | Move the window out of the way: **minimise** it, then pass another card. | A notice appears in the system's list. Dee's words (accepted by Sam, 13 Dec; not in the code on the tip, so this step **fails** on a build that still says "A task waits for your approval" or shows a "Device …" code, and the failure is the finding). **One card:** the title "Maya passed you a card" (a typed name), "An iPhone passed you a card" (only a kind of device), "A friend passed you a card" (neither); the body is the card's name and nothing else, for example "Trip planner", never the friend's words (a notice can show on a locked screen) and never a device code. **Several cards:** the title "3 cards are in your hand" (the real number; for two, "2 cards are in your hand") and the body "Open Batonly to answer them." Write exactly what you see. Write the session. | 0 | ☐ | ☐ | l09 |
| L10 | Answer the card in the app (press "Open", then "Pass to my agent"). Look at the system's list. | N2: the notice leaves the list. **[Wayland]** write if it stays; some shells keep a notice the app asked to close. | 3 | ☐ | ☐ | l10 |
| L11 | Pass another card. Close the window to the icon (the X; if the app has an icon in the panel). Click the notice. | N4: Batonly opens on the card (the card's own box "Maya passed you a card" for one card, which is Dee's rule; for several cards, "3 cards are in your hand", the main window on "In your hand"). On Wayland the window may not come to the front when it was in the background: write if it did. | 1 | ☐ | ☐ | l11 |
| L12 | Same with the window **minimised**. | The window comes forward on the card. | 1 | ☐ | ☐ | l12 |
| L13 | **The icon.** Look for the Batonly icon in the panel. The helper says whether this desktop shows panel icons at all. | N3: while a card waits, the tooltip reads "Batonly: 1 task needs you" with "Sharing is on" under it; after the card is answered "Batonly" and nothing else of the card. **Wayland**: some desktops show no icon at all; write that. | 0 | ☐ | ☐ | l13 |
| L14 | **The icon's menu in each state** (K7). Open its menu with sharing on, starting, off, not running (the helper), and with the status unreadable (the helper). | The first line is the summary, not clickable ("Nothing needs you right now", "1 task waits for your approval"); then "Open Batonly"; "Review approvals…" while something waits; task lines; then the state line, not clickable, and at most one item under it (C52): "Sharing is on" with "Turn sharing off" (one press, no question; also when it needs a restart); "Sharing is starting" with nothing; "Sharing isn't working" with "See why…" (not running, and cannot tell); "Sharing is off" with **nothing**: on Linux sharing is turned on in a terminal. "Quit Batonly" last. Write what each state offers. | 6 | ☐ | ☐ | l14 |
| L15 | **The dock.** On X11 and Wayland, while a card waits, look at the dock (the Ubuntu dock). | Write whether a count or a badge shows and whether it is gone after the card is answered (N3). | 0 | ☐ | ☐ | l15 |
| L16 | **[after #1453]** With sharing on (set up in a terminal), open Settings, "Sharing", and press "Turn sharing off". Press "the guide" in the question, then "Cancel". Open it again and press "Turn off". | Settings, "Sharing" has only the switch: "Sharing is on.", "Turning it off keeps everything set up. Cards that are with your agent stop." and "Turn sharing off". The question: "Turn sharing off?", "To turn it on again, use a terminal; the guide says how." ("the guide" opens the guide), "Turn off" and "Cancel". Cancel changes nothing. After "Turn off": "Sharing is off. To turn it on, use a terminal." with "How to set it up", and no button. | 4 | ☐ | ☐ | l16 |
| L17 | **[after #1453]** Turn sharing off. Log out and log in again. Do not open Batonly. Have a friend pass a card. | Sharing stays **off** after the sign-in: the card does not go; the friend's page says "Sam's agent is off right now. The card goes over by itself when it is back on." **[after #1468]** for the friend's page. | 1 | ☐ | ☐ | l17 |
| L18 | **[after #1348]** Quit Batonly and look for the sharing icon of the closed app while sharing is on. | The icon says so, with its menu "Sharing is on", "Turn sharing off" and "Open Batonly" (C52). | 0 | ☐ | ☐ | l18 |
| L19 | **The friend's side from Linux.** A friend opens the link; the owner's name shows (the name from "Friends see you as"). | See the friend pack. Write if the name shows as typed, and the shortened name over 30 characters. | 0 | ☐ | ☐ | l19 |
| L20 **(helper step, in a terminal; run it first, before L3)** | **[after #1459]** On a Linux computer with an empty home (no `~/.config/batonly-provider` folder), open the guide's part "Save your AI key in a file" and type its first line exactly as shown (`mkdir -p ~/.config/batonly-provider && chmod 700 ~/.config/batonly-provider && (umask 077 && touch ~/.config/batonly-provider/model-key) && chmod 600 ~/.config/batonly-provider/model-key`). Then run `ls -ld ~/.config/batonly-provider` and `ls -l ~/.config/batonly-provider/model-key`. | The line prints nothing and does not fail. Then type a word into the file and run the line a second time: the word is still there, and the mode is still `-rw-------`. The folder shows `drwx------` and the file `-rw-------` with size 0 (after the first run, before the word). Today the line has been run on a Mac only. If it prints an error, write it word for word. | 0 | ☐ | ☐ | l20 |

## Evidence

Fill in [c56-evidence-template.md](c56-evidence-template.md) with the session in the "System" row. One sheet per session.
