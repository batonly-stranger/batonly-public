# C102: the owner switches that were only in the app, in a terminal (#1822)

Phase 2D. Sam decided that sharing on Linux is terminal-only in Phase 2D, so a Linux owner needs a terminal way to every owner switch. Item 1 ("Friends can add a file", PR 1826) came first. This note is items 3 to 5 of the issue's list and item 4: six commands, Dee's words of 17 Dec for each, word for word, and her guide lines.

## The list (the issue's item 3)

Every owner switch that was only in the app, and its terminal command:

| Switch | Command |
| --- | --- |
| "Always check new people with six words" | `batonly invite six-words [on\|off]` (this PR) |
| "Friends can add a file" | `batonly connector skills files` (PR 1826) |
| "Remove everyone's access" | `batonly grant revoke --all` (this PR) |
| "Something else" | `batonly connector skills something-else` |
| Ask me before each task | `batonly connector skills ask` |
| Each card on or off | `batonly connector skills on\|off` |
| Lookups on or off | none: `[[agents]] lookups = true` by hand (not planned) |
| Notices (close, check again) | none (not planned) |
| The AI key for friends' cards | `batonly connector key [add [<file>]\|remove]` (this PR) |
| The card's sentence | `batonly connector skills sentence` (this PR) |
| The name for a person | `batonly pair name` (this PR, item 4) |
| The name friends see | `batonly invite name` |
| Web search | `batonly connector web-search [add [<file>]\|remove]` (this PR; debug builds only until web search is released) |

Already in the terminal before: remove one person (`pair remove`), end a device's access (`grant revoke`), pause and resume, sharing on and off (`connector service start|stop`), the own-device mark (`connector own`, `pair own`), erase the relay, OpenClaw's onboard settings, free tasks (`batonly starter`), the device key change, the six-word re-check (`pair verify`), set-aside messages.

## One way for the app and the terminal

Each command does only what its app switch does, through the same checks, so the two always agree:

- **Six words, remove everyone, the name for a person**: the app's own connector ops (`invite.six_words*`, `sharing.remove_all`, `peer.name`), on the queue.
- **Web search**: the app's own control socket ops (`websearch.state`, `websearch.key.set`, `websearch.key.remove`).
- **The card's sentence**: the app card's check moved into the connector (`cards::owner_sentence::to_save`, which `offer_card_sentence` calls now), then `card.sentence_set`'s check and function.
- **The AI key**: the app's save, status and removal moved into the connector (`friends_key`: shape, place, `can_take_key`, write and put back, remove), which `share_key_save`, `ai_key_status` and `ai_key_remove` call now. Only the OpenRouter check has two clients (the app's HTTP client, the connector's checked connection in the terminal); both read the status with `friends_key::accepts_of`.

## Keys

A key is never a command-line argument. It is read from a file under the starter key file's rules (a regular file, not a link, yours, readable by nobody else, one name, at most 4 KB; `starter_key::read_private`), or typed with the echo off. A file others can read, a link, someone else's, an empty or too large file: Dee's one line, `Batonly can't use <file>. Put only the key in a file that only you can read, then try again.`; a missing file: `There is no file at <file>.` The key itself typed where the file goes, and words after the file, are refused with Dee's lines, which never repeat them. The key is never printed, logged or shown. **Windows** makes no owner or mode check of the file (as for the starter key), and turns the console's echo off through `batonly_winpipe::console` (new; not run on a Windows computer in this PR). A Ctrl-C while the key is typed puts the echo back before the command ends (exit 130, no word): Unix reads a key press at a time with the terminal's own Ctrl-C handling off, so the Ctrl-C reaches the read; Windows restores the console mode from a control handler before the default one ends the process (#1899, Randy). A pty test proves the Unix side.

## Dee's decisions on the way (17 Dec)

- The card's sentence asks nothing, because the app asks nothing (F5): `Saved. Friends see: “<sentence>”`. Her guide line says so.
- Web search is left out of released builds while it is not released (F4), command and guide line.
- After a "no": `Nothing was changed.` (F6). A failure's details line is the app's `Batonly stopped at: <code>` (F7).
- `service status` starts with `Sharing is on.` or `Sharing is off.`; three `skills list` lines take the app's words, and "not set yet" reads as the app shows it.
- The guide's name step uses "Maya"; the C58 guide test that kept "Maya" out of the guide now leaves that one step out of its check.

## Open

- "Not set yet" could drop its bracket when no friend from before C13 is on the computer; the code can't tell that from the records it has, so the bracket always shows.
- `pair list` puts the typed name in front of the device's own name; Dee's "in front of the device ID" read that way.
