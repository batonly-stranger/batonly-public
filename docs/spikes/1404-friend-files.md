# Check C3 (#1404): can a friend's photo or PDF reach the agent safely?

Phase 2D, "Pass a card". Read on 14 Dec 2026 (CST) in the pinned sources, **OpenClaw 2026.11.3** (npm package) and **Hermes `b5f15a6`** (`scripts/contract/versions.env`), and in Batonly's connector and gate on `feature/phase2d-pass-a-card` (`b69ced83`). Proof code: [`spikes/1404-friend-files/`](../../spikes/1404-friend-files/), not part of any shipped program. No model was called and nothing was installed.

Words used here: the **owner** shares the agent (B in the builders' guide), the **friend** passes a card (A). The **gate** is Batonly's model proxy (`crates/batonly-proxy`). In this phase a Hermes agent always uses it, and so does every OpenClaw copy. The first friend on a plain OpenClaw agent does not: that agent uses the owner's own OpenClaw login (plan, section 3, facts 4, 5 and 8).

## Answer

- **PDFs: yes, safely, if the text is taken out in the friend's browser.** The owner's computer then gets plain text, as it does today, and trusts nothing new. A PDF parser on the owner's computer is possible only as a separate, confined helper program, and it costs much more. Neither agent program can read a PDF under the lockdown.
- **Photos: yes, but only through the gate.** Neither agent program passes a friend's picture to its model over the channel Batonly uses. The gate can add the picture to the model call itself. Nothing on the owner's computer then opens the picture: the model's provider does. That covers Hermes and OpenClaw copies, with a model that takes pictures. It does not cover the first friend on a plain OpenClaw agent. "Through the gate" is not "kept by nobody": when the owner pays, the provider keeps the picture under the owner's OpenRouter settings, and the owner sees only a marker, not the picture (both under [Photos](#photos)).
- **This phase stays text only**, as Sam decided on 12 Dec. Photos and PDFs would each be a separate issue: about **3 days** for PDFs and about **5 days** for photos. Details are under [Recommendation for N22](#recommendation-for-n22).

## What reaches the agent today

From the connector's file handling (`runtime/files.rs`; builders' guide, "How files reach the runtime"):

- Only UTF-8 text files are accepted. A photo, a PDF or any other binary file fails the task before the agent program sees it.
- **When the owner pays**, a file has to fit in the friend's one message. With OpenClaw that is 63 KiB, with Hermes 16 KiB. Anything larger needs the setting `[files] mode1_file_turns`, which spends the owner's AI account. On a plain OpenClaw agent there is no spending limit at all. The app never turns that setting on (C25).

What the two agent programs do with a file sent to them (checked again in the pinned sources, with proof):

| | OpenClaw 2026.11.3 | Hermes `b5f15a6` |
| --- | --- | --- |
| A file or picture sent over A2A | Dropped. `extractA2aMessageText` keeps only text and data parts and passes on text alone | Becomes a one-line note: `[file: photo.png] 96 bytes base64-encoded (image/png)`. The adapter's `MessageEvent` is text only, with no `media_urls`. Proof: `hermes_a2a_parts.py` |
| Its own PDF reading | The `pdf` tool, which the lockdown denies by name | Tells the model to take the text out "with the terminal tool or the ocr-and-documents skill". Both are off in the lockdown |
| Its own picture reading | The `view_image` tool, which the lockdown denies. Also: a picture whose **file path is written in the message** is loaded and given to the model, if the model takes pictures and the file is inside OpenClaw's media folders or the agent's workspace. Proof, `openclaw_prompt_images.mjs` (below): the workspace case, and a path outside every allowed folder refused. Read from the code, not run: which media folders are allowed (`getAgentScopedMediaLocalRoots`) and how OpenClaw names files in them (`saveMediaBuffer`) | The `vision` toolset, which is off. Hermes's own scan of text for picture paths runs only in its command line (`cli_single_query.py`), not in the gateway the connector uses |

## PDFs and other documents: where the text could be taken out

| Where | What that code is trusted with | Cost | Verdict |
| --- | --- | --- | --- |
| **The friend's browser** (the friend's page) | The friend's own file, nothing of the owner's. A broken or hostile PDF from somewhere else could attack the friend's page and so the friend's key (N8). This is closed by running the reader in a **sandboxed frame with no origin of its own** (`<iframe sandbox="allow-scripts">`, without `allow-same-origin`). There it cannot reach the page's storage or the key, and it hands back only text. pdf.js with `isEvalSupported: false` and the page's strict content policy (CVE-2024-4367 was code run through that path). The owner's side gets UTF-8 text and checks it as today. A friend who changes the page can already send any text, so nothing is lost | **3 days**: pdf.js pinned and built with the page (N7 must allow this one piece of outside code, reviewed and pinned), the sandboxed frame, scanned PDFs with no text refused in one sentence, page count before upload, tests. Word files: **+1 day** (a zip and XML reader in the same frame) | **Recommended** |
| **A separate helper on the owner's computer** | A parser for strangers' files, run on the owner's computer. It must never be the connector, which holds the keys. It must be its own program, confined by each system (macOS sandbox profile, a Windows restricted token or AppContainer, Linux Landlock with seccomp), with no network, no files beyond what it is handed, and time and memory limits. It must also be signed and checked like the connector | **About 8 days** across three systems, with its own security review and fuzzing. It also adds a third program the owner trusts | Not recommended. It costs more than twice as much to protect the owner from a risk the browser route does not create |
| **The agent program** | Its own tools (OpenClaw `pdf`, Hermes terminal or skill). They run on the owner's computer with the owner's rights, and RT-1 denies them | No cost on our side. It would mean undoing the lockdown | **No** |
| **The model's provider, through the gate** | The gate adds the PDF to the model call as a file, for models that read PDFs themselves. Nothing on the owner's computer opens it. OpenRouter's own PDF reader is a plugin, and the gate refuses plugins: they run outside the zero-retention routing (`privacy.rs`) | About 1 day on top of photos (the same mechanism). Each page costs roughly as much as a picture on every model call | Possible later, through the gate only. Not needed if the browser route is built |

## Photos

**Through the agent programs: no.**
- Hermes: no route. Its A2A channel turns a picture into a line of text (above).
- OpenClaw: there is a route, but it should not be used. The connector would write the picture into the shared agent's workspace and put its path in the message. The proof shows OpenClaw then loads it for a model that takes pictures, and ignores a path outside its folders. But:
  - OpenClaw opens the friend's picture itself, with its image tools, which call the system's image programs. Those run with the owner's rights, in the process that holds the owner's OpenClaw login, outside anything Batonly locks down.
  - The behaviour is undocumented and can change in any release.
  - A plain shared agent's workspace serves friend after friend.
  
  Under Sam's rule of 13 Dec we do not build on or chase OpenClaw's own behaviour. This route goes on the skipped list.

**Through the gate: yes, for Hermes and OpenClaw copies.**
- How: the connector keeps the picture for its card and puts a marker in the friend's message, with a random 128-bit name, for example `[Batonly photo 3f9c…: photo.jpg]`. The gate keeps a table of the pictures for each copy. When a model call from that copy has a marker in a user message, the gate adds the picture there as an image part. The agent program only ever sees the marker. Every later call in that conversation carries the marker again, so "Ask for a change" sees the same picture. Once the file is deleted (N22), the marker stays only as text.
- What that code is trusted with: the gate holds the owner's OpenRouter key. It does **not** open the picture. It checks the size and the first bytes (JPEG, PNG or WebP) and copies the bytes in as base64. The provider decodes the picture. The new risk is the marker lookup in a process that holds a key. It is a table lookup scoped to one copy and needs its own tests, not a parser.
- Where the picture is kept, by who pays (S1, Randy): the gate forces zero retention only in Mode 2, where the friend pays (`route_provider`, then `force_privacy`: `provider.zdr: true`, `data_collection: "deny"`). When the owner pays (Mode 1, every card in this phase), the gate at most caps the price (`cap_provider_price` when a spending limit holds, nothing otherwise; `crates/batonly-proxy/src/session.rs`) and keeps the routing the owner's agent asked for. So a friend's photo reaches the model's provider under **the owner's own OpenRouter retention settings** (input and output logging, broadcast), not under zero retention. The note and the friend's screen must not say or suggest that a photo is kept by nobody. Either the photo issue forces zero retention for calls that carry a photo, or the screen says where the photo goes.
- What the owner and the friend agree to (S2, Randy): with "Ask me before each task" the owner's decide view shows the friend's text, and that holds only the marker (`[Batonly photo 3f9c…: photo.jpg]`), not the picture. So the owner's yes covers the marker, not the image the provider will see. The friend is not told today that the photo goes to the owner's model provider. The photo issue must do both: show the owner the picture itself (or say plainly that a photo is attached and unseen) before the yes, and tell the friend once, before choosing a photo, that it goes to the owner's AI provider.
- Which models: only those that take pictures. OpenRouter's model list says which, and the gate already reads that list for prices. With a text-only model the friend is told, before choosing, that this agent can't read photos.
- Limits: the friend's page shrinks the picture to at most 1,568 pixels on the long side, as JPEG, before upload (a convenience, not a guard). The gate refuses anything over 5 MB, the strictest provider limit we know of (Anthropic). Each picture adds roughly 1,000 to 1,600 input tokens to **every** model call of that card, by the providers' published formulas: about half a US cent a call on a 3 USD per million model. The gate's cost reservation must count the pictures, so the per-card limit still holds.
- Not covered: the first friend on a plain OpenClaw agent, which has no gate. Hermes's context compression can summarise the marker away in a very long conversation, and the picture then drops out of later versions.
- Cost: **about 5 days**. That covers the connector keeping the picture per card and deleting it, the marker, the gate's injection with its cost reservation and model check, the upload and shrinking in the friend's page, and contract tests on both agent programs with the fake model recording what the gate sends.

## Sizes, and what a larger file costs the owner

Arithmetic in `file_cost.py`. A page is taken as 3,000 bytes of plain English (500 words), and a token as 4 bytes. A page in Chinese or Japanese takes fewer bytes, so the page counts err low for them.

**The largest file that works when the owner pays**, without the setting that spends the owner's account:

| Agent program | Limit | About |
| --- | --- | --- |
| OpenClaw | 63 KiB | **20 pages** |
| Hermes | 16 KiB | **5 pages** |

**A larger one**, only with `[files] mode1_file_turns` on (the app never turns it on). The file goes in pieces, each a model call over everything so far, so the cost grows with the square of the size. Every later message in that card carries the whole file again. List prices, no prompt caching:

| Size | OpenClaw: first message / each later one | Hermes: first / each later | At 3 USD per million tokens (OpenClaw) |
| --- | --- | --- | --- |
| 256 KiB (about 85 pages) | 0.32M / 66k tokens | 0.29M / 66k | about 0.95 USD, then 0.20 USD a message |
| 512 KiB (about 170 pages) | 0.86M / 131k | 0.65M / 131k | about 2.60 USD, then 0.40 USD |
| 1 MiB (about 350 pages, the most the connector takes) | 2.7M / 262k | 1.75M / 262k | about 8 USD, then 0.80 USD. Too large for a 200k-token model in any case |

On a cheap model (0.30 USD per million) each figure is a tenth. On a plain shared OpenClaw agent nothing limits it. On Hermes the gate's per-card limit stops it.

## Recommendation for N22

1. **This phase: text documents only**, as decided. Words under "Friends can add a file": "A text document, used for this card only" (Dee). Before choosing: "Text files only for now, up to about N pages." The page works out N from the byte limit the card already advertises, at 3,000 bytes a page, rounded down to a multiple of 5. Today that gives **20 pages with OpenClaw and 5 with Hermes**. If one fixed number is wanted everywhere, it is **5**.
2. **PDFs next, as a new issue: about 3 days** (Word files +1). Text is taken out in the friend's browser, in a sandboxed frame with no origin of its own. Nothing changes on the owner's side. Scanned PDFs with no text are refused in one sentence. The same page limits apply to the text taken out.
3. **Photos next, as a new issue: about 5 days**, through the gate only (Hermes, OpenClaw copies), with a model that takes pictures. Elsewhere the page says before the friend chooses: "Sam's agent can't read photos yet. Choose a text file."
4. **Not recommended**: a parser on the owner's computer (about 8 days, a new trusted program), and any route through the agent programs' own file or picture handling.
5. **Optional, for C64 to weigh**: Hermes's 16 KiB is the old limit from before a Hermes owner always had the gate. With the per-card cost limit in place it could be raised to OpenClaw's 63 KiB (about 20 pages on both), for about half a day of work. It is not needed for this phase.

## Found on the way: OpenClaw loads pictures named in a friend's text

This affects today's shared agent, not only this check. When the owner's OpenClaw model takes pictures, a path to a picture written in the friend's message is loaded and shown to the model. This is not a tool, so the lockdown's denial of `view_image` does not cover it (RT-3). Where it can reach:
- OpenClaw allows only its own media folders and the agent's workspace. Proved by the script: a workspace picture loads and a path outside every allowed folder is refused. Read from the code, not run: the list of media folders (`getAgentScopedMediaLocalRoots`).
- The shared agent's workspace is the connector's and holds no pictures of the owner's.
- OpenClaw's media folders can hold pictures from the owner's other channels. OpenClaw names those files with a random UUID (read from the code: `saveMediaBuffer`), and the shared agent has no tool to list a folder, so a friend would have to guess a 122-bit name.

So the reach is small. Randy's ruling (through Steerer, 14 Dec) splits it in two:

1. **OpenClaw's part: skipped, with one row and one line.** OpenClaw loading a picture whose path a message names is OpenClaw's own behaviour. No patch and no version move. The skipped-list row for C64's note:

   | What | Program and version | Cause | What Batonly does |
   | --- | --- | --- | --- |
   | A picture whose file path is written in a friend's message is loaded and shown to the model, when the owner's model takes pictures | OpenClaw 2026.11.3 (the pinned version) | OpenClaw's prompt-image loading (`detectAndLoadPromptImages`), which runs on every turn and is not a tool, so the lockdown's tool denials do not cover it. Its reach is OpenClaw's own media folders (file names random) and the agent's workspace | Nothing in OpenClaw. A contract stage fails if a later release widens the folders it allows. The owner is told in one line |

   The one plain line the owner sees, among the things sharing does not cover (OpenClaw only): "With OpenClaw, a friend who knows the exact name of a picture in OpenClaw's own folders could have your agent look at it."
2. **The workspace part is ours.** Batonly owns the shared agent's workspace (`batonly-shared/<id>`). If a friend's file were ever written there, a later friend's message could name it and OpenClaw would show it to the model. On a plain shared agent that folder serves friend after friend, so this would be Batonly's own cross-friend exposure. **The note decides it, not the builder: a friend's file never lands in a workspace the shared agent reads by name.** The text-only phase already keeps to this: text goes inline in the message. PDF text is taken out in the friend's browser and also travels as text, and a photo would stay in the gate's per-copy table.
3. **No switch-off is needed on develop today.** Phase 2C puts no friend files in that folder. This isolation is a precondition for the first friend file: the issue that brings it (C25) must show, with a test, that nothing of the friend's is written under `batonly-shared/`.

Hermes's gateway does not do this.

## Rerunning the proof

```sh
# OpenClaw: a picture named in the text, inside and outside the workspace.
# Use an empty state folder and HOME so nothing of yours is read or written.
S=$(mktemp -d); mkdir -p "$S/state" "$S/run"
OPENCLAW_STATE_DIR="$S/state" HOME="$S" node spikes/1404-friend-files/openclaw_prompt_images.mjs <openclaw package dir> "$S/run"

# Hermes: what the A2A channel passes on from a message with a picture
# (run with a Python that has Hermes's dependencies, e.g. its venv).
python -I spikes/1404-friend-files/hermes_a2a_parts.py <hermes checkout at b5f15a6>

# Pages and cost.
python3 -I spikes/1404-friend-files/file_cost.py
```

Output on 14 Dec 2026 (OpenClaw 2026.11.3 under Node 25; Hermes `b5f15a6` in its own venv):

```
references found in the text: [ './friend-photo.png', '<scratch>/elsewhere/owner-photo.png' ]
Native image: failed to load <scratch>/elsewhere/owner-photo.png: Local media path is not under an allowed directory
vision model, workspaceOnly=true: 1 image(s) given to the model, loaded=1, skipped=1
vision model, workspaceOnly=false: 1 image(s) given to the model, loaded=1, skipped=1
text-only model, workspaceOnly=true: 0 image(s) given to the model, loaded=0, skipped=0
text-only model, workspaceOnly=false: 0 image(s) given to the model, loaded=0, skipped=0

Hermes b5f15a6d: text the agent gets:
What is in this photo?
[file: photo.png] 96 bytes base64-encoded (image/png)
[file: photo2.png] https://example.invalid/photo.png (image/png)
```
