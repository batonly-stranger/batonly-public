# Phase 2D design and threat-model note, part two: cards, friends, files and lookups (C64)

Issue #1465 (C64), epic #1400, milestone "Phase 2D: Pass a card". Written 14 Dec 2026 by Bob's builder (worker bob-2d-c64-note-part2) for review by Randy with security. **Draft: nothing here is decided until this note has READY and SECURITY: READY.** Where a decision belongs to Sam or Dee, it is a question in [section 15](#15-questions-for-sam-and-dee), with a recommendation, and this note does not decide it.

Part one (C0, #1401) is [phase2d-note-part1.md](phase2d-note-part1.md): getting in, the link and the friend's page (N1 to N9, N12 to N16). This part settles N10 and N17 to N26, and checks each against the backend rule (N27, [section 13](#13-n27-the-backend-stays-minimal)). Where the two parts touch is [section 14](#14-where-part-one-and-part-two-touch).

The plan is `pass-a-card-phase-plan.md` (Petra, approved by Sam on 13 Dec); "fact 4" and the like are its section 3, "C16" and the like its issues. Code facts below were read on `develop` at `b69ced83`. OpenRouter facts were read from its public lists on 14 Dec 2026 (no key used). Nothing here was run on a real machine.

Each decision has the same four parts: **the choice**, **what is given up**, **what a reviewer checks**, and **skipped for an agent program** where OpenClaw's or Hermes's own behaviour may be in the way (Sam's rule of 13 Dec: we skip with a note, we do not chase).

## Contents

1. [Words used here](#1-words-used-here)
2. [N10: the guard without the questions](#2-n10-the-guard-without-the-questions)
3. [N17: several friends, copies, the AI key and the models](#3-n17-several-friends-copies-the-ai-key-and-the-models)
4. [N18: what a card is](#4-n18-what-a-card-is)
5. [N19: switching a skill on in the app](#5-n19-switching-a-skill-on-in-the-app)
6. [N20: the sentence with gaps](#6-n20-the-sentence-with-gaps)
7. [N21: online lookups](#7-n21-online-lookups)
8. [N22: a friend's file](#8-n22-a-friends-file)
9. [N23: versions and questions](#9-n23-versions-and-questions)
10. [N24: "Ask me before each task"](#10-n24-ask-me-before-each-task)
11. [N25: what each side can see](#11-n25-what-each-side-can-see)
12. [N26: telling a friend a card is back](#12-n26-telling-a-friend-a-card-is-back)
13. [N27: the backend stays minimal](#13-n27-the-backend-stays-minimal)
14. [Where part one and part two touch](#14-where-part-one-and-part-two-touch)
15. [Questions for Sam and Dee](#15-questions-for-sam-and-dee)
16. [Findings for the builders](#16-findings-for-the-builders)

## 1. Words used here

- **The owner** is the person who shares their agent (B in older documents). **A friend** is a person who passes cards to it (A). **The friend's page** is the browser page at batonly.ai/pair.
- **The shared agent** is the agent entry or profile Batonly writes for friends. **A copy** is one friend's own copy of it (`isolation = "per_requester"`, #425).
- **The gate** is Batonly's model proxy on the owner's computer. Calls that pass through it get a time limit, a turn limit and, for a model with a listed price, a cost limit.
- **The owner's key** is the OpenRouter key the owner gives Batonly in the key box (C16) or by signing in (C69).
- **A hacked page** is script that runs inside one of the app's own windows when it should not: an injection through text the window shows, or a bad dependency. It can call whatever app commands that window may call. It cannot do more than that window can.
- **A system question** is a question Batonly shows in a dialog the page cannot draw or answer (`confirm.rs`, AD-09). Today it guards pairing, re-verifying a device and approving a task.

## 2. N10: the guard without the questions

**What it has to answer.** Which operations never ask, which still do. How switching a skill on and copying a link reach zero questions without letting a hacked page share the agent. Where the six-word yes comes from. What a hacked page gains by saving an AI key or search key of its own choosing. "Pass to my agent" and "Decline", by name. If no safe way is found, this goes back to Sam before C47.

**Result: a safe way exists.** It rests on separating windows, not on asking. It is not "the page is trusted now": the guard moves from a question to the window that is allowed to make the call.

### 2.1 What the code does today

- The app has one window, `main`. Its only capability is to listen to the app's events (`capabilities/default.json`). It has no window, webview, file, shell or HTTP API, and its content policy allows scripts from the app only (`tauri.conf.json`).
- **Every app command can be called from any window.** `build.rs` declares no app manifest, so Tauri does not limit the app's own commands by window. With one window that did not matter. With three it does. C47 must add the manifest (finding F1).
- Three decisions ask a system question built in Rust from the backend's own state (`confirm.rs`): pairing, re-verifying, approving. A yes sooner than one second after the dialog opened counts as no. One system dialog at a time.
- The connector runs a closed list of commands only with `confirmed: true` (`CONFIRM_POLICY`, connector.md § Commands that need your yes). That stops a page that only passes IDs. It does not stop another program of the same user, and it does not claim to.

### 2.2 The choice: three windows, each with only the commands it needs

| Window | Shows | May call | Never shows |
| --- | --- | --- | --- |
| **`sharing`**: "What should your agent offer?", Settings, the AI key box, "Add web search" | The owner's own skills (name, one line), the switches, the owner's name, people by the names the owner typed and by kind of device | Everything that widens what friends get (list below) | Anything a friend wrote: no card text, no file name, no note, no question, no name or kind of device a browser said about itself |
| **`main`**: the owner's cards, sorted by whose hand each is in (C46), notices (C49) | Friends' cards, notes, pieces, file names | Reading, opening the decision box, and operations that only narrow (list below) | Nothing is hidden; this is the window the guard is for |
| **`decide`**: the box for one card (C47, Bob's expectation of 13 Dec) | One card, in Dee's words ([2.7](#27-the-decision-box-in-dees-words)): who passed it, its name, what they wrote, "Added file: <name>" when there is one, and the [hidden-text sentence](#27-the-decision-box-in-dees-words) when there is hidden text, all as plain text | One command, `decide_open_card(yes or no)`, with no card argument: the card is the one Rust opened the box for | Links, pictures, formatted text |

How each piece holds:

1. **The window decides, not the page.** Each window gets a capability file naming exactly its commands, and each command that widens access also checks the calling window's label itself (`webview.label()`), so a mistake in one does not open it. A test calls every widening command from `main` and from `decide` and expects a refusal (C47's last acceptance line).
2. **Only Rust makes windows.** No window has a window or webview API, so a hacked `main` cannot open `sharing`, navigate it, or run script in it. It cannot emit events either (listen only). The `sharing` window is opened by Rust when the owner chooses it from the tray or the app menu, or from a button in `main` that only asks Rust to open it.
3. **The page passes names, never values.** "Copy invite link": Rust makes the link and puts it on the clipboard; the page never receives the link (a hacked page could otherwise send it away and let a stranger in). "Switch on": the page passes the skill's name; Rust reads, checks and pins the file. The sign-in (C69): the page passes nothing; Rust builds the sign-in address, runs the listener and trades the code.
4. **`sharing` shows no friend text.** That is what makes zero questions safe there: the text that could carry an injection never reaches the window that can widen access. Kinds of device are mapped in Rust to a fixed list ("An iPhone", "A Mac", ...) and only the list's words reach any window. Skill names and lines come from the owner's own files; they are shown as text only (part of the residual risk, PD-10).
5. **The box shows a friend's text, and can decide only that friend's card.** If text in the box ever ran as script, it could press yes or no on the one card that brought it, which is that friend's own card. It cannot reach another card, a switch, a link or a key. A press within one second of the box opening is ignored, neither yes nor no (2.7).
6. **Events go to one window, never to all.** Today the app broadcasts its events (`app.emit`, for example in `approvals.rs` and `control_client.rs`), so an event that carries a friend's text would reach every window. Each event is sent to the window that needs it (`emit_to`), and `sharing` is sent none that carries friend text (finding F5).
7. **Separate storage.** Windows on one origin share web storage, IndexedDB and `BroadcastChannel`, so a hacked `main` could leave data that `sharing` later shows. `sharing` and `decide` each get their own origin (their own app address) or their own data folder, and read nothing that another window can write. New windows from a page (`window.open`, links with a target) are refused by Rust.
8. **The connector's yes flag.** The app adds `confirmed: true` only from the commands above, and the new widening operations join `CONFIRM_POLICY` (switching a skill on, creating an invite, saving the owner's key, turning lookups on, turning "Ask me before each task" off, turning the six-word check off).

### 2.3 The list: which operations ask and which do not

| Operation | Where | Asks? |
| --- | --- | --- |
| Switch a skill on; "Something else" on | `sharing` | No |
| "Can look things up online" on; "Friends can add a file" on | `sharing` | No |
| "Ask me before each task" **off**; six-word check **off** | `sharing` | No |
| Copy invite link | `sharing` (Rust writes the clipboard) | No |
| "Save and copy invite link" (pasted key); "Sign in with OpenRouter" | `sharing` | No. The sign-in's yes is given at OpenRouter, in the browser |
| "Add web search" (Tavily key) | `sharing` | No |
| "Add name", "Change" the owner's name | `sharing` | No |
| Switch a skill off; lookups off; files off; "Ask me before each task" on; six-word check on | any window | No (narrows) |
| "Remove" a person; "Remove everyone's access"; stop sharing | any window | No (narrows) |
| Take the AI key or the search key out | `sharing` | No. Not counted as narrowing: with OpenClaw, taking the key out moves a friend back onto the owner's own login, where no cost limit holds |
| **"Pass to my agent"** | `decide` only | No further question: the press in the box is the yes |
| **"Decline"** | `decide` only | No further question. Kept in the box with "Pass to my agent", as Dee asked |
| Six-word check, owner's side: "Yes, the same" / "No, different" | `decide`-style box of its own, built from the backend's words | The box is the one question. Nothing on the page behind it, and no second "Pair with this device?" |
| Six-word check, friend's side (C40) | the friend's page | The friend's own page is the friend's own trust; asked once there |
| "Remove this OpenClaw setting?" (#1516, once per computer) | system question | Yes: it changes another program's settings |
| `relay erase`, `instance export` and the other terminal commands on today's list | terminal | As today |

**On the six words.** The yes comes from the box Rust builds from its own pairing state (as `confirm::pair_question` does today), never from the page. Each side is asked once: the owner in the box, the friend on the page.

### 2.4 Saving a key from a hacked page

- **What it would gain.** A key of the attacker's own is the worst case in this note. Every call of every friend's card would go to the attacker's OpenRouter account, which can log it whole: friends' cards and files, the owner's skill wording, the persona, the host hints in the prompt (RT-5). It would also pay, so nobody would notice. A Tavily key of the attacker's own would give them every search's words. (The Tavily key lives in the system's key store, C63; the OpenRouter key in the owner-only key file, N17.)
- **What stops it.** Only `sharing` may save a key (2.2). `sharing` shows no friend text. Rust writes the key file; the page never reads a key back (it is never shown again, C16). After a sign-in, nothing comes from the page at all.
- **What is left.** A page that is hacked in `sharing` itself, by something other than friend text (a bad dependency in the app's own code), can do this. So can another program of the same user, which can write the key file directly. Both are outside what the app can guard (PD-4).

### 2.5 What is given up

- One more window and a third capability file to keep right. Bob's day for the box in C47 is needed: the press in `main` is not safe, because `main` shows friends' text and would then hold the yes for every card.
- The decision box changes the owner's window that Sam approved. Dee has drawn it (2.7); it goes to Sam on her item before C47 builds it.
- Zero questions trades a second chance to read for speed. The owner can switch a skill on by mistake; switching it off is one press, in any window.

### 2.6 What a reviewer checks

- The app manifest exists, each window's capability names its commands, and the label test refuses every widening command from `main` and `decide`.
- No window has a window, webview or event-emit permission. Only Rust opens `sharing` and `decide`.
- Nothing a browser sent about itself, and nothing a friend wrote, reaches `sharing` (a test feeds a card with markup and a device with a made-up name, and searches `sharing`'s events). No event is broadcast to every window.
- `sharing` and `decide` share no web storage with `main`, and no page can open a window.
- The invite link never crosses to a page. The key never crosses back to a page.
- `decide_open_card` takes no card ID, decides only the card Rust holds, and ignores a press within one second of the box opening (it is neither "Pass to my agent" nor "Decline"). Closing the box decides nothing.
- `CONFIRM_POLICY` lists the new operations.

### 2.7 The decision box, in Dee's words

Dee drew the box on 14 Dec; it goes to Sam on her item. Window title: "Maya passed you a card". It holds:
- "From Maya" and the card's name;
- what Maya wrote, as plain text;
- "Added file: <name>", only when there is one;
- **the hidden-text sentence**, only when the card's text holds characters a person cannot see (C46): "This task has hidden text that you cannot see. Decline it unless you know why." What counts as hidden, and whether "Pass to my agent" stays pressable then, is the security review's (C54);
- "Pass to my agent" and "Decline";
- one small grey line: "If you don't answer within a day, the card goes back to Maya."

In the owner's window, the card in "In your hand" gets one button, "Open". "Open", the card itself and a click on the system's notice (C46, C71) all open the box. Closing the box decides nothing. Where the owner has no name for the friend, the words read "your friend" as usual.

Two points for C47 from Dee:
- **A press within one second of the box opening is ignored.** It does not count as "Decline". A stray click would otherwise decline a friend's card, where today's system question counts a too-fast yes as "no" (`confirm.rs`, `TooFast`).
- **The notice:** C46's line that a click on the notice opens "In your hand" becomes "opens the box for that card" when one card waits. With several waiting, it opens "In your hand".

**Skipped for an agent program:** none; this is all Batonly's own code.

## 3. N17: several friends, copies, the AI key and the models

**What it has to answer.** Copies or one friend per agent; where copies run; what "Remove" deletes; a friend who comes back with a new key; the two models; where the key is kept; the OpenRouter sign-in (C69); what a friend and the owner see when the key stops working. The memory-sharing switch is never turned on.

### 3.1 The choice

- **A copy for each friend** whenever the owner has given a key, on both agent programs. The memory-sharing switch (`[sharing] multiple_requesters`) is never written by the app, and the connector already refuses it together with copies.
- **OpenClaw, first friend, no key:** that friend uses the shared agent through the owner's own OpenClaw login (Sam, 13 Dec). Calls do not pass the gate: time limit only (fact 5). When the key is saved, sharing restarts and that friend moves to a copy (C16).
- **Hermes:** the key comes before the first friend (fact 8; Sam, 13 Dec). Every Hermes friend has a copy from the start.
- **Where copies run:** on the owner's computer, in the connector's data folder, as today (connector.md § A copy per requester). Nothing runs on a server of ours. Windows needs the refusal lifted (C17); until it is, Windows serves one friend at a time and says so (C17).
- **"Remove" deletes the copy at once**, with the friend's conversations and the text of their cards, as an unpair does today (#597, the purge at unpair). There is no "keep for later" step: a removed browser friend can only come back as a new device.
- **The first OpenClaw friend, who has no copy.** Today's erase at unpair covers only tasks linked to copies, so that friend's card and file text in the task store, and their sessions in the shared agent, would survive "Remove". C16 extends it: "Remove" erases that friend's cards from the task store and ends their sessions in the shared agent; the move to a copy (when a key is saved) does the same for their history on the shared agent. If OpenClaw's own session store cannot be cleaned for one person, that part is skipped with a note, and no screen says the history is removed for that friend.
- **A friend who comes back with a new key** (lost browser data, another browser) is a new device and gets a new, empty copy. Nothing of the old one is carried over. The old device's copy goes when its access ends. For browser devices the copy is purged when access ends, because a browser key that is gone never comes back. Today `retain_after_expiry_days` is one setting for the whole connector, so this is new work in C16, not a setting. When access ends is part one's N6 and N9.
- **The key** is kept in the connector's existing owner-only model-key file (`api_key_file` rules: a plain file, not a link, owned by the user, mode `0600`, at most 4096 bytes; on Windows the data folder's owner-only rules of #668). Rust in the app writes it; the connector reads it at start and only the gate holds it in memory. It is never in a settings file, never logged and never shown again. The request goes from the owner's computer straight to OpenRouter; the relay never carries it (C16).
- **Both kinds of key, one service:** a pasted key and a sign-in key are both OpenRouter keys and go to the same file. No other service is offered (C16).
- **When the key stops working:** what C16 already says (one slip for the friend, three notices for the owner, sorted by the reuse of today's sorter). This note adds nothing to it.

### 3.2 The two models (for Sam to decide, Q1)

The proposal must pass four tests: price, quality, offered where owners and friends live, and the company does not keep or train on what is sent, with OpenRouter's setting for that checked to work.

**Proposed:**

| | First: **Claude Haiku 5.5** (`anthropic/claude-haiku-5.5`) | Second: **DeepSeek V4.1 Flash** (`deepseek/deepseek-v4.1-flash`) |
| --- | --- | --- |
| Price on OpenRouter's list, 14 Dec | US$0.10 per million tokens in, US$0.50 out | US$0.14 in, US$0.42 out |
| A card, rough | about 1 to 2 US cents (see below) | about the same |
| Quality | Anthropic's small model, made for agent work; follows instructions such as the question marker well (C22) | Strong open-weight model, good at tool use |
| Endpoints that neither keep nor train on prompts (zero retention), at the list price, with tool calling | 2: Google Vertex and Amazon Bedrock. Neither is a "Safety Retention" endpoint | Many hosts (DeepInfra at the list price, and about 30 others), all hosts other than DeepSeek itself |
| Where it is offered | Anthropic's supported regions: Taiwan, Japan, Singapore, South Korea, the US, Canada, the UK, the EU and most others. **Not** mainland China, Hong Kong, Macau or Russia | An open-weight model served by hosts in the US and elsewhere; the model company's own regional limits do not apply to other hosts (OpenRouter's terms as read in secondary sources; to confirm in the legal read) |
| Its company, for the friend's terms | Anthropic, through Google or Amazon | The host OpenRouter picks among those with zero retention; DeepSeek never receives the text |

Why a second model from a different kind of source: the second is tried only when the first is refused at start (C16). The likeliest refusal is the owner's region; a second closed model from a US company would be refused for the same reason. An open-weight model on many hosts is the fallback that differs.

**The rough cost of a card,** as a check on "a few cents a card", not a measurement: an OpenClaw turn sends the agent's instructions and the conversation, about 15,000 to 25,000 tokens, and a card takes a few turns. Five calls of 20,000 tokens in and 1,000 out on Claude Haiku 5.5 is about US$0.01 in and US$0.0025 out. The builders' one small test before release (C16) decides the line. A page a lookup opens adds its text to every later turn.

**Other candidates looked at,** each failing one test: `openai/gpt-6-luna` (same price as Claude Haiku 5.5; its only zero-retention endpoint is Azure, and OpenAI has the same regional limits as Anthropic, so it is no better as a fallback); `google/gemma-4-31b-it` (open weights, cheap, many hosts; weaker at following the question marker and tool calls; a reasonable second if Sam prefers not to have DeepSeek's name in the friend's terms); `openai/gpt-4o-mini`, which the repo's tests use (its only endpoint that keeps nothing has no tool calling, so it fails today's lookup and OpenClaw checks).

**OpenRouter's setting works with both.** Batonly asks for it on each request with `provider.zdr: true` and `provider.data_collection: "deny"` (the Mode 2 proxy's `force_privacy`). OpenRouter then routes only to endpoints that neither keep nor train on prompts. On 14 Dec, `GET /api/v1/endpoints/zdr` (public, no key) lists, for both models, endpoints that are up, are not Safety Retention, are at or under the list price and accept tools: exactly what the proxy's own model check (`check_zero_retention`) asks for. **But the owner-paid path does not ask for it today** (finding F2): in Mode 1, `cap_provider_price` sets only `max_price` and the code says "no zero retention or provider order on B's own calls". C16 must add `force_privacy` to the owner-paid calls of friends' cards and run `check_zero_retention` on the chosen model at start, for OpenClaw copies and for Hermes. If neither model passes that check at start, Batonly serves one friend at a time (OpenClaw) or no friends (Hermes), with the owner's notice of C16.

`zdr: true` alone is not enough. It still allows OpenRouter's "Safety Retention" endpoints, where the provider may keep prompts for abuse checks, unless the account is set to "ZDR only", which no request field sets (`privacy.rs`). So for friends' cards the gate also names the providers it may use (`provider.only`): the strict endpoints the start check found, none of them Safety Retention. A call that went to the owner's own provider key at OpenRouter (BYOK, `is_byok: true`) is outside OpenRouter's routing; the gate already sees it and ends the session in that case (`end_on_byok`), and does so for friends' cards.

Two limits stay, both the owner's own choice on their own account: OpenRouter's own logging, if the owner switches it on, records friends' cards there; and OpenRouter screens all traffic for child abuse material and may keep what it flags. N25 already says the owner sees what friends send.

### 3.3 The spending limit on a sign-in key (for Sam to decide, Q2)

**Proposed: US$10,** the figure Dee's words already hold. At about 2 cents a card it is several hundred cards, which is months for most owners, and it is what a stranger on a leaked link can make the owner spend at most on that key, whatever else happens (no daily limit, Sam). It never resets (C69); the "Raise the limit" notice is the way on. A pasted key carries whatever limit the owner set at OpenRouter, or none: the box already tells the owner they can set one.

### 3.4 The sign-in with OpenRouter (C69): threat analysis

How it works (Bob confirmed both points on OpenRouter's page on 13 Dec, #1491): Rust picks a free port, starts a listener on the owner's computer, and opens `https://openrouter.ai/auth` with a return address on that port, a code challenge (PKCE, S256) and the limit in US dollars. The owner signs in and allows. OpenRouter sends the browser back to the listener with a one-time code. Rust sends the code with its own one-time secret (the code verifier) to OpenRouter and gets a key.

| Threat | What stops it | What is left |
| --- | --- | --- |
| Someone delivers a code from an account of their own, so the owner's friends run on an account the attacker reads (the worst case of 2.4) | A `state` value of 32 random bytes must match, and the code is traded with the verifier only Rust holds, so a code made for another challenge does not trade. **PKCE does not stop this by itself:** the challenge and `state` are in the sign-in address, so whoever can read that address (the browser's launch arguments, its history, an extension) can start their own sign-in with the same challenge and send its code to the listener. Batonly therefore: keeps the address out of its own logs; takes one answer and closes; and after the trade reads the new key's own record at OpenRouter and keeps it only if its label is "Batonly" and its limit is the one Batonly set, which an attacker would have to copy exactly | Reading the address needs a program of the same user or a browser extension; such a program can also write the key file directly (2.4). A web page cannot read the address |
| Another program reads the code (browser history, a listener on the same port) | The code alone is useless without the verifier, and it trades once | None |
| A web page in the owner's browser sends requests to the listener (DNS rebinding, a form) | The listener lives only while the owner signs in (5 minutes at most, or until cancelled), answers only `GET` on its one path, checks that the `Host` header is the loopback address and port it chose, and sends a fixed page with no script. A wrong `state` closes nothing and decides nothing | A page could make one wrong request during those minutes; it changes nothing |
| `localhost` resolves to `::1` and the listener is on `127.0.0.1` only (or the reverse), so the sign-in fails, or another program on the other address gets the code | Listen on the address the return address names. If OpenRouter accepts `http://127.0.0.1:<port>`, use that; if it needs `localhost`, listen on both loopback addresses on the same port, or fail closed | To be confirmed in C69 before building |
| A hacked page starts the sign-in | Only `sharing` may (N10). Even then the owner signs in to their own account at OpenRouter and sees the limit | None |
| The owner is shown a page called "localhost:" and a number and cannot tell it from a fake | Dee's sentence under the button says so. A fake would need the owner to have pressed the button first | Phishing that copies the whole flow is the owner's browser's matter |
| The key is logged or left on disk elsewhere | The key goes straight to the owner-only key file, is never shown, never logged; the code and verifier live in memory only | None |
| A public return address through a Batonly page, so OpenRouter shows "Batonly" | Not built (C69): it would pass the code through a server of ours and break the backend rule | Comes back to Sam only if the security review would allow it |

### 3.5 What is given up

- Each friend's copy costs disk (up to `max_instance_mb`, 1 GiB by default) and start time.
- The first OpenClaw friend's cards have no cost limit until a key is saved.
- A friend's history does not survive a new browser.
- Owners in mainland China, Hong Kong or Macau get the second model, and the friend's terms name a different company for them. If Sam does not want that, those owners get one friend at a time (OpenClaw) or none (Hermes).
- The owner-paid calls now refuse endpoints that keep text: a model that has none cannot be used for friends.

### 3.6 What a reviewer checks

- The app never writes `multiple_requesters`.
- "Remove" purges the copy and the card text at once; a test shows the copy's folder gone and the task store has no text of that friend.
- Owner-paid friend calls carry `zdr`, `data_collection: "deny"` and `provider.only` with the strict endpoints found at start, overriding the agent; a BYOK answer ends the session; the start check refuses a model without a usable endpoint (F2).
- "Remove" of the first OpenClaw friend erases their cards from the task store and ends their shared-agent sessions, or the skip is noted and no screen claims it.
- Both models have a listed price, so the cost limit holds; the price list unreadable means the card is refused (C16).
- The key file follows the existing file rules and is written only from `sharing`.
- The sign-in: `state` and PKCE checked; the new key's label and limit read back before it is kept; the sign-in address never logged; one answer; the `Host` check; timeout and cancel leave nothing listening; the test list in C69.

**Skipped for an agent program:** if C4 finds copies cannot be made to work with one agent program because of its own behaviour, that program serves one friend at a time (C17), with a line in the skipped list. If OpenClaw does not run on a real Windows computer (#1355), copies on Windows are shown with Hermes only.

## 4. N18: what a card is

**The choice.**
- A card is: the skill's name (a label the engine already has), its one line, **a sentence with gaps** that Batonly drafts and the owner can change (N20), and **"Friends can add a file"**, which is the card's own switch. "Can look things up online" is one switch for the whole agent (C2 found a tool is given to an agent, not to a task); a card shows it as a line, not as a switch of its own.
- The sentence and its gaps are kept on the owner's computer, in the connector's own store, beside the card list. They reach the friend's page in the card list the connector already sends (`card.update`), sealed like everything else on the relay.
- **The friend's page sends the card's name and the words for each gap, not finished text.** The connector builds the final words from the sentence it holds. It refuses a card that is switched off or unknown, a number of gaps that does not match, a gap over its limit, and a file when the card's switch is off (C18).
- Limits: each gap at most 500 characters; the whole card at most 4,000 characters; a note with "Ask for a change" at most 2,000; no control, bidirectional or zero-width characters (the same rule as the decline note today). "Something else", when on, is free text up to 4,000 characters.
- **A card is a label, not a wall,** written as an accepted risk (PD-1). The friend can write anything in a gap, and a friend who changes the page can send anything under a card's name, or use "Something else" if it is on. Every skill switched on is in front of the agent for every card (fact 2). What bounds a friend is not the card: it is that the agent has no tools (no files, no memory, no commands), only the lookup tool when lookups are on; the time limit; the cost limit where the gate is used; and each friend's own copy.

**What is given up.** Cards do not limit what a friend can ask; they only shape it. The connector building the words means the page cannot change the fixed part of the sentence, but the gaps are still free.

**What a reviewer checks.** The engine's refusals in C18 each have a test. The page cannot send finished text under a card's name (the connector ignores any such field). No screen says a friend can ask only for what the cards offer.

**Skipped for an agent program:** none.

## 5. N19: switching a skill on in the app

**The choice.**
- **Reading the owner's skills.** The connector lists the skill folders the agent program itself uses (OpenClaw's and Hermes's own skill roots), read only. It never writes there and reads nothing else: no settings, no `.env`, no `auth.json` (Batonly still never reads the owner's Hermes secrets, plan § 11 point 16). It follows no link, stays inside the skill root, reads at most 16 KiB of a `SKILL.md`, and refuses text the existing check refuses (control, zero-width, bidi, tag characters).
- **Which can be offered:** exactly today's rule (#427): one `SKILL.md`, a name and a one-line description, no other files. Others show "Needs tools on your computer. Can't be offered yet."
- **The owner's yes** is the press on the switch in `sharing` (N10). It replaces the terminal printout. The whole text is no longer printed before the yes; the owner is told once, on the sharing screen, in Dee's words: "Friends can get your agent to repeat what a skill says. Keep anything secret out of the skills you switch on." With lookups on, the first sentence becomes "Friends can get your agent to repeat what a skill says, and with lookups on, send it to a website." (N25). The terminal (C19's Linux line) keeps today's printout and yes.
- **Every skill starts off** (Sam, 12 Dec).
- **Pinned** as today: the switch copies the file into Batonly's own shared-skills folder and records its SHA-256. A source file that changes later is withdrawn: the row's switch goes off with "Changed since you switched it on. Switch it on again to offer the new version." (C19). The copy that friends' agent uses never changes by itself.
- **No card is cut off.** A change is applied at the next quiet moment, when no card is with that agent or copy (C19); until then the switch shows that it is waiting. The time limit bounds the wait.

**What is given up.** The owner no longer sees the whole skill before offering it. The engine reads a folder of another program, which it did not do before (only Batonly's own copy).

**What a reviewer checks.** No write to the program's folders (a test with a read-only folder). Links, files outside the root and over-size files are refused. The pin and the withdrawal work as #427 does. A hacked `main` cannot switch a skill on (N10's test).

**Skipped for an agent program:** if one program keeps its skills where they cannot be listed without reading its settings, switching from the app is skipped for that program with a note, and the terminal path stays.

## 6. N20: the sentence with gaps

**The choice.**
- **Drafted by rule, not by a model.** From the skill's name and one-line description only: a short sentence with one or two gaps, in a fixed pattern ("Use *Trip planner* for [what you need]."). The owner sees the result and can change any word and any gap (C20).
- **Not the owner's own model:** an OpenClaw owner on a personal subscription has no way for Batonly to call it; it would cost the owner, send the skill to a model company to make a label, and give a different draft each time. Not a model on a server of ours: that breaks the backend rule.
- **When the rule cannot make a good sentence** (a description too long, or empty), the card gets Dee's fallback: the card's own name and one gap, "Trip planner: [what you need]", and the owner is not stopped (C20). The card already shows which agent, so the sentence does not name it.
- Nothing of the skill's body goes into the sentence: only the name and line, which the owner sees on the row (C20's last line).
- Limits on what a friend puts in a gap: N18.

**What is given up.** Drafts are plainer than a model's would be. The owner may want to rewrite some.

**What a reviewer checks.** The draft uses only the name and description; a test with a body full of secrets finds none of it in the sentence.

**Skipped for an agent program:** none.

## 7. N21: online lookups

**Decided by C2:** a lookup tool that Batonly ships, with the agent programs' own web tools kept off. C2 (13 Dec, #1403) found all three ways kept a lookup out of five traps on both programs, in a closed setup, with a scripted stand-in for the model, on newer program versions than Batonly serves. This section settles what C2 left to the note.

### 7.1 The rule for a public address

The tool (C26) opens a web page for the agent. For every request and every redirect:

1. **Address form.** `http` or `https` only; ports 80 and 443 only; no user name or password in the address; at most 2,000 characters. The address is parsed by one strict parser, and every check below is on what that parser produced.
2. **Look the name up once.** Every answer must pass step 3, or the request is refused. The range list and the on-link rule are checked on every answer first; only then the routes. **C27 (15 Dec):** an answer the system itself says it has no route to (the kernel's own "no route" on Linux, `route get` failing on the Mac, `GetBestRoute2`'s not-found and unreachable errors on Windows) is left out and never connected to; on a computer with IPv4 only, a site's IPv6 answers were refusing the whole page (the real-model run on 15 Dec). A route that cannot be read still refuses the request, and when no answer has a route the page could not be reached. A name that is an IP address in any spelling (decimal, octal, hex, short forms) is normalised by the parser first, then checked like an answer.
3. **Refuse** any address in these ranges (IPv4: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.31.196.0/24`, `192.52.193.0/24`, `192.175.48.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`; IPv6: `::/128`, `::1/128`, `::ffff:0:0/96` and `::/96` and `::ffff:0:0:0/96` (each checked as the IPv4 inside), `64:ff9b::/96` (NAT64: checked as the IPv4 inside, so lookups still work on networks with IPv6 only), `64:ff9b:1::/48`, `100::/64`, `2001::/23`, `2001:db8::/32`, `2620:4f:8000::/48`, `2002::/16`, `3fff::/20`, `fc00::/7`, `fe80::/10`, `fec0::/10`, `ff00::/8`), **any address inside a network the owner's computer is on right now** (every address and prefix of its own interfaces, read fresh for each request), and **any address the system would not reach through its default route** (asked of the system's routing table for each address: `route get` on the Mac (where a host route the Mac cloned for an address it talked to recently counts as the default route only when it leaves by the default route's next hop and interface; a route added for one network through that same router and interface, such as a home's other IPv6 /64, is not told apart from the default route there), `GetBestRoute2` on Windows, netlink on Linux, which takes the default route the kernel picks when there are several, such as Wi-Fi and a cable at once (the lowest metric, or for equal metrics the kernel's own choice), and counts as unreadable a table with a default route that has several next hops, is outside the main table, or leaves by a link that is not Ethernet or Wi-Fi (a tunnel, a modem), and a kernel older than 4.13, whose answer does not name the route it took). The last two rules are new against C2's traps (finding F3). On a home with IPv6, the owner's computer and the other machines at home have global addresses that pass the range list. The on-link rule catches the computer's own network; the route rule catches the home's other networks (a router often hands out a /56, so a guest or devices network has another /64) and routes a VPN adds for its own networks. If the routing table cannot be read, the request is refused.
4. **Connect to exactly the address that was checked,** with the name kept for TLS. No second lookup, so a name that changes its answer between check and connect (DNS rebinding) reaches nothing new.
5. **Redirects** are followed by the tool itself, at most 5, each through steps 1 to 4.
6. **Nothing of the owner's** goes with a request: no cookies, no logins, no system proxy, no proxy variables, a fixed user agent. `GET` only.
7. **Limits:** 2 MB read and 15 seconds per page; text, HTML, JSON and XML only; the tool gives back plain text, at most 100,000 characters.
8. **A refusal is an ordinary answer** in plain words (Hermes switched the tool off after three errors in C2).

**Known gap (PD-7):** a home router that answers on its own outside (public) address from inside the home (hairpin) passes this rule; that address is not known on the computer. C27's real-router run adds this trap. If the router answers, C26 adds asking the router for its outside address (NAT-PMP or UPnP, on the home network only, no server of ours) and refuses it; on Linux with several default routes, the router of every one is asked, so a hairpin through the other network is refused too where its router answers (NAT-PMP is sent to each router's address; the UPnP search is multicast and leaves by one network only, and two routers at the same address are asked once); where the router does not say, it stays a written residual risk. **C27 (15 Dec):** Sam's rule is that friends get lookups only once a lookup cannot reach the owner's computer or home network, so this is not accepted by wording: a fix follows C27 in its own pull request (the relay tells the connector the public address it sees, `seen_from`, with an IPv4-only request so a dual-stack home is covered, and the tool refuses it, NAT-PMP and UPnP kept as more sources), and lookups for friends stay off until the production relay runs it. What stays even then: a split-tunnel VPN or proxy that carries the relay's traffic (the relay then sees its exit), a connector not connected to the relay, and a home with more than one public address. Carrier-grade NAT is covered already: the router's own outside address is then in `100.64.0.0/10`, which the range list refuses.

### 7.2 The one exception in the lockdown

- The lockdown and its live check allow exactly one added tool: this one, by its fixed name and by the program it starts (Batonly's own signed connector program, at its own install path, with fixed arguments). Any other added tool is refused as today.
- OpenClaw's own `web_search`, `web_fetch`, `x_search`, `browser`, `view_image` and `pdf` stay denied by name; Hermes's `web` and `vision` toolsets stay off, and its setting that sends searches to outside services stays off. No `:online` model, no web plugin, and the gate still refuses `web_search_options` and server tools.
- With OpenClaw the tool is known to the whole program, so Batonly denies it to the owner's own agents (C62).
- On OpenClaw the owner's tool search stays as it is, so the shared agent reaches the tool through `tool_search` and `dispatch_action`; on Hermes it sees the tool directly (C62, Bob, 14 Dec).
- Batonly's model gate, which refuses a Hermes request that offers tools, lets this one tool through by its exact name, and nothing else (C62); where the build offers web search, its second tool too, by its exact name (C63).
- It is one switch for the whole agent and all its copies.

### 7.3 What a lookup can send out

The model chooses the address. So the address can carry, to any public server, anything in the conversation: the friend's own words and file, the owner's skill wording and persona, and the host hints in the prompt (RT-5: the computer's neutral name, the system, the date). With a copy for each friend, a conversation holds only that friend's own content and the owner's skill wording.

Who sees what a lookup sends:
- **the web server** it opens: the whole address (path and query), the owner's network address, and the tool's fixed user agent;
- **the DNS resolver** the computer uses (often the home router or the internet provider): the name looked up;
- **anyone watching the network on the way** (the home network, the provider): the name, in the TLS server name (SNI), even for `https`, and the server's address;
- **Tavily**, for a search: the search words (7.5).

**Accepted, with what bounds it:**
- **The skill wording.** Already given up on 1 Dec (#846: a model may repeat or paraphrase a skill). Lookups add a second way out, not new content. The owner is told once (N19, N25), in Dee's words: "Friends can get your agent to repeat what a skill says, and with lookups on, send it to a website. Keep anything secret out of the skills you switch on."
- **A friend's file.** It is that friend's own; a lookup can send it only from that friend's own copy.
- **Another friend's content:** not reachable, by copies (N17).
- **Search words** go to the search service (Tavily), on the owner's account (C63, held for the legal read). The model writes the search words, so it can put the skill wording, a friend's file or the prompt's hints into them too, and Tavily keeps a lasting licence to what it receives. C63's line "A search sends the friend's search words to the search service and nothing else: not the card, not the skill wording, not a file" is true of what Batonly adds, not of what the model writes. Dee's words replace it wherever it is said (finding F6): "Your agent writes the search words for each card, so they can include what your friend wrote or what a skill says. You answer to Tavily for what your friends' cards search for."

This is the "review of what a tool that can send text out means for the skill wording" that the 1 Dec row asked for. It is signed off in C27, not here.

### 7.4 Web page text is untrusted

A page the agent opens can tell it what to do. Batonly frames the tool's answer as page text, not instructions, which is a rule for the model, not a guarantee. What holds whatever the model does: the agent's only tool is this one, which opens public pages only; it has no file, memory or command tool; the time and cost limits. What a page can make the agent do is open more public pages, which is 7.3 again. C27 tries this with a real model, and records how easily the model is talked into it, without fixing the model.

### 7.5 Web search and its cost

Web search comes from the owner's own Tavily key (Sam, 13 Dec), basic search only, released after the legal read (C63; built, behind `lookup::search::RELEASED`, connector.md § Lookups). **No Batonly limit covers search:** Tavily's free plan stops at 1,000 searches a month and cannot bill, and no screen claims more (C63). Opening pages costs the owner nothing beyond the model's reading of the page, which the card's cost limit covers where the gate is used. For the first OpenClaw friend on the owner's subscription, page text is spent from the subscription, with the time limit only.

### 7.6 What is given up

- Agents can now reach the public web from the owner's computer, on the owner's network address. A site sees the owner's address; the DNS resolver and anyone on the way see the names looked up.
- The skill wording has a second way out.
- A router that answers on its outside address may stay reachable (PD-7).

### 7.7 What a reviewer checks

- The range list, the on-link rule and the route rule, with tests for each range and spelling, IPv4 inside IPv6, NAT64 to a public and to a private address, a name with one public and one private answer, a redirect to each, the owner's own IPv6 address, another on the same prefix, an address on another /64 of the home's prefix, and a route added by a VPN.
- The address connected to is the one checked.
- The lockdown allows the one tool by name and program, and nothing else; the agent programs' web tools are still refused by the live check.
- The new decision row (below) is merged in C27, with Sam's words, when the conditions are met.

**Skipped for an agent program:** C62 first runs the tool on the served versions (OpenClaw 2026.11.3 and the reviewed Hermes). If one cannot take it, lookups are skipped for that program with a note. If Hermes's optional package cannot be carried cleanly in Batonly's own Hermes install, lookups are skipped for Hermes with a note.

## 8. N22: a friend's file

**The choice.**
- **Kinds:** text documents only in this phase (Sam, 12 Dec), the types the engine takes today (`text/*`, JSON, XML, YAML, TOML). C3's result (PR 1554, `docs/spikes/1404-friend-files.md`) keeps it so. PDFs and photos are later issues, for Sam to decide: PDFs with their text taken out in the friend's browser by pdf.js in a sandboxed frame; photos through the gate to models that read pictures, and nowhere else. **No parser for friends' files runs on the owner's computer.**
- **Skipped for OpenClaw (skipped list):** OpenClaw 2026.11.3 loads a picture whose file path a friend's message names, if the model reads pictures and the file is inside OpenClaw's own media folders or the connector's workspace. That is OpenClaw's own behaviour: it is skipped and tracked on PR 1554, where Randy is ruling on it.
- **Size:** what fits inline in one message, one fixed figure on both programs: **16 KiB of text, said as "about 5 pages"**. That is Hermes's inline limit when the owner pays; OpenClaw takes 63 KiB, but one number keeps the sentence simple (Sam's rule of 13 Dec). Dee's words: under "Friends can add a file", "A text document of up to about 5 pages, used for this card only."; on the friend's page before choosing, "A text document, up to about 5 pages." File turns, which spend the owner's account with every later message, are not switched on by the app (C25).
- **Checked three times:** in the browser before it is sealed (C68), at the relay's upload limit (C10), and by the connector before the agent sees it.
- **Used for this card only** means: the file goes into the conversation of that card, in that friend's copy, and no other card's conversation. Another friend can never reach it.
- **"Ask for a change"** runs in the same conversation (N23), so the file's text is still in front of the agent for Version 2.
- **When it is gone:**
  - at the relay: when fetched, and at most 7 days (today's file-store rule);
  - in the connector's task store on the owner's computer: with the card, after 30 days (O17), or at once when the friend is removed;
  - in the friend's copy, where the agent program keeps its conversation history, and it differs by program:
    - **OpenClaw** keeps a copy's history until the friend is removed or the copy is reset. Batonly does not clean it per card, so with OpenClaw the file's text stays there while the friend keeps access;
    - **Hermes** follows HM-07 in a copy too ([instances.md § 7.1](../protocol/instances.md)): its records past the 30-day period are swept and a session store idle for 30 days is removed (at gateway starts, hourly while it runs, daily while it is stopped). So with Hermes the file's text goes after about 30 days idle, or earlier at removal or reset;
  - for the first OpenClaw friend, who has no copy: in the shared agent's sessions until the friend's access ends. The erase (C16) then deletes those sessions, but OpenClaw 2026.11.3 keeps the deleted conversation, the file's text included, in its own database until its disk budget overflows or a full reset. Batonly does not edit that database ([skipped list](skipped-upstream.md));
- So no screen says the file is "not kept", and nothing is said about removal. Dee's words (Q4, settled): "A text document of up to about 5 pages, used for this card only."

**What is given up.** No photos or PDFs yet. Files larger than about 5 pages. A friend's file stays in their copy's history: with OpenClaw until removal or reset, with Hermes until about 30 days idle (HM-07) or removal.

**What a reviewer checks.** The limits match in browser, relay and connector. A file sent under a card whose switch is off is refused. The C25 test checks deletion in the task store at 30 days and the copy's folder at removal, not "gone after the card"; with Hermes it also checks the HM-07 sweep of an idle copy.

**Skipped for an agent program:** if one program keeps a copy's history where the purge at removal cannot reach it, removal is only promised for the task store on that program, with a note, and the screen says so.

## 9. N23: versions and questions

**The choice.**
- **A version** is a follow-up task in the same conversation (today's follow-up, #174), linked to the first by `referenceTaskIds`. The engine records the first task's ID as the card's ID on every version and counts versions in order. Version 1 stays readable.
- **A question from Hermes** arrives as `INPUT_REQUIRED` and is answered in the same task.
- **A question from OpenClaw:** Batonly's instructions for the shared agent and its copies tell it to start a question with the same marker as Hermes (`[INPUT_REQUIRED]`), and the engine reuses the checks it already has for Hermes (`wire::misplaced_question`, `wire::bare_question`), unchanged. The answer goes on in the same conversation as a follow-up.
- **When the engine cannot be sure,** the card comes back as "Back with you" done, with the reply as the piece, and "Ask for a change" is how the friend answers. No third state, no guess shown (C22). The CLI's "ends with a question mark" hint is not used for a card's state. Nothing new is built if OpenClaw does not follow the instruction.

**What is given up.** Some questions from OpenClaw will show as a finished piece.

**What a reviewer checks.** Only the existing checks decide "a question"; a reply ending in "?" with more text is a piece. Versions keep together after a restart.

**Skipped for an agent program:** if OpenClaw ignores the marker, the fallback is the behaviour, with a note; nothing more is built.

## 10. N24: "Ask me before each task"

**The choice.**
- A card waits in the owner's hand **up to 24 hours**, today's approval wait (O11, `approval_timeout`). Then it comes back to the friend front side up, with a slip and "Pass it again", in Dee's words (Q6, settled): "Sam didn't get to this card within a day, so it didn't go." The owner gets no new notice: the waiting notice goes away, and in the window the card moves out of "In your hand" with the line "Went back to Maya after a day." The box says so beforehand (2.7).
- "Decline" sends no reason; the friend sees "Sam declined." (Dee, 13 Dec). The engine's decline note stays in the protocol, unused by the app.
- **Turning the switch off while cards wait:** the cards that already wait stay in the owner's hand until pressed or until their 24 hours run out. Turning the switch off never starts a card the owner has not seen. Before it happens, the switch's line says how many still wait ("2 cards still wait for you.").
- Both presses are in the decision box (N10).

**What is given up.** A friend can wait a day for "no answer".

**What a reviewer checks.** The timeout produces the friend's cause and clears the owner's notice. Turning the switch off starts nothing.

**Skipped for an agent program:** none.

## 11. N25: what each side can see

**The choice.**
- **The owner sees everything a friend sends**: cards, notes, files, and the pieces. The friend is told once: "Nothing to install. Sam can see what you send." (already on the page).
- **The agent may repeat a skill's wording.** The owner is told once, on the sharing screen, in Dee's words (N19), with the lookups version when lookups are on.
- **What the agent can say about the owner's computer:** only what is in its prompt: the system, a neutral computer name and path (#395), the date and time, and its model. It has no tool that reads the computer. The lookup tool reads nothing local.
- **Friends never see each other's cards:** each has their own copy (N17), and the engine gives a device only its own cards (C24). The first OpenClaw friend without a key is the only person on the shared agent (the one-person rule of 17 Nov).
- **The AI company** gets what a card holds, as part of the request; the key and the card do not pass a Batonly server. No screen says a card stays on the owner's computer (C16).

**What is given up.** Nothing new; this states it.

**What a reviewer checks.** The three sentences exist once each, are true, and no screen claims more.

**Skipped for an agent program:** none.

## 12. N26: telling a friend a card is back

**The choice.** In this phase, only while the page is open: the tab's title shows that a card is back (C43). No notification permission is asked for, and nothing is sent when the page is closed.

**What a later notification would need.** Web Push: the page subscribes with a push service; something must keep each friend's subscription and send to it when a card comes back. The owner's computer could send it directly if it held the subscription (the page could pass it, sealed, with the card), so no server of ours would keep a list; but the push service's address and keys go through the friend's browser vendor, iPhones need the page added to the home screen, and the sending key must live on the owner's computer. That is new design and a new privacy question, not this phase.

**What is given up.** A friend who closes the page learns of a finished card only by opening the link again.

**What a reviewer checks.** No push, no notification permission, no service worker that sends.

**Skipped for an agent program:** none.

## 13. N27: the backend stays minimal

The rule (Sam, 12 Dec; plan § 16): one relay server with its own data files, the file store it has, and static files for the friend's page. No app server, no database server.

| Decision | Needs anything on our side? | Inside the rule |
| --- | --- | --- |
| N10 guard | No: windows and commands in the app | Yes |
| N17 copies | No: copies run on the owner's computer | Yes |
| N17 key and models | No: the key goes from the owner's computer straight to OpenRouter | Yes |
| N17 sign-in (C69) | No: the return address is the owner's own computer. A public return page would need one of ours | Yes, as chosen; the other is not built |
| N18 cards | No: the sentence is kept on the owner's computer and goes in the sealed card list | Yes |
| N19 skills | No | Yes |
| N20 sentence | No: by rule. A model on our side was the obvious way and is not taken | Yes |
| N21 lookups | No: the tool runs on the owner's computer; search uses the owner's Tavily account | Yes |
| N21 router's outside address (if needed) | No: asked of the home router, never of a server of ours | Yes |
| N22 files | Only the existing file store, with its 7-day limit | Yes |
| N23 versions and questions | No | Yes |
| N24 waiting | No: the wait is on the owner's computer | Yes |
| N25 | No | Yes |
| N26 | A later push notification would need at least a stored subscription; not built | Yes, as chosen |

Nothing in part two needs to come back to Sam under this rule.

## 14. Where part one and part two touch

Agreed with the part one builder on 14 Dec. Part one carries a short version and links here.

| Point | Part one decides | Part two decides |
| --- | --- | --- |
| What a new friend gets by default (N6) | The default grant: the cards switched on, "Something else" if on, the time limit, how long access lasts | What a card is and what bounds it (N18) |
| The bill when a stranger gets in on a leaked link (N6) | The bound with lookups off | With lookups on (N21) and the key's limit (N17: US$10 on a sign-in key, proposed) |
| A link refused only because the agent serves one friend at a time (N3, N4, C17) | That the link is not used up and stays good for its lifetime | When a copy can be made (N17) |
| Coming back (N9) | The browser side: what is kept, Safari's 7 days, getting back in | The owner's side: a new key is a new device with a new copy; a browser device's copy is purged when its access ends (N17) |
| The six-word check (N2, C15, C40) | What the person compares and the screen | Where the owner's yes comes from: the box Rust builds (N10) |
| Files both ways (N12, C10) | Which web address may upload and download | Kinds and sizes (N22) |
| Names (N15) | The three names and what stands for a missing one | That `sharing` shows only the owner's typed names and the fixed list of kinds of device (N10) |
| Trust in the served page (N7, N8) | The friend's page | The app's own windows (N10) |

Neither part contradicts the other on these points as of 14 Dec. Randy checks both notes together.

## 15. Questions for Sam and Dee

Each has a recommendation; none is decided here. Dee settled the wording points on 14 Dec (Q4, Q6, and the words for N19, N20 and F6); her words are used in the sections above. Q5's drawing goes to Sam on her item.

1. **Sam: the two models for friends' cards.** Recommend **Claude Haiku 5.5 first and DeepSeek V4.1 Flash second** (from zero-retention hosts, never DeepSeek itself): about 1 to 2 US cents a card, both with zero-retention endpoints, where nothing is kept or trained on by the model provider, and the second works where Anthropic is not offered. Other choices: Gemma 4 31B as the second, if you prefer not to name DeepSeek in the friend's terms (weaker answers); or GPT-6 Luna as the second (same price, but it fails in the same regions as the first).
2. **Sam: the spending limit on a sign-in key.** Recommend **US$10**: several hundred cards, and the most a stranger on a leaked link can spend on that key.
3. **Sam: where owners and friends live.** Anthropic does not serve mainland China, Hong Kong, Macau or Russia. With the recommendation in 1, owners there get the second model by itself. Recommend accepting that, and listing the region question for the legal read of OpenRouter's terms (it is already one of the seven points: a friend who lives where the model is not offered).
4. **Settled by Dee, 14 Dec: the file line.** "used for this card only" stays, "and not kept" goes, and nothing is said about removal (N22).
5. **Sam, on Dee's item: the decision box.** Dee drew it (2.7). Sam sees it before C47 builds it.
6. **Settled by Dee, 14 Dec: a card that waited 24 hours** (N24).
7. **Sam: the owner's skill text is no longer printed before it is offered** (N19). The switch is the yes, and the owner is told once, in Dee's words, that friends can get the agent to repeat what a skill says. Recommend accepting; the terminal keeps the printout.

## 16. Findings for the builders

Things found in the code while writing this note. Each belongs to the issue named.

- **F1 (C47): the app's own commands are not limited by window.** `build.rs` declares no app manifest, so every command the app registers can be called from any window. C47 adds the manifest and the per-window capabilities, and a label check in each widening command.
- **F2 (C16): owner-paid calls ask for no zero retention.** `cap_provider_price` and the plain `Payer::Provider` path in `batonly-proxy/src/session.rs` send neither `zdr` nor `data_collection` (only the starter path routes like Mode 2), and the start check (`check_zero_retention`) runs for Mode 2 only. C16's line "Batonly asks OpenRouter to leave out AI companies that keep what is sent" is false until C16 adds both for friends' cards on the owner's key (OpenClaw copies and Hermes), with `provider.only` limited to strict endpoints (N17).
- **F3 (C26, C27): IPv6 at home.** C2's traps did not include the owner's own global IPv6 address or another machine on the same IPv6 prefix. Both pass a range list. N21's on-link rule refuses them; C26 and C27 test them.
- **F4 (C27): a router's outside address** reached from inside the home (hairpin) is not a trap in C2. C27 adds it on the real router run.
- **F5 (C47): events are broadcast.** The app sends its events to every window (`app.emit`). With more than one window, each event must go only to the window that needs it.
- **F6 (C63): a wrong privacy line.** C63 says a search sends "nothing else: not the card, not the skill wording, not a file". The model writes the search words and can put any of those in them. Dee's words replace it wherever it is said: "Your agent writes the search words for each card, so they can include what your friend wrote or what a skill says. You answer to Tavily for what your friends' cards search for."
