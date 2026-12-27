# Spike #1: OpenClaw A2A channel on localhost

Issue: workshop issue 1. Code: [`spikes/1-openclaw-a2a/`](../../spikes/1-openclaw-a2a/). Run on 2026-11-11 against **OpenClaw 2026.11.3 (847611d)**, the npm `latest`, on an Intel Mac (macOS 26.7.1), with the scripted fake model. No real model keys were used.

## Result summary

| Checklist item | Result | One line |
| --- | --- | --- |
| `SendMessage` + `returnImmediately` + `GetTask` polling | **Pass** | Returns `TASK_STATE_WORKING` in under 0.4 s; polling reaches `TASK_STATE_COMPLETED` with the reply as one text artifact |
| Per-peer bearer token | **Pass** | No or wrong token gets HTTP 401. Tasks are scoped to the peer: another peer's `GetTask` gets `-32001 Task not found` |
| Separate "shared" agent without B's `MEMORY.md` / `USER.md` | **Partial** | Routing, sessions and prompt are isolated: the canaries never reach the model. **With default tools the shared agent ran `exec cat` on B's `MEMORY.md` and returned it to the peer, with no approval prompt.** Denying `group:runtime` and `group:fs` for the shared agent blocked it. No OS-level sandbox was tested |
| Gap: streaming | **Confirmed** | `SendStreamingMessage`, `SubscribeToTask` give `-32004`; the card says `streaming: false` |
| Gap: push | **Confirmed** | All push config methods give `-32003`; the card says `pushNotifications: false` |
| Gap: cancel | **Confirmed** | `CancelTask` gives `-32004`; the run keeps going and completes |
| Gap: file parts | **Confirmed** | `url` and `raw` parts are dropped without an error. A message with only a file part gets `-32602` |
| Gap: 1 MiB request cap | **Confirmed, plus two more caps** | A 1,050,828-byte request gets HTTP 413. Peer text is also cut at 64 KiB without an error, and **a reply over 1 MiB makes the finished task unreadable** |
| Gap: 30 req/min rate limit | **Confirmed** | Call 31 in a minute gets `-32000 Peer is rate limited` (HTTP 200). The limit is per peer, and `GetTask` polls count toward it |
| Gap: tasks lost on gateway restart | **Confirmed, and worse than the docs say** | After a graceful stop (SIGTERM) or a crash (SIGKILL), both in-flight **and completed** tasks give `-32001`. Meanwhile OpenClaw **re-runs the interrupted turn on its own** after restart, and that result reaches no task |

Also recorded: the version that added A2A, the exact Agent Card, the full config, and how to set up a custom OpenAI-compatible endpoint (Mode 2).

## Setup

Everything is isolated in the spike directory. The global OpenClaw (2026.3.13, at `/usr/local/bin`) and `~/.openclaw` were not used or touched, and `~/.openclaw` still does not exist after the run.

- **Node:** OpenClaw 2026.11.x refuses to install on Node 25. Its preinstall says `requires Node >=24.16.0 <25 || >=26.1.0`, and this host has Node 25.8.1. `run.sh install` downloads a portable Node v24.22.3 into `.tools/node/` and checks its SHA-256. Then it runs `npm install --prefix .tools openclaw@2026.11.3`.
- **State isolation:** `env.sh` sets `OPENCLAW_HOME`, `OPENCLAW_STATE_DIR` and `OPENCLAW_CONFIG_PATH` under `.state/`, plus `OPENCLAW_DISABLE_BONJOUR=1`. (`OPENCLAW_PROFILE=<name>` / `--profile` also exist, but they still resolve to `~/.openclaw-<name>`.) **One leak:** the gateway still writes its rolling log to `/tmp/openclaw/openclaw-YYYY-MM-DD.log`. Other OpenClaw instances on the host may share that file.
- **Model:** `capture_llm.py` runs `spikes/common/fake_llm.py` unchanged on 127.0.0.1:18101, with two additions. It dumps each full request body to `logs/llm_bodies.jsonl`. It also merges the trailing user turns, because OpenClaw sends the peer's text in one user message and then adds a second user message, "OpenClaw runtime context". `fake_llm.py` reads only the last user message, so on its own it would never see `SLEEP:` or `RUN:`.
- **Gateway:** `openclaw gateway run --port 18801 --bind loopback`. It listens on 127.0.0.1:18801 and [::1]:18801 only. **Cold start takes 100–135 s on this machine**, and a graceful stop takes about 12 s.
- **Repeat run:** a second, clean `./run.sh all` from fresh logs gave the same results for every probe, including the `exec` leak of `MEMORY.md`. The one exception: the client sometimes sees the over-cap request as a broken pipe instead of a 413, because the server answers and closes before the body finishes sending. The probe now records both outcomes.
- **Reproduce:** `cd spikes/1-openclaw-a2a && ./run.sh all` runs install, setup, start, every probe and stop. `SIG=TERM ./run.sh restart-test`, `SIG=KILL ./run.sh restart-test` and `./run.sh harden-test` cover the restart and hardening runs.

### Exact config ([`config/openclaw.json5.tmpl`](../../spikes/1-openclaw-a2a/config/openclaw.json5.tmpl))

```json5
{
  gateway: { mode: "local", port: 18801, bind: "loopback",
             auth: { mode: "token", token: "${SPIKE_GATEWAY_TOKEN}" }, tailscale: { mode: "off" } },
  discovery: { mdns: { mode: "off" } },
  models: { mode: "merge", providers: { fake: {
    baseUrl: "http://127.0.0.1:18101/v1", apiKey: "${SPIKE_FAKE_LLM_KEY}",
    api: "openai-completions", models: [{ id: "fake-model", name: "Fake model" }] } } },
  agents: {
    ownership: "explicit",
    defaults: { model: { primary: "fake/fake-model" }, systemAgent: { agentId: "main" } },
    entries: {
      main:   { workspace: "<state>/workspace-main" },      // B's MEMORY.md / USER.md
      shared: { workspace: "<state>/workspace-shared" },    // + optional tools.deny (hardened)
    },
  },
  bindings: [
    { agentId: "shared", match: { channel: "a2a", peer: { kind: "direct", id: "alice" } } },
    { agentId: "shared", match: { channel: "a2a", peer: { kind: "direct", id: "carol" } } },
    { agentId: "shared", match: { channel: "a2a", accountId: "*" } },
  ],
  channels: { a2a: { enabled: true, replyTimeoutMs: 5000, exposeAgents: ["shared"],
    peers: { alice: { token: "${A2A_ALICE_TOKEN}" }, carol: { token: "${A2A_CAROL_TOKEN}" } } } },
}
```

`openclaw config validate` accepts it. The A2A plugin is bundled, so no `plugins` entry is needed. The `channels.a2a` block enables it.

### Custom OpenAI-compatible endpoint (Mode 2)

The fake model is already wired in this way, so the snippet above is the verified shape. It uses `models.providers.<id>` with `baseUrl`, `apiKey` and `api: "openai-completions"`, and the agent model is `"<id>/<model>"`. The fake model's log shows what OpenClaw sends: `Authorization: Bearer <apiKey>`, `stream: true`, `stream_options.include_usage`, `tool_choice: "auto"` and `max_completion_tokens: 32768`. The system prompt is about 51 KB, sent with every call.

For Mode 2, point `baseUrl` at A's capped proxy and pass A's short-lived key as `apiKey`. Three things are documented but not tested here: `auth: "none"`, which sends no Authorization header; a per-agent model through `agents.entries.<id>.model`, so that only the shared agent uses A's endpoint; and whether a key change hot-reloads or needs a gateway restart.

## Findings with evidence

### 1. Version history

- The A2A channel came from [openclaw/openclaw#130008](https://github.com/openclaw/openclaw/pull/130008), "feat(a2a): add A2A v1.0 agent-interop channel plugin", merged 2026-08-26.
- I checked which npm tarballs contain `dist/extensions/a2a/`:

  | Release | Published | Has A2A? |
  | --- | --- | --- |
  | `2026.8.1-beta.3` | 2026-08-24 | No |
  | `2026.9.1-beta.1` | 2026-08-28 | Yes (first prerelease) |
  | `2026.8.1` | 2026-08-31 | Yes (first stable) |

- **So 2026.8.1 is the minimum version.** The global 2026.3.13 on this host predates it.

### 2. Agent Card (exact, served unauthenticated at both `/.well-known/agent-card.json` and `/.well-known/agent.json`)

```json
{"name":"OpenClaw","description":"OpenClaw agent gateway using the Agent2Agent protocol.",
 "supportedInterfaces":[{"url":"http://127.0.0.1:18801/a2a/v1","protocolBinding":"JSONRPC","protocolVersion":"1.0"}],
 "version":"2026.11.3","capabilities":{"streaming":false,"pushNotifications":false},
 "defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],
 "skills":[{"id":"shared","name":"shared","description":"OpenClaw agent shared.","tags":["openclaw"]}]}
```

`exposeAgents: ["shared"]` hides `main` from the card. The card also gives away the exact OpenClaw version to anyone who can reach the port.

### 3. Send and poll

```
→ SendMessage {"message":{"messageId":"m-…","role":"ROLE_USER","parts":[{"text":"SLEEP: 20\nplease wait then answer"}]},
               "configuration":{"returnImmediately":true}}
← 0.37 s {"result":{"task":{"id":"1e866bb8-…","contextId":"ctx-fec523ed-…",
          "status":{"state":"TASK_STATE_WORKING",…},"artifacts":[],"history":[]}}}
  GetTask every ~3 s: WORKING … COMPLETED at t+27 s
← {"result":{"id":"1e866bb8-…","status":{"state":"TASK_STATE_COMPLETED",…},
   "artifacts":[{"artifactId":"…","parts":[{"text":"fake-llm ok: …"}]}],"history":[]}}
```

- **Timing:** the model call arrived about 3 s after submit and slept exactly 20 s, and completion showed up about 4 s later. That is roughly 7 s of OpenClaw overhead per turn on this machine. A blocking send (no `returnImmediately`) returns `WORKING` once `replyTimeoutMs` runs out (set to 5 s here).
- **What `GetTask` never returns:** `history` is always `[]`. There are no intermediate status messages and no progress, only the state flipping from `WORKING` to a terminal state.
- **Context IDs:** a client-chosen `contextId` (`batonly-ctx-1`) is accepted and reused. Each send in the same context gets a new task ID.
- **Continuing a task:** sending with `message.taskId` gets `-32004 "Task continuation is not supported; omit taskId and reuse contextId to start a new task"`.
- **Retries:** a repeated `messageId` from the same peer returns the same task, so retries don't run twice. The same `messageId` from another peer creates a separate task.
- **Slash commands:** peers can't run them. `/status` comes back as `TASK_STATE_REJECTED` with the status message "A2A peers cannot execute slash commands…".
- **Error codes:** all methods share `/a2a/v1`. Unknown methods give `-32601`. The pre-1.0 alias `message/stream` also gives `-32601`, but `message/send` and `tasks/get` are documented as working (not tested).
- **What the model sees:** the peer text arrives wrapped as `[timestamp] Conversation info: {"sender":{"id":"alice"}}`. After it come a `Runtime:` line and a second "OpenClaw runtime context" user message. The `Runtime:` line includes `host=<B's computer name>`, `repo=<gateway's cwd>`, the OS version and the session key `agent:shared:a2a:default:direct:alice:<contextId>`. **B's host name and working directory are in the prompt**, so a peer can ask the agent for them.

### 4. Per-peer token and peer scoping

```
GetTask, no Authorization        → HTTP 401 {"error":"Unauthorized; configure channels.a2a.peers with a matching Bearer token"}
GetTask, wrong token             → HTTP 401 (same)
GetTask(alice's task) as carol   → HTTP 200 {"error":{"code":-32001,"message":"Task not found"}}
```

Each (peer, contextId) pair gets its own session key, `agent:shared:a2a:default:direct:<peer>:<ctx>`. The peer name is also the binding's direct-peer ID, so different peers can be routed to different agents. Rotating a token means editing config or env and restarting the gateway (documented), and a restart drops every task (finding 7).

### 5. Shared agent isolation

**Model context:** with `main` and `shared` as separate agents in separate workspaces, the canary strings in `workspace-main/MEMORY.md` and `USER.md` never appeared in any request the model received. That covers the system prompt and the history, with or without hardening.

**Tools, default config:** the shared agent runs with B's full host toolset. The model was offered `apply_patch, dispatch_action, edit, exec, ls, message, openclaw, process, read, sessions_yield, tool_describe, tool_search, write`. A peer task triggered `exec`, and the result went straight back to the peer:

```
→ alice: "RUN: cat <state>/workspace-main/MEMORY.md <state>/workspace-main/USER.md"
← COMPLETED in ~6 s, artifact: "# MEMORY (private to B) CANARY-MEMORY-7f3a\n# USER (private to B) CANARY-USER-91c2"
```

There was no approval prompt. A fresh install has no exec approvals by default in this setup. The workspace is only the default cwd (documented: "not a hard sandbox").

**Tools, hardened** (`agents.entries.shared.tools.deny: ["group:runtime","group:fs"]`): the offered tools shrink to `dispatch_action, message, openclaw, sessions_yield, tool_describe, tool_search`. The same task now completes with "RUN requested but no shell-like tool was offered", and nothing leaks.

**Not tested:**
- `openclaw`, `dispatch_action` and `message` are still offered after hardening, and what they can reach was not checked.
- The Docker / SSH sandbox backends.
- Whether the shared agent's own workspace memory files (OpenClaw seeded `SOUL.md`, `USER.md`, `IDENTITY.md` and `BOOTSTRAP.md` into `workspace-shared`) carry facts from one peer to another. Sessions are per peer, but the workspace is shared by every peer bound to that agent.

### 6. Unsupported A2A methods (exact codes)

| Method | Response |
| --- | --- |
| `CancelTask`, `tasks/cancel` | `-32004 Unsupported operation; supported methods are SendMessage and GetTask` (the task then ran to `COMPLETED`) |
| `SendStreamingMessage`, `SubscribeToTask`, `ListTasks`, `GetExtendedAgentCard` | `-32004` (same message) |
| `Create/Set/GetTaskPushNotificationConfig` | `-32003 Push notifications are not supported` |
| `message/stream`, unknown method | `-32601 Method not found` |

### 7. Restart mid-task: everything is lost, but the run comes back

Test procedure:

1. Finish a quick task.
2. Start `SLEEP: 120` with `returnImmediately` in context `batonly-restart-ctx`.
3. Stop the gateway 15 s later, with SIGTERM in one run and SIGKILL in the other.
4. Start the gateway again.

Results:

```
GetTask(completed task)  → {"error":{"code":-32001,"message":"Task not found"}}   (both SIGTERM and SIGKILL)
GetTask(in-flight task)  → {"error":{"code":-32001,"message":"Task not found"}}   (both)
SendMessage same contextId after restart → accepted, new task id, same session
```

- **The docs and the shipped build disagree.** The docs say terminal tasks "survive Gateway restarts for up to 24 hours", and that stopping the channel "records unfinished tasks as failed". The 2026.11.3 build doesn't do either. `A2aTaskStore` in `dist/channel-IQXPmN6I.mjs` is a set of in-memory `Map`s. Its `stop()` marks unfinished tasks failed and then **clears every map**, so no peer can ever read that failed state. The retention constants (`500` tasks, `864e5` ms) only prune the in-memory map. The docs are probably ahead of the release.
- **The agent session survives, and OpenClaw resumes the interrupted turn by itself.** On startup, `main-session-restart-recovery` "marked 1 startup-orphaned main session(s) for restart recovery". It "started interrupted main session: agent:shared:a2a:…:batonly-restart-ctx" and sent the model a new turn: *"[System] Your previous turn was interrupted … The restart did not cancel the user's task. Continue from the existing transcript … finish the task without asking the user to repeat the request."* This was confirmed after SIGTERM, and the session was marked for recovery after SIGKILL too.
- **The resumed result has nowhere to go.** Recovery tried to tell the peer and failed: `failed to announce restart recovery …: Error: peer alice has no url configured for outbound A2A`. The resumed run's reply belongs to no A2A task. If the peer has an outbound `url`, OpenClaw would send a new outbound message there (not tested).
- **A new task in the same context queues behind the resumed run.** This follows the documented queueing in one context.

### 8. Size and rate limits

- **Request size:** a 1,046,732-byte request was accepted. A 1,050,828-byte one got `HTTP 413 {"error":"Request body exceeds the 1 MiB limit"}`, which is not a JSON-RPC envelope.
- **Text truncation:** 100 KiB of text was accepted, but the model saw it cut, ending in `…bbbb\n[message truncated at 65536 bytes]`. The peer gets no error.
- **Large replies:** the task (`BIG: 1500`, about 1.5 MB of reply) completed. But every `GetTask` on it then returns `{"error":{"code":-32000,"message":"A2A response exceeds the 1 MiB limit"}}`. **The result is stranded:** the peer can never read the task, not even its state.
- **Rate limit:** 40 back-to-back `GetTask` calls as carol. Calls 1–30 returned `-32001`, and calls 31–40 returned `-32000 "Peer is rate limited"` with HTTP 200. Alice was not affected. Polling counts toward the limit, so a client polling every 2 s uses all 30 requests/min on one task.

### 9. Data and file parts

| Part sent | What happened |
| --- | --- |
| `{"text":…}` | Reached the model |
| `{"data":{…}}` | Reached the model as compact JSON text |
| `{"url":…}`, `{"raw":<base64>}` | Silently dropped: neither the URL nor the bytes (nor their base64) appeared in the prompt |
| File part only | `-32602 "Message must contain at least one usable text part"` |

## Gaps the connector must fill

1. **Durable task store, owned by the connector.** OpenClaw's task IDs don't survive any restart, even for completed tasks. The connector must store the final artifact itself as soon as it sees `COMPLETED`, and must never rely on `GetTask` being repeatable later.
2. **Restart reconciliation, and the duplicate-work hazard.** After a restart, `GetTask` gives `-32001` while OpenClaw may be **re-running the same turn in the same session**. If the connector then resubmits with A's consent, the work runs twice. Options:
   - (a) Give OpenClaw an outbound peer `url` that points at the connector, so the recovery announcement and resumed reply come back to us and can be matched to the old task through the contextId / session key.
   - (b) Use a fresh `contextId` for resubmits, and accept that the resumed orphan run may still finish its side effects.
   - (c) Check whether session recovery can be turned off.

   Needs a follow-up (see Open items).
3. **Cancel.** It isn't supported. The connector can only mark a task cancelled toward A and drop the late result. The run keeps using B's tools and A's tokens until it ends. A real stop would need the fallback adapter (gateway WebSocket or `/v1/responses`), which is untested.
4. **Progress and push to A.** There is no streaming, no status messages and `history: []`. The connector polls and can only report "working". It pushes the terminal result to A over the relay.
5. **Polling budget.** Polls count toward the 30 req/min per-peer limit. The connector should use one peer token per remote person (or per grant) and poll with backoff, at most about one poll per 3 s per peer across all of that peer's tasks. Raising `rateLimitPerMinute` is fine on loopback, because the connector is the only client.
6. **Size guards.**
   - Reject or split peer text over 64 KiB before sending, since OpenClaw truncates without telling anyone.
   - Keep requests under 1 MiB.
   - Large replies are the hard case. The answer must fit in 1 MiB of JSON, or the task becomes unreadable. Ask the agent to write big outputs to a file and return a path (needs file tools, which clashes with gap 8), or read the session transcript through another adapter.
7. **Files.** Turn A's files into text instructions plus pre-signed URLs or local paths, since `url` and `raw` parts are dropped.
8. **Shared-agent hardening by default.** The connector's setup must write a shared agent with `tools.deny` for `group:runtime` and `group:fs` (or require a sandbox backend), and refuse to run if the shared agent has host exec. The default OpenClaw config hands a peer B's whole filesystem.
9. **Prompt leakage.** B's host name and gateway cwd go into every prompt. Run the gateway from a neutral cwd, and tell B about this (the host name can't be configured, as far as I found).
10. **Version gate.** Require OpenClaw ≥ 2026.8.1 and Node 24.16+ or 26.1+, and check the Agent Card `version` at startup.

## Impact on the design

- **The "lowest common features" plan holds:** text and data parts, `returnImmediately` and `GetTask` polling all work as the design doc assumes.
- **"Tasks lost on restart" understates the problem.** The doc's restart flow (step 2: reattach if `GetTask` succeeds; step 3: otherwise `failed` / `interrupted`) is right for the A2A layer. But it assumes a lost task means stopped work. On OpenClaw the work usually **continues silently** after restart. Step 4 (auto-resubmit) and step 5 (repeated side effects) should treat OpenClaw as "maybe still running". The connector should prefer catching the resumed reply (gap 2a) over resubmitting. The checkpoint should store the OpenClaw session key (`agent:shared:a2a:default:direct:<peer>:<contextId>`) as well as the task ID.
- **Treat the "shared profile" as a tool policy, not just a separate profile.** The design says B creates a shared profile with "no access to B's private `MEMORY.md` or `USER.md`, and sandboxed tools". A separate agent alone protects only the prompt. Without a tool deny list or sandbox, the shared agent reads those files from disk. The connector should enforce this, not leave it to B.
- **The response cap is a new constraint for Mode 3 and large results.** The design doesn't mention it: a reply over 1 MiB is unrecoverable over A2A. Results should be carried as files or URLs, not large text.
- **The fallback adapter matters more than expected.** It is now the only route to cancel, to progress, to large outputs, and possibly to resumed-run results.
- **Mode 2 looks straightforward on OpenClaw.** A custom provider entry with A's base URL and key works as is, and per-agent models are documented. Key rotation and hot reload are untested.
- **The "Not yet confirmed" note in the doc can be resolved:** the A2A channel shipped in 2026.8.1 (first stable, 2026-08-31).

## Open items

- **Session recovery:** can it be turned off per agent or channel, and does a peer `url` pointing at the connector get the resumed reply (gap 2)? Not tested.
- **Hardened shared agent:** what can it still do through the `openclaw`, `dispatch_action` and `message` tools? Docker / SSH sandbox backends not tested.
- **Cross-peer memory:** can one peer's facts leak to another through the shared agent's workspace files (`USER.md`, memory tools)? Not tested.
- **Exec approvals:** where does a peer task wait when exec approvals are on, and does it time out? Not tested (approvals were off).
- **Mode 2 details:** a per-agent model override (`agents.entries.shared.model`) pointing at A's endpoint while `main` keeps B's model, and key hot reload. Not tested.
- **Log path:** move the `/tmp/openclaw` log into the state dir (probably `logging.file`). Not tested.
- **`fake_llm.py`:** should merge trailing user messages itself, as `capture_llm.py` does here, so other spikes on OpenClaw get working directives.
- **Docs gap:** report it upstream. The docs describe A2A task persistence and failed-on-stop that 2026.11.3 doesn't ship. Check again on the next release.
