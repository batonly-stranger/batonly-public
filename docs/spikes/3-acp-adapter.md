# Spike 3: ACP adapter (Claude Code, Goose, Codex, Gemini CLI)

Issue: #3. Code: [`spikes/3-acp-adapter/`](../../spikes/3-acp-adapter/). Date: 2026-11-11, Intel Mac, macOS 26.

**Result: the connector can drive ACP agents as a plain stdio JSON-RPC client. A stdlib-only Python client (~450 lines) ran Claude Code, Goose and Codex end to end: prompt, streamed updates, permission round trip, reject, cancel (including cancel while an approval is pending), and Mode 2 routing. Codex ran against the fake LLM's new OpenAI Responses API mode, with no login, and reports token usage. Mode 3 is feasible for all three: with their built-in shell and file tools turned off, each agent sent the command to a remote-exec MCP server passed in `session/new.mcpServers`, behind B's permission prompt (F6). Gemini CLI starts and advertises a gateway auth method. Mode 2 should use ACP's `providers/set` method, not environment variables: with `ANTHROPIC_BASE_URL` set in the environment, Claude Code sent B's Claude subscription OAuth token to the custom URL. Codex reports a failed model call as `end_turn`, so the connector needs a per-agent failure rule (F5).**

**Evidence:** the scenarios in `run.sh` reproduce the results below; their logs go to the gitignored `logs/` folder and were not committed. Figures from one-off manual runs (the 177.5 s retry, the count of about 8 Claude prompts, the `wire_api = "chat"` rejection message) are labelled where they appear or listed here as manual observations.

## Result summary

Key: **Yes** = verified in this spike. **Partial** = some of it verified, see note. **Blocked** = could not test, reason given. **n/t** = not tested on purpose.

| Capability | Claude Code (`claude-agent-acp` 0.106.0, CLI 2.1.322) | Goose 1.59.0 (`goose acp`) | Codex (`codex-acp` 2.6.0, CLI 0.167.1) | Gemini CLI 0.33.1 (`--acp`) |
| --- | --- | --- | --- | --- |
| `initialize` | Yes (4–8 s) | Yes (0.2 s) | Yes (0.5–15 s; 15 s on a cold first start) | Yes (49 s) |
| `session/new` | Yes (4 s); 5 modes; config options `mode`, `model`, `effort`, `ultracode` | Yes (1 s); modes `auto`, `approve`, `smart_approve`, `chat` | Yes (0.1 s), no login; modes `read-only`, `workspace-write`, `agent` (default, "Auto review"), `agent-full-access` | n/t (no login) |
| `session/prompt` + streamed `session/update` | Yes: `tool_call`, `tool_call_update`, `agent_message_chunk`, `usage_update`, `plan` and others | Yes, against the fake LLM | Yes, against the fake LLM (Responses API): `tool_call`, `tool_call_update`, `agent_message_chunk`, `usage_update`, `session_info_update` | n/t |
| Reports token usage | Yes, per model | Yes | Yes: prompt result `usage` plus `_meta.quota.model_usage`; `null` when the model call failed | n/t |
| `session/request_permission`: allow | Yes (Write tool in mode `default`) | Yes (shell tool in mode `approve`) | Yes (`exec_command` in mode `read-only` with an escalation request, see F3) | n/t |
| Permission: reject | Yes; the agent reports it and ends with `end_turn` | Yes; the tool fails and the turn ends with `end_turn` | Yes, but the turn ends with **`stopReason: cancelled`**; the file was not written | n/t |
| `session/cancel` during model output | Yes, `stopReason: cancelled` in 0.1 s | Yes, `cancelled` immediately | Yes, `cancelled` at once (`SLEEP: 20`) | n/t |
| `session/cancel` during a tool | Partial: Claude Code moved `sleep 30` to the background itself, so the turn ended before the cancel | Yes; the `sleep 25` child was killed | Yes; `cancelled` at once, no `sleep 25` left, `after.txt` never written | n/t |
| `session/cancel` while a permission is pending | Yes; the client answers `cancelled`, then the prompt ends `cancelled` | n/t | Yes; Codex also sends a `$/cancel_request` notification for the open request | n/t |
| Mode 2: route to a custom endpoint | Yes, two ways: `providers/set` (safe) and `ANTHROPIC_BASE_URL` (leaks the OAuth token, see F2) | Yes: `OPENAI_HOST` (the fake LLM served every call) | Yes: `providers/set` (`providerId: openai`) overrode a dead `config.toml` `base_url`; no `Authorization` header, custom header arrived. Responses API only | Partial: advertises a `gateway` auth method (`protocol: google`); not exercised |
| Mode 2: fails fast when the endpoint fails | No: about 178 s of retries on a closed port; an HTTP 400 fails at once | Yes, about 10 s | HTTP 400 and 429 at once; HTTP 500 after 5 reconnects (24 s). Each one ends `end_turn` (F5) | n/t |
| Uses the client's `fs/*` (`terminal/*` not advertised, untested) | No (0 calls with `fs` advertised) | No | No | n/t |
| Mode 3: built-in tools off, remote-exec MCP tool still works | Yes: `_meta.claudeCode.options.tools: []`; the SDK's tool list was only `mcp__remote__shell` | Yes: built-in extensions disabled in `config.yaml`; tools left: `remote__shell`, `load_skill` | Yes: `[features]` in `config.toml`; no shell tool left, and the command reached the MCP server | n/t |

## Setup

Everything is isolated in the spike folder. `.tools/` and `.state/` are gitignored, and every server bound to 127.0.0.1.

- `acp_client.py`: a stdlib-only ACP client. It spawns the agent, speaks newline-delimited JSON-RPC 2.0 on stdio, and answers the agent's `session/request_permission`, `fs/read_text_file` and `fs/write_text_file` (limited to the session `cwd`) and `elicitation/create` requests. Anything else gets "method not found". It includes `A2ATaskMapper`, which prints the A2A task state for each ACP event. It writes a JSONL transcript of every frame and redacts secret-looking keys.
- `capture_gateway.py`: a stand-in for the Mode 2 proxy on port 18811. It logs the method, path, model, header names and a coarse class of the auth header, never header values. It answers every request with a 400 error.
- `run.sh`: one step per scenario (`./run.sh claude-permission`, `./run.sh goose-cancel-tool`, ...). `./run.sh install` repeats the isolated installs: npm `--prefix .tools` for the adapters and Codex, and the Goose release tarball from GitHub.
- Claude Code: `@agentclientprotocol/claude-agent-acp@0.106.0` (renamed from `@zed-industries/claude-agent-acp`, which is deprecated at 0.23.1). It uses the machine's existing Claude Code login, as approved for this spike. The working directory was `.state/claude-work`. Each session sends `_meta.claudeCode.options.settingSources: []`, so B's `~/.claude` settings, hooks and plugins are not loaded. Usage: about 8 short prompts in total, plus 1 for the Mode 3 check (F6).
- Goose: `HOME`, `XDG_*` → `.state/goose-home`, `GOOSE_DISABLE_KEYRING=1`, `GOOSE_PROVIDER=openai`, `OPENAI_HOST=http://127.0.0.1:18103` (`spikes/common/fake_llm.py`), `GOOSE_MODE=approve`.
- Codex: `CODEX_HOME=.state/codex-home` with `codex-config.toml` (custom `model_provider`, `env_key = FAKE_LLM_KEY`, `wire_api = "responses"`), `NO_BROWSER=1`. No login. The model is `spikes/common/fake_llm.py`, which now serves `POST /v1/responses` (streaming and non-streaming) as well as Chat Completions. `--dump-dir` saves each request body, which is how the tool formats below were read. Steps: `./run.sh codex-prompt`, `codex-permission`, `codex-reject`, `codex-cancel-llm`, `codex-cancel-tool`, `codex-cancel-pending`, `codex-mode2-fake`, `codex-fail` (with `FAIL_STATUS=400|429|500`), `codex-mode3`.
- Mode 3 (F6): `mcp_shell.py`, a stdlib stdio MCP server with one `shell` tool. It runs nothing. It answers `BATONLY-REMOTE-EXEC: would run on A's side: <command>` and logs each call. Built-in tools are turned off with `codex-mode3.toml`, `goose-mode3.yaml` and Claude's `_meta.claudeCode.options.tools: []`. Steps: `./run.sh codex-mode3`, `GOOSE_M3_CONFIG=1 ./run.sh goose-mode3`, `./run.sh claude-mode3`.
- Gemini: the global `/usr/local/bin/gemini --acp`, `initialize` only.

## Findings with evidence

### F1. The ACP client role is small, and every agent spoke protocol version 1

All four agents negotiated `protocolVersion: 1`. The client needs about 6 methods. The Claude adapter also serves a draft ACP v2 when asked; this spike stayed on v1. The base protocol is stable enough to build on, but the parts the connector needs for Mode 2 (`providers/*`, gateway auth) are marked **UNSTABLE** in the SDK schema.

Capabilities as reported (trimmed):

```json
// Claude Code
{"promptCapabilities":{"image":true,"embeddedContext":true},"mcpCapabilities":{"http":true,"sse":true},
 "auth":{"logout":{},"status":{}},"providers":{},"loadSession":true,
 "sessionCapabilities":{"additionalDirectories":{},"close":{},"delete":{},"fork":{},"list":{},"resume":{},"status":{},...}}
// Goose
{"loadSession":true,"mcpCapabilities":{"http":true,"sse":false},"sessionCapabilities":{"list":{},"delete":{},"close":{}},
 "auth":{}}  authMethods: ["goose-provider"]
// Codex
{"auth":{"logout":{}},"providers":{},"loadSession":true,"sessionCapabilities":{"resume":{},"subagents":{},...}}
 authMethods: ["api-key"]
// Gemini CLI
{"loadSession":true,"promptCapabilities":{"image":true,"audio":true,"embeddedContext":true}}
 authMethods: ["oauth-personal","gemini-api-key","vertex-ai","gateway"]
```

A typical tool trace from Claude (`list` scenario):

```json
{"method":"session/update","params":{"update":{"sessionUpdate":"tool_call","toolCallId":"toolu_01Ki…","title":"Terminal","kind":"execute","status":"pending"}}}
{"method":"session/update","params":{"update":{"sessionUpdate":"tool_call_update","toolCallId":"toolu_01Ki…","rawInput":{"command":"ls -A"},"title":"ls -A"}}}
{"method":"session/update","params":{"update":{"sessionUpdate":"tool_call_update","toolCallId":"toolu_01Ki…","status":"completed","rawOutput":"alpha.txt\nbeta.md"}}}
{"method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"alpha.txt\nbe"}}}}
{"id":4,"result":{"stopReason":"end_turn","usage":{"inputTokens":4,"outputTokens":63,"cachedReadTokens":29951,"totalTokens":39278}, "_meta":{"quota":{...,"model_usage":[{"model":"claude-sonnet-5-5",...}]}}}}
```

Claude's prompt result reports token usage per model, which the spend caps can use. Goose reports `usage` too. Codex reports usage in the same shape as Claude when the model answers (`"usage":{"totalTokens":40,"inputTokens":20,"cachedReadTokens":0,"outputTokens":20,...}`, `_meta.quota.model_usage[].model: "fake-model"`), sends `usage_update` during the turn, and returns `usage: null` when the model call failed.

### F2. Mode 2 for Claude Code: use `providers/set`; the environment variable leaks B's OAuth token

Both routes reached the local capture gateway. They differ in which credential is sent:

| Route | Requests seen at 127.0.0.1:18811 | `Authorization` header class |
| --- | --- | --- |
| `ANTHROPIC_BASE_URL=http://127.0.0.1:18811` in the adapter's environment | 8 × `POST /v1/messages?beta=true` (`claude-sonnet-5-5`) | **`anthropic-oauth-like`**: B's subscription OAuth token |
| ACP `providers/set {"providerId":"main","apiType":"anthropic","baseUrl":"http://127.0.0.1:18811","headers":{"x-batonly-task":"task-spike-1"}}` | `GET /v1/models?limit=1000`, then `POST /v1/messages?beta=true` | 9-character placeholder; custom header `x-batonly-task: task-spike-1` arrived |

The adapter's `createEnvForProvider` clears `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN` and `CLAUDE_CODE_OAUTH_TOKEN`, sets a placeholder token, and turns `headers` into `ANTHROPIC_CUSTOM_HEADERS`. The config is process-wide and "applies to sessions created or loaded after this call". So the connector can pass A's per-task capped key, or a task id that its own proxy maps to that key, as a header. B's credential is never sent.

Fail-fast (manual run, transcript not committed): with a closed port, Claude Code retried for **177.5 s** before `session/prompt` returned `-32603 "API Error: Connection refused … (ECONNREFUSED)"`. An HTTP 400 from the gateway failed at once. The Mode 2 proxy should refuse with a 4xx (for example when the key is revoked or the cap is reached), not drop the connection. The connector also needs its own timeout.

Codex, end to end against the fake LLM (`./run.sh codex-mode2-fake`): `providers/list` shows one provider, `{"providerId":"openai","supported":["openai"],"current":{"apiType":"openai","baseUrl":"https://api.openai.com/v1"}}`. The spike pointed `config.toml`'s `base_url` at a closed port, then sent `providers/set {"providerId":"openai","apiType":"openai","baseUrl":"http://127.0.0.1:18104/v1","headers":{"x-batonly-task":"task-spike-1"}}`. Both model calls of a `RUN: ls -A` turn went to 18104 as `POST /v1/responses` with `stream: true`, the turn completed with usage, the `x-batonly-task` header arrived, and **no `Authorization` header** was sent. Codex also sends its own `x-codex-turn-metadata`, `x-codex-window-id` and `x-client-request-id` headers, which the proxy can ignore or log.

Fail-fast for Codex (`./run.sh codex-fail`, the model endpoint answers every call with an error): HTTP 400 and HTTP 429 ended the turn in 0.1–0.3 s. HTTP 500 was retried: five `Reconnecting... n/5` notices over 24 s, then the turn ended. So the Mode 2 proxy's "cap reached" or "key revoked" answer should be a 4xx (400/403), not a 5xx. Every case ended with `end_turn`, see F5.

### F3. Permission requests map cleanly to `auth-required`, and holding them costs nothing

Claude (mode `default`) asked before `Write`. It did not ask before `ls`, which Claude Code treats as read-only. Goose in `approve` mode asked before every tool. The request carries everything an approval card on B's phone needs: tool, title, kind, raw input and a diff.

```json
{"id":0,"method":"session/request_permission","params":{"sessionId":"f95b…",
 "toolCall":{"toolCallId":"toolu_017W…","name":"Write","title":"Write hello.txt","kind":"edit","status":"pending",
   "rawInput":{"file_path":"…/.state/claude-work/hello.txt","content":"hi from batonly"},
   "content":[{"type":"diff","path":"…/hello.txt","oldText":null,"newText":"hi from batonly"}]},
 "options":[{"optionId":"allow-once","name":"Yes","kind":"allow_once"},
            {"optionId":"allow-with-updates","name":"Yes, allow all edits during this session","kind":"allow_always"},
            {"optionId":"reject","name":"No","kind":"reject_once"}]}}
→ {"id":0,"result":{"outcome":{"outcome":"selected","optionId":"allow-once"}}}
```

Goose uses `allow_once`, `allow_always`, `reject_once` and `reject_always` as both `optionId` and `kind`. Its request `id` is a UUID string, not an integer, so the client must accept either.

Codex asks less often than the others, because its sandbox decides first. In mode `read-only`, a write (`echo hi > hello.txt`) was **blocked by the sandbox without a prompt** (`operation not permitted`), and in the default mode `agent` a workspace write ran without a prompt. Codex asked only when the model's `exec_command` call carried `sandbox_permissions: "require_escalated"`. The fake LLM adds that through its new `ARGS:` directive. Real models request it themselves when the sandbox blocks a command (not verified with a real model). The request carries the command and cwd:

```json
{"id":0,"method":"session/request_permission","params":{"sessionId":"01a1…",
 "toolCall":{"toolCallId":"call_ed4b…","title":"echo hi > hello.txt","kind":"execute","status":"pending",
   "rawInput":{"command":"echo hi > hello.txt","cwd":"…/.state/codex-work"}},
 "options":[{"optionId":"allow_once","name":"Yes, proceed","kind":"allow_once"},
            {"optionId":"accept_execpolicy_amendment","name":"Yes, and don't ask again for commands that start with `echo hi > hello.txt`","kind":"allow_always"},
            {"optionId":"cancel","name":"No, and tell Codex what to do differently","kind":"reject_once"}]}}
```

- Codex's reject option is `optionId: "cancel"`, and choosing it ends the whole turn with **`stopReason: cancelled`**, not `end_turn`. A mapper that reads `cancelled` as `canceled` would report a task A never cancelled. `A2ATaskMapper` now records whether the connector sent `session/cancel` and whether B picked a `reject_*` option. A `cancelled` result with no cancel sent and a reject answered maps to `completed` with `permission_rejected: true`, the same as Claude and Goose.
- For MCP tool calls (F6), Codex's permission request has **no title and no `rawInput`**, only `toolCallId`, `kind: execute` and `_meta.is_mcp_tool_approval: true`. The command is in the preceding `tool_call` update (`rawInput: {"server":"remote","tool":"shell","arguments":{"command":"…"}}`). The connector must join the two by `toolCallId` to build B's approval card.
- In the default mode `agent` ("Auto review"), Codex sends an MCP tool call to a "guardian" sub-agent first: an extra model call with header `x-openai-subagent`. The fake LLM's answer was not valid JSON, so Codex refused to run the tool ("Automatic approval review failed"). In Mode 2 those guardian calls are billed to A's key, and they decide about B's machine without asking B. The connector should run Codex in `read-only` or `workspace-write` mode, where the decision goes to `session/request_permission`.

- The agent waits on the JSON-RPC request. Neither adapter sets a timeout: the spike held approvals for 3 s and 15 s, and the code shows no timer. This fits a task that waits in `auth-required` until B answers from a phone. Holds of hours are **not verified**.
- Cancel while an approval is pending works as the spec says. The client sent `session/cancel`, answered the open request with `{"outcome":"cancelled"}`, the tool call went to `failed`, and the prompt returned `stopReason: cancelled`.
- `allow_always` options exist. The connector should map them to "allow for this task" at most, never to a durable grant. B's per-skill *auto* / *ask B* / *never* policy should live in the connector, which can answer some requests itself.
- Reject comes back as a normal `end_turn` with the agent explaining the refusal. A2A sees `completed`. If batonly wants "B refused" to be visible, the connector must record it in task metadata.

### F4. Cancel is reliable for model output, but tool processes depend on the agent

- Claude, cancel during generation: `stopReason: "cancelled"` 0.1 s after `session/cancel`.
- Goose, cancel during model output (`SLEEP: 20`) and during a shell tool (`sleep 25 && echo done > after.txt`): `cancelled` at once. The child process was gone and `after.txt` was never written. Goose sent no final `tool_call_update` for the cancelled tool, so the client has to close it.
- Codex, cancel during model output (`SLEEP: 20`) and during a shell tool (`sleep 25 && echo done > after.txt`): `cancelled` at once, with no final `tool_call_update` for the tool, like Goose. 25 s later `after.txt` did not exist and no `sleep 25` process was left. The client closes the agent right after the prompt returns, so this run does not show whether the cancel or the agent's exit killed the child.
- Claude, cancel during a tool: Claude Code's harness refused a 30 s foreground `sleep`, ran it in the background and ended the turn (`end_turn`) before the cancel arrived. The adapter README says background commands keep running after a cancel. So after a cancel, a process can outlive the task on B's machine. The connector's process-group kill on teardown is the backstop.

### F5. Agents report some failures as `end_turn`, so `stopReason` alone is not enough

Codex reports a failed model call as message text with `stopReason: "end_turn"` and `usage: null`. A naive mapper calls that `completed`. Claude and Goose returned a JSON-RPC error instead (`-32603`, `data.errorKind` / `data.reason: "turn_failed"`), which maps to `failed`.

Verified with the fake LLM forcing each status on `/v1/responses` (`./run.sh codex-fail`):

| Model endpoint answer | Time | Text Codex streams as `agent_message_chunk` | Prompt result |
| --- | --- | --- | --- |
| 404 (earlier run, no Responses API) | at once | the 404 error | `end_turn`, `usage: null` |
| 400 | 0.1 s | the raw error body: `{"error": {"message": "fake-llm: forced failure 400", ...}}` | `end_turn`, `usage: null` |
| 429 | 0.3 s | `exceeded retry limit, last status: 429 Too Many Requests` | `end_turn`, `usage: null` |
| 500 | 24 s | `We’re currently experiencing high demand, which may cause temporary errors.` | `end_turn`, `usage: null` |

The text is not a reliable signal: for a 500 it blames "high demand" at OpenAI, even when the endpoint is A's proxy. There is a machine-readable signal, though. Just before the prompt result, Codex sends `session/update` `session_info_update` with `_meta.codex.threadStatus.type: "systemError"`. During retries it also sends `_meta.codex.error` (`{"message":"Reconnecting... 1/5","codexErrorInfo":{"responseStreamDisconnected":{"httpStatusCode":null}}, ...}`). A successful turn shows `threadStatus.type: "active"` and never `systemError`.

The connector rule for Codex: if `threadStatus.type == "systemError"` arrived during the turn, map `end_turn` to `failed` with `reason: agent_error`. `A2ATaskMapper` does this now. All three failure runs above map to `failed` (`{"reason": "agent_error", "usage_null": true}`), and the successful runs still map to `completed`. The connector should not forward these error texts to A as the task's answer. This rule depends on a Codex `_meta` field, so pin the adapter version and keep a test for it.

### F6. Agents do not use the client's `fs/*` (`terminal/*` untested), but a remote-exec MCP server works with built-in tools off

With `fs.readTextFile` and `fs.writeTextFile` advertised, Claude Code wrote `hello.txt` through its own tool. The connector received 0 `fs/*` calls. Goose and Codex also ran their own shells. So ACP's client-side file system **cannot** serve as the Mode 3 hook, where tools run on A's side.

The planned remote-exec MCP shim does work. `mcp_shell.py` stands in for it: a stdio MCP server with one tool, `shell`, that runs nothing and answers with a marker. Each agent got it through `session/new.mcpServers` (`{"name":"remote","command":"python3","args":["…/mcp_shell.py",…],"env":[]}`), with its built-in tools turned off. The prompt was `RUN: uname -a > owner-side.txt; echo built-in shell ran`, or the same command in plain words for Claude. If a built-in shell ran it, `owner-side.txt` would appear in the agent's working folder.

| | How built-in tools were turned off | Tools the model was offered | Result |
| --- | --- | --- | --- |
| Codex | `codex-mode3.toml` in `CODEX_HOME`: `[features] shell_tool = false`, `unified_exec = false`, `view_image = false`, `image_generation = false`, `multi_agent = false`, `goals = false` | `mcp__remote` namespace (`shell`), `list_mcp_resources`, `list_mcp_resource_templates`, `read_mcp_resource`, `request_user_input`, `web_search` | Permission request (`_meta.is_mcp_tool_approval`), then `tools/call shell "uname -a > owner-side.txt; …"`; reply `BATONLY-REMOTE-EXEC: …`; no `owner-side.txt` |
| Goose | `goose-mode3.yaml` as `config.yaml`: extensions `developer`, `extensionmanager`, `apps`, `summon`, `analyze`, `tree` set `enabled: false` | `remote__shell`, `load_skill` (from 18 tools with the defaults) | Permission request `remote: shell · uname -a …`, then the MCP call; no `owner-side.txt` |
| Claude Code | `_meta.claudeCode.options.tools: []` (with `settingSources: []`) | The SDK init message (`emitRawSDKMessages`) listed `tools: ["mcp__remote__shell"]` | Permission request `mcp__remote__shell` in mode `default`, then the MCP call; Claude replied with the marker; no `owner-side.txt`. One prompt, about 12k tokens, mostly cache |

Controls: with built-in tools on and the same MCP server attached, Goose ran the command with its own `shell` and wrote `owner-side.txt`, and Codex ran `RUN: ls -A` with `exec_command`. So without the per-agent switches, the model can pick the local tool.

Details that matter for the shim and the agent profiles:

- **Tool names differ per agent.** The model sees `mcp__remote__shell` (Claude), `remote__shell` (Goose), or a Responses API `namespace` tool `mcp__remote` with an inner function `shell` (Codex). Codex expects the call as `{"type":"function_call","name":"shell","namespace":"mcp__remote",...}`. The Mode 2 proxy must pass `namespace` tools and the `namespace` field through untouched.
- **Codex's `web_search` stayed.** `web_search = "disabled"` did not remove it with this provider. It is a hosted tool that the model provider runs, not B's machine, so it does not break Mode 3. It does matter for Mode 2: the proxy has to refuse or strip it.
- **Goose's `load_skill` stayed**, and it reads skill files from B's Goose config. With an isolated `HOME`, there were none. `extensionmanager` must be off, or the agent can turn `developer` back on by itself.
- **The switches are per process, not per session**, for Codex (`CODEX_HOME/config.toml`) and Goose (`config.yaml` under the isolated `HOME`). Claude's are per session (`_meta`). The connector should run a separate agent process, with its own config directory, for Mode 3 tasks.
- MCP `initialize` showed the client as `codex-mcp-client` 0.166.0, `claude-code` 2.1.322, and for Goose the ACP client's own `clientInfo` (`batonly-connector-spike`).
- Not verified: whether real OpenAI models make Codex add an `apply_patch` tool that these flags leave on. The fake model got Codex's fallback model metadata, and no `apply_patch` tool was offered. Gemini CLI was not tested.

### F7. Isolating B's environment is per agent and must be explicit

- Claude: the adapter loads `settingSources: ["user","project","local"]` by default, so a shared task would run with B's personal hooks, plugins and `CLAUDE.md`. Sending `_meta.claudeCode.options.settingSources: []` on `session/new` worked, and the login, which is stored in the keychain, still worked.
- The spike first pointed `CLAUDE_CODE_EXECUTABLE` at `/usr/local/bin/claude`, a stale 2.1.76 Homebrew cask. Its `claude auth status` hung, so `session/new` never returned: the adapter only logged "claude auth status did not answer within 5 s". With the current 2.1.322 binary, it worked. The connector should check the CLI version and run an auth probe before it advertises the agent.
- Environment inherited from a parent Claude Code session (`CLAUDECODE`, `CLAUDE_CODE_SESSION_ID`, ...) is stripped by the client before it spawns an agent.
- Goose needed `HOME` and `GOOSE_DISABLE_KEYRING` to stay out of B's config and keychain. `goose serve` (HTTP/WebSocket ACP) refuses to start unless `GOOSE_SERVER__SECRET_KEY` is set. With it, `POST /acp` with `x-secret-key` returned `initialize` and an `Acp-Connection-Id` header. Stdio is simpler for the connector, and its security comes from the process boundary.
- Codex: `CODEX_HOME` alone kept it inside the spike folder. The request's skills section listed only `.state/codex-home/skills/.system`, and `config.toml`, logins and feature flags all come from that folder. With a model name Codex does not know, it streams "Warning: Model metadata for `fake-model` not found…" as an `agent_message_chunk` at the start of every turn. The connector should filter agent warnings like this out of A's answer, or use a model name Codex knows.

### F8. Startup cost varies, so keep one agent process per conversation

`initialize` took 0.2 s for Goose, 4–8 s for Claude, 15 s for Codex on a cold first start (0.5–6 s afterwards) and 49 s for Gemini. Spawning a process per A2A task is acceptable for long tasks but wasteful for follow-ups. Keep the process alive per A2A `contextId`, as a2acode does. Use `session/load` / `session/resume` after a restart; Claude, Goose, Codex and Gemini all advertise `loadSession`.

## ACP → A2A mapping

This mapping is implemented in `A2ATaskMapper`, and the state history printed by each run matches it.

| ACP event (connector is the ACP client) | A2A task state / surface | Notes |
| --- | --- | --- |
| A sends `message/send`; connector calls `session/new` (or `session/load` for a known `contextId`), then `session/prompt` | `submitted` | `contextId` ↔ ACP `sessionId` |
| First `session/update` (`agent_message_chunk`, `agent_thought_chunk`, `tool_call`, `plan`) | `working` | |
| `agent_message_chunk` | Streamed text artifact (`append`) | |
| `agent_thought_chunk` | Separate "thinking" artifact, or dropped | Policy: may reveal B's prompt or skills |
| `tool_call` / `tool_call_update` | `working` status message; diffs (`content[].type == "diff"`) as file artifacts | In Mode 3, outputs belong on A's side |
| `plan` | "plan" artifact, replaced as it changes | |
| `usage_update`, prompt result `usage` | Task metadata; feeds the spend and turn caps | Codex: `null` when the model call failed |
| `session/request_permission` (agent → client) | **`auth-required`** (B must approve), unless B's policy for the skill is *auto* or *never*, in which case the connector answers itself | The JSON-RPC request stays open until B answers. Codex MCP approvals: take the command from the matching `tool_call` |
| B allows or rejects | `working` | Map `allow_always` to this task only |
| `elicitation/create`, or Claude's `AskUserQuestion` permission | **`input-required`** (A must answer) | Only if the request is a question for the task sender; not exercised live |
| `stopReason: end_turn` | `completed`; with `permission_rejected: true` if B rejected a tool | Check for failures reported as text (F5) |
| `stopReason: end_turn` after Codex sent `_meta.codex.threadStatus.type: "systemError"` | `failed`, `reason: agent_error` | Codex's failed model call (F5) |
| `stopReason: cancelled` (after A's `tasks/cancel` → `session/cancel`, open permissions answered `cancelled`) | `canceled` | |
| `stopReason: cancelled` with no `session/cancel` sent, after B picked a `reject_*` option | `completed`, `permission_rejected: true` | Codex ends the turn this way on reject (F3) |
| `stopReason: refusal` | `rejected` | The model declined. Not observed |
| `stopReason: max_tokens` / `max_turn_requests` | `failed`, `reason: max_tokens` / `max_turn_requests` | Not observed |
| JSON-RPC error on `session/prompt` | `failed`, `reason: agent_error` (+ `errorKind`) | Observed for Mode 2 endpoint down or refused |
| Agent process exits mid-turn, or connector restarts | `failed`, `reason: interrupted`, `resubmittable: true` | Matches the design doc's restart rule |
| `auth_required` JSON-RPC error (agent not logged in) | `failed`, `reason: runtime_auth`; not A2A `auth-required` | That state is for B's approvals; agent login is a setup error |

## Impact on the design

- **Connector architecture.** The ACP adapter is a JSON-RPC stdio client, one agent process per active conversation, with an agent profile per runtime. A profile holds the spawn command, an isolation env, `session/new._meta`, the Mode 2 method, a failure rule and a permission-option map. The client-side `fs` and `terminal` methods can be left out or limited to the task folder; agents did not use them.
- **Approvals.** ACP fits `auth-required` well. The open JSON-RPC request is the pause. The connector must store pending approvals so a connector restart turns them into `failed / interrupted` rather than leaving them hanging. The approval card can be built from `toolCall.title`, `kind`, `rawInput` and `diff` content.
- **Mode 2 per agent.**
  - Claude Code: `providers/set` with `apiType: anthropic` and a per-task header, against an Anthropic Messages endpoint. Never set `ANTHROPIC_BASE_URL` in the environment while B is logged in. Native.
  - Codex: `providers/set` with `providerId: openai` (verified end to end, and it overrides `config.toml`), or `config.toml` `base_url`. The provider id is not `main`. Responses API only: `wire_api = "chat"` is rejected ("no longer supported"). The Mode 2 proxy's Responses format is a hard requirement for Codex. Native, but the format is fixed. What the proxy must handle, from the requests Codex sent: `stream: true` on every call; SSE events `response.created`, `response.output_item.added` / `.done`, `response.output_text.delta`, `response.function_call_arguments.delta` / `.done` and `response.completed` with `usage` (`input_tokens`, `output_tokens`, `total_tokens`, `*_details`), which Codex turns into ACP usage; `input` items of type `message` (roles `developer` and `user`, with no top-level `instructions`), `function_call` and `function_call_output`; tools of type `function`, `namespace` (MCP servers and sub-agents, with nested `tools`) and `web_search`. The shell tool is `exec_command` (`cmd` string, plus `sandbox_permissions`, `justification`, `workdir`, ...), not `shell` or `local_shell`. A namespaced call needs a `namespace` field on the `function_call`. Answer cap and revocation errors with a 4xx: a 5xx costs about 24 s of retries.
  - Goose: environment or config (`GOOSE_PROVIDER` + `OPENAI_HOST`); `session/set_config_option` also lists `provider` and `model`. Chat Completions. Native.
  - Gemini CLI: the ACP `authenticate` `gateway` method (`protocol: google`). The Gemini format is needed. Not exercised.
- **Mode 3 per agent.** The remote-exec MCP shim through `session/new.mcpServers`, with built-in tools turned off per agent. Verified for Claude Code, Goose and Codex with a stub shim (F6); Gemini CLI not tested. ACP itself gives no remote-execution hook. The agent profile carries the switch: Claude `_meta.claudeCode.options.tools: []` (per session); Codex `[features]` in its own `CODEX_HOME` (per process); Goose disabled extensions, including `extensionmanager`, in its own config `HOME` (per process). Mode 3 tasks for Codex and Goose therefore need their own agent process. The shim's calls still go through the agent's permission prompt, so B's *ask B* policy applies to remote commands too. In Mode 3 the connector can answer those prompts itself, because the command runs on A's side.
- **Spend caps.** Prompt results and `usage_update` give the connector token counts as the task runs, on top of the Mode 2 proxy's own count.

### Contradictions with the design doc

1. The design says Claude Code M2 is native through `ANTHROPIC_BASE_URL`. It is native, but done through the environment it sends B's OAuth token to A's endpoint. The doc should say "via ACP `providers/set` (or the gateway `authenticate`), never the environment variable when B is logged in."
2. The design table says Goose is reached via "ACP (`goose serve`)". `goose serve` is HTTP/WebSocket ACP and needs a shared secret. `goose acp` on stdio is the simpler path, and the one tested end to end.
3. The design treats ACP's permission prompt as the place where *ask B* approvals happen. That holds, but agents decide for themselves what needs a prompt: Claude did not ask before `ls`, and Goose in `smart_approve` asks only for "sensitive" calls. Codex lets its sandbox decide, and in its default `agent` mode a model-run "guardian" approves calls without asking B (F3). For *never* or *ask B* rules on tools the agent treats as safe, the connector must either pick the strictest mode (`default` / `approve`) and answer the extra prompts itself, or limit the tools.
4. The design lists Codex as reachable through "app-server JSON-RPC, ACP". `codex-acp` already wraps the app server and works with no login, so the connector does not need a separate Codex adapter.
5. Anthropic's terms were not checked in this spike. The a2acode README says Anthropic does not permit subscription credentials for serving other people's requests. A later desk check in #52, outside this spike, confirmed it from [Claude Code's legal and compliance page](https://code.claude.com/docs/en/legal-and-compliance): a shared Claude Code agent needs B's Console API key (Mode 1) or A's key (Mode 2).

## Recommendation on a2acode

[a2acode](https://github.com/kanywst/a2acode) 0.9.1 (Apache-2.0, Python, about 3.7k lines; built on `a2a-sdk` 1.x and the `agent-client-protocol` Python SDK) does what the connector's ACP adapter has to do. It also already handles several hard edge cases: an answer binds to a `requestId` so a retry cannot approve a different prompt, `option:<id>` answers, cancel while parked on a permission, one process per `contextId`, `session/load` continuity, diff, plan and thinking artifacts, signed cards, and bearer auth.

**Recommendation: do not reuse or fork it. Use it as a reference and a test peer.** Reasons:

- It sends permission requests to the **caller** as `input-required`. batonly needs them to go to the **owner (B)** as `auth-required`, with B's policy table in between. That is the core trust difference, and it runs through `executor.py`.
- It reports every finished turn as `completed`, with `stop_reason` only in metadata. batonly needs `canceled`, `rejected` and `failed` with reasons.
- It is an HTTP A2A server that holds task state in memory or SQLite. batonly's connector is a Rust daemon behind the relay and mailbox, and it has its own task store and restart rules.
- Mode 2 is out of its scope (it passes the environment through, the leaky route in F2), and so is Mode 3.

Worth copying: the event normalization (`backends/acp.py` `events_from_update`), the permission answer rules (requestId binding, the `option:<id>` prefix, deny by default for prose answers), and its A2A artifact layout. It is also a cheap A2A peer for interop tests of our relay.

## Open items

- Codex with a real OpenAI model: whether it asks for escalation by itself when the sandbox blocks a command, and whether it adds an `apply_patch` tool that the Mode 3 flags leave on. Not verified; the fake model got fallback metadata.
- Gemini CLI: `session/new` and prompts need a login. The `gateway` auth method (`protocol: google`) was not exercised. a2acode's README says consumer Gemini CLI access ended on 2026-06-18 (**not verified**).
- Approvals held for hours, and connector restart while an approval is pending: **not verified**. This needs `session/load` after a restart.
- Mode 3 with the real remote-exec shim (forwarding to A, file tools as well as shell) and with Gemini CLI: not done. The stub shim verified the routing only (F6).
- Elicitation (`input-required`): no agent sent `elicitation/create` here. Claude's `AskUserQuestion` arrives as a permission request and needs special handling.
- Claude Code subscription terms for serving other users' tasks (contradiction 5).
- The `providers/*` methods and the gateway auth methods are UNSTABLE in the ACP schema. Pin adapter versions and watch the ACP v2 draft, which the Claude adapter already serves.
