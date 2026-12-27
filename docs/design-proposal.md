# Batonly: Research & Design Proposal

Cross-user AI agent delegation. Last updated Nov 12, 2026. This file is the source of truth; edit it through pull requests to `develop`.

## Summary

**Build a desktop app for A, a small connector daemon for B, and an end-to-end encrypted relay with a mailbox between them. Use A2A v1.0 as the task protocol, spoken only on B's localhost.** Both sides dial out, so it works behind any home router. B's agent is never exposed to the internet, and results reach A even if A was offline when the task finished.

- **Protocol:** A2A v1.0 (stable since March 2026, now under the Agentic AI Foundation) is still the standard for agent-to-agent delegation, and OpenClaw and Hermes Agent both support it natively. No newer protocol replaces it. IBM's ACP merged into it, and MCP is for agent-to-tool calls. A different, editor-facing ACP (Agent Client Protocol) is what most coding agents speak, so B's connector also accepts it.
- **Runtime compatibility (research, not a support list):** 31 of 35 runtimes checked could work under the design. Batonly supports a runtime only at a pinned version that passes its support test suite, which is the vendor's job ([scope.md](dev/scope.md)); today that is OpenClaw and Hermes. OpenClaw, Hermes, LangGraph, Microsoft Agent Framework, ADK, CrewAI, Strands and Agent Zero connect over A2A. Claude Code, Codex, Gemini CLI, Goose, Copilot, Cursor, OpenCode and Cline connect over ACP. The rest use small HTTP or CLI wrappers. Manus, ChatGPT agent, Roo Code and Bedrock AgentCore are out because they are cloud-only or discontinued.
- **Compute on A's side: yes, at three levels.** *Mode 2 (recommended default):* A pays for model tokens with a capped, per-task key; works for 29 of the 31. *Mode 3 (opt-in):* B's agent thinks on B's machine, but every tool runs in a microVM on A's side, at A's cost. A sees the shared agent's persona files and skills, so B curates them. Seven runtimes support this natively; most others get it through a remote-exec MCP shim. *Mode 4:* a signed copy of B's agent runs entirely on A, at the cost of exposing B's skills.
- **Sandboxes:** CubeSandbox suits a Linux server but does not run on Mac or Windows laptops, and porting it would take person-years. Plain Docker isolation is too weak. Use one E2B-style interface with Microsandbox (laptops), CubeSandbox or self-hosted E2B (servers), and E2B, Modal or Vercel (cloud) behind it. **Narrowed (owner, 2026-12-01, #21):** Batonly ships the local Microsandbox backend only, on A's own machine: macOS on Apple Silicon and Windows x86_64 (Linux A: no date, it needs a KVM machine (#942)); there is no cloud sandbox backend, and Mode 3 is not offered on Intel Macs (owner, 2026-12-01, #21).
- **Ranking:** 1) relay-brokered connector, 2) P2P transport with our connector, 3) direct mode with no connector, 4) agent clone only, 5) fully hosted platform, 6) chat-channel bridge. Option 1 is the only one that meets every requirement.
- **First step:** six phase-0 spikes (OpenClaw, Hermes and ACP adapters; Microsandbox on three operating systems; per-task SSH backend; capped keys; results below), then an MVP that starts with the protocol spec and CI and ends with an automated test of its exit gate. Runtime order: OpenClaw and Hermes (MVP), then Claude Code and Codex (Phase 3). Goose and OpenHands adapters are not planned (owner, 2026-12-01, #28): they are supported only if they pass the support test suite.

## Phase 0 results

**The design holds, but both MVP runtimes have more gaps than their docs say, and Mode 3 exposes more of B's agent than assumed.** Each spike's write-up has the evidence. Spikes ran on 2026-11-11 against OpenClaw 2026.11.3 and Hermes Agent `b5f15a6`, with a scripted fake model and no real keys.

| Spike | Result | Design impact | Write-up |
| --- | --- | --- | --- |
| #1 OpenClaw A2A | Pass with gaps. Submit and poll work. No streaming, push, cancel or file parts; a reply over 1 MiB strands the task; tasks lost on restart, even completed ones, while OpenClaw re-runs the interrupted turn itself | Per-runtime submit strategy; connector keeps its own copy of results; check for a re-run before resubmitting; shared agent needs a tool deny list, not just a separate agent | [spike #1](spikes/1-openclaw-a2a.md) |
| #2 Hermes A2A | Pass with gaps. `SendMessage` always blocks; the stream has no progress; cancel doesn't stop the turn; file parts are described, not delivered; push to loopback blocked with peer tokens; tasks lost on restart; false empty `COMPLETED` during warm-up | Submit by stream; readiness gate; tool policy via `agent.disabled_toolsets`; one gateway per host, so shared profiles are routes | [spike #2](spikes/2-hermes-a2a.md) |
| #3 ACP adapter | Pass for Claude Code, Goose and Codex end to end (Codex against a Responses API fake model); Gemini CLI starts only. With built-in tools off, all three sent commands to a remote-exec MCP server instead | Mode 2 for Claude Code via `providers/set` only, since `ANTHROPIC_BASE_URL` leaks B's OAuth token; ACP agents ignore client `fs/*` and `terminal/*`, so Mode 3 uses the MCP shim, now verified. Codex reports a failed model call as `end_turn`, so the connector watches its `systemError` status; the Mode 2 proxy's Responses format must stream, pass namespace tools through and answer caps with a 4xx; run Codex in `read-only` or `workspace-write`, not `agent` mode | [spike #3](spikes/3-acp-adapter.md) |
| #4 Microsandbox | Pass on Apple Silicon (ready in ~280 ms, ~115 MiB per idle sandbox); Linux works but was timed only in a nested VM; Windows x86_64 partial pass on Windows Server 2025 in Azure (~2.4 s to ready, nested): sandboxes, mounts and relaxed allowlists work, but TLS interception fails for model APIs (upstream #1983); Intel Mac unsupported; Windows ARM untested | Adopt on Apple Silicon, Linux and Windows x86_64; Intel Macs use a cloud sandbox (superseded 2026-12-01, #21: no cloud backend, no Mode 3 on Intel Macs); strict egress profile (deny by default, host rules, no general DNS), relaxed on Windows; keys injected as placeholders on Mac and Linux, but Windows needs our own key proxy (#17); work on the guest disk and copy out without following symlinks; size per task; #7 closed | [spike #4](spikes/4-microsandbox.md) |
| #5 Per-task SSH backend | Yes for both, no restart: per agent (OpenClaw) or per profile (Hermes), hot-added. Both copy the shared agent's persona or skills into A's sandbox; Hermes syncs edited skills back into B's default profile | Mode 3 clones a short-lived agent or profile per task; connector owns the SSH config; throwaway `HERMES_HOME` per task until upstream fixes sync-back | [spike #5](spikes/5-ssh-backend.md) |
| #6 Capped key round trip | Pass with a soft cap. Mint, PATCH, revoke and `expires_at` all work and apply within about 1–2 s. Billing matches each response's `usage.cost` exactly. But the limit is checked only when a request starts, against usage that lags by about 15 s. A running stream is never cut off, by the cap or by DELETE, so one stream spent 6× its cap and five parallel requests spent 24×. Errors: 403 for the cap, 401 for revoked or expired keys | The Mode 2 proxy enforces the real cap (clamps `max_tokens`, one request at a time, meters `usage.cost`), and the OpenRouter limit is the backstop. The dead-man switch uses `expires_at` first and the sweeper second. Per-day budgets use `limit_reset: "daily"` or a workspace budget | [spike #6](spikes/6-capped-keys.md) |
| #8 Open questions | CubeSandbox is Apache-2.0; only gateways mint capped keys by API; unverified runtime claims confirmed except AutoGPT M2, and Letta's Mode 2 and 3 support is legacy-only; relay options brief written | First-party providers go through A's own capping proxy; compatibility table corrected; relay decision still open | [spike #8](spikes/8-open-questions.md) |

## Problem and requirements

Person A wants to hand a task to an AI agent that lives on Person B's computer, then get the result back on A's own machine. B's agents (for example OpenClaw or Hermes Agent) already have skills, memory and tools, and can run long, multi-step jobs. Both A and B are individual end users on ordinary home or laptop internet connections. There is no shared company network.

### Actors

- **A (requester):** sends a task, watches progress, receives artifacts, and may supply compute and model keys.
- **B (provider):** owns one or more agents, decides who can use them, and decides which skills are shared.
- **Agent:** a long-running local process on B's machine (or a packaged copy of it) that does the work.

### Functional requirements

| # | Requirement | Notes |
| --- | --- | --- |
| F1 | A discovers which of B's agents and skills are shared with them | Capability card per agent |
| F2 | A sends a task with text, files and constraints | Budget, deadline, allowed tools |
| F3 | Tasks can run minutes to days | Async, resumable, survives disconnects |
| F4 | A sees live progress and can answer the agent's questions | Human-in-the-loop turns |
| F5 | Results and files land on A's machine | Even if A was offline when the task finished |
| F6 | A can cancel a task | B can also cancel or pause |
| F7 | Two compute modes: run on B's machine, or run on A's infra at A's cost | The core design question |

### Non-functional requirements

| # | Requirement | Notes |
| --- | --- | --- |
| N1 | Works across NAT and home routers with no port forwarding | Both peers are behind NAT |
| N2 | End-to-end encryption between A and B | The relay must not read task content |
| N3 | B's machine is protected from A's tasks | Scoped skills, sandboxing, approvals |
| N4 | A's data is protected from B where possible | Clear in each compute mode |
| N5 | Setup in under 10 minutes for a non-expert | One install, one pairing link or QR code |
| N6 | Built on open protocols | Not tied to one agent framework |
| N7 | Cost is clear and capped | Spend limits on model tokens and compute |

### Out of scope for v1

- A public marketplace of strangers' agents (v1 targets people who know each other).
- Payments between A and B (v1 assumes trust or a manual arrangement; see the billing section).

## Protocol landscape

**Recommendation: use A2A v1.0 for the task protocol, and run our own relay for transport, because no agent protocol solves NAT.** No newer protocol has replaced A2A for agent-to-agent delegation. Instead the field consolidated around it in 2026. [A2A v1.0.0](https://github.com/a2aproject/A2A/releases) (12 Mar 2026; v1.0.1 on 28 May 2026) is the first stable release, and it [joined the Agentic AI Foundation](https://aaif.io/md/blog/a2a-joins-aaif) (AAIF) on 17 Aug 2026. Both target runtimes now speak it natively.

| Protocol | Built for | Long-running tasks | Identity / auth | Works behind NAT? | Maturity (Nov 2026) |
| --- | --- | --- | --- | --- | --- |
| [A2A 1.0](https://a2a-protocol.org/latest/specification/) | Agent ↔ agent tasks | Task states, polling, SSE streaming, webhook push | OAuth2 / OIDC / mTLS / API key; JWS-signed Agent Card | No. The server needs a public HTTPS endpoint | Stable; Linux Foundation then AAIF; native in OpenClaw and Hermes |
| [MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/changelog) | Agent ↔ tool | Tasks extension (polling only) | OAuth 2.1 | No | Very wide, but as a tool protocol |
| [ACP (IBM/BeeAI)](https://lfaidata.foundation/?p=7689) | Agent ↔ agent | — | — | — | Merged into A2A Aug 2025; repo archived |
| [ANP 1.2](https://github.com/agent-network-protocol/AgentNetworkProtocol) | Open agent internet | Not specified | DIDs (did:wba) | HTTP-based | Partly draft; niche |
| [AGNTCY SLIM](https://github.com/agntcy/slim) | Secure messaging fabric that carries A2A and MCP | Sessions | MLS end-to-end encryption | Routed through nodes | Early; no tagged releases |
| [Eclipse LMOS](https://eclipse.dev/lmos/docs/lmos_protocol/introduction/) | Internet of agents | — | DIDs | mDNS discovery is LAN only | Work in progress |
| [AG-UI](https://docs.ag-ui.com/introduction) | Agent ↔ user interface | Streaming events | — | — | Growing; useful for A's live view |
| [AP2](https://github.com/google-agentic-commerce/AP2) / [x402](https://github.com/coinbase/x402) | Agent payments | — | Signed mandates / payments | — | Early; candidates for a later paid mode |

### Why A2A and not MCP

MCP's 2026-07-28 revision made the protocol stateless and moved tasks into an optional polling extension. Its model is "a client calls a tool". A2A's model is "a peer delegates a task": it has an `input-required` state for human-in-the-loop turns, artifacts for results, and a signed Agent Card that lists the skills B shares. MCP still has a job here, but inside each agent for its own tools, not between A and B.

### What the two runtimes actually support

**Both speak A2A 1.0 over JSON-RPC with per-peer bearer tokens, but each has gaps the docs don't show.** Tested on localhost in [spike #1](spikes/1-openclaw-a2a.md) and [spike #2](spikes/2-hermes-a2a.md).

| | [OpenClaw A2A channel](https://docs.openclaw.ai/channels/a2a.md) (2026.11.3) | [Hermes Agent A2A](https://hermes-agent.nousresearch.com/docs/user-guide/messaging/a2a) (`b5f15a6`) |
| --- | --- | --- |
| Since | 2026.8.1 (31 Aug 2026); needs Node 24.16+ or 26.1+ | Tested at `b5f15a6` (2026.9.24 stable); the API server also needs `aiohttp` |
| Submit | `SendMessage` with `returnImmediately` returns `WORKING` in under 0.4 s; then `GetTask` polling | `SendMessage` always blocks until the reply (`returnImmediately` ignored; 300 s timeout). `SendStreamingMessage` returns the task ID in its first frame; `SubscribeToTask` reattaches |
| Progress | None: only the state flips; `history` is always empty | Stream sends `SUBMITTED`, `WORKING`, then the final artifact; no tool or progress events |
| Push webhooks | No | HMAC-signed, terminal state only, text cut at 2,000 chars. Blocked to loopback when per-peer tokens are set, while the config call still succeeds |
| Cancel | No (`-32004`); the run completes | Returns `CANCELED`, but the turn runs to the end |
| File parts | `url` and `raw` parts silently dropped | Accepted but only described to the model as text; bytes not delivered. Replies are text only |
| Size limits | 1 MiB request cap; peer text silently cut at 64 KiB; a reply over 1 MiB makes the finished task unreadable | 1 MiB request cap (from code) |
| Rate limits | 30 requests/min per peer, and polls count | 60/min per identity, 5 turns per context (from code) |
| Restart | Every task lost, completed ones too (`-32001`). Session recovery then re-runs the interrupted turn by itself, and its result reaches no task | Every task lost; not re-run. A graceful stop shows the client `CANCELED` |
| Startup | Cold start 100–135 s | `/health` answers about 10 s before turns can run; a task sent then comes back `COMPLETED` and empty |
| Shared profiles | Separate agents in one gateway, routed by peer binding | One gateway per host; extra profiles are served as routes (`/shared/`) sharing the root's tokens, rate limiter and audit |

**Design consequence:** our connector on B's machine talks A2A to the local agent over localhost, with text and data parts only and a submit strategy per runtime:

- **OpenClaw:** `SendMessage` with `returnImmediately`, then `GetTask` polling with backoff, at most one poll per 3 s per peer. The connector stores the result as soon as it sees `COMPLETED`, because the task may not be readable later.
- **Hermes:** `SendStreamingMessage`, holding the stream until the terminal state, with `SubscribeToTask` to reattach and the connector's own timeout.

The connector fills the gaps itself. It stores tasks durably, carries files as pre-signed URLs and collects output files itself, keeps peer text under 64 KiB and asks for large outputs as files, waits for a real readiness signal, and handles cancellation and push delivery to A. A real stop and live progress need the fallback adapter (below) or Mode 3 sandbox teardown. The connector also presents a richer A2A endpoint to A than either runtime offers on its own.

## B's agent runtimes

**Both runtimes already speak A2A and can run tools in remote sandboxes. Neither is safe to expose directly to another person.** A thin connector we ship should sit in front of them. [OpenClaw](https://github.com/openclaw/openclaw) is a gateway-centric personal assistant run by the OpenClaw Foundation. [Hermes Agent](https://github.com/NousResearch/hermes-agent) (Nous Research, MIT) is a self-improving agent with a skills hub and pluggable memory.

| Capability | OpenClaw | Hermes Agent |
| --- | --- | --- |
| Remote control today | Chat channels with pairing codes; [gateway WebSocket](https://docs.openclaw.ai/gateway/protocol) on :18789 (loopback by default); [OpenAI-compatible HTTP](https://docs.openclaw.ai/gateway/openai-http-api), off by default | 20+ [chat platforms](https://hermes-agent.nousresearch.com/docs/user-guide/messaging), deny-by-default; [API server](https://hermes-agent.nousresearch.com/docs/user-guide/features/api-server) on :8642 with background `/v1/runs` |
| A2A | [A2A 1.0 channel](https://docs.openclaw.ai/channels/a2a.md) (2026.8.1+): polling only, text and data parts | [A2A 1.0](https://hermes-agent.nousresearch.com/docs/user-guide/messaging/a2a) inbound and outbound, blocking send, SSE, push, per-peer tokens, audit log |
| Where tools run | Host, or [Docker / Podman / SSH / Crabbox sandboxes](https://docs.openclaw.ai/gateway/sandboxing); the gateway stays on the host | Local, Docker, SSH, Modal, Daytona, Vercel Sandbox |
| Model provider | Pluggable; custom endpoints | Nous Portal, OpenRouter, OpenAI, custom endpoints |
| Portable package | Workspace folder (git repo by convention); no format that separates persona from memory | [Profile distributions](https://hermes-agent.nousresearch.com/docs/user-guide/profile-distributions): a git repo with SOUL, skills, config and MCP; the installer excludes secrets and memories |
| Trust model | The docs say it is [not a multi-tenant boundary](https://docs.openclaw.ai/gateway/security); a shared HTTP token grants full operator access. A separate agent with default tools runs host `exec` with no approval | Inbound A2A text is framed as untrusted and outbound text redacted, but the default profile's tasks share the same memory and tools as B's own chats, and the terminal runs in B's home as B's user |
| Security track record | [CVE-2026-25253](https://github.com/advisories?query=CVE-2026-25253) (1-click RCE via token exfiltration); malicious ClawHub skills reported | Fewer public incidents found |

### What this means for the design

- **Never expose B's gateway or API server to A.** OpenClaw's HTTP token is full operator access, and both runtimes run inbound tasks with B's full toolset. The connector is the only thing A reaches, and only through the relay.
- **Talk to each runtime through an adapter.** The A2A adapter is the default for both. A fallback adapter uses OpenClaw's `/v1/responses` or Hermes `/v1/runs` where A2A is missing a feature (file parts, cancel, progress, replies over 1 MiB). It is the only route to a real cancel on either runtime.
- **Give A's tasks their own agent profile, and deny or sandbox its tools.** Each runtime supports several agents or profiles. B creates a "shared" profile with chosen skills, no access to B's private `MEMORY.md` or `USER.md`, and tools denied or sandboxed. A separate profile protects only the prompt: in [spike #1](spikes/1-openclaw-a2a.md), B's `MEMORY.md` never reached the shared agent's prompt, but the agent read it from disk with `exec` and returned it to the peer. The connector writes this profile and refuses to run one with host exec:
  - OpenClaw: `tools.deny: ["group:runtime", "group:fs"]` or a sandbox backend, and `tools.elevated` off, since elevated exec bypasses the sandbox.
  - Hermes: `agent.disabled_toolsets` plus a sandboxed terminal backend. `platform_toolsets.a2a` and the Agent Card's skills are not applied to the profile, so they are not access controls ([spike #2](spikes/2-hermes-a2a.md)).
  - Hermes, as built in #73: the shared agent is not a route on B's gateway. The connector writes its own `HERMES_HOME` whose launch profile is the shared agent (template `config.yaml`, tokens and turn cap in `.env`, `HOME` inside it) and runs one gateway on it. A route is served by forwarding, which advertises `streaming: false` and sends no frame until the turn ends, so there would be no early task ID and no reattach; a separate home also keeps the cross-profile sync-back ([spike #5](spikes/5-ssh-backend.md)) and B's own memory out of reach.
- **Compute offload is already half built.** Both runtimes can send tool execution to SSH or cloud sandboxes, which is the hook for running work on A's infrastructure (next section).
- **Packaging is uneven.** Hermes profile distributions are a ready unit for "clone this agent". OpenClaw needs a bundle format we define: an allowlist of workspace files.

### Native A2A vs. our connector

**Native A2A makes the connector thinner on OpenClaw and Hermes, but doesn't remove it.** A2A defines the messages, not how they reach a laptop behind NAT, how they wait for an offline peer, or what a peer may do. On these two runtimes the connector stops translating protocols and becomes a thin layer for reachability and policy. It passes A2A through mostly unchanged.

| Still needed | Why native A2A doesn't cover it |
| --- | --- |
| Reachability | An A2A server needs a public HTTPS endpoint. B sits behind a home router, and exposing the OpenClaw gateway publicly is how its past exploits happened |
| Offline delivery | OpenClaw has no push, so A must poll. Hermes pushes only to a webhook the internet can reach, and not to loopback once per-peer tokens are set. Nothing holds a result while A's laptop sleeps |
| End-to-end encryption | Tunnels such as Cloudflare Tunnel and ngrok decrypt traffic at the vendor by default |
| Policy beyond a token | A per-peer token controls who connects, not what they may do. Shared profiles, *ask B* approvals and spend and time caps need enforcing |
| Runtime gaps | OpenClaw: no streaming, files or cancel; 1 MiB caps. Hermes: blocking send, cancel that doesn't stop the turn, no files. Both lose tasks on restart |
| Compute modes 2–4 | Injecting A's capped key, tunnelling tools to A's sandbox and packaging bundles are outside A2A |

**Direct mode, without our layer, is possible for power users.** B shares Hermes with A over Tailscale, and A calls its A2A endpoint with a per-peer token. It gives up offline delivery, approvals and caps, and compute modes 2–4, and is weaker on OpenClaw (polling only). This is Rank 3 in the architecture ranking.

## Compatibility with other agent runtimes

**31 of the 35 runtimes checked can work under this design, but only about a third speak A2A.** (This survey is research, not a support list: Batonly supports a runtime only at a pinned version that passes its support test suite, and passing it is the vendor's job; owner, 2026-12-01, [scope.md](dev/scope.md).) **The connector therefore needs a second inbound adapter for ACP (Agent Client Protocol).** ACP is a different protocol from IBM's merged ACP. It is the editor-facing JSON-RPC protocol that 51 agents now implement, including Claude Code, Codex, Gemini CLI, Goose, Copilot, Cursor and OpenCode ([registry](https://agentclientprotocol.com/overview/agents)). Mode 1 and Mode 2 work almost everywhere. Mode 3 is native in only 7 runtimes; the rest need the generic remote-exec shim described below.

Key: **Native** = built in. **Adapter** = could work through an adapter in our connector (ACP or HTTP/CLI wrapper, MCP exec shim, bundle exporter); a research finding, not a promise that Batonly builds or supports it. **No** = not possible. Claims were checked in primary sources or source code ([spike #8](spikes/8-open-questions.md)); the ACP rows for Claude Code, Codex and Goose were tested ([spike #3](spikes/3-acp-adapter.md)).

### Personal assistant runtimes

| Runtime | Connector talks via | M1 runs on B | M2 A pays tokens | M3 tools on A | M4 copy to A |
| --- | --- | --- | --- | --- | --- |
| [OpenClaw](https://docs.openclaw.ai/channels/a2a.md) | A2A 1.0 (polling) | Native | Native | Native (SSH sandbox backend) | Adapter (our bundle format) |
| [Hermes Agent](https://hermes-agent.nousresearch.com/docs/user-guide/messaging/a2a) | A2A 1.0 | Native | Native | Native (SSH, Modal, Daytona) | Native (profile distributions) |
| [Agent Zero](https://github.com/agent0ai/agent-zero) | A2A (FastA2A) | Native | Native (`api_base`, "Other OpenAI compatible") | Native (SSH code execution: `ssh_addr`, `ssh_port`, `ssh_user`, `ssh_pass`) | Adapter (project folders) |
| [Nanobot](https://github.com/HKUDS/nanobot), [ZeroClaw](https://github.com/zeroclaw-labs/zeroclaw), [PicoClaw](https://github.com/sipeed/picoclaw) | Gateway / webhook | Adapter | Native (OpenAI-compatible URL) | Adapter (MCP shim) | Adapter (workspace bundle) |
| [IronClaw](https://github.com/nearai/ironclaw) | Web UI / webhooks | Adapter | Adapter | Adapter | Adapter |
| [NanoClaw](https://github.com/qwibitai/nanoclaw) | None documented | Adapter | Native (`ANTHROPIC_BASE_URL`) | Adapter | Adapter |
| [Letta](https://github.com/letta-ai/letta-code) | REST API | Adapter | Native (`OPENAI_BASE_URL`; legacy V1 server) | Adapter (E2B tool sandbox, legacy V1 server only; new App Server unchecked) | Native ([Agent File `.af`](https://github.com/letta-ai/agent-file); strip history) |
| [elizaOS](https://github.com/elizaOS/eliza) | HTTP backend | Adapter | Native (`OPENAI_BASE_URL`) | No | Native (character JSON: `agent get -o` / `--path`) |
| [Claude Desktop / Cowork](https://claude.com/docs/cowork/3p/) | No inbound API | Adapter (hard; drive Claude Code instead) | Native (gateway URL) | Adapter | Adapter (plugins, skills) |

### Coding agents

| Runtime | Connector talks via | M1 | M2 | M3 | M4 |
| --- | --- | --- | --- | --- | --- |
| [Claude Code / Agent SDK](https://code.claude.com/docs/en/headless) | ACP (`claude-agent-acp`), `claude -p` stream-json, SDK | Native, but only with B's Console API key: Anthropic's terms bar routing other users' requests through a Claude subscription (#52) | Native (Anthropic format), via ACP `providers/set` only: `ANTHROPIC_BASE_URL` sends B's subscription OAuth token to A's endpoint | Adapter (MCP shim, built-in Bash off) | Native (plugins) |
| [OpenAI Codex CLI](https://learn.chatgpt.com/docs/app-server) | ACP (`codex-acp`, which wraps the app server) | Native | Native (Responses API only; `wire_api = "chat"` is rejected) | Native, experimental (exec-server) | Native (Agent Plugins 1.0) |
| [Gemini CLI](https://github.com/google-gemini/gemini-cli) | First-party A2A server (experimental), ACP | Native | Adapter (Gemini API format) | Adapter | Native (extensions); consumers moved to closed Antigravity CLI |
| [Goose](https://github.com/block/goose) | ACP (`goose acp`, stdio) | Native | Native | Adapter | Native (recipes) |
| [OpenHands](https://docs.openhands.dev/sdk/guides/agent-server/overview) | Agent server REST / WebSocket | Native | Native (LiteLLM `base_url`) | **Native** (remote workspace) | Adapter |
| [OpenCode](https://opencode.ai/docs/server) / [Kilo Code](https://kilo.ai/docs/cli) | HTTP server (OpenAPI), ACP | Native | Native | Adapter | Native (config, agents, skills) |
| [Cline](https://docs.cline.bot/cline-cli/overview) | CLI `--json` / `--acp` | Native | Native | Adapter | Adapter |
| [GitHub Copilot CLI](https://docs.github.com/en/copilot/reference/copilot-cli-reference/acp-server) | ACP | Native | Native (BYOK) | Adapter | Native (Agent Plugins 1.0) |
| [Cursor CLI](https://cursor.com/docs/cli/acp) | ACP, `agent -p` | Native | No (no BYOK found) | Adapter (via Cursor cloud workers) | Native |
| [Amp](https://ampcode.com/manual) | stream-json, SDK | Native | No (no BYOK) | Adapter (via Amp runners) | Adapter |
| [Aider](https://aider.chat/docs/scripting.html) | `--message` per task | Adapter | Native | No (no tool runtime; use M4) | Adapter |

### Agent frameworks (B builds their own agent)

| Framework | Connector talks via | M1 | M2 | M3 | M4 |
| --- | --- | --- | --- | --- | --- |
| [LangGraph / Agent Server](https://docs.langchain.com/langsmith/server-a2a) | A2A 1.0 | Native | Native | **Native** ([Deep Agents sandboxes](https://docs.langchain.com/oss/python/deepagents/sandboxes): E2B, Modal, Daytona, more) | Adapter (repo + `langgraph.json`) |
| [OpenAI Agents SDK](https://openai.github.io/openai-agents-python/) | Wrap with A2A SDK | Adapter | Native | **Native** (sandbox clients: Docker, E2B, Modal, Daytona, Vercel, custom) | Adapter (code) |
| [Microsoft Agent Framework](https://learn.microsoft.com/en-us/agent-framework/overview/agent-framework-overview) | A2A 1.0 | Native | Native | Adapter | Adapter (declarative YAML) |
| [Google ADK](https://adk.dev/a2a/) | A2A | Native | Native | Adapter (pluggable executor) | Adapter |
| [CrewAI](https://docs.crewai.com/en/learn/a2a-agent-delegation) | A2A **0.3** | Native (connector must speak 0.3) | Native | Adapter | Adapter |
| [AWS Strands](https://github.com/strands-agents/sdk-python) | A2A | Native | Native | Adapter | Adapter |
| [n8n](https://github.com/n8n-io/n8n) | Webhook / MCP trigger | Adapter | Native (OpenAI credential "Base URL") | No | Native (workflow JSON) |
| [AutoGPT Platform](https://github.com/Significant-Gravitas/AutoGPT) | API / MCP | Adapter | Adapter (LLM blocks have no generic base URL, only `ollama_host`; `CHAT_BASE_URL` covers AutoPilot chat only) | No | Native (agent JSON export and import) |

### Not compatible

| Runtime | Why |
| --- | --- |
| Manus | Runs in Manus's cloud on B's account; no model-endpoint or execution control |
| ChatGPT agent | Cloud only; no API to drive it |
| Roo Code | Discontinued; repo archived in 2026 |
| Amazon Bedrock AgentCore | Cloud-hosted on AWS, not on B's computer (Strands, its local SDK, is compatible) |

### What this adds to the design

- **Three inbound adapters, not one.** A2A (v1.0, plus v0.3 for CrewAI), ACP over stdio, and per-runtime HTTP/CLI wrappers for the rest. [a2acode](https://pypi.org/project/a2acode) already bridges ACP to A2A and is worth studying.
- **The Mode 2 proxy speaks four formats.** OpenAI Chat Completions (most runtimes), OpenAI Responses (Codex, which accepts nothing else), Anthropic Messages (Claude Code, NanoClaw, Cowork) and Gemini. The proxy should refuse a revoked key or a reached cap with a 4xx: Claude Code retries a dropped connection for about 3 minutes.
- **Mode 3 has a generic fallback.** For runtimes without a remote backend, A's sandbox runs a remote-exec MCP server (shell, file read and write). The connector turns off the agent's built-in shell and file tools and gives it these MCP tools instead. This works for any MCP-capable runtime but is less smooth than native backends. ACP agents need it too: with the client's `fs/*` methods advertised, Claude Code, Goose and Codex made no `fs/*` calls and ran their own tools, so ACP itself gives no Mode 3 hook. (The client's `terminal/*` methods were not advertised, so that half is untested.) The shim goes in through `session/new.mcpServers`; with built-in tools turned off, all three agents sent commands to it ([spike #3](spikes/3-acp-adapter.md), F6).
- **Mode 4 packaging is converging.** Agent Plugins 1.0 (Codex, Cursor, Copilot), Claude Code plugins, Hermes profiles, Letta `.af` and agentskills.io skill folders cover most runtimes. The exporter must strip memory and history as well as secrets.
- **MVP priority:** OpenClaw and Hermes (native A2A), then Claude Code and Codex (largest coding-agent bases). Goose and OpenHands (open source, strong ACP and remote-workspace support) are not planned as adapters of ours (owner, 2026-12-01, #28): supported only if they pass the support test suite.

## Connectivity across home networks

**Recommendation: both A and B dial out to a small hosted relay with a durable mailbox, and encrypt end to end so the relay sees only ciphertext. Add direct P2P (iroh) later as a speed-up, not a dependency.** The deciding requirement is F5: results must reach A even if A's laptop was asleep when a two-day task finished. None of the P2P options queue messages for an offline peer, and all of them need a relay for 10–30% of pairs anyway.

| Option | Reaches peer behind NAT | Needs a server | End-to-end encrypted | Delivers to an offline peer | Setup for a non-expert |
| --- | --- | --- | --- | --- | --- |
| **Hosted relay + mailbox** (outbound WebSocket, persistent queue) | \~100%, outbound HTTPS works almost everywhere | Yes, ours | Yes, if we add application-layer encryption (Noise / libsodium) | **Yes** | Easiest: nothing to configure |
| [iroh](https://docs.iroh.computer/concepts/relays) | Direct in \~9 of 10 networks, relay fallback | Relays (self-host or paid) | Yes | No | Embedded library, invisible to users |
| [Tailscale node sharing](https://tailscale.com/kb/1084/sharing) | Direct >90% (Tailscale's estimate), DERP fallback | Tailscale's | Yes (WireGuard) | No | Moderate: two accounts, each shares a node with the other, since shared nodes can't start connections |
| [libp2p](https://github.com/libp2p/specs/blob/master/relay/circuit-v2.md) | Hole punching succeeds [70% ± 7%](https://arxiv.org/abs/2510.27500) | Circuit relays | Yes | No | Library; more complex |
| WebRTC data channel | Needs TURN for symmetric NAT | Signalling + STUN/TURN | Yes (DTLS) | No | Good in a browser |
| [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/) / [ngrok](https://ngrok.com/pricing) | \~100% | Their edge | No, TLS ends at the vendor by default | No | Easy, but exposes B's agent as a public URL |
| [NATS JetStream](https://docs.nats.io/nats-concepts/jetstream) | Clients dial out | Yes | TLS to server only | **Yes** (persistent streams, replay) | Operator-side only |
| [Matrix](https://matrix.org/docs/matrix-concepts/end-to-end-encryption/) | Clients dial out | Homeserver | Yes (Olm/Megolm) | Yes (the homeserver stores events) | Familiar accounts; device verification is clumsy |

### How it fits together

- **B's connector** keeps one outbound WebSocket open to the relay and talks A2A to the local agent on `localhost`. B never opens a port and never exposes the agent's gateway to the internet. That is the main way exposed OpenClaw gateways have gone wrong in practice.
- **A's client** also dials out. A2A messages travel inside an envelope signed by the sender's device key and sealed to the recipient's key. The relay sees only the envelope header (wire version `v`, message ID `id`, sender `from`, recipient `to`, timestamp `ts`, `ttl`, algorithm `alg`, recipient key ID `rkid`, ephemeral key `epk`, `nonce`) and the padded ciphertext size; the task ID, sequence number, message type and content are inside the ciphertext ([protocol spec](protocol/envelope.md), [what the relay sees](protocol/relay.md#what-the-relay-can-and-cannot-see)).
- **The mailbox** holds envelopes until the recipient acknowledges them, with at-least-once delivery and de-duplication by sender and message ID; the recipient orders by a per-pair sequence number inside the ciphertext. Large artifacts go to object storage as encrypted blobs and are referenced by pre-signed URL. Messages stay a few KB.
- **Push to A:** A's desktop app raises a "task finished" notification when it next connects and fetches the result; phone push through the relay comes in Phase 3. A never needs a public webhook, which A2A push would otherwise require.
- **Self-host escape hatch:** the relay is one self-host binary (WebSocket server plus a JetStream or SQLite queue plus S3-compatible storage), so privacy-minded pairs can run their own. The relay server is under the Business Source License 1.1, with AGPL-3.0-only four years after each version is first published ([LICENSING.md](LICENSING.md)); the rest of the code is Apache-2.0 ([LICENSE](../LICENSE)).

## Compute placement: running on A's infrastructure

**Yes, the compute can happen on A's infrastructure at A's cost, at three levels.** An agent task has two cost centres: model tokens (usually the bulk) and tool execution (shell, browser, builds). Each can be moved to A on its own. The design supports four modes per task, and B chooses which ones each shared agent allows.

| Mode | Reasoning runs on | Tools run on | Model tokens paid by | B must be online | A sees B's skills and prompts | B sees A's data | Runtime support |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **1. B hosts** | B | B | B | Yes | No | Yes, what A sends | Native A2A in both |
| **2. A pays tokens** | B | B | **A** (capped per-task key) | Yes | No | Yes | Custom model endpoint in both |
| **3. A hosts execution** | B | **A's sandbox** | **A** | Yes | **Partly:** the shared agent's persona files and skills are copied into A's sandbox, plus the commands it runs. Not B's memory | Yes, what the agent reads inside the sandbox | SSH backend per agent (OpenClaw) or per profile (Hermes), added without a restart |
| **4. Clone to A** | **A** | **A** | **A** | **No** | **Yes**, the whole bundle | No | Hermes profile distributions; OpenClaw needs our bundle format |

**Recommended default: Mode 2, with Mode 3 as an opt-in.** Phase 0 changed this from Mode 3. Mode 2 works on every platform with a config change for both MVP runtimes (Claude Code through ACP `providers/set` only), and model tokens are most of a task's cost, so A already pays the bulk.

Mode 3 still moves nearly all cost to A, keeps tool runs off B's machine and puts output files on A's side from the start, but the spikes showed it costs more than assumed:

- A sees the shared agent's persona files and skills ([spike #5](spikes/5-ssh-backend.md)).
- Hermes syncs skills edited in A's sandbox back into B's default profile (#54), so each task needs a throwaway profile until that's fixed upstream.
- The laptop sandbox runs on Apple Silicon, Linux and Windows x86_64, but Windows can't use secret injection or strict allowlists yet, and Intel Macs have no build ([spike #4](spikes/4-microsandbox.md)); Mode 3 is not offered on them, since there is no cloud sandbox backend (owner, 2026-12-01, #21).
- Each task needs the SSH tool tunnel, a sandbox on A's side and a short-lived agent or profile on B's side.

So Mode 3 is offered where it adds real value: tasks from people B doesn't know well, heavy tool or file work, or output that should land on A's machine. The connector offers it only after B's shared template passes its checks. Mode 4 is the only option when B's machine is off, but it gives B's work away and loses B's memory, so it is an explicit opt-in per agent.

### How Mode 2 works: A pays for tokens

1. A's app mints a per-task model key with a spend cap. OpenRouter's [provisioning API](https://openrouter.ai/docs/features/provisioning-api-keys) does this with `POST /api/v1/keys` and a `limit` field. Among other providers only gateways mint capped keys by API: Requesty, DeepInfra (scoped JWTs), Vercel AI Gateway (soft cap), Portkey (Enterprise) and a self-hosted LiteLLM proxy. First-party APIs (Anthropic, OpenAI, Gemini, Bedrock, Azure) don't, so for them A's app holds the real key and enforces the cap in its own proxy, the stricter variant below ([spike #8](spikes/8-open-questions.md)).
2. The key travels end to end encrypted to B's connector. It is never written to B's agent config.
3. The connector runs a local OpenAI-compatible proxy. B's "shared" agent profile points its model endpoint at that proxy. The proxy injects A's key and counts tokens per task.
4. When the task ends, the proxy closes its upstream connections and A's app deletes the key (`DELETE /api/v1/keys/{hash}`). Each key is also minted with `expires_at` set to the task's wall-clock cap, so it dies even if A's app is offline. OpenRouter checks the `limit` only when a request starts and doesn't stop streams already running, so the proxy enforces the cap itself, and a leaked key is worth at most the cap plus the requests in flight ([spike #6](spikes/6-capped-keys.md)).

The stricter variant routes model calls back through the relay to A's app, so the key never leaves A. The cost is that A must stay online and can read B's prompts. For gateways with capped keys it is a trade-off for B, so B decides whether to offer it. For first-party providers it is the only path, since no capped key exists to hand over.

### How Mode 3 works: A hosts execution

1. A's app starts a microVM sandbox on A's side, from a base image B publishes (tool dependencies only, no secrets).
2. The sandbox exposes SSH. A's app and B's connector join it to the task's relay channel as an encrypted tunnel.
3. The connector clones B's curated shared template into a short-lived agent or profile for this task, with its SSH backend pointing at the task's tunnel port. Neither runtime needs a restart ([spike #5](spikes/5-ssh-backend.md)):
   - OpenClaw: `openclaw config set agents.entries.rh-<task> '<json>'` with `sandbox.backend: "ssh"`. `agents.entries` hot-reloads in the running gateway. Keys and host keys go in as `identityData` / `knownHostsData` SecretRefs, never files, and `tools.elevated` stays off.
   - Hermes: write `profiles/rh-<task>/` and run `hermes -p rh-<task> gateway run`, which makes the host gateway serve it at `/p/rh-<task>/`.

   One fixed shared profile is not enough: it points at one port, so concurrent tasks would share it, and on OpenClaw a target change moves running sessions on their next turn.
4. The connector owns the SSH client config: `IdentitiesOnly yes`, `IdentityAgent none`, its own `UserKnownHostsFile`, and `StrictHostKeyChecking yes` against the host key A's app sends. Hermes passes `-o StrictHostKeyChecking=accept-new` on its own command line, which overrides the config file, so for Hermes the protection comes from the connector-written `known_hosts`. Without this, Hermes offers B's own SSH keys and agent to A's sandbox and writes B's `~/.ssh/known_hosts`.
5. Hermes only: until its cross-profile sync-back is fixed upstream (see Security), each task runs in a standalone Hermes process with a throwaway `HERMES_HOME`. This is the one case where a runtime instance per task is still used, for security, not routing.
6. Every shell command, browser and build runs in A's microVM. Output files are already on A's side, so only a manifest of absolute remote paths needs to travel back.
7. When the task ends, A's app destroys or snapshots the sandbox and the connector removes the per-task agent or profile. A's cost is the sandbox's runtime plus Mode 2 tokens.

**What A sees in Mode 3.** OpenClaw seeds the agent's `SOUL.md`, `USER.md`, `AGENTS.md`, `IDENTITY.md` and a skills mirror into the sandbox, even with `workspaceAccess: "none"`. Before #588 the mirror held the bundled skills plus B's own workspace skills; a slot's `skills` list now limits it to the approved ones ([spike #5 evidence](../spikes/5-ssh-backend/evidence/oc-seeding.txt)). Hermes uploads the profile's `skills/` and any registered credential files. Neither copied `MEMORY.md`. So the shared template's workspace and skills must hold only what B is willing to publish, and the connector checks this before offering Mode 3.

### Choosing the sandbox (the Docker + CubeSandbox question)

[CubeSandbox](https://github.com/TencentCloud/CubeSandbox) is a good server-side choice, but it needs **x86\_64 Linux with KVM** and does not run on macOS or Windows laptops. Plain Docker shares the host kernel, which is too weak for running another person's agent. The design therefore puts sandboxes behind one `SandboxProvider` interface modelled on the E2B API, with a backend per place A might run:

| Where A runs it | Backend | Isolation | Cold start | Maturity / cost |
| --- | --- | --- | --- | --- |
| A's Apple Silicon Mac, Linux or Windows x86_64 laptop | [Microsandbox](https://github.com/superradcompany/microsandbox) | libkrun microVM | ~280 ms to ready on M3 Max (measured, spike #4) | Beta, Apache-2.0, free; no Intel Mac build |
| A's Mac (macOS 26, Apple Silicon) | [Apple Containerization](https://github.com/apple/containerization) | VM per container | Sub-second | 0.x, Apache-2.0, free |
| A's Linux server or VPS | [CubeSandbox](https://github.com/TencentCloud/CubeSandbox) | KVM microVM, eBPF egress policy | <60 ms (vendor) | v0.7.3 (v0.8.0-rc2 out), E2B-compatible with gaps; Apache-2.0 (guest kernel and some eBPF programs GPL-2.0, which matters only if we redistribute them) |
| A's Linux server (alternative) | [Self-hosted E2B](https://github.com/e2b-dev/infra) | Firecracker microVM | Fast (no figure published) | Heavier: Postgres, Redis, ClickHouse, object storage |
| A has no hardware | [E2B Cloud](https://e2b.dev/pricing), [Modal](https://modal.com/docs/guide/sandbox), [Vercel Sandbox](https://vercel.com/docs/vercel-sandbox) | microVM or gVisor | Fast | Usage-billed to A, e.g. E2B $0.000014 per vCPU-second |

Figures other than Microsandbox's are vendor claims. Spike #4 confirmed Microsandbox on Apple Silicon, Linux and Windows x86_64 (tested on Windows Server 2025, nested in Azure). On Windows, TLS interception fails for the model APIs (upstream #1983), so Windows uses a relaxed allowlist (`--net-strict=false`, which still blocked everything off the list) and keeps A's key in our own proxy (#17) instead of Microsandbox's secret injection. Intel Macs have no build, and Mode 3 is not offered on them. Windows ARM is untested (upstream #2023).

**What Batonly ships (owner, 2026-12-01, #21):** only the first row, a local Microsandbox on A's own machine. The server and cloud rows above are design research, not planned backends: no cloud sandbox backend, and Mode 3 is not offered on Intel Macs (owner, 2026-12-01, #21).

Spike #4 also set how the Microsandbox backend is configured:

- **Egress:** deny by default, allow listed hosts on 443 with TLS interception, and no general DNS rule. Without that rule only allowed hosts resolve in the guest, which narrows the DNS route for leaking data; the spike couldn't prove from inside the guest that queries for other names aren't forwarded upstream, so the DNS tunnel isn't proven closed. An allow rule without an explicit deny default leaves everything else open. LAN, router and cloud-metadata addresses are blocked by default.
- **Secrets:** a key passed with `--secret NAME@host` appears in the guest only as a placeholder and is swapped in on requests to that host; sending it elsewhere is blocked. Code in the sandbox can use the key but can't read it. This protects against a compromised agent, not against whoever controls the host.
- **Files:** the agent works on the guest's own disk (a mount is 10–14× slower for small files, 76× on Windows) and results are copied out at the end. A's app never follows symlinks when collecting results, because a guest-made link to `/etc/shadow` shows up on the host. Mount paths are resolved with `realpath` first.
- **Memory:** macOS doesn't return memory a guest frees until the sandbox restarts, and Windows commits a sandbox's full memory limit at boot, so each sandbox is sized tightly per task and long tasks that balloon are restarted.
- **Install:** on Ubuntu the official installer leaves `~/.microsandbox` group-writable and msb then refuses to run; our installer sets it to 700.

### Should we port CubeSandbox to Mac and Windows?

**No. Use Microsandbox on laptops and keep CubeSandbox for Linux servers. A native port would cost person-years for features a laptop doesn't need.** CubeSandbox is [built on RustVMM and KVM](https://github.com/TencentCloud/CubeSandbox), and three of its layers are Linux-only:

- **Hypervisor:** KVM would need to be replaced by Hypervisor.framework on Mac and the Windows Hypervisor Platform. The rust-vmm crates are designed around KVM.
- **Networking:** CubeVS and egress isolation use eBPF, which macOS doesn't have and Windows implements differently.
- **Runtime:** CubeShim depends on containerd, which isn't native on Mac.
- **Apple Silicon:** this also needs ARM64 guest images. The README both requires x86\_64 and claims full ARM64 support.

| Option | Work involved | Effort (rough estimate) | Result |
| --- | --- | --- | --- |
| A. Native port | New hypervisor and network backend per OS; fix Linux assumptions in the control plane; maintain a fork | 2–4 engineers × 6–12 months per OS, plus ongoing upkeep | Best performance; we own a fork of a 0.x project |
| B. Unmodified, inside a hidden Linux VM | Ship a helper VM that runs CubeSandbox with nested virtualization (Virtualization.framework on Mac, WSL2 on Windows) | 1 engineer × 4–8 weeks, mostly packaging and testing | Works only on Apple M3+ with macOS 15+ (M1/M2 too slow; PVM mode is x86-only); Windows 11 WSL2 may need a custom kernel for eBPF; costs 1–2 GB of RAM all the time; cold start far above the vendor's 60 ms |
| **C. No port (recommended)** | `SandboxProvider` adapters: Microsandbox for laptops, CubeSandbox for Linux servers | A few weeks per adapter | Native on all three operating systems; lowest risk |

What sets CubeSandbox apart is density (thousands of sandboxes per node), cold starts under 60 ms, and cluster parts (scheduler, proxy, observability). None of that matters on a laptop running one to three sandboxes per task, while Microsandbox gives the same microVM isolation natively. Spike #4 showed option B isn't needed on Mac, Linux or Windows x86_64, so #7 is closed. Reopen it only if Windows ARM becomes a requirement while upstream #2023 is open. The effort figures are estimates.

## Candidate architectures, ranked

**Rank 1, the relay-brokered connector, is the only option that meets all of F1–F7 and N1–N7.** The others either drop offline delivery, expose B's agent, or give away B's work. Ranking weighs requirements met first, then safety for B, then build effort.

| Rank | Architecture | How it works | Pros | Cons | Requirements missed |
| --- | --- | --- | --- | --- | --- |
| **1** | **Relay-brokered connector (recommended)** | Desktop app for A; connector daemon on B; both dial out to an end-to-end encrypted relay and mailbox; A2A between connector and agent; compute modes 1–4 | Works behind any NAT; offline delivery; B's gateway never exposed; per-peer policy and approvals; all four compute modes; agent-framework neutral | We run (or users self-host) a relay; most build effort; relay metadata (who talks to whom) is visible to the operator | None |
| 2 | P2P transport with our connector | Same app and connector as Rank 1, but they talk directly over iroh or a shared Tailscale tailnet instead of through the relay | No server to run; low latency; keeps policy, approvals and compute modes | No delivery while A is offline; hole punching still needs a relay for \~10% of pairs; Tailscale needs two accounts and mutual node sharing | F5, N5 (partly) |
| 3 | Direct mode (no connector) | B exposes the runtime's native A2A endpoint (Hermes or OpenClaw) over Tailscale or a tunnel with a per-peer token; A uses any A2A client | Zero build for Hermes users; works today; no extra software on B | No offline delivery; no approvals, caps or shared-profile enforcement beyond the token; no compute modes 2–4; OpenClaw is polling-only with no files; exposes the agent endpoint; tunnels like Cloudflare decrypt traffic | F5, F7, N2 (with tunnels), N3, N5, N7 |
| 4 | Agent clone only | B publishes a signed bundle (Hermes profile or our OpenClaw bundle); A runs it in a local or cloud microVM with A's keys | All compute on A; B can be offline; simplest trust model for A's data | B's skills and prompts are handed over; B's memory is lost, so quality drops; no OpenClaw packaging format; updates must be pushed | F7 for B-hosted modes; B's IP |
| 5 | Fully hosted platform | Both users' agents run in a cloud sandbox fleet (CubeSandbox / E2B); A calls B's cloud agent | No NAT issue; elastic compute; easy billing per tenant | Moves B's agent off B's computer, against the premise; we hold everyone's memory and keys (a Moltbook-style breach risk); highest running cost | Premise; N4 |
| 6 | Chat-channel bridge (baseline) | B allowlists A on Telegram or Matrix; A messages B's agent through the existing channel | Zero build; works today | A gets B's full agent with all its tools; no structured tasks, artifacts or progress; file size limits; no way to move cost to A | F1, F3, F7, N3, N7 |

Ranks 2–4 are not discarded. Rank 4 becomes Mode 4 inside Rank 1, Rank 2's iroh transport becomes an optional speed-up on Rank 1's relay, and Rank 3 stays possible without Batonly for power users who accept its limits; it is not supported by us (owner, 2026-12-01, #27: one paragraph that links to the runtimes' own A2A docs and lists what is lost). The recommended design keeps the best parts of both.

## Recommended design

**Three components: A's app, an end-to-end encrypted relay, and B's connector, with A2A spoken only on B's localhost.** The connector is the trust boundary. It turns a remote task into a local A2A call on a sandboxed "shared" profile, and it can redirect the agent's model calls and tool execution onto A's account and A's sandbox.

```mermaid
flowchart LR
  subgraph A["A's computer"]
    app["A's app<br/>task inbox + results<br/>keys and spend caps"]
    sbx["Sandbox runner<br/>Microsandbox / E2B<br/>runs tools at A's cost"]
  end
  subgraph R["Relay (cloud or self-run)"]
    mbox["Encrypted mailbox<br/>pairing + directory<br/>store-and-forward"]
    tun["Tunnel + blobs<br/>files, task alerts<br/>tool tunnel (mode 3)"]
  end
  subgraph B["B's computer"]
    con["Connector<br/>policy + approvals<br/>LLM proxy, audit log"]
    agent["OpenClaw / Hermes / other runtime<br/>skills + memory stay on B"]
  end
  prov["A's model account<br/>capped per-task key"]
  app <-->|dial out| mbox
  con <-->|dial out| mbox
  con <-->|"A2A / ACP, localhost"| agent
  sbx <-.->|mode 3| tun
  tun <-.->|mode 3| agent
  agent -.->|"LLM calls (modes 2, 3)"| prov
```

*Solid: every task. Dashed: optional modes that move cost to A.*

Nothing on B's side listens on the internet. The relay holds only ciphertext and can be self-hosted. The wire protocol (envelopes, relay API, pairing, task lifecycle, grants, Agent Cards, usage records and error codes) is specified in [docs/protocol/](protocol/README.md).

### Task lifecycle

Task states reuse A2A's own: `submitted` → `working` ↔ `input-required` (A must answer) or `auth-required` (B must approve) → `completed`, `failed`, `canceled` or `rejected`. There are no custom states: a task lost to a restart on B's side is `failed` (`TASK_STATE_FAILED` on the wire) with `reason: "interrupted"` and `resubmittable: true` in the task's and the status update's metadata (A2A v1.0's `TaskStatus` itself has no metadata field), which A's app shows as *Interrupted*. The mailbox adds a delivery state per envelope: `queued` → `delivered` → `acked`. That way a task finishing while A is offline is just a `completed` envelope waiting in the queue.

### End-to-end flow (Mode 3 example)

1. A picks one of B's shared agents from its signed Agent Card, writes the task, attaches files and chooses a mode. The app shows the spend cap that will apply.
2. A's app encrypts an A2A `SendMessage` into an envelope and posts it to the relay. Attachments go to the blob store, encrypted.
3. B's connector pulls the envelope and checks the grant: allowed skills, allowed modes, caps. It accepts, rejects, or asks B.
4. A's app starts a microVM and opens the tool tunnel, and mints a capped model key that travels encrypted to the connector.
5. The connector submits to the local agent with that runtime's strategy (OpenClaw: `SendMessage` with `returnImmediately`, then polling; Hermes: `SendStreamingMessage`), and relays status back to A as envelopes.
6. Questions from the agent arrive as `input-required` for A. A task whose skill resolves to `ask` (the skill's policy, the grant's `default_skill_policy` for an unlisted skill, or its `plain_chat` for a task with no skill, #444; in Modes 1 and 2 the strictest of that and every loaded skill's policy, #427) waits in `auth-required` for B before it starts, on the desktop (the phone comes in Phase 3); `auto` skills start without B. In the MVP, approvals happen at task start only (O8): neither runtime exposes a per-action approval hook over A2A, so a mid-task `auth-required` from the runtime is shown to B, but B's answer isn't passed back to the runtime: approving lets the task carry on if the runtime moves on by itself, and declining ends it ([mvp-decisions.md](mvp-decisions.md)).
7. On `completed`, the connector sends a final envelope with the artifact manifest. Files are already in A's sandbox, or uploaded as encrypted blobs in Mode 1 or 2. The relay sends A a push alert.
8. A's app downloads and decrypts into a local task folder, then destroys the sandbox, revokes the key, and records usage.

### When B's machine restarts mid-task

**Default: tell A and resubmit with A's consent. Resume silently only when the runtime still knows the task, which neither MVP runtime does today.** The connector's durable store keeps envelopes, but agent state lives in the runtime. OpenClaw and Hermes both lose every task on restart, and OpenClaw re-runs the interrupted turn by itself ([spike #1](spikes/1-openclaw-a2a.md), [spike #2](spikes/2-hermes-a2a.md)).

1. Before handing a task to the agent, the connector checkpoints it: A2A task and context IDs, the runtime's session key (OpenClaw: `agent:<agent>:a2a:default:direct:<peer>:<contextId>`), the original message, attachments, grant, mode, caps, last status and partial artifacts. It stores the final artifact itself as soon as it sees `completed`.
2. On restart, the connector waits until the runtime can run turns before it reconciles or resubmits. A health check is not enough: Hermes answers `/health` about 10 s early, and a task sent then comes back `completed` and empty. The connector treats an empty `completed` as suspect.
3. The connector reconciles each in-flight task. If the runtime still knows it (`GetTask` succeeds), the connector reattaches and A sees only a short gap in progress. On OpenClaw 2026.11.3 and Hermes this branch never fires: `GetTask` returns `-32001`, even for completed OpenClaw tasks. It stays for runtimes that keep tasks.
4. If the runtime lost it, the task ends as `failed` with reason `interrupted` and `resubmittable: true` (see Task lifecycle), and A is told why, e.g. "B's computer restarted at 14:02". A `canceled` that A did not ask for, which Hermes reports on a graceful shutdown, is mapped to `interrupted` too.
5. OpenClaw only: its session recovery resumes the interrupted turn in the same session after restart, and the result reaches no A2A task. Before resubmitting, the connector checks by session key whether that turn is still running, and waits for it or catches its reply. The better fix is to turn session recovery off for shared agents, if OpenClaw allows it (open question). Otherwise the work runs twice. Hermes does not re-run tasks.
6. A's grant setting decides what happens next: auto-resubmit up to N times (default off), or ask A to resubmit or cancel. A resubmission reuses the context ID and includes a summary of partial progress. On OpenClaw a new task in that context queues behind a resumed run.
7. A resubmitted task may repeat side effects, since the turn may have run tools before the restart. A sees that warning, and *ask B* skills prompt B again.

Wall-clock and spend caps count across restarts. In Mode 3, A's sandbox and the files in it survive B's restart until the wall-clock cap. Tracked in #43.

### Core data model

| Entity | Key fields | Lives on |
| --- | --- | --- |
| Identity | device public key, display name, linked devices | Each device; public part on relay |
| Grant | A's key, B's key, shared agents, allowed skills (*auto* / *ask B* / *never*), allowed modes, caps, expiry | B's connector (authoritative), copy on A |
| AgentCard | A2A card, signed by B, plus compute modes and sandbox base image | B; cached on A |
| Task | task ID, A2A context ID, state, mode, caps, created and updated times | A and B; never on relay in clear |
| Envelope | sender, recipient, message ID, timestamp, TTL, ciphertext (task ID and sequence number inside it), delivery state | Relay mailbox |
| Artifact | name, media type, size, hash, blob URL or sandbox path | A's task folder |
| UsageRecord | tokens in and out, sandbox seconds, wall-clock, cost, signed by connector | A and B ledgers |

## Security, trust and billing

**The main threat is A's task turning B's agent against B, through prompt injection or overreach. The second is the relay operator reading traffic.** Each threat gets a specific control.

### Identity and pairing

- Every device has an Ed25519 key pair created on install. A user's identity is their key, and accounts on our relay are optional.
- Pairing is out-of-band: B shows a QR code or one-time link that holds B's public key plus a pairing secret. A scans it, and both sides confirm a 6-word safety code, in the style of Signal.
- Each A↔B pair gets its own grant with a per-peer token on B's local agent. Both runtimes already use per-peer A2A tokens, so a grant maps straight onto them.
- Agent Cards that B shares are signed with JWS by B's device key, so the relay cannot tamper with them.
- B can revoke a grant at any time. The connector drops the per-peer token, cancels running tasks and tells A.
- If a device key may be compromised, its owner rotates it. The new key is signed by the old one, or re-paired out of band, and every grant is re-issued.
- **Multiple devices (Phase 3):** the first device's key becomes the user's identity key and signs a certificate for each linked device, such as B's phone. Senders encrypt each envelope to every device on the recipient's signed device list, and MLS replaces this later. Until then, the phone app shows alerts only and cannot approve (#44).

### Threats and controls

| Threat | Control |
| --- | --- |
| A's task makes B's agent read B's files, email or keys | A dedicated "shared" agent profile per grant: no access to B's private memory or `USER.md`, an allowlist of skills, and tools denied or sandboxed (or Mode 3, where tools never touch B's machine) |
| The shared agent's host exec reads B's files (OpenClaw's default shared agent ran `exec cat` on B's `MEMORY.md` and returned it, [spike #1](spikes/1-openclaw-a2a.md)) | The connector writes the shared profile with shell and file tools denied (OpenClaw `tools.deny`, Hermes `agent.disabled_toolsets`) or sandboxed, keeps OpenClaw `tools.elevated` off, and refuses to run a shared profile with host exec |
| A's sandbox writes into B's agent (Mode 3). Hermes's SSH sync-back copied skills edited or planted in A's sandbox into B's **default** profile ([spike #5](spikes/5-ssh-backend.md), #54) | A throwaway `HERMES_HOME` per task until fixed upstream; report the bug to Nous Research privately |
| B's persona files and skills reach A (Mode 3). Both runtimes copy them into the sandbox | B curates the shared template; the connector checks it before offering Mode 3 |
| B's SSH keys and agent are offered to A's sandbox (Hermes uses B's `~/.ssh/config` and writes B's `known_hosts`) | Connector-owned SSH config: `IdentitiesOnly yes`, `IdentityAgent none`, its own known_hosts, host key pinned to the one A's app sends |
| B's host name and working directory leak to A (OpenClaw puts `host=` and the gateway's cwd in every prompt) | Run the gateway from a neutral cwd; tell B the host name is visible, since it can't be configured. Since OpenClaw 2026.11 the prompt shows the shared workspace, not the gateway's cwd; the connector warns about the host name and about a data dir inside B's home, and gives its own Hermes gateway only paths in its home and `TZ=UTC` (threat model R7) |
| B's Claude subscription token is sent to A's endpoint (with `ANTHROPIC_BASE_URL` set, Claude Code sends B's OAuth token there, [spike #3](spikes/3-acp-adapter.md)) | Route Claude Code's Mode 2 through ACP `providers/set` only; never set `ANTHROPIC_BASE_URL` while B is logged in |
| A's task does something irreversible on B's side | Each skill is marked *auto*, *ask B* or *never*; an *ask B* task waits in `auth-required` until B approves it, before it starts (task-start approvals in the MVP, O8; per-action approvals once a runtime exposes a hook; the phone in Phase 3) |
| Prompt injection inside A's files | Inbound content framed as untrusted (Hermes already does this); egress allowlist on the sandbox; no B credentials inside it |
| Relay operator reads tasks | End-to-end encryption (X25519 + XChaCha20-Poly1305 per message, or MLS for multi-device later); the relay stores only ciphertext plus routing metadata |
| B's agent reads A's data in Mode 3 | Visible by design. A's app shows what is mounted in the sandbox; A mounts only the task folder |
| Runaway cost | Hard caps per task: model-key spend limit, sandbox wall-clock and CPU limit, max turns; the connector kills the task when any cap is hit |
| Leaked bundle secrets (Mode 4) | Bundle builder uses an allowlist, scans for credential-shaped strings, and needs B's signature; excludes memory and sessions as Hermes' installer does |
| Compromised connector update | Signed releases, reproducible builds, auto-update channel pinned to a signing key |

### Audit

B's connector keeps an append-only log per grant (task, skills used, approvals, tokens, sandbox minutes). A's app keeps the matching log for spend. Both sides can export it.

### Billing and metering

- **v1: no money moves between users.** Each side pays its own providers directly. Mode 2 and 3 costs land on A's own model and sandbox accounts, so we never touch payments.
- **Metering is still built in:** the connector reports tokens, sandbox seconds and wall-clock per task, signed, so both sides see the same numbers.
- **Later, paid agents:** B sets a price per task or per hour. A2A-native payment protocols ([AP2](https://github.com/google-agentic-commerce/AP2), [x402](https://github.com/coinbase/x402)) or plain Stripe Connect can settle it. That is a phase-3 choice, once there is demand for paying strangers.

## Platform, tech stack and roadmap

**Recommendation: build desktop first, with one Rust core shared by B's connector, A's app and the relay. Wrap it in a Tauri desktop app and a CLI, and add a phone app later for approvals and alerts.** B's agents live on a desktop or always-on box, and A needs local disk and a local sandbox, so a web-only client can't do the job. Rust gives a single static binary per OS and native libraries for iroh, libkrun-based sandboxes and modern crypto.

| Layer | Choice | Why | Alternative |
| --- | --- | --- | --- |
| Shared core | Rust (tokio) | One codebase for connector, app and relay; native iroh and sandbox libraries | Go |
| A's app | Tauri 2 desktop (macOS, Windows, Linux) + `batonly` CLI | Small binary, Rust core reused, web UI for the task inbox | Electron |
| B's connector | Background daemon (launchd / systemd / Windows service) with a tray UI | Must keep the outbound socket open and approve tasks | — |
| Agent protocol | A2A v1.0 JSON-RPC via the official [A2A SDKs](https://github.com/a2aproject/A2A) | Native in OpenClaw and Hermes | ACP and HTTP/CLI adapters for runtimes without A2A (see the compatibility section) |
| Transport | WSS to relay; optional iroh direct path | \~100% reachability plus offline delivery | Tailscale for power users |
| Encryption | Signed sealed envelopes per message from libsodium primitives (X25519, BLAKE2b, XChaCha20-Poly1305, Ed25519); no Noise handshake, since it needs both peers online | Relay sees ciphertext only; works when the peer is offline | No forward secrecy in v1; prekeys, a ratchet or MLS after the first public release (#303) |
| Mailbox | SQLite first, for both the free hosted relay and the self-host binary; NATS JetStream added behind the same interface when load calls for it | Durable, replayable, at-least-once; one fewer service to run at MVP scale | Redis Streams |
| Blobs | S3-compatible (R2 / MinIO), client-side encrypted | Large artifacts out of the message path | — |
| Sandboxes | `SandboxProvider` with backends: Microsandbox, Apple Containerization, CubeSandbox, E2B. Narrowed 2026-12-01 (#21): Microsandbox only, local on A's machine | Covers laptop, server and cloud (now: A's own machine only) | Docker for trusted bundles only |
| Model spend | Per-task capped keys (OpenRouter provisioning first) | Caps and revocation built in | Proxy-through-A variant |
| Phone (Phase 3) | React Native or Tauri mobile; APNs / FCM push | Approve *ask B* tasks; get "task done" alerts | — |

### Phased roadmap

Each phase is a GitHub milestone. Issues carry `priority:p0`–`p2` labels and "blocked by" dependencies.

| Phase | Scope | Exit gate |
| --- | --- | --- |
| 0. Spikes | OpenClaw, Hermes and ACP adapters on localhost; Microsandbox on Mac, Windows and Linux; SSH terminal backend switched per task; OpenRouter capped key round-trip; open questions and naming. CubeSandbox-in-VM spike only if Microsandbox fails | Each spike passes, or the design changes where it failed |
| 1. MVP | Rust workspace and CI; protocol spec; QR pairing; relay + mailbox + E2E envelopes; blob store; connector grants, signed Agent Cards, a runtime adapter interface with OpenClaw and Hermes adapters; A's desktop app with notifications; approvals; Mode 2 (Chat Completions); caps; signed releases; threat model; hosted relay deployment | An automated test passes: a pair completes a multi-hour task while A's laptop sleeps, and the result arrives on wake |
| 2. Compute offload | `SandboxProvider` with Microsandbox, CubeSandbox and E2B backends; SSH tool tunnel through the relay; remote-exec MCP fallback. Narrowed 2026-12-01 (#21): the local Microsandbox backend only (macOS on Apple Silicon and Windows x86_64; Linux A: no date, it needs a KVM machine (#942)); no cloud backend, no Mode 3 on Intel Macs | Mode 3 tasks run with zero tool processes on B's machine |
| 3. Reach and runtimes | ACP adapter with Claude Code and Codex; Goose and OpenHands; Responses, Anthropic and Gemini formats for Mode 2; multi-device identity; phone app for push and approvals; iroh direct path; self-hostable relay; direct-mode docs. Narrowed by the owner on 2026-12-01 ([mvp-decisions.md § Scope rule](mvp-decisions.md#scope-rule-1-dec-2026-owner)): one generic ACP client plus our lockdown and version pins; Goose and OpenHands only if they pass the support test suite (their vendor's or the community's job, #28); direct mode as one paragraph, not a supported path (#27); not planned: the iroh direct path (#25) and the Gemini format for Mode 2 (#41) | ACP runtimes that pass the support test suite can be shared, with Claude Code and Codex verified; B approves from a phone; pairs can self-host the relay |
| 4. Ecosystem | Mode 4 signed bundles; several of B's agents orchestrated in one task; directory of opt-in public agents; paid tasks (AP2 / x402 / Stripe) | Stranger-to-stranger tasks with payment and reputation |

**Phase 1 plan (2026-11-12).** Work runs in five stages: (1) scaffolding, CI and the protocol spec; (2) pairing, relay and mailbox, encrypted envelopes, grants; (3) connector core, OpenClaw and Hermes adapters, Mode 2 proxy, blob store, staging relay; (4) A's app, approvals, caps and kill switch, restart handling, contract tests, signed releases; (5) the exit-gate test and security sign-off. The longest chain is the spec, then relay and envelopes, then the connector core, restart handling and the gate. Mode 2 and its caps are p0, because Mode 2 is the default and OpenRouter's own cap is soft (spike #6). Work is split across three Macs (Intel and Apple Silicon), which also serve as CI runners and as A and B in the gate test; roles are in issue #74.

## Open questions and risks

- [x] Can each runtime switch its terminal backend per task or profile without a restart? Yes, per agent (OpenClaw) or per profile (Hermes), hot-added in the running gateway. Mode 3 clones a short-lived agent or profile per task ([spike #5](spikes/5-ssh-backend.md)).
- [x] Hermes A2A file parts: no, they arrive as text notes and replies are text only; files travel as pre-signed URLs ([spike #2](spikes/2-hermes-a2a.md), [spike #8](spikes/8-open-questions.md)).
- [x] Does Microsandbox work on Windows? Yes on x86_64, without TLS interception: relaxed allowlists plus our own key proxy. Before release, check on a real Windows 11 PC (not nested), and re-test interception and secrets once upstream #1983 is fixed.
- [x] Intel Macs: Microsandbox has no build, so ~~Mode 3 on Intel Macs uses a cloud sandbox (E2B or similar), billed to A (#20)~~ **Mode 3 is not offered on Intel Macs; there is no cloud sandbox backend** (owner, 2026-12-01, #21).
- [ ] Microsandbox timings on bare-metal Linux (spike #4 measured only a nested VM: 1.4 s to ready).
- [x] CubeSandbox licence: Apache-2.0; GitHub's NOASSERTION comes from the composite LICENSE file. GPL-2.0 applies only to the guest kernel and some eBPF programs if redistributed ([spike #8](spikes/8-open-questions.md)).
- [x] Per-key spend caps via API: OpenRouter, Requesty, DeepInfra, Vercel (soft), Portkey (Enterprise), LiteLLM (self-hosted); no first-party lab ([spike #8](spikes/8-open-questions.md)).
- [x] Relay operator: **we run a free, rate-limited default relay, and ship the same relay as a self-host binary.** Batonly works out of the box, and anyone who doesn't want to depend on us runs their own. The relay sees only ciphertext either way. Options and costs are in [spike #8](spikes/8-open-questions.md) (#8, #38).
- [x] May B's Claude subscription serve A's tasks in Mode 1? **No.** Claude Code's [legal and compliance page](https://code.claude.com/docs/en/legal-and-compliance) says OAuth login supports "ordinary use" by the plan's purchaser, that third-party developers may not "route requests through Free, Pro, Max, or Ultra plan credentials on behalf of their users" or "collect, store, or intermediate Claude.ai credentials", and that products running Claude Code may not "pay for, resell, or intermediate Claude usage on their end users' behalf". A shared Claude Code agent therefore runs in Mode 1 only on B's own Console API key (billed to B, not resold), or in Mode 2 on A's key. The connector refuses to share a Claude Code agent that is logged in with a subscription and has no key set, and never reads or forwards the OAuth token (#52). Not legal advice; Anthropic sales can confirm edge cases. **Update (Sam, 8 Dec, G21 #1223):** for the agents the guided setup shares (OpenClaw and Hermes), a person's own subscription sign-in is allowed on their own devices after one confirmation in setup ("these are my own devices under my own account, not two people sharing one account"). The person owns the risk; the confirmation is a self-attestation, not enforcement: nobody is excluded because of a vendor's policy, and the use case is never blocked or hidden ("Use an API key instead" is always there). The record (provider, time, versions) is kept in the connector's data folder and deleted by Stop sharing. The Claude Code refusal above (#52) is a separate connector rule and is unchanged.
- [ ] Same check for other subscription-backed agents. OpenAI's "Sign in with ChatGPT" (September 2026) lets Plus and Pro plans pay for listed partner apps, but its terms page couldn't be read in this check, so whether B's ChatGPT plan may serve A's tasks in Codex is unconfirmed. Copilot and Cursor are unchecked (#52).
- [ ] Hermes cross-profile sync-back: report it to Nous Research privately and decide whether to wait for a fix or keep per-task `HERMES_HOME` isolation (#54).
- [ ] Can OpenClaw's session recovery be turned off for shared agents, or its resumed reply routed to the connector? This decides whether restarts can run work twice ([spike #1](spikes/1-openclaw-a2a.md), #43).
- [x] Spike #6: OpenRouter capped keys work, but the cap is soft (checked at request start, about 15 s usage lag, running streams never cut off), so the Mode 2 proxy enforces the cap itself and keys get an `expires_at` ([spike #6](spikes/6-capped-keys.md)).

| Risk | Likelihood | Mitigation |
| --- | --- | --- |
| Runtime APIs change (OpenClaw went through 5 names and a v2.0 in one year) | High | Adapters behind one interface; a support test suite at pinned versions: a new runtime version is supported once it passes, and passing is the vendor's job (owner, 2026-12-01, [scope.md](dev/scope.md)) |
| Prompt injection escalates on B's machine | Medium | Shared profile with host exec and file tools denied, *ask B* approvals, Mode 3 offered for strangers |
| Microsandbox or CubeSandbox stalls (both 0.x) | Medium | `SandboxProvider` abstraction (a second backend such as E2B Cloud is possible later, but not planned: #21, 2026-12-01) |
| Relay becomes a privacy target | Medium | E2E encryption, minimal metadata, self-host option |
| Users don't understand the compute modes | Medium | One default per agent set by B; A sees an estimated cost before sending |

## Sources

Research done 2026-11-11.

- A2A: [specification](https://a2a-protocol.org/latest/specification/), [releases](https://github.com/a2aproject/A2A/releases), [joins AAIF](https://aaif.io/md/blog/a2a-joins-aaif), [agent discovery](https://a2a-protocol.org/latest/topics/agent-discovery/)
- ACP merger: [LF AI & Data](https://lfaidata.foundation/?p=7689), [archived repo](https://github.com/i-am-bee/acp)
- MCP: [2026-07-28 changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog), [Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)
- Other protocols: [ANP](https://github.com/agent-network-protocol/AgentNetworkProtocol), [SLIM](https://github.com/agntcy/slim), [LMOS](https://eclipse.dev/lmos/docs/lmos_protocol/introduction/), [AG-UI](https://docs.ag-ui.com/introduction), [AP2](https://github.com/google-agentic-commerce/AP2), [x402](https://github.com/coinbase/x402)
- OpenClaw: [repo](https://github.com/openclaw/openclaw), [A2A channel](https://docs.openclaw.ai/channels/a2a.md), [gateway protocol](https://docs.openclaw.ai/gateway/protocol), [remote access](https://docs.openclaw.ai/gateway/remote), [HTTP API](https://docs.openclaw.ai/gateway/openai-http-api), [workspace](https://docs.openclaw.ai/concepts/agent-workspace), [sandboxing](https://docs.openclaw.ai/gateway/sandboxing), [security](https://docs.openclaw.ai/gateway/security), [advisories](https://github.com/openclaw/openclaw/security/advisories), [history](https://en.wikipedia.org/wiki/OpenClaw)
- Hermes Agent: [repo](https://github.com/NousResearch/hermes-agent), [A2A](https://hermes-agent.nousresearch.com/docs/user-guide/messaging/a2a), [API server](https://hermes-agent.nousresearch.com/docs/user-guide/features/api-server), [memory](https://hermes-agent.nousresearch.com/docs/user-guide/features/memory), [profile distributions](https://hermes-agent.nousresearch.com/docs/user-guide/profile-distributions), [messaging](https://hermes-agent.nousresearch.com/docs/user-guide/messaging)
- Prior art: [Moltbook](https://www.moltbook.com/), [Wiz on the Moltbook breach](https://www.wiz.io/blog/exposed-moltbook-database-reveals-millions-of-api-keys), [ClawLink skill](https://clawhub.ai/sharoonsharif/openclaw-link)
- Sandboxes: [CubeSandbox](https://github.com/TencentCloud/CubeSandbox), [Microsandbox](https://github.com/superradcompany/microsandbox), [E2B infra](https://github.com/e2b-dev/infra), [E2B pricing](https://e2b.dev/pricing), [Apple Containerization](https://github.com/apple/containerization), [Firecracker](https://github.com/firecracker-microvm/firecracker), [Modal](https://modal.com/docs/guide/sandbox), [Vercel Sandbox](https://vercel.com/docs/vercel-sandbox), [Cloudflare Sandbox](https://developers.cloudflare.com/sandbox/), [Daytona (repo archived)](https://github.com/daytonaio/daytona)
- Connectivity: [iroh relays](https://docs.iroh.computer/concepts/relays), [Tailscale sharing](https://tailscale.com/kb/1084/sharing), [libp2p hole-punching study](https://arxiv.org/abs/2510.27500), [NATS JetStream](https://docs.nats.io/nats-concepts/jetstream), [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/)
- Model spend caps: [OpenRouter provisioning keys](https://openrouter.ai/docs/features/provisioning-api-keys)
