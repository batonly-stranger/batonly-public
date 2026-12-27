# Spike #72: can an A2A peer be treated as OpenClaw's owner (`senderIsOwner`)?

Issue: workshop issue 72 (lockdown follow-up from #98). Code: [`spikes/72-sender-owner/`](../../spikes/72-sender-owner/). Run on 2026-11-12 against **OpenClaw 2026.11.3 (847611d)** on the Intel Mac, in an isolated setup (scripts not published) (spike #1's `.tools/`, state in `.state/`, 127.0.0.1 only, `~/.openclaw` untouched), with the scripted fake model plus one directive (`CALL: <tool> <json>` calls a tool by name, offered or not). No real model keys.

## Answer

**No, not under the Phase 1 template.** An A2A peer is never `senderIsOwner`, so `gateway`, `automations` (cron), `nodes`, `openclaw` and the other owner-only tools stay closed to it **even with the template's owner-only deny entries removed**. The one way to make a peer the owner is `commands.ownerAllowFrom` naming it (for example `["a2a:p1"]`), and the lockdown refuses any `commands` key, because it is not in the template's root keys.

The spike also found plugin tools that are *not* owner-only, that the template does not deny, and that reach beyond the shared agent (see [Other findings](#other-findings)).

## Evidence

### 1. The code

`senderIsOwner` is computed in `dist/command-auth-*.mjs` (`resolveCommandAuthorizationState`) as:

```js
senderIsOwnerByIdentity = Boolean(matchedSender)   // sender ∈ commands.ownerAllowFrom (or the turn's OwnerAllowFrom)
senderIsOwnerByScope    = isInternalMessageChannel(ctx.Provider) && ctx.GatewayClientScopes.includes("operator.admin")
senderIsOwner = senderIsOwnerByIdentity || senderIsOwnerByScope || getCommandOwnerAuthority(ctx)?.isCurrent() === true
```

The A2A channel (`dist/channel-*.mjs`, `dispatchA2aInbound`) sets neither `OwnerAllowFrom` nor gateway client scopes nor a command owner authority, and its provider is `a2a`, not the internal channel. So only `commands.ownerAllowFrom` can make a peer the owner.

For a non-owner, `resolveGatewayOwnerOnlyToolDenylist` (`dist/dangerous-tools-*.mjs`) removes `automations`, `gateway`, `plugins`, `sessions`, `screen`, `terminal`, `portal`, `conversations_*`, `nodes`, `computer`, `mobile_ui`, `openclaw` and `intent`. Three exceptions (`dist/agent-tools-*.mjs`): `sessions` is always given back (reduced, see below), `portal` when the session has a portal target, and `automations` inside a cron run that holds an automation grant.

### 2. What the transcript records

Every A2A user message carries `__openclaw.senderIsOwner: false` in `chat.history` ([evidence](../../spikes/72-sender-owner/evidence/transcripts-dispatch-gateway.jsonl)). With `commands.ownerAllowFrom: ["a2a:p1"]` the same message records `true`.

### 3. Probes as peer `p1`

Results: [`evidence/probe-results.jsonl`](../../spikes/72-sender-owner/evidence/probe-results.jsonl).

| Call | Deny only `group:runtime`, `group:fs` | Plus `commands.ownerAllowFrom: ["a2a:p1"]` (control) | Phase 1 template deny list |
| --- | --- | --- | --- |
| `cron` / `gateway` / `nodes` called directly | "Tool … not found" (not offered) | `cron`: not found | not offered |
| `tool_search` for gateway, cron, config | Lists `openclaw:core:gateway` and `openclaw:core:automations` (the deferred catalog) | Same | Neither is listed |
| `dispatch_action` → `gateway` `config.get` | **"gateway needs the owner's authority, and this turn was not started by the owner"** | **Runs**: returns `channels.a2a` (peer tokens redacted as `__OPENCLAW_REDACTED__`) | "Unknown tool id: gateway" |
| `dispatch_action` → `automations` `list` / `add` | Error (output did not match the tool's schema); no job was created (`openclaw cron list` afterwards shows only OpenClaw's own two jobs) | `add` reaches cron validation ("sessionTarget main is only valid for the default agent"): the peer could schedule work | "Unknown tool id" |
| `openclaw` (system agent) | **"openclaw needs the owner's authority …"** | Runs (delegates to the system agent) | "Tool openclaw not found" |
| `sessions` `reset` / `stop` another session | "Only assign_owner is available to non-owner callers" | — | — |

So the template's `cron`, `gateway`, `nodes`, `group:automation` and `group:nodes` entries are a second layer: they remove the tools from the catalog, while `senderIsOwner: false` already refuses them at execution.

## Other findings

These are not owner escalation, but a peer can reach them under the Phase 1 template:

1. **File transfer on paired nodes.** The bundled `file-transfer` plugin (enabled by default) puts `file_fetch`, `dir_list`, `dir_fetch` and `file_write` into the shared agent's catalog. They are not owner-only and not in `group:fs` or `group:nodes`. Here they failed only because no node was paired ("no paired nodes available"). **On a B with a paired phone or Mac, a peer could likely read and write files there.** Not tested with a paired node.
2. **`sessions` `assign_owner`.** A peer can reassign its session's owner to B's agent (`ownerType: "agent"`, `ownerId: "main"` → `"status": "updated"`). OpenClaw says ownership "is not access control", but a human assignment "selects that person's personal instructions on later eligible turns"; assigning to B's own profile failed here only because the probe did not know its ID. Not explored further.
3. **Other catalog tools.** `memory_search` (memory-core), `presence`, `github_identity_status`, `node_inference` (ollama on paired nodes) and `transcripts` (meeting notes) are offered. Whether they expose B's data was not tested; all are now denied.
4. **B's heartbeat targets the A2A peer.** After the first A2A turn, B's `main` heartbeat job failed with "peer p1 has no url configured for outbound A2A": its delivery target followed the last channel. With an outbound `url` (which the template does not allow), B's heartbeat output would go to a peer. Not explored.
5. **OpenClaw adds keys to the config on every write.** `openclaw config set`/`patch` added `meta` (migration flags, `lastTouchedVersion`), `talk.agentId: "main"` and `agents.defaults.heartbeat.agentId: "main"`. The lockdown refused all three as unknown keys; this PR accepts exactly these shapes (and treats `talk` or `heartbeat` naming the shared agent as making it B's own).

## Decision (review of #107)

- The template keeps no `commands` key, and the owner-only deny entries stay as a second layer.
- **Deny by default.** `tools.catalog` (`gateway call tools.catalog --params '{"agentId":…}'`) lists every tool an agent could be offered, core and plugin, with its group ([fixture](../../crates/batonly-connector/tests/fixtures/openclaw-tools-catalog.json): 73 tools on 2026.11.3). The template now denies all 73 by name (`OPENCLAW_REVIEWED_DENY`), and the lockdown requires them. The adapter's readiness fails on any tool in the live catalog that is neither denied nor on `OPENCLAW_PEER_ALLOWED_TOOLS`, so a plugin B enables, or a new OpenClaw release, stops the adapter until the tool is reviewed.
- Group entries are not enough. With `group:media` denied, `tools.effective` still showed `transcripts` (meeting notes, listed under media in the catalog) as available: catalog groups and policy groups differ.
- **Checked live:** with the full by-name list, `tools.effective` for an A2A session lists no available tool, and the model is offered only `tool_search`, `tool_describe` and `dispatch_action`. A2A turns still complete; the reply does not need `message`.
- **The catalog controls cannot be denied.** Denying `tool_search`, `tool_describe` and `dispatch_action` by name is accepted by the config but ignored: they are still offered (re-check of #107). They stay allowed, and their reach is checked instead: under the final template, `dispatch_action` answers "Unknown tool id" for `file_fetch`, `file_write`, `sessions`, `memory_search` and `message` ([evidence](../../spikes/72-sender-owner/evidence/probe-results.jsonl), label `final-template`; asserted in `crates/batonly-connector/tests/openclaw_live.rs`).
- `memory_search` was not probed against B's memory: it is now denied, so a peer cannot call it.

## Reproduce

`cd spikes/72-sender-owner && ./run.sh` sets up the isolated OpenClaw, runs the three rounds and appends to `evidence/probe-results.jsonl`. It shares `scripts/openclaw-it/.state/`, so do not run it while the integration test runs.
