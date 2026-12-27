# Agent Cards

B's connector describes each shared agent to A with an A2A v1.0 `AgentCard`, extended with Batonly's compute extension and signed with JWS by B's device key, so neither the relay nor anyone else can alter what A is offered. Schema for the extension's `params`: [schemas/agent-card-extension.schema.json](schemas/agent-card-extension.schema.json); a full signed card: [examples/agent-card.valid.json](examples/agent-card.valid.json).

## Extensions

Batonly defines two A2A extensions. The URIs identify them and need not resolve, though we SHOULD publish this spec at them.

| URI | Used in | Contents |
| --- | --- | --- |
| `https://batonly.ai/ext/compute/v1` | `AgentCard.capabilities.extensions[].params` | Compute modes, caps, limits, runtime behaviour ([below](#the-batonly-compute-extension)) |
| `https://batonly.ai/ext/task/v1` | `metadata` of `Task`, `TaskStatusUpdateEvent`, `Message`, `Part`, `Artifact`; listed in each request's `extensions` | Task reasons ([task-lifecycle.md § Batonly task metadata](task-lifecycle.md#batonly-task-metadata)), blob references ([envelope.md § Blobs](envelope.md#large-payloads-and-blobs)), `by_message_id` on cancel |

The task extension is declared `required: true`: the connector rejects requests without the Batonly sidecar. The compute extension is data only and so not required, as A2A advises. Every card lists both; the card schema (`$defs.agent_card` in [schemas/agent-card-extension.schema.json](schemas/agent-card-extension.schema.json)) rejects a card without the compute extension's `params` or without the task extension with `required: true`.

**Decided (owner, 2026-11-12) O7:** the recommendation is adopted. A2A's extension guide keys extension data in `metadata` by the extension URI. That makes keys long (`"https://batonly.ai/ext/task/v1": {…}`) but cannot collide with metadata a runtime or another extension adds. Recommendation: use the URI keys as written here; the alternative is a short key `"batonly"`.

## Card shape

One card per **(agent, grant)**: A's card lists only the skills its grant shares (`auto` or `ask`; `never` skills are left out) and the modes its grant allows. The connector rewrites the runtime's own card; nothing from it is passed through unchecked.

```json
{
  "name": "Research assistant",
  "description": "Reads, searches and summarises. Shared by Sam.",
  "version": "1",
  "supportedInterfaces": [
    {"url": "batonly:<B's device ID>/agents/research", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}
  ],
  "capabilities": {
    "extensions": [
      {"uri": "https://batonly.ai/ext/compute/v1", "description": "Batonly compute modes and caps", "params": {…}},
      {"uri": "https://batonly.ai/ext/task/v1", "description": "Batonly task sidecar and metadata", "required": true}
    ]
  },
  "defaultInputModes": ["text/plain"],
  "defaultOutputModes": ["text/plain", "text/markdown"],
  "skills": [
    {"id": "summarise", "name": "Summarise", "description": "Summarise a document or page", "tags": ["writing"]}
  ],
  "signatures": [{"protected": "<b64u>", "signature": "<b64u>"}]
}
```

- `supportedInterfaces[0].url` names B's device and the agent; A never dials it. `protocolBinding` is `JSONRPC` because the envelope payload is A2A JSON-RPC verbatim.
- `streaming` and `pushNotifications` are absent (false): A gets every event through the mailbox without subscribing ([task-lifecycle.md § Methods](task-lifecycle.md#methods)).
- No `securitySchemes`: the envelope signature authenticates A, and the grant authorises it.
- The card MUST NOT contain B's host name, user name, paths or runtime URLs.

**Decided (owner, 2026-11-12) O12:** the recommendation is adopted. A2A has no binding for "JSON-RPC carried in someone else's envelope". Recommendation: `batonly:` URL with binding `JSONRPC` as above, rather than inventing a binding name that A2A tooling would reject.

## The Batonly compute extension

`params` of `https://batonly.ai/ext/compute/v1`:

```json
{
  "v": 1,
  "agent_id": "research",
  "provider": "<B's device ID>",
  "grant_id": "019a7a3e-4000-7000-8000-000000000001",
  "grant_revision": 3,
  "card_revision": 5,
  "issued_at": "2026-11-12T14:05:00Z",
  "runtime": {"kind": "openclaw"},
  "modes": [
    {"mode": 2, "formats": ["openai-chat-completions"], "providers": ["openrouter"], "models": ["openai/gpt-4o-mini"]}
  ],
  "default_mode": 2,
  "caps": {"spend_usd": "2.00", "wall_clock_s": 3600, "turns": 400},
  "limits": {"max_inline_text_bytes": 32768, "max_result_inline_bytes": 131072,
             "accepts_files": true, "max_file_bytes": 104857600, "file_media_types": ["text/*", "application/pdf"]},
  "behaviour": {"progress": "state-only", "cancel_stops_runtime": true, "runtime_keeps_tasks": false, "runtime_may_rerun_after_restart": true},
  "features": ["blob.v1"],
  "isolation": "per_requester",
  "conversation_epoch": "5f0c1a2b3d4e",
  "retention": {"after_revoke_days": 0, "after_expiry_days": 30},
  "skills": {"summarise": {"runs_in": ["chat"]}, "web-research": {"runs_in": ["chat", "mode3"]}}
}
```

| Field | Meaning |
| --- | --- |
| `agent_id` | B's ID for the shared agent profile, as in the grant. |
| `provider`, `grant_id`, `grant_revision` | Bind the card to B's device and to the grant revision it was made for. |
| `card_revision` | Increases on every re-issue for this agent and grant. A keeps the highest it verified. |
| `runtime.kind` | Optional: `openclaw`, `hermes`, or another adapter name. Shown to A; no version, host or path. |
| `modes[]` | One entry per offered mode (the intersection of the grant and what B's setup supports). Mode 2: proxy `formats`, accepted key `providers`, and the `models` the shared profile calls, so A can judge cost; `via_a: true` if the route-through-A variant is offered (reserved). Mode 3: `sandbox` and `own_device` (below). |
| `default_mode` | Preselected in A's app. MUST be one of `modes[].mode`; the schema checks this with one clause per mode number, which works because modes are a closed enum. |
| `caps` | Maximum caps for this agent under this grant (the grant's values, after per-agent overrides). |
| `limits` | What the connector accepts and returns inline ([envelope.md § Size limits](envelope.md#size-limits)). For files: `accepts_files`, `max_file_bytes` (each file), `file_media_types`, and optionally `max_total_file_bytes` (all files in one message together) and `file_turn_bytes` (the runtime takes files too large for one message in turns of about this many bytes, each one model call before A's message, so a task with a `turns` cap needs more turns than the files' total over this; B refuses one that does not, at admission). A's client checks `max_file_bytes`, `max_total_file_bytes` and `file_media_types` before uploading; the file-turn count against a `turns` cap is checked by B only. |
| `behaviour` | What A should expect from this runtime: `progress` (`state-only` for OpenClaw, `messages` where status text flows), whether cancel actually stops the runtime (`cancel_stops_runtime`: true for OpenClaw and Hermes, omitted for a runtime whose cancel only marks the task; each cancel still reports `runtime_stopped`), whether tasks survive a runtime restart, whether the runtime may re-run an interrupted turn on its own. A's app words its warnings from these. |
| `features` | Optional feature strings ([README.md § Versioning policy](README.md#versioning-policy)). |
| `skills` | Optional per-skill metadata keyed by `skills[].id` ([below](#skills)): `runs_in`, and on an agent offered as cards `card` ([card.md](card.md#how-cards-travel-to-the-friend)). |
| `isolation` | Where Mode 1 and 2 tasks run ([instances.md § 6.1](instances.md#61-wire-additive-within-v1-proposed)): `per_requester` (a copy of the agent only this requester's tasks use) or `shared` (other requesters' tasks may run in the same agent state). A connector sends it on every card; one without per-requester copies sends `shared`. **A missing or unknown value means `shared`.** It says nothing about Mode 3, which is fresh per attempt. |
| `conversation_epoch` | 12 lowercase hex, opaque: changes whenever this requester's copy is new. Only on a `per_requester` card that offers Mode 1 or 2, where it is required; any other card has none. |
| `retention` | `{"after_revoke_days", "after_expiry_days"}`, each 0 to 365: how long B keeps this requester's copy (not task results) after a revoke and after the grant expires. Same presence rule as `conversation_epoch`; both members are always written, 0 included. |
| `cards` | Phase 2D, C18 ([card.md](card.md#how-cards-travel-to-the-friend)): present when the agent is offered as cards; `{"lookups": <bool>}`, the one lookups switch for the whole agent. Each skill of such an agent has `skills.<id>.card`: its sentence with gaps and its file switch. Every task to such an agent follows card.md. |
| `starter` | Optional: **the card's starter status**, `{"used": n, "of": N, "spend_usd": "<USD>"}`, present when the agent's grant has a `starter` the connector honours (an agent whose `modes` hold `2` and no `1`, [starter-tasks.md § 2.2](starter-tasks.md#22-which-agents-may-offer-starter-tasks); [§ 3.4](starter-tasks.md#34-what-a-learns)). `of` and `spend_usd` are the grant's `starter.tasks` and `starter.spend_usd`; `used` is B's count for this requester and agent, reservations included. B re-issues the card (`card_revision` + 1, `card.update`) whenever any of them changes. It reports a count, it grants nothing: without `starter` in the grant, A ignores it. |

**Mode 3** ([mode3.md](mode3.md); A's app MUST ignore a mode it does not implement). B's connector lists it for an agent only when the grant names mode 3, the connector serves it (the Hermes runtime, or OpenClaw at its reviewed release, with the Mode 2 proxy) and B has set the agent up: a sandbox in its config and an enabled, unchanged Mode 3 template for that runtime ([mode3.md § 7.1](mode3.md#71-opting-in-the-mode-3-template-and-what-a-will-see)). Otherwise the card has no Mode 3 entry and is the card it would be without Mode 3, and the connector rejects a Mode 3 task with `mode_not_allowed`:

```json
{"mode": 3, "own_device": true,
 "sandbox": {"image": "ghcr.io/example/research-tools@sha256:<64 hex>", "size_mib": 1200, "platforms": ["linux/arm64", "linux/amd64"],
                        "resources": {"vcpus": 2, "memory_mib": 2048, "disk_mib": 8192},
                        "egress": ["api.github.com:443"], "tool_tunnel": "ssh"}}
```

A card lists Mode 3 at most once: two Mode 3 entries make the card invalid, so A and B never read different sandboxes ([examples/agent-card-extension.mode3-twice.invalid.json](examples/agent-card-extension.mode3-twice.invalid.json)). `sandbox` is required in a Mode 3 entry. `image` MUST be pinned by its index digest, never a tag alone. It holds tool dependencies only, no secrets. `size_mib` (required) is the image's uncompressed size: A's pull stops beyond it, and A's approval view shows it. `platforms` (required, at least one, none twice) are the platforms the image runs on natively: a card with none gives A nothing to run on. The `sandbox` and its `resources` are closed: an unknown member makes the card invalid. `tool_tunnel` is `ssh` (an `mcp` tunnel waits for #23). B's connector writes the `sandbox` from the agent's `[agents.mode3.sandbox]` and leaves out `resources` and `egress` when they are empty ([signing](#signing), step 2); it checks the sandbox with the rules above before it signs, and builds no card from one that breaks them.

`own_device` (optional boolean; absent means false, and by the [signing](#signing) rule it is omitted when false) is true only while B holds the pair with this card's requester as own-device ([pairing.md § Own devices](pairing.md#own-devices)). It is read only in the Mode 3 entry, and only JSON `true` counts: anywhere else, or with any other value, it means nothing. Mode 3 runs only between a person's own devices ([mode3.md § 14](mode3.md#14-mode-3a-own-devices-and-mode-3b-reserved)): A's app offers and sends the mode only when the member is true in B's latest verified card and A holds the pair as own-device too. A uses the member to show the state, so it can tell "the other device has not marked this pair" apart from "Mode 3 is not offered", and to hold back. It never sets A's own mark. A card for a pair B has not marked has no such member: [examples/agent-card-extension.unmarked.valid.json](examples/agent-card-extension.unmarked.valid.json).

## Skills

The card's `skills[]` are the skills the grant shares **and the runtime verifiably loads** (#427). B's connector lists a skill only when the shared agent can actually use it: for Modes 1 and 2, a skill B approved with `batonly connector skills approve <agent>` whose `SKILL.md` is unchanged and loaded into the runtime ([connector.md § Shared skills](../dev/connector.md#shared-skills-modes-1-and-2)); for Mode 3, a skill of B's approved, unchanged Mode 3 template ([mode3.md § 7.1](mode3.md)). A skill that is only a label in `connector.toml` is not listed.

Where each skill runs is in the compute extension's per-skill metadata, `params.skills.<id>.runs_in` (path: `capabilities.extensions[uri = https://batonly.ai/ext/compute/v1].params.skills.<skill id>.runs_in`; A2A's `AgentSkill` has no metadata of its own):

| `runs_in` | Meaning |
| --- | --- |
| `["chat"]` | Modes 1 and 2 only. An instruction-only skill: one `SKILL.md`, whose full text reaches B's model. |
| `["mode3"]` | Mode 3 only. The skill needs files or tools (scripts, references) that only A's sandbox runs. |
| `["chat", "mode3"]` | Both. |

B's model gets every loaded `chat` skill's text whichever skill a task names, so **a per-skill `ask` or `never` applies to every task for that agent while the skill is loaded** ([grant.md](grant.md)): in Modes 1 and 2 the strictest policy of the named skill (or the default) and every loaded skill applies, to a new task and to A's answers on an open one. `never` refuses a new task (`skill_denied`); `ask` makes it, and each answer, wait for B. B's connector warns about such grants at start and when a grant is issued or changed.

A skill with no entry runs in `["chat"]` (the default; cards from connectors before #427 have no `skills` object). That default says where A may offer a skill; only a skill whose entry explicitly includes `chat` counts as loaded ([grant.md § Plain chat](grant.md#plain-chat)). A's app offers a skill only in the modes its `runs_in` allows (and the grant and card allow), and sends the chosen `skill_id` with the task; B's connector tells the runtime which skill A chose with one connector-written line before A's text (`[Batonly] The requester chose skill <id>.`).

## Signing

Agent Cards, grants and usage records share one signing scheme: A2A v1.0's Agent Card signature, which is JWS (RFC 7515) over the RFC 8785 (JCS) canonical form of the document without its `signatures` member.

**Sign:**

1. Take the document as a JSON object and remove `signatures`.
2. **Omit every property at its default value** (`false`, `0`, `""`, empty array or object) unless the schema marks it required. A2A verifiers strip defaults before canonicalising; if Batonly never emits them, both readings produce the same bytes.
3. `payload = JCS(document)`. Batonly documents have no floats and only ASCII keys, so this is the keys sorted by code point, no whitespace, strings escaped minimally ([README.md § Conventions](README.md#conventions)).
4. `protected = base64url(JCS({"alg": "EdDSA", "typ": "JOSE", "kid": "<signer device ID>", "bty": "<document type>"}))`, where `bty` is `agent-card`, `grant` or `usage-record`. The protected header has exactly these four parameters and no others. Batonly never emits the unprotected `header` member.
5. `signature = base64url(Ed25519-Sign(sk, ASCII(protected || "." || base64url(payload))))`.
6. Add `"signatures": [{"protected": protected, "signature": signature}]`.

The payload is detached: it is the document itself, so the JWS carries only the protected header and signature, as A2A's `AgentCardSignature` does.

**Verify (A's app, for a card):**

1. The card arrived in a `card.update` envelope from the pinned B device. (The envelope proves transport; the JWS proves the document, so A can store and re-check it later.)
2. Exactly one entry in `signatures` has a `protected` member that is, byte for byte, the string `base64url(JCS({"alg": "EdDSA", "typ": "JOSE", "kid": <B's pinned device ID>, "bty": "agent-card"}))`. Verifiers compare the string with the one they compute and never decode it, so the header has those four parameters with those values and no others, and no other encoding of them (another key order, whitespace, escapes) counts. A protected header with any other parameter (`crit`, `exp`, `jku`, `jwk`, `x5u`, …) or any other `alg` does not count, so there is no `none`, no key is ever taken from a header, and no header can add semantics a verifier might skip. An unprotected `header` member, if present, is ignored. [validate.py](validate.py)'s `jws_verify` applies exactly this rule.
3. Remove `signatures` from the card **as received** (the parsed JSON object, not a typed struct re-serialised), compute JCS and verify with strict Ed25519.
4. In the compute extension: `provider` equals `kid`; `grant_id` is A's grant for this peer; `grant_revision` is not higher than the grant A holds (if it is, A first waits for or asks for the newer grant); `card_revision` is higher than any card A holds for this `agent_id` and grant, else the card is ignored as stale.
5. `supportedInterfaces[0].url` names B's device ID.
6. When the card and the grant disagree, the grant wins: A offers only skills and modes both allow.

If any step fails, A does not use the card, keeps the previous valid one if any, and replies `envelope.error` with `card.bad_signature` or `card.invalid`.

Grants and usage records are verified the same way with `bty` `grant` and `usage-record`; for a grant `kid` must equal `provider`, and for a usage record `kid` must equal its `provider`.

[examples/](examples/) contains a card, a grant and a usage record signed with fixed test keys, and [validate.py](validate.py) verifies them, so implementations on each machine can check their canonicalisation byte for byte.
