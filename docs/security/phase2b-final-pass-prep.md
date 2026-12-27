# Phase 2B final security pass: what the phase added (G14 prep, #1185)

**Status: working list for the reviewer, written 2026-12-08 from the phase branch at `87371eaa` plus the open PRs named below.** It lists what the phase added since `68bb8944a` and, for each, whether a row in [threat-model.md](threat-model.md) already covers it. It adds no rows itself; the "Missing" column is the work for the final pass. Re-run the commands in the last section at the final tip before using it.

## 1. App commands added (`apps/desktop/src-tauri/src/lib.rs`)

All are in the threat model's command list (under AP-5) and in the gated-commands doc test (`share_setup.rs`).

| Command | File | State on the tip | Gate | Row that covers it | Missing |
|---|---|---|---|---|---|
| `share_detect` | `share_setup.rs` | built (G2, calls `daemon::detect`) | none (reads) | AP-5 list only | Section 5, row D-1 |
| `share_check` | `share_setup.rs` | not built (G8 #1218 wires it) | none | AP-5 list only | D-2 once built |
| `share_create` | `share_setup.rs` | not built (G8) | terms | AP-5 list only | D-2 once built |
| `share_key_save` | `share_setup.rs`; screen `ShareSetupKey.svelte` (G24) | built (G8, G24) | terms | AP-5 list only | D-3: the screen holds the key in one string until the call returns (R17) |
| `sharer_pair_invite`, `_state`, `_decide`, `_cancel` | `sharer_pair.rs` | built (G9, G9b) | terms on invite and decide | AP-5 (G9, G9b sentences) | none known |
| `connector_keep_sharing`, `connector_remove` | `connector_service.rs` | built on macOS (G10, G16) and Windows (G10w, G16w); the Windows entry is not shown yet | terms on `on: true` only | AP-7, AP-5 | Windows part, D-4 |
| `connector_install` | `connector_service.rs` | registered before the phase; now shares the app-location guard | terms | AP-7 | none |

## 2. Connector control operations added

`pair.invite`, `pair.state`, `pair.decide`, `pair.cancel` (feature `pairing`; `crates/batonly-connector/src/control/`, `daemon/pair_invite.rs`). Covered by AP-5 (G9, G9b). The link is returned in the first answer of `pair.invite` only.

## 3. New files and folders the phase writes or runs

| What | Where | Written/run by | Covered by | Missing |
|---|---|---|---|---|
| The `batonly` program inside the app (`Contents/MacOS/batonly`, Windows next to the exe) | `scripts/release/build-desktop.sh`, `tauri.bundle-program.conf.json`, `release.yml` | release job (copy, sign, never run) | AP-7 (signing flags, per-architecture copies in `target/bundle-program`) | Windows: that the .msi holds `batonly.exe` (G18 checks) |
| LaunchAgent `ai.batonly.connector.plist`, with `BATONLY_BOUND_PROGRAM` | `~/Library/LaunchAgents` | app (G10), removed by the app (G16) and by the program itself (Trash/bound guard) | AP-7 | none |
| Connector config and agents folder written from the app | data folder | `batonly_connector::daemon::setup` (G1), called by `share_create` (G8) | AP-5 list only | D-2 |
| Hermes model key file (`api_key_file`) | owner-only file chosen in config | G3 reads; G8 `share_key_save` writes | CN-15 is in the threat model and mvp-decisions; the new file path and its checks (`missing`, `symlink`, `not_regular_file`, `wrong_owner`, `loose_permissions`, `hard_linked`, `too_large`, `empty`, `bad_format`, `unreadable`) are not named there | D-3 |
| Throwaway home/state folders under the app's scratch dir | `daemon/detect.rs` | G2 | not covered | D-1 |
| Windows per-user sign-in task | `service/windows.rs` | G7 (empty on the tip) | not covered | D-4 |

## 4. Other changes to check

- **Lockdown unchanged:** `git diff 68bb8944a HEAD -- crates/batonly-connector/src/lockdown.rs crates/batonly-connector/src/runtime/openclaw/shared_config.rs` is empty at `87371eaa`.
- **Nothing new on the network from the app:** `daemon/detect.rs` opens no connection (its header says so); G9's `pair.*` use the existing relay path through the connector. The reviewer confirms for G8.
- **Error codes added** (`docs/protocol/errors.md`, covered by the code-list tests): `service_unsupported_os`, the `init_*` set, the key-file set above, `connector_app_location`, `pairing_in_progress`, `pair_ended`, `pair_not_asking`, `no_pairing_open`, `link_unavailable`, `no_session_named`, `bad_relay`, `relay_unreachable`.
- **Release scripts:** `scripts/release/test_release_program.py` (9 tests) and `test_release_channel.py` change; both run in the `release scripts (channels)` job.

## 5. Rows still missing (proposed, for the final pass)

| ID | Threat | Where it lives | Proposed control line |
|---|---|---|---|
| D-1 | Detection runs programs found on the user's computer (`openclaw --version`, `hermes --version`, git) and reads `openclaw.json` | `daemon/detect.rs` | The programs are looked up as the connector does; run with throwaway home, state and config paths and a working folder in them; output capped (4096 bytes, 64 characters shown, characters outside `[A-Za-z0-9._+-]` replaced); `openclaw.json` parsed for its location only, `$include` and `${VAR}` not followed, no text from it in the answer; nothing opens a connection. Gap: a program placed earlier on the user's PATH still runs as the user. |
| D-2 | Commands that write the connector's config and start a process (`share_create`, `share_check`, `connector_keep_sharing`) | `share_setup.rs`, `daemon::setup` | Page passes only a runtime choice and a name; the app writes only to the connector folder, the unit and the key file; terms gate. Add when G8 merges. |
| D-3 | The model key passes through the window into an owner-only file (`share_key_save`) | G8 + G3 | Tie to R17 and CN-15: file mode, owner and link checks listed above; key never logged, never in an event; the page sees only a result code. Add when G8 merges. |
| D-4 | Windows sign-in task definition and its install/stop/uninstall | `service/windows.rs` (G7, G16w, G10w) | Add when G7 merges; include the key-folder permission rule (CN-15) and the task running as the signed-in user only. |
| D-5 | AP-7 names the macOS service only | AP-7 | Extend or add a sibling row for the Windows program-in-installer and the task once G10w lands. |

## 6. How to refresh this list

```
git diff --name-status 68bb8944a HEAD | grep '^A'
git diff 68bb8944a HEAD -- apps/desktop/src-tauri/src/lib.rs | grep -E '^\+.*::[a-z_]+,'
git diff 68bb8944a HEAD -- crates/batonly-connector/src/control | grep -E '^\+.*"[a-z_]+\.[a-z_]+"'
git diff 68bb8944a HEAD -- docs/protocol/errors.md | grep -E '^\+\| `'
```
