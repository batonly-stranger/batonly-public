# C105 (#1851): the first Turn sharing on after a stop is not refused on what the start writes itself

Tess (Windows, merge-train/232, 17 Dec): on a fresh OpenClaw home the check before Turn sharing on said "Something about sharing needs a look, and Batonly can't tell what." twice; `connector doctor` named memory dreaming on, then `deep-research` not off, both "the connector writes it at start".

## Cause (every platform)

- The line was the doctor's `Lockdown` line (`runtime/openclaw/doctor.rs`, `lockdown`), not `OpenClaw gateway settings` (PR 1866, PR 1908). It runs once the shared agent's entry is in `openclaw.json` and judged the file as it is, dreaming first, then `deep-research`. It had no code, so the app showed the generic sentence.
- The start writes the entry and the switches in one patch. Every stop puts back what sharing changed (C61, `put_back`): the switches go back to what they were (absent on a fresh home, so on), and the entry stays.
- Turn sharing on runs the check before it installs anything (`apps/desktop/src-tauri/src/turn_on.rs`), so a refusal of something the start writes is a dead end: off and on never reaches the start.

## Change (Randy's scope, 17 Dec)

With no connector running on the data folder (`daemon::is_running`, `DoctorInput::connector_running`), the line judges as the start leaves them exactly what every start writes or makes on the shared agent before its own verify (`OpenClawAdapter::start`: `prepare_workspace`, `write_template`, then the verify):

- the shared agent's entry and its bindings (`shared_config::with_shared_entry_and_bindings`);
- the three switches (`lockdown::openclaw_with_start_switches`, the setter the gateway settings rule uses too);
- with the agent's lookups on, the lookup tool's names in the owner's own agents' deny lists (as `shared_config::lookup_patch` adds them);
- on disk: memory dreaming's files (`lockdown::OPENCLAW_DREAMING_ARTEFACTS`) and the shared folder not being there, only when nothing else is refused, every folder on the path is read and none is a link, and (for a missing folder) no owner's workspace overlaps where it will be.

Named exclusion (Randy, 17 Dec; Tess, Windows 235: the codex entry back after off and on): with no connector running, the Lockdown line leaves out exactly the settings the gateway settings line refuses (`lockdown::openclaw_kept_settings_problems`, by name), so the box shows that line's removable words and its Remove button only; the check still fails on that line, and the start is unchanged (it removes a setting on the remembered yes, `remove_remembered_defaults`, and verifies before serving). Anything that line does not name keeps the Lockdown line's `gateway` words. Test: `tests/openclaw_adapter/c105_codex.rs`.

The owner's remembered yes (Petra, 17 Dec; Tess, Mac: Remove them, then sharing off and on asked again, because put-back restores what the owner removed, C61). With no connector running, the gateway settings line passes, naming them, the settings the next start removes by itself before its own check: `onboard_defaults::removed_by_itself`, the one rule the start (`remove_remembered_held`) and the doctor both call. Randy's limits:

1. Only that line of the doctor, only with no connector running; with one running nothing changes.
2. Only when the start would remove exactly what is refused: the offer is `Remove(names)` with nothing else refused; the remembered yes covers every name with exactly its value now; `tools.profile` only with both OpenClaw versions known; the folder is a connector's own `<data>/connector` (`onboard_defaults::start_record`, which the start uses too). A changed value, any other refused setting, or a missing or unreadable yes keeps the Remove box.
3. The doctor reads one file, the remembered yes in that folder, with the start's own reader (`read_yes`), and never writes it.
4. The passing line names the settings; the check removes nothing.
5. Worst case: a wrong pass ends in a start failure on screen, never sharing over a refused setting; the start's removal and then its verify are unchanged.

Tests: `tests/openclaw_adapter/c105_remembered.rs`.

Still refused as before: other agents' entries, other agents' bindings, gateway-wide settings (also on the gateway settings line, as the start leaves them, with its remover), a link on the path, another spelling, an overlap with an owner's folder, any other file. While a connector runs, everything is judged as it is: a switch turned back on by hand is refused, as the running connector refuses it.

A refusal carries `openclaw_shared_agent_refused` with `part`: for the settings `folder`, `lookup` (lookups on only), `entry`, `switch`, `gateway`; on disk `folder`, `folder_link`, `folder_spelling`, `dreaming_files`, `folder_missing`. Each part is given only when that thing is refused itself. With no connector running only `folder`, `folder_link` and `gateway` are given: the line hands no lookups to the part, so what is left of the lookup check after the deny lists are judged as the start leaves them (such as `agents.ownership` not `"explicit"`, which the start writes but the doctor judges as it is) is given as `gateway`, never a part that says sharing is paused. Tests with copies and no connector: `tests/openclaw_copies_adapter/c105.rs`. The copies of per-requester agents are taken out first, as the run path judges them. Words: Dee, 17 Dec (#1851), in `lib/checkWords.ts`; an unknown part gets the generic sentence.

## Facts checked for Dee

1. The remover's list (`lockdown::OPENCLAW_REMOVABLE_SETTINGS`) is gateway-wide and is offered on the gateway settings line.
2. The start writes the shared agent's entry whole (`shared_config::patch_with_slots`, `agents.entries.<id>` in the replace list, its workspace the canonical folder), adds the lookup tool to the owner's agents' deny lists, writes the three switches, creates the shared folder and removes dreaming's files (`prepare_workspace`), then verifies. It also writes `agents.ownership`, `channels.a2a`, `tools.agentToAgent.allow`, its own `mcp` and its Mode 2 provider, and takes out other agents' `a2a` routes; those are not judged as the start leaves them (Randy's scope). No other gateway-wide setting is written, and a link on the folder's path is refused.
3. While a connector runs, its readiness runs the same verify, so it serves nothing until the refusal is gone: those parts say "so sharing is paused".
4. The app's Turn sharing on refuses an agent ID OpenClaw already has before any write (`share_agent_id_taken`), so the shared agent's entry is always Batonly's.
5. The lookup tool is Batonly's web lookup for friends' cards (`lookup::give`: the page tool and web search).

Tests: `runtime/openclaw/doctor_c105_tests.rs`, `tests/openclaw_adapter.rs` (`a_fresh_home_after_a_stop_passes_the_check_and_starts`, `a_refusal_left_after_a_stop_is_named_by_its_part`), `lib/checkWordsC105.test.ts`.
