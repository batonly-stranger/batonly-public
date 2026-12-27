# C104 (#1847): the "Sharing can't start yet" box names the cause

Tess found two causes that the app's box said only as "Something about sharing needs a look, and Batonly can't tell what." while `batonly connector doctor` named them: leftover `channels.a2a` peers, and a `connector.toml` with no `[runtime]` section. The app words only a doctor line's code (`share_setup.rs` `app_lines` passes `{check, status, code, params}`, never the doctor's English), and these two lines had none.

Option B (Dee, 17 Dec): a code per cause, her words, no other change; every other cause without a code keeps the generic sentence.

- `openclaw_foreign_peers`: the `OpenClaw config` failure in `runtime/openclaw/doctor.rs` (`config_file`). No params: the box names no peer.
- `connector_runtime_missing`: the `Connector config` failure in `daemon/doctor.rs` (`config_load_failure`), when the loader says "missing field `runtime`". No params.
- Words: `lib/checkWords.ts`. Both codes are in `docs/protocol/errors.md` (a test compares them with `CODES` and `CHECK_CODES`). The doctor's own English lines are unchanged.

## Two facts Dee asked to have checked (answers: both false, so the plain next step is used)

1. **Can the owner remove the peers in OpenClaw's own settings, without a terminal?** Nothing in the code or docs shows it: the doctor's fix says only "remove them, or share a separate OpenClaw instance" and names no screen, and no OpenClaw settings screen is described anywhere in the repo. Not verified against OpenClaw itself, so the fallback is used. So the peers' next step is only "Tell us with “Send feedback” in Settings." (Dee, 17 Dec: the same plain sentence as the missing-`[runtime]` case, for every owner; "If you still use them" would leave an owner who no longer uses them with no step.)
2. **Does turning sharing off and on again rewrite `connector.toml` with `[runtime]`?** No. Turning off (`connector_service::turn_off`) disables the service and puts back OpenClaw defaults; it does not touch `connector.toml`. Turning on with a setup that exists keeps it (`turn_on.rs`: `facts.set_up`, and the check at the top of the turn-on returns early for a set-up place), so the file is not written again. So the missing-`[runtime]` next step is only "Tell us with “Send feedback” in Settings."

Tests: `daemon/doctor_c104_tests.rs`, `runtime/openclaw/doctor_c104_tests.rs`, `lib/checkWordsC104.test.ts`.

## OpenClaw's auth setting (Tess, Mac, 17 Dec)

The lockdown has two things called "auth", and both reach the box through two lines: the `Lockdown` failure (uncoded, so the generic sentence) and the `OpenClaw gateway settings` failure (`openclaw_settings_refused`, whose params carry no setting names). `lockdown.rs` `openclaw_auth_cause` reads the config and says which: `gateway.auth.mode` set and not `"token"` (`openclaw_gateway_auth_mode`), or the root `auth` block refused by `openclaw_auth_profiles` (`openclaw_auth_profiles`); the gateway's mode first when both are there. The `Lockdown` failure carries that code (no params); the settings line carries it too when every refused setting is an auth one, so the box says it once, and keeps `openclaw_settings_refused` when anything else is refused. The doctor's English is unchanged. Words: Dee, 17 Dec, with her rule for the next step when a change needs a terminal or a file edit: nothing in the repo shows an OpenClaw settings screen for `gateway.auth.mode` (docs: `openclaw config set` or the file), so both next steps are only "Tell us with “Send feedback” in Settings." and "If you need it set this way" is left out. Tests: `runtime/openclaw/doctor_c104_auth_tests.rs`, `lib/checkWordsC104.test.ts`.
