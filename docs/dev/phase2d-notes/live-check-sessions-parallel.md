# The live check asks its sessions side by side (#1811)

Tess's first friend card on Windows: the live check took 78.6 s of 125 s (`OpenClaw live check took 78649 ms (5 sessions asked)`); each gateway call is its own `openclaw` process, 5 to 7 s on the D2 VM. The check read the newest five journaled sessions one after another, twice (`runtime/openclaw/mod.rs`): `check_session_models` (Mode 2: `chat.history` each) and `effective_for_some_session` (`tools.effective` each, and a `chat.history` to tell an unknown session from a refused one).

**What changed (`runtime/openclaw/live_sessions.rs`).** One `LiveReads` per run of `verify_live`:
- the asks of a check run in rounds of at most 3 (`PARALLEL`), results back in the sessions' order;
- each session's `chat.history` is asked at most once per check (memo, shared by the model check and the effective check), each `tools.effective` once (a rate-limited session is asked again, alone).

**What did not change.** Which sessions are asked (the newest five of the shared agent), what is read from them, and the verdict: the callers decide from the ordered results exactly as the loops did, one decision per result, so the first session that decides (an answer, a mismatch, an error) still decides and a later session's failure is ignored when an earlier one decided. The extra asks are reads. `first_read_gate` (the card's own new session) is untouched. The six single calls before the sessions (status, version, config, skills, tools catalog, jobs and hooks) are untouched. Both calls of the check (readiness and the poll) still run as before.

**A rate-limited call.** Only the ask the gateway rate limited (the `tools.effective` or the `chat.history` of that session) is asked again, alone, once all rounds are done, and every later ask of that check goes one at a time.

**Tests.** `live_sessions_tests.rs` (order, the cap, the rate-limit fallback), `tests/openclaw_adapter/live_sessions_parallel.rs` (five unknown sessions asked side by side and each once; the verdict for all 64 mixes of three sessions equals the one-after-another rule; a rate-limited ask is asked again and the check still decides). The fake control got a per-key answer script, an ask delay and an in-flight counter.

**Expected effect.** Two rounds (3 + 2) instead of five asks one after another; Tess's timing line `OpenClaw live check took N ms (5 sessions asked)` on the next MSI settles it (`sessions asked` is the number of sessions the check read, not only the ones before the deciding one).
