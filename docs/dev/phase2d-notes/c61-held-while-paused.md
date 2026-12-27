# C61: a card held while the agent cannot take cards (#1462)

Must line: a card that arrives while sharing is paused comes back not done with its cause.

## What was wrong

Tess (Mac, PR 1928 at 914e2bd4): the dreaming switch was on by hand, so the shared agent's lockdown refused the runtime. A friend passed a card; the connector held it ("the runtime is not available"), then failed it `runtime_unavailable`. The friend page maps `runtime_unavailable` to the one `agent_stopped` slip: "stopped before it finished". The card never started, so that was untrue.

## What is done

- `crates/batonly-connector/src/orchestrator/drive.rs`: when the start tries run out and the readiness text starts `LOCKDOWN_PREFIX`, the task ends `CANCELED` with the existing `sharing_paused` (the same end as a queued card meeting a pause), not `FAILED` `runtime_unavailable`. A runtime that is merely down still fails `runtime_unavailable`. No new protocol code. Nothing of the lockdown's text goes out (the detail is the fixed "B paused sharing").
- `apps/friend-page/src/engine/wire.mjs` (`causeOf`): `sharing_paused` shows the existing words ("{Agent} is off right now. Pass the card again later.", `card-causes.mjs`) only when the metadata proves the card never started: `received_at` present and no `wall_clock_started_at`. Anything else (a card that started, or metadata that cannot tell) keeps "stopped before it finished" (Dee's C50 one-slip rule).

The words were chosen by Petra (existing words only); Dee agreed on 17 Dec with the condition above.

## Not changed

- The owner's own card line (`apps/desktop/src/lib/ownerCards.ts`) still says "Your agent stopped before it finished." for `sharing_paused`; left for Petra.
- Windows: the change is platform-neutral (no path or process code); the new connector test runs on every leg.

## Tests

- `crates/batonly-connector/tests/c61_held_while_paused.rs`: lockdown hold -> `CANCELED` `sharing_paused`, no start time, no lockdown text; a down runtime -> `FAILED` `runtime_unavailable`; started then paused -> carries `wall_clock_started_at`.
- `apps/friend-page/src/engine/test/c61-held-paused.test.mjs`: never started -> existing words; started -> stopped slip; cannot tell -> stopped slip; other stop reasons unchanged; no cause leaked.

## Follow-up (on the tip)

Tess (Windows 11, 18 Dec, the tip with PRs 1937 and 1938): a card passed while sharing was already paused still showed "stopped before it finished" on the friend page. The task ended `CANCELED` `sharing_paused` with no `wall_clock_started_at` and no `card_id`, so the page had no `received_at` and could not prove it never started.

- `crates/batonly-connector/src/orchestrator/card_times.rs`: a task that ends or is refused with `sharing_paused` now carries `received_at` (and `ended_at` once it ended) even when it keeps no card ID — a pass refused while sharing is paused, or one held for an agent not offered as cards. `card.md § Times on a card` and `task-lifecycle.md` say so.
- `crates/batonly-connector/src/orchestrator/mod.rs` (`apply`): the ending `statusUpdate` event of a `sharing_paused` task carries `received_at` (and `ended_at`) too, card ID or not, so the friend's page can tell it never started from the ending event alone.
- `crates/batonly-connector/tests/c61_held_while_paused.rs`: the lockdown-held card and a card refused while sharing was already paused both assert `received_at` (the held card also on the ending event); `apps/friend-page/src/engine/test/c61-held-paused.test.mjs` pins the `REJECTED` `sharing_paused` card and a held card with no `card_id` to the off-right-now words.
