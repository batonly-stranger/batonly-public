# C61: the owner's card list for a card paused before it started (#1462)

Pairs with PR 1937 (the friend's side and the connector's end of a lockdown-held card). Words are Dee's (17 Dec).

- `apps/desktop/src/lib/ownerCards.ts` (`pausedBeforeStart`): a `CANCELED` `sharing_paused` card that has `created_at` and no `started_at` says "Sharing was paused, so this card did not start." in the owner card list. No way forward or button in the list.
- A card that started, or one the list cannot tell about (no `created_at`, another state), keeps "Your agent stopped before it finished." `interrupted` is unchanged.
- Certain the same way as the friend page: the connector's activity list always carries `created_at`, and carries `started_at` only once the card started (a resubmitted attempt keeps it). It needs no change from 1937.
- Tests: `apps/desktop/src/lib/ownerCardsPaused.test.ts`.
- Windows: no path or process code; the code is the same TypeScript on every platform.
