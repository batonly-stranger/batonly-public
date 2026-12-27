# C16 part 4: the owner's key stops working, and the price list

Issue #1417 (C16), part 4 of 5, milestone "Phase 2D: Pass a card". Written 15 Dec 2026 by Bob's builder (worker bob-2d-c16-copies). It records what part 4 builds and the decisions it rests on; the words a person reads are Dee's, quoted in #1417 and in Bob's mail of 15 Dec.

## What it builds

- **The cause.** When OpenRouter refuses the owner's key on a friend's card, the proxy sorts the refusal with the starter sorter (`batonly_proxy::friends_key`): a 401 is `revoked`; the key's own limit (a 403 or 402 naming it) is `limit`; a 402 naming the account's credits is `no_credit`; any other refusal of the key (a 402 naming no cause or one not listed here, or a 403 naming a workspace budget) is `unnamed`. A 402 naming the in-flight budget (`openrouter_in_flight_budget`, https://openrouter.ai/docs/api-reference/limits) marks nothing: it passes as soon as calls under way end. The starter sorter still marks a starter key failed on that 402; the starter side is unchanged.
- **The mark.** The proxy keeps the last refusal's cause at the response itself (`Proxy::friends_key_failed`), set again at every refusal on any friend's card, and the connector reports it as the status warning `friends_key_failed {cause, status}`. It goes when OpenRouter next answers a model call on the owner's key for any friend's card, or at a key save (the connector starts again). Nothing polls. The connector marks each open card the key was refused on (`orchestrator/friends_key.rs`); the mark goes when the key answers on that card again or the card ends.
- **The card.** A friend's card that ends `FAILED` after such a refusal carries `params.code` `friends_key_failed`; its slip for the friend is `agent_key_failed`. A card refused because no route is set already carries `friends_route_unset`; its slip is now `agent_cannot_check`. `friendSlipOfCode` (`failure.ts`) maps the codes; the friend's page (C36) shows the slips.
- **The price list.** While the connector serves friends' cards on the owner's key and no route is set, the status has the warning `friends_route_unset`. "Check again" is the control op `friends.check` (no parameters, one at a time, at most once in 30 seconds), which reads OpenRouter's lists as the hourly refresh does.
- **The notices.** The main window shows one notice per warning, near the other sharing notices, each with one action: "Add credit" (https://openrouter.ai/settings/credits), "Raise the limit" (https://openrouter.ai/keys), "Add a new key" (the key box's Change form), "Open OpenRouter" (https://openrouter.ai), "Check again". The pages are a closed list in Rust (`friends_notice.rs`); the page passes a name, never an address. The key's notice leaves with the next model call OpenRouter answers on the owner's key for any friend's card, or a key save; the price list's when a route is set.

## What a reviewer checks

- No key, and no text from OpenRouter, reaches a warning, a code or the app: the warning holds the cause (a fixed word) and the HTTP status only.
- `friends_check_again` and `friends_open_page` check the caller is `main` first; "Check again" is behind the terms gate.
- A check never runs twice at once, and never more than once in 30 seconds, so a page can make the connector spend on test calls at most once in 30 seconds, and only while no route is set.
