# C85: the line on the owner's own OpenClaw API key (#1761)

Sam's decision of 16 Dec (via Steerer): keep C16's rule (an OpenClaw owner's first friend runs on the owner's own
OpenClaw sign-in; a key only from the second friend) and tell owners whose OpenClaw uses an API key, as C44 tells
owners on a personal subscription. Dee's words and rule, 16 Dec, recorded in #1761.

## What the owner sees

One small grey line on "What should your agent offer?", directly under "Copy invite link" and above "Friends get only
what is switched on." (`OfferScreen.svelte`, words and rule in `lib/ownApiKey.ts`). No question, no box, no button,
no setting.

- Mac and Linux: "Your first friend's cards are paid with your agent's own API key, and Batonly sets no limit on
  that. To cap it, set a spending limit where you got the key."
- Windows: "Your friend's cards are paid with your agent's own API key, and Batonly sets no limit on that. To cap
  it, set a spending limit where you got the key."

It shows only when all of these hold, and comes back each time they hold again (the facts are read with the screen):

- the program is OpenClaw (never Hermes);
- Batonly found **for certain** that the shared agent's model is paid with an API key ("no subscription found" is not
  enough);
- nobody has access (a list that can't be read, or sharing that isn't on, counts as somebody, as for the press);
- on a Mac and on Linux, no AI key for friends is saved. On Windows a saved key does not matter: one friend at a time,
  always on the owner's own sign-in;
- the last check named no personal subscription: one warning at most, and C44's comes first.

## How "for certain" is found (read-only)

`runtime/subscription.rs` `openclaw_login_kind` (via `daemon/model_login.rs` `login_kind`, read by
`offer_invite_facts` as `ownApiKey`) says `Subscription`, `ApiKey`, `OpenrouterKey` or `NotKnown`:

- `Subscription` when `detect_openclaw` finds one anywhere (primary or fallback).
- `NotKnown` when anything could not be checked, for the Mode 2 proxy, a model on a runtime with its own login
  (`claude-cli`, `google-gemini-cli`, `codex`), or a key in `models.providers.<p>` (not a shape C84 accepts).
- Otherwise the first eligible auth profile OpenClaw tries for the primary model (the pinned one, else the first in
  the order: the store's or `auth.order`, `auth.profiles`, the stored ones): `api_key` is `OpenrouterKey` for
  `openrouter`, else `ApiKey`; anything else, or none, is `NotKnown`.

Nothing in OpenClaw's files or stores is changed, and no key is read: a profile's `type` and whether its key field is
set, as `detect_openclaw` reads them. Tests: `runtime/subscription/login_kind_tests.rs` (an API-key profile, Tess's
OpenRouter onboard, a subscription sign-in, neither, what is not certain, the order, nothing changed),
`lib/ownApiKey.test.ts` and `components/offerOwnApiKey.svelte.test.ts`.

## Pending

The real-machine run: an OpenClaw with an API key shows the first friend's card billed to that key. Tess runs it after
merge or on a build; if it does not, the line waits and the finding goes to Steerer.
