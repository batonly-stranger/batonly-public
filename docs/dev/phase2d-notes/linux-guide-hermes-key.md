# Linux guide, "A second friend": the Hermes owner's key words

Issue #1845, milestone "Phase 2D: Pass a card". Written 16 Dec 2026 by Bob's builder (worker bob-2d-linux-guide).

## What changes

In `apps/desktop/src/lib/linuxGuide.ts`, section "A second friend", the note under the example (the sentence "With Hermes the lines for the AI key are there already; add only the isolation line.") is replaced with Dee's words from the issue, copied exactly, no word added. `linuxShareGuide.svelte.test.ts` asserts the new words (whole note, `toBe`) and that the old sentence is gone. Nothing else printed or tested the old sentence (grep over docs, `ui-contract.md` and `apps/desktop/src` found only these two files).

## Fact confirmed from code: the owner's own Hermes does not move

Putting an OpenRouter key under `[runtime.model]` changes only what friends' copies use. The owner's own Hermes is not touched:

- `crates/batonly-connector/src/daemon/config.rs:164-166`: for Hermes the connector writes its own shared-agent home at `<data dir>/connector/batonly-shared/hermes/<agent>` and runs its own gateway.
- `crates/batonly-connector/src/runtime/hermes/profile.rs:4-5` and `:184-188`: a separate, connector-owned `HERMES_HOME` (`HERMES_HOMES_DIR`, and `HERMES_INSTANCE_HOMES_DIR` for each copy).
- `profile.rs:2064-2100` (`own_hermes_homes`): the owner's own homes, `$HOME/.hermes` and `$HERMES_HOME`, are the ones the connector refuses to use as its home (docs/dev/connector.md:182, "not B's own Hermes home").
- `profile.rs:578-600` (`render`): the model written from `[runtime.model]` goes into the connector's home `config.yaml` only; `config.rs:207-211`: the key is held by the Mode 1 proxy.

So no extra sentence for Dee is needed.

## Notes for Dee

- The guide already has the key steps ("Save your AI key in a file", and the Hermes step under "Set it up the first time"). Dee's words are used as given, with no pointer added, because a pointer would be a word of ours. If Dee wants one, she words it.
- The doctor's Linux fix (`COPIES_NEED_OPENROUTER_FIX`, `daemon/config.rs:2567`) says: "Put the key in a file only you can read." Dee's guide says "Put an OpenRouter key in a file only you can read". The steps are the same and in the same order; one phrase differs ("an OpenRouter key" against "the key"). Dee decides whether to align them.

## Dee's decisions (16 Dec, on the summary, not on the diff)

Dee decided on Bob's summary of this note; she has not read the diff herself. (1) No pointer to the key section. (3) The doctor's wording stays as it is. (2) The example's comment line is exactly `# at the end of the file (these lines are there already if your Hermes runs on an OpenRouter key)`; the guide test asserts it.
