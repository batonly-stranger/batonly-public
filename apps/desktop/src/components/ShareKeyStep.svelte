<script lang="ts">
  // The key step of the main window's setup (C47 part C). The key itself is typed and saved in the `sharing` window,
  // the only one that may save it; this window opens it, and goes on when it says the step ended. Only the app's own
  // words: the AI key box's Hermes title (C16 part 2, `lib/aiKey.ts`) and its two buttons' words (`lib/shareSetup.ts`).
  import { onMount } from "svelte";
  import { api } from "../lib/api";
  import FailureBox from "./FailureBox.svelte";
  import { openFailure } from "../lib/sharingOpenFailure";
  import type { Failure } from "../lib/failure";
  import { TITLE } from "../lib/aiKey";
  import { KEY_ADD, KEY_LATER } from "../lib/shareSetup";

  let {
    onSaved,
    onLater,
    disabled = false,
  }: { onSaved: () => void; onLater: () => void; disabled?: boolean } = $props();

  let ended = false;
  function end(saved: boolean) {
    if (ended) return;
    ended = true;
    if (saved) onSaved();
    else onLater();
  }

  // #1842: a key box that could not be opened is said, with "Try again" (Reading: the Rust side logs the reason).
  let openFailed = $state<Failure | null>(null);
  function open() {
    openFailed = null;
    void Promise.resolve()
      .then(() => api.sharingOpen("key"))
      .catch((e) => (openFailed = openFailure(e)));
  }

  onMount(() => {
    const off = Promise.resolve(api.onSharingKeyStep(end)).catch(() => null);
    open();
    return () => {
      void off.then((f) => f?.());
      // The step is over ("Not now" here, the setup closed, or the key saved): the key box must not stay open with
      // nobody waiting for it. Closing a window already closed does nothing.
      void Promise.resolve()
        .then(() => api.sharingClose())
        .catch(() => {});
    };
  });
</script>

<div data-testid="share-key-step">
  <h3>{TITLE.hermes}</h3>
  {#if openFailed}<FailureBox failure={openFailed} onFix={open} testid="share-key-open-failed" />{/if}
  <div class="row-end">
    <button {disabled} onclick={() => end(false)} data-testid="share-key-step-later">{KEY_LATER}</button>
    <button class="primary" {disabled} onclick={open} data-testid="share-key-open">{KEY_ADD}</button>
  </div>
</div>

<style>
  div {
    display: grid;
    gap: 10px;
  }
  h3 {
    margin: 0;
  }
  .row-end {
    display: flex;
    gap: 8px;
    justify-content: flex-end;
  }
</style>
