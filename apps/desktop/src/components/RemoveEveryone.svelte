<script lang="ts">
  // C52 (#1453): "Remove everyone's access", under Settings, Sharing (Dee's words, `lib/removeEveryone.ts`). It asks
  // once, here, in the app's own words; it only narrows, so the main window may do it (N10 § 2.3). After it, the line
  // says what happened: nobody, or "Not everyone was removed." while the people who remain are still listed.
  import { tick } from "svelte";
  import { api } from "../lib/api";
  import { BUSY, BUTTON, CANCEL, LINE, QUESTION, QUESTION_TEXT, YES, saidAfter } from "../lib/removeEveryone";

  let { remove = () => api.sharingRemoveAll() }: { remove?: () => Promise<{ removed: number; remaining: string[] }> } =
    $props();

  let asking = $state(false);
  let busy = $state(false);
  let said = $state<string | null>(null);
  let failed = $state(false);
  let openButton = $state<HTMLButtonElement | null>(null);
  let yesButton = $state<HTMLButtonElement | null>(null);

  async function ask() {
    if (busy) return;
    said = null;
    asking = true;
    // The question takes the focus, on its own "Remove everyone".
    await tick();
    yesButton?.focus();
  }

  // Cancel: the question goes and the focus goes back to the button.
  async function cancel() {
    asking = false;
    await tick();
    openButton?.focus();
  }

  async function yes() {
    if (busy) return;
    busy = true;
    let r: { removed: number; remaining: string[] } | null = null;
    try {
      r = await remove();
    } catch {
      r = null;
    }
    said = saidAfter(r);
    failed = r === null || r.remaining.length > 0;
    busy = false;
    asking = false;
    await tick();
    openButton?.focus();
  }
</script>

<div class="setting" data-testid="remove-everyone">
  {#if asking}
    <div class="ask" role="group" aria-labelledby="remove-everyone-question" data-testid="remove-everyone-ask">
      <p id="remove-everyone-question"><strong>{QUESTION}</strong></p>
      <p data-testid="remove-everyone-text">{QUESTION_TEXT}</p>
      <p class="row">
        <button type="button" bind:this={yesButton} disabled={busy} onclick={() => void yes()} data-testid="remove-everyone-yes">{busy ? BUSY : YES}</button>
        <button type="button" disabled={busy} onclick={() => void cancel()} data-testid="remove-everyone-cancel">{CANCEL}</button>
      </p>
    </div>
  {:else}
    <p class="row">
      <span class="muted" data-testid="remove-everyone-line">{LINE}</span>
      <button type="button" bind:this={openButton} onclick={() => void ask()} data-testid="remove-everyone-open">{BUTTON}</button>
    </p>
  {/if}
  {#if said}<p class={failed ? "error" : ""} role={failed ? "alert" : "status"} data-testid="remove-everyone-said">{said}</p>{/if}
</div>

<style>
  .setting,
  .ask {
    display: grid;
    gap: 4px;
    margin: 8px 0;
    font-size: 13px;
  }
  p {
    margin: 0;
  }
  .row {
    display: flex;
    gap: 8px;
    align-items: center;
    justify-content: space-between;
  }
  .ask .row {
    justify-content: flex-start;
  }
  .error {
    color: var(--danger);
  }
</style>
