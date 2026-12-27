<script lang="ts">
  // C16 part 2: Settings, Sharing: "AI key for friends' cards" (Dee's words, `lib/aiKey.ts`). Whether a key is saved,
  // never the key. "Add a key" and "Change key" open the key box in the `sharing` window, the only one that may save
  // it; "Remove key" asks once, here, in the app's own words, and narrows what friends get, so the main window may do
  // it. Hermes and OpenClaw (C16 part 3: the key switches OpenClaw's copies on); Rust leaves OpenClaw out on Windows.
  import { onMount, tick } from "svelte";
  import { api, type AiKeyStatus, type SharingShows } from "../lib/api";
  import { shareFlowApi } from "../lib/shareFlowApi";
  import FailureBox from "./FailureBox.svelte";
  import { openFailure } from "../lib/sharingOpenFailure";
  import type { Failure } from "../lib/failure";
  import {
    ADD_BUTTON,
    CHANGE_BUTTON,
    REMOVE_BUTTON,
    REMOVE_CANCEL,
    REMOVE_FAILED,
    REMOVE_QUESTION,
    ROW_LABEL,
    ROW_NONE,
    ROW_SAVED,
    keptLine,
    removeText,
  } from "../lib/aiKey";

  let {
    load = () => api.aiKeyStatus(),
    anyoneHasAccess = async () => ((await shareFlowApi.devices()) ?? []).length > 0,
  }: { load?: () => Promise<AiKeyStatus>; anyoneHasAccess?: () => Promise<boolean> } = $props();

  let status = $state<AiKeyStatus | null>(null);
  let asking = $state<string | null>(null);
  let busy = $state(false);
  let error = $state<string | null>(null);
  // #1842: a key box that could not be opened.
  let openFailed = $state<Failure | null>(null);
  let openedWhat: SharingShows = "ai_key_add";
  let open = true;
  // Dee's line while sharing could not start again and the old key is still in use: Rust says so (`keptAfter`) until
  // sharing has been restarted or turned off, read again at each change of the connector's state.
  const kept = $derived(keptLine(status));
  let removeButton = $state<HTMLButtonElement | null>(null);
  let yesButton = $state<HTMLButtonElement | null>(null);

  // Cancel: the question goes and the focus goes back to "Remove key".
  async function cancel() {
    asking = null;
    await tick();
    removeButton?.focus();
  }

  async function look() {
    try {
      const s = await load();
      if (open) status = s;
    } catch {
      // Not known now: the last answer stays.
    }
  }

  function box(what: SharingShows) {
    error = null;
    openFailed = null;
    openedWhat = what;
    void Promise.resolve()
      .then(() => api.sharingOpen(what))
      .catch((e) => (openFailed = openFailure(e)));
  }

  async function ask() {
    if (busy || status === null || status.runtime === null) return;
    error = null;
    let someone = true;
    try {
      someone = await anyoneHasAccess();
    } catch {
      // Not known: the longer text, which is true either way.
    }
    asking = removeText(status.runtime, someone);
    // The question takes the focus, on its own "Remove key".
    await tick();
    yesButton?.focus();
  }

  async function remove() {
    if (busy) return;
    busy = true;
    try {
      await api.aiKeyRemove();
      asking = null;
    } catch {
      asking = null;
      error = REMOVE_FAILED;
    } finally {
      busy = false;
      await look();
    }
  }

  onMount(() => {
    void look();
    // The key box's step ended in the `sharing` window (saved or not): the row reads again.
    const off = Promise.resolve()
      .then(() => api.onSharingKeyStep(() => void look()))
      .catch(() => null);
    // Sharing stopped or started again: the line about a key still in use may go, with no press.
    const offState = Promise.resolve()
      .then(() => api.onConnectorState(() => void look()))
      .catch(() => null);
    return () => {
      open = false;
      void off.then((f) => f?.());
      void offState.then((f) => f?.());
    };
  });
</script>

{#if status?.runtime}
  <div class="setting" data-testid="ai-key-setting">
    <p><strong>{ROW_LABEL}</strong></p>
    <p data-testid="ai-key-setting-state">{status.saved ? ROW_SAVED : ROW_NONE}</p>
    {#if asking !== null}
      <div class="ask" role="group" aria-labelledby="ai-key-remove-question" data-testid="ai-key-remove-ask">
        <p id="ai-key-remove-question"><strong>{REMOVE_QUESTION}</strong></p>
        <p data-testid="ai-key-remove-text">{asking}</p>
        <p class="row">
          <button type="button" bind:this={yesButton} disabled={busy} onclick={() => void remove()} data-testid="ai-key-remove-yes">{REMOVE_BUTTON}</button>
          <button type="button" disabled={busy} onclick={() => void cancel()} data-testid="ai-key-remove-cancel">{REMOVE_CANCEL}</button>
        </p>
      </div>
    {:else if status.saved}
      <p class="row">
        <button type="button" onclick={() => box("ai_key_change")} data-testid="ai-key-change">{CHANGE_BUTTON}</button>
        <button type="button" bind:this={removeButton} onclick={() => void ask()} data-testid="ai-key-remove">{REMOVE_BUTTON}</button>
      </p>
    {:else}
      <p class="row"><button type="button" onclick={() => box("ai_key_add")} data-testid="ai-key-add">{ADD_BUTTON}</button></p>
    {/if}
    {#if kept}<p class="error" role="status" data-testid="ai-key-kept">{kept}</p>{/if}
    {#if error}<p class="error" role="alert" data-testid="ai-key-setting-error">{error}</p>{/if}
    {#if openFailed}<FailureBox failure={openFailed} onFix={() => box(openedWhat)} testid="ai-key-open-failed" />{/if}
  </div>
{/if}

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
  }
  .error {
    color: var(--danger);
  }
</style>
