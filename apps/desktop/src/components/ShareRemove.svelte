<script lang="ts">
  import { escapeCloses } from "../lib/sheet";
  // The removal screen (G25, #1269): "Take sharing off this computer" (C52; it was "Stop sharing and remove")
  // (`connector_remove`, G16). Says what the code does and what stays, asks once,
  // then says where Batonly's folder is. Closing before the button changes nothing.
  import { onMount } from "svelte";
  import CopyDetailsLine from "./CopyDetailsLine.svelte";
  import { offersCopy } from "../lib/failureWords";
  import { REMOVE_UNKNOWN_LINE, REMOVE_WORDS, homeShort, platformOf, removeErrorText } from "../lib/shareFlow";
  import { shareFlowApi } from "../lib/shareFlowApi";

  // `beforeTerms` (the terms screen): there is no "Share an agent" to go back
  // to yet. The words follow the system; only the Mac removes the service when
  // the app is deleted.
  let { onClose, beforeTerms = false }: { onClose: () => void; beforeTerms?: boolean } = $props();

  const platform = platformOf(navigator.userAgent);
  const windows = platform === "windows";

  let dialog: HTMLDialogElement;
  let stage = $state<"ask" | "done">("ask");
  let busy = $state(false);
  let error = $state<string | null>(null);
  let errorCode = $state<string | null>(null);
  let dataDir = $state<string | null>(null);
  let stillOn = $state(false);
  let unchecked = $state(false);
  let cancelBtn = $state<HTMLButtonElement>();

  // G14A4-1: no system question stands behind the red button, so the second
  // click of the gesture that opened this screen must not press it.
  const SAME_GESTURE_MS = 600;
  let shownAt = 0;

  async function remove() {
    if (busy || performance.now() - shownAt < SAME_GESTURE_MS) return;
    busy = true;
    error = null;
    errorCode = null;
    try {
      const r = await shareFlowApi.remove();
      dataDir = r.dataDir;
      try {
        // A connector started by hand has no service file; say so if it still runs.
        const now = await shareFlowApi.sharing();
        // C61: a paused connector still runs.
        stillOn = now === "on" || now === "paused" || now === "starting";
        unchecked = now === "unknown";
      } catch {
        stillOn = false;
        unchecked = true;
      }
      stage = "done";
    } catch (e) {
      error = removeErrorText(e, platform);
      errorCode = typeof e === "object" && e !== null && "code" in e ? String((e as { code: unknown }).code) : null;
    } finally {
      busy = false;
    }
  }

  onMount(() => {
    shownAt = performance.now();
    dialog.showModal();
    // The safe button first: a repeated Enter must not be a second step.
    cancelBtn?.focus();
  });
</script>

<dialog
  class="sheet"
  onkeydown={escapeCloses}
  bind:this={dialog}
  onclose={onClose}
  oncancel={(e) => {
    if (busy) e.preventDefault();
  }}
  aria-labelledby="remove-title">
  <div class="body">
    <p class="eyebrow">{beforeTerms ? "Sharing" : "Share an agent"}</p>
    {#if stage === "ask"}
      <h2 id="remove-title">{REMOVE_WORDS.title}</h2>
      <p data-testid="remove-what">{windows ? REMOVE_WORDS.whatWindows : REMOVE_WORDS.what}</p>
      <p class="muted" data-testid="remove-kept">{REMOVE_WORDS.kept}</p>
      {#if !beforeTerms}<p class="muted" data-testid="remove-again">{REMOVE_WORDS.again}</p>{/if}
      {#if !beforeTerms && platform === "mac"}<p class="muted" data-testid="remove-trash">{REMOVE_WORDS.trash}</p>{/if}
    {:else}
      <!-- G28c-S3: "Sharing is removed" only when nothing is left to doubt. -->
      <h2 id="remove-title">{stillOn || unchecked ? (windows ? REMOVE_WORDS.doneTitleWindows : REMOVE_WORDS.doneTitle) : "Sharing is removed"}</h2>
      <p data-testid="remove-done">{windows ? REMOVE_WORDS.doneWindows : REMOVE_WORDS.done}</p>
      <!-- A folder deleted by hand has nothing that "stays here". -->
      {#if dataDir !== null}
        <p class="muted" data-testid="remove-done-kept">
          {REMOVE_WORDS.doneKept}
          <span class="path" data-testid="remove-path">{homeShort(dataDir)}</span>
        </p>
      {/if}
      {#if stillOn}<p class="error" role="status" data-testid="remove-still-on">{REMOVE_WORDS.stillOn}</p>{/if}
      {#if unchecked}<p class="error" role="status" data-testid="remove-unchecked">{REMOVE_WORDS.unchecked}</p>{/if}
      {#if !beforeTerms}<p class="muted" data-testid="remove-done-again">{REMOVE_WORDS.again}</p>{/if}
    {/if}

    {#if error}<p class="error" role="alert" data-testid="remove-error">{error}</p>{/if}
    {#if error && (error === REMOVE_UNKNOWN_LINE || offersCopy(errorCode))}<CopyDetailsLine code={errorCode} testid="remove-copy-details" />{/if}

    <div class="row-end">
      {#if stage === "ask"}
        <button class="danger" disabled={busy} onclick={() => void remove()} data-testid="remove-confirm">
          {busy ? REMOVE_WORDS.removing : error ? "Try again" : REMOVE_WORDS.confirm}
        </button>
        {#if busy}<span class="sr" role="status">{REMOVE_WORDS.removing}</span>{/if}
        <button bind:this={cancelBtn} disabled={busy} onclick={() => dialog.close()} data-testid="remove-cancel">Cancel</button>
      {:else}
        <button class="primary" onclick={() => dialog.close()} data-testid="remove-close">Done</button>
      {/if}
    </div>
  </div>
</dialog>

<style>
  dialog {
    width: min(560px, 92vw);
    max-height: 90vh;
    padding: 0;
    border: 1px solid var(--line);
    border-radius: 14px;
    background: var(--bg);
    color: var(--text);
    box-shadow: 0 24px 60px rgb(0 0 0 / 0.25);
  }
  dialog::backdrop {
    background: rgb(15 23 42 / 0.35);
  }
  .body {
    display: grid;
    gap: 12px;
    padding: 20px 22px;
  }
  h2,
  p {
    margin: 0;
  }
  h2 {
    font-size: 18px;
  }
  .eyebrow {
    font-size: 12px;
    font-weight: 600;
    color: var(--muted);
    margin-bottom: -8px;
  }
  .muted {
    color: var(--muted);
    font-size: 13px;
  }
  .path {
    display: block;
    margin-top: 4px;
    font-size: 12px;
    overflow-wrap: anywhere;
    color: var(--text);
  }
  .error {
    font-size: 13px;
    color: var(--danger);
  }
  .sr {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip: rect(0 0 0 0);
  }
  .danger {
    color: var(--danger);
  }
  .row-end {
    display: flex;
    gap: 8px;
    justify-content: flex-end;
    flex-wrap: wrap;
  }
</style>
