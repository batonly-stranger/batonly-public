<script lang="ts">
  import { escapeCloses } from "../lib/sheet";
  // Settings → AI billing: A's OpenRouter management key. The key only goes
  // in: after Save the field is emptied, and the Rust side never sends the
  // key back (only "set or not" and its last four characters).
  //
  // Save checks the key with OpenRouter first (in Rust): a key that fails
  // is not saved, and the one saved before stays.
  import { onMount } from "svelte";
  import { api } from "../lib/api";
  import {
    asIpcError,
    billingErrorText,
    billingStateLabel,
    canSaveUnchecked,
    FIRM_LIMIT_LINK,
    firmLimitText,
    keyCheckText,
    reportLateBillingFailure,
  } from "../lib/billing";
  import type { BillingStatus, IpcError, KeyCheck, SaveChoices } from "../lib/types";
  import ProviderBudget from "./ProviderBudget.svelte";

  // `slowAfterMs`: how long an operation may run before the sheet can be
  // closed again anyway (shorter in tests).
  let { onClose, slowAfterMs = 60_000 }: { onClose: () => void; slowAfterMs?: number } = $props();

  let dialog: HTMLDialogElement;
  let status = $state<BillingStatus | null>(null);
  // What A is typing. Emptied as soon as it's saved.
  let key = $state("");
  let busy = $state<"save" | "test" | "remove" | null>(null);
  let error = $state<IpcError | null>(null);
  // Why Save was refused; the saved key, if any, is as it was.
  let saveError = $state<IpcError | null>(null);
  // What OpenRouter said about the saved key (or the typed one), last time it was asked.
  let check = $state<KeyCheck | null>(null);
  let checkError = $state<IpcError | null>(null);
  // Whether that answer is about the saved key (it then shows in the status).
  let checkedSaved = $state(false);
  // Saved without OpenRouter having been asked (A chose to).
  let savedUnchecked = $state(false);
  // The sheet is still on screen. An operation that ends after it closed
  // (it may be closed once one runs very long) reports a failure to the
  // app instead, which shows it as a banner.
  let alive = true;
  $effect(() => () => {
    alive = false;
  });
  function failedUnseen(e: IpcError) {
    if (!alive) reportLateBillingFailure(e);
  }
  let confirmRemove = $state(false);

  // An operation has been under way for a long time (a stalled disk, a
  // command that never answers). It goes on in the background, in the
  // order it was asked for (the Rust side queues them), so the sheet may
  // be closed: it must never be a window that can't be dismissed.
  let slow = $state(false);
  $effect(() => {
    if (busy === null) {
      slow = false;
      return;
    }
    const timer = setTimeout(() => (slow = true), slowAfterMs);
    return () => clearTimeout(timer);
  });
  const locked = $derived(busy !== null && !slow);

  const typed = $derived(key.trim() !== "");
  const stateLabel = $derived(status ? billingStateLabel(status, checkedSaved && checkError !== null) : "");
  const working = $derived(status?.state === "set" && !(checkedSaved && checkError));

  onMount(() => {
    dialog.showModal();
    api
      .billingStatus()
      .then((s) => (status = s))
      .catch((e) => (error = asIpcError(e)));
    // An operation started earlier (from a sheet since closed) may end
    // while this one is open: show what is saved now, not what was.
    let off: (() => void) | null = null;
    let closed = false;
    void api
      .onStatusChanged(() => {
        if (busy !== null) return;
        api
          .billingStatus()
          .then((s) => (status = s))
          .catch(() => {});
      })
      .then((unlisten) => {
        if (closed) unlisten();
        else off = unlisten;
      })
      .catch(() => {});
    return () => {
      closed = true;
      off?.();
    };
  });

  function clearResults() {
    error = null;
    saveError = null;
    check = null;
    checkError = null;
    checkedSaved = false;
    savedUnchecked = false;
  }

  async function test() {
    const saved = !typed;
    clearResults();
    busy = "test";
    try {
      check = await api.billingTest(saved ? null : key);
    } catch (e) {
      checkError = asIpcError(e);
    } finally {
      checkedSaved = saved;
      busy = null;
    }
  }

  // Rust checks the key with OpenRouter, then stores it. `choices` is A's
  // answer to the refusal shown just before.
  async function save(choices: SaveChoices = {}) {
    if (!typed || busy) return;
    clearResults();
    confirmRemove = false;
    busy = "save";
    try {
      const saved = await api.billingSave(key, choices);
      status = saved.status;
      check = saved.check;
      checkedSaved = saved.check !== null;
      savedUnchecked = saved.check === null && saved.status.needed;
      // Saved: the field forgets it.
      key = "";
    } catch (e) {
      // Not saved. What was typed stays in the field, to correct or retry.
      saveError = asIpcError(e);
      failedUnseen(saveError);
    } finally {
      busy = null;
    }
  }

  function submit(e: SubmitEvent) {
    e.preventDefault();
    void save();
  }

  async function remove() {
    clearResults();
    busy = "remove";
    try {
      status = await api.billingRemove();
      confirmRemove = false;
    } catch (e) {
      error = asIpcError(e);
      failedUnseen(error);
    } finally {
      busy = null;
    }
  }

  function openKeysPage() {
    error = null;
    api.billingOpenKeysPage().catch((e) => (error = asIpcError(e)));
  }

  function openSettingsPage() {
    error = null;
    api.billingOpenSettingsPage().catch((e) => (error = asIpcError(e)));
  }
</script>

<!-- While a save, test or removal is under way the sheet stays open (Escape too), so its result is seen here;
     unless it takes very long, when it may be closed and goes on in the background. -->
<dialog class="sheet" onkeydown={escapeCloses}
  bind:this={dialog}
  onclose={onClose}
  oncancel={(e) => {
    if (locked) e.preventDefault();
  }}
  aria-labelledby="billing-title">
  <form onsubmit={submit}>
    <p class="eyebrow">Settings</p>
    <h2 id="billing-title">AI billing</h2>
    <p class="muted">
      When you choose to pay for the AI yourself, you pay for it with your OpenRouter credit. For each task, Batonly
      makes a separate key with that task's spend cap as its limit, and the other person's computer gets only that one.
      Your management key stays on this computer.
    </p>

    {#if status}
      <p class="status" role="status" data-testid="billing-status">
        <span class="pill {status.state === 'not_set' ? 'muted' : working ? 'ok' : 'attention'}">{stateLabel}</span>
        {#if status.problem}
          <span>{billingErrorText(status.problem)}</span>
        {:else if checkedSaved && checkError}
          <span>{billingErrorText(checkError)}</span>
        {:else if checkedSaved && check}
          <span>{keyCheckText(check)}</span>
        {:else if savedUnchecked}
          <span>Saved without checking it with OpenRouter. Press Test key when you're back online.</span>
        {/if}
      </p>
      {#if status.exposed_dir !== null}
        <p class="warn" role="status" data-testid="billing-exposed">
          Batonly keeps its data in <code>{status.exposed_dir}</code>, which is outside your Windows user folder. Other
          users of this computer may be able to read a key saved there.
        </p>
      {/if}
    {/if}

    <label>
      <span>OpenRouter management key</span>
      <input
        type="password"
        bind:value={key}
        disabled={busy !== null}
        autocomplete="off"
        autocapitalize="off"
        spellcheck="false"
        placeholder={status?.state === "set" ? "Paste a new key to replace the saved one" : "Paste your key"}
      />
    </label>
    <p class="muted">
      Don't have one?
      <button type="button" class="link" onclick={openKeysPage}>Create one on openrouter.ai</button>
      (opens in your browser). Choose a management key, not an ordinary API key.
    </p>
    <!-- Once a check is shown, its own firm-limit line says this, with what OpenRouter told. -->
    {#if !(check && !checkError)}<ProviderBudget />{/if}

    {#if saveError}
      <div class="note" role="alert" data-testid="billing-not-saved">
        <p>
          <strong>Not saved.</strong>
          {billingErrorText(saveError)}
          {status?.state === "set" ? "The key you saved before is unchanged." : ""}
        </p>
        {#if canSaveUnchecked(saveError)}
          <div class="buttons">
            <button type="button" onclick={() => save({ unchecked: true })} disabled={busy !== null}>
              Save without checking
            </button>
          </div>
        {/if}
      </div>
    {:else if !checkedSaved && checkError}
      <p class="warn" role="status">{billingErrorText(checkError)}</p>
    {:else if !checkedSaved && check}
      <p class="ok-text" role="status">{keyCheckText(check)} Press Save to use it.</p>
    {/if}
    {#if check && !checkError}
      <p class="muted" role="note" data-testid="billing-firm-limit">
        {firmLimitText(check)}
        <button type="button" class="link" onclick={openSettingsPage}>{FIRM_LIMIT_LINK}</button>
      </p>
    {/if}
    {#if error}<p class="error" role="alert">{billingErrorText(error)}</p>{/if}
    {#if slow}
      <p class="warn" role="status" data-testid="billing-slow">
        This is taking a long time. It is still working in the background, and what you asked for is tried in the order
        you asked. You can close this: if it doesn't work, Batonly tells you at the top of the window.
      </p>
    {/if}

    {#if confirmRemove}
      <div class="note" role="status">
        <p>
          Without a key you can't send new tasks that you pay for, until you add one again. While tasks you're paying
          for are still running the key can't be removed: Batonly needs it to close their keys when they finish.
        </p>
        <p>
          This only removes the key from this computer. The key itself still works on OpenRouter: if someone else may
          have it, delete it there too.
          <button type="button" class="link" onclick={openKeysPage}>Manage your keys on openrouter.ai</button>
        </p>
      </div>
      <div class="buttons">
        <button type="button" class="danger" onclick={remove} disabled={busy !== null}>
          {busy === "remove" ? "Removing…" : "Remove the key"}
        </button>
        <button type="button" onclick={() => (confirmRemove = false)} disabled={busy !== null}>Keep it</button>
      </div>
    {:else}
      <div class="buttons">
        {#if status && status.state !== "not_set"}
          <button type="button" class="left" onclick={() => (confirmRemove = true)} disabled={busy !== null}>
            Remove…
          </button>
        {/if}
        <button
          type="button"
          onclick={test}
          disabled={busy !== null || (!typed && status?.state !== "set")}
          title={typed ? "Ask OpenRouter about the key you pasted" : "Ask OpenRouter about the saved key"}>
          {busy === "test" ? "Testing…" : "Test key"}
        </button>
        <button
          class="primary"
          disabled={busy !== null || !typed}
          title="Checks the key with OpenRouter, then saves it">{busy === "save" ? "Checking…" : "Save"}</button
        >
        <button type="button" onclick={() => dialog.close()} disabled={locked}>{working ? "Done" : "Close"}</button>
      </div>
      <p class="muted small">
        The key can be removed once no task you're paying for is running.
      </p>
    {/if}
  </form>
</dialog>

<style>
  dialog {
    width: min(540px, 92vw);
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
  form {
    display: grid;
    gap: 12px;
    padding: 20px 22px;
  }
  h2 {
    margin: 0;
    font-size: 18px;
  }
  p {
    margin: 0;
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
  .small {
    font-size: 12px;
  }
  label {
    display: grid;
    gap: 4px;
  }
  label > span {
    font-size: 12px;
    font-weight: 600;
    color: var(--muted);
  }
  /* The key is never shown: no "reveal password" button (WebView2 on Windows adds one). */
  input::-ms-reveal,
  input::-ms-clear {
    display: none;
  }
  .status {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: 8px;
    font-size: 13px;
  }
  .pill.ok {
    background: var(--success-bg);
    color: var(--success);
  }
  .ok-text {
    color: var(--success);
    font-size: 13px;
  }
  .warn {
    color: var(--attention);
    font-size: 13px;
  }
  .note {
    display: grid;
    gap: 8px;
    font-size: 13px;
    padding: 10px 12px;
    border: 1px solid var(--line);
    border-radius: 10px;
    background: var(--panel);
  }
  .error {
    color: var(--danger);
  }
  .buttons {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
  .left {
    margin-right: auto;
  }
  button.link {
    border: 0;
    padding: 0;
    background: transparent;
    color: var(--accent);
    text-decoration: underline;
  }
  button.link:hover:not(:disabled) {
    background: transparent;
  }
</style>
