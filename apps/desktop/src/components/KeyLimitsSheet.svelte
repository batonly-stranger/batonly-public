<script lang="ts">
  import { escapeCloses } from "../lib/sheet";
  // Settings → AI billing → Spending limit per task: A's own limit on the
  // spend cap of a task they pay for, and on how long a task's key lasts.
  // Nothing the other person's computer sends can raise it (M2-01). It is
  // where a task is asked to stop, not a bound on what one spends: the sheet
  // says so, and points to a budget with the provider (`ProviderBudget`).
  //
  // A limit or a key life ten or more times the one set, or a key life typed
  // in another unit than it was shown in, is asked about before it is saved.
  //
  // Lowering it switches off the keys of running tasks above it, so those
  // tasks may stop: before any change is saved the back end counts them for
  // the change as typed (`preview_key_limits`, which writes nothing; its
  // count is the one that holds, so it is asked whichever way the limit
  // moves), A is asked first when there are any, and told afterwards how
  // many keys the save is switching off (`tasks_stopping` of the save).
  import { onMount, tick } from "svelte";
  import { api } from "../lib/api";
  import { asIpcError } from "../lib/billing";
  import { isUsd, usd, usdBelow } from "../lib/format";
  import {
    keyLimitsErrorField,
    keyLimitsErrorText,
    keyLimitsProblem,
    keyLimitsSummary,
    keysLastLine,
    lifetimeFields,
    lifetimeSeconds,
    lifetimeWords,
    savedText,
    secondLook,
    stopConfirmText,
    UNREADABLE_TEXT,
    type LifetimeUnit,
  } from "../lib/keyLimits";
  import type { IpcError, KeyLimits, KeyLimitsChange } from "../lib/types";
  import ProviderBudget from "./ProviderBudget.svelte";

  let { onClose }: { onClose: () => void } = $props();

  let dialog: HTMLDialogElement;
  // "Not now": the confirm takes Save's place, and the focus goes to the
  // safe answer, so a second Enter never saves.
  let confirmNo = $state<HTMLButtonElement | null>(null);
  // Save, which takes the focus back on "Not now" and after a failed save.
  let saveButton = $state<HTMLButtonElement | null>(null);
  // The line that says what a save did, which takes the focus after every
  // save: Enter there does nothing, so a held Enter can't close the sheet
  // before it is read.
  let savedLine = $state<HTMLParagraphElement | null>(null);
  // The fields, which take the focus back when the back end refuses one.
  let spendInput = $state<HTMLInputElement | null>(null);
  let lifeInput = $state<HTMLInputElement | null>(null);
  // Closed, or taken off the page, while the change was counted: nothing is saved after all.
  let closed = false;
  $effect(() => () => {
    closed = true;
  });
  let limits = $state<KeyLimits | null>(null);
  // The fields. With a limit that couldn't be read they hold suggestions
  // (the back end's defaults), which are only kept if A saves them.
  let spend = $state("");
  let amount = $state("");
  let unit = $state<LifetimeUnit>("days");
  // The unit the stored life was shown in: a life saved in another one is looked at twice.
  let shownUnit: LifetimeUnit = "days";
  // The lifetime field is sent only once A changed it: a stored life that
  // isn't a round number of hours is shown rounded, and stays as stored.
  let lifetimeTouched = $state(false);
  let busy = $state<"load" | "count" | "save" | null>("load");
  let error = $state<IpcError | null>(null);
  // Asked before saving: what to look at again (a much higher limit, a much
  // longer key life, one in another unit), and running tasks that may stop (null: they
  // couldn't be counted; 0: none).
  // `loweredTo`: the new spending limit, when it goes down (running tasks' caps above it are lowered too).
  let confirming = $state<{ look: string[]; tasks: number | null; loweredTo: string | null } | null>(null);
  // Saved: how many running tasks may stop, by the back end's count (their
  // keys are being switched off), and the new spending limit if it went down.
  let saved = $state<{ tasks: number; loweredTo: string | null } | null>(null);

  function show(l: KeyLimits) {
    limits = l;
    spend = l.spend_usd;
    ({ amount, unit } = lifetimeFields(l.lifetime_s));
    shownUnit = unit;
    lifetimeTouched = false;
  }

  async function load() {
    busy = "load";
    error = null;
    try {
      show(await api.keyLimits());
    } catch (e) {
      error = asIpcError(e);
    } finally {
      busy = null;
    }
  }

  onMount(() => {
    dialog.showModal();
    void load();
  });

  const lifetime = $derived(
    limits === null ? null : lifetimeTouched ? lifetimeSeconds(amount, unit) : limits.lifetime_s,
  );
  // The same money as is set, however it is written ("10" and "10.00").
  const sameSpend = $derived(
    limits !== null && isUsd(spend) && !usdBelow(spend, limits.spend_usd) && !usdBelow(limits.spend_usd, spend),
  );
  const changed = $derived(limits !== null && (!sameSpend || lifetime !== limits.lifetime_s));
  const errorField = $derived(error ? keyLimitsErrorField(error) : null);

  function edited() {
    error = null;
    saved = null;
  }

  async function save(confirmed: boolean) {
    if (!limits || busy) return;
    const now = limits;
    const life = lifetime;
    error = keyLimitsProblem(now, spend, life);
    saved = null;
    if (error || life === null) {
      confirming = null;
      return;
    }
    const to = { spend_usd: spend.trim(), lifetime_s: life };
    // Only what A changed; all of it for a limit that has to be written again.
    const change: KeyLimitsChange = {};
    if (now.stored_unreadable || !sameSpend) change.spend_usd = to.spend_usd;
    if (now.stored_unreadable || to.lifetime_s !== now.lifetime_s) change.lifetime_s = to.lifetime_s;
    // A lower spending limit lowers running tasks' caps above it. One that
    // couldn't be read may have been anything, so it may be lower.
    const newSpend = change.spend_usd ?? null;
    const loweredTo =
      newSpend !== null && (now.stored_unreadable || usdBelow(newSpend, now.spend_usd)) ? newSpend : null;
    if (!confirmed) {
      const look = secondLook(now, to, lifetimeTouched && unit !== shownUnit);
      let tasks: number | null;
      // The back end counts what this change would stop, with nothing set.
      // It checks the change as a save would: a refusal about a field is
      // said next to it; any other failure leaves the tasks uncounted.
      busy = "count";
      try {
        tasks = (await api.previewKeyLimits(change)).tasks_stopping;
      } catch (e) {
        const refusal = asIpcError(e);
        const field = keyLimitsErrorField(refusal);
        if (field !== null) {
          error = refusal;
          confirming = null;
          busy = null;
          // The field was off while it counted: the focus goes back to the one refused.
          await tick();
          (field === "spend" ? spendInput : lifeInput)?.focus();
          return;
        }
        // Uncounted: whatever the change looks like here, A is asked first (the back end's count is the one that holds).
        tasks = null;
      }
      busy = null;
      // A closed the sheet while it counted (it can't be closed then, but
      // nothing is saved for a sheet that isn't there).
      if (closed) return;
      if (look.length > 0 || tasks !== 0) {
        confirming = { look, tasks, loweredTo };
        await tick();
        confirmNo?.focus();
        return;
      }
    }
    busy = "save";
    let ok = false;
    try {
      const { tasks_stopping, ...set } = await api.setKeyLimits(change);
      show(set);
      saved = { tasks: tasks_stopping, loweredTo };
      ok = true;
    } catch (e) {
      error = asIpcError(e);
    } finally {
      confirming = null;
      busy = null;
    }
    // The buttons are back. Saved: the focus goes to what the save did
    // (Enter does nothing there, so a held Enter can't close the sheet
    // before it is read). Not saved: to Save, to try again.
    await tick();
    (ok ? savedLine : saveButton)?.focus();
  }

  function submit(e: SubmitEvent) {
    e.preventDefault();
    // Enter while the confirm is up answers nothing: only its buttons do.
    if (confirming) return;
    void save(false);
  }
</script>

<!-- While a change is counted or saved the sheet stays open (Escape too): what it did is seen here, and a
     change counted for a sheet A closed is never saved. -->
<dialog class="sheet" onkeydown={escapeCloses}
  bind:this={dialog}
  onclose={() => {
    closed = true;
    onClose();
  }}
  oncancel={(e) => {
    if (busy === "save" || busy === "count") e.preventDefault();
  }}
  aria-labelledby="key-limits-title">
  <form onsubmit={submit} novalidate>
    <p class="eyebrow">Settings · AI billing</p>
    <h2 id="key-limits-title">Spending limit per task</h2>
    <!-- What the limit does is said once, by ProviderBudget below. -->
    <p class="muted">
      Your limit for each task you pay for, whatever the other person's computer allows. Only you can change it, here or
      with <code>batonly task key-limits</code>.
    </p>
    <ProviderBudget />

    {#if limits}
      {#if limits.stored_unreadable}
        <p class="warn" role="alert" data-testid="key-limits-unreadable">
          <strong>{UNREADABLE_TEXT}</strong> Until you do, tasks you pay for can't be sent. The amounts below are
          suggestions: nothing is set until you save.
        </p>
      {:else}
        <p class="now" role="status" data-testid="key-limits-now">Now: {keyLimitsSummary(limits)}</p>
      {/if}

      <label class:bad={errorField === "spend"}>
        <span>Limit per task (USD)</span>
        <input
          bind:this={spendInput}
          bind:value={spend}
          oninput={edited}
          inputmode="decimal"
          autocomplete="off"
          spellcheck="false"
          disabled={busy !== null || confirming !== null}
          aria-invalid={errorField === "spend"}
          aria-describedby="key-limits-spend-help"
          data-testid="key-limits-spend"
        />
      </label>
      {#if error && errorField === "spend"}
        <p class="error" role="alert" data-testid="key-limits-error">{keyLimitsErrorText(error)}</p>
      {/if}
      <p class="muted small" id="key-limits-spend-help">
        From {usd(limits.min_spend_usd)} to {usd(limits.max_spend_usd)}. Batonly starts you at {usd(
          limits.default_spend_usd,
        )}.
      </p>

      <div class="life" class:bad={errorField === "lifetime"}>
        <label>
          <span>Longest a task key lasts</span>
          <input
            bind:this={lifeInput}
            bind:value={amount}
            oninput={() => {
              lifetimeTouched = true;
              edited();
            }}
            inputmode="decimal"
            autocomplete="off"
            disabled={busy !== null || confirming !== null}
            aria-invalid={errorField === "lifetime"}
            aria-describedby="key-limits-life-help"
            data-testid="key-limits-life"
          />
        </label>
        <label>
          <span>Counted in</span>
          <select
            bind:value={unit}
            onchange={() => {
              lifetimeTouched = true;
              edited();
            }}
            disabled={busy !== null || confirming !== null}
            data-testid="key-limits-unit">
            <option value="hours">hours</option>
            <option value="days">days</option>
          </select>
        </label>
      </div>
      {#if error && errorField === "lifetime"}
        <p class="error" role="alert" data-testid="key-limits-error">{keyLimitsErrorText(error)}</p>
      {/if}
      <p class="muted small" id="key-limits-life-help">
        <span data-testid="key-limits-lasts">{keysLastLine(limits.stored_unreadable ? null : limits.lifetime_s, lifetime, {
            min: limits.min_lifetime_s,
            max: limits.max_lifetime_s,
          })}</span>
        From {lifetimeWords(limits.min_lifetime_s)} to {lifetimeWords(limits.max_lifetime_s)}. Batonly starts you at
        {lifetimeWords(limits.default_lifetime_s)}. Each task you pay for gets a key of its own, which stops working by
        itself after this long; a task that runs longer gets a new one.
      </p>
    {/if}

    {#if error && errorField === null}
      <p class="error" role="alert" data-testid="key-limits-error">{keyLimitsErrorText(error)}</p>
    {/if}
    {#if saved !== null}
      <!-- Not a live region: it takes the focus, which reads it once. -->
      <p
        class={saved.tasks > 0 ? "warn" : "ok-text"}
        tabindex="-1"
        bind:this={savedLine}
        data-testid="key-limits-saved">
        {savedText(saved.tasks, saved.loweredTo)}
      </p>
    {/if}

    {#if confirming}
      <!-- A group, not an alert: the focus lands on "Not now", whose description is this text, so it is said once. -->
      <div class="note" role="group" aria-label="Before you save" data-testid="key-limits-confirm">
        <div id="key-limits-confirm-text">
          {#each confirming.look as l (l)}<p data-testid="key-limits-second-look">{l}</p>{/each}
          {#if confirming.tasks !== 0}<p>{stopConfirmText(confirming.tasks, confirming.loweredTo)}</p>{/if}
        </div>
        <div class="buttons">
          <button
            type="button"
            class="danger"
            aria-describedby="key-limits-confirm-text"
            onclick={() => save(true)}
            disabled={busy !== null}>
            {busy === "save" ? "Saving…" : "Save the new limit"}
          </button>
          <button
            type="button"
            bind:this={confirmNo}
            aria-describedby="key-limits-confirm-text"
            onclick={async () => {
              confirming = null;
              await tick();
              saveButton?.focus();
            }}
            disabled={busy !== null}>Not now</button>
        </div>
      </div>
    {:else}
      <div class="buttons">
        {#if limits}
          <button
            class="primary"
            bind:this={saveButton}
            disabled={busy !== null || !(changed || limits.stored_unreadable)}>
            {busy === "save" ? "Saving…" : busy === "count" ? "Checking…" : "Save limit"}
          </button>
        {:else if busy === null}
          <button type="button" onclick={load}>Try again</button>
        {/if}
        <button
          type="button"
          onclick={() => dialog.close()}
          disabled={busy === "save" || busy === "count"}>
          {saved !== null ? "Done" : "Close"}
        </button>
      </div>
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
    margin-top: -6px;
  }
  .now {
    font-size: 13px;
    font-weight: 600;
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
  .life {
    display: grid;
    grid-template-columns: 1fr minmax(120px, auto);
    gap: 10px;
  }
  .bad > span,
  .bad label > span {
    color: var(--danger);
  }
  .bad input {
    border-color: var(--danger);
  }
  .warn {
    color: var(--attention);
    font-size: 13px;
  }
  .ok-text {
    color: var(--success);
    font-size: 13px;
  }
  .error {
    color: var(--danger);
    font-size: 13px;
    margin-top: -6px;
  }
  .note {
    display: grid;
    gap: 8px;
    font-size: 13px;
    padding: 10px 12px;
    border: 1px solid var(--attention-line);
    border-radius: 10px;
    background: var(--attention-bg);
  }
  .buttons {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
</style>
