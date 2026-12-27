<script lang="ts">
  // Settings → AI billing: "Use my key automatically when free tasks run out" (12q A3). Off by default. The rules
  // are the back end's (`set_auto_pay`): this only carries A's own cap and total to it.
  import { onMount } from "svelte";
  import { api } from "../lib/api";
  import { autoPayChanged } from "../lib/autoPayChange.svelte";
  import { AUTO_PAY_HELP, AUTO_PAY_TITLE, autoPayAboveLimitLine, autoPayProblem, autoPaySummary } from "../lib/payInstead";
  import type { AutoPay } from "../lib/types";

  let current = $state<AutoPay | null>(null);
  let loaded = $state(false);
  // The setting couldn't be read: it may be on. It isn't shown as off, and it can still be turned off.
  let unreadable = $state(false);
  let editing = $state(false);
  let spend = $state("0.50");
  let daily = $state("");
  let busy = $state(false);
  let error = $state<string | null>(null);
  let box = $state<HTMLInputElement | null>(null);

  // A's own spending limit per task, read after the setting; null when it can't be read (nothing is then said about it).
  let limit = $state<string | null>(null);

  // Only the newest read of the limit counts. It never holds back the setting itself.
  let limitAsk = 0;
  async function readLimit() {
    const ask = ++limitAsk;
    let next: string | null = null;
    try {
      const k = await api.keyLimits();
      next = k && !k.stored_unreadable ? k.spend_usd : null;
    } catch {
      next = null;
    }
    if (ask === limitAsk) limit = next;
  }

  async function read() {
    try {
      current = await api.autoPay();
      unreadable = false;
    } catch {
      unreadable = true;
    } finally {
      loaded = true;
    }
    if (!unreadable) void readLimit();
  }

  async function retry() {
    busy = true;
    await read();
    busy = false;
  }

  onMount(() => {
    void read();
  });

  // The box shows the setting as it is, whatever was clicked: after a failure it is put back.
  function resetBox() {
    if (box) box.checked = current !== null || editing;
  }

  const problem = $derived(autoPayProblem(spend, daily));
  const aboveLimit = $derived(current ? autoPayAboveLimitLine(current, limit) : null);

  function startEditing() {
    if (current) {
      spend = current.spend;
      daily = current.daily ?? "";
    }
    error = null;
    editing = true;
  }

  async function save(e: SubmitEvent) {
    e.preventDefault();
    if (problem) {
      error = problem;
      return;
    }
    busy = true;
    error = null;
    try {
      await api.setAutoPay(spend.trim(), daily.trim() === "" ? null : daily.trim());
      editing = false;
      autoPayChanged();
      await read();
    } catch (err) {
      error = String(err);
    } finally {
      busy = false;
    }
  }

  // Always asks the back end to turn it off, whatever was last read: an unreadable setting may be on.
  async function turnOff() {
    busy = true;
    error = null;
    try {
      await api.setAutoPay(null, null);
      current = null;
      unreadable = false;
      editing = false;
      autoPayChanged();
    } catch (err) {
      error = `Couldn't turn it off: ${String(err)}`;
      resetBox();
    } finally {
      busy = false;
    }
  }
</script>

<div class="auto" data-testid="auto-pay">
  {#if unreadable}
    <p class="switch">{AUTO_PAY_TITLE}</p>
    <p class="error" role="alert" data-testid="auto-pay-unreadable">
      Couldn't read this setting. It may be on: your key may still be used for free tasks that run out.
    </p>
    <p class="row-end">
      <button onclick={turnOff} disabled={busy} data-testid="auto-pay-turn-off">Turn off</button>
      <button onclick={retry} disabled={busy}>Try again</button>
    </p>
  {:else if !loaded}
    <p class="switch">{AUTO_PAY_TITLE}</p>
    <p class="muted" data-testid="auto-pay-checking">Checking…</p>
  {:else}
    <label class="switch">
      <input
        type="checkbox"
        bind:this={box}
        checked={current !== null || editing}
        disabled={busy}
        aria-describedby="auto-pay-help"
        onchange={(e) => {
          if (e.currentTarget.checked) startEditing();
          else if (current) void turnOff();
          else editing = false;
        }}
      />
      <span>{AUTO_PAY_TITLE}</span>
    </label>
  {/if}
  <p class="muted" id="auto-pay-help">{AUTO_PAY_HELP}</p>
  {#if current && !editing}
    <p class="row">
      <span data-testid="auto-pay-on">{autoPaySummary(current)}</span>
      <button onclick={startEditing} disabled={busy}>Change…</button>
    </p>
    {#if aboveLimit}<p class="error" role="status" data-testid="auto-pay-above-limit">{aboveLimit}</p>{/if}
  {/if}
  {#if editing}
    <form onsubmit={save} novalidate data-testid="auto-pay-form">
      <label>
        <span>Most each task may spend (USD)</span>
        <input bind:value={spend} inputmode="decimal" disabled={busy} />
      </label>
      <label>
        <span>Most in 24 hours (USD, optional: three times that if empty)</span>
        <input bind:value={daily} inputmode="decimal" disabled={busy} />
      </label>
      <p class="muted">Within your spending limit per task. A task it sends stops at about its cap; it isn't a hard stop.</p>
      <div class="row-end">
        <button type="submit" class="primary" disabled={busy}>{current ? "Save" : "Turn on"}</button>
        <button type="button" onclick={() => (editing = false)} disabled={busy}>Cancel</button>
      </div>
    </form>
  {/if}
  {#if error}<p class="error" role="alert">{error}</p>{/if}
</div>

<style>
  .auto {
    margin-top: 0.5rem;
  }
  .switch {
    display: flex;
    gap: 8px;
    align-items: center;
    font-weight: 560;
  }
  .muted {
    color: var(--muted);
    font-size: 13px;
  }
  .error {
    color: var(--danger);
    font-size: 13px;
  }
  .row {
    display: flex;
    gap: 0.5rem;
    justify-content: space-between;
    align-items: center;
  }
  .row-end {
    display: flex;
    gap: 0.5rem;
    justify-content: flex-end;
  }
  form label {
    display: grid;
    gap: 0.25rem;
    margin: 0.5rem 0;
  }
</style>
