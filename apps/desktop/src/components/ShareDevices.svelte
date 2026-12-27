<script lang="ts">
  import { escapeCloses } from "../lib/sheet";
  // The "Sharing" screen (G23S2-S1): who is paired with this computer, who has access, and "Remove this device".
  // The removal asks its own system question (Rust); nothing here sends a pin or a spec.
  import { onDestroy, onMount, tick } from "svelte";
  import CopyDetailsLine from "./CopyDetailsLine.svelte";
  import { removal, removalBegan, removalEnded, ROW_REMOVING, watchRemoval } from "../lib/removeWait.svelte";
  import { DEVICES_UNKNOWN_LINE, DEVICES_WORDS as W, devicesErrorText, shareDevicesApi, type DeviceRow, looksLikeOwnMark } from "../lib/shareDevices";

  let { onClose, onOpenPerson = () => {} }: { onClose: () => void; onOpenPerson?: (id: string) => void } = $props();
  // C100: the row of a friend being removed says so, in grey, until it ends.
  watchRemoval();

  let dialog: HTMLDialogElement;
  let closeBtn: HTMLButtonElement;
  // null = not read (yet, or the last read failed): the list is never drawn from a read that did not happen.
  let rows = $state<DeviceRow[] | null>(null);
  let incomplete = $state(false);
  let accessKnown = $state(true);
  let busy = $state(false);
  let loading = $state(true);
  let error = $state<string | null>(null);
  let errorCode = $state<string | null>(null);
  // C51: the code of a failed read of the list, for "Copy details" under the unknown line.
  let readCode = $state<string | null>(null);
  // The last read failed: its own line, apart from a removal's result.
  let readError = $state<string | null>(null);
  let notice = $state<string | null>(null);
  let unlisten: (() => void) | null = null;
  let gone = false;

  // Reads can overlap (open, two events, a removal, "Check again"): only the newest one writes.
  let latest = 0;
  async function load() {
    const mine = ++latest;
    loading = true;
    readError = null;
    readCode = null;
    try {
      const r = await shareDevicesApi.list();
      if (mine !== latest) return;
      disarm();
      rows = r.rows;
      incomplete = r.incomplete;
      accessKnown = r.accessKnown;
    } catch (e) {
      if (mine !== latest) return;
      // Not read: drop what was shown (it may be old, and a removed device would still read "Has access").
      disarm();
      rows = null;
      readError = devicesErrorText(e);
      readCode = typeof e === "object" && e !== null && "code" in e ? String((e as { code: unknown }).code) : null;
    } finally {
      if (mine === latest) loading = false;
    }
  }

  // Ending access has no system question (it only takes away), so it is confirmed here: by another button, with
  // the focus and the pressed place left on "Keep access", so a repeated key or a double click keeps it. The
  // question lapses by itself, and when the list is read again.
  const LAPSE_MS = 10_000;
  let sure = $state<string | null>(null);
  let lapse: ReturnType<typeof setTimeout> | undefined;
  // A "Yes" this soon after the question appeared is the same gesture that asked it.
  const SAME_GESTURE_MS = 600;
  let armedAt = 0;
  let asked: HTMLElement | null = null;
  function disarm() {
    // Focus inside the question goes back to the row's button, not to nowhere.
    const row = asked;
    const held = row?.contains(document.activeElement) === true;
    asked = null;
    sure = null;
    clearTimeout(lapse);
    if (row && held) void focusRow(row);
  }
  async function focusRow(row: HTMLElement) {
    await tick();
    if (gone) return;
    const button = row.isConnected ? row.querySelector<HTMLButtonElement>('[data-testid="devices-end"], [data-testid="devices-remove"]') : null;
    (button && !button.disabled ? button : closeBtn)?.focus({ preventScroll: true });
  }
  // After an end or a removal: put the focus on a live control, unless it is on one by now (the person's own choice,
  // or the return from a question asked meanwhile).
  async function settleFocus(row: HTMLElement | null) {
    await tick();
    const now = document.activeElement;
    const nowhere = now === null || now === document.body || now === dialog || (now instanceof HTMLButtonElement && now.disabled);
    if (row && nowhere) await focusRow(row);
  }
  function arm(id: string, from: HTMLElement) {
    // No focus return to a question being replaced: the new one's "Keep access" takes the focus.
    asked = null;
    disarm();
    asked = from.closest("li");
    sure = id;
    armedAt = performance.now();
    lapse = setTimeout(disarm, LAPSE_MS);
  }
  // A name that reads like the mark is shown quoted. A button's name says the row's standing first, from the flag,
  // so it does not rest on punctuation that is often not spoken.
  const spoken = (r: DeviceRow) => [r.unlisted ? "" : r.own ? W.own : W.notOwn, r.name, r.paired].filter(Boolean).join(", ");
  function focused(node: HTMLElement) {
    node.focus();
  }
  async function end(id: string) {
    if (busy || sure !== id || performance.now() - armedAt < SAME_GESTURE_MS) return;
    const row = asked;
    asked = null;
    disarm();
    busy = true;
    error = null;
    notice = null;
    try {
      notice = (await shareDevicesApi.end(id)) ? W.ended : W.endAsked;
    } catch (e) {
      const code = typeof e === "object" && e !== null && "code" in e ? String((e as { code: unknown }).code) : "";
      // Only what is known: a lost answer may have run, and a revocation under way is already ending it.
      if (code === "queued_not_running") notice = W.endWaiting;
      else if (code.startsWith("queued_") || code === "revocation_in_progress") notice = W.endAsked;
      else error = W.endUnknown;
    } finally {
      busy = false;
    }
    await load();
    await settleFocus(row);
  }

  async function remove(id: string, from: HTMLElement) {
    if (busy) return;
    const row = from.closest("li");
    // The lines below the list change while it runs: no "Yes" may be live then.
    disarm();
    busy = true;
    error = null;
    notice = null;
    removalBegan(id);
    try {
      const r = await shareDevicesApi.remove(id);
      notice =
        r.outcome === "removed"
          ? r.pending
            ? W.removed
            : W.removedNow
          : r.outcome === "not_paired"
            ? W.notPaired
            : r.outcome === "paired_again"
              ? W.pairedAgain
              : W.asked;
    } catch (e) {
      // A lost answer: the removal may have run.
      const lost = typeof e === "object" && e !== null && (e as { code?: unknown }).code === "connect_failed";
      error = lost ? W.removeUnknown : devicesErrorText(e);
      errorCode = typeof e === "object" && e !== null && "code" in e ? String((e as { code: unknown }).code) : null;
    } finally {
      removalEnded(id);
      busy = false;
    }
    await load();
    await settleFocus(row);
  }

  onMount(() => {
    dialog.showModal();
    // First focus on the control that changes nothing.
    closeBtn.focus();
    void load();
    // The connector says when pairings or grants change: a grant that was still queued shows up without a press.
    void shareDevicesApi
      .onChanged(() => void load())
      .then((u) => {
        if (gone) u();
        else unlisten = u;
      })
      .catch(() => {});
  });
  onDestroy(() => {
    gone = true;
    clearTimeout(lapse);
    unlisten?.();
  });
</script>

<dialog class="sheet" onkeydown={escapeCloses} bind:this={dialog} onclose={() => (busy ? dialog.showModal() : onClose())} oncancel={(e) => { if (busy) e.preventDefault(); }} aria-labelledby="devices-title">
  <div class="body">
    <p class="eyebrow">Share an agent</p>
    <h2 id="devices-title">{W.title}</h2>
    <p class="muted" data-testid="devices-intro">{W.intro}</p>
    {#if rows === null}
      {#if loading}
        <p class="muted" role="status" data-testid="devices-loading">{W.loading}</p>
      {/if}
    {:else}
      {#if rows.length === 0 && !incomplete}
        <p data-testid="devices-none">{W.none}</p>
      {:else if rows.length > 0}
        <ul aria-label="Paired devices">
          {#each rows as r (r.id)}
            <li data-testid="devices-row">
              <span class="name" data-testid="devices-name">
                {#if !r.own && !r.unlisted}
                  <!-- C49 part 4b: a person's row opens their page, where "Remove" is. -->
                  <button class="link" disabled={busy} onclick={() => onOpenPerson(r.id)} data-testid="devices-open"><bdi>{r.name}</bdi></button>
                {:else}
                  {looksLikeOwnMark(r.name) ? `“${r.name}”` : r.name}
                {/if}
                {#if r.paired !== ""}<span class="muted" data-testid="devices-paired"> · {r.paired}</span>{/if}
                {#if removal.peer === r.id}<span class="muted" role="status" data-testid="devices-removing"> · {ROW_REMOVING}</span>{/if}
              </span>
              {#if r.own}<span class="own" data-testid="devices-own">{W.own}</span>{/if}
              <!-- The question changes nothing about the row's size: each cell holds both states, one of them hidden. So
                   "Keep access" is exactly where the press was, and "Yes" is in another column. -->
              <span class="mid">
                <span class="muted access" class:reserve={sure === r.id} data-testid="devices-access">{W.access[r.access]}</span>
                {#if r.unlisted && sure === r.id}
                  <button disabled={busy} onclick={() => void end(r.id)} aria-label={`${W.endSure}: ${spoken(r)}`} data-testid="devices-end-yes">{W.endSure}</button>
                {:else if r.unlisted}
                  <button class="reserve" disabled tabindex="-1" aria-hidden="true">{W.endSure}</button>
                {/if}
              </span>
              <span class="act">
                {#if r.unlisted && sure === r.id}
                  <button class="reserve" disabled tabindex="-1" aria-hidden="true">{W.end}</button>
                  <button use:focused onclick={disarm} aria-label={`${W.keep}: ${spoken(r)}`} data-testid="devices-keep">{W.keep}</button>
                {:else if r.unlisted}
                  <button class="reserve" disabled tabindex="-1" aria-hidden="true">{W.keep}</button>
                  <button disabled={busy} onclick={(e) => arm(r.id, e.currentTarget)} aria-label={`${W.end.replace("…", "")}: ${spoken(r)}`} data-testid="devices-end">{W.end}</button>
                {:else if r.own}
                  <button disabled={busy} aria-label={`${W.remove.replace("…", "")}: ${spoken(r)}`} onclick={(e) => void remove(r.id, e.currentTarget)} data-testid="devices-remove">{W.remove}</button>
                {/if}
              </span>
            </li>
          {/each}
        </ul>
        <p class="muted" data-testid="devices-note">{W.removeNote}</p>
      {/if}
      {#if incomplete}<p role="status" data-testid="devices-incomplete">{W.incomplete}</p>{/if}
      {#if !accessKnown}<p class="muted" role="status" data-testid="devices-grants-unread">{W.grantsUnread}</p>{/if}
    {/if}
    <p class="muted" data-testid="devices-late">{W.late}</p>
    {#if notice}<p role="status" data-testid="devices-notice">{notice}</p>{/if}
    {#if error ?? readError}<p class="error" role="alert" data-testid="devices-error">{error ?? readError}</p>{/if}
    {#if (error ?? readError) === DEVICES_UNKNOWN_LINE}<CopyDetailsLine code={error === DEVICES_UNKNOWN_LINE ? errorCode : readCode} testid="devices-copy-details" />{/if}
    <div class="row-end">
      <button disabled={busy} onclick={() => void load()} data-testid="devices-again">Check again</button>
      <button bind:this={closeBtn} class="primary" disabled={busy} onclick={() => dialog.close()} data-testid="devices-close">Close</button>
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
  .error {
    color: var(--danger, #b42318);
  }
  ul {
    list-style: none;
    margin: 0;
    padding: 0;
    display: grid;
    gap: 8px;
  }
  li {
    display: grid;
    grid-template-columns: 1fr auto auto;
    gap: 10px;
    align-items: center;
  }
  .name {
    grid-column: 1;
    overflow-wrap: anywhere;
  }
  /* The mark is its own element on its own line: no device name can draw it. */
  .own {
    grid-column: 1;
    grid-row: 2;
    justify-self: start;
    border: 1px solid var(--line);
    border-radius: 999px;
    padding: 0 8px;
    font-size: 12px;
  }
  .mid,
  .act {
    grid-row: 1;
    display: grid;
    align-items: center;
  }
  .mid {
    grid-column: 2;
    justify-items: end;
  }
  .act {
    grid-column: 3;
  }
  .mid > *,
  .act > * {
    grid-area: 1 / 1;
  }
  .reserve {
    visibility: hidden;
  }
  .link {
    border: none;
    background: none;
    padding: 0;
    color: var(--accent, #2563eb);
    cursor: pointer;
    font: inherit;
    text-align: start;
  }
  .row-end {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
</style>
