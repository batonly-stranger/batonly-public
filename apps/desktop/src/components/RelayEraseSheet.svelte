<script lang="ts">
  import { escapeCloses } from "../lib/sheet";
  // Settings → Your data → Erase my data on the server (U-25, #561): what
  // Batonly's server holds for this computer, removed. It is not an
  // uninstall: history, saved results and this computer's identity stay.
  //
  // The sheet shows what would end (`relay_erase_preview`), and one button.
  // The button asks the app, which puts up its own system dialog built from
  // a fresh preview; the sheet passes only the plan it showed, and has no way
  // to say that the user confirmed. If the devices changed in between, the
  // app erases nothing (`preview_changed`) and the sheet shows the new
  // numbers.
  import { onMount } from "svelte";
  import { api } from "../lib/api";
  import {
    erasedOutcome,
    failureOutcome,
    carryForward,
    madeProgress,
    previewLines,
    previewServers,
    type EraseOutcome,
  } from "../lib/relayErase";
  import type { RelayErasePreview } from "../lib/types";

  let { onClose }: { onClose: () => void } = $props();

  let dialog: HTMLDialogElement;
  let preview = $state<RelayErasePreview | null>(null);
  let outcome = $state<EraseOutcome | null>(null);
  let busy = $state<"look" | "erase" | null>(null);
  // Whether the erase finished: nothing is left to run.
  let done = $state(false);
  // Why the re-look after a failed erase failed; the erase outcome stays.
  let lookError = $state<EraseOutcome | null>(null);
  // Where a running erase is: the system dialog open, or the yes is in.
  let phase = $state<"asking" | "erasing">("asking");
  // Whether `outcome` is a failed LOOK (not an erase result).
  let outcomeIsLook = false;
  // What the latest press did, when an earlier partial result stays on screen.
  let attemptNote = $state<string | null>(null);
  let closed = false;

  async function look() {
    busy = "look";
    // A failed look after an erase must not replace what the erase said.
    const afterErase = outcome !== null && outcome.kind !== "none" && !outcomeIsLook;
    try {
      const p = await api.relayErasePreview();
      if (closed) return;
      preview = p;
      lookError = null;
      // A failed first look is over once a look works.
      if (outcomeIsLook) {
        outcome = null;
        outcomeIsLook = false;
      }
    } catch (e) {
      if (closed) return;
      preview = null;
      if (afterErase) lookError = failureOutcome(e);
      else {
        outcome = failureOutcome(e);
        outcomeIsLook = true;
      }
    } finally {
      busy = null;
    }
  }

  async function erase() {
    // The plan the screen showed, and nothing else.
    if (!preview || busy) return;
    const plan = preview.plan_id;
    // A no in the system dialog changes nothing: what was on screen stays.
    const before = outcome;
    const beforeWasLook = outcomeIsLook;
    attemptNote = null;
    busy = "erase";
    phase = "asking";
    outcome = null;
    outcomeIsLook = false;
    lookError = null;
    try {
      const r = await api.relayErase(plan);
      if (closed) return;
      outcome = erasedOutcome(r);
      done = true;
      preview = null;
      busy = null;
    } catch (e) {
      if (closed) return;
      const o = failureOutcome(e);
      // An earlier result with progress (partly erased, or failed part-way)
      // stays whenever this press did nothing new; the note beneath says what
      // this press did. A press that got further, or can't say, replaces it.
      const hadProgress = before !== null && (before.kind === "partial" || before.progress === true);
      const keep = before !== null && !beforeWasLook && (o.kind === "none" || (hadProgress && !madeProgress(e)));
      outcome = keep ? before : hadProgress && !beforeWasLook && o.kind !== "none" ? carryForward(before, o) : o;
      attemptNote = keep && hadProgress ? `This time: ${o.headline}` : null;
      busy = null;
      // Whatever it was, what is left to erase may have changed: look again.
      if (o.kind !== "none") await look();
    }
  }

  onMount(() => {
    dialog.showModal();
    void look();
    let unlisten: (() => void) | null = null;
    void api
      .onRelayErasePhase((p) => {
        phase = p;
      })
      .then((u) => {
        if (closed) u();
        else unlisten = u;
      })
      .catch(() => {});
    return () => {
      closed = true;
      unlisten?.();
    };
  });
</script>

<dialog class="sheet" onkeydown={escapeCloses}
  bind:this={dialog}
  onclose={() => {
    closed = true;
    onClose();
  }}
  oncancel={(e) => {
    if (busy === "erase") e.preventDefault();
  }}
  aria-labelledby="relay-erase-title">
  <div class="body">
    <p class="eyebrow">Settings · Your data</p>
    <h2 id="relay-erase-title">Erase my data on the server</h2>
    <p class="muted">
      Removes what Batonly's server holds for this computer. It isn't an uninstall: your history, saved results and this
      computer's identity stay here.
    </p>

    {#if preview && !done}
      <div class="now" data-testid="relay-erase-preview">
        {#each previewLines(preview) as line, i (i)}
          <p>{line}</p>
        {/each}
        <p data-testid="relay-erase-servers"><strong>Server:</strong> {previewServers(preview)}</p>
      </div>
    {:else if busy === "look"}
      <p class="muted" role="status">Looking…</p>
    {/if}

    {#if outcome && outcome.kind !== "none"}
      <div
        class={outcome.kind === "done" ? "ok-text" : outcome.kind === "partial" ? "warn" : "error"}
        role={outcome.kind === "done" ? "status" : "alert"}
        data-testid="relay-erase-outcome"
        data-kind={outcome.kind}>
        <p><strong>{outcome.headline}</strong></p>
        {#each outcome.lines as line, i (i)}
          <p>{line}</p>
        {/each}
        {#if outcome.relays.length > 0}
          <ul data-testid="relay-erase-relays">
            {#each outcome.relays as r, i (i)}
              <li>{r}</li>
            {/each}
          </ul>
        {/if}
      </div>
    {:else if outcome}
      <p class="muted" role="status" data-testid="relay-erase-outcome" data-kind="none">{outcome.headline}</p>
    {/if}
    {#if attemptNote}
      <p class="muted" role="status" data-testid="relay-erase-attempt">{attemptNote}</p>
    {/if}

    {#if lookError}
      <div class="error" role="alert" data-testid="relay-erase-look-error">
        <p><strong>Couldn't look again: {lookError.headline}</strong></p>
        {#each lookError.lines as line, i (i)}
          <p>{line}</p>
        {/each}
      </div>
    {/if}

    <div class="row-end">
      {#if !done && !preview && busy === null}
        <button
          onclick={() => {
            attemptNote = null;
            void look();
          }}
          data-testid="relay-erase-look">Try again</button>
      {/if}
      {#if !done && preview}
        <button class="danger" disabled={busy !== null} onclick={() => void erase()} data-testid="relay-erase-button">
          {busy === "erase" ? (phase === "asking" ? "Waiting for your answer…" : "Erasing…") : outcome?.kind === "partial" ? "Erase again…" : "Erase…"}
        </button>
      {/if}
      <button disabled={busy === "erase"} onclick={() => dialog.close()}>{done ? "Done" : "Close"}</button>
    </div>
  </div>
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
  .body {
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
  .now {
    display: grid;
    gap: 6px;
    font-size: 13px;
  }
  .ok-text {
    display: grid;
    gap: 6px;
    font-size: 13px;
  }
  .warn {
    display: grid;
    gap: 6px;
    font-size: 13px;
    color: var(--attention);
  }
  .error {
    display: grid;
    gap: 6px;
    font-size: 13px;
    color: var(--danger);
  }
  ul {
    margin: 0;
    padding-left: 18px;
  }
  .row-end {
    display: flex;
    gap: 8px;
    justify-content: flex-end;
  }
  .danger {
    color: var(--danger);
  }
</style>
