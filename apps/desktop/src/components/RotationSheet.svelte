<script lang="ts">
  import { escapeCloses } from "../lib/sheet";
  // Settings → This computer's key → Change this computer's key (U-35, #220): replaces this computer's own device
  // key after a suspected compromise, shows where the change is and which paired device took it, and keeps the
  // notices about devices that may still trust the old key until they are dismissed.
  //
  // The sheet starts nothing by itself. "Change this computer's key…" and "Stop waiting…" ask the app, which puts up
  // its own system dialog built from its own state; the sheet has no way to say that the user confirmed, and none
  // to name a relay (the app dials the rotation's own).
  import { onMount } from "svelte";
  import { api } from "../lib/api";
  import {
    DISMISS_NOTE,
    NOT_DOES,
    canResume,
    canStart,
    doneLines,
    mayHaveChanged,
    noticeLine,
    peerStatusLine,
    rotationFailure,
    stepLine,
    startBlocked,
    stillTrustsLine,
  } from "../lib/ownRotation";
  import type { OldKeyNotice, Rotation } from "../lib/types";

  let { onClose }: { onClose: () => void } = $props();

  let dialog: HTMLDialogElement;
  let rotation = $state<Rotation | null>(null);
  let notices = $state<OldKeyNotice[]>([]);
  let loaded = $state(false);
  let busy = $state<"look" | "start" | "resume" | "exclude" | "discard" | "dismiss" | null>(null);
  // Which notice's Dismiss is working.
  let dismissing = $state<string | null>(null);
  // How many devices are paired (null: not known), and whether the status could be read at all.
  let deviceCount = $state<number | null>(null);
  let lookFailed = $state(false);
  // Said after a start that brought back an older key change instead of making a new one.
  let continued = $state<string | null>(null);
  // Whether the dismissed notices are shown.
  let showDismissed = $state(false);
  const undismissed = $derived(notices.filter((n) => !n.dismissed));
  const dismissedNotices = $derived(notices.filter((n) => n.dismissed));
  let error = $state<string | null>(null);
  let closed = false;
  // The status as the newest question saw it: answers can come back out of order.
  let asked = 0;

  async function look() {
    const ask = ++asked;
    try {
      const s = await api.rotationStatus();
      if (closed || ask !== asked) return;
      rotation = s.rotation;
      notices = s.notices;
      lookFailed = false;
      loaded = true;
    } catch (e) {
      if (closed || ask !== asked) return;
      error = rotationFailure(e);
      lookFailed = true;
      loaded = true;
    }
    try {
      const p = await api.peers();
      if (closed || ask !== asked) return;
      deviceCount = p.filter((d) => d.status === "paired" || d.status === "unverified" || d.status === "safety_code_changed").length;
    } catch {
      if (!closed) deviceCount = null;
    }
  }

  /** Run one action; show its words if it failed, and look again when it may have changed something. */
  async function act(kind: NonNullable<typeof busy>, run: () => Promise<Rotation | void>) {
    if (busy !== null) return;
    busy = kind;
    error = null;
    try {
      const r = await run();
      if (closed) return;
      if (r) rotation = r;
      await look();
    } catch (e) {
      if (closed) return;
      error = rotationFailure(e);
      if (mayHaveChanged(e)) await look();
    } finally {
      busy = null;
    }
  }

  const blocked = $derived(startBlocked(deviceCount, lookFailed));

  onMount(() => {
    dialog.showModal();
    void look();
    // Devices take the new key in their own time: look again while the sheet is open.
    const timer = setInterval(() => {
      if (busy === null) void look();
    }, 10_000);
    return () => {
      closed = true;
      clearInterval(timer);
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
    if (busy === "start" || busy === "resume") e.preventDefault();
  }}
  aria-labelledby="rotation-title">
  <div class="body">
    <p class="eyebrow">Settings · This computer's key</p>
    <h2 id="rotation-title">Change this computer's key</h2>

    {#if !rotation}
      <p class="muted">
        Do this only if you think this computer's key was copied. It gets a new key and a new device ID. Messages waiting
        to be sent are dropped, and open tasks to your paired devices end. Every paired device must check the new safety
        words with this computer before it trusts it again.
      </p>
      <p class="muted" data-testid="rotation-not-does">{NOT_DOES}</p>
    {/if}

    {#if !loaded}
      <p class="muted" role="status">Looking…</p>
    {/if}

    {#if rotation}
      <div class="now" data-testid="rotation-status" data-step={rotation.step}>
        <p><strong>{stepLine(rotation)}</strong></p>
        {#if continued}
          <p data-testid="rotation-continued">{continued}</p>
        {/if}
        {#if rotation.step === "done"}
          {#each doneLines(rotation) as line, i (i)}
            <p>{line}</p>
          {/each}
        {/if}
        {#if rotation.peers.length > 0}
          <ul data-testid="rotation-peers">
            {#each rotation.peers as p (p.device_id)}
              <li data-status={p.status}>
                <span>{peerStatusLine(p, rotation.step)}</span>
                {#if p.still_trusts_old_key}
                  <span class="warn-text" data-testid="rotation-still-trusts">{stillTrustsLine(p)}</span>
                {/if}
                {#if p.stop_waiting}
                  <button
                    disabled={busy !== null}
                    onclick={() => void act("exclude", () => api.rotationExcludePeer(p.device_id))}
                    data-testid="rotation-exclude">
                    {busy === "exclude" ? "Waiting for your answer…" : "Change the key without it…"}
                  </button>
                {/if}
              </li>
            {/each}
          </ul>
        {/if}
      </div>
    {/if}

    {#if error}
      <p class="error" role="alert" data-testid="rotation-error">{error}</p>
    {/if}
    {#if loaded && canStart(rotation) && blocked}
      <p class="muted" data-testid="rotation-blocked">{blocked}</p>
    {/if}

    {#if undismissed.length > 0 || dismissedNotices.length > 0}
      <div class="now" data-testid="rotation-notices">
        {#if undismissed.length > 0}
          <p><strong>Devices that may still trust the old key</strong></p>
          <ul>
            {#each undismissed as n (n.device_id)}
              <li>
                <span>{noticeLine(n)}</span>
                <button
                  disabled={busy !== null}
                  onclick={() => {
                    dismissing = n.device_id;
                    void act("dismiss", () => api.dismissOldKeyNotice(n.device_id)).finally(() => (dismissing = null));
                  }}
                  data-testid="rotation-dismiss">{dismissing === n.device_id ? "Dismissing…" : "Dismiss"}</button>
              </li>
            {/each}
          </ul>
          <p class="muted">{DISMISS_NOTE}</p>
        {/if}
        {#if dismissedNotices.length > 0}
          <p class="muted" data-testid="rotation-dismissed">
            {dismissedNotices.length === 1 ? "1 dismissed note" : `${dismissedNotices.length} dismissed notes`}
            <button onclick={() => (showDismissed = !showDismissed)} data-testid="rotation-show-dismissed">
              {showDismissed ? "Hide" : "Show"}
            </button>
          </p>
          {#if showDismissed}
            <ul data-testid="rotation-dismissed-list">
              {#each dismissedNotices as n (n.device_id)}
                <li>{noticeLine(n)}</li>
              {/each}
            </ul>
          {/if}
        {/if}
      </div>
    {/if}

    <div class="row-end">
      {#if loaded && canStart(rotation)}
        <button
          class="danger"
          disabled={busy !== null || blocked !== null}
          onclick={() =>
            void act("start", async () => {
              const s = await api.rotationStart();
              continued = s.continued ? "A key change was already under way, so it is being continued. No new key was made." : null;
              return s.rotation;
            })}
          data-testid="rotation-start">
          {busy === "start" ? "Working…" : "Change this computer's key…"}
        </button>
      {/if}
      {#if loaded && canResume(rotation)}
        <button disabled={busy !== null} onclick={() => void act("resume", () => api.rotationResume())} data-testid="rotation-resume">
          {busy === "resume" ? "Working…" : "Try again"}
        </button>
      {/if}
      {#if rotation?.discardable}
        <button disabled={busy !== null} onclick={() => void act("discard", () => api.rotationDiscard())} data-testid="rotation-discard">
          Throw away the change
        </button>
      {/if}
      <button disabled={busy === "start" || busy === "resume"} onclick={() => dialog.close()}>Close</button>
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
  .warn-text {
    display: block;
    color: var(--attention);
  }
  .error {
    font-size: 13px;
    color: var(--danger);
  }
  ul {
    margin: 0;
    padding-left: 18px;
    display: grid;
    gap: 8px;
  }
  li button {
    margin-top: 4px;
  }
  .row-end {
    display: flex;
    gap: 8px;
    justify-content: flex-end;
    flex-wrap: wrap;
  }
  .danger {
    color: var(--danger);
  }
</style>
