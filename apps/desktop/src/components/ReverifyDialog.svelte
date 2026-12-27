<script lang="ts">
  import { escapeCloses } from "../lib/sheet";
  import { onMount, untrack } from "svelte";
  import { api } from "../lib/api";
  import { quotedDevice, shortId } from "../lib/format";
  import {
    ANSWER_MINUTES,
    CHECK_COMPARE_HELP,
    CHECK_ENDED_TEXT,
    CHECK_COMPARE_LEAD,
    CHECK_DIFFERENT,
    CHECK_SAME,
    markWordsRendered,
    outcome,
    peerWarned,
    peerWarningText,
    recordUnchanged,
    reverifyErrorCode,
    reverifyErrorText,
    wereWordsRendered,
    wordsLabel,
  } from "../lib/reverify";
  import { pause } from "../lib/steady";
  import type { ReverifyView } from "../lib/types";
  import CopyDetailsLine from "./CopyDetailsLine.svelte";

  let {
    deviceId,
    name = null,
    view,
    starting = false,
    startError = null,
    onRetry,
    onClose,
  }: {
    /** The device this dialog is about, whatever happens to its re-check. */
    deviceId: string;
    /** Its name as the devices list has it, for when there is no re-check to take it from. */
    name?: string | null;
    /** Its re-check as the backend last sent it; null when there is none (not started yet, or gone). */
    view: ReverifyView | null;
    /** A re-check is being asked for and its first view hasn't arrived. */
    starting?: boolean;
    /** Asking for one failed. */
    startError?: string | null;
    /** Ask for a new re-check with this device. */
    onRetry: () => void;
    onClose: () => void;
  } = $props();

  let dialog: HTMLDialogElement;
  let heading: HTMLHeadingElement;
  // The name is the other device's word: always shown as Device “…”.
  const who = $derived(quotedDevice(view?.name ?? name));

  // "Their person is with me": ticked by hand for each request, never kept.
  let present = $state(false);
  // An answer is on its way: no second one until the next view.
  let busy = $state(false);
  let error = $state<string | null>(null);
  // C49 part 5: the code behind "Something went wrong.", for "Copy details" only (never in the sentence).
  let errorCode = $state<string | null>(null);

  // What is being answered here, as one string: the device, its re-check,
  // the stage, at the compare step the words and how they were made, and
  // whether the other device's warning is up (that it is, never what it
  // says: it comes once, and is read before anything is confirmed).
  // Nothing else of a view is in it, so the same view sent again, or news
  // of another device's re-check, leaves it as it was.
  const shown = $derived(
    view
      ? JSON.stringify([
          view.device_id,
          view.session,
          view.stage,
          view.stage === "compare" ? [view.words, view.code_version ?? null] : null,
          peerWarned(view),
        ])
      : JSON.stringify([deviceId, null, starting ? "starting" : startError ? "failed" : "none"]),
  );

  // The buttons pause when the dialog opens and whenever `shown` changes
  // (a request replaced by a newer one, the words arriving, the warning
  // coming up over them), so a press meant for what was there a moment ago
  // does nothing (audit AD-05). Match is one press after the pause; the
  // system dialog that follows is the real confirmation (AD-09).
  let settling = $state(true);
  // The outcome that has been on screen for the length of a pause: the one
  // closing the dialog dismisses, and no other.
  let read: string | null = null;
  const settle = pause((p) => {
    settling = p;
    read = !p && view?.stage === "done" ? view.session : null;
  });
  let lastSession: string | null = null;
  // The outcome this dialog opened on (one not yet dismissed, opened before a new re-check is asked for): a new
  // re-check is always offered from it, whatever the outcome.
  const openedOn: string | null = untrack(() => (view?.stage === "done" ? view.session : null));
  // Only a change of `shown` starts the pause over and gives up a
  // half-given Match: the effect reads nothing else.
  $effect(() => {
    void shown;
    untrack(() => {
      const session = view?.session ?? null;
      // A tick belongs to the request it was given for.
      if (session !== lastSession) present = false;
      lastSession = session;
      busy = false;
      error = null;
      errorCode = null;
      settle.touch();
    });
  });
  // These words are drawn on screen now: only a re-check that got this far can end as this computer's own match.
  $effect(() => {
    if (view?.stage === "compare") markWordsRendered(view);
  });

  onMount(() => {
    dialog.showModal();
    // The keyboard starts on the heading, never on a button or the tick:
    // a key on its way to the window that was in front does nothing here.
    heading.focus();
    return () => settle.stop();
  });

  // Every answer names the session its button was drawn for (it is on the
  // button), so it can only ever answer what was on screen.
  function sessionOf(e: Event): string | null {
    return (e.currentTarget as HTMLElement).dataset.session ?? null;
  }

  async function send(call: () => Promise<void>) {
    if (busy) return;
    busy = true;
    error = null;
    errorCode = null;
    const at = JSON.stringify([view?.session ?? null, view?.stage ?? null]);
    try {
      await call();
      // The next view says what happened; until then nothing more is sent.
    } catch (e) {
      // "check_ended" (no box was shown): once the window shows the ending, that ending's own sentence is enough (Dee).
      if (reverifyErrorText(e) === CHECK_ENDED_TEXT && JSON.stringify([view?.session ?? null, view?.stage ?? null]) !== at) {
        busy = false;
        settle.touch();
        return;
      }
      error = reverifyErrorText(e);
      errorCode = reverifyErrorCode(e);
      busy = false;
      settle.touch();
    }
  }

  function respond(e: Event, accept: boolean) {
    const session = sessionOf(e);
    if (!session || settling || (accept && !present)) return;
    void send(() => api.reverifyRespond(deviceId, session, accept));
  }

  function decide(e: Event, matched: boolean) {
    const session = sessionOf(e);
    if (!session || settling) return;
    // Match is one press here, then the system dialog, which shows the
    // words again and is the real confirmation (AD-09).
    void send(() => api.reverifyDecide(deviceId, session, matched));
  }

  // Cancelling names its session like every other answer, and waits out the same pause.
  function cancel(e: Event) {
    const session = sessionOf(e);
    if (!session || settling) return;
    void send(() => api.reverifyCancel(deviceId, session));
  }

  // Closing only hides the dialog. It never cancels: a running re-check
  // goes on (cancelling some of them marks the pair as not verified, which
  // a press of Esc must not do), and so does a request nobody looked at.
  // The one thing it does is dismiss the outcome that was read here, by
  // its session, so nothing that took its place meanwhile is touched.
  function closed() {
    const shown = view;
    if (shown?.stage === "done" && read === shown.session) {
      void api.reverifyDismiss(deviceId, shown.session).catch(() => {});
    }
    onClose();
  }

  // "Verified" is said only of a re-check whose words this window showed.
  const done = $derived(view?.stage === "done" ? outcome(view, wereWordsRendered(view)) : null);
</script>

<dialog class="sheet" onkeydown={escapeCloses} bind:this={dialog} onclose={closed} oncancel={(e) => { if (busy) e.preventDefault(); }} aria-labelledby="reverify-title" data-device={deviceId}>
  <div class="body">
    <header>
      <h2 id="reverify-title" tabindex="-1" bind:this={heading}>Re-check safety words</h2>
      <p class="muted">
        with <strong class="device-name"><bdi>{who}</bdi></strong>
        <span class="mono" title={deviceId}>{shortId(deviceId)}</span>
      </p>
    </header>

    {#if view && peerWarned(view)}
      <p class="warn" role="alert" data-testid="peer-warning">{peerWarningText(recordUnchanged(view))}</p>
    {/if}

    {#if view === null}
      {#if starting}
        <p class="status" aria-live="polite">Asking <bdi>{who}</bdi>…</p>
      {:else if !startError}
        <p class="status" role="status" data-testid="reverify-gone">
          There is no re-check with <bdi>{who}</bdi> to answer any more. A request that was waiting here was withdrawn
          or ran out of time.
        </p>
      {/if}
    {:else if view.stage === "waiting_for_peer"}
      <p class="lead" data-testid="reverify-step">Ask the owner of <bdi>{who}</bdi> to open Batonly.</p>
      <p>
        A request is waiting on their screen. Do this side by side or on a call: once they accept, both screens show six
        words to compare.
      </p>
      <p class="help">They have {ANSWER_MINUTES} minutes to accept. Closing this window keeps the request waiting.</p>
      <p class="status" aria-live="polite">Waiting for <bdi>{who}</bdi> to accept…</p>
    {:else if view.stage === "prompt"}
      <p class="lead" data-testid="reverify-step"><bdi>{who}</bdi> wants to compare safety words.</p>
      <p>
        Accept only if you are with the person who uses that device, or talking to them right now: you will read six
        words to each other. Nothing is sent to that device until you accept.
      </p>
      <label class="check">
        <input type="checkbox" bind:checked={present} disabled={busy || settling} data-testid="present" />
        <span>The owner of <bdi>{who}</bdi> is with me now, or on a call with me</span>
      </label>
      <p class="help">
        The request waits {ANSWER_MINUTES} minutes. If you weren't expecting it, decline: the other device is told you
        said no, and nothing else changes. Not now closes this and sends nothing.
      </p>
    {:else if view.stage === "waiting_for_reveal"}
      <p class="lead" data-testid="reverify-step">Getting the safety words ready…</p>
      <p class="status" aria-live="polite">
        Waiting for <bdi>{who}</bdi>. This takes up to 2 minutes; keep both devices online.
      </p>
      {#if view.side === "responder"}
        <p class="help">
          Cancelling now counts as a re-check that didn't finish: this computer then treats <bdi>{who}</bdi> as needing
          a re-check until a new one matches.
        </p>
      {/if}
    {:else if view.stage === "compare"}
      <p class="label" data-testid="words-label">{wordsLabel()}</p>
      <ol class="words" aria-label={wordsLabel()}>
        {#each view.words as w, i (i)}
          <li>{w}</li>
        {/each}
      </ol>
      <p class="lead" data-testid="reverify-step">{CHECK_COMPARE_LEAD}</p>
      <p class="help">{CHECK_COMPARE_HELP}</p>
    {:else if done}
      <p
        class="outcome {done.tone}"
        role={done.tone === "danger" || done.tone === "caution" ? "alert" : "status"}
        data-testid="reverify-outcome"
        data-tone={done.tone}
      >
        {done.text}
      </p>
      {#if done.flagged}
        <p class="warn" role="alert" data-testid="reverify-flagged">{done.flagged}</p>
      {/if}
    {/if}

    {#if error ?? startError}
      <p class="error" role="alert" data-testid="reverify-error">{error ?? startError}</p>
      {#if error && errorCode}<CopyDetailsLine code={errorCode} testid="reverify-copy-details" />{/if}
    {/if}

    <div class="buttons">
      {#if view === null}
        <button type="button" onclick={() => dialog.close()}>Close</button>
        {#if startError}
          <button type="button" class="primary" onclick={onRetry} disabled={settling || starting}>Try again</button>
        {/if}
      {:else if view.stage === "prompt"}
        <button type="button" onclick={() => dialog.close()}>Not now</button>
        <button
          type="button"
          data-session={view.session}
          onclick={(e) => respond(e, false)}
          disabled={busy || settling}>Decline</button
        >
        <button
          type="button"
          class="primary"
          data-session={view.session}
          onclick={(e) => respond(e, true)}
          disabled={busy || settling || !present}
          title={present ? undefined : "Tick the box first"}>Accept</button
        >
      {:else if view.stage === "compare"}
          <button type="button" data-session={view.session} onclick={cancel} disabled={busy || settling}
            >Cancel re-check</button
          >
          <button
            type="button"
            class="danger"
            data-session={view.session}
            onclick={(e) => decide(e, false)}
            disabled={busy || settling}>{CHECK_DIFFERENT}</button
          >
          <button
            type="button"
            class="primary"
            data-session={view.session}
            onclick={(e) => decide(e, true)}
            disabled={busy || settling}>{CHECK_SAME}</button
          >
      {:else if view.stage === "done"}
        {#if done?.retry || openedOn === view.session}
          <button type="button" onclick={onRetry} disabled={settling || starting}>Start a new re-check</button>
        {/if}
        <button type="button" class="primary" onclick={() => dialog.close()}>Done</button>
      {:else}
        <button type="button" data-session={view.session} onclick={cancel} disabled={busy || settling}
          >Cancel re-check</button
        >
        <button type="button" onclick={() => dialog.close()}>Close</button>
      {/if}
    </div>
  </div>
</dialog>

<style>
  /* The other device's own name, set apart from the app's words. */
  .device-name {
    font-style: italic;
  }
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
    gap: 10px;
    padding: 20px 22px;
  }
  h2 {
    margin: 0 0 2px;
    font-size: 18px;
  }
  h2:focus {
    outline: none;
  }
  p {
    margin: 0;
  }
  .lead {
    font-size: 16px;
    font-weight: 600;
  }
  .muted {
    color: var(--muted);
    font-size: 13px;
  }
  .muted strong {
    color: var(--text);
  }
  .mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 12px;
  }
  .label {
    font-size: 12px;
    font-weight: 600;
    letter-spacing: 0.02em;
    color: var(--muted);
  }
  .words {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 8px;
    margin: 0;
    padding: 0;
    list-style: none;
    counter-reset: word;
  }
  .words li {
    counter-increment: word;
    padding: 14px 12px;
    border-radius: 10px;
    background: var(--chip);
    font-size: 22px;
    font-weight: 650;
    letter-spacing: 0.01em;
  }
  .words li::before {
    content: counter(word);
    margin-right: 8px;
    font-size: 12px;
    font-weight: 500;
    color: var(--muted);
  }
  .check {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 10px 12px;
    border: 1px solid var(--line);
    border-radius: 10px;
  }
  .check:has(input:checked) {
    border-color: var(--accent);
    background: var(--selected);
  }
  .check input {
    margin-top: 3px;
  }
  .help {
    font-size: 12px;
    color: var(--muted);
  }
  .status {
    color: var(--muted);
  }
  .note {
    padding: 8px 10px;
    border-radius: 8px;
    background: var(--chip);
    font-size: 13px;
  }
  .warn {
    padding: 8px 10px;
    border-radius: 8px;
    border: 1px solid var(--attention-line);
    background: var(--attention-bg);
    color: var(--attention);
    font-size: 13px;
  }
  .outcome {
    font-size: 15px;
  }
  .outcome.success {
    color: var(--success);
  }
  .outcome.caution {
    color: var(--attention);
  }
  .outcome.danger,
  .error {
    color: var(--danger);
  }
  .buttons {
    display: flex;
    flex-wrap: wrap;
    justify-content: flex-end;
    gap: 8px;
    margin-top: 6px;
  }
  button.danger {
    border-color: var(--danger);
    color: var(--danger);
  }
  @media (max-width: 480px) {
    .words {
      grid-template-columns: repeat(2, 1fr);
    }
  }
</style>
