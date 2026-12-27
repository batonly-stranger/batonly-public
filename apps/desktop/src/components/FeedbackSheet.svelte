<script lang="ts">
  import { escapeCloses } from "../lib/sheet";
  // Settings → Send feedback (#404). The user writes a few lines; "Show what
  // will be sent" asks the app for the exact report (`feedback_preview`);
  // "Open GitHub" asks it to open the new-issue form with that report in the
  // address (`feedback_send`), passing the text and the preview's token; the
  // app opens nothing unless the report is still the one previewed. The page
  // can't name an address. Batonly uploads nothing itself, but the browser
  // sends the address (text included) to github.com. No logs option: `batonly logs export` (#286) has no box here yet.
  import { onMount } from "svelte";
  import { api } from "../lib/api";
  import {
    FEEDBACK_DONT,
    FEEDBACK_GOES,
    FEEDBACK_HOLDS,
    FEEDBACK_MAX_CHARS,
    FEEDBACK_OPENED,
    feedbackCount,
    feedbackErrorText,
    feedbackReady,
  } from "../lib/feedback";

  let { onClose }: { onClose: () => void } = $props();

  let dialog: HTMLDialogElement;
  let text = $state("");
  // The report as the app would build it, for the text it was asked about.
  let shown = $state<{ text: string; body: string; token: string } | null>(null);
  let busy = $state<"preview" | "send" | null>(null);
  let error = $state<string | null>(null);
  let opened = $state(false);

  // A preview of other text is no longer what would be sent.
  const current = $derived(shown !== null && shown.text === text ? shown.body : null);

  async function preview() {
    if (!feedbackReady(text) || busy) return;
    const asked = text;
    busy = "preview";
    error = null;
    try {
      const p = await api.feedbackPreview(asked);
      shown = { text: asked, body: p.body, token: p.token };
    } catch (e) {
      shown = null;
      error = feedbackErrorText(e);
    } finally {
      busy = null;
    }
  }

  async function send() {
    // Only text that was previewed goes: what the user read is what opens.
    if (current === null || shown === null || busy) return;
    const token = shown.token;
    busy = "send";
    error = null;
    try {
      await api.feedbackSend(text, token);
      opened = true;
    } catch (e) {
      error = feedbackErrorText(e);
    } finally {
      busy = null;
    }
  }

  onMount(() => {
    dialog.showModal();
  });
</script>

<dialog class="sheet" onkeydown={escapeCloses} bind:this={dialog} onclose={onClose} oncancel={(e) => { if (busy) e.preventDefault(); }} aria-labelledby="feedback-title">
  <div class="body">
    <p class="eyebrow">Settings</p>
    <h2 id="feedback-title">Send feedback</h2>

    <label class="field">
      <span>What would you like us to know?</span>
      <textarea
        rows="6"
        maxlength={FEEDBACK_MAX_CHARS}
        bind:value={text}
        disabled={busy !== null}
        data-testid="feedback-text"></textarea>
    </label>
    <p class="muted" data-testid="feedback-dont">{FEEDBACK_DONT} <span data-testid="feedback-count">{feedbackCount(text)}</span></p>
    <p class="muted" data-testid="feedback-holds"><strong>What is included:</strong> {FEEDBACK_HOLDS}</p>
    <p class="muted" data-testid="feedback-goes"><strong>Where it goes:</strong> {FEEDBACK_GOES}</p>

    {#if current !== null}
      <div class="now">
        <p><strong>This is exactly what will be filled in:</strong></p>
        <pre data-testid="feedback-body">{current}</pre>
      </div>
    {/if}

    {#if error}<p class="error" role="alert" data-testid="feedback-error">{error}</p>{/if}
    {#if opened}
      <p class="ok-text" role="status" data-testid="feedback-opened">{FEEDBACK_OPENED}</p>
    {/if}

    <div class="row-end">
      <button
        disabled={!feedbackReady(text) || busy !== null}
        onclick={() => void preview()}
        data-testid="feedback-preview">{busy === "preview" ? "Looking…" : "Show what will be sent"}</button>
      <button
        class="primary"
        disabled={current === null || busy !== null}
        onclick={() => void send()}
        data-testid="feedback-send">{busy === "send" ? "Opening…" : "Open GitHub"}</button>
      <button disabled={busy !== null} onclick={() => dialog.close()}>{opened ? "Done" : "Cancel"}</button>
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
  .field {
    display: grid;
    gap: 6px;
    font-size: 13px;
  }
  textarea {
    width: 100%;
    box-sizing: border-box;
    font: inherit;
    resize: vertical;
  }
  .now {
    display: grid;
    gap: 6px;
    font-size: 13px;
  }
  pre {
    margin: 0;
    padding: 8px 10px;
    max-height: 200px;
    overflow: auto;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    border: 1px solid var(--line);
    border-radius: 8px;
    font: inherit;
    font-size: 12px;
  }
  .ok-text {
    font-size: 13px;
  }
  .error {
    font-size: 13px;
    color: var(--danger);
  }
  .row-end {
    display: flex;
    gap: 8px;
    justify-content: flex-end;
    flex-wrap: wrap;
  }
</style>
