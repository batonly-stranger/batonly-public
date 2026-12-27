<script lang="ts">
  // The AI key box for friends' cards (C16 part 2, #1417), in the `sharing` window only: Dee's words (`lib/aiKey.ts`),
  // one field, one button and a quiet link. The key is typed or pasted into a password field, sent to Rust, and taken
  // out of this component's state before the call returns; it is never shown again, never in a URL, a log or an error.
  // A save asks no question and shows no "saved" screen (C47): the box closes. Text only: every line is the app's own.
  import {
    BUTTON,
    CHANGE_TITLE,
    FIELD_HINT,
    FIELD_LABEL,
    FIRST_LINES,
    GET_KEY_LINK,
    GET_KEY_PAGE,
    LAST_LINES,
    QUIET,
    RULES_LINE,
    RULES_LINK,
    RULES_PAGE,
    TITLE,
    costLine,
    keyKept,
    saveErrorText,
    savedKeptLine,
    type AiKeyForm,
    type AiKeyRuntime,
  } from "../lib/aiKey";
  import { tick } from "svelte";
  import { KEY_SERVICE_HOLDS } from "../lib/shareSetup";
  import { offersCopy } from "../lib/failureWords";
  import CopyDetailsLine from "./CopyDetailsLine.svelte";
  import { shareSetupApi } from "../lib/shareSetupApi";

  let {
    form,
    runtime,
    cardLimitUsd,
    onDone,
    openPage,
  }: {
    form: AiKeyForm;
    runtime: AiKeyRuntime;
    /** The most a card may cost (`ADMISSION_SPEND_USD`), or null when Rust's answer could not be read: the cost line is
     * left out rather than shown with no figure. */
    cardLimitUsd: string | null;
    /** The step ended: `true` saved (the caller copies the link in the `copy` form), `false` not ("Not now", "Cancel"). */
    onDone: (saved: boolean) => void;
    openPage: (page: "keys" | "terms") => Promise<void>;
  } = $props();

  let key = $state("");
  let busy = $state(false);
  let error = $state<string | null>(null);
  // C51: the code behind `error`, for "Copy details" where the sentence says to copy them.
  let errorCode = $state<string | null>(null);
  // An older service file still holds a key in clear: said once, then "Continue" (the box's one screen after a save).
  let serviceHolds = $state(false);
  // Saved, but sharing could not start again (Dee's Change sentence): shown only while the box stays open; when it
  // closes, the Settings row says it.
  let keptText = $state("");
  let ended = false;
  let field = $state<HTMLInputElement | null>(null);

  const title = $derived(form === "change" ? CHANGE_TITLE : TITLE[runtime]);

  function end(saved: boolean) {
    if (ended) return;
    ended = true;
    onDone(saved);
  }

  function focusMe(node: HTMLElement) {
    node.focus();
  }

  async function save() {
    if (busy || ended || serviceHolds || key.trim() === "") return;
    busy = true;
    error = null;
    errorCode = null;
    // The value leaves this component's state before anything else can read it.
    const value = key.trim();
    key = "";
    try {
      const r = await shareSetupApi.saveKey(value);
      keptText = savedKeptLine(r, form);
      if (r.serviceHoldsKey) serviceHolds = true;
      else end(true);
    } catch (e) {
      error = saveErrorText(e, form);
      errorCode = typeof e === "object" && e !== null && "code" in e ? String((e as { code: unknown }).code) : null;
      if (keyKept(e)) key = value;
    } finally {
      busy = false;
    }
    // After a failed save the field had lost the focus (it was disabled): it gets it back.
    if (error !== null) await tick().then(() => field?.focus());
  }

  function open(page: "keys" | "terms") {
    void Promise.resolve()
      .then(() => openPage(page))
      .catch(() => {});
  }
</script>

<div class="box" data-testid="share-key" data-form={form} data-runtime={runtime}>
  <h3 data-testid="ai-key-title">{title}</h3>
  {#each FIRST_LINES[runtime] as line (line)}<p>{line}</p>{/each}
  {#if !serviceHolds}
    <label class="field">
      <span>{FIELD_LABEL}</span>
      <input
        type="password"
        bind:this={field}
        bind:value={key}
        disabled={busy}
        autocomplete="off"
        autocapitalize="off"
        spellcheck="false"
        data-testid="share-key-input"
        aria-describedby={error ? "share-key-error" : "share-key-hint"}
        onkeydown={(e) => {
          if (e.key === "Enter" && !e.isComposing) void save();
        }} />
      <span class="muted" id="share-key-hint" data-testid="ai-key-hint">{FIELD_HINT}</span>
    </label>
    {#if error}<p class="error" id="share-key-error" role="alert" data-testid="share-key-error">{error}</p>{/if}
    {#if error && offersCopy(errorCode)}<CopyDetailsLine code={errorCode} testid="share-key-copy-details" />{/if}
    <p><button class="link" onclick={() => open(GET_KEY_PAGE)} data-testid="ai-key-get">{GET_KEY_LINK}</button></p>
    <div class="row-end">
      <button class="link" disabled={busy} onclick={() => end(false)} data-testid="share-key-later">{QUIET[form]}</button>
      <button class="primary" disabled={busy || key.trim() === ""} onclick={() => void save()} data-testid="share-key-save">{BUTTON[form]}</button>
    </div>
  {:else}
    <p class="error" data-testid="share-key-service">{KEY_SERVICE_HOLDS}</p>
    {#if keptText}<p class="error" data-testid="ai-key-kept">{keptText}</p>{/if}
    <div class="row-end">
      <button class="primary" use:focusMe onclick={() => end(true)} data-testid="share-key-continue">Continue</button>
    </div>
  {/if}
  <div class="last muted" data-testid="ai-key-last">
    {#if cardLimitUsd !== null}<p data-testid="ai-key-cost">{costLine("long", cardLimitUsd)}</p>{/if}
    <p>{RULES_LINE} <button class="link" onclick={() => open(RULES_PAGE)} data-testid="ai-key-rules">{RULES_LINK}</button></p>
    {#each LAST_LINES[runtime] as line (line)}<p>{line}</p>{/each}
  </div>
</div>

<style>
  .box,
  .last {
    display: grid;
    gap: 10px;
  }
  h3,
  p {
    margin: 0;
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
  input {
    width: 100%;
    box-sizing: border-box;
    font: inherit;
  }
  .error {
    font-size: 13px;
    color: var(--danger);
  }
  .link {
    background: none;
    border: none;
    padding: 0;
    color: var(--accent, inherit);
    text-decoration: underline;
    cursor: pointer;
    font: inherit;
  }
  .row-end {
    display: flex;
    gap: 8px;
    justify-content: flex-end;
    align-items: center;
  }
</style>
