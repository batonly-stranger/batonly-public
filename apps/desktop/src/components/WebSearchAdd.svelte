<script lang="ts">
  // "Add web search" (C63; Dee's picture 5): the Tavily key, pasted once into a password field, sent to Rust, which
  // hands it to the connector; the connector checks it with Tavily and keeps it in its own key store. The key is never
  // shown again. A key that fails stays in the field, with Dee's line under it. Shown only in the `sharing` window and
  // only where the build offers web search (C44 places the link; until then nothing opens this screen).
  import {
    ADD_BUTTON,
    ADD_COST,
    ADD_INTRO,
    ADD_TAVILY,
    ANSWER_TO_TAVILY,
    GET_KEY,
    KEY_HINT,
    KEY_LABEL,
    NOT_A_KEY,
    ADD_TITLE,
    BACK,
    TAVILY_RULES,
    addErrorText,
    looksLikeKey,
    webSearchApi,
  } from "../lib/webSearch";
  import { tick } from "svelte";

  let {
    onAdded,
    onBack,
    api = webSearchApi,
  }: { onAdded: () => void; onBack?: () => void; api?: typeof webSearchApi } = $props();

  let key = $state("");
  let busy = $state(false);
  let error = $state<string | null>(null);
  let field: HTMLInputElement | undefined = $state();

  // After a refusal the key stays in the field and the focus goes back to it, so the owner can fix it at once.
  async function refocus() {
    await tick();
    field?.focus();
  }

  // "Back" (Dee): to the sharing screen, changing nothing; a key typed but not added is dropped. Not while an add is
  // on its way, which would change something after all.
  function back() {
    if (busy) return;
    key = "";
    error = null;
    onBack?.();
  }

  async function add() {
    if (busy || key.trim() === "") return;
    error = null;
    if (!looksLikeKey(key)) {
      error = NOT_A_KEY;
      void refocus();
      return;
    }
    busy = true;
    try {
      await api.add(key.trim());
      key = "";
      onAdded();
    } catch (e) {
      error = addErrorText(e);
    } finally {
      busy = false;
    }
    if (key !== "") void refocus();
  }
</script>

<div class="screen" data-testid="web-search-add">
  {#if onBack}<button class="link" disabled={busy} onclick={back} data-testid="web-search-back">{BACK}</button>{/if}
  <h3>{ADD_TITLE}</h3>
  <p>{ADD_INTRO}</p>
  <p>{ADD_TAVILY}</p>
  <label class="field">
    <span>{KEY_LABEL}</span>
    <input
      type="password"
      bind:this={field}
      bind:value={key}
      disabled={busy}
      autocomplete="off"
      autocapitalize="off"
      spellcheck="false"
      placeholder={KEY_HINT}
      data-testid="web-search-key"
      aria-describedby={error ? "web-search-error" : undefined}
      onkeydown={(e) => {
        if (e.key === "Enter" && !e.isComposing) void add();
      }} />
  </label>
  {#if error}<p class="error" id="web-search-error" role="alert" data-testid="web-search-error">{error}</p>{/if}
  <button class="link" onclick={() => void api.openPage("sign_up")} data-testid="web-search-get-key">{GET_KEY}</button>
  <div class="row-end">
    <button class="primary" disabled={busy || key.trim() === ""} onclick={() => void add()} data-testid="web-search-add-button">{ADD_BUTTON}</button>
  </div>
  <p class="muted">{ADD_COST}</p>
  <p class="muted">{ANSWER_TO_TAVILY}</p>
  <button class="link small" onclick={() => void api.openPage("terms")} data-testid="web-search-rules">{TAVILY_RULES}</button>
</div>

<style>
  .screen {
    display: grid;
    gap: 10px;
    justify-items: start;
  }
  .screen > p,
  .field,
  .row-end {
    justify-self: stretch;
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
    color: var(--accent);
    cursor: pointer;
    font: inherit;
  }
  .small {
    font-size: 12px;
  }
  .row-end {
    display: flex;
    justify-content: flex-end;
  }
</style>
