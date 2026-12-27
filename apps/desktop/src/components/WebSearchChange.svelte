<script lang="ts">
  // "Web search" (C63; Dee's "Change web search" screen): one action, "Remove web search", one press and no question
  // (N10 § 2.3, the `sharing` window only). To change the key the owner removes web search and adds it again: there is
  // no field here, and the key is never shown. Two states change the first line only: the month's searches used up, and
  // a key Tavily no longer accepts. After a removal the app goes back to the sharing screen, whose switch line is the
  // confirmation (C44).
  import {
    ANSWER_TO_TAVILY_SHORT,
    CHANGE_COST,
    CHANGE_KEY_REFUSED,
    CHANGE_ON,
    CHANGE_TITLE,
    BACK,
    REMOVE_BUTTON,
    REMOVE_NOTE,
    TAVILY_RULES,
    REMOVE_FAILED,
    changeUsedUp,
    dayAndMonth,
    webSearchApi,
    type WebSearchState,
  } from "../lib/webSearch";

  let {
    search,
    onRemoved,
    onBack,
    api = webSearchApi,
  }: { search: WebSearchState; onRemoved: () => void; onBack?: () => void; api?: typeof webSearchApi } = $props();

  let busy = $state(false);
  let error = $state<string | null>(null);

  const first = $derived.by(() => {
    if (search.keyRefused) return CHANGE_KEY_REFUSED;
    const until = dayAndMonth(search.usedUpUntil);
    return until ? changeUsedUp(until) : CHANGE_ON;
  });

  async function remove() {
    if (busy) return;
    busy = true;
    error = null;
    try {
      await api.remove();
      onRemoved();
    } catch {
      // The screen stays as it was, with Dee's line under the button.
      error = REMOVE_FAILED;
    } finally {
      busy = false;
    }
  }
</script>

<div class="screen" data-testid="web-search-change">
  {#if onBack}<button class="link" disabled={busy} onclick={onBack} data-testid="web-search-back">{BACK}</button>{/if}
  <h3>{CHANGE_TITLE}</h3>
  <p data-testid="web-search-first-line">{first}</p>
  <p class="muted">{CHANGE_COST}</p>
  <p class="muted">{ANSWER_TO_TAVILY_SHORT}</p>
  <button class="link small" onclick={() => void api.openPage("terms")} data-testid="web-search-rules">{TAVILY_RULES}</button>
  <button disabled={busy} onclick={() => void remove()} data-testid="web-search-remove">{REMOVE_BUTTON}</button>
  {#if error}<p class="error" role="alert" data-testid="web-search-error">{error}</p>{/if}
  <p class="muted small">{REMOVE_NOTE}</p>
</div>

<style>
  .screen {
    display: grid;
    gap: 10px;
    justify-items: start;
  }
  .screen > p {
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
  .small {
    font-size: 12px;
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
</style>
