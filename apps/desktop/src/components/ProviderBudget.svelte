<script lang="ts">
  // Said with A's spending limit per task, and next to the key until it is
  // checked (then the check's own `firmLimitText` says it, with what OpenRouter
  // told): a task's limit isn't a hard stop, and what limits spending is A's
  // account at OpenRouter. The words are `firmLimitText`'s, the one source;
  // the link opens OpenRouter's settings for the balance and auto top-up. It
  // only informs: nothing waits on it, and it never keeps a sheet from saving.
  import { api } from "../lib/api";
  import { asIpcError, billingErrorText, FIRM_LIMIT_LINK, firmLimitText } from "../lib/billing";
  import type { IpcError } from "../lib/types";

  let error = $state<IpcError | null>(null);

  // The page is fixed on the Rust side: the web view can't name one to open.
  function open() {
    error = null;
    api.billingOpenSettingsPage().catch((e) => (error = asIpcError(e)));
  }
</script>

<p class="budget" data-testid="provider-budget">
  {firmLimitText(null)}
  <button type="button" class="link" onclick={open}>{FIRM_LIMIT_LINK}</button>
  (in your browser).
</p>
{#if error}<p class="error" role="alert" data-testid="provider-budget-error">{billingErrorText(error)}</p>{/if}

<style>
  p {
    margin: 0;
    font-size: 12px;
  }
  .budget {
    color: var(--muted);
  }
  .error {
    color: var(--danger);
  }
  button.link {
    border: 0;
    padding: 0;
    background: transparent;
    color: var(--accent);
    text-decoration: underline;
  }
  button.link:hover:not(:disabled) {
    background: transparent;
  }
</style>
