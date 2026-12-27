<script lang="ts">
  // C61 (#1462): the box under "Sharing is paused." (Dee's words, `pausedWords`): the cause, then the step. Nothing
  // shows for a cause with no words yet. Used by Settings, Sharing (`SharingSwitch`, `TermsSharing`) and `ShareAgain`.
  import { pausedWords } from "../lib/shareFlow";

  let { cause }: { cause: string | null | undefined } = $props();
  const words = $derived(pausedWords(cause));
</script>

{#if words}
  <div class="paused-box" role="status" data-testid="sharing-paused">
    <p data-testid="sharing-paused-cause">{words.cause}</p>
    <p data-testid="sharing-paused-step">{words.step}</p>
  </div>
{/if}

<style>
  .paused-box {
    padding: 8px 12px;
    background: var(--attention-bg);
    border: 1px solid var(--attention-line);
    border-radius: 6px;
  }
  .paused-box p {
    margin: 4px 0;
  }
</style>
