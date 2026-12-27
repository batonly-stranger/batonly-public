<script lang="ts">
  // U-22: shown while the relay status says this computer's clock is off.
  // Not dismissible: it goes away by itself once the back end sees a right
  // clock (App fetches the status again on every `status-updated`).
  import { clockBanner, onWindows } from "../lib/clock";
  import type { RelayStatus } from "../lib/types";

  let { status, windows = onWindows() }: { status: RelayStatus | null; windows?: boolean } = $props();
  const note = $derived(clockBanner(status, windows));
</script>

{#if note}
  <p class="clock-banner" role="alert" data-testid="clock-banner">
    <strong>{note.title}.</strong>
    {note.body}
  </p>
{/if}

<style>
  .clock-banner {
    margin: 0;
    padding: 8px 16px;
    background: var(--danger-bg);
    color: var(--danger);
  }
</style>
