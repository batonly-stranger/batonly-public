<script lang="ts">
  // G14A1-2: under "Sharing is on". Asking ends a pairing link an earlier run
  // left open; only when that fails is there something to say.
  import { onMount } from "svelte";
  import { LEFT_OVER_LINE } from "../lib/shareFlow";
  import { shareFlowApi } from "../lib/shareFlowApi";

  let held = $state(false);
  let busy = $state(false);

  async function clear() {
    busy = true;
    try {
      held = await shareFlowApi.clearLeftOver();
    } catch {
      // Not known: nothing is claimed either way.
    } finally {
      busy = false;
    }
  }

  onMount(() => void clear());
</script>

{#if held}
  <p role="alert" data-testid="left-over">{LEFT_OVER_LINE}</p>
  <div><button disabled={busy} onclick={() => void clear()} data-testid="left-over-end">End that link</button></div>
{/if}

<style>
  p {
    margin: 0;
    font-size: 13px;
    color: var(--danger);
  }
</style>
