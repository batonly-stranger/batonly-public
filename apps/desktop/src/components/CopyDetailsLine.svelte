<script lang="ts">
  // #1452 (C51): "Copy details" under a sentence that says to copy the details for whoever helps (Dee, 15 Dec).
  // It copies the code only (`failureDetails`).
  import { copyDetails, failureDetails } from "../lib/failure";

  let { code, testid = "copy-details" }: { code: string | null; testid?: string } = $props();
  let copied = $state<boolean | null>(null);
</script>

<p><button onclick={async () => (copied = await copyDetails(code))} data-testid={testid}>Copy details</button></p>
{#if copied === true}<p class="muted" role="status" data-testid="{testid}-copied">Copied.</p>{/if}
{#if copied === false}<p class="muted" role="status" data-testid="{testid}-copy-failed">Batonly couldn't copy. Write down this: {failureDetails(code)}</p>{/if}
