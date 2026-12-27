<script lang="ts">
  // #1451 (C50): the one look of a stopped step: a title, one sentence with the cause, and the fix as the button.
  // The words come from `failureFor` (lib/failure.ts); a screen passes what the fix does.
  import { copyDetails, failureDetails, FIX_LABELS, type Failure } from "../lib/failure";

  let {
    failure,
    onFix,
    busy = false,
    titled = true,
    testid = "failure",
    fixTestid,
  }: {
    failure: Failure;
    /** False where the screen says the line above it itself (C52's switch: "Sharing isn't working."). */
    titled?: boolean;
    /** What the button does. Without it the button is not drawn (the screen has its own for this step). */
    onFix?: () => void;
    busy?: boolean;
    testid?: string;
    fixTestid?: string;
  } = $props();

  let copied = $state<"yes" | "no" | null>(null);

  async function copy() {
    copied = (await copyDetails(failure.code)) ? "yes" : "no";
  }
  // "Copy details" is the fix of a failure nobody has words for; any other fix is the screen's.
  const copyIsFix = $derived(failure.fix.action === "copy_details");
</script>

<div class="failure" role="alert" data-testid={testid}>
  {#if titled}<p><strong data-testid="{testid}-title">{failure.title}</strong></p>{/if}
  {#if failure.cause}<p data-testid="{testid}-cause">{failure.cause}</p>{/if}
  <div class="row">
    {#if copyIsFix}
      <button disabled={busy} onclick={() => void copy()} data-testid={fixTestid ?? `${testid}-fix`}>{FIX_LABELS.copy_details}</button>
    {:else if onFix}
      <button class="primary" disabled={busy} onclick={() => onFix()} data-testid={fixTestid ?? `${testid}-fix`}>{failure.fix.label}</button>
    {/if}
    {#if failure.unknown && !copyIsFix}
      <button disabled={busy} onclick={() => void copy()} data-testid="{testid}-copy">{FIX_LABELS.copy_details}</button>
    {/if}
  </div>
  {#if copied === "yes"}<p class="muted" role="status" data-testid="{testid}-copied">Copied.</p>{/if}
  {#if copied === "no"}<p class="muted" role="status" data-testid="{testid}-copy-failed">Batonly couldn't copy. Write down this: {failureDetails(failure.code)}</p>{/if}
</div>

<style>
  .failure p {
    margin: 4px 0;
  }
  .row {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    margin-top: 8px;
  }
</style>
