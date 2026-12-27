<script lang="ts">
  // C61 (Dee, 14 Dec): next to the sharing switch while sharing is off, when putting back what sharing changed on the
  // owner's own OpenClaw agents failed. One button, "Put them back"; on success the line goes and nothing else shows.
  // A second failure gives the cause in plain words and, only here, where the copy is.
  import { onMount } from "svelte";
  import { api } from "../lib/api";
  import { COPY_AT, PUT_BACK_BUTTON, PUT_BACK_FAILED_LINE, writeCauseText } from "../lib/checkWords";

  let failed = $state(false);
  let busy = $state(false);
  let cause = $state<string | null>(null);
  let copy = $state("");

  function paramOf(e: unknown, k: string): string {
    const p = typeof e === "object" && e !== null && "params" in e ? (e as { params: unknown }).params : null;
    const v = typeof p === "object" && p !== null ? (p as Record<string, unknown>)[k] : undefined;
    return typeof v === "string" ? v : "";
  }

  async function look() {
    try {
      failed = (await api.shareOpenclawPutBackFailed()).failed === true;
    } catch {
      failed = false;
    }
  }

  async function putBack() {
    if (busy) return;
    busy = true;
    try {
      await api.shareOpenclawPutBack();
      failed = false;
      cause = null;
      copy = "";
    } catch (e) {
      cause = paramOf(e, "cause") || "other";
      copy = paramOf(e, "copy");
    } finally {
      busy = false;
    }
  }

  onMount(() => void look());
</script>

{#if failed}
  <div data-testid="put-back">
    <p role="alert" data-testid="put-back-line">{PUT_BACK_FAILED_LINE}</p>
    {#if cause !== null}
      {#if writeCauseText(cause)}<p data-testid="put-back-cause">{writeCauseText(cause)}</p>{/if}
      {#if copy}<p data-testid="put-back-copy">{COPY_AT}{copy}</p>{/if}
    {/if}
    <p><button type="button" disabled={busy} onclick={() => void putBack()} data-testid="put-back-button">{PUT_BACK_BUTTON}</button></p>
  </div>
{/if}

<style>
  p {
    margin: 0 0 8px;
  }
</style>
