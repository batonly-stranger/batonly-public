<script lang="ts">
  // #1342: Settings, Sharing: the Hermes program the setup uses, and a way to choose another. The choice is checked as
  // a new program before it is saved; when sharing is on Rust asks first ("Use it"), since the restart stops the tasks
  // that run.
  import { onMount } from "svelte";
  import { offersCopy } from "../lib/failureWords";
  import CopyDetailsLine from "./CopyDetailsLine.svelte";
  import { api, type HermesChecked, type SavedHermesState } from "../lib/api";
  import { CHECKING, CHOOSE_BUTTON, SETTINGS_LABEL, SETTINGS_NONE, checkedLines, chooseErrorText, folderLine, savedText } from "../lib/hermesPick";
  import { canShareFromHere } from "../lib/shareFlow";

  // The app's backend (Settings has it): the way on is named as this app names it.
  let { backend }: { backend?: string } = $props();
  const turnOn = $derived(canShareFromHere(navigator.userAgent, backend));

  let saved = $state<SavedHermesState | null>(null);
  let busy = $state(false);
  let said = $state<string | null>(null);
  // C51: the code behind the sentence, for "Copy details" where it says to copy them.
  let failedCode = $state("");
  let refusedChoice = $state<HermesChecked | null>(null);

  let open = true;
  let retry: number | undefined;

  async function look() {
    window.clearTimeout(retry);
    try {
      const s = await api.shareHermesSaved();
      if (s !== null) saved = s;
    } catch {
      // Not known now: the last answer stays.
    }
    // No answer yet (a check runs, the first one): asked again in a moment, so the line is not left out.
    if (saved === null && open) retry = window.setTimeout(() => void look(), 5_000);
  }

  async function choose() {
    if (busy) return;
    busy = true;
    said = null;
    failedCode = "";
    refusedChoice = null;
    try {
      const r = await api.shareHermesSet({ from: "window" });
      if (r === null || r.cancelled) return;
      if (r.saved === null) refusedChoice = r.checked;
      else said = savedText(r, turnOn);
    } catch (e) {
      const code = typeof e === "object" && e !== null && "code" in e && typeof e.code === "string" ? e.code : "";
      said = chooseErrorText(code);
      failedCode = code;
    } finally {
      busy = false;
      void look();
    }
  }

  onMount(() => {
    void look();
    return () => {
      open = false;
      window.clearTimeout(retry);
    };
  });
</script>

{#if saved?.hermes}
  <div class="setting" data-testid="hermes-setting">
    <p><strong>{SETTINGS_LABEL}</strong></p>
    {#if !saved.program?.chosen}<p data-testid="hermes-setting-none">{SETTINGS_NONE}</p>{/if}
    {#if saved.program}<p class="folder" data-testid="hermes-setting-folder">{folderLine(saved.program.folder)}</p>{/if}
    <button type="button" disabled={busy} onclick={() => void choose()} data-testid="hermes-setting-choose">{CHOOSE_BUTTON}</button>
    {#if busy}<p role="status" class="muted">{CHECKING}</p>{/if}
    {#if refusedChoice}
      <p class="folder">{folderLine(refusedChoice.folder)}</p>
      <p>{checkedLines(refusedChoice.verdict).words}</p>
      {#if checkedLines(refusedChoice.verdict).hint}<p class="muted">{checkedLines(refusedChoice.verdict).hint}</p>{/if}
    {/if}
    {#if said}<p role="status" data-testid="hermes-setting-said">{said}</p>{/if}
    {#if said && offersCopy(failedCode)}<CopyDetailsLine code={failedCode} testid="hermes-setting-copy-details" />{/if}
  </div>
{/if}

<style>
  .setting {
    display: grid;
    gap: 4px;
    margin: 8px 0;
    font-size: 13px;
  }
  p {
    margin: 0;
  }
  .folder {
    overflow-wrap: anywhere;
    word-break: break-word;
  }
  .muted {
    color: var(--muted);
  }
</style>
