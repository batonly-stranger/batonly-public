<script lang="ts">
  // #1342: every Hermes the search found, with its folder and what Batonly says about it, and the system's file window
  // for one that is somewhere else. A choice is checked by Rust as a new program before it is run at all; the page
  // never names a path (a row is its place in the list).
  import { CHECKING, CHOOSE_BUTTON, CHOOSE_HINT, SEVERAL_FOUND, checkedLines, chooseErrorText, folderLine } from "../lib/hermesPick";
  import { offersCopy } from "../lib/failureWords";
  import CopyDetailsLine from "./CopyDetailsLine.svelte";
  import { canShare, versionText, type HermesRow } from "../lib/shareSetup";
  import { shareSetupApi } from "../lib/shareSetupApi";
  import type { HermesChecked } from "../lib/api";

  let { rows, onChosen }: { rows: HermesRow[]; onChosen: (c: HermesChecked) => void } = $props();

  let busy = $state(false);
  let chosenRow = $state<number | null>(null);
  let fromWindow = $state<HermesChecked | null>(null);
  let error = $state<string | null>(null);
  // C51: the code behind the sentence, for "Copy details" where it says to copy them.
  let failedCode = $state("");

  const shareableRows = $derived(rows.filter((r) => canShare({ runtime: "hermes", version: r.version, verdict: r.verdict })));
  const several = $derived(shareableRows.length > 1);

  async function choose(from: { from: "found"; index: number } | { from: "window" }) {
    if (busy) return;
    busy = true;
    error = null;
    failedCode = "";
    try {
      const c = await shareSetupApi.chooseHermes(from);
      if (c === null) return;
      if (from.from === "window") fromWindow = c;
      else chosenRow = from.index;
      onChosen(c);
    } catch (e) {
      const code = typeof e === "object" && e !== null && "code" in e && typeof e.code === "string" ? e.code : "";
      error = chooseErrorText(code);
      failedCode = code;
    } finally {
      busy = false;
    }
  }
</script>

<div class="pick" data-testid="hermes-pick">
  {#if several}<p class="muted" data-testid="hermes-several">{SEVERAL_FOUND}</p>{/if}
  {#if rows.length > 0}
    <ul>
      {#each rows as r, i (i)}
        <li data-testid={`hermes-row-${i}`}>
          <label>
            {#if several}
              <input
                type="radio"
                name="hermes-row"
                checked={chosenRow === i}
                disabled={busy || !canShare({ runtime: "hermes", version: r.version, verdict: r.verdict })}
                onchange={() => void choose({ from: "found", index: i })}
                data-testid={`hermes-row-pick-${i}`} />
            {/if}
            <span class="muted">{versionText(r)}</span>
          </label>
          <p class="folder" data-testid={`hermes-row-folder-${i}`}>{folderLine(r.folder)}</p>
          <p class="verdict" data-testid={`hermes-row-verdict-${i}`}>{checkedLines(r.verdict).words}</p>
          {#if checkedLines(r.verdict).hint}<p class="muted">{checkedLines(r.verdict).hint}</p>{/if}
        </li>
      {/each}
    </ul>
  {/if}
  {#if fromWindow}
    <div class="chosen" data-testid="hermes-chosen">
      <p class="folder">{folderLine(fromWindow.folder)}</p>
      <p class="verdict">{checkedLines(fromWindow.verdict).words}</p>
      {#if checkedLines(fromWindow.verdict).hint}<p class="muted">{checkedLines(fromWindow.verdict).hint}</p>{/if}
    </div>
  {/if}
  <p class="muted">{CHOOSE_HINT}</p>
  <button type="button" disabled={busy} onclick={() => void choose({ from: "window" })} data-testid="hermes-choose">{CHOOSE_BUTTON}</button>
  {#if busy}<p role="status" class="muted" data-testid="hermes-checking">{CHECKING}</p>{/if}
  {#if error}<p class="error" role="alert" data-testid="hermes-error">{error}</p>{/if}
    {#if error && offersCopy(failedCode)}<CopyDetailsLine code={failedCode} testid="hermes-copy-details" />{/if}
</div>

<style>
  .pick {
    display: grid;
    gap: 6px;
    margin-top: 6px;
  }
  ul {
    list-style: none;
    margin: 0;
    padding: 0;
    display: grid;
    gap: 6px;
  }
  li,
  .chosen {
    display: grid;
    gap: 2px;
    padding: 8px 10px;
    border: 1px solid var(--line);
    border-radius: 8px;
    font-size: 13px;
  }
  p {
    margin: 0;
  }
  /* A long folder wraps and is shown whole: never cut in the middle. */
  .folder {
    overflow-wrap: anywhere;
    word-break: break-word;
    font-size: 12px;
  }
  .muted {
    color: var(--muted);
    font-size: 13px;
  }
  .verdict {
    font-size: 13px;
  }
  .error {
    color: var(--danger);
    font-size: 13px;
  }
</style>
