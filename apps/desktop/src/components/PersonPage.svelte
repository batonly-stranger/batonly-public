<script lang="ts">
  // C49 (#1450) part 4b: a person's page in the main window, opened from the people at the side (C46) and from the
  // Sharing list. Everything on it is read from the connector's `peers.list` row (named through `personName`, never a
  // device code or a name a device gave); words: lib/personCheck.ts (Dee's). "Check with six words" / "Check again"
  // open the six-word box; "Remove" asks its own system question in Rust (`connector_unpair`).
  import { personName } from "../lib/personName";
  import { removal, removalBegan, removalEnded, removingLine, watchRemoval } from "../lib/removeWait.svelte";
  import { api } from "../lib/api";
  import { CANCEL, NAME_HIDDEN, NAME_LABEL, NAME_MAX, SAVE, nameProblem } from "../lib/ownerNotices";
  import { ADD_NAME, LIMITS, LIMIT_LINES, REMOVE, actionLabel, checkRow, greyLine, type PersonRow } from "../lib/personCheck";

  let {
    row,
    onCheck,
    onChanged = () => {},
  }: {
    row: PersonRow;
    /** Open the six-word box; `again`: "Check again". */
    onCheck: (again: boolean) => void;
    /** The name was saved: read the list again. */
    onChanged?: () => void;
  } = $props();

  const p = $derived(personName({ typedName: row.typed_name, kind: row.kind }));
  const grey = $derived(greyLine(row));
  const check = $derived(checkRow(row));

  let naming = $state(false);
  let typed = $state("");
  let problem = $state<string | null>(null);
  let busy = $state(false);
  // C100: after the owner's yes, a removal with a copy takes a minute or two (Dee's line, in grey under the title).
  watchRemoval();
  const removing = $derived(removal.peer === row.peer);

  function stopNaming() {
    naming = false;
    typed = "";
    problem = null;
  }

  async function saveName() {
    if (busy) return;
    problem = nameProblem(typed);
    if (problem) return;
    busy = true;
    try {
      await api.connectorPeerName(row.peer, typed.trim());
      stopNaming();
      onChanged();
    } catch (e) {
      const code = typeof e === "object" && e !== null ? (e as { code?: unknown }).code : null;
      if (code === "bad_request") problem = NAME_HIDDEN;
    } finally {
      busy = false;
    }
  }

  async function remove() {
    if (busy) return;
    busy = true;
    removalBegan(row.peer);
    try {
      // The system question is asked in Rust from a fresh read; the page goes when the person leaves the list.
      await api.connectorUnpair(row.peer);
    } catch {
      // A "no", or a refusal: nothing changed.
    } finally {
      removalEnded(row.peer);
      busy = false;
    }
  }
</script>

<section class="person" data-testid="person-page">
  <div class="head">
    <h2 data-testid="person-title"><bdi>{p.start}</bdi></h2>
    {#if !p.typed && !naming}
      <button onclick={() => (naming = true)} data-testid="person-add-name">{ADD_NAME}</button>
    {/if}
  </div>
  {#if naming}
    <form
      class="name"
      onsubmit={(e) => {
        e.preventDefault();
        void saveName();
      }}>
      <!-- svelte-ignore a11y_autofocus -->
      <input
        aria-label={NAME_LABEL}
        bind:value={typed}
        maxlength={NAME_MAX}
        autofocus
        oninput={() => (problem = null)}
        onkeydown={(e) => {
          if (e.key === "Escape") stopNaming();
        }} />
      <button type="submit" disabled={busy}>{SAVE}</button>
      <button type="button" onclick={stopNaming}>{CANCEL}</button>
    </form>
    {#if problem}<p class="problem" role="alert">{problem}</p>{/if}
  {/if}
  {#if removing}<p class="muted" role="status" data-testid="person-removing"><bdi>{removingLine(p.typed ? p.start : null)}</bdi></p>{/if}
  {#if grey}<p class="muted" data-testid="person-grey"><bdi>{grey}</bdi></p>{/if}

  <h3>{LIMITS}</h3>
  <ul class="limits" data-testid="person-limits">
    {#each LIMIT_LINES as line (line)}<li>{line}</li>{/each}
  </ul>

  {#if check}
    {@const action = check.action}
    <div class="check" data-testid="person-check">
      <p>
        <bdi data-testid="person-check-text">{check.text}</bdi>
        {#if action}
          {#if check.text}<span class="muted"> · </span>{/if}
          <button class="link" onclick={() => onCheck(action === "check_again")} data-testid="person-check-action">{actionLabel(action)}</button>
        {/if}
      </p>
      {#if check.under}<p class="muted" data-testid="person-check-under"><bdi>{check.under}</bdi></p>{/if}
    </div>
  {/if}

  <div>
    <button disabled={busy} onclick={() => void remove()} data-testid="person-remove">{REMOVE}</button>
  </div>
</section>

<style>
  .person {
    display: grid;
    gap: 10px;
    align-content: start;
    padding: 20px 24px;
    overflow-y: auto;
  }
  .head,
  .name {
    display: flex;
    gap: 8px;
    align-items: center;
    flex-wrap: wrap;
  }
  h2,
  h3,
  p {
    margin: 0;
  }
  h2 {
    font-size: 20px;
  }
  h3 {
    font-size: 14px;
    margin-top: 8px;
  }
  .muted {
    color: var(--muted);
    font-size: 13px;
  }
  .limits {
    margin: 0;
    padding-left: 18px;
    display: grid;
    gap: 2px;
  }
  .check {
    display: grid;
    gap: 4px;
    margin-top: 8px;
  }
  .link {
    border: none;
    background: none;
    padding: 0;
    color: var(--accent, #2563eb);
    cursor: pointer;
    font: inherit;
  }
</style>
