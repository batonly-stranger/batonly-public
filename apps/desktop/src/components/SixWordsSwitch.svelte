<script lang="ts">
  // "Always check new people with six words" (C15, #1416; N10 § 2.3). Off unless the owner turns it on. On narrows who
  // gets in, so any window turns it on with one press and no question. Off widens it again, so only the `sharing` window
  // turns it off: pressed in `main` while on, the switch asks Rust to open `sharing` at the switch and changes nothing
  // itself (`main` reads it again when it gets the focus back). A switch that cannot be read is not shown.
  import { onMount } from "svelte";
  import { api } from "../lib/api";
  import { SIX_WORDS_DESCRIPTION, SIX_WORDS_SWITCH, failedPressLine } from "../lib/sixWords";

  let { inSharing = false }: { inSharing?: boolean } = $props();
  // The description's own id: Settings and the `sharing` window each have a switch (tests mount both in one page).
  const uid = $props.id();
  const descriptionId = `six-words-description-${uid}`;

  let on = $state<boolean | null>(null);
  let busy = $state(false);
  // What a press that failed wanted, until the next press: the line under the switch agrees with what it reads.
  let failedWant = $state<boolean | null>(null);
  const failedLine = $derived(failedWant === null ? null : failedPressLine(failedWant, on));

  const read = () => (inSharing ? api.sharingSixWords() : api.sixWordsState());

  async function look() {
    try {
      on = (await read()).on;
    } catch {
      // Not shown until it can be read.
    }
  }

  async function press(input: HTMLInputElement) {
    if (busy || on === null) {
      input.checked = on === true;
      return;
    }
    busy = true;
    failedWant = null;
    const want = input.checked;
    // The box follows the switch's state, never the press, until the connector says.
    input.checked = on;
    try {
      if (inSharing) {
        on = (await api.sharingSixWordsSet(want)).on;
      } else if (want) {
        on = (await api.sixWordsOn()).on;
      } else {
        // Off only in `sharing` (N10): open it at the switch.
        await api.sharingOpen("six_words");
      }
    } catch {
      await look();
      failedWant = want;
    } finally {
      busy = false;
      input.checked = on === true;
    }
  }

  onMount(() => {
    void look();
    if (inSharing) return;
    const again = () => void look();
    window.addEventListener("focus", again);
    return () => window.removeEventListener("focus", again);
  });
</script>

{#if on !== null}
  <p class="row">
    <label class="switch">
      <input
        type="checkbox"
        checked={on}
        disabled={busy}
        onchange={(e) => void press(e.currentTarget as HTMLInputElement)}
        aria-describedby={descriptionId}
        data-testid="six-words-switch" />
      <span>{SIX_WORDS_SWITCH}</span>
    </label>
  </p>
  <p class="muted" id={descriptionId} data-testid="six-words-description">{SIX_WORDS_DESCRIPTION}</p>
  {#if failedLine !== null}<p class="attention" role="alert" data-testid="six-words-error">{failedLine}</p>{/if}
{/if}

<style>
  .switch {
    display: flex;
    gap: 8px;
    align-items: center;
  }
</style>
