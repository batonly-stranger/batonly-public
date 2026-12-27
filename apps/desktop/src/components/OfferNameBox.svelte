<script lang="ts">
  // "Your name" (C44; Dee, 15 Dec): the box behind "Change" and "Add your name" on "What should your agent offer?",
  // one box for both, in the `sharing` window only. The field holds the present name, selected, or is empty. It
  // takes at most 30 characters, and a longer paste is cut at 30 where the owner sees it. "Save" is off while nothing
  // but spaces is in the field; Return then says "Type a name first.". Which names are taken is the connector's rule
  // (`name_ok`), checked in Rust: emoji and every language are taken whole; a name with a direction mark or a control
  // character is not saved. After a save the box closes, with no "saved" screen.
  import { onMount, tick } from "svelte";
  import type { OfferName } from "../lib/api";
  import {
    NAME_BOX_CANCEL,
    NAME_BOX_LABEL,
    NAME_BOX_LINE,
    NAME_BOX_SAVE,
    NAME_BOX_TITLE,
    NAME_EMPTY,
    NAME_HIDDEN,
    NAME_SAVE_FAILED,
    cutName,
    nameBlank,
  } from "../lib/offer";

  let {
    present,
    save,
    onSaved,
    onCancel,
  }: {
    /** The name friends see now, or null ("Add your name"). */
    present: string | null;
    save: (name: string) => Promise<OfferName>;
    onSaved: (saved: OfferName) => void;
    onCancel: () => void;
  } = $props();

  // svelte-ignore state_referenced_locally
  let text = $state(cutName(present ?? ""));
  let busy = $state(false);
  let error = $state<string | null>(null);
  let field: HTMLInputElement | undefined = $state();
  const empty = $derived(nameBlank(text));

  onMount(() => {
    field?.focus();
    field?.select();
  });

  function typed(e: Event) {
    const el = e.currentTarget as HTMLInputElement;
    const cut = cutName(el.value);
    if (cut !== el.value) el.value = cut;
    text = cut;
    error = null;
  }

  // "Save" is off while the field is empty, so Return does not submit: it says why instead.
  function key(e: KeyboardEvent) {
    if (e.key === "Escape" && !busy) {
      e.preventDefault();
      onCancel();
      return;
    }
    if (e.key === "Enter" && empty && !busy) {
      e.preventDefault();
      error = NAME_EMPTY;
    }
  }

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    if (busy) return;
    if (nameBlank(text)) {
      error = NAME_EMPTY;
      return;
    }
    busy = true;
    error = null;
    try {
      onSaved(await save(text.trim()));
    } catch (err) {
      const code = (err as { code?: string } | null)?.code;
      error = code === "name_empty" ? NAME_EMPTY : code === "name_refused" ? NAME_HIDDEN : NAME_SAVE_FAILED;
      busy = false;
      await tick();
      field?.focus();
    }
  }
</script>

<section class="name-box" aria-labelledby="offer-name-title" data-testid="offer-name-box">
  <h2 id="offer-name-title">{NAME_BOX_TITLE}</h2>
  <p>{NAME_BOX_LINE}</p>
  <form onsubmit={submit} novalidate>
    <label for="offer-name-field">{NAME_BOX_LABEL}</label>
    <input
      id="offer-name-field"
      type="text"
      autocomplete="off"
      spellcheck="false"
      bind:this={field}
      value={text}
      oninput={typed}
      onkeydown={key}
      disabled={busy}
      aria-describedby={error ? "offer-name-error" : undefined}
      data-testid="offer-name-field" />
    {#if error}<p id="offer-name-error" class="attention" role="alert" data-testid="offer-name-error">{error}</p>{/if}
    <p class="buttons">
      <button type="submit" class="primary" disabled={empty || busy} data-testid="offer-name-save">{NAME_BOX_SAVE}</button>
      <button type="button" disabled={busy} onclick={onCancel} data-testid="offer-name-cancel">{NAME_BOX_CANCEL}</button>
    </p>
  </form>
</section>

<style>
  .buttons {
    display: flex;
    gap: 8px;
  }
</style>
