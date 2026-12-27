<script lang="ts">
  // Opening a card (C45, #1446; Dee's redrawn picture 5, right), in the `sharing` window only, from the name of a
  // skill switched on. The sentence with gaps, one box per part (fixed words, or a gap's hint), saved when the owner
  // leaves a box; "Friends can add a file", the card's one switch; and the card as a friend's list shows it. The
  // lookup switch is not here: it is one switch for the whole agent, on "What should your agent offer?" (C44). The
  // card's name and sentence are the owner's own, shown as text only; every other word is Dee's (`lib/offer.ts`).
  import { onMount, untrack } from "svelte";
  import type { OfferSwitch, OfferView, SentencePart } from "../lib/api";
  import {
    CARD_BACK,
    CARD_DRAFTED,
    CARD_FILES,
    CARD_FILES_FAILED,
    CARD_FILES_LINE,
    CARD_GAP_LABEL,
    CARD_NOT_OPENED,
    CARD_PREVIEW,
    CARD_SEES,
    CARD_WORDS_LABEL,
    TRY_AGAIN,
    sentenceLine,
  } from "../lib/offer";

  let {
    skill,
    view,
    read,
    change,
    saveSentence,
    onView,
    onBack,
  }: {
    /** The skill whose card this is. */
    skill: string;
    /** The screen as last read; null when it could not be read. */
    view: OfferView | null;
    read: () => Promise<OfferView>;
    change: (c: OfferSwitch) => Promise<OfferView>;
    saveSentence: (skill: string, sentence: SentencePart[]) => Promise<OfferView>;
    /** The connector answered with the screen as it is now. */
    onView: (v: OfferView) => void;
    onBack: () => void;
  } = $props();

  const card = $derived(view?.skills.find((s) => s.name === skill && s.on)?.card ?? null);

  // The boxes: what the owner typed. They take the card's sentence as the connector has it only while they hold no
  // change of the owner's that is not saved yet (and no line says one was not saved), so a save that comes back or a
  // fresh read never wipes what is being typed.
  let parts = $state<SentencePart[]>([]);
  // The sentence (as JSON) the boxes last took from the connector.
  let synced = $state("");
  let sentenceError = $state<{ text: string; retry: boolean } | null>(null);
  let filesError = $state(false);
  // One save or switch at a time; a box left while one runs is saved after it.
  let busy = $state(false);
  let again = false;
  let unreadable = $state(false);
  let title: HTMLElement | undefined = $state();
  let back: HTMLElement | undefined = $state();

  const copy = (s: SentencePart[]): SentencePart[] => s.map((p) => ({ ...p }));
  const json = (s: SentencePart[]) => JSON.stringify(s);

  $effect(() => {
    const from = card ? json(card.sentence) : "";
    untrack(() => {
      if (from === synced || sentenceError !== null) return;
      if (synced === "" || json(parts) === synced) parts = card ? copy(card.sentence) : [];
      synced = from;
    });
  });

  // The card's name, or the back link when the card couldn't be read.
  onMount(() => (title ?? back)?.focus());

  async function save() {
    if (busy) {
      again = true;
      return;
    }
    const typed: SentencePart[] = $state.snapshot(parts);
    if (json(typed) === synced) {
      sentenceError = null;
      return;
    }
    busy = true;
    try {
      const v = await saveSentence(skill, typed);
      sentenceError = null;
      const saved = v.skills.find((s) => s.name === skill && s.on)?.card?.sentence ?? null;
      // The boxes take the saved sentence (a box of fixed words left empty is gone) only if nothing was typed since.
      if (saved && json(parts) === json(typed)) parts = copy(saved);
      if (saved) synced = json(saved);
      onView(v);
    } catch (e) {
      sentenceError = sentenceLine((e as { code?: string } | null)?.code);
      // Not a cause of the sentence: the card may have gone (switched off elsewhere), so read it again; what was
      // typed stays in the boxes either way.
      if (sentenceError.retry) await reload();
    } finally {
      busy = false;
    }
    await saveLeftBox();
  }

  // A box left while another save or the file switch ran is saved now.
  async function saveLeftBox() {
    if (again) {
      again = false;
      await save();
    }
  }

  async function reload() {
    try {
      onView(await read());
      unreadable = false;
    } catch {
      unreadable = true;
    }
  }

  async function flipFiles(box: HTMLInputElement) {
    if (busy || !card) {
      box.checked = !box.checked;
      return;
    }
    const was = card.files;
    busy = true;
    try {
      const v = await change({ what: "card_files", skill, on: box.checked });
      filesError = false;
      onView(v);
      box.checked = v.skills.find((s) => s.name === skill)?.card?.files ?? was;
    } catch {
      // The switch goes back to where it was, and the owner presses it again (Dee). Where it was is read again when
      // it can be: the switch may have gone through and only the read after it failed.
      filesError = true;
      try {
        const v = await read();
        onView(v);
        box.checked = v.skills.find((s) => s.name === skill)?.card?.files ?? was;
      } catch {
        box.checked = was;
      }
    } finally {
      busy = false;
    }
    await saveLeftBox();
  }

  const boxSize = (text: string) => Math.max(4, [...text].length + 1);
</script>

<section class="offer-card" aria-labelledby="offer-card-title" data-testid="offer-card">
  <button class="link" bind:this={back} onclick={onBack} data-testid="offer-card-back">{CARD_BACK}</button>
  {#if card && !unreadable}
    <h2 id="offer-card-title" tabindex="-1" bind:this={title} data-testid="offer-card-title"><bdi>{card.name}</bdi></h2>
    <p class="sentence" data-testid="offer-card-sentence">
      {#each parts as p, i (i)}
        {#if "gap" in p}
          <input
            class="gap"
            type="text"
            aria-label={CARD_GAP_LABEL}
            size={boxSize(p.gap)}
            bind:value={p.gap}
            onchange={() => void save()}
            data-testid="offer-card-gap" />
        {:else}
          <input
            class="words"
            type="text"
            aria-label={CARD_WORDS_LABEL}
            size={boxSize(p.text)}
            bind:value={p.text}
            onchange={() => void save()}
            data-testid="offer-card-words" />
        {/if}
      {/each}
    </p>
    {#if sentenceError}
      <p class="attention" role="alert" data-testid="offer-card-sentence-failed">
        {sentenceError.text}
        {#if sentenceError.retry}
          <button class="link" disabled={busy} onclick={() => void save()} data-testid="offer-card-sentence-retry">{TRY_AGAIN}</button>
        {/if}
      </p>
    {/if}
    {#if card.drafted}<p class="muted" data-testid="offer-card-drafted">{CARD_DRAFTED}</p>{/if}
    <div class="row">
      <span id="offer-card-files">{CARD_FILES}</span>
      <input
        type="checkbox"
        role="switch"
        aria-labelledby="offer-card-files"
        aria-describedby="offer-card-files-line"
        checked={card.files}
        disabled={busy}
        onchange={(e) => void flipFiles(e.currentTarget)}
        data-testid="offer-card-files" />
    </div>
    <p class="line muted" id="offer-card-files-line" data-testid="offer-card-files-line">{CARD_FILES_LINE}</p>
    {#if filesError}<p class="attention" role="alert" data-testid="offer-card-files-failed">{CARD_FILES_FAILED}</p>{/if}
    <h3 data-testid="offer-card-preview-title">{CARD_PREVIEW}</h3>
    <!-- The card as a friend's list shows it: its name on a row like the friend's button, which can't be pressed. -->
    <div class="preview" data-testid="offer-card-preview"><bdi>{card.name}</bdi></div>
    <p data-testid="offer-card-sees">{CARD_SEES}</p>
  {:else}
    <p class="attention" role="alert" data-testid="offer-card-unopened">
      {CARD_NOT_OPENED}
      <button class="link" onclick={() => void reload()} data-testid="offer-card-retry">{TRY_AGAIN}</button>
    </p>
  {/if}
</section>

<style>
  .row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
  }
  .line {
    margin: 2px 0 8px;
  }
  .sentence {
    line-height: 2;
    overflow-wrap: anywhere;
  }
  .sentence input {
    font: inherit;
    max-width: 100%;
  }
  .sentence .words {
    border: none;
    border-bottom: 1px solid currentColor;
    background: none;
  }
  .sentence .gap {
    border: 1px dashed currentColor;
    border-radius: 4px;
  }
  .preview {
    border: 1px solid currentColor;
    padding: 0.75rem 1rem;
    overflow-wrap: anywhere;
  }
  .link {
    background: none;
    border: none;
    padding: 0;
    text-decoration: underline;
    cursor: pointer;
  }
</style>
