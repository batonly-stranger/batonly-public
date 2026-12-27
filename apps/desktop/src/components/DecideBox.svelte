<script lang="ts">
  // The decision box for one card (C47 part B, #1448), in Dee's layout of 14 Dec as Sam approved it. Every word of
  // the friend's is shown as text only: no markup, no link, nothing pressable in it. The box decides only the card
  // Rust opened it for: its calls name no card (`lib/decideBox.ts`).
  //
  // One scroll area holds everything of the card, in full and one after another: no inner box, no height limit, so
  // nothing can hide below a short preview. A footer that never scrolls holds, in order: the "more below" line while
  // the end of the area has not been on screen, the files the box can't show and the hidden-text sentence, the app's
  // own message, the two buttons (or "Close" once the card is decided or gone), and the grey wait line. "Pass to my agent" stays off until the end of the area has been on screen
  // (scrolling, the keyboard, or a window big enough to show it all); "Decline" is always on.
  import { onMount, tick } from "svelte";
  import { asRefusal, fromWords, kindWords, refusalWords } from "../lib/approval";
  import { extractionNote } from "../lib/extractionFlag";
  import { NO_CARD, TOO_FAST, boxWords, decideApi, endedAtOnce, type CardText, type DecideApi, type Said } from "../lib/decideBox";

  let { api = decideApi, pollMs = 2000 }: { api?: DecideApi; pollMs?: number } = $props();

  let card = $state<CardText | null>(null);
  // What the box says about the last load or press (the connector's words).
  let said = $state<string | null>(null);
  let busy = $state(false);
  // The read on its way, if any: a second read waits for it, then reads again.
  let loading: Promise<void> | null = null;
  // Decided, or no longer waiting: the buttons go.
  let finished = $state(false);
  // Which files' text is open, by index.
  let openFiles = $state<Record<number, boolean>>({});
  // The end of the scroll area has been on screen for this card: Pass may be pressed. It stays so, even scrolled back
  // up, until the card changes.
  let seenEnd = $state(false);
  let scroller = $state<HTMLElement | null>(null);

  /** Whether the bottom of the scroll area is on screen now. */
  function atEnd(el: HTMLElement): boolean {
    return el.scrollTop + el.clientHeight >= el.scrollHeight - 2;
  }
  // "This card changed. Look again." stays until the next press, or until the owner scrolls the changed card to its
  // end (Dee, 14 Dec).
  let clearAtEnd = false;
  function checkEnd() {
    if (!seenEnd && card !== null && scroller !== null && atEnd(scroller)) seenEnd = true;
  }
  function scrolled() {
    checkEnd();
    if (clearAtEnd && seenEnd) {
      clearAtEnd = false;
      said = null;
    }
  }
  function lookAgain() {
    said = boxWords.lookAgain;
    clearAtEnd = true;
  }
  /** A changed card is read again from its start: Pass goes off, and the area goes back to the top. */
  async function fromTheStart() {
    seenEnd = false;
    await tick();
    if (scroller !== null) scroller.scrollTop = 0;
    checkEnd();
  }

  async function load() {
    while (loading !== null) await loading;
    let done = () => {};
    loading = new Promise<void>((r) => (done = r));
    try {
      await read();
    } finally {
      loading = null;
      done();
    }
  }

  async function read() {
    try {
      const c = await api.decideCard();
      // A good read clears what was said about an earlier one, unless the card changed since.
      if (c.changed) lookAgain();
      else if (!clearAtEnd) said = null;
      const first = card === null;
      card = c;
      if (c.changed || first) await fromTheStart();
      else {
        await tick();
        checkEnd();
      }
    } catch (e) {
      const r = asRefusal(e);
      // The box was opened for another card meanwhile: Rust reloads this page with it.
      if (r.code === NO_CARD) return;
      const w = refusalWords(r);
      said = w.text;
      if (w.action === "gone") finished = true;
    }
  }

  onMount(() => {
    void load();
    // While files load, or the first read failed, read the card again: the box hears no events.
    const t = setInterval(() => {
      if ((card === null || !card.ready) && !finished && !busy) void load();
    }, pollMs);
    // A window made bigger, or a layout that settles late, can show the end without any scrolling.
    window.addEventListener("resize", checkEnd);
    const watch = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(() => checkEnd());
    if (scroller !== null) watch?.observe(scroller);
    return () => {
      clearInterval(t);
      window.removeEventListener("resize", checkEnd);
      watch?.disconnect();
    };
  });

  async function press(yes: boolean) {
    if (busy || finished || card === null) return;
    if (yes && !seenEnd) return;
    busy = true;
    // The app's message goes with the next press.
    said = null;
    clearAtEnd = false;
    try {
      const state = await api.decideOpenCard(yes);
      // The box closes on its own (Rust) unless the task ended at once.
      said = endedAtOnce(state, yes, card.name);
      finished = true;
    } catch (e) {
      const r = asRefusal(e);
      // Too soon after the box opened, or a press already on its way: ignored, not a Decline.
      if (r.code === TOO_FAST || r.code === NO_CARD) return;
      const w = refusalWords(r);
      if (w.action === "look_again") {
        // The stale-approval guard: the card changed, so nothing was passed; show the new one from its start.
        // `unread()` cleared the box's reading, so this read takes the new view but says `changed: false`: the box
        // turns Pass off itself.
        await load();
        await fromTheStart();
        lookAgain();
        return;
      }
      if (w.action === "wait") {
        await load();
        // A re-read that found the card changed says so instead.
        if (!clearAtEnd) said = w.text;
        return;
      }
      if (w.action === "gone") finished = true;
      said = w.text;
    } finally {
      busy = false;
    }
  }

  async function toggleFile(i: number) {
    openFiles[i] = !openFiles[i];
    await tick();
    checkEnd();
  }

  const fileName = (name: string) => (name === "" ? boxWords.unnamedFile : name);
  // Who said a part, in the app's own words for the approvals ("Maya wrote", "Your agent wants to…").
  function saidBy(from: Said["from"], name: string | null): string {
    const w = fromWords(from);
    const line = `${w.before}${w.named ? (name ?? "your friend") : ""}${w.after}`;
    return line.charAt(0).toUpperCase() + line.slice(1);
  }
  // From the start, opened or not: hidden text inside a file counts too (Steerer and Dee, 14 Dec).
  const showHidden = $derived(card !== null && (card.hidden || card.hidden_files.length > 0));

  function close() {
    void Promise.resolve()
      .then(() => api.decideClose())
      .catch(() => {});
  }
</script>

<main class="box" data-testid="decide-box">
  <!-- The keyboard can scroll it: it takes focus. -->
  <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
  <div class="scroll" bind:this={scroller} onscroll={scrolled} tabindex="0" data-testid="decide-scroll">
    {#if card}
      <p class="from" data-testid="decide-from"><bdi>{boxWords.from(card.name)}</bdi></p>
      <h1 data-testid="decide-card"><bdi>{card.card ?? boxWords.noSkill}</bdi></h1>
      {#if kindWords(card.kind).note}<p class="note" data-testid="decide-kind">{kindWords(card.kind).note}</p>{/if}
      {#if extractionNote(card.extraction)}<p class="note" role="note" data-testid="decide-extraction">{extractionNote(card.extraction)}</p>{/if}
      {#each card.earlier as e, i (i)}
        <p class="by" data-testid="decide-earlier-by">{saidBy(e.from, card.name)}</p>
        <p class="text" data-testid="decide-earlier"><bdi>{e.text}</bdi></p>
      {/each}
      {#if card.wrote !== "" || (card.asks.length === 0 && card.earlier.length === 0)}
        <p class="text" data-testid="decide-wrote"><bdi>{card.wrote}</bdi></p>
      {/if}
      {#each card.asks as e, i (i)}
        <p class="by" data-testid="decide-asks-by">{saidBy(e.from, card.name)}</p>
        <p class="text" data-testid="decide-asks"><bdi>{e.text}</bdi></p>
      {/each}
      {#each card.files as f, i (i)}
        {@const name = fileName(f.name)}
        <p class="file" data-testid="decide-file">
          {boxWords.addedFile}{#if f.text !== null}<button
              type="button"
              class="link"
              aria-expanded={openFiles[i] === true}
              aria-label={openFiles[i] ? boxWords.fileHide(f.name) : boxWords.fileShow(f.name)}
              data-testid="decide-file-toggle"
              onclick={() => void toggleFile(i)}><bdi>{name}</bdi></button
            >{:else}<bdi>{name}</bdi>{/if}
        </p>
        {#if f.text !== null && openFiles[i]}
          <p class="text" data-testid="decide-file-text"><bdi>{f.text}</bdi></p>
        {/if}
      {/each}
    {/if}
  </div>
  <footer data-testid="decide-footer">
    <!-- Dee's order: (a) more below, (b) the hidden-text sentence, the app's own message, the buttons, the wait line. -->
    {#if card && !finished && !seenEnd}<p class="grey" role="status" data-testid="decide-more">{boxWords.moreBelow}</p>{/if}
    {#if card && !finished && showHidden}
      <p class="hidden" role="note" data-testid="decide-hidden">
        {#if card.cant_show.length > 0}<span data-testid="decide-cant-show"
            ><bdi>{boxWords.cantShow(card.cant_show.map(fileName))}</bdi></span
          >{/if}<bdi>{boxWords.hidden(card)}</bdi>
      </p>
    {/if}
    {#if said}<p class="said" role="status" data-testid="decide-said"><bdi>{said}</bdi></p>{/if}
    {#if finished && said}
      <div class="buttons">
        <button type="button" class="primary" onclick={close} disabled={busy} data-testid="decide-close">{boxWords.close}</button>
      </div>
    {/if}
    {#if card && !finished}
      <div class="buttons">
        <button type="button" onclick={() => void press(false)} disabled={busy} data-testid="decide-decline">{boxWords.decline}</button>
        <button
          type="button"
          class="primary"
          onclick={() => void press(true)}
          disabled={busy || !card.ready || !seenEnd}
          aria-label={seenEnd ? undefined : boxWords.passReadFirst}
          data-testid="decide-pass">{boxWords.pass}</button>
      </div>
      {#if card.left_ms !== null}<p class="grey" data-testid="decide-grey">{boxWords.backWithin(card.name, card.left_ms)}</p>{/if}
    {/if}
  </footer>
</main>

<style>
  .box {
    display: flex;
    flex-direction: column;
    height: 100vh;
    box-sizing: border-box;
    padding: 16px;
    gap: 12px;
  }
  /* The one scroll area: everything of the card, in full. The footer below never scrolls, so the buttons never move. */
  .scroll {
    flex: 1;
    min-height: 0;
    overflow: auto;
  }
  .from {
    margin: 0;
    color: var(--muted);
  }
  h1 {
    font-size: 1.1rem;
    margin: 4px 0 12px;
  }
  /* The friend's text and a file's text: plain, at full length, no box of its own. */
  .text {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    margin: 0 0 10px;
  }
  .file {
    margin: 10px 0 6px;
  }
  .note,
  .by {
    margin: 10px 0 6px;
    color: var(--muted);
  }
  .link {
    background: none;
    border: none;
    padding: 0;
    color: var(--accent);
    text-decoration: underline;
    cursor: pointer;
    font: inherit;
  }
  footer p {
    margin: 0 0 8px;
  }
  .hidden {
    color: var(--attention);
  }
  /* The app's own message: body text, never grey, never in place of (a) or (b). */
  .said {
    color: var(--text);
  }
  .buttons {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
  .grey {
    color: var(--muted);
    font-size: 0.85rem;
  }
</style>
