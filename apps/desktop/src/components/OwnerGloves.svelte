<script lang="ts">
  // The three small gloves on a card "In your hand" (C46, Dee 15 Dec): the friend's, the owner's and the agent's,
  // left to right, a small ">" between them, each name under its glove. The card is in the middle one (the owner's
  // hand) and that name is bold; the other two are open and empty. The same glove as on the friend's page
  // (`mountGlove`, in its three hand colours, the only colour on the row). A picture, not a control: nothing in it
  // can be pressed, and screen readers skip it ("Waiting for you" says the same in words).
  import { mountGlove } from "../../../friend-page/src/glove/glove-view.mjs";
  import "../../../friend-page/src/glove/glove.css";
  import { YOU, YOUR_AGENT } from "../lib/ownerCards";

  let { friend }: { friend: string } = $props();

  const hands = [
    { side: "friend", held: false },
    { side: "owner", held: true },
    { side: "agent", held: false },
  ] as const;
  let slots: HTMLElement[] = $state([]);

  $effect(() => {
    const mounted = hands.flatMap((h, i) => {
      const slot = slots[i];
      if (!slot) return [];
      const g = mountGlove(slot, { side: h.side, small: true, held: h.held });
      if (h.held) {
        // The card, between the palm and the thumb.
        const card = slot.ownerDocument.createElement("div");
        card.setAttribute("class", "held-card");
        g.element.insertBefore(card, g.element.children[1] ?? null);
      }
      return g;
    });
    return () => mounted.forEach((g) => g.destroy());
  });

  const names = $derived([friend, YOU, YOUR_AGENT]);
</script>

<div class="gloves" aria-hidden="true" data-testid="owner-gloves">
  {#each hands as h, i (h.side)}
    {#if i > 0}<span class="between">&gt;</span>{/if}
    <span class="hand">
      <span class="glove-slot" bind:this={slots[i]}></span>
      <span class="who" class:held={h.held}>{names[i]}</span>
    </span>
  {/each}
</div>

<style>
  .gloves {
    display: flex;
    align-items: flex-start;
    gap: 6px;
    pointer-events: none;
    user-select: none;
  }
  .hand {
    display: grid;
    justify-items: center;
    gap: 2px;
    min-width: 48px;
  }
  .glove-slot {
    display: inline-block;
    width: 36px;
    height: 36px;
  }
  /* The friend's page puts its own tag on a glove; here the name stands under it. */
  .glove-slot :global(.glove-tag) {
    display: none;
  }
  .glove-slot :global(.held-card) {
    position: absolute;
    left: 30%;
    top: 22%;
    width: 40%;
    height: 50%;
    border-radius: 3px;
    background: #fff;
    box-shadow: 0 0 0 1px rgba(0, 0, 0, 0.25);
    transform: rotate(-3deg);
  }
  .between {
    color: var(--muted);
    font-size: 11px;
    padding-top: 10px;
  }
  .who {
    font-size: 11px;
    color: var(--muted);
    max-width: 90px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .who.held {
    font-weight: 650;
    color: var(--text);
  }
</style>
