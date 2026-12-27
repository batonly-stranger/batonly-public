<script lang="ts">
  // C44 part 3b (#1445): "Show Batonly where it is", the one way to pick an agent by hand, offered only when nothing was
  // found ("My agent", `none`). It is the Hermes folder choice the removed setup dialog had (`ShareHermesPick`, its
  // words unchanged): the system's file window, the choice checked by Rust as a new program before it is run. A choice
  // that passes opens the `sharing` window on "Share your agent", the only place that sets sharing up.
  import { onMount } from "svelte";
  import { SHOW_WHERE } from "../lib/myAgent";
  import ShareHermesPick from "./ShareHermesPick.svelte";

  let { onClose, onChosen }: { onClose: () => void; onChosen: () => void } = $props();

  let dialog: HTMLDialogElement;
  onMount(() => dialog.showModal());
</script>

<dialog bind:this={dialog} onclose={onClose} aria-labelledby="share-where-title" data-testid="share-where">
  <h2 id="share-where-title">{SHOW_WHERE}</h2>
  <ShareHermesPick
    rows={[]}
    onChosen={(c) => {
      if (c.verdict === "reviewed" || c.verdict === "unchecked_allowed") {
        onChosen();
        dialog.close();
      }
    }} />
  <div class="row">
    <button onclick={() => dialog.close()} data-testid="share-where-close">Close</button>
  </div>
</dialog>
