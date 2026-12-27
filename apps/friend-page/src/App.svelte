<script lang="ts">
  // The first screen, then the page itself (C67 part two, #1468): the link
  // opens the list of cards on the real owner channel (src/shell.mjs). Every
  // start draws its own screen, the page opened without a link too (C39:
  // `no_link`, Dee's title and sentence), so this first screen stays hidden:
  // a friend coming back (no link in the address after the first open) never
  // sees it flash before the list. It shows only when a start without a link
  // fails; a start with a link that fails leaves the page empty (no words for
  // it yet, C67 note "Still open").
  import { onMount } from "svelte";
  import wasmUrl from "./lib/core/batonly_core.wasm?url";
  import { loadCore } from "./lib/core/core.js";
  import { PAGE_TARGET } from "./lib/target";
  import { deviceKind } from "./engine/kind.mjs";
  import { RelayConnection } from "./relay/connection.mjs";
  import { startPage } from "./shell.mjs";
  import { linkEnding } from "./list/link-endings.mjs";

  const noLink = linkEnding("no_link", null);
  const hasLink = window.location.hash.length > 1;
  let failed = $state(false);

  let host: HTMLElement;

  onMount(() => {
    let stop = () => {};
    let gone = false;
    let core: Promise<object> | null = null;
    startPage({
      root: host,
      win: window,
      pageRelay: PAGE_TARGET.relay,
      fileStore: PAGE_TARGET.fileStore,
      loadCore: () => (core ??= loadCore(fetch(wasmUrl))),
      kind: deviceKind(navigator),
      locks: navigator.locks,
      connect: (o: object) => new RelayConnection(o as ConstructorParameters<typeof RelayConnection>[0]),
    })
      .then((h) => {
        // Unmounted before the start ended: stop at once.
        if (gone) return h.stop();
        stop = h.stop;
      })
      .catch(() => {
        failed = true;
      });
    return () => {
      gone = true;
      stop();
    };
  });
</script>

<main hidden={!failed || hasLink}>
  <h1 class="page-title">{noLink?.title}</h1>
  <p class="page-sentence">{noLink?.text}</p>
</main>
<!-- The list and the table are drawn in the page's frame (#1791): main's margins, as tests/narrow and tests/devices
     draw them; without them "‹ All cards" sat in the screen's corner. -->
<div class="page-frame" bind:this={host}></div>
