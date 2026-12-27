<script lang="ts">
  // #1351: for someone who shares OpenClaw on a Mac, the line about the program a start uses (lib/openclawSaved.ts),
  // from its check now and whether sharing runs now; it goes away by itself when the cause is gone. The check runs in
  // Rust, reads and runs nothing, at most once a minute; before the first answer nothing is shown.
  import { onMount } from "svelte";
  import { api, type ConnectorState, type SavedOpenclawState } from "../lib/api";
  import { openclawLine } from "../lib/openclawSaved";

  let saved = $state<SavedOpenclawState | null>(null);
  let connector = $state<ConnectorState | null>(null);
  let asking = false;
  const line = $derived(openclawLine(saved, connector));

  async function look() {
    if (asking) return;
    asking = true;
    try {
      const [s, c] = await Promise.all([api.shareOpenclawSaved(), api.connectorState().catch(() => null)]);
      if (s) saved = s;
      connector = c;
    } catch {
      // Not known now: the last answer stays.
    } finally {
      asking = false;
    }
  }

  // As the Hermes line: when the window opens, on focus (at most once a minute), and every 10 minutes while visible.
  const FOCUS_EVERY_MS = 60_000;
  const VISIBLE_EVERY_MS = 10 * 60_000;
  let lastLook = 0;

  function lookNow() {
    lastLook = Date.now();
    void look();
  }

  onMount(() => {
    lookNow();
    const onFocus = () => {
      if (Date.now() - lastLook >= FOCUS_EVERY_MS) lookNow();
    };
    window.addEventListener("focus", onFocus);
    const every = window.setInterval(() => {
      if (document.visibilityState === "visible") lookNow();
    }, VISIBLE_EVERY_MS);
    return () => {
      window.removeEventListener("focus", onFocus);
      window.clearInterval(every);
    };
  });
</script>

{#if line}
  <div class="notice" class:refused={line.refused} role="status" data-testid="openclaw-saved-notice">
    <p data-testid="openclaw-saved-line">{line.text}</p>
  </div>
{/if}

<style>
  .notice {
    display: grid;
    gap: 6px;
    padding: 8px 12px;
    border: 1px solid var(--line);
    border-radius: 8px;
    font-size: 13px;
  }
  .notice.refused {
    border-color: var(--danger);
  }
  p {
    margin: 0;
  }
</style>
