<script lang="ts">
  // #1342: for someone who already shares Hermes, the line about the program a start USES (the one chosen, else the one
  // the sharing part finds), derived from its check now and whether sharing runs now (lib/hermesPick.ts `savedLine`);
  // it goes away by itself when the cause is gone. The check runs in Rust, at most once a minute and never two at once;
  // while it runs the last answer stays, and before the first answer nothing is shown.
  import { onMount } from "svelte";
  import { offersCopy } from "../lib/failureWords";
  import CopyDetailsLine from "./CopyDetailsLine.svelte";
  import { api, type ConnectorState, type HermesChecked, type SavedHermesState } from "../lib/api";
  import { CHOOSE_BUTTON, checkedLines, chooseErrorText, folderLine, savedLine, savedText } from "../lib/hermesPick";
  import { canShareFromHere } from "../lib/shareFlow";

  // The relay backend's window (App shows this only there); the way on is named as this app names it.
  let { backend }: { backend: string | undefined } = $props();
  const turnOn = $derived(canShareFromHere(navigator.userAgent, backend));

  let saved = $state<SavedHermesState | null>(null);
  let connector = $state<ConnectorState | null>(null);
  let asking = false;
  let busy = $state(false);
  let said = $state<string | null>(null);
  // C51: the code behind the sentence, for "Copy details" where it says to copy them.
  let failedCode = $state("");
  // The answer to the person's last choice here (a program that can't be shared): shown until the next choice.
  let refusedChoice = $state<HermesChecked | null>(null);
  const refusedLines = $derived(refusedChoice ? checkedLines(refusedChoice.verdict) : null);

  const line = $derived(saved?.hermes ? savedLine(saved.program, connector, turnOn) : null);

  async function look() {
    if (asking) return;
    asking = true;
    try {
      const [s, c] = await Promise.all([api.shareHermesSaved(), api.connectorState().catch(() => null)]);
      if (s !== null) saved = s;
      connector = c;
    } catch {
      // Not known now: the last answer stays.
    } finally {
      asking = false;
    }
  }

  async function choose() {
    if (busy) return;
    busy = true;
    said = null;
    failedCode = "";
    refusedChoice = null;
    try {
      const r = await api.shareHermesSet({ from: "window" });
      if (r === null || r.cancelled) return;
      if (r.saved === null) refusedChoice = r.checked;
      else said = savedText(r, turnOn);
    } catch (e) {
      const code = typeof e === "object" && e !== null && "code" in e && typeof e.code === "string" ? e.code : "";
      said = chooseErrorText(code);
      failedCode = code;
    } finally {
      busy = false;
      void look();
    }
  }

  // When to ask (#1342): when the window opens, when it gets the focus (at most once a minute), and otherwise every 10
  // minutes while it is visible. Each look in Rust runs the trust check only (it reads, it runs nothing); the program
  // itself runs only when its version is not kept.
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
  <div class="notice" class:refused={line.refused} role="status" data-testid="hermes-saved-notice">
    <p data-testid="hermes-saved-line">{line.text}</p>
    {#if line.choose}<button type="button" disabled={busy} onclick={() => void choose()} data-testid="hermes-saved-choose">{CHOOSE_BUTTON}</button>{/if}
    {#if refusedChoice && refusedLines}
      <p data-testid="hermes-saved-refused-folder">{folderLine(refusedChoice.folder)}</p>
      <p data-testid="hermes-saved-refused">{refusedLines.words}</p>
      {#if refusedLines.hint}<p class="muted">{refusedLines.hint}</p>{/if}
    {/if}
    {#if said}<p class="muted" data-testid="hermes-saved-said">{said}</p>{/if}
    {#if said && offersCopy(failedCode)}<CopyDetailsLine code={failedCode} testid="hermes-saved-copy-details" />{/if}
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
    overflow-wrap: anywhere;
  }
  .muted {
    color: var(--muted);
  }
</style>
