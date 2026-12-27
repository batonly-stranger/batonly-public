<script lang="ts">
  import { api } from "../lib/api";
  import { kept, TEAMS_CARD_DISMISSED, type Kept } from "../lib/kept";
  import { TEAMS_BODY, TEAMS_LINK, TEAMS_NOT_NOW, TEAMS_TITLE, teamsCardWanted } from "../lib/teamsCard";
  import { asIpcError } from "../lib/billing";
  import type { PeerView } from "../lib/types";

  // #630 (U-9): a quiet line under the Peers header, never a dialog and never in the way. It shows when the trigger
  // holds (lib/teamsCard.ts) and it was not dismissed; "Not now" and opening the link both dismiss it for good. The
  // flag is kept on this computer only (lib/kept.ts), never sent to the relay or the connector. The count behind the
  // trigger is paired people, not active grants, until the app has grants-issued data.
  // It waits for the kept values: a window that opens the Peers screen before they arrive must not show a card the user
  // already dismissed.
  let { peers, store = kept }: { peers: Pick<PeerView, "status" | "own_device">[]; store?: Kept } = $props();

  // The store is fixed for the component's life (a prop only so a test can hand in its own).
  // svelte-ignore state_referenced_locally
  let dismissed = $state(store.getItem(TEAMS_CARD_DISMISSED) === "1");
  // One wait, once per mount: `loadKept` runs once per window, and the Peers dialog mounts this card each time it opens.
  // If the kept values never answer, the card stays hidden (the safe side).
  let ready = $state(false);
  $effect(() => {
    let live = true;
    void store.whenLoaded().then(() => {
      if (!live) return;
      dismissed = dismissed || store.getItem(TEAMS_CARD_DISMISSED) === "1";
      ready = true;
    });
    return () => {
      live = false;
    };
  });
  let linkError = $state<string | null>(null);
  let opening = false;

  function dismiss() {
    dismissed = true;
    store.setItem(TEAMS_CARD_DISMISSED, "1");
    // Sent now: the dialog may close, or the app, before the delay passes.
    store.flush();
  }

  async function seeTeams() {
    if (opening) return;
    opening = true;
    linkError = null;
    try {
      await api.openTeamsPage();
      dismiss();
    } catch (e) {
      const url = asIpcError(e).params.url;
      linkError = `Couldn't open your browser. Open ${typeof url === "string" ? url : "batonly.ai/teams"} yourself.`;
    } finally {
      opening = false;
    }
  }
</script>

{#if ready && teamsCardWanted(peers) && !dismissed}
  <p class="teams" role="status" data-testid="teams-card">
    <strong>{TEAMS_TITLE}</strong>
    <span>{TEAMS_BODY}</span>
    <button type="button" class="link" onclick={seeTeams} data-testid="teams-link">{TEAMS_LINK}</button>
    <button type="button" onclick={dismiss} data-testid="teams-not-now">{TEAMS_NOT_NOW}</button>
  </p>
  {#if linkError}<p class="muted" role="alert" data-testid="teams-link-error">{linkError}</p>{/if}
{/if}

<style>
  .teams {
    display: flex;
    flex-wrap: wrap;
    gap: 6px 10px;
    align-items: baseline;
    margin: 0;
    padding: 8px 10px;
    border-radius: 8px;
    background: var(--chip);
    font-size: 13px;
  }
  .muted {
    margin: 0;
    color: var(--muted);
    font-size: 13px;
  }
  .link {
    padding: 0;
    border: 0;
    background: none;
    color: inherit;
    font: inherit;
    text-decoration: underline;
    cursor: pointer;
  }
</style>
