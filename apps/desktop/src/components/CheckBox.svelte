<script lang="ts">
  // C49 (#1450) part 4b: the owner's six-word box. Opened by "Check with six words" or "Check again" (the person's page,
  // a paused notice), it starts a check with the person and follows it through `reverify.view`, read again on
  // `connector-reverify-updated`. "Yes, the same" asks again in a system dialog built in Rust from the connector's own
  // state (`connector_reverify_yes`); "No, different" and "Cancel" ask nothing. Words: lib/personCheck.ts (Dee's).
  // Closing the box ends nothing: a check left open times out and changes no one.
  import { onDestroy, onMount } from "svelte";
  import { api, type ConnectorReverifyCheck } from "../lib/api";
  import { personName } from "../lib/personName";
  import { sixWordsRefusal } from "../lib/format";
  import { CANCEL, CHECK_AGAIN, CLOSE, NOT_NOW, NO_DIFFERENT, YES_SAME, boxTitle, boxView, type PersonRow } from "../lib/personCheck";

  let {
    row,
    again: againAtOpen = false,
    onClose,
  }: {
    /** The person, as `peers.list` gave it when the box opened. */
    row: PersonRow;
    /** Opened by "Check again". */
    again?: boolean;
    onClose: () => void;
  } = $props();

  // svelte-ignore state_referenced_locally
  const device = row.peer;
  // svelte-ignore state_referenced_locally
  const p = personName({ typedName: row.typed_name, kind: row.kind });
  // svelte-ignore state_referenced_locally
  let again = $state(againAtOpen);
  // svelte-ignore state_referenced_locally
  let wasPaused = $state(!!row.paused);
  // C40: a friend who came in by a link answers on your agent's page ("Check now"), not in the app.
  // svelte-ignore state_referenced_locally
  const byLink = row.joined_by_link === true;
  let check = $state<ConnectorReverifyCheck | null>(null);
  /**
   * The check this box follows: the session `reverify.start` answered with, or the running one it found. Until it is
   * known, any check but `old` (the one shown or found before this box's own start) is taken as this one: an earlier
   * check's end is never shown as this one's.
   */
  let following: string | null = null;
  let old: string | null = null;
  /** While a start sorts out `old` and `following`, events read nothing: the start reads when it knows them. */
  let starting = false;
  let startFailed = $state(false);
  let busy = $state(false);
  // C49 part 5 (Dee): why the system box after "Yes, the same" decided nothing (Cancel, a yes too soon, left open
  // too long), said while the words are still on screen. No refusal of the box is silent.
  let refused = $state<string | null>(null);
  let gone = false;
  let unlisten: (() => void) | null = null;
  let dialog: HTMLDialogElement;

  const shown = $derived(startFailed ? { lines: [NOT_NOW], words: null, buttons: ["again", "close"] as const, closes: false } : boxView(check, p, again, wasPaused, byLink));

  $effect(() => {
    if (shown.closes) onClose();
  });

  // Reads can overlap (the start, events, an answer): only the newest one writes.
  let latest = 0;
  async function read() {
    if (starting) return;
    const mine = ++latest;
    try {
      const v = await api.connectorReverifyView(device);
      if (mine !== latest || gone) return;
      const c = v.check;
      // Another check, or one no longer at its words: the Cancel line was about the one before.
      if (!c || c.session !== check?.session || c.stage !== check?.stage) refused = null;
      if (following !== null) check = c && c.session === following ? c : check;
      else check = c && c.session !== old ? c : null;
    } catch {
      // Not read now: what is shown stays until the next event.
    }
  }

  async function start() {
    startFailed = false;
    busy = true;
    starting = true;
    // What is on screen now is never this start's check, whatever the read below gives.
    old = check?.session ?? null;
    following = null;
    check = null;
    ++latest;
    try {
      const v = await api.connectorReverifyView(device).catch(() => null);
      if (gone) return;
      const c = v?.check ?? null;
      // A check of ours still running is followed, not started again.
      if (c && c.side === "initiator" && c.stage !== "done" && c.session !== old) {
        following = c.session;
        starting = false;
        await read();
        return;
      }
      if (c) old = c.session;
      const r = await api.connectorReverifyStart(device);
      if (gone) return;
      const s = (r as { view?: { session?: unknown } } | null)?.view?.session;
      if (typeof s === "string" && s !== "") following = s;
      starting = false;
      await read();
    } catch {
      if (!gone) startFailed = true;
    } finally {
      starting = false;
      busy = false;
    }
  }

  async function press(b: string) {
    if (b === "close") return onClose();
    if (b === "again") {
      again = true;
      // On the owner's computer (the initiator) only a "no", on either side, pauses the person; a failed or cut-off
      // check pauses only on the friend's (core reverify.rs: incomplete and failed act on the responder's session).
      wasPaused = wasPaused || check?.outcome === "mismatch";
      return void start();
    }
    const session = check?.session;
    if (!session || busy) return;
    busy = true;
    refused = null;
    try {
      if (b === "cancel") await api.connectorReverifyCancel(device, session);
      else if (b === "no") await api.connectorReverifyNo(device, session);
      else if (b === "yes") await api.connectorReverifyYes(device, session);
    } catch (e) {
      // A "no" in the system dialog, or a refusal: nothing changed; the check as it stands is read again.
      const code = (e as { code?: unknown } | null)?.code;
      refused = b === "yes" && typeof code === "string" ? sixWordsRefusal(code) : null;
    } finally {
      busy = false;
    }
    await read();
  }

  const label: Record<string, string> = { cancel: CANCEL, yes: YES_SAME, no: NO_DIFFERENT, again: CHECK_AGAIN, close: CLOSE };

  onMount(() => {
    dialog.showModal();
    void api
      .onConnectorReverify(() => void read())
      .then((u) => {
        if (gone) u();
        else unlisten = u;
      })
      .catch(() => {});
    void start();
  });
  onDestroy(() => {
    gone = true;
    unlisten?.();
  });
</script>

<dialog bind:this={dialog} onclose={onClose} aria-labelledby="check-title" data-testid="check-box">
  <div class="body">
    <h2 id="check-title"><bdi>{boxTitle(p)}</bdi></h2>
    {#each shown.lines as line, i (i)}<p data-testid="check-line"><bdi>{line}</bdi></p>{/each}
    {#if shown.words}
      <ol class="words" data-testid="check-words">
        {#each shown.words as w, i (i)}<li>{w}</li>{/each}
      </ol>
      {#if refused}<p role="status" data-testid="check-refused">{refused}</p>{/if}
    {/if}
    <div class="row-end">
      {#each shown.buttons as b (b)}
        <button class:primary={b === "yes" || b === "again"} disabled={busy && b !== "close"} onclick={() => void press(b)} data-testid={`check-${b}`}>{label[b]}</button>
      {/each}
    </div>
  </div>
</dialog>

<style>
  dialog {
    width: min(480px, 92vw);
    padding: 0;
    border: 1px solid var(--line);
    border-radius: 14px;
    background: var(--bg);
    color: var(--text);
    box-shadow: 0 24px 60px rgb(0 0 0 / 0.25);
  }
  dialog::backdrop {
    background: rgb(15 23 42 / 0.35);
  }
  .body {
    display: grid;
    gap: 12px;
    padding: 20px 22px;
  }
  h2,
  p {
    margin: 0;
  }
  h2 {
    font-size: 18px;
  }
  .words {
    margin: 0;
    padding-left: 24px;
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 4px 16px;
    font-size: 16px;
    font-weight: 600;
  }
  .row-end {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
</style>
