<script lang="ts">
  // C49 (#1450) part 3: the owner's notices in the main window, read from the connector (`notices.list`), which keeps
  // them while the app is closed and builds each from its own state. Words: lib/ownerNotices.ts. Read again on
  // `connector-notices-updated`; a notice goes when the connector says its cause did, or when the owner closes it.
  import { onMount } from "svelte";
  import { api } from "../lib/api";
  import FailureBox from "./FailureBox.svelte";
  import { openFailure } from "../lib/sharingOpenFailure";
  import type { Failure } from "../lib/failure";
  import {
    ADD_NAME,
    CANCEL,
    CHECK_AGAIN,
    CHECK_WITH_SIX_WORDS,
    CLOSE,
    NAME_HIDDEN,
    NAME_LABEL,
    NAME_MAX,
    REMOVE,
    SAVE,
    nameProblem,
    readNotices,
    type NoticeView,
  } from "../lib/ownerNotices";
  import { ADD_AI_KEY, CHECK_AGAIN as CHECK_SPACE_AGAIN } from "../lib/oneFriend";

  let {
    onCheck = () => {},
    browser = [],
  }: {
    /** C49 part 4b: a paused notice's "Check again" / "Check with six words" opens the six-word box at once. */
    onCheck?: (peer: string, again: boolean) => void;
    /**
     * C49 part 4c: the devices that joined in a browser and are offered no check there (`noCheckInBrowser`: `joined_by_link` without C40's `browser_check`; the beta). `null`
     * while the people list has not been read: no notice offers a six-word check then, since it may be a browser's.
     */
    browser?: readonly string[] | null;
  } = $props();

  /** `notices.list` as last read; the words follow it and `browser`. */
  let read = $state<unknown>(null);
  /** Closed here, until the next read (the connector's list then leaves them out, or the close failed). */
  let closed = $state<string[]>([]);
  const notices = $derived<NoticeView[]>(
    readNotices(read, new Set(browser ?? []))
      .filter((n) => !closed.includes(n.id))
      .map((n) =>
        browser === null ? { ...n, actions: n.actions.filter((a) => a !== "six_words" && a !== "six_words_again") } : n,
      ),
  );
  /** The notice whose "Add name" field is open. */
  let naming = $state<string | null>(null);
  let typed = $state("");
  /** Why the name can't be saved, in Dee's words. */
  let problem = $state<string | null>(null);
  let busy = $state(false);
  let reading = false;
  let again = false;

  async function refresh() {
    if (reading) {
      again = true;
      return;
    }
    reading = true;
    try {
      do {
        again = false;
        try {
          read = await api.connectorNotices();
          // The connector's list is the truth again, as before a close.
          closed = [];
        } catch {
          // No connector, or not reachable now: the last list stays, and an empty one says nothing.
        }
      } while (again);
    } finally {
      reading = false;
    }
  }

  async function close(id: string) {
    // Gone from the screen at once; the connector's answer and its event put it back if the close did not happen.
    closed = [...closed, id];
    try {
      await api.connectorNoticeClose(id);
    } catch {
      closed = closed.filter((c) => c !== id);
      void refresh();
    }
  }

  async function remove(peer: string) {
    if (busy) return;
    busy = true;
    try {
      // The system question is asked in Rust from a fresh read; the notice goes by the connector's event.
      await api.connectorUnpair(peer);
    } catch {
      // A "no", or a refusal: nothing changed, the notice stays.
    } finally {
      busy = false;
    }
  }

  // C17: "Add an AI key" opens the key box in its "Save" form, as Settings' "Add a key" does: nothing to copy, since
  // the person who could not join already holds a link. The notice changes when the connector says so.
  // #1842: not opened (no window now): the notice stays, the failure is said, and the press can be made again.
  let openFailed = $state<Failure | null>(null);
  async function addAiKey() {
    openFailed = null;
    try {
      await api.sharingOpen("ai_key_add");
    } catch (e) {
      openFailed = openFailure(e);
    }
  }

  // C17: "Check again" tries the person waiting for space at once. The notice goes by the connector's event when they
  // get in; while the space is still short it stays as it is.
  async function checkAgain(id: string) {
    if (busy) return;
    busy = true;
    try {
      await api.connectorNoticeCheckAgain(id);
    } catch {
      // Not reachable now: the connector tries again by itself every minute.
    } finally {
      busy = false;
    }
  }

  function stopNaming() {
    naming = null;
    typed = "";
    problem = null;
  }

  async function saveName(peer: string) {
    if (busy) return;
    problem = nameProblem(typed);
    if (problem) return;
    busy = true;
    // The field this save is for: one the owner opened meanwhile is left alone.
    const forNotice = naming;
    try {
      await api.connectorPeerName(peer, typed.trim());
      if (naming === forNotice) stopNaming();
      void refresh();
    } catch (e) {
      // The connector checks the name too (`pairing::name_ok`, no hidden character); its refusal is that sentence.
      // Any other failure (the connector not reachable now) has no words yet: the field stays open with what was typed.
      const code = typeof e === "object" && e !== null ? (e as { code?: unknown }).code : null;
      if (code === "bad_request" && naming === forNotice) problem = NAME_HIDDEN;
    } finally {
      busy = false;
    }
  }

  onMount(() => {
    void refresh();
    // A window that can't listen (no event bridge) still shows what the first read gave.
    let off: Promise<() => void> | undefined;
    try {
      off = api.onConnectorNotices(() => void refresh());
    } catch {
      off = undefined;
    }
    return () => void Promise.resolve(off).then((f) => f?.(), () => {});
  });
</script>

{#if notices.length > 0}
  <section class="owner-notices" data-testid="owner-notices">
    {#each notices as n (n.id)}
      <div class="notice" role="status" data-testid="owner-notice">
        {#if n.title}<p class="title"><bdi>{n.title}</bdi></p>{/if}
        {#each n.lines as line, i (i)}<p><bdi>{line}</bdi></p>{/each}
        {#if naming === n.id && n.peer}
          {@const peer = n.peer}
          <form
            class="name"
            onsubmit={(e) => {
              e.preventDefault();
              void saveName(peer);
            }}>
            <!-- svelte-ignore a11y_autofocus -->
            <input
              aria-label={NAME_LABEL}
              bind:value={typed}
              maxlength={NAME_MAX}
              autofocus
              oninput={() => (problem = null)}
              onkeydown={(e) => {
                if (e.key === "Escape") stopNaming();
              }} />
            <button type="submit" disabled={busy}>{SAVE}</button>
            <button type="button" onclick={stopNaming}>{CANCEL}</button>
          </form>
          {#if problem}<p class="problem" role="alert">{problem}</p>{/if}
        {/if}
        <div class="actions">
          {#each n.actions as a (a)}
            {#if a === "add_name" && naming !== n.id}
              <button
                onclick={() => {
                  stopNaming();
                  naming = n.id;
                }}>{ADD_NAME}</button>
            {:else if (a === "six_words_again" || a === "six_words") && n.peer}
              {@const peer = n.peer}
              <button onclick={() => onCheck(peer, a === "six_words_again")}>{a === "six_words_again" ? CHECK_AGAIN : CHECK_WITH_SIX_WORDS}</button>
            {:else if a === "remove" && n.peer}
              {@const peer = n.peer}
              <button disabled={busy} onclick={() => void remove(peer)}>{REMOVE}</button>
            {:else if a === "add_ai_key"}
              <button disabled={busy} onclick={() => void addAiKey()}>{ADD_AI_KEY}</button>
            {:else if a === "check_again"}
              <button disabled={busy} onclick={() => void checkAgain(n.id)}>{CHECK_SPACE_AGAIN}</button>
            {/if}
          {/each}
          <button class="close" onclick={() => void close(n.id)}>{CLOSE}</button>
        </div>
      </div>
    {/each}
    {#if openFailed}<FailureBox failure={openFailed} onFix={() => void addAiKey()} testid="owner-notice-open-failed" />{/if}
  </section>
{/if}

<style>
  .owner-notices {
    display: grid;
    gap: 6px;
  }
  .notice {
    display: grid;
    gap: 6px;
    padding: 8px 12px;
    border: 1px solid var(--line);
    border-radius: 8px;
    font-size: 13px;
  }
  p {
    margin: 0;
  }
  .title {
    font-weight: 600;
  }
  .actions,
  .name {
    display: flex;
    gap: 6px;
    flex-wrap: wrap;
  }
</style>
