<script lang="ts">
  // C16 part 4 (#1417): the owner's notices about friends' cards (lib/friendsNotice.ts), from the connector's status
  // warnings: read when the window opens and again with each `connector-status-updated`. Each notice goes when the
  // connector stops reporting its cause; nothing here clears one.
  import { onMount } from "svelte";
  import { api } from "../lib/api";
  import FailureBox from "./FailureBox.svelte";
  import { openFailure } from "../lib/sharingOpenFailure";
  import type { Failure } from "../lib/failure";
  import { friendsNotices, type FriendsNotice } from "../lib/friendsNotice";
  import { ownCause } from "../lib/failureWords";

  let notices = $state<FriendsNotice[]>([]);
  // #1842: the key box that could not be opened.
  let openFailed = $state<Failure | null>(null);
  let checking = $state(false);
  // C51 (Dee, 15 Dec): a check that was refused for being too soon says so under the button and goes by itself;
  // no seconds are counted down. A check that is already running reads "Checking…" and says nothing more.
  let tooSoon = $state(false);
  let tooSoonTimer: ReturnType<typeof setTimeout> | null = null;
  let busyTimer: ReturnType<typeof setTimeout> | null = null;
  const TOO_SOON_LINE = ownCause("friends_check_too_soon") ?? "";
  const BUSY_MS = 3000;
  const TOO_SOON_MAX_MS = 30_000;

  function codeOf(e: unknown): string {
    return typeof e === "object" && e !== null && "code" in e ? String((e as { code: unknown }).code) : "";
  }
  function waitMs(e: unknown): number {
    const p = typeof e === "object" && e !== null && "params" in e ? (e as { params: unknown }).params : null;
    const s = typeof p === "object" && p !== null ? (p as { retry_after_s?: unknown }).retry_after_s : undefined;
    return typeof s === "number" && Number.isFinite(s) && s >= 1 ? Math.min(Math.ceil(s) * 1000, TOO_SOON_MAX_MS) : TOO_SOON_MAX_MS;
  }

  async function read() {
    try {
      notices = friendsNotices(await api.connectorStatus());
    } catch {
      // The connector could not be asked: no notice of ours is known now.
      notices = [];
    }
  }

  async function openChangeKey() {
    openFailed = null;
    try {
      await api.sharingOpen("ai_key_change");
    } catch (e) {
      openFailed = openFailure(e);
    }
  }

  async function act(n: FriendsNotice) {
    const a = n.action;
    if (a.kind === "change_key") return openChangeKey();
    try {
      if (a.kind === "page") await api.friendsOpenPage(a.page);
      else {
        if (checking) return;
        checking = true;
        try {
          await api.friendsCheckAgain();
        } finally {
          checking = false;
        }
        await read();
      }
    } catch (e) {
      const code = codeOf(e);
      if (code === "friends_check_too_soon") {
        tooSoon = true;
        if (tooSoonTimer) clearTimeout(tooSoonTimer);
        tooSoonTimer = setTimeout(() => (tooSoon = false), waitMs(e));
      } else if (code === "friends_check_busy") {
        // Another check is running: the button reads "Checking…" for a moment, then the status is read again.
        checking = true;
        if (busyTimer) clearTimeout(busyTimer);
        busyTimer = setTimeout(() => {
          checking = false;
          void read();
        }, BUSY_MS);
      } else if (code === "friends_not_served") {
        // The connector serves no friends' cards on the owner's key: the notice is out of date, so it is taken away
        // and nothing is said.
        notices = notices.filter((x) => x.action.kind !== "check_again");
        void read();
      }
      // Any other refusal, or not reached: the notice stays, and goes when its cause does.
    }
  }

  onMount(() => {
    void read();
    let unlisten: (() => void) | null = null;
    let gone = false;
    // Started inside a promise, so a listener that can't be set up is a rejection, caught here, like a failed read.
    void Promise.resolve()
      .then(() => api.onConnectorStatus((s) => (notices = friendsNotices(s))))
      .then((u) => (gone ? u() : (unlisten = u)))
      .catch(() => {});
    return () => {
      gone = true;
      if (tooSoonTimer) clearTimeout(tooSoonTimer);
      if (busyTimer) clearTimeout(busyTimer);
      unlisten?.();
    };
  });
</script>

{#each notices as n (n.id)}
  <div class="notice" role="status" data-testid="friends-notice">
    <p data-testid="friends-notice-line">{n.text}</p>
    <button
      data-testid="friends-notice-button"
      disabled={n.action.kind === "check_again" && checking}
      onclick={() => void act(n)}>{n.action.kind === "check_again" && checking ? "Checking…" : n.button}</button
    >
    {#if tooSoon && n.action.kind === "check_again"}<p class="too-soon" role="status" data-testid="friends-notice-too-soon">{TOO_SOON_LINE}</p>{/if}
  </div>
{/each}
{#if openFailed}<FailureBox failure={openFailed} onFix={() => void openChangeKey()} testid="friends-notice-open-failed" />{/if}

<style>
  .notice {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 12px;
    padding: 8px 12px;
    border: 1px solid var(--danger);
    border-radius: 8px;
    font-size: 13px;
  }
  p {
    margin: 0;
    flex: 1;
  }
  .too-soon {
    flex-basis: 100%;
    color: var(--muted);
  }
</style>
