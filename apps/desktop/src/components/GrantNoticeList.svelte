<script lang="ts">
  // Grant notices, one per device: what its re-issued grant now offers
  // beyond what A last saw. They inform only; the one control dismisses.
  //
  // The lines about paying (a way of running that A pays for added, a spend
  // maximum raised or lifted) come first and are always shown in full; only
  // the others (time and turn maximums) fold away. `onSeen` is told once
  // the first words of a notice and each of its lines about paying have
  // been on screen: a send dismissed a notice only then (the old
  // Send dialog, removed in C60, #1461).
  import { quotedDevice, shortId } from "../lib/format";
  import { isolate } from "../lib/resend";
  import { noticeLines, noticeReassurance, otherChangesLabel, type NoticeLine } from "../lib/grantNotices.svelte";
  import type { AgentSummary, GrantNotice } from "../lib/types";

  let {
    notices,
    agents,
    onDismiss,
    onSeen,
    banner = false,
  }: {
    notices: GrantNotice[];
    /** To name the agents; one that isn't listed is named by its ID. */
    agents: AgentSummary[];
    /** A pressed Dismiss on the notice of `deviceId` as shown, whose `since_ms` is `sinceMs`. */
    onDismiss: (deviceId: string, sinceMs: number) => void;
    /** The notice of `deviceId` as it was at `sinceMs` has been on screen, with every line about paying. */
    onSeen?: (deviceId: string, sinceMs: number) => void;
    /** Across the top of the window, not inside a dialog. */
    banner?: boolean;
  } = $props();

  // What must have been on screen, and the notice (as it was at a time) each
  // part belongs to. A part counts once nearly all of it is in view.
  interface Version {
    deviceId: string;
    sinceMs: number;
  }
  const IN_VIEW = 0.9;
  const versionOf = new Map<Element, Version>();
  const unseen = new Map<string, Set<Element>>();
  const versionKey = (v: Version) => `${v.deviceId}\n${v.sinceMs}`;
  const watcher =
    typeof IntersectionObserver === "undefined"
      ? null
      : new IntersectionObserver(
          (entries) => {
            for (const e of entries) {
              const v = versionOf.get(e.target);
              if (!v || !e.isIntersecting || e.intersectionRatio < IN_VIEW) continue;
              const left = unseen.get(versionKey(v));
              if (!left?.delete(e.target) || left.size > 0) continue;
              unseen.delete(versionKey(v));
              onSeen?.(v.deviceId, v.sinceMs);
            }
          },
          { threshold: IN_VIEW },
        );
  $effect(() => () => watcher?.disconnect());

  /** `node` is part of what must be seen of the notice `v`. Without a way to tell what is in view, nothing counts as seen. */
  function mustSee(node: HTMLElement, v: Version) {
    const watch = (version: Version) => {
      versionOf.set(node, version);
      const k = versionKey(version);
      unseen.set(k, (unseen.get(k) ?? new Set()).add(node));
      watcher?.observe(node);
    };
    // A part that goes away unseen never makes its notice seen: only a part coming into view does.
    const forget = () => {
      const known = versionOf.get(node);
      const left = known ? unseen.get(versionKey(known)) : undefined;
      if (known && left?.delete(node) && left.size === 0) unseen.delete(versionKey(known));
      versionOf.delete(node);
      watcher?.unobserve(node);
    };
    watch(v);
    return {
      // The notice changed under this part: it is to be seen again.
      update(next: Version) {
        const known = versionOf.get(node);
        if (known && versionKey(known) === versionKey(next)) return;
        forget();
        watch(next);
      },
      destroy: forget,
    };
  }
</script>

<!-- The device's name is the other side's: quoted, and never in the app's own voice. -->
{#snippet who(n: GrantNotice)}<bdi>{quotedDevice(n.peer_name)}</bdi>
  <span class="mono">({shortId(n.device_id)})</span>{/snippet}

<!-- The agent's name is the other side's too: quoted, set apart as a chip after the app's own word for what it
     names, and followed by a sentence that reads whole without it. -->
{#snippet change(l: NoticeLine)}
  <span class="agent"
    >{#if l.agent}agent <bdi class="name">{l.agent}</bdi>{:else}an agent{/if}</span>
  <span class="what">{l.what}</span>
{/snippet}

{#each notices as n (n.device_id)}
  {@const lines = noticeLines(n, agents)}
  {@const paying = lines.filter((l) => l.pays)}
  {@const others = lines.filter((l) => !l.pays)}
  {@const version = { deviceId: n.device_id, sinceMs: n.since_ms }}
  <div class="notice" class:banner role="status" data-testid="grant-notice" data-device={n.device_id}>
    <div class="words">
      <p use:mustSee={version}>{@render who(n)} now offers more than before{lines.length > 0 ? ":" : "."}</p>
      {#if paying.length > 0}
        <ul data-testid="grant-notice-paying">
          {#each paying as l, i (i)}
            <li use:mustSee={version}>{@render change(l)}</li>
          {/each}
        </ul>
      {/if}
      {#if others.length > 0}
        <details open={paying.length === 0 && others.length <= 3}>
          <summary>{otherChangesLabel(others.length, paying.length === 0)}</summary>
          <ul data-testid="grant-notice-others">
            {#each others as l, i (i)}
              <li>{@render change(l)}</li>
            {/each}
          </ul>
        </details>
      {/if}
      <p class="quiet">{noticeReassurance(paying.length > 0)}</p>
    </div>
    <!-- Named for its notice: with several on screen, each Dismiss says whose it takes away. -->
    <button
      type="button"
      aria-label="Dismiss the notice from {isolate(quotedDevice(n.peer_name))} ({shortId(n.device_id)})"
      onclick={() => onDismiss(n.device_id, n.since_ms)}>Dismiss</button>
  </div>
{/each}

<style>
  .notice {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
    padding: 10px 12px;
    border: 1px solid var(--attention-line);
    border-radius: 10px;
    background: var(--attention-bg);
    color: var(--attention);
    font-size: 13px;
  }
  .notice.banner {
    padding: 8px 16px;
    border: 0;
    border-bottom: 1px solid var(--attention-line);
    border-radius: 0;
    font-size: inherit;
  }
  /* Nothing here scrolls by itself: the lines about paying are never below a fold of their own. */
  .words {
    display: grid;
    gap: 4px;
    min-width: 0;
  }
  p,
  ul {
    margin: 0;
  }
  ul {
    display: grid;
    gap: 4px;
    padding: 0;
    list-style: none;
  }
  li {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: 2px 8px;
  }
  /* The other side's name for its agent: a chip of its own, never part of the sentence beside it. */
  .agent {
    flex: none;
    max-width: 100%;
    padding: 0 8px;
    border: 1px solid var(--attention-line);
    border-radius: 999px;
    background: var(--bg);
    color: var(--text);
    font-size: 12px;
    overflow-wrap: anywhere;
  }
  .name {
    font-weight: 600;
  }
  .what {
    min-width: 0;
  }
  details {
    display: grid;
    gap: 4px;
  }
  summary {
    cursor: pointer;
    font-size: 12px;
  }
  details ul {
    margin-top: 4px;
  }
  .quiet {
    font-size: 12px;
    opacity: 0.85;
  }
  .mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 12px;
  }
  button {
    flex: none;
    color: var(--text);
  }
</style>
