<script lang="ts">
  // "Agent became shared" notices (#425, #651), one per agent: what the
  // sharer says about the agent's copy of A's conversations. They inform
  // only; the one control dismisses. Names are the other side's: quoted and
  // isolated by `noticeViews`, never raw.
  import { agentInside, becameSharedMore, becameSharedText, peerInside, type AgentNoticeView } from "../lib/agentNotices.svelte";

  let {
    notices,
    onDismiss,
    banner = false,
  }: {
    notices: AgentNoticeView[];
    onDismiss: (deviceId: string, agentId: string, code: string) => void;
    /** Across the top of the window. */
    banner?: boolean;
  } = $props();
</script>

{#each notices as n (n.id)}
  <div class="notice" class:banner role="status" data-testid="agent-notice" data-device={n.deviceId} data-agent={n.agentId}>
    <div class="words">
      <p><bdi>{becameSharedText(n.peer, n.agent)}</bdi></p>
      <p class="quiet"><bdi>{becameSharedMore(n.peer)}</bdi></p>
    </div>
    <button
      type="button"
      aria-label="Dismiss the notice about {agentInside(n.agent)} from {peerInside(n.peer)}"
      onclick={() => onDismiss(n.deviceId, n.agentId, n.code)}>Dismiss</button>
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
  .words {
    display: grid;
    gap: 4px;
    min-width: 0;
    overflow-wrap: anywhere;
  }
  p {
    margin: 0;
  }
  .quiet {
    font-size: 12px;
    opacity: 0.85;
  }
  button {
    flex: none;
    color: var(--text);
  }
</style>
