<script lang="ts">
  // #1288 S-1: a share set up before these terms keeps running, so the terms
  // screen can turn it off or remove it. Nothing here needs the terms.
  // `settings` (G28-S2): the same off control under Settings, Sharing, which has its own removal button.
  import { onMount } from "svelte";
  import { api } from "../lib/api";
  import { SETTINGS_OFF_WORDS, SHARING_STATE_WORDS, socketNotUpYet, sharingState, TERMS_SHARING_WORDS as WORDS, hasServiceToStop, nothingSharing, otherFolder } from "../lib/shareFlow";
  import ShareRemove from "./ShareRemove.svelte";
  import PausedBox from "./PausedBox.svelte";
  import FailureBox from "./FailureBox.svelte";
  import PutBackLine from "./PutBackLine.svelte";
  import { failureFor, type Failure } from "../lib/failure";
  import { shareFlowApi } from "../lib/shareFlowApi";
  import { OFF_LINE } from "../lib/myAgent";
  import { STARTING_LINE } from "../lib/sharingSwitch";

  let { settings = false }: { settings?: boolean } = $props();

  let shown = $state(false);
  // #1482: the one state line under Settings, Sharing; null where the state can't be read.
  let reading = $state<ReturnType<typeof sharingState>>(null);
  // C61: why sharing is paused (the connector's cause code), for the box under the line.
  let paused = $state<string | null>(null);
  // C106 (#1853): "on" that is still starting says so, as the tray does; "Sharing is on." only once it runs.
  let starting = $state(false);
  // #1498: under Settings, "Sharing is off" offers no turn off (also right after turning off). The terms screen keeps its Remove button.
  const offered = $derived(shown && !(settings && reading === "off"));
  let unknown = $state(false);
  let busy = $state(false);
  let said = $state<string | null>(null);
  let failed = $state(false);
  let removing = $state(false);
  // G14A2-4: stopped for an update and not started again; only the terms are in the way.
  let stoppedForUpdate = $state(false);

  // #1451: sharing is switched on and cannot work: the cause (if the connector said one) and the fix, never the bare line.
  let notRunning = $state<Failure | null>(null);
  async function why() {
    let code: string | null = null;
    try {
      code = await shareFlowApi.startError();
    } catch {
      code = null;
    }
    notRunning = failureFor(code ?? "sharing_not_running", { fix: "check_again" });
  }

  // C52: the state can't be read, where the tray says "Sharing isn't working" and its "See why…" brings the person here.
  let cantTell = $state<Failure | null>(null);

  async function look() {
    try {
      const c = await api.connectorState();
      reading = sharingState(c);
      paused = c.state === "running" ? (c.paused ?? null) : null;
      starting = c.state === "starting" || socketNotUpYet(c);
      // C106: a task that runs with its socket not up yet is starting: said as the tray says, read when Settings opens.
      if (reading === null && starting) reading = "on";
      cantTell = settings && reading === null ? failureFor("sharing_cant_tell", { fix: "check_again" }) : null;
      if (settings && reading === "not_running") await why();
      else notRunning = null;
      shown = hasServiceToStop(c);
      unknown = (c.setup?.state ?? null) === null || otherFolder(c);
      // B-1r: an allow list. Only a service that is installed and stopped is known to have been stopped;
      // an unread state, a refusal or a by-hand connector says nothing of the kind.
      stoppedForUpdate = !settings && c.state === "installed_stopped" && (c.notes ?? []).some((n) => n.code === "stopped_for_update");
    } catch (e) {
      // A coded failure means there may be a service we can't read: offer both.
      const code = typeof e === "object" && e !== null && "code" in e ? e.code : null;
      shown = typeof code === "string" && code !== "no_connector";
      reading = null;
      cantTell = settings && shown ? failureFor("sharing_cant_tell", { fix: "check_again" }) : null;
      unknown = true;
    }
  }

  async function turnOff() {
    if (busy) return;
    busy = true;
    said = null;
    failed = false;
    try {
      const r = await api.connectorTurnOff();
      // Look again before saying it: a connector started by hand serves on.
      try {
        const now = await api.connectorState();
        unknown = (now.setup?.state ?? null) === null || otherFolder(now);
        reading = sharingState(now);
        paused = now.state === "running" ? (now.paused ?? null) : null;
        starting = now.state === "starting" || socketNotUpYet(now);
        if (reading === null && starting) reading = "on";
        notRunning = null;
        cantTell = null;
        stoppedForUpdate = false;
        // "refused": nothing answered, so nothing is known to run.
        if (now.state === "refused") said = WORDS.unchecked;
        else if (!nothingSharing(now)) said = WORDS.stillOn;
        else said = r.action === "disabled" ? WORDS.disabled : WORDS.stopped;
      } catch {
        unknown = true;
        reading = null;
        cantTell = null;
        said = WORDS.unchecked;
      }
    } catch {
      failed = true;
    } finally {
      busy = false;
    }
  }

  onMount(() => {
    void look();
    // C61: a pause (or its end) comes while Settings is open; the line follows it.
    let off: (() => void) | null = null;
    let closed = false;
    void Promise.resolve()
      .then(() => api.onConnectorState(() => void look()))
      .then((unlisten) => {
        if (closed) unlisten();
        else off = unlisten;
      })
      .catch(() => {});
    return () => {
      closed = true;
      off?.();
    };
  });
</script>

{#if settings && reading === "not_running" && notRunning}
  <FailureBox failure={notRunning} busy={busy} onFix={() => void look()} testid="sharing-state" fixTestid="sharing-state-fix" />
{:else if settings && reading === null && cantTell}
  <FailureBox failure={cantTell} busy={busy} onFix={() => void look()} testid="sharing-state" fixTestid="sharing-state-fix" />
{:else if settings && reading}<p data-testid="sharing-state">{reading === "off" ? OFF_LINE : reading === "on" && starting ? STARTING_LINE : SHARING_STATE_WORDS[reading]}</p>{/if}
{#if settings && reading === "paused"}<PausedBox cause={paused} />{/if}
<!-- C61: a failed put-back of the owner's OpenClaw settings, said while sharing is off. -->
{#if settings && reading === "off"}<PutBackLine />{/if}
{#if offered || said || failed}
  <section data-testid="terms-sharing">
    {#if offered}<p data-testid="terms-sharing-intro">{unknown ? (settings ? SETTINGS_OFF_WORDS.unknown : WORDS.unknown) : settings ? SETTINGS_OFF_WORDS.intro : WORDS.intro}</p>{/if}
    {#if stoppedForUpdate}<p role="status" data-testid="terms-sharing-stopped-for-update">{WORDS.stoppedForUpdate}</p>{/if}
    {#if offered}<div class="row">
      <button type="button" disabled={busy} onclick={() => void turnOff()} data-testid="terms-sharing-off">
        {busy ? WORDS.turningOff : WORDS.off}
      </button>
      {#if !settings}<button type="button" disabled={busy} onclick={() => (removing = true)} data-testid="terms-sharing-remove">{WORDS.remove}</button>{/if}
    </div>{/if}
    {#if said}<p role="status" data-testid="terms-sharing-said">{said}</p>{/if}
    {#if failed}<p class="error" role="alert" data-testid="terms-sharing-failed">{settings ? SETTINGS_OFF_WORDS.offFailed : WORDS.failed}</p>{/if}
  </section>
{/if}
{#if removing}
  <ShareRemove
    beforeTerms
    onClose={() => {
      removing = false;
      said = null;
      void look();
    }} />
{/if}

<style>
  section {
    margin-top: 28px;
    padding-top: 12px;
    border-top: 1px solid var(--line);
  }
  .row {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
  }
  .error {
    color: var(--danger);
  }
</style>
