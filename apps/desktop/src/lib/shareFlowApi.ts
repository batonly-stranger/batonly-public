// The one place the main window's sharing screens reach the Rust side: G10's switch, `connector_state` for "Sharing
// is on", and the left-over link from an earlier run. (C44 part 2 removed the old link dialog and its grant screen.)
import { invoke } from "@tauri-apps/api/core";
import { api } from "./api";
import { startErrorCode } from "./failure";
import { canSetUpAgain, needsRewrite, pairedIds, pairedNames, showsSharing, socketNotUpYet, troubleOf, type SharingTrouble, type SharingState } from "./shareFlow";

export const shareFlowApi = {
  // G10: installs and starts (or stops) the background service. A refusal comes
  // back as {code} (connector_app_location, not_confirmed, terms_not_accepted ...).
  keepSharing: async (on: boolean): Promise<void> => {
    await invoke("connector_keep_sharing", { on });
  },
  // The pairing list by ID (AiKeySetting: whether anybody has access).
  devices: async () => pairedIds(await api.connectorPeers()),
  // G14A1-2: ends an invitation an earlier run left open; true while it stays open.
  clearLeftOver: async (): Promise<boolean> => (await api.sharerPairClearLeftOver()).held === true,
  // G27: who is paired, read through the connector once it runs.
  paired: async () => pairedNames(await api.connectorPeers()),
  // G27: is this computer's folder set up with no running service (a removal, a refused first Keep sharing, a stopped or switched-off service)?
  canSetUpAgain: async (): Promise<boolean> => canSetUpAgain(await api.connectorState()),
  needsRewrite: async (): Promise<boolean> => needsRewrite(await api.connectorState()),
  // G28R: what the sharing view and screen 4 ask of `connector_state`.
  showsSharing: async (): Promise<boolean> => showsSharing(await api.connectorState()),
  trouble: async (): Promise<SharingTrouble | null> => troubleOf(await api.connectorState()),
  // #1473: why sharing cannot start, when the connector said so a moment ago; null when no error is known.
  // C61: a removal Batonly made by itself on the owner's remembered yes failed: `openclaw_settings_not_removed.<names>`.
  startError: async (): Promise<string | null> => startErrorCode(await api.connectorStartError()),
  // § 5.7's `needs_restart`: Rust asks its system question first.
  restart: async (): Promise<void> => {
    await api.connectorRestart();
  },
  // G16/G25: stop, switch off, take the service away; the data folder stays and
  // its path comes back. A refusal comes back as {code} (service_unit_foreign ...).
  remove: async (): Promise<{ dataDir: string | null }> => {
    const r = await invoke<{ action?: string; data_dir?: unknown }>("connector_remove");
    return { dataDir: typeof r.data_dir === "string" ? r.data_dir : null };
  },
  // `connector_state`: running is on; starting and needs_restart are starting
  // C61: the cause code sharing is paused for (`connector_state`'s `paused`), or null.
  pausedCause: async (): Promise<string | null> => {
    const c = await api.connectorState();
    return c.state === "running" ? (c.paused ?? null) : null;
  },
  sharing: async (): Promise<SharingState> => {
    const c = await api.connectorState();
    // C61: running with the lockdown refusing is paused, never "on".
    if (c.state === "running") return c.paused ? "paused" : "on";
    // G14A4-4: "can't tell" is never said as "off".
    // C106: a task that runs with its socket not up yet is starting too.
    if (c.state === "starting" || c.state === "needs_restart" || socketNotUpYet(c)) return "starting";
    // Only a state we know to be off is said as off (G28c-N5).
    return ["not_set_up", "no_service", "not_installed", "installed_stopped"].includes(c.state) ? "off" : "unknown";
  },
};
