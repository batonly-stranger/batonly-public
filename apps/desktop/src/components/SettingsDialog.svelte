<script lang="ts">
  import { escapeCloses } from "../lib/sheet";
  import SharingSwitch from "./SharingSwitch.svelte";
  import { TAKE_OFF_BUTTON, TAKE_OFF_LINE } from "../lib/sharingSwitch";
  import RemoveEveryone from "./RemoveEveryone.svelte";
  import HermesProgramSetting from "./HermesProgramSetting.svelte";
  import AiKeySetting from "./AiKeySetting.svelte";
  import SixWordsSwitch from "./SixWordsSwitch.svelte";
  import { onMount, tick } from "svelte";
  import { api } from "../lib/api";
  import { backgroundErrorText, isTyping, keepRunningHelp, keepRunningToggle } from "../lib/background";
  import AgeTerms from "./AgeTerms.svelte";
  import VitalsSetting from "./VitalsSetting.svelte";
  import { refusedLine, updateNoticeText, upToDateText } from "../lib/updateError";
  import type { AppInfo, BackgroundSettings, UpdateStatus } from "../lib/types";

  // Sections: Background (here), Results: the task folder and what there is
  // to know about it (`info.results_note`: why results are not saved, a
  // chosen folder other users can open, an earlier version's results), and
  // Your data (`RelayEraseSheet`; `onEraseRelay` closes this one and opens it). AI billing, the spending limit per
  // task and automatic pay (`BillingSheet`, `KeyLimitsSheet`, `AutoPaySetting`) are put away (C60, #1461).
  let {
    onClose,
    onEraseRelay,
    onFeedback,
    onRotation,
    onRemoveSharing,
    onSeeDevices,
    onTurnOn,
    linuxSharing = false,
    info = null,
    updateStatus = null,
    sharingAsked = 0,
  }: {
    onClose: () => void;
    onEraseRelay: () => void;
    onFeedback: () => void;
    onRotation: () => void;
    /** Given only where sharing from this window is on (the same places as the entry button). */
    onRemoveSharing?: () => void;
    onSeeDevices?: () => void;
    /** C52: the switch's "Turn sharing on" (today's "Turn sharing on" screen). */
    onTurnOn?: () => void;
    /** C52: Linux with the real relay: the Sharing part is the switch alone (a terminal turns sharing on). */
    linuxSharing?: boolean;
    info?: AppInfo | null;
    updateStatus?: UpdateStatus | null;
    /** Bumped when the sharing icon asked for Settings, Sharing (#1316): that part comes into view. */
    sharingAsked?: number;
  } = $props();

  // The updater's lines (#855, #856): a refused check, what the app noticed, and the quiet line when the
  // last check found nothing newer. Nothing before a check, or without an updater.
  const updateNotices = $derived(
    (updateStatus?.notices ?? []).map(updateNoticeText).filter((t): t is string => t !== null),
  );
  const updateRefused = $derived(updateStatus?.refused ? refusedLine(updateStatus.refused, updateStatus.refused_at) : null);

  let dialog: HTMLDialogElement;
  let sharingHeading = $state<HTMLElement | null>(null);
  // Set once `showModal` ran: focus and scrolling do nothing in a dialog that is not open yet.
  let shown = $state(false);
  // The sharing icon asked for this part (#1316): bring it into view and start the keyboard on its heading (not on a
  // control: keys typed elsewhere while the window came up press nothing). Nothing in it changes. Where sharing from
  // this window is off, Settings opens at its top.
  async function showSharing() {
    await tick();
    if (!sharingHeading || !dialog?.open) return;
    // Someone typing in Settings keeps the keyboard and their place (#1346): Sharing is one scroll away.
    if (isTyping(document.activeElement, dialog)) return;
    sharingHeading.scrollIntoView({ block: "start" });
    sharingHeading.focus({ preventScroll: true });
  }
  $effect(() => {
    if (sharingAsked > 0 && shown && sharingHeading) void showSharing();
  });
  let settings = $state<BackgroundSettings | null>(null);
  let error = $state<string | null>(null);
  let termsError = $state<string | null>(null);

  const toggle = keepRunningToggle(
    api.setKeepRunning,
    (s, e) => {
      settings = s;
      error = e;
    },
    api.backgroundSettings,
  );

  // Replies can come back out of order; keep only the newest question's.
  let asked = 0;
  async function refresh() {
    const ask = ++asked;
    try {
      const latest = await api.backgroundSettings();
      if (ask === asked) settings = latest;
    } catch (e) {
      if (ask === asked) error = backgroundErrorText(e);
    }
  }

  onMount(() => {
    dialog.showModal();
    shown = true;
    // Once the settings above Sharing are in, its place has moved: bring it into view again.
    // Only while the keyboard has not moved on from the heading.
    void refresh().then(() => {
      if (sharingAsked > 0 && (document.activeElement === sharingHeading || document.activeElement === dialog)) {
        void showSharing();
      }
    });
    // The tray was checked (after turning the setting on), went away or
    // came back: show what holds now.
    let off: (() => void) | null = null;
    let closed = false;
    void api
      .onBackgroundNote(() => void refresh())
      .then((unlisten) => {
        if (closed) unlisten();
        else off = unlisten;
      });
    return () => {
      closed = true;
      off?.();
    };
  });
</script>

<!-- C107: the sheet is as tall as its content up to the window; the content scrolls and "Close" stays in view. Escape
     closes it from wherever the keyboard is in it (not from a question open on top, which takes its own Escape). -->
<dialog bind:this={dialog} onclose={onClose} onkeydown={escapeCloses} aria-labelledby="settings-title" data-settings-dialog>
  <div class="body" data-testid="settings-scroll">
    <h2 id="settings-title">Settings</h2>

    <h3>Background</h3>
    {#if settings}
      <label class="switch">
        <input
          type="checkbox"
          checked={settings.keep_running}
          aria-describedby="keep-running-help"
          onchange={(e) => settings && void toggle(settings, e.currentTarget.checked)}
        />
        <span>Keep Batonly running when I close the window</span>
      </label>
      <p class="muted" id="keep-running-help">{keepRunningHelp(settings)}</p>
    {/if}
    {#if error}<p class="error" role="alert">{error}</p>{/if}

    <h3>This computer's key</h3>
    <p class="row">
      <span class="muted">
        If you think this computer's key was copied, replace it. Each paired device then checks the new safety words with this computer.
      </span>
      <button onclick={onRotation} data-testid="rotation-open">Change this computer's key…</button>
    </p>

    {#if onRemoveSharing}
      <h3 id="settings-sharing" tabindex="-1" bind:this={sharingHeading}>Sharing</h3>
      <SharingSwitch {onTurnOn} settings takeOffHere />
      <HermesProgramSetting backend={info?.backend} />
      <AiKeySetting />
      <SixWordsSwitch />
      {#if onSeeDevices}
        <p class="row">
          <span class="muted">See which devices are paired with this computer and which can use the agents you share. You can also remove a device.</span>
          <button onclick={onSeeDevices} data-testid="see-devices-open">See who has access</button>
        </p>
      {/if}
      <RemoveEveryone />
      <!-- C52: last in the Sharing part, and quiet. -->
      <p class="row">
        <span class="muted">{TAKE_OFF_LINE}</span>
        <button onclick={onRemoveSharing} data-testid="remove-sharing-open">{TAKE_OFF_BUTTON}</button>
      </p>
    {:else if linuxSharing}
      <h3 id="settings-sharing" tabindex="-1" bind:this={sharingHeading}>Sharing</h3>
      <SharingSwitch linux settings />
    {/if}

    <h3>Your data</h3>
    <p class="row">
      <span class="muted">
        Erase what Batonly's server holds for this computer. Your history and results stay here.
      </span>
      <button onclick={onEraseRelay} data-testid="erase-relay-open">Erase my data on the server…</button>
    </p>

    {#if info}
      <h3>Results</h3>
      {#if info.results_dir}
        <p class="muted" data-testid="results-folder">Task folder: <code>{info.results_dir}</code></p>
      {/if}
      {#if info.results_note}
        <p class={info.results_dir ? "muted" : "attention"} data-testid="results-note">{info.results_note}</p>
      {:else if !info.results_dir}
        <p class="attention" data-testid="results-note">Results are not saved.</p>
      {/if}
    {/if}

    {#if updateStatus && (updateRefused || updateNotices.length > 0 || updateStatus.up_to_date)}
      <h3>Updates</h3>
      {#if updateRefused}<p class="attention" role="alert" data-testid="update-refused">{updateRefused}</p>{/if}
      {#each updateNotices as text (text)}<p class="muted" data-testid="update-notice">{text}</p>{/each}
      {#if updateStatus.up_to_date}
        <p class="muted" data-testid="update-up-to-date">{upToDateText(updateStatus.newest_signed_at)}</p>
      {/if}
    {/if}

    <VitalsSetting />

    <h3>Feedback</h3>
    <p class="row">
      <span class="muted">Tell us what is wrong or missing. You see exactly what is sent before it goes anywhere.</span>
      <button onclick={onFeedback} data-testid="feedback-open">Send feedback…</button>
    </p>

    <h3>About</h3>
    {#if info?.version}
      <p class="muted" data-testid="app-version">App version: {info.version}</p>
    {/if}
    {#if info?.update_channel}
      <p class="muted" data-testid="update-channel">Update channel: {info.update_channel}</p>
    {/if}
    <p class="muted"><AgeTerms bind:error={termsError} /></p>
    {#if termsError}<p class="error" role="alert">{termsError}</p>{/if}

  </div>
  <div class="row-end foot">
    <button onclick={() => dialog.close()} data-testid="settings-close">Close</button>
  </div>
</dialog>

<style>
  dialog {
    width: min(520px, 92vw);
    max-height: min(90vh, calc(100dvh - 32px));
    padding: 0;
    overflow: hidden;
    border: 1px solid var(--line);
    border-radius: 14px;
    background: var(--bg);
    color: var(--text);
    box-shadow: 0 24px 60px rgb(0 0 0 / 0.25);
  }
  dialog[open] {
    display: flex;
    flex-direction: column;
  }
  dialog::backdrop {
    background: rgb(15 23 42 / 0.35);
  }
  .body {
    display: grid;
    gap: 12px;
    padding: 20px 22px 12px;
    flex: 1 1 auto;
    min-height: 0;
    overflow-y: auto;
  }
  .foot {
    flex: none;
    padding: 10px 22px 16px;
    border-top: 1px solid var(--line);
  }
  h2 {
    margin: 0;
    font-size: 18px;
  }
  h3 {
    margin: 6px 0 0;
    font-size: 12px;
    font-weight: 600;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: var(--muted);
  }
  p {
    margin: 0;
  }
  .row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }
  .switch {
    display: flex;
    align-items: center;
    gap: 8px;
    font-weight: 560;
  }
  .muted {
    color: var(--muted);
    font-size: 13px;
  }
  .attention {
    color: var(--attention);
    font-size: 13px;
  }
  .error {
    color: var(--danger);
    font-size: 13px;
  }
  .row-end {
    display: flex;
    gap: 8px;
    justify-content: flex-end;
  }
</style>
