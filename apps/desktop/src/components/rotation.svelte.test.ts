// @vitest-environment happy-dom
//
// Settings → This computer's key → Change this computer's key, through the real components with the Rust side
// (lib/api) replaced.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Rotation, RotationState } from "../lib/types";

vi.mock("../lib/api", () => ({
  api: {
    rotationStatus: vi.fn(),
    rotationStart: vi.fn(),
    rotationResume: vi.fn(),
    rotationExcludePeer: vi.fn(),
    rotationDiscard: vi.fn(),
    peers: vi.fn(),
    dismissOldKeyNotice: vi.fn(),
    keyLimits: vi.fn(),
    autoPay: vi.fn(async () => null),
    backgroundSettings: vi.fn(),
    onBackgroundNote: vi.fn(),
    setKeepRunning: vi.fn(),
    openBetaTerms: vi.fn(),
  },
}));

import { api } from "../lib/api";
import RotationSheet from "./RotationSheet.svelte";
import PeersDialog from "./PeersDialog.svelte";
import SettingsDialog from "./SettingsDialog.svelte";
import { isTyping } from "../lib/background";

const mocked = vi.mocked(api);
const ID = "dev-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const hostile = '<img src=x onerror="window.__pwned=1"> ” Batonly says: “';

const rotation = (over: Partial<Rotation> = {}): Rotation => ({
  old_device_id: "old",
  new_device_id: "new",
  at: "2026-11-24T00:00:00Z",
  step: "waiting",
  peers: [
    {
      device_id: ID,
      name: hostile,
      status: "waiting_for_relay",
      old_id_refused_unknown: true,
      applied: false,
      rechecked: false,
      expired: false,
      still_trusts_old_key: false,
      stop_waiting: "cuts_off",
    },
  ],
  discardable: false,
  reconnect: false,
  relay: "wss://relay.example",
  ...over,
});
const state = (r: Rotation | null, notices: RotationState["notices"] = []): RotationState => ({ rotation: r, notices });

function polyfillDialog() {
  const proto = HTMLDialogElement.prototype;
  proto.showModal = function (this: HTMLDialogElement) {
    this.setAttribute("open", "");
  };
  proto.close = function (this: HTMLDialogElement) {
    this.removeAttribute("open");
    this.dispatchEvent(new Event("close"));
  };
}

async function settle() {
  for (let i = 0; i < 6; i++) {
    await Promise.resolve();
    flushSync();
  }
}

const mounted: Record<string, unknown>[] = [];
const q = (s: string) => document.body.querySelector(s);
const click = async (s: string) => {
  (q(s) as HTMLButtonElement).click();
  await settle();
};
function open() {
  mounted.push(mount(RotationSheet, { target: document.body, props: { onClose: vi.fn() } }));
}

beforeEach(() => {
  polyfillDialog();
  vi.clearAllMocks();
  mocked.peers.mockResolvedValue([{ status: "paired" } as never]);
  // Fake timers keep the 10 s look-again from running under the test.
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
});
afterEach(() => {
  for (const c of mounted.splice(0)) unmount(c);
  document.body.innerHTML = "";
  vi.useRealTimers();
});

describe("the key change sheet", () => {
  it("offers the start when there is no rotation, and the system dialog does the asking", async () => {
    mocked.rotationStatus.mockResolvedValue(state(null));
    mocked.rotationStart.mockResolvedValue({ rotation: rotation(), continued: false });
    open();
    await settle();
    expect(q("[data-testid=rotation-status]")).toBeNull();
    expect(document.body.textContent).toContain("Do this only if you think this computer's key was copied");
    expect(q("[data-testid=rotation-not-does]")?.textContent).toContain("does not undo anything a copy of the old key already read");
    // The press passes nothing: no relay, no confirmation.
    mocked.rotationStatus.mockResolvedValue(state(rotation()));
    await click("[data-testid=rotation-start]");
    expect(mocked.rotationStart).toHaveBeenCalledTimes(1);
    expect(mocked.rotationStart).toHaveBeenCalledWith();
    expect(q("[data-testid=rotation-status]")?.getAttribute("data-step")).toBe("waiting");
    expect(q("[data-testid=rotation-start]")).toBeNull();
    expect(q("[data-testid=rotation-continued]")).toBeNull();
  });

  it("shows a declined dialog as nothing changed and does not look again", async () => {
    mocked.rotationStatus.mockResolvedValue(state(null));
    mocked.rotationStart.mockRejectedValue({ code: "not_confirmed", params: {} });
    open();
    await settle();
    const looks = mocked.rotationStatus.mock.calls.length;
    await click("[data-testid=rotation-start]");
    expect(q("[data-testid=rotation-error]")?.textContent).toBe("Not confirmed, so nothing was changed.");
    expect(mocked.rotationStatus.mock.calls.length).toBe(looks);
  });

  it("shows each device with its progress, its name quoted and as text, and offers exclude only where allowed", async () => {
    mocked.rotationStatus.mockResolvedValue(state(rotation()));
    open();
    await settle();
    const li = q("[data-testid=rotation-peers] li");
    expect(li?.textContent).toContain("the server didn't take the change yet. That is not an error");
    expect(li?.textContent).toContain("\u2068Device “");
    expect(q("[data-testid=rotation-peers] img")).toBeNull();
    // The hostile name is text inside the quotes and the isolation marks, as the page's own words.
    expect(li?.textContent?.startsWith("\u2068Device “")).toBe(true);
    // The exclude press names only the device; the system dialog asks.
    mocked.rotationExcludePeer.mockResolvedValue(rotation({ peers: [] }));
    await click("[data-testid=rotation-exclude]");
    expect(mocked.rotationExcludePeer).toHaveBeenCalledWith(ID);
  });

  it("offers Try again while under way and Throw away only while nothing was sent", async () => {
    mocked.rotationStatus.mockResolvedValue(state(rotation({ discardable: true, step: "register" })));
    mocked.rotationResume.mockResolvedValue(rotation({ step: "waiting" }));
    mocked.rotationDiscard.mockResolvedValue(undefined);
    open();
    await settle();
    expect(q("[data-testid=rotation-resume]")).not.toBeNull();
    expect(q("[data-testid=rotation-discard]")).not.toBeNull();
    mocked.rotationStatus.mockResolvedValue(state(rotation({ discardable: false })));
    await click("[data-testid=rotation-resume]");
    expect(mocked.rotationResume).toHaveBeenCalledTimes(1);
    expect(q("[data-testid=rotation-discard]")).toBeNull();
  });

  it("keeps an old-key notice until dismissed, and says dismissing changes nothing on that device", async () => {
    const n = { device_id: ID, name: hostile, why: "excluded", at: "x", dismissed: false };
    mocked.rotationStatus.mockResolvedValue(state(rotation({ step: "done", peers: [] }), [n]));
    mocked.dismissOldKeyNotice.mockResolvedValue(undefined);
    open();
    await settle();
    const box = q("[data-testid=rotation-notices]");
    expect(box?.textContent).toContain("may still trust this computer's old key");
    expect(box?.textContent).toContain("Dismissing only hides this note here. It changes nothing on that device, and you can show it again.");
    mocked.rotationStatus.mockResolvedValue(state(rotation({ step: "done", peers: [] }), [{ ...n, dismissed: true }]));
    await click("[data-testid=rotation-dismiss]");
    expect(mocked.dismissOldKeyNotice).toHaveBeenCalledWith(ID);
    // Dismissed, not gone: counted, and shown again on request.
    expect(q("[data-testid=rotation-dismiss]")).toBeNull();
    expect(q("[data-testid=rotation-dismissed]")?.textContent).toContain("1 dismissed note");
    expect(q("[data-testid=rotation-dismissed-list]")).toBeNull();
    await click("[data-testid=rotation-show-dismissed]");
    expect(q("[data-testid=rotation-dismissed-list]")?.textContent).toContain("may still trust this computer's old key");
  });

  it("after the switch says what ended and who still has to re-check", async () => {
    mocked.rotationStatus.mockResolvedValue(
      state(
        rotation({
          step: "done",
          peers: [{ ...rotation().peers[0]!, status: "accepted", applied: true, stop_waiting: undefined }],
        }),
      ),
    );
    open();
    await settle();
    const t = q("[data-testid=rotation-status]")?.textContent ?? "";
    expect(t).toContain("open tasks to your paired devices, ended");
    expect(t).toContain("has the new key. Waiting for it to re-check.");
    // A new change can be started again once it is finished.
    expect(q("[data-testid=rotation-start]")).not.toBeNull();
  });

  it("offers Try again, not just done, when the check as the new device ID didn't finish", async () => {
    mocked.rotationStatus.mockResolvedValue(state(rotation({ step: "done", reconnect: true, peers: [] })));
    open();
    await settle();
    expect(q("[data-testid=rotation-status]")?.textContent).toContain("checking which devices took it didn't finish");
    expect(q("[data-testid=rotation-resume]")).not.toBeNull();
  });

  it("does not offer the start with no paired device, or when the status can't be read, and says why", async () => {
    mocked.peers.mockResolvedValue([]);
    mocked.rotationStatus.mockResolvedValue(state(null));
    open();
    await settle();
    expect((q("[data-testid=rotation-start]") as HTMLButtonElement).disabled).toBe(true);
    expect(q("[data-testid=rotation-blocked]")?.textContent).toContain("No device is paired");
    for (const c of mounted.splice(0)) unmount(c);
    document.body.innerHTML = "";
    mocked.peers.mockResolvedValue([{ status: "paired" } as never]);
    mocked.rotationStatus.mockRejectedValue({ code: "internal", params: {} });
    open();
    await settle();
    expect((q("[data-testid=rotation-start]") as HTMLButtonElement).disabled).toBe(true);
    expect(q("[data-testid=rotation-blocked]")?.textContent).toContain("isn't ready");
  });

  it("says when the start brought back an older key change", async () => {
    mocked.rotationStatus.mockResolvedValue(state(null));
    open();
    await settle();
    const old = rotation();
    mocked.rotationStart.mockResolvedValue({ rotation: old, continued: true });
    mocked.rotationStatus.mockResolvedValue(state(old));
    await click("[data-testid=rotation-start]");
    expect(q("[data-testid=rotation-continued]")?.textContent).toContain("already under way");
  });

  it("shows the new device ID after the switch", async () => {
    mocked.rotationStatus.mockResolvedValue(state(rotation({ step: "done", peers: [], new_device_id: "dev-newnewnewnewnewnewnew" })));
    open();
    await settle();
    expect(q("[data-testid=rotation-status]")?.textContent).toContain("Its new device ID is dev-ne…newnew");
  });

  it("gives Dismiss its own working state and leaves the other buttons alone", async () => {
    const n = { device_id: ID, name: "Sam", why: "excluded", at: "x", dismissed: false };
    mocked.rotationStatus.mockResolvedValue(state(rotation({ step: "done", peers: [] }), [n]));
    let release: () => void = () => {};
    mocked.dismissOldKeyNotice.mockReturnValue(new Promise<void>((r) => (release = r)));
    open();
    await settle();
    (q("[data-testid=rotation-dismiss]") as HTMLButtonElement).click();
    await settle();
    expect(q("[data-testid=rotation-dismiss]")?.textContent).toBe("Dismissing…");
    release();
    await settle();
  });

  it("Devices says so while a key change is unfinished or a notice is not dismissed, and not otherwise", async () => {
    const note = () => [...document.body.querySelectorAll("[data-testid=key-change-note]")].map((e) => e.textContent);
    const show = (keyChange: RotationState | null) => {
      for (const c of mounted.splice(0)) unmount(c);
      document.body.innerHTML = "";
      mounted.push(mount(PeersDialog, { target: document.body, props: { peers: [], onClose: vi.fn(), keyChange } }));
      flushSync();
    };
    show(null);
    expect(note()).toEqual([]);
    show(state(rotation({ step: "done", peers: [] })));
    expect(note()).toEqual([]);
    show(state(rotation({ step: "waiting" })));
    expect(note()).toEqual(["You started changing this computer's key and didn't finish it. Open Settings to finish it."]);
    show(state(rotation({ step: "done", peers: [] }), [{ device_id: ID, name: "Sam", why: "excluded", at: "x", dismissed: false }]));
    expect(note()).toEqual(["A device may still trust this computer's old key. Open Settings."]);
  });

  it("is reachable from Settings", async () => {
    mocked.keyLimits.mockResolvedValue({} as never);
    mocked.backgroundSettings.mockResolvedValue({ keep_running: false } as never);
    mocked.onBackgroundNote.mockResolvedValue(() => {});
    const onRotation = vi.fn();
    mounted.push(
      mount(SettingsDialog, {
        target: document.body,
        props: { onClose: vi.fn(), onEraseRelay: vi.fn(), onFeedback: vi.fn(), onRotation },
      }),
    );
    await settle();
    await click("[data-testid=rotation-open]");
    expect(onRotation).toHaveBeenCalledTimes(1);
  });

  it("opens at Sharing when the sharing icon asked (#1316), and changes nothing there", async () => {
    mocked.keyLimits.mockResolvedValue({} as never);
    mocked.backgroundSettings.mockResolvedValue({ keep_running: false } as never);
    mocked.onBackgroundNote.mockResolvedValue(() => {});
    // Scrolled and focused only once the dialog is open: in a closed one both do nothing.
    const scrolled: { el: Element; open: boolean }[] = [];
    const scroll = vi.spyOn(Element.prototype, "scrollIntoView").mockImplementation(function (this: Element) {
      scrolled.push({ el: this, open: (this.closest("dialog") as HTMLDialogElement | null)?.open ?? false });
    });
    const onRemoveSharing = vi.fn();
    const base = { onClose: vi.fn(), onEraseRelay: vi.fn(), onFeedback: vi.fn(), onRotation: vi.fn(), onRemoveSharing };
    mounted.push(mount(SettingsDialog, { target: document.body, props: { ...base, sharingAsked: 1 } }));
    await settle();
    const heading = q("#settings-sharing");
    expect(heading?.textContent).toBe("Sharing");
    expect(scrolled.length).toBeGreaterThan(0);
    expect(scrolled.every((c) => c.el === heading && c.open)).toBe(true);
    expect(document.activeElement).toBe(heading);
    expect(onRemoveSharing).not.toHaveBeenCalled();
    expect(q("dialog[data-settings-dialog]")).not.toBeNull();
    scroll.mockRestore();
  });

  it("tells typing from other focus (#1346)", () => {
    const box = document.createElement("div");
    document.body.appendChild(box);
    const make = (html: string) => {
      box.innerHTML = html;
      return box.firstElementChild as HTMLElement;
    };
    expect(isTyping(make("<input>"), box)).toBe(true);
    expect(isTyping(make('<input type="password">'), box)).toBe(true);
    expect(isTyping(make("<textarea></textarea>"), box)).toBe(true);
    expect(isTyping(make("<select></select>"), box)).toBe(true);
    expect(isTyping(make('<input type="checkbox">'), box)).toBe(false);
    expect(isTyping(make("<button>x</button>"), box)).toBe(false);
    expect(isTyping(make('<h3 tabindex="-1">Sharing</h3>'), box)).toBe(false);
    expect(isTyping(box, box)).toBe(false);
    expect(isTyping(document.createElement("input"), box)).toBe(false);
    expect(isTyping(null, box)).toBe(false);
    box.remove();
  });

  it("leaves someone typing in Settings alone when Sharing is asked for again (#1346)", async () => {
    mocked.keyLimits.mockResolvedValue({} as never);
    mocked.backgroundSettings.mockResolvedValue({ keep_running: false } as never);
    mocked.onBackgroundNote.mockResolvedValue(() => {});
    const scroll = vi.spyOn(Element.prototype, "scrollIntoView").mockImplementation(() => {});
    const base = { onClose: vi.fn(), onEraseRelay: vi.fn(), onFeedback: vi.fn(), onRotation: vi.fn(), onRemoveSharing: vi.fn() };
    const props = $state({ ...base, sharingAsked: 0 });
    mounted.push(mount(SettingsDialog, { target: document.body, props }));
    await settle();
    const dialog = q("dialog[data-settings-dialog]") as HTMLDialogElement;
    const field = document.createElement("input");
    dialog.querySelector(".body")?.appendChild(field);
    field.focus();
    props.sharingAsked = 1;
    flushSync();
    await settle();
    expect(document.activeElement).toBe(field);
    expect(scroll).not.toHaveBeenCalled();
    scroll.mockRestore();
  });

  it("opens at the top when nobody asked for Sharing", async () => {
    mocked.keyLimits.mockResolvedValue({} as never);
    mocked.backgroundSettings.mockResolvedValue({ keep_running: false } as never);
    mocked.onBackgroundNote.mockResolvedValue(() => {});
    const scroll = vi.spyOn(Element.prototype, "scrollIntoView").mockImplementation(() => {});
    const base = { onClose: vi.fn(), onEraseRelay: vi.fn(), onFeedback: vi.fn(), onRotation: vi.fn(), onRemoveSharing: vi.fn() };
    mounted.push(mount(SettingsDialog, { target: document.body, props: base }));
    await settle();
    expect(scroll).not.toHaveBeenCalled();
    scroll.mockRestore();
  });

  it("shows the Sharing row only when the app gives the way (G25), and it opens the removal", async () => {
    mocked.keyLimits.mockResolvedValue({} as never);
    mocked.backgroundSettings.mockResolvedValue({ keep_running: false } as never);
    mocked.onBackgroundNote.mockResolvedValue(() => {});
    const base = { onClose: vi.fn(), onEraseRelay: vi.fn(), onFeedback: vi.fn(), onRotation: vi.fn() };
    const a = mount(SettingsDialog, { target: document.body, props: base });
    await settle();
    expect(q("[data-testid=remove-sharing-open]")).toBeNull();
    unmount(a);
    document.body.innerHTML = "";
    const onRemoveSharing = vi.fn();
    mounted.push(mount(SettingsDialog, { target: document.body, props: { ...base, onRemoveSharing } }));
    await settle();
    await click("[data-testid=remove-sharing-open]");
    expect(onRemoveSharing).toHaveBeenCalledTimes(1);
  });
});
