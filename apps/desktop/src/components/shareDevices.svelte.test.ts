// @vitest-environment happy-dom
//
// The "Sharing" screen (G23S2-S1): the paired devices, who has access, "Remove this device", and the way in from the
// Sharing-is-on screen and the grant step's errors. The adapter (lib/shareDevices' api calls) is replaced.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/api", () => ({
  api: { setKeepRunning: vi.fn(), onBackgroundNote: vi.fn().mockResolvedValue(() => {}), onConnectorNotices: vi.fn().mockResolvedValue(() => {}), backgroundSettings: vi.fn().mockResolvedValue({}), keyLimits: vi.fn().mockResolvedValue(null), connectorPeers: vi.fn(), connectorGrants: vi.fn(), connectorUnpair: vi.fn(), connectorGrantRevoke: vi.fn(), onConnectorPeers: vi.fn(), onConnectorGrants: vi.fn() },
}));
vi.mock("../lib/shareFlowApi", () => ({
  shareFlowApi: { cancel: vi.fn(), grantChoices: vi.fn(), grant: vi.fn(), sharing: vi.fn() },
}));

import { api } from "../lib/api";
import { shareFlowApi } from "../lib/shareFlowApi";
import { pairedNames } from "../lib/shareFlow";
import { deviceName, deviceRows, readDevices } from "../lib/shareDevices";
import SettingsDialog from "./SettingsDialog.svelte";
import ShareDevices from "./ShareDevices.svelte";

const a = vi.mocked(api);
const flow = vi.mocked(shareFlowApi);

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
const clean = (s: string | null | undefined) => s?.replace(/\s+/g, " ").trim() ?? "";
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const all = (id: string) => [...document.body.querySelectorAll<HTMLElement>(`[data-testid="${id}"]`)];
const text = (id: string) => clean(q(id)?.textContent);
const settle = async () => {
  for (let i = 0; i < 6; i++) {
    await Promise.resolve();
    flushSync();
  }
};
async function click(el: HTMLElement | null) {
  el?.click();
  flushSync();
  await settle();
}

const PEERS = {
  peers: [
    { peer: "dev-a", name: "Mia's laptop", typed_name: "Mia", kind: "mac", own_device: false },
    { peer: "dev-b", name: "<b>Spare</b>‮", own_device: true },
  ],
};
const GRANTS = {
  grants: [
    { peer: "dev-a", grant: { x: 1 }, agents: [{ agent_id: "x", holder_state: "active" }] },
    { peer: "dev-b", grant: { x: 1 }, agents: [{ agent_id: "x", holder_state: "released" }] },
  ],
};

let mounted: ReturnType<typeof mount>[] = [];
beforeEach(() => {
  polyfillDialog();
  vi.clearAllMocks();
  a.connectorPeers.mockResolvedValue(PEERS);
  a.connectorGrants.mockResolvedValue(GRANTS);
  a.connectorUnpair.mockResolvedValue({ outcome: "unpaired" });
  a.onConnectorPeers.mockResolvedValue(() => {});
  a.onConnectorGrants.mockResolvedValue(() => {});
  flow.sharing.mockResolvedValue("on");
});
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
});

async function open() {
  const onClose = vi.fn();
  mounted.push(mount(ShareDevices, { target: document.body, props: { onClose } }));
  flushSync();
  await settle();
  return { onClose };
}

/** "Yes", pressed once the question has been on the screen for a moment. */
async function confirmEnd() {
  const later = performance.now() + 1_000;
  const clock = vi.spyOn(performance, "now").mockReturnValue(later);
  await click(q("devices-end-yes"));
  clock.mockRestore();
}

describe("the rows", () => {
  it("shows name and access for each device, as plain text", async () => {
    await open();
    const names = all("devices-name").map((e) => clean(e.textContent));
    // C49 part 4b: a person is named through personName, never by the device's own name; the row opens the page.
    expect(names[0]).toBe("Mia");
    expect(q("devices-open")).not.toBeNull();
    expect(all("devices-own")).toHaveLength(1);
    expect(names[1]).not.toContain("<");
    expect(names[1]).not.toContain("‮");
    expect(all("devices-access").map((e) => clean(e.textContent))).toEqual(["Has access", "No access"]);
  });
  it("says so when nothing is paired", async () => {
    a.connectorPeers.mockResolvedValue({ peers: [] });
    a.connectorGrants.mockResolvedValue({ grants: [] });
    await open();
    expect(q("devices-none")).not.toBeNull();
  });
  it("a grant list that can't be read is 'can't tell', never 'No access'", async () => {
    a.connectorGrants.mockRejectedValue({ code: "unreachable" });
    await open();
    expect(all("devices-access").map((e) => clean(e.textContent))).toEqual(["Batonly can't tell", "Batonly can't tell"]);
    expect(q("devices-grants-unread")).not.toBeNull();
  });
  it("an unreadable stored grant is 'can't tell' for that device only", () => {
    const rows = deviceRows(PEERS, { grants: [{ peer: "dev-a", grant: null, unreadable_grant: "g" }, GRANTS.grants[1]] });
    expect(rows.map((r) => r.access)).toEqual(["unknown", "none"]);
  });
  it("a failed read leaves words, not Looking…", async () => {
    a.connectorPeers.mockRejectedValue({ code: "no_connector" });
    await open();
    expect(q("devices-loading")).toBeNull();
    expect(q("devices-none")).toBeNull();
    expect(q("devices-row")).toBeNull();
    expect(text("devices-error")).toContain("isn't responding");
  });
  it("peers the connector could not read, or left out, never read as 'No devices'", async () => {
    a.connectorPeers.mockResolvedValue({ peers: [], unreadable: 1 });
    await open();
    expect(q("devices-none")).toBeNull();
    expect(q("devices-incomplete")).not.toBeNull();
    for (const c of mounted) void unmount(c);
    mounted = [];
    document.body.innerHTML = "";
    a.connectorPeers.mockResolvedValue({ peers: [PEERS.peers[0]], omitted: { peers: 3 } });
    await open();
    expect(all("devices-row")).toHaveLength(1);
    expect(q("devices-incomplete")).not.toBeNull();
  });
  it("a peer row with no usable id makes the list incomplete", () => {
    const r = readDevices({ peers: [{ name: "x" }, PEERS.peers[0]] }, GRANTS);
    expect(r.incomplete).toBe(true);
    expect(r.rows).toHaveLength(1);
  });
  it("a cut grant list says 'can't tell' for a device with no grant row, never 'No access'", () => {
    const r = readDevices(PEERS, { grants: [GRANTS.grants[0]], omitted: { grants: 2 } });
    expect(r.rows.map((x) => x.access)).toEqual(["on", "unknown"]);
    expect(r.accessKnown).toBe(false);
  });
  it("a whole grant list says 'No access' for a device with no grant row", () => {
    expect(readDevices(PEERS, { grants: [GRANTS.grants[0]] }).rows.map((x) => x.access)).toEqual(["on", "none"]);
  });
  it("the paired date tells devices with one name apart, and the button names the device", async () => {
    a.connectorPeers.mockResolvedValue({
      peers: [
        { peer: "a", name: "Phone", paired_at: "2026-12-01T10:00:00Z", own_device: true },
        { peer: "b", name: "Phone", paired_at: "2026-12-05T10:00:00Z", own_device: true },
      ],
    });
    await open();
    const dates = all("devices-paired").map((e) => clean(e.textContent));
    expect(dates[0]).not.toBe(dates[1]);
    expect(all("devices-remove")[0]?.getAttribute("aria-label")).toContain("Phone");
  });
  it("names are cleaned and have a neutral fallback", () => {
    expect(deviceName(undefined)).toBe("A device with no name");
    expect(deviceName("x".repeat(100)).length).toBe(40);
  });
});

describe("removing a device", () => {
  it("sends only the connector's id, reads the list again, and says it was removed", async () => {
    await open();
    a.connectorPeers.mockResolvedValue({ peers: [PEERS.peers[0]] });
    a.connectorGrants.mockResolvedValue({ grants: [GRANTS.grants[0]] });
    // C49 part 4b: only an own device's row has Remove (a person's is on their page).
    expect(all("devices-remove")).toHaveLength(1);
    await click(all("devices-remove")[0] ?? null);
    expect(a.connectorUnpair).toHaveBeenCalledWith("dev-b");
    expect(a.connectorUnpair.mock.calls[0]).toHaveLength(1);
    expect(text("devices-notice")).toContain("removed");
    expect(all("devices-row")).toHaveLength(1);
  });
  it("a device that was not told yet says so", async () => {
    a.connectorUnpair.mockResolvedValue({ outcome: "unpaired", queued: true });
    await open();
    await click(all("devices-remove")[0] ?? null);
    expect(text("devices-notice")).toContain("will find out the next time it is online");
  });
  it("a 'No' in the system question removes nothing and says so", async () => {
    a.connectorUnpair.mockRejectedValue({ code: "not_confirmed" });
    await open();
    await click(all("devices-remove")[0] ?? null);
    expect(text("devices-error")).toContain("Nothing was removed");
    expect(q("devices-notice")).toBeNull();
    expect(all("devices-row")).toHaveLength(2);
  });
  it("each other refusal has its own words", async () => {
    for (const [code, want] of [
      ["confirm_too_fast", "answered very quickly"],
      ["confirm_wait", "Wait a moment"],
      ["dialog_open", "another question"],
      ["no_peer_named", "no longer paired"],
      ["lapsed", "took too long"],
      ["no_connector", "isn't responding"],
      ["weird", "couldn't finish that"],
    ] as const) {
      for (const c of mounted) void unmount(c);
      mounted = [];
      document.body.innerHTML = "";
      a.connectorUnpair.mockRejectedValueOnce({ code });
      await open();
      await click(all("devices-remove")[0] ?? null);
      expect(text("devices-error"), code).toContain(want);
    }
  });
  it("two presses send one removal", async () => {
    let release: (v: Record<string, unknown>) => void = () => {};
    a.connectorUnpair.mockReturnValue(new Promise((r) => (release = r)));
    await open();
    const b = all("devices-remove")[0] as HTMLButtonElement;
    b.click();
    b.click();
    flushSync();
    await settle();
    expect(a.connectorUnpair).toHaveBeenCalledTimes(1);
    release({});
    await settle();
  });
});

describe("what a removal answered", () => {
  it("'not_paired' and 'paired_again' are not reported as removed", async () => {
    for (const [outcome, want] of [
      ["not_paired", "nothing was changed"],
      ["paired_again", "still here"],
      ["surprise", "got your request"],
    ] as const) {
      for (const c of mounted) void unmount(c);
      mounted = [];
      document.body.innerHTML = "";
      a.connectorUnpair.mockResolvedValueOnce({ outcome });
      await open();
      await click(all("devices-remove")[0] ?? null);
      expect(text("devices-notice"), outcome).toContain(want);
      expect(text("devices-notice"), outcome).not.toContain("was removed");
    }
  });
  it("a notice still being retried says the device will find out later", async () => {
    a.connectorUnpair.mockResolvedValue({ outcome: "unpaired", retrying: true });
    await open();
    await click(all("devices-remove")[0] ?? null);
    expect(text("devices-notice")).toContain("will find out");
  });
  it("a removal the connector has only queued says so", async () => {
    a.connectorUnpair.mockRejectedValue({ code: "queued_waiting" });
    await open();
    await click(all("devices-remove")[0] ?? null);
    expect(text("devices-error")).toContain("got your request");
  });
  it("after a good removal and a failed re-read the old rows are gone, not listed with old access", async () => {
    await open();
    a.connectorPeers.mockRejectedValue({ code: "no_connector" });
    await click(all("devices-remove")[0] ?? null);
    expect(text("devices-notice")).toContain("removed");
    expect(q("devices-row")).toBeNull();
    expect(q("devices-none")).toBeNull();
    expect(text("devices-error")).toContain("isn't responding");
  });
  it("a change the connector announces reads the list again; closing stops listening", async () => {
    let fire: () => void = () => {};
    const un = vi.fn();
    a.onConnectorPeers.mockImplementation(async (h: () => void) => {
      fire = h;
      return un;
    });
    await open();
    const before = a.connectorPeers.mock.calls.length;
    a.connectorGrants.mockResolvedValue({ grants: [GRANTS.grants[0], { ...GRANTS.grants[1], agents: [{ agent_id: "x", holder_state: "active" }] }] });
    fire();
    await settle();
    expect(a.connectorPeers.mock.calls.length).toBe(before + 1);
    expect(all("devices-access").map((e) => clean(e.textContent))).toEqual(["Has access", "Has access"]);
    for (const c of mounted) void unmount(c);
    mounted = [];
    expect(un).toHaveBeenCalled();
  });
  it("Escape is held while a removal runs", async () => {
    a.connectorUnpair.mockReturnValue(new Promise(() => {}));
    await open();
    (all("devices-remove")[0] as HTMLButtonElement).click();
    flushSync();
    const esc = new Event("cancel", { cancelable: true });
    document.body.querySelector("dialog")?.dispatchEvent(esc);
    expect(esc.defaultPrevented).toBe(true);
  });
});

describe("the Settings row", () => {
  it("Settings shows 'See who has access' only when it is given a way in", () => {
    for (const given of [true, false]) {
      for (const c of mounted) void unmount(c);
      mounted = [];
      document.body.innerHTML = "";
      mounted.push(
        mount(SettingsDialog, {
          target: document.body,
          props: { onClose: vi.fn(), onEraseRelay: vi.fn(), onFeedback: vi.fn(), onRotation: vi.fn(), onRemoveSharing: vi.fn(), onSeeDevices: given ? vi.fn() : undefined },
        }),
      );
      flushSync();
      expect(q("see-devices-open") !== null, String(given)).toBe(given);
    }
  });
});


describe("G23S4", () => {
  it("N2: an answer without its list is never 'No devices' or 'No access'", async () => {
    a.connectorPeers.mockResolvedValue({});
    await open();
    expect(q("devices-none")).toBeNull();
    expect(q("devices-error")).not.toBeNull();
    for (const c of mounted) void unmount(c);
    mounted = [];
    document.body.innerHTML = "";
    a.connectorPeers.mockResolvedValue(PEERS);
    for (const grants of [{}, { grants: null }, { grants: [7] }, { grants: [], omitted: { grants: 2 } }]) {
      a.connectorGrants.mockResolvedValue(grants as never);
      await open();
      expect(all("devices-access").map((e) => clean(e.textContent))).toEqual(["Batonly can't tell", "Batonly can't tell"]);
    for (const c of mounted) void unmount(c);
    mounted = [];
    document.body.innerHTML = "";
    }
    expect(readDevices({ peers: [7] }, GRANTS).incomplete).toBe(true);
  });
  it("N3: an older read that lands last changes nothing, and a new read clears the old error", async () => {
    let fail: (e: unknown) => void = () => {};
    a.connectorPeers.mockReturnValueOnce(new Promise((_, reject) => (fail = reject)));
    await open();
    await click(q("devices-again"));
    expect(all("devices-row")).toHaveLength(2);
    fail({ code: "unreachable" });
    await settle();
    expect(all("devices-row")).toHaveLength(2);
    expect(q("devices-error")).toBeNull();
    a.connectorPeers.mockRejectedValueOnce({ code: "unreachable" });
    await click(q("devices-again"));
    expect(q("devices-error")).not.toBeNull();
    a.connectorPeers.mockReturnValueOnce(new Promise(() => {}));
    await click(q("devices-again"));
    expect(q("devices-error")).toBeNull();
  });
  it("N4: a grant still being revoked is not 'No access'", async () => {
    a.connectorGrants.mockResolvedValue({ grants: [{ peer: "dev-a", grant: {}, agents: [{ agent_id: "x", holder_state: "revoking" }] }] });
    await open();
    expect(all("devices-access").map((e) => clean(e.textContent))).toEqual(["Access is ending", "No access"]);
  });
  it("N6: access held by a device the list can't show is listed and can be ended, on a second press", async () => {
    a.connectorPeers.mockResolvedValue({ peers: [], unreadable: 1 });
    a.connectorGrants.mockResolvedValue({ grants: [GRANTS.grants[0]] });
    a.connectorGrantRevoke.mockResolvedValue({});
    await open();
    expect(text("devices-name")).toContain("can't show the details");
    expect(text("devices-access")).toBe("Has access");
    await click(q("devices-end"));
    expect(a.connectorGrantRevoke).not.toHaveBeenCalled();
    await confirmEnd();
    expect(a.connectorGrantRevoke).toHaveBeenCalledWith("dev-a");
    expect(text("devices-notice")).toContain("was ended");
  });
  it("N1: a name that spells the own-device mark does not get the mark", async () => {
    a.connectorPeers.mockResolvedValue({ peers: [{ peer: "dev-a", name: "Phone (your own device)", own_device: false }] });
    await open();
    expect(q("devices-own")).toBeNull();
  });
  it("S6: two devices with one name have different rows and button names", async () => {
    const twin = (peer: string, paired_at: string) => ({ peer, name: "Phone", paired_at, own_device: true });
    a.connectorPeers.mockResolvedValue({ peers: [twin("a", "2026-12-08T09:00:00Z"), twin("b", "2026-12-08T15:30:00Z"), twin("c", "x"), twin("d", "y")] });
    await open();
    const labels = all("devices-remove").map((e) => e.getAttribute("aria-label"));
    expect(new Set(labels).size).toBe(4);
    expect(labels[0]).toContain("Paired 8 Dec 2026");
  });
  it("N10: the first listener is released when the second can't start", async () => {
    const un = vi.fn();
    a.onConnectorPeers.mockResolvedValue(un);
    a.onConnectorGrants.mockRejectedValue(new Error("no"));
    await open();
    expect(un).toHaveBeenCalled();
  });
  it("N11: a dialog closed another way during a removal comes back and shows the result", async () => {
    let done: (v: Record<string, unknown>) => void = () => {};
    a.connectorUnpair.mockReturnValue(new Promise((resolve) => (done = resolve)));
    const { onClose } = await open();
    await click(all("devices-remove")[0] ?? null);
    const dialog = document.body.querySelector("dialog")!;
    dialog.close();
    flushSync();
    expect(onClose).not.toHaveBeenCalled();
    expect(dialog.hasAttribute("open")).toBe(true);
    done({ outcome: "unpaired" });
    await settle();
    expect(q("devices-notice")).not.toBeNull();
  });
  it("S7: the first focus is Close, which changes nothing", async () => {
    await open();
    expect(document.activeElement).toBe(q("devices-close"));
  });
  it("N7: a removal queued for a connector that is not running says when it happens", async () => {
    a.connectorUnpair.mockRejectedValue({ code: "queued_not_running" });
    await open();
    await click(all("devices-remove")[0] ?? null);
    expect(text("devices-error")).toContain("when sharing runs again");
  });
  it("N8: an unreachable connector points to turning sharing on", async () => {
    a.connectorPeers.mockRejectedValue({ code: "connector_not_running" });
    await open();
    expect(text("devices-error")).toContain('“My agent”');
  });
  it("N12: names keep their combining marks, with one fallback for both screens", () => {
    expect(deviceName("मीरा")).toBe("मीरा");
    expect(deviceName("<<>>")).toBe("A device with no name");
    expect(pairedNames({ peers: [{ name: "मीरा", own_device: true }] })?.names).toEqual(["मीरा"]);
  });
});

describe("G23S5", () => {
  it("E1: arming moves focus to Keep access, so a repeated press keeps it", async () => {
    a.connectorPeers.mockResolvedValue({ peers: [], unreadable: 1 });
    a.connectorGrants.mockResolvedValue({ grants: [GRANTS.grants[0]] });
    await open();
    await click(q("devices-end"));
    expect(document.activeElement).toBe(q("devices-keep"));
    await click(document.activeElement as HTMLElement);
    expect(a.connectorGrantRevoke).not.toHaveBeenCalled();
    expect(q("devices-end-yes")).toBeNull();
  });
  it("E1: the question lapses, and a new read withdraws it", async () => {
    a.connectorPeers.mockResolvedValue({ peers: [], unreadable: 1 });
    a.connectorGrants.mockResolvedValue({ grants: [GRANTS.grants[0]] });
    await open();
    vi.useFakeTimers();
    try {
      await click(q("devices-end"));
      vi.advanceTimersByTime(10_000);
      flushSync();
      expect(q("devices-end-yes")).toBeNull();
    } finally {
      vi.useRealTimers();
    }
    await click(q("devices-end"));
    await click(q("devices-again"));
    expect(q("devices-end-yes")).toBeNull();
    expect(a.connectorGrantRevoke).not.toHaveBeenCalled();
  });
  it.each([
    ["connect_failed", "devices-error", "can't tell whether"],
    ["something_new", "devices-error", "can't tell whether"],
    ["revocation_in_progress", "devices-notice", "got your request"],
    ["queued_waiting", "devices-notice", "got your request"],
    ["queued_not_running", "devices-notice", "when sharing runs again"],
  ])("E2: an End answered %s says only what is known", async (code, where, words) => {
    a.connectorPeers.mockResolvedValue({ peers: [], unreadable: 1 });
    a.connectorGrants.mockResolvedValue({ grants: [GRANTS.grants[0]] });
    a.connectorGrantRevoke.mockRejectedValue({ code });
    await open();
    await click(q("devices-end"));
    await confirmEnd();
    expect(text(where)).toContain(words);
    expect(document.body.textContent).not.toContain("That device's access was ended.");
    expect(document.body.textContent).not.toContain("couldn't end");
  });
  it("S3: an expired grant still held is ending, and an unreadable one is not 'No access'", async () => {
    a.connectorGrants.mockResolvedValue({
      grants: [
        { peer: "dev-a", grant: {}, agents: [{ agent_id: "x", holder_state: "active_expired" }] },
        { peer: "dev-b", grant: {}, agents: null },
      ],
    });
    await open();
    expect(all("devices-access").map((e) => clean(e.textContent))).toEqual(["Access is ending", "Batonly can't tell"]);
  });
  it("S4: access left for a device a complete list does not have is still shown", async () => {
    a.connectorPeers.mockResolvedValue({ peers: [] });
    a.connectorGrants.mockResolvedValue({ grants: [{ peer: "dev-z", grant: {}, agents: [{ holder_state: "revoking" }] }] });
    await open();
    expect(q("devices-none")).toBeNull();
    expect(text("devices-access")).toBe("Access is ending");
  });
  it("S5: stacked marks are capped, loose ones dropped, real names kept", () => {
    const stacked = "a" + "\u0301".repeat(39);
    expect(deviceName(stacked).length).toBeLessThanOrEqual(4);
    expect(deviceName("\u0301\u0301Bo")).toBe("Bo");
    expect(deviceName("मीरा")).toBe("मीरा");
    expect(pairedNames({ peers: [{ name: stacked, own_device: true }] })?.names[0]?.length).toBeLessThanOrEqual(4);
  });
  it("K1: a name that spells the mark is quoted; only a real own device's button says the mark", async () => {
    a.connectorPeers.mockResolvedValue({
      peers: [
        { peer: "dev-a", name: "Phone (your own device)", own_device: false },
        { peer: "dev-b", name: "Spare", own_device: true },
      ],
    });
    await open();
    // C49 part 4b: a person's row is named through personName, so a device's own name can't spell the mark there.
    expect(clean(all("devices-name")[0]?.textContent)).toBe("A friend");
    const labels = all("devices-remove").map((e) => e.getAttribute("aria-label"));
    expect(labels).toEqual(["Remove this device: your own device, Spare"]);
  });
  it("K6: a removal whose answer was lost says it can't tell", async () => {
    a.connectorUnpair.mockRejectedValue({ code: "connect_failed" });
    await open();
    await click(all("devices-remove")[0] ?? null);
    expect(text("devices-error")).toContain("can't tell whether that device was removed");
  });
});

describe("G23S6", () => {
  it("N1: a Yes pressed in the same gesture as the question does nothing", async () => {
    a.connectorPeers.mockResolvedValue({ peers: [], unreadable: 1 });
    a.connectorGrants.mockResolvedValue({ grants: [GRANTS.grants[0]] });
    await open();
    await click(q("devices-end"));
    await click(q("devices-end-yes"));
    expect(a.connectorGrantRevoke).not.toHaveBeenCalled();
    await confirmEnd();
    expect(a.connectorGrantRevoke).toHaveBeenCalledTimes(1);
  });
  it("N1: the question keeps the row's cells; Keep access takes the pressed one", async () => {
    a.connectorPeers.mockResolvedValue({ peers: [], unreadable: 1 });
    a.connectorGrants.mockResolvedValue({ grants: [GRANTS.grants[0]] });
    await open();
    const row = () => q("devices-row") as HTMLElement;
    const cells = () => [...row().children].map((c) => c.className.split(" ")[0]);
    const sizers = (cell: string) => [...row().querySelectorAll(`.${cell} > *`)].map((e) => clean(e.textContent)).sort();
    const before = { cells: cells(), mid: sizers("mid") };
    await click(q("devices-end"));
    expect({ cells: cells(), mid: sizers("mid") }).toEqual(before);
    // The first button is still there, hidden, so the cell keeps its size.
    const act = row().querySelector(".act") as HTMLElement;
    expect(act.querySelector(".reserve")?.textContent).toBe("End its access…");
    expect(act.querySelector('[data-testid="devices-keep"]')).not.toBeNull();
    expect(act.querySelector('[data-testid="devices-end-yes"]')).toBeNull();
  });
  it("N2: both answers name the device, and focus comes back to the row", async () => {
    a.connectorPeers.mockResolvedValue({ peers: [], unreadable: 1 });
    a.connectorGrants.mockResolvedValue({ grants: [GRANTS.grants[0]] });
    await open();
    await click(q("devices-end"));
    for (const id of ["devices-keep", "devices-end-yes"]) expect(q(id)?.getAttribute("aria-label")).toContain("can't show the details of");
    await click(q("devices-keep"));
    expect(document.activeElement).toBe(q("devices-end"));
    vi.useFakeTimers();
    try {
      await click(q("devices-end"));
      await vi.advanceTimersByTimeAsync(10_000);
      flushSync();
      expect(document.activeElement).toBe(q("devices-end"));
    } finally {
      vi.useRealTimers();
    }
    await click(q("devices-end"));
    a.connectorPeers.mockResolvedValue({ peers: [] });
    a.connectorGrants.mockResolvedValue({ grants: [] });
    await confirmEnd();
    expect(document.activeElement).toBe(q("devices-close"));
  });
  it.each([
    "Phone (your  own device)",
    "Phone (your\u00a0own device)",
    "Phone (yo\u034fur ow\ufe0fn device)",
    "Phone (y\u043eur \u043ewn devic\u0435)",
  ])("N3: %j is quoted as reading like the mark", async (name) => {
    // C49 part 4b: only an own device's row draws the device's own name; it is quoted there too.
    a.connectorPeers.mockResolvedValue({ peers: [{ peer: "dev-a", name, own_device: true }] });
    await open();
    expect(clean(q("devices-name")?.textContent)).toMatch(/^\u201c.*\u201d$/);
  });
  it("N3: names that draw alike are told apart", () => {
    expect(deviceName("My  Phone")).toBe("My Phone");
    expect(deviceName("My\u3164 ! Phone")).toBe("My Phone");
  });
  it("N4/N5: a name of marks only has no name; a long one is cut between letters", () => {
    expect(pairedNames({ peers: [{ name: "\u0301\u0301", own_device: true }] })?.names).toEqual(pairedNames({ peers: [{ own_device: true }] })?.names);
    const wide = "\u{20000}".repeat(50);
    expect(deviceName(wide)).toBe("\u{20000}".repeat(37) + "...");
  });
  it("T2: Escape and close are held while an end is under way", async () => {
    a.connectorPeers.mockResolvedValue({ peers: [], unreadable: 1 });
    a.connectorGrants.mockResolvedValue({ grants: [GRANTS.grants[0]] });
    let done: (v: Record<string, unknown>) => void = () => {};
    a.connectorGrantRevoke.mockReturnValue(new Promise((resolve) => (done = resolve)));
    await open();
    await click(q("devices-end"));
    await confirmEnd();
    const dialog = document.body.querySelector("dialog") as HTMLDialogElement;
    const escape = new Event("cancel", { cancelable: true });
    dialog.dispatchEvent(escape);
    expect(escape.defaultPrevented).toBe(true);
    dialog.close();
    flushSync();
    expect(dialog.hasAttribute("open")).toBe(true);
    done({});
    for (let i = 0; i < 10; i++) await Promise.resolve();
    flushSync();
    expect(text("devices-notice")).toContain("was ended");
  });
});

describe("G23S7", () => {
  it("F1: asking about a second row leaves the focus on that row's Keep access", async () => {
    a.connectorPeers.mockResolvedValue({ peers: [], unreadable: 2 });
    a.connectorGrants.mockResolvedValue({ grants: [GRANTS.grants[0], { ...GRANTS.grants[0], peer: "dev-z" }] });
    await open();
    await click(all("devices-end")[0] ?? null);
    // A click that does not move focus, as in the Mac's web view.
    await click(all("devices-end")[0] ?? null);
    for (let i = 0; i < 5; i++) await Promise.resolve();
    flushSync();
    expect(all("devices-row")[1]?.contains(q("devices-keep"))).toBe(true);
    expect(document.activeElement).toBe(q("devices-keep"));
  });
  it("F2: composed and decomposed spellings are one name, so the rows are told apart", () => {
    const one = "Jos\u00e9";
    const two = "Jose\u0301";
    expect(deviceName(two)).toBe(deviceName(one));
    const at = "2026-12-01T10:00:00Z";
    const rows = deviceRows({ peers: [{ peer: "a", name: one, paired_at: at, own_device: true }, { peer: "b", name: two, paired_at: at, own_device: true }] }, { grants: [] });
    expect(new Set(rows.map((r) => `${r.name} ${r.paired}`)).size).toBe(2);
  });
  it("F3: removing one device withdraws a question about another", async () => {
    a.connectorPeers.mockResolvedValue({ peers: [PEERS.peers[1]], unreadable: 1 });
    a.connectorGrants.mockResolvedValue({ grants: [{ ...GRANTS.grants[0], peer: "dev-z" }] });
    a.connectorUnpair.mockReturnValue(new Promise(() => {}));
    await open();
    await click(q("devices-end"));
    await click(q("devices-remove"));
    expect(q("devices-end-yes")).toBeNull();
  });
  it.each(["Phone y0ur 0wn dev1ce", "Phone your own dev\u0131ce", "Phone \u03a5OUR OWN DEVICE"])("F6: %j is quoted", async (name) => {
    a.connectorPeers.mockResolvedValue({ peers: [{ peer: "dev-a", name, own_device: true }] });
    await open();
    expect(clean(q("devices-name")?.textContent)).toMatch(/^\u201c.*\u201d$/);
  });
});

describe("G23S8", () => {
  it("N1: a dropped character between a letter and its mark leaves no second spelling", () => {
    expect(deviceName("Jose!\u0301")).toBe(deviceName("Jos\u00e9"));
    expect(pairedNames({ peers: [{ name: "Jose@\u0301", own_device: true }] })?.names).toEqual(["Jos\u00e9"]);
  });
  it.each(["Phone your OW\u039d device", "Phone your own d\u0395vice", "Phone your own devlce"])("F6: %j is quoted", async (name) => {
    a.connectorPeers.mockResolvedValue({ peers: [{ peer: "dev-a", name, own_device: true }] });
    await open();
    expect(clean(q("devices-name")?.textContent)).toMatch(/^\u201c.*\u201d$/);
  });
  it.each([
    ["Anna", "\u0410nna"],
    ["\ufb01ona", "fiona"],
    ["\uff21nna", "Anna"],
  ])("N2: %j and %j are told apart, and drawn as they are", (one, other) => {
    const at = "2026-12-01T10:00:00Z";
    const rows = deviceRows({ peers: [{ peer: "a", name: one, paired_at: at, own_device: true }, { peer: "b", name: other, paired_at: at, own_device: true }] }, { grants: [] });
    expect(rows.map((r) => r.name)).toEqual([deviceName(one), deviceName(other)]);
    expect(new Set(rows.map((r) => r.paired)).size).toBe(2);
  });
  it("N4: after a removal started from another row's question, focus is on a live control", async () => {
    a.connectorPeers.mockResolvedValue({ peers: [PEERS.peers[1]], unreadable: 1 });
    a.connectorGrants.mockResolvedValue({ grants: [{ ...GRANTS.grants[0], peer: "dev-z" }] });
    await open();
    await click(q("devices-end"));
    await click(q("devices-remove"));
    for (let i = 0; i < 10; i++) await Promise.resolve();
    flushSync();
    expect(document.activeElement).toBe(q("devices-remove"));
  });
  it("N3: a question asked while the list is read again keeps the focus on its own row", async () => {
    a.connectorPeers.mockResolvedValue({ peers: [], unreadable: 2 });
    a.connectorGrants.mockResolvedValue({ grants: [GRANTS.grants[0], { ...GRANTS.grants[0], peer: "dev-z" }] });
    await open();
    await click(all("devices-end")[0] ?? null);
    let read: (v: Record<string, unknown>) => void = () => {};
    a.connectorPeers.mockReturnValue(new Promise<Record<string, unknown>>((resolve) => (read = resolve)));
    await confirmEnd();
    await click(all("devices-end")[1] ?? null);
    read({ peers: [], unreadable: 2 });
    for (let i = 0; i < 10; i++) await Promise.resolve();
    flushSync();
    expect(all("devices-row")[1]?.contains(document.activeElement)).toBe(true);
  });
  it("N5: focus moved elsewhere while an end runs stays there", async () => {
    a.connectorPeers.mockResolvedValue({ peers: [], unreadable: 2 });
    a.connectorGrants.mockResolvedValue({ grants: [GRANTS.grants[0], { ...GRANTS.grants[0], peer: "dev-z" }] });
    let done: (v: Record<string, unknown>) => void = () => {};
    a.connectorGrantRevoke.mockReturnValue(new Promise((resolve) => (done = resolve)));
    await open();
    await click(all("devices-end")[0] ?? null);
    await confirmEnd();
    const elsewhere = document.body.appendChild(document.createElement("input"));
    elsewhere.focus();
    done({});
    for (let i = 0; i < 10; i++) await Promise.resolve();
    flushSync();
    expect(document.activeElement).toBe(elsewhere);
  });
  it("N5: the idle row holds the hidden answer, and returning focus does not scroll", async () => {
    a.connectorPeers.mockResolvedValue({ peers: [], unreadable: 2 });
    a.connectorGrants.mockResolvedValue({ grants: [GRANTS.grants[0], { ...GRANTS.grants[0], peer: "dev-z" }] });
    await open();
    expect(q("devices-row")?.querySelector(".act .reserve")?.textContent).toBe("Keep access");
    await click(q("devices-end"));
    const focus = vi.spyOn(HTMLElement.prototype, "focus");
    await click(q("devices-keep"));
    for (let i = 0; i < 5; i++) await Promise.resolve();
    expect(focus).toHaveBeenCalledWith({ preventScroll: true });
    focus.mockRestore();
  });
  it("N5: a second row asked from its own focused button ends on its Keep access", async () => {
    a.connectorPeers.mockResolvedValue({ peers: [], unreadable: 2 });
    a.connectorGrants.mockResolvedValue({ grants: [GRANTS.grants[0], { ...GRANTS.grants[0], peer: "dev-z" }] });
    await open();
    await click(all("devices-end")[0] ?? null);
    const second = all("devices-end")[0] as HTMLButtonElement;
    second.focus();
    await click(second);
    for (let i = 0; i < 5; i++) await Promise.resolve();
    flushSync();
    expect(document.activeElement).toBe(q("devices-keep"));
    expect(all("devices-row")[1]?.contains(document.activeElement)).toBe(true);
  });
});
