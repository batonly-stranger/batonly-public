// @vitest-environment happy-dom
//
// C46 (#1447, Should): Open on a card in "In your hand" that can't open the card's box says why under that card, in
// Dee's words, in the grey of the other state lines; the line goes at the next press of Open. Through the real App
// with the Rust side (lib/api) replaced.
import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi, type Mock } from "vitest";
import type { api as realApi } from "../lib/api";
import { kept } from "../lib/kept";
import { OPEN_BUSY, OPEN_FAILED, OPEN_GONE, OPEN_NOT_WORKING, OPEN_OFF, OPEN_OFF_LINUX } from "../lib/openCardLine";

type Name = keyof typeof realApi;
const api = vi.hoisted(() => {
  const made: Record<string, Mock> = {};
  return new Proxy(made, {
    get(target, key: string) {
      target[key] ??= vi.fn();
      return target[key];
    },
  }) as unknown as Record<Name, Mock>;
});
vi.mock("../lib/api", () => ({ api }));

import App from "../App.svelte";

const LISTENERS: Name[] = [
  "onTaskUpdated", "onAgentsChanged", "onPeersChanged", "onReverifyChanged", "onUpdateAvailable", "onPairLink", "onOwnLink",
  "onOpenTarget", "onBackgroundNote", "onApprovalsUpdated", "onStatusChanged", "onPairingChanged",
  "onConnectorActivity",
  "onConnectorPeers",
  "onConnectorNotices",
];
let app: Record<string, unknown> | null = null;

async function settle() {
  for (let i = 0; i < 10; i++) {
    await Promise.resolve();
    flushSync();
  }
}
// Two cards waiting for the owner, as the connector lists them.
const card = (task_id: string, text: string) => ({ task_id, text, card_name: "Trip", requester_kind: "friend", parts: [] });
const READS = { available: true, running: true, problem: null, items: [card("t-1", "Plan the trip"), card("t-2", "Book a table")] };

beforeEach(() => {
  localStorage.clear();
  kept.clear();
  for (const f of Object.values(api)) f.mockReset();
  for (const name of LISTENERS) api[name].mockImplementation(() => Promise.resolve(() => {}));
  for (const n of ["agents", "peers", "reverifications", "tasks", "inviteJoins", "friendAgentRemovals"] as Name[]) {
    api[n].mockResolvedValue([]);
  }
  for (const n of ["takePairLink", "updateCheck", "takeOpenTarget", "pairingState", "pairingQr", "pairLinkRelay", "explainReason", "keyLimits", "autoPay", "connectorActivity", "connectorPeers"] as Name[]) api[n].mockResolvedValue(null);
  api.billingStatus.mockResolvedValue({ needed: false, state: "not_set", last4: null, problem: null, exposed_dir: null });
  api.appInfo.mockResolvedValue({ version: "0.1.0", backend: "relay", results_dir: "/tmp/batonly" });
  api.warnings.mockResolvedValue({ lines: [], clock_off: false });
  api.backgroundSettings.mockResolvedValue({ keep_running: false });
  api.approvals.mockResolvedValue(READS);
  api.ownerHand.mockResolvedValue({ askEachTask: true, cardsWaiting: 2 });
});
afterEach(() => {
  vi.restoreAllMocks();
  if (app) void unmount(app);
  app = null;
  document.body.innerHTML = "";
});

async function open() {
  app = mount(App, { target: document.body });
  flushSync();
  await settle();
}
const row = (text: string) =>
  [...document.body.querySelectorAll<HTMLElement>('[data-testid="in-your-hand"] li')].find((li) => li.textContent?.includes(text))!;
const pressOpen = async (text: string) => {
  row(text).querySelector("button")!.click();
  await settle();
};
const lineUnder = (text: string) => row(text).querySelector('[data-testid="open-failed"]');

describe("Open on a card that can't open its box", () => {
  it.each([
    ["no_connector", OPEN_FAILED],
    ["busy", OPEN_BUSY],
    ["unknown_task", OPEN_GONE],
    ["window_failed", OPEN_FAILED],
  ])("%s: one plain grey line under that card, and none under the other", async (code, line) => {
    api.cardBoxOpen.mockRejectedValue({ code, params: {} });
    await open();
    await pressOpen("Plan the trip");
    expect(api.cardBoxOpen).toHaveBeenCalledWith("t-1");
    const said = lineUnder("Plan the trip")!;
    expect(said.textContent).toBe(line);
    // The grey of the other state lines, not an error.
    expect(said.classList.contains("state")).toBe(true);
    expect(said.getAttribute("role")).toBe("status");
    expect(document.body.querySelectorAll('[data-testid="open-failed"]')).toHaveLength(1);
    expect(lineUnder("Book a table")).toBeNull();
  });

  const MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15";
  const WIN = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Edg/120";
  const LINUX = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15";
  it.each([
    ["disabled", MAC, OPEN_OFF],
    ["disabled", WIN, OPEN_OFF],
    ["disabled", LINUX, OPEN_OFF_LINUX],
    ["installed_stopped", MAC, OPEN_NOT_WORKING],
    ["installed_stopped", LINUX, OPEN_NOT_WORKING],
  ])("connector_not_running with sharing %s on %s: the line of what My agent shows", async (state, ua, line) => {
    vi.spyOn(navigator, "userAgent", "get").mockReturnValue(ua);
    api.cardBoxOpen.mockRejectedValue({ code: "connector_not_running", params: {} });
    await open();
    api.connectorState.mockResolvedValue({ state });
    await pressOpen("Plan the trip");
    expect(lineUnder("Plan the trip")!.textContent).toBe(line);
  });

  it("connector_not_running when the state can't be read: the not-working line, as the switch shows its box then", async () => {
    api.cardBoxOpen.mockRejectedValue({ code: "connector_not_running", params: {} });
    await open();
    api.connectorState.mockRejectedValue({ code: "connect_failed", params: {} });
    await pressOpen("Plan the trip");
    expect(lineUnder("Plan the trip")!.textContent).toBe(OPEN_NOT_WORKING);
  });

  it("the line goes at the next press of Open, and stays gone when the box opens", async () => {
    api.cardBoxOpen.mockRejectedValueOnce({ code: "busy", params: {} });
    await open();
    await pressOpen("Plan the trip");
    expect(lineUnder("Plan the trip")!.textContent).toBe(OPEN_BUSY);

    let opened!: () => void;
    api.cardBoxOpen.mockImplementationOnce(() => new Promise<void>((r) => (opened = r)));
    row("Plan the trip").querySelector("button")!.click();
    flushSync();
    // Gone at the press, before the answer.
    expect(lineUnder("Plan the trip")).toBeNull();
    opened();
    await settle();
    expect(lineUnder("Plan the trip")).toBeNull();
  });

  it("a second refusal says its own case", async () => {
    api.cardBoxOpen.mockRejectedValueOnce({ code: "busy", params: {} }).mockRejectedValueOnce({ code: "window_failed", params: {} });
    await open();
    await pressOpen("Plan the trip");
    expect(lineUnder("Plan the trip")!.textContent).toBe(OPEN_BUSY);
    row("Plan the trip").querySelector("button")!.click();
    flushSync();
    expect(lineUnder("Plan the trip")).toBeNull();
    await settle();
    expect(lineUnder("Plan the trip")!.textContent).toBe(OPEN_FAILED);
  });

  it("a slow refusal of an older press says nothing once Open was pressed again", async () => {
    let refuseFirst!: () => void;
    api.cardBoxOpen
      .mockImplementationOnce(() => new Promise<void>((_, no) => (refuseFirst = () => no({ code: "busy", params: {} }))))
      .mockResolvedValueOnce(undefined);
    await open();
    row("Plan the trip").querySelector("button")!.click();
    flushSync();
    await pressOpen("Plan the trip");
    refuseFirst();
    await settle();
    expect(lineUnder("Plan the trip")).toBeNull();
  });

  it("an Open that opens the box says nothing", async () => {
    api.cardBoxOpen.mockResolvedValue(undefined);
    await open();
    await pressOpen("Plan the trip");
    expect(document.body.querySelector('[data-testid="open-failed"]')).toBeNull();
  });
});
