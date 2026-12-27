// @vitest-environment happy-dom
//
// C52 (#1453): Settings, Sharing. The one switch at its top (no bordered section, no rule of its own), the removal
// last and quiet under Dee's new words, and on Linux the switch alone.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({
  setKeepRunning: vi.fn(),
  onBackgroundNote: vi.fn().mockResolvedValue(() => {}),
  backgroundSettings: vi.fn().mockResolvedValue({}),
  keyLimits: vi.fn().mockResolvedValue(null),
  connectorState: vi.fn(),
  connectorTurnOff: vi.fn(),
  connectorStartError: vi.fn(async () => null),
  shareOpenclawPutBackFailed: vi.fn(async () => ({ failed: false })),
  sharingOpen: vi.fn(async () => {}),
}));
vi.mock("../lib/api", () => ({ api }));

import SettingsDialog from "./SettingsDialog.svelte";

let mounted: Record<string, unknown>[] = [];
const settle = async () => {
  for (let i = 0; i < 10; i++) {
    await Promise.resolve();
    flushSync();
  }
};
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const clean = (s: string | null | undefined) => s?.replace(/\s+/g, " ").trim() ?? "";

const ON = { state: "running", setup: { state: "installed", running: true, unit_problem: null }, source: "installed_unit", notes: [] };

async function open(props: Record<string, unknown>) {
  mounted.push(
    mount(SettingsDialog, {
      target: document.body,
      props: { onClose: vi.fn(), onEraseRelay: vi.fn(), onFeedback: vi.fn(), onRotation: vi.fn(), ...props },
    }),
  );
  await settle();
}

/** The elements of the Sharing part, from its heading to the next heading. */
function sharingPart(): Element[] {
  const heading = document.getElementById("settings-sharing");
  const out: Element[] = [];
  for (let e = heading?.nextElementSibling ?? null; e && e.tagName !== "H3"; e = e.nextElementSibling) out.push(e);
  return out;
}

beforeEach(() => {
  vi.clearAllMocks();
  api.connectorState.mockResolvedValue(ON);
});
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
});

describe("Settings, Sharing (C52)", () => {
  it("starts with the switch, has no bordered section or rule, and ends with the removal under Dee's words", async () => {
    const onRemoveSharing = vi.fn();
    await open({ onRemoveSharing, onSeeDevices: vi.fn(), onTurnOn: vi.fn() });
    const part = sharingPart();
    expect(part[0]?.getAttribute("data-testid")).toBe("sharing-switch");
    expect(clean(q("sharing-switch-line")?.textContent)).toBe("Sharing is on.");
    // The terms screen's bordered section (and its rule) is not here, nor any rule or empty line.
    expect(q("terms-sharing")).toBeNull();
    expect(part.some((e) => e.tagName === "HR" || e.tagName === "SECTION")).toBe(false);
    expect(part.some((e) => clean(e.textContent) === "" && e.tagName === "P")).toBe(false);
    const last = part.at(-1)!;
    expect(clean(last.textContent)).toBe(
      "Turns sharing off and removes what Batonly set up to run it. Your friends keep their access and can pass cards again when you turn sharing back on. Take sharing off this computer…",
    );
    (last.querySelector("[data-testid=remove-sharing-open]") as HTMLButtonElement).click();
    expect(onRemoveSharing).toHaveBeenCalledTimes(1);
  });
  it("'Turn sharing on' goes to today's turn-on screen", async () => {
    api.connectorState.mockResolvedValue({ state: "disabled", setup: { state: "disabled" }, source: "installed_unit", notes: [] });
    const onTurnOn = vi.fn();
    await open({ onRemoveSharing: vi.fn(), onTurnOn });
    (q("sharing-switch-on") as HTMLButtonElement).click();
    expect(onTurnOn).toHaveBeenCalledTimes(1);
    expect(api.sharingOpen).not.toHaveBeenCalled();
  });
  it("a fresh install: 'Turn sharing on' opens the sharing window's turn-on, never today's screen, which can't set up", async () => {
    api.connectorState.mockResolvedValue({ state: "not_set_up", setup: null, source: null, notes: [] });
    const onTurnOn = vi.fn();
    await open({ onRemoveSharing: vi.fn(), onTurnOn });
    expect(clean(q("sharing-switch-line")?.textContent)).toBe("Sharing is off. Nobody can pass you a card until you turn it on.");
    (q("sharing-switch-on") as HTMLButtonElement).click();
    await settle();
    expect(api.sharingOpen).toHaveBeenCalledWith("turn_on_ask"); // C108: the question already up
    expect(onTurnOn).not.toHaveBeenCalled();
  });
  it("Linux: the switch alone, whose turn-off asks first", async () => {
    await open({ linuxSharing: true });
    const part = sharingPart();
    expect(part.map((e) => e.getAttribute("data-testid"))).toEqual(["sharing-switch"]);
    expect(q("remove-sharing-open")).toBeNull();
    (q("sharing-switch-off") as HTMLButtonElement).click();
    await settle();
    expect(q("sharing-switch-question")).not.toBeNull();
    expect(api.connectorTurnOff).not.toHaveBeenCalled();
  });
  it("no Sharing part where this window shares nothing", async () => {
    await open({});
    expect(document.getElementById("settings-sharing")).toBeNull();
    expect(q("sharing-switch")).toBeNull();
  });
});
