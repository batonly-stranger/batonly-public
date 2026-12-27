// @vitest-environment happy-dom
//
// C44 part 2 on C52's switch (Dee, 16 Dec, rows 2, 6 and 7): in Settings, "Sharing is on." says first that it stays on
// with the window closed; a turn-off that didn't go through names "Take sharing off this computer" only where that row
// is in the same part; a turn-on that didn't open shows the cause's box, or Dee's fixed line where the box has no words.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({
  connectorState: vi.fn(),
  connectorTurnOff: vi.fn(),
  connectorStartError: vi.fn(async () => null),
  shareOpenclawPutBackFailed: vi.fn(async () => ({ failed: false })),
  sharingOpen: vi.fn(async () => {}),
}));
vi.mock("../lib/api", () => ({ api }));

import SharingSwitch from "./SharingSwitch.svelte";

let mounted: Record<string, unknown>[] = [];
const settle = async () => {
  for (let i = 0; i < 10; i++) {
    await Promise.resolve();
    flushSync();
  }
};
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const text = (id: string) => q(id)?.textContent?.replace(/\s+/g, " ").trim() ?? "";
const ON = { state: "running", setup: { state: "installed", running: true, unit_problem: null }, source: "installed_unit", notes: [] };
const NEVER = { state: "not_set_up", setup: null, source: null, notes: [] };

async function open(st: unknown, props: Record<string, unknown> = {}) {
  api.connectorState.mockResolvedValue(st);
  mounted.push(mount(SharingSwitch, { target: document.body, props: { onTurnOn: vi.fn(), ...props } }));
  await settle();
}
beforeEach(() => vi.clearAllMocks());
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
});

it("row 2: in Settings the sentence starts with what keeps it on; elsewhere the two sentences stay", async () => {
  await open(ON, { settings: true });
  expect(text("sharing-switch-text")).toBe(
    "It stays on while Batonly's window is closed and after you restart the computer. Turning it off keeps everything set up. Cards that are with your agent stop.",
  );
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
  await open(ON);
  expect(text("sharing-switch-text")).toBe("Turning it off keeps everything set up. Cards that are with your agent stop.");
});

it.each([
  [true, "Batonly couldn't turn sharing off. Try again, or choose “Take sharing off this computer”."],
  [false, "Batonly couldn't turn sharing off. Try again."],
])("row 6: a turn-off that didn't go through, take-off row in the same part: %s", async (takeOffHere, line) => {
  await open(ON, { settings: true, takeOffHere });
  api.connectorTurnOff.mockRejectedValue({ code: "service_manager_failed" });
  (q("sharing-switch-off") as HTMLButtonElement).click();
  await settle();
  expect(text("sharing-switch-failed")).toBe(line);
});

it("row 7: a turn-on whose cause has no words says Dee's line alone, and a press that opens clears it", async () => {
  const openSetup = vi.fn().mockRejectedValueOnce({ code: "zz_no_words_for_this" }).mockResolvedValueOnce(undefined);
  await open(NEVER, { openSetup, settings: true });
  (q("sharing-switch-on") as HTMLButtonElement).click();
  await settle();
  expect(text("sharing-switch-on-failed")).toBe("Batonly couldn't turn sharing on. Try again.");
  expect(q("sharing-switch-open-failed")).toBeNull();
  (q("sharing-switch-on") as HTMLButtonElement).click();
  await settle();
  expect(q("sharing-switch-on-failed")).toBeNull();
});

it("row 7: a cause with words keeps its box, and Dee's line is not beside it", async () => {
  await open(NEVER, { openSetup: vi.fn().mockRejectedValue({ code: "identity_error" }) });
  (q("sharing-switch-on") as HTMLButtonElement).click();
  await settle();
  expect(q("sharing-switch-open-failed")).not.toBeNull();
  expect(q("sharing-switch-on-failed")).toBeNull();
});
