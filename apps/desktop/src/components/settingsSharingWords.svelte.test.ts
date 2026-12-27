// @vitest-environment happy-dom
//
// C44 part 2 (Dee, point 5): `TermsSharing` in settings mode, which since C52 shows only in the sharing view's
// can't-tell screen (Settings itself has the switch, sharingSwitchDee.svelte.test.ts). Was: Settings, Sharing as the
// offer screen promised it. While on, what keeps it on and what
// turning it off does, and "Turn sharing off"; while off, the off line and "Turn sharing on", which does what the one
// on "My agent" does; and a press of either that didn't go through. One button each way, no second switch.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

vi.mock("../lib/api", () => ({
  api: { connectorState: vi.fn(), connectorTurnOff: vi.fn(), connectorStartError: vi.fn() },
}));

import { api } from "../lib/api";
import { OFF_LINE } from "../lib/myAgent";
import { SETTINGS_OFF_WORDS, TERMS_SHARING_WORDS } from "../lib/shareFlow";
import TermsSharing from "./TermsSharing.svelte";

const mocked = vi.mocked(api);
let mounted: Record<string, unknown>[] = [];
const settle = async () => {
  for (let i = 0; i < 6; i++) await Promise.resolve();
  flushSync();
};
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const on = { state: "running", setup: { state: "installed", running: true, unit_problem: null }, source: "installed_unit", notes: [] };
const off = { state: "disabled", setup: { state: "disabled" }, source: "installed_unit", notes: [] };

async function open(st: unknown, props: Record<string, unknown> = {}) {
  mocked.connectorState.mockResolvedValue(st as never);
  mounted.push(mount(TermsSharing, { target: document.body, props: { settings: true, ...props } }));
  await settle();
}

beforeEach(() => vi.clearAllMocks());
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
});

it("while on: the state line, what keeps it on and what turning it off does, and one button off", async () => {
  await open(on, {});
  expect(q("sharing-state")?.textContent).toBe("Sharing is on.");
  expect(q("terms-sharing-intro")?.textContent).toBe(
    "It stays on while Batonly's window is closed and after you restart the computer. Turning it off keeps everything set up. Cards that are with your agent stop.",
  );
  expect(q("terms-sharing-off")?.textContent?.trim()).toBe(TERMS_SHARING_WORDS.off);
  expect(q("settings-sharing-on")).toBeNull();
  expect(document.body.querySelectorAll("button")).toHaveLength(1);
  expect(document.body.querySelector('input[type="checkbox"]')).toBeNull();
});

it("a turn-off that didn't go through says Dee's line, not the terms screen's", async () => {
  await open(on);
  mocked.connectorTurnOff.mockRejectedValue({ code: "service_manager_failed" });
  (q("terms-sharing-off") as HTMLButtonElement).click();
  await settle();
  expect(q("terms-sharing-failed")?.textContent).toBe("Batonly couldn't turn sharing off. Try again.");
  expect(q("terms-sharing-failed")?.textContent).toBe(SETTINGS_OFF_WORDS.offFailed);
});

it("while off: the off line, and no button on (Settings has the switch for that)", async () => {
  await open(off);
  expect(q("sharing-state")?.textContent).toBe(OFF_LINE);
  expect(q("settings-sharing-on")).toBeNull();
});

it("the terms screen keeps its own off line and failure", async () => {
  mocked.connectorState.mockResolvedValue(on as never);
  mounted.push(mount(TermsSharing, { target: document.body, props: {} }));
  await settle();
  expect(q("sharing-state")).toBeNull();
  expect(q("terms-sharing-intro")?.textContent).toBe(TERMS_SHARING_WORDS.intro);
  mocked.connectorTurnOff.mockRejectedValue({ code: "service_manager_failed" });
  (q("terms-sharing-off") as HTMLButtonElement).click();
  await settle();
  expect(q("terms-sharing-failed")?.textContent).toBe(TERMS_SHARING_WORDS.failed);
});
