// @vitest-environment happy-dom
//
// C107 (#1855): on a 1024x768 Mac screen the Settings sheet ran below the window and could not be closed. The sheet is
// the tall part (the window is 720 high, 480 at least): its height is bounded by the window, its content scrolls, and
// "Close" is outside what scrolls. Escape closes it.

import { readFileSync } from "node:fs";
import { flushSync, mount, unmount } from "svelte";
import { afterEach, describe, expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({
  setKeepRunning: vi.fn(),
  onBackgroundNote: vi.fn().mockResolvedValue(() => {}),
  backgroundSettings: vi.fn().mockResolvedValue({}),
  keyLimits: vi.fn().mockResolvedValue(null),
  connectorState: vi.fn().mockResolvedValue({ state: "disabled", setup: { state: "disabled" }, source: "installed_unit", notes: [] }),
  onConnectorState: vi.fn().mockResolvedValue(() => {}),
  connectorTurnOff: vi.fn(),
  connectorStartError: vi.fn(async () => null),
  shareOpenclawPutBackFailed: vi.fn(async () => ({ failed: false })),
}));
vi.mock("../lib/api", () => ({ api }));

import SettingsDialog from "./SettingsDialog.svelte";

let mounted: Record<string, unknown>[] = [];
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  flushSync();
  document.body.innerHTML = "";
});
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);

function open() {
  const onClose = vi.fn();
  mounted.push(
    mount(SettingsDialog, {
      target: document.body,
      props: { onClose, onEraseRelay: vi.fn(), onFeedback: vi.fn(), onRotation: vi.fn() },
    }),
  );
  flushSync();
  return onClose;
}
const key = (el: Element, k: string) => el.dispatchEvent(new KeyboardEvent("keydown", { key: k, bubbles: true, cancelable: true }));

describe("Settings on a small screen", () => {
  it("the sheet's height is bounded by the window and only its content scrolls", () => {
    const css = readFileSync("src/components/SettingsDialog.svelte", "utf8");
    expect(css).toMatch(/dialog\s*\{[^}]*max-height:\s*min\(90vh,\s*calc\(100dvh - 32px\)\)/);
    expect(css).toMatch(/dialog\s*\{[^}]*overflow:\s*hidden/);
    expect(css).toMatch(/\.body\s*\{[^}]*min-height:\s*0[^}]*overflow-y:\s*auto/);
  });

  it("Close is not inside what scrolls, and closes", () => {
    const onClose = open();
    const scroll = q("settings-scroll")!;
    const close = q("settings-close")!;
    expect(scroll).not.toBeNull();
    expect(scroll.contains(close)).toBe(false);
    expect(close.closest("dialog")).toBe(scroll.closest("dialog"));
    close.click();
    flushSync();
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("Escape closes it from where the keyboard is in it", () => {
    const onClose = open();
    const dialog = document.querySelector("dialog")!;
    expect(dialog.open).toBe(true);
    key(q("settings-close")!, "Escape");
    flushSync();
    expect(dialog.open).toBe(false);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("other keys do nothing, and a nested question keeps its own Escape", () => {
    const onClose = open();
    const dialog = document.querySelector("dialog")!;
    key(q("settings-close")!, "a");
    const inner = document.createElement("dialog");
    const btn = document.createElement("button");
    inner.append(btn);
    dialog.append(inner);
    key(btn, "Escape");
    flushSync();
    expect(dialog.open).toBe(true);
    expect(onClose).not.toHaveBeenCalled();
  });
});
