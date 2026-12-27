// @vitest-environment happy-dom
//
// C61 (Dee, 14 Dec): when putting back what sharing changed on the owner's own OpenClaw agents failed, Settings,
// Sharing says so next to the switch while sharing is off, with "Put them back". Through the real components.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/api", () => ({
  api: {
    connectorState: vi.fn(),
    connectorTurnOff: vi.fn(),
    connectorStartError: vi.fn(),
    shareOpenclawPutBackFailed: vi.fn(),
    shareOpenclawPutBack: vi.fn(),
  },
}));

import { api } from "../lib/api";
import { COPY_AT, NOT_ALLOWED_CAUSE, PUT_BACK_BUTTON, PUT_BACK_FAILED_LINE } from "../lib/checkWords";
import TermsSharing from "./TermsSharing.svelte";

const mocked = vi.mocked(api);
let mounted: Record<string, unknown>[] = [];
const settle = async () => {
  for (let i = 0; i < 6; i++) {
    await Promise.resolve();
    await new Promise((r) => setTimeout(r, 0));
  }
  flushSync();
};
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const off = { state: "disabled", setup: { state: "disabled" }, source: "installed_unit", notes: [] };
const on = { state: "running", setup: { state: "installed", running: true, unit_problem: null }, source: "installed_unit", notes: [] };

async function open(st: unknown, failed: boolean) {
  mocked.connectorState.mockResolvedValue(st as never);
  mocked.shareOpenclawPutBackFailed.mockResolvedValue({ failed } as never);
  mounted.push(mount(TermsSharing, { target: document.body, props: { settings: true } }));
  await settle();
}

beforeEach(() => vi.clearAllMocks());
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
});

describe("a put-back that failed (C61)", () => {
  it("is said in Dee's words with one button while sharing is off", async () => {
    await open(off, true);
    expect(q("sharing-state")?.textContent).toContain("Sharing is off.");
    expect(q("put-back-line")?.textContent).toBe(PUT_BACK_FAILED_LINE);
    expect(q("put-back-button")?.textContent).toBe(PUT_BACK_BUTTON);
    expect(PUT_BACK_FAILED_LINE).toBe(
      "Batonly couldn't put your OpenClaw settings back, so your own agents are still missing the optional tools that plugins add.",
    );
    expect(PUT_BACK_BUTTON).toBe("Put them back");
    // No cause and no path before a second failure.
    expect(q("put-back-cause")).toBeNull();
    expect(q("put-back-copy")).toBeNull();
  });

  it("is not said while sharing is on, or when nothing failed", async () => {
    await open(on, true);
    expect(q("put-back")).toBeNull();
    for (const c of mounted) void unmount(c);
    mounted = [];
    document.body.innerHTML = "";
    await open(off, false);
    expect(q("put-back")).toBeNull();
  });

  it("goes away when Put them back works, and nothing else shows", async () => {
    await open(off, true);
    mocked.shareOpenclawPutBack.mockResolvedValue({ put_back: true } as never);
    (q("put-back-button") as HTMLButtonElement).click();
    await settle();
    expect(mocked.shareOpenclawPutBack).toHaveBeenCalledTimes(1);
    expect(q("put-back")).toBeNull();
  });

  it("a second failure gives the cause in plain words and, only there, where the copy is", async () => {
    await open(off, true);
    mocked.shareOpenclawPutBack.mockRejectedValue({ code: "share_put_back_failed", params: { cause: "not_allowed", copy: "/home/o/copy.json" } });
    (q("put-back-button") as HTMLButtonElement).click();
    await settle();
    expect(q("put-back-line")?.textContent).toBe(PUT_BACK_FAILED_LINE);
    expect(q("put-back-cause")?.textContent).toBe(NOT_ALLOWED_CAUSE);
    expect(q("put-back-copy")?.textContent).toBe(`${COPY_AT}/home/o/copy.json`);
    expect(q("put-back-button")).not.toBeNull();
    // Another cause has no words of its own: no cause line, the copy still.
    mocked.shareOpenclawPutBack.mockRejectedValue({ code: "share_put_back_failed", params: { cause: "other" } });
    (q("put-back-button") as HTMLButtonElement).click();
    await settle();
    expect(q("put-back-cause")).toBeNull();
    expect(q("put-back-copy")).toBeNull();
  });
});
