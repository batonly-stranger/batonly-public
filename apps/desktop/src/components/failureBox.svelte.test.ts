// @vitest-environment happy-dom
//
// #1451 (C50): the one look of a stopped step: title, cause, the fix as the button.
import { flushSync, mount, unmount } from "svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import { failureFor, startFailure } from "../lib/failure";
import FailureBox from "./FailureBox.svelte";

let mounted: Record<string, unknown>[] = [];
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const settle = async () => {
  for (let i = 0; i < 5; i++) await Promise.resolve();
  flushSync();
};
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
});

describe("FailureBox", () => {
  it("shows the title, the cause and the fix as the button", async () => {
    const fix = vi.fn();
    mounted.push(mount(FailureBox, { target: document.body, props: { failure: startFailure("openclaw_config_missing", "keep_sharing"), onFix: fix } }));
    expect(q("failure-title")?.textContent).toBe("OpenClaw isn't set up yet");
    expect(q("failure-cause")?.textContent).toContain("until OpenClaw is set up");
    expect(q("failure-fix")?.textContent).toBe("Keep sharing");
    q("failure-fix")!.click();
    expect(fix).toHaveBeenCalledTimes(1);
    expect(q("failure-copy")).toBeNull();
  });

  it("a failure with no words copies its code, and only that", async () => {
    const write = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText: write }, configurable: true });
    mounted.push(mount(FailureBox, { target: document.body, props: { failure: failureFor("zz_new") } }));
    expect(q("failure-fix")?.textContent).toBe("Copy details");
    q("failure-fix")!.click();
    await settle();
    expect(write).toHaveBeenCalledWith("Batonly stopped at: zz_new");
    expect(q("failure-copied")).not.toBeNull();
  });

  it("says what to write down when the clipboard refuses", async () => {
    Object.defineProperty(navigator, "clipboard", { value: { writeText: vi.fn().mockRejectedValue(new Error("no")) }, configurable: true });
    mounted.push(mount(FailureBox, { target: document.body, props: { failure: failureFor("zz_new") } }));
    q("failure-fix")!.click();
    await settle();
    expect(q("failure-copy-failed")?.textContent).toContain("Batonly stopped at: zz_new");
  });
});
