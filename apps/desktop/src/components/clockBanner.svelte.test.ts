// @vitest-environment happy-dom
import { flushSync, mount, unmount } from "svelte";
import { afterEach, describe, expect, it } from "vitest";
import ClockBanner from "./ClockBanner.svelte";

let mounted: Record<string, unknown>[] = [];
const show = (status: unknown, windows = false) => {
  const c = mount(ClockBanner, { target: document.body, props: { status: status as never, windows } });
  mounted.push(c);
  flushSync();
};
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
});
const banner = () => document.querySelector('[data-testid="clock-banner"]');

describe("clock banner component", () => {
  it("shows one alert with the words, and no dismiss button, when the clock is off", () => {
    show({ clock_off: true });
    expect(document.querySelectorAll('[data-testid="clock-banner"]').length).toBe(1);
    expect(banner()?.getAttribute("role")).toBe("alert");
    expect(banner()?.textContent).toContain("This computer's clock is wrong");
    expect(banner()?.textContent).toContain("Nothing can be sent until the time is right");
    expect(document.querySelector("button")).toBeNull();
  });
  it("uses the Windows words on Windows", () => {
    show({ clock_off: true }, true);
    expect(banner()?.textContent).toContain("Time & language");
  });
  it("shows nothing when the clock is right, the status is absent, or the value is unknown", () => {
    for (const s of [{ clock_off: false }, null, {}, { clock_off: "yes" }]) {
      show(s);
      expect(banner()).toBeNull();
    }
  });
});
