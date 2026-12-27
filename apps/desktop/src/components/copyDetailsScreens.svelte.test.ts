// @vitest-environment happy-dom
//
// #1452 (C51): the sentences of batch 3 that end "copy the details for whoever helps you" offer "Copy details" on the
// screen that shows them; one the owner can fix does not.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/shareSetupApi", () => ({ shareSetupApi: { chooseHermes: vi.fn() } }));

import { shareSetupApi } from "../lib/shareSetupApi";
import { offersCopy } from "../lib/failureWords";
import CopyDetailsLine from "./CopyDetailsLine.svelte";
import ShareHermesPick from "./ShareHermesPick.svelte";

const choose = vi.mocked(shareSetupApi.chooseHermes);
let mounted: Record<string, unknown>[] = [];
const settle = async () => {
  for (let i = 0; i < 5; i++) {
    await Promise.resolve();
    await new Promise((r) => setTimeout(r, 0));
  }
  flushSync();
};
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);

afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
});
beforeEach(() => {
  vi.clearAllMocks();
});

describe("Copy details where the sentence says to copy them (C51)", () => {
  it("is offered for the codes Dee's sentences name, and not for the others", () => {
    for (const c of ["share_config_invalid", "share_data_dir_outside_profile", "share_hermes_settings_unreadable", "share_hermes_write_failed", "service_bad_env", "peer_file_unreadable", "bad_relay", "invite.not_kept", "service_bad_path", "service_config_invalid", "service_runtime_refused"]) {
      expect(offersCopy(c), c).toBe(true);
    }
    for (const c of ["share_config_changed", "service_unit_unsafe", "share_detect_busy", "bad_name", "service_root_refused", "some_other_code", "", null]) {
      expect(offersCopy(c), String(c)).toBe(false);
    }
  });

  it("the line copies the code only and says so", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    mounted.push(mount(CopyDetailsLine, { target: document.body, props: { code: "share_hermes_write_failed", testid: "x" } }));
    flushSync();
    expect(q("x")!.textContent).toBe("Copy details");
    q("x")!.click();
    await settle();
    expect(writeText).toHaveBeenCalledWith("Batonly stopped at: share_hermes_write_failed");
    expect(q("x-copied")).not.toBeNull();
  });

  it("the Hermes pick screen: a write failure says to copy the details and offers the button; a program that changed does not", async () => {
    const rows = [{ folder: "/x", version: "1.0", verdict: "reviewed" }] as never;
    mounted.push(mount(ShareHermesPick, { target: document.body, props: { rows, onChosen: vi.fn() } }));
    flushSync();
    choose.mockRejectedValue({ code: "share_hermes_write_failed" });
    const open = [...document.body.querySelectorAll("button")].find((b) => b.textContent?.includes("Choose"));
    open!.click();
    await settle();
    expect(q("hermes-error")!.textContent).toBe("Batonly couldn't save this choice. If it keeps happening, copy the details for whoever helps you.");
    expect(q("hermes-copy-details")).not.toBeNull();
    choose.mockRejectedValue({ code: "share_hermes_changed" });
    open!.click();
    await settle();
    expect(q("hermes-error")!.textContent).toBe("This Hermes program changed after it was checked. Choose it again.");
    expect(q("hermes-copy-details")).toBeNull();
  });
});
