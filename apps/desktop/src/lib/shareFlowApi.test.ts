import { beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...a: unknown[]) => invoke(...a) }));

import { shareFlowApi } from "./shareFlowApi";

describe("shareFlowApi.remove (G25)", () => {
  beforeEach(() => invoke.mockReset());
  it("calls connector_remove and gives back the folder path", async () => {
    invoke.mockResolvedValue({ action: "removed", data_dir: "/d" });
    expect(await shareFlowApi.remove()).toEqual({ dataDir: "/d" });
    expect(invoke).toHaveBeenCalledWith("connector_remove");
  });
  it("a data_dir that is not text gives no path", async () => {
    invoke.mockResolvedValue({ action: "removed", data_dir: 5 });
    expect(await shareFlowApi.remove()).toEqual({ dataDir: null });
  });
});

describe("shareFlowApi.canSetUpAgain (G27)", () => {
  beforeEach(() => invoke.mockReset());
  it("is true only for a set-up folder with no service file", async () => {
    invoke.mockResolvedValue({ state: "not_installed", reason: "absent", setup: null });
    expect(await shareFlowApi.canSetUpAgain()).toBe(true);
    expect(invoke).toHaveBeenCalledWith("connector_state");
    invoke.mockResolvedValue({ state: "installed_stopped", unit_problem: null, last_exit: null });
    expect(await shareFlowApi.canSetUpAgain()).toBe(true);
    invoke.mockResolvedValue({ state: "not_set_up", setup: null });
    expect(await shareFlowApi.canSetUpAgain()).toBe(false);
  });
});

describe("shareFlowApi.paired (G27)", () => {
  beforeEach(() => invoke.mockReset());
  // A real `peers.list` row (crates/batonly-connector/src/daemon/lists.rs): `peer`, `name` (what the device sent,
  // when stored), `paired_at`, `own_device`, and `kind` and `typed_name` when known. C89: a friend is named through
  // `personName` (the name the owner typed, else the kind of device, else "A friend"); the name the device sent is
  // never shown for a friend, and an own device of the owner's keeps its device name.
  it("reads connector_peers and keeps names only", async () => {
    invoke.mockResolvedValue({
      peers: [
        { peer: "dev-x", name: "Mia's phone", paired_at: 1, own_device: false, kind: "iphone", typed_name: "Mia", pin: "secret" },
        { peer: "dev-y", name: "Sam's Mac", paired_at: 2, own_device: true },
      ],
    });
    expect(await shareFlowApi.paired()).toEqual({ count: 2, names: ["Mia", "Sam's Mac"], others: false });
    expect(invoke).toHaveBeenCalledWith("connector_peers");
  });
  it("names a friend with no typed name by its kind of device, and else A friend", async () => {
    invoke.mockResolvedValue({
      peers: [
        { peer: "dev-x", name: "Someone", own_device: false, kind: "iphone" },
        { peer: "dev-z", name: "Someone else", own_device: false },
      ],
    });
    expect((await shareFlowApi.paired())?.names).toEqual(["An iPhone", "A friend"]);
  });
});

describe("shareFlowApi.sharing (G14A4-4)", () => {
  beforeEach(() => invoke.mockReset());
  it.each([
    ["running", "on"],
    ["starting", "starting"],
    ["needs_restart", "starting"],
    ["unreachable", "unknown"],
    ["connect_failed", "unknown"],
    ["refused", "unknown"],
    ["installed_stopped", "off"],
    ["not_installed", "off"],
    ["not_set_up", "off"],
    ["no_service", "off"],
    ["a_state_added_later", "unknown"],
  ])("%s reads as %s", async (state, want) => {
    invoke.mockResolvedValue({ state });
    expect(await shareFlowApi.sharing()).toBe(want);
  });
});
