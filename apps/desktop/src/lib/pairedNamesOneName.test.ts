// C89 (Tess, Mac app 02dea8dc): one friend had three names, "A friend", "An iPhone" and "A device with no name". The
// "Sharing is on" list (`pairedNames`) now names a friend as everywhere else (`personName`: the typed name, else the
// kind, else "A friend"), never by the name the friend's device sent. The owner's own devices keep their device name.

import { describe, expect, it } from "vitest";

import { pairedIds, pairedNames } from "./shareFlow";

describe("the paired list names a friend once, the same way everywhere", () => {
  it("uses the typed name, else the kind, else A friend, and never the device's own name", () => {
    const r = pairedNames({
      peers: [
        { name: "Mia's MacBook", typed_name: "Maya", kind: "iphone" },
        { name: "", kind: "iphone" },
        { name: "Somebody's phone" },
        { name: "" },
      ],
    });
    expect(r?.names).toEqual(["Maya", "An iPhone", "A friend", "A friend"]);
    expect(r?.names).not.toContain("A device with no name");
    expect(r?.names.join(" ")).not.toContain("MacBook");
  });

  it("keeps the owner's own devices by their device name", () => {
    expect(pairedNames({ peers: [{ name: "Sam's iPad", own_device: true, typed_name: "x" }] })?.names).toEqual(["Sam's iPad"]);
    expect(pairedNames({ peers: [{ name: "", own_device: true }] })?.names).toEqual(["A device with no name"]);
  });

  it("names the rows by ID the same way", () => {
    expect(pairedIds({ peers: [{ peer: "p1", name: "Device X", kind: "iphone" }] })).toEqual([{ id: "p1", name: "An iPhone" }]);
  });
});
