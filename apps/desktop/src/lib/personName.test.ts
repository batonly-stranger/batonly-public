import { describe, expect, it } from "vitest";
import { A_FRIEND, DEVICE_KINDS, KIND_PHRASES, YOUR_FRIEND, personName } from "./personName";

describe("personName (C46): the one place a person is named", () => {
  it("gives each kind in both forms, Dee's words", () => {
    const want: Record<string, [string, string]> = {
      iphone: ["An iPhone", "the iPhone"],
      ipad: ["An iPad", "the iPad"],
      android_phone: ["An Android phone", "the Android phone"],
      android_tablet: ["An Android tablet", "the Android tablet"],
      mac: ["A Mac", "the Mac"],
      windows: ["A Windows computer", "the Windows computer"],
      linux: ["A Linux computer", "the Linux computer"],
      chromebook: ["A Chromebook", "the Chromebook"],
      other: ["A web browser", "the web browser"],
    };
    expect(Object.keys(KIND_PHRASES).sort()).toEqual([...DEVICE_KINDS].sort());
    for (const kind of DEVICE_KINDS) {
      const n = personName({ kind });
      expect([n.start, n.inside]).toEqual(want[kind]);
      expect(n.typed).toBe(false);
    }
  });

  it("capitalizes the inside form at the start of a sentence", () => {
    expect(personName({ kind: "ipad" }).capital).toBe("The iPad");
    expect(personName({ kind: "other" }).capital).toBe("The web browser");
    expect(personName(null).capital).toBe("Your friend");
  });

  it("falls back to A friend / your friend with no kind, or a kind off the list", () => {
    for (const facts of [null, undefined, {}, { kind: null }, { kind: "Device" }, { kind: "" }, { typedName: "  " }]) {
      const n = personName(facts);
      expect([n.start, n.inside]).toEqual([A_FRIEND, YOUR_FRIEND]);
    }
  });

  it("reads an unsure kind, sent as other, as A web browser", () => {
    expect(personName({ kind: "other" }).start).toBe("A web browser");
  });

  it("lets the typed name beat the kind, the same in both forms", () => {
    const n = personName({ typedName: " Maya ", kind: "iphone" });
    expect(n).toEqual({ start: "Maya", inside: "Maya", capital: "Maya", typed: true });
  });

  it("never shows a device code", () => {
    const code = "ORzrGjr8HgyE59W8BZKqsK4e62nHDagZVoualL-iw9k";
    const n = personName({ kind: code });
    expect(JSON.stringify(n)).not.toContain("ORzr");
  });
});
