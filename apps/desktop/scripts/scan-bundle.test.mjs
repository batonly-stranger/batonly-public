import { describe, expect, it } from "vitest";
import { findNewCss, findNewSyntax } from "./scan-bundle.mjs";

describe("the built bundle against Safari 16.1", () => {
  it.each([
    ["const a = /(?<=x)y/;", "regex look-behind"],
    ["const a = /(?<!x)y/u;", "regex look-behind"],
    ['const a = new RegExp("(?<=x)y");', "regex look-behind"],
    ["const a = /[a]/v;", "regex v flag"],
    ["class A { static { this.x = 1; } }", "class static block"],
    ["Object.groupBy(list, key);", "Object.groupBy"],
    ["Promise.withResolvers();", "Promise.withResolvers"],
    ["name.isWellFormed();", ".isWellFormed"],
    ["const = ;", "a file that can't be parsed"],
  ])("flags %s", (code, what) => {
    expect(findNewSyntax(code)).toContain(what);
  });

  it("leaves alone what 16.1 has", () => {
    const fine = "const a = /(?<name>x)\\(?<=/du; list.at(-1); Object.hasOwn(o, 'k'); structuredClone(o); s.replaceAll('a', 'b'); list.toSorted(); const t = '(?<=x)';";
    expect(findNewSyntax(fine)).toEqual([]);
  });

  it("reads the style sheet too", () => {
    expect(findNewCss("a{color:color-mix(in srgb, red, blue)}")).toEqual(["color-mix()"]);
    expect(findNewCss("a{color:red;& b{color:blue}}")).toEqual(["nested rule"]);
    expect(findNewCss('a:has(b){content:"& color-mix("} /* @property */')).toEqual([]);
  });
});
