import { describe, expect, it } from "vitest";
import { cloudflareHeadersFile, contentSecurityPolicy, pageHeaders, parseHeadersFile } from "./headers.mjs";

// The table of docs/dev/phase2d-note-part1.md, N7, word for word, with the
// connect-src hosts filled in, 'self' added for the core's .wasm (C30), and
// the Trusted Types policy named (Randy's nit on #1346). Change the note and
// this test together.
const NOTE_CSP = (connect: string) =>
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; " +
  `connect-src 'self' ${connect}; manifest-src 'none'; worker-src 'none'; frame-src 'none'; frame-ancestors 'none'; ` +
  "base-uri 'none'; form-action 'none'; object-src 'none'; require-trusted-types-for 'script'; " +
  "trusted-types svelte-trusted-html; upgrade-insecure-requests";

describe("the page's headers (N7)", () => {
  it("are the note's content policy, with each address's relay and file store", () => {
    expect(contentSecurityPolicy("production")).toBe(
      NOTE_CSP("wss://relay.batonly.ai https://batonly-relay-prod-files-05bdef58.s3.ca-west-1.amazonaws.com"),
    );
    expect(contentSecurityPolicy("test")).toBe(
      NOTE_CSP("wss://staging-relay.batonly.ai:2096 https://staging-relay.batonly.ai:2096"),
    );
  });

  it("are the rest of the note's table", () => {
    const h = Object.fromEntries(pageHeaders("production"));
    expect(Object.keys(h)).toEqual([
      "Content-Security-Policy",
      "Strict-Transport-Security",
      "Cross-Origin-Opener-Policy",
      "Cross-Origin-Resource-Policy",
      "Referrer-Policy",
      "X-Content-Type-Options",
      "Permissions-Policy",
      "Cache-Control",
    ]);
    expect(h["Strict-Transport-Security"]).toBe("max-age=63072000; includeSubDomains; preload");
    expect(h["Cross-Origin-Opener-Policy"]).toBe("same-origin");
    expect(h["Cross-Origin-Resource-Policy"]).toBe("same-origin");
    expect(h["Referrer-Policy"]).toBe("no-referrer");
    expect(h["X-Content-Type-Options"]).toBe("nosniff");
    expect(h["Cache-Control"]).toBe("no-cache");
    for (const f of ["camera", "microphone", "geolocation", "payment", "usb", "document-domain", "sync-xhr", "unload"]) {
      expect(h["Permissions-Policy"]).toContain(`${f}=()`);
    }
    // Every feature is off: no allow-list anywhere.
    for (const part of String(h["Permissions-Policy"]).split(", ")) expect(part).toMatch(/^[a-z-]+=\(\)$/);
  });

  it("never send a cookie or allow another origin to read the page", () => {
    for (const name of ["test", "production"]) {
      const names = pageHeaders(name).map(([k]: [string, string]) => k.toLowerCase());
      expect(names).not.toContain("set-cookie");
      expect(names).not.toContain("access-control-allow-origin");
      expect(cloudflareHeadersFile(name)).toContain("! Access-Control-Allow-Origin");
    }
  });

  it("round-trip through the _headers file", () => {
    const { set, removed } = parseHeadersFile(cloudflareHeadersFile("test"));
    expect(set).toEqual(pageHeaders("test"));
    expect(removed).toEqual(["access-control-allow-origin"]);
  });

  it("refuse a _headers file with a second rule or a stray line", () => {
    const base = cloudflareHeadersFile("test");
    expect(() => parseHeadersFile(`${base}/assets/*\n  Cache-Control: max-age=1\n`)).toThrow(/second rule/);
    expect(() => parseHeadersFile("/index.html\n  X: y\n")).toThrow(/only \/\* is expected/);
    expect(() => parseHeadersFile("/*\n  not a header\n")).toThrow(/not a header line/);
    expect(() => parseHeadersFile("# nothing\n")).toThrow(/no \/\* rule/);
  });
});
