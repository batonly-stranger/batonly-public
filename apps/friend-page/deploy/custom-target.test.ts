import { afterEach, describe, expect, it } from "vitest";
import { contentSecurityPolicy } from "./headers.mjs";
import { CUSTOM, TARGETS, customTarget, target } from "./targets.mjs";
import { parseRelay, relayUrlFor } from "../src/relay/allowed.mjs";

// The custom target (item 852): a page for a tester's own relay, from the build environment only.
const RELAY = "wss://tess-realtest-relay.eastus2.cloudapp.azure.com/v1/ws";
const ORIGIN = "https://tess-realtest-relay.eastus2.cloudapp.azure.com";
const env = (relay?: string, origin?: string) => ({ FRIEND_PAGE_RELAY: relay, FRIEND_PAGE_ORIGIN: origin });

afterEach(() => {
  delete process.env.FRIEND_PAGE_RELAY;
  delete process.env.FRIEND_PAGE_ORIGIN;
});

describe("the custom target", () => {
  it("takes the relay and the origin from the environment, the file store from the relay's host", () => {
    expect(customTarget(env(RELAY, ORIGIN))).toEqual({
      origin: ORIGIN,
      relay: RELAY,
      fileStore: "https://tess-realtest-relay.eastus2.cloudapp.azure.com",
      pagesProject: "",
    });
    expect(customTarget(env("wss://relay.example.org:8443", "https://page.example.org")).relay).toBe("wss://relay.example.org:8443");
    expect(CUSTOM).toEqual({ name: "custom", relay: "FRIEND_PAGE_RELAY", origin: "FRIEND_PAGE_ORIGIN" });
  });

  it("puts that one relay in the content policy and the page's relay check", () => {
    process.env.FRIEND_PAGE_RELAY = RELAY;
    process.env.FRIEND_PAGE_ORIGIN = ORIGIN;
    expect(contentSecurityPolicy("custom")).toContain(`connect-src 'self' ${RELAY} https://tess-realtest-relay.eastus2.cloudapp.azure.com;`);
    const t = target("custom");
    // The page dials its own relay for a link to it, and refuses a link to any other.
    expect(relayUrlFor("wss://tess-realtest-relay.eastus2.cloudapp.azure.com", t.relay)).toBe(RELAY);
    expect(() => relayUrlFor("wss://relay.batonly.ai", t.relay)).toThrow(/another relay/);
    expect(parseRelay(t.relay).pathname).toBe("/v1/ws");
  });

  it("refuses a value that is missing or malformed, with the variable's name", () => {
    const bad: [string | undefined, string | undefined, RegExp][] = [
      [undefined, ORIGIN, /FRIEND_PAGE_RELAY="": not set/],
      [RELAY, "", /FRIEND_PAGE_ORIGIN="": not set/],
      ["tess relay", ORIGIN, /not an address/],
      ["ws://tess.example.org/v1/ws", ORIGIN, /must start with wss:\/\//],
      ["https://tess.example.org", ORIGIN, /must start with wss:\/\//],
      [RELAY, "http://tess.example.org", /must start with https:\/\//],
      ["wss://10.0.0.4/v1/ws", ORIGIN, /not an IP address/],
      ["wss://[::1]/v1/ws", ORIGIN, /not an IP address/],
      [RELAY, "https://20.1.2.3", /not an IP address/],
      ["wss://localhost/v1/ws", ORIGIN, /real host name/],
      ["wss://tess.example.org:0/v1/ws", ORIGIN, /port 0/],
      ["wss://tess.example.org:99999/v1/ws", ORIGIN, /not an address/],
      ["wss://user:pw@tess.example.org/v1/ws", ORIGIN, /user or password/],
      [RELAY, "https://u@tess.example.org", /user or password/],
      ["wss://tess.example.org/v1/ws?x=1", ORIGIN, /query or fragment/],
      ["wss://tess.example.org/v1/ws#x", ORIGIN, /query or fragment/],
      ["wss://tess.example.org/ws", ORIGIN, /the only path allowed is \/v1\/ws/],
      ["wss://tess.example.org/v1/ws/", ORIGIN, /the only path allowed/],
      [RELAY, "https://tess.example.org/pair", /must have no path/],
      ["wss://TESS.example.org/v1/ws", ORIGIN, /write it exactly as wss:\/\/tess\.example\.org\/v1\/ws/],
      [RELAY, "https://tess.example.org/", /write it exactly as https:\/\/tess\.example\.org \(/],
      ["wss://relay.batonly.ai", ORIGIN, /not be a batonly\.ai name/],
      [RELAY, "https://pair.batonly.ai", /not be a batonly\.ai name/],
    ];
    for (const [relay, origin, want] of bad) {
      expect(() => customTarget(env(relay, origin)), `${relay} ${origin}`).toThrow(want);
    }
  });

  it("is read only when the target is named custom: test and production never read the environment", () => {
    process.env.FRIEND_PAGE_RELAY = RELAY;
    process.env.FRIEND_PAGE_ORIGIN = ORIGIN;
    expect(target("production")).toBe(TARGETS.production);
    expect(target("test")).toBe(TARGETS.test);
    expect(contentSecurityPolicy("production")).not.toContain("tess");
    expect(contentSecurityPolicy("test")).not.toContain("tess");
    expect(() => target("Custom")).toThrow(/unknown target/);
    expect(() => target("")).toThrow(/unknown target/);
  });
});

describe("the default targets do not change (item 852)", () => {
  it("are exactly as before", () => {
    expect(TARGETS).toEqual({
      test: {
        origin: "https://batonly-friend-page-test.pages.dev",
        relay: "wss://staging-relay.batonly.ai:2096",
        fileStore: "https://staging-relay.batonly.ai:2096",
        pagesProject: "batonly-friend-page-test",
      },
      production: {
        origin: "https://pair.batonly.ai",
        relay: "wss://relay.batonly.ai",
        fileStore: "https://batonly-relay-prod-files-05bdef58.s3.ca-west-1.amazonaws.com",
        pagesProject: "batonly-friend-page",
      },
    });
  });
});
