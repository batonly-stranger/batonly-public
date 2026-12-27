// @vitest-environment happy-dom
//
// C89 (#1777; Petra's ruling; Tess, Mac, merge-train/235, 17 Dec): when the owner denies the keychain prompt at app
// start, the red box says Dee's words and offers "Copy details", never the raw error or BATONLY_KEY_STORE. This is the
// denied case only (`app_key_store_canceled`); a locked keychain keeps its own line. The connector's denial is C106.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, describe, expect, it } from "vitest";
import FailureBox from "./FailureBox.svelte";
import { failureDetails, failureFor } from "../lib/failure";

// Dee, 17 Dec, word for word.
const CAUSE = "Batonly couldn't open its keys, because your Mac was told not to let it use the keychain.";
const NEXT = "Quit Batonly and open it again. When your Mac asks about Batonly and the keychain, type your Mac password and press “Always Allow”.";

let mounted: Record<string, unknown>[] = [];
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  flushSync();
  document.body.innerHTML = "";
});

describe("the app's denied keychain prompt", () => {
  it("maps the code to Dee's two sentences and Copy details", () => {
    const f = failureFor("app_key_store_canceled");
    expect(f.cause).toBe(`${CAUSE} ${NEXT}`);
    expect(f.fix).toEqual({ action: "copy_details", label: "Copy details" });
    expect(f.code).toBe("app_key_store_canceled");
    expect(failureDetails(f.code)).toBe("Batonly stopped at: app_key_store_canceled");
  });

  it("is not the connector's words (C106) and says nothing of files or settings", () => {
    const f = failureFor("app_key_store_canceled");
    expect(f.cause).not.toContain("Turn sharing on");
    expect(f.cause).not.toContain("batonly and");
    expect(f.cause).not.toMatch(/BATONLY_KEY_STORE|file|User canceled|platform failure/i);
  });

  it("the box shows the words, no title, and one Copy details button", () => {
    mounted.push(mount(FailureBox, { target: document.body, props: { failure: failureFor("app_key_store_canceled"), titled: false, testid: "start-failure" } }));
    flushSync();
    const cause = document.body.querySelector('[data-testid="start-failure-cause"]')?.textContent;
    expect(cause).toBe(`${CAUSE} ${NEXT}`);
    expect(document.body.querySelector('[data-testid="start-failure-title"]')).toBeNull();
    const buttons = [...document.body.querySelectorAll("button")].map((b) => b.textContent?.trim());
    expect(buttons).toEqual(["Copy details"]);
  });

  it("a locked keychain has no such entry: it stays on the generic unknown words", () => {
    const f = failureFor("key_store_locked");
    expect(f.cause).not.toContain(CAUSE);
    expect(f.unknown).toBe(true);
  });
});
