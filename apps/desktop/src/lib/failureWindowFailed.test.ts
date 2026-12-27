import { describe, expect, it } from "vitest";
import { failureFor } from "./failure";
import { FIX_LABELS } from "./failure";

// #1842 (Dee, 16 Dec): `window_failed`, when the `sharing` window can't be made, has its own words, with "Try again" and
// "Copy details".
describe("window_failed", () => {
  it("has Dee's words, Try again and Copy details", () => {
    const f = failureFor("window_failed", { fix: "try_again" });
    expect(f.code).toBe("window_failed");
    expect(f.cause).toBe("Batonly couldn't open the sharing window. Try again, and if it keeps happening, quit Batonly and open it again.");
    expect(f.fix).toEqual({ action: "try_again", label: FIX_LABELS.try_again });
    expect(f.unknown).toBe(true); // "Copy details" is offered next to the button
  });

  it("is Try again without a screen's choice", () => {
    expect(failureFor("window_failed").fix.action).toBe("try_again");
  });
});

// `window_failed` is also what `card_box_open` and `sharing_open_first` answer (the card box and the first-open window).
// The words above name "the sharing window", so those callers must not show the code through `failureFor`: they have
// their own words (`refusalWords`). If one ever needs to, this fails, and Dee is asked for a second code.
describe("window_failed words stay with the sharing window", () => {
  const sources = import.meta.glob(["../App.svelte", "../components/*.svelte", "./*.ts"], { query: "?raw", import: "default", eager: true }) as Record<string, string>;
  // The call and the lines after it (its `catch`): none of them turns the failure into words with `failureFor`.
  const AFTER_CALL = 6;

  it("no call that opens the card box or the first-open window shows its failure through failureFor", () => {
    const found = new Set<string>();
    for (const [f, src] of Object.entries(sources)) {
      if (f.includes(".test.") || f.endsWith("/api.ts")) continue;
      const lines = src.split("\n");
      lines.forEach((line, i) => {
        // Code only: a comment that names the call is not a call.
        if (/^\s*(\/\/|\*|\/\*)/.test(line) || !/\b(cardBoxOpen|sharingOpenFirst)\(/.test(line)) return;
        found.add(f);
        const near = lines.slice(i, i + AFTER_CALL).join("\n");
        expect(/\b(failureFor|openFailure)\b/.test(near), `${f}:${i + 1}`).toBe(false);
      });
    }
    // The callers there are today; a new one is looked at here, not missed.
    expect([...found].sort()).toEqual(["../App.svelte", "../components/ApprovalsDialog.svelte", "../components/MyAgentStart.svelte"]);
  });
});
