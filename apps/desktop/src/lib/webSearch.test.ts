import { describe, expect, it } from "vitest";

import { addErrorText, dayAndMonth, notSavedWords, switchUsedUp } from "./webSearch";

const MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)";
const WINDOWS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)";

describe("web search words", () => {
  it("names the day the searches come back", () => {
    expect(dayAndMonth("2027-01-01")).toBe("1 January");
    expect(dayAndMonth("2026-12-01")).toBe("1 December");
    expect(dayAndMonth("<b>")).toBeNull();
    expect(dayAndMonth(null)).toBeNull();
    expect(switchUsedUp("1 January")).toBe("Public pages only. Web search is used up until 1 January.");
  });

  it("says a key that could not be saved in Dee's words, per computer", () => {
    expect(notSavedWords({ osStore: true, locked: true }, "Add web search", MAC)).toBe(
      'Batonly couldn\'t save the key because your keychain is locked. Unlock it, then press "Add web search" again.',
    );
    expect(notSavedWords({ osStore: true, locked: false }, "Add web search", MAC)).toBe(
      "Batonly couldn't save the key on this computer. Try again.",
    );
    expect(notSavedWords({ osStore: true, locked: false }, "Add web search", WINDOWS)).toBe(
      "Windows wouldn't let Batonly save the key. Restart your computer, then paste the key again.",
    );
    expect(notSavedWords({ osStore: false, locked: false }, "Add web search", WINDOWS)).toBe(
      "Batonly couldn't save the key on this computer. Try again.",
    );
  });

  it("says Dee's general line for any other failure", () => {
    expect(addErrorText({ code: "connector_not_running" })).toBe("Batonly couldn't add web search just now. Try again.");
    expect(addErrorText("nope")).toBe("Batonly couldn't add web search just now. Try again.");
    expect(addErrorText({ code: "web_search_not_kept", params: { os_store: true, locked: true } }, MAC)).toContain("keychain is locked");
  });
});
