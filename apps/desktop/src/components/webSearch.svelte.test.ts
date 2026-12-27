// @vitest-environment happy-dom
//
// C63: the "Add web search" and "Web search" screens, in Dee's words. The key is sent once and never shown again; a
// key that fails stays in the field with Dee's line under it; removing web search is one press.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  ADD_COST,
  ADD_INTRO,
  ANSWER_TO_TAVILY,
  CHANGE_KEY_REFUSED,
  CHANGE_ON,
  KEY_REFUSED,
  NOT_A_KEY,
  NO_TAVILY,
  REMOVE_NOTE,
  type webSearchApi,
} from "../lib/webSearch";
import WebSearchAdd from "./WebSearchAdd.svelte";
import WebSearchChange from "./WebSearchChange.svelte";

let mounted: Record<string, unknown>[] = [];
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  flushSync();
  document.body.innerHTML = "";
});
async function settle() {
  for (let i = 0; i < 6; i++) {
    await Promise.resolve();
    flushSync();
  }
}
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);

function fakeApi(add: (key: string) => Promise<{ key: true }> = async () => ({ key: true })) {
  return {
    state: vi.fn(),
    add: vi.fn(add),
    remove: vi.fn(async () => ({ key: false as const })),
    openPage: vi.fn(async () => {}),
  } satisfies typeof webSearchApi;
}

function type(value: string) {
  const input = q("web-search-key") as HTMLInputElement;
  input.value = value;
  input.dispatchEvent(new Event("input", { bubbles: true }));
  flushSync();
}

describe("Add web search", () => {
  it("shows Dee's lines and sends the key once", async () => {
    const api = fakeApi();
    const onAdded = vi.fn();
    mounted.push(mount(WebSearchAdd, { target: document.body, props: { onAdded, api } }));
    const text = document.body.textContent ?? "";
    for (const line of [ADD_INTRO, ADD_COST, ANSWER_TO_TAVILY, "Tavily key", "Get a free key from Tavily", "Tavily's rules"]) {
      expect(text).toContain(line);
    }
    expect((q("web-search-key") as HTMLInputElement).type).toBe("password");
    type(" tvly-abc123 ");
    q("web-search-add-button")!.click();
    await settle();
    expect(api.add).toHaveBeenCalledWith("tvly-abc123");
    expect(onAdded).toHaveBeenCalledOnce();
    expect((q("web-search-key") as HTMLInputElement).value).toBe("");
  });

  it("says a key that is not Tavily's without sending it", async () => {
    const api = fakeApi();
    mounted.push(mount(WebSearchAdd, { target: document.body, props: { onAdded: () => {}, api } }));
    type("sk-or-v1-x");
    q("web-search-add-button")!.click();
    await settle();
    expect(api.add).not.toHaveBeenCalled();
    expect(q("web-search-error")!.textContent).toBe(NOT_A_KEY);
    expect((q("web-search-key") as HTMLInputElement).value).toBe("sk-or-v1-x");
    expect(document.activeElement).toBe(q("web-search-key"));
  });

  it.each([
    ["web_search_key_refused", {}, KEY_REFUSED],
    ["web_search_unreachable", {}, NO_TAVILY],
    ["web_search_not_kept", { os_store: false, locked: false }, "Batonly couldn't save the key on this computer. Try again."],
  ])("keeps the key in the field when %s", async (code, params, words) => {
    const api = fakeApi(() => Promise.reject({ code, params }));
    mounted.push(mount(WebSearchAdd, { target: document.body, props: { onAdded: () => {}, api } }));
    type("tvly-abc123");
    q("web-search-add-button")!.click();
    await settle();
    expect(q("web-search-error")!.textContent).toBe(words);
    expect((q("web-search-key") as HTMLInputElement).value).toBe("tvly-abc123");
    expect(document.activeElement).toBe(q("web-search-key"));
  });

  it("is titled as its button, and Back drops a key typed but not added", async () => {
    const api = fakeApi();
    const onBack = vi.fn();
    mounted.push(mount(WebSearchAdd, { target: document.body, props: { onAdded: () => {}, onBack, api } }));
    expect(document.body.querySelector("h3")!.textContent).toBe("Add web search");
    expect(q("web-search-add-button")!.textContent).toBe("Add web search");
    expect(q("web-search-back")!.textContent).toBe("Back");
    type("tvly-abc123");
    q("web-search-back")!.click();
    flushSync();
    expect(onBack).toHaveBeenCalledOnce();
    expect(api.add).not.toHaveBeenCalled();
    expect((q("web-search-key") as HTMLInputElement).value).toBe("");
  });

  it("says Dee's general line for another failure and keeps the key", async () => {
    const api = fakeApi(() => Promise.reject({ code: "connector_not_running" }));
    mounted.push(mount(WebSearchAdd, { target: document.body, props: { onAdded: () => {}, api } }));
    type("tvly-abc123");
    q("web-search-add-button")!.click();
    await settle();
    expect(q("web-search-error")!.textContent).toBe("Batonly couldn't add web search just now. Try again.");
    expect((q("web-search-key") as HTMLInputElement).value).toBe("tvly-abc123");
  });

  it("opens Tavily's pages by name only", async () => {
    const api = fakeApi();
    mounted.push(mount(WebSearchAdd, { target: document.body, props: { onAdded: () => {}, api } }));
    q("web-search-get-key")!.click();
    q("web-search-rules")!.click();
    expect(api.openPage.mock.calls).toEqual([["sign_up"], ["terms"]]);
  });
});

describe("Web search", () => {
  it.each([
    [{ key: true, usedUpUntil: null, keyRefused: false }, CHANGE_ON],
    [{ key: true, usedUpUntil: "2027-01-01", keyRefused: false }, "Web search is used up until 1 January. Cards open pages only until then."],
    [{ key: true, usedUpUntil: null, keyRefused: true }, CHANGE_KEY_REFUSED],
  ])("says its first line for %o", (state, first) => {
    mounted.push(mount(WebSearchChange, { target: document.body, props: { search: state, onRemoved: () => {}, api: fakeApi() } }));
    expect(q("web-search-first-line")!.textContent).toBe(first);
    expect(document.body.textContent).toContain(REMOVE_NOTE);
    expect(document.body.querySelector("input")).toBeNull();
  });

  it("removes web search with one press", async () => {
    const api = fakeApi();
    const onRemoved = vi.fn();
    mounted.push(
      mount(WebSearchChange, {
        target: document.body,
        props: { search: { key: true, usedUpUntil: null, keyRefused: false }, onRemoved, api },
      }),
    );
    q("web-search-remove")!.click();
    await settle();
    expect(api.remove).toHaveBeenCalledOnce();
    expect(onRemoved).toHaveBeenCalledOnce();
  });

  it("Back returns and changes nothing", () => {
    const api = fakeApi();
    const onBack = vi.fn();
    mounted.push(
      mount(WebSearchChange, {
        target: document.body,
        props: { search: { key: true, usedUpUntil: null, keyRefused: false }, onRemoved: () => {}, onBack, api },
      }),
    );
    expect(q("web-search-back")!.textContent).toBe("Back");
    q("web-search-back")!.click();
    expect(onBack).toHaveBeenCalledOnce();
    expect(api.remove).not.toHaveBeenCalled();
  });

  it("says Dee's line under the button when the key could not be taken out", async () => {
    const api = fakeApi();
    api.remove.mockImplementation(() => Promise.reject({ code: "web_search_not_kept", params: { os_store: true, locked: false } }));
    const onRemoved = vi.fn();
    mounted.push(
      mount(WebSearchChange, {
        target: document.body,
        props: { search: { key: true, usedUpUntil: null, keyRefused: false }, onRemoved, api },
      }),
    );
    q("web-search-remove")!.click();
    await settle();
    const error = q("web-search-error")!;
    expect(error.textContent).toBe("Batonly couldn't take your Tavily key out, so web search is still on. Try again.");
    expect(error.previousElementSibling).toBe(q("web-search-remove"));
    expect(onRemoved).not.toHaveBeenCalled();
    expect(q("web-search-first-line")!.textContent).toBe(CHANGE_ON);
    expect((q("web-search-remove") as HTMLButtonElement).disabled).toBe(false);
  });
});
