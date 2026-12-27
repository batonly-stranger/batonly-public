// @vitest-environment happy-dom
// C49 part 4b: the owner's six-word box and the person's page.
import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({
  connectorReverifyView: vi.fn(),
  connectorReverifyStart: vi.fn(),
  connectorReverifyCancel: vi.fn(),
  connectorReverifyNo: vi.fn(),
  connectorReverifyYes: vi.fn(),
  onConnectorReverify: vi.fn(),
  connectorPeerName: vi.fn(),
  connectorUnpair: vi.fn(),
}));
vi.mock("../lib/api", () => ({ api }));

import CheckBox from "./CheckBox.svelte";
import PersonPage from "./PersonPage.svelte";

// happy-dom's dialog: enough for showModal.
if (!HTMLDialogElement.prototype.showModal) HTMLDialogElement.prototype.showModal = function () {};

let mounted: Record<string, unknown>[] = [];
let changed: (() => void) | null = null;
let view: Record<string, unknown> | null = null;
beforeEach(() => {
  for (const f of Object.values(api)) f.mockReset();
  view = null;
  api.connectorReverifyView.mockImplementation(async () => ({ peer: "dev1", check: view }));
  let starts = 1;
  api.connectorReverifyStart.mockImplementation(async () => {
    const session = `s${++starts}`;
    view = { session, side: "initiator", stage: "waiting_for_peer", words_shown: false, peer_warned: false, at: "x" };
    // As Rust passes it on: `ok` and the session only.
    return { ok: true, view: { session } };
  });
  for (const f of [api.connectorReverifyCancel, api.connectorReverifyNo, api.connectorReverifyYes, api.connectorUnpair, api.connectorPeerName]) f.mockResolvedValue({});
  api.onConnectorReverify.mockImplementation((h: () => void) => {
    changed = h;
    return Promise.resolve(() => {});
  });
});
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  changed = null;
  document.body.innerHTML = "";
});

const settle = async () => {
  for (let i = 0; i < 4; i++) await new Promise((r) => setTimeout(r, 0));
  flushSync();
};
const lines = () => [...document.querySelectorAll('[data-testid="check-line"]')].map((n) => n.textContent ?? "");
const btn = (id: string) => document.querySelector<HTMLButtonElement>(`[data-testid="${id}"]`);
const maya = { peer: "dev1", typed_name: "Maya", kind: "iphone", paired_at: "2026-12-13T10:00:00Z" };

describe("the six-word box", () => {
  it("starts a check, waits, compares, and sends Yes through Rust's dialog", async () => {
    const onClose = vi.fn();
    mounted.push(mount(CheckBox, { target: document.body, props: { row: maya, onClose } }));
    await settle();
    expect(api.connectorReverifyStart).toHaveBeenCalledWith("dev1");
    expect(document.querySelector("h2")?.textContent).toBe("Check Maya with six words");
    expect(lines()[0]).toContain("Waiting for Maya.");
    expect(btn("check-cancel")).not.toBeNull();

    view = { ...view!, stage: "compare", words: ["a", "b", "c", "d", "e", "f"], words_shown: true };
    changed!();
    await settle();
    expect(lines()[0]).toBe("Checking Maya. Read these six words to each other. Are they the same?");
    expect([...document.querySelectorAll('[data-testid="check-words"] li')].map((l) => l.textContent)).toEqual(["a", "b", "c", "d", "e", "f"]);
    btn("check-yes")!.click();
    await settle();
    expect(api.connectorReverifyYes).toHaveBeenCalledWith("dev1", "s2");

    view = { ...view!, stage: "done", outcome: "match", by_peer: false, words: undefined };
    changed!();
    await settle();
    expect(lines()).toEqual(["Maya is checked. You said the six words were the same."]);
    btn("check-close")!.click();
    expect(onClose).toHaveBeenCalled();
  });

  it("No asks nothing; Cancel ends it and the box closes", async () => {
    const onClose = vi.fn();
    mounted.push(mount(CheckBox, { target: document.body, props: { row: maya, onClose } }));
    await settle();
    view = { ...view!, stage: "compare", words: ["a", "b", "c", "d", "e", "f"], words_shown: true };
    changed!();
    await settle();
    btn("check-no")!.click();
    await settle();
    expect(api.connectorReverifyNo).toHaveBeenCalledWith("dev1", "s2");
    expect(api.connectorReverifyYes).not.toHaveBeenCalled();

    view = { ...view!, stage: "waiting_for_peer" };
    changed!();
    await settle();
    btn("check-cancel")!.click();
    await settle();
    expect(api.connectorReverifyCancel).toHaveBeenCalledWith("dev1", "s2");
    view = { ...view!, stage: "done", outcome: "cancelled", by_peer: false };
    changed!();
    await settle();
    expect(onClose).toHaveBeenCalled();
  });

  it("an earlier check's end is never shown as this one's", async () => {
    view = { session: "s1", side: "initiator", stage: "done", outcome: "mismatch", by_peer: false, words_shown: true, peer_warned: false, at: "x" };
    api.connectorReverifyStart.mockResolvedValue({});
    mounted.push(mount(CheckBox, { target: document.body, props: { row: maya, again: true, onClose: () => {} } }));
    await settle();
    expect(lines()[0]).toContain("Waiting for Maya.");
  });

  it("news that comes while the start is still reading shows nothing of an earlier check", async () => {
    const earlier = { session: "s1", side: "initiator", stage: "done", outcome: "mismatch", by_peer: false, words_shown: true, peer_warned: false, at: "x" };
    view = earlier;
    let release: (() => void) | null = null;
    api.connectorReverifyView.mockImplementationOnce(
      () => new Promise((r) => (release = () => r({ peer: "dev1", check: earlier }))),
    );
    mounted.push(mount(CheckBox, { target: document.body, props: { row: maya, again: true, onClose: () => {} } }));
    await settle();
    changed?.();
    await settle();
    expect(lines().join(" ")).not.toContain("different");
    release!();
    await settle();
    expect(lines()[0]).toContain("Waiting for Maya.");
  });

  it("a failed or cut-off end of the owner's check: Check again and Close, and nobody counts as paused", async () => {
    for (const outcome of ["incomplete", "bad_commitment"]) {
      for (const c of mounted) void unmount(c);
      mounted = [];
      document.body.innerHTML = "";
      view = null;
      mounted.push(mount(CheckBox, { target: document.body, props: { row: maya, onClose: () => {} } }));
      await settle();
      view = { ...view!, stage: "done", outcome, by_peer: true, words_shown: true };
      changed!();
      await settle();
      expect(lines()[0], outcome).toMatch(/Nothing was confirmed\.$/);
      expect(document.body.textContent).not.toContain("is paused");
      expect([...document.querySelectorAll(".row-end button")].map((b) => b.textContent)).toEqual(["Check again", "Close"]);
      // "Check again" after it: the match that follows says nothing about passing cards again.
      btn("check-again")!.click();
      await settle();
      view = { ...view!, stage: "done", outcome: "match", by_peer: false, words_shown: true };
      changed!();
      await settle();
      expect(lines()).toEqual(["Maya is checked. You said the six words were the same."]);
    }
  });

  it("Check again after a failed read never shows the earlier check's end as the new one's", async () => {
    mounted.push(mount(CheckBox, { target: document.body, props: { row: maya, onClose: () => {} } }));
    await settle();
    view = { ...view!, stage: "done", outcome: "mismatch", by_peer: false, words_shown: true };
    changed!();
    await settle();
    expect(lines()[0]).toBe("Maya is paused. You said the six words were different.");
    const earlier = view;
    // The read before the new start fails; the start answers with no view; the connector still shows the old end.
    api.connectorReverifyView.mockRejectedValueOnce({ code: "connect_failed" });
    api.connectorReverifyStart.mockImplementationOnce(async () => ({}));
    btn("check-again")!.click();
    await settle();
    expect(view).toBe(earlier);
    expect(lines()[0]).toContain("Waiting for Maya.");
    expect(document.body.textContent).not.toContain("is paused");
  });

  it("follows the session the start answered with: another check's news is not this box's", async () => {
    api.connectorReverifyStart.mockImplementation(async () => {
      view = { session: "mine", side: "initiator", stage: "waiting_for_peer", words_shown: false, peer_warned: false, at: "x" };
      return { ok: true, view: { session: "mine" } };
    });
    mounted.push(mount(CheckBox, { target: document.body, props: { row: maya, onClose: () => {} } }));
    await settle();
    expect(btn("check-cancel")).not.toBeNull();
    view = { session: "other", side: "initiator", stage: "done", outcome: "cancelled", by_peer: false, words_shown: false, peer_warned: false, at: "x" };
    changed!();
    await settle();
    expect(lines()[0]).toContain("Waiting for Maya.");
    view = { session: "mine", side: "initiator", stage: "compare", words: ["a", "b", "c", "d", "e", "f"], words_shown: true, peer_warned: false, at: "x" };
    changed!();
    await settle();
    expect(btn("check-yes")).not.toBeNull();
  });

  it("an older answer never overwrites a newer one", async () => {
    mounted.push(mount(CheckBox, { target: document.body, props: { row: maya, onClose: () => {} } }));
    await settle();
    // Two reads: the first (still waiting) answers after the second (the words).
    let first: (v: unknown) => void = () => {};
    api.connectorReverifyView.mockImplementationOnce(() => new Promise((r) => (first = r)));
    const waiting = view;
    changed!();
    view = { ...view!, stage: "compare", words: ["a", "b", "c", "d", "e", "f"], words_shown: true };
    changed!();
    await settle();
    first({ peer: "dev1", check: waiting });
    await settle();
    expect(btn("check-yes")).not.toBeNull();
  });

  it("a check of ours still running is followed, not started again", async () => {
    view = { session: "s1", side: "initiator", stage: "waiting_for_peer", words_shown: false, peer_warned: false, at: "x" };
    mounted.push(mount(CheckBox, { target: document.body, props: { row: maya, onClose: () => {} } }));
    await settle();
    expect(api.connectorReverifyStart).not.toHaveBeenCalled();
    expect(btn("check-cancel")).not.toBeNull();
  });

  it("a friend who came in by a link is asked to press “Check now” on your agent's page (C40)", async () => {
    mounted.push(mount(CheckBox, { target: document.body, props: { row: { ...maya, joined_by_link: true, browser_check: true }, onClose: () => {} } }));
    await settle();
    expect(lines()).toEqual([
      "Waiting for Maya. Ask Maya to open your agent's page and press “Check now”. The six words show on both screens then.",
    ]);
  });

  it("a start that is refused says the check couldn't be done, with Check again", async () => {
    api.connectorReverifyStart.mockRejectedValue({ code: "peer_key_unusable" });
    mounted.push(mount(CheckBox, { target: document.body, props: { row: maya, onClose: () => {} } }));
    await settle();
    expect(lines()).toEqual(["The check couldn't be done just now. Nothing was changed."]);
    expect(btn("check-again")).not.toBeNull();
  });
});

describe("the person's page", () => {
  it("shows the name, the grey line, the limits, the row and Remove", async () => {
    const onCheck = vi.fn();
    mounted.push(mount(PersonPage, { target: document.body, props: { row: maya, onCheck } }));
    flushSync();
    expect(document.querySelector('[data-testid="person-title"]')?.textContent).toBe("Maya");
    expect(btn("person-add-name")).toBeNull();
    expect(document.querySelector('[data-testid="person-grey"]')?.textContent).toBe("iPhone · Joined on 13 Dec");
    expect(document.querySelector('[data-testid="person-limits"]')?.textContent).toContain("Two cards at a time.");
    expect(document.querySelector('[data-testid="person-check-text"]')?.textContent).toBe("Not checked");
    btn("person-check-action")!.click();
    expect(onCheck).toHaveBeenCalledWith(false);
    btn("person-remove")!.click();
    expect(api.connectorUnpair).toHaveBeenCalledWith("dev1");
    expect(document.body.textContent).not.toContain("dev1");
  });

  it("a paused person: Check again; no typed name: Add name", async () => {
    const onCheck = vi.fn();
    const row = { peer: "dev1", kind: "iphone", paired_at: "2026-12-13T10:00:00Z", paused: { said: "failed", at: "2026-12-14T10:00:00Z" } };
    mounted.push(mount(PersonPage, { target: document.body, props: { row, onCheck } }));
    flushSync();
    expect(document.querySelector('[data-testid="person-title"]')?.textContent).toBe("An iPhone");
    expect(btn("person-add-name")).not.toBeNull();
    expect(document.querySelector('[data-testid="person-grey"]')?.textContent).toBe("Joined on 13 Dec");
    expect(btn("person-check-action")?.textContent).toBe("Check again");
    btn("person-check-action")!.click();
    expect(onCheck).toHaveBeenCalledWith(true);
  });

  it("with the check offered in a browser (C40, never in the beta), a browser friend has the six-word row", async () => {
    mounted.push(
      mount(PersonPage, { target: document.body, props: { row: { ...maya, joined_by_link: true, browser_check: true }, onCheck: () => {} } }),
    );
    flushSync();
    expect(document.querySelector('[data-testid="person-check"]')).not.toBeNull();
  });

  it("a friend who joined in a browser: from the limits straight to Remove", async () => {
    mounted.push(mount(PersonPage, { target: document.body, props: { row: { ...maya, joined_by_link: true }, onCheck: () => {} } }));
    flushSync();
    expect(document.querySelector('[data-testid="person-check"]')).toBeNull();
    expect(btn("person-remove")).not.toBeNull();
  });
});
