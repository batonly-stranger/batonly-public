// @vitest-environment happy-dom
//
// The decision box (C47 part B, #1448), rule by rule: Dee's drawing as Sam
// approved it on 14 Dec, the file's text (Dee, 14 Dec), and the
// stale-approval guard carried over from the main window's approvals.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { boxWords, NO_CARD, TOO_FAST, within, type CardText, type DecideApi } from "../lib/decideBox";
import DecideBox from "./DecideBox.svelte";

let mounted: Record<string, unknown>[] = [];

afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  flushSync();
  document.body.innerHTML = "";
  vi.useRealTimers();
});
beforeEach(() => vi.useRealTimers());

function card(more: Partial<CardText> = {}): CardText {
  return {
    name: "Maya",
    card: "Trip plan",
    kind: "task_start",
    earlier: [],
    wrote: "Plan three days in Kyoto",
    asks: [],
    extraction: null,
    files: [],
    hidden: false,
    cant_show: [],
    hidden_files: [],
    ready: true,
    left_ms: 30 * 60 * 60 * 1000,
    changed: false,
    ...more,
  };
}

function fakeApi(first: CardText) {
  return {
    decideCard: vi.fn<DecideApi["decideCard"]>().mockResolvedValue(first),
    decideOpenCard: vi.fn<DecideApi["decideOpenCard"]>().mockResolvedValue("TASK_STATE_WORKING"),
    decideClose: vi.fn<DecideApi["decideClose"]>().mockResolvedValue(undefined),
  };
}

async function settle() {
  for (let i = 0; i < 10; i++) {
    await Promise.resolve();
    flushSync();
  }
}

async function open(c: CardText, pollMs = 60_000) {
  const api = fakeApi(c);
  mounted.push(mount(DecideBox, { target: document.body, props: { api, pollMs } }));
  flushSync();
  await settle();
  return api;
}

const byId = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const allById = (id: string) => [...document.body.querySelectorAll<HTMLElement>(`[data-testid="${id}"]`)];
const text = (id: string) => byId(id)?.textContent?.replace(/\s+/g, " ").trim() ?? null;
function press(id: string) {
  byId(id)!.click();
  flushSync();
}

describe("the decision box", () => {
  it("shows Dee's layout: who, the card, what they wrote, the two buttons and the grey line", async () => {
    await open(card());
    expect(text("decide-from")).toBe("From Maya");
    expect(text("decide-card")).toBe("Trip plan");
    expect(text("decide-wrote")).toBe("Plan three days in Kyoto");
    expect(text("decide-pass")).toBe("Pass to my agent");
    expect(text("decide-decline")).toBe("Decline");
    expect(text("decide-grey")).toBe("If you don't answer within a day, the card goes back to Maya.");
    // Only when there is one: no file line, no hidden-text sentence.
    expect(byId("decide-file")).toBeNull();
    expect(byId("decide-hidden")).toBeNull();
    expect(boxWords.title("Maya")).toBe("Maya passed you a card");
  });

  it("says 'your friend' where there is no name", async () => {
    await open(card({ name: null, card: null, left_ms: 3 * 60 * 60 * 1000 }));
    expect(text("decide-from")).toBe("From your friend");
    expect(text("decide-card")).toBe("Something else");
    expect(text("decide-grey")).toBe("If you don't answer within 3 hours, the card goes back to your friend.");
    expect(boxWords.title(null)).toBe("Your friend passed you a card");
  });

  it("shows the time left in Dee's bands, always rounded down", () => {
    const m = 60_000;
    const h = 60 * m;
    const d = 24 * h;
    const cases: [number, string][] = [
      [3 * d + 23 * h, "within 3 days"],
      [2 * d, "within 2 days"],
      [2 * d - 1, "within a day"],
      [d, "within a day"],
      [23 * h, "within a day"],
      [23 * h - 1, "within 22 hours"],
      [3 * h + 59 * m, "within 3 hours"],
      [2 * h, "within 2 hours"],
      [2 * h - 1, "within an hour"],
      [h, "within an hour"],
      [h - 1, "within 59 minutes"],
      [12 * m + 59_000, "within 12 minutes"],
      [2 * m, "within 2 minutes"],
      [2 * m - 1, "within a minute"],
      [0, "within a minute"],
      [-5 * m, "within a minute"],
    ];
    for (const [ms, words] of cases) expect(within(ms), String(ms)).toBe(words);
    expect(boxWords.backWithin("Maya", 3 * h)).toBe("If you don't answer within 3 hours, the card goes back to Maya.");
    expect(boxWords.backWithin("Maya", 30 * h)).toBe("If you don't answer within a day, the card goes back to Maya.");
  });

  it("shows no grey line for a card that never goes back by itself", async () => {
    await open(card({ left_ms: null }));
    expect(byId("decide-grey")).toBeNull();
  });

  it("works the time out when the box reads the card, and again when it opens again", async () => {
    const api = await open(card({ left_ms: 20 * 60 * 1000 }));
    expect(text("decide-grey")).toBe("If you don't answer within 20 minutes, the card goes back to Maya.");
    // Opened again: Rust reloads the page, which reads the card anew.
    document.body.innerHTML = "";
    api.decideCard.mockResolvedValueOnce(card({ left_ms: 90 * 1000 }));
    mounted.push(mount(DecideBox, { target: document.body, props: { api, pollMs: 60_000 } }));
    flushSync();
    await settle();
    expect(text("decide-grey")).toBe("If you don't answer within a minute, the card goes back to Maya.");
  });

  it("shows everything of the friend's as text only, nothing in it a link or pressable", async () => {
    const markup = `<a href="https://x.test">click</a><img src=x onerror=alert(1)><b>bold</b>`;
    await open(
      card({
        name: "<b>Maya</b>",
        card: "<i>Trip</i>",
        wrote: markup,
        files: [{ name: "<u>notes.txt</u>", text: markup, hidden: false }],
      }),
    );
    press("decide-file-toggle");
    const scroll = byId("decide-scroll")!;
    expect(scroll.querySelectorAll("a, img, b, i, u, script, iframe")).toHaveLength(0);
    expect(text("decide-wrote")).toBe(markup);
    expect(text("decide-file-text")).toBe(markup);
    expect(text("decide-from")).toBe("From <b>Maya</b>");
    // The only control in the friend's part is the app's own file toggle.
    expect([...scroll.querySelectorAll("button")].map((b) => b.dataset.testid)).toEqual(["decide-file-toggle"]);
    expect(byId("decide-file-text")!.querySelectorAll("button, a, input")).toHaveLength(0);
  });

  it("shows 'Added file: <name>' only when there is a file, and the hidden-text sentence only when there is hidden text", async () => {
    await open(card({ files: [{ name: "notes.txt", text: "day 1", hidden: false }], hidden: true }));
    expect(text("decide-file")).toBe("Added file: notes.txt");
    expect(text("decide-hidden")).toBe("This card has hidden text that you cannot see. Decline it unless you know why.");
  });

  it("opens and hides a file's text with its name, in the box, for a screen reader too", async () => {
    await open(card({ files: [{ name: "notes.txt", text: "day 1: temples\nday 2: food", hidden: false }] }));
    const toggle = byId("decide-file-toggle")!;
    expect(toggle.getAttribute("aria-label")).toBe("notes.txt, show its text");
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(byId("decide-file-text")).toBeNull();
    press("decide-file-toggle");
    expect(byId("decide-file-text")!.textContent).toBe("day 1: temples\nday 2: food");
    expect(toggle.getAttribute("aria-label")).toBe("notes.txt, hide its text");
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    // Right under its line, inside the area that scrolls.
    expect(byId("decide-file")!.nextElementSibling).toBe(byId("decide-file-text"));
    expect(byId("decide-scroll")!.contains(byId("decide-file-text"))).toBe(true);
    press("decide-file-toggle");
    expect(byId("decide-file-text")).toBeNull();
    expect(toggle.getAttribute("aria-label")).toBe("notes.txt, show its text");
  });

  it("names a file that is not text, with nothing to open", async () => {
    await open(card({ files: [{ name: "photo.png", text: null, hidden: false }] }));
    expect(text("decide-file")).toBe("Added file: photo.png");
    expect(byId("decide-file-toggle")).toBeNull();
  });

  it("keeps Pass and Decline where they are when a file's text opens: they are outside the area that scrolls", async () => {
    await open(card({ files: [{ name: "notes.txt", text: "x\n".repeat(200), hidden: false }] }));
    const footer = byId("decide-footer")!;
    const scroll = byId("decide-scroll")!;
    const before = [byId("decide-pass"), byId("decide-decline")];
    press("decide-file-toggle");
    expect([byId("decide-pass"), byId("decide-decline")]).toEqual(before);
    for (const b of before) {
      expect(footer.contains(b)).toBe(true);
      expect(scroll.contains(b)).toBe(false);
    }
    // The scrolling area is a sibling before the footer, so what grows in it never pushes the buttons.
    expect(scroll.nextElementSibling).toBe(footer);
  });

  it("does not need the file read to pass", async () => {
    const api = await open(card({ files: [{ name: "notes.txt", text: "day 1", hidden: false }] }));
    press("decide-pass");
    await settle();
    expect(api.decideOpenCard).toHaveBeenCalledExactlyOnceWith(true);
  });

  it("decides with one press and names no card: Pass is yes, Decline is no", async () => {
    let api = await open(card());
    press("decide-pass");
    await settle();
    expect(api.decideOpenCard).toHaveBeenCalledExactlyOnceWith(true);
    // Decided: no button is left to press twice.
    expect(byId("decide-pass")).toBeNull();
    document.body.innerHTML = "";
    api = await open(card());
    press("decide-decline");
    await settle();
    expect(api.decideOpenCard).toHaveBeenCalledExactlyOnceWith(false);
  });

  it("ignores a press that came too soon: it is not a Decline, and the box stays as it was", async () => {
    const api = await open(card());
    api.decideOpenCard.mockRejectedValueOnce({ code: TOO_FAST, params: {} });
    press("decide-decline");
    await settle();
    expect(byId("decide-said")).toBeNull();
    expect(byId("decide-pass")).not.toBeNull();
    expect(byId("decide-decline")).not.toBeNull();
    // The same for a press while another is on its way.
    api.decideOpenCard.mockRejectedValueOnce({ code: NO_CARD, params: {} });
    press("decide-pass");
    await settle();
    expect(byId("decide-said")).toBeNull();
    expect(byId("decide-pass")).not.toBeNull();
  });

  it("carries the stale-approval guard: a card that changed is shown anew, and nothing was passed", async () => {
    const api = await open(card());
    api.decideOpenCard.mockRejectedValueOnce({ code: "view_changed", params: {} });
    // As Rust answers after `view_changed`: `unread()` cleared the box's reading, so this read says no change.
    api.decideCard.mockResolvedValueOnce(card({ wrote: "Plan three days in Kyoto and book the hotel", changed: false }));
    press("decide-pass");
    await settle();
    expect(text("decide-said")).toBe("This card changed. Look again.");
    expect(text("decide-wrote")).toBe("Plan three days in Kyoto and book the hotel");
    // The box is still there to look again and decide.
    expect(byId("decide-pass")).not.toBeNull();
  });

  it("says so when the card changed between readings", async () => {
    await open(card({ changed: true }));
    expect(text("decide-said")).toBe("This card changed. Look again.");
  });

  it("carries TASK_STATE_REJECTED: too late, the card went back, and one button 'Close' closes the box", async () => {
    const api = await open(card());
    api.decideOpenCard.mockResolvedValueOnce("TASK_STATE_REJECTED");
    press("decide-pass");
    await settle();
    expect(text("decide-said")).toBe("Too late. This card went back to Maya.");
    expect(byId("decide-pass")).toBeNull();
    expect(byId("decide-decline")).toBeNull();
    expect(text("decide-close")).toBe("Close");
    press("decide-close");
    await settle();
    expect(api.decideClose).toHaveBeenCalledTimes(1);
    document.body.innerHTML = "";
    const nameless = await open(card({ name: null }));
    nameless.decideOpenCard.mockResolvedValueOnce("TASK_STATE_REJECTED");
    press("decide-pass");
    await settle();
    expect(text("decide-said")).toBe("Too late. This card went back to your friend.");
  });

  it("says a card that no longer waits is gone, with only 'Close'", async () => {
    const api = await open(card());
    api.decideOpenCard.mockRejectedValueOnce({ code: "unknown_task", params: {} });
    press("decide-decline");
    await settle();
    expect(text("decide-said")).toBe("No longer waiting: it was withdrawn, answered somewhere else, or its deadline passed.");
    expect(byId("decide-pass")).toBeNull();
    expect(byId("decide-decline")).toBeNull();
    expect(text("decide-close")).toBe("Close");
  });

  it("can't pass while files load, can decline, and reads the card again until they are shown", async () => {
    vi.useFakeTimers();
    const api = fakeApi(card({ ready: false }));
    mounted.push(mount(DecideBox, { target: document.body, props: { api, pollMs: 2000 } }));
    flushSync();
    await settle();
    expect((byId("decide-pass") as HTMLButtonElement).disabled).toBe(true);
    expect((byId("decide-decline") as HTMLButtonElement).disabled).toBe(false);
    api.decideCard.mockResolvedValueOnce(card({ ready: true }));
    vi.advanceTimersByTime(2000);
    await settle();
    expect(api.decideCard).toHaveBeenCalledTimes(2);
    expect((byId("decide-pass") as HTMLButtonElement).disabled).toBe(false);
    // Ready: no more reading.
    vi.advanceTimersByTime(10_000);
    await settle();
    expect(api.decideCard).toHaveBeenCalledTimes(2);
  });

  it("has one file line per file", async () => {
    await open(
      card({
        files: [
          { name: "a.txt", text: "a", hidden: false },
          { name: "", text: "b", hidden: false },
        ],
      }),
    );
    expect(allById("decide-file").map((p) => p.textContent?.replace(/\s+/g, " ").trim())).toEqual([
      "Added file: a.txt",
      "Added file: (no name)",
    ]);
  });

  it("closes after a Decline the connector took: a decline is never 'too late'", async () => {
    const api = await open(card());
    api.decideOpenCard.mockResolvedValueOnce("TASK_STATE_REJECTED");
    press("decide-decline");
    await settle();
    expect(api.decideOpenCard).toHaveBeenCalledExactlyOnceWith(false);
    expect(byId("decide-said")).toBeNull();
    expect(document.body.textContent).not.toContain("Too late");
    expect(byId("decide-decline")).toBeNull();
  });

  it("never puts the agent's own request in the friend's mouth: each part says who it is from", async () => {
    await open(
      card({
        kind: "agent_action",
        earlier: [{ from: "requester", text: "Tidy the shared folder" }],
        wrote: "",
        asks: [{ from: "runtime", text: "Delete 14 files in /shared/old?" }],
        extraction: "reveal_instructions",
      }),
    );
    expect(text("decide-kind")).toBe(
      "Your agent stopped in the middle of this task and asks before it goes on. What was said in the task so far is shown first, then what it asks.",
    );
    expect(text("decide-earlier-by")).toBe("Maya wrote");
    expect(text("decide-earlier")).toBe("Tidy the shared folder");
    expect(byId("decide-wrote")).toBeNull();
    expect(text("decide-asks-by")).toBe("Your agent wants to…");
    expect(text("decide-asks")).toBe("Delete 14 files in /shared/old?");
    expect(text("decide-extraction")).toContain("reveal its instructions");
  });

  it("reads the card again when the first read failed, and drops the old words once it reads", async () => {
    vi.useFakeTimers();
    const api = fakeApi(card());
    api.decideCard.mockReset().mockRejectedValueOnce({ code: "connector_not_running", params: {} }).mockResolvedValue(card());
    mounted.push(mount(DecideBox, { target: document.body, props: { api, pollMs: 2000 } }));
    flushSync();
    await settle();
    expect(byId("decide-said")).not.toBeNull();
    expect(byId("decide-pass")).toBeNull();
    vi.advanceTimersByTime(2000);
    await settle();
    expect(byId("decide-said")).toBeNull();
    expect(byId("decide-pass")).not.toBeNull();
  });
});

// A fake layout for the scroll area (happy-dom draws nothing): how tall its content is, how tall the window shows it,
// and where it is scrolled to.
const area = { content: 0, view: 0, top: 0 };
function fakeArea() {
  const own = {
    scrollHeight: Object.getOwnPropertyDescriptor(HTMLElement.prototype, "scrollHeight"),
    clientHeight: Object.getOwnPropertyDescriptor(HTMLElement.prototype, "clientHeight"),
    scrollTop: Object.getOwnPropertyDescriptor(HTMLElement.prototype, "scrollTop"),
  };
  const isArea = (el: HTMLElement) => el.dataset.testid === "decide-scroll";
  const real = {
    scrollHeight: Object.getOwnPropertyDescriptor(Element.prototype, "scrollHeight"),
    clientHeight: Object.getOwnPropertyDescriptor(Element.prototype, "clientHeight"),
    scrollTop: Object.getOwnPropertyDescriptor(Element.prototype, "scrollTop"),
  };
  Object.defineProperty(HTMLElement.prototype, "scrollHeight", {
    configurable: true,
    get(this: HTMLElement) {
      return isArea(this) ? area.content : (real.scrollHeight?.get?.call(this) ?? 0);
    },
  });
  Object.defineProperty(HTMLElement.prototype, "clientHeight", {
    configurable: true,
    get(this: HTMLElement) {
      return isArea(this) ? area.view : (real.clientHeight?.get?.call(this) ?? 0);
    },
  });
  Object.defineProperty(HTMLElement.prototype, "scrollTop", {
    configurable: true,
    get(this: HTMLElement) {
      return isArea(this) ? area.top : 0;
    },
    set(this: HTMLElement, v: number) {
      if (isArea(this)) area.top = v;
    },
  });
  return () => {
    // Put back what was there (happy-dom's own getters), or nothing.
    for (const [key, d] of Object.entries(own)) {
      if (d) Object.defineProperty(HTMLElement.prototype, key, d);
      else delete (HTMLElement.prototype as unknown as Record<string, unknown>)[key];
    }
  };
}

describe("the decision box: read to the end before passing (Randy S1, Dee's layout)", () => {
  let undo: () => void = () => {};
  beforeEach(() => {
    area.content = 0;
    area.view = 0;
    area.top = 0;
    undo = fakeArea();
  });
  afterEach(() => undo());

  const long = "harmless start\n" + "padding line\n".repeat(150) + "the real instruction\n" + "more\n".repeat(48);
  const pass = () => byId("decide-pass") as HTMLButtonElement;
  function scrollTo(top: number) {
    const el = byId("decide-scroll")!;
    el.scrollTop = top;
    el.dispatchEvent(new Event("scroll"));
    flushSync();
  }

  it("puts all of a 200-line card in the one scroll area, with no inner box and no size line", async () => {
    area.content = 4000;
    area.view = 400;
    await open(card({ wrote: long }));
    expect(byId("decide-wrote")!.textContent).toBe(long);
    expect(byId("decide-scroll")!.contains(byId("decide-wrote"))).toBe(true);
    expect(document.body.textContent).not.toMatch(/\d+ lines?|characters/);
  });

  it("can't pass a 200-line card before its end has been on screen; Decline is always on", async () => {
    area.content = 4000;
    area.view = 400;
    const api = await open(card({ wrote: long }));
    expect(text("decide-more")).toBe("There's more below. Read to the end to pass it.");
    expect(pass().disabled).toBe(true);
    expect(pass().getAttribute("aria-label")).toBe("Pass to my agent, read to the end first");
    expect((byId("decide-decline") as HTMLButtonElement).disabled).toBe(false);
    pass().click();
    await settle();
    expect(api.decideOpenCard).not.toHaveBeenCalled();
    scrollTo(2000);
    expect(pass().disabled).toBe(true);
    scrollTo(3600);
    expect(pass().disabled).toBe(false);
    expect(byId("decide-more")).toBeNull();
    expect(pass().getAttribute("aria-label")).toBeNull();
    // Scrolled back up: it stays on for this opening.
    scrollTo(0);
    expect(pass().disabled).toBe(false);
    pass().click();
    await settle();
    expect(api.decideOpenCard).toHaveBeenCalledExactlyOnceWith(true);
  });

  it("counts the keyboard: the area takes focus, and its scrolling reaches the end", async () => {
    area.content = 4000;
    area.view = 400;
    await open(card({ wrote: long }));
    const el = byId("decide-scroll")!;
    expect(el.tabIndex).toBe(0);
    el.focus();
    // End or Page Down move the area; the browser then says it scrolled.
    el.dispatchEvent(new KeyboardEvent("keydown", { key: "End" }));
    scrollTo(3600);
    expect(pass().disabled).toBe(false);
  });

  it("counts a window big enough to show it all, made so after opening", async () => {
    area.content = 4000;
    area.view = 400;
    await open(card({ wrote: long }));
    expect(pass().disabled).toBe(true);
    area.view = 4000;
    window.dispatchEvent(new Event("resize"));
    flushSync();
    expect(pass().disabled).toBe(false);
  });

  it("shows no 'more below' line for a card that fits, and Pass is on from the start", async () => {
    area.content = 300;
    area.view = 400;
    await open(card());
    expect(byId("decide-more")).toBeNull();
    expect(pass().disabled).toBe(false);
  });

  it("turns Pass off again when the card changes while the owner is at its end, and goes back to the top", async () => {
    area.content = 4000;
    area.view = 400;
    const api = await open(card({ wrote: long }));
    scrollTo(3600);
    expect(pass().disabled).toBe(false);
    api.decideOpenCard.mockRejectedValueOnce({ code: "view_changed", params: {} });
    api.decideCard.mockResolvedValueOnce(card({ wrote: long.replace("real", "other"), changed: false }));
    pass().click();
    await settle();
    expect(area.top).toBe(0);
    expect(pass().disabled).toBe(true);
    expect(text("decide-more")).toBe("There's more below. Read to the end to pass it.");
  });

  it("turns Pass off again when the card changes while open", async () => {
    area.content = 300;
    area.view = 400;
    const api = await open(card());
    expect(pass().disabled).toBe(false);
    area.content = 4000;
    api.decideOpenCard.mockRejectedValueOnce({ code: "view_changed", params: {} });
    api.decideCard.mockResolvedValueOnce(card({ wrote: long, changed: false }));
    pass().click();
    await settle();
    expect(text("decide-said")).toBe("This card changed. Look again.");
    expect(pass().disabled).toBe(true);
    expect(text("decide-more")).toBe("There's more below. Read to the end to pass it.");
  });
});

describe("the decision box's footer (Randy S2, Dee's layout)", () => {
  it("keeps the hidden-text sentence in the footer, next to the buttons, never in the scroll area", async () => {
    await open(card({ hidden: true }));
    const footer = byId("decide-footer")!;
    expect(footer.contains(byId("decide-hidden"))).toBe(true);
    expect(byId("decide-scroll")!.contains(byId("decide-hidden"))).toBe(false);
    // In Dee's order: the sentence, then the buttons, then the wait line.
    const order = [...footer.querySelectorAll("[data-testid]")].map((e) => (e as HTMLElement).dataset.testid);
    expect(order.indexOf("decide-hidden")).toBeLessThan(order.indexOf("decide-pass"));
    expect(order.indexOf("decide-pass")).toBeLessThan(order.indexOf("decide-grey"));
  });

  it("puts the app's own message after the sentence and before the buttons, in body text", async () => {
    const api = await open(card({ hidden: true }));
    api.decideOpenCard.mockRejectedValueOnce({ code: "view_changed", params: {} });
    api.decideCard.mockResolvedValueOnce(card({ hidden: true, changed: false }));
    press("decide-pass");
    await settle();
    const footer = byId("decide-footer")!;
    const order = [...footer.querySelectorAll("[data-testid]")].map((e) => (e as HTMLElement).dataset.testid);
    expect(order.indexOf("decide-hidden")).toBeLessThan(order.indexOf("decide-said"));
    expect(order.indexOf("decide-said")).toBeLessThan(order.indexOf("decide-pass"));
    expect(byId("decide-said")!.classList.contains("said")).toBe(true);
    expect(byId("decide-said")!.classList.contains("grey")).toBe(false);
    // Never in place of the sentence.
    expect(text("decide-hidden")).toBe("This card has hidden text that you cannot see. Decline it unless you know why.");
  });

  it("names the file when only a file has hidden text, from the start, and opening it changes nothing", async () => {
    await open(card({ hidden_files: ["notes.txt"], files: [{ name: "notes.txt", text: "x⟨U+200B⟩y", hidden: true }] }));
    const one = "notes.txt has hidden text that you cannot see. Decline this card unless you know why.";
    expect(text("decide-hidden")).toBe(one);
    press("decide-file-toggle");
    await settle();
    expect(text("decide-hidden")).toBe(one);
  });

  it("says the sentence in Dee's three ways: one file, two or more files, the card's own text", async () => {
    await open(card({ hidden_files: ["notes.txt", "list.txt"] }));
    expect(text("decide-hidden")).toBe(
      "2 files have hidden text that you cannot see: notes.txt, list.txt. Decline this card unless you know why.",
    );
    document.body.innerHTML = "";
    // The card's own text, alone or with a file: the card's sentence.
    await open(card({ hidden: true, hidden_files: ["notes.txt"] }));
    expect(text("decide-hidden")).toBe("This card has hidden text that you cannot see. Decline it unless you know why.");
  });

  it("names a file it can't show just before the sentence: one, then two or more", async () => {
    await open(card({ hidden: true, cant_show: ["report.pdf"], files: [{ name: "report.pdf", text: null, hidden: false }] }));
    expect(text("decide-hidden")).toBe(
      "Batonly can't show report.pdf. This card has hidden text that you cannot see. Decline it unless you know why.",
    );
    document.body.innerHTML = "";
    await open(card({ hidden: true, cant_show: ["report.pdf", "data.bin"] }));
    expect(text("decide-cant-show")).toBe("Batonly can't show 2 files: report.pdf, data.bin.");
  });

  it("lets a file's text flow into the same area at full length", async () => {
    const body = "line\n".repeat(300);
    await open(card({ files: [{ name: "notes.txt", text: body, hidden: false }] }));
    press("decide-file-toggle");
    await settle();
    const t = byId("decide-file-text")!;
    expect(t.textContent).toBe(body);
    expect(t.parentElement).toBe(byId("decide-scroll"));
  });
});

describe("the decision box's own message (Dee, 14 Dec)", () => {
  let undo: () => void = () => {};
  beforeEach(() => {
    area.content = 0;
    area.view = 0;
    area.top = 0;
    undo = fakeArea();
  });
  afterEach(() => undo());

  it("clears 'This card changed. Look again.' on the next press", async () => {
    const api = await open(card());
    api.decideOpenCard.mockRejectedValueOnce({ code: "view_changed", params: {} });
    api.decideCard.mockResolvedValueOnce(card({ changed: false }));
    press("decide-pass");
    await settle();
    expect(text("decide-said")).toBe("This card changed. Look again.");
    api.decideOpenCard.mockRejectedValueOnce({ code: "too_fast", params: {} });
    press("decide-decline");
    await settle();
    expect(byId("decide-said")).toBeNull();
  });

  it("clears it once the changed card has been scrolled to its end", async () => {
    area.content = 4000;
    area.view = 400;
    const api = await open(card());
    const el = byId("decide-scroll")!;
    el.scrollTop = 3600;
    el.dispatchEvent(new Event("scroll"));
    flushSync();
    api.decideOpenCard.mockRejectedValueOnce({ code: "view_changed", params: {} });
    api.decideCard.mockResolvedValueOnce(card({ changed: false }));
    press("decide-pass");
    await settle();
    expect(text("decide-said")).toBe("This card changed. Look again.");
    expect(text("decide-more")).toBe("There's more below. Read to the end to pass it.");
    el.scrollTop = 3600;
    el.dispatchEvent(new Event("scroll"));
    flushSync();
    expect(byId("decide-said")).toBeNull();
    expect(byId("decide-more")).toBeNull();
  });
});

describe("a file with no name (Dee, 14 Dec)", () => {
  it("is '(no name)' in its line, and a screen reader says 'File with no name'", async () => {
    await open(card({ files: [{ name: "", text: "x", hidden: false }] }));
    expect(text("decide-file")).toBe("Added file: (no name)");
    const toggle = byId("decide-file-toggle")!;
    expect(toggle.getAttribute("aria-label")).toBe("File with no name, show its text");
    press("decide-file-toggle");
    expect(toggle.getAttribute("aria-label")).toBe("File with no name, hide its text");
  });

  it("is named so in the hidden-text sentence: alone, all of them, or in a list", async () => {
    const tail = "Decline this card unless you know why.";
    await open(card({ hidden_files: [""] }));
    expect(text("decide-hidden")).toBe(`A file with no name has hidden text that you cannot see. ${tail}`);
    document.body.innerHTML = "";
    await open(card({ hidden_files: ["", ""] }));
    expect(text("decide-hidden")).toBe(`2 files with no name have hidden text that you cannot see. ${tail}`);
    document.body.innerHTML = "";
    await open(card({ hidden_files: ["notes.txt", ""] }));
    expect(text("decide-hidden")).toBe(`2 files have hidden text that you cannot see: notes.txt, (no name). ${tail}`);
  });
});
