// @vitest-environment happy-dom
// C49 part 5 (Dee, 15 Dec): what the three six-word windows say when the system box after "Yes, the same" decided
// nothing: Cancel, a yes too soon, a box left open too long, and (friend app) a yes after the check had already
// ended. The owner's box says it too: no refusal is silent.
import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { CANCELLED_IN_BOX, SIX_WORDS_TIMED_OUT, SIX_WORDS_TOO_FAST, sixWordsRefusal } from "../lib/format";
import { CHECK_ENDED_TEXT, pairEndedText, reverifyErrorText } from "../lib/reverify";
import { SETTLE_MS } from "../lib/steady";

const api = vi.hoisted(() => ({
  connectorReverifyView: vi.fn(),
  connectorReverifyStart: vi.fn(),
  connectorReverifyCancel: vi.fn(),
  connectorReverifyNo: vi.fn(),
  connectorReverifyYes: vi.fn(),
  onConnectorReverify: vi.fn(),
  pairingState: vi.fn(),
  pairingQr: vi.fn(),
  pairLinkRelay: vi.fn(),
  onPairingChanged: vi.fn(),
  pairDecide: vi.fn(),
  pairCancel: vi.fn(),
  reverifyDecide: vi.fn(),
  reverifyCancel: vi.fn(),
}));
vi.mock("../lib/api", () => ({ api }));

import CheckBox from "./CheckBox.svelte";
import PairDialog from "./PairDialog.svelte";
import ReverifyDialog from "./ReverifyDialog.svelte";

let mounted: Record<string, unknown>[] = [];
let pairingChanged: ((v: unknown) => void) | null = null;
let checkChanged: (() => void) | null = null;
let check: Record<string, unknown> | null = null;

beforeEach(() => {
  const proto = HTMLDialogElement.prototype;
  proto.showModal = function (this: HTMLDialogElement) {
    this.setAttribute("open", "");
  };
  proto.close = function (this: HTMLDialogElement) {
    this.removeAttribute("open");
    this.dispatchEvent(new Event("close"));
  };
  for (const f of Object.values(api)) f.mockReset();
  for (const f of [api.pairingQr, api.pairLinkRelay]) f.mockResolvedValue(null);
  for (const f of [api.pairCancel, api.reverifyCancel, api.connectorReverifyCancel, api.connectorReverifyNo]) f.mockResolvedValue(undefined);
  api.onPairingChanged.mockImplementation((h: (v: unknown) => void) => {
    pairingChanged = h;
    return Promise.resolve(() => {});
  });
  check = { session: "s2", side: "initiator", stage: "compare", words: ["a", "b", "c", "d", "e", "f"], words_shown: true };
  api.connectorReverifyView.mockImplementation(async () => ({ peer: "dev1", check }));
  api.connectorReverifyStart.mockResolvedValue({ ok: true, view: { session: "s2" } });
  api.onConnectorReverify.mockImplementation((h: () => void) => {
    checkChanged = h;
    return Promise.resolve(() => {});
  });
});

afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  flushSync();
  document.body.innerHTML = "";
  vi.useRealTimers();
});

const clean = (s: string | null | undefined) => s?.replace(/[⁨⁩]/g, "").replace(/\s+/g, " ").trim() ?? "";
const exact = (name: string) =>
  [...document.body.querySelectorAll<HTMLButtonElement>("button")].find((b) => clean(b.textContent) === name) ?? null;
const alerts = () => [...document.body.querySelectorAll('[role="alert"]')].map((n) => clean(n.textContent));
async function settle() {
  for (let i = 0; i < 10; i++) {
    await Promise.resolve();
    flushSync();
  }
}
async function wait(ms = SETTLE_MS) {
  vi.advanceTimersByTime(ms);
  await settle();
}

const DEV = "DEVICEAAAAAAAAAAAAAAAAAAAAAA111111";

describe("Dee's lines", () => {
  it("are what a six-word box's refusals read", () => {
    expect(CANCELLED_IN_BOX).toBe("You pressed Cancel, so nothing was changed. Answer again when you are ready.");
    expect(SIX_WORDS_TOO_FAST).toBe(
      "You answered before the six words could be read, so it didn't count. Nothing was changed. Read them, then answer again.",
    );
    expect(SIX_WORDS_TIMED_OUT).toBe(
      "The question was left open too long, so it didn't count. Nothing was changed. Close it if it is still open, then answer again.",
    );
    expect(sixWordsRefusal("not_confirmed")).toBe(CANCELLED_IN_BOX);
    expect(sixWordsRefusal("confirm_too_fast")).toBe(SIX_WORDS_TOO_FAST);
    expect(sixWordsRefusal("confirm_timed_out")).toBe(SIX_WORDS_TIMED_OUT);
  });

  it("say a yes after the check had ended, never as a Cancel", () => {
    expect(CHECK_ENDED_TEXT).toBe("This check had already ended, so your answer didn't count. Nothing was changed.");
    expect(reverifyErrorText({ code: "check_ended", params: {} })).toBe(CHECK_ENDED_TEXT);
    expect(pairEndedText("join")).toBe(
      "This had already ended, so your answer didn't count. Nothing was changed. Ask your friend for a new link.",
    );
    expect(pairEndedText("show")).toBe(
      "This had already ended, so your answer didn't count. Nothing was changed. Copy a new invite link.",
    );
    for (const text of [CHECK_ENDED_TEXT, pairEndedText("join"), pairEndedText("show")]) expect(text).not.toContain("Cancel");
  });
});

const confirmView = (role: "show" | "join") => ({
  id: 1,
  role,
  leaked: false,
  declined_one: false,
  stage: "confirm",
  peer: { device_id: DEV, name: "Sam", relay_host: "relay.example", words: ["a", "b", "c", "d", "e", "f"], code_version: 2 },
});

describe("the pairing window", () => {
  beforeEach(() => vi.useFakeTimers());

  async function open(role: "show" | "join") {
    api.pairingState.mockResolvedValue(confirmView(role));
    mounted.push(mount(PairDialog, { target: document.body, props: { onClose: vi.fn() } as never }));
    await wait();
    await wait();
    expect(exact("Yes, the same")!.disabled).toBe(false);
  }

  it("has Yes, the same and No, different, never They match or Don't match", async () => {
    await open("join");
    expect(exact("Yes, the same")).not.toBeNull();
    expect(exact("No, different")).not.toBeNull();
    expect(exact("They match…")).toBeNull();
    expect(exact("Don't match")).toBeNull();
  });

  for (const [code, line] of [
    ["not_confirmed", CANCELLED_IN_BOX],
    ["confirm_too_fast", SIX_WORDS_TOO_FAST],
    ["confirm_timed_out", SIX_WORDS_TIMED_OUT],
  ] as const) {
    it(`says ${code} in Dee's words and stays at the words`, async () => {
      api.pairDecide.mockRejectedValueOnce(code);
      await open("join");
      exact("Yes, the same")!.click();
      await settle();
      expect(alerts()).toContain(line);
      expect(exact("No, different")).not.toBeNull();
    });
  }

  it("says a yes after it had ended, in each person's form", async () => {
    for (const role of ["join", "show"] as const) {
      api.pairDecide.mockRejectedValueOnce("check_ended");
      await open(role);
      exact("Yes, the same")!.click();
      await settle();
      expect(alerts(), role).toContain(pairEndedText(role));
      expect(alerts().join(" "), role).not.toContain("Cancel");
      for (const c of mounted) void unmount(c);
      mounted = [];
      document.body.innerHTML = "";
    }
  });

  it("says nothing of it once the window shows the ending the other side caused", async () => {
    let reject: (e: unknown) => void = () => {};
    api.pairDecide.mockImplementationOnce(() => new Promise((_, r) => (reject = r)));
    await open("join");
    exact("Yes, the same")!.click();
    await settle();
    pairingChanged!({ id: 1, role: "join", leaked: false, declined_one: false, stage: "failed", code: "peer_cancelled", message: "x" });
    await settle();
    reject("check_ended");
    await settle();
    expect(alerts()).toEqual(["Your friend cancelled. Nothing was changed."]);
  });
});

describe("the friend's check box", () => {
  beforeEach(() => vi.useFakeTimers());

  function open(stage: Record<string, unknown>) {
    const props = $state({
      deviceId: DEV,
      name: "Sam",
      view: { device_id: DEV, name: "Sam", session: "s1", side: "initiator", ...stage } as never,
      starting: false,
      startError: null as string | null,
      onRetry: vi.fn(),
      onClose: vi.fn(),
    });
    mounted.push(mount(ReverifyDialog, { target: document.body, props }));
    flushSync();
    return props;
  }

  for (const [code, line] of [
    ["not_confirmed", CANCELLED_IN_BOX],
    ["confirm_too_fast", SIX_WORDS_TOO_FAST],
    ["confirm_timed_out", SIX_WORDS_TIMED_OUT],
    ["check_ended", CHECK_ENDED_TEXT],
  ] as const) {
    it(`says ${code} in Dee's words`, async () => {
      api.reverifyDecide.mockRejectedValueOnce({ code, params: {} });
      open({ stage: "compare", words: ["a", "b", "c", "d", "e", "f"], code_version: 2 });
      await wait();
      exact("Yes, the same")!.click();
      await settle();
      expect(alerts()).toContain(line);
    });
  }

  it("says nothing of a yes after it ended once the box shows the ending", async () => {
    let reject: (e: unknown) => void = () => {};
    api.reverifyDecide.mockImplementationOnce(() => new Promise((_, r) => (reject = r)));
    const props = open({ stage: "compare", words: ["a", "b", "c", "d", "e", "f"], code_version: 2 });
    await wait();
    exact("Yes, the same")!.click();
    await settle();
    props.view = { device_id: DEV, name: "Sam", session: "s1", side: "initiator", stage: "done", outcome: "cancelled", by_peer: true, message: "", flagged: false } as never;
    await settle();
    reject({ code: "check_ended", params: {} });
    await settle();
    expect(alerts().join(" ")).not.toContain(CHECK_ENDED_TEXT);
  });
});

describe("the owner's check box", () => {
  for (const [code, line] of [
    ["not_confirmed", CANCELLED_IN_BOX],
    ["confirm_too_fast", SIX_WORDS_TOO_FAST],
    ["confirm_timed_out", SIX_WORDS_TIMED_OUT],
  ] as const) {
    it(`says ${code} in Dee's words, beside the words still on screen`, async () => {
      api.connectorReverifyYes.mockRejectedValueOnce({ code });
      mounted.push(
        mount(CheckBox, {
          target: document.body,
          props: { row: { peer: "dev1", typed_name: "Maya", kind: "iphone", paired_at: "2026-12-13T10:00:00Z" }, again: true, onClose: vi.fn() },
        }),
      );
      for (let i = 0; i < 6; i++) await new Promise((r) => setTimeout(r, 0));
      flushSync();
      if (!document.querySelector('[data-testid="check-yes"]')) {
        checkChanged?.();
        for (let i = 0; i < 6; i++) await new Promise((r) => setTimeout(r, 0));
        flushSync();
      }
      document.querySelector<HTMLButtonElement>('[data-testid="check-yes"]')!.click();
      for (let i = 0; i < 6; i++) await new Promise((r) => setTimeout(r, 0));
      flushSync();
      expect(clean(document.querySelector('[data-testid="check-refused"]')?.textContent)).toBe(line);
      expect(document.querySelector('[data-testid="check-words"]')).not.toBeNull();
    });
  }
});
