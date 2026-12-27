// @vitest-environment happy-dom
//
// Pairing v2 and re-checking safety words, through the real components
// with the Rust side (lib/api) replaced: every stage on both sides, which
// session an answer names, the two presses of Match, each outcome, and
// what the devices list and the window say about a pair that needs
// a re-check (ui-contract.md § 2.2, § 2.9.1).

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi, type Mock } from "vitest";
import type { api as realApi } from "../lib/api";
import { kept } from "../lib/kept";
import { CANCELLED_IN_BOX, DIALOG_OPEN, SIX_WORDS_TOO_FAST } from "../lib/format";
import { forgetWordsRendered, PAIR_DID_NOT_FINISH } from "../lib/reverify";
import { BACKEND_PAIR_FAIL_CODES } from "../lib/test-pair-codes";
import { SETTLE_MS } from "../lib/steady";
import type { PairingView, PeerView, ReverifyView } from "../lib/types";

// Every call the window makes is a mock made on first use.
type Name = keyof typeof realApi;
const api = vi.hoisted(() => {
  const made: Record<string, Mock> = {};
  return new Proxy(made, {
    get(target, key: string) {
      target[key] ??= vi.fn();
      return target[key];
    },
  }) as unknown as Record<Name, Mock>;
});
vi.mock("../lib/api", () => ({ api }));

import App from "../App.svelte";
import PairDialog from "./PairDialog.svelte";
import PeersDialog from "./PeersDialog.svelte";
import ReverifyDialog from "./ReverifyDialog.svelte";

let mounted: Record<string, unknown>[] = [];

// The test DOM may not implement modal dialogs.
function polyfillDialog() {
  const proto = HTMLDialogElement.prototype;
  proto.showModal = function (this: HTMLDialogElement) {
    this.setAttribute("open", "");
  };
  proto.close = function (this: HTMLDialogElement) {
    this.removeAttribute("open");
    this.dispatchEvent(new Event("close"));
  };
}

// What the window's listeners were given, to send it events.
const handlers: Partial<Record<Name, (payload: never) => void>> = {};
const LISTENERS: Name[] = [
  "onTaskUpdated",
  "onAgentsChanged",
  "onPeersChanged",
  "onReverifyChanged",
  "onUpdateAvailable",
  "onPairLink", "onOwnLink",
  "onOpenTarget",
  "onBackgroundNote",
  "onApprovalsUpdated",
  "onStatusChanged",
  "onPairingChanged",
  "onConnectorActivity",
  "onConnectorPeers",
  "onConnectorNotices",
];

beforeEach(() => {
  polyfillDialog();
  localStorage.clear();
  // Drafts and the pairing name are kept by the Rust side (lib/kept.ts); the window's copy starts empty.
  kept.clear();
  // A new window has shown nobody's words yet.
  forgetWordsRendered();
  for (const f of Object.values(api)) f.mockReset();
  vi.useFakeTimers();
  for (const name of LISTENERS) {
    api[name].mockImplementation((h: (payload: never) => void) => {
      handlers[name] = h;
      return Promise.resolve(() => {});
    });
  }
  const done: Name[] = [
    "reverifyStart",
    "reverifyRespond",
    "reverifyDecide",
    "reverifyCancel",
    "reverifyDismiss",
    "confirmPeer",
    "unpair",
    "friendAgentRemove",
  ];
  const lists: Name[] = ["agents", "peers", "reverifications", "tasks"];
  const nothing: Name[] = ["takePairLink", "updateCheck", "takeOpenTarget", "pairingState", "pairingQr", "pairLinkRelay", "explainReason"];
  for (const name of done) {
    api[name].mockResolvedValue(undefined);
  }
  for (const name of lists) api[name].mockResolvedValue([]);
  api.warnings.mockResolvedValue({ lines: [], clock_off: false });
  for (const name of nothing) api[name].mockResolvedValue(null);
  api.billingStatus.mockResolvedValue({ needed: false, state: "not_set", last4: null, problem: null, exposed_dir: null });
  api.approvals.mockResolvedValue({ available: false, running: false, problem: null, items: [] });
  api.appInfo.mockResolvedValue({ version: "0.1.0", backend: "relay", results_dir: "/tmp/batonly" });
  api.pairCancel.mockResolvedValue(undefined);
});

/** Take down what is mounted, within a test too. */
function unmountAll() {
  for (const c of mounted) void unmount(c);
  mounted = [];
  flushSync();
  document.body.innerHTML = "";
}

afterEach(() => {
  unmountAll();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

/** Let promises settle and Svelte apply what they changed (timers stand still). */
async function settle() {
  for (let i = 0; i < 10; i++) {
    await Promise.resolve();
    flushSync();
  }
}

/** Let the pause after a change run out. */
async function wait(ms: number = SETTLE_MS) {
  vi.advanceTimersByTime(ms);
  await settle();
}

// The isolation marks around a name (U+2068 … U+2069) are invisible: text is read without them.
const clean = (s: string | null | undefined) => s?.replace(/[\u2068\u2069]/g, "").replace(/\s+/g, " ").trim() ?? "";
const all = <T extends Element = HTMLElement>(sel: string, root: ParentNode = document.body) => [
  ...root.querySelectorAll<T>(sel),
];
const buttonIn = (root: ParentNode, name: string) =>
  all<HTMLButtonElement>("button", root).find((b) => clean(b.textContent).startsWith(name)) ?? null;
const exact = (root: ParentNode, name: string) =>
  all<HTMLButtonElement>("button", root).find((b) => clean(b.textContent) === name) ?? null;
function press(b: HTMLButtonElement | null) {
  if (!b) throw new Error("no such button");
  // As a browser: a disabled button takes no click.
  if (!b.disabled) b.click();
  flushSync();
}
/** A press that reaches a button's handler although the button is drawn as disabled. */
function force(b: HTMLButtonElement | null) {
  if (!b) throw new Error("no such button");
  const was = b.disabled;
  b.disabled = false;
  b.click();
  b.disabled = was;
  flushSync();
}
const testid = (id: string, root: ParentNode = document.body) => root.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const text = (id: string, root: ParentNode = document.body) => clean(testid(id, root)?.textContent);

const DEV = "DEVICEAAAAAAAAAAAAAAAAAAAAAA111111";
const WORDS = ["apple", "brick", "cedar", "delta", "ember", "frost"];

type Stage = ReverifyView["stage"];
function view(stage: Stage, more: Partial<Record<string, unknown>> = {}): ReverifyView {
  return {
    device_id: DEV,
    name: "Sam",
    session: "session-1",
    side: stage === "prompt" || stage === "waiting_for_reveal" ? "responder" : "initiator",
    stage,
    ...(stage === "compare" ? { words: WORDS, code_version: 2 } : {}),
    ...(stage === "done" ? { outcome: "match", by_peer: false, message: "From the backend: Sam.", flagged: false } : {}),
    ...more,
  } as ReverifyView;
}

// --- The re-check dialog -------------------------------------------------

function openReverify(first: ReverifyView | null, more: { starting?: boolean; startError?: string | null } = {}) {
  const props = $state({
    deviceId: DEV,
    name: "Sam",
    view: first,
    starting: false,
    startError: null as string | null,
    onRetry: vi.fn(),
    onClose: vi.fn(),
    ...more,
  });
  mounted.push(mount(ReverifyDialog, { target: document.body, props }));
  flushSync();
  return props;
}

const dialog = () => document.body.querySelector<HTMLDialogElement>('dialog[aria-labelledby="reverify-title"]')!;
const step = () => text("reverify-step", dialog());
const tick = () => {
  const box = testid("present", dialog()) as HTMLInputElement;
  box.click();
  flushSync();
  return box;
};
const outcomeTone = () => testid("reverify-outcome", dialog())?.dataset.tone;
const VERIFIED = "Your friend is checked. You said the six words were the same.";
const THEIR_SIDE =
  "Your friend said the six words were the same, but you haven't answered on this computer. Check again to confirm it here.";
/** What only this computer's own match on words it showed may say (CR-01). */
const CHECKED = "is checked";

/** Compare the words in the open dialog and press Match (the system dialog that follows is the backend's, AD-09). */
async function matchHere() {
  await wait();
  press(exact(dialog(), "Yes, the same"));
  await settle();
}

describe("the one who starts a re-check", () => {
  it("is told to get the other person to open Batonly, and can only cancel or wait", async () => {
    openReverify(view("waiting_for_peer"));
    await wait();
    expect(clean(dialog().querySelector("header")!.textContent)).toContain("with Device “Sam” DEVICE…111111");
    expect(step()).toBe("Ask the owner of Device “Sam” to open Batonly.");
    expect(clean(dialog().textContent)).toContain("They have 15 minutes to accept.");
    // No words, and nothing to say they match.
    expect(dialog().querySelector("ol.words")).toBeNull();
    expect(buttonIn(dialog(), "Match")).toBeNull();
    expect(buttonIn(dialog(), "Accept")).toBeNull();
    press(buttonIn(dialog(), "Cancel re-check"));
    await settle();
    // It names the re-check that was on screen.
    expect(api.reverifyCancel).toHaveBeenCalledExactlyOnceWith(DEV, "session-1");
  });

  it("waits while the words are made ready, without a warning that is the answering side's", async () => {
    openReverify(view("waiting_for_reveal", { side: "initiator" }));
    await wait();
    expect(step()).toBe("Getting the safety words ready…");
    expect(clean(dialog().textContent)).not.toContain("counts as a re-check that didn't finish");
    expect(dialog().querySelector("ol.words")).toBeNull();
    expect(buttonIn(dialog(), "Match")).toBeNull();
  });

  it("shows the six words big under their label and asks whether they match the other screen exactly", async () => {
    openReverify(view("compare"));
    await wait();
    expect(text("words-label", dialog())).toBe("Six words");
    expect(all("ol.words li", dialog()).map((li) => li.textContent)).toEqual(WORDS);
    expect(dialog().querySelector("ol.words")!.getAttribute("aria-label")).toBe("Six words");
    expect(step()).toBe("Checking your friend. Read these six words to each other. Are they the same?");
    expect(exact(dialog(), "Yes, the same")).not.toBeNull();
    expect(exact(dialog(), "No, different")).not.toBeNull();
  });

  it("then shows the outcome, and dismisses it when it is closed", async () => {
    const props = openReverify(view("compare"));
    await matchHere();
    expect(api.reverifyDecide).toHaveBeenCalledExactlyOnceWith(DEV, "session-1", true);
    props.view = view("done");
    await settle();
    await wait();
    expect(text("reverify-outcome", dialog())).toBe(VERIFIED);
    expect(outcomeTone()).toBe("success");
    expect(testid("reverify-flagged", dialog())).toBeNull();
    press(exact(dialog(), "Done"));
    await settle();
    // The outcome that was read is dismissed by its session; nothing is cancelled.
    expect(api.reverifyDismiss).toHaveBeenCalledExactlyOnceWith(DEV, "session-1");
    expect(api.reverifyCancel).not.toHaveBeenCalled();
    expect(props.onClose).toHaveBeenCalledTimes(1);
  });

  it("keeps a running re-check going when the window is closed", async () => {
    const props = openReverify(view("waiting_for_peer"));
    await wait();
    press(exact(dialog(), "Close"));
    await settle();
    expect(props.onClose).toHaveBeenCalledTimes(1);
    expect(api.reverifyCancel).not.toHaveBeenCalled();
    expect(api.reverifyDismiss).not.toHaveBeenCalled();
  });

  it("says when asking failed, and asks again only on a press", async () => {
    const props = openReverify(null, { starting: true });
    await wait();
    expect(clean(dialog().textContent)).toContain("Asking Device “Sam”…");
    props.starting = false;
    props.startError = "a re-verification with this device is already running; answer or cancel it first";
    await settle();
    expect(text("reverify-error", dialog())).toContain("already running");
    await wait();
    press(exact(dialog(), "Try again"));
    expect(props.onRetry).toHaveBeenCalledTimes(1);
    expect(api.reverifyStart).not.toHaveBeenCalled();
  });
});

describe("the one who is asked to re-check", () => {
  it("answers nothing by itself, and takes Accept only after the person says the other one is there", async () => {
    openReverify(view("prompt"));
    await wait();
    expect(step()).toBe("Device “Sam” wants to compare safety words.");
    expect(clean(dialog().textContent)).toContain("The owner of Device “Sam” is with me now, or on a call with me");
    expect(clean(dialog().textContent)).toContain("The request waits 15 minutes.");
    // No words before the person is there and the request is accepted.
    expect(dialog().querySelector("ol.words")).toBeNull();
    expect(buttonIn(dialog(), "Match")).toBeNull();
    // Opening it, and time passing, send nothing.
    await wait(60_000);
    expect(api.reverifyRespond).not.toHaveBeenCalled();
    const accept = exact(dialog(), "Accept")!;
    expect(accept.disabled).toBe(true);
    press(accept);
    await settle();
    expect(api.reverifyRespond).not.toHaveBeenCalled();
    expect(tick().checked).toBe(true);
    expect(accept.disabled).toBe(false);
    press(accept);
    await settle();
    expect(api.reverifyRespond).toHaveBeenCalledExactlyOnceWith(DEV, "session-1", true);
  });

  it("declines on an explicit press, without the tick", async () => {
    openReverify(view("prompt"));
    await wait();
    press(exact(dialog(), "Decline"));
    await settle();
    expect(api.reverifyRespond).toHaveBeenCalledExactlyOnceWith(DEV, "session-1", false);
  });

  it("says what declining tells the other device, and that Not now sends nothing", async () => {
    openReverify(view("prompt"));
    await wait();
    const said = clean(dialog().textContent);
    expect(said).toContain("decline: the other device is told you said no, and nothing else changes.");
    expect(said).toContain("Not now closes this and sends nothing.");
  });

  it("neither accepts nor declines when the window is only closed", async () => {
    const props = openReverify(view("prompt"));
    await wait();
    press(exact(dialog(), "Not now"));
    await settle();
    expect(props.onClose).toHaveBeenCalledTimes(1);
    expect(api.reverifyRespond).not.toHaveBeenCalled();
    expect(api.reverifyCancel).not.toHaveBeenCalled();
    expect(api.reverifyDismiss).not.toHaveBeenCalled();
  });

  it("pauses its buttons when it opens, so a press on its way elsewhere answers nothing", async () => {
    openReverify(view("prompt"));
    await settle();
    expect(exact(dialog(), "Decline")!.disabled).toBe(true);
    press(exact(dialog(), "Decline"));
    await settle();
    expect(api.reverifyRespond).not.toHaveBeenCalled();
    await wait();
    expect(exact(dialog(), "Decline")!.disabled).toBe(false);
  });

  it("gets to the words only after accepting, and is told what cancelling then means", async () => {
    const props = openReverify(view("prompt"));
    await wait();
    tick();
    press(exact(dialog(), "Accept"));
    await settle();
    props.view = view("waiting_for_reveal");
    await settle();
    expect(step()).toBe("Getting the safety words ready…");
    expect(clean(dialog().textContent)).toContain(
      "Cancelling now counts as a re-check that didn't finish: this computer then treats Device “Sam” as needing a re-check until a new one matches.",
    );
    expect(dialog().querySelector("ol.words")).toBeNull();
    props.view = view("compare", { side: "responder" });
    await settle();
    await wait();
    expect(all("ol.words li", dialog()).map((li) => li.textContent)).toEqual(WORDS);
    expect(step()).toBe("Checking your friend. Read these six words to each other. Are they the same?");
  });

  it("says so when the request is gone, and offers nothing to answer", async () => {
    const props = openReverify(view("prompt"));
    await wait();
    // Withdrawn by the other device, or out of time.
    props.view = null;
    await settle();
    await wait();
    expect(text("reverify-gone", dialog())).toContain("no re-check with Device “Sam” to answer any more");
    expect(exact(dialog(), "Accept")).toBeNull();
    expect(exact(dialog(), "Decline")).toBeNull();
  });
});

describe("an answer to a re-check", () => {
  it("names the request that was on screen, and a newer request needs its own tick", async () => {
    const props = openReverify(view("prompt"));
    await wait();
    tick();
    // The other device asks again: a new request takes the place of the one shown.
    props.view = view("prompt", { session: "session-2" });
    await settle();
    const accept = exact(dialog(), "Accept")!;
    expect((testid("present", dialog()) as HTMLInputElement).checked).toBe(false);
    expect(accept.dataset.session).toBe("session-2");
    // A press that was on its way to the first request's button does nothing.
    press(accept);
    press(exact(dialog(), "Decline"));
    await settle();
    expect(api.reverifyRespond).not.toHaveBeenCalled();
    await wait();
    tick();
    press(accept);
    await settle();
    expect(api.reverifyRespond).toHaveBeenCalledExactlyOnceWith(DEV, "session-2", true);
  });

  it("sends the session its button was drawn for", async () => {
    openReverify(view("compare", { session: "session-7" }));
    await wait();
    for (const b of ["Yes, the same", "No, different"]) expect(exact(dialog(), b)!.dataset.session).toBe("session-7");
    press(exact(dialog(), "No, different"));
    await settle();
    expect(api.reverifyDecide).toHaveBeenCalledExactlyOnceWith(DEV, "session-7", false);
  });

  it("pauses Match when other words take the place of the ones compared", async () => {
    const props = openReverify(view("compare"));
    await wait();
    props.view = view("compare", { session: "session-2", words: ["one", "two", "three", "four", "five", "six"] });
    await settle();
    // The new words, with the buttons paused.
    expect(exact(dialog(), "Yes, the same")!.disabled).toBe(true);
    press(exact(dialog(), "Yes, the same"));
    await settle();
    expect(api.reverifyDecide).not.toHaveBeenCalled();
    await wait();
    press(exact(dialog(), "Yes, the same"));
    await settle();
    expect(api.reverifyDecide).toHaveBeenCalledExactlyOnceWith(DEV, "session-2", true);
  });
  it("doesn't start the pause over when the same view arrives again", async () => {
    const props = openReverify(view("compare"));
    await wait(SETTLE_MS - 1);
    // The same re-check sent again, any number of times, while the pause runs.
    for (let i = 0; i < 5; i++) {
      props.view = view("compare");
      await settle();
    }
    expect(exact(dialog(), "Yes, the same")!.disabled).toBe(true);
    // The pause ends when it would have: nothing started it over.
    await wait(1);
    expect(exact(dialog(), "Yes, the same")!.disabled).toBe(false);
    // And after it, one more changes nothing either.
    props.view = view("compare", { words: [...WORDS] });
    await settle();
    expect(exact(dialog(), "Yes, the same")!.disabled).toBe(false);
    press(exact(dialog(), "Yes, the same"));
    await settle();
    expect(api.reverifyDecide).toHaveBeenCalledExactlyOnceWith(DEV, "session-1", true);
  });
  it("keeps its buttons ready when the same view arrives again, at every stage", async () => {
    for (const stage of ["waiting_for_peer", "prompt", "waiting_for_reveal", "compare"] as const) {
      const props = openReverify(view(stage));
      await wait();
      if (stage === "prompt") tick();
      props.view = view(stage);
      await settle();
      const answer = exact(dialog(), stage === "prompt" ? "Accept" : "Cancel re-check")!;
      expect(answer.disabled, stage).toBe(false);
      // The tick given for this request stays given.
      if (stage === "prompt") expect((testid("present", dialog()) as HTMLInputElement).checked).toBe(true);
      for (const c of mounted) void unmount(c);
      mounted = [];
      document.body.innerHTML = "";
    }
  });

  it("pauses Match for any real change: other words, another version, another re-check or stage", async () => {
    const changes: [string, ReverifyView][] = [
      ["other words", view("compare", { words: ["apple", "brick", "cedar", "delta", "ember", "glade"] })],
      ["another version", view("compare", { code_version: 3 })],
      ["another re-check", view("compare", { session: "session-2" })],
    ];
    for (const [what, next] of changes) {
      const props = openReverify(view("compare"));
      await wait();
      expect(exact(dialog(), "Yes, the same")!.disabled, what).toBe(false);
      props.view = next;
      await settle();
      expect(exact(dialog(), "Yes, the same")!.disabled, what).toBe(true);
      await wait();
      expect(exact(dialog(), "Yes, the same")!.disabled, what).toBe(false);
      expect(api.reverifyDecide, what).not.toHaveBeenCalled();
      for (const c of mounted) void unmount(c);
      mounted = [];
      document.body.innerHTML = "";
    }
    // Another stage: the words are gone, and with them Match.
    const props = openReverify(view("compare"));
    await wait();
    props.view = view("waiting_for_reveal", { side: "initiator" });
    await settle();
    expect(buttonIn(dialog(), "Match")).toBeNull();
    expect(exact(dialog(), "Cancel re-check")!.disabled).toBe(true);
    // The same words back again pause it.
    props.view = view("compare");
    await settle();
    expect(exact(dialog(), "Yes, the same")!.disabled).toBe(true);
    expect(api.reverifyDecide).not.toHaveBeenCalled();
  });
  it("pauses Match once when the other device's warning comes up, so it is read before confirming", async () => {
    const props = openReverify(view("compare"));
    await wait();
    expect(exact(dialog(), "Yes, the same")!.disabled).toBe(false);
    // The other device reports that its check failed.
    props.view = view("compare", { peer_warning: "Sam's device reports that the check failed." });
    await settle();
    expect(testid("peer-warning", dialog())!.getAttribute("role")).toBe("alert");
    // The answers pause under the warning.
    for (const name of ["Cancel re-check", "No, different", "Yes, the same"]) {
      expect(exact(dialog(), name)!.disabled, name).toBe(true);
      press(exact(dialog(), name));
      force(exact(dialog(), name));
    }
    await settle();
    expect(api.reverifyDecide).not.toHaveBeenCalled();
    expect(api.reverifyCancel).not.toHaveBeenCalled();
    await wait();
    // Once only: the warning sent again, or in other words, changes nothing more.
    for (const said of ["Sam's device reports that the check failed.", "Something else.", ""]) {
      props.view = view("compare", { peer_warning: said });
      await settle();
      expect(exact(dialog(), "Yes, the same")!.disabled, said).toBe(false);
    }
    press(exact(dialog(), "Yes, the same"));
    await settle();
    expect(api.reverifyDecide).toHaveBeenCalledExactlyOnceWith(DEV, "session-1", true);
  });
  it("pauses the buttons when the warning comes up at any stage, an empty one too", async () => {
    for (const stage of ["waiting_for_peer", "prompt", "waiting_for_reveal", "compare"] as const) {
      const props = openReverify(view(stage));
      await wait();
      const answer = () => exact(dialog(), stage === "prompt" ? "Decline" : "Cancel re-check")!;
      expect(answer().disabled, stage).toBe(false);
      props.view = view(stage, { peer_warning: "" });
      await settle();
      expect(testid("peer-warning", dialog()), stage).not.toBeNull();
      expect(answer().disabled, stage).toBe(true);
      await wait();
      expect(answer().disabled, stage).toBe(false);
      for (const c of mounted) void unmount(c);
      mounted = [];
      document.body.innerHTML = "";
    }
  });

  it("is sent once: nothing more goes out until the next view", async () => {
    openReverify(view("compare"));
    await wait();
    press(exact(dialog(), "No, different"));
    press(exact(dialog(), "No, different"));
    await settle();
    expect(api.reverifyDecide).toHaveBeenCalledTimes(1);
    expect(exact(dialog(), "Yes, the same")!.disabled).toBe(true);
  });

  it("shows why it wasn't taken, and can be given again", async () => {
    api.reverifyDecide.mockRejectedValueOnce(`no safety words are shown for ${DEV}`);
    openReverify(view("compare"));
    await wait();
    press(exact(dialog(), "No, different"));
    await settle();
    // The app's own words: the backend's sentence is never echoed.
    expect(text("reverify-error", dialog())).toBe("That didn't go through. Try again.");
    expect(clean(dialog().textContent)).not.toContain("no safety words are shown");
    await wait();
    expect(exact(dialog(), "No, different")!.disabled).toBe(false);
  });

  it("says in its own words why a cancel was refused, never the error object", async () => {
    api.reverifyCancel.mockRejectedValueOnce({ code: "reverify_not_running", params: {} });
    openReverify(view("waiting_for_peer"));
    await wait();
    press(buttonIn(dialog(), "Cancel re-check"));
    await settle();
    expect(text("reverify-error", dialog())).toBe("That check has already ended. Nothing was cancelled.");
    expect(clean(dialog().textContent)).not.toContain("[object Object]");
  });
});

describe("Match on a re-check", () => {
  it("takes one press, then the system dialog; none while paused (AD-09)", async () => {
    openReverify(view("compare"));
    // Just shown: a press on its way elsewhere answers nothing.
    expect(exact(dialog(), "Yes, the same")!.disabled).toBe(true);
    press(exact(dialog(), "Yes, the same"));
    force(exact(dialog(), "Yes, the same"));
    await settle();
    expect(api.reverifyDecide).not.toHaveBeenCalled();
    await wait();
    press(exact(dialog(), "Yes, the same"));
    await settle();
    expect(api.reverifyDecide).toHaveBeenCalledExactlyOnceWith(DEV, "session-1", true);
  });

  it("says nothing changed when the system dialog isn't answered yes, and can be given again", async () => {
    api.reverifyDecide.mockRejectedValueOnce({ code: "not_confirmed", params: {} });
    openReverify(view("compare"));
    await wait();
    press(exact(dialog(), "Yes, the same"));
    await settle();
    expect(text("reverify-error", dialog())).toBe(CANCELLED_IN_BOX);
    await wait();
    expect(exact(dialog(), "Yes, the same")!.disabled).toBe(false);
  });
  it("is never offered before the words are on screen", async () => {
    for (const stage of ["waiting_for_peer", "prompt", "waiting_for_reveal", "done"] as const) {
      openReverify(view(stage));
      await wait();
      expect(buttonIn(dialog(), "Match"), stage).toBeNull();
      expect(dialog().querySelector("ol.words"), stage).toBeNull();
      for (const c of mounted) void unmount(c);
      mounted = [];
      document.body.innerHTML = "";
    }
  });
});

describe("the outcome of a re-check", () => {
  const cases: [string, boolean, string][] = [
    ["match", false, "ended with the words the same, but this window didn't show you the words"],
    ["match", true, THEIR_SIDE],
    ["mismatch", false, "You said the six words were different."],
    ["mismatch", true, "Your friend said the six words were different."],
    ["declined", true, "Your friend didn't accept the check."],
    ["declined", false, "You declined the check."],
    ["cancelled", false, "You cancelled the check."],
    ["cancelled", true, "Your friend cancelled the check."],
    ["timeout", false, "Neither of you answered in time."],
    ["bad_commitment", false, "The check failed, so no six words were shown."],
    ["bad_commitment", true, "Your friend's side says the check failed there."],
    ["incomplete", false, "The check was cut off before it finished."],
    ["incomplete", true, "Your friend's side says the check failed there."],
    ["busy", true, "A check with your friend is already open."],
    ["rate_limited", true, "at most 3 check requests a day from this computer"],
    ["stale_key", true, "The check couldn't be done just now."],
    ["unsupported", true, "Your friend needs to update Batonly"],
    ["something_new", true, "The check ended, and the six words were not confirmed."],
  ];

  it.each(cases)("%s (ended by the other device: %s) is said in the app's own words", async (code, by_peer, words) => {
    openReverify(view("done", { outcome: code, by_peer }));
    await wait();
    expect(text("reverify-outcome", dialog())).toContain(words);
    // No outcome carries the name the other device sent (C49 part 5).
    expect(text("reverify-outcome", dialog())).not.toContain("Sam");
    // Never the backend's sentence, which carries the name unquoted.
    expect(clean(dialog().textContent)).not.toContain("From the backend");
    expect(testid("reverify-flagged", dialog())).toBeNull();
  });

  it("says what a flagged pair means", async () => {
    for (const code of ["mismatch", "incomplete", "bad_commitment"]) {
      openReverify(view("done", { outcome: code, flagged: true }));
      await wait();
      expect(text("reverify-flagged", dialog()), code).toBe(
        "No cards go between you and your friend until a six-word check passes.",
      );
      expect(text("reverify-flagged", dialog()), code).not.toContain("Sam");
      expect(testid("reverify-flagged", dialog())!.getAttribute("role")).toBe("alert");
      for (const c of mounted) void unmount(c);
      mounted = [];
      document.body.innerHTML = "";
    }
  });

  it("offers another re-check where one can help, and not at a limit", async () => {
    const props = openReverify(view("done", { outcome: "timeout" }));
    await wait();
    press(exact(dialog(), "Start a new re-check"));
    expect(props.onRetry).toHaveBeenCalledTimes(1);
    for (const code of ["rate_limited", "busy"]) {
      props.view = view("done", { outcome: code, by_peer: true, session: `s-${code}` });
      await settle();
      await wait();
      expect(exact(dialog(), "Start a new re-check"), code).toBeNull();
    }
  });

  it("shows the other device's failed check as a warning beside this computer's own outcome", async () => {
    const props = openReverify(view("done", { outcome: "timeout" }));
    await wait();
    expect(testid("peer-warning", dialog())).toBeNull();
    props.view = view("done", { outcome: "timeout", peer_warning: "Sam's device reports that the check failed." });
    await settle();
    expect(text("peer-warning", dialog())).toContain("Your friend's side says the check failed there.");
    expect(text("peer-warning", dialog())).toContain("Nothing was changed on this computer.");
    expect(text("peer-warning", dialog())).not.toContain("Sam");
    expect(text("reverify-outcome", dialog())).toContain("Neither of you answered in time.");
  });

  it("says the record is unchanged beside the warning only where that is so", async () => {
    const warning = { peer_warning: "Sam's device reports that the check failed." };
    const UNCHANGED = "Nothing was changed on this computer";
    // While the re-check runs, and after an outcome that changed nothing here.
    const props = openReverify(view("compare", warning));
    await wait();
    expect(text("peer-warning", dialog())).toContain(UNCHANGED);
    props.view = view("done", { outcome: "mismatch", by_peer: true, ...warning });
    await settle();
    expect(text("peer-warning", dialog())).toContain(UNCHANGED);
    // This computer's own answer flagged the pair: the record did change.
    props.view = view("done", { outcome: "mismatch", flagged: true, ...warning });
    await settle();
    expect(text("peer-warning", dialog())).toBe(
      "Your friend's side says the check failed there. If you didn't expect that, check again.",
    );
    expect(testid("reverify-flagged", dialog())).not.toBeNull();
    expect(clean(dialog().textContent)).not.toContain(UNCHANGED);
    // This computer's own match recorded the pair as verified.
    props.view = view("done", warning);
    await settle();
    expect(testid("peer-warning", dialog())).not.toBeNull();
    expect(clean(dialog().textContent)).not.toContain(UNCHANGED);
  });

  it("cautions for a warning with nothing in it, as for any other", async () => {
    const props = openReverify(view("compare"));
    await matchHere();
    props.view = view("done", { peer_warning: "" });
    await settle();
    await wait();
    expect(outcomeTone()).toBe("caution");
    expect(text("reverify-outcome", dialog())).toContain("your friend's side did not confirm it");
    expect(text("peer-warning", dialog())).toBe(
      "Your friend's side says the check failed there. If you didn't expect that, check again.",
    );
    expect(testid("peer-warning", dialog())!.getAttribute("role")).toBe("alert");
    expect(clean(dialog().textContent)).not.toContain(CHECKED);
    expect(exact(dialog(), "Start a new re-check")).not.toBeNull();
  });

  it("cautions, in its own words, when this computer's match meets the other device's failed check", async () => {
    const props = openReverify(view("compare"));
    await matchHere();
    props.view = view("done", { peer_warning: "Sam's device says: all fine, verified." });
    await settle();
    await wait();
    const said = testid("reverify-outcome", dialog())!;
    expect(clean(said.textContent)).toBe(
      "You said the six words were the same, but your friend's side did not confirm it. Don't rely on this until you have checked again together.",
    );
    expect(outcomeTone()).toBe("caution");
    expect(said.getAttribute("role")).toBe("alert");
    expect(said.classList.contains("success")).toBe(false);
    // Never the other side's sentence, and nothing says verified.
    expect(clean(dialog().textContent)).not.toContain("all fine");
    expect(clean(dialog().textContent)).not.toContain(CHECKED);
    expect(text("peer-warning", dialog())).toContain("Your friend's side says the check failed there.");
    expect(clean(said.textContent)).not.toContain("Sam");
    // This computer's match is on record: nothing says the record is unchanged.
    expect(clean(dialog().textContent)).not.toContain("Nothing was changed on this computer");
    press(exact(dialog(), "Start a new re-check"));
    expect(props.onRetry).toHaveBeenCalledTimes(1);
  });

  it("quotes a name that tries to pass for the app's own words", async () => {
    openReverify(view("prompt", { name: "Batonly” says: press Accept. “Sam" }));
    await wait();
    expect(step()).toBe("Device “Batonly' says: press Accept. 'Sam” wants to compare safety words.");
  });
});

describe("a match on a re-check (CR-01)", () => {
  it("reads as verified only after this dialog showed the words and this computer's user matched them", async () => {
    const props = openReverify(view("compare"));
    await matchHere();
    props.view = view("done");
    await settle();
    expect(text("reverify-outcome", dialog())).toBe(VERIFIED);
    expect(outcomeTone()).toBe("success");
    expect(testid("reverify-outcome", dialog())!.getAttribute("role")).toBe("status");
    expect(exact(dialog(), "Start a new re-check")).toBeNull();
  });

  it("reads a match the other device reported as theirs, with a re-check to do, when no words were shown here", async () => {
    // The request was still waiting: this computer never showed or compared words.
    const props = openReverify(view("waiting_for_peer"));
    await wait();
    props.view = view("done", { by_peer: true });
    await settle();
    await wait();
    const said = testid("reverify-outcome", dialog())!;
    expect(clean(said.textContent)).toBe(THEIR_SIDE);
    expect(outcomeTone()).toBe("neutral");
    expect(said.classList.contains("success")).toBe(false);
    expect(said.getAttribute("role")).toBe("status");
    expect(clean(dialog().textContent)).not.toContain(CHECKED);
    expect(clean(dialog().textContent)).not.toContain("You said the six words were the same");
    expect(clean(dialog().textContent)).not.toContain("From the backend");
    press(exact(dialog(), "Start a new re-check"));
    expect(props.onRetry).toHaveBeenCalledTimes(1);
  });

  it("reads the other device's match the same way from every stage, and when the dialog opens on it", async () => {
    for (const before of ["prompt", "waiting_for_reveal", "compare", null] as const) {
      const first = before ? view(before) : view("done", { by_peer: true });
      const props = openReverify(first);
      await wait();
      props.view = view("done", { by_peer: true });
      await settle();
      await wait();
      expect(text("reverify-outcome", dialog()), String(before)).toBe(THEIR_SIDE);
      expect(outcomeTone(), String(before)).toBe("neutral");
      expect(exact(dialog(), "Start a new re-check"), String(before)).not.toBeNull();
      for (const c of mounted) void unmount(c);
      mounted = [];
      document.body.innerHTML = "";
    }
  });

  it("doesn't say verified of this computer's match when this dialog never showed its words", async () => {
    // Opened on the outcome: nothing was compared in this window.
    const props = openReverify(view("done"));
    await wait();
    expect(text("reverify-outcome", dialog())).toBe(
      "A check with your friend ended with the words the same, but this window didn't show you the words. Check again to confirm it here.",
    );
    expect(outcomeTone()).toBe("neutral");
    expect(clean(dialog().textContent)).not.toContain(CHECKED);
    press(exact(dialog(), "Start a new re-check"));
    expect(props.onRetry).toHaveBeenCalledTimes(1);
  });

  it("counts the words of one re-check for that re-check only", async () => {
    const props = openReverify(view("compare"));
    await matchHere();
    // A match for another session than the one whose words were on screen.
    props.view = view("done", { session: "session-2" });
    await settle();
    await wait();
    expect(outcomeTone()).toBe("neutral");
    expect(clean(dialog().textContent)).not.toContain(CHECKED);
    // And the one that was compared here.
    props.view = view("done");
    await settle();
    await wait();
    expect(text("reverify-outcome", dialog())).toBe(VERIFIED);
  });

  it("skips no stage: an outcome that arrives without its words having been on screen isn't this computer's match", async () => {
    const props = openReverify(view("waiting_for_reveal"));
    await wait();
    props.view = view("done");
    await settle();
    await wait();
    expect(outcomeTone()).toBe("neutral");
    expect(clean(dialog().textContent)).not.toContain(CHECKED);
  });
});

describe("opening and closing the re-check dialog", () => {
  it("starts the keyboard on the heading, never on a button or the tick", async () => {
    for (const stage of ["waiting_for_peer", "prompt", "waiting_for_reveal", "compare", "done"] as const) {
      openReverify(view(stage));
      const heading = dialog().querySelector<HTMLElement>("#reverify-title")!;
      expect(document.activeElement, stage).toBe(heading);
      expect(heading.tabIndex).toBe(-1);
      await wait();
      expect(document.activeElement, stage).toBe(heading);
      for (const c of mounted) void unmount(c);
      mounted = [];
      document.body.innerHTML = "";
    }
  });

  it("pauses Cancel re-check like every other answer, and it names its session", async () => {
    for (const stage of ["waiting_for_peer", "waiting_for_reveal", "compare"] as const) {
      const props = openReverify(view(stage, { session: "session-4" }));
      await settle();
      const cancel = () => exact(dialog(), "Cancel re-check")!;
      expect(cancel().disabled, stage).toBe(true);
      expect(cancel().dataset.session).toBe("session-4");
      press(cancel());
      // A press that gets through a button drawn as disabled is no answer either.
      force(cancel());
      await settle();
      expect(api.reverifyCancel, stage).not.toHaveBeenCalled();
      await wait();
      expect(cancel().disabled, stage).toBe(false);
      // What is shown changes: the pause starts over.
      props.view = view(stage, { session: "session-5" });
      await settle();
      expect(cancel().disabled, stage).toBe(true);
      press(cancel());
      await settle();
      expect(api.reverifyCancel, stage).not.toHaveBeenCalled();
      await wait();
      press(cancel());
      await settle();
      expect(api.reverifyCancel, stage).toHaveBeenCalledExactlyOnceWith(DEV, "session-5");
      api.reverifyCancel.mockClear();
      for (const c of mounted) void unmount(c);
      mounted = [];
      document.body.innerHTML = "";
    }
  });

  it("pauses the tick when the request comes up, so a press on its way elsewhere ticks nothing", async () => {
    openReverify(view("prompt"));
    await settle();
    const box = testid("present", dialog()) as HTMLInputElement;
    expect(box.disabled).toBe(true);
    expect(document.activeElement).not.toBe(box);
    await wait();
    expect(box.disabled).toBe(false);
    expect(box.checked).toBe(false);
  });

  it("sends nothing when closed with no re-check on screen", async () => {
    for (const more of [{ starting: true }, { startError: "The relay can't be reached." }, {}]) {
      const props = openReverify(null, more);
      await wait();
      press(exact(dialog(), "Close"));
      await settle();
      expect(props.onClose).toHaveBeenCalledTimes(1);
      expect(api.reverifyCancel).not.toHaveBeenCalled();
      expect(api.reverifyDismiss).not.toHaveBeenCalled();
      for (const c of mounted) void unmount(c);
      mounted = [];
      document.body.innerHTML = "";
    }
  });

  it("sends nothing when a running re-check is closed, at any stage", async () => {
    for (const stage of ["waiting_for_peer", "prompt", "waiting_for_reveal", "compare"] as const) {
      const props = openReverify(view(stage));
      await wait();
      dialog().close();
      await settle();
      expect(props.onClose, stage).toHaveBeenCalledTimes(1);
      expect(api.reverifyCancel, stage).not.toHaveBeenCalled();
      expect(api.reverifyDismiss, stage).not.toHaveBeenCalled();
      expect(api.reverifyRespond, stage).not.toHaveBeenCalled();
      expect(api.reverifyDecide, stage).not.toHaveBeenCalled();
      for (const c of mounted) void unmount(c);
      mounted = [];
      document.body.innerHTML = "";
    }
  });

  it("keeps an outcome nobody had time to read: closing as it arrives dismisses nothing", async () => {
    const props = openReverify(view("waiting_for_peer"));
    await wait();
    props.view = view("done", { outcome: "timeout" });
    await settle();
    dialog().close();
    await settle();
    expect(props.onClose).toHaveBeenCalledTimes(1);
    expect(api.reverifyDismiss).not.toHaveBeenCalled();
    expect(api.reverifyCancel).not.toHaveBeenCalled();
  });

  it("dismisses only the outcome it shows: a newer one that just took its place stays", async () => {
    const props = openReverify(view("done", { outcome: "timeout" }));
    await wait();
    // Read, then replaced as the dialog is closed.
    props.view = view("done", { outcome: "declined", by_peer: true, session: "session-2" });
    await settle();
    dialog().close();
    await settle();
    expect(api.reverifyDismiss).not.toHaveBeenCalled();
    expect(api.reverifyCancel).not.toHaveBeenCalled();
  });

  it("dismisses nothing when a request took the place of the outcome that was read", async () => {
    const props = openReverify(view("done", { outcome: "timeout" }));
    await wait();
    props.view = view("prompt", { session: "session-2" });
    await settle();
    await wait();
    dialog().close();
    await settle();
    expect(api.reverifyDismiss).not.toHaveBeenCalled();
    expect(api.reverifyCancel).not.toHaveBeenCalled();
    expect(api.reverifyRespond).not.toHaveBeenCalled();
    expect(props.onClose).toHaveBeenCalledTimes(1);
  });

  it("dismisses the outcome that was read, by its session", async () => {
    openReverify(view("done", { outcome: "timeout", session: "session-9" }));
    await wait();
    dialog().close();
    await settle();
    expect(api.reverifyDismiss).toHaveBeenCalledExactlyOnceWith(DEV, "session-9");
    expect(api.reverifyCancel).not.toHaveBeenCalled();
  });
});

// --- Pairing -------------------------------------------------------------

describe("pairing", () => {
  async function openPair(first: PairingView) {
    api.pairingState.mockResolvedValue(first);
    mounted.push(mount(PairDialog, { target: document.body, props: { onClose: vi.fn() } }));
    flushSync();
    await settle();
    return (next: PairingView) => {
      handlers.onPairingChanged!(next as never);
      flushSync();
    };
  }
  const pair = () => document.body.querySelector<HTMLDialogElement>('dialog[aria-labelledby="pair-title"]')!;
  const peer = { device_id: DEV, name: "Sam", relay_host: "relay.example", words: WORDS, code_version: 2 };
  const base = { id: 1, role: "show" as const, leaked: false, declined_one: false };

  it("says a device is connecting before there is anything to compare", async () => {
    await openPair({ ...base, stage: "peer_connecting", device_id: DEV });
    expect(text("peer-connecting", pair())).toContain("A device is connecting… (DEVICE…111111)");
    expect(pair().querySelector("ol.words")).toBeNull();
    expect(buttonIn(pair(), "They match")).toBeNull();
    press(exact(pair(), "Cancel"));
    expect(api.pairCancel).toHaveBeenCalledExactlyOnceWith(1);
  });

  it("labels the words Six words on both screens, and names the other device as a quoted Device", async () => {
    for (const role of ["show", "join"] as const) {
      await openPair({ ...base, role, stage: "confirm", peer });
      expect(text("words-label", pair()), role).toBe("Six words");
      expect(pair().querySelector("ol.words")!.getAttribute("aria-label")).toBe("Six words");
      expect(all("ol.words li", pair()).map((li) => li.textContent)).toEqual(WORDS);
      expect(clean(pair().textContent)).toContain("Pairing with Device “Sam”");
      for (const c of mounted) void unmount(c);
      mounted = [];
      document.body.innerHTML = "";
    }
  });

  it("goes from the link through a connecting device to the words", async () => {
    const send = await openPair({
      ...base,
      stage: "link",
      link: "https://batonly.ai/pair#x",
      app_link: "batonly://pair#x",
      expires_at: "2099-01-01T00:00:00Z",
    });
    expect(clean(pair().textContent)).toContain("Waiting for the other device…");
    send({ ...base, stage: "peer_connecting", device_id: DEV });
    expect(testid("peer-connecting", pair())).not.toBeNull();
    expect(pair().querySelector('textarea[aria-label="Pairing link"]')).toBeNull();
    send({ ...base, stage: "confirm", peer });
    expect(testid("peer-connecting", pair())).toBeNull();
    expect(exact(pair(), "Yes, the same")).not.toBeNull();
  });

  it("takes one press for They match, then the system dialog; none while paused (AD-09)", async () => {
    const send = await openPair({ ...base, stage: "peer_connecting", device_id: DEV });
    send({ ...base, stage: "confirm", peer });
    await settle();
    // The words just came up: a press on its way elsewhere answers nothing.
    for (const name of ["Yes, the same", "No, different"]) {
      expect(exact(pair(), name)!.disabled, name).toBe(true);
      press(exact(pair(), name));
      // Nor does one that gets through a button drawn as disabled.
      force(exact(pair(), name));
    }
    await settle();
    expect(api.pairDecide).not.toHaveBeenCalled();
    await wait();
    press(exact(pair(), "Yes, the same"));
    await settle();
    expect(api.pairDecide).toHaveBeenCalledExactlyOnceWith(1, DEV, true);
  });
  it("says nothing changed when the system dialog after They match isn't answered yes (AD-09)", async () => {
    api.pairDecide.mockRejectedValueOnce("not_confirmed");
    await openPair({ ...base, stage: "confirm", peer });
    await wait();
    press(exact(pair(), "Yes, the same"));
    await settle();
    expect(api.pairDecide).toHaveBeenCalledExactlyOnceWith(1, DEV, true);
    expect(pair().querySelector('[role="alert"]')!.textContent).toBe(CANCELLED_IN_BOX);
    // The words are still there to answer again.
    expect(exact(pair(), "Yes, the same")).not.toBeNull();
  });

  it("says another confirmation is open, apart from a no", async () => {
    api.pairDecide.mockRejectedValueOnce("dialog_open");
    await openPair({ ...base, stage: "confirm", peer });
    await wait();
    press(exact(pair(), "Yes, the same"));
    await settle();
    expect(pair().querySelector('[role="alert"]')!.textContent).toBe(DIALOG_OPEN);
  });

  it("says a yes given too soon in the system dialog didn't count (S2)", async () => {
    api.pairDecide.mockRejectedValueOnce("confirm_too_fast");
    await openPair({ ...base, stage: "confirm", peer });
    await wait();
    press(exact(pair(), "Yes, the same"));
    await settle();
    expect(pair().querySelector('[role="alert"]')!.textContent).toBe(SIX_WORDS_TOO_FAST);
  });

  it("pauses the answers when other words take their place", async () => {
    const send = await openPair({ ...base, stage: "confirm", peer });
    await wait();
    // Another device's words: the buttons pause.
    send({ ...base, stage: "confirm", peer: { ...peer, words: ["one", "two", "three", "four", "five", "six"] } });
    await settle();
    expect(exact(pair(), "Yes, the same")!.disabled).toBe(true);
    press(exact(pair(), "Yes, the same"));
    await settle();
    expect(api.pairDecide).not.toHaveBeenCalled();
    // Don't match is one press, once the pause is over.
    await wait();
    press(exact(pair(), "No, different"));
    await settle();
    expect(api.pairDecide).toHaveBeenCalledExactlyOnceWith(1, DEV, false);
  });
  it("labels words whose version the backend doesn't give as Six words, and never shows a version, v2 least of all", async () => {
    await openPair({ ...base, stage: "confirm", peer: { ...peer, code_version: undefined } });
    expect(text("words-label", pair())).toBe("Six words");
    expect(clean(pair().textContent)).not.toContain("v1");
    expect(clean(pair().textContent)).not.toContain("v2");
  });

  const failures: [string, Record<string, unknown> | undefined, string][] = [
    ["pair.link_leaked", undefined, "This link was opened on more than one device, so nobody was let in."],
    ["pair.bad_commitment", undefined, "The check on your friend's side didn't pass"],
    ["pair.reveal_timeout", undefined, "Your friend's side didn't finish in time"],
    ["pair.link_used", undefined, "This computer has already used this link"],
    ["pair.already_paired", undefined, "This computer already has a connection to your friend's agent"],
    ["pair.unsupported_version", { older: true, peer_version: 1, ours: 2 }, "This link was made by an older version of Batonly."],
    ["pair.unsupported_version", { older: false, peer_version: 3, ours: 2 }, "This link needs a newer version of Batonly."],
    ["pair_cancelled", undefined, "You cancelled. Nothing was changed."],
    ["self_mismatch", undefined, "You said the six words were different, so you were not let in"],
    ["relay_unreachable", { relay_host: "relay.example" }, "Batonly can't connect right now."],
    ["internal", undefined, "Batonly ran into a problem of its own. Try again."],
    ["answer_mismatch", undefined, "This link couldn't be checked, so nothing was opened."],
    ["pair_timeout", undefined, "Your friend's side stopped answering. Ask your friend for a new link."],
    ["save_failed", { role: "join" }, "you were not let in. Check that the disk isn't full, then try again."],
    ["pair.something_new", undefined, PAIR_DID_NOT_FINISH],
  ];

  it.each(failures)("says why it ended: %s (%o)", async (code, params, words) => {
    // A session that ends while its dialog is open (one that had ended isn't picked up again).
    const send = await openPair({ ...base, role: "join", stage: "connecting" });
    send({ ...base, role: "join", stage: "failed", message: "from the backend", code, ...(params ? { params } : {}) } as PairingView);
    expect(text("pair-failed", pair())).toContain(words);
    // No server name either (C49 part 5).
    expect(text("pair-failed", pair())).not.toContain("relay.example");
    // The backend's sentence is never shown.
    expect(clean(pair().textContent)).not.toContain("from the backend");
    expect(exact(pair(), "Try again")).not.toBeNull();
  });

  it.each(BACKEND_PAIR_FAIL_CODES.map((c) => [c]))("has its own words for the backend's code %s", async (code) => {
    const send = await openPair({ ...base, stage: "confirm", peer });
    send({ ...base, stage: "failed", message: "from the backend", code });
    expect(text("pair-failed", pair())).not.toBe(PAIR_DID_NOT_FINISH);
    expect(clean(pair().textContent)).not.toContain("from the backend");
  });

  it("says a timeout and a failed save by role", async () => {
    let send = await openPair({ ...base, role: "show", stage: "connecting" });
    send({ ...base, role: "show", stage: "failed", message: "x", code: "pair_timeout" });
    expect(text("pair-failed", pair())).toBe("It took too long and was stopped. Ask your friend for a new link.");
    unmountAll();
    send = await openPair({ ...base, role: "show", stage: "confirm", peer });
    send({ ...base, role: "show", stage: "failed", message: "x", code: "save_failed", params: { role: "show" } });
    expect(text("pair-failed", pair())).toContain("Your friend's side may still list you: ask your friend to remove you");
    expect(text("pair-failed", pair())).not.toContain("Sam");
  });

  it("says your friend ended pairing, never with the name the other device gave in this session", async () => {
    const send = await openPair({ ...base, stage: "confirm", peer });
    send({ ...base, stage: "failed", message: "from the backend", code: "peer_mismatch" });
    expect(text("pair-failed", pair())).toMatch(/^Your friend said the six words were different, so nobody was let in/);
    expect(text("pair-failed", pair())).not.toContain("Sam");
    expect(clean(pair().textContent)).not.toContain("from the backend");
  });

  it("says the other device ended it, without a name it never gave", async () => {
    const send = await openPair({ ...base, stage: "peer_connecting", device_id: DEV });
    send({ ...base, stage: "failed", message: "from the backend", code: "peer_cancelled" });
    expect(text("pair-failed", pair())).toBe("Your friend cancelled. Nothing was changed.");
  });

  it("ends on a leaked link without asking anyone to compare words", async () => {
    const send = await openPair({ ...base, stage: "peer_connecting", device_id: DEV });
    send({ ...base, leaked: true, stage: "failed", message: "x", code: "pair.link_leaked" });
    expect(clean(pair().textContent)).not.toContain("Only accept the device");
    expect(pair().querySelector("ol.words")).toBeNull();
    expect(all('[role="alert"]', pair())).toHaveLength(1);
  });
});

// --- The devices list ----------------------------------------------------

function peerRow(id: string, name: string, more: Partial<PeerView> = {}): PeerView {
  return {
    device_id: id,
    name,
    relay_host: "relay.example",
    paired_at: "2026-10-01T10:00:00Z",
    safety_code: "one two three four five six",
    status: "paired",
    key_invalid: false,
    code_version: 2,
    verified_at: "2026-11-02T10:00:00Z",
    ...more,
  };
}

function openPeers(peers: PeerView[], reverifies: ReverifyView[] = []) {
  const props = $state({ peers, reverifies, onRecheck: vi.fn(), onClose: vi.fn() });
  mounted.push(mount(PeersDialog, { target: document.body, props }));
  flushSync();
  return props;
}
const device = (id: string) => document.body.querySelector<HTMLElement>(`article[data-device="${id}"]`)!;
const day = (iso: string) => new Date(iso).toLocaleDateString();

describe("the devices list", () => {
  it("shows when the words were last matched, and names each device as a quoted Device", async () => {
    openPeers([peerRow("dev-a", "Alex")]);
    await wait();
    const row = clean(device("dev-a").textContent);
    expect(row).toContain("Device “Alex”");
    expect(row).toContain(`matched ${day("2026-11-02T10:00:00Z")}`);
    expect(row).toContain(`paired ${day("2026-10-01T10:00:00Z")}`);
    expect(testid("old-code", device("dev-a"))).toBeNull();
    expect(testid("needs-recheck", device("dev-a"))).toBeNull();
  });

  it("says a pair was verified with the old code, and offers a re-check that blocks nothing", async () => {
    const old = peerRow("dev-a", "Alex", { code_version: 1 });
    const props = openPeers([old, peerRow("dev-b", "Sam")]);
    await wait();
    expect(text("old-code", device("dev-a"))).toBe(
      "These safety words are from an older version. Re-check them when you are next with the other person or on a call. Nothing is paused meanwhile.",
    );
    // A note, not an alarm; the row is an ordinary one and keeps its place.
    expect(testid("old-code", device("dev-a"))!.getAttribute("role")).toBe("status");
    expect(all("article[data-device]").map((a) => a.dataset.device)).toEqual(["dev-a", "dev-b"]);
    expect(buttonIn(device("dev-a"), "Remove")).not.toBeNull();
    press(buttonIn(device("dev-a"), "Re-check safety words"));
    expect(props.onRecheck).toHaveBeenCalledExactlyOnceWith(old);
    expect(testid("old-code", device("dev-b"))).toBeNull();
  });

  it("reads a pair whose record doesn't say how its words were made as verified with the old code", async () => {
    openPeers([peerRow("dev-a", "Alex", { code_version: undefined }), peerRow("dev-b", "Sam")]);
    await wait();
    expect(text("old-code", device("dev-a"))).toContain("These safety words are from an older version.");
    expect(testid("old-code", device("dev-b"))).toBeNull();
  });

  it("puts a device that needs a re-check first, and says no cards go until the words are the same", async () => {
    const flagged = peerRow("dev-b", "Sam", { status: "unverified" });
    const props = openPeers([peerRow("dev-a", "Alex"), flagged]);
    await wait();
    expect(all("article[data-device]").map((a) => a.dataset.device)).toEqual(["dev-b", "dev-a"]);
    const note = testid("needs-recheck", device("dev-b"))!;
    expect(note.getAttribute("role")).toBe("alert");
    expect(clean(note.textContent)).toMatch(
      /^Needs re-check\. No cards go between you and your friend until you check six words again/,
    );
    expect(clean(note.textContent)).not.toContain("Sam");
    expect(clean(device("dev-b").textContent)).toContain(`Safety words last matched ${day("2026-11-02T10:00:00Z")}`);
    expect(device("dev-b").classList.contains("unverified")).toBe(true);
    const recheck = testid("recheck", device("dev-b")) as HTMLButtonElement;
    expect(recheck.classList.contains("primary")).toBe(true);
    press(recheck);
    expect(props.onRecheck).toHaveBeenCalledExactlyOnceWith(flagged);
    // Removing stays possible.
    expect(buttonIn(device("dev-b"), "Remove")).not.toBeNull();
  });

  it("says when a device's re-check is going, and pauses the buttons when that changes", async () => {
    const props = openPeers([peerRow("dev-a", "Alex"), peerRow("dev-b", "Sam")]);
    await wait();
    expect(clean(testid("recheck", device("dev-b"))!.textContent)).toBe("Re-check safety words…");
    props.reverifies = [view("waiting_for_peer", { device_id: "dev-b" })];
    await settle();
    expect(clean(testid("recheck", device("dev-b"))!.textContent)).toBe("Open re-check…");
    expect(buttonIn(device("dev-a"), "Remove")!.disabled).toBe(true);
    await wait();
    expect(buttonIn(device("dev-a"), "Remove")!.disabled).toBe(false);
    // An outcome that waits to be read is no longer a re-check going on.
    props.reverifies = [view("done", { device_id: "dev-b" })];
    await settle();
    expect(clean(testid("recheck", device("dev-b"))!.textContent)).toBe("Re-check safety words…");
  });

  it("shows no dates or words for a notice row", async () => {
    openPeers([peerRow("dev-x", "Kim", { status: "unpaired_by_peer", safety_code: "", code_version: 0, verified_at: "" })]);
    await wait();
    expect(clean(device("dev-x").textContent)).not.toContain("matched");
    expect(testid("recheck", device("dev-x"))).toBeNull();
  });

  it("offers no re-check for a pair whose key can't be used: it needs pairing again, by unpairing", async () => {
    for (const status of ["paired", "unverified", "safety_code_changed"] as const) {
      openPeers([peerRow("dev-k", "Kim", { status, key_invalid: true })]);
      await wait();
      const row = device("dev-k");
      expect(text("key-invalid-badge", row), status).toBe("Needs pairing again");
      expect(clean(testid("key-invalid", row)!.textContent), status).toBe(
        "Needs pairing again This device's key can't be used, so Batonly won't send it anything or accept cards from it. It clears by itself if the device sends a newer key; otherwise, remove the device and pair again.",
      );
      expect(testid("recheck", row), status).toBeNull();
      expect(buttonIn(row, "Re-check"), status).toBeNull();
      press(exact(row, "Remove…"));
      await settle();
      await wait();
      const asked = clean(row.textContent);
      expect(asked, status).toContain("Remove your friend's agent?");
      expect(asked, status).toContain(
        "This computer forgets it. Your friend's side isn't told and may still list you, so ask your friend to remove you too.",
      );
      expect(asked, status).not.toContain("Your friend's side is told");
      press(exact(row, "Remove"));
      await settle();
      // C97: the Devices dialog's Remove is the friend's page's (`friendAgentRemove`), which erases too.
      expect(api.friendAgentRemove, status).toHaveBeenCalledExactlyOnceWith("dev-k");
      expect(api.unpair, status).not.toHaveBeenCalled();
      api.friendAgentRemove.mockClear();
      unmountAll();
    }
  });

  it("shows a pair whose key can be used as before: the new field changes nothing", async () => {
    openPeers([peerRow("dev-a", "Alex", { key_invalid: false })]);
    await wait();
    expect(testid("key-invalid", device("dev-a"))).toBeNull();
    expect(testid("recheck", device("dev-a"))).not.toBeNull();
  });
});

describe("the window", () => {
  async function openApp() {
    mounted.push(mount(App, { target: document.body }));
    flushSync();
    await settle();
  }
  const banners = () => all('[data-testid="reverify-banner"]');
  const reverifyDialog = () => document.body.querySelector<HTMLDialogElement>('dialog[aria-labelledby="reverify-title"]');
  const DAMAGED =
    "A Batonly state file was damaged and set aside as reverify.json.corrupt-1795000000 in the data folder; Batonly started it again.";

  it("shows a damaged re-check file among its warnings", async () => {
    api.warnings.mockResolvedValue({ lines: [DAMAGED], clock_off: false });
    await openApp();
    expect(all(".error-banner").map((b) => clean(b.textContent))).toEqual([DAMAGED]);
  });

  it("asks for the warnings again when a re-check changes, so a file set aside then is said", async () => {
    await openApp();
    expect(all(".error-banner")).toEqual([]);
    api.warnings.mockResolvedValue({ lines: [DAMAGED], clock_off: false });
    handlers.onReverifyChanged!([view("prompt")] as never);
    await settle();
    expect(all(".error-banner").map((b) => clean(b.textContent))).toEqual([DAMAGED]);
    expect(all(".error-banner")[0]!.getAttribute("role")).toBe("alert");
  });

  it("never opens a request from the other device by itself: it is a banner until pressed", async () => {
    await openApp();
    handlers.onReverifyChanged!([view("prompt")] as never);
    await settle();
    expect(reverifyDialog()).toBeNull();
    expect(banners().map((b) => clean(b.querySelector("span")!.textContent))).toEqual([
      "Your friend asks to check six words with you.",
    ]);
    await wait(60_000);
    expect(api.reverifyRespond).not.toHaveBeenCalled();
    press(buttonIn(banners()[0]!, "Answer"));
    await settle();
    expect(text("reverify-step", reverifyDialog()!)).toBe("Device “Sam” wants to compare safety words.");
    // Open in its dialog, it is no longer a banner.
    expect(banners()).toEqual([]);
  });

  it("picks up the re-checks that were going when it opened", async () => {
    api.reverifications.mockResolvedValue([view("compare")]);
    await openApp();
    expect(banners().map((b) => clean(b.querySelector("span")!.textContent))).toEqual([
      "The six words with your friend are ready.",
    ]);
  });

  it("flags a device that needs a re-check, and starts one from its banner", async () => {
    api.peers.mockResolvedValue([peerRow(DEV, "Sam", { status: "unverified" })]);
    await openApp();
    expect(text("unverified-banner")).toContain("Device “Sam” needs a re-check of safety words.");
    expect(text("unverified-banner")).toContain("Tasks from or to it are paused until the words match.");
    expect(clean(buttonIn(document.body, "Devices")!.textContent)).toBe("Devices (!)");
    api.reverifications.mockResolvedValue([view("waiting_for_peer")]);
    press(buttonIn(testid("unverified-banner")!, "Re-check"));
    await settle();
    expect(api.reverifyStart).toHaveBeenCalledExactlyOnceWith(DEV);
    expect(api.confirmPeer).not.toHaveBeenCalled();
    expect(text("reverify-step", reverifyDialog()!)).toBe("Ask the owner of Device “Sam” to open Batonly.");
    // Its re-check says the rest: one banner per device.
    expect(testid("unverified-banner")).toBeNull();
  });

  it("re-checks a changed safety code with the device's new key, from the devices list", async () => {
    api.peers.mockResolvedValue([peerRow(DEV, "Sam", { status: "safety_code_changed" })]);
    await openApp();
    press(buttonIn(document.body, "Devices"));
    await wait();
    api.reverifications.mockResolvedValue([view("waiting_for_peer")]);
    press(testid("recheck") as HTMLButtonElement);
    await settle();
    expect(api.confirmPeer).toHaveBeenCalledExactlyOnceWith(DEV);
    expect(api.reverifyStart).not.toHaveBeenCalled();
    expect(reverifyDialog()).not.toBeNull();
  });

  it("opens the re-check that is going instead of asking for another", async () => {
    api.peers.mockResolvedValue([peerRow(DEV, "Sam")]);
    api.reverifications.mockResolvedValue([view("compare")]);
    await openApp();
    press(buttonIn(document.body, "Devices"));
    await wait();
    press(testid("recheck") as HTMLButtonElement);
    await settle();
    expect(api.reverifyStart).not.toHaveBeenCalled();
    expect(all("ol.words li", reverifyDialog()!).map((li) => li.textContent)).toEqual(WORDS);
  });

  it("goes on asking until the new re-check arrives, whichever of the reply and the list comes first", async () => {
    api.peers.mockResolvedValue([peerRow(DEV, "Sam", { status: "unverified" })]);
    await openApp();
    // The command's reply comes back before the list has the new re-check.
    press(buttonIn(testid("unverified-banner")!, "Re-check"));
    await settle();
    expect(clean(reverifyDialog()!.textContent)).toContain("Asking Device “Sam”…");
    expect(testid("reverify-gone", reverifyDialog()!)).toBeNull();
    handlers.onReverifyChanged!([view("waiting_for_peer")] as never);
    await settle();
    expect(text("reverify-step", reverifyDialog()!)).toBe("Ask the owner of Device “Sam” to open Batonly.");
    // Asked once, however long it took.
    expect(api.reverifyStart).toHaveBeenCalledTimes(1);
  });

  it("says in the dialog why a re-check couldn't be asked for", async () => {
    api.peers.mockResolvedValue([peerRow(DEV, "Sam", { status: "unverified" })]);
    api.reverifyStart.mockRejectedValue("The relay can't be reached.");
    await openApp();
    press(buttonIn(testid("unverified-banner")!, "Re-check"));
    await settle();
    expect(text("reverify-error", reverifyDialog()!)).toBe("The check couldn't start. Try again.");
    expect(clean(reverifyDialog()!.textContent)).not.toContain("The relay can't be reached.");
  });

  it("opens an outcome that wasn't dismissed before starting another, and hides it while the new one is asked for", async () => {
    api.peers.mockResolvedValue([peerRow(DEV, "Sam", { status: "unverified" })]);
    api.reverifications.mockResolvedValue([view("done", { outcome: "timeout", flagged: true })]);
    await openApp();
    // An ended re-check unpauses nothing: the paused banner stays.
    expect(testid("unverified-banner")).not.toBeNull();
    press(buttonIn(testid("unverified-banner")!, "Re-check"));
    await settle();
    expect(api.reverifyStart).not.toHaveBeenCalled();
    expect(text("reverify-outcome", reverifyDialog()!)).toContain("Neither of you answered in time.");
    await wait();
    let reply!: (v: ReverifyView) => void;
    api.reverifyStart.mockReturnValueOnce(new Promise<ReverifyView>((r) => (reply = r)) as never);
    press(exact(reverifyDialog()!, "Start a new re-check"));
    await settle();
    expect(api.reverifyStart).toHaveBeenCalledExactlyOnceWith(DEV);
    // Asking: the old outcome is not shown as the current one.
    expect(testid("reverify-outcome", reverifyDialog()!)).toBeNull();
    expect(clean(reverifyDialog()!.textContent)).toContain("Asking Device “Sam”…");
    api.reverifications.mockResolvedValue([view("waiting_for_peer", { session: "session-2" })]);
    reply(view("waiting_for_peer", { session: "session-2" }));
    await settle();
    expect(text("reverify-step", reverifyDialog()!)).toBe("Ask the owner of Device “Sam” to open Batonly.");
  });

  it("says a pair whose key can't be used needs pairing again, and leads to Remove, never a re-check", async () => {
    for (const status of ["paired", "unverified", "safety_code_changed"] as const) {
      api.peers.mockResolvedValue([peerRow(DEV, "Sam", { status, key_invalid: true })]);
      await openApp();
      expect(clean(testid("key-invalid-banner")!.querySelector("span")!.textContent), status).toBe(
        "Device “Sam” needs pairing again. Its key can't be used, so Batonly won't send it anything or accept cards from it.",
      );
      expect(clean(document.body.textContent), status).not.toContain("needs a re-check of safety words");
      expect(clean(document.body.textContent), status).not.toContain("The safety words of Device “Sam” changed.");
      expect(testid("unverified-banner"), status).toBeNull();
      expect(buttonIn(testid("key-invalid-banner")!, "Re-check"), status).toBeNull();
      expect(clean(buttonIn(document.body, "Devices")!.textContent), status).toBe("Devices (!)");
      press(buttonIn(testid("key-invalid-banner")!, "Remove…"));
      await settle();
      expect(api.reverifyStart, status).not.toHaveBeenCalled();
      expect(api.confirmPeer, status).not.toHaveBeenCalled();
      expect(testid("key-invalid"), status).not.toBeNull();
      unmountAll();
    }
  });

  it("pins the Devices header title and the two removal notice banners (C49 part 6, Section D)", async () => {
    api.peers.mockResolvedValue([
      peerRow(DEV, "Sam", { status: "unpaired_by_peer", safety_code: "", code_version: 0, verified_at: "" }),
    ]);
    await openApp();
    expect(buttonIn(document.body, "Devices")!.title).toBe(
      "Paired devices: safety words, re-checking them, removing them.",
    );
    let banners = all(".update-banner");
    expect(clean(banners[0]!.querySelector("span")!.textContent)).toBe(
      "Device “Sam” removed this computer. Its open cards were ended.",
    );
    expect(buttonIn(banners[0]!, "Dismiss")).not.toBeNull();
    unmountAll();
    api.peers.mockResolvedValue([
      peerRow(DEV, "Sam", { status: "unpair_unconfirmed", safety_code: "", code_version: 0, verified_at: "" }),
    ]);
    await openApp();
    banners = all(".update-banner");
    expect(clean(banners[0]!.querySelector("span")!.textContent)).toBe(
      "Couldn't remove Device “Sam”. That usually means it already removed this computer. If it still lists this computer, remove it there.",
    );
    expect(buttonIn(banners[0]!, "Dismiss")).not.toBeNull();
    unmountAll();
    api.peers.mockResolvedValue([
      peerRow(DEV, "", { status: "unpair_unconfirmed", name: null, safety_code: "", code_version: 0, verified_at: "" } as never),
    ]);
    await openApp();
    expect(clean(all(".update-banner")[0]!.querySelector("span")!.textContent)).toBe(
      "Couldn't remove a device. That usually means it already removed this computer. If it still lists this computer, remove it there.",
    );
  });

  it("offers a new re-check from an outcome it opened first, even one that wouldn't offer it by itself", async () => {
    api.peers.mockResolvedValue([peerRow(DEV, "Sam", { status: "unverified" })]);
    api.reverifications.mockResolvedValue([view("done", { outcome: "rate_limited" })]);
    await openApp();
    press(buttonIn(testid("unverified-banner")!, "Re-check"));
    await settle();
    await wait();
    expect(api.reverifyStart).not.toHaveBeenCalled();
    expect(exact(reverifyDialog()!, "Start a new re-check")).not.toBeNull();
  });

  it("shows one banner for a changed key whose re-check is running", async () => {
    api.peers.mockResolvedValue([peerRow(DEV, "Sam", { status: "safety_code_changed" })]);
    api.reverifications.mockResolvedValue([view("waiting_for_peer")]);
    await openApp();
    expect(banners()).toHaveLength(1);
    expect(clean(document.body.textContent)).not.toContain("The safety words of Device “Sam” changed.");
  });

  it("makes the other device's failed check an urgent banner at any stage", async () => {
    await openApp();
    for (const stage of ["waiting_for_peer", "compare", "done"] as const) {
      handlers.onReverifyChanged!([view(stage, { peer_warning: "" })] as never);
      await settle();
      const b = banners()[0]!;
      expect(b.getAttribute("role"), stage).toBe("alert");
      expect(clean(b.querySelector("span")!.textContent), stage).toContain(
        " Your friend's side says the check failed there.",
      );
      expect(clean(b.querySelector("span")!.textContent), stage).not.toContain("Sam");
    }
  });

  it("says a match the other device reported as theirs in its banner, never as verified (CR-01)", async () => {
    await openApp();
    handlers.onReverifyChanged!([view("done", { by_peer: true })] as never);
    await settle();
    const banner = banners()[0]!;
    expect(clean(banner.querySelector("span")!.textContent)).toBe(THEIR_SIDE);
    expect(banner.getAttribute("role")).toBe("status");
    expect(clean(document.body.textContent)).not.toContain(CHECKED);
    expect(clean(document.body.textContent)).not.toContain("From the backend");
    // Its button leads to the re-check: nothing is asked for before that dialog is read.
    press(exact(banner, "Check again"));
    await settle();
    expect(api.reverifyStart).not.toHaveBeenCalled();
    expect(text("reverify-outcome", reverifyDialog()!)).toBe(THEIR_SIDE);
    await wait();
    api.reverifications.mockResolvedValue([view("waiting_for_peer", { session: "session-2" })]);
    press(exact(reverifyDialog()!, "Start a new re-check"));
    await settle();
    expect(api.reverifyStart).toHaveBeenCalledExactlyOnceWith(DEV);
  });

  it("doesn't say verified in a banner for a match whose words this window never showed", async () => {
    api.reverifications.mockResolvedValue([view("done")]);
    await openApp();
    const said = clean(banners()[0]!.querySelector("span")!.textContent);
    expect(said).toContain("ended with the words the same, but this window didn't show you the words");
    expect(said).not.toContain(CHECKED);
    expect(exact(banners()[0]!, "Check again")).not.toBeNull();
  });

  it("doesn't pause Match in the open dialog for news of another device's re-check", async () => {
    const OTHER = "DEVICEBBBBBBBBBBBBBBBBBBBBBB222222";
    const theirs = (session: string, stage: Stage = "prompt") => view(stage, { device_id: OTHER, name: "Kim", session });
    await openApp();
    handlers.onReverifyChanged!([view("compare")] as never);
    await settle();
    press(buttonIn(banners()[0]!, "Compare"));
    await settle();
    await wait();
    // Another device asks, asks again, and withdraws; this device's re-check comes along unchanged each time.
    for (const list of [[view("compare"), theirs("other-1")], [view("compare"), theirs("other-2")], [view("compare")]]) {
      handlers.onReverifyChanged!(list as never);
      await settle();
      expect(exact(reverifyDialog()!, "Yes, the same")!.disabled).toBe(false);
    }
    handlers.onReverifyChanged!([view("compare"), theirs("other-3", "compare")] as never);
    await settle();
    expect(exact(reverifyDialog()!, "Yes, the same")!.disabled).toBe(false);
    press(exact(reverifyDialog()!, "Yes, the same"));
    await settle();
    expect(api.reverifyDecide).toHaveBeenCalledExactlyOnceWith(DEV, "session-1", true);
  });
  it("says verified in a banner only for a match given on words its dialog showed", async () => {
    await openApp();
    handlers.onReverifyChanged!([view("compare")] as never);
    await settle();
    press(buttonIn(banners()[0]!, "Compare"));
    await settle();
    await wait();
    press(exact(reverifyDialog()!, "Yes, the same"));
    await settle();
    expect(api.reverifyDecide).toHaveBeenCalledExactlyOnceWith(DEV, "session-1", true);
    // Closed before the outcome arrives: a running re-check is left alone.
    reverifyDialog()!.close();
    await settle();
    expect(api.reverifyCancel).not.toHaveBeenCalled();
    expect(api.reverifyDismiss).not.toHaveBeenCalled();
    handlers.onReverifyChanged!([view("done")] as never);
    await settle();
    expect(clean(banners()[0]!.querySelector("span")!.textContent)).toBe(`Check with your friend: ${VERIFIED}`);
    expect(exact(banners()[0]!, "Details")).not.toBeNull();
    // The same outcome for another re-check than the one compared is not.
    handlers.onReverifyChanged!([view("done", { session: "session-2" })] as never);
    await settle();
    expect(clean(banners()[0]!.querySelector("span")!.textContent)).not.toContain(CHECKED);
  });
});
