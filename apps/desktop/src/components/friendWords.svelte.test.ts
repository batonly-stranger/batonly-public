// @vitest-environment happy-dom
//
// C49 part 5 (#1450, Dee, 15 Dec), through the real components with lib/api replaced: the Devices dialog's Remove
// box, the check box's "Copy details" for a refusal nobody has words for, and the pairing dialog's sentence under
// the six words. No sentence shows the name the other device sent.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi, type Mock } from "vitest";
import type { api as realApi } from "../lib/api";
import { COMPARE_WORDS, forgetWordsRendered } from "../lib/reverify";
import { removeBox } from "../lib/friendsAgentWords";
import { SETTLE_MS } from "../lib/steady";
import type { PairingView, PeerView, ReverifyView } from "../lib/types";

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

import PairDialog from "./PairDialog.svelte";
import PeersDialog from "./PeersDialog.svelte";
import ReverifyDialog from "./ReverifyDialog.svelte";

let mounted: Record<string, unknown>[] = [];

beforeEach(() => {
  const proto = HTMLDialogElement.prototype;
  proto.showModal = function (this: HTMLDialogElement) {
    this.setAttribute("open", "");
  };
  proto.close = function (this: HTMLDialogElement) {
    this.removeAttribute("open");
    this.dispatchEvent(new Event("close"));
  };
  forgetWordsRendered();
  for (const f of Object.values(api)) f.mockReset();
  vi.useFakeTimers();
  for (const name of ["reverifyCancel", "reverifyDismiss", "reverifyRespond", "reverifyDecide", "unpair", "pairCancel"] as Name[]) {
    api[name].mockResolvedValue(undefined);
  }
  for (const name of ["pairingState", "pairingQr", "pairLinkRelay"] as Name[]) api[name].mockResolvedValue(null);
  api.onPairingChanged.mockResolvedValue(() => {});
});

afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  flushSync();
  document.body.innerHTML = "";
  vi.useRealTimers();
  vi.restoreAllMocks();
});

async function settle() {
  for (let i = 0; i < 10; i++) {
    await Promise.resolve();
    flushSync();
  }
}
async function wait(ms: number = SETTLE_MS) {
  vi.advanceTimersByTime(ms);
  await settle();
}

const clean = (s: string | null | undefined) => s?.replace(/[⁨⁩]/g, "").replace(/\s+/g, " ").trim() ?? "";
const buttons = (root: ParentNode = document.body) => [...root.querySelectorAll<HTMLButtonElement>("button")];
const exact = (name: string, root: ParentNode = document.body) => buttons(root).find((b) => clean(b.textContent) === name) ?? null;
const testid = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
function press(b: HTMLButtonElement | null) {
  if (!b) throw new Error("no such button");
  if (!b.disabled) b.click();
  flushSync();
}

const DEV = "DEVICEAAAAAAAAAAAAAAAAAAAAAA111111";

function peer(more: Partial<PeerView> = {}): PeerView {
  return {
    device_id: DEV,
    name: "Sam",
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

function openPeers(peers: PeerView[]) {
  const props = $state({ peers, reverifies: [] as ReverifyView[], onRecheck: vi.fn(), onClose: vi.fn() });
  mounted.push(mount(PeersDialog, { target: document.body, props }));
  flushSync();
}

describe("the Devices dialog's Remove (C49 part 5; C97 #1812: the same as on the friend's page)", () => {
  const boxOf = (p: Partial<PeerView>) => {
    const b = removeBox(p);
    return `${b.title} ${b.text}`;
  };

  it("offers Remove…, then Dee's box with Cancel and Remove, erases with the friend's page's action, says so after", async () => {
    api.friendAgentRemove.mockResolvedValue(false);
    openPeers([peer()]);
    await wait();
    expect(buttons().some((b) => clean(b.textContent).startsWith("Unpair"))).toBe(false);
    press(exact("Remove…"));
    const box = clean(testid("remove-box")?.textContent);
    expect(box).toBe(boxOf({}));
    expect(box).toContain("Your cards with it are removed from this computer.");
    expect(box).not.toContain("Sam");
    expect(box).not.toMatch(/pair/i);
    expect(exact("Cancel")).not.toBeNull();
    press(exact("Remove"));
    await settle();
    expect(api.friendAgentRemove).toHaveBeenCalledTimes(1);
    expect(api.unpair).not.toHaveBeenCalled();
    expect(clean(testid("removed-line")?.textContent)).toBe(
      "Your friend's agent is removed, and your cards with it are gone from this computer.",
    );
  });

  it("names the owner only when the name came with an invite link the person opened", async () => {
    openPeers([peer({ name: "Sam", joined_by_link: true })]);
    await wait();
    press(exact("Remove…"));
    expect(clean(testid("remove-box")?.textContent)).toBe(boxOf({ name: "Sam", joined_by_link: true }));
    expect(clean(testid("remove-box")?.textContent)).toContain("Remove Sam's agent?");
  });

  it("an own device has its own box, with no name", async () => {
    openPeers([peer({ name: "Sam", joined_by_link: true, own_device: true })]);
    await wait();
    press(exact("Remove…"));
    const box = clean(testid("remove-box")?.textContent);
    expect(box).toBe(boxOf({ own_device: true }));
    expect(box).not.toContain("Sam");
  });

  it("a file in use: Dee's unfinished line, with Finish removing", async () => {
    api.friendAgentRemove.mockResolvedValue(true);
    api.friendAgentFinishRemoving.mockResolvedValue(false);
    openPeers([peer()]);
    await wait();
    press(exact("Remove…"));
    press(exact("Remove"));
    await settle();
    expect(testid("remove-unfinished")).not.toBeNull();
    press(exact("Finish removing"));
    await settle();
    expect(api.friendAgentFinishRemoving).toHaveBeenCalledTimes(1);
    expect(testid("remove-unfinished")).toBeNull();
  });

  it("says the other side isn't told when nothing can be sealed to its key", async () => {
    openPeers([peer({ key_invalid: true })]);
    await wait();
    press(exact("Remove…"));
    expect(clean(testid("remove-box")?.textContent)).toBe(boxOf({ key_invalid: true }));
  });

  it("goes back without removing on Cancel", async () => {
    openPeers([peer()]);
    await wait();
    press(exact("Remove…"));
    press(exact("Cancel"));
    expect(testid("remove-box")).toBeNull();
    expect(api.unpair).not.toHaveBeenCalled();
  });
});

function openReverify(first: ReverifyView) {
  const props = $state({
    deviceId: DEV,
    name: "Sam",
    view: first,
    starting: false,
    startError: null as string | null,
    onRetry: vi.fn(),
    onClose: vi.fn(),
  });
  mounted.push(mount(ReverifyDialog, { target: document.body, props }));
  flushSync();
}

const waiting: ReverifyView = {
  device_id: DEV,
  name: "Sam",
  session: "session-1",
  side: "initiator",
  stage: "waiting_for_peer",
} as ReverifyView;

describe("the check box's refusal nobody has words for (C49 part 5, line 399)", () => {
  it("says only Something went wrong., with the code in Copy details and never in the sentence", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    api.reverifyCancel.mockRejectedValueOnce({ code: "reverify_new_thing", params: {} });
    openReverify(waiting);
    await wait();
    press(buttons().find((b) => clean(b.textContent).startsWith("Cancel")) ?? null);
    await settle();
    expect(clean(testid("reverify-error")?.textContent)).toBe("Something went wrong.");
    expect(clean(testid("reverify-error")?.textContent)).not.toContain("reverify_new_thing");
    press(testid("reverify-copy-details") as HTMLButtonElement);
    await settle();
    expect(writeText).toHaveBeenCalledTimes(1);
    expect(writeText.mock.calls[0]?.[0]).toContain("reverify_new_thing");
  });

  it("offers no Copy details for a refusal that has its own words", async () => {
    api.reverifyCancel.mockRejectedValueOnce({ code: "reverify_not_running", params: {} });
    openReverify(waiting);
    await wait();
    press(buttons().find((b) => clean(b.textContent).startsWith("Cancel")) ?? null);
    await settle();
    expect(clean(testid("reverify-error")?.textContent)).toBe("That check has already ended. Nothing was cancelled.");
    expect(testid("reverify-copy-details")).toBeNull();
  });
});

describe("the pairing dialog's compare step (C49 part 5; Randy: the six words alone)", () => {
  const WORDS = ["apple", "brick", "cedar", "delta", "ember", "frost"];
  const confirm = {
    id: 1,
    role: "join",
    leaked: false,
    declined_one: false,
    stage: "confirm",
    peer: { device_id: DEV, name: "Sam", relay_host: "relay.example", words: WORDS, code_version: 2 },
  } as unknown as PairingView;

  async function openAtCompare() {
    api.pairingState.mockResolvedValue(confirm);
    mounted.push(mount(PairDialog, { target: document.body, props: { onClose: vi.fn() } as never }));
    await wait();
    expect(testid("words-label")).not.toBeNull();
  }

  it("labels the words Six words and says Dee's sentence, with no version and no server", async () => {
    await openAtCompare();
    expect(clean(testid("words-label")?.textContent)).toBe("Six words");
    const body = clean(document.body.textContent);
    expect(body).toContain(COMPARE_WORDS);
    expect(body).not.toMatch(/“v\d”|v2/);
    expect(body).not.toContain("relay.example");
    expect(body).not.toContain(DEV.slice(0, 6));
  });

  it("shows only the words the backend's view holds, and sends back only the session, the device and the answer", async () => {
    await openAtCompare();
    const shown = [...document.body.querySelectorAll("ol.words li")].map((li) => clean(li.textContent));
    expect(shown).toEqual(WORDS);
    await wait();
    press(exact("Yes, the same"));
    await settle();
    // The words are never sent: the system dialog reads them again from the backend's own view
    // (src-tauri confirm.rs, pair_question, and its test of the words the backend shows).
    expect(api.pairDecide).toHaveBeenCalledExactlyOnceWith(1, DEV, true);
  });
});

describe("the check box's compare step (C49 part 5, Dee: the owner's words)", () => {
  it("says Dee's two lines and buttons, with no name, no version and no minutes", async () => {
    openReverify({ ...waiting, stage: "compare", words: ["a", "b", "c", "d", "e", "f"], code_version: 2 } as ReverifyView);
    await wait();
    expect(clean(testid("reverify-step")?.textContent)).toBe(
      "Checking your friend. Read these six words to each other. Are they the same?",
    );
    const body = clean(document.body.querySelector('dialog[aria-labelledby="reverify-title"] .help')?.textContent);
    expect(body).toBe("All six, in the same order.");
    expect(exact("Yes, the same")).not.toBeNull();
    expect(exact("No, different")).not.toBeNull();
    expect(exact("Match…")).toBeNull();
    const step = clean(testid("reverify-step")?.textContent) + " " + body;
    expect(step).not.toMatch(/Sam|Device|v2|minutes/);
  });
});
