// @vitest-environment happy-dom
//
// #1341 through the real components: the pair dialog says what its pairing is for and offers the sharing screen only
// where it can be opened; the Devices list says which device shares; the sharing screen's step names the other
// computer's controls as the pair dialog labels them.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AgentSummary, PairingView, PeerView } from "../lib/types";

vi.mock("../lib/api", () => ({
  api: {
    keptValues: vi.fn(),
    keepValue: vi.fn(),
    peers: vi.fn(),
    unpair: vi.fn(),
    pairLinkRelay: vi.fn(),
    onPairingChanged: vi.fn(),
    pairingState: vi.fn(),
    pairingQr: vi.fn(),
    pairStart: vi.fn(),
    pairCancel: vi.fn(),
  },
}));

import { api } from "../lib/api";
import { kept, loadKept } from "../lib/kept";
import { SHARE_BUTTON } from "../lib/pairingWords";
import PairDialog from "./PairDialog.svelte";
import PeersDialog from "./PeersDialog.svelte";

const mocked = vi.mocked(api);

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
async function settle() {
  for (let i = 0; i < 6; i++) {
    await Promise.resolve();
    flushSync();
  }
}
const mounted: Record<string, unknown>[] = [];
const q = (s: string) => document.body.querySelector(s);
const all = (s: string) => Array.from(document.body.querySelectorAll(s));

const A = "devA".padEnd(43, "a");
const A2 = "devX".padEnd(43, "x");
const peer = (device_id: string, name: string, over: Partial<PeerView> = {}): PeerView => ({
  device_id,
  name,
  relay_host: "relay.example",
  paired_at: "2026-12-09T14:46:39Z",
  safety_code: "one two three four five six",
  status: "paired",
  key_invalid: false,
  ...over,
});
const agent = (device: string, id: string) =>
  ({ key: `${device}/${id}`, peer_name: "my-pc", agent_id: id, name: id, unverified: false }) as AgentSummary;

beforeEach(async () => {
  polyfillDialog();
  vi.clearAllMocks();
  kept.clear();
  mocked.keptValues.mockResolvedValue({ values: {}, seq: 1 });
  mocked.keepValue.mockResolvedValue(undefined);
  mocked.pairLinkRelay.mockResolvedValue(null);
  mocked.onPairingChanged.mockResolvedValue(() => {});
  mocked.pairingState.mockResolvedValue(null as unknown as PairingView);
  mocked.pairingQr.mockRejectedValue(new Error("no qr"));
  mocked.pairCancel.mockResolvedValue(undefined as never);
  await loadKept(kept, null);
});
afterEach(() => {
  for (const c of mounted.splice(0)) unmount(c);
  document.body.innerHTML = "";
});

async function openPair(onShare?: () => void, onClose = vi.fn()) {
  mounted.push(mount(PairDialog, { target: document.body, props: { onClose, onShare } }));
  await settle();
  return onClose;
}
async function choose(how: "join" | "show") {
  const radio = q(`input[type=radio][value=${how}]`) as HTMLInputElement;
  radio.click();
  await settle();
}

describe("the pair dialog (#1341)", () => {
  it("says what the pairing is for, and keeps its heading and first choice", async () => {
    await openPair();
    expect(q("#pair-title")?.textContent).toBe("Pair a device");
    expect(q("[data-testid=pair-intro]")?.textContent).toContain("use an agent that another computer shares with you");
    expect(q("[data-testid=join-hint]")?.textContent).toBe("Paste the link the other computer made.");
    const first = q("label.radio strong")?.textContent ?? "";
    expect(first).toBe("I have a link");
    // No command anywhere in the form.
    expect(document.body.textContent).not.toMatch(/batonly (pair|connector)/);
    expect(q("code")).toBeNull();
  });

  it("warns at Make a link, before any link exists, and offers the sharing screen where it can be opened", async () => {
    const onShare = vi.fn();
    const onClose = await openPair(onShare);
    expect(q("[data-testid=show-warn]")).toBeNull(); // only at that choice
    await choose("show");
    expect(q("[data-testid=show-warn]")?.textContent).toContain(
      "A link from here doesn't let the other computer use an agent. To share an agent, use “Share an agent” from this computer.",
    );
    const button = q("[data-testid=pair-to-share]") as HTMLButtonElement;
    expect(button.textContent).toBe(SHARE_BUTTON);
    button.click();
    await settle();
    expect(onShare).toHaveBeenCalledTimes(1);
    expect(onClose).toHaveBeenCalled();
    expect(mocked.pairStart).not.toHaveBeenCalled();
  });

  it("names no button and offers none where the sharing screen can't be opened", async () => {
    await openPair(undefined);
    await choose("show");
    expect(q("[data-testid=show-warn]")?.textContent?.trim()).toBe("A link from here doesn't let the other computer use an agent.");
    expect(q("[data-testid=pair-to-share]")).toBeNull();
  });

  it("says it again beside the link, and the button there ends the session first", async () => {
    const link: PairingView = {
      stage: "link",
      id: 7,
      link: "https://batonly.ai/pair#x",
      app_link: "batonly://pair#x",
      expires_at: new Date(Date.now() + 600_000).toISOString(),
    } as unknown as PairingView;
    mocked.pairStart.mockResolvedValue(link);
    const onShare = vi.fn();
    await openPair(onShare);
    await choose("show");
    (q("button.primary") as HTMLButtonElement).click();
    await settle();
    expect(q("[data-testid=link-step]")?.textContent).toBe("Open this link in Batonly on the other computer.");
    expect(q("[data-testid=show-warn]")).not.toBeNull();
    expect(document.body.textContent).not.toMatch(/batonly (pair|connector)/);
    (q("[data-testid=pair-to-share]") as HTMLButtonElement).click();
    await settle();
    expect(mocked.pairCancel).toHaveBeenCalledTimes(1);
    expect(mocked.pairCancel).toHaveBeenCalledWith(7);
    expect(onShare).toHaveBeenCalledTimes(1);
  });
});

describe("the Devices list (#1341)", () => {
  async function openPeers(peers: PeerView[], agents: AgentSummary[] | null | undefined) {
    const props: Record<string, unknown> = { peers, onClose: vi.fn() };
    if (agents !== undefined) props.agents = agents;
    mounted.push(mount(PeersDialog, { target: document.body, props: props as never }));
    await settle();
  }
  const lines = () => all("[data-testid=device-shares]").map((e) => e.textContent);

  it("tells two devices with one name apart by what each shares", async () => {
    await openPeers([peer(A, "my-pc"), peer(A2, "my-pc")], [agent(A, "hermes")]);
    expect(lines()).toEqual(["Shares 1 agent with you", "Shares no agent with you now"]);
  });

  it("says nothing while the agents are not read (or the read failed)", async () => {
    await openPeers([peer(A, "my-pc")], null);
    expect(lines()).toEqual([]);
  });

  it("says nothing when no agents are passed at all", async () => {
    await openPeers([peer(A, "my-pc")], undefined);
    expect(lines()).toEqual([]);
  });
});
