// @vitest-environment happy-dom
//
// The "Sharing at work?" card on the Peers screen (#630), through the real components with the Rust side (lib/api)
// replaced.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { PeerView } from "../lib/types";

vi.mock("../lib/api", () => ({
  api: {
    keptValues: vi.fn(),
    keepValue: vi.fn(),
    openTeamsPage: vi.fn(),
    peers: vi.fn(),
    unpair: vi.fn(),
  },
}));

import { api } from "../lib/api";
import { Kept, kept, loadKept, TEAMS_CARD_DISMISSED } from "../lib/kept";
import PeersDialog from "./PeersDialog.svelte";
import TeamsCard from "./TeamsCard.svelte";

const mocked = vi.mocked(api);

const peer = (i: number, over: Partial<PeerView> = {}): PeerView =>
  ({
    device_id: `dev-${String(i).padStart(32, "0")}`,
    name: `Person ${i}`,
    relay_host: "relay.example",
    paired_at: "2026-11-24T00:00:00Z",
    safety_code: "one two three four five six",
    status: "paired",
    key_invalid: false,
    ...over,
  }) as PeerView;
const people = (n: number) => Array.from({ length: n }, (_, i) => peer(i));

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
const click = async (s: string) => {
  (q(s) as HTMLButtonElement).click();
  await settle();
};
async function open(peers: PeerView[]) {
  mounted.push(mount(PeersDialog, { target: document.body, props: { peers, onClose: vi.fn() } }));
  await settle();
}
function close() {
  for (const c of mounted.splice(0)) unmount(c);
  document.body.innerHTML = "";
}

// What the Rust side has kept, as keep_value / kept_values would.
let backend: Record<string, string>;
let fetched: ReturnType<typeof vi.fn>;

beforeEach(async () => {
  polyfillDialog();
  vi.clearAllMocks();
  kept.clear();
  backend = {};
  mocked.keepValue.mockImplementation(async (key, value) => {
    if (value === null) delete backend[key];
    else backend[key] = value;
  });
  mocked.keptValues.mockImplementation(async () => ({ values: { ...backend }, seq: 1 }));
  fetched = vi.fn();
  vi.stubGlobal("fetch", fetched);
  // The window has loaded what was kept (a test of the time before that makes its own store).
  await loadKept(kept, null);
});
afterEach(() => {
  close();
  vi.unstubAllGlobals();
});

describe("the Sharing at work card", () => {
  it("shows at five paired people, and not at four", async () => {
    await open(people(4));
    expect(q("[data-testid=teams-card]")).toBeNull();
    close();
    await open(people(5));
    const card = q("[data-testid=teams-card]");
    expect(card?.textContent).toContain("Sharing at work?");
    expect(card?.textContent).toContain("Teams adds shared policies, one bill and an admin view.");
    expect(q("[data-testid=teams-link]")?.textContent).toBe("See Teams");
    expect(q("[data-testid=teams-not-now]")?.textContent).toBe("Not now");
    // A quiet line under the header, not a dialog of its own.
    expect(card?.tagName).toBe("P");
    expect(card?.querySelector("dialog")).toBeNull();
    expect(card?.getAttribute("role")).toBe("status");
  });

  it("shows when a second device of the user's own account is shown", async () => {
    await open([peer(1, { own_device: true })]);
    expect(q("[data-testid=teams-card]")).not.toBeNull();
    close();
    await open([peer(1), peer(2)]);
    expect(q("[data-testid=teams-card]")).toBeNull();
  });

  it("Not now dismisses it for good, and it stays dismissed after a restart", async () => {
    await open(people(5));
    await click("[data-testid=teams-not-now]");
    expect(q("[data-testid=teams-card]")).toBeNull();
    // Kept on this computer: written to the backend at once, not left waiting.
    expect(backend[TEAMS_CARD_DISMISSED]).toBe("1");
    expect(mocked.openTeamsPage).not.toHaveBeenCalled();
    close();
    // Opened again in the same window.
    await open(people(5));
    expect(q("[data-testid=teams-card]")).toBeNull();
    close();
    // A restart: the window's copy is gone and is loaded again from what was kept.
    kept.clear();
    await loadKept(kept, null);
    await open(people(7));
    expect(q("[data-testid=teams-card]")).toBeNull();
  });

  it("See Teams opens the fixed page and dismisses it for good", async () => {
    mocked.openTeamsPage.mockResolvedValue(undefined);
    await open(people(5));
    await click("[data-testid=teams-link]");
    // The command takes no argument: the address is fixed in Rust, and nothing of the app's goes with it.
    expect(mocked.openTeamsPage).toHaveBeenCalledExactlyOnceWith();
    expect(q("[data-testid=teams-card]")).toBeNull();
    expect(backend[TEAMS_CARD_DISMISSED]).toBe("1");
  });

  it("keeps the card, and says where to go, when the browser can't be opened", async () => {
    mocked.openTeamsPage.mockRejectedValue({ code: "open_failed", params: { url: "https://batonly.ai/teams" } });
    await open(people(5));
    await click("[data-testid=teams-link]");
    expect(q("[data-testid=teams-card]")).not.toBeNull();
    expect(q("[data-testid=teams-link-error]")?.textContent).toBe(
      "Couldn't open your browser. Open https://batonly.ai/teams yourself.",
    );
    expect(backend[TEAMS_CARD_DISMISSED]).toBeUndefined();
  });

  it("a second press while the browser is being opened asks for it once", async () => {
    let done!: () => void;
    mocked.openTeamsPage.mockReturnValue(new Promise<void>((r) => (done = r)));
    await open(people(5));
    (q("[data-testid=teams-link]") as HTMLButtonElement).click();
    (q("[data-testid=teams-link]") as HTMLButtonElement).click();
    await settle();
    expect(mocked.openTeamsPage).toHaveBeenCalledTimes(1);
    done();
    await settle();
    expect(q("[data-testid=teams-card]")).toBeNull();
  });

  it("does not show a dismissed card before the kept values arrive, nor after", async () => {
    const store = new Kept(vi.fn(async () => {}), 0);
    const target = document.createElement("div");
    document.body.append(target);
    mounted.push(mount(TeamsCard, { target, props: { peers: people(5), store } }));
    await settle();
    // Nothing is known about the flag yet: no card.
    expect(target.querySelector("[data-testid=teams-card]")).toBeNull();
    store.load({ [TEAMS_CARD_DISMISSED]: "1" }, 1);
    await settle();
    expect(target.querySelector("[data-testid=teams-card]")).toBeNull();
  });

  it("shows the card once the kept values arrive without the flag, or can't be read", async () => {
    for (const arrive of [(s: Kept) => s.load({}, 1), (s: Kept) => s.loadFailed()]) {
      const store = new Kept(vi.fn(async () => {}), 0);
      const target = document.createElement("div");
      document.body.append(target);
      mounted.push(mount(TeamsCard, { target, props: { peers: people(5), store } }));
      await settle();
      expect(target.querySelector("[data-testid=teams-card]")).toBeNull();
      arrive(store);
      await settle();
      expect(target.querySelector("[data-testid=teams-card]")).not.toBeNull();
      close();
    }
  });

  it("makes no network call, and sends nothing but the local flag and the one open", async () => {
    mocked.openTeamsPage.mockResolvedValue(undefined);
    await open(people(5));
    await click("[data-testid=teams-not-now]");
    close();
    kept.clear();
    await open(people(5));
    expect(q("[data-testid=teams-card]")).not.toBeNull();
    await click("[data-testid=teams-link]");
    expect(fetched).not.toHaveBeenCalled();
    // The Rust side was asked for exactly: the one flag (a boolean, no peer, count or time) and the page.
    for (const [key, value] of mocked.keepValue.mock.calls) {
      expect(key).toBe(TEAMS_CARD_DISMISSED);
      expect(value).toBe("1");
    }
    expect(mocked.keepValue).toHaveBeenCalled();
    expect(mocked.openTeamsPage).toHaveBeenCalledTimes(1);
    expect(mocked.peers).not.toHaveBeenCalled();
    expect(mocked.unpair).not.toHaveBeenCalled();
  });
});
