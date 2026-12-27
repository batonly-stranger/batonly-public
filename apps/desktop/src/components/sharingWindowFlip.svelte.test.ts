// @vitest-environment happy-dom
//
// C106 (#1853): the main window said "Sharing is off" while sharing ran, because it read the connector's state once.
// MyAgentStart and SharingSwitch now read again on every `connector-state-updated`, and let go of the listener on destroy.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import MyAgentStart from "./MyAgentStart.svelte";
import SharingSwitch from "./SharingSwitch.svelte";
import { OFF_LINE } from "../lib/myAgent";
import { ON_LINE } from "../lib/sharingSwitch";
import type { MyAgentReads } from "../lib/myAgent";

const api = vi.hoisted(() => ({
  connectorState: vi.fn(),
  connectorTurnOff: vi.fn(),
  connectorStartError: vi.fn(async () => null),
  shareOpenclawPutBackFailed: vi.fn(async () => ({ failed: false })),
  handlers: [] as (() => void)[],
  unlisten: vi.fn(),
  onConnectorState: vi.fn(async (h: () => void) => {
    api.handlers.push(h);
    return () => {
      api.unlisten();
      api.handlers = api.handlers.filter((x) => x !== h);
    };
  }),
}));
vi.mock("../lib/api", () => ({ api }));

const OFF = { state: "disabled", setup: { state: "disabled" }, source: "installed_unit", notes: [] };
const ON = { state: "running", setup: { state: "installed", running: true, unit_problem: null }, source: "installed_unit", notes: [] };

let mounted: Record<string, unknown>[] = [];
beforeEach(() => {
  api.handlers = [];
  api.unlisten.mockClear();
  api.onConnectorState.mockClear();
  api.connectorState.mockReset().mockResolvedValue(OFF);
});
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  flushSync();
  document.body.innerHTML = "";
});

async function settle() {
  for (let i = 0; i < 20; i++) {
    await Promise.resolve();
    flushSync();
  }
}
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const text = (id: string) => q(id)?.textContent?.replace(/\s+/g, " ").trim() ?? "";
const fire = async () => {
  for (const h of [...api.handlers]) h();
  await settle();
};

function showSwitch() {
  mounted.push(mount(SharingSwitch, { target: document.body, props: { onTurnOn: () => {}, read: api.connectorState } }));
}

// The reads the way the window makes them: from the same state the tray reads.
const reads = (): MyAgentReads => ({
  running: async () => (await api.connectorState()).state === "running",
  setUpOff: async () => (await api.connectorState()).state === "disabled",
  detect: async () => ({ found: [], existing: null }),
});
function showMyAgent(r: MyAgentReads = reads()) {
  const onHandOver = vi.fn();
  mounted.push(
    mount(MyAgentStart, {
      target: document.body,
      props: {
        platform: "mac",
        backend: "relay",
        onHandOver,
        reads: r,
        anybody: async () => true,
        openFirst: async () => true,
        openTurnOn: async () => {},
        openOffers: async () => {},
      },
    }),
  );
  return { onHandOver };
}

describe("the switch reads again on the connector-state event", () => {
  it("flips from off to on with no reload", async () => {
    showSwitch();
    await settle();
    expect(text("sharing-switch-line")).toBe(OFF_LINE);
    api.connectorState.mockResolvedValue(ON);
    await fire();
    expect(text("sharing-switch-line")).toBe(ON_LINE);
  });

  it("takes the listener off on destroy, and a late listener answer is taken off at once", async () => {
    showSwitch();
    await settle();
    expect(api.handlers.length).toBe(1);
    flushSync(() => void unmount(mounted.pop()!));
    expect(api.unlisten).toHaveBeenCalledTimes(1);
    expect(api.handlers.length).toBe(0);

    // Destroyed before the listener was ready: it is let go when it arrives.
    let ready: (f: () => void) => void = () => {};
    api.onConnectorState.mockImplementationOnce(() => new Promise<() => void>((r) => (ready = r)));
    api.unlisten.mockClear();
    showSwitch();
    await settle();
    flushSync(() => void unmount(mounted.pop()!));
    const late = vi.fn();
    ready(late);
    await settle();
    expect(late).toHaveBeenCalledTimes(1);
  });

  it("the last event wins when an older read answers later", async () => {
    showSwitch();
    await settle();
    const answers: ((v: unknown) => void)[] = [];
    api.connectorState.mockImplementation(() => new Promise((r) => answers.push(r)));
    await fire(); // read 1 (will answer "on", late)
    await fire(); // read 2 (answers "off")
    expect(answers.length).toBe(2);
    answers[1]!(OFF);
    await settle();
    answers[0]!(ON);
    await settle();
    expect(text("sharing-switch-line")).toBe(OFF_LINE);
  });

  it("an answer after destroy shows nothing and throws nothing", async () => {
    showSwitch();
    await settle();
    let answer: (v: unknown) => void = () => {};
    api.connectorState.mockImplementation(() => new Promise((r) => (answer = r)));
    await fire();
    flushSync(() => void unmount(mounted.pop()!));
    answer(ON);
    await settle();
    expect(q("sharing-switch")).toBeNull();
  });
});

describe("My agent reads again on the connector-state event", () => {
  it("flips to on after turning on in the other window, with no reload", async () => {
    showMyAgent();
    await settle();
    expect(text("sharing-switch-line")).toBe(OFF_LINE);
    api.connectorState.mockResolvedValue(ON);
    await fire();
    expect(text("sharing-switch-line")).toBe(ON_LINE);
    expect(q("my-agent-off")).toBeNull();
  });

  it("takes both listeners off on destroy", async () => {
    showMyAgent();
    await settle();
    expect(api.handlers.length).toBe(2);
    flushSync(() => void unmount(mounted.pop()!));
    expect(api.unlisten).toHaveBeenCalledTimes(2);
    expect(api.handlers.length).toBe(0);
  });

  it("an event during a read is not lost: it reads once more and the last event wins", async () => {
    const answers: ((v: boolean) => void)[] = [];
    let run = 0;
    const r: MyAgentReads = {
      running: () => (run++ === 0 ? Promise.resolve(false) : new Promise<boolean>((a) => answers.push(a))),
      setUpOff: async () => true,
      detect: async () => ({ found: [], existing: null }),
    };
    showMyAgent(r);
    await settle();
    expect(q("my-agent-off")).not.toBeNull();
    await fire(); // read A starts and waits
    await fire(); // the event comes while A reads
    expect(answers.length).toBe(1);
    answers[0]!(false); // A answers old news: dropped, a new read starts
    await settle();
    expect(answers.length).toBe(2);
    expect(q("my-agent-off")).not.toBeNull();
    answers[1]!(true);
    await settle();
    expect(q("my-agent-off")).toBeNull();
    expect(q("my-agent")).not.toBeNull();
  });
});

describe("a mount with the service running, and a window that comes back from the tray", () => {
  it("a fresh mount reads on for both", async () => {
    api.connectorState.mockResolvedValue(ON);
    showMyAgent();
    await settle();
    expect(text("sharing-switch-line")).toBe(ON_LINE);
    expect(q("my-agent-off")).toBeNull();
    flushSync(() => void unmount(mounted.pop()!));
    document.body.innerHTML = "";
    showSwitch();
    await settle();
    expect(text("sharing-switch-line")).toBe(ON_LINE);
  });

  it("a kept mount reads again when its window gets the focus, with no event", async () => {
    vi.useFakeTimers();
    try {
      showMyAgent();
      await settle();
      expect(text("sharing-switch-line")).toBe(OFF_LINE);
      api.connectorState.mockResolvedValue(ON);
      window.dispatchEvent(new Event("focus")); // too soon after the last look: nothing
      await settle();
      expect(text("sharing-switch-line")).toBe(OFF_LINE);
      await vi.advanceTimersByTimeAsync(2500);
      window.dispatchEvent(new Event("focus"));
      await settle();
      expect(text("sharing-switch-line")).toBe(ON_LINE);
    } finally {
      vi.useRealTimers();
    }
  });
});

// Rust runs one detection at a time (`share_detect_busy`), and the `sharing` window runs it too: a focus or event read
// reads the connector's state only, and a failed one keeps what is shown.
describe("focus and events never run the detection", () => {
  const busy = { code: "share_detect_busy" };
  const gap = async () => {
    await vi.advanceTimersByTimeAsync(2500);
    window.dispatchEvent(new Event("focus"));
    await settle();
  };
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("focus while the detection is busy keeps the screen, and does not call it", async () => {
    api.connectorState.mockResolvedValue({ state: "not_set_up", setup: null, source: null, notes: [] });
    const detect = vi.fn(async () => ({ found: [], existing: null }));
    showMyAgent({ ...reads(), detect });
    await settle();
    expect(text("my-agent-title")).toBe("No agent found on this computer");
    detect.mockClear();
    detect.mockRejectedValue(busy);
    await gap();
    await fire();
    expect(detect).not.toHaveBeenCalled();
    expect(text("my-agent-title")).toBe("No agent found on this computer");
    expect(q("my-agent-failed")).toBeNull();
  });

  it("a state that cannot be read keeps what is shown", async () => {
    showMyAgent();
    await settle();
    expect(text("sharing-switch-line")).toBe(OFF_LINE);
    api.connectorState.mockRejectedValue({ code: "connector_state_failed" });
    await gap();
    await fire();
    expect(text("sharing-switch-line")).toBe(OFF_LINE);
    expect(q("my-agent-failed")).toBeNull();
  });

  it("sharing taken off this computer while shown: the detection runs, and if it is busy the screen stays", async () => {
    api.connectorState.mockResolvedValue(ON);
    const detect = vi.fn(async () => {
      throw busy;
    });
    showMyAgent({ ...reads(), detect });
    await settle();
    expect(text("sharing-switch-line")).toBe(ON_LINE);
    api.connectorState.mockResolvedValue({ state: "not_set_up", setup: null, source: null, notes: [] });
    await fire();
    expect(detect).toHaveBeenCalledTimes(1);
    expect(q("my-agent-failed")).toBeNull();
    expect(q("my-agent")).not.toBeNull();
  });

  it("Turn sharing on pressed while a focus read runs hands over, and the focus read ran no detection", async () => {
    const detect = vi.fn(async () => ({ found: [], existing: null }));
    const { onHandOver } = showMyAgent({ ...reads(), detect });
    await settle();
    detect.mockClear();
    let answer: (v: unknown) => void = () => {};
    api.connectorState.mockImplementation(() => new Promise((r) => (answer = r)));
    await gap(); // the focus read waits
    (q("sharing-switch-on") as HTMLButtonElement | null)?.click();
    await settle();
    expect(onHandOver).toHaveBeenCalledWith("again");
    answer(OFF);
    await settle();
    expect(detect).not.toHaveBeenCalled();
  });

  it("the last event wins and runs no detection", async () => {
    const detect = vi.fn(async () => ({ found: [], existing: null }));
    showMyAgent({ ...reads(), detect });
    await settle();
    detect.mockClear();
    const answers: ((v: unknown) => void)[] = [];
    api.connectorState.mockImplementation(() => new Promise((r) => answers.push(r)));
    await fire();
    await fire();
    for (const a of answers) a(ON);
    await settle();
    api.connectorState.mockImplementation(() => Promise.resolve(OFF));
    await fire();
    await settle();
    expect(text("sharing-switch-line")).toBe(OFF_LINE);
    expect(detect).not.toHaveBeenCalled();
  });
});
