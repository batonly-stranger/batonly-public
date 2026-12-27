// @vitest-environment happy-dom
//
// Settings → Your data → Erase my data on the server, through the real
// components with the Rust side (lib/api) replaced.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { RelayErasePreview, RelayEraseResult } from "../lib/types";

vi.mock("../lib/api", () => ({
  api: {
    relayErasePreview: vi.fn(),
    relayErase: vi.fn(),
    onRelayErasePhase: vi.fn(),
    keyLimits: vi.fn(),
    autoPay: vi.fn(async () => null),
    backgroundSettings: vi.fn(),
    onBackgroundNote: vi.fn(),
    setKeepRunning: vi.fn(),
    openBetaTerms: vi.fn(),
  },
}));

import { api } from "../lib/api";
import RelayEraseSheet from "./RelayEraseSheet.svelte";
import SettingsDialog from "./SettingsDialog.svelte";

const mocked = vi.mocked(api);

// A right-to-left override, built here so the source holds none.
const RLO = String.fromCharCode(0x202e);
const preview: RelayErasePreview = {
  pairs: 2,
  open_tasks: 1,
  queued_messages: 0,
  relays: ["relay.example"],
  relay_assumed: false,
  plan_id: "plan-1",
};
const result: RelayEraseResult = {
  pairs_removed: 2,
  tasks_ended: 1,
  peers_told: 1,
  keys_pending: false,
  relays_erased: ["relay.example"],
};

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
  for (let i = 0; i < 5; i++) {
    await Promise.resolve();
    await new Promise((r) => setTimeout(r, 0));
    flushSync();
  }
}

const clean = (s: string | null | undefined) => s?.replace(/\s+/g, " ").trim() ?? "";
const q = (sel: string) => document.body.querySelector<HTMLElement>(sel);
const outcome = () => clean(q('[data-testid="relay-erase-outcome"]')?.textContent);
const press = (sel: string) => {
  q(sel)!.click();
  flushSync();
};

let mounted: Record<string, unknown>[] = [];
async function open() {
  const onClose = vi.fn();
  mounted.push(mount(RelayEraseSheet, { target: document.body, props: { onClose } }));
  flushSync();
  await settle();
  return { onClose };
}

beforeEach(() => {
  polyfillDialog();
  vi.clearAllMocks();
  mocked.relayErasePreview.mockResolvedValue(preview);
  mocked.onRelayErasePhase.mockResolvedValue(() => {});
});
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  flushSync();
  document.body.innerHTML = "";
});

describe("Erase my data on the server", () => {
  it("shows the title, the counts and the hosts, and nothing is erased by looking", async () => {
    await open();
    expect(clean(q("#relay-erase-title")?.textContent)).toBe("Erase my data on the server");
    const t = clean(q('[data-testid="relay-erase-preview"]')?.textContent);
    expect(t).toContain("2 connections with devices and 1 open task.");
    expect(t).toContain("“relay.example”");
    expect(mocked.relayErase).not.toHaveBeenCalled();
  });

  it("passes only the plan it showed, and nothing about confirming", async () => {
    mocked.relayErase.mockResolvedValue(result);
    await open();
    press('[data-testid="relay-erase-button"]');
    await settle();
    expect(mocked.relayErase).toHaveBeenCalledTimes(1);
    expect(mocked.relayErase.mock.calls[0]).toEqual(["plan-1"]);
    expect(outcome()).toContain("Erased on");
    expect(outcome()).toContain("within 7 days");
    expect(outcome()).toContain("about half an hour later");
    expect(outcome()).toContain("keep what they already received");
    expect(q('[data-testid="relay-erase-button"]')).toBeNull();
  });

  it("keys_pending shows its note", async () => {
    mocked.relayErase.mockResolvedValue({ ...result, keys_pending: true });
    await open();
    press('[data-testid="relay-erase-button"]');
    await settle();
    expect(outcome()).toContain("couldn't be switched off yet");
  });

  const failures: [string, Record<string, unknown>, string][] = [
    ["relay_unreachable", { peers_told: 0, purge_sent: false }, "Couldn't reach Batonly's server, so nothing was changed"],
    ["relay_refused", { relay_code: "relay.rate_limited", retry_after_ms: 90_000 }, "Try again in about 2 minutes"],
    ["busy", {}, "Batonly is busy"],
    ["relay_unknown", {}, "doesn't know which server"],
    ["preview_changed", {}, "changed while you were deciding"],
    ["internal", { message: "RAW" }, "Something went wrong inside Batonly"],
    ["dialog_open", {}, "Another confirmation is open"],
  ];
  for (const [code, params, words] of failures) {
    it(`${code} shows its own message and no raw text, then looks again`, async () => {
      mocked.relayErase.mockRejectedValue({ code, params });
      await open();
      press('[data-testid="relay-erase-button"]');
      await settle();
      expect(outcome()).toContain(words);
      expect(document.body.textContent).not.toContain("RAW");
      expect(document.body.textContent).not.toContain("rate_limited");
      expect(mocked.relayErasePreview).toHaveBeenCalledTimes(2);
    });
  }

  it("partly_erased names the hosts, who was told, and to run it again", async () => {
    mocked.relayErase.mockRejectedValue({
      code: "partly_erased",
      params: {
        pairs_removed: 1,
        tasks_ended: 0,
        peers_told: 2,
        keys_pending: false,
        relays_erased: ["a.example"],
        relays_failed: [{ relay: "b.example", code: "relay_unreachable RAW", purge_sent: false }],
      },
    });
    await open();
    press('[data-testid="relay-erase-button"]');
    await settle();
    expect(outcome()).toContain("Only partly erased");
    expect(outcome()).toContain("2 devices were already told");
    expect(outcome()).toContain("Running it again should finish the rest.");
    expect(clean(q('[data-testid="relay-erase-relays"]')?.textContent)).toContain("“b.example”\u2069: not erased");
    expect(document.body.textContent).not.toContain("RAW");
    expect(clean(q('[data-testid="relay-erase-button"]')?.textContent)).toBe("Erase again…");
  });

  it("a failed re-look keeps the erase outcome, shows its own error, and a good Try again clears it", async () => {
    mocked.relayErase.mockRejectedValue({
      code: "partly_erased",
      params: {
        pairs_removed: 1,
        peers_told: 1,
        relays_erased: ["a.example"],
        relays_failed: [{ relay: "b.example", code: "x", purge_sent: false }],
      },
    });
    await open();
    mocked.relayErasePreview.mockRejectedValueOnce({ code: "relay_unknown", params: {} });
    press('[data-testid="relay-erase-button"]');
    await settle();
    expect(outcome()).toContain("Only partly erased");
    expect(clean(q('[data-testid="relay-erase-relays"]')?.textContent)).toContain("“b.example”");
    expect(clean(q('[data-testid="relay-erase-look-error"]')?.textContent)).toContain("doesn't know which server");
    press('[data-testid="relay-erase-look"]');
    await settle();
    expect(q('[data-testid="relay-erase-look-error"]')).toBeNull();
    expect(outcome()).toContain("Only partly erased");
  });

  it("the button says Erasing once the yes is in, and waits for your answer only before", async () => {
    let phase: (p: "asking" | "erasing") => void = () => {};
    mocked.onRelayErasePhase.mockImplementation((h) => {
      phase = h;
      return Promise.resolve(() => {});
    });
    mocked.relayErase.mockReturnValue(new Promise(() => {}));
    await open();
    press('[data-testid="relay-erase-button"]');
    flushSync();
    const label = () => clean(q('[data-testid="relay-erase-button"]')?.textContent);
    phase("asking");
    flushSync();
    expect(label()).toBe("Waiting for your answer…");
    phase("erasing");
    flushSync();
    expect(label()).toBe("Erasing…");
  });

  it("two relays on one host list without a duplicate-key failure", async () => {
    mocked.relayErase.mockRejectedValue({
      code: "partly_erased",
      params: {
        relays_erased: [],
        relays_failed: [
          { relay: "same.example", code: "x", purge_sent: false },
          { relay: "same.example", code: "x", purge_sent: false },
        ],
      },
    });
    await open();
    press('[data-testid="relay-erase-button"]');
    await settle();
    expect(document.body.querySelectorAll('[data-testid="relay-erase-relays"] li').length).toBe(2);
  });

  it("a failed first look is cleared by a good Try again, and a second failure shows once", async () => {
    mocked.relayErasePreview.mockRejectedValueOnce({ code: "relay_unknown", params: {} });
    await open();
    expect(outcome()).toContain("doesn't know which server");
    mocked.relayErasePreview.mockRejectedValueOnce({ code: "relay_unknown", params: {} });
    press('[data-testid="relay-erase-look"]');
    await settle();
    expect(document.body.querySelectorAll('[data-testid="relay-erase-outcome"]').length).toBe(1);
    expect(q('[data-testid="relay-erase-look-error"]')).toBeNull();
    press('[data-testid="relay-erase-look"]');
    await settle();
    expect(q('[data-testid="relay-erase-outcome"]')).toBeNull();
    expect(q('[data-testid="relay-erase-button"]')).not.toBeNull();
  });

  it("a no after a partial erase keeps the partial result on screen", async () => {
    mocked.relayErase.mockRejectedValueOnce({
      code: "partly_erased",
      params: {
        relays_erased: ["a.example"],
        relays_failed: [{ relay: "b.example", code: "x", purge_sent: false }],
      },
    });
    await open();
    press('[data-testid="relay-erase-button"]');
    await settle();
    expect(outcome()).toContain("Only partly erased");
    mocked.relayErase.mockRejectedValueOnce({ code: "not_confirmed", params: {} });
    press('[data-testid="relay-erase-button"]');
    await settle();
    expect(outcome()).toContain("Only partly erased");
    expect(outcome()).not.toContain("Not confirmed");
    expect(clean(q('[data-testid="relay-erase-relays"]')?.textContent)).toContain("“b.example”");
  });

  for (const code of [
    "confirm_timed_out",
    "confirm_too_fast",
    "dialog_open",
    "confirm_wait",
    "worker_busy",
    "preview_changed",
    "busy",
    "relay_unknown",
  ]) {
    it(`${code} after a partial erase keeps the partial result and says what this press did`, async () => {
      mocked.relayErase.mockRejectedValueOnce({
        code: "partly_erased",
        params: {
          relays_erased: ["a.example"],
          relays_failed: [{ relay: "b.example", code: "x", purge_sent: false }],
        },
      });
      await open();
      press('[data-testid="relay-erase-button"]');
      await settle();
      expect(outcome()).toContain("Only partly erased");
      mocked.relayErase.mockRejectedValueOnce({ code, params: {} });
      press('[data-testid="relay-erase-button"]');
      await settle();
      expect(q('[data-testid="relay-erase-outcome"]')?.getAttribute("data-kind")).toBe("partial");
      expect(outcome()).toContain("Only partly erased");
      expect(clean(q('[data-testid="relay-erase-relays"]')?.textContent)).toContain("“b.example”");
      expect(clean(q('[data-testid="relay-erase-attempt"]')?.textContent).length).toBeGreaterThan(10);
    });
  }

  const partial = {
    code: "partly_erased",
    params: {
      relays_erased: ["a.example"],
      relays_failed: [{ relay: "b.example", code: "x", purge_sent: false }],
    },
  };

  async function afterPartial(second: unknown) {
    mocked.relayErase.mockRejectedValueOnce(partial);
    await open();
    press('[data-testid="relay-erase-button"]');
    await settle();
    expect(outcome()).toContain("Only partly erased");
    if (second === "ok") {
      mocked.relayErase.mockResolvedValueOnce({
        pairs_removed: 1,
        tasks_ended: 0,
        peers_told: 1,
        keys_pending: false,
        relays_erased: ["b.example"],
      });
    } else mocked.relayErase.mockRejectedValueOnce(second);
    press('[data-testid="relay-erase-button"]');
    await settle();
  }

  const noNewProgress: [string, unknown][] = [
    ["a single relay that is still unreachable", { code: "relay_unreachable", params: { peers_told: 0, purge_sent: false } }],
    ["a relay that still refuses, with no progress", { code: "relay_refused", params: { relay_code: "relay.rate_limited", retry_after_ms: 1000 } }],
  ];
  for (const [name, err] of noNewProgress) {
    it(`${name} after a partial erase keeps the partial summary and says what this press did`, async () => {
      await afterPartial(err);
      expect(q('[data-testid="relay-erase-outcome"]')?.getAttribute("data-kind")).toBe("partial");
      expect(outcome()).toContain("Only partly erased");
      expect(clean(q('[data-testid="relay-erase-relays"]')?.textContent)).toContain("“b.example”");
      expect(clean(q('[data-testid="relay-erase-attempt"]')?.textContent)).toContain("This time: ");
    });
  }

  it("internal after a partial erase replaces it with couldn't tell (conservative)", async () => {
    await afterPartial({ code: "internal", params: {} });
    expect(q('[data-testid="relay-erase-outcome"]')?.getAttribute("data-kind")).toBe("failed");
    expect(outcome()).toContain("couldn't tell");
    expect(q('[data-testid="relay-erase-attempt"]')).toBeNull();
  });

  it("a failure that got further after a partial erase replaces it", async () => {
    await afterPartial({ code: "relay_unreachable", params: { peers_told: 2, purge_sent: true } });
    expect(q('[data-testid="relay-erase-outcome"]')?.getAttribute("data-kind")).toBe("failed");
    expect(outcome()).toContain("2 devices had already been told");
    expect(q('[data-testid="relay-erase-attempt"]')).toBeNull();
    expect(clean(q('[data-testid="relay-erase-relays"]')?.textContent)).toContain("a.example");
  });

  // A partial result with the AI-key warning on screen: a later press that
  // replaces it must not drop the warning (or the server already erased).
  const partialKeys = {
    code: "partly_erased",
    params: {
      relays_erased: ["a.example"],
      relays_failed: [{ relay: "b.example", code: "x", purge_sent: false }],
      keys_pending: true,
      peers_told: 2,
    },
  };
  const replacing: [string, unknown][] = [
    ["a single relay unreachable after a purge was sent", { code: "relay_unreachable", params: { peers_told: 0, purge_sent: true } }],
    ["a single relay unreachable after devices were told", { code: "relay_unreachable", params: { peers_told: 1, purge_sent: false } }],
    ["a relay refusing with its own fault", { code: "relay_refused", params: { relay_code: "relay.internal", retry_after_ms: 1000 } }],
    ["a relay refusing after a purge was sent", { code: "relay_refused", params: { relay_code: "relay.rate_limited", purge_sent: true } }],
    ["a second partly_erased that erased nothing", { code: "partly_erased", params: { relays_erased: [], relays_failed: [{ relay: "b.example", code: "x", purge_sent: true }], keys_pending: false } }],
    ["internal", { code: "internal", params: {} }],
    ["an unknown code", { code: "something_new", params: {} }],
  ];
  for (const [name, err] of replacing) {
    it(`the AI-key warning and the erased server stay when ${name} replaces a partial result`, async () => {
      mocked.relayErase.mockRejectedValueOnce(partialKeys);
      await open();
      press('[data-testid="relay-erase-button"]');
      await settle();
      expect(outcome()).toContain("OpenRouter keys page");
      mocked.relayErase.mockRejectedValueOnce(err);
      press('[data-testid="relay-erase-button"]');
      await settle();
      expect(outcome()).toContain("OpenRouter keys page");
      expect(clean(q('[data-testid="relay-erase-relays"]')?.textContent)).toContain("a.example");
      expect(outcome()).not.toContain("Nothing was erased");
    });
  }

  it("a second partial erase that erased something recomputes the warning", async () => {
    mocked.relayErase.mockRejectedValueOnce(partialKeys);
    await open();
    press('[data-testid="relay-erase-button"]');
    await settle();
    mocked.relayErase.mockRejectedValueOnce({
      code: "partly_erased",
      params: { relays_erased: ["b.example"], relays_failed: [{ relay: "c.example", code: "x", purge_sent: false }], keys_pending: false },
    });
    press('[data-testid="relay-erase-button"]');
    await settle();
    expect(outcome()).not.toContain("OpenRouter keys page");
  });

  it("devices told earlier stay counted when a later failure told none", async () => {
    mocked.relayErase.mockRejectedValueOnce({ code: "relay_unreachable", params: { peers_told: 2, purge_sent: true } });
    await open();
    press('[data-testid="relay-erase-button"]');
    await settle();
    mocked.relayErase.mockRejectedValueOnce({ code: "relay_unreachable", params: { peers_told: 0, purge_sent: true } });
    press('[data-testid="relay-erase-button"]');
    await settle();
    expect(outcome()).toContain("2 devices had already been told");
    expect(outcome()).not.toContain("No devices had been told yet");
  });

  it("a second partly_erased replaces the first", async () => {
    await afterPartial({
      code: "partly_erased",
      params: {
        relays_erased: [],
        relays_failed: [{ relay: "c.example", code: "x", purge_sent: true }],
      },
    });
    expect(outcome()).toContain("Couldn't confirm the erase on");
    expect(clean(q('[data-testid="relay-erase-relays"]')?.textContent)).toContain("“c.example”");
    expect(clean(q('[data-testid="relay-erase-relays"]')?.textContent)).not.toContain("b.example");
    // The server erased earlier stays listed.
    expect(clean(q('[data-testid="relay-erase-relays"]')?.textContent)).toContain("a.example");
    expect(q('[data-testid="relay-erase-attempt"]')).toBeNull();
  });

  it("a success after a partial erase replaces it", async () => {
    await afterPartial("ok");
    expect(q('[data-testid="relay-erase-outcome"]')?.getAttribute("data-kind")).toBe("done");
    expect(q('[data-testid="relay-erase-attempt"]')).toBeNull();
  });

  it("a failure that got part-way stays when the next press ends in a timeout", async () => {
    mocked.relayErase.mockRejectedValueOnce({
      code: "relay_unreachable",
      params: { peers_told: 2, purge_sent: true },
    });
    await open();
    press('[data-testid="relay-erase-button"]');
    await settle();
    expect(outcome()).toContain("2 devices had already been told");
    mocked.relayErase.mockRejectedValueOnce({ code: "confirm_timed_out", params: {} });
    press('[data-testid="relay-erase-button"]');
    await settle();
    expect(outcome()).toContain("2 devices had already been told");
    expect(q('[data-testid="relay-erase-attempt"]')).not.toBeNull();
  });

  it("Try again clears the note about the last press", async () => {
    mocked.relayErase.mockRejectedValueOnce(partial);
    await open();
    press('[data-testid="relay-erase-button"]');
    await settle();
    mocked.relayErase.mockRejectedValueOnce({ code: "confirm_timed_out", params: {} });
    mocked.relayErasePreview.mockRejectedValueOnce({ code: "internal", params: {} });
    press('[data-testid="relay-erase-button"]');
    await settle();
    expect(q('[data-testid="relay-erase-attempt"]')).not.toBeNull();
    press('[data-testid="relay-erase-look"]');
    await settle();
    expect(q('[data-testid="relay-erase-attempt"]')).toBeNull();
    expect(outcome()).toContain("Only partly erased");
  });

  it("a plain no in the system dialog says so quietly and looks nothing up", async () => {
    mocked.relayErase.mockRejectedValue({ code: "not_confirmed", params: {} });
    await open();
    press('[data-testid="relay-erase-button"]');
    await settle();
    expect(outcome()).toBe("Not confirmed, so nothing was changed.");
    expect(q('[data-testid="relay-erase-outcome"]')?.getAttribute("data-kind")).toBe("none");
    expect(q('[data-testid="relay-erase-button"]')).not.toBeNull();
  });

  it("a text from the relay or a device is shown quoted, plain and never raw markup", async () => {
    mocked.relayErasePreview.mockResolvedValue({ ...preview, relays: [`<b>x</b>”.example${RLO}`] });
    await open();
    const s = q('[data-testid="relay-erase-servers"]')!;
    expect(s.querySelector("b")).toBeNull();
    expect(s.textContent).not.toContain(RLO);
  });

  it("a preview that can't be read says so, in the app's words, and can be asked again", async () => {
    mocked.relayErasePreview.mockRejectedValueOnce({ code: "relay_unknown", params: {} });
    await open();
    expect(outcome()).toContain("doesn't know which server");
    expect(q('[data-testid="relay-erase-button"]')).toBeNull();
    press('[data-testid="relay-erase-look"]');
    await settle();
    expect(q('[data-testid="relay-erase-button"]')).not.toBeNull();
  });
});

describe("Settings", () => {
  it("has an Erase my data on the server action under Your data", async () => {
    mocked.backgroundSettings.mockResolvedValue({ keep_running: false } as never);
    mocked.keyLimits.mockRejectedValue(new Error("x"));
    mocked.onBackgroundNote.mockResolvedValue(() => {});
    const onEraseRelay = vi.fn();
    mounted.push(
      mount(SettingsDialog, {
        target: document.body,
        props: { onClose: vi.fn(), onEraseRelay, onFeedback: vi.fn(), onRotation: vi.fn() },
      }),
    );
    flushSync();
    await settle();
    expect(document.body.textContent).toContain("Your data");
    press('[data-testid="erase-relay-open"]');
    expect(onEraseRelay).toHaveBeenCalledTimes(1);
  });
});
