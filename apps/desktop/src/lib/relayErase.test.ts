import { describe, expect, it } from "vitest";
import rust from "../../src-tauri/src/relay_erase.rs?raw";
import {
  erasedOutcome,
  failureOutcome,
  hostText,
  hostsText,
  KEYS_PENDING,
  LIMITS,
  previewLines,
  RELAY_ERASE_PHASE_EVENT,
  previewServers,
  retryText,
} from "./relayErase";
import type { RelayErasePreview, RelayEraseResult } from "./types";

const result: RelayEraseResult = {
  pairs_removed: 2,
  tasks_ended: 1,
  peers_told: 2,
  keys_pending: false,
  relays_erased: ["relay.example"],
};
const preview: RelayErasePreview = {
  pairs: 2,
  open_tasks: 1,
  queued_messages: 3,
  relays: ["relay.example"],
  relay_assumed: false,
  plan_id: "p1",
};

const all = (o: { headline: string; lines: string[]; relays: string[] }) => [o.headline, ...o.lines, ...o.relays].join("\n");

describe("the preview", () => {
  it("says the counts and what stays", () => {
    const t = previewLines(preview).join("\n");
    expect(t).toContain("2 connections with devices and 1 open task.");
    expect(t).toContain("3 messages waiting to be sent from this computer will be dropped.");
    expect(t).toContain("history, saved results and this computer's identity stay on this computer");
  });
  it("says one of each and none", () => {
    const t = previewLines({ ...preview, pairs: 1, open_tasks: 0, queued_messages: 0 }).join("\n");
    expect(t).toContain("1 connection with a device and no open tasks. No messages from this computer are waiting to be sent.");
  });
  it("names the hosts, and says when the server is the default", () => {
    expect(previewServers(preview)).toBe("⁨“relay.example”⁩.");
    expect(previewServers({ ...preview, relay_assumed: true })).toContain("the server Batonly uses by default");
  });
});

describe("the result", () => {
  it("erased: what ended, and what an erase can't reach", () => {
    const o = erasedOutcome(result);
    expect(o.kind).toBe("done");
    expect(o.headline).toBe("Erased on ⁨“relay.example”⁩.");
    const t = all(o);
    expect(t).toContain("2 connections ended and 1 task ended. 2 devices were told.");
    for (const l of LIMITS) expect(t).toContain(l);
    expect(t).toContain("within 7 days");
    expect(t).toContain("about half an hour later");
    expect(t).toContain("keep what they already received");
    expect(t).not.toContain(KEYS_PENDING);
  });
  it("erased with nobody told", () => {
    expect(all(erasedOutcome({ ...result, peers_told: 0, tasks_ended: 0 }))).toContain(
      "no tasks ended. The other devices will find out the next time they connect.",
    );
  });
  it("keys_pending adds its note and what to do", () => {
    const t = all(erasedOutcome({ ...result, keys_pending: true }));
    expect(t).toContain("couldn't be switched off yet");
    expect(t).toContain("delete the keys Batonly made");
  });
});

describe("the errors", () => {
  const code = (c: string, params: Record<string, unknown> = {}) => failureOutcome({ code: c, params });
  it("relay_unreachable, with nothing changed, and after devices were told", () => {
    expect(code("relay_unreachable", { peers_told: 0, purge_sent: false }).headline).toContain("so nothing was changed");
    const after = code("relay_unreachable", { peers_told: 2, purge_sent: true });
    expect(all(after)).toContain("2 devices had already been told that you are leaving");
    expect(all(after)).toContain("may have erased your data");
  });
  it("relay_refused and relay_unreachable never say nothing changed after devices were told or a purge was sent", () => {
    for (const c of ["relay_refused", "relay_unreachable"]) {
      const told = code(c, { peers_told: 2, purge_sent: false });
      expect(all(told)).not.toContain("nothing was changed");
      expect(all(told)).toContain("2 devices had already been told");
      expect(all(told)).toContain("Running it again should finish the job.");
      const sent = code(c, { peers_told: 0, purge_sent: true });
      expect(all(sent)).not.toContain("nothing was changed");
      expect(all(sent)).toContain("may have erased your data");
      expect(all(sent)).toContain("Running it again should finish the job.");
      expect(all(code(c, { peers_told: 0, purge_sent: false }))).toContain("nothing was changed");
    }
    const internal = code("relay_refused", { relay_code: "relay.internal", peers_told: 0, purge_sent: false });
    expect(all(internal)).toContain("may have erased part of your data");
    expect(all(internal)).not.toContain("nothing was changed");
  });
  it("a busy worker is said as nothing ran, not as an unknown failure", () => {
    const o = code("worker_busy");
    expect(all(o)).toContain("nothing was done this time");
    expect(all(o)).not.toContain("couldn't tell");
  });
  it("the sheet never claims how many messages the server holds", () => {
    const t = previewLines({ ...preview, queued_messages: 2 }).join(" ");
    expect(t).not.toMatch(/No messages are waiting|waiting messages are/);
    expect(t).toContain("can't be undone");
  });
  it("erased: only mentions untold devices when some pairs were removed", () => {
    expect(all(erasedOutcome({ ...result, pairs_removed: 0, peers_told: 0 }))).not.toContain("find out");
    expect(all(erasedOutcome({ ...result, pairs_removed: 3, peers_told: 1 }))).toContain(
      "1 device was told; 2 others will find out",
    );
  });
  it("partly_erased with nothing erased says so plainly", () => {
    const o = code("partly_erased", {
      relays_erased: [],
      relays_failed: [{ relay: "a.example", code: "relay_unreachable", purge_sent: false }],
    });
    expect(o.headline).toBe("Nothing was erased on ⁨“a.example”⁩.");
  });
  it("partly_erased with nothing confirmed does not say nothing was erased when a purge was sent", () => {
    const o = code("partly_erased", {
      relays_erased: [],
      relays_failed: [
        { relay: "a.example", code: "relay_unreachable", purge_sent: true },
        { relay: "b.example", code: "relay_unreachable", purge_sent: false },
      ],
    });
    expect(o.headline).toBe("Couldn't confirm the erase on ⁨“a.example”⁩, ⁨“b.example”⁩.");
    expect(o.headline).not.toContain("Nothing was erased");
  });
  it("a mixed partial says it couldn't be confirmed where a purge was sent", () => {
    const o = code("partly_erased", {
      relays_erased: ["a.example"],
      relays_failed: [
        { relay: "b.example", code: "relay_unreachable", purge_sent: false },
        { relay: "c.example", code: "relay_unreachable", purge_sent: true },
      ],
    });
    expect(o.headline).toContain("but couldn't be confirmed on");
    const plain = code("partly_erased", {
      relays_erased: ["a.example"],
      relays_failed: [{ relay: "b.example", code: "relay_unreachable", purge_sent: false }],
    });
    expect(plain.headline).toContain("but not on");
  });
  it("with zero pairs the sheet doesn't talk of pairing those devices again", () => {
    const t = previewLines({ ...preview, pairs: 0 }).join(" ");
    expect(t).toContain("can't be undone");
    expect(t).not.toContain("pair with them again");
  });
  it("the phase event's name is the one the app sends", () => {
    expect(rust).toContain(`PHASE_EVENT: &str = "${RELAY_ERASE_PHASE_EVENT}"`);
  });
  it("relay_refused says when to retry", () => {
    expect(code("relay_refused", { retry_after_ms: 120_000 }).headline).toContain("Try again in about 2 minutes.");
    expect(code("relay_refused", { retry_after_ms: null }).headline).toContain("Try again in a moment.");
    expect(retryText(30_000)).toBe("in about 30 seconds");
    expect(retryText("soon")).toBe("in a moment");
  });
  it("busy, relay_unknown, preview_changed each have their own words", () => {
    const words = ["busy", "relay_unknown", "preview_changed"].map((c) => code(c).headline);
    expect(new Set(words).size).toBe(3);
    expect(words[0]).toContain("busy");
    expect(words[1]).toContain("doesn't know which server");
    expect(words[2]).toContain("changed while you were deciding");
  });
  it("partly_erased: which hosts failed, how many were told, and run again", () => {
    const o = code("partly_erased", {
      pairs_removed: 1,
      tasks_ended: 0,
      peers_told: 3,
      keys_pending: false,
      relays_erased: ["a.example"],
      relays_failed: [
        { relay: "b.example", code: "relay_unreachable", purge_sent: false },
        { relay: "c.example", code: "relay_refused", purge_sent: true },
      ],
    });
    expect(o.kind).toBe("partial");
    expect(o.headline).toContain("a.example");
    expect(o.headline).toContain("b.example");
    expect(all(o)).toContain("3 devices were already told");
    expect(all(o)).toContain("Running it again should finish the rest.");
    expect(o.relays).toEqual([
      "⁨“a.example”⁩: erased",
      "⁨“b.example”⁩: not erased",
      "⁨“c.example”⁩: not erased (it may have erased; run it again to be sure)",
    ]);
  });
  it("the dialog's refusals are said, and a plain no is not an error", () => {
    expect(code("not_confirmed").kind).toBe("none");
    expect(code("dialog_open").headline).toContain("Another confirmation is open");
    expect(code("confirm_too_fast").kind).toBe("failed");
  });
  it("anything else, even with text attached, is the app's own words", () => {
    const o = failureOutcome({ code: "relay.weird", params: { message: "RAW RELAY TEXT" } });
    expect(all(o)).not.toContain("RAW");
    expect(all(failureOutcome(new Error("RAW RELAY TEXT")))).not.toContain("RAW");
    expect(all(failureOutcome("RAW RELAY TEXT"))).not.toContain("RAW");
  });
  it("relay_refused shows none of the relay's own code or text", () => {
    const o = code("relay_refused", { relay_code: "RAW_CODE relay.rate_limited", retry_after_ms: 1000, message: "RAW" });
    expect(all(o)).not.toContain("RAW");
  });
});

describe("text from outside", () => {
  it("a host can't close its quotes or turn the sentence around", () => {
    const t = hostText(`evil”.example${String.fromCharCode(0x202e)}`);
    expect(t).not.toContain(String.fromCharCode(0x202e));
    expect(t.startsWith("⁨“")).toBe(true);
    expect(t.endsWith("”⁩")).toBe(true);
    expect(t.slice(2, -2)).not.toMatch(/[“”"]/);
  });
  it("a host with nothing to show is an unnamed server", () => {
    expect(hostText("")).toContain("an unnamed server");
    expect(hostText(42)).toContain("an unnamed server");
  });
  it("many hosts are cut", () => {
    expect(hostsText(["a", "b", "c", "d", "e", "f", "g"])).toContain("2 more");
    expect(hostsText([])).toBe("the server");
  });
});
