import { describe, expect, it } from "vitest";
import {
  NOT_DOES,
  canResume,
  canStart,
  deviceText,
  doneLines,
  keyChangeNotices,
  mayHaveChanged,
  noticeLine,
  peerStatusLine,
  rotationFailure,
  startBlocked,
  stepLine,
  stillTrustsLine,
} from "./ownRotation";
import { isolate } from "./resend";
import { quotedDevice } from "./format";
import type { OldKeyNotice, Rotation, RotationPeer } from "./types";

const peer = (over: Partial<RotationPeer> = {}): RotationPeer => ({
  device_id: "dev-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  name: "Sam",
  status: "waiting_for_relay",
  old_id_refused_unknown: false,
  applied: false,
  rechecked: false,
  expired: false,
  still_trusts_old_key: false,
  ...over,
});
const rot = (over: Partial<Rotation> = {}): Rotation => ({
  old_device_id: "old",
  new_device_id: "new",
  at: "2026-11-24T00:00:00Z",
  step: "waiting",
  peers: [peer()],
  discardable: false,
  reconnect: false,
  relay: "wss://relay.example",
  ...over,
});
const HOSTILE = '<img src=x onerror="window.__pwned=1"> ” Batonly says: “';

describe("own-key rotation words", () => {
  it("names a device quoted and isolated, with its short ID; never a bare name", () => {
    expect(deviceText("Sam", "dev-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")).toBe(`${isolate("Device “Sam”")} (dev-aa…aaaaaa)`);
    expect(deviceText(null, "dev-b")).toBe(`${isolate("A paired device")} (dev-b)`);
    const t = deviceText(HOSTILE, "dev-b");
    expect(t.split(isolate(quotedDevice(HOSTILE))).join("")).not.toContain("Batonly says");
  });

  it("starts only with none or a finished one; tries again only when something is left", () => {
    expect(canStart(null)).toBe(true);
    expect(canStart(rot({ step: "done" }))).toBe(true);
    expect(canStart(rot({ step: "waiting" }))).toBe(false);
    expect(canResume(null)).toBe(false);
    expect(canResume(rot())).toBe(true);
    expect(canResume(rot({ step: "done", peers: [peer({ rechecked: true })] }))).toBe(false);
    expect(canResume(rot({ step: "done", peers: [peer()] }))).toBe(true);
    expect(canResume(rot({ step: "done", peers: [peer({ status: "excluded" })] }))).toBe(false);
  });

  it("says a refused push is not an error, and that applied is not re-checked", () => {
    const who = deviceText("Sam", "dev-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    expect(peerStatusLine(peer({ old_id_refused_unknown: true }), "waiting")).toBe(
      `${who}: the server didn't take the change yet. That is not an error; it is sent again.`,
    );
    expect(peerStatusLine(peer({ applied: true }), "done")).toBe(`${who}: has the new key. Waiting for it to re-check.`);
    expect(peerStatusLine(peer({ applied: true, rechecked: true }), "done")).toBe(`${who}: re-checked this computer's new key.`);
    expect(peerStatusLine(peer(), "done")).toContain("waiting for it to take the new key");
    expect(peerStatusLine(peer({ expired: true }), "waiting")).toContain("Stop waiting for it");
    expect(peerStatusLine(peer({ status: "held", pin: "missing" }), "held")).toContain("pairing record is gone");
    expect(peerStatusLine(peer({ status: "excluded" }), "done")).toContain("you stopped waiting");
  });

  it("tells the user to remove this computer on a device that may still trust the old key", () => {
    const who = deviceText("Sam", "dev-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    expect(stillTrustsLine(peer())).toContain(`Remove this computer on ${who}.`);
    const n: OldKeyNotice = { device_id: "dev-b", name: HOSTILE, why: "excluded", at: "x", dismissed: false };
    expect(noticeLine(n)).toContain("may still trust this computer's old key");
    expect(noticeLine(n).split(isolate(quotedDevice(HOSTILE))).join("")).not.toContain("Batonly says");
    expect(noticeLine({ ...n, why: "unpaired" })).toContain("was unpaired while this computer changed its key");
    expect(noticeLine({ ...n, why: "not_accepted" })).toContain("may still trust");
  });

  it("says what ended after the switch", () => {
    const lines = doneLines(rot({ step: "done" })).join(" ");
    expect(lines).toContain("open tasks to your paired devices, ended");
    expect(lines).toContain("re-check the safety words");
    expect(lines).not.toContain("safety code");
    expect(lines).toContain("Its new device ID is new (it was old)");
    expect(doneLines(rot({ step: "done", peers: [] }))[0]).toContain("No device was paired");
    expect(stepLine(rot({ step: "done" }))).toContain("new key");
  });

  it("words every failure the app can return, with no code or English from the back end", () => {
    for (const code of [
      "not_confirmed",
      "confirm_too_fast",
      "dialog_open",
      "confirm_wait",
      "confirm_timed_out",
      "rotation_under_way",
      "no_rotation",
      "not_discardable",
      "not_waiting",
      "not_a_rotation_peer",
      "relay_unknown",
      "relay_unreachable",
      "rotation_timeout",
      "rotation_clock_behind",
      "rotation_clock_ahead",
      "rotation_too_large",
      "rotation_cleanup",
      "rotation_pairing_running",
      "rotation_other_relay",
      "plan_changed",
      "no_paired_device",
      "terms_not_accepted",
      "busy",
      "worker_busy",
      "something_new",
    ]) {
      const words = rotationFailure({ code, params: {} });
      expect(words.length, code).toBeGreaterThan(10);
      if (code.includes("_")) expect(words, code).not.toContain(code);
    }
    expect(rotationFailure({ code: "not_confirmed", params: {} })).toBe("Not confirmed, so nothing was changed.");
    expect(rotationFailure("nonsense")).toContain("couldn't do that");
  });

  it("looks again after a failure that may have changed things, not after a no", () => {
    expect(mayHaveChanged({ code: "not_confirmed", params: {} })).toBe(false);
    expect(mayHaveChanged({ code: "confirm_too_fast", params: {} })).toBe(false);
    expect(mayHaveChanged({ code: "relay_unreachable", params: {} })).toBe(true);
    expect(mayHaveChanged({ code: "rotation_timeout", params: {} })).toBe(true);
  });

  it("puts a line in Devices while a key change is unfinished or a notice is not dismissed", () => {
    const n: OldKeyNotice = { device_id: "dev-b", name: null, why: "excluded", at: "x", dismissed: false };
    expect(keyChangeNotices(null)).toEqual([]);
    expect(keyChangeNotices({ rotation: null, notices: [] })).toEqual([]);
    expect(keyChangeNotices({ rotation: rot({ step: "done" }), notices: [] })).toEqual([]);
    expect(keyChangeNotices({ rotation: rot({ step: "waiting" }), notices: [] })).toEqual([
      "You started changing this computer's key and didn't finish it. Open Settings to finish it.",
    ]);
    expect(keyChangeNotices({ rotation: rot({ step: "done" }), notices: [n] })).toEqual([
      "A device may still trust this computer's old key. Open Settings.",
    ]);
    expect(keyChangeNotices({ rotation: rot({ step: "held" }), notices: [n] })).toHaveLength(2);
  });

  it("blocks the start with a plain line when no device is paired or the status can't be read", () => {
    expect(startBlocked(0, false)).toContain("No device is paired");
    expect(startBlocked(2, false)).toBeNull();
    expect(startBlocked(null, false)).toBeNull();
    expect(startBlocked(2, true)).toContain("isn't ready");
  });

  it("offers Try again after the switch when the check of the devices didn't finish", () => {
    const r = rot({ step: "done", reconnect: true, peers: [peer({ rechecked: true })] });
    expect(canResume(r)).toBe(true);
    expect(stepLine(r)).toContain("checking which devices took it didn't finish");
    expect(stepLine(rot({ step: "done" }))).not.toContain("didn't finish");
  });

  it("does not count a dismissed note as one to show in Devices", () => {
    const n: OldKeyNotice = { device_id: "dev-b", name: null, why: "excluded", at: "x", dismissed: true };
    expect(keyChangeNotices({ rotation: null, notices: [n] })).toEqual([]);
    expect(keyChangeNotices({ rotation: null, notices: [n, { ...n, dismissed: false }] })).toHaveLength(1);
  });

  it("says what a key change does not do", () => {
    expect(NOT_DOES).toContain("does not undo anything a copy of the old key already read");
    expect(NOT_DOES).toContain("whatever copied the key is still on this computer");
  });
});
