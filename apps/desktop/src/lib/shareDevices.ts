/**
 * The "Sharing" screen's list (G23S2-S1): the devices paired with this computer as a sharer, whether each one has
 * access, and the way to remove one. Reads `connector_peers` and `connector_grants`; removing is `connector_unpair`,
 * which asks its own system question in Rust and sends the connector's pin, never the page's.
 */
import { api } from "./api";
import { personName } from "./personName";
import { AGAIN_WORDS, foldSpaces, tidyMarks } from "./shareFlow";

export type DeviceAccess = "on" | "ending" | "none" | "unknown";

export interface DeviceRow {
  /** The connector's id for the device: sent back to remove it, never shown. */
  id: string;
  /**
   * A person (C49 part 4b): the name through `personName` (the typed name, else the kind, else "A friend"), never the
   * device's own; the row opens the person's page. One of this person's own devices: the device's own name.
   */
  name: string;
  /** One of this person's own devices (they appear in the same list). */
  own: boolean;
  /** "Paired 8 Dec 2026", or "" when the date can't be read: tells two devices with one name apart. */
  paired: string;
  access: DeviceAccess;
  /** A grant for a device the peer list does not show: its access can be ended, it can't be unpaired from here. */
  unlisted?: boolean;
}

// Letters from other scripts that draw like the ones in the mark's words. Not every look-alike there is: the mark
// itself is its own element, and the spoken name says each row's standing before the name.
const LOOKALIKE: Record<string, string> = {
  "\u0430": "a", "\u03b1": "a", "\u0440": "p", "\u03c1": "p", "\u0445": "x", "\u043a": "k", "\u03ba": "k", "\u0455": "s", "\u0458": "j",
  "\u0443": "y", "\u03b3": "y", "\u043e": "o", "\u03bf": "o", "\u0585": "o", "\u03c5": "u", "\u057d": "u", "\u0433": "r",
  "\u051d": "w", "\u03c9": "w", "\u0578": "n", "\u0501": "d", "\u0435": "e", "\u0475": "v", "\u03bd": "v", "\u0456": "i",
  "\u03b9": "i", "\u0441": "c", "\u03f2": "c", "\u0131": "i", "0": "o", "1": "i", "3": "e", l: "i",
};
// Greek capitals that draw as a different Latin letter than their small forms do.
const CAPITALS: Record<string, string> = { "\u03a5": "y", "\u039d": "n", "\u0395": "e" };
function fold(text: string): string {
  const lower = Array.from(text, (c) => CAPITALS[c] ?? c).join("").toLowerCase();
  return Array.from(lower, (c) => LOOKALIKE[c] ?? c).join("");
}
/** What decides that two names read alike. Only compared, never drawn: a false match costs one extra number. */
function alikeKey(name: string): string {
  return fold(name.normalize("NFKC")).normalize("NFC");
}
/** Whether a name reads like the words of the own-device mark. */
export function looksLikeOwnMark(name: string): boolean {
  // Both sides are folded, so a small L standing for an i is caught too.
  return fold(name.normalize("NFKD")).replace(/[^\p{L}]/gu, "").includes(fold("yourowndevice"));
}

/** A device's own name as shown: plain text of reasonable length, or a neutral word. */
export function deviceName(name: unknown): string {
  const t = typeof name === "string" ? tidyMarks(foldSpaces(name).replace(/[^\p{L}\p{M}\p{N} .,'()_-]/gu, "")).trim() : "";
  return t === "" ? AGAIN_WORDS.noName : Array.from(t).length > 40 ? `${Array.from(t).slice(0, 37).join("")}...` : t;
}

function rowsOf(v: unknown, key: string): Record<string, unknown>[] {
  const list = typeof v === "object" && v !== null ? (v as Record<string, unknown>)[key] : null;
  return Array.isArray(list) ? list.filter((r): r is Record<string, unknown> => typeof r === "object" && r !== null) : [];
}

function num(v: unknown): number {
  return typeof v === "number" && Number.isFinite(v) ? v : 0;
}

/** "Paired 8 Dec 2026" from the row's RFC 3339 `paired_at`, or "" when it can't be read. */
export function pairedLine(at: unknown, withTime = false): string {
  if (typeof at !== "string") return "";
  const t = Date.parse(at);
  if (Number.isNaN(t)) return "";
  const time = withTime ? `, ${new Date(t).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}` : "";
  return `Paired ${new Date(t).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" })}${time}`;
}

export interface DevicesRead {
  rows: DeviceRow[];
  /** The connector says it left rows out (unreadable files, past the limit) or a row had no usable id: the list is not all of them. */
  incomplete: boolean;
  /** The grants answered and none were left out: "No access" can be said. */
  accessKnown: boolean;
}

/**
 * The rows the screen shows. A grant that can't be read, a list that failed or was cut is "unknown", never "none"; a
 * peer list with unreadable or omitted rows is `incomplete`, never "no devices".
 */
export function readDevices(peers: unknown, grants: unknown | null): DevicesRead {
  const listOf = (v: unknown, key: string): unknown[] | null => {
    const list = typeof v === "object" && v !== null ? (v as Record<string, unknown>)[key] : null;
    return Array.isArray(list) ? list : null;
  };
  // An answer without its list is not an empty one: the peers read failed, the grants are unknown.
  const peerList = listOf(peers, "peers");
  if (peerList === null) throw { code: "bad_answer" };
  const grantList = listOf(grants, "grants");
  const grantsCut =
    grantList !== null &&
    (num((grants as { omitted?: { grants?: unknown } }).omitted?.grants) > 0 || rowsOf(grants, "grants").filter((g) => typeof g.peer === "string" && g.peer !== "").length < grantList.length);
  const accessKnown = grantList !== null && !grantsCut;
  const byPeer = new Map<string, DeviceAccess>();
  if (grantList !== null) {
    for (const g of rowsOf(grants, "grants")) {
      const id = typeof g.peer === "string" ? g.peer : "";
      if (id === "") continue;
      if (g.grant === null || g.grant === undefined) {
        byPeer.set(id, "unknown");
        continue;
      }
      const states = (Array.isArray(g.agents) ? g.agents : []).map((a) => (typeof a === "object" && a !== null ? (a as { holder_state?: unknown }).holder_state : undefined));
      // A grant being revoked, or past its time and still held, may have a task running: not "No access" yet.
      // "No access" only when every agent is released; anything else is not known.
      byPeer.set(
        id,
        states.includes("active") ? "on" : states.includes("revoking") || states.includes("active_expired") ? "ending" : states.length > 0 && states.every((s) => s === "released") ? "none" : "unknown",
      );
    }
  }
  const all = rowsOf(peers, "peers");
  const usable = all.filter((p) => typeof p.peer === "string" && p.peer !== "");
  const p0 = (typeof peers === "object" && peers !== null ? peers : {}) as { unreadable?: unknown; omitted?: { peers?: unknown } };
  const incomplete = usable.length < peerList.length || num(p0.unreadable) > 0 || num(p0.omitted?.peers) > 0;
  const listed = new Set(usable.map((p) => String(p.peer)));
  // Whatever the peer list says about itself: a device that is not in it may still have a task running.
  const unlisted: DeviceRow[] = [...byPeer]
    .filter(([id, access]) => !listed.has(id) && access !== "none")
    .map(([id, access]) => ({ id, name: DEVICES_WORDS.unlisted, own: false, paired: "", access, unlisted: true }));
  const rows: DeviceRow[] = usable.map((p) => {
      const id = String(p.peer);
      const found = byPeer.get(id);
      return {
        id,
        name:
          p.own_device === true
            ? deviceName(p.name)
            : personName({ typedName: typeof p.typed_name === "string" ? p.typed_name : null, kind: typeof p.kind === "string" ? p.kind : null }).start,
        own: p.own_device === true,
        paired: pairedLine(p.paired_at),
        // Without a grant row: "none" only when the grant list is whole; a cut list says nothing about this device.
        access: !accessKnown ? (found ?? "unknown") : (found ?? "none"),
      };
  });
  // Two rows that would read alike get the time of pairing, and a number if even that is the same.
  const alike = (list: DeviceRow[]) => {
    const seen = new Map<string, DeviceRow[]>();
    for (const r of list) {
      const key = `${alikeKey(r.name)}\n${r.paired}`;
      seen.set(key, [...(seen.get(key) ?? []), r]);
    }
    return [...seen.values()].filter((g) => g.length > 1);
  };
  const at = new Map(usable.map((p) => [String(p.peer), p.paired_at]));
  for (const group of alike(rows)) for (const r of group) r.paired = pairedLine(at.get(r.id), true);
  for (const group of [...alike(rows), ...alike(unlisted)]) group.forEach((r, i) => (r.paired = [r.paired, `number ${i + 1}`].filter(Boolean).join(", ")));
  return { incomplete, accessKnown, rows: [...rows, ...unlisted] };
}

/** The rows only (kept for the tests of the row rules). */
export function deviceRows(peers: unknown, grants: unknown | null): DeviceRow[] {
  return readDevices(peers, grants).rows;
}

export const DEVICES_WORDS = {
  title: "Sharing",
  intro: "These devices are paired with this computer. A device with access can send tasks to the agents you share.",
  none: "No devices are paired with this computer yet.",
  incomplete: "Batonly can't show every paired device right now, so this list may be missing some. Check again in a moment.",
  unread: "Batonly can't read the list of paired devices right now. Check again in a moment.",
  late: "New access can take a moment to show up here. If you just shared, check again.",
  own: "your own device",
  unlisted: "A device Batonly can't show the details of",
  end: "End its access…",
  endSure: "Yes, end its access",
  keep: "Keep access",
  notOwn: "not marked as your own device",
  ended: "That device's access was ended.",
  endAsked: "Batonly got your request to end that device's access. It can take a moment. Check again to see where it stands.",
  removeUnknown: "Batonly can't tell whether that device was removed. Check again in a moment to see where it stands.",
  endUnknown: "Batonly can't tell whether that device's access was ended. Check again in a moment to see where it stands.",
  endWaiting: "Sharing isn't running, so nothing has changed yet. That access will be ended when sharing runs again.",
  access: { on: "Has access", ending: "Access is ending", none: "No access", unknown: "Batonly can't tell" } as Record<DeviceAccess, string>,
  remove: "Remove this device…",
  removeNote: "Your computer asks you to confirm before a device is removed. A removed device can't send tasks until you pair it again.",
  removed: "The device was removed. If it is offline, it will find out the next time it is online.",
  notPaired: "That device was no longer paired, so nothing was changed.",
  pairedAgain: "That device was paired again while it was being removed, so it is still here. To remove it, choose Remove this device again.",
  asked: "Batonly got your request to remove this device. Removing it can take a moment. Check again to see if it's gone.",
  removedNow: "The device was removed.",
  waiting: "Sharing isn't running, so nothing has changed yet. The device will be removed when sharing runs again.",
  loading: "Looking…",
  grantsUnread: "Batonly can't check who has access right now. The list may be incomplete. Check again in a moment.",
} as const;

/** Our words for a failed read or removal; the backend's text is never shown. */
export function devicesErrorText(e: unknown): string {
  const code = typeof e === "object" && e !== null && "code" in e ? String((e as { code: unknown }).code) : "";
  switch (code) {
    case "not_confirmed":
    case "confirm_timed_out":
      return "Nothing was removed, because your computer asked you to confirm and didn't get a yes.";
    case "confirm_too_fast":
      return "The question was answered very quickly, so to be safe nothing was removed. Try again and take a moment to read it.";
    case "confirm_wait":
      return "Nothing was removed. Wait a moment, then try again.";
    case "dialog_open":
      return "Nothing was removed, because another question is still open on your screen. Answer it first, then try again.";
    case "no_peer_named":
      return "That device is no longer paired. The list is now up to date.";
    case "lapsed":
      return "That took too long, so nothing was removed. Try again.";
    case "queued_not_running":
      return DEVICES_WORDS.waiting;
    case "queued_starting":
    case "queued_waiting":
    case "queued_running":
      return DEVICES_WORDS.asked;
    case "no_connector":
    case "connector_not_running":
    case "starting":
    case "unreachable":
    case "connect_failed":
    case "refused":
      return "Batonly can't show or remove devices right now, because sharing on this computer isn't responding. If you switched it off or removed it, open “My agent” to turn it on. Otherwise try again in a moment.";
    default:
      return DEVICES_UNKNOWN_LINE;
  }
}

/** A failed step with no words of its own (Dee, C51): the screen offers "Copy details" next to it. */
export const DEVICES_UNKNOWN_LINE = "Batonly couldn't finish that. Check again in a moment to see the current list. If it keeps happening, copy the details for whoever helps you.";

export type RemoveOutcome = "removed" | "not_paired" | "paired_again" | "unclear";

export const shareDevicesApi = {
  list: async (): Promise<DevicesRead> => {
    const peers = await api.connectorPeers();
    let grants: unknown | null = null;
    try {
      grants = await api.connectorGrants();
    } catch {
      grants = null;
    }
    return readDevices(peers, grants);
  },
  /** Unpairs after the system question. `pending`: the device's notice is queued or being retried (it is offline). */
  remove: async (id: string): Promise<{ outcome: RemoveOutcome; pending: boolean }> => {
    const r = await api.connectorUnpair(id);
    const o = r.outcome;
    const outcome: RemoveOutcome = o === "unpaired" ? "removed" : o === "not_paired" ? "not_paired" : o === "paired_again" ? "paired_again" : "unclear";
    return { outcome, pending: r.queued === true || r.retrying === true };
  },
  /** Ends a device's access (`connector_grant_revoke`: it only takes away). `false`: asked, not done yet. */
  end: async (id: string): Promise<boolean> => {
    const r = await api.connectorGrantRevoke(id);
    return r.queued !== true && r.retrying !== true;
  },
  /** The connector told the window its pairings or grants changed: read again. */
  onChanged: async (handler: () => void): Promise<() => void> => {
    const a = await api.onConnectorPeers(handler);
    let b: () => void;
    try {
      b = await api.onConnectorGrants(handler);
    } catch (e) {
      a();
      throw e;
    }
    return () => {
      a();
      b();
    };
  },
};
