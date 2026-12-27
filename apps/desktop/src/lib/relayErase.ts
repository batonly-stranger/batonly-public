// Words for Settings → Your data → "Erase my data on the server" (U-25,
// #561). The Rust side sends codes and data (src-tauri/src/relay_erase.rs);
// every sentence is written here, from the wording catalogue (kept outside the repo).
// Tested in relayErase.test.ts.
//
// Nothing the relay said ever reaches the screen: a refusal's own text
// never leaves Rust, and the relay hosts, which come from the paired
// devices' records, are shown only through `quotedFile` (plain, quoted,
// unable to close their own quotes) and isolated.

import { asIpcError } from "./billing";
import { confirmRefusal, quotedFile } from "./format";
import { isolate } from "./resend";
import type { RelayErasePreview, RelayEraseResult } from "./types";

const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** The event the app sends while an erase runs (`relay_erase.rs`, `PHASE_EVENT`); a test pins the two. */
export const RELAY_ERASE_PHASE_EVENT = "relay-erase-phase";

/** Most relay hosts named one by one. */
const HOSTS_SHOWN = 5;

/** One relay host as shown: quoted, plain, isolated. */
export function hostText(host: unknown): string {
  return isolate(quotedFile(typeof host === "string" ? host : null, "an unnamed server"));
}

/** Several relay hosts: `“a.example”, “b.example”`, at most five by name. */
export function hostsText(hosts: unknown): string {
  const list = Array.isArray(hosts) ? hosts : [];
  const shown = list.slice(0, HOSTS_SHOWN).map(hostText);
  if (list.length > HOSTS_SHOWN) shown.push(`${list.length - HOSTS_SHOWN} more`);
  return shown.length > 0 ? shown.join(", ") : "the server";
}

/** The preview's counts, in the words of the dialog. */
export function previewLines(p: RelayErasePreview): string[] {
  return [
    "This erases the messages and files waiting for this computer, its list of connected devices, and any open invite links.",
    `It ends ${count(p.pairs, "connection with a device", "connections with devices")} and ${
      p.open_tasks === 0 ? "no open tasks" : count(p.open_tasks, "open task", "open tasks")
    }. ${
      // `queued_messages` is what THIS computer hasn't sent yet, not what the server holds.
      p.queued_messages === 0
        ? "No messages from this computer are waiting to be sent."
        : `${count(p.queued_messages, "message", "messages")} waiting to be sent from this computer will be dropped.`
    }`,
    p.pairs > 0
      ? "This can't be undone: to talk to those devices again you would have to pair with them again."
      : "This can't be undone.",
    "Your history, saved results and this computer's identity stay on this computer.",
  ];
}

/** The servers the erase would run on, as one line. */
export function previewServers(p: RelayErasePreview): string {
  const which = hostsText(p.relays);
  return p.relay_assumed
    ? `${which}: the server Batonly uses by default, as you have no connected devices.`
    : `${which}.`;
}

/** What stays true after an erase, said whenever it worked at all. */
export const LIMITS: readonly string[] = [
  "The server's connection log (times and network addresses) isn't erased; it clears by itself within 7 days.",
  "Stored files are removed about half an hour later.",
  "Devices you were connected with keep what they already received.",
];

export const KEYS_PENDING =
  "Some of the keys that pay for the AI in your tasks couldn't be switched off yet, so they may still work until they expire. To be sure, open your OpenRouter keys page and delete the keys Batonly made for your tasks.";

/** What the screen shows after an erase that did something or failed. */
export interface EraseOutcome {
  /** `done`: erased; `partial`: some servers not; `failed`: an error; `none`: not confirmed, nothing happened. */
  kind: "done" | "partial" | "failed" | "none";
  headline: string;
  /** More sentences, in order. */
  lines: string[];
  /** One line per server, when there is more than one to say. */
  relays: string[];
  /** A failure that still got part-way (devices told, a purge sent): a later attempt that does nothing new must not replace it. */
  progress?: boolean;
  /** Carried between presses: the AI-key warning is on, the rows of servers already erased, devices already told. */
  keysPending?: boolean;
  erasedRows?: string[];
  told?: number;
}

/** What is already true after a failure that came part-way: devices told, a purge sent. */
function alreadyDone(told: number, sent: boolean, internal: boolean): string[] {
  const lines: string[] = [];
  if (internal) lines.push("The server had a problem and may have erased part of your data.");
  else if (sent) lines.push("The erase request was sent but not completed, so the server may have erased your data.");
  if (told > 0) lines.push(toldText(told, " that you are leaving, and they will forget this computer."));
  if (lines.length === 0) lines.push("No devices had been told yet.");
  lines.push("Nothing was forgotten on this computer.");
  return lines;
}

const toldText = (n: number, tail: string) =>
  n === 0 ? "" : n === 1 ? `1 device had already been told${tail}` : `${n} devices had already been told${tail}`;

function num(v: unknown): number {
  return typeof v === "number" && Number.isFinite(v) && v >= 0 ? Math.floor(v) : 0;
}

/** "in about 2 minutes", from a retry time in milliseconds; "in a moment" without a usable one. */
export function retryText(ms: unknown): string {
  if (typeof ms !== "number" || !Number.isFinite(ms) || ms <= 0) return "in a moment";
  const s = Math.ceil(ms / 1000);
  if (s < 60) return `in about ${count(s, "second", "seconds")}`;
  const m = Math.ceil(s / 60);
  if (m < 120) return `in about ${count(m, "minute", "minutes")}`;
  return `in about ${count(Math.ceil(m / 60), "hour", "hours")}`;
}

/** The success: what was erased, then what an erase can't reach. */
export function erasedOutcome(r: RelayEraseResult): EraseOutcome {
  const untold = Math.max(0, r.pairs_removed - r.peers_told);
  const told =
    r.pairs_removed === 0
      ? ""
      : r.peers_told === 0
        ? " The other devices will find out the next time they connect."
        : untold === 0
          ? ` ${count(r.peers_told, "device was", "devices were")} told.`
          : ` ${count(r.peers_told, "device was", "devices were")} told; ${count(untold, "other", "others")} will find out the next time they connect.`;
  const lines = [
    `${count(r.pairs_removed, "connection", "connections")} ended and ${
      r.tasks_ended === 0 ? "no tasks" : count(r.tasks_ended, "task", "tasks")
    } ended.${told}`,
    ...LIMITS,
  ];
  if (r.keys_pending) lines.push(KEYS_PENDING);
  const hosts = Array.isArray(r.relays_erased) ? r.relays_erased : [];
  return {
    kind: "done",
    headline: hosts.length > 0 ? `Erased on ${hostsText(hosts)}.` : "Erased.",
    lines,
    relays: [],
  };
}

function partialOutcome(params: Record<string, unknown>): EraseOutcome {
  const erased = Array.isArray(params.relays_erased) ? params.relays_erased : [];
  const failed = (Array.isArray(params.relays_failed) ? params.relays_failed : []).map((f) => {
    const o = typeof f === "object" && f !== null ? (f as Record<string, unknown>) : {};
    return { host: o.relay, sent: o.purge_sent === true };
  });
  const toldN = num(params.peers_told);
  const lines = [
    "Running it again should finish the rest. If a server keeps failing and may be gone for good, contact that server's operator.",
    toldN === 0
      ? "No other devices were told."
      : `${count(toldN, "device was", "devices were")} already told.`,
  ];
  if (params.keys_pending === true) lines.push(KEYS_PENDING);
  if (erased.length > 0) lines.push(...LIMITS);
  const erasedRows = erased.map((h) => `${hostText(h)}: erased`);
  return {
    kind: "partial",
    keysPending: params.keys_pending === true,
    erasedRows,
    told: toldN,
    headline:
      erased.length > 0
        ? `Only partly erased. It worked on ${hostsText(erased)} but ${
            failed.some((f) => f.sent) ? "couldn't be confirmed on" : "not on"
          } ${failed.length > 0 ? hostsText(failed.map((f) => f.host)) : "the rest"}.`
        : failed.some((f) => f.sent)
          ? `Couldn't confirm the erase on ${hostsText(failed.map((f) => f.host))}.`
          : `Nothing was erased on ${failed.length > 0 ? hostsText(failed.map((f) => f.host)) : "any server"}.`,
    lines,
    relays: [
      ...erasedRows,
      ...failed.map((f) =>
        f.sent
          ? `${hostText(f.host)}: not erased (it may have erased; run it again to be sure)`
          : `${hostText(f.host)}: not erased`,
      ),
    ],
  };
}

/**
 * An earlier result with progress is replaced by `next` (which made new progress or can't say): keep what is still
 * true. The AI-key warning stays until a result recomputes it (a partial that erased something; a success replaces
 * the whole screen), servers already erased stay listed, and devices already told stay counted.
 */
export function carryForward(before: EraseOutcome, next: EraseOutcome): EraseOutcome {
  const told = before.told ?? 0;
  const carryTold = told > 0 && (next.told ?? 0) === 0;
  // "No devices were told" would contradict the earlier fact.
  const lines = next.lines.filter((l) => !carryTold || !/^No (other )?devices (had been|were) told/.test(l));
  const recomputesKeys = next.kind === "partial" && (next.erasedRows?.length ?? 0) > 0;
  const keysPending = recomputesKeys ? next.keysPending === true : before.keysPending === true || next.keysPending === true;
  if (keysPending && !lines.includes(KEYS_PENDING)) lines.push(KEYS_PENDING);
  const had = before.erasedRows ?? [];
  const own = next.erasedRows ?? [];
  const carried = had.filter((r) => !own.includes(r));
  if (carryTold) lines.push(toldText(told, " earlier, and they will forget this computer."));
  const headline =
    carried.length > 0 && next.headline.startsWith("Nothing was erased on")
      ? next.headline.replace("Nothing was erased on", "Nothing more was erased on")
      : next.headline;
  return {
    ...next,
    headline,
    lines,
    relays: [...carried, ...next.relays],
    keysPending,
    erasedRows: [...carried, ...own],
    told: Math.max(told, next.told ?? 0),
  };
}

/**
 * Whether a failed attempt reports new progress or can't say (so its words replace an earlier result): a second
 * partial erase, devices told, a purge sent, the relay's own fault, or a code we don't know. Everything else
 * (a no in the dialog, busy, an unknown server, a changed plan, a failure that changed nothing) ran nothing new.
 */
export function madeProgress(e: unknown): boolean {
  const { code, params } = asIpcError(e);
  switch (code) {
    case "relay_unreachable":
    case "relay_refused":
      return num(params.peers_told) > 0 || params.purge_sent === true || params.relay_code === "relay.internal";
    case "not_confirmed":
    case "confirm_timed_out":
    case "confirm_too_fast":
    case "dialog_open":
    case "confirm_wait":
    case "worker_busy":
    case "preview_changed":
    case "busy":
    case "relay_unknown":
      return false;
    default:
      return true;
  }
}

/** The words for a failed `relay_erase_preview` or `relay_erase`, from whatever was thrown. */
export function failureOutcome(e: unknown): EraseOutcome {
  const { code, params } = asIpcError(e);
  const failed = (headline: string, lines: string[] = []): EraseOutcome => ({
    kind: "failed",
    headline,
    lines,
    relays: [],
  });
  const refusal = confirmRefusal(code);
  if (code === "not_confirmed") return { kind: "none", headline: "Not confirmed, so nothing was changed.", lines: [], relays: [] };
  if (refusal !== null) return failed(refusal);
  switch (code) {
    case "relay_unreachable": {
      const sent = params.purge_sent === true;
      const told = num(params.peers_told);
      if (told === 0 && !sent) {
        return failed("Couldn't reach Batonly's server, so nothing was changed. Check your connection and try again.");
      }
      return {
        ...failed("Couldn't reach Batonly's server.", [
          ...alreadyDone(told, sent, false),
          "Running it again should finish the job.",
        ]),
        progress: true,
        told,
      };
    }
    case "relay_refused": {
      const sent = params.purge_sent === true;
      const told = num(params.peers_told);
      const internal = params.relay_code === "relay.internal";
      const again = `Try again ${retryText(params.retry_after_ms)}.`;
      if (told === 0 && !sent && !internal) {
        return failed(`Batonly's server didn't accept the request, so nothing was changed. ${again}`);
      }
      return {
        ...failed("Batonly's server didn't accept the request.", [
          ...alreadyDone(told, sent, internal),
          `Running it again should finish the job. ${again}`,
        ]),
        progress: true,
        told,
      };
    }
    case "busy":
      return failed("Batonly is busy with another change. Try again in a moment.");
    case "relay_unknown":
      return failed(
        "Batonly doesn't know which server to erase on, so nothing was changed. Connect to a device first, or try again after restarting Batonly.",
      );
    case "preview_changed":
      return failed(
        "Your connected devices changed while you were deciding, so nothing was erased. Look at the new numbers and try again.",
      );
    case "partly_erased":
      return partialOutcome(params);
    case "worker_busy":
      return failed("Batonly was busy with something else, so nothing was done this time. Try again in a moment.");
    default:
      return failed(
        "Something went wrong inside Batonly, and it couldn't tell whether anything was erased. Run it again to be sure.",
      );
  }
}
