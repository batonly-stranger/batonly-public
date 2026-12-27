// What the window keeps between runs (AD-10): unsent drafts, the name
// this computer gives when pairing, and that the "Sharing at work?" card was dismissed. They are kept by the Rust side, in the
// data directory (src-tauri/src/kept.rs), never in the web view's own
// storage. This is the window's copy: loaded once at start (`loadKept`),
// read at once, and each change sent on to be kept. Tested in kept.test.ts.

import { api } from "./api";

/** The part of the Web Storage API drafts and the pairing name use. */
export type KeptStorage = Pick<Storage, "getItem" | "setItem" | "removeItem" | "key" | "length">;

/** Keys the Rust side keeps (`kept::allowed_key`): one draft per agent, the pairing name and the Teams card flag. */
export const DRAFT_PREFIX = "batonly.draft.v1:";
export const PAIR_NAME = "batonly.pairing.name";
/** Set to `1` once the "Sharing at work?" card is dismissed (lib/teamsCard.ts). */
export const TEAMS_CARD_DISMISSED = "batonly.card.teams.dismissed";
/** The date of the terms this app last agreed to by passing a friend's card (C53; `hands/terms-agree.mjs`). */
export const FRIEND_TERMS_AGREED = "batonly.friend.terms-agreed";
const isKeptKey = (k: string) =>
  k === PAIR_NAME ||
  k === TEAMS_CARD_DISMISSED ||
  k === FRIEND_TERMS_AGREED ||
  (k.startsWith(DRAFT_PREFIX) && k.length > DRAFT_PREFIX.length);

/** Sends one change to be kept; `seq` numbers the changes, so a late one never wins. */
export type Keep = (key: string, value: string | null, seq: number) => Promise<void>;

const keepOnBackend: Keep = (key, value, seq) => api.keepValue(key, value, seq);

/** How long a key's first unsent change waits before it is sent with whatever came after it (typing in the Send dialog). */
export const SAVE_DELAY_MS = 500;

/**
 * The window's copy of what is kept, as a Storage. Changes go on to the
 * Rust side: a key's change is sent at most `delay` ms after the first
 * one not yet sent, as the latest value by then (later changes don't push
 * it back); `flush` sends what waits at once. A delay of 0 sends every
 * change now.
 */
export class Kept implements KeptStorage {
  private values = new Map<string, string>();
  // Keys changed here before the kept values arrived: what was loaded doesn't replace them.
  private touched = new Set<string>();
  private seq = 0;
  // Changes not sent yet, by key, with their timers.
  private waiting = new Map<string, { value: string | null; timer: ReturnType<typeof setTimeout> }>();
  private settle!: () => void;
  private loaded = new Promise<void>((resolve) => (this.settle = resolve));

  constructor(
    private keep: Keep = keepOnBackend,
    private delay: number = SAVE_DELAY_MS,
  ) {}

  get length(): number {
    return this.values.size;
  }

  key(i: number): string | null {
    return [...this.values.keys()][i] ?? null;
  }

  getItem(key: string): string | null {
    return this.values.get(key) ?? null;
  }

  setItem(key: string, value: string): void {
    if (!isKeptKey(key)) return;
    this.values.set(key, String(value));
    this.send(key, String(value));
  }

  removeItem(key: string): void {
    if (!this.values.delete(key) && !isKeptKey(key)) return;
    this.send(key, null);
  }

  /**
   * Take what the Rust side kept, under the changes made here since the
   * window opened; `seq` is the newest change it applied, so a window
   * loaded again numbers its changes above it.
   */
  load(values: Record<string, string>, seq: number = 0): void {
    this.settle();
    if (Number.isSafeInteger(seq) && seq > this.seq) this.seq = seq;
    for (const [k, v] of Object.entries(values)) {
      if (isKeptKey(k) && typeof v === "string" && !this.touched.has(k)) this.values.set(k, v);
    }
  }

  /** Answers once the kept values have been taken (`load`), or once loading them failed (`loadFailed`). */
  whenLoaded(): Promise<void> {
    return this.loaded;
  }

  /** Loading the kept values failed: what asks `whenLoaded` goes on with what there is. */
  loadFailed(): void {
    this.settle();
  }

  /** Send every change that waits, now: the Send dialog closes, the window goes. */
  flush(): void {
    for (const [key, w] of [...this.waiting]) {
      clearTimeout(w.timer);
      this.sendNow(key, w.value);
    }
    this.waiting.clear();
  }

  /** Forget the window's copy and what waits (tests). */
  clear(): void {
    for (const w of this.waiting.values()) clearTimeout(w.timer);
    this.waiting.clear();
    this.values.clear();
    this.touched.clear();
  }

  private send(key: string, value: string | null) {
    this.touched.add(key);
    if (this.delay <= 0) {
      this.sendNow(key, value);
      return;
    }
    const waiting = this.waiting.get(key);
    if (waiting) {
      // Already on its way: only the value changes, never the time.
      waiting.value = value;
      return;
    }
    const timer = setTimeout(() => {
      const w = this.waiting.get(key);
      this.waiting.delete(key);
      if (w) this.sendNow(key, w.value);
    }, this.delay);
    this.waiting.set(key, { value, timer });
  }

  private sendNow(key: string, value: string | null) {
    const seq = ++this.seq;
    try {
      // Not kept (the disk, a limit): only a convenience is lost.
      void Promise.resolve(this.keep(key, value, seq)).catch(() => {});
    } catch {
      // Nothing to do.
    }
  }
}

/** The one copy the window uses. What waits is sent before the page goes away. */
export const kept = new Kept();
try {
  globalThis.addEventListener?.("pagehide", () => kept.flush());
} catch {
  // No window: nothing to send before it goes.
}

/** The web view's own storage, or null where there is none or it is blocked. */
function webStorage(): Storage | null {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    return null;
  }
}

/**
 * Load what is kept, once, when the window opens. Drafts and the pairing
 * name an earlier version left in the web view's own storage are moved
 * over and removed from the app's storage (the web view may keep traces of
 * its own). Never throws.
 */
export async function loadKept(into: Kept = kept, web: Storage | null = webStorage()): Promise<void> {
  try {
    const got = await api.keptValues();
    into.load(got.values, got.seq);
  } catch {
    // Nothing kept can be read now: the window starts without drafts.
    into.loadFailed();
  }
  if (!web) return;
  try {
    const old: string[] = [];
    for (let i = 0; i < web.length; i++) {
      const k = web.key(i);
      if (k && isKeptKey(k)) old.push(k);
    }
    for (const k of old) {
      const v = web.getItem(k);
      if (v !== null && into.getItem(k) === null) into.setItem(k, v);
      web.removeItem(k);
    }
  } catch {
    // Nothing to do.
  }
}
