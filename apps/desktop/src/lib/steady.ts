// Lists whose rows carry buttons that decide something (approve a task,
// trust a device key): a row never moves or goes away under the pointer
// while its dialog is open, and the buttons pause briefly after the list
// changed (audit AD-05). Tested in steady.test.ts.

/** How long a list's buttons stay disabled after it changed (and after its dialog opened). */
export const SETTLE_MS = 1000;

/** One row: the item as last seen, and whether the source no longer has it. */
export interface Row<T> {
  item: T;
  gone: boolean;
}

/**
 * `shown` brought up to date with `now`, without moving a row: a row keeps
 * its place and takes the newest item; one that `now` no longer has stays
 * where it was, marked `gone`; new items go to the end, in `now`'s order.
 * `changed` says whether a row that was already shown went away, came back
 * or shows something else now (what moves or resizes the rows after it);
 * `added` are the keys of the new rows, which move no row before them.
 */
export function keepRows<T>(
  shown: Row<T>[],
  now: T[],
  key: (item: T) => string,
): { rows: Row<T>[]; changed: boolean; added: string[] } {
  const current = new Map(now.map((item) => [key(item), item]));
  let changed = false;
  const rows = shown.map((row) => {
    const item = current.get(key(row.item));
    if (item === undefined) {
      if (!row.gone) changed = true;
      return { item: row.item, gone: true };
    }
    if (row.gone || JSON.stringify(item) !== JSON.stringify(row.item)) changed = true;
    return { item, gone: false };
  });
  const known = new Set(shown.map((row) => key(row.item)));
  const added: string[] = [];
  for (const item of now) {
    if (known.has(key(item))) continue;
    known.add(key(item));
    rows.push({ item, gone: false });
    added.push(key(item));
  }
  return { rows, changed, added };
}

/**
 * The keys that are new for a moment: `add(keys)` holds each for `ms`,
 * `on` is told the set whenever it changes. For rows that just appeared:
 * their own buttons pause, the other rows' don't. `stop()` ends it.
 */
export function fresh(
  on: (keys: Set<string>) => void,
  ms: number = SETTLE_MS,
): { add: (keys: string[]) => void; stop: () => void } {
  const held = new Set<string>();
  const timers = new Set<ReturnType<typeof setTimeout>>();
  return {
    add(keys) {
      if (keys.length === 0) return;
      for (const k of keys) held.add(k);
      on(new Set(held));
      const t = setTimeout(() => {
        timers.delete(t);
        for (const k of keys) held.delete(k);
        on(new Set(held));
      }, ms);
      timers.add(t);
    },
    stop() {
      for (const t of timers) clearTimeout(t);
      timers.clear();
    },
  };
}

/**
 * A pause that starts over on every `touch()`: `on(true)` at once, then
 * `on(false)` after `ms` without another touch. `stop()` ends it for good.
 */
export function pause(on: (paused: boolean) => void, ms: number = SETTLE_MS): { touch: () => void; stop: () => void } {
  let timer: ReturnType<typeof setTimeout> | null = null;
  return {
    touch() {
      if (timer !== null) clearTimeout(timer);
      on(true);
      timer = setTimeout(() => {
        timer = null;
        on(false);
      }, ms);
    },
    stop() {
      if (timer !== null) clearTimeout(timer);
      timer = null;
    },
  };
}
