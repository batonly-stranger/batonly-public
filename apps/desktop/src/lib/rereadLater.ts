// C106 follow-up (Tess, Mac, tip 72d82dc8): the main window's quiet re-read of the connector's state (on the
// `connector-state-updated` event, or on focus) keeps what is shown when it fails. Since #1885 the window's state reads
// have two places of their own in Rust and a read past them is refused (`service_calls_pending`); one that takes too
// long answers `service_call_timeout`. A failed re-read after the turn-on's event then kept "Sharing is off" for good:
// no other event comes while the state stays the same. Now a failed quiet re-read is tried again a little later, a
// bounded number of times. A new event or focus, or an answer, gives the tries back; the screen's end stops them.

/** The wait before a failed quiet re-read is tried again. */
export const REREAD_AFTER_MS = 2000;
/** How many times in a row a failed quiet re-read is tried again (about 30 s of refusals). */
export const REREAD_TRIES = 15;

export interface RereadLater {
  /** The quiet re-read failed: run it again later, unless it already is, or the tries are used up. */
  failed(): void;
  /** A new read starts (an event, a focus) or a read answered: the tries start again, and a waiting try is dropped. */
  reset(): void;
  /** The screen has gone: a waiting try is dropped and none starts. */
  stop(): void;
}

export function rereadLater(run: () => void, afterMs = REREAD_AFTER_MS, tries = REREAD_TRIES): RereadLater {
  let timer: ReturnType<typeof setTimeout> | null = null;
  let left = tries;
  let stopped = false;
  const clear = () => {
    if (timer !== null) clearTimeout(timer);
    timer = null;
  };
  return {
    failed() {
      if (stopped || timer !== null || left <= 0) return;
      left--;
      timer = setTimeout(() => {
        timer = null;
        if (!stopped) run();
      }, afterMs);
    },
    reset() {
      clear();
      left = tries;
    },
    stop() {
      stopped = true;
      clear();
    },
  };
}
