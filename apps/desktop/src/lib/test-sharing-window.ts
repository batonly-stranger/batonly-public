// Tests only: the `sharing` window (C47 part C) in the same page. `sharingOpen` mounts the real SharingWindow (the
// real AI key box), and its "Continue" or "Not now" closes it and tells the main window's key step, as
// `sharing_window::sharing_key_done` and its event do in the app.
import { flushSync, mount, unmount } from "svelte";
import SharingWindow from "../components/SharingWindow.svelte";
import type { SharingShows } from "./api";

// As `sharing_window::SHOWS` maps them.
const FORMS = { key: "save", ai_key_add: "save", ai_key_change: "change", ai_key_copy: "copy", offer: "save", six_words: "save", turn_on: "save", turn_on_ask: "save" } as const;

export function sharingWindowFake() {
  let handler: ((saved: boolean) => void) | null = null;
  let open: Record<string, unknown> | null = null;
  const fake = {
    opened: 0,
    pages: [] as string[],
    sharingOpen: async (what: SharingShows) => {
      fake.opened++;
      // A test that cleared the page took the window with it.
      if (open !== null && document.body.querySelector('[data-testid="sharing-window"]') === null) open = null;
      if (open !== null) return;
      open = mount(SharingWindow, {
        target: document.body,
        props: {
          // Given, not read: the window shows at once, as the key step's tests expect.
          given: {
            view: what === "turn_on_ask" ? ("turn_on" as const) : what === "six_words" || what === "offer" || what === "turn_on" ? what : ("key" as const),
            form: FORMS[what],
            // C108: as Rust's first `sharing_view` read after a `turn_on_ask` open.
            askNow: what === "turn_on_ask",
            runtime: "hermes" as const,
            cardLimitUsd: "0.50",
          },
          openPage: async (page: "keys" | "terms") => {
            fake.pages.push(page);
          },
          done: async (saved: boolean) => {
            const w = open;
            open = null;
            if (w !== null) void unmount(w);
            flushSync();
            handler?.(saved);
          },
        },
      });
      flushSync();
    },
    onSharingKeyStep: async (h: (saved: boolean) => void) => {
      handler = h;
      return () => {
        if (handler === h) handler = null;
      };
    },
    sharingClose: async () => fake.close(),
    isOpen: () => open !== null,
    close: () => {
      if (open !== null) void unmount(open);
      open = null;
    },
  };
  return fake;
}
