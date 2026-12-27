import { describe, expect, it } from "vitest";
import { backgroundErrorText, backgroundNoteText, keepRunningHelp, keepRunningToggle, nextNote, placeWords, resolveTarget, sharingSettingsStep } from "./background";
import type { BackgroundNote, BackgroundSettings, OpenTarget, TaskView } from "./types";

const task = (local_id: string) => ({ local_id, version: 1 }) as TaskView;
const never = () => Promise.reject(new Error("not asked"));

describe("the sharing icon's Settings, Sharing (#1316)", () => {
  it("is a page to open, fetched from nowhere", async () => {
    expect(await resolveTarget({ kind: "sharing_settings" }, [task("a")], never)).toEqual({ open: "sharing_settings" });
  });

  const idle = { loaded: true, settingsOpen: false, otherDialogOpen: false, sharingBusy: false };

  it("opens Settings once the data is loaded and nothing else is open", () => {
    expect(sharingSettingsStep(idle)).toBe("open");
    expect(sharingSettingsStep({ ...idle, loaded: false })).toBe("wait");
  });

  it("never opens over another dialog or a sharing step on its way, and waits instead", () => {
    expect(sharingSettingsStep({ ...idle, otherDialogOpen: true })).toBe("wait");
    expect(sharingSettingsStep({ ...idle, sharingBusy: true })).toBe("wait");
    // Settings open under another dialog (a sheet opened from it): still wait.
    expect(sharingSettingsStep({ ...idle, settingsOpen: true, otherDialogOpen: true })).toBe("wait");
  });

  it("only brings Sharing into view when Settings is already the one open dialog", () => {
    expect(sharingSettingsStep({ ...idle, settingsOpen: true })).toBe("scroll");
    expect(sharingSettingsStep({ ...idle, settingsOpen: true, loaded: false })).toBe("wait");
  });
});

describe("opening what a notification or the tray names", () => {
  it("selects a task the window already holds without asking the back end", async () => {
    const tasks = [task("a"), task("b")];
    expect(await resolveTarget({ kind: "task", local_id: "b" }, tasks, never)).toEqual({
      open: "task",
      task: tasks[1],
    });
  });

  it("fetches a task whose update hasn't reached the window yet", async () => {
    const asked: string[] = [];
    const opened = await resolveTarget({ kind: "task", local_id: "new" }, [task("a")], (id) => {
      asked.push(id);
      return Promise.resolve(task(id));
    });
    expect(asked).toEqual(["new"]);
    expect(opened).toEqual({ open: "task", task: task("new") });
  });

  it("opens nothing for a task that no longer exists, or for nothing", async () => {
    expect(await resolveTarget({ kind: "task", local_id: "gone" }, [], never)).toEqual({ open: "nothing" });
    expect(await resolveTarget(null, [task("a")], never)).toEqual({ open: "nothing" });
  });

  it("opens the approvals list", async () => {
    expect(await resolveTarget({ kind: "approvals" }, [], never)).toEqual({ open: "approvals" });
  });

  it("just shows the list for a notice about several tasks", async () => {
    expect(await resolveTarget({ kind: "inbox" }, [task("a")], never)).toEqual({ open: "nothing" });
  });

  it("ignores a target it doesn't know", async () => {
    const odd = [{ kind: "shell" }, { kind: "task" }, { kind: "task", local_id: 7 }] as unknown as OpenTarget[];
    for (const t of odd) expect(await resolveTarget(t, [task("a")], never)).toEqual({ open: "nothing" });
  });
});

const settings = (over: Partial<BackgroundSettings> = {}): BackgroundSettings => ({
  keep_running: true,
  available: true,
  place: "menu_bar",
  seq: 0,
  tray: "ready",
  ...over,
});

describe("notes about the tray", () => {
  it("says why the window stayed open while the tray is checked", () => {
    const text = backgroundNoteText({ kind: "checking", place: "system_tray" });
    expect(text).toContain("system tray icon");
    expect(text).toContain("stayed open");
  });

  it("says that closing now quits when the tray went away", () => {
    const text = backgroundNoteText({ kind: "lost", place: "system_tray" });
    expect(text).toContain("The system tray went away");
    expect(text).toContain("Closing the window now quits Batonly");
  });

  it("says there is no tray, and doesn't claim the window came back when it never left", () => {
    const none = backgroundNoteText({ kind: "none", place: "system_tray" });
    expect(none).toContain("shows no system tray icon");
    expect(none).toContain("now quits Batonly");
    const gone = backgroundNoteText({ kind: "gone", place: "system_tray" });
    expect(gone).toContain("The system tray went away.");
    expect(gone).not.toContain("is back");
    expect(backgroundNoteText({ kind: "lost", place: "system_tray" })).toContain("window is back");
  });

  it("answers a checking note, and takes notes back when the tray is there", () => {
    const note = (kind: BackgroundNote["kind"]): BackgroundNote => ({ kind, place: "system_tray" });
    // Held back, then the answer: no tray. The banner changes instead of going stale.
    expect(nextNote(note("checking"), note("none"))).toEqual(note("none"));
    // Unasked (every start on a desktop without a tray): nothing pops up.
    expect(nextNote(null, note("none"))).toBeNull();
    expect(nextNote(note("lost"), note("none"))).toEqual(note("lost"));
    // The tray is there: whatever was said is taken back.
    for (const shown of [note("checking"), note("none"), note("lost"), note("gone"), null]) {
      expect(nextNote(shown, note("ready"))).toBeNull();
    }
    // Everything else is said.
    expect(nextNote(null, note("checking"))).toEqual(note("checking"));
    expect(nextNote(note("checking"), note("lost"))).toEqual(note("lost"));
    expect(nextNote(null, note("gone"))).toEqual(note("gone"));
  });

  it("says nothing once the tray is there, or for a note it doesn't know", () => {
    expect(backgroundNoteText({ kind: "ready", place: "system_tray" })).toBeNull();
    expect(backgroundNoteText(null)).toBeNull();
    expect(backgroundNoteText({ kind: "other", place: "x" } as unknown as BackgroundNote)).toBeNull();
  });
});

describe("placeWords", () => {
  it("words each place code, and an unknown one as the Linux word", () => {
    expect(placeWords("menu_bar")).toBe("menu bar");
    expect(placeWords("notification_area")).toBe("notification area");
    expect(placeWords("system_tray")).toBe("system tray");
    expect(placeWords("anything_else")).toBe("system tray");
  });
});

describe("the keep-running setting", () => {
  it("says what closing the window does, in the platform's words", () => {
    expect(keepRunningHelp(settings())).toBe(
      "Closing the window keeps Batonly in the menu bar, so results and questions still reach you. Quit from the menu bar icon.",
    );
    expect(keepRunningHelp(settings({ place: "system_tray" }))).toContain("in the system tray,");
    expect(keepRunningHelp(settings({ keep_running: false }))).toBe(
      "Closing the window quits Batonly. Results and questions wait until you open it again.",
    );
  });

  it("says so when there is no tray icon and the setting is on", () => {
    const help = keepRunningHelp(settings({ available: false, tray: "none", place: "system_tray" }));
    expect(help).toContain("no system tray icon");
    expect(help).toContain("closing the window quits");
    // Off: closing quits either way, and the tray isn't even asked about.
    for (const tray of ["none", "checking", "ready"] as const) {
      expect(keepRunningHelp(settings({ available: tray !== "none", tray, keep_running: false }))).toBe(
        "Closing the window quits Batonly. Results and questions wait until you open it again.",
      );
    }
  });

  it("says it is checking until the desktop has answered, and promises nothing", () => {
    const help = keepRunningHelp(settings({ tray: "checking", place: "system_tray" }));
    expect(help).toContain("Checking whether this desktop shows a system tray icon");
    expect(help).not.toContain("keeps Batonly");
  });

  it("moves the switch at once, then shows what was saved", async () => {
    const shown: [BackgroundSettings, string | null][] = [];
    const saved: [boolean, number][] = [];
    const toggle = keepRunningToggle(
      (keep, seq) => {
        saved.push([keep, seq]);
        return Promise.resolve(settings({ keep_running: keep, available: false, seq }));
      },
      (s, e) => shown.push([s, e]),
      never,
    );
    await toggle(settings(), false);
    expect(saved).toEqual([[false, 1]]);
    expect(shown).toEqual([
      [settings({ keep_running: false, seq: 1 }), null],
      [settings({ keep_running: false, available: false, seq: 1 }), null],
    ]);
  });

  it("keeps the change and says why when it couldn't be saved", async () => {
    const shown: [BackgroundSettings, string | null][] = [];
    // The save failed, but the Rust side holds the change for this run.
    const toggle = keepRunningToggle(
      () => Promise.reject({ code: "save_failed", params: { kind: "StorageFull" } }),
      (s, e) => shown.push([s, e]),
      () => Promise.resolve(settings({ keep_running: false, seq: 1 })),
    );
    await toggle(settings(), false);
    expect(shown.at(-1)).toEqual([
      settings({ keep_running: false, seq: 1 }),
      "The setting couldn't be saved. It holds until Batonly quits.",
    ]);
  });

  it("shows the stored value when a change is refused or superseded", async () => {
    const shown: [BackgroundSettings, string | null][] = [];
    // Refused (its number was out of range): nothing changed on the Rust side.
    const refused = keepRunningToggle(
      () => Promise.reject({ code: "out_of_order", params: {} }),
      (s, e) => shown.push([s, e]),
      () => Promise.resolve(settings({ keep_running: true, seq: 7 })),
    );
    await refused(settings({ seq: 7 }), false);
    expect(shown.at(-1)).toEqual([
      settings({ keep_running: true, seq: 7 }),
      "That change is out of order; open Settings again.",
    ]);
    // Superseded: the reply carries what is stored, and that is what shows.
    const superseded = keepRunningToggle(
      () => Promise.resolve({ ...settings({ keep_running: true, seq: 9 }), superseded: true }),
      (s, e) => shown.push([s, e]),
      never,
    );
    await superseded(settings({ seq: 3 }), false);
    expect(shown.at(-1)?.[0].keep_running).toBe(true);
    expect(shown.at(-1)?.[1]).toBeNull();
    // The Rust side can't be asked either: the click is the best guess.
    const offline = keepRunningToggle(
      () => Promise.reject("down"),
      (s, e) => shown.push([s, e]),
      () => Promise.reject("down"),
    );
    await offline(settings(), false);
    expect(shown.at(-1)).toEqual([settings({ keep_running: false, seq: 1 }), "The setting couldn't be changed."]);
  });

  it("numbers each change above the last one applied and every one sent", async () => {
    const seqs: number[] = [];
    const toggle = keepRunningToggle(
      (keep, seq) => {
        seqs.push(seq);
        return Promise.resolve(settings({ keep_running: keep, seq }));
      },
      () => {},
      never,
    );
    // The window was reloaded: the Rust side is already at 41.
    await toggle(settings({ seq: 41 }), false);
    // A view that hasn't caught up yet must not reuse a number.
    await toggle(settings({ seq: 0 }), true);
    await toggle(settings({ seq: 43 }), false);
    expect(seqs).toEqual([42, 43, 44]);
  });

  it("ends on the last click when replies come back out of order", async () => {
    const shown: BackgroundSettings[] = [];
    const replies: (() => void)[] = [];
    const seqs: number[] = [];
    const toggle = keepRunningToggle(
      (keep, seq) => {
        seqs.push(seq);
        return new Promise((resolve) => replies.push(() => resolve(settings({ keep_running: keep, seq }))));
      },
      (s) => shown.push(s),
      never,
    );
    const first = toggle(settings(), false);
    const second = toggle(settings({ keep_running: false }), true);
    // The second click's reply arrives before the first's.
    replies[1]!();
    replies[0]!();
    await Promise.all([first, second]);
    expect(shown.at(-1)?.keep_running).toBe(true);
    expect(shown).toHaveLength(3);
    // The later click has the higher number, which is what the Rust side orders by.
    expect(seqs).toEqual([1, 2]);
  });
});

describe("backgroundErrorText", () => {
  it("words the coded failures of the setting, and never shows the kind of a failed save", () => {
    expect(backgroundErrorText({ code: "out_of_order", params: {} })).toBe("That change is out of order; open Settings again.");
    const saved = backgroundErrorText({ code: "save_failed", params: { kind: "PermissionDenied" } });
    expect(saved).toBe("The setting couldn't be saved. It holds until Batonly quits.");
    expect(saved).not.toContain("PermissionDenied");
  });

  it("has a general line for anything else, a plain string included", () => {
    const general = "The setting couldn't be changed.";
    expect(backgroundErrorText({ code: "internal", params: {} })).toBe(general);
    expect(backgroundErrorText({ code: "something_new", params: {} })).toBe(general);
    expect(backgroundErrorText("boom")).toBe(general);
    expect(backgroundErrorText(null)).toBe(general);
  });
});
