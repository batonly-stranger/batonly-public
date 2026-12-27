import { describe, expect, it } from "vitest";
import type { ConnectorState, SavedHermes } from "./api";
import {
  CHECKING,
  CHOOSE_BUTTON,
  CHOOSE_HINT,
  SETTINGS_LABEL,
  SETTINGS_NONE,
  SEVERAL_FOUND,
  checkedLines,
  chooseErrorText,
  folderLine,
  savedLine,
  savedText,
} from "./hermesPick";

const base: SavedHermes = { folder: "/Users/alex/hermes-pinned/bin", chosen: true, gone: false, verdict: "reviewed", warning: null, refused_from: "0.10.0" };
const conn = (state: string): ConnectorState => ({ state, setup: null, source: null, notes: [] }) as unknown as ConnectorState;
const running = conn("running");
const stopped = conn("installed_stopped");

// #1342: every line is derived from the saved program's check now and the connector's state now.
describe("the line about the saved Hermes program", () => {
  it("says nothing before the first answer, without a saved program, or when all is well", () => {
    expect(savedLine(null, running, true)).toBeNull();
    expect(savedLine(base, running, true)).toBeNull();
    expect(savedLine(base, stopped, true)).toBeNull();
  });

  it("never says why sharing stopped (a crash or an update stops it too), only what a start does", () => {
    const verdicts = ["not_allowed_anyone", "not_allowed_other_account", "not_allowed_cannot_tell", "not_allowed_unfinished", "unknown", "not_supported"] as const;
    for (const v of verdicts) {
      for (const turnOn of [true, false]) {
        expect(savedLine({ ...base, verdict: v }, stopped, turnOn)?.text ?? "").not.toMatch(/Sharing is stopped|stopped because/);
      }
    }
    expect(savedLine({ ...base, verdict: "not_allowed_cannot_tell" }, stopped, true)?.text).toBe(
      "Batonly won't start sharing: it can't tell who else can change your Hermes program. Install Hermes in a folder inside your own user folder, then choose it here.",
    );
  });

  it("says what a start does only when the state says sharing is stopped", () => {
    const anyone = { ...base, verdict: "not_allowed_anyone" as const };
    expect(savedLine(anyone, stopped, true)?.text).toBe(
      "Batonly won't start sharing: anyone using this computer can change your Hermes program or its folder. Install Hermes in a folder inside your own user folder, then choose it here.",
    );
    expect(savedLine(anyone, running, true)?.text).not.toContain("start sharing:");
    expect(savedLine(anyone, null, true)?.text).not.toContain("start sharing:");
    const other = { ...base, verdict: "not_allowed_other_account" as const };
    expect(savedLine(other, stopped, true)?.text).toBe(
      "Batonly won't start sharing: your Hermes program belongs to another account on this computer. Install Hermes in a folder inside your own user folder, then choose it here.",
    );
    expect(savedLine(other, stopped, true)?.refused).toBe(true);
  });

  it("warns until the release that refuses, with that release's number", () => {
    expect(savedLine({ ...base, warning: "group" }, running, true)).toEqual({
      text: "Another account on this computer may be able to change your Hermes program. From version 0.10.0 on, Batonly won't share it while that is so. Install Hermes in a folder inside your own user folder, then choose it here.",
      choose: true,
      refused: false,
    });
    expect(savedLine({ ...base, warning: "cannot_tell", refused_from: "1.2.3" }, running, true)?.text).toBe(
      "Batonly can't tell who else can change your Hermes program. From version 1.2.3 on, Batonly won't share it while that is so. Install Hermes in a folder inside your own user folder, then choose it here.",
    );
    // Unfinished: no advice to move it, and no button.
    expect(savedLine({ ...base, warning: "unfinished" }, running, true)).toEqual({
      text: "Batonly couldn't finish checking your Hermes program in time. This can happen when the computer is very busy. From version 0.10.0 on, Batonly may not start sharing when this happens.",
      choose: false,
      refused: false,
    });
  });

  it("says when the saved program is gone or changed", () => {
    expect(savedLine({ ...base, gone: true }, running, true)?.text).toBe("The Hermes program chosen earlier is no longer there. Choose it again.");
    expect(savedLine({ ...base, verdict: "not_supported" }, running, true)?.text).toBe(
      "The Hermes program chosen earlier is now a version Batonly doesn't work with. Choose it again or choose another.",
    );
  });

  it("speaks of the program the sharing part finds when none was chosen", () => {
    const found = { ...base, chosen: false };
    // No program chosen, Hermes on the PATH, anyone can change it, sharing stopped: the person is told why.
    expect(savedLine({ ...found, verdict: "not_allowed_anyone" }, stopped, true)).toEqual({
      text: "Batonly won't start sharing: anyone using this computer can change your Hermes program or its folder. Install Hermes in a folder inside your own user folder, then choose it here.",
      choose: true,
      refused: true,
    });
    expect(savedLine({ ...found, gone: true }, running, true)?.text).toBe("Your Hermes program is no longer there. Choose it again.");
    expect(savedLine({ ...found, verdict: "not_supported" }, running, true)?.text).toBe(
      "Your Hermes program is now a version Batonly doesn't work with. Choose it again or choose another.",
    );
    expect(savedLine({ ...found, warning: "group" }, running, true)?.text).toContain("your Hermes program");
    for (const v of ["not_allowed_anyone", "not_allowed_other_account", "not_allowed_cannot_tell", "not_supported", "unknown"] as const) {
      expect(savedLine({ ...found, verdict: v }, running, true)?.text ?? "").not.toContain("chosen earlier");
    }
  });

  it("is never silent where a start refuses: a version that can't be told", () => {
    expect(savedLine({ ...base, verdict: "unknown" }, running, true)).toEqual({
      text: "Batonly couldn't tell which version your Hermes program is, so it won't start sharing with it. This can happen when the computer is very busy. Choose it again or choose another.",
      choose: true,
      refused: true,
    });
    expect(savedLine({ ...base, verdict: "unknown" }, stopped, true)?.refused).toBe(true);
  });
});

// Bob's words (#1342, PR B round): while sharing still runs, the program runs; say what the next start does.
describe("a refused program while sharing still runs, and when it is stopped", () => {
  const MOVE = "Install Hermes in a folder inside your own user folder, then choose it here.";
  it("says the next start won't use it, not that it won't run", () => {
    const line = (verdict: SavedHermes["verdict"], c: ConnectorState) => savedLine({ ...base, verdict }, c, true)?.text;
    expect(line("not_allowed_anyone", running)).toBe(
      `Anyone using this computer can change your Hermes program or its folder, so Batonly won't start sharing with it again. ${MOVE}`,
    );
    expect(line("not_allowed_other_account", running)).toBe(
      `Your Hermes program belongs to another account on this computer, so Batonly won't start sharing with it again. ${MOVE}`,
    );
    expect(line("not_allowed_cannot_tell", running)).toBe(
      `Batonly can't tell who else can change your Hermes program, so it won't start sharing with it again. ${MOVE}`,
    );
    expect(line("not_allowed_cannot_tell", stopped)).toBe(`Batonly won't start sharing: it can't tell who else can change your Hermes program. ${MOVE}`);
    for (const v of ["not_allowed_anyone", "not_allowed_other_account", "not_allowed_cannot_tell", "not_allowed_unfinished"] as const) {
      expect(line(v, running)).not.toContain("won't run");
    }
  });

  it("gives a check that did not finish its own words, never \"can't tell\"", () => {
    const run = savedLine({ ...base, verdict: "not_allowed_unfinished" }, running, true);
    const stop = savedLine({ ...base, verdict: "not_allowed_unfinished" }, stopped, true);
    expect(run?.text).toBe(
      "Batonly couldn't finish checking your Hermes program in time, so it may not start sharing with it again. This can happen when the computer is very busy.",
    );
    expect(stop?.text).toBe(
      "Batonly may not start sharing: it couldn't finish checking your Hermes program in time. This can happen when the computer is very busy. To try again, open “My agent” and choose “Turn sharing on”.",
    );
    for (const l of [run, stop]) {
      expect(l?.text).not.toMatch(/can't tell/);
      expect(l?.refused).toBe(true);
    }
    expect(checkedLines("not_allowed_unfinished").words).not.toMatch(/can't tell/);
  });

  it("names the way on as the app names it, and only a control the app has here", () => {
    const unfinished = { ...base, verdict: "not_allowed_unfinished" as const };
    // Where the app shares: its main window's button, then the screen's button.
    expect(savedLine(unfinished, stopped, true)?.text).toMatch(/open “My agent” and choose “Turn sharing on”\.$/);
    // Elsewhere (Linux, another backend) there is no such control: the approvals window's words.
    expect(savedLine(unfinished, stopped, false)?.text).toBe(
      "Batonly may not start sharing: it couldn't finish checking your Hermes program in time. This can happen when the computer is very busy. Start sharing on this computer again.",
    );
    const notRestarted = { checked: { folder: "", version: null, verdict: "reviewed" as const }, saved: "not_restarted" as const };
    expect(savedText(notRestarted, false)).toBe("Saved, but sharing didn't start again. Start sharing on this computer again.");
    for (const v of ["not_allowed_anyone", "not_allowed_other_account", "not_allowed_cannot_tell", "not_allowed_unfinished", "unknown"] as const) {
      expect(savedLine({ ...base, verdict: v }, stopped, false)?.text ?? "").not.toMatch(/Turn sharing on|Share an agent/);
    }
  });

  it("never names \"Look again\" outside the setup screen's search", () => {
    const verdicts: SavedHermes["verdict"][] = [
      "reviewed",
      "unchecked_allowed",
      "not_supported",
      "unknown",
      "not_allowed_anyone",
      "not_allowed_other_account",
      "not_allowed_cannot_tell",
      "not_allowed_unfinished",
      "not_checked",
    ];
    const texts: string[] = [];
    for (const v of verdicts) {
      for (const c of [running, stopped, null]) {
        for (const chosen of [true, false]) texts.push(savedLine({ ...base, chosen, verdict: v }, c, true)?.text ?? "");
      }
      const l = checkedLines(v);
      texts.push(l.words, l.hint ?? "");
    }
    for (const w of ["group", "cannot_tell", "unfinished"] as const) texts.push(savedLine({ ...base, warning: w }, running, true)?.text ?? "");
    texts.push(savedLine({ ...base, gone: true }, running, true)?.text ?? "");
    for (const code of ["share_hermes_not_usable", "share_hermes_changed", "share_hermes_busy", "dialog_open", "x"]) texts.push(chooseErrorText(code));
    for (const t of texts) expect(t).not.toMatch(/look again/i);
  });
});

describe("the texts of the choice", () => {
  it("are the approved words", () => {
    expect(CHOOSE_BUTTON).toBe("Choose the Hermes program…");
    expect(CHOOSE_HINT).toBe("If your Hermes is not in the list, choose it here.");
    expect(SEVERAL_FOUND).toBe("More than one Hermes is here. Pick the one to share.");
    expect(CHECKING).toBe("Checking this program…");
    expect(SETTINGS_LABEL).toBe("Hermes program");
    expect(SETTINGS_NONE).toBe("The Hermes that Batonly finds on this computer");
    expect(folderLine("/a b/c")).toBe("In /a b/c");
    expect(savedText({ checked: { folder: "", version: null, verdict: "reviewed" }, saved: "restarted" }, true)).toBe(
      "Saved. Sharing starts again with this program.",
    );
    expect(savedText({ checked: { folder: "", version: null, verdict: "reviewed" }, saved: "next_start" }, true)).toBe(
      "Saved. Batonly uses this program the next time sharing starts.",
    );
    expect(savedText({ checked: { folder: "", version: null, verdict: "reviewed" }, saved: "not_restarted" }, true)).toBe(
      "Saved, but sharing didn't start again. To try again, open “My agent” and choose “Turn sharing on”.",
    );
    expect(chooseErrorText("share_hermes_settings_changed")).toBe(
      "Batonly couldn't save this choice because its sharing settings changed at the same moment. Choose the program again.",
    );
    expect(chooseErrorText("share_hermes_settings_unreadable")).toBe(
      "Batonly couldn't save this choice: its sharing settings can't be read. If it keeps happening, copy the details for whoever helps you.",
    );
    expect(chooseErrorText("share_hermes_not_usable")).toBe("Batonly can't use this file. Choose the Hermes program itself.");
    expect(chooseErrorText("dialog_open")).toBe(
      "Nothing was changed, because another question is still open on your screen. Answer it first, then choose again.",
    );
  });

  it("name no command, no file of ours, no connector and no service, and promise no undo", () => {
    const texts = [
      CHOOSE_BUTTON,
      CHOOSE_HINT,
      SEVERAL_FOUND,
      CHECKING,
      SETTINGS_LABEL,
      SETTINGS_NONE,
      ...["share_hermes_not_usable", "share_hermes_settings_changed", "share_hermes_settings_unreadable", "share_hermes_write_failed", "share_hermes_changed", "share_hermes_busy", "dialog_open", "x"].map(chooseErrorText),
      ...(["restarted", "next_start", "not_restarted"] as const).map((s) => savedText({ checked: { folder: "", version: null, verdict: "reviewed" }, saved: s }, true) ?? ""),
      ...(["group", "cannot_tell", "unfinished"] as const).map((w) => savedLine({ ...base, warning: w }, running, true)?.text ?? ""),
      ...(["not_allowed_anyone", "not_allowed_other_account", "not_allowed_cannot_tell", "not_allowed_unfinished", "not_supported", "unknown"] as const).flatMap((v) => [
        savedLine({ ...base, verdict: v }, running, true)?.text ?? "",
        savedLine({ ...base, verdict: v }, stopped, true)?.text ?? "",
      ]),
      savedLine({ ...base, gone: true }, running, true)?.text ?? "",
    ];
    for (const t of texts) {
      expect(t).not.toMatch(/connector|service|\.toml|hermes_bin|terminal|command|undo|go back/i);
    }
  });
});
