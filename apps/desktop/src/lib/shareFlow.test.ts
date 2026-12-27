import { afterEach, describe, expect, it, vi } from "vitest";
import appSource from "../App.svelte?raw";
import { startFailure } from "./failure";
import { LEFT_OVER_LINE, NO_MODEL_KEY, restartErrorText, TERMS_SHARING_WORDS, TROUBLE_WORDS, troubleOf, showsSharing, SETTINGS_OFF_WORDS, AGAIN_WORDS, REMOVE_WORDS, pairedNames, shareDoor, SHARE_ENTRY_ENABLED, SHARE_PLATFORMS, againErrorText, canSetUpAgain, needsRewrite, canShareFromHere, flowErrorText, homeShort, OTHER_ACCOUNT_PROGRAM, platformOf, removeErrorText, againWords, watchUntil, SHARING_WATCH, sharingState, nothingSharing, turnOnFromApprovals, TURN_ON_NOT_NOW } from "./shareFlow";
import { KEY_SERVICE_HOLDS } from "./shareSetup";
import { checkWords } from "./checkWords";
import { NOT_RUNNING_LINE, QUEUED_RUNNING_AGAIN, RESUME_WORDS, START_SHARING, TURN_ON_BUTTON, refusalWords } from "./approval";
import { QUEUED_STOPPED, QUEUED_STOPPED_ACTING } from "./approvalsWindow";
const shareScreens = import.meta.glob(["../components/Share*.svelte", "../components/TermsSharing.svelte", "../components/SettingsDialog.svelte", "../components/ApprovalsDialog.svelte"], {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

const MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15";
const WIN = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Edg/120";
const LINUX = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15";

describe("platform and entry", () => {
  it("reads the platform from the webview text", () => {
    expect(platformOf(MAC)).toBe("mac");
    expect(platformOf(WIN)).toBe("windows");
    expect(platformOf(LINUX)).toBe("linux");
    expect(platformOf("Android; Linux")).toBe("other");
  });
  it("offers the entry on a Mac and on Windows with a relay, not on Linux", () => {
    expect(canShareFromHere(MAC, "relay", true)).toBe(true);
    expect(canShareFromHere(MAC, "mock", true)).toBe(false);
    expect(canShareFromHere(LINUX, "relay", true)).toBe(false);
    expect(canShareFromHere(WIN, "relay", true)).toBe(true);
  });
});

describe("entry gate", () => {
  it("is on, for macOS and Windows with the real relay (G28)", () => {
    expect(SHARE_ENTRY_ENABLED).toBe(true);
    expect(SHARE_PLATFORMS).toEqual(["mac", "windows"]);
    expect(canShareFromHere(MAC, "relay")).toBe(true);
    expect(canShareFromHere(MAC, "mock")).toBe(false);
    expect(canShareFromHere(WIN, "relay")).toBe(true);
    expect(canShareFromHere(LINUX, "relay")).toBe(false);
  });
});

describe("words", () => {
  it("words each error state and hides the backend's text", () => {
    expect(flowErrorText({ code: "relay_unreachable" })).toContain("can't reach its relay");
    expect(flowErrorText({ code: "connector_stopped" })).toContain("stopped");
    expect(flowErrorText({ code: "pairing_in_progress" })).toContain("already under way");
    expect(flowErrorText({ code: "not_in_applications" })).toBe(
      "Move Batonly to Applications first, then open it from there and try again.",
    );
    expect(flowErrorText({ code: "connector_exists" })).toContain("already has a sharing setup");
    expect(flowErrorText({ code: "own_link" })).toContain("this computer's own");
    expect(flowErrorText({ code: "no_pairing_open" })).toContain("No pairing is open");
    expect(flowErrorText({ code: "service_bad_env", params: { name: "MY_KEY", problem: "model_key_needed" } })).toContain("model key");
    expect(flowErrorText({ code: "service_bad_env", params: { name: "MY_KEY", problem: "model_key_needed" } })).not.toContain("MY_KEY");
    expect(flowErrorText({ code: "service_bad_env", params: { problem: "bad_name" } })).toContain("needs fixing");
    expect(flowErrorText({ code: "service_bad_env" })).toContain("needs fixing");
    expect(flowErrorText({ code: "connector_app_location" })).toContain("Program Files");
    expect(flowErrorText({ code: "connector_app_location" })).toContain("Applications");
    expect(flowErrorText({ code: "pair_ended" })).toContain("ended before it finished");
    expect(flowErrorText({ code: "pair_cancelled" })).toContain("ended before it finished");
    expect(flowErrorText(new Error("/Users/me/x failed"))).not.toContain("Users");
  });
});

describe("removal words (G25)", () => {
  it("claims only what the code does", () => {
    expect(REMOVE_WORDS.kept).toContain("Nothing in that folder is deleted");
    expect(REMOVE_WORDS.what).toContain("removed with it");
    // C52 (Dee, 15 Dec): the way back is the switch's "Turn sharing on" (#1275).
    expect(REMOVE_WORDS.again).toBe("To share again, turn sharing on. Batonly sets it up again.");
    expect(REMOVE_WORDS.title).toBe("Take sharing off this computer");
    expect(REMOVE_WORDS.confirm).toBe("Take it off");
    expect(REMOVE_WORDS.what + REMOVE_WORDS.kept + REMOVE_WORDS.again).not.toContain("terminal");
  });
  it("words a foreign file apart from a removal, and never shows a backend text", () => {
    expect(removeErrorText({ code: "service_unit_foreign", message: "/Users/me/x" })).toContain("did not write");
    expect(removeErrorText({ code: "service_unit_foreign" })).not.toBe(REMOVE_WORDS.done);
    expect(removeErrorText({ code: "service_unit_other_data_dir" }, "windows")).toContain("sign-in task");
    expect(removeErrorText({ code: "service_unit_other_data_dir" }, "windows")).not.toContain("service");
    expect(removeErrorText({ code: "weird", message: "/Users/me/x" })).not.toContain("/Users");
    expect(removeErrorText({ code: "service_calls_pending" })).toContain("Another Batonly step");
  });
  it("shows the home folder as ~", () => {
    expect(homeShort("/Users/ab/Library/x")).toBe("~/Library/x");
    expect(homeShort("/home/ab")).toBe("~");
    expect(homeShort("C:\\Users\\ab\\AppData")).toBe("~\\AppData");
    expect(homeShort("/home/ab/.batonly")).toBe("~/.batonly");
    expect(homeShort("/home/ab/.local/share/batonly")).toBe("~/.local/share/batonly");
    expect(homeShort("/Users/ab/")).toBe("~");
    expect(homeShort("C:\\Users\\ab\\")).toBe("~");
    expect(homeShort("/home/group/.snapshots/ab/.batonly")).toBe("…/.batonly");
    // A home that sits deeper, and the shared folder: no name but the folder's own.
    expect(homeShort("/home/group/ab/.batonly")).toBe("…/.batonly");
    expect(homeShort("/Users/Shared/batonly")).toBe("…/batonly");
    expect(homeShort("C:\\Users\\group\\ab\\batonly")).toBe("…\\batonly");
    expect(homeShort("/var/lib/batonly")).toBe("…/batonly");
    expect(homeShort("/Volumes/disk/ab/batonly/")).toBe("…/batonly");
    expect(homeShort("D:\\people\\ab\\batonly")).toBe("…\\batonly");
  });
});

describe("removal wiring in App (G25)", () => {
  it("gives Settings the way only under the share entry's own gate", () => {
    expect(appSource).toMatch(/onRemoveSharing=\{canShareFromHere\(navigator\.userAgent, info\?\.backend\)\s*\?/);
    expect(appSource).toContain('share = "remove"');
    expect(appSource).toContain("<ShareRemove");
    expect(appSource).toContain("<ShareAgain");
    expect(appSource).toContain("shareDoor(shareFlowApi.canSetUpAgain, ");
  });
});

describe("set sharing up again (G27)", () => {
  it("is offered for a set-up folder with no service file or a stopped service, nothing else", () => {
    expect(canSetUpAgain({ state: "not_installed", reason: "absent" })).toBe(true);
    expect(canSetUpAgain({ state: "installed_stopped", unit_problem: null })).toBe(true);
    expect(canSetUpAgain({ state: "disabled", unit_problem: null })).toBe(true);
    // #1276 S2: a changed or unsafe unit goes here too; the setup would refuse it.
    expect(canSetUpAgain({ state: "disabled", unit_problem: { kind: "changed" } })).toBe(true);
    expect(canSetUpAgain({ state: "installed_stopped", unit_problem: { kind: "unsafe", problem: "model_key_in_unit" } })).toBe(true);
    expect(needsRewrite({ state: "installed_stopped", unit_problem: { kind: "changed" } })).toBe(true);
    expect(needsRewrite({ state: "installed_stopped", unit_problem: null })).toBe(false);
    expect(needsRewrite({ state: "running", unit_problem: { kind: "changed" } })).toBe(false);
    for (const st of [
      { state: "not_set_up" },
      { state: "no_service" },
      { state: "not_installed", reason: "foreign" },
      { state: "not_installed", reason: "other_data_dir" },
      { state: "running" },
      { state: "starting" },
      { state: "refused" },
      { state: "unreachable" },
    ])
      expect(canSetUpAgain(st)).toBe(false);
    expect(canSetUpAgain(null)).toBe(false);
  });
  it("the door: the screen only when the state says so; a throw or a refusal goes to the setup", async () => {
    expect(await shareDoor(async () => true)).toBe("again");
    expect(await shareDoor(async () => false)).toBe("setup");
    expect(await shareDoor(async () => { throw { code: "x" }; })).toBe("setup");
  });
  it("the words claim no history, no pairing and no key, and say who comes back", () => {
    expect(AGAIN_WORDS.what + AGAIN_WORDS.title).not.toMatch(/\b(before|again|back)\b/i);
    expect(AGAIN_WORDS.what).not.toContain("names the program");
    expect(AGAIN_WORDS.paired).toContain("as their grants allow");
    expect(AGAIN_WORDS.keeps).toContain("no pairing and reads or copies no key");
    expect(AGAIN_WORDS.keeps).toContain("they can send tasks to your agent again");
    expect(AGAIN_WORDS.keeps).toContain("does not come back");
    expect(AGAIN_WORDS.keeps).not.toContain("from your agent");
  });
  it("lists every paired device, the person's own included, as plain bounded text", () => {
    const r = pairedNames({ peers: [{ name: "<img src=x>Mia\u202e" }, { name: "Own", own_device: true }, { name: "" }, ...Array.from({ length: 6 }, (_, i) => ({ name: `P${i}` }))] });
    expect(r?.count).toBe(9);
    expect(r?.names).toHaveLength(5);
    expect(r?.names[0]).not.toContain("<");
    expect(r?.names[0]).not.toContain("\u202e");
    expect(r?.names).toContain("Own");
    expect(pairedNames({ peers: [{ name: "Own", own_device: true }] })).toEqual({ count: 1, names: ["Own"], others: false });
    // C89: a friend is never "A device with no name"; only the owner's own device without a name is.
    expect(pairedNames({ peers: [{}] })?.names).toEqual(["A friend"]);
    expect(pairedNames({ peers: [{ own_device: true }] })?.names).toEqual(["A device with no name"]);
  });
  it("does not hide what could not be read or was left out", () => {
    expect(pairedNames({ peers: [], unreadable: 2 })).toEqual({ count: 0, names: [], others: true });
    expect(pairedNames({ peers: [{ name: "A" }], omitted: { peers: 40 } })?.count).toBe(41);
    expect(pairedNames({ peers: [] })).toEqual({ count: 0, names: [], others: false });
    expect(pairedNames("x")).toBeNull();
    expect(pairedNames({})).toBeNull();
  });
  it.each([
    ["service_bad_env", "Nothing was changed"],
    ["service_unit_unsafe", "may have been written"],
    ["service_unit_foreign", "changed nothing"],
    ["service_unit_other_data_dir", "changed nothing"],
    ["service_busy", "Another Batonly step"],
    ["service_calls_pending", "Another Batonly step"],
    ["service_call_timeout", "may start the next time you sign in"],
    ["service_manager_failed", "may start the next time you sign in"],
    ["service_io", "may start the next time you sign in"],
    ["not_confirmed", "You chose not to"],
    ["terms_not_accepted", "Accept Batonly's terms"],
    ["connector_program_not_found", "Reinstall Batonly"],
    ["service_unsupported_os", "isn't available"],
    ["connector_app_location", "Move it to a folder that stays"],
    ["no_connector", "can't reach sharing"],
  ])("%s has its own words", (code, words) => {
    expect(againErrorText({ code, message: "/Users/me/x KEY=abc", params: { problem: "model_key_in_unit" } })).toContain(words);
  });
  it("service_unit_unsafe does not say 'nothing was changed' nor blame the model key", () => {
    const t = againErrorText({ code: "service_unit_unsafe" });
    expect(t).not.toContain("Nothing was changed");
    expect(t).not.toContain("model key");
  });
  it("an unknown code never says nothing was shared and shows no backend text", () => {
    const t = againErrorText({ code: "x", message: "/Users/me" });
    expect(t).not.toContain("Nothing was shared");
    expect(t).not.toContain("/Users");
    expect(t).toContain("may or may not be on");
  });
});

it("says why sharing can't start when another account installed the program", () => {
  const other = { code: "service_unit_unsafe", params: { problem: "program_owner" } };
  expect(flowErrorText(other)).toBe(OTHER_ACCOUNT_PROGRAM);
  expect(againErrorText(other)).toBe(OTHER_ACCOUNT_PROGRAM);
  // Any other safety refusal keeps its own words.
  const writable = { code: "service_unit_unsafe", params: { problem: "program_writable" } };
  expect(againErrorText(writable)).not.toBe(OTHER_ACCOUNT_PROGRAM);
  expect(flowErrorText(writable)).not.toBe(OTHER_ACCOUNT_PROGRAM);
});

describe("page sources", () => {
  // #1296 B-1: one look-behind keeps the whole window from loading on macOS before 13.3.
  it("hold no look-behind pattern", () => {
    const sources = import.meta.glob("../**/*.{ts,js,svelte}", { query: "?raw", import: "default", eager: true }) as Record<string, string>;
    const forms = ["(?<" + "=", "(?<" + "!"];
    expect(Object.keys(sources).length).toBeGreaterThan(50);
    expect(Object.entries(sources).filter(([, text]) => forms.some((f) => text.includes(f))).map(([path]) => path)).toEqual([]);
  });
});

describe("Windows words (G27-W1)", () => {
  it("names the sign-in task and promises no guard that Windows lacks", () => {
    expect(`${REMOVE_WORDS.whatWindows} ${REMOVE_WORDS.doneWindows}`).not.toMatch(/service file|within about a minute/);
    expect(REMOVE_WORDS.whatWindows).toContain("sign-in task");
    expect(againWords("windows").keeps).toContain("no key, and puts no key in the sign-in task");
    for (const code of ["service_unit_foreign", "service_unit_unsafe", "service_unit_other_data_dir"]) {
      expect(againErrorText({ code }, "windows")).not.toContain("service file");
    }
    expect(removeErrorText({ code: "service_unit_foreign" }, "windows")).toContain("sign-in task");
    expect(againWords("mac")).toEqual(AGAIN_WORDS);
  });
  // #1319: the program is part of Batonly; turning sharing on installs and downloads nothing.
  it("never speak of installing, downloading or a service when turning sharing on", () => {
    for (const platform of ["mac", "windows"] as const) {
      const w = againWords(platform);
      const text = [w.title, w.what, w.keeps, w.confirm, w.working, w.starting, w.notRunning, w.rewrite, w.rewriteWindows].join(" ");
      expect(text).not.toMatch(/install|download|service/i);
      expect(KEY_SERVICE_HOLDS).not.toMatch(/install|download|service/i);
      for (const code of ["service_bad_env", "service_unit_unsafe", "service_unit_foreign", "service_unit_other_data_dir", "service_call_timeout", "service_manager_failed", "service_io"]) {
        expect(againErrorText({ code }, platform)).not.toMatch(/install|download|service/i);
      }
    }
  });
});

// #1319: what a person reads about turning sharing on or off, removing, repairing or restarting it never says
// "service" or "install", on any system. The two sentences left with "install" are about installing the Batonly app
// itself (another account's copy, or a copy with no sharing program), which is what the person has to do there.
describe("the sharing words", () => {
  const ABOUT_THE_APP = [OTHER_ACCOUNT_PROGRAM, "Reinstall Batonly, then try again."];
  const CODES = [
    "service_bad_env", "service_unit_unsafe", "service_unit_changed", "service_unit_foreign", "service_unit_other_data_dir",
    "service_not_installed", "service_not_set_up", "service_busy", "service_calls_pending", "service_call_timeout",
    "service_manager_failed", "service_io", "service_unsupported_os", "service_root_refused", "service_bad_path",
    "connector_program_not_found", "not_confirmed", "terms_not_accepted", "no_connector", "data_dir_ambiguous", "other",
  ];
  const PROBLEMS = [undefined, "program_owner", "program_writable", "model_key_in_unit", "model_key_needed"];
  function says(text: string, where: string): void {
    let rest = text;
    for (const s of ABOUT_THE_APP) rest = rest.replace(s, "");
    expect(rest, where).not.toMatch(/servic|install/i);
  }
  it("say neither 'service' nor 'install', in the texts and their errors", () => {
    const fixed = [
      ...Object.values(REMOVE_WORDS), ...Object.values(TROUBLE_WORDS), ...Object.values(TERMS_SHARING_WORDS),
      ...Object.values(SETTINGS_OFF_WORDS),
      LEFT_OVER_LINE, NO_MODEL_KEY, KEY_SERVICE_HOLDS,
      checkWords("service_holds_model_key"), TURN_ON_NOT_NOW,
    ];
    fixed.forEach((t, i) => says(t, `text ${i}`));
    for (const platform of ["mac", "windows"] as const) {
      Object.values(againWords(platform)).forEach((t) => says(t, `again ${platform}`));
      for (const code of CODES) {
        for (const problem of PROBLEMS) {
          const e = { code, params: problem === undefined ? {} : { problem } };
          says(removeErrorText(e, platform), `remove ${code} ${platform}`);
          says(againErrorText(e, platform), `again ${code} ${platform}`);
          says(restartErrorText(e, platform), `restart ${code} ${platform}`);
        }
      }
    }
  });
  // The Approvals window's lines about sharing and the connector, and its refusals (#1326 moved its way on into the app).
  it("nor do the Approvals texts about sharing, or its refusals", () => {
    [NOT_RUNNING_LINE, QUEUED_RUNNING_AGAIN, START_SHARING, TURN_ON_BUTTON, QUEUED_STOPPED, QUEUED_STOPPED_ACTING, ...Object.values(RESUME_WORDS)]
      .forEach((t, i) => says(t, `approvals ${i}`));
    const REFUSALS = [
      "audit_error", "command_failed", "command_queue", "confirm_timed_out", "confirm_too_fast", "confirm_wait", "connector_not_running",
      "dialog_open", "failed", "files_not_shown", "grant_error", "lapsed", "no_connector", "not_awaiting_approval", "not_confirmed",
      "peer_key_unusable", "peer_unverified", "provider_rotating", "queue_full", "queued_not_running", "queued_running", "queued_starting",
      "queued_waiting", "revocation_in_progress", "runtime_not_ready", "sharing_paused", "store_error", "unknown_command", "unknown_grant",
      "unknown_task", "unseen_not_acknowledged", "view_changed", "view_required", "wrong_state", "other",
    ];
    for (const code of REFUSALS) says(refusalWords({ code, params: {} }).text, `refusal ${code}`);
  });
  it("and the sharing screens' own text says neither", () => {
    expect(Object.keys(shareScreens).length).toBeGreaterThan(10);
    for (const [file, source] of Object.entries(shareScreens)) {
      // The text a person sees: no script, style, comments, tags (attributes and test ids) or {code}.
      const text = source
        .replace(/<script[\s\S]*?<\/script>/g, "")
        .replace(/<style[\s\S]*?<\/style>/g, "")
        .replace(/<!--[\s\S]*?-->/g, "")
        .replace(/<[^>]*>/g, " ")
        .replace(/\{[^}]*\}/g, " ");
      says(text, file);
      // Strings written in the markup's {code}.
      const markup = source.replace(/<script[\s\S]*?<\/script>/g, "").replace(/<!--[\s\S]*?-->/g, "");
      for (const code of markup.match(/\{[^}]*\}/g) ?? []) for (const m of code.matchAll(/"([^"]*)"/g)) says(m[1] ?? "", file);
    }
  });
});

// G28-S1: running goes to "Sharing is on", before the turn-on question and never to the setup.
describe("the door while sharing runs", () => {
  it("is 'on' when it runs, and a state that can't be read stays the setup", async () => {
    const no = async () => false;
    const yes = async () => true;
    expect(await shareDoor(no, yes)).toBe("on");
    expect(await shareDoor(yes, no)).toBe("again");
    expect(await shareDoor(no, no)).toBe("setup");
    expect(await shareDoor(yes, () => Promise.reject(new Error("x")))).toBe("setup");
  });
  it("names no service on Windows where the turn-on screen speaks of the task", () => {
    const w = againWords("windows");
    expect(`${w.what} ${w.starting} ${w.notRunning}`).not.toMatch(/service/);
  });
});

describe("states that are neither on nor off (G28R)", () => {
  const installed = { state: "installed" };
  it("a restart is its own case, and unreadable only where a service may be", () => {
    expect(troubleOf({ state: "needs_restart", setup: installed })).toBe("restart");
    for (const state of ["unreachable", "connect_failed", "refused"]) {
      expect(troubleOf({ state, setup: installed })).toBe("unknown");
      expect(troubleOf({ state, setup: null })).toBe("unknown");
      expect(troubleOf({ state, setup: { state: "not_installed" } })).toBeNull();
    }
    for (const state of ["running", "starting", "disabled", "installed_stopped", "not_set_up"]) {
      expect(troubleOf({ state, setup: installed })).toBeNull();
    }
    expect(showsSharing({ state: "running" })).toBe(true);
    expect(showsSharing({ state: "installed_stopped", setup: installed })).toBe(false);
  });
  // G28R-N4.
  it("the sentences name the controls that exist", () => {
    expect(SETTINGS_OFF_WORDS.intro).toBe("It stays on while Batonly's window is closed and after you restart the computer. Turning it off keeps everything set up. Cards that are with your agent stop.");
  });
});


// #1321
describe("watchUntil", () => {
  afterEach(() => {
    vi.useRealTimers();
  });
  it("reads every 3 s for at most 2 minutes by default", () => {
    expect(SHARING_WATCH).toEqual({ everyMs: 3_000, forMs: 120_000 });
  });
  it("reads every interval until settled, then ends once", async () => {
    vi.useFakeTimers();
    const answers = [false, false, true];
    const tick = vi.fn(async () => answers.shift() ?? true);
    const onEnd = vi.fn();
    watchUntil(tick, onEnd, { everyMs: 100, forMs: 10_000 });
    expect(tick).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(100);
    expect(tick).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(200);
    expect(tick).toHaveBeenCalledTimes(3);
    expect(onEnd).toHaveBeenCalledTimes(1);
    expect(onEnd).toHaveBeenCalledWith("settled");
    await vi.advanceTimersByTimeAsync(1_000);
    expect(tick).toHaveBeenCalledTimes(3);
  });
  it("ends at its bound, and a throwing read counts as not settled", async () => {
    vi.useFakeTimers();
    const tick = vi.fn(async () => {
      throw new Error("x");
    });
    const onEnd = vi.fn();
    watchUntil(tick, onEnd, { everyMs: 100, forMs: 1_000 });
    await vi.advanceTimersByTimeAsync(5_000);
    // Reads at 100 ms to 900 ms; the bound at 1 s comes before a tenth.
    expect(tick).toHaveBeenCalledTimes(9);
    expect(onEnd).toHaveBeenCalledTimes(1);
    expect(onEnd).toHaveBeenCalledWith("timed_out");
  });
  it("never starts a read while one is on its way", async () => {
    vi.useFakeTimers();
    let answer: (v: boolean) => void = () => {};
    const tick = vi.fn(() => new Promise<boolean>((r) => (answer = r)));
    watchUntil(tick, vi.fn(), { everyMs: 100, forMs: 10_000 });
    await vi.advanceTimersByTimeAsync(1_000);
    expect(tick).toHaveBeenCalledTimes(1);
    answer(false);
    await vi.advanceTimersByTimeAsync(100);
    expect(tick).toHaveBeenCalledTimes(2);
  });
  it("ends at its bound even while a read never answers", async () => {
    vi.useFakeTimers();
    const tick = vi.fn(() => new Promise<boolean>(() => {}));
    const onEnd = vi.fn();
    watchUntil(tick, onEnd, { everyMs: 100, forMs: 1_000 });
    await vi.advanceTimersByTimeAsync(1_000);
    expect(tick).toHaveBeenCalledTimes(1);
    expect(onEnd).toHaveBeenCalledTimes(1);
    expect(onEnd).toHaveBeenCalledWith("timed_out");
  });
  it("stop ends it at once, with no end call and no read after", async () => {
    vi.useFakeTimers();
    const tick = vi.fn(async () => false);
    const onEnd = vi.fn();
    const stop = watchUntil(tick, onEnd, { everyMs: 100, forMs: 10_000 });
    await vi.advanceTimersByTimeAsync(250);
    stop();
    await vi.advanceTimersByTimeAsync(1_000);
    expect(tick).toHaveBeenCalledTimes(2);
    expect(onEnd).not.toHaveBeenCalled();
  });
});

// #1326 review: the watch's end is not taken as "off".
describe("the words when the watch runs out", () => {
  it("say it could not confirm, and what to do next, with no claim that sharing is off and no service talk", () => {
    const f = startFailure(null);
    expect(f.cause).toContain("It may still be starting");
    expect(f.fix.label).toBe("Check again");
    expect(f.cause).not.toMatch(/not running|is off|service|terminal/);
    for (const p of ["mac", "windows"] as const) {
      expect(againWords(p).starting).not.toMatch(/service/i);
      expect(againWords(p).notRunning).not.toMatch(/service/i);
    }
  });
});

// #1315 / #1326 review: Approvals' "Turn sharing on" never ends with nothing happening.
describe("turnOnFromApprovals", () => {
  function wiring(canOpen: boolean, opens: boolean | Error) {
    const calls: string[] = [];
    const notes: string[] = [];
    const o = {
      canOpen: () => canOpen,
      close: async () => {
        calls.push("close");
      },
      open: async () => {
        calls.push("open");
        if (opens instanceof Error) throw opens;
        return opens;
      },
      back: (n: string) => {
        calls.push("back");
        notes.push(n);
      },
    };
    return { o, calls, notes };
  }
  it("closes Approvals, then opens the sharing door", async () => {
    const { o, calls, notes } = wiring(true, true);
    expect(await turnOnFromApprovals(o)).toBe(true);
    expect(calls).toEqual(["close", "open"]);
    expect(notes).toEqual([]);
  });
  it("when the door can't open now, Approvals comes back saying so, without trying", async () => {
    const { o, calls, notes } = wiring(false, true);
    expect(await turnOnFromApprovals(o)).toBe(false);
    expect(calls).toEqual(["back"]);
    expect(notes).toEqual([TURN_ON_NOT_NOW]);
  });
  it.each([false, new Error("x")])("when the door does not open (%s), Approvals comes back saying so", async (opens) => {
    const { o, calls, notes } = wiring(true, opens);
    expect(await turnOnFromApprovals(o)).toBe(false);
    expect(calls).toEqual(["close", "open", "back"]);
    expect(notes).toEqual([TURN_ON_NOT_NOW]);
  });
  it("is what App wires to Approvals: the share door, its busy checks, and a way back with the note", () => {
    expect(appSource).toMatch(/onTurnOn=\{canShareFromHere\(navigator\.userAgent, info\?\.backend\)\s*\?/);
    expect(appSource).toMatch(/void turnOnFromApprovals\(\{\s*canOpen: \(\) => !doorReading && share === null,/);
    expect(appSource).toMatch(/open: openShare,/);
    expect(appSource).toMatch(/back: \(n\) => \{\s*if \(!approving && document\.querySelector\("dialog\[open\]"\) !== null\) return;\s*approvalsNote = n;\s*approving = true;/);
    // Closing for the door clears an old line first.
    expect(appSource).toMatch(/close: async \(\) => \{\s*approvalsNote = null;\s*approving = false;\s*await tick\(\);/);
    expect(appSource).toContain("note={approvalsNote}");
    // openShare says whether a share screen opened.
    expect(appSource).toMatch(/async function openShare\(\): Promise<boolean>/);
  });
});

describe("sharingState (#1482): on, not running or off, as the tray reads it", () => {
  it("tells a stopped task from one that is off", () => {
    expect(sharingState({ state: "running" })).toBe("on");
    expect(sharingState({ state: "starting" })).toBe("on");
    expect(sharingState({ state: "needs_restart" })).toBe("on");
    expect(sharingState({ state: "installed_stopped" })).toBe("not_running");
    for (const state of ["disabled", "not_installed", "not_set_up", "no_service"]) expect(sharingState({ state })).toBe("off");
    for (const state of ["connect_failed", "unreachable", "refused"]) expect(sharingState({ state })).toBeNull();
    expect(sharingState({ state: "not_set_up", setup: { state: "not_installed", reason: "other_data_dir" } })).toBeNull();
  });
  it("still counts a stopped task as nothing sharing", () => {
    expect(nothingSharing({ state: "installed_stopped" })).toBe(true);
    expect(nothingSharing({ state: "running" })).toBe(false);
  });
});
