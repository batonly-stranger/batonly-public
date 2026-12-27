// The AI key box for friends' cards (C16 part 2, #1417) and its row in Settings: Dee's words, exactly, each in one
// place. The key itself is typed only in the `sharing` window and is never shown again. A word Dee has not given yet is
// an empty `OPEN_` constant, and the screen leaves its line out.

import { keyErrorText } from "./shareSetup";

export type AiKeyRuntime = "openclaw" | "hermes";
/** `save`: the setup's key step, Settings' "Add a key" (and C17's notice); `change`: "Change key"; `copy`: "Save and
 * copy invite link". */
export type AiKeyForm = "save" | "change" | "copy";

// ---------- The box ----------

export const TITLE: Record<AiKeyRuntime, string> = {
  openclaw: "A second friend needs an AI key",
  hermes: "Friends' cards need an AI key",
};
export const CHANGE_TITLE = "Change your AI key";

/** The box's first lines, before the field. */
export const FIRST_LINES: Record<AiKeyRuntime, readonly string[]> = {
  openclaw: [
    "Each friend gets their own copy of your agent, so they never see each other's cards.",
    "A copy can't use your OpenClaw sign-in. It runs on a key from OpenRouter, a service that reaches many AI models. You add credit there and paste your key here, once.",
  ],
  hermes: [
    "Friends' cards run apart from your own use of Hermes, each with a limit on what it can cost you.",
    "For that they need a key from OpenRouter, a service that reaches many AI models. You add credit there and paste your key here, once.",
  ],
};

export const FIELD_LABEL = "OpenRouter key";
export const FIELD_HINT = "Paste your key. It starts with sk-or-";
export const GET_KEY_LINK = "Get a key from OpenRouter";
/** The page "Get a key from OpenRouter" opens (Rust holds the address: `sharing_window::PAGES`). */
export const GET_KEY_PAGE = "keys";

export const BUTTON: Record<AiKeyForm, string> = {
  copy: "Save and copy invite link",
  save: "Save",
  change: "Save",
};
export const QUIET: Record<AiKeyForm, string> = {
  copy: "Not now",
  save: "Not now",
  change: "Cancel",
};

/**
 * The cost line, with the most a card may cost (`ADMISSION_SPEND_USD`, which Rust sends as `cardLimitUsd`). `long`: the
 * paste box. `short`: the sign-in box (C69), which has no figure.
 */
export function costLine(form: "long" | "short", cardLimitUsd: string): string {
  if (form === "short") return "You pay OpenRouter for what your friends' cards use, from credit you add in advance: a few cents a card.";
  return `You pay OpenRouter for what your friends' cards use, from credit you add in advance: a few cents a card, and at most US$${cardLimitUsd} each time a friend passes one. You can set a spending limit on the key when you make it.`;
}

export const RULES_LINE = "You answer to OpenRouter for what your friends' cards ask.";
export const RULES_LINK = "OpenRouter's rules";
/** The page "OpenRouter's rules" opens (Rust holds the address). */
export const RULES_PAGE = "terms";

/** The box's last lines, after the rules line. */
export const LAST_LINES: Record<AiKeyRuntime, readonly string[]> = {
  openclaw: [
    "Your first friend moves to a copy of their own. It starts fresh, and their answers may come a little differently from now on.",
    "Without a key, your agent serves one friend at a time.",
  ],
  hermes: ["Without a key, your agent can't take friends' cards, so no link is copied."],
};

// ---------- What a save says ----------

export const REFUSED = "OpenRouter doesn't accept this key. Copy it again from OpenRouter, all of it.";
export const SAVE_FAILED: Record<AiKeyForm, string> = {
  copy: "Batonly couldn't save the key on this computer, so no link was copied. Try again.",
  save: "Batonly couldn't save the key on this computer. Try again.",
  change: "Batonly couldn't save the new key on this computer, so your old key is still in use. Try again.",
};

/** The codes that mean OpenRouter, or the key's shape, refused the key: Dee's line for a refused key, and the field is
 * emptied (the key is copied again). */
const REFUSED_CODES: readonly string[] = ["share_ai_key_refused", "share_key_bad_format"];
/** The codes that say why the setup, not this computer's disk, kept the key out: their own words from before
 * (`keyErrorText`), which say what to do instead of "Try again". */
const SETUP_CODES: readonly string[] = [
  "share_key_empty",
  "share_not_set_up",
  "share_not_hermes",
  "share_ai_key_no_copies",
  "share_config_changed",
  "share_config_invalid",
  "share_data_dir_outside_profile",
  "terms_not_accepted",
  "not_confirmed",
  "confirm_timed_out",
  "confirm_too_fast",
  "confirm_wait",
  "dialog_open",
];

const codeOf = (e: unknown) => (typeof e === "object" && e !== null && "code" in e ? String((e as { code: unknown }).code) : "");

/** Whether a failed save keeps the pasted key in the field: only when this computer couldn't keep it (Dee: the pasted
 * key stays, so "Try again" is one press). A refused key is copied again; the setup's own lines say to paste it again. */
export function keyKept(e: unknown): boolean {
  const code = codeOf(e);
  return !REFUSED_CODES.includes(code) && !SETUP_CODES.includes(code);
}

/** The line under the field for a failed save. Only our own words: never the error's text. */
export function saveErrorText(e: unknown, form: AiKeyForm): string {
  const code = codeOf(e);
  if (REFUSED_CODES.includes(code)) return REFUSED;
  if (SETUP_CODES.includes(code)) return keyErrorText(e);
  return SAVE_FAILED[form];
}

// ---------- The row in Settings, Sharing ----------

export const ROW_LABEL = "AI key for friends' cards";
export const ROW_SAVED = "A key from OpenRouter is saved.";
export const ROW_NONE = "No key saved.";
export const CHANGE_BUTTON = "Change key";
export const REMOVE_BUTTON = "Remove key";
export const ADD_BUTTON = "Add a key";

export const REMOVE_QUESTION = "Remove your AI key?";
/**
 * The question's first sentence, when at least one person has access. OpenClaw's is the Hermes sentence unchanged (Dee,
 * 15 Dec, C16 part 3): once its copies are on, the connector can't start without the key file they use, so every friend
 * finds the agent off until a key is added again.
 */
export const REMOVE_FRIENDS_LINE: Record<AiKeyRuntime, string> = {
  hermes: "Your friends can't use your agent until you add a key again.",
  openclaw: "Your friends can't use your agent until you add a key again.",
};
export const REMOVE_STAYS_LINE = "The key stays valid on OpenRouter until you delete it there.";
export const REMOVE_CANCEL = "Cancel";
export const REMOVE_FAILED = "Batonly couldn't remove the key from this computer. Try again.";

/**
 * Sharing was on and Batonly couldn't start it again after "Remove key" or a changed key, so the connector that runs
 * still uses the key it read at its start (Dee, 15 Dec). Shown under the Settings row until sharing has been restarted
 * or turned off (Rust's `keptAfter`), and in the key box only while it is still open. Hermes, and OpenClaw since its
 * copies use the key (C16 part 3). "Turn sharing off" names the sharing screen's control; if C44 words it otherwise,
 * both sentences follow it.
 */
export const KEPT_LINE: Record<KeptAfter, string> = {
  removed:
    "Batonly couldn't restart sharing, so the key you removed is still used for your friends' cards. Turn sharing off to stop that.",
  changed:
    "Batonly couldn't restart sharing, so your old key is still used for your friends' cards. Turn sharing off, then on again.",
};
export type KeptAfter = "removed" | "changed";

/** The Settings row's line: Dee's sentence while the old key may still be in use, else "". */
export function keptLine(status: { runtime: AiKeyRuntime | null; keptAfter?: KeptAfter | null } | null): string {
  if (!status?.runtime || !status.keptAfter) return "";
  return KEPT_LINE[status.keptAfter];
}

/** The key box's line after a change that could not restart sharing: the Change sentence. */
export function savedKeptLine(answer: { restarted?: boolean }, form: AiKeyForm): string {
  return answer.restarted === false && form === "change" ? KEPT_LINE.changed : "";
}

/** The question's text: the friends' sentence (when someone has access and the runtime has one), then the key's. */
export function removeText(runtime: AiKeyRuntime, anyoneHasAccess: boolean): string {
  const first = anyoneHasAccess ? REMOVE_FRIENDS_LINE[runtime] : "";
  return first === "" ? REMOVE_STAYS_LINE : `${first} ${REMOVE_STAYS_LINE}`;
}
