/**
 * The ONE place that names a person for the owner (C46, #1447; N15). Every sentence that names a friend takes the
 * name from here, and C49's notices and person page import it too.
 *
 * In order: the name the owner typed ("Add name", C49), else the kind of device the friend's side said it is when a
 * link let it in ("An iPhone"), else "A friend". Never a device code, and never a name a device sent about itself
 * (the pair record's name is that one, so it is not an input here).
 *
 * Two forms, because a sentence needs one or the other (Dee, 15 Dec):
 * - `start`: where a sentence says "An iPhone": "A friend passed you a card", the row "A friend · Check a contract",
 *   the glove's tag.
 * - `inside`: where a sentence says "the iPhone": "Went back to your friend after a day.", "Your friend took it back."
 *   (`capital` gives the inside form at the start of a sentence).
 * A typed name is the same in both forms.
 *
 * Words are Dee's (C46, 15 Dec).
 */

/** The kind of device a friend's side says it is (invite.md § The kind of device): a closed list. */
export type DeviceKind =
  | "iphone"
  | "ipad"
  | "android_phone"
  | "android_tablet"
  | "mac"
  | "windows"
  | "linux"
  | "chromebook"
  | "other";

export const DEVICE_KINDS: readonly DeviceKind[] = [
  "iphone",
  "ipad",
  "android_phone",
  "android_tablet",
  "mac",
  "windows",
  "linux",
  "chromebook",
  "other",
];

/** Dee, 15 Dec: no typed name and no kind. */
export const A_FRIEND = "A friend";
export const YOUR_FRIEND = "your friend";

/**
 * Each kind in both forms (Dee, 15 Dec, complete). Batonly uses a kind only when it is sure of it: the friend's page
 * sends `other` when it can tell a phone from a tablet no better than by guessing, and `other` reads "A web browser".
 */
export const KIND_PHRASES: Readonly<Record<DeviceKind, { start: string; inside: string }>> = Object.freeze({
  iphone: { start: "An iPhone", inside: "the iPhone" },
  ipad: { start: "An iPad", inside: "the iPad" },
  android_phone: { start: "An Android phone", inside: "the Android phone" },
  android_tablet: { start: "An Android tablet", inside: "the Android tablet" },
  mac: { start: "A Mac", inside: "the Mac" },
  windows: { start: "A Windows computer", inside: "the Windows computer" },
  linux: { start: "A Linux computer", inside: "the Linux computer" },
  chromebook: { start: "A Chromebook", inside: "the Chromebook" },
  other: { start: "A web browser", inside: "the web browser" },
});

/** What the owner's computer keeps of a person: both may be missing. */
export interface PersonFacts {
  /** The name the owner typed ("Add name"). */
  typedName?: string | null;
  /** The kind of device, as its wire value; anything off the list counts as unknown. */
  kind?: string | null;
}

export interface PersonName {
  /** Where a sentence says "An iPhone". */
  start: string;
  /** Where a sentence says "the iPhone", inside a sentence. */
  inside: string;
  /** The inside form at the start of a sentence ("Your friend took it back.", "The iPhone took it back."). */
  capital: string;
  /** The owner typed this name: it is the person's own name, not a description. */
  typed: boolean;
}

function isKind(k: unknown): k is DeviceKind {
  return typeof k === "string" && (DEVICE_KINDS as readonly string[]).includes(k);
}

const capitalize = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

/** The person's name in both forms. A typed name of only spaces counts as none. */
export function personName(facts: PersonFacts | null | undefined): PersonName {
  const typed = facts?.typedName?.trim();
  if (typed) return { start: typed, inside: typed, capital: typed, typed: true };
  if (isKind(facts?.kind)) {
    const p = KIND_PHRASES[facts.kind];
    return { start: p.start, inside: p.inside, capital: capitalize(p.inside), typed: false };
  }
  return { start: A_FRIEND, inside: YOUR_FRIEND, capital: capitalize(YOUR_FRIEND), typed: false };
}
