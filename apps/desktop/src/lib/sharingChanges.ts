// What sharing changes on the owner's own OpenClaw agents (C48; Sam, 12 Dec:
// "Say it once, and put them back when I stop sharing"; Dee's words of
// 13 Dec). Said once, as the second line under "Copy invite link", for
// OpenClaw only; Hermes and every other program get no line.

/** The line when Batonly left the owner's tool profile alone. */
export const OPENCLAW_SHARING_CHANGES =
  "While you share, your own OpenClaw agents lose dreaming, session memory and deep research and can ask less of each other; Batonly puts it all back when you stop.";

/** The line when Batonly really took the tool profile out of the owner's OpenClaw (C61). */
export const OPENCLAW_SHARING_CHANGES_WITH_TOOLS =
  "While you share, your own OpenClaw agents lose dreaming, session memory, deep research and the optional tools that plugins add, and can ask less of each other; Batonly puts it all back when you stop.";

/**
 * The second line under "Copy invite link", or `null` for a program that is
 * not OpenClaw. `toolProfileRemoved` is true only when Batonly really took
 * the tool profile out of the owner's OpenClaw (C61).
 */
export function sharingChangesLine(runtime: string, toolProfileRemoved: boolean): string | null {
  if (runtime !== "openclaw") return null;
  return toolProfileRemoved ? OPENCLAW_SHARING_CHANGES_WITH_TOOLS : OPENCLAW_SHARING_CHANGES;
}
