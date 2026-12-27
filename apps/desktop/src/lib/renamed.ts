// The sentence beside a received file whose saved copy got `.txt` added (#605, U-37). Wording: copy.js results.renamed*.
import { quotedFile } from "./format";
import { isolate } from "./resend";
import type { Artifact } from "./types";

/** The last part of a saved path, either slash. */
function baseName(path: string | undefined): string {
  const parts = (path ?? "").split(/[\\/]/);
  return parts[parts.length - 1] ?? "";
}

/**
 * The sentence beside a result file that can no longer be downloaded (#958), or null (only exactly `true` counts,
 * and only while it has no saved copy). Plain words, no name: the file's name is in the header above it.
 */
export function unavailableLine(a: Pick<Artifact, "local_path" | "unavailable">): string | null {
  if (a.unavailable !== true || typeof a.local_path === "string") return null;
  return "No longer available: the other computer changed its device key, or the pair was removed, before this file was downloaded.";
}

/**
 * One plain sentence for a renamed file, or null (only exactly `true` counts). Both names are quoted, bounded and
 * isolated: the sender's name is hostile text and must not read as part of the sentence.
 */
export function renamedLine(a: Pick<Artifact, "name" | "local_path" | "renamed">): string | null {
  if (a.renamed !== true) return null;
  const saved = baseName(typeof a.local_path === "string" ? a.local_path : undefined);
  const savedQ = saved ? quotedFile(saved, "") : "";
  if (!savedQ) return "Renamed for safety: .txt was added to the name.";
  const nameQ = typeof a.name === "string" ? quotedFile(a.name, "") : "";
  const base = `Renamed for safety: saved as ${isolate(savedQ)}.`;
  return nameQ ? `${base} The sender called it ${isolate(nameQ)}.` : base;
}
