// A file that comes back with a piece (C68): what the page shows in its place
// when the file is not opened. The core (core-wasm `open`) marks such a file
// part with `batonly_file_refused`; "file.too_large" means it is over the
// page's limit (PAGE_OPEN_MAX_BYTES, 8 MiB).
//
// The view that shows a piece (C38/C39) calls refusedFileLine and, when it
// gives a line, shows it where the file would be, in the page's plain grey,
// as text only (textContent, never markup), with no button and no link.
// Nothing changes on the owner's side.

import { words } from './strings.mjs';

/** The core's code for a returned file over the page's limit. */
export const FILE_TOO_LARGE = 'file.too_large';

/**
 * The line to show for a returned file part, or null when the page shows
 * the file (or has no line for it). `ownerName` as the page shows it; null
 * when it has none.
 */
export function refusedFileLine(part, ownerName) {
  if (!part || part.batonly_file_refused !== FILE_TOO_LARGE) return null;
  const name = typeof part.filename === 'string' && part.filename.trim() !== '' ? part.filename : null;
  return words(ownerName).fileTooBig(name);
}
