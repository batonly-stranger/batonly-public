// One fence rule for the piece (C83 and #882): the same lines open and close a fenced block for "Save" (piece-model.mjs,
// which hands over exactly one csv, tsv, json or md block as its own file) and for the screen (markdown.mjs, which draws
// a fenced block as a code block). So the block the friend sees is the block Save hands over (Dee: what is saved must
// not surprise). As CommonMark reads fences at the top level:
// - an opening line: up to three spaces, then three or more backticks or tildes, then the info words; a backtick
//   fence's info has no backtick;
// - a closing line: up to three spaces, then the same mark at least as long, then only spaces or tabs;
// - the lines between are the block, each less up to as many leading spaces as the opening line had.
// Plain string work on one line at a time; neither regular expression can backtrack.

const OPEN_FENCE = /^( {0,3})(`{3,}|~{3,})(.*)$/;
const CLOSE_FENCE = /^ {0,3}(`{3,}|~{3,})[ \t]*$/;

/**
 * The fence a line opens, or null. `line` is the line without its line ending.
 * @param {string} line @returns {{indent: number, mark: string, word: string} | null} `word`: the first info word, lower case
 */
export function openingFence(line) {
  const o = OPEN_FENCE.exec(line);
  if (!o || (o[2][0] === '`' && o[3].includes('`'))) return null;
  return { indent: o[1].length, mark: o[2], word: (o[3].trim().split(/\s+/)[0] ?? '').toLowerCase() };
}

/** Whether `line` (without its line ending) closes the fence `open`. */
export function closesFence(line, open) {
  const c = CLOSE_FENCE.exec(line);
  return c !== null && c[1][0] === open.mark[0] && c[1].length >= open.mark.length;
}

/** A line inside the fence `open`, less up to `open.indent` leading spaces. */
export function insideFence(line, open) {
  let cut = 0;
  while (cut < open.indent && line[cut] === ' ') cut += 1;
  return line.slice(cut);
}
