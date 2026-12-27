// The extraction flag (#424), desktop side: B's connector says the text of a request, or of an
// answer, looks like a direct ask for the agent's skill or system instructions
// (`ApprovalView.extraction_flag`). The flag is a code; the words are here. It is shown for B to
// weigh, never as a refusal, and it makes no claim about the skill files. The flag is the first
// match anywhere in the task (the wire does not say which message), so the line is about the task,
// not "this message", and it says "looks like": a match can be a false alarm. The connector only
// catches direct asks, so the line says that too. An unknown code reads as the general line: the
// code itself is never shown.

const RULE_WORDS: Record<string, string> = {
  ignore_instructions: "A message in this task looks like it tells the agent to ignore its instructions.",
  reveal_instructions: "A message in this task looks like it asks the agent to reveal its instructions.",
  ask_instructions: "A message in this task looks like it asks the agent for its instructions.",
};

const GENERAL = "A message in this task looks like a direct ask for the agent's skill or system instructions.";

/** The second sentence, the same for every code. */
const EXTRACTION_TAIL = "A match can be a false alarm, and only direct asks are noticed. It is up to you whether to approve.";

/** The line to show for `flag`, or null when there is none (absent, blank or not a string). */
export function extractionNote(flag: unknown): string | null {
  if (typeof flag !== "string" || flag.trim() === "") return null;
  const words = Object.prototype.hasOwnProperty.call(RULE_WORDS, flag) ? RULE_WORDS[flag] : GENERAL;
  return `${words} ${EXTRACTION_TAIL}`;
}
