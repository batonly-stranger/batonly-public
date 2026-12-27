// Types for the owner's app (C53, "Use a friend's agent", apps/desktop/src/lib/friendPage.ts). No code.
export interface HandsHandle {
  receive(msg: unknown): void;
  update(task: unknown): void;
  destroy(): void;
  /** The task this table shows, or null. */
  task(): { id?: string } | null;
  /** Draws the buttons again (another card ended or went out: "Start another card"). */
  refresh(): void;
  /** C53: the pass waiting for its answer, for the next table of this card, or null. */
  waiting(): { msg: Record<string, unknown>; noAnswer: boolean; agreedBefore: string | null } | null;
}
export function mountHands(container: HTMLElement, options: Record<string, unknown>): HandsHandle;
