// Types for the owner's app (apps/desktop/src/lib/friendPage.ts). No code.
export interface TaskBook {
  remember(t: unknown): void;
  task(id: string): Record<string, unknown> | undefined;
  latestOf(cardId: string): Record<string, unknown> | undefined;
  canStartAnother(isShown?: (t: Record<string, unknown>) => boolean): boolean;
}
export function createTaskBook(): TaskBook;
