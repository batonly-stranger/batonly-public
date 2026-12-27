// Types for the owner's app (C53, "Use a friend's agent", apps/desktop/src/lib/friendPage.ts). No code.
export interface ListHandle {
  draw(screen: unknown, ownerName: string | null): void;
}
export function mountList(
  root: HTMLElement,
  callbacks?: { onOpen?: (card: object, taskId?: string) => void; onForget?: () => Promise<unknown>; onTryAgain?: () => void },
): ListHandle;
