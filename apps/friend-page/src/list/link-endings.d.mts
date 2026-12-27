// Types for the owner's app (C53, "Use a friend's agent", apps/desktop/src/lib/friendPage.ts). No code.
export function linkEnding(
  code: string | null | undefined,
  ownerName: string | null | undefined,
): { title?: string; text?: string; button?: string } | null;
