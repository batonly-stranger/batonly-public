// Types for the owner's app (C53, "Use a friend's agent", apps/desktop/src/lib/friendPage.ts). No code.
export function setPlace(where: "page" | "app", o?: { sixWordPair?: boolean }): void;
export function inApp(): boolean;
export function pausedBySixWords(): boolean;
