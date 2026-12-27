// Types for the owner's app (C53, "Use a friend's agent", apps/desktop/src/lib/friendPage.ts). No code.
export const TERMS_RECORD: string;
export const TERMS_DATE: string;
export function readAgreed(store: unknown): Promise<string | null>;
export function restoreAgreed(store: unknown, date: string | null): Promise<boolean>;
