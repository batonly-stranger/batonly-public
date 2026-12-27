// Types for the owner's app (C53, "Use a friend's agent", apps/desktop/src/lib/friendPage.ts). No code.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type ListState = Record<string, any>;
export function createListState(start?: { ownerName?: string | null; kept?: unknown; ending?: string | null }): ListState;
export function step(state: ListState, ev: unknown): ListState;
export function screen(state: ListState, clock?: { now?: number; h24?: boolean }): unknown;
export function mineRows(state: ListState, clock?: { now?: number; h24?: boolean }): unknown[];
export function startAnotherCard<C extends { id: string }>(state: ListState, card: C): C | { id: string; title: string };
