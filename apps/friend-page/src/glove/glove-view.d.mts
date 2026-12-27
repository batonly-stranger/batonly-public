// Types for glove-view.mjs, for the owner's app, which draws the same glove (C46). No code.
export interface GloveHandle {
  element: HTMLElement;
  setHeld(held: boolean, delayMs?: number): void;
  setOff(off: boolean): void;
  setOwnerName(ownerName: string | null): void;
  destroy(): void;
}
export function mountGlove(
  container: HTMLElement,
  options?: {
    side?: "friend" | "agent" | "owner";
    ownerName?: string | null;
    flip?: boolean;
    small?: boolean;
    off?: boolean;
    held?: boolean;
  },
): GloveHandle;
