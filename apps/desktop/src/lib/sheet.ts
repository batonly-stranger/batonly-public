// C107 (#1855): the one way a sheet (a modal `<dialog>`) is closed with Escape, and the one place its small-screen
// layout is said (`dialog.sheet` in `app.css`: its height is bounded by the window, the content scrolls, and its button
// rows stay in view). Escape asks the sheet first, as the browser does: the sheet's own `oncancel` may refuse it while
// something is under way (a save, a test, a removal), and then nothing closes.

/** `onkeydown` of a sheet's `<dialog>`: Escape from anywhere in it closes it, unless it is refused or a question open on top of it takes the key. */
export function escapeCloses(e: KeyboardEvent): void {
  if (e.key !== "Escape" || e.defaultPrevented || e.isComposing) return;
  const dialog = e.currentTarget;
  if (!(dialog instanceof HTMLDialogElement) || !dialog.open) return;
  if ((e.target as Element | null)?.closest("dialog") !== dialog) return;
  e.preventDefault();
  if (dialog.dispatchEvent(new Event("cancel", { cancelable: true }))) dialog.close();
}
