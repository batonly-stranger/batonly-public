// Settings → "Use my key automatically when free tasks run out" changed (or was tried): the notes that say what a free
// task does read the setting again. A counter, so a component can depend on it in an `$effect`.

export const autoPayChanges = $state({ n: 0 });

export function autoPayChanged(): void {
  autoPayChanges.n += 1;
}
