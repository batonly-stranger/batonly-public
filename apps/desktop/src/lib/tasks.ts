// The task list the window holds, merged from updates that can arrive out of
// order (an event racing a command's reply, or the first snapshot racing
// events). Pure helpers, tested in tasks.test.ts.

import type { ActionState, TaskActions, TaskView } from "./types";

const NOT_ALLOWED: ActionState = { allowed: false, why_not: null };

/** No action allowed, with no reason: what a view that says nothing about its actions gets. */
export const NO_ACTIONS: TaskActions = {
  answer: NOT_ALLOWED,
  cancel: NOT_ALLOWED,
  resubmit: NOT_ALLOWED,
  send_again: NOT_ALLOWED,
  follow_up: NOT_ALLOWED,
  reveal_results: NOT_ALLOWED,
};

/**
 * A view as the rest of the UI can rely on it. The backend always sends
 * `reason_params`, `actions`, `actions_rev` and `actions_version`; a view
 * that leaves one out (which the types rule out, so this is only a guard)
 * gets no params, and no action allowed, as of its own version.
 */
export function completeView(view: TaskView): TaskView {
  const v: Partial<TaskView> = view;
  if (v.reason_params != null && v.actions != null && v.actions_rev != null && v.actions_version != null) return view;
  return {
    ...view,
    reason_params: v.reason_params ?? {},
    actions: v.actions ?? NO_ACTIONS,
    actions_rev: v.actions_rev ?? 0,
    actions_version: v.actions_version ?? view.version,
  };
}

/** Whether `a`'s actions are newer than `b`'s: by the task version they were computed from, then by when. */
function newerActions(a: TaskView, b: TaskView): boolean {
  return (
    a.actions_version > b.actions_version || (a.actions_version === b.actions_version && a.actions_rev > b.actions_rev)
  );
}

/**
 * `held` after the update `incoming` of the same task: the fields of the
 * higher `version`, and, kept apart, the actions of the higher
 * (`actions_version`, `actions_rev`), whichever view carried them. Actions
 * can change without the version (another task of the conversation, the
 * grant or the pair changed). A view's `actions_version` is at least its
 * own version, so the actions shown are never older than the fields shown.
 * Returns `held` itself when the update brings nothing newer.
 */
export function mergeTask(held: TaskView, incoming: TaskView): TaskView {
  const next = completeView(incoming);
  const fields = next.version > held.version ? next : held;
  const acts = newerActions(next, held) ? next : held;
  if (fields === held && acts === held) return held;
  return {
    ...fields,
    actions: acts.actions,
    actions_rev: acts.actions_rev,
    actions_version: acts.actions_version,
  };
}

/**
 * `tasks` with the update `task` merged in (`mergeTask`); a task not held
 * yet goes first. Returns `tasks` itself when nothing changed.
 */
export function upsertTask(tasks: TaskView[], task: TaskView): TaskView[] {
  return upsertTasks(tasks, [task]);
}

/**
 * `tasks` with each of `updates` merged in, in order, as `upsertTask` one
 * at a time would (so the last task not held yet ends up first), in one
 * pass over the list: a snapshot of every task is merged in time
 * proportional to its length. Returns `tasks` itself when nothing changed.
 */
export function upsertTasks(tasks: TaskView[], updates: TaskView[]): TaskView[] {
  if (updates.length === 0) return tasks;
  const at = new Map<string, number>();
  tasks.forEach((t, i) => at.set(t.local_id, i));
  // Copied only once something in it changes.
  let held = tasks;
  const added: TaskView[] = [];
  const addedAt = new Map<string, number>();
  for (const update of updates) {
    const i = at.get(update.local_id);
    const j = addedAt.get(update.local_id);
    const current = i !== undefined ? held[i] : j !== undefined ? added[j] : undefined;
    if (!current) {
      addedAt.set(update.local_id, added.length);
      added.push(completeView(update));
      continue;
    }
    const merged = mergeTask(current, update);
    if (merged === current) continue;
    if (i !== undefined) {
      if (held === tasks) held = [...tasks];
      held[i] = merged;
    } else if (j !== undefined) {
      added[j] = merged;
    }
  }
  if (held === tasks && added.length === 0) return tasks;
  return [...added.reverse(), ...held];
}
