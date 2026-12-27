// For tests only: the `actions` the backend computes from a task alone
// (`TaskView::actions_with` with no facts, crates/batonly-client/src/model.rs),
// so that fixtures carry actions that agree with their other fields. Tests of
// what the pair, the grant or the conversation rule out set `actions` themselves.

import { isFinished } from "./format";
import type { ActionState, TaskActions, TaskView, WhyNot } from "./types";

const first = (rows: [boolean, WhyNot][]): ActionState => {
  const hit = rows.find(([applies]) => applies);
  return hit ? { allowed: false, why_not: hit[1] } : { allowed: true, why_not: null };
};

export function actionsAlone(
  t: Pick<TaskView, "state" | "status" | "reason" | "delivery" | "task_id" | "resubmittable" | "resubmitted" | "results_dir">,
): TaskActions {
  const terminal =
    t.state === "TASK_STATE_COMPLETED" ||
    t.state === "TASK_STATE_FAILED" ||
    t.state === "TASK_STATE_CANCELED" ||
    t.state === "TASK_STATE_REJECTED";
  const resubmittableKind =
    t.resubmittable === true &&
    (t.state === "TASK_STATE_FAILED" ? t.task_id !== null : t.state === null && t.reason === "connector_fault");
  const ended = isFinished(t.status);
  const resubmitted = t.resubmitted === true;
  const canCancel = t.state ? !terminal : t.delivery !== "expired" && t.reason !== "connector_fault";
  const resubmit = first([
    [resubmitted, "already_resubmitted"],
    [!resubmittableKind, "not_resubmittable"],
  ]);
  return {
    answer: first([[t.state !== "TASK_STATE_INPUT_REQUIRED", "not_waiting"]]),
    cancel: first([[!canCancel, "already_ended"]]),
    resubmit,
    send_again: first([
      [!ended, "not_ended"],
      [t.state === "TASK_STATE_COMPLETED", "has_result"],
      [resubmitted, "already_resubmitted"],
    ]),
    follow_up: first([
      [!ended, "not_ended"],
      [resubmitted, "already_resubmitted"],
      [resubmit.allowed, "can_resubmit"],
      [t.state === null, "no_conversation"],
    ]),
    reveal_results: first([[t.results_dir === null, "no_results"]]),
  };
}

/** `t` with the derived fields the backend always sends, from the task alone unless `t` sets them. */
export function withActions(
  t: Omit<TaskView, "reason_params" | "actions" | "actions_rev" | "actions_version"> &
    Partial<Pick<TaskView, "reason_params" | "actions" | "actions_rev" | "actions_version">>,
): TaskView {
  return {
    ...t,
    reason_params: t.reason_params ?? {},
    actions: t.actions ?? actionsAlone(t),
    actions_rev: t.actions_rev ?? 0,
    actions_version: t.actions_version ?? t.version,
  };
}
