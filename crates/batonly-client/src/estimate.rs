//! What a task is likely to cost, before it is sent (#46): from the final
//! usage records of A's earlier tasks with the same agent and skill, the
//! median and the 90th percentile of the model spend and of the wall-clock
//! time. B signs each usage record, and the spend in it is B's proxy's
//! count (`usage.md`), so the estimate is only as good as those.
//!
//! Mode 3's sandbox cost (the provider's pricing and the wall-clock cap)
//! comes with Mode 3.

use serde::{Deserialize, Serialize};

use crate::model::{TaskState, TaskView};

/// The estimate shown next to the caps in the send dialog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Estimate {
    /// Earlier tasks it is based on: completed, not stopped by a cap.
    pub samples: usize,
    /// Of those, the ones whose record has a cost (the spend figures).
    pub spend_samples: usize,
    /// Earlier tasks a cap stopped: their spend is cut off, so they aren't
    /// in the figures; shown so A knows the cap was tight before.
    pub capped: usize,
    /// Model spend, USD (a decimal string), half of the tasks spent at
    /// most this. `None` when no record had a cost.
    pub spend_median_usd: Option<String>,
    /// Nine in ten spent at most this.
    pub spend_p90_usd: Option<String>,
    /// Wall-clock seconds, median and 90th percentile.
    pub wall_clock_median_s: u64,
    pub wall_clock_p90_s: u64,
}

/// The estimate for a task to `agent_key` with `skill_id`, from `tasks`
/// (A's tasks, any order). It counts the final usage records of tasks that
/// completed; a task a cap stopped is only counted in `capped`, and an
/// attempt that was resubmitted, or ended any other way, not at all (its
/// figures are partial). `None` when there is nothing to go on.
#[must_use]
pub fn from_tasks(tasks: &[TaskView], agent_key: &str, skill_id: Option<&str>) -> Option<Estimate> {
    let same: Vec<_> = tasks
        .iter()
        .filter(|t| t.agent_key == agent_key && t.skill_id.as_deref() == skill_id && !t.resubmitted)
        .filter_map(|t| t.usage.as_ref().filter(|u| u.is_final).map(|u| (t, u)))
        .collect();
    let capped = same.iter().filter(|(_, u)| u.cap_hit.is_some()).count();
    let finals: Vec<_> = same
        .iter()
        .filter(|(t, u)| t.state == Some(TaskState::Completed) && u.cap_hit.is_none())
        .collect();
    if finals.is_empty() && capped == 0 {
        return None;
    }
    // What A would pay: the tasks A paid for only, Modes 2 and 3 (in
    // Mode 1, B picks the model), and of those only records A's key paid
    // (`payer: requester`): B's spend is never A's.
    let mut spend: Vec<u128> = finals
        .iter()
        .filter(|(t, _)| crate::requester::a_pays_mode(t.mode))
        .filter_map(|(_, u)| u.requester_spend())
        .map(|u| u.picodollars())
        .collect();
    spend.sort_unstable();
    let mut wall: Vec<u64> = finals.iter().map(|(_, u)| u.wall_clock_s).collect();
    wall.sort_unstable();
    Some(Estimate {
        samples: finals.len(),
        spend_samples: spend.len(),
        capped,
        spend_median_usd: rank(&spend, 50).map(usd),
        spend_p90_usd: rank(&spend, 90).map(usd),
        wall_clock_median_s: rank(&wall, 50).unwrap_or(0),
        wall_clock_p90_s: rank(&wall, 90).unwrap_or(0),
    })
}

/// The `pct` percentile of sorted `v`, by nearest rank.
fn rank<T: Copy>(v: &[T], pct: usize) -> Option<T> {
    if v.is_empty() {
        return None;
    }
    let i = (pct * v.len()).div_ceil(100).max(1) - 1;
    v.get(i.min(v.len() - 1)).copied()
}

/// Picodollars as a decimal USD string.
fn usd(pico: u128) -> String {
    let whole = pico / 1_000_000_000_000;
    let frac = format!("{:012}", pico % 1_000_000_000_000);
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() {
        format!("{whole}.00")
    } else {
        format!("{whole}.{frac}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Caps, DeliveryState, DisplayStatus, Usage};

    fn task(agent: &str, skill: Option<&str>, usage: Option<(&str, u64, bool)>) -> TaskView {
        let mut t = TaskView {
            local_id: "l".into(),
            task_id: None,
            context_id: "c".into(),
            agent_key: agent.into(),
            agent_name: "a".into(),
            peer_name: "p".into(),
            skill_id: skill.map(str::to_owned),
            mode: 2,
            caps: Caps::default(),
            b_caps: None,
            wall_clock_started_at: None,
            title: "t".into(),
            prompt: "t".into(),
            attachments: Vec::new(),
            delivery: DeliveryState::Acked,
            state: Some(TaskState::Completed),
            reason: None,
            waiting_on: None,
            status_message: None,
            resubmittable: None,
            runtime_may_continue: None,
            may_continue_until: None,
            context_restarted: false,
            last_sign_of_life_at: None,
            turn_ended: false,
            conversation_epoch: None,
            starter: None,
            paid_instead: None,
            auto_pay_note: None,
            isolation: None,
            grant_id: None,
            waiting_until: None,
            follow_up_of: None,
            resubmit_of: None,
            resubmitted: false,
            artifacts: Vec::new(),
            usage: None,
            provider_figure: None,
            trimmed: crate::bounds::Trimmed::default(),
            timeline: Vec::new(),
            results_dir: None,
            created_at: String::new(),
            updated_at: String::new(),
            version: 0,
            status: DisplayStatus::Sending,
            status_label: String::new(),
            reason_params: serde_json::Map::new(),
            actions: crate::model::TaskActions::default(),
            actions_rev: 0,
            actions_version: 0,
            mode3: None,
        };
        t.usage = usage.map(|(cost, wall, is_final)| Usage {
            seq: 1,
            is_final,
            wall_clock_s: wall,
            turns: 1,
            cost_usd: Some(cost.into()),
            cost_source: "provider".into(),
            cap_hit: None,
            payer: if t.mode == 1 {
                crate::model::Payer::Provider
            } else {
                crate::model::Payer::Requester
            },
        });
        t
    }

    #[test]
    fn median_and_p90_of_the_same_agent_and_skill() {
        let costs = [
            "0.03", "0.10", "0.01", "0.05", "0.02", "0.08", "0.04", "0.07", "0.09", "0.06",
        ];
        let mut tasks: Vec<TaskView> = costs
            .iter()
            .zip(1..)
            .map(|(c, i)| task("b/research", Some("summarise"), Some((c, i * 60, true))))
            .collect();
        // Not counted in the figures: a cap stopped it, it was canceled, it
        // was resubmitted.
        let mut capped = task("b/research", Some("summarise"), Some(("0.50", 9, true)));
        capped.usage.as_mut().unwrap().cap_hit = Some("cap_spend".into());
        capped.state = Some(TaskState::Failed);
        tasks.push(capped);
        let mut canceled = task("b/research", Some("summarise"), Some(("0.00", 1, true)));
        canceled.state = Some(TaskState::Canceled);
        tasks.push(canceled);
        let mut redone = task("b/research", Some("summarise"), Some(("0.00", 1, true)));
        redone.resubmitted = true;
        tasks.push(redone);
        // Counted for time, not spend: Mode 1 (B pays, B's model).
        let mut mode1 = task("b/research", Some("summarise"), Some(("5.00", 330, true)));
        mode1.mode = 1;
        tasks.push(mode1);
        // Counted, but with no cost (Mode 1 without a proxy).
        let mut free = task("b/research", Some("summarise"), Some(("x", 330, true)));
        free.usage.as_mut().unwrap().cost_usd = None;
        tasks.push(free);
        // Not counted: another skill, another agent, no final record.
        tasks.push(task("b/research", Some("other"), Some(("9.00", 1, true))));
        tasks.push(task("b/writer", Some("summarise"), Some(("9.00", 1, true))));
        tasks.push(task(
            "b/research",
            Some("summarise"),
            Some(("9.00", 1, false)),
        ));
        tasks.push(task("b/research", Some("summarise"), None));
        let e = from_tasks(&tasks, "b/research", Some("summarise")).unwrap();
        assert_eq!((e.samples, e.spend_samples, e.capped), (12, 10, 1));
        assert_eq!(e.spend_median_usd.as_deref(), Some("0.05"));
        assert_eq!(e.spend_p90_usd.as_deref(), Some("0.09"));
        assert_eq!((e.wall_clock_median_s, e.wall_clock_p90_s), (330, 540));
        assert_eq!(
            e.spend_p90_usd.as_deref(),
            Some("0.09"),
            "Mode 1's $5 left out"
        );
    }

    /// #284: only what A's key paid goes into the spend figures. A Mode 1
    /// attempt (B's key) resubmitting a Mode 2 one adds its time, never its
    /// spend; a record that doesn't say who paid, or whose cost is unknown,
    /// adds no spend either.
    #[test]
    fn only_what_a_s_key_paid_is_in_the_spend() {
        use crate::model::Payer;
        let first = task("b/research", None, Some(("0.30", 60, true)));
        let mut again = task("b/research", None, Some(("5.00", 120, true)));
        again.mode = 1;
        again.resubmit_of = Some(first.local_id.clone());
        let e = from_tasks(&[first.clone(), again], "b/research", None).unwrap();
        assert_eq!((e.samples, e.spend_samples), (2, 1));
        assert_eq!(e.spend_p90_usd.as_deref(), Some("0.3"));

        // Mode 2 records that aren't A's: not said, or B's key.
        let mut unsaid = task("b/research", None, Some(("7.00", 60, true)));
        unsaid.usage.as_mut().unwrap().payer = Payer::Unknown;
        let mut theirs = task("b/research", None, Some(("8.00", 60, true)));
        theirs.usage.as_mut().unwrap().payer = Payer::Provider;
        let mut unpriced = task("b/research", None, Some(("0", 60, true)));
        unpriced.usage.as_mut().unwrap().cost_source = "unknown".into();
        unpriced.usage.as_mut().unwrap().payer = Payer::Provider;
        let e = from_tasks(&[first, unsaid, theirs, unpriced], "b/research", None).unwrap();
        assert_eq!((e.samples, e.spend_samples), (4, 1));
        assert_eq!(e.spend_p90_usd.as_deref(), Some("0.3"));
    }

    #[test]
    fn nothing_to_go_on_is_no_estimate() {
        assert_eq!(from_tasks(&[], "b/research", None), None);
        let one = [task("b/research", None, Some(("0.12", 30, true)))];
        let e = from_tasks(&one, "b/research", None).unwrap();
        assert_eq!(e.samples, 1);
        // Only capped ones: no figures, but A hears the cap was tight.
        let mut c = task("b/research", None, Some(("0.50", 9, true)));
        c.usage.as_mut().unwrap().cap_hit = Some("cap_spend".into());
        let e2 = from_tasks(&[c], "b/research", None).unwrap();
        assert_eq!((e2.samples, e2.capped, e2.spend_median_usd), (0, 1, None));
        assert_eq!(e.spend_median_usd.as_deref(), Some("0.12"));
        assert_eq!(e.spend_p90_usd.as_deref(), Some("0.12"));
    }
}
