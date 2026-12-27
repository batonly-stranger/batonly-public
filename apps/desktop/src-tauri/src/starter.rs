//! Paying instead of a free task (12q, starter-tasks.md § 5): "Send again,
//! you pay" and the setting "Use my key automatically when free tasks run
//! out". The rules are the back end's (`batonly_client::requester::starter`):
//! these commands only carry the user's own choice to it. Nothing B sends
//! reaches them, and nothing here spends A's key on its own.

use std::sync::Arc;

use batonly_client::model::{Caps, TaskView};
use batonly_client::requester::AutoPay;
use batonly_core::grant::Mode2Provider;
use tauri::State;

use crate::billing::Billing;
use crate::{AppState, CmdError, CmdResult, off_main, off_main_coded};

/// "Send again, you pay": the free task `local_id` as a new task A pays
/// for, in the same conversation, with the `caps` the user gives (their
/// own spend cap, within their key ceiling and the grant's). The old task
/// stays as it was. Rejects with English text, or `{code, params}` where
/// the backend gives a code (`spend_cap_missing`, `spend_over_ceiling`,
/// `ceiling_unreadable`).
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
// C60 (#1461): put away. Not in `generate_handler!`, so no screen can call it; kept compiling and tested.
#[allow(dead_code)]
#[tauri::command]
pub async fn send_again_you_pay(
    state: State<'_, AppState>,
    billing: State<'_, Arc<Billing>>,
    local_id: String,
    caps: Caps,
) -> Result<TaskView, CmdError> {
    // A new key is minted for it: not while a management key is being
    // checked and saved, as for any task A pays for.
    let _turn = billing.turn().await;
    off_main_coded(&state, move |b| b.send_again_you_pay(&local_id, caps)).await
}

/// The setting "Use my key automatically when free tasks run out": its
/// spend cap for one task, the most it may commit to in a rolling 24 h
/// (`daily`, null: three times the cap) and when it was turned on (ms), or
/// null when it is off (the default).
// C60 (#1461): put away. Not in `generate_handler!`, so no screen can call it; kept compiling and tested.
#[allow(dead_code)]
#[tauri::command]
pub async fn auto_pay(state: State<'_, AppState>) -> CmdResult<Option<AutoPay>> {
    off_main(&state, |b| b.auto_pay(Mode2Provider::OpenRouter)).await
}

/// Turn the setting on with the spend cap of each task it sends (above $0
/// and within A's key ceiling) and, optionally, the rolling 24 h total
/// (not below the cap), or off with no cap. Turning it on stamps the time:
/// a refusal from before is never paid for.
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
// C60 (#1461): put away. Not in `generate_handler!`, so no screen can call it; kept compiling and tested.
#[allow(dead_code)]
#[tauri::command]
pub async fn set_auto_pay(
    state: State<'_, AppState>,
    spend_usd: Option<String>,
    daily_usd: Option<String>,
) -> CmdResult<()> {
    if let Some(problem) = auto_pay_args_problem(spend_usd.as_deref(), daily_usd.as_deref()) {
        return Err(problem.into());
    }
    off_main(&state, move |b| {
        b.set_auto_pay(Mode2Provider::OpenRouter, spend_usd, daily_usd)
    })
    .await
}

/// A 24 h total with no cap per task would turn the setting off without saying so: refused here, as the CLI does.
fn auto_pay_args_problem(spend: Option<&str>, daily: Option<&str>) -> Option<&'static str> {
    (spend.is_none() && daily.is_some())
        .then_some("Turning this off takes no limits; turning it on takes a limit for each task.")
}

#[cfg(test)]
mod tests {
    use super::auto_pay_args_problem;

    #[test]
    fn a_daily_total_without_a_cap_is_refused_and_the_rest_goes_on() {
        // Off takes no limits: a total alone is not "off", it is a mistake.
        assert!(auto_pay_args_problem(None, Some("1.50")).is_some());
        // Off, a cap alone, and a cap with a total are the backend's to judge.
        assert!(auto_pay_args_problem(None, None).is_none());
        assert!(auto_pay_args_problem(Some("0.50"), None).is_none());
        assert!(auto_pay_args_problem(Some("0.50"), Some("1.50")).is_none());
    }
}
