//! A's own ceiling on every Mode 2 key it mints (its highest spend limit
//! and longest life, which no grant can raise): `key_limits`,
//! `set_key_limits` and `preview_key_limits` (what setting it would do,
//! with nothing written). Problems cross as a code plus parameters
//! ([`IpcError`], family `key_limits` in the UI contract).

use std::sync::Arc;

use batonly_client::backend::{AppBackend, BackendError};
use batonly_client::requester::{
    CeilingProblem, KeyCeiling, KeyLimitsSet, KeyLimitsView, MAX_KEY_LIFETIME_CEILING_S,
    MAX_KEY_SPEND_CEILING_USD, MIN_KEY_LIFETIME_CEILING_S, MIN_KEY_SPEND_CEILING_USD,
};
use tauri::State;

use crate::AppState;
use crate::billing::IpcError;

/// What `set_key_limits` changes (and `preview_key_limits` would); a
/// field left out (or null) stays as it is. Taken as any JSON and checked here, so a field of the wrong kind is
/// `bad_amount {field}`, not a deserialization failure (a `change` that
/// isn't an object at all still fails in Tauri, as a string).
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct KeyLimitsChange {
    /// The highest spend limit of one key, a decimal string in USD.
    #[serde(default)]
    pub spend_usd: Option<serde_json::Value>,
    /// The longest life of one key, whole seconds.
    #[serde(default)]
    pub lifetime_s: Option<serde_json::Value>,
}

fn bad_amount(field: &str) -> IpcError {
    IpcError::new("bad_amount").with("field", field)
}

fn of_backend(e: &BackendError) -> IpcError {
    match e {
        // The ceiling was checked before: what is left is the store.
        BackendError::Invalid(_) => IpcError::new("store_failed"),
        _ => IpcError::internal(),
    }
}

/// The problem with `c`, as it crosses to the web view.
fn of_problem(p: CeilingProblem) -> IpcError {
    let e = IpcError::new(p.code());
    match p {
        CeilingProblem::SpendTooLow => e
            .with("field", "spend_usd")
            .with("min_usd", MIN_KEY_SPEND_CEILING_USD),
        CeilingProblem::SpendTooHigh => e
            .with("field", "spend_usd")
            .with("max_usd", MAX_KEY_SPEND_CEILING_USD),
        CeilingProblem::LifetimeOutOfRange => e
            .with("field", "lifetime_s")
            .with("min_s", MIN_KEY_LIFETIME_CEILING_S)
            .with("max_s", MAX_KEY_LIFETIME_CEILING_S),
    }
}

/// The ceiling now.
///
/// # Errors
///
/// `store_failed` or `internal`.
pub fn limits(backend: &dyn AppBackend) -> Result<KeyLimitsView, IpcError> {
    backend
        .key_limits()
        .map(|(c, unreadable)| c.view_stored(unreadable))
        .map_err(|e| of_backend(&e))
}

/// The ceiling `change` asks for: the one stored with `change` applied,
/// checked. Setting and previewing share it, so both refuse the same
/// changes with the same codes.
fn changed(backend: &dyn AppBackend, change: &KeyLimitsChange) -> Result<KeyCeiling, IpcError> {
    // An unreadable stored ceiling: start from the default; setting it
    // writes it again, and clears the mark.
    let (mut c, _): (KeyCeiling, bool) = backend.key_limits().map_err(|e| of_backend(&e))?;
    match &change.spend_usd {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::String(s)) => {
            c.spend_usd = s.trim().parse().map_err(|_| bad_amount("spend_usd"))?;
        }
        Some(_) => return Err(bad_amount("spend_usd")),
    }
    match &change.lifetime_s {
        None | Some(serde_json::Value::Null) => {}
        Some(v) => c.lifetime_s = v.as_u64().ok_or_else(|| bad_amount("lifetime_s"))?,
    }
    if let Some(p) = c.problem() {
        return Err(of_problem(p));
    }
    Ok(c)
}

/// A backend's answer (the ceiling, the tasks stopping) as it crosses.
fn as_set(ceiling: &KeyCeiling, tasks_stopping: usize) -> KeyLimitsSet {
    KeyLimitsSet {
        limits: ceiling.view(),
        tasks_stopping,
    }
}

/// Apply `change` to the ceiling, check it and set it.
///
/// # Errors
///
/// `bad_amount` (`field`), `spend_ceiling_too_low` (`field`, `min_usd`),
/// `spend_ceiling_too_high` (`field`, `max_usd`), `lifetime_out_of_range`
/// (`field`, `min_s`, `max_s`), `store_failed`, `internal`.
pub fn set_limits(
    backend: &dyn AppBackend,
    change: &KeyLimitsChange,
) -> Result<KeyLimitsSet, IpcError> {
    let c = changed(backend, change)?;
    backend
        .set_key_limits(c)
        .map(|(c, stopping)| as_set(&c, stopping))
        .map_err(|e| of_backend(&e))
}

/// What [`set_limits`] would answer for `change` now, with nothing
/// written: the ceiling it would store and how many running tasks would
/// stop.
///
/// # Errors
///
/// As [`set_limits`], for the same changes.
pub fn preview_limits(
    backend: &dyn AppBackend,
    change: &KeyLimitsChange,
) -> Result<KeyLimitsSet, IpcError> {
    let c = changed(backend, change)?;
    backend
        .preview_key_limits(c)
        .map(|(c, stopping)| as_set(&c, stopping))
        .map_err(|e| of_backend(&e))
}

/// A's ceiling on every Mode 2 key, with the range each field may take.
// C60 (#1461): put away. Not in `generate_handler!`, so no screen can call it; kept compiling and tested.
#[allow(dead_code)]
#[tauri::command]
pub async fn key_limits(state: State<'_, AppState>) -> Result<KeyLimitsView, IpcError> {
    let b = Arc::clone(&state.backend);
    tauri::async_runtime::spawn_blocking(move || limits(b.as_ref()))
        .await
        .map_err(|_| IpcError::internal())?
}

/// Set A's ceiling on every Mode 2 key. Lowering it lowers the spend caps
/// of running tasks above it (their `task-updated` events follow) and
/// brings live keys above it, and every live key of a task whose cap was
/// lowered, within it: a running task's key gets a lower limit and the
/// task goes on; a key that can't be lowered is switched off.
/// `tasks_stopping` running tasks stop: those left no key that can still
/// spend.
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
// C60 (#1461): put away. Not in `generate_handler!`, so no screen can call it; kept compiling and tested.
#[allow(dead_code)]
#[tauri::command]
pub async fn set_key_limits(
    state: State<'_, AppState>,
    change: KeyLimitsChange,
) -> Result<KeyLimitsSet, IpcError> {
    let b = Arc::clone(&state.backend);
    tauri::async_runtime::spawn_blocking(move || set_limits(b.as_ref(), &change))
        .await
        .map_err(|_| IpcError::internal())?
}

/// What `set_key_limits` would answer for `change` now, without setting
/// anything: the ceiling it would store, and `tasks_stopping`, the running
/// tasks that would stop. The same checks and codes as `set_key_limits`.
/// The count holds for the moment it was taken: a task that starts or
/// ends before the change is set moves it.
// Tauri commands receive owned arguments by design.
#[allow(clippy::needless_pass_by_value)]
// C60 (#1461): put away. Not in `generate_handler!`, so no screen can call it; kept compiling and tested.
#[allow(dead_code)]
#[tauri::command]
pub async fn preview_key_limits(
    state: State<'_, AppState>,
    change: KeyLimitsChange,
) -> Result<KeyLimitsSet, IpcError> {
    let b = Arc::clone(&state.backend);
    tauri::async_runtime::spawn_blocking(move || preview_limits(b.as_ref(), &change))
        .await
        .map_err(|_| IpcError::internal())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use batonly_client::mock::MockBackend;
    use serde_json::json;

    fn wire<T: serde::Serialize>(r: Result<T, IpcError>) -> serde_json::Value {
        match r {
            Ok(v) => serde_json::to_value(v).unwrap(),
            Err(e) => serde_json::to_value(e).unwrap(),
        }
    }

    #[test]
    fn limits_are_read_set_and_refused_with_codes() {
        let b = MockBackend::new(None);
        let v = wire(limits(&b));
        assert_eq!(v["spend_usd"], json!("10.00"));
        assert_eq!(v["stored_unreadable"], json!(false));
        assert_eq!(v["lifetime_s"], json!(172_800));
        assert_eq!(v["min_lifetime_s"], json!(93_600));
        assert_eq!(v["max_spend_usd"], json!("1000.00"));
        let set = |spend: Option<&str>, life: Option<u64>| {
            wire(set_limits(
                &b,
                &KeyLimitsChange {
                    spend_usd: spend.map(|s| json!(s)),
                    lifetime_s: life.map(|l| json!(l)),
                },
            ))
        };
        // Fields of the wrong kind, as the web view may send them.
        for (change, field) in [
            (json!({"lifetime_s": "two days"}), "lifetime_s"),
            (json!({"lifetime_s": 100_000.5}), "lifetime_s"),
            (json!({"lifetime_s": -5}), "lifetime_s"),
            (json!({"spend_usd": 25}), "spend_usd"),
        ] {
            let change: KeyLimitsChange = serde_json::from_value(change).unwrap();
            assert_eq!(
                wire(set_limits(&b, &change)),
                json!({"code": "bad_amount", "params": {"field": field}})
            );
        }
        assert_eq!(
            set(Some("ten"), None),
            json!({"code": "bad_amount", "params": {"field": "spend_usd"}})
        );
        assert_eq!(
            set(Some("0"), None),
            json!({"code": "spend_ceiling_too_low", "params": {"field": "spend_usd", "min_usd": "0.000001"}})
        );
        // Above the highest ceiling there is, by any amount.
        for over in ["1000.000001", "1000000"] {
            assert_eq!(
                set(Some(over), None),
                json!({"code": "spend_ceiling_too_high", "params": {"field": "spend_usd", "max_usd": "1000.00"}})
            );
        }
        assert_eq!(set(Some("1000"), None)["spend_usd"], json!("1000"));
        assert_eq!(
            set(None, Some(3600)),
            json!({"code": "lifetime_out_of_range", "params": {"field": "lifetime_s", "min_s": 93_600, "max_s": 2_678_400}})
        );
        let v = set(Some("25"), None);
        assert_eq!(v["spend_usd"], json!("25"));
        assert_eq!(v["lifetime_s"], json!(172_800), "left as it was");
        assert_eq!(v["tasks_stopping"], json!(0));
        assert_eq!(wire(limits(&b))["spend_usd"], json!("25"));
    }

    #[test]
    fn a_preview_answers_like_setting_and_sets_nothing() {
        let b = MockBackend::new(None);
        let before = wire(limits(&b));
        let change =
            |v: serde_json::Value| -> KeyLimitsChange { serde_json::from_value(v).unwrap() };
        // Every change is refused or answered the same by both, the
        // preview first: it must leave what the set then starts from.
        for c in [
            json!({"lifetime_s": "two days"}),
            json!({"spend_usd": 25}),
            json!({"spend_usd": "ten"}),
            json!({"spend_usd": "0"}),
            json!({"spend_usd": "1000.000001"}),
            json!({"lifetime_s": 3600}),
            json!({}),
        ] {
            let previewed = wire(preview_limits(&b, &change(c.clone())));
            assert_eq!(wire(limits(&b)), before, "{c}: a preview stores nothing");
            assert_eq!(previewed, wire(set_limits(&b, &change(c.clone()))), "{c}");
            assert_eq!(wire(limits(&b)), before, "{c}: nothing changed");
        }
        // One that passes: the ceiling it would store, with the bounds and
        // the count, and the stored one as it was.
        let c = json!({"spend_usd": "25", "lifetime_s": 100_000});
        let previewed = wire(preview_limits(&b, &change(c.clone())));
        assert_eq!(previewed["spend_usd"], json!("25"));
        assert_eq!(previewed["lifetime_s"], json!(100_000));
        assert_eq!(previewed["stored_unreadable"], json!(false));
        assert_eq!(previewed["max_spend_usd"], json!("1000.00"));
        assert_eq!(previewed["tasks_stopping"], json!(0));
        assert_eq!(wire(limits(&b)), before);
        assert_eq!(wire(set_limits(&b, &change(c))), previewed);
        assert_eq!(wire(limits(&b))["spend_usd"], json!("25"));
    }
}
