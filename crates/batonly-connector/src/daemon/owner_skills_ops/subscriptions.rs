//! `skill.list`'s `subscriptions` (C28, #1429): the personal AI
//! subscriptions friends' cards run on, so the owner's app can read them
//! from the connector (for C44's sentence; this side has no words of its
//! own).
//!
//! The members are provider codes
//! ([`crate::runtime::subscription::SubscriptionProvider::as_str`]: the
//! same codes as `subscription_login_warning {provider}`), sorted, each
//! once:
//!
//! - the shared agent's model logins, from the same file check as
//!   `connector doctor` ([`super::super::model_login::detect`], #525, on
//!   `connector.toml` as it is now), when friends' cards to the agent run
//!   on the shared agent. It is not the running adapter's check, which
//!   keeps what it last saw for the change lines in B's log;
//! - `[]` when they do not use one: an agent served with a copy per friend
//!   (each copy's model is its payer's proxy, never the owner's login), a
//!   runtime with nothing to check (Mode 2, where the model is the
//!   loopback proxy), or a check that found none;
//! - `null` when it could not tell: `connector.toml` can't be read (or the
//!   connector runs on another config file), or the check found no login
//!   and some of what it reads could not be read. The app then says
//!   nothing rather than something wrong.
//!
//! For the owner only: never put into anything a friend sees.

use std::path::PathBuf;

use serde_json::{Value, json};

use super::super::config::ConnectorConfig;
use crate::runtime::subscription::Detection;

/// The member's value for what the check found.
pub(super) fn field_of(d: &Detection) -> Value {
    if d.logins.is_empty() && !d.not_checked.is_empty() {
        return Value::Null;
    }
    let mut codes: Vec<&str> = d.logins.iter().map(|l| l.provider.as_str()).collect();
    codes.sort_unstable();
    codes.dedup();
    json!(codes)
}

/// The member for an agent of the connector on `data_dir`: `on_copies`
/// when it is served with a copy per friend; `config` the file to read,
/// `None` when this run's isn't the data folder's. It reads files and
/// SQLite: off the async runtime.
pub(super) async fn subscriptions(
    data_dir: PathBuf,
    config: Option<PathBuf>,
    on_copies: bool,
) -> Value {
    if on_copies {
        return json!([]);
    }
    let Some(config) = config else {
        return Value::Null;
    };
    tokio::task::spawn_blocking(move || {
        let Ok(cfg) = ConnectorConfig::load(&config) else {
            return Value::Null;
        };
        field_of(&super::super::model_login::detect(&data_dir, &cfg))
    })
    .await
    .unwrap_or(Value::Null)
}

#[cfg(test)]
mod tests;
