//! The owner's notices about friends' cards (C16 part 4, #1417): the
//! connector status warnings the app shows them from, and "Check again"
//! (`friends.check`), which reads OpenRouter's lists again.
//!
//! Two warnings, shown until their cause goes:
//! - `friends_route_unset`: the connector serves friends' cards on the
//!   owner's key and no route is set, because the price list or the
//!   endpoint list could not be read (or no model passed). It goes when a
//!   route is set: by the hourly refresh, or by "Check again".
//! - `friends_key_failed {cause, status}`: OpenRouter refused the owner's
//!   key on a friend's card, read from the proxy ([`FriendsCheck::key_failed`]):
//!   set again at every refusal on any friend's card, and gone at the next
//!   model call the key answers on any friend's card, and at a key save
//!   (the connector starts again).

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// The control op of "Check again": no parameters.
pub const OP_FRIENDS_CHECK: &str = "friends.check";

/// The least time between two runs of the check: each may make a small
/// test call on the owner's key when no route is set.
pub const CHECK_EVERY_AT_MOST: Duration = Duration::from_secs(30);

/// The warning while no route is set.
pub const ROUTE_UNSET_WARNING: &str = batonly_proxy::friends::FRIENDS_ROUTE_UNSET;

/// What "Check again" needs: the proxy that serves friends' cards and what
/// the hourly refresh reads with.
pub struct FriendsCheck {
    proxy: Arc<batonly_proxy::Proxy>,
    region: fn() -> Option<String>,
    tools: bool,
    /// The runtime the proxy runs on: a check runs there, so its calls use
    /// the proxy's own connections.
    runtime: tokio::runtime::Handle,
    /// When the last check started.
    last: Mutex<Option<Instant>>,
    /// Held while a check runs: one at a time.
    running: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for FriendsCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FriendsCheck")
            .field("tools", &self.tools)
            .finish_non_exhaustive()
    }
}

impl FriendsCheck {
    /// For the friends' proxy `proxy`, read with the owner's region from
    /// `region` and tool calling when `tools`, as the hourly refresh is
    /// ([`crate::mode2::spawn_friends_refresh`]). Made on the runtime the
    /// proxy runs on.
    #[must_use]
    pub fn new(
        proxy: Arc<batonly_proxy::Proxy>,
        region: fn() -> Option<String>,
        tools: bool,
    ) -> Self {
        Self {
            proxy,
            region,
            tools,
            runtime: tokio::runtime::Handle::current(),
            last: Mutex::new(None),
            running: tokio::sync::Mutex::new(()),
        }
    }

    /// What OpenRouter last said of the owner's key on friends' cards: the
    /// cause and status of its last refusal while no call was answered
    /// since ([`batonly_proxy::Proxy::friends_key_failed`]).
    #[must_use]
    pub fn key_failed(&self) -> Option<(batonly_proxy::friends_key::FriendsKeyCause, u16)> {
        self.proxy.friends_key_failed()
    }

    /// Whether no route is set now.
    #[must_use]
    pub fn route_unset(&self) -> bool {
        self.proxy.friends_route().is_none()
    }

    /// "Check again": OpenRouter's lists read again now, as the hourly
    /// refresh does. `{route_set}`; refused `friends_check_busy` while one
    /// runs and `friends_check_too_soon {retry_after_s}` within
    /// [`CHECK_EVERY_AT_MOST`] of the last.
    ///
    /// # Errors
    ///
    /// The refusal's code and params: [`CHECK_BUSY`] or [`CHECK_TOO_SOON`].
    pub async fn check_again(&self) -> Result<Value, (&'static str, Value)> {
        self.check_at(Instant::now()).await
    }

    /// [`Self::check_again`] from a thread outside the runtime (the control
    /// socket serves its ops on blocking threads): the check runs on the
    /// proxy's runtime and this waits for its answer.
    ///
    /// # Errors
    ///
    /// As [`Self::check_again`]; [`CHECK_BUSY`] too when the check could not
    /// answer (the runtime is stopping).
    pub fn check_again_blocking(self: &Arc<Self>) -> Result<Value, (&'static str, Value)> {
        let (tx, rx) = std::sync::mpsc::channel();
        let me = Arc::clone(self);
        self.runtime.spawn(async move {
            let _ = tx.send(me.check_again().await);
        });
        rx.recv().unwrap_or(Err((CHECK_BUSY, json!({}))))
    }

    async fn check_at(&self, now: Instant) -> Result<Value, (&'static str, Value)> {
        let Ok(_one) = self.running.try_lock() else {
            return Err((CHECK_BUSY, json!({})));
        };
        {
            let mut last = self
                .last
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(at) = *last {
                let since = now.saturating_duration_since(at);
                if since < CHECK_EVERY_AT_MOST {
                    let wait = CHECK_EVERY_AT_MOST.saturating_sub(since).as_secs().max(1);
                    return Err((CHECK_TOO_SOON, json!({"retry_after_s": wait})));
                }
            }
            *last = Some(now);
        }
        let models = crate::mode2::friends_models((self.region)().as_deref());
        match self.proxy.refresh_friends(&models, self.tools).await {
            Ok(r) => batonly_core::elog!(
                "batonly-connector: checked again: friends' cards use {}",
                r.models.join(", ")
            ),
            Err(e) => batonly_core::elog!(
                "batonly-connector: checked again: warning: {} [{}]",
                batonly_core::log::untrusted(&e.to_string()),
                e.code()
            ),
        }
        Ok(json!({"route_set": !self.route_unset()}))
    }
}

/// Refused while a check runs.
pub const CHECK_BUSY: &str = "friends_check_busy";
/// Refused within [`CHECK_EVERY_AT_MOST`] of the last check.
pub const CHECK_TOO_SOON: &str = "friends_check_too_soon";
/// Refused where the connector serves no friends' cards on the owner's key.
pub const CHECK_NOT_SERVED: &str = "friends_not_served";
/// The refusal's text for [`CHECK_NOT_SERVED`] (for the log and the CLI).
pub const NOT_SERVED_WHY: &str = "the connector serves no friends' cards on the owner's key";

/// The owner's warnings about friends' cards, in this order: the route,
/// then the key.
#[must_use]
pub fn warnings(
    check: Option<&FriendsCheck>,
    key: Option<(batonly_proxy::friends_key::FriendsKeyCause, u16)>,
) -> Vec<Value> {
    let mut out = Vec::new();
    if check.is_some_and(FriendsCheck::route_unset) {
        out.push(json!({"code": ROUTE_UNSET_WARNING, "params": {}}));
    }
    if let Some((cause, status)) = key {
        out.push(
            json!({"code": crate::orchestrator::friends_key::FRIENDS_KEY_FAILED,
            "params": {"cause": cause.code(), "status": status}}),
        );
    }
    out
}

/// The owner's warnings about friends' cards as the status reads them: the
/// route from `check`, the key from the proxy behind it
/// ([`FriendsCheck::key_failed`]). None without friends' cards.
#[must_use]
pub fn status_warnings(check: Option<&FriendsCheck>) -> Vec<Value> {
    warnings(check, check.and_then(FriendsCheck::key_failed))
}

#[cfg(test)]
#[path = "friends_check/tests.rs"]
mod tests;
