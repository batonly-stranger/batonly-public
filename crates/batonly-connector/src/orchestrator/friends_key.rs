//! The owner's key on friends' cards (C16 part 4, #1417): which open cards
//! it failed on, for the friend's slip.
//!
//! In memory only. A card is marked when its session reports a refusal of
//! the key ([`super::ProxyEvent::FriendsKeyFailed`]), unmarked when the key
//! answers a call on it again ([`super::ProxyEvent::FriendsServed`]), and
//! every end of the card takes its mark (`Orchestrator::apply`): a `FAILED`
//! end of a marked card carries [`FRIENDS_KEY_FAILED`]. The owner's notice
//! is not kept here: the proxy holds the key's state at the response itself
//! ([`batonly_proxy::Proxy::friends_key_failed`]), so no order of events
//! across cards can leave the notice wrong.

use std::collections::HashSet;
use std::sync::Mutex;

use batonly_proxy::friends_key::FriendsKeyCause;

use super::Orchestrator;

/// The `params.code` of a friend's card that ended because the owner's key
/// was refused (the friend's app shows its slip for it), and the code of
/// the connector status warning while the key is refused, with
/// `params.cause` ([`FriendsKeyCause::code`]) and `params.status`.
pub const FRIENDS_KEY_FAILED: &str = "friends_key_failed";

/// At most this many open cards are kept marked; past it a new card is not
/// marked. Every end of a card takes its mark, and a refusal that arrives
/// after the card's end leaves none, so only cards still open count.
const MAX_MARKED: usize = 256;

/// The open friends' cards the owner's key failed on.
#[derive(Debug, Default)]
pub(super) struct FriendsKey {
    /// The open cards the key was last refused on, until each ends or the
    /// key answers on it again.
    tasks: Mutex<HashSet<String>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Orchestrator {
    /// The owner's key was refused on the friend's card `task_id` for
    /// `cause`: the card, if it ends `FAILED` before the key answers on it
    /// again, carries [`FRIENDS_KEY_FAILED`]. B's log has the cause and
    /// status; never the response.
    pub(super) fn note_friends_key_failed(
        &self,
        task_id: &str,
        cause: FriendsKeyCause,
        status: u16,
    ) {
        {
            let mut tasks = lock(&self.inner.friends_key.tasks);
            if tasks.len() < MAX_MARKED {
                tasks.insert(task_id.to_owned());
            }
        }
        // The event comes on its own path and can lose the race to the
        // card's end (Randy, 1658): the mark is made first and the stored
        // card read after, so either the end's `apply` takes the mark, or
        // the card is read as ended here and the mark goes. A card not
        // stored (or not readable) is not kept marked either.
        let open = self
            .inner
            .store
            .task(task_id)
            .ok()
            .flatten()
            .is_some_and(|t| !t.state.is_terminal());
        if !open {
            lock(&self.inner.friends_key.tasks).remove(task_id);
        }
        batonly_core::elog!(
            "batonly-connector: friends_key_failed {status} ({}): OpenRouter refused the owner's key on a friend's card: {}; friends' cards come back not done until it works",
            cause.code(),
            cause_said(cause)
        );
    }

    /// The owner's key answered a call on the friend's card `task_id`: that
    /// card's mark goes (its turn goes on).
    pub(super) fn note_friends_served(&self, task_id: &str) {
        lock(&self.inner.friends_key.tasks).remove(task_id);
    }

    /// Whether the owner's key failed on `task_id`; the mark goes with it.
    /// Called at every end of a card (`Orchestrator::apply`).
    pub(super) fn take_friends_key_task(&self, task_id: &str) -> bool {
        lock(&self.inner.friends_key.tasks).remove(task_id)
    }
}

/// What OpenRouter said of the owner's key, for B's log: never the key, its
/// hash or OpenRouter's own text.
#[must_use]
pub fn cause_said(cause: FriendsKeyCause) -> &'static str {
    match cause {
        FriendsKeyCause::Limit => "the key reached its spending limit",
        FriendsKeyCause::NoCredit => "the OpenRouter account has no credit left",
        FriendsKeyCause::Revoked => "the key was removed or has expired",
        FriendsKeyCause::Unnamed => "OpenRouter named no cause",
    }
}

#[cfg(test)]
#[path = "friends_key/tests.rs"]
mod tests;
