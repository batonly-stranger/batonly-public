//! What the connector reads, at start and before every relay sign-in, of
//! its own device key change (#279, PR 1 of the plan: the key plumbing).
//!
//! The change itself (the steps that write these marks) comes in later PRs;
//! this module only reads, so that the guards it feeds are in place first
//! and are **inert** while no key change exists: no row, no effect.
//!
//! The marks live in the wire store's meta row [`META_KEY`] (`own_rotation_b`,
//! the wrapper state of plan § 2.3), a JSON object of which this reads two
//! booleans and ignores the rest:
//!
//! * `serving_stopped`: B stopped serving for the key change (step 3a).
//!   Start runs the paused-connector pass with the reason
//!   `provider_key_rotated` before the reconciliation and before any
//!   inbound payload is replayed, and admission refuses with
//!   `provider_rotating` (§ 2.3 step 3c).
//! * `old_session_closed`: the old ID's relay session is closed for good
//!   (step 6c). The relay loop and the Mode 3 stream transport never sign
//!   in as the old ID again, at runtime or at start (R2-1).
//!
//! **Fail closed.** A row that is there but cannot be read (not JSON, not an
//! object, a mark that is not a boolean) or a store that cannot be queried
//! is an error, never "no key change": the callers refuse.

use std::sync::{Arc, Weak};

use batonly_core::crypto::{DeviceIdentity, KeyStore};
use batonly_core::types::DeviceId;
use serde_json::Value;

use super::Sealer;
use super::wire::WireStore;
use crate::identity_handle::SignInRefused;

/// The wire-store meta row of the wrapper state.
pub const META_KEY: &str = "own_rotation_b";

/// The marks this PR acts on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Marks {
    /// Step 3a: serving is stopped for the key change.
    pub serving_stopped: bool,
    /// Step 6c: the old ID's relay session is closed for good.
    pub old_session_closed: bool,
}

/// Read the marks.
///
/// # Errors
///
/// A text for the log when the store cannot be queried or the row is there
/// and unreadable. No row is `Ok` with both marks off.
pub fn read(wire: &WireStore) -> Result<Marks, String> {
    let row = wire
        .meta(META_KEY)
        .map_err(|e| format!("the key change record cannot be queried: {e}"))?;
    let Some(text) = row else {
        return Ok(Marks::default());
    };
    let unreadable = || "the key change record is not readable".to_owned();
    let Ok(Value::Object(o)) = serde_json::from_str::<Value>(&text) else {
        return Err(unreadable());
    };
    let mark = |name: &str| match o.get(name) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(unreadable()),
    };
    Ok(Marks {
        serving_stopped: mark("serving_stopped")?,
        old_session_closed: mark("old_session_closed")?,
    })
}

/// Whether a sign-in to the relay as this device's current key must be
/// refused: the old ID's session was closed for good and the key store has
/// not been promoted yet (a key change is still pending there). Once the key
/// store holds the new key (nothing pending) the new ID may sign in.
///
/// # Errors
///
/// [`SignInRefused`] when the old session is closed, or when the marks or
/// the key store cannot be read (fail closed).
pub fn check_sign_in<S: KeyStore>(
    wire: &WireStore,
    open_store: impl FnOnce() -> Result<S, String>,
    current: &DeviceId,
) -> Result<(), SignInRefused> {
    let marks = read(wire).map_err(SignInRefused)?;
    // No mark: nothing else is looked at (no key store is opened).
    if !marks.old_session_closed {
        return Ok(());
    }
    let store =
        open_store().map_err(|e| SignInRefused(format!("the key store cannot be opened: {e}")))?;
    match DeviceIdentity::pending_rotation(&store) {
        Err(e) => Err(SignInRefused(format!("the key store cannot be read: {e}"))),
        Ok(Some(_)) => Err(SignInRefused(
            "the old device ID's session is closed for the key change".to_owned(),
        )),
        // Promoted (or never pending): only the key the store holds now may
        // sign in. A process that still holds the old key after the
        // promotion must not (it restarts to switch).
        Ok(None) => match DeviceIdentity::stored_device_id(&store) {
            Ok(Some(id)) if &id == current => Ok(()),
            Ok(Some(_)) => Err(SignInRefused(
                "this process holds a device key the key store no longer has; it restarts to switch"
                    .to_owned(),
            )),
            Ok(None) => Err(SignInRefused("the key store holds no identity".to_owned())),
            Err(e) => Err(SignInRefused(format!("the key store cannot be read: {e}"))),
        },
    }
}

/// Install the sign-in guard on `signer`: it reads the marks of `sealer`'s
/// wire store and key store each time. The sealer is held weakly (the guard
/// lives in the handle the sealer owns); once it is gone every sign-in is
/// refused.
pub(super) fn install_guard(sealer: &Arc<Sealer>) {
    let weak: Weak<Sealer> = Arc::downgrade(sealer);
    let installed = sealer
        .keys
        .signer()
        .set_sign_in_guard(Arc::new(move |current| {
            let s = weak
                .upgrade()
                .ok_or_else(|| SignInRefused("the connector is stopping".to_owned()))?;
            check_sign_in(
                &s.wire,
                || s.dir.key_store().map_err(|e| e.to_string()),
                current,
            )
        }));
    debug_assert!(installed, "a sign-in guard was installed twice");
}

#[cfg(test)]
mod tests {
    use super::*;
    use batonly_core::crypto::MemoryKeyStore;
    use batonly_core::types::Timestamp;

    fn wire_with(row: Option<&str>) -> WireStore {
        let w = WireStore::open_in_memory().unwrap();
        if let Some(r) = row {
            w.set_meta(META_KEY, r).unwrap();
        }
        w
    }

    /// A key store with an identity.
    fn identity() -> MemoryKeyStore {
        let store = MemoryKeyStore::default();
        let _ = DeviceIdentity::load_or_create(&store, Timestamp::now()).unwrap();
        store
    }

    /// The same, with a key change begun (not sent): the pending key's ID.
    fn begun() -> (MemoryKeyStore, batonly_core::types::DeviceId) {
        let store = identity();
        let now = Timestamp::now().plus_seconds(5);
        let p = DeviceIdentity::begin_rotation(&store, now, now).unwrap();
        let new_id = p.new_id();
        (store, new_id)
    }

    #[test]
    fn no_row_reads_as_no_key_change() {
        assert_eq!(read(&wire_with(None)).unwrap(), Marks::default());
        assert_eq!(read(&wire_with(Some("{}"))).unwrap(), Marks::default());
    }

    #[test]
    fn the_marks_are_read_and_the_rest_of_the_row_is_not_looked_at() {
        let w = wire_with(Some(
            r#"{"serving_stopped":true,"final_check_passed":true,"journal":[1,2]}"#,
        ));
        assert_eq!(
            read(&w).unwrap(),
            Marks {
                serving_stopped: true,
                old_session_closed: false
            }
        );
        let w = wire_with(Some(r#"{"old_session_closed":true}"#));
        assert!(read(&w).unwrap().old_session_closed);
    }

    /// Fail closed: a row that is there and cannot be read is an error,
    /// never "no key change".
    #[test]
    fn an_unreadable_row_is_an_error() {
        for bad in [
            "not json",
            "[]",
            "null",
            r#"{"serving_stopped":"yes"}"#,
            r#"{"old_session_closed":1}"#,
        ] {
            assert!(read(&wire_with(Some(bad))).is_err(), "{bad}");
        }
    }

    /// A borrowed in-memory key store, for the guard's `open_store`.
    struct Ref<'a>(&'a MemoryKeyStore);

    impl KeyStore for Ref<'_> {
        fn get(
            &self,
            n: &str,
        ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, batonly_core::crypto::KeyStoreError>
        {
            self.0.get(n)
        }
        fn put(&self, n: &str, v: &[u8]) -> Result<(), batonly_core::crypto::KeyStoreError> {
            self.0.put(n, v)
        }
        fn delete(&self, n: &str) -> Result<(), batonly_core::crypto::KeyStoreError> {
            self.0.delete(n)
        }
        fn lock(
            &self,
        ) -> Result<batonly_core::crypto::StoreLock<'_>, batonly_core::crypto::KeyStoreError>
        {
            self.0.lock()
        }
    }

    fn id_of(store: &MemoryKeyStore) -> DeviceId {
        DeviceIdentity::stored_device_id(store).unwrap().unwrap()
    }

    fn check(row: Option<&str>, store: &MemoryKeyStore, current: &DeviceId) -> bool {
        check_sign_in(&wire_with(row), || Ok(Ref(store)), current).is_ok()
    }

    /// Inert: without the mark nothing is refused, whatever the key store
    /// holds, and the key store is not even opened (R929-4).
    #[test]
    fn no_mark_means_every_sign_in_passes_and_opens_nothing() {
        let (store, new_id) = begun();
        DeviceIdentity::mark_rotation_sent(&store, &new_id).unwrap();
        let me = id_of(&store);
        for row in [None, Some("{}"), Some(r#"{"old_session_closed":false}"#)] {
            assert!(check(row, &store, &me));
            let opened = check_sign_in(
                &wire_with(row),
                || -> Result<MemoryKeyStore, String> { panic!("the key store was opened") },
                &me,
            );
            assert!(opened.is_ok());
        }
    }

    #[test]
    fn a_closed_old_session_refuses_the_old_id_while_the_key_change_is_pending() {
        let row = Some(r#"{"old_session_closed":true}"#);
        let (store, new_id) = begun();
        let me = id_of(&store);
        // Pending (sent or not): the key store still holds the old key.
        assert!(!check(row, &store, &me));
        DeviceIdentity::mark_rotation_sent(&store, &new_id).unwrap();
        assert!(!check(row, &store, &me));
    }

    /// R929-1: after the promotion the key store holds the new key; a
    /// process that still holds the old one must not sign in, whatever the
    /// key store says, and the new key may.
    #[test]
    fn after_the_promotion_only_the_key_the_store_holds_may_sign_in() {
        let row = Some(r#"{"old_session_closed":true}"#);
        let promoted = identity();
        let new = id_of(&promoted);
        let old = DeviceIdentity::generate(Timestamp::now())
            .unwrap()
            .device
            .device_id();
        assert_ne!(old, new);
        assert!(check(row, &promoted, &new), "the new key signs in");
        assert!(!check(row, &promoted, &old), "the old key must not");
        // No identity in the store at all: refused.
        assert!(!check(row, &MemoryKeyStore::default(), &new));
    }

    #[test]
    fn an_unreadable_row_or_key_store_refuses_the_sign_in() {
        let store = identity();
        let me = id_of(&store);
        assert!(!check(Some("garbage"), &store, &me));
        // Closed, and the key store cannot be read.
        let (store, _) = begun();
        store
            .put(batonly_core::crypto::IDENTITY_ENTRY, b"not an identity")
            .unwrap();
        let row = Some(r#"{"old_session_closed":true}"#);
        let stranger = DeviceIdentity::generate(Timestamp::now())
            .unwrap()
            .device
            .device_id();
        assert!(!check(row, &store, &stranger));
        // And one that cannot be opened.
        assert!(
            check_sign_in(
                &wire_with(row),
                || -> Result<MemoryKeyStore, String> { Err("locked".into()) },
                &stranger
            )
            .is_err()
        );
    }
}
