//! The one holder of this device's identity (#279, PR 1 of the plan).
//!
//! Before this, the connector copied the device key into six places at
//! start: the sealer's signing key, the sealer's encryption key ring, the
//! shared signing key (grants, revocations, cards), the two Mode 2 / Mode 1
//! proxy wrappers' signers and the Mode 3 stream transport's endpoint key.
//! A key change of this device has to switch all of them together, so they
//! now share one [`IdentityHandle`] (and its [`SignerHandle`]): each takes
//! the key from the handle at the moment it signs or signs in, and a
//! replacement of the identity ([`IdentityHandle::replace`]) is seen by every
//! holder at once.
//!
//! Nothing here prints, logs or errors with key material: the `Debug` forms
//! and [`SignInRefused`] carry the public device ID at most.
//!
//! **Sign-in guard.** Only the two places that sign in to the relay (the
//! relay loop and the Mode 3 stream transport) take the key through
//! [`SignerHandle::sign_in_key`], which first asks the guard the daemon
//! installed ([`SignerHandle::set_sign_in_guard`]). The guard refuses while
//! this device's key change has closed the old ID's relay session for good
//! (`old_session_closed`, [`crate::daemon::rotation_marks`]). A refusal
//! fails closed: no connection is made. With no key change under way the
//! guard always says yes, so nothing changes.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock};

use batonly_core::crypto::{DeviceIdentity, DeviceKey};
use batonly_core::types::DeviceId;
use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

/// Why a sign-in to the relay under this device's key was refused. The text
/// is for the log: it never holds key material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not signing in to the relay: {0}")]
pub struct SignInRefused(pub String);

/// Given the ID of the key this handle holds now.
type SignInGuard = dyn Fn(&DeviceId) -> Result<(), SignInRefused> + Send + Sync;

struct SignerInner {
    key: RwLock<Arc<DeviceKey>>,
    guard: OnceLock<Arc<SignInGuard>>,
}

/// The signing half of the identity: what the grant, card, envelope, usage
/// record and relay sign-in code asks for the device key. Clones share one
/// key cell.
#[derive(Clone)]
pub struct SignerHandle {
    inner: Arc<SignerInner>,
}

impl SignerHandle {
    /// A handle holding `key`.
    #[must_use]
    pub fn new(key: DeviceKey) -> Self {
        Self {
            inner: Arc::new(SignerInner {
                key: RwLock::new(Arc::new(key)),
                guard: OnceLock::new(),
            }),
        }
    }

    /// The device key now. Hold it only for the call that signs: a later
    /// [`IdentityHandle::replace`] is not seen by a key already taken.
    #[must_use]
    pub fn current(&self) -> Arc<DeviceKey> {
        Arc::clone(
            &self
                .inner
                .key
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// This device's ID now.
    #[must_use]
    pub fn device_id(&self) -> DeviceId {
        self.current().device_id()
    }

    /// The device key for a sign-in to the relay: the sign-in guard first
    /// (if one is installed), then [`Self::current`].
    ///
    /// # Errors
    ///
    /// [`SignInRefused`] when the guard says this device must not sign in
    /// as its current ID.
    pub fn sign_in_key(&self) -> Result<Arc<DeviceKey>, SignInRefused> {
        let key = self.current();
        if let Some(guard) = self.inner.guard.get() {
            guard(&key.device_id())?;
        }
        Ok(key)
    }

    /// Install the sign-in guard, once. `false` when one is installed
    /// already: the second guard is not used, and the caller must treat that
    /// as a mistake.
    #[must_use]
    pub fn set_sign_in_guard(&self, guard: Arc<SignInGuard>) -> bool {
        self.inner.guard.set(guard).is_ok()
    }
}

impl From<SigningKey> for SignerHandle {
    /// A handle for a bare signing key (tests and tools that have no
    /// identity file): no guard.
    fn from(key: SigningKey) -> Self {
        let seed = Zeroizing::new(key.to_bytes());
        Self::new(DeviceKey::from_seed(&seed))
    }
}

impl fmt::Debug for SignerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SignerHandle({})", self.device_id())
    }
}

/// The whole identity (device key and encryption key ring) behind one
/// handle. Clones share it.
#[derive(Clone)]
pub struct IdentityHandle {
    signer: SignerHandle,
    ring: Arc<Mutex<DeviceIdentity>>,
}

impl IdentityHandle {
    /// A handle holding `identity`.
    #[must_use]
    pub fn new(identity: DeviceIdentity) -> Self {
        let key = DeviceKey::from_seed(&identity.device.seed());
        Self {
            signer: SignerHandle::new(key),
            ring: Arc::new(Mutex::new(identity)),
        }
    }

    /// The signing half, for the holders that only sign.
    #[must_use]
    pub fn signer(&self) -> &SignerHandle {
        &self.signer
    }

    /// The device key now ([`SignerHandle::current`]).
    #[must_use]
    pub fn device(&self) -> Arc<DeviceKey> {
        self.signer.current()
    }

    /// This device's ID now.
    #[must_use]
    pub fn device_id(&self) -> DeviceId {
        self.signer.device_id()
    }

    /// The encryption key ring (and the identity it belongs to), locked.
    pub fn ring(&self) -> MutexGuard<'_, DeviceIdentity> {
        self.ring.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Replace the identity: the signing key and the ring change together,
    /// under the ring's lock, so no holder sees one without the other.
    pub fn replace(&self, identity: DeviceIdentity) {
        let key = DeviceKey::from_seed(&identity.device.seed());
        let mut ring = self.ring();
        *self
            .signer
            .inner
            .key
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(key);
        *ring = identity;
    }
}

impl fmt::Debug for IdentityHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdentityHandle({})", self.device_id())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use batonly_core::types::Timestamp;

    fn identity() -> DeviceIdentity {
        DeviceIdentity::generate(Timestamp::now()).unwrap()
    }

    #[test]
    fn clones_see_a_replacement_at_once() {
        let h = IdentityHandle::new(identity());
        let signer = h.signer().clone();
        let other = h.clone();
        let before = h.device_id();
        let next = identity();
        let next_id = next.device.device_id();
        assert_ne!(before, next_id);
        h.replace(next);
        assert_eq!(signer.device_id(), next_id);
        assert_eq!(other.device_id(), next_id);
        assert_eq!(other.ring().device.device_id(), next_id);
    }

    #[test]
    fn debug_and_refusal_carry_the_id_only() {
        let id = identity();
        let seed = *id.device.seed();
        let h = IdentityHandle::new(id);
        let shown = format!("{h:?} {:?} {}", h.signer(), SignInRefused("closed".into()));
        let hex = seed.iter().fold(String::new(), |mut a, b| {
            use std::fmt::Write as _;
            let _ = write!(a, "{b:02x}");
            a
        });
        assert!(shown.contains(&h.device_id().to_string()));
        assert!(!shown.contains(&hex));
        assert!(!shown.contains(&format!("{seed:?}")));
    }

    #[test]
    fn sign_in_key_asks_the_guard_and_the_plain_key_does_not() {
        let h = IdentityHandle::new(identity());
        assert!(h.signer().sign_in_key().is_ok(), "no guard: inert");
        assert!(
            h.signer()
                .set_sign_in_guard(Arc::new(|_: &DeviceId| Err(SignInRefused("closed".into()))))
        );
        assert!(h.signer().sign_in_key().is_err());
        // A second guard is refused, and the first stays in force.
        assert!(
            !h.signer()
                .set_sign_in_guard(Arc::new(|_: &DeviceId| Ok(())))
        );
        assert!(h.signer().sign_in_key().is_err());
        // Signing for other purposes is not a sign-in.
        let _ = h.signer().current();
        let _ = h.device();
    }

    #[test]
    fn a_bare_signing_key_makes_a_handle() {
        let k = SigningKey::from_bytes(&[7; 32]);
        let h = SignerHandle::from(k.clone());
        assert!(
            h.current().signing_key().to_bytes() == k.to_bytes(),
            "keys differ"
        );
    }
}
