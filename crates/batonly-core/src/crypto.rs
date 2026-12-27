//! Device identity and encryption keys (#11), as specified in
//! [pairing.md § Device identity](../../../docs/protocol/pairing.md#device-identity).
//!
//! - The **device key** is Ed25519. Its public half, base64url, is the
//!   device ID ([`DeviceId`]). It signs envelopes, relay auth and documents.
//! - The **encryption key** is a separate X25519 key, published as an
//!   [`EncKeyStatement`] signed by the device key. It is rotated every 30
//!   days ([`ENC_KEY_LIFETIME_SECS`]); a retired secret is kept 14 days
//!   ([`ENC_KEY_RETENTION_SECS`]) so envelopes sealed to it by a sender that
//!   had not yet heard of the new key still open. A caller may ask for
//!   named retired keys, or all of them, to be kept longer, up to 45 days
//!   ([`ENC_KEY_KEPT_RETENTION_SECS`], [`KeepPolicy`]); that is not stored
//!   with the keys. [`EncKeyRing`] holds the
//!   current and retired keys and implements rotation as pure functions of
//!   the time passed in.
//! - Secrets live behind a [`KeyStore`]: [`MemoryKeyStore`] for tests,
//!   [`FileKeyStore`] (`0600` files) and [`DeviceKeyStore`], which keeps a
//!   device's entries in the OS key store when it can (#285).
//!
//! Secret material is zeroised on drop. Comparisons of key IDs are constant
//! time.

use std::fmt;
use std::str::FromStr;

use blake2::{Blake2b256, Digest as _};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use subtle::ConstantTimeEq as _;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::jcs::{self, CanonicalError};
use crate::types::{DeviceId, Timestamp, b64u_decode, b64u_encode};

mod device_store;
mod keystore;
mod os_store;
mod pending;

pub use device_store::{
    BackendSource, DeviceKeyStore, KEY_STORE_SERVICE, KeyLocation, KeyStorePreference,
    LOCATION_ENTRY, OLD_BUILD_MARKER,
};
pub use keystore::{
    FileKeyStore, IDENTITY_MISSING_CAUSE, KeyStore, KeyStoreError, MemoryKeyStore, StoreLock,
    is_identity_missing,
};
pub use os_store::{
    KEY_STORE_CANCELED, MemorySecretBackend, SecretBackend, is_key_store_canceled, native_backend,
};
pub use pending::{PENDING_ENTRY, PendingRotation};

/// Context string of the encryption key statement signature.
pub const ENC_KEY_CONTEXT: &str = "batonly-enc-key-v1";

/// How long an encryption key is current: 30 days. A statement's
/// `expires_at` is `created_at` plus this, and the key is rotated then.
pub const ENC_KEY_LIFETIME_SECS: i64 = 30 * 86_400;

/// How long a retired encryption secret is kept after rotation: 14 days.
pub const ENC_KEY_RETENTION_SECS: i64 = 14 * 86_400;

/// How long a retired encryption secret the caller asks to keep
/// ([`KeepPolicy`]) is kept at most after rotation: 45 days.
pub const ENC_KEY_KEPT_RETENTION_SECS: i64 = 45 * 86_400;

/// Key store entry holding the whole identity (device key and encryption
/// keys, in one entry so they are always written together).
pub const IDENTITY_ENTRY: &str = "identity";

/// Why a key operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// The operating system's random number generator failed.
    #[error("random number generator failed")]
    Rng,
    /// A key or signature has the wrong encoding or length.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// A signature does not verify (strict Ed25519).
    #[error("signature does not verify")]
    BadSignature,
    /// An encryption key statement is signed correctly but inconsistent:
    /// wrong device, `kid` not matching `enc_pk`, or bad validity dates.
    #[error("invalid encryption key statement: {0}")]
    InvalidStatement(&'static str),
    /// The X25519 shared secret is all zeros (a low-order public key).
    #[error("all-zero X25519 shared secret")]
    WeakKey,
    /// A value has no canonical JSON form.
    #[error(transparent)]
    Canonical(#[from] CanonicalError),
    /// The clock is earlier than a time already recorded in the key ring
    /// (a rotation or retirement); rotating or pruning now could undo it.
    #[error("clock is behind the newest key time")]
    ClockBehind,
    /// The key store holds entries from an earlier build's layout
    /// (`device-key` / `enc-keys`) but no `identity` entry. Refused rather
    /// than replaced with a new identity; migrate or remove them by hand.
    #[error(
        "key store has a legacy {0:?} entry but no identity entry; refusing to create a new identity"
    )]
    LegacyStore(&'static str),
    /// The key store holds a different device's identity.
    #[error("key store holds another device's identity")]
    IdentityMismatch,
    /// The key store failed.
    #[error(transparent)]
    Store(#[from] KeyStoreError),
    /// A device key rotation's pending key can't be used as asked
    /// ([`PendingRotation`]): it belongs to another identity or key, its
    /// promotion has started, or the identity is missing beside it.
    #[error("device key rotation: {0}")]
    Rotation(&'static str),
    /// A new device key rotation is refused because the previous one's
    /// cleanup after promotion did not finish (Y1): the text says what the
    /// key store reported (how many temporary key files are left and in
    /// which directory, or why the pending entry is still there; never key
    /// material). Fix the cause and try again; each load retries the
    /// cleanup.
    #[error("device key rotation: {0}")]
    RotationCleanup(String),
    /// A device key rotation would be dated more than the allowed skew
    /// ([`pairing::SKEW_SECS`](crate::pairing::SKEW_SECS), 5 minutes) after
    /// the relay's clock: peers would refuse it as from the future. Check
    /// this device's clock.
    #[error("the device key rotation is dated more than 5 minutes after the relay's clock")]
    ClockAhead,
    /// A device key rotation would make the stored identity larger than
    /// the key store holds ([`MAX_IDENTITY_ENTRY_BYTES`]). Wait until older
    /// retired encryption keys are past their retention, then try again.
    #[error(
        "the device key rotation would make the stored identity too large; try again once older encryption keys are past their retention"
    )]
    RotationTooLarge,
}

/// The largest identity or pending rotation entry this crate writes:
/// three quarters of the 2560 bytes Windows Credential Manager holds per
/// credential, the bound the size tests use (room for encoding overhead).
pub const MAX_IDENTITY_ENTRY_BYTES: usize = 2560 * 3 / 4;

/// `N` bytes from the operating system's CSPRNG.
///
/// # Errors
///
/// [`CryptoError::Rng`] when the OS generator fails.
pub fn random_bytes<const N: usize>() -> Result<Zeroizing<[u8; N]>, CryptoError> {
    let mut out = Zeroizing::new([0u8; N]);
    getrandom::fill(out.as_mut()).map_err(|_| CryptoError::Rng)?;
    Ok(out)
}

/// Unkeyed BLAKE2b-256 (libsodium `crypto_generichash`, 32-byte output) of
/// the concatenation of `parts`.
#[must_use]
pub fn blake2b256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2b256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// The bytes a context-prefixed raw signature covers: `ctx || 0x0A || msg`
/// ([envelope.md § Signing](../../../docs/protocol/envelope.md#signing)).
#[must_use]
pub fn context_message(ctx: &str, msg: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(ctx.len() + 1 + msg.len());
    m.extend_from_slice(ctx.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(msg);
    m
}

/// Decode a fixed-length base64url value. Both the decode buffer and the
/// result are zeroised on drop, since this also decodes stored secrets.
fn decode_fixed<const N: usize>(
    s: &str,
    what: &'static str,
) -> Result<Zeroizing<[u8; N]>, CryptoError> {
    let buf = Zeroizing::new(b64u_decode(s).map_err(|_| CryptoError::Malformed(what))?);
    let arr = <[u8; N]>::try_from(buf.as_slice()).map_err(|_| CryptoError::Malformed(what))?;
    Ok(Zeroizing::new(arr))
}

/// Verify a context-prefixed raw signature by `signer` with strict Ed25519
/// (rejects non-canonical `S` and small-order `A` or `R`).
///
/// # Errors
///
/// [`CryptoError::BadSignature`] when the key is not a valid point or the
/// signature does not verify; [`CryptoError::Malformed`] when `sig` is not
/// 64 bytes.
pub fn verify_with_context(
    signer: &DeviceId,
    ctx: &str,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), CryptoError> {
    let sig: [u8; 64] = sig
        .try_into()
        .map_err(|_| CryptoError::Malformed("signature"))?;
    let key = signer
        .verifying_key()
        .map_err(|_| CryptoError::BadSignature)?;
    key.verify_strict(&context_message(ctx, msg), &Signature::from_bytes(&sig))
        .map_err(|_| CryptoError::BadSignature)
}

// ---------- key IDs ----------

/// An encryption key ID: base64url of the first 8 bytes of BLAKE2b-256 of
/// the raw 32-byte X25519 public key (11 characters). Envelopes carry it as
/// `rkid`.
///
/// Equality is constant time.
#[derive(Clone, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct KeyId(String);

impl KeyId {
    /// The key ID of an X25519 public key.
    #[must_use]
    pub fn of(enc_pk: &[u8; 32]) -> Self {
        Self(b64u_encode(&blake2b256(&[enc_pk])[..8]))
    }

    /// The ID as its 11-character string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl PartialEq for KeyId {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}
impl Eq for KeyId {}

impl std::hash::Hash for KeyId {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({})", self.0)
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for KeyId {
    type Err = CryptoError;
    fn from_str(s: &str) -> Result<Self, CryptoError> {
        if s.len() == 11 && decode_fixed::<8>(s, "key ID").is_ok() {
            Ok(Self(s.to_owned()))
        } else {
            Err(CryptoError::Malformed("key ID"))
        }
    }
}

impl TryFrom<String> for KeyId {
    type Error = CryptoError;
    fn try_from(s: String) -> Result<Self, CryptoError> {
        s.parse()
    }
}

impl From<KeyId> for String {
    fn from(k: KeyId) -> String {
        k.0
    }
}

// ---------- device key ----------

/// A device's Ed25519 signing key. Zeroised on drop.
pub struct DeviceKey(SigningKey);

impl DeviceKey {
    /// A new random device key.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Rng`].
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self::from_seed(&*random_bytes::<32>()?))
    }

    /// The device key with this 32-byte Ed25519 seed.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    /// The 32-byte seed, for storage.
    #[must_use]
    pub fn seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }

    /// This device's ID.
    #[must_use]
    pub fn device_id(&self) -> DeviceId {
        DeviceId::from_verifying_key(&self.0.verifying_key())
    }

    /// The Ed25519 public key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.0.verifying_key()
    }

    /// The underlying signing key, for [`crate::jws::sign`].
    #[must_use]
    pub fn signing_key(&self) -> &SigningKey {
        &self.0
    }

    /// A context-prefixed raw signature: `Ed25519-Sign(sk, ctx || 0x0A || msg)`.
    #[must_use]
    pub fn sign_with_context(&self, ctx: &str, msg: &[u8]) -> [u8; 64] {
        self.0.sign(&context_message(ctx, msg)).to_bytes()
    }
}

impl fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceKey({})", self.device_id())
    }
}

// ---------- encryption key ----------

/// An X25519 encryption secret. Zeroised on drop.
pub struct EncryptionSecret(StaticSecret);

impl EncryptionSecret {
    /// A new random encryption secret.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Rng`].
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self::from_bytes(*random_bytes::<32>()?))
    }

    /// The secret with these bytes, used as given (clamped when used, as
    /// libsodium does).
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(StaticSecret::from(bytes))
    }

    /// The 32 secret bytes, for storage.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }

    /// The raw 32-byte public key.
    #[must_use]
    pub fn public_key(&self) -> [u8; 32] {
        PublicKey::from(&self.0).to_bytes()
    }

    /// The key ID of the public key.
    #[must_use]
    pub fn kid(&self) -> KeyId {
        KeyId::of(&self.public_key())
    }

    /// `X25519(self, their_public)`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::WeakKey`] when the result is all zeros (libsodium's
    /// `crypto_scalarmult` returns −1 there).
    pub fn diffie_hellman(
        &self,
        their_public: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let ss = self.0.diffie_hellman(&PublicKey::from(*their_public));
        let out = Zeroizing::new(ss.to_bytes());
        if bool::from(out.ct_eq(&[0u8; 32])) {
            return Err(CryptoError::WeakKey);
        }
        Ok(out)
    }
}

/// Whether envelopes can be sealed to the X25519 public key `pk`.
///
/// False exactly for the keys sealing refuses with [`CryptoError::WeakKey`]:
/// the points of small order (order 1, 2, 4 or 8, on the curve or its twist,
/// in any encoding, bit 255 ignored), whose X25519 product with any clamped
/// scalar is all zeros. The check is the one sealing makes, run with a fixed
/// public scalar: one scalar multiplication, no secret involved, so it is
/// cheap enough to run on every stored record that is loaded.
///
/// [`EncKeyStatement::verify`] refuses a statement whose key fails it, so no
/// new pin can hold such a key; [`crate::pairing::PeerRecord::enc_key_invalid`]
/// finds one an earlier build stored.
#[must_use]
pub fn enc_pk_usable(pk: &[u8; 32]) -> bool {
    EncryptionSecret::from_bytes([1; 32])
        .diffie_hellman(pk)
        .is_ok()
}

/// The X25519 points of small order, with `p` and `p + 1` (libsodium's
/// list), each also with bit 255 set (X25519 ignores that bit).
#[cfg(test)]
pub(crate) fn small_order_points() -> Vec<[u8; 32]> {
    let hex = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    hex.iter()
        .map(|h| {
            let mut k = [0u8; 32];
            for (i, b) in k.iter_mut().enumerate() {
                *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap();
            }
            k
        })
        .flat_map(|k| {
            let mut high = k;
            high[31] |= 0x80;
            [k, high]
        })
        .collect()
}

impl fmt::Debug for EncryptionSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EncryptionSecret({})", self.kid())
    }
}

/// The signed statement publishing a device's X25519 encryption key
/// ([pairing.md § Device identity](../../../docs/protocol/pairing.md#device-identity)).
///
/// `sig` is Ed25519 by the device key over
/// `"batonly-enc-key-v1" 0x0A JCS(statement without sig)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncKeyStatement {
    /// The device whose key this is.
    pub device_id: DeviceId,
    /// base64url of the 32-byte X25519 public key.
    pub enc_pk: String,
    /// Key ID of `enc_pk`.
    pub kid: KeyId,
    /// When the key was created.
    pub created_at: Timestamp,
    /// When the key is due for rotation (`created_at` + 30 days).
    pub expires_at: Timestamp,
    /// base64url Ed25519 signature.
    pub sig: String,
}

/// A statement that is not strictly newer than the pinned one.
const NOT_NEWER: CryptoError = CryptoError::InvalidStatement("not newer than the pinned statement");

/// What a verified `identity.update` statement is to the pinned one
/// ([`EncKeyStatement::check_update`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatementUpdate {
    /// Strictly newer: it replaces the pin.
    Newer(EncKeyStatement),
    /// The pinned statement itself, again: nothing changes.
    AlreadyPinned,
}

impl EncKeyStatement {
    /// Sign a statement for `enc_pk`, valid from `created_at` for
    /// [`ENC_KEY_LIFETIME_SECS`].
    ///
    /// # Panics
    ///
    /// Never: the statement holds only strings.
    #[must_use]
    pub fn sign(device: &DeviceKey, enc_pk: &[u8; 32], created_at: Timestamp) -> Self {
        let unsigned = Self::unsigned(&device.device_id(), enc_pk, created_at);
        let sig = device.sign_with_context(ENC_KEY_CONTEXT, &unsigned.body());
        let mut st = unsigned.0;
        st.sig = b64u_encode(sig);
        st
    }

    /// The statement for `enc_pk` by `device`, valid from `created_at`,
    /// still waiting for its signature: for a device key that signs outside
    /// this crate (a key in the browser's key store, in the friend's page,
    /// #1431). Hand
    /// [`UnsignedStatement::signing_input`] to that key, then
    /// [`UnsignedStatement::attach_signature`].
    #[must_use]
    pub fn unsigned(
        device: &DeviceId,
        enc_pk: &[u8; 32],
        created_at: Timestamp,
    ) -> UnsignedStatement {
        UnsignedStatement(Self {
            device_id: device.clone(),
            enc_pk: b64u_encode(enc_pk),
            kid: KeyId::of(enc_pk),
            created_at,
            expires_at: created_at.plus_seconds(ENC_KEY_LIFETIME_SECS),
            sig: String::new(),
        })
    }

    fn unsigned_value(&self) -> Value {
        let mut v = serde_json::to_value(self).expect("statement serialises");
        if let Value::Object(m) = &mut v {
            m.remove("sig");
        }
        v
    }

    /// Verify a statement **as received** against the device ID the
    /// verifier pinned, and return it parsed.
    ///
    /// The signature is checked over the canonical form of the received
    /// object without `sig`. Then the statement must name `pinned`, its
    /// `kid` must be the key ID of `enc_pk`, `enc_pk` must be a key
    /// envelopes can be sealed to, and `expires_at` must be after
    /// `created_at`. Unknown fields are rejected.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Malformed`], [`CryptoError::BadSignature`],
    /// [`CryptoError::InvalidStatement`] or [`CryptoError::Canonical`].
    pub fn verify(received: &Value, pinned: &DeviceId) -> Result<Self, CryptoError> {
        let obj = received
            .as_object()
            .ok_or(CryptoError::Malformed("encryption key statement"))?;
        let sig = obj
            .get("sig")
            .and_then(Value::as_str)
            .ok_or(CryptoError::Malformed("encryption key statement"))?;
        let sig = decode_fixed::<64>(sig, "signature")?;
        let mut body: Map<String, Value> = obj.clone();
        body.remove("sig");
        let body = jcs::to_vec(&Value::Object(body))?;
        verify_with_context(pinned, ENC_KEY_CONTEXT, &body, sig.as_slice())?;
        let st: Self = serde_json::from_value(received.clone())
            .map_err(|_| CryptoError::Malformed("encryption key statement"))?;
        if &st.device_id != pinned {
            return Err(CryptoError::InvalidStatement(
                "device_id is not the pinned device",
            ));
        }
        let pk = st.public_key()?;
        if KeyId::of(&pk) != st.kid {
            return Err(CryptoError::InvalidStatement("kid does not match enc_pk"));
        }
        // A key nothing can be sealed to is never pinned.
        if !enc_pk_usable(&pk) {
            return Err(CryptoError::InvalidStatement(
                "enc_pk is not a usable X25519 key",
            ));
        }
        if st.expires_at <= st.created_at {
            return Err(CryptoError::InvalidStatement(
                "expires_at is not after created_at",
            ));
        }
        Ok(st)
    }

    /// Verify a statement received in `identity.update` against the
    /// statement already pinned for that device: as [`verify`](Self::verify),
    /// and its `created_at` must be strictly later than the pinned one's, so
    /// an old (possibly compromised) key cannot be replayed as an update.
    ///
    /// # Errors
    ///
    /// As [`verify`](Self::verify), or [`CryptoError::InvalidStatement`]
    /// when the statement is not newer (the pinned statement itself
    /// included: [`check_update`](Self::check_update) tells that one apart).
    pub fn verify_update(
        received: &Value,
        pinned_device: &DeviceId,
        pinned: &EncKeyStatement,
    ) -> Result<Self, CryptoError> {
        match Self::check_update(received, pinned_device, pinned)? {
            StatementUpdate::Newer(st) => Ok(st),
            StatementUpdate::AlreadyPinned => Err(NOT_NEWER),
        }
    }

    /// [`verify_update`](Self::verify_update), telling the one harmless
    /// "not newer" case apart: a statement that verifies and is the pinned
    /// statement itself, field for field with its signature (a second
    /// delivery, or the probe a device sends after its device key rotation,
    /// which repeats the statement the rotation carried). That is
    /// [`StatementUpdate::AlreadyPinned`]: there is nothing to pin, and it
    /// is never a reason to change a pin. Every other statement that is not
    /// strictly newer is refused as before, one made at the pinned
    /// statement's time for another key included.
    ///
    /// # Errors
    ///
    /// As [`verify`](Self::verify), or [`CryptoError::InvalidStatement`]
    /// when the statement is neither newer nor the pinned one.
    pub fn check_update(
        received: &Value,
        pinned_device: &DeviceId,
        pinned: &EncKeyStatement,
    ) -> Result<StatementUpdate, CryptoError> {
        let st = Self::verify(received, pinned_device)?;
        if st == *pinned {
            return Ok(StatementUpdate::AlreadyPinned);
        }
        if st.created_at <= pinned.created_at {
            return Err(NOT_NEWER);
        }
        Ok(StatementUpdate::Newer(st))
    }

    /// The raw 32-byte public key.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Malformed`] when `enc_pk` is not 32 bytes of base64url.
    pub fn public_key(&self) -> Result<[u8; 32], CryptoError> {
        if self.enc_pk.len() != 43 {
            return Err(CryptoError::Malformed("enc_pk"));
        }
        decode_fixed::<32>(&self.enc_pk, "enc_pk").map(|k| *k)
    }

    /// Whether `now` is at or past `expires_at`. A sender MAY still seal to
    /// an expired key (the recipient keeps it until it rotates, then 14 more
    /// days); it should expect `envelope.stale_key`.
    #[must_use]
    pub fn is_expired(&self, now: Timestamp) -> bool {
        now >= self.expires_at
    }

    /// The statement as JSON.
    ///
    /// # Panics
    ///
    /// Never.
    #[must_use]
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).expect("statement serialises")
    }
}

/// An encryption key statement waiting for its device's signature
/// ([`EncKeyStatement::unsigned`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedStatement(EncKeyStatement);

impl UnsignedStatement {
    /// The canonical statement without `sig`.
    fn body(&self) -> Vec<u8> {
        jcs::to_vec(&self.0.unsigned_value()).expect("statement is canonical")
    }

    /// The device the statement is for.
    #[must_use]
    pub fn device_id(&self) -> &DeviceId {
        &self.0.device_id
    }

    /// The exact bytes the device's Ed25519 key signs:
    /// `"batonly-enc-key-v1" 0x0A JCS(statement without sig)`.
    #[must_use]
    pub fn signing_input(&self) -> Vec<u8> {
        context_message(ENC_KEY_CONTEXT, &self.body())
    }

    /// The signed statement, once `sig` passes everything
    /// [`EncKeyStatement::verify`] checks against the statement's own
    /// device: a statement this returns is one every peer accepts.
    ///
    /// # Errors
    ///
    /// [`CryptoError::BadSignature`] or [`CryptoError::Malformed`] for a
    /// signature that is not the device's over
    /// [`signing_input`](Self::signing_input);
    /// [`CryptoError::InvalidStatement`] for a key nothing can be sealed to.
    pub fn attach_signature(self, sig: &[u8]) -> Result<EncKeyStatement, CryptoError> {
        let sig: [u8; 64] = sig
            .try_into()
            .map_err(|_| CryptoError::Malformed("signature"))?;
        let mut st = self.0;
        st.sig = b64u_encode(sig);
        EncKeyStatement::verify(&st.to_value(), &st.device_id.clone())
    }
}

// ---------- key ring and rotation ----------

/// One encryption key a device holds.
#[derive(Debug)]
pub struct EncKey {
    /// The secret.
    pub secret: EncryptionSecret,
    /// Its signed statement.
    pub statement: EncKeyStatement,
    /// When it stopped being current, for a retired key.
    pub retired_at: Option<Timestamp>,
}

/// Which retired encryption keys to keep up to
/// [`ENC_KEY_KEPT_RETENTION_SECS`] instead of [`ENC_KEY_RETENTION_SECS`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeepPolicy {
    /// These (none: the usual 14 days for every key).
    List(Vec<KeyId>),
    /// Every retired key: the caller can't tell which it must keep, so none
    /// is deleted before the longest retention.
    All,
}

impl Default for KeepPolicy {
    fn default() -> Self {
        Self::List(Vec::new())
    }
}

impl KeepPolicy {
    /// Every key either keeps (A's held keys and B's longer hold, on a data
    /// directory that is both).
    #[must_use]
    pub fn union(self, other: Self) -> Self {
        match (self, other) {
            (Self::All, _) | (_, Self::All) => Self::All,
            (Self::List(mut a), Self::List(b)) => {
                for k in b {
                    if !a.contains(&k) {
                        a.push(k);
                    }
                }
                Self::List(a)
            }
        }
    }

    fn keeps(&self, kid: &KeyId) -> bool {
        match self {
            Self::List(kids) => kids.contains(kid),
            Self::All => true,
        }
    }
}

/// A device's encryption keys: the current one and the retired ones still
/// within their 14-day retention.
#[derive(Debug)]
pub struct EncKeyRing {
    current: EncKey,
    retired: Vec<EncKey>,
    /// Retired keys to keep up to [`ENC_KEY_KEPT_RETENTION_SECS`], as the
    /// caller asked ([`Self::keep`]); never stored.
    kept: KeepPolicy,
}

/// Whether a key created with `statement` is due for rotation at `now`
/// (at or after its `expires_at`).
#[must_use]
pub fn rotation_due(statement: &EncKeyStatement, now: Timestamp) -> bool {
    statement.is_expired(now)
}

/// Whether a key retired at `retired_at` must be deleted at `now`.
#[must_use]
pub fn retention_over(retired_at: Timestamp, now: Timestamp) -> bool {
    now >= retired_at.plus_seconds(ENC_KEY_RETENTION_SECS)
}

impl EncKeyRing {
    /// A ring with a fresh random key created at `now`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Rng`].
    pub fn generate(device: &DeviceKey, now: Timestamp) -> Result<Self, CryptoError> {
        Ok(Self::with_current(
            device,
            EncryptionSecret::generate()?,
            now,
        ))
    }

    /// A ring whose current key is `secret`, signed as created at `now`.
    #[must_use]
    pub fn with_current(device: &DeviceKey, secret: EncryptionSecret, now: Timestamp) -> Self {
        let statement = EncKeyStatement::sign(device, &secret.public_key(), now);
        Self {
            current: EncKey {
                secret,
                statement,
                retired_at: None,
            },
            retired: Vec::new(),
            kept: KeepPolicy::default(),
        }
    }

    /// The current key.
    #[must_use]
    pub fn current(&self) -> &EncKey {
        &self.current
    }

    /// The current key's statement, to publish in pairing and
    /// `identity.update`.
    #[must_use]
    pub fn current_statement(&self) -> &EncKeyStatement {
        &self.current.statement
    }

    /// Retired keys still held.
    #[must_use]
    pub fn retired(&self) -> &[EncKey] {
        &self.retired
    }

    /// The latest time recorded in the ring: the current key's `created_at`
    /// or any retirement time. Rotation and pruning refuse an earlier `now`.
    #[must_use]
    pub fn newest_time(&self) -> Timestamp {
        self.retired
            .iter()
            .filter_map(|k| k.retired_at)
            .fold(self.current.statement.created_at, std::cmp::max)
    }

    fn check_clock(&self, now: Timestamp) -> Result<(), CryptoError> {
        if now < self.newest_time() {
            Err(CryptoError::ClockBehind)
        } else {
            Ok(())
        }
    }

    /// Make `secret` the current key as of `now` and retire the old one.
    /// Returns the new statement to send to every peer.
    ///
    /// # Errors
    ///
    /// [`CryptoError::ClockBehind`] when `now` is before
    /// [`newest_time`](Self::newest_time): a clock that stepped back would
    /// otherwise sign a statement older than the one peers hold.
    pub fn rotate_to(
        &mut self,
        device: &DeviceKey,
        secret: EncryptionSecret,
        now: Timestamp,
    ) -> Result<&EncKeyStatement, CryptoError> {
        self.check_clock(now)?;
        let statement = EncKeyStatement::sign(device, &secret.public_key(), now);
        Ok(self.replace_current(secret, statement, now))
    }

    /// A ring whose current key is `secret`, published by `statement`, which
    /// its device signed outside this crate ([`EncKeyStatement::unsigned`]).
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidStatement`] when the statement is not
    /// `device`'s or not for `secret`; anything
    /// [`EncKeyStatement::verify`] refuses.
    pub fn with_signed_current(
        device: &DeviceId,
        secret: EncryptionSecret,
        statement: &EncKeyStatement,
    ) -> Result<Self, CryptoError> {
        let statement = Self::check_signed(device, &secret, statement)?;
        Ok(Self {
            current: EncKey {
                secret,
                statement,
                retired_at: None,
            },
            retired: Vec::new(),
            kept: KeepPolicy::default(),
        })
    }

    /// [`rotate_to`](Self::rotate_to) with a statement its device signed
    /// outside this crate. The rotation happens at the statement's
    /// `created_at`, which must be strictly later than the current key's
    /// (peers refuse an `identity.update` that is not newer) and not before
    /// [`newest_time`](Self::newest_time).
    ///
    /// # Errors
    ///
    /// As [`with_signed_current`](Self::with_signed_current);
    /// [`CryptoError::ClockBehind`] for a statement dated too early.
    pub fn rotate_to_signed(
        &mut self,
        device: &DeviceId,
        secret: EncryptionSecret,
        statement: &EncKeyStatement,
    ) -> Result<&EncKeyStatement, CryptoError> {
        let statement = Self::check_signed(device, &secret, statement)?;
        let now = statement.created_at;
        self.check_clock(now)?;
        if now <= self.current.statement.created_at {
            return Err(CryptoError::ClockBehind);
        }
        Ok(self.replace_current(secret, statement, now))
    }

    fn check_signed(
        device: &DeviceId,
        secret: &EncryptionSecret,
        statement: &EncKeyStatement,
    ) -> Result<EncKeyStatement, CryptoError> {
        let statement = EncKeyStatement::verify(&statement.to_value(), device)?;
        if secret.kid() != statement.kid {
            return Err(CryptoError::InvalidStatement(
                "the statement is not for this secret",
            ));
        }
        Ok(statement)
    }

    fn replace_current(
        &mut self,
        secret: EncryptionSecret,
        statement: EncKeyStatement,
        now: Timestamp,
    ) -> &EncKeyStatement {
        let mut old = std::mem::replace(
            &mut self.current,
            EncKey {
                secret,
                statement,
                retired_at: None,
            },
        );
        old.retired_at = Some(now);
        self.retired.push(old);
        &self.current.statement
    }

    /// The ring's secrets and statements as JSON, for a store this crate
    /// does not manage: the friend's page keeps it in its own origin's
    /// `IndexedDB` (#1431, N8). Zeroised on drop. Read back with
    /// [`import`](Self::import). The [`KeepPolicy`] is not included.
    ///
    /// # Panics
    ///
    /// Never.
    #[must_use]
    pub fn export(&self) -> Zeroizing<String> {
        Zeroizing::new(serde_json::to_string(&self.to_stored()).expect("ring serialises"))
    }

    /// A ring from [`export`](Self::export)'s JSON. Every statement is
    /// verified against `device` and must match its secret.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Malformed`] when the JSON is not an exported ring;
    /// anything [`EncKeyStatement::verify`] refuses.
    pub fn import(json: &str, device: &DeviceId) -> Result<Self, CryptoError> {
        let stored: StoredRing =
            serde_json::from_str(json).map_err(|_| CryptoError::Malformed("stored key ring"))?;
        Self::from_stored(stored, device)
    }

    /// Rotate to a fresh random key if the current one is due at `now`, and
    /// delete retired keys past retention. Returns the new statement when it
    /// rotated.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Rng`] or [`CryptoError::ClockBehind`].
    pub fn maintain(
        &mut self,
        device: &DeviceKey,
        now: Timestamp,
    ) -> Result<Option<EncKeyStatement>, CryptoError> {
        self.prune(now)?;
        if rotation_due(&self.current.statement, now) {
            let secret = EncryptionSecret::generate()?;
            return Ok(Some(self.rotate_to(device, secret, now)?.clone()));
        }
        Ok(None)
    }

    /// Delete retired keys whose retention is over at `now`. Returns how
    /// many were deleted.
    ///
    /// # Errors
    ///
    /// [`CryptoError::ClockBehind`] when `now` is before
    /// [`newest_time`](Self::newest_time).
    pub fn prune(&mut self, now: Timestamp) -> Result<usize, CryptoError> {
        self.check_clock(now)?;
        let before = self.retired.len();
        let kept = std::mem::take(&mut self.kept);
        self.retired.retain(|k| Self::kept_at(&kept, k, now));
        self.kept = kept;
        Ok(before - self.retired.len())
    }

    /// Keep the retired keys `policy` names up to
    /// [`ENC_KEY_KEPT_RETENTION_SECS`] after their retirement, instead of
    /// [`ENC_KEY_RETENTION_SECS`], for [`prune`](Self::prune) and
    /// [`find`](Self::find). Replaces what an earlier call asked. Held in
    /// memory only: a ring loaded elsewhere keeps 14 days unless asked.
    pub fn keep(&mut self, policy: KeepPolicy) {
        self.kept = policy;
    }

    /// Whether the retired key `k` is still kept at `now`.
    fn kept_at(kept: &KeepPolicy, k: &EncKey, now: Timestamp) -> bool {
        let secs = if kept.keeps(&k.statement.kid) {
            ENC_KEY_KEPT_RETENTION_SECS
        } else {
            ENC_KEY_RETENTION_SECS
        };
        k.retired_at.is_some_and(|at| now < at.plus_seconds(secs))
    }

    /// The secret for `rkid` at `now`: the current key, or a retired key
    /// still within retention (checked here too, not only by [`prune`]).
    ///
    /// [`prune`]: Self::prune
    #[must_use]
    pub fn find(&self, rkid: &KeyId, now: Timestamp) -> Option<&EncryptionSecret> {
        if &self.current.statement.kid == rkid {
            return Some(&self.current.secret);
        }
        self.retired
            .iter()
            .find(|k| &k.statement.kid == rkid && Self::kept_at(&self.kept, k, now))
            .map(|k| &k.secret)
    }

    fn to_stored(&self) -> StoredRing {
        let entry = |k: &EncKey| StoredKey {
            sk: Zeroizing::new(b64u_encode(*k.secret.to_bytes())),
            statement: k.statement.clone(),
            retired_at: k.retired_at,
        };
        StoredRing {
            current: entry(&self.current),
            retired: self.retired.iter().map(entry).collect(),
        }
    }

    fn from_stored(stored: StoredRing, device: &DeviceId) -> Result<Self, CryptoError> {
        let load = |k: StoredKey| -> Result<EncKey, CryptoError> {
            let statement = EncKeyStatement::verify(&k.statement.to_value(), device)?;
            let secret = EncryptionSecret::from_bytes(*decode_fixed::<32>(&k.sk, "stored secret")?);
            if secret.kid() != statement.kid {
                return Err(CryptoError::InvalidStatement(
                    "stored secret does not match its statement",
                ));
            }
            Ok(EncKey {
                secret,
                statement,
                retired_at: k.retired_at,
            })
        };
        let current = load(stored.current)?;
        let retired = stored
            .retired
            .into_iter()
            .map(load)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            current,
            retired,
            kept: KeepPolicy::default(),
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRing {
    current: StoredKey,
    retired: Vec<StoredKey>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredKey {
    #[serde(with = "zeroizing_string")]
    sk: Zeroizing<String>,
    statement: EncKeyStatement,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retired_at: Option<Timestamp>,
}

/// The single key store entry holding a whole identity, so the device key
/// and its encryption keys are always written together.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredIdentity {
    v: u8,
    #[serde(with = "zeroizing_string")]
    device_seed: Zeroizing<String>,
    enc_keys: StoredRing,
}

mod zeroizing_string {
    use serde::{Deserialize as _, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(s: &Zeroizing<String>, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(de).map(Zeroizing::new)
    }
}

// ---------- identity ----------

/// Entry names an earlier build used (device key and key ring stored
/// separately). Finding one without [`IDENTITY_ENTRY`] is an error.
pub const LEGACY_ENTRIES: [&str; 2] = ["device-key", "enc-keys"];

/// What [`DeviceIdentity::load_or_create`] and
/// [`DeviceIdentity::maintain_and_save`] did about rotation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[must_use]
pub struct Maintenance {
    /// The new encryption key statement, to send to every peer, when the
    /// key was rotated.
    pub rotated: Option<EncKeyStatement>,
    /// The clock is earlier than a time the key ring already recorded, so
    /// rotation and pruning were skipped (the keys are unchanged and
    /// usable). Warn the user to check the clock; it resolves itself once
    /// the clock catches up.
    pub clock_behind: bool,
    /// A promoted device key rotation's cleanup is still not finished (Y1):
    /// what the key store reported, such as how many temporary key files
    /// are left and in which directory (never key material). The identity
    /// is usable; each load tries the cleanup again, and a new device key
    /// rotation is refused until it succeeds. Show it to the user.
    pub rotation_cleanup: Option<String>,
}

/// A device's whole identity: device key and encryption keys.
///
/// It is stored as one [`KeyStore`] entry ([`IDENTITY_ENTRY`]), and every
/// read-modify-write runs under [`KeyStore::lock`], so two processes (the
/// app and the CLI, or a double launch) cannot mix identities or rotate
/// apart.
#[derive(Debug)]
pub struct DeviceIdentity {
    /// The Ed25519 device key.
    pub device: DeviceKey,
    /// The X25519 encryption keys.
    pub enc_keys: EncKeyRing,
}

impl DeviceIdentity {
    /// A fresh identity created at `now`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Rng`].
    pub fn generate(now: Timestamp) -> Result<Self, CryptoError> {
        let device = DeviceKey::generate()?;
        let enc_keys = EncKeyRing::generate(&device, now)?;
        Ok(Self { device, enc_keys })
    }

    /// Load the identity from `store`, or create and save one on first run.
    /// Then rotate and prune encryption keys as due at `now`, saving if
    /// anything changed. Returns the identity and, if the encryption key was
    /// rotated, the new statement to send to every peer. Runs under the
    /// store's lock.
    ///
    /// # Errors
    ///
    /// Key store errors, [`CryptoError::Malformed`] for a corrupt entry
    /// (never silently replaced), or [`CryptoError::LegacyStore`]. A clock
    /// that is behind never stops loading: see [`Maintenance::clock_behind`].
    pub fn load_or_create(
        store: &dyn KeyStore,
        now: Timestamp,
    ) -> Result<(Self, Maintenance), CryptoError> {
        Self::load_or_create_keeping(store, now, KeepPolicy::default())
    }

    /// [`Self::load_or_create`], keeping the retired keys `keep` names up
    /// to [`ENC_KEY_KEPT_RETENTION_SECS`] ([`EncKeyRing::keep`]).
    ///
    /// # Errors
    ///
    /// As [`Self::load_or_create`].
    pub fn load_or_create_keeping(
        store: &dyn KeyStore,
        now: Timestamp,
        keep: KeepPolicy,
    ) -> Result<(Self, Maintenance), CryptoError> {
        let _lock = store.lock()?;
        // A device key rotation stopped part way: finished if it was
        // confirmed, and never answered with a new identity.
        let rotation_cleanup = pending::settle_unlocked(store)?;
        let Some(mut id) = Self::load_unlocked(store)? else {
            let id = Self::generate(now)?;
            id.save_unlocked(store)?;
            return Ok((
                id,
                Maintenance {
                    rotation_cleanup,
                    ..Maintenance::default()
                },
            ));
        };
        id.enc_keys.keep(keep);
        let mut done = id.maintain_unlocked(store, now)?;
        done.rotation_cleanup = rotation_cleanup;
        Ok((id, done))
    }

    /// Rotate and prune as due at `now`, starting from what the store holds
    /// (another process may have rotated already), and save. Long-running
    /// processes (the connector, the app) call this at least daily, since
    /// rotation otherwise happens only at start-up. Returns the new
    /// statement to send to every peer when it rotated.
    ///
    /// # Errors
    ///
    /// Key store errors, or [`CryptoError::IdentityMismatch`] when the store
    /// holds another device's identity. A clock that is behind is reported
    /// in [`Maintenance::clock_behind`], not as an error.
    pub fn maintain_and_save(
        &mut self,
        store: &dyn KeyStore,
        now: Timestamp,
    ) -> Result<Maintenance, CryptoError> {
        self.maintain_and_save_keeping(store, now, KeepPolicy::default())
    }

    /// [`Self::maintain_and_save`], keeping the retired keys `keep` names
    /// up to [`ENC_KEY_KEPT_RETENTION_SECS`] ([`EncKeyRing::keep`]).
    ///
    /// # Errors
    ///
    /// As [`Self::maintain_and_save`].
    pub fn maintain_and_save_keeping(
        &mut self,
        store: &dyn KeyStore,
        now: Timestamp,
        keep: KeepPolicy,
    ) -> Result<Maintenance, CryptoError> {
        let _lock = store.lock()?;
        // A promoted rotation is finished first, so the stale identity is
        // refused below instead of written back.
        let rotation_cleanup = pending::settle_unlocked(store)?;
        if let Some(stored) = Self::load_unlocked(store)? {
            if stored.device.device_id() != self.device.device_id() {
                return Err(CryptoError::IdentityMismatch);
            }
            self.enc_keys = stored.enc_keys;
        }
        self.enc_keys.keep(keep);
        let mut done = self.maintain_unlocked(store, now)?;
        done.rotation_cleanup = rotation_cleanup;
        Ok(done)
    }

    /// Save to `store` under its lock, over this same identity (or where
    /// there is none, or the stored one can't be read: restoring it).
    ///
    /// # Errors
    ///
    /// [`CryptoError::IdentityMismatch`] when the store holds another
    /// device's identity; [`CryptoError::Rotation`] while a device key
    /// rotation is pending in the store (its promotion writes the
    /// identity); key store errors, and any error reading the stored
    /// identity other than [`CryptoError::Malformed`] and
    /// [`KeyStoreError::IdentityMissing`] (which are restored over).
    pub fn save(&self, store: &dyn KeyStore) -> Result<(), CryptoError> {
        let _lock = store.lock()?;
        if store.get(pending::PENDING_ENTRY)?.is_some() {
            return Err(CryptoError::Rotation(
                "a device key rotation is pending; the identity is not saved over it",
            ));
        }
        // An entry that can't be read (or the OS store's missing-item
        // error) is what a restore replaces, so only a readable identity of
        // another device is refused. Any other error is returned (V5).
        match Self::load_unlocked(store) {
            Ok(Some(stored)) if stored.device.device_id() != self.device.device_id() => {
                return Err(CryptoError::IdentityMismatch);
            }
            Ok(_)
            | Err(CryptoError::Malformed(_) | CryptoError::Store(KeyStoreError::IdentityMissing)) =>
                {}
            Err(e) => return Err(e),
        }
        self.save_unlocked(store)
    }

    fn maintain_unlocked(
        &mut self,
        store: &dyn KeyStore,
        now: Timestamp,
    ) -> Result<Maintenance, CryptoError> {
        // A clock behind the ring's newest time (no RTC before NTP, a
        // correction backwards, or a rotation made during a forward jump)
        // must not stop the device from starting: keep the keys as they are,
        // skip rotation and pruning, and say so.
        if now < self.enc_keys.newest_time() {
            return Ok(Maintenance {
                rotated: None,
                clock_behind: true,
                rotation_cleanup: None,
            });
        }
        let before = self.enc_keys.retired.len();
        self.enc_keys.prune(now)?;
        // V2: while a device key rotation is pending, a routine rotation
        // that would leave its promotion too large for the key store is
        // skipped (pruning still runs); it happens once the rotation is
        // promoted, or once older keys are past retention.
        let rotated = if rotation_due(&self.enc_keys.current.statement, now)
            && !pending::routine_rotation_fits(store, self, now)?
        {
            None
        } else {
            self.enc_keys.maintain(&self.device, now)?
        };
        if rotated.is_some() || self.enc_keys.retired.len() != before {
            self.save_unlocked(store)?;
        }
        Ok(Maintenance {
            rotated,
            clock_behind: false,
            rotation_cleanup: None,
        })
    }

    fn load_unlocked(store: &dyn KeyStore) -> Result<Option<Self>, CryptoError> {
        let Some(bytes) = store.get(IDENTITY_ENTRY)? else {
            // A store written by an earlier build (separate device-key and
            // enc-keys entries) must not be replaced by a new identity.
            for legacy in LEGACY_ENTRIES {
                if store.get(legacy)?.is_some() {
                    return Err(CryptoError::LegacyStore(legacy));
                }
            }
            return Ok(None);
        };
        Self::parse_stored(&bytes).map(Some)
    }

    /// An identity from its stored bytes.
    fn parse_stored(bytes: &[u8]) -> Result<Self, CryptoError> {
        let stored: StoredIdentity =
            serde_json::from_slice(bytes).map_err(|_| CryptoError::Malformed("stored identity"))?;
        if stored.v != 1 {
            return Err(CryptoError::Malformed("stored identity version"));
        }
        let seed = decode_fixed::<32>(&stored.device_seed, "stored device key")?;
        let device = DeviceKey::from_seed(&seed);
        let enc_keys = EncKeyRing::from_stored(stored.enc_keys, &device.device_id())?;
        Ok(Self { device, enc_keys })
    }

    fn save_unlocked(&self, store: &dyn KeyStore) -> Result<(), CryptoError> {
        let stored = StoredIdentity {
            v: 1,
            device_seed: Zeroizing::new(b64u_encode(*self.device.seed())),
            enc_keys: self.enc_keys.to_stored(),
        };
        // Pre-size so serialisation does not reallocate and leave copies of
        // the secrets behind.
        let mut out = Zeroizing::new(Vec::with_capacity(2048 * (2 + self.enc_keys.retired.len())));
        serde_json::to_writer(&mut *out, &stored).expect("identity serialises");
        store.put(IDENTITY_ENTRY, &out)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    fn vector() -> Value {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/protocol/examples/envelope.vector.json");
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }

    #[test]
    fn vector_ids_and_kid() {
        let v = vector();
        let seed = decode_fixed::<32>(v["sender"]["ed25519_seed"].as_str().unwrap(), "x").unwrap();
        let dk = DeviceKey::from_seed(&seed);
        assert_eq!(dk.device_id().as_str(), v["sender"]["device_id"]);
        let sk = decode_fixed::<32>(v["recipient"]["x25519_sk"].as_str().unwrap(), "x").unwrap();
        let es = EncryptionSecret::from_bytes(*sk);
        assert_eq!(b64u_encode(es.public_key()), v["recipient"]["enc_pk"]);
        assert_eq!(es.kid().as_str(), v["recipient"]["kid"]);
    }

    #[test]
    fn statement_signs_and_verifies() {
        let dk = DeviceKey::from_seed(&[1; 32]);
        let es = EncryptionSecret::from_bytes([2; 32]);
        let st = EncKeyStatement::sign(&dk, &es.public_key(), t("2026-11-12T14:00:00Z"));
        assert_eq!(st.expires_at.to_string(), "2026-12-12T14:00:00Z");
        let v = st.to_value();
        assert_eq!(EncKeyStatement::verify(&v, &dk.device_id()).unwrap(), st);

        // Another pinned device
        let other = DeviceKey::from_seed(&[3; 32]).device_id();
        assert_eq!(
            EncKeyStatement::verify(&v, &other),
            Err(CryptoError::BadSignature)
        );
        // Tampered key
        let mut bad = v.clone();
        bad["enc_pk"] = Value::String(b64u_encode([9u8; 32]));
        assert_eq!(
            EncKeyStatement::verify(&bad, &dk.device_id()),
            Err(CryptoError::BadSignature)
        );
        // Unknown field, even when signed
        let mut extra = v.as_object().unwrap().clone();
        extra.remove("sig");
        extra.insert("x".into(), Value::from(1));
        let body = jcs::to_vec(&Value::Object(extra.clone())).unwrap();
        extra.insert(
            "sig".into(),
            Value::String(b64u_encode(dk.sign_with_context(ENC_KEY_CONTEXT, &body))),
        );
        assert_eq!(
            EncKeyStatement::verify(&Value::Object(extra), &dk.device_id()),
            Err(CryptoError::Malformed("encryption key statement"))
        );
        // Signed, but kid inconsistent
        let mut wrong_kid = v.as_object().unwrap().clone();
        wrong_kid.remove("sig");
        wrong_kid.insert("kid".into(), Value::String(KeyId::of(&[7; 32]).0));
        let body = jcs::to_vec(&Value::Object(wrong_kid.clone())).unwrap();
        wrong_kid.insert(
            "sig".into(),
            Value::String(b64u_encode(dk.sign_with_context(ENC_KEY_CONTEXT, &body))),
        );
        assert_eq!(
            EncKeyStatement::verify(&Value::Object(wrong_kid), &dk.device_id()),
            Err(CryptoError::InvalidStatement("kid does not match enc_pk"))
        );
    }

    #[test]
    fn rotation_and_retention() {
        let dk = DeviceKey::from_seed(&[1; 32]);
        let t0 = t("2026-11-12T14:00:00Z");
        let mut ring = EncKeyRing::with_current(&dk, EncryptionSecret::from_bytes([2; 32]), t0);
        let old = ring.current_statement().kid.clone();

        assert!(
            ring.maintain(&dk, t0.plus_seconds(ENC_KEY_LIFETIME_SECS - 1))
                .unwrap()
                .is_none()
        );
        let t1 = t0.plus_seconds(ENC_KEY_LIFETIME_SECS);
        let new = ring.maintain(&dk, t1).unwrap().expect("rotated");
        assert_ne!(new.kid, old);
        assert_eq!(new.created_at, t1);
        assert!(ring.find(&new.kid, t1).is_some());
        assert!(ring.find(&old, t1).is_some());
        let last = t1.plus_seconds(ENC_KEY_RETENTION_SECS - 1);
        assert!(ring.find(&old, last).is_some());
        let gone = t1.plus_seconds(ENC_KEY_RETENTION_SECS);
        // find checks retention even before pruning
        assert!(ring.find(&old, gone).is_none());
        assert_eq!(ring.prune(last).unwrap(), 0);
        assert_eq!(ring.prune(gone).unwrap(), 1);
        assert!(ring.retired().is_empty());
        assert!(ring.find(&KeyId::of(&[0; 32]), t1).is_none());
    }

    #[test]
    fn a_policy_union_keeps_what_either_keeps() {
        let (a, b) = (KeyId::of(&[1; 32]), KeyId::of(&[2; 32]));
        let list = |k: &[&KeyId]| KeepPolicy::List(k.iter().map(|k| (*k).clone()).collect());
        assert_eq!(list(&[&a]).union(KeepPolicy::default()), list(&[&a]));
        assert_eq!(list(&[&a]).union(list(&[&a, &b])), list(&[&a, &b]));
        assert_eq!(list(&[&a]).union(KeepPolicy::All), KeepPolicy::All);
        assert_eq!(
            KeepPolicy::All.union(KeepPolicy::default()),
            KeepPolicy::All
        );
    }

    #[test]
    fn a_kept_key_lasts_up_to_45_days_only_while_asked() {
        let dk = DeviceKey::from_seed(&[1; 32]);
        let t0 = t("2026-11-12T14:00:00Z");
        let mut ring = EncKeyRing::with_current(&dk, EncryptionSecret::from_bytes([2; 32]), t0);
        let old = ring.current_statement().kid.clone();
        let t1 = t0.plus_seconds(ENC_KEY_LIFETIME_SECS);
        ring.maintain(&dk, t1).unwrap().expect("rotated");
        ring.keep(KeepPolicy::List(vec![old.clone()]));
        let past_14 = t1.plus_seconds(ENC_KEY_RETENTION_SECS + 3600);
        assert!(ring.find(&old, past_14).is_some());
        assert_eq!(ring.prune(past_14).unwrap(), 0);
        let last = t1.plus_seconds(ENC_KEY_KEPT_RETENTION_SECS - 1);
        assert!(ring.find(&old, last).is_some());
        let cap = t1.plus_seconds(ENC_KEY_KEPT_RETENTION_SECS);
        assert!(ring.find(&old, cap).is_none());
        // Not stored: loaded again, the 14 days apply.
        let mut loaded = EncKeyRing::from_stored(ring.to_stored(), &dk.device_id()).unwrap();
        assert!(loaded.find(&old, past_14).is_none());
        // Kept with all the others when the caller can't tell which.
        ring.keep(KeepPolicy::All);
        assert!(ring.find(&old, past_14).is_some());
        assert_eq!(ring.prune(past_14).unwrap(), 0);
        assert!(ring.find(&old, cap).is_none());
        // No longer asked: the 14 days apply again.
        ring.keep(KeepPolicy::default());
        assert!(ring.find(&old, past_14).is_none());
        assert_eq!(ring.prune(past_14).unwrap(), 1);
        assert_eq!(loaded.prune(past_14).unwrap(), 1);
    }

    #[test]
    fn keeping_keys_leaves_the_stored_identity_format_unchanged() {
        // The stored format, field by field, as earlier builds read it
        // (every level refuses unknown fields).
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        #[allow(dead_code)]
        struct OldKey {
            sk: String,
            statement: Value,
            #[serde(default)]
            retired_at: Option<String>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        #[allow(dead_code)]
        struct OldRing {
            current: OldKey,
            retired: Vec<OldKey>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        #[allow(dead_code)]
        struct OldIdentity {
            v: u32,
            device_seed: String,
            enc_keys: OldRing,
        }
        let store = MemoryKeyStore::default();
        let t0 = t("2026-11-12T14:00:00Z");
        let (id, _) = DeviceIdentity::load_or_create(&store, t0).unwrap();
        let old = id.enc_keys.current_statement().kid.clone();
        let t1 = t0.plus_seconds(ENC_KEY_LIFETIME_SECS);
        let (_, done) =
            DeviceIdentity::load_or_create_keeping(&store, t1, KeepPolicy::List(vec![old.clone()]))
                .unwrap();
        assert!(done.rotated.is_some());
        let past_14 = t1.plus_seconds(ENC_KEY_RETENTION_SECS + 3600);
        let (mut id, _) = DeviceIdentity::load_or_create_keeping(
            &store,
            past_14,
            KeepPolicy::List(vec![old.clone()]),
        )
        .unwrap();
        assert_eq!(id.enc_keys.retired().len(), 1, "kept past 14 days");
        let saved = store.get(IDENTITY_ENTRY).unwrap().unwrap();
        let parsed: OldIdentity = serde_json::from_slice(&saved).unwrap();
        assert_eq!(parsed.enc_keys.retired.len(), 1);
        // Saved again with the keep list: byte for byte the same.
        let _ = id
            .maintain_and_save_keeping(&store, past_14, KeepPolicy::List(vec![old.clone()]))
            .unwrap();
        id.save(&store).unwrap();
        assert_eq!(
            store.get(IDENTITY_ENTRY).unwrap().unwrap().as_slice(),
            saved.as_slice()
        );
        // A loader that does not ask prunes at 14 days.
        let (id, _) = DeviceIdentity::load_or_create(&store, past_14).unwrap();
        assert!(id.enc_keys.retired().is_empty());
    }

    #[test]
    fn clock_behind_is_refused() {
        let dk = DeviceKey::from_seed(&[1; 32]);
        let t0 = t("2026-11-12T14:00:00Z");
        let mut ring = EncKeyRing::with_current(&dk, EncryptionSecret::from_bytes([2; 32]), t0);
        let t1 = t0.plus_seconds(100);
        ring.rotate_to(&dk, EncryptionSecret::from_bytes([3; 32]), t1)
            .unwrap();
        let earlier = t1.plus_seconds(-1);
        assert_eq!(ring.prune(earlier), Err(CryptoError::ClockBehind));
        assert_eq!(
            ring.maintain(&dk, earlier).unwrap_err(),
            CryptoError::ClockBehind
        );
        assert_eq!(
            ring.rotate_to(&dk, EncryptionSecret::from_bytes([4; 32]), earlier)
                .unwrap_err(),
            CryptoError::ClockBehind
        );
        assert_eq!(ring.newest_time(), t1);
        assert_eq!(ring.prune(t1), Ok(0));
    }

    #[test]
    fn identity_update_must_be_newer() {
        let dk = DeviceKey::from_seed(&[1; 32]);
        let t0 = t("2026-11-12T14:00:00Z");
        let pinned = EncKeyStatement::sign(&dk, &[2; 32], t0);
        let newer = EncKeyStatement::sign(&dk, &[3; 32], t0.plus_seconds(1));
        let same = EncKeyStatement::sign(&dk, &[3; 32], t0);
        let older = EncKeyStatement::sign(&dk, &[3; 32], t0.plus_seconds(-1));
        let id = dk.device_id();
        assert_eq!(
            EncKeyStatement::verify_update(&newer.to_value(), &id, &pinned).unwrap(),
            newer
        );
        for st in [same, older] {
            assert_eq!(
                EncKeyStatement::verify_update(&st.to_value(), &id, &pinned),
                Err(CryptoError::InvalidStatement(
                    "not newer than the pinned statement"
                ))
            );
            assert_eq!(
                EncKeyStatement::check_update(&st.to_value(), &id, &pinned),
                Err(CryptoError::InvalidStatement(
                    "not newer than the pinned statement"
                ))
            );
        }
        assert_eq!(
            EncKeyStatement::check_update(&newer.to_value(), &id, &pinned),
            Ok(StatementUpdate::Newer(newer))
        );
    }

    /// The pinned statement received again (a second delivery, or the
    /// probe after a device key rotation) is told apart from every other
    /// statement that is not newer, and only when it verifies and every
    /// field matches. `verify_update` still refuses it: nothing is pinned.
    #[test]
    fn the_pinned_statement_again_is_already_pinned_and_nothing_else_is() {
        let not_newer = Err(CryptoError::InvalidStatement(
            "not newer than the pinned statement",
        ));
        let dk = DeviceKey::from_seed(&[1; 32]);
        let t0 = t("2026-11-12T14:00:00Z");
        let pinned = EncKeyStatement::sign(&dk, &[2; 32], t0);
        let id = dk.device_id();
        assert_eq!(
            EncKeyStatement::check_update(&pinned.to_value(), &id, &pinned),
            Ok(StatementUpdate::AlreadyPinned)
        );
        assert_eq!(
            EncKeyStatement::verify_update(&pinned.to_value(), &id, &pinned),
            Err(CryptoError::InvalidStatement(
                "not newer than the pinned statement"
            ))
        );
        // The same time for another key, and the same key at an older
        // time: not the pinned statement.
        let other_key = EncKeyStatement::sign(&dk, &[3; 32], t0);
        let older = EncKeyStatement::sign(&dk, &[2; 32], t0.plus_seconds(-1));
        for st in [other_key, older] {
            assert_eq!(
                EncKeyStatement::check_update(&st.to_value(), &id, &pinned),
                not_newer
            );
        }
        // The pinned fields under a signature that does not verify, and
        // another device's statement with the same fields: refused before
        // any comparison.
        let mut forged = pinned.to_value();
        forged["sig"] = Value::String(b64u_encode([7u8; 64]));
        assert_eq!(
            EncKeyStatement::check_update(&forged, &id, &pinned),
            Err(CryptoError::BadSignature)
        );
        let other = DeviceKey::from_seed(&[5; 32]);
        let theirs = EncKeyStatement::sign(&other, &[2; 32], t0);
        assert!(EncKeyStatement::check_update(&theirs.to_value(), &id, &pinned).is_err());
        assert!(
            EncKeyStatement::check_update(&pinned.to_value(), &other.device_id(), &pinned).is_err()
        );
    }

    #[test]
    fn identity_is_one_entry_and_corruption_is_an_error() {
        let store = MemoryKeyStore::default();
        let t0 = t("2026-11-12T14:00:00Z");
        let _ = DeviceIdentity::load_or_create(&store, t0).unwrap();
        let raw: Value =
            serde_json::from_slice(&store.get(IDENTITY_ENTRY).unwrap().unwrap()).unwrap();
        assert_eq!(raw["v"], 1);
        assert!(raw["device_seed"].is_string() && raw["enc_keys"].is_object());

        // The two-entry layout's failure mode (a device key whose encryption
        // keys are missing) cannot happen with one entry; a damaged entry is
        // an error, never a silently regenerated identity.
        let mut broken = raw.clone();
        broken.as_object_mut().unwrap().remove("enc_keys");
        store
            .put(IDENTITY_ENTRY, &serde_json::to_vec(&broken).unwrap())
            .unwrap();
        assert_eq!(
            DeviceIdentity::load_or_create(&store, t0).unwrap_err(),
            CryptoError::Malformed("stored identity")
        );
        // A ring signed by another device is refused too.
        let other = DeviceIdentity::generate(t0).unwrap();
        let mut mixed = raw.clone();
        mixed["enc_keys"] = serde_json::to_value(other.enc_keys.to_stored()).unwrap();
        store
            .put(IDENTITY_ENTRY, &serde_json::to_vec(&mixed).unwrap())
            .unwrap();
        assert_eq!(
            DeviceIdentity::load_or_create(&store, t0).unwrap_err(),
            CryptoError::BadSignature
        );
    }

    #[test]
    fn identity_load_or_create() {
        let store = MemoryKeyStore::default();
        let t0 = t("2026-11-12T14:00:00Z");
        let (a, done) = DeviceIdentity::load_or_create(&store, t0).unwrap();
        assert_eq!(done, Maintenance::default());
        let (b, done) = DeviceIdentity::load_or_create(&store, t0.plus_seconds(5)).unwrap();
        assert_eq!(done, Maintenance::default());
        assert_eq!(a.device.device_id(), b.device.device_id());
        assert_eq!(
            a.enc_keys.current_statement(),
            b.enc_keys.current_statement()
        );
        // 30 days later the key rotates and the rotation is saved
        let later = t0.plus_seconds(ENC_KEY_LIFETIME_SECS);
        let (c, done) = DeviceIdentity::load_or_create(&store, later).unwrap();
        let st = done.rotated.expect("rotated");
        assert_eq!(c.enc_keys.current_statement(), &st);
        let (d, done) = DeviceIdentity::load_or_create(&store, later).unwrap();
        assert!(done.rotated.is_none());
        assert_eq!(d.enc_keys.current_statement(), &st);
        assert_eq!(d.enc_keys.retired().len(), 1);
        assert_eq!(
            *d.enc_keys.retired()[0].secret.to_bytes(),
            *a.enc_keys.current().secret.to_bytes()
        );
    }

    #[test]
    fn startup_with_the_clock_behind_still_loads() {
        // N1: the clock is behind the ring's newest time (here: before the
        // key was even created). Loading succeeds, nothing is rotated,
        // pruned or saved, and the caller is told.
        let store = MemoryKeyStore::default();
        let t0 = t("2026-11-12T14:00:00Z");
        let (a, _) = DeviceIdentity::load_or_create(&store, t0).unwrap();
        let saved = store.get(IDENTITY_ENTRY).unwrap().unwrap();
        // Booted without a real-time clock: 1970.
        let (b, done) =
            DeviceIdentity::load_or_create(&store, Timestamp::from_unix_seconds(0)).unwrap();
        assert_eq!(
            done,
            Maintenance {
                rotated: None,
                clock_behind: true,
                rotation_cleanup: None,
            }
        );
        assert_eq!(b.device.device_id(), a.device.device_id());
        assert_eq!(
            b.enc_keys.current_statement(),
            a.enc_keys.current_statement()
        );
        assert_eq!(store.get(IDENTITY_ENTRY).unwrap().unwrap(), saved);
        // maintain_and_save behaves the same.
        let mut b = b;
        assert!(
            b.maintain_and_save(&store, t0.plus_seconds(-1))
                .unwrap()
                .clock_behind
        );
    }

    #[test]
    fn rotation_during_a_forward_jump_then_normal_time_still_works() {
        // N1: the clock jumped 40 days ahead, so the key rotated "in the
        // future"; then NTP corrected it. The device still loads, the
        // current key is usable, and rotation resumes once time catches up.
        let store = MemoryKeyStore::default();
        let t0 = t("2026-11-12T14:00:00Z");
        let (a, _) = DeviceIdentity::load_or_create(&store, t0).unwrap();
        let jump = t0.plus_seconds(40 * 86_400);
        let (_, done) = DeviceIdentity::load_or_create(&store, jump).unwrap();
        let future = done.rotated.expect("rotated during the jump");
        let back = t0.plus_seconds(60);
        let (b, done) = DeviceIdentity::load_or_create(&store, back).unwrap();
        assert!(done.clock_behind && done.rotated.is_none());
        assert_eq!(b.enc_keys.current_statement(), &future);
        // Both the future key and the retired one still decrypt.
        assert!(b.enc_keys.find(&future.kid, back).is_some());
        let old = &a.enc_keys.current_statement().kid;
        assert!(b.enc_keys.find(old, back).is_some());
        // Once the clock passes the jump, maintenance runs again.
        let (_, done) = DeviceIdentity::load_or_create(&store, jump.plus_seconds(1)).unwrap();
        assert!(!done.clock_behind);
    }

    #[test]
    fn legacy_layout_is_refused_not_replaced() {
        // N3
        for legacy in LEGACY_ENTRIES {
            let store = MemoryKeyStore::default();
            store.put(legacy, &[7; 32]).unwrap();
            assert_eq!(
                DeviceIdentity::load_or_create(&store, t("2026-11-12T14:00:00Z")).unwrap_err(),
                CryptoError::LegacyStore(legacy)
            );
            assert!(store.get(IDENTITY_ENTRY).unwrap().is_none());
        }
    }

    #[test]
    fn maintain_and_save_adopts_another_process_rotation() {
        let store = MemoryKeyStore::default();
        let t0 = t("2026-11-12T14:00:00Z");
        // Two long-running processes load the same identity.
        let (mut app, _) = DeviceIdentity::load_or_create(&store, t0).unwrap();
        let (mut cli, _) = DeviceIdentity::load_or_create(&store, t0).unwrap();
        let later = t0.plus_seconds(ENC_KEY_LIFETIME_SECS);
        let st = app
            .maintain_and_save(&store, later)
            .unwrap()
            .rotated
            .expect("rotated");
        // The second process does not rotate again; it picks up the first's key.
        assert_eq!(
            cli.maintain_and_save(&store, later).unwrap(),
            Maintenance::default()
        );
        assert_eq!(cli.enc_keys.current_statement(), &st);
        // A store holding another identity is refused.
        let mut stranger = DeviceIdentity::generate(t0).unwrap();
        assert_eq!(
            stranger.maintain_and_save(&store, later).unwrap_err(),
            CryptoError::IdentityMismatch
        );
    }

    #[test]
    fn concurrent_load_or_create_agrees_on_one_identity() {
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        let t0 = t("2026-11-12T14:00:00Z");
        let ids: Vec<(DeviceId, KeyId)> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let keys = &keys;
                    s.spawn(move || {
                        let store = FileKeyStore::open(keys).unwrap();
                        let (id, _) = DeviceIdentity::load_or_create(&store, t0).unwrap();
                        (
                            id.device.device_id(),
                            id.enc_keys.current_statement().kid.clone(),
                        )
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(ids.iter().all(|x| x == &ids[0]), "{ids:?}");
    }

    #[test]
    fn a_statement_for_an_unusable_key_is_refused() {
        let dk = DeviceKey::from_seed(&[1; 32]);
        let created = t("2026-11-12T14:00:00Z");
        let pinned = EncKeyStatement::sign(
            &dk,
            &EncryptionSecret::from_bytes([2; 32]).public_key(),
            created,
        );
        for pk in small_order_points() {
            assert!(!enc_pk_usable(&pk), "{pk:?}");
            let st = EncKeyStatement::sign(&dk, &pk, created);
            assert_eq!(
                EncKeyStatement::verify(&st.to_value(), &dk.device_id()),
                Err(CryptoError::InvalidStatement(
                    "enc_pk is not a usable X25519 key"
                )),
                "{pk:?}"
            );
            let newer = EncKeyStatement::sign(&dk, &pk, created.plus_seconds(60));
            assert!(
                EncKeyStatement::verify_update(&newer.to_value(), &dk.device_id(), &pinned)
                    .is_err()
            );
        }
        // Ordinary keys still verify.
        for seed in 3..20u8 {
            assert!(enc_pk_usable(
                &EncryptionSecret::from_bytes([seed; 32]).public_key()
            ));
            let pk = EncryptionSecret::from_bytes([seed; 32]).public_key();
            let st = EncKeyStatement::sign(&dk, &pk, created);
            assert!(EncKeyStatement::verify(&st.to_value(), &dk.device_id()).is_ok());
        }
    }

    #[test]
    fn low_order_point_is_rejected() {
        let es = EncryptionSecret::from_bytes([5; 32]);
        assert_eq!(
            es.diffie_hellman(&[0; 32]).unwrap_err(),
            CryptoError::WeakKey
        );
        let mut one = [0u8; 32];
        one[0] = 1;
        assert_eq!(es.diffie_hellman(&one).unwrap_err(), CryptoError::WeakKey);
    }

    #[test]
    fn context_signatures() {
        let dk = DeviceKey::from_seed(&[1; 32]);
        let sig = dk.sign_with_context("ctx-a", b"m");
        verify_with_context(&dk.device_id(), "ctx-a", b"m", &sig).unwrap();
        assert_eq!(
            verify_with_context(&dk.device_id(), "ctx-b", b"m", &sig),
            Err(CryptoError::BadSignature)
        );
        assert_eq!(
            verify_with_context(&dk.device_id(), "ctx-a", b"m", &sig[..63]),
            Err(CryptoError::Malformed("signature"))
        );
    }

    #[test]
    fn small_order_key_and_r_fail_strict_verification() {
        use ed25519_dalek::Verifier as _;
        // The identity point (small order) as both A and R, with S = 0:
        // [S]B = R + [k]A holds for every message, so a lax verifier accepts.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let a: DeviceId = b64u_encode(identity).parse().unwrap();
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&identity);
        let msg = context_message("ctx", b"m");
        let lax = a
            .verifying_key()
            .unwrap()
            .verify(&msg, &Signature::from_bytes(&sig));
        assert!(lax.is_ok(), "the forgery is valid under lax verification");
        assert_eq!(
            verify_with_context(&a, "ctx", b"m", &sig),
            Err(CryptoError::BadSignature)
        );
        // Small-order R with an honest key.
        let honest = DeviceKey::from_seed(&[1; 32]).device_id();
        assert_eq!(
            verify_with_context(&honest, "ctx", b"m", &sig),
            Err(CryptoError::BadSignature)
        );
    }

    #[test]
    fn key_id_parses() {
        assert!("CoLwIuTiOZA".parse::<KeyId>().is_ok());
        assert!("CoLwIuTiOZ".parse::<KeyId>().is_err());
        assert!("CoLwIuTiOZB".parse::<KeyId>().is_err()); // non-canonical trailing bits
    }
}
