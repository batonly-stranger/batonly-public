//! The 6-word safety code ([pairing.md § Safety
//! code](../../../../docs/protocol/pairing.md#safety-code)).

use std::fmt;
use std::sync::OnceLock;

use blake2::{Blake2b512, Digest as _};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::crypto::{self, CryptoError, blake2b256};
use crate::types::{b64u_decode, b64u_encode};

/// Hash label of the safety code (followed by `0x00`): `h =
/// BLAKE2b-512("batonly-sas-v2" 0x00 JCS(transcript) nonce_I nonce_J)`.
pub const SAFETY_CONTEXT: &[u8] = b"batonly-sas-v2";

/// Hash label of the commitment (followed by `0x00`): `commit =
/// BLAKE2b-256("batonly-sas-commit-v2" 0x00 nonce_J JCS(transcript))`.
pub const COMMIT_CONTEXT: &[u8] = b"batonly-sas-commit-v2";

/// The BIP-39 English wordlist (`bitcoin/bips`, `bip-0039/english.txt`, MIT
/// licensed), byte for byte. `validate.py` checks the same file.
const WORDLIST_TXT: &str = include_str!("../../../../docs/protocol/wordlists/bip39-english.txt");

/// SHA-256 of the embedded wordlist file, as published with BIP-39.
pub const WORDLIST_SHA256: &str =
    "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";

/// The 2,048 BIP-39 English words, in order.
///
/// # Panics
///
/// Never in a tested build: a test checks the embedded file's hash and
/// that it has 2,048 lines.
#[must_use]
pub fn wordlist() -> &'static [&'static str; 2048] {
    static WORDS: OnceLock<[&'static str; 2048]> = OnceLock::new();
    WORDS.get_or_init(|| {
        let words: Vec<&'static str> = WORDLIST_TXT.lines().collect();
        words.try_into().expect("embedded wordlist has 2048 words")
    })
}

/// Strict base64url of exactly 32 bytes: 43 characters, canonical.
fn parse32(s: &str) -> Option<Zeroizing<[u8; 32]>> {
    if s.len() != 43 {
        return None;
    }
    let b = Zeroizing::new(b64u_decode(s).ok()?);
    let arr: [u8; 32] = b.as_slice().try_into().ok()?;
    Some(Zeroizing::new(arr))
}

/// A handshake nonce (`nonce_I`, `nonce_J`, `nonce_R`, `nonce_P`): 32
/// bytes from the OS CSPRNG, fresh for each attempt, never reused. Zeroised
/// on drop; `Debug` does not print it.
#[derive(Clone, PartialEq, Eq)]
pub struct Nonce(Zeroizing<[u8; 32]>);

impl Nonce {
    /// A fresh nonce.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Rng`].
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self(crypto::random_bytes::<32>()?))
    }

    /// A nonce from known bytes (test vectors).
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Parse the wire form: canonical base64url of exactly 32 bytes (43
    /// characters). Anything else is malformed.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        parse32(s).map(Self)
    }

    /// The raw bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The wire form.
    #[must_use]
    pub fn to_b64u(&self) -> String {
        b64u_encode(self.0.as_slice())
    }
}

impl fmt::Debug for Nonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Nonce(..)")
    }
}

/// The committing side's commitment to its nonce:
/// `BLAKE2b-256("batonly-sas-commit-v2" 0x00 nonce JCS(transcript))`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Commitment([u8; 32]);

impl Commitment {
    /// The commitment to `nonce` over `transcript_jcs`.
    #[must_use]
    pub fn compute(nonce: &Nonce, transcript_jcs: &[u8]) -> Self {
        Self(blake2b256(&[
            COMMIT_CONTEXT,
            &[0],
            nonce.as_bytes(),
            transcript_jcs,
        ]))
    }

    /// Parse the wire form (canonical base64url of 32 bytes).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        parse32(s).map(|b| Self(*b))
    }

    /// The wire form.
    #[must_use]
    pub fn to_b64u(&self) -> String {
        b64u_encode(self.0)
    }

    /// The raw bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Whether `nonce` opens this commitment over `transcript_jcs`,
    /// compared in constant time.
    #[must_use]
    pub fn opens(&self, nonce: &Nonce, transcript_jcs: &[u8]) -> bool {
        let expected = Self::compute(nonce, transcript_jcs);
        bool::from(expected.0.ct_eq(&self.0))
    }
}

impl fmt::Debug for Commitment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Commitment({})", self.to_b64u())
    }
}

/// A safety code: six 11-bit indices into the BIP-39 English wordlist.
///
/// Made with [`SafetyCode::compute`] from both nonces of one attempt, so it
/// is new for every pairing and every re-verification; it cannot be
/// recomputed later from the keys. Stored (as the six indices) only to
/// show the words last compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "Vec<u16>", into = "Vec<u16>")]
pub struct SafetyCode([u16; 6]);

/// The code input `h = BLAKE2b-512("batonly-sas-v2" 0x00 JCS(transcript)
/// first second)`.
#[must_use]
pub fn code_hash(transcript_jcs: &[u8], first: &Nonce, second: &Nonce) -> [u8; 64] {
    let mut hasher = Blake2b512::new();
    hasher.update(SAFETY_CONTEXT);
    hasher.update([0u8]);
    hasher.update(transcript_jcs);
    hasher.update(first.as_bytes());
    hasher.update(second.as_bytes());
    hasher.finalize().into()
}

impl SafetyCode {
    /// The code of one attempt: `h` over the transcript, then the nonce of
    /// the side that did not commit (`nonce_I`, `nonce_P`), then the
    /// committing side's (`nonce_J`, `nonce_R`); the first 66 bits of `h`,
    /// big-endian, as six 11-bit indices.
    #[must_use]
    pub fn compute(transcript_jcs: &[u8], first: &Nonce, second: &Nonce) -> Self {
        Self::from_hash(&code_hash(transcript_jcs, first, second))
    }

    /// The six indices from the first 66 bits of `h`.
    #[must_use]
    pub fn from_hash(h: &[u8; 64]) -> Self {
        let mut first = [0u8; 16];
        first[7..].copy_from_slice(&h[..9]);
        let bits = u128::from_be_bytes(first) >> (72 - 66);
        let mut out = [0u16; 6];
        for (i, slot) in out.iter_mut().enumerate() {
            let shift = 11 * (5 - i);
            // Masked to 11 bits, so the cast cannot truncate.
            #[allow(clippy::cast_possible_truncation)]
            {
                *slot = ((bits >> shift) & 0x7FF) as u16;
            }
        }
        Self(out)
    }

    /// The six indices.
    #[must_use]
    pub fn indices(&self) -> [u16; 6] {
        self.0
    }

    /// The six words.
    #[must_use]
    pub fn words(&self) -> [&'static str; 6] {
        let list = wordlist();
        self.0.map(|i| list[usize::from(i)])
    }
}

/// The words, separated by single spaces.
impl fmt::Display for SafetyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.words().join(" "))
    }
}

impl TryFrom<Vec<u16>> for SafetyCode {
    type Error = &'static str;
    fn try_from(v: Vec<u16>) -> Result<Self, &'static str> {
        let arr: [u16; 6] = v.try_into().map_err(|_| "a safety code has six words")?;
        if arr.iter().any(|i| *i >= 2048) {
            return Err("safety code index out of range");
        }
        Ok(Self(arr))
    }
}

impl From<SafetyCode> for Vec<u16> {
    fn from(c: SafetyCode) -> Self {
        c.0.to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wordlist_shape() {
        let w = wordlist();
        assert_eq!(w[0], "abandon");
        assert_eq!(w[2047], "zoo");
        assert!(w.windows(2).all(|p| p[0] < p[1]), "sorted and unique");
        assert!(WORDLIST_TXT.ends_with("zoo\n") && !WORDLIST_TXT.contains('\r'));
    }

    #[test]
    fn code_depends_on_every_input_and_serialises() {
        let (n1, n2) = (Nonce::from_bytes([1; 32]), Nonce::from_bytes([2; 32]));
        let c = SafetyCode::compute(b"{}", &n1, &n2);
        assert_ne!(c, SafetyCode::compute(b"{}", &n2, &n1), "order matters");
        assert_ne!(c, SafetyCode::compute(b"{ }", &n1, &n2));
        assert_ne!(
            c,
            SafetyCode::compute(b"{}", &n1, &Nonce::from_bytes([3; 32]))
        );
        let j = serde_json::to_string(&c).unwrap();
        assert_eq!(serde_json::from_str::<SafetyCode>(&j).unwrap(), c);
        assert!(serde_json::from_str::<SafetyCode>("[1,2,3,4,5,2048]").is_err());
        assert!(serde_json::from_str::<SafetyCode>("[1,2,3]").is_err());
        assert_eq!(c.to_string().split(' ').count(), 6);
    }

    #[test]
    fn commitments_open_only_with_their_nonce_and_transcript() {
        let n = Nonce::from_bytes([5; 32]);
        let c = Commitment::compute(&n, b"t");
        assert!(c.opens(&n, b"t"));
        assert!(!c.opens(&Nonce::from_bytes([6; 32]), b"t"));
        assert!(!c.opens(&n, b"u"));
        assert_eq!(Commitment::parse(&c.to_b64u()), Some(c));
        assert_eq!(Commitment::parse(&format!("{}=", c.to_b64u())), None);
        assert_eq!(Commitment::parse(&c.to_b64u()[..42]), None);
    }

    #[test]
    fn nonces_parse_strictly() {
        let n = Nonce::from_bytes([7; 32]);
        assert_eq!(Nonce::parse(&n.to_b64u()), Some(n.clone()));
        assert_eq!(Nonce::parse(&b64u_encode([7u8; 31])), None);
        assert_eq!(Nonce::parse(&b64u_encode([7u8; 33])), None);
        assert_eq!(
            Nonce::parse("not base64 at all, but 43 characters long.."),
            None
        );
        assert!(!format!("{n:?}").contains(&n.to_b64u()));
        assert_ne!(Nonce::generate().unwrap(), Nonce::generate().unwrap());
    }
}
