//! Secrets that must never reach logs: A's model key and the per-task proxy
//! secret.

use std::fmt;

use batonly_core::types::b64u_encode;

/// The public prefix of readiness-probe secrets.
pub const PROBE_PREFIX: &str = "batonly-probe-";

/// Hex digits after [`PROBE_PREFIX`] in a probe secret
/// ([`Secret::generate_probe`]: 16 random bytes).
pub const PROBE_HEX_LEN: usize = 32;

/// Whether `s` has a generated probe secret's full shape: [`PROBE_PREFIX`]
/// and exactly [`PROBE_HEX_LEN`] lowercase hex digits. A shorter one
/// would be guessable.
#[must_use]
pub fn is_probe_secret(s: &str) -> bool {
    s.strip_prefix(PROBE_PREFIX).is_some_and(|h| {
        h.len() == PROBE_HEX_LEN
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// A secret string. `Debug` prints `Secret([redacted])`; there is no
/// `Display`, so it cannot end up in a format string by accident. Read it
/// with [`Secret::expose`] only where it is sent.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

/// Wiped from memory when dropped (#142: the management key lives in one).
impl Drop for Secret {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.0.zeroize();
    }
}

impl Secret {
    /// Wrap a secret.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// A fresh per-task proxy secret: `btyp_` plus 32 random bytes in
    /// base64url.
    ///
    /// # Panics
    ///
    /// If the operating system's random number generator fails.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).expect("OS random number generator");
        Self(format!("btyp_{}", b64u_encode(bytes)))
    }

    /// A fresh readiness-probe secret: `batonly-probe-` plus 16 random bytes
    /// in lowercase hex (plain text, so a runtime passes it through to the
    /// model unchanged).
    ///
    /// # Panics
    ///
    /// If the operating system's random number generator fails.
    #[must_use]
    pub fn generate_probe() -> Self {
        use std::fmt::Write as _;
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).expect("OS random number generator");
        let mut s = String::from(PROBE_PREFIX);
        for b in bytes {
            let _ = write!(s, "{b:02x}");
        }
        Self(s)
    }

    /// The secret itself.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Compare with `other` in time that depends only on the lengths.
    #[must_use]
    pub fn matches(&self, other: &str) -> bool {
        let (a, b) = (self.0.as_bytes(), other.as_bytes());
        a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

impl From<String> for Secret {
    fn from(value: String) -> Self {
        Self(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts() {
        let s = Secret::new("sk-or-v1-abc");
        assert_eq!(format!("{s:?}"), "Secret([redacted])");
        assert!(!format!("{:?}", Some(&s)).contains("abc"));
    }

    #[test]
    fn generated_secrets_differ_and_match_themselves() {
        let (a, b) = (Secret::generate(), Secret::generate());
        assert_ne!(a, b);
        assert!(a.expose().starts_with("btyp_"));
        assert_eq!(a.expose().len(), 5 + 43);
        assert!(a.matches(a.expose()));
        assert!(!a.matches(b.expose()));
        assert!(!a.matches(""));
    }
}
