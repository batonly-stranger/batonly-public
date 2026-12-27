//! Detached JWS over canonical JSON, the signing scheme Batonly shares for
//! Agent Cards, grants and usage records ([agent-card.md §
//! Signing](../../../docs/protocol/agent-card.md#signing)).
//!
//! Signing input: `protected || "." || base64url(JCS(document without
//! "signatures"))`, signed with Ed25519. The protected header is exactly
//! `{"alg":"EdDSA","typ":"JOSE","kid":<signer device ID>,"bty":<type>}`.

use ed25519_dalek::{Signature, Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::jcs::{self, CanonicalError};
use crate::types::{DeviceId, b64u_decode, b64u_encode};

/// The document types a Batonly JWS covers (`bty`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentType {
    /// An Agent Card (`agent-card`).
    AgentCard,
    /// A grant (`grant`).
    Grant,
    /// A usage record (`usage-record`).
    UsageRecord,
}

impl DocumentType {
    /// The `bty` value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AgentCard => "agent-card",
            Self::Grant => "grant",
            Self::UsageRecord => "usage-record",
        }
    }
}

/// One entry of a document's `signatures` array (same shape as A2A's
/// `AgentCardSignature`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwsSignature {
    /// base64url of the canonical protected header.
    pub protected: String,
    /// base64url of the 64-byte Ed25519 signature.
    pub signature: String,
    /// Unprotected header. Batonly never emits it and verifiers ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<Value>,
}

/// Why a document could not be signed or did not verify.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum JwsError {
    /// The document is not a JSON object.
    #[error("a signed document must be a JSON object")]
    NotAnObject,
    /// The document has no canonical form.
    #[error(transparent)]
    Canonical(#[from] CanonicalError),
    /// `signatures` is missing or not an array of signature objects.
    #[error("malformed signatures member")]
    MalformedSignatures,
    /// The expected signer's key is not a valid Ed25519 point.
    #[error("signer key is not a valid Ed25519 public key")]
    BadKey,
    /// Not exactly one signature with the expected protected header verified.
    #[error("expected exactly one valid {bty} signature by {kid}, found {found}")]
    Unverified {
        /// The expected `bty`.
        bty: &'static str,
        /// The expected signer.
        kid: String,
        /// How many valid signatures with that header were found.
        found: usize,
    },
    /// A signature with the expected header did not verify.
    #[error("a {bty} signature by {kid} does not verify")]
    BadSignature {
        /// The expected `bty`.
        bty: &'static str,
        /// The expected signer.
        kid: String,
    },
}

/// The canonical bytes a signature covers: the document without its
/// `signatures` member.
///
/// # Errors
///
/// [`JwsError::NotAnObject`] or [`JwsError::Canonical`].
pub fn signing_payload(document: &Value) -> Result<Vec<u8>, JwsError> {
    let mut body: Map<String, Value> = document.as_object().ok_or(JwsError::NotAnObject)?.clone();
    body.remove("signatures");
    Ok(jcs::to_vec(&Value::Object(body))?)
}

fn protected_header(kid: &DeviceId, bty: DocumentType) -> Value {
    json!({"alg": "EdDSA", "typ": "JOSE", "kid": kid.as_str(), "bty": bty.as_str()})
}

fn signing_input(protected: &str, payload: &[u8]) -> Vec<u8> {
    format!("{protected}.{}", b64u_encode(payload)).into_bytes()
}

/// Sign `document` (a JSON object) with `key` and return the signature entry.
/// The caller replaces the document's `signatures` with `[entry]`.
///
/// # Errors
///
/// [`JwsError::NotAnObject`] or [`JwsError::Canonical`].
pub fn sign(
    document: &Value,
    key: &SigningKey,
    bty: DocumentType,
) -> Result<JwsSignature, JwsError> {
    let payload = signing_payload(document)?;
    let kid = DeviceId::from_verifying_key(&key.verifying_key());
    let protected = b64u_encode(jcs::to_vec(&protected_header(&kid, bty))?);
    let sig: Signature = key.sign(&signing_input(&protected, &payload));
    Ok(JwsSignature {
        protected,
        signature: b64u_encode(sig.to_bytes()),
        header: None,
    })
}

/// Verify `document` **as received** (the parsed JSON, not a re-serialised
/// typed struct) against signer `kid`.
///
/// Exactly one entry of `signatures` must carry a `protected` segment equal,
/// byte for byte, to `base64url(JCS({"alg":"EdDSA","typ":"JOSE","kid":kid,"bty":bty}))`,
/// and it must verify with strict Ed25519. A header with other parameters, or
/// the same parameters encoded any other way, does not count. Entries with any other
/// header are ignored; an entry with that header whose signature fails makes
/// the whole check fail.
///
/// # Errors
///
/// See [`JwsError`].
pub fn verify(document: &Value, kid: &DeviceId, bty: DocumentType) -> Result<(), JwsError> {
    let obj = document.as_object().ok_or(JwsError::NotAnObject)?;
    let sigs: Vec<JwsSignature> = obj
        .get("signatures")
        .cloned()
        .map(serde_json::from_value)
        .ok_or(JwsError::MalformedSignatures)?
        .map_err(|_| JwsError::MalformedSignatures)?;
    let payload = signing_payload(document)?;
    let key = kid.verifying_key().map_err(|_| JwsError::BadKey)?;
    // The protected segment must be exactly base64url(JCS(expected header)):
    // compared as a string, so no other encoding of the same header (other
    // key order, whitespace, escapes or base64 variant) counts.
    let expected = b64u_encode(jcs::to_vec(&protected_header(kid, bty))?);
    let bad = || JwsError::BadSignature {
        bty: bty.as_str(),
        kid: kid.to_string(),
    };
    let mut found = 0;
    for s in &sigs {
        if s.protected != expected {
            continue;
        }
        let sig_bytes: [u8; 64] = b64u_decode(&s.signature)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(bad)?;
        key.verify_strict(
            &signing_input(&s.protected, &payload),
            &Signature::from_bytes(&sig_bytes),
        )
        .map_err(|_| bad())?;
        found += 1;
    }
    if found == 1 {
        Ok(())
    } else {
        Err(JwsError::Unverified {
            bty: bty.as_str(),
            kid: kid.to_string(),
            found,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn signed(doc: &Value, k: &SigningKey, bty: DocumentType) -> Value {
        let mut d = doc.clone();
        let s = sign(doc, k, bty).unwrap();
        d["signatures"] = serde_json::to_value(vec![s]).unwrap();
        d
    }

    #[test]
    fn sign_then_verify() {
        let k = key(7);
        let kid = DeviceId::from_verifying_key(&k.verifying_key());
        let doc = signed(&json!({"v": 1, "x": "y"}), &k, DocumentType::Grant);
        verify(&doc, &kid, DocumentType::Grant).unwrap();
        // Wrong type, wrong signer
        assert!(verify(&doc, &kid, DocumentType::AgentCard).is_err());
        let other = DeviceId::from_verifying_key(&key(8).verifying_key());
        assert!(verify(&doc, &other, DocumentType::Grant).is_err());
    }

    #[test]
    fn tampered_body_fails() {
        let k = key(7);
        let kid = DeviceId::from_verifying_key(&k.verifying_key());
        let mut doc = signed(&json!({"v": 1, "x": "y"}), &k, DocumentType::Grant);
        doc["x"] = json!("z");
        assert_eq!(
            verify(&doc, &kid, DocumentType::Grant),
            Err(JwsError::BadSignature {
                bty: "grant",
                kid: kid.to_string()
            })
        );
    }

    #[test]
    fn extra_header_parameters_do_not_count() {
        let k = key(7);
        let kid = DeviceId::from_verifying_key(&k.verifying_key());
        let doc = json!({"v": 1});
        let payload = signing_payload(&doc).unwrap();
        let hdr =
            json!({"alg": "EdDSA", "typ": "JOSE", "kid": kid.as_str(), "bty": "grant", "crit": []});
        let protected = b64u_encode(jcs::to_vec(&hdr).unwrap());
        let sig = k.sign(&signing_input(&protected, &payload));
        let mut d = doc.clone();
        d["signatures"] =
            json!([{"protected": protected, "signature": b64u_encode(sig.to_bytes())}]);
        assert!(matches!(
            verify(&d, &kid, DocumentType::Grant),
            Err(JwsError::Unverified { found: 0, .. })
        ));
    }

    #[test]
    fn non_canonical_protected_header_does_not_count() {
        let k = key(7);
        let kid = DeviceId::from_verifying_key(&k.verifying_key());
        let doc = json!({"v": 1});
        let payload = signing_payload(&doc).unwrap();
        // The same four parameters, in another order and with whitespace.
        let text = format!(
            r#"{{"kid": "{}", "alg": "EdDSA", "typ": "JOSE", "bty": "grant"}}"#,
            kid.as_str()
        );
        let protected = b64u_encode(text.as_bytes());
        let sig = k.sign(&signing_input(&protected, &payload));
        let mut d = doc.clone();
        d["signatures"] =
            json!([{"protected": protected, "signature": b64u_encode(sig.to_bytes())}]);
        assert!(matches!(
            verify(&d, &kid, DocumentType::Grant),
            Err(JwsError::Unverified { found: 0, .. })
        ));
    }

    #[test]
    fn two_valid_signatures_fail() {
        let k = key(7);
        let kid = DeviceId::from_verifying_key(&k.verifying_key());
        let doc = json!({"v": 1});
        let s = sign(&doc, &k, DocumentType::Grant).unwrap();
        let mut d = doc.clone();
        d["signatures"] = serde_json::to_value(vec![s.clone(), s]).unwrap();
        assert!(matches!(
            verify(&d, &kid, DocumentType::Grant),
            Err(JwsError::Unverified { found: 2, .. })
        ));
    }

    #[test]
    fn missing_signatures_fail() {
        let kid = DeviceId::from_verifying_key(&key(7).verifying_key());
        assert_eq!(
            verify(&json!({"v": 1}), &kid, DocumentType::Grant),
            Err(JwsError::MalformedSignatures)
        );
        assert!(matches!(
            verify(
                &json!({"v": 1, "signatures": []}),
                &kid,
                DocumentType::Grant
            ),
            Err(JwsError::Unverified { found: 0, .. })
        ));
    }
}
