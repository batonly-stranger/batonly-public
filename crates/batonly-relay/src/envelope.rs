//! What the relay reads of an envelope: the header and the sizes
//! ([envelope.md § Format](../../../docs/protocol/envelope.md#format)).
//!
//! The relay never decrypts. It checks the header's shape (the field set is
//! closed in v1), the sizes, and the sender's signature over the header and
//! the ciphertext string, and treats `ct` as opaque.

use batonly_core::types::{DeviceId, Uuid7, b64u_decode};
use ed25519_dalek::Signature;
use serde_json::{Map, Value};

use batonly_relay_client::frames::ErrorCode;

/// Context string of the envelope signature.
pub const ENVELOPE_CONTEXT: &[u8] = b"batonly-envelope-v1";
/// Maximum canonical header size, bytes.
pub const MAX_HEADER: usize = 1024;
/// Maximum decoded ciphertext, bytes (tag included).
pub const MAX_CT: usize = 262_144;
/// Minimum decoded ciphertext: the 256-byte bucket plus the 16-byte tag.
pub const MIN_CT: usize = 272;
/// Smallest and largest `ttl`, seconds.
pub const TTL_RANGE: std::ops::RangeInclusive<i64> = 60..=2_592_000;
/// The only `alg` in v1.
pub const ALG: &str = "x25519-blake2b-xchacha20poly1305";

/// A JSON value that refuses duplicate object keys.
struct NoDup(Value);

impl<'de> serde::Deserialize<'de> for NoDup {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(NoDupVisitor)
    }
}

struct NoDupVisitor;

impl<'de> serde::de::Visitor<'de> for NoDupVisitor {
    type Value = NoDup;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, v: bool) -> Result<NoDup, E> {
        Ok(NoDup(Value::Bool(v)))
    }
    fn visit_i64<E>(self, v: i64) -> Result<NoDup, E> {
        Ok(NoDup(Value::from(v)))
    }
    fn visit_u64<E>(self, v: u64) -> Result<NoDup, E> {
        Ok(NoDup(Value::from(v)))
    }
    fn visit_f64<E>(self, v: f64) -> Result<NoDup, E> {
        Ok(NoDup(Value::from(v)))
    }
    fn visit_str<E>(self, v: &str) -> Result<NoDup, E> {
        Ok(NoDup(Value::String(v.to_owned())))
    }
    fn visit_string<E>(self, v: String) -> Result<NoDup, E> {
        Ok(NoDup(Value::String(v)))
    }
    fn visit_unit<E>(self) -> Result<NoDup, E> {
        Ok(NoDup(Value::Null))
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<NoDup, A::Error> {
        let mut out = Vec::new();
        while let Some(NoDup(v)) = seq.next_element()? {
            out.push(v);
        }
        Ok(NoDup(Value::Array(out)))
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<NoDup, A::Error> {
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            if out.contains_key(&k) {
                return Err(serde::de::Error::custom("duplicate key"));
            }
            let NoDup(v) = map.next_value()?;
            out.insert(k, v);
        }
        Ok(NoDup(Value::Object(out)))
    }
}

const HEADER_FIELDS: [&str; 10] = [
    "v", "id", "from", "to", "ts", "ttl", "alg", "rkid", "epk", "nonce",
];

/// The header fields the relay routes on, from an envelope that passed
/// [`parse`].
#[derive(Debug, Clone)]
pub struct Header {
    /// `h.id`.
    pub id: Uuid7,
    /// `h.from`.
    pub from: DeviceId,
    /// `h.to`.
    pub to: DeviceId,
    /// `h.ts`, ms.
    pub ts: i64,
    /// `h.ttl`, seconds.
    pub ttl: i64,
}

/// A parsed envelope: its routing header plus what the signature check needs.
#[derive(Debug, Clone)]
pub struct Parsed {
    /// Routing fields.
    pub header: Header,
    /// `h.v`, for the version check (rule 2), which comes after shape.
    pub version: i64,
    header_jcs: Vec<u8>,
    ct: String,
    sig: Signature,
}

/// Why an envelope was refused, with the relay error code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reject {
    /// The code for the `err` frame.
    pub code: ErrorCode,
    /// Human text. Names a field, never a value.
    pub message: String,
}

fn bad(message: &str) -> Reject {
    Reject {
        code: ErrorCode::BadRequest,
        message: message.to_owned(),
    }
}

fn str_field<'a>(h: &'a Map<String, Value>, k: &str) -> Result<&'a str, Reject> {
    h.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| bad(&format!("h.{k} must be a string")))
}

fn int_field(h: &Map<String, Value>, k: &str) -> Result<i64, Reject> {
    h.get(k)
        .and_then(Value::as_i64)
        .ok_or_else(|| bad(&format!("h.{k} must be an integer")))
}

fn b64_len(s: &str, len: usize, what: &str) -> Result<Vec<u8>, Reject> {
    match b64u_decode(s) {
        Ok(b) if b.len() == len => Ok(b),
        _ => Err(bad(&format!("{what} must be base64url of {len} bytes"))),
    }
}

/// Check the shape and sizes of an envelope (relay.md § push, rule 1).
///
/// # Errors
///
/// [`Reject`] with `relay.bad_request` or `relay.too_large`.
pub fn parse(raw: &str) -> Result<Parsed, Reject> {
    // Duplicate keys are refused at every level: a relay and a recipient
    // must never read different values from the same bytes.
    let env = serde_json::from_str::<NoDup>(raw)
        .map_err(|_| bad("env must be a JSON object without duplicate keys"))?
        .0;
    let Value::Object(env) = env else {
        return Err(bad("env must be a JSON object"));
    };
    if env
        .keys()
        .any(|k| !matches!(k.as_str(), "h" | "ct" | "sig"))
    {
        return Err(bad("env has a field other than h, ct and sig"));
    }
    let Some(Value::Object(h)) = env.get("h") else {
        return Err(bad("env.h must be an object"));
    };
    // The header field set is closed in v1. The field name is not echoed.
    if h.keys().any(|k| !HEADER_FIELDS.contains(&k.as_str())) {
        return Err(bad("env.h has a field outside the v1 header"));
    }
    let version = int_field(h, "v")?;
    let id: Uuid7 = str_field(h, "id")?
        .parse()
        .map_err(|_| bad("h.id must be a UUIDv7"))?;
    let from: DeviceId = str_field(h, "from")?
        .parse()
        .map_err(|_| bad("h.from must be a device ID"))?;
    let to: DeviceId = str_field(h, "to")?
        .parse()
        .map_err(|_| bad("h.to must be a device ID"))?;
    let ts = int_field(h, "ts")?;
    if !(1_700_000_000_000..=9_007_199_254_740_991).contains(&ts) {
        return Err(bad("h.ts is out of range"));
    }
    let ttl = int_field(h, "ttl")?;
    if !TTL_RANGE.contains(&ttl) {
        return Err(bad("h.ttl must be 60 to 2592000"));
    }
    if str_field(h, "alg")? != ALG {
        return Err(bad("h.alg is not a v1 algorithm"));
    }
    b64_len(str_field(h, "rkid")?, 8, "h.rkid")?;
    b64_len(str_field(h, "epk")?, 32, "h.epk")?;
    b64_len(str_field(h, "nonce")?, 24, "h.nonce")?;

    let header_jcs = batonly_core::jcs::to_vec(&Value::Object(h.clone()))
        .map_err(|_| bad("env.h has no canonical form"))?;
    if header_jcs.len() > MAX_HEADER {
        return Err(Reject {
            code: ErrorCode::TooLarge,
            message: "header above 1 KiB".to_owned(),
        });
    }

    let Some(Value::String(ct)) = env.get("ct") else {
        return Err(bad("env.ct must be a string"));
    };
    // Size first, so an oversized ciphertext is too_large, not bad_request.
    if ct.len() > MAX_CT.div_ceil(3) * 4 {
        return Err(Reject {
            code: ErrorCode::TooLarge,
            message: "ciphertext above 256 KiB".to_owned(),
        });
    }
    let ct_len = b64u_decode(ct)
        .map_err(|_| bad("env.ct must be base64url"))?
        .len();
    if ct_len > MAX_CT {
        return Err(Reject {
            code: ErrorCode::TooLarge,
            message: "ciphertext above 256 KiB".to_owned(),
        });
    }
    if ct_len < MIN_CT {
        return Err(bad("env.ct is shorter than the smallest padded payload"));
    }
    let Some(Value::String(sig)) = env.get("sig") else {
        return Err(bad("env.sig must be a string"));
    };
    let Ok(sig) = <[u8; 64]>::try_from(b64_len(sig, 64, "env.sig")?) else {
        return Err(bad("env.sig must be base64url of 64 bytes"));
    };
    let sig = Signature::from_bytes(&sig);
    Ok(Parsed {
        header: Header {
            id,
            from,
            to,
            ts,
            ttl,
        },
        version,
        header_jcs,
        ct: ct.clone(),
        sig,
    })
}

impl Parsed {
    /// Strict Ed25519 verification of the envelope signature against `h.from`
    /// ([envelope.md § Signing](../../../docs/protocol/envelope.md#signing)).
    #[must_use]
    pub fn signature_verifies(&self) -> bool {
        let Ok(key) = self.header.from.verifying_key() else {
            return false;
        };
        key.verify_strict(&signing_input(&self.header_jcs, &self.ct), &self.sig)
            .is_ok()
    }
}

/// `"batonly-envelope-v1" 0x0A JCS(h) 0x0A ASCII(ct)`.
#[must_use]
pub fn signing_input(header_jcs: &[u8], ct: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(ENVELOPE_CONTEXT.len() + header_jcs.len() + ct.len() + 2);
    m.extend_from_slice(ENVELOPE_CONTEXT);
    m.push(b'\n');
    m.extend_from_slice(header_jcs);
    m.push(b'\n');
    m.extend_from_slice(ct.as_bytes());
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = include_str!("../../../docs/protocol/examples/envelope.valid.json");

    #[test]
    fn spec_example_parses_and_verifies() {
        let p = parse(VALID).unwrap();
        assert_eq!(p.version, 1);
        assert_eq!(p.header.ttl, 604_800);
        assert!(p.signature_verifies());
    }

    #[test]
    fn mutated_ciphertext_fails_signature() {
        let mut v: Value = serde_json::from_str(VALID).unwrap();
        let ct = v["ct"].as_str().unwrap();
        let flipped = if ct.starts_with('A') { "B" } else { "A" };
        v["ct"] = Value::String(format!("{flipped}{}", &ct[1..]));
        let p = parse(&v.to_string()).unwrap();
        assert!(!p.signature_verifies());
    }

    #[test]
    fn extra_header_field_is_rejected() {
        let mut v: Value = serde_json::from_str(VALID).unwrap();
        v["h"]["task_id"] = Value::String("tsk_1".into());
        let e = parse(&v.to_string()).unwrap_err();
        assert_eq!(e.code, ErrorCode::BadRequest);
    }

    #[test]
    fn spec_invalid_example_is_rejected() {
        let invalid = include_str!("../../../docs/protocol/examples/envelope.invalid.json");
        assert_eq!(parse(invalid).unwrap_err().code, ErrorCode::BadRequest);
    }

    #[test]
    fn duplicate_and_extra_top_level_keys_are_rejected() {
        // Review L4.
        let v: Value = serde_json::from_str(VALID).unwrap();
        let mut extra = v.clone();
        extra["note"] = Value::String("x".into());
        assert_eq!(
            parse(&extra.to_string()).unwrap_err().code,
            ErrorCode::BadRequest
        );
        let text = v.to_string();
        let dup_top = text.replacen('{', "{\"sig\":\"x\",", 1);
        assert_eq!(parse(&dup_top).unwrap_err().code, ErrorCode::BadRequest);
        let ttl = format!("\"ttl\":{}", v["h"]["ttl"]);
        let dup_h = text.replacen(&ttl, &format!("{ttl},{ttl}"), 1);
        assert_ne!(dup_h, text);
        assert_eq!(parse(&dup_h).unwrap_err().code, ErrorCode::BadRequest);
        parse(&text).unwrap();
    }

    #[test]
    fn hostile_timestamps_are_rejected() {
        for ts in [i64::MIN, i64::MAX, -1, 0] {
            let mut v: Value = serde_json::from_str(VALID).unwrap();
            v["h"]["ts"] = Value::from(ts);
            assert_eq!(
                parse(&v.to_string()).unwrap_err().code,
                ErrorCode::BadRequest
            );
        }
    }

    #[test]
    fn oversized_ciphertext_is_too_large() {
        let mut v: Value = serde_json::from_str(VALID).unwrap();
        v["ct"] = Value::String("A".repeat(MAX_CT / 3 * 4 + 8));
        assert_eq!(parse(&v.to_string()).unwrap_err().code, ErrorCode::TooLarge);
    }
}
