//! Canonical JSON for signed Batonly documents: RFC 8785 (JCS) restricted to
//! what Batonly documents may contain ([README.md §
//! Conventions](../../../docs/protocol/README.md#conventions)).
//!
//! Batonly documents have no floats and only ASCII object keys, so JCS is
//! "keys sorted by code point, no whitespace, strings escaped minimally".
//! This module enforces those restrictions instead of implementing JCS's
//! number formatting and UTF-16 key ordering: a float, a non-ASCII key or an
//! integer outside ±(2^53 − 1) is an error.

use serde_json::Value;

/// Largest integer magnitude allowed in a signed document (2^53 − 1).
pub const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Why a value has no canonical form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CanonicalError {
    /// A JSON float (including `2.0`): signed documents use integers and
    /// decimal strings only.
    #[error("floats are not allowed in signed documents (at {0})")]
    Float(String),
    /// An integer outside ±(2^53 − 1).
    #[error("integer out of the safe range (at {0})")]
    IntegerRange(String),
    /// An object key that is not ASCII.
    #[error("object keys must be ASCII (at {0})")]
    NonAsciiKey(String),
}

/// Canonical bytes of `value`.
///
/// # Errors
///
/// Returns [`CanonicalError`] when `value` contains a float, an integer
/// outside the safe range or a non-ASCII key. The error names the JSON
/// Pointer of the offending value.
pub fn to_vec(value: &Value) -> Result<Vec<u8>, CanonicalError> {
    let mut out = Vec::new();
    write(value, &mut out, &mut String::new())?;
    Ok(out)
}

/// Canonical form of `value` as a string.
///
/// # Errors
///
/// As [`to_vec`].
///
/// # Panics
///
/// Never: canonical JSON is UTF-8.
pub fn to_string(value: &Value) -> Result<String, CanonicalError> {
    Ok(String::from_utf8(to_vec(value)?).expect("canonical JSON is UTF-8"))
}

/// Check that every integer in `value` is within ±(2^53 − 1), without
/// canonicalising it. Use it on peer JSON (a task sidecar, say) before typed
/// parsing, so that a value that cannot be signed, hashed or audited is
/// refused as bad params at the edge. Floats are not checked here.
///
/// # Errors
///
/// [`CanonicalError::IntegerRange`] with the JSON Pointer of the first
/// offending integer.
pub fn check_integers(value: &Value) -> Result<(), CanonicalError> {
    fn walk(value: &Value, path: &mut String) -> Result<(), CanonicalError> {
        match value {
            Value::Number(n) => {
                let safe = n.as_u64().map_or_else(
                    || {
                        n.as_i64()
                            .is_none_or(|i| i.unsigned_abs() <= MAX_SAFE_INTEGER)
                    },
                    |u| u <= MAX_SAFE_INTEGER,
                );
                if !safe {
                    return Err(CanonicalError::IntegerRange(path.clone()));
                }
            }
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    let len = path.len();
                    path.push('/');
                    path.push_str(&i.to_string());
                    walk(item, path)?;
                    path.truncate(len);
                }
            }
            Value::Object(map) => {
                for (k, v) in map {
                    let len = path.len();
                    path.push('/');
                    path.push_str(k);
                    walk(v, path)?;
                    path.truncate(len);
                }
            }
            Value::Null | Value::Bool(_) | Value::String(_) => {}
        }
        Ok(())
    }
    walk(value, &mut String::new())
}

fn write(value: &Value, out: &mut Vec<u8>, path: &mut String) -> Result<(), CanonicalError> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                if u > MAX_SAFE_INTEGER {
                    return Err(CanonicalError::IntegerRange(path.clone()));
                }
                out.extend_from_slice(u.to_string().as_bytes());
            } else if let Some(i) = n.as_i64() {
                if i.unsigned_abs() > MAX_SAFE_INTEGER {
                    return Err(CanonicalError::IntegerRange(path.clone()));
                }
                out.extend_from_slice(i.to_string().as_bytes());
            } else {
                return Err(CanonicalError::Float(path.clone()));
            }
        }
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                let len = path.len();
                path.push('/');
                path.push_str(&i.to_string());
                write(item, out, path)?;
                path.truncate(len);
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            if let Some(k) = keys.iter().find(|k| !k.is_ascii()) {
                return Err(CanonicalError::NonAsciiKey(format!("{path}/{k}")));
            }
            // ASCII keys: byte order is code point order and UTF-16 order.
            keys.sort_unstable();
            out.push(b'{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_string(k, out);
                out.push(b':');
                let len = path.len();
                path.push('/');
                path.push_str(k);
                write(&map[k], out, path)?;
                path.truncate(len);
            }
            out.push(b'}');
        }
    }
    Ok(())
}

/// RFC 8785 §3.2.2.2: escape `"`, `\` and control characters only, using the
/// short forms where JSON has them and lowercase `\u00xx` otherwise.
fn write_string(s: &str, out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{08}' => out.extend_from_slice(b"\\b"),
            '\u{0C}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                let b = c as u8;
                out.extend_from_slice(b"\\u00");
                out.push(HEX[usize::from(b >> 4)]);
                out.push(HEX[usize::from(b & 0xF)]);
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_keys_and_drops_whitespace() {
        let v = json!({"b": [1, {"z": null, "a": true}], "a": "x", "A": -3});
        assert_eq!(
            to_string(&v).unwrap(),
            r#"{"A":-3,"a":"x","b":[1,{"a":true,"z":null}]}"#
        );
    }

    #[test]
    fn escapes_minimally() {
        let v = json!("a\"b\\c\u{08}\u{0C}\n\r\t\u{01}\u{1f}/é€😀\u{7f}");
        assert_eq!(
            to_string(&v).unwrap(),
            "\"a\\\"b\\\\c\\b\\f\\n\\r\\t\\u0001\\u001f/é€😀\u{7f}\""
        );
    }

    #[test]
    fn check_integers_bounds_peer_json() {
        let ok: Value = serde_json::from_str(
            r#"{"task": {"grant_revision": 3, "x": [-9007199254740991, 1.5]}}"#,
        )
        .unwrap();
        assert_eq!(check_integers(&ok), Ok(()));
        let big: Value =
            serde_json::from_str(r#"{"task": {"grant_revision": 1152921504606846976}}"#).unwrap();
        assert_eq!(
            check_integers(&big),
            Err(CanonicalError::IntegerRange("/task/grant_revision".into()))
        );
        let neg: Value = serde_json::from_str("[0, -9007199254740992]").unwrap();
        assert_eq!(
            check_integers(&neg),
            Err(CanonicalError::IntegerRange("/1".into()))
        );
    }

    #[test]
    fn negative_zero_is_not_an_integer() {
        // serde_json reads `-0` as the float -0.0, so it has no canonical form.
        let v: Value = serde_json::from_str("-0").unwrap();
        assert!(matches!(to_vec(&v), Err(CanonicalError::Float(_))));
    }

    #[test]
    fn rejects_floats_big_ints_and_non_ascii_keys() {
        let v: Value = serde_json::from_str(r#"{"caps": {"spend_usd": 2.0}}"#).unwrap();
        assert_eq!(
            to_vec(&v),
            Err(CanonicalError::Float("/caps/spend_usd".into()))
        );
        assert!(matches!(
            to_vec(&json!(9_007_199_254_740_992_u64)),
            Err(CanonicalError::IntegerRange(_))
        ));
        assert!(to_vec(&json!(-9_007_199_254_740_991_i64)).is_ok());
        assert!(matches!(
            to_vec(&json!(-9_007_199_254_740_992_i64)),
            Err(CanonicalError::IntegerRange(_))
        ));
        assert!(matches!(
            to_vec(&json!({"é": 1})),
            Err(CanonicalError::NonAsciiKey(_))
        ));
    }
}
