//! JSON parsing that rejects duplicate object members at every depth.
//! `serde_json::Value` keeps the last of duplicate keys silently, so two
//! parsers could disagree about what a signed or decrypted object says.

use std::fmt;

use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

/// Why strict parsing failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Error {
    /// An object has the same member twice.
    Duplicate,
    /// Not JSON (or trailing data).
    Syntax,
}

const DUPLICATE: &str = "duplicate member";

/// Parse `bytes`, rejecting duplicate members anywhere.
pub(crate) fn from_slice(bytes: &[u8]) -> Result<Value, Error> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let classify = |e: serde_json::Error| {
        // Our own error is the only custom message the visitor emits.
        if e.is_data() && e.to_string().starts_with(DUPLICATE) {
            Error::Duplicate
        } else {
            Error::Syntax
        }
    };
    let v = Strict::deserialize(&mut de).map_err(classify)?;
    de.end().map_err(classify)?;
    Ok(v.0)
}

struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor).map(Strict)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }

    fn visit_bool<E>(self, b: bool) -> Result<Value, E> {
        Ok(Value::Bool(b))
    }

    fn visit_i64<E>(self, n: i64) -> Result<Value, E> {
        Ok(Value::Number(n.into()))
    }

    fn visit_u64<E>(self, n: u64) -> Result<Value, E> {
        Ok(Value::Number(n.into()))
    }

    fn visit_f64<E: de::Error>(self, n: f64) -> Result<Value, E> {
        Number::from_f64(n)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite number"))
    }

    fn visit_str<E>(self, s: &str) -> Result<Value, E> {
        Ok(Value::String(s.to_owned()))
    }

    fn visit_string<E>(self, s: String) -> Result<Value, E> {
        Ok(Value::String(s))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(Strict(v)) = seq.next_element()? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            if out.contains_key(&k) {
                return Err(de::Error::custom(DUPLICATE));
            }
            let Strict(v) = map.next_value()?;
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicates_at_any_depth() {
        assert!(from_slice(br#"{"a":1,"b":[{"c":{"d":1}}]}"#).is_ok());
        assert_eq!(from_slice(br#"{"a":1,"a":1}"#), Err(Error::Duplicate));
        assert_eq!(
            from_slice(br#"{"b":[{"c":{"d":1,"d":2}}]}"#),
            Err(Error::Duplicate)
        );
        // Escapes are decoded before comparing.
        assert_eq!(from_slice(br#"{"a":1,"a":2}"#), Err(Error::Duplicate));
        assert_eq!(from_slice(b"{"), Err(Error::Syntax));
        assert_eq!(from_slice(b"{} x"), Err(Error::Syntax));
        // A string value that merely says "duplicate member" is fine.
        assert!(from_slice(br#"{"x":"duplicate member"}"#).is_ok());
    }
}
