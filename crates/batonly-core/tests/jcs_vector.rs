//! The cross-implementation canonical JSON vector
//! (`docs/protocol/examples/jcs.vector.json`), which validate.py checks too.

use std::path::PathBuf;

use batonly_core::jcs;
use batonly_core::types::b64u_decode;
use serde_json::Value;

fn vector() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/protocol/examples/jcs.vector.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn cases<'a>(v: &'a Value, key: &str) -> &'a Vec<Value> {
    v[key].as_array().unwrap()
}

/// Review of #85, L1: control characters, non-ASCII text, astral characters
/// and the integer limits canonicalise to the same bytes as validate.py.
#[test]
fn canonical_cases_match() {
    let v = vector();
    for case in cases(&v, "canonical") {
        let input = case["input"].as_str().unwrap();
        let value: Value = serde_json::from_str(input).unwrap();
        assert_eq!(
            jcs::to_string(&value).unwrap(),
            case["jcs"].as_str().unwrap(),
            "{input}"
        );
    }
}

/// Review of #85, L1: `-0`, floats, integers beyond 2^53 − 1, non-ASCII keys
/// and lone surrogates are rejected, as validate.py rejects them.
#[test]
fn rejected_cases_are_rejected() {
    let v = vector();
    for case in cases(&v, "rejected") {
        let input = case["input"].as_str().unwrap();
        let accepted =
            serde_json::from_str::<Value>(input).is_ok_and(|value| jcs::to_vec(&value).is_ok());
        assert!(!accepted, "{input} should be rejected: {}", case["why"]);
    }
}

#[test]
fn non_canonical_base64url_is_rejected() {
    let v = vector();
    for s in cases(&v, "base64url_rejected") {
        let s = s.as_str().unwrap();
        assert!(b64u_decode(s).is_err(), "{s:?}");
    }
}
