//! The blob test vector (`docs/protocol/examples/blob.vector.json`), which
//! `docs/protocol/validate.py` builds with libsodium: the Rust sealer must
//! produce the same bytes and the opener must accept them; the blob
//! reference example must parse and validate.

use batonly_core::a2a::Part;
use batonly_core::blob::{self, BlobRef, BlobSealer, CHUNK, HEADER_LEN, TAG};
use batonly_core::types::{b64u_decode, b64u_encode};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn vector() -> Value {
    serde_json::from_str(include_str!(
        "../../../docs/protocol/examples/blob.vector.json"
    ))
    .unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    b64u_decode(v.as_str().unwrap()).unwrap()
}

fn seal(key: &[u8; 32], prefix: &[u8; 19], pt: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut s = BlobSealer::with_randomness(key, prefix);
    s.update(pt, &mut out).unwrap();
    s.finish(&mut out).unwrap();
    out
}

#[test]
fn rust_matches_the_libsodium_vector() {
    let v = vector();
    let key: [u8; 32] = bytes(&v["key"]).try_into().unwrap();
    let prefix: [u8; 19] = bytes(&v["nonce_prefix"]).try_into().unwrap();
    for case in v["cases"].as_array().unwrap() {
        let r: BlobRef = serde_json::from_value(case["ref"].clone()).unwrap();
        r.validate(u64::MAX).unwrap();
        let (pt, ct) = if let Some(text) = case.get("plaintext_utf8") {
            let pt = text.as_str().unwrap().as_bytes().to_vec();
            let ct = seal(&key, &prefix, &pt);
            assert_eq!(ct, bytes(&case["ciphertext"]), "{}", case["name"]);
            (pt, ct)
        } else {
            let n = usize::try_from(case["plaintext_length"].as_u64().unwrap()).unwrap();
            let pt: Vec<u8> = (0..n).map(|i| u8::try_from(i % 251).unwrap()).collect();
            let ct = seal(&key, &prefix, &pt);
            assert_eq!(ct.len() as u64, case["ciphertext_length"].as_u64().unwrap());
            assert_eq!(b64u_encode(Sha256::digest(&ct)), case["ciphertext_sha256"]);
            assert_eq!(ct[..HEADER_LEN], bytes(&case["header"])[..]);
            let tags = case["chunk_tags"].as_array().unwrap();
            let first = HEADER_LEN + CHUNK;
            assert_eq!(ct[first..first + TAG], bytes(&tags[0])[..]);
            assert_eq!(ct[ct.len() - TAG..], bytes(&tags[1])[..]);
            (pt, ct)
        };
        assert_eq!(blob::open(&ct, &r, u64::MAX).unwrap(), pt);
    }
}

#[test]
fn reference_example_parses() {
    let part: Part = serde_json::from_str(include_str!(
        "../../../docs/protocol/examples/blob-ref.valid.json"
    ))
    .unwrap();
    let r = BlobRef::from_part(&part).unwrap();
    r.validate(1 << 20).unwrap();
    let v = vector();
    let short = &v["cases"][1];
    assert_eq!(short["name"], "short");
    let ct = bytes(&short["ciphertext"]);
    assert_eq!(
        blob::open(&ct, &r, 1 << 20).unwrap(),
        short["plaintext_utf8"].as_str().unwrap().as_bytes()
    );
}
