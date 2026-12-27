//! Reproduce `docs/protocol/examples/envelope.vector.json` byte for byte:
//! seal with the vector's fixed inputs, compare every intermediate and the
//! envelope, then open it.

use std::path::PathBuf;

use batonly_core::crypto::{DeviceKey, EncKeyRing, EncryptionSecret, blake2b256};
use batonly_core::envelope::{
    self, OpenContext, ReceiverState, SealParams, open, pad, seal_with_randomness,
};
use batonly_core::types::{DeviceId, Timestamp, b64u_decode, b64u_encode};
use serde_json::Value;

fn examples() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/protocol/examples")
}

fn text(name: &str) -> String {
    std::fs::read_to_string(examples().join(name)).unwrap()
}

fn fixed<const N: usize>(v: &Value) -> [u8; N] {
    b64u_decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

/// Drop whitespace outside strings. The vector file is `json.dumps(indent=2,
/// ensure_ascii=False)`, so this gives exactly the compact
/// `json.dumps(separators=(",", ":"), ensure_ascii=False)` bytes validate.py
/// sealed, with the original member order.
fn compact(s: &str) -> String {
    let (mut out, mut in_str, mut esc) = (String::new(), false, false);
    for c in s.chars() {
        if in_str {
            out.push(c);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
        } else if !c.is_whitespace() {
            out.push(c);
            in_str = c == '"';
        }
    }
    out
}

/// The payload member's compact JSON text, as validate.py serialised it.
fn payload_bytes(file: &str) -> Vec<u8> {
    let c = compact(file);
    let start = c.find("\"payload\":").unwrap() + "\"payload\":".len();
    let end = c.find(",\"jcs_header\":").unwrap();
    c.as_bytes()[start..end].to_vec()
}

/// validate.py's `seed(label)`.
fn seed(label: &str) -> [u8; 32] {
    blake2b256(&[b"batonly test vector: ", label.as_bytes()])
}

#[test]
fn vector_seals_byte_for_byte_and_opens() {
    let file = text("envelope.vector.json");
    let v: Value = serde_json::from_str(&file).unwrap();
    let want = &v["envelope"];

    let sender = DeviceKey::from_seed(&fixed(&v["sender"]["ed25519_seed"]));
    assert_eq!(sender.device_id().as_str(), v["sender"]["device_id"]);
    let to: DeviceId = v["recipient"]["device_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let rsk = EncryptionSecret::from_bytes(fixed(&v["recipient"]["x25519_sk"]));
    let rpk: [u8; 32] = fixed(&v["recipient"]["enc_pk"]);
    assert_eq!(rsk.public_key(), rpk);
    assert_eq!(rsk.kid().as_str(), v["recipient"]["kid"]);

    let esk: [u8; 32] = fixed(&v["ephemeral_x25519_sk"]);
    let nonce: [u8; 24] = fixed(&v["nonce"]);
    let plaintext = payload_bytes(&file);
    // The bytes parse back to the vector's payload.
    assert_eq!(
        serde_json::from_slice::<Value>(&plaintext).unwrap(),
        v["payload"]
    );

    let params = SealParams {
        sender: &sender,
        to: &to,
        recipient_enc_pk: &rpk,
        id: want["h"]["id"].as_str().unwrap().parse().unwrap(),
        ts: want["h"]["ts"].as_u64().unwrap(),
        ttl: want["h"]["ttl"].as_u64().unwrap(),
    };
    let env = seal_with_randomness(&params, &plaintext, &esk, &nonce).unwrap();

    // Intermediates
    let e = EncryptionSecret::from_bytes(esk);
    let ss = e.diffie_hellman(&rpk).unwrap();
    assert_eq!(b64u_encode(*ss), v["shared_secret"]);
    assert_eq!(
        b64u_encode(*rsk.diffie_hellman(&e.public_key()).unwrap()),
        v["shared_secret"]
    );
    let k = blake2b256(&[
        b"batonly-envelope-v1",
        &[0],
        ss.as_slice(),
        &e.public_key(),
        &rpk,
    ]);
    assert_eq!(b64u_encode(k), v["key"]);
    assert_eq!(
        pad(&plaintext).unwrap().len() as u64,
        v["padded_len"].as_u64().unwrap()
    );
    assert_eq!(
        String::from_utf8(env.h.canonical()).unwrap(),
        v["jcs_header"].as_str().unwrap()
    );

    // The envelope, field by field and as a whole
    assert_eq!(env.ct, want["ct"].as_str().unwrap());
    assert_eq!(env.sig, want["sig"].as_str().unwrap());
    assert_eq!(&env.to_value(), want);
    // envelope.valid.json is the same envelope
    let valid: Value = serde_json::from_str(&text("envelope.valid.json")).unwrap();
    assert_eq!(&valid, want);

    // Open it as A, from the file's bytes.
    let a = DeviceKey::from_seed(&seed("device A"));
    assert_eq!(a.device_id(), to);
    let ts = Timestamp::from_unix_millis(i64::try_from(params.ts).unwrap());
    let ring = EncKeyRing::with_current(&a, rsk, ts.plus_seconds(-60));
    let state = ReceiverState::default();
    let from = sender.device_id();
    let is_paired = move |d: &DeviceId| *d == from;
    let cx = OpenContext {
        me: &to,
        keys: &ring,
        is_paired: &is_paired,
        provisional: &batonly_core::envelope::no_provisional,
        state: &state,
        now: ts,
    };
    let opened = open(text("envelope.valid.json").as_bytes(), &cx).unwrap();
    assert_eq!(serde_json::to_value(&opened.payload).unwrap(), v["payload"]);
    assert_eq!(opened.payload.seq, 42);
    assert_eq!(opened.header.ts, params.ts);
    assert_eq!(envelope::ALG, want["h"]["alg"]);
}

/// The split seal (#1431): sealing without the device key, then attaching a
/// signature made elsewhere, gives the vector's envelope byte for byte, and
/// a signature that is not the sender's is refused before anything is sent.
#[test]
fn vector_seals_unsigned_then_attaches_the_signature() {
    use batonly_core::crypto::context_message;
    use batonly_core::envelope::{SealError, UnsignedSealParams, seal_unsigned_with_randomness};
    use ed25519_dalek::Signer as _;

    let file = text("envelope.vector.json");
    let v: Value = serde_json::from_str(&file).unwrap();
    let want = &v["envelope"];
    let sender = DeviceKey::from_seed(&fixed(&v["sender"]["ed25519_seed"]));
    let from = sender.device_id();
    let to: DeviceId = v["recipient"]["device_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let rpk: [u8; 32] = fixed(&v["recipient"]["enc_pk"]);
    let params = UnsignedSealParams {
        from: &from,
        to: &to,
        recipient_enc_pk: &rpk,
        id: want["h"]["id"].as_str().unwrap().parse().unwrap(),
        ts: want["h"]["ts"].as_u64().unwrap(),
        ttl: want["h"]["ttl"].as_u64().unwrap(),
    };
    let plaintext = payload_bytes(&file);
    let esk: [u8; 32] = fixed(&v["ephemeral_x25519_sk"]);
    let nonce: [u8; 24] = fixed(&v["nonce"]);
    let unsigned = seal_unsigned_with_randomness(&params, &plaintext, &esk, &nonce).unwrap();
    assert_eq!(
        String::from_utf8(unsigned.header().canonical()).unwrap(),
        v["jcs_header"].as_str().unwrap()
    );
    // The signing input is the context-prefixed signed bytes.
    let mut signed = v["jcs_header"].as_str().unwrap().as_bytes().to_vec();
    signed.push(b'\n');
    signed.extend_from_slice(want["ct"].as_str().unwrap().as_bytes());
    assert_eq!(
        unsigned.signing_input(),
        context_message("batonly-envelope-v1", &signed)
    );

    // An outside signer: a plain Ed25519 signature over the signing input.
    let sig = sender
        .signing_key()
        .sign(&unsigned.signing_input())
        .to_bytes();
    let env = unsigned.clone().attach_signature(&sig).unwrap();
    assert_eq!(&env.to_value(), want);

    // Another device's signature, a tampered one, or the wrong length.
    let other = DeviceKey::from_seed(&seed("not the sender"));
    let wrong = other
        .signing_key()
        .sign(&unsigned.signing_input())
        .to_bytes();
    assert_eq!(
        unsigned.clone().attach_signature(&wrong),
        Err(SealError::BadSignature)
    );
    let mut flipped = sig;
    flipped[0] ^= 1;
    assert_eq!(
        unsigned.clone().attach_signature(&flipped),
        Err(SealError::BadSignature)
    );
    assert_eq!(
        unsigned.clone().attach_signature(&sig[..63]),
        Err(SealError::BadSignature)
    );
    // A signature over the bytes without the context prefix.
    let bare = sender.signing_key().sign(&signed).to_bytes();
    assert_eq!(
        unsigned.attach_signature(&bare),
        Err(SealError::BadSignature)
    );

    // Every check of seal() runs in the split seal too.
    let bad_ttl = UnsignedSealParams {
        ttl: 59,
        ..params.clone()
    };
    assert_eq!(
        envelope::seal_unsigned(&bad_ttl, &plaintext),
        Err(SealError::Ttl(59))
    );
    let bad_ts = UnsignedSealParams { ts: 1, ..params };
    assert_eq!(
        envelope::seal_unsigned(&bad_ts, &plaintext),
        Err(SealError::Ts(1))
    );
}
