//! Property tests: seal/open round trips, and any tampering is detected.

use batonly_core::crypto::{DeviceKey, EncKeyRing, EncryptionSecret};
use batonly_core::envelope::{
    CONTEXT, ErrorCode, KNOWN_TYPES, OpenContext, Payload, ReceiverState, SealParams, TTL_MAX,
    TTL_MIN, open_value, seal_payload,
};
use batonly_core::jcs;
use batonly_core::types::{DeviceId, Timestamp, b64u_decode, b64u_encode};
use proptest::prelude::*;
use serde_json::{Map, Value, json};

const NOW_MS: i64 = 1_794_492_150_000;

struct World {
    b: DeviceKey,
    a: DeviceId,
    a_pk: [u8; 32],
    ring: EncKeyRing,
}

fn world(b_seed: [u8; 32], a_seed: [u8; 32], enc: [u8; 32]) -> World {
    let a = DeviceKey::from_seed(&a_seed);
    let secret = EncryptionSecret::from_bytes(enc);
    let a_pk = secret.public_key();
    let ring = EncKeyRing::with_current(&a, secret, Timestamp::from_unix_millis(NOW_MS));
    World {
        b: DeviceKey::from_seed(&b_seed),
        a: a.device_id(),
        a_pk,
        ring,
    }
}

impl World {
    fn seal(&self, payload: &Payload, ttl: u64) -> Value {
        let params = SealParams {
            sender: &self.b,
            to: &self.a,
            recipient_enc_pk: &self.a_pk,
            id: batonly_core::envelope::new_envelope_id(Timestamp::from_unix_millis(NOW_MS))
                .unwrap(),
            ts: NOW_MS.unsigned_abs(),
            ttl,
        };
        seal_payload(&params, payload).unwrap().to_value()
    }

    fn open(&self, env: &Value) -> Result<Payload, ErrorCode> {
        let state = ReceiverState::default();
        let b = self.b.device_id();
        let is_paired = move |d: &DeviceId| *d == b;
        let cx = OpenContext {
            me: &self.a,
            keys: &self.ring,
            is_paired: &is_paired,
            provisional: &batonly_core::envelope::no_provisional,
            state: &state,
            now: Timestamp::from_unix_millis(NOW_MS),
        };
        open_value(env, &cx).map(|o| o.payload).map_err(|r| r.code)
    }

    fn resign(&self, env: &mut Value) {
        let mut m = jcs::to_vec(&env["h"]).unwrap();
        m.push(b'\n');
        m.extend_from_slice(env["ct"].as_str().unwrap().as_bytes());
        env["sig"] = json!(b64u_encode(self.b.sign_with_context(CONTEXT, &m)));
    }
}

fn payload() -> impl Strategy<Value = Payload> {
    (
        1..=9_007_199_254_740_991_u64,
        prop::sample::select(KNOWN_TYPES),
        ".{0,2000}",
        prop::collection::vec(any::<i64>(), 0..20),
    )
        .prop_map(|(seq, kind, text, nums)| {
            let mut body = Map::new();
            body.insert("text".into(), json!(text));
            body.insert("nums".into(), json!(nums));
            Payload::new(seq, kind, body)
        })
}

fn keys() -> impl Strategy<Value = ([u8; 32], [u8; 32], [u8; 32])> {
    (any::<[u8; 32]>(), any::<[u8; 32]>(), any::<[u8; 32]>())
}

/// Flip one bit of a base64url string's decoded bytes and re-encode.
fn flip(s: &str, at: usize, bit: u8) -> String {
    let mut b = b64u_decode(s).unwrap();
    let i = at % b.len();
    b[i] ^= 1 << (bit % 8);
    b64u_encode(b)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn round_trip((bs, as_, es) in keys(), p in payload(), ttl in TTL_MIN..=TTL_MAX) {
        let w = world(bs, as_, es);
        let env = w.seal(&p, ttl);
        prop_assert_eq!(w.open(&env).unwrap(), p);
    }

    #[test]
    fn tampered_ciphertext_or_signature_is_rejected(
        (bs, as_, es) in keys(),
        p in payload(),
        at in any::<usize>(),
        bit in any::<u8>(),
        target in 0..2u8,
    ) {
        let w = world(bs, as_, es);
        let mut env = w.seal(&p, 3600);
        let field = if target == 0 { "ct" } else { "sig" };
        env[field] = json!(flip(env[field].as_str().unwrap(), at, bit));
        prop_assert_eq!(w.open(&env), Err(ErrorCode::BadSignature));
        // Re-signed by the sender, a changed ct still fails the AEAD.
        if target == 0 {
            w.resign(&mut env);
            prop_assert_eq!(w.open(&env), Err(ErrorCode::DecryptFailed));
        }
    }

    #[test]
    fn tampered_header_is_rejected(
        (bs, as_, es) in keys(),
        p in payload(),
        field in prop::sample::select(vec!["id", "ts", "ttl", "epk", "nonce"]),
        at in any::<usize>(),
        bit in any::<u8>(),
        resign in any::<bool>(),
    ) {
        let w = world(bs, as_, es);
        let mut env = w.seal(&p, 3600);
        let h = &mut env["h"];
        match field {
            "ts" => h["ts"] = json!(h["ts"].as_u64().unwrap() - 1 - (at as u64 % 1000)),
            "ttl" => h["ttl"] = json!(h["ttl"].as_u64().unwrap() + 1 + (at as u64 % 1000)),
            "id" => {
                let id = h["id"].as_str().unwrap();
                let last = id.as_bytes()[35];
                let c = if last == b'0' { '1' } else { '0' };
                h["id"] = json!(format!("{}{c}", &id[..35]));
            }
            f => h[f] = json!(flip(h[f].as_str().unwrap(), at, bit)),
        }
        if resign {
            w.resign(&mut env);
        }
        // Whatever the step, it never opens.
        let r = w.open(&env);
        prop_assert!(r.is_err(), "opened after changing {}", field);
        if !resign {
            prop_assert_eq!(r, Err(ErrorCode::BadSignature));
        }
    }
}
