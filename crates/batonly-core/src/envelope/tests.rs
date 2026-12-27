//! Receiving-checklist tests: every negative case envelope.md lists, plus
//! the edges around them. The byte-for-byte vector test is in
//! `tests/envelope_vector.rs`.

use serde_json::json;

use super::*;
use crate::crypto::ENC_KEY_RETENTION_SECS;

/// validate.py's `seed(label)`: BLAKE2b-256 of "batonly test vector: " + label.
fn seed(label: &str) -> [u8; 32] {
    blake2b256(&[b"batonly test vector: ", label.as_bytes()])
}

struct Fx {
    a: DeviceKey,
    a_id: DeviceId,
    a_pk: [u8; 32],
    b: DeviceKey,
    ring: EncKeyRing,
    state: ReceiverState,
    now: Timestamp,
}

fn fx() -> Fx {
    let a = DeviceKey::from_seed(&seed("device A"));
    let b = DeviceKey::from_seed(&seed("device B"));
    let now: Timestamp = "2026-11-12T14:02:30Z".parse().unwrap();
    let ring = EncKeyRing::with_current(
        &a,
        EncryptionSecret::from_bytes(seed("enc A")),
        now.plus_seconds(-86_400),
    );
    Fx {
        a_id: a.device_id(),
        a_pk: ring.current().secret.public_key(),
        a,
        b,
        ring,
        state: ReceiverState::default(),
        now,
    }
}

impl Fx {
    fn params(&self, ttl: u64) -> SealParams<'_> {
        SealParams {
            sender: &self.b,
            to: &self.a_id,
            recipient_enc_pk: &self.a_pk,
            id: new_envelope_id(self.now).unwrap(),
            ts: u64::try_from(self.now.unix_millis()).unwrap(),
            ttl,
        }
    }

    fn seal_json(&self, payload: &Value) -> Envelope {
        seal(&self.params(3600), &serde_json::to_vec(payload).unwrap()).unwrap()
    }

    fn seal_event(&self) -> Envelope {
        self.seal_json(&json!({"v": 1, "seq": 1, "type": "a2a.event", "body": {"x": 1}}))
    }

    fn open_at(
        &self,
        bytes: &[u8],
        now: Timestamp,
        paired: bool,
        pairing_open: bool,
    ) -> Result<Opened, Rejected> {
        let admits: &'static [&'static str] = if pairing_open {
            crate::pairing::kind::INVITER_FROM_ANYONE
        } else {
            &[]
        };
        self.open_with(bytes, now, paired, admits)
    }

    fn open_with(
        &self,
        bytes: &[u8],
        now: Timestamp,
        paired: bool,
        admits: &'static [&'static str],
    ) -> Result<Opened, Rejected> {
        let b = self.b.device_id();
        let b2 = b.clone();
        let is_paired = move |d: &DeviceId| paired && *d == b;
        let provisional = move |d: &DeviceId| if *d == b2 { admits } else { &[][..] };
        open(
            bytes,
            &OpenContext {
                me: &self.a.device_id(),
                keys: &self.ring,
                is_paired: &is_paired,
                provisional: &provisional,
                state: &self.state,
                now,
            },
        )
    }

    fn open(&self, env: &Value) -> Result<Opened, Rejected> {
        self.open_at(&serde_json::to_vec(env).unwrap(), self.now, true, false)
    }

    fn code(&self, env: &Value) -> ErrorCode {
        self.open(env).unwrap_err().code
    }

    /// Re-sign a (mutated) envelope with B's key, as a sender would.
    fn resign(&self, env: &mut Value) {
        let jcs_h = jcs::to_vec(&env["h"]).unwrap();
        let ct = env["ct"].as_str().unwrap().to_owned();
        let sig = self
            .b
            .sign_with_context(CONTEXT, &signed_bytes(&jcs_h, &ct));
        env["sig"] = Value::String(b64u_encode(sig));
    }

    /// Replace the plaintext with `padded` (no padding applied), encrypted
    /// and signed correctly.
    fn reencrypt(&self, env: &mut Value, padded: &[u8]) {
        let esk = EncryptionSecret::from_bytes([7; 32]);
        let rpk = self.ring.current().secret.public_key();
        let epk = esk.public_key();
        env["h"]["epk"] = Value::String(b64u_encode(epk));
        let key = derive_key(&esk.diffie_hellman(&rpk).unwrap(), &epk, &rpk);
        let nonce: [u8; 24] = b64u_decode(env["h"]["nonce"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let aad = jcs::to_vec(&env["h"]).unwrap();
        let ct = XChaCha20Poly1305::new_from_slice(key.as_slice())
            .unwrap()
            .encrypt(
                &XNonce::from(nonce),
                AeadPayload {
                    msg: padded,
                    aad: &aad,
                },
            )
            .unwrap();
        env["ct"] = Value::String(b64u_encode(ct));
        self.resign(env);
    }
}

#[test]
fn round_trip_and_commit() {
    let mut f = fx();
    let env = f.seal_event().to_value();
    let opened = f.open(&env).unwrap();
    assert_eq!(opened.payload.kind, "a2a.event");
    assert_eq!(opened.payload.seq, 1);
    assert!(!opened.via_pairing);
    assert_eq!(f.state.commit(&opened, f.now), Ok(SeqStatus::Next));
    // Replay: acked and dropped silently, never answered.
    let r = f.open(&env).unwrap_err();
    assert_eq!(r.code, ErrorCode::Replay);
    assert!(r.authenticated);
    assert!(!r.should_reply());
}

#[test]
fn value_and_bytes_entry_points_agree() {
    let f = fx();
    let env = f.seal_event().to_value();
    let b = f.b.device_id();
    let is_paired = move |d: &DeviceId| *d == b;
    let cx = OpenContext {
        me: &f.a.device_id(),
        keys: &f.ring,
        is_paired: &is_paired,
        provisional: &crate::envelope::no_provisional,
        state: &f.state,
        now: f.now,
    };
    assert_eq!(open_value(&env, &cx).unwrap(), f.open(&env).unwrap());
}

#[test]
fn unknown_header_field_is_malformed() {
    let f = fx();
    let mut env = f.seal_event().to_value();
    env["h"]["task_id"] = json!("tsk_8f2c1e");
    // Even signed and sealed with the field in the AAD, the header is closed.
    f.resign(&mut env);
    let r = f.open(&env).unwrap_err();
    assert_eq!(r.code, ErrorCode::Malformed);
    assert!(!r.authenticated);
    assert!(!r.should_reply());
}

#[test]
fn unknown_outer_field_is_malformed() {
    let f = fx();
    let mut env = f.seal_event().to_value();
    env["extra"] = json!(1);
    assert_eq!(f.code(&env), ErrorCode::Malformed);
}

#[test]
fn unknown_alg_is_rejected_before_signature_and_decryption() {
    let f = fx();
    let mut env = f.seal_event().to_value();
    env["h"]["alg"] = json!("aes-256-gcm");
    // Garbage ciphertext and an invalid signature: step 2 must fire first.
    env["ct"] = json!(b64u_encode([0u8; 272]));
    env["sig"] = json!(b64u_encode([1u8; 64]));
    assert_eq!(f.code(&env), ErrorCode::UnsupportedAlg);
    // And when correctly signed.
    f.resign(&mut env);
    assert_eq!(f.code(&env), ErrorCode::UnsupportedAlg);
}

#[test]
fn unsupported_header_version() {
    let f = fx();
    let mut env = f.seal_event().to_value();
    env["h"]["v"] = json!(2);
    f.resign(&mut env);
    assert_eq!(f.code(&env), ErrorCode::UnsupportedVersion);
    env["h"]["v"] = json!("1");
    assert_eq!(f.code(&env), ErrorCode::Malformed);
}

#[test]
fn wrong_recipient_key_id_is_stale_key() {
    let f = fx();
    let mut env = f.seal_event().to_value();
    env["h"]["rkid"] = json!(KeyId::of(&[9; 32]).as_str());
    f.resign(&mut env);
    let r = f.open(&env).unwrap_err();
    assert_eq!(r.code, ErrorCode::StaleKey);
    assert!(r.should_reply());
}

#[test]
fn mutated_ciphertext() {
    let f = fx();
    let mut env = f.seal_event().to_value();
    let mut ct = b64u_decode(env["ct"].as_str().unwrap()).unwrap();
    ct[10] ^= 1;
    env["ct"] = json!(b64u_encode(&ct));
    // The relay (or anyone) changing ct breaks the signature.
    assert_eq!(f.code(&env), ErrorCode::BadSignature);
    // A sender signing a corrupted ct: the AEAD catches it.
    f.resign(&mut env);
    let r = f.open(&env).unwrap_err();
    assert_eq!(r.code, ErrorCode::DecryptFailed);
    assert!(r.should_reply());
}

#[test]
fn header_is_bound_by_aead_too() {
    // A sender re-signing a changed header (here ttl) cannot reuse the ct:
    // the header is the AEAD's associated data.
    let f = fx();
    let mut env = f.seal_event().to_value();
    env["h"]["ttl"] = json!(7200);
    f.resign(&mut env);
    assert_eq!(f.code(&env), ErrorCode::DecryptFailed);
}

#[test]
fn bad_signatures() {
    let f = fx();
    let env = f.seal_event().to_value();
    let mut flipped = env.clone();
    let mut sig = b64u_decode(env["sig"].as_str().unwrap()).unwrap();
    sig[0] ^= 1;
    flipped["sig"] = json!(b64u_encode(&sig));
    let r = f.open(&flipped).unwrap_err();
    assert_eq!(r.code, ErrorCode::BadSignature);
    assert!(!r.authenticated);
    assert!(!r.should_reply());

    // Signed by someone else
    let mut other = env.clone();
    let jcs_h = jcs::to_vec(&env["h"]).unwrap();
    let sig = DeviceKey::from_seed(&[3; 32])
        .sign_with_context(CONTEXT, &signed_bytes(&jcs_h, env["ct"].as_str().unwrap()));
    other["sig"] = json!(b64u_encode(sig));
    assert_eq!(f.code(&other), ErrorCode::BadSignature);

    // Header changed after signing
    let mut ts = env.clone();
    ts["h"]["ts"] = json!(env["h"]["ts"].as_u64().unwrap() + 1);
    assert_eq!(f.code(&ts), ErrorCode::BadSignature);

    // Non-canonical S (S + L) is rejected by strict verification.
    let mut sig = b64u_decode(env["sig"].as_str().unwrap()).unwrap();
    let l: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut carry = 0u16;
    for i in 0..32 {
        let s = u16::from(sig[32 + i]) + u16::from(l[i]) + carry;
        sig[32 + i] = (s & 0xff) as u8;
        carry = s >> 8;
    }
    let mut malleable = env.clone();
    malleable["sig"] = json!(b64u_encode(&sig));
    assert_eq!(f.code(&malleable), ErrorCode::BadSignature);
}

#[test]
fn expired_ttl() {
    let f = fx();
    let env = f.seal_event();
    let bytes = env.to_vec();
    let end = env.h.expires_at_ms() + SKEW_MS;
    assert!(
        f.open_at(&bytes, Timestamp::from_unix_millis(end), true, false)
            .is_ok()
    );
    let r = f
        .open_at(&bytes, Timestamp::from_unix_millis(end + 1), true, false)
        .unwrap_err();
    assert_eq!(r.code, ErrorCode::Expired);
    assert!(r.should_reply());
}

#[test]
fn ts_outside_window() {
    let f = fx();
    let env = f.seal_event();
    let bytes = env.to_vec();
    let ts = env.h.expires_at_ms() - 3_600_000;
    assert!(
        f.open_at(
            &bytes,
            Timestamp::from_unix_millis(ts - SKEW_MS),
            true,
            false
        )
        .is_ok()
    );
    let r = f
        .open_at(
            &bytes,
            Timestamp::from_unix_millis(ts - SKEW_MS - 1),
            true,
            false,
        )
        .unwrap_err();
    assert_eq!(r.code, ErrorCode::FromFuture);
}

#[test]
fn replayed_from_id_even_with_new_bytes() {
    // The seen set is keyed by (from, id), not by bytes: a re-sealed
    // envelope reusing an id is still a replay.
    let mut f = fx();
    let env = f.seal_event();
    let opened = f.open(&env.to_value()).unwrap();
    f.state.commit(&opened, f.now).unwrap();
    let mut params = f.params(3600);
    params.id = env.h.id.clone();
    let again = seal(&params, br#"{"v":1,"seq":2,"type":"peer.ping","body":{}}"#).unwrap();
    assert_eq!(f.code(&again.to_value()), ErrorCode::Replay);
    // After expiry step 6 rejects it before the seen set is consulted. (The
    // entry itself is pruned only once a newer envelope shows the clock has
    // really moved on; see the forward-jump tests.)
    let later = Timestamp::from_unix_millis(env.h.expires_at_ms() + SKEW_MS + 1);
    assert_eq!(f.state.prune(later), 0);
    assert_eq!(
        f.open_at(&env.to_vec(), later, true, false)
            .unwrap_err()
            .code,
        ErrorCode::Expired
    );
}

#[test]
fn oversize() {
    let f = fx();
    // Sender refuses a payload that does not fit the largest bucket.
    let big = vec![b' '; MAX_PLAINTEXT_BYTES + 1];
    assert_eq!(
        seal(&f.params(3600), &big).unwrap_err(),
        SealError::TooLarge(MAX_PLAINTEXT_BYTES + 1)
    );
    let fits = vec![b' '; MAX_PLAINTEXT_BYTES];
    let env = seal(&f.params(3600), &fits).unwrap();
    assert_eq!(b64u_decode(&env.ct).unwrap().len(), MAX_CIPHERTEXT_BYTES);

    // Receiver: ciphertext above 256 KiB.
    let mut v = f.seal_event().to_value();
    v["ct"] = json!(b64u_encode(vec![0u8; MAX_CIPHERTEXT_BYTES + 1]));
    f.resign(&mut v);
    assert_eq!(f.code(&v), ErrorCode::Malformed);
    // Ciphertext below the smallest bucket.
    v["ct"] = json!(b64u_encode(vec![0u8; 271]));
    f.resign(&mut v);
    assert_eq!(f.code(&v), ErrorCode::Malformed);
    // Header above 1 KiB (step 1 runs before the alg check).
    let mut v = f.seal_event().to_value();
    v["h"]["alg"] = json!("x".repeat(1100));
    assert_eq!(f.code(&v), ErrorCode::Malformed);
    // Input larger than a relay frame.
    let huge = vec![b' '; MAX_FRAME_BYTES + 1];
    assert_eq!(
        f.open_at(&huge, f.now, true, false).unwrap_err().code,
        ErrorCode::Malformed
    );
}

#[test]
fn bad_padding() {
    let f = fx();
    let json = br#"{"v":1,"seq":1,"type":"peer.ping","body":{}}"#;
    let cases: Vec<Vec<u8>> = vec![
        // marker is not 0x80
        {
            let mut p = pad(json).unwrap().to_vec();
            p[json.len()] = 0x81;
            p
        },
        // no marker at all (all zeros after the JSON)
        {
            let mut p = pad(json).unwrap().to_vec();
            p[json.len()] = 0;
            p
        },
        // not a bucket size
        {
            let mut p = json.to_vec();
            p.push(0x80);
            p.resize(300, 0);
            p
        },
        // a larger bucket than needed
        {
            let mut p = json.to_vec();
            p.push(0x80);
            p.resize(1024, 0);
            p
        },
    ];
    for padded in cases {
        let mut env = f.seal_event().to_value();
        f.reencrypt(&mut env, &padded);
        let r = f.open(&env).unwrap_err();
        assert_eq!(r.code, ErrorCode::Malformed, "{padded:?}");
        assert!(r.authenticated);
    }
    // The helper itself produces something that opens.
    let mut env = f.seal_event().to_value();
    f.reencrypt(&mut env, &pad(json).unwrap());
    assert_eq!(f.open(&env).unwrap().payload.kind, "peer.ping");
}

#[test]
fn padding_buckets() {
    for (len, bucket) in [
        (0, 256),
        (255, 256),
        (256, 1024),
        (1023, 1024),
        (1024, 4096),
        (MAX_PLAINTEXT_BYTES, BUCKETS[5]),
    ] {
        let p = vec![b'a'; len];
        let padded = pad(&p).unwrap();
        assert_eq!(padded.len(), bucket, "len {len}");
        assert_eq!(unpad(&padded).unwrap(), p.as_slice());
    }
    assert!(pad(&vec![0; MAX_PLAINTEXT_BYTES + 1]).is_none());
}

#[test]
fn misrouted_and_unknown_sender() {
    let f = fx();
    let mut env = f.seal_event().to_value();
    env["h"]["to"] = json!(DeviceKey::from_seed(&[3; 32]).device_id().as_str());
    f.resign(&mut env);
    let r = f.open(&env).unwrap_err();
    assert_eq!(r.code, ErrorCode::Misrouted);
    assert!(!r.should_reply());

    let bytes = f.seal_event().to_vec();
    let r = f.open_at(&bytes, f.now, false, false).unwrap_err();
    assert_eq!(r.code, ErrorCode::UnknownSender);
    // A pairing session is open, but this is not a pair.request.
    let r = f.open_at(&bytes, f.now, false, true).unwrap_err();
    assert_eq!(r.code, ErrorCode::UnknownSender);
    assert!(!r.should_reply());
    // A pair.request from an unknown sender during a pairing session.
    let req = f.seal_json(&json!({"v": 1, "seq": 1, "type": "pair.request", "body": {}}));
    let opened = f.open_at(&req.to_vec(), f.now, false, true).unwrap();
    assert!(opened.via_pairing);
}

/// Receiving rule 4: exactly the pairing messages the open session admits
/// from that sender, on either side; a provisional sender is never paired
/// for replies.
#[test]
fn provisional_admission_is_per_sender_and_type() {
    use crate::pairing::kind;
    let f = fx();
    let msg = |t: &str| {
        f.seal_json(&json!({"v": 1, "seq": 1, "type": t, "body": {}}))
            .to_vec()
    };
    // The joiner admits pair.nonce, pair.accept and pair.decline from the
    // inviter, and nothing else.
    for t in [kind::NONCE, kind::ACCEPT, kind::DECLINE] {
        let o = f
            .open_with(&msg(t), f.now, false, kind::JOINER_FROM_INVITER)
            .unwrap();
        assert!(o.via_pairing, "{t}");
    }
    for t in [
        kind::REQUEST,
        kind::REVEAL,
        kind::CONFIRM,
        "pair.verify.request",
        "a2a.event",
    ] {
        let r = f
            .open_with(&msg(t), f.now, false, kind::JOINER_FROM_INVITER)
            .unwrap_err();
        assert_eq!(r.code, ErrorCode::UnknownSender, "{t}");
        assert!(!r.should_reply());
    }
    // The inviter admits the reveal, confirm and decline from its joiner.
    for t in [kind::REQUEST, kind::REVEAL, kind::CONFIRM, kind::DECLINE] {
        f.open_with(&msg(t), f.now, false, kind::INVITER_FROM_JOINER)
            .unwrap();
    }
    // A stranger gets only pair.request through.
    let r = f
        .open_with(&msg(kind::REVEAL), f.now, false, kind::INVITER_FROM_ANYONE)
        .unwrap_err();
    assert_eq!(r.code, ErrorCode::UnknownSender);
    // A failure after the signature from a provisional sender is never
    // replied to.
    let mut env = f
        .seal_json(&json!({"v": 1, "seq": 1, "type": "pair.nonce", "body": {}}))
        .to_value();
    env["h"]["rkid"] = json!(KeyId::of(&[9; 32]).as_str());
    f.resign(&mut env);
    let r = f
        .open_with(
            &serde_json::to_vec(&env).unwrap(),
            f.now,
            false,
            kind::JOINER_FROM_INVITER,
        )
        .unwrap_err();
    assert_eq!(r.code, ErrorCode::UnknownSender);
    assert!(!r.should_reply());
}

#[test]
fn payload_checks() {
    let f = fx();
    let unknown = f.seal_json(&json!({"v": 1, "seq": 1, "type": "mode2.llm.call", "body": {}}));
    let r = f.open(&unknown.to_value()).unwrap_err();
    assert_eq!(r.code, ErrorCode::UnknownType);
    assert!(r.should_reply());
    // Accepted since the #22 handler strips stream_secret before storing.
    for kind in ["tunnel.request", "tunnel.offer", "tunnel.close"] {
        assert!(KNOWN_TYPES.contains(&kind));
        let env = f.seal_json(&json!({"v": 1, "seq": 1, "type": kind, "body": {}}));
        assert_eq!(f.open(&env.to_value()).unwrap().payload.kind, kind);
    }
    let v2 = f.seal_json(&json!({"v": 2, "seq": 1, "type": "peer.ping", "body": {}}));
    assert_eq!(f.code(&v2.to_value()), ErrorCode::UnsupportedVersion);
    for bad in [
        json!({"v": 1, "seq": 0, "type": "peer.ping", "body": {}}),
        json!({"v": 1, "seq": 1, "type": "Peer.Ping", "body": {}}),
        json!({"v": 1, "seq": 1, "type": "peer.ping", "body": []}),
        json!({"v": 1, "seq": 1, "type": "peer.ping"}),
        json!({"v": 1, "seq": 1, "type": "peer.ping", "body": {}, "reply_to": "x"}),
        json!([1]),
    ] {
        assert_eq!(
            f.code(&f.seal_json(&bad).to_value()),
            ErrorCode::Malformed,
            "{bad}"
        );
    }
    let not_json = seal(&f.params(3600), b"not json").unwrap();
    assert_eq!(f.code(&not_json.to_value()), ErrorCode::Malformed);
    // Duplicate payload members
    let dup = seal(
        &f.params(3600),
        br#"{"v":1,"seq":1,"seq":2,"type":"peer.ping","body":{}}"#,
    )
    .unwrap();
    assert_eq!(f.code(&dup.to_value()), ErrorCode::Malformed);
    // Unknown payload members are allowed (the payload schema is open).
    let extra = f.seal_json(&json!({"v": 1, "seq": 1, "type": "peer.ping", "body": {}, "x": 1}));
    assert!(f.open(&extra.to_value()).is_ok());
}

#[test]
fn shape_errors() {
    let f = fx();
    let env = f.seal_event().to_value();
    // Duplicate header member, only visible in the bytes.
    let text = serde_json::to_string(&env).unwrap();
    let dup = text.replacen("\"ttl\":3600", "\"ttl\":3600,\"ttl\":3600", 1);
    assert_ne!(dup, text);
    assert_eq!(
        f.open_at(dup.as_bytes(), f.now, true, false)
            .unwrap_err()
            .code,
        ErrorCode::Malformed
    );
    for (ptr, val) in [
        ("/h/ttl", json!(59)),
        ("/h/ttl", json!(2_592_001)),
        ("/h/ts", json!(1)),
        ("/h/nonce", json!("AAAA")),
        ("/h/epk", json!("AAAA")),
        ("/h/id", json!("019a7a3e-5c00-4000-8000-000000000001")),
        ("/h/from", json!("x")),
        ("/sig", json!("AAAA")),
        ("/ct", json!("not base64!")),
    ] {
        let mut e = env.clone();
        *e.pointer_mut(ptr).unwrap() = val;
        assert_eq!(f.code(&e), ErrorCode::Malformed, "{ptr}");
    }
    let mut no_sig = env.clone();
    no_sig.as_object_mut().unwrap().remove("sig");
    assert_eq!(f.code(&no_sig), ErrorCode::Malformed);
    assert_eq!(
        f.open_at(b"{", f.now, true, false).unwrap_err().code,
        ErrorCode::Malformed
    );
}

#[test]
fn spec_invalid_example_is_rejected() {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/protocol/examples/envelope.invalid.json");
    let bytes = std::fs::read(p).unwrap();
    assert_eq!(
        fx().open_at(&bytes, fx().now, true, false)
            .unwrap_err()
            .code,
        ErrorCode::Malformed
    );
}

#[test]
fn low_order_epk_fails_decryption() {
    let f = fx();
    let mut env = f.seal_event().to_value();
    env["h"]["epk"] = json!(b64u_encode([0u8; 32]));
    f.resign(&mut env);
    assert_eq!(f.code(&env), ErrorCode::DecryptFailed);
    // And the sender refuses to seal to a low-order key.
    let mut p = f.params(3600);
    p.recipient_enc_pk = &[0; 32];
    assert_eq!(
        seal(&p, b"{}").unwrap_err(),
        SealError::Crypto(CryptoError::WeakKey)
    );
}

#[test]
fn retired_key_opens_within_retention_only() {
    let mut f = fx();
    let env = f.seal_event();
    let bytes = env.to_vec();
    // Rotate: the envelope was sealed to the now-retired key.
    let a = DeviceKey::from_seed(&seed("device A"));
    f.ring
        .rotate_to(&a, EncryptionSecret::from_bytes([8; 32]), f.now)
        .unwrap();
    assert!(f.open_at(&bytes, f.now, true, false).is_ok());
    // Past retention (and with a long enough ttl that freshness passes).
    let p = f.params(TTL_MAX);
    assert_eq!(f.ring.retired()[0].secret.public_key(), f.a_pk);
    let long = seal(&p, br#"{"v":1,"seq":1,"type":"peer.ping","body":{}}"#).unwrap();
    let after = f.now.plus_seconds(ENC_KEY_RETENTION_SECS);
    assert!(
        f.open_at(&long.to_vec(), after.plus_seconds(-1), true, false)
            .is_ok()
    );
    assert_eq!(
        f.open_at(&long.to_vec(), after, true, false)
            .unwrap_err()
            .code,
        ErrorCode::StaleKey
    );
}

#[test]
fn seal_checks_header_values() {
    let f = fx();
    let mut p = f.params(59);
    assert_eq!(seal(&p, b"{}").unwrap_err(), SealError::Ttl(59));
    p.ttl = TTL_MAX + 1;
    assert_eq!(seal(&p, b"{}").unwrap_err(), SealError::Ttl(TTL_MAX + 1));
    p.ttl = 60;
    p.ts = 5;
    assert_eq!(seal(&p, b"{}").unwrap_err(), SealError::Ts(5));
}

#[test]
fn fresh_randomness_per_envelope() {
    let f = fx();
    let a = f.seal_event();
    let b = f.seal_event();
    assert_ne!(a.h.epk, b.h.epk);
    assert_ne!(a.h.nonce, b.h.nonce);
    assert_ne!(a.h.id, b.h.id);
}

#[test]
fn envelope_ids_are_uuid7_in_time_order() {
    let t0: Timestamp = "2026-11-12T14:02:30Z".parse().unwrap();
    let a = new_envelope_id(t0).unwrap();
    let b = new_envelope_id(t0.plus_seconds(1)).unwrap();
    assert!(a.as_str() < b.as_str());
    let hex = format!("{:012x}", t0.unix_millis());
    assert_eq!(&a.as_str()[..8], &hex[..8]);
    assert_eq!(&a.as_str()[9..13], &hex[8..]);
}

#[test]
fn default_ttls() {
    assert_eq!(default_ttl("a2a.request", true), Some(72 * 3600));
    assert_eq!(default_ttl("a2a.request", false), Some(24 * 3600));
    assert_eq!(default_ttl("credential.provide", false), Some(24 * 3600));
    assert_eq!(default_ttl("grant.revoke", false), Some(7 * 24 * 3600));
    assert_eq!(default_ttl("pair.request", false), Some(900));
    assert_eq!(default_ttl("pair.remove", false), Some(7 * 24 * 3600));
    assert_eq!(default_ttl("envelope.error", false), Some(3600));
    assert_eq!(default_ttl("identity.update", false), Some(7 * 24 * 3600));
    assert_eq!(default_ttl("tunnel.request", false), Some(3600 - 300));
    // invite.md § Values: the accept 7 days, the decline 24 hours; the
    // request runs to its link's end (`pairing::invite::request_ttl`).
    assert_eq!(default_ttl("invite.accept", false), Some(7 * 24 * 3600));
    assert_eq!(default_ttl("invite.decline", false), Some(24 * 3600));
    assert_eq!(default_ttl("invite.request", false), None);
    assert_eq!(default_ttl("tunnel.offer", false), Some(600));
    assert_eq!(default_ttl("tunnel.close", false), Some(7 * 24 * 3600));
    assert_eq!(default_ttl("tunnel.unknown", false), None);
    assert_eq!(default_ttl("mode2.llm.call", false), None);
}

#[test]
fn error_codes_match_errors_md() {
    let doc = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/protocol/errors.md"),
    )
    .unwrap();
    for c in [
        ErrorCode::Malformed,
        ErrorCode::UnsupportedVersion,
        ErrorCode::UnsupportedAlg,
        ErrorCode::Misrouted,
        ErrorCode::UnknownSender,
        ErrorCode::BadSignature,
        ErrorCode::Expired,
        ErrorCode::FromFuture,
        ErrorCode::Replay,
        ErrorCode::StaleKey,
        ErrorCode::DecryptFailed,
        ErrorCode::UnknownType,
    ] {
        assert!(doc.contains(&format!("| `{c}` |")), "{c}");
    }
}

// ---------- review follow-ups ----------

#[test]
fn unpaired_sender_failures_after_signature_never_get_replies() {
    // M1: during a pairing session an unknown sender passes steps 4 and 5;
    // whatever fails after that must not produce a reply (no envelope.error,
    // no identity.update on stale_key).
    let f = fx();
    let check = |env: &Value| {
        let r = f
            .open_at(&serde_json::to_vec(env).unwrap(), f.now, false, true)
            .unwrap_err();
        assert_eq!(r.code, ErrorCode::UnknownSender, "{}", r.detail);
        assert!(r.authenticated && !r.paired);
        assert!(!r.should_reply());
    };
    // Step 8: wrong rkid
    let mut env = f.seal_event().to_value();
    env["h"]["rkid"] = json!(KeyId::of(&[9; 32]).as_str());
    f.resign(&mut env);
    check(&env);
    // Step 9: AEAD failure and bad padding
    let mut env = f.seal_event().to_value();
    let mut ct = b64u_decode(env["ct"].as_str().unwrap()).unwrap();
    ct[3] ^= 1;
    env["ct"] = json!(b64u_encode(&ct));
    f.resign(&mut env);
    check(&env);
    let mut env = f.seal_event().to_value();
    f.reencrypt(&mut env, &[0u8; 256]);
    check(&env);
    // Step 10: unknown type, payload version, shape
    for p in [
        json!({"v": 1, "seq": 1, "type": "mode2.llm.call", "body": {}}),
        json!({"v": 2, "seq": 1, "type": "pair.request", "body": {}}),
        json!({"v": 1, "seq": 0, "type": "pair.request", "body": {}}),
    ] {
        check(&f.seal_json(&p).to_value());
    }
    // Step 6: expired
    let env = f.seal_event();
    let late = Timestamp::from_unix_millis(env.h.expires_at_ms() + SKEW_MS + 1);
    let r = f.open_at(&env.to_vec(), late, false, true).unwrap_err();
    assert_eq!(r.code, ErrorCode::UnknownSender);
    assert!(!r.should_reply());
    // The same failures from a paired sender do get replies.
    let mut env = f.seal_event().to_value();
    env["h"]["rkid"] = json!(KeyId::of(&[9; 32]).as_str());
    f.resign(&mut env);
    assert!(f.open(&env).unwrap_err().should_reply());
}

#[test]
fn rejection_detail_never_echoes_plaintext() {
    // M3: serde's messages quote values; details after decryption are fixed.
    let f = fx();
    let secret = "sk-SECRET-KEY";
    for p in [
        json!({"v": 1, "seq": secret, "type": "credential.provide", "body": {}}),
        json!({"v": 1, "seq": 1, "type": "credential.provide", "body": {}, "reply_to": secret}),
        json!({"v": 1, "seq": 1, "type": "credential.provide", "body": secret}),
        json!({"v": 1, "seq": 1, "type": secret, "body": {}}),
        json!({"v": 1, "seq": 1, "type": "x.sk_secret_key", "body": {"k": secret}}),
        json!({"v": secret, "seq": 1, "type": "credential.provide", "body": {}}),
    ] {
        let r = f.open(&f.seal_json(&p).to_value()).unwrap_err();
        let shown = format!("{r} {r:?}");
        assert!(!shown.contains("SECRET"), "{shown}");
        assert!(!shown.contains("secret_key"), "{shown}");
    }
    // Duplicate members inside the body, with the secret as the key.
    let dup = format!(
        r#"{{"v":1,"seq":1,"type":"credential.provide","body":{{"{secret}":1,"{secret}":2}}}}"#
    );
    let r = f
        .open(&seal(&f.params(3600), dup.as_bytes()).unwrap().to_value())
        .unwrap_err();
    assert_eq!(r.code, ErrorCode::Malformed);
    assert!(!format!("{r:?}").contains("SECRET"));
}

#[test]
fn nested_duplicate_members_are_malformed() {
    // L4: duplicates at any depth of the payload body.
    let f = fx();
    let dup =
        br#"{"v":1,"seq":1,"type":"a2a.event","body":{"event":{"task":{"id":"a","id":"b"}}}}"#;
    let r = f
        .open(&seal(&f.params(3600), dup).unwrap().to_value())
        .unwrap_err();
    assert_eq!(
        (r.code, r.detail.as_str()),
        (ErrorCode::Malformed, "payload has duplicate members")
    );
    assert!(r.should_reply());
    // And in the envelope itself, outside the header.
    let text = String::from_utf8(f.seal_event().to_vec()).unwrap();
    let ct = text
        .split("\"ct\":")
        .nth(1)
        .unwrap()
        .split(',')
        .next()
        .unwrap();
    let dup_outer = text.replacen("\"ct\":", &format!("\"ct\":{ct},\"ct\":"), 1);
    let r = f
        .open_at(dup_outer.as_bytes(), f.now, true, false)
        .unwrap_err();
    assert_eq!(
        (r.code, r.detail.as_str()),
        (ErrorCode::Malformed, "duplicate members")
    );
}

#[test]
fn header_with_escapes_and_reordered_keys_verifies_via_jcs() {
    // The signature is over JCS of the header as received, so a different
    // but equivalent serialisation (escapes, member order) still verifies.
    let f = fx();
    let env = f.seal_event();
    let h = &env.h;
    let text = format!(
        concat!(
            r#"{{"sig":"{sig}","ct":"{ct}","h":{{"nonce":"{nonce}","epk":"{epk}","#,
            r#""rkid":"{rkid}","alg":"x25519-blake2b-xchacha20poly1305","#,
            r#""ttl":{ttl},"ts":{ts},"to":"{to}","from":"{from}","id":"{id}","v":1}}}}"#
        ),
        sig = env.sig,
        ct = env.ct,
        nonce = h.nonce,
        epk = h.epk,
        rkid = h.rkid,
        ttl = h.ttl,
        ts = h.ts,
        to = h.to,
        from = h.from,
        id = h.id,
    );
    let opened = f.open_at(text.as_bytes(), f.now, true, false).unwrap();
    assert_eq!(&opened.header, h);
}

#[test]
fn envelope_error_is_never_answered() {
    let f = fx();
    // A v2 envelope.error fails at step 10 with unsupported_version...
    let r = f
        .open(
            &f.seal_json(&json!({"v": 2, "seq": 1, "type": "envelope.error", "body": {}}))
                .to_value(),
        )
        .unwrap_err();
    assert_eq!(r.code, ErrorCode::UnsupportedVersion);
    assert!(r.error_report && r.authenticated && r.paired);
    assert!(!r.should_reply());
    // ...and so does a malformed one.
    let r = f
        .open(
            &f.seal_json(&json!({"v": 1, "seq": 0, "type": "envelope.error", "body": {}}))
                .to_value(),
        )
        .unwrap_err();
    assert!(r.error_report && !r.should_reply());
    // Any other type with the same failure is answered.
    let r = f
        .open(
            &f.seal_json(&json!({"v": 2, "seq": 1, "type": "peer.ping", "body": {}}))
                .to_value(),
        )
        .unwrap_err();
    assert!(!r.error_report && r.should_reply());
}

#[test]
fn open_value_relies_on_the_callers_frame_limit() {
    // open() refuses oversized input before parsing; open_value() gets an
    // already-parsed Value, so the caller must have bounded the frame. It
    // still rejects oversized fields cheaply, without decoding them.
    let f = fx();
    let mut env = f.seal_event().to_value();
    env["sig"] = json!("A".repeat(MAX_FRAME_BYTES));
    let b = f.b.device_id();
    let is_paired = move |d: &DeviceId| *d == b;
    let cx = OpenContext {
        me: &f.a_id,
        keys: &f.ring,
        is_paired: &is_paired,
        provisional: &crate::envelope::no_provisional,
        state: &f.state,
        now: f.now,
    };
    let r = open_value(&env, &cx).unwrap_err();
    assert_eq!((r.code, r.detail.as_str()), (ErrorCode::Malformed, "sig"));
    let r = open(&serde_json::to_vec(&env).unwrap(), &cx).unwrap_err();
    assert_eq!(r.detail, "envelope larger than a relay frame");
}

#[test]
fn clock_stepping_back_cannot_revive_a_pruned_envelope() {
    // L2: after pruning at a later time, an earlier clock still treats the
    // envelope as expired, although its seen entry is gone.
    let mut f = fx();
    let env = f.seal_event();
    let opened = f.open(&env.to_value()).unwrap();
    f.state.commit(&opened, f.now).unwrap();
    let later = Timestamp::from_unix_millis(env.h.expires_at_ms() + SKEW_MS + 1);
    // A genuine envelope sent at `later` is accepted, so pruning may reach it.
    let mut p = f.params(3600);
    p.ts = u64::try_from(later.unix_millis()).unwrap();
    let newer = seal(&p, br#"{"v":1,"seq":2,"type":"peer.ping","body":{}}"#).unwrap();
    let opened = f.open_at(&newer.to_vec(), later, true, false).unwrap();
    f.state.commit(&opened, later).unwrap();
    assert_eq!(f.state.prune(later), 1);
    let r = f.open_at(&env.to_vec(), f.now, true, false).unwrap_err();
    assert_eq!(r.code, ErrorCode::Expired);
}

#[test]
fn pruning_during_a_forward_clock_jump_does_not_expire_genuine_envelopes() {
    // N2: the receiver's clock jumps a year ahead and it prunes; once the
    // clock is right again, envelopes sent at the correct time still open,
    // and the earlier one is still recognised as a replay.
    let mut f = fx();
    let env = f.seal_event();
    let opened = f.open(&env.to_value()).unwrap();
    f.state.commit(&opened, f.now).unwrap();
    let ahead = f.now.plus_seconds(365 * 86_400);
    assert_eq!(f.state.prune(ahead), 0);
    assert!(f.state.seen.horizon_ms() <= f.now.unix_millis());
    let fresh = f.seal_json(&json!({"v": 1, "seq": 2, "type": "peer.ping", "body": {}}));
    assert!(f.open(&fresh.to_value()).is_ok());
    assert_eq!(f.code(&env.to_value()), ErrorCode::Replay);
}

#[test]
fn escaped_duplicate_members_are_malformed() {
    // N4: "a" and "\u0061" are the same member name.
    let f = fx();
    let dup = br#"{"v":1,"seq":1,"type":"peer.ping","body":{"a":1,"\u0061":2}}"#;
    let r = f
        .open(&seal(&f.params(3600), dup).unwrap().to_value())
        .unwrap_err();
    assert_eq!(
        (r.code, r.detail.as_str()),
        (ErrorCode::Malformed, "payload has duplicate members")
    );
    // In the header too, where only one of the two would be signed.
    let text = String::from_utf8(f.seal_event().to_vec()).unwrap();
    let dup = text.replacen("\"ttl\":3600", "\"ttl\":3600,\"\\u0074tl\":7200", 1);
    assert_ne!(dup, text);
    let r = f.open_at(dup.as_bytes(), f.now, true, false).unwrap_err();
    assert_eq!(
        (r.code, r.detail.as_str()),
        (ErrorCode::Malformed, "duplicate members")
    );
}

#[test]
fn commit_catches_a_replay_that_raced_past_open() {
    // M5: two deliveries opened against the same state before either
    // committed; the second commit is refused and changes nothing.
    let mut f = fx();
    let env = f.seal_event().to_value();
    let first = f.open(&env).unwrap();
    let second = f.open(&env).unwrap();
    assert_eq!(f.state.commit(&first, f.now), Ok(SeqStatus::Next));
    let before = f.state.clone();
    assert_eq!(f.state.commit(&second, f.now), Err(CommitError::Replay));
    assert_eq!(f.state, before);
}

/// The section of `doc` under `heading` (a whole `## ` or `### ` line),
/// up to the next heading of any level.
fn doc_section<'a>(doc: &'a str, heading: &str) -> &'a str {
    let section = doc
        .split(&format!("\n{heading}\n"))
        .nth(1)
        .unwrap_or_else(|| panic!("the doc has {heading}"));
    section.split("\n#").next().unwrap_or(section)
}

/// Every backticked name in the first column of the tables of `section`
/// (a cell may list several: "`a`, `b`").
fn first_column(section: &str) -> Vec<&str> {
    section
        .lines()
        .filter_map(|l| l.strip_prefix("| "))
        .filter(|l| l.starts_with('`'))
        .filter_map(|l| l.split_once(" |").map(|(cell, _)| cell))
        .flat_map(|cell| cell.split('`').skip(1).step_by(2))
        .collect()
}

fn sorted<'a>(v: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    let mut v: Vec<&str> = v.into_iter().collect();
    v.sort_unstable();
    v
}

/// errors.md § Envelope layer lists exactly the codes of [`ErrorCode`],
/// and `ALL` holds every variant (a new one stops `index` compiling).
#[test]
fn the_documented_envelope_codes_are_the_error_codes() {
    fn index(c: ErrorCode) -> usize {
        match c {
            ErrorCode::Malformed => 0,
            ErrorCode::UnsupportedVersion => 1,
            ErrorCode::UnsupportedAlg => 2,
            ErrorCode::Misrouted => 3,
            ErrorCode::UnknownSender => 4,
            ErrorCode::BadSignature => 5,
            ErrorCode::Expired => 6,
            ErrorCode::FromFuture => 7,
            ErrorCode::Replay => 8,
            ErrorCode::StaleKey => 9,
            ErrorCode::DecryptFailed => 10,
            ErrorCode::UnknownType => 11,
        }
    }
    for (i, c) in ErrorCode::ALL.into_iter().enumerate() {
        assert_eq!(index(c), i, "{c}");
    }
    assert_eq!(
        sorted(first_column(doc_section(
            include_str!("../../../../docs/protocol/errors.md"),
            "## Envelope layer"
        ))),
        sorted(ErrorCode::ALL.iter().map(|c| c.as_str()))
    );
}

/// The payload types the docs list are exactly [`KNOWN_TYPES`]:
/// envelope.md § Inner payload (all of them, besides the reserved
/// `mode2.llm.*`), mode3.md § 2.2 (the `tunnel.*` ones) and pairing.md
/// (the handshake's in § Messages, re-verification's in § Re-verifying an
/// existing pair; `pair.remove` is § Unpairing's).
#[test]
fn the_documented_payload_types_are_the_known_types() {
    const ENVELOPE: &str = include_str!("../../../../docs/protocol/envelope.md");
    const INVITE: &str = include_str!("../../../../docs/protocol/invite.md");
    const MODE3: &str = include_str!("../../../../docs/protocol/mode3.md");
    const PAIRING: &str = include_str!("../../../../docs/protocol/pairing.md");
    let mut inner = first_column(doc_section(ENVELOPE, "## Inner payload"));
    // The `body` table's `type` column; the payload's own field table has
    // `v`, `type`, `body`.
    inner.retain(|t| t.contains('.'));
    assert!(inner.contains(&"mode2.llm.*"), "{inner:?}");
    inner.retain(|t| *t != "mode2.llm.*");
    assert_eq!(sorted(inner), sorted(KNOWN_TYPES.iter().copied()));

    let mut tunnel = first_column(doc_section(MODE3, "### 2.2 `tunnel.*` payload types"));
    // The header's "`type`".
    tunnel.retain(|t| t.contains('.'));
    assert_eq!(
        sorted(tunnel),
        sorted(
            KNOWN_TYPES
                .iter()
                .copied()
                .filter(|t| t.starts_with("tunnel."))
        )
    );

    let handshake = first_column(doc_section(PAIRING, "### Messages"));
    assert_eq!(
        sorted(handshake),
        sorted(KNOWN_TYPES.iter().copied().filter(|t| {
            t.starts_with("pair.") && !t.starts_with("pair.verify.") && *t != "pair.remove"
        }))
    );
    let reverify = first_column(doc_section(PAIRING, "## Re-verifying an existing pair"));
    assert_eq!(
        sorted(reverify),
        sorted(
            KNOWN_TYPES
                .iter()
                .copied()
                .filter(|t| t.starts_with("pair.verify."))
        )
    );
    assert!(doc_section(PAIRING, "## Unpairing").contains("`pair.remove {}`"));

    // Handshake 3 (C8): invite.md § Messages lists exactly the core's
    // `invite.*` types, and every one is known.
    let invite = first_column(doc_section(INVITE, "## Messages"));
    assert_eq!(
        sorted(invite),
        sorted(
            KNOWN_TYPES
                .iter()
                .copied()
                .filter(|t| t.starts_with("invite."))
        )
    );
    assert_eq!(
        sorted(crate::pairing::invite::kind::ALL.iter().copied()),
        sorted(
            KNOWN_TYPES
                .iter()
                .copied()
                .filter(|t| t.starts_with("invite."))
        )
    );
}
