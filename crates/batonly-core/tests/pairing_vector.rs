//! Reproduce `docs/protocol/examples/pairing.vector.json` byte for byte
//! (relay token, JCS transcript, both proofs, the commitment, the code hash,
//! safety-code indices and words, and the same for a re-verification), with
//! the primitives and with the session state machines, and check the
//! embedded BIP-39 wordlist against its published hash.

use std::path::PathBuf;

use batonly_core::crypto::{DeviceKey, EncKeyStatement, EncryptionSecret, KeyId, blake2b256};
use batonly_core::envelope::Payload;
use batonly_core::pairing::reverify::ReverifyTranscript;
use batonly_core::pairing::{
    Commitment, Invitation, InviterEvent, JoinerEvent, Joining, Nonce, PairingPayload,
    PairingSecret, SafetyCode, Transcript, WORDLIST_SHA256, code_hash, kind, wordlist,
};
use batonly_core::types::{DeviceId, Timestamp, b64u_decode, b64u_encode};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

fn protocol_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/protocol")
}

fn load(name: &str) -> Value {
    let text = std::fs::read_to_string(protocol_dir().join("examples").join(name)).unwrap();
    serde_json::from_str(&text).unwrap()
}

/// validate.py's `seed(label)`.
fn seed(label: &str) -> [u8; 32] {
    blake2b256(&[format!("batonly test vector: {label}").as_bytes()])
}

fn fixed(v: &Value) -> [u8; 32] {
    b64u_decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

struct Dev {
    key: DeviceKey,
    enc_pk: [u8; 32],
    statement: EncKeyStatement,
}

/// validate.py's `device(who)`, with a statement signed at its fixed time.
fn dev(who: &str) -> Dev {
    let key = DeviceKey::from_seed(&seed(&format!("device {who}")));
    let enc_pk = EncryptionSecret::from_bytes(seed(&format!("enc {who}"))).public_key();
    let created: Timestamp = "2026-11-12T14:00:00Z".parse().unwrap();
    let statement = EncKeyStatement::sign(&key, &enc_pk, created);
    Dev {
        key,
        enc_pk,
        statement,
    }
}

#[test]
fn wordlist_is_bip39_english() {
    let raw = std::fs::read(protocol_dir().join("wordlists/bip39-english.txt")).unwrap();
    let hex = Sha256::digest(&raw).iter().fold(String::new(), |mut s, b| {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
        s
    });
    assert_eq!(hex, WORDLIST_SHA256);
    // The embedded copy is the same file.
    let embedded: Vec<&str> = wordlist().to_vec();
    let file: Vec<&str> = std::str::from_utf8(&raw).unwrap().lines().collect();
    assert_eq!(embedded, file);
    assert_eq!(embedded.len(), 2048);
}

fn transcript_of(v: &Value, token: batonly_core::pairing::RelayToken) -> Transcript {
    let t = &v["transcript"];
    let name = |k: &str| Some(t[k].as_str().unwrap().to_owned()).filter(|n| !n.is_empty());
    Transcript {
        inviter: t["inviter"].as_str().unwrap().parse().unwrap(),
        inviter_enc_pk: fixed(&t["inviter_enc_pk"]),
        inviter_name: name("inviter_name"),
        joiner: t["joiner"].as_str().unwrap().parse().unwrap(),
        joiner_enc_pk: fixed(&t["joiner_enc_pk"]),
        joiner_name: name("joiner_name"),
        relay: t["relay"].as_str().unwrap().to_owned(),
        token,
    }
}

fn nonce(v: &Value) -> Nonce {
    Nonce::parse(v.as_str().unwrap()).unwrap()
}

#[test]
fn vector_reproduces_with_primitives() {
    let v = load("pairing.vector.json");
    let secret = PairingSecret::from_bytes(fixed(&v["secret"]));
    assert_eq!(secret.to_b64u().as_str(), v["secret"].as_str().unwrap());
    let token = secret.relay_token();
    assert_eq!(token.to_b64u(), v["relay_token"].as_str().unwrap());

    let transcript = transcript_of(&v, token);
    assert_eq!(&transcript.to_value(), &v["transcript"]);
    assert_eq!(
        transcript.to_jcs(),
        v["jcs_transcript"].as_str().unwrap().as_bytes()
    );
    assert_eq!(
        b64u_encode(secret.request_proof(&transcript)),
        v["request_proof"].as_str().unwrap()
    );
    assert_eq!(
        b64u_encode(secret.accept_proof(&transcript)),
        v["accept_proof"].as_str().unwrap()
    );

    let (ni, nj) = (nonce(&v["nonce_inviter"]), nonce(&v["nonce_joiner"]));
    let jcs = transcript.to_jcs();
    let commit = Commitment::compute(&nj, &jcs);
    assert_eq!(commit.to_b64u(), v["commit"].as_str().unwrap());
    assert!(commit.opens(&nj, &jcs));
    assert_eq!(
        b64u_encode(code_hash(&jcs, &ni, &nj)),
        v["h"].as_str().unwrap()
    );
    let code = SafetyCode::compute(&jcs, &ni, &nj);
    assert_eq!(json!(code.indices()), v["safety_code_indices"]);
    assert_eq!(json!(code.words()), v["safety_code_words"]);
    assert_eq!(code.to_string(), "voyage brass witness display outer head");

    // The re-verification part.
    let rv = &v["reverify"];
    let t = &rv["transcript"];
    let rt = ReverifyTranscript {
        initiator: t["initiator"].as_str().unwrap().parse().unwrap(),
        initiator_kid: t["initiator_kid"].as_str().unwrap().parse().unwrap(),
        responder: t["responder"].as_str().unwrap().parse().unwrap(),
        responder_kid: t["responder_kid"].as_str().unwrap().parse().unwrap(),
        session: t["session"].as_str().unwrap().parse().unwrap(),
    };
    assert_eq!(&rt.to_value(), t);
    let rjcs = rt.to_jcs();
    assert_eq!(rjcs, rv["jcs_transcript"].as_str().unwrap().as_bytes());
    let (nr, np) = (nonce(&rv["nonce_initiator"]), nonce(&rv["nonce_responder"]));
    assert_eq!(
        Commitment::compute(&nr, &rjcs).to_b64u(),
        rv["commit"].as_str().unwrap()
    );
    assert_eq!(
        b64u_encode(code_hash(&rjcs, &np, &nr)),
        rv["h"].as_str().unwrap()
    );
    let rcode = SafetyCode::compute(&rjcs, &np, &nr);
    assert_eq!(json!(rcode.indices()), rv["safety_code_indices"]);
    assert_eq!(json!(rcode.words()), rv["safety_code_words"]);

    // The whole file, rebuilt from what this crate computes.
    let rebuilt = json!({
        "description": v["description"],
        "secret": secret.to_b64u().as_str(),
        "relay_token": token.to_b64u(),
        "transcript": transcript.to_value(),
        "jcs_transcript": String::from_utf8(jcs.clone()).unwrap(),
        "request_proof": b64u_encode(secret.request_proof(&transcript)),
        "accept_proof": b64u_encode(secret.accept_proof(&transcript)),
        "nonce_inviter": ni.to_b64u(),
        "nonce_joiner": nj.to_b64u(),
        "commit": commit.to_b64u(),
        "h": b64u_encode(code_hash(&jcs, &ni, &nj)),
        "safety_code_indices": code.indices(),
        "safety_code_words": code.words(),
        "reverify": {
            "transcript": rt.to_value(),
            "jcs_transcript": String::from_utf8(rjcs.clone()).unwrap(),
            "nonce_initiator": nr.to_b64u(),
            "nonce_responder": np.to_b64u(),
            "commit": Commitment::compute(&nr, &rjcs).to_b64u(),
            "h": b64u_encode(code_hash(&rjcs, &np, &nr)),
            "safety_code_indices": rcode.indices(),
            "safety_code_words": rcode.words(),
        },
    });
    assert_eq!(rebuilt, v);
}

#[test]
fn vector_keys_are_validate_py_test_devices() {
    let v = load("pairing.vector.json");
    let (a, b) = (dev("A"), dev("B"));
    assert_eq!(v["transcript"]["inviter"], b.key.device_id().as_str());
    assert_eq!(v["transcript"]["inviter_enc_pk"], b64u_encode(b.enc_pk));
    assert_eq!(v["transcript"]["joiner"], a.key.device_id().as_str());
    assert_eq!(v["transcript"]["joiner_enc_pk"], b64u_encode(a.enc_pk));
    assert_eq!(
        v["reverify"]["transcript"]["initiator"],
        a.key.device_id().as_str()
    );
    assert_eq!(
        v["reverify"]["transcript"]["initiator_kid"],
        KeyId::of(&a.enc_pk).as_str()
    );
    assert_eq!(
        v["reverify"]["transcript"]["responder_kid"],
        KeyId::of(&b.enc_pk).as_str()
    );
    // The example statement for A is the one this test signs.
    assert_eq!(load("enc-key-statement.valid.json"), a.statement.to_value());
}

/// Run both state machines on the vector's keys, secret and nonces: the
/// request, nonce, reveal and accept they produce carry exactly the
/// vector's commitment and proofs, each side accepts the other's, and both
/// show the vector's words.
#[test]
#[allow(clippy::too_many_lines)] // one session, step by step
fn vector_reproduces_through_the_sessions() {
    let v = load("pairing.vector.json");
    let (a, b) = (dev("A"), dev("B"));
    let example = load("pairing-payload.valid.json");
    let payload = PairingPayload::from_json(&serde_json::to_vec(&example).unwrap()).unwrap();
    assert_eq!(
        payload.secret.to_b64u().as_str(),
        v["secret"].as_str().unwrap()
    );
    assert_eq!(
        payload.relay_token().to_b64u(),
        v["relay_token"].as_str().unwrap()
    );
    // Re-encoding the parsed example gives the example back.
    let reparsed: Value = serde_json::from_slice(&payload.to_json()).unwrap();
    assert_eq!(reparsed, example);
    let link = payload.to_link();
    let from_link = PairingPayload::parse_link(&link).unwrap();
    assert_eq!(from_link.to_json(), payload.to_json());

    let before_expiry: Timestamp = "2026-11-12T14:05:00Z".parse().unwrap();
    let mut inviter = Invitation::from_payload(payload.clone(), &b.statement).unwrap();
    let mut joiner = Joining::with_nonce(
        payload,
        &a.key,
        &a.statement,
        Some("Alex's laptop".into()),
        vec![],
        before_expiry,
        nonce(&v["nonce_joiner"]),
    )
    .unwrap();
    assert_eq!(
        joiner.transcript().to_jcs(),
        v["jcs_transcript"].as_str().unwrap().as_bytes()
    );

    let request = joiner.request();
    assert_eq!(request.proof, v["request_proof"].as_str().unwrap());
    assert_eq!(request.commit.as_deref(), v["commit"].as_str());
    let a_id: DeviceId = a.key.device_id();
    let b_id = b.key.device_id();
    inviter.use_nonce_for_test_vector(nonce(&v["nonce_inviter"]));
    let InviterEvent::SendNonce { peer, body, .. } = inviter
        .handle(
            &a_id,
            &Payload::new(1, kind::REQUEST, request.to_body()),
            before_expiry,
        )
        .unwrap()
    else {
        panic!("expected the inviter's nonce")
    };
    assert_eq!(peer, a_id);
    assert_eq!(body.token, v["relay_token"].as_str().unwrap());
    assert_eq!(body.nonce.to_b64u(), v["nonce_inviter"].as_str().unwrap());
    let JoinerEvent::SendReveal(reveal) = joiner
        .handle(
            &b_id,
            &Payload::new(1, kind::NONCE, body.to_body()),
            before_expiry,
        )
        .unwrap()
    else {
        panic!("expected the reveal")
    };
    assert_eq!(reveal.nonce.to_b64u(), v["nonce_joiner"].as_str().unwrap());
    assert!(joiner.confirmation().is_none(), "no words before the push");
    let jc = joiner.reveal_pushed().unwrap();
    assert_eq!(json!(jc.safety_code.indices()), v["safety_code_indices"]);
    assert_eq!(jc.name.as_deref(), Some("Sam's MacBook"));
    assert_eq!(jc.code_version, 2);

    let InviterEvent::Candidate(c) = inviter
        .handle(
            &a_id,
            &Payload::new(2, kind::REVEAL, reveal.to_body()),
            before_expiry,
        )
        .unwrap()
    else {
        panic!("expected a candidate")
    };
    assert_eq!(c.safety_code, jc.safety_code);
    assert_eq!(c.relay_host, "relay.batonly.ai");
    assert_eq!(c.name.as_deref(), Some("Alex's laptop"));

    let accept = inviter.accept().unwrap();
    assert_eq!(accept.proof, v["accept_proof"].as_str().unwrap());
    assert_eq!(accept.name.as_deref(), Some("Sam's MacBook"));
    assert_eq!(
        joiner
            .handle(
                &b_id,
                &Payload::new(2, kind::ACCEPT, accept.to_body()),
                before_expiry,
            )
            .unwrap(),
        JoinerEvent::Accepted
    );
    let j_record = joiner.record(before_expiry).unwrap();
    assert_eq!(j_record.device_id, b_id);
    assert_eq!(j_record.enc_pk(), b.enc_pk);
    assert_eq!(j_record.name.as_deref(), Some("Sam's MacBook"));
    assert_eq!(j_record.features, vec!["blob.v1".to_owned()]);
    assert_eq!(j_record.safety_code_version, 2);

    let InviterEvent::Confirmed(i_record) = inviter
        .handle(
            &a_id,
            &Payload::new(3, kind::CONFIRM, joiner.confirm_body()),
            before_expiry,
        )
        .unwrap()
    else {
        panic!("expected confirmed")
    };
    assert_eq!(i_record.device_id, a_id);
    assert_eq!(i_record.enc_pk(), a.enc_pk);
    assert_eq!(i_record.name.as_deref(), Some("Alex's laptop"));
    assert_eq!(i_record.safety_code, c.safety_code);
    // Records round-trip through JSON for persistence.
    let back: batonly_core::pairing::PeerRecord =
        serde_json::from_value(serde_json::to_value(&*i_record).unwrap()).unwrap();
    assert_eq!(back, *i_record);
}
