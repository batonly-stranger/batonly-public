//! Test-only ops (feature `test-vectors`, never in a shipped build): the
//! repo's vectors run through batonly-core inside the page, the inputs the
//! page needs for its own WebCrypto checks, and the malformed envelopes
//! whose refusal codes must match the app's.
//!
//! - `vectors`: every case of envelope.vector.json, pairing.vector.json,
//!   blob.vector.json, jcs.vector.json and enc-key-statement.valid.json, as
//!   the core's own tests run them: `[{name, ok}]`.
//! - `vector_inputs`: the envelope vector's keys and bytes, and the blob
//!   vector (for the file ops, C68).
//! - `test_seal_fixed`: `seal` with the vector's fixed randomness.
//! - `test_key_from_secret`: `key_new` with a given secret.
//! - `refusal_cases`: malformed and refused envelopes, for `open`.

// Test-only code, never shipped: kept close to the core's own vector tests
// rather than to every pedantic lint.
#![allow(
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::single_match_else,
    clippy::too_many_lines,
    clippy::unnecessary_wraps
)]

use batonly_core::blob::{self, BlobRef, BlobSealer, CHUNK, HEADER_LEN, TAG};
use batonly_core::crypto::{DeviceKey, EncKeyStatement, EncryptionSecret, blake2b256};
use batonly_core::envelope::{
    self, Envelope, Payload, SealParams, UnsignedSealParams, seal_unsigned_with_randomness,
};
use batonly_core::jcs;
use batonly_core::pairing::reverify::ReverifyTranscript;
use batonly_core::pairing::{Commitment, Nonce, PairingSecret, SafetyCode, Transcript, code_hash};
use batonly_core::types::{Timestamp, b64u_decode, b64u_encode};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};

use super::{R, State, bad, begin_key, bytes, device, fixed, hold_seal, s, seal_refusal, time, u};

/// The repo's vector files, compiled into test builds only.
pub const ENVELOPE_VECTOR: &str =
    include_str!("../../../../docs/protocol/examples/envelope.vector.json");
/// The envelope of the vector, as a file.
pub const ENVELOPE_VALID: &str =
    include_str!("../../../../docs/protocol/examples/envelope.valid.json");
const PAIRING_VECTOR: &str = include_str!("../../../../docs/protocol/examples/pairing.vector.json");
const BLOB_VECTOR: &str = include_str!("../../../../docs/protocol/examples/blob.vector.json");
const JCS_VECTOR: &str = include_str!("../../../../docs/protocol/examples/jcs.vector.json");
const STATEMENT: &str =
    include_str!("../../../../docs/protocol/examples/enc-key-statement.valid.json");

pub(super) fn dispatch(st: &mut State, op: &str, v: &Value) -> R<Value> {
    match op {
        "vectors" => Ok(vectors()),
        "vector_inputs" => vector_inputs(),
        "test_seal_fixed" => test_seal_fixed(st, v),
        "test_key_from_secret" => {
            let secret = EncryptionSecret::from_bytes(fixed(v, "secret")?);
            Ok(begin_key(
                st,
                &device(v, "device_id")?,
                secret,
                time(v, "now")?,
            ))
        }
        "refusal_cases" => refusal_cases(),
        _ => Err(bad("unknown op")),
    }
}

/// validate.py's `seed(label)`.
#[must_use]
pub fn seed(label: &str) -> [u8; 32] {
    blake2b256(&[b"batonly test vector: ", label.as_bytes()])
}

fn parse(text: &str) -> Value {
    serde_json::from_str(text).expect("the vector files are JSON")
}

/// Drop whitespace outside strings, giving the exact payload bytes
/// validate.py sealed (as tests/envelope_vector.rs does).
fn compact(text: &str) -> String {
    let (mut out, mut in_str, mut esc) = (String::new(), false, false);
    for ch in text.chars() {
        if in_str {
            out.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if !ch.is_whitespace() {
            out.push(ch);
            in_str = ch == '"';
        }
    }
    out
}

/// The envelope vector's payload bytes.
#[must_use]
pub fn vector_plaintext() -> Vec<u8> {
    let cmp = compact(ENVELOPE_VECTOR);
    let start = cmp.find("\"payload\":").expect("payload") + "\"payload\":".len();
    let end = cmp.find(",\"jcs_header\":").expect("jcs_header");
    cmp.as_bytes()[start..end].to_vec()
}

struct Checks(Vec<Value>);

impl Checks {
    fn check(&mut self, name: impl Into<String>, ok: bool) {
        self.0.push(json!({"name": name.into(), "ok": ok}));
    }
}

fn vectors() -> Value {
    let mut c = Checks(Vec::new());
    for (name, f) in [
        ("envelope", envelope_vector as fn(&mut Checks) -> R<()>),
        ("pairing", pairing_vector),
        ("blob", blob_vector),
        ("jcs", jcs_vector),
        ("statement", statement_vector),
    ] {
        if let Err(e) = f(&mut c) {
            c.check(format!("{name}: {}", e.detail), false);
        }
    }
    Value::Array(c.0)
}

fn envelope_vector(c: &mut Checks) -> R<()> {
    let v = parse(ENVELOPE_VECTOR);
    let want = &v["envelope"];
    let sender = DeviceKey::from_seed(&fixed(&v["sender"], "ed25519_seed")?);
    c.check(
        "envelope: sender device ID",
        sender.device_id().as_str() == s(&v["sender"], "device_id")?,
    );
    let to = device(&v["recipient"], "device_id")?;
    let rsk = EncryptionSecret::from_bytes(fixed(&v["recipient"], "x25519_sk")?);
    let rpk: [u8; 32] = fixed(&v["recipient"], "enc_pk")?;
    c.check(
        "envelope: recipient public key and kid",
        rsk.public_key() == rpk && rsk.kid().as_str() == s(&v["recipient"], "kid")?,
    );
    let esk: [u8; 32] = fixed(&v, "ephemeral_x25519_sk")?;
    let nonce: [u8; 24] = fixed(&v, "nonce")?;
    let plaintext = vector_plaintext();
    c.check(
        "envelope: payload bytes",
        serde_json::from_slice::<Value>(&plaintext).ok().as_ref() == Some(&v["payload"]),
    );
    let params = SealParams {
        sender: &sender,
        to: &to,
        recipient_enc_pk: &rpk,
        id: s(&want["h"], "id")?.parse().map_err(|_| bad("id"))?,
        ts: u(&want["h"], "ts")?,
        ttl: u(&want["h"], "ttl")?,
    };
    let env = envelope::seal_with_randomness(&params, &plaintext, &esk, &nonce)
        .map_err(|e| seal_refusal(&e))?;
    let e = EncryptionSecret::from_bytes(esk);
    let ss = e
        .diffie_hellman(&rpk)
        .map_err(|e| super::crypto_refusal(&e))?;
    c.check(
        "envelope: shared secret",
        b64u_encode(*ss) == s(&v, "shared_secret")?,
    );
    c.check(
        "envelope: key",
        b64u_encode(blake2b256(&[
            envelope::CONTEXT.as_bytes(),
            &[0],
            ss.as_slice(),
            &e.public_key(),
            &rpk,
        ])) == s(&v, "key")?,
    );
    c.check(
        "envelope: padded length",
        envelope::pad(&plaintext).map(|p| p.len() as u64) == v["padded_len"].as_u64(),
    );
    c.check(
        "envelope: JCS header",
        env.h.canonical() == s(&v, "jcs_header")?.as_bytes(),
    );
    c.check(
        "envelope: ciphertext byte for byte",
        env.ct == s(want, "ct")?,
    );
    c.check(
        "envelope: signature byte for byte",
        env.sig == s(want, "sig")?,
    );
    c.check("envelope: whole envelope", &env.to_value() == want);
    c.check(
        "envelope: envelope.valid.json is the vector's envelope",
        &parse(ENVELOPE_VALID) == want,
    );

    // The split seal gives the same envelope with the same signature.
    let from = sender.device_id();
    let unsigned = seal_unsigned_with_randomness(
        &UnsignedSealParams {
            from: &from,
            to: &to,
            recipient_enc_pk: &rpk,
            id: params.id.clone(),
            ts: params.ts,
            ttl: params.ttl,
        },
        &plaintext,
        &esk,
        &nonce,
    )
    .map_err(|e| seal_refusal(&e))?;
    let sig = sender.sign_with_context(
        envelope::CONTEXT,
        &signed_bytes(&unsigned.header().canonical(), s(want, "ct")?),
    );
    c.check(
        "envelope: split seal, then attach, byte for byte",
        unsigned
            .attach_signature(&sig)
            .is_ok_and(|e| &e.to_value() == want),
    );
    Ok(())
}

fn signed_bytes(jcs_header: &[u8], ct: &str) -> Vec<u8> {
    let mut m = jcs_header.to_vec();
    m.push(b'\n');
    m.extend_from_slice(ct.as_bytes());
    m
}

fn pairing_vector(c: &mut Checks) -> R<()> {
    let v = parse(PAIRING_VECTOR);
    let secret = PairingSecret::from_bytes(fixed(&v, "secret")?);
    let token = secret.relay_token();
    c.check(
        "pairing: relay token",
        token.to_b64u() == s(&v, "relay_token")?,
    );
    let t = &v["transcript"];
    let name = |k: &str| t[k].as_str().filter(|n| !n.is_empty()).map(str::to_owned);
    let transcript = Transcript {
        inviter: device(t, "inviter")?,
        inviter_enc_pk: fixed(t, "inviter_enc_pk")?,
        inviter_name: name("inviter_name"),
        joiner: device(t, "joiner")?,
        joiner_enc_pk: fixed(t, "joiner_enc_pk")?,
        joiner_name: name("joiner_name"),
        relay: s(t, "relay")?.to_owned(),
        token,
    };
    let jcs = transcript.to_jcs();
    c.check(
        "pairing: JCS transcript",
        jcs == s(&v, "jcs_transcript")?.as_bytes(),
    );
    c.check(
        "pairing: request proof",
        b64u_encode(secret.request_proof(&transcript)) == s(&v, "request_proof")?,
    );
    c.check(
        "pairing: accept proof",
        b64u_encode(secret.accept_proof(&transcript)) == s(&v, "accept_proof")?,
    );
    let n = |v: &Value, k: &str| Nonce::parse(s(v, k)?).ok_or_else(|| bad(k.to_owned()));
    let (ni, nj) = (n(&v, "nonce_inviter")?, n(&v, "nonce_joiner")?);
    c.check(
        "pairing: commitment",
        Commitment::compute(&nj, &jcs).to_b64u() == s(&v, "commit")?,
    );
    c.check(
        "pairing: code hash",
        b64u_encode(code_hash(&jcs, &ni, &nj)) == s(&v, "h")?,
    );
    let code = SafetyCode::compute(&jcs, &ni, &nj);
    c.check(
        "pairing: safety code words",
        json!(code.indices()) == v["safety_code_indices"]
            && json!(code.words()) == v["safety_code_words"],
    );
    let rv = &v["reverify"];
    let t = &rv["transcript"];
    let rt = ReverifyTranscript {
        initiator: device(t, "initiator")?,
        initiator_kid: s(t, "initiator_kid")?
            .parse()
            .map_err(|_| bad("initiator_kid"))?,
        responder: device(t, "responder")?,
        responder_kid: s(t, "responder_kid")?
            .parse()
            .map_err(|_| bad("responder_kid"))?,
        session: s(t, "session")?.parse().map_err(|_| bad("session"))?,
    };
    let rjcs = rt.to_jcs();
    let (nr, np) = (n(rv, "nonce_initiator")?, n(rv, "nonce_responder")?);
    c.check(
        "pairing: re-verification transcript",
        rjcs == s(rv, "jcs_transcript")?.as_bytes(),
    );
    c.check(
        "pairing: re-verification commitment",
        Commitment::compute(&nr, &rjcs).to_b64u() == s(rv, "commit")?,
    );
    c.check(
        "pairing: re-verification code hash",
        b64u_encode(code_hash(&rjcs, &np, &nr)) == s(rv, "h")?,
    );
    c.check(
        "pairing: re-verification safety code words",
        json!(SafetyCode::compute(&rjcs, &np, &nr).words()) == rv["safety_code_words"],
    );
    Ok(())
}

fn blob_vector(c: &mut Checks) -> R<()> {
    let v = parse(BLOB_VECTOR);
    let key: [u8; 32] = fixed(&v, "key")?;
    let prefix: [u8; 19] = fixed(&v, "nonce_prefix")?;
    for case in v["cases"].as_array().ok_or_else(|| bad("cases"))? {
        let name = format!("blob: {}", s(case, "name")?);
        let r: BlobRef =
            serde_json::from_value(case["ref"].clone()).map_err(|_| bad("blob ref"))?;
        let pt: Vec<u8> = match case["plaintext_utf8"].as_str() {
            Some(t) => t.as_bytes().to_vec(),
            None => (0..u(case, "plaintext_length")?)
                .map(|i| u8::try_from(i % 251).expect("below 251"))
                .collect(),
        };
        let mut ct = Vec::new();
        let mut sealer = BlobSealer::with_randomness(&key, &prefix);
        let sealed = sealer.update(&pt, &mut ct).is_ok() && sealer.finish(&mut ct).is_ok();
        let same = sealed
            && match case["ciphertext"].as_str() {
                Some(want) => b64u_encode(&ct) == want,
                None => {
                    let tags = case["chunk_tags"]
                        .as_array()
                        .ok_or_else(|| bad("chunk_tags"))?;
                    let tag = |i: usize| tags[i].as_str().and_then(|t| b64u_decode(t).ok());
                    let first = HEADER_LEN + CHUNK;
                    ct.len() as u64 == u(case, "ciphertext_length")?
                        && b64u_encode(Sha256::digest(&ct)) == s(case, "ciphertext_sha256")?
                        && Some(ct[..HEADER_LEN].to_vec()) == bytes(case, "header").ok()
                        && Some(ct[first..first + TAG].to_vec()) == tag(0)
                        && Some(ct[ct.len() - TAG..].to_vec()) == tag(1)
                }
            };
        c.check(format!("{name}: sealed byte for byte"), same);
        c.check(
            format!("{name}: opens"),
            blob::open(&ct, &r, u64::MAX).is_ok_and(|p| p == pt),
        );
    }
    Ok(())
}

fn jcs_vector(c: &mut Checks) -> R<()> {
    let v = parse(JCS_VECTOR);
    let all = |k: &str| v[k].as_array().cloned().unwrap_or_default();
    for (i, case) in all("canonical").iter().enumerate() {
        let input = case["input"].as_str().unwrap_or("");
        let ok = serde_json::from_str::<Value>(input)
            .ok()
            .and_then(|value| jcs::to_string(&value).ok())
            .is_some_and(|out| Some(out.as_str()) == case["jcs"].as_str());
        c.check(format!("jcs: canonical case {}", i + 1), ok);
    }
    for (i, case) in all("rejected").iter().enumerate() {
        let input = case["input"].as_str().unwrap_or("");
        let refused =
            !serde_json::from_str::<Value>(input).is_ok_and(|value| jcs::to_vec(&value).is_ok());
        c.check(format!("jcs: rejected case {}", i + 1), refused);
    }
    for (i, x) in all("base64url_rejected").iter().enumerate() {
        c.check(
            format!("jcs: non-canonical base64url {}", i + 1),
            b64u_decode(x.as_str().unwrap_or("")).is_err(),
        );
    }
    Ok(())
}

fn statement_vector(c: &mut Checks) -> R<()> {
    let file = parse(STATEMENT);
    let a = DeviceKey::from_seed(&seed("device A"));
    let enc = EncryptionSecret::from_bytes(seed("enc A"));
    let at: Timestamp = "2026-11-12T14:00:00Z"
        .parse()
        .map_err(|_| bad("created_at"))?;
    c.check(
        "statement: signs byte for byte",
        EncKeyStatement::sign(&a, &enc.public_key(), at).to_value() == file,
    );
    let unsigned = EncKeyStatement::unsigned(&a.device_id(), &enc.public_key(), at);
    let sig = a.sign_with_context(
        batonly_core::crypto::ENC_KEY_CONTEXT,
        &unsigned.signing_input()[batonly_core::crypto::ENC_KEY_CONTEXT.len() + 1..],
    );
    c.check(
        "statement: outside signer, byte for byte",
        unsigned
            .attach_signature(&sig)
            .is_ok_and(|st| st.to_value() == file),
    );
    c.check(
        "statement: verifies",
        EncKeyStatement::verify(&file, &a.device_id()).is_ok(),
    );
    Ok(())
}

fn vector_inputs() -> R<Value> {
    let v = parse(ENVELOPE_VECTOR);
    let a = seed("device A");
    Ok(json!({
        "plaintext": b64u_encode(vector_plaintext()),
        "payload": v["payload"],
        "sender_seed": v["sender"]["ed25519_seed"],
        "from": v["sender"]["device_id"],
        "to": v["recipient"]["device_id"],
        "device_a_seed": b64u_encode(a),
        "device_a": DeviceKey::from_seed(&a).device_id().as_str(),
        "recipient_sk": v["recipient"]["x25519_sk"],
        "recipient_enc_pk": v["recipient"]["enc_pk"],
        "esk": v["ephemeral_x25519_sk"],
        "nonce": v["nonce"],
        "envelope": v["envelope"],
        "envelope_text": ENVELOPE_VALID,
        "statement": parse(STATEMENT),
        // The file vector, for the page's own file ops (C68).
        "blob": parse(BLOB_VECTOR),
    }))
}

/// `seal` with fixed randomness: `{from, to, recipient_enc_pk, id, ts, ttl,
/// plaintext, esk, nonce}` -> `{id, signing_input}`.
fn test_seal_fixed(st: &mut State, v: &Value) -> R<Value> {
    let from = device(v, "from")?;
    let to = device(v, "to")?;
    let rpk: [u8; 32] = fixed(v, "recipient_enc_pk")?;
    let unsigned = seal_unsigned_with_randomness(
        &UnsignedSealParams {
            from: &from,
            to: &to,
            recipient_enc_pk: &rpk,
            id: s(v, "id")?.parse().map_err(|_| bad("id"))?,
            ts: u(v, "ts")?,
            ttl: u(v, "ttl")?,
        },
        &bytes(v, "plaintext")?,
        &fixed(v, "esk")?,
        &fixed(v, "nonce")?,
    )
    .map_err(|e| seal_refusal(&e))?;
    Ok(hold_seal(st, unsigned, Vec::new()))
}

// ---------- refusals ----------

/// One `open` request on device A, as the vector's recipient, at the
/// vector's time.
fn open_request(name: &str, envelope: &str) -> Map<String, Value> {
    let v = parse(ENVELOPE_VECTOR);
    let ts = v["envelope"]["h"]["ts"].as_u64().expect("ts");
    let mut m = Map::new();
    m.insert("name".into(), json!(name));
    m.insert("op".into(), json!("open"));
    m.insert(
        "device_id".into(),
        json!(DeviceKey::from_seed(&seed("device A")).device_id().as_str()),
    );
    m.insert("envelope".into(), json!(envelope));
    m.insert("paired".into(), json!([v["sender"]["device_id"]]));
    m.insert("state".into(), Value::Null);
    m.insert("now".into(), json!(ts));
    m
}

fn with(mut m: Map<String, Value>, k: &str, x: Value) -> Value {
    m.insert(k.into(), x);
    Value::Object(m)
}

/// The vector's envelope with one header member changed (not re-signed).
fn edit_header(k: &str, x: Value) -> String {
    let mut e = parse(ENVELOPE_VALID);
    e["h"][k] = x;
    e.to_string()
}

/// A new envelope from the vector's sender to device A, signed: for the
/// refusals past the signature check.
fn sealed(kind: &str, rpk: &[u8; 32], tweak: impl FnOnce(&mut Envelope, &DeviceKey)) -> R<String> {
    let v = parse(ENVELOPE_VECTOR);
    let sender = DeviceKey::from_seed(&fixed(&v["sender"], "ed25519_seed")?);
    let to = device(&v["recipient"], "device_id")?;
    let ts = u(&v["envelope"]["h"], "ts")?;
    let now = Timestamp::from_unix_millis(i64::try_from(ts).map_err(|_| bad("ts"))?);
    let id = envelope::new_envelope_id(now).map_err(|e| super::crypto_refusal(&e))?;
    let mut body = Map::new();
    body.insert("x".into(), json!(1));
    let payload = Payload::new(7, kind, body);
    let mut env = envelope::seal_payload(
        &SealParams {
            sender: &sender,
            to: &to,
            recipient_enc_pk: rpk,
            id,
            ts,
            ttl: 3600,
        },
        &payload,
    )
    .map_err(|e| seal_refusal(&e))?;
    tweak(&mut env, &sender);
    Ok(String::from_utf8(env.to_vec()).expect("UTF-8"))
}

/// Sign `env` again after a change.
fn resign(env: &mut Envelope, sender: &DeviceKey) {
    let sig = sender.sign_with_context(
        envelope::CONTEXT,
        &signed_bytes(&env.h.canonical(), &env.ct),
    );
    env.sig = b64u_encode(sig);
}

/// `[{name, op: "open", ...request}]`: each case is an `open` request as
/// the page sends it, opened as device A (load its ring first:
/// `test_key_from_secret` with the vector's recipient key). A case with
/// `"replay": true` is opened twice, the second time with the state the
/// first returned. The codes each must give are in
/// tests/refusals.expect.json.
fn refusal_cases() -> R<Value> {
    let v = parse(ENVELOPE_VECTOR);
    let ts = u(&v["envelope"]["h"], "ts")?;
    let ttl = u(&v["envelope"]["h"], "ttl")?;
    let rpk: [u8; 32] = fixed(&v["recipient"], "enc_pk")?;
    let other_pk = EncryptionSecret::from_bytes(seed("not device A's key")).public_key();
    let valid = ENVELOPE_VALID;
    let o = open_request;
    let mut cases = vec![
        Value::Object(o("valid", valid)),
        with(o("replay", valid), "replay", json!(true)),
        Value::Object(o("not JSON", "{\"h\":")),
        Value::Object(o(
            "duplicate members",
            &valid.replacen("\"ct\":", "\"ct\": \"x\", \"ct\":", 1),
        )),
        Value::Object(o(
            "larger than a relay frame",
            &" ".repeat(envelope::MAX_FRAME_BYTES + 1),
        )),
        Value::Object(o("no signature", &{
            let mut e = parse(valid);
            e.as_object_mut().expect("object").remove("sig");
            e.to_string()
        })),
        Value::Object(o(
            "unknown header member",
            &edit_header("task_id", json!("tsk_1")),
        )),
        Value::Object(o("ttl below 60 s", &edit_header("ttl", json!(30)))),
        Value::Object(o("short nonce", &edit_header("nonce", json!("AAAA")))),
        Value::Object(o("version 2", &edit_header("v", json!(2)))),
        Value::Object(o(
            "another algorithm",
            &edit_header("alg", json!("aes-256-gcm")),
        )),
        Value::Object(o(
            "for another device",
            &edit_header("to", json!(v["sender"]["device_id"])),
        )),
        with(o("sender not paired", valid), "paired", json!([])),
        Value::Object(o("signature tampered", &{
            let mut e = parse(valid);
            let sig = e["sig"].as_str().expect("sig");
            let flipped = if sig.starts_with('A') { "B" } else { "A" };
            e["sig"] = json!(format!("{flipped}{}", &sig[1..]));
            e.to_string()
        })),
        Value::Object(o("ciphertext tampered, not re-signed", &{
            let mut e = parse(valid);
            let ct = e["ct"].as_str().expect("ct");
            let flipped = if ct.starts_with('A') { "B" } else { "A" };
            e["ct"] = json!(format!("{flipped}{}", &ct[1..]));
            e.to_string()
        })),
        with(
            o("expired", valid),
            "now",
            json!(ts + ttl * 1000 + u64::try_from(envelope::SKEW_MS).expect("positive") + 1),
        ),
        with(
            o("from the future", valid),
            "now",
            json!(ts - u64::try_from(envelope::SKEW_MS).expect("positive") - 1),
        ),
        Value::Object(o(
            "sealed to an unknown key",
            &sealed("a2a.request", &other_pk, |_, _| {})?,
        )),
        Value::Object(o(
            "ciphertext tampered, re-signed",
            &sealed("a2a.request", &rpk, |e, k| {
                let mut ct = b64u_decode(&e.ct).expect("ct");
                ct[0] ^= 1;
                e.ct = b64u_encode(ct);
                resign(e, k);
            })?,
        )),
        Value::Object(o(
            "unknown payload type",
            &sealed("foo.bar", &rpk, |_, _| {})?,
        )),
        Value::Object(o(
            "payload type breaks the pattern",
            &sealed("Foo", &rpk, |_, _| {})?,
        )),
        with(
            with_map(
                o(
                    "joining: the inviter's pair.nonce",
                    &sealed("pair.nonce", &rpk, |_, _| {})?,
                ),
                "paired",
                json!([]),
            ),
            "joining_inviter",
            json!(v["sender"]["device_id"]),
        ),
        with(
            with_map(
                o(
                    "joining: a2a.request from the inviter",
                    &sealed("a2a.request", &rpk, |_, _| {})?,
                ),
                "paired",
                json!([]),
            ),
            "joining_inviter",
            json!(v["sender"]["device_id"]),
        ),
    ];
    // The low-order ephemeral key: an all-zero shared secret.
    cases.push(Value::Object(o(
        "low-order ephemeral key",
        &sealed("a2a.request", &rpk, |e, k| {
            e.h.epk = b64u_encode([0u8; 32]);
            resign(e, k);
        })?,
    )));
    Ok(Value::Array(cases))
}

fn with_map(mut m: Map<String, Value>, k: &str, x: Value) -> Map<String, Value> {
    m.insert(k.into(), x);
    m
}
