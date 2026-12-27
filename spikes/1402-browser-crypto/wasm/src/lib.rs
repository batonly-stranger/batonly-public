//! Spike #1402 (C1): batonly-core's cryptography built for the browser.
//!
//! Throwaway proof code; nothing here ships. One entry point, `bc_call`,
//! takes a JSON request `{"op": ..., ...}` in memory the page wrote and
//! leaves a JSON answer for the page to read (`bc_out_ptr`, `bc_out_len`).
//! No wasm-bindgen: the only import is `env.bc_random`, which the page backs
//! with `crypto.getRandomValues`.
//!
//! Ops:
//! - `vectors`: the repo's test vectors (envelope, pairing, blob, JCS) run
//!   through batonly-core itself, as its own tests do.
//! - `seal_split`: seal an envelope without the sender's private key, and
//!   return the bytes to sign, so the page can sign them with a WebCrypto
//!   key it cannot export.
//! - `open_with_ss`: open an envelope given the X25519 shared secret the
//!   page derived with a WebCrypto key it cannot export.
//! - `open_core_as_a`: batonly-core's own `envelope::open`, as the
//!   vector's device A, of an envelope the page assembled.
//! - `seal_core`: batonly-core's own `envelope::seal` from the vector's
//!   device B to any X25519 public key (one the page generated).
//! - `verify`: strict Ed25519 (`verify_strict`) of a context signature.
//! - `x25519`: a Diffie-Hellman, to cross-check WebCrypto's `deriveBits`.

#![allow(unsafe_code, clippy::missing_panics_doc)]

use std::cell::RefCell;

use batonly_core::blob::{self, BlobRef, BlobSealer, CHUNK, HEADER_LEN, TAG};
use batonly_core::crypto::{
    DeviceKey, EncKeyRing, EncryptionSecret, KeyId, blake2b256, context_message,
    verify_with_context,
};
use batonly_core::envelope::{
    self, Header, OpenContext, Payload, ReceiverState, SealParams, open, pad, seal_with_randomness,
    unpad,
};
use batonly_core::jcs;
use batonly_core::pairing::reverify::ReverifyTranscript;
use batonly_core::pairing::{Commitment, Nonce, PairingSecret, SafetyCode, Transcript, code_hash};
use batonly_core::types::{DeviceId, Timestamp, b64u_decode, b64u_encode};
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload as AeadPayload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const ENVELOPE_VECTOR: &str =
    include_str!("../../../../docs/protocol/examples/envelope.vector.json");
const ENVELOPE_VALID: &str = include_str!("../../../../docs/protocol/examples/envelope.valid.json");
const PAIRING_VECTOR: &str = include_str!("../../../../docs/protocol/examples/pairing.vector.json");
const BLOB_VECTOR: &str = include_str!("../../../../docs/protocol/examples/blob.vector.json");
const JCS_VECTOR: &str = include_str!("../../../../docs/protocol/examples/jcs.vector.json");

// ---------- memory interface ----------

#[link(wasm_import_module = "env")]
unsafe extern "C" {
    /// `crypto.getRandomValues` over `len` bytes at `ptr`; 0 on success.
    fn bc_random(ptr: *mut u8, len: usize) -> i32;
}

/// getrandom's custom backend (`.cargo/config.toml`): the page's CSPRNG.
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> Result<(), getrandom::Error> {
    // SAFETY: the import writes exactly `len` bytes at `dest`.
    if unsafe { bc_random(dest, len) } == 0 {
        Ok(())
    } else {
        Err(getrandom::Error::UNSUPPORTED)
    }
}

thread_local! {
    static IN: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static OUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Make room for a `len`-byte request and return where to write it.
#[unsafe(no_mangle)]
pub extern "C" fn bc_in(len: usize) -> *mut u8 {
    IN.with(|b| {
        let mut b = b.borrow_mut();
        b.clear();
        b.resize(len, 0);
        b.as_mut_ptr()
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn bc_out_ptr() -> *const u8 {
    OUT.with(|b| b.borrow().as_ptr())
}

#[unsafe(no_mangle)]
pub extern "C" fn bc_out_len() -> usize {
    OUT.with(|b| b.borrow().len())
}

/// Run the request in the input buffer; the answer goes to the output one.
#[unsafe(no_mangle)]
pub extern "C" fn bc_call() {
    let req = IN.with(|b| b.borrow().clone());
    let answer = match serde_json::from_slice::<Value>(&req) {
        Ok(v) => match dispatch(&v) {
            Ok(out) => json!({"ok": true, "out": out}),
            Err(e) => json!({"ok": false, "error": e}),
        },
        Err(e) => json!({"ok": false, "error": format!("request is not JSON: {e}")}),
    };
    OUT.with(|b| *b.borrow_mut() = answer.to_string().into_bytes());
}

type R<T> = Result<T, String>;

fn dispatch(v: &Value) -> R<Value> {
    match v["op"].as_str().unwrap_or("") {
        "vectors" => Ok(vectors()),
        "vector_inputs" => vector_inputs(),
        "seal_split" => seal_split(v),
        "open_with_ss" => open_with_ss(v),
        "open_core_as_a" => open_core_as_a(v),
        "seal_core" => seal_core(v),
        "verify" => verify(v),
        "x25519" => x25519(v),
        other => Err(format!("unknown op {other:?}")),
    }
}

// ---------- helpers ----------

fn s<'a>(v: &'a Value, k: &str) -> R<&'a str> {
    v[k].as_str().ok_or_else(|| format!("{k} missing"))
}

fn b<const N: usize>(v: &Value, k: &str) -> R<[u8; N]> {
    b64u_decode(s(v, k)?)
        .map_err(|_| format!("{k} is not base64url"))?
        .try_into()
        .map_err(|_| format!("{k} is not {N} bytes"))
}

fn u(v: &Value, k: &str) -> R<u64> {
    v[k].as_u64().ok_or_else(|| format!("{k} missing"))
}

/// validate.py's `seed(label)`.
fn seed(label: &str) -> [u8; 32] {
    blake2b256(&[b"batonly test vector: ", label.as_bytes()])
}

/// The vector's device A key and its encryption key ring (the recipient of
/// envelope.vector.json), valid from `now` minus a minute.
fn device_a(now: Timestamp) -> R<(DeviceKey, EncKeyRing)> {
    let v: Value = serde_json::from_str(ENVELOPE_VECTOR).map_err(|e| e.to_string())?;
    let a = DeviceKey::from_seed(&seed("device A"));
    let rsk = EncryptionSecret::from_bytes(b(&v["recipient"], "x25519_sk")?);
    let ring = EncKeyRing::with_current(&a, rsk, now.plus_seconds(-60));
    Ok((a, ring))
}

/// `JCS(h) || 0x0A || ASCII(ct)` (envelope.md § Signing).
fn signed_bytes(jcs_header: &[u8], ct: &str) -> Vec<u8> {
    let mut m = jcs_header.to_vec();
    m.push(b'\n');
    m.extend_from_slice(ct.as_bytes());
    m
}

/// The envelope key: `BLAKE2b-256("batonly-envelope-v1" || 0 || ss || epk || rpk)`.
fn envelope_key(ss: &[u8; 32], epk: &[u8; 32], rpk: &[u8; 32]) -> [u8; 32] {
    blake2b256(&[envelope::CONTEXT.as_bytes(), &[0], ss, epk, rpk])
}

// ---------- vectors ----------

struct Checks(Vec<Value>);

impl Checks {
    fn check(&mut self, name: &str, ok: bool) {
        self.0.push(json!({"name": name, "ok": ok}));
    }
}

fn vectors() -> Value {
    let mut c = Checks(Vec::new());
    for (name, f) in [
        ("envelope", envelope_vector as fn(&mut Checks) -> R<()>),
        ("pairing", pairing_vector),
        ("blob", blob_vector),
        ("jcs", jcs_vector),
    ] {
        if let Err(e) = f(&mut c) {
            c.0.push(json!({"name": format!("{name}: {e}"), "ok": false}));
        }
    }
    Value::Array(c.0)
}

/// Drop whitespace outside strings (as envelope_vector.rs does), giving the
/// exact payload bytes validate.py sealed.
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

fn envelope_vector(c: &mut Checks) -> R<()> {
    let v: Value = serde_json::from_str(ENVELOPE_VECTOR).map_err(|e| e.to_string())?;
    let want = &v["envelope"];
    let sender = DeviceKey::from_seed(&b(&v["sender"], "ed25519_seed")?);
    c.check(
        "envelope: sender device ID",
        sender.device_id().as_str() == s(&v["sender"], "device_id")?,
    );
    let to: DeviceId = s(&v["recipient"], "device_id")?.parse().map_err(|_| "to")?;
    let rsk = EncryptionSecret::from_bytes(b(&v["recipient"], "x25519_sk")?);
    let rpk: [u8; 32] = b(&v["recipient"], "enc_pk")?;
    c.check(
        "envelope: recipient public key and kid",
        rsk.public_key() == rpk && rsk.kid().as_str() == s(&v["recipient"], "kid")?,
    );
    let esk: [u8; 32] = b(&v, "ephemeral_x25519_sk")?;
    let nonce: [u8; 24] = b(&v, "nonce")?;
    let cmp = compact(ENVELOPE_VECTOR);
    let start = cmp.find("\"payload\":").ok_or("payload")? + "\"payload\":".len();
    let end = cmp.find(",\"jcs_header\":").ok_or("jcs_header")?;
    let plaintext = &cmp.as_bytes()[start..end];
    let params = SealParams {
        sender: &sender,
        to: &to,
        recipient_enc_pk: &rpk,
        id: s(&want["h"], "id")?.parse().map_err(|_| "id")?,
        ts: u(&want["h"], "ts")?,
        ttl: u(&want["h"], "ttl")?,
    };
    let env = seal_with_randomness(&params, plaintext, &esk, &nonce).map_err(|e| e.to_string())?;
    let e = EncryptionSecret::from_bytes(esk);
    let ss = e.diffie_hellman(&rpk).map_err(|e| e.to_string())?;
    c.check(
        "envelope: shared secret",
        b64u_encode(*ss) == s(&v, "shared_secret")?,
    );
    c.check(
        "envelope: key",
        b64u_encode(envelope_key(&ss, &e.public_key(), &rpk)) == s(&v, "key")?,
    );
    c.check(
        "envelope: padded length",
        pad(plaintext).map(|p| p.len() as u64) == v["padded_len"].as_u64(),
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
    let ts = Timestamp::from_unix_millis(i64::try_from(params.ts).map_err(|_| "ts")?);
    let (_, ring) = device_a(ts)?;
    let from = sender.device_id();
    let is_paired = move |d: &DeviceId| *d == from;
    let state = ReceiverState::default();
    let cx = OpenContext {
        me: &to,
        keys: &ring,
        is_paired: &is_paired,
        provisional: &envelope::no_provisional,
        state: &state,
        now: ts,
    };
    let opened = open(ENVELOPE_VALID.as_bytes(), &cx);
    c.check(
        "envelope: opens with envelope::open",
        opened.is_ok_and(|o| serde_json::to_value(&o.payload).ok().as_ref() == Some(&v["payload"])),
    );
    Ok(())
}

fn pairing_vector(c: &mut Checks) -> R<()> {
    let v: Value = serde_json::from_str(PAIRING_VECTOR).map_err(|e| e.to_string())?;
    let secret = PairingSecret::from_bytes(b(&v, "secret")?);
    let token = secret.relay_token();
    c.check(
        "pairing: relay token",
        token.to_b64u() == s(&v, "relay_token")?,
    );
    let t = &v["transcript"];
    let name = |k: &str| t[k].as_str().filter(|n| !n.is_empty()).map(str::to_owned);
    let transcript = Transcript {
        inviter: s(t, "inviter")?.parse().map_err(|_| "inviter")?,
        inviter_enc_pk: b(t, "inviter_enc_pk")?,
        inviter_name: name("inviter_name"),
        joiner: s(t, "joiner")?.parse().map_err(|_| "joiner")?,
        joiner_enc_pk: b(t, "joiner_enc_pk")?,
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
    let n = |k: &str| Nonce::parse(s(&v, k)?).ok_or_else(|| format!("{k} not a nonce"));
    let (ni, nj) = (n("nonce_inviter")?, n("nonce_joiner")?);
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
        initiator: s(t, "initiator")?.parse().map_err(|_| "initiator")?,
        initiator_kid: s(t, "initiator_kid")?
            .parse()
            .map_err(|_| "initiator_kid")?,
        responder: s(t, "responder")?.parse().map_err(|_| "responder")?,
        responder_kid: s(t, "responder_kid")?
            .parse()
            .map_err(|_| "responder_kid")?,
        session: s(t, "session")?.parse().map_err(|_| "session")?,
    };
    let rjcs = rt.to_jcs();
    let rn = |k: &str| Nonce::parse(s(rv, k)?).ok_or_else(|| format!("{k} not a nonce"));
    let (nr, np) = (rn("nonce_initiator")?, rn("nonce_responder")?);
    let rcode = SafetyCode::compute(&rjcs, &np, &nr);
    c.check(
        "pairing: re-verification",
        rjcs == s(rv, "jcs_transcript")?.as_bytes()
            && Commitment::compute(&nr, &rjcs).to_b64u() == s(rv, "commit")?
            && b64u_encode(code_hash(&rjcs, &np, &nr)) == s(rv, "h")?
            && json!(rcode.words()) == rv["safety_code_words"],
    );
    Ok(())
}

fn blob_vector(c: &mut Checks) -> R<()> {
    let v: Value = serde_json::from_str(BLOB_VECTOR).map_err(|e| e.to_string())?;
    let key: [u8; 32] = b(&v, "key")?;
    let prefix: [u8; 19] = b(&v, "nonce_prefix")?;
    for case in v["cases"].as_array().ok_or("cases")? {
        let name = format!("blob: {}", s(case, "name")?);
        let r: BlobRef = serde_json::from_value(case["ref"].clone()).map_err(|e| e.to_string())?;
        let pt: Vec<u8> = match case["plaintext_utf8"].as_str() {
            Some(t) => t.as_bytes().to_vec(),
            None => (0..u(case, "plaintext_length")?)
                .map(|i| (i % 251) as u8)
                .collect(),
        };
        let mut ct = Vec::new();
        let mut sealer = BlobSealer::with_randomness(&key, &prefix);
        sealer.update(&pt, &mut ct).map_err(|e| e.to_string())?;
        sealer.finish(&mut ct).map_err(|e| e.to_string())?;
        let same = match case["ciphertext"].as_str() {
            Some(want) => b64u_encode(&ct) == want,
            None => {
                let tags = case["chunk_tags"].as_array().ok_or("chunk_tags")?;
                let tag = |i: usize| tags[i].as_str().and_then(|t| b64u_decode(t).ok());
                let first = HEADER_LEN + CHUNK;
                ct.len() as u64 == u(case, "ciphertext_length")?
                    && b64u_encode(Sha256::digest(&ct)) == s(case, "ciphertext_sha256")?
                    && Some(ct[..HEADER_LEN].to_vec())
                        == s(case, "header").ok().and_then(|h| b64u_decode(h).ok())
                    && Some(ct[first..first + TAG].to_vec()) == tag(0)
                    && Some(ct[ct.len() - TAG..].to_vec()) == tag(1)
            }
        };
        c.check(&format!("{name}: sealed byte for byte"), same);
        c.check(
            &format!("{name}: opens"),
            blob::open(&ct, &r, u64::MAX).is_ok_and(|p| p == pt),
        );
    }
    Ok(())
}

fn jcs_vector(c: &mut Checks) -> R<()> {
    let v: Value = serde_json::from_str(JCS_VECTOR).map_err(|e| e.to_string())?;
    let all = |k: &str| v[k].as_array().cloned().unwrap_or_default();
    let canonical = all("canonical").iter().all(|case| {
        let input = case["input"].as_str().unwrap_or("");
        serde_json::from_str::<Value>(input)
            .ok()
            .and_then(|value| jcs::to_string(&value).ok())
            .is_some_and(|out| Some(out.as_str()) == case["jcs"].as_str())
    });
    c.check("jcs: canonical cases", canonical);
    let rejected = all("rejected").iter().all(|case| {
        let input = case["input"].as_str().unwrap_or("");
        !serde_json::from_str::<Value>(input).is_ok_and(|value| jcs::to_vec(&value).is_ok())
    });
    c.check("jcs: rejected cases", rejected);
    let b64 = all("base64url_rejected")
        .iter()
        .all(|x| b64u_decode(x.as_str().unwrap_or("")).is_err());
    c.check("jcs: non-canonical base64url rejected", b64);
    Ok(())
}

/// The envelope vector's inputs and outputs, for the page's own checks.
fn vector_inputs() -> R<Value> {
    let v: Value = serde_json::from_str(ENVELOPE_VECTOR).map_err(|e| e.to_string())?;
    let cmp = compact(ENVELOPE_VECTOR);
    let start = cmp.find("\"payload\":").ok_or("payload")? + "\"payload\":".len();
    let end = cmp.find(",\"jcs_header\":").ok_or("jcs_header")?;
    let a = DeviceKey::from_seed(&seed("device A"));
    Ok(json!({
        "plaintext": b64u_encode(&cmp.as_bytes()[start..end]),
        "payload": v["payload"],
        "sender_seed": v["sender"]["ed25519_seed"],
        "from": v["sender"]["device_id"],
        "to": v["recipient"]["device_id"],
        "device_a": a.device_id().as_str(),
        "recipient_sk": v["recipient"]["x25519_sk"],
        "rpk": v["recipient"]["enc_pk"],
        "esk": v["ephemeral_x25519_sk"],
        "nonce": v["nonce"],
        "shared_secret": v["shared_secret"],
        "envelope": v["envelope"],
        "envelope_text": ENVELOPE_VALID,
    }))
}

// ---------- the split: private keys stay in WebCrypto ----------

/// Seal without the sender's private key: everything but the signature.
/// With `esk` and `nonce` given (test vectors only) the randomness is fixed.
fn seal_split(v: &Value) -> R<Value> {
    let rpk: [u8; 32] = b(v, "rpk")?;
    let from: DeviceId = s(v, "from")?.parse().map_err(|_| "from")?;
    let to: DeviceId = s(v, "to")?.parse().map_err(|_| "to")?;
    let plaintext = b64u_decode(s(v, "plaintext")?).map_err(|_| "plaintext")?;
    let padded = pad(&plaintext).ok_or("payload too large")?;
    let (esk, nonce): ([u8; 32], [u8; 24]) = match (v.get("esk"), v.get("nonce")) {
        (Some(_), Some(_)) => (b(v, "esk")?, b(v, "nonce")?),
        _ => {
            let (mut e, mut n) = ([0u8; 32], [0u8; 24]);
            getrandom::fill(&mut e).map_err(|_| "rng")?;
            getrandom::fill(&mut n).map_err(|_| "rng")?;
            (e, n)
        }
    };
    let esk = EncryptionSecret::from_bytes(esk);
    let epk = esk.public_key();
    let ss = esk.diffie_hellman(&rpk).map_err(|e| e.to_string())?;
    let key = envelope_key(&ss, &epk, &rpk);
    let h = Header {
        v: envelope::VERSION,
        id: s(v, "id")?.parse().map_err(|_| "id")?,
        from,
        to,
        ts: u(v, "ts")?,
        ttl: u(v, "ttl")?,
        alg: envelope::ALG.to_owned(),
        rkid: KeyId::of(&rpk),
        epk: b64u_encode(epk),
        nonce: b64u_encode(nonce),
    };
    let aad = h.canonical();
    let ct = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| "key")?
        .encrypt(
            &XNonce::from(nonce),
            AeadPayload {
                msg: &padded,
                aad: &aad,
            },
        )
        .map_err(|_| "encrypt")?;
    let ct = b64u_encode(ct);
    let to_sign = context_message(envelope::CONTEXT, &signed_bytes(&aad, &ct));
    Ok(json!({
        "h": serde_json::to_value(&h).map_err(|e| e.to_string())?,
        "ct": ct,
        "to_sign": b64u_encode(to_sign),
    }))
}

/// Open with a shared secret the page derived: verify (strict Ed25519),
/// check the key ID, derive the key, decrypt, unpad.
fn open_with_ss(v: &Value) -> R<Value> {
    let env: Value = serde_json::from_str(s(v, "envelope")?).map_err(|e| e.to_string())?;
    let h = &env["h"];
    let aad = jcs::to_vec(h).map_err(|e| e.to_string())?;
    let ct = s(&env, "ct")?;
    let sig = b64u_decode(s(&env, "sig")?).map_err(|_| "sig")?;
    let from: DeviceId = s(h, "from")?.parse().map_err(|_| "from")?;
    verify_with_context(&from, envelope::CONTEXT, &signed_bytes(&aad, ct), &sig)
        .map_err(|e| e.to_string())?;
    let rpk: [u8; 32] = b(v, "rpk")?;
    if s(h, "rkid")? != KeyId::of(&rpk).as_str() {
        return Err("rkid is not this key's".into());
    }
    let ss: [u8; 32] = b(v, "ss")?;
    let epk: [u8; 32] = b(h, "epk")?;
    let nonce: [u8; 24] = b(h, "nonce")?;
    let key = envelope_key(&ss, &epk, &rpk);
    let ct = b64u_decode(ct).map_err(|_| "ct")?;
    let padded = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| "key")?
        .decrypt(
            &XNonce::from(nonce),
            AeadPayload {
                msg: &ct,
                aad: &aad,
            },
        )
        .map_err(|_| "decrypt failed")?;
    let plain = unpad(&padded).ok_or("bad padding")?;
    let payload: Value = serde_json::from_slice(plain).map_err(|e| e.to_string())?;
    Ok(payload)
}

/// batonly-core's own open, as the vector's device A, of an envelope from
/// `from` (treated as paired).
fn open_core_as_a(v: &Value) -> R<Value> {
    let text = s(v, "envelope")?;
    let env: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let ts = u(&env["h"], "ts")?;
    let now = Timestamp::from_unix_millis(i64::try_from(ts).map_err(|_| "ts")?);
    let (a, ring) = device_a(now)?;
    let me = a.device_id();
    let from: DeviceId = s(&env["h"], "from")?.parse().map_err(|_| "from")?;
    let is_paired = move |d: &DeviceId| *d == from;
    let state = ReceiverState::default();
    let cx = OpenContext {
        me: &me,
        keys: &ring,
        is_paired: &is_paired,
        provisional: &envelope::no_provisional,
        state: &state,
        now,
    };
    let opened = open(text.as_bytes(), &cx).map_err(|r| format!("{r:?}"))?;
    serde_json::to_value(&opened.payload).map_err(|e| e.to_string())
}

/// batonly-core's own seal, from the vector's device B, to `rpk`.
fn seal_core(v: &Value) -> R<Value> {
    let rpk: [u8; 32] = b(v, "rpk")?;
    let to: DeviceId = s(v, "to")?.parse().map_err(|_| "to")?;
    let sender = DeviceKey::from_seed(&seed("device B"));
    let ts = u(v, "ts")?;
    let id = envelope::new_envelope_id(Timestamp::from_unix_millis(
        i64::try_from(ts).map_err(|_| "ts")?,
    ))
    .map_err(|e| e.to_string())?;
    let payload: Payload =
        serde_json::from_value(v["payload"].clone()).map_err(|e| e.to_string())?;
    let params = SealParams {
        sender: &sender,
        to: &to,
        recipient_enc_pk: &rpk,
        id,
        ts,
        ttl: 3600,
    };
    let env = envelope::seal_payload(&params, &payload).map_err(|e| e.to_string())?;
    Ok(json!({"envelope": String::from_utf8(env.to_vec()).map_err(|e| e.to_string())?}))
}

fn verify(v: &Value) -> R<Value> {
    let signer: DeviceId = s(v, "device_id")?.parse().map_err(|_| "device_id")?;
    let msg = b64u_decode(s(v, "msg")?).map_err(|_| "msg")?;
    let sig = b64u_decode(s(v, "sig")?).map_err(|_| "sig")?;
    Ok(json!(
        verify_with_context(&signer, s(v, "ctx")?, &msg, &sig).is_ok()
    ))
}

fn x25519(v: &Value) -> R<Value> {
    let sk = EncryptionSecret::from_bytes(b(v, "sk")?);
    let pk: [u8; 32] = b(v, "pk")?;
    let ss = sk.diffie_hellman(&pk).map_err(|e| e.to_string())?;
    Ok(json!({"pub": b64u_encode(sk.public_key()), "ss": b64u_encode(*ss)}))
}
