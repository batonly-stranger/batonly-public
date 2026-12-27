"""Check the Batonly v1 protocol examples.

    uv run --with-requirements docs/protocol/requirements.txt python docs/protocol/validate.py          # check
    uv run --with-requirements docs/protocol/requirements.txt python docs/protocol/validate.py --write  # regenerate signatures and vectors

(CI installs the same pinned packages with `uv pip install --require-hashes`.)

Checks, and exits non-zero on any failure:
  1. every schema in schemas/ is a valid draft 2020-12 schema;
  2. every *.valid.json example validates against its schema, and every *.invalid.json (extra
     <stem>.<label>.invalid.json ones included) fails with exactly
     the errors (instance JSON pointer, schema keyword and, for `required`, the missing property)
     its *.invalid.expect.json lists, no more and no fewer;
  3. the JWS signatures on the grant (extra grant.<label>.valid.json ones included), Agent Card and usage
     record examples verify (agent-card.md#signing), with a protected segment that is exactly
     base64url(JCS({alg, typ, kid, bty})), and a re-encoded header does not count;
  4. the envelope test vector re-seals to the same bytes and opens to the same payload (envelope.md#sealing),
     the receiving checks fail with the codes envelope.md#receiving gives, and the padding rules hold;
  5. the pairing test vector (relay token, proofs over a transcript that binds the roles, names, keys,
     relay URL and token, the commitment and the safety-code hash over both nonces, its indices and
     their BIP-39 English words, and the same for a re-verification) recomputes (pairing.md), and the embedded
     wordlist (wordlists/bip39-english.txt) is the published BIP-39 English list, by SHA-256;
  5a. the invite test vector (examples/invite.vector.json: handshake 3's relay token, transcript and proofs
     under their own -v3 labels) recomputes (invite.md), differs from what the six-word labels give for the
     same secret, and the invite link, invite.* and pair.open examples carry its values;
  5b. the card vector (examples/card.vector.json: sentences, gaps and notes with the built words or the
     refusal each gives, the free-text limits, the characters allowed (emoji) and refused, the sentence
     record per grant and card, and rules 2, 3 and 8 against the cards example) recomputes (card.md), and
     the card pass examples build against the cards example's sentences;
  6. the relay auth example (relay-client-frame.valid.json) is signed over the hello example's nonce and
     relay_id (relay.md#device-auth), and the push example carries envelope.valid.json;
  7. the encryption key statement example is signed by its device and consistent (pairing.md#device-identity);
  8. the canonical JSON vector (examples/jcs.vector.json) canonicalises as listed, and its rejected
     inputs are rejected (README.md#conventions). The Rust tests check the same file;
  9. the blob vector (examples/blob.vector.json) re-seals to the same bytes and opens, the blob reference
     example carries its short case, and tampered, reordered, truncated or extended blobs, the wrong key
     and the wrong hash are all rejected (envelope.md#large-payloads-and-blobs), and every batonly-blob: part
     in the other examples matches blob-ref.schema.json. The Rust tests check the same file;
 10. the stream vector (examples/stream.vector.json): stream IDs, per-direction keys and sealed frames
     recompute (mode3.md#32-frames-and-encryption), every frame opens to its inner frame, and a flipped
     bit, another sid, another connection or the other direction's key fail. The Rust tests check the
     same file.

JSON is read strictly, as the Rust side reads it: `-0`, integers outside ±(2^53 - 1), NaN and
Infinity are errors, and base64url must be canonical (no padding, no stray characters, zero
trailing bits).

All keys here are TEST KEYS derived from public strings. Never use them for anything else.
"""

import base64
import datetime
import hashlib
import json
import pathlib
import re
import sys

import jsonschema
import nacl.bindings as sodium
import nacl.signing
from referencing import Registry, Resource

ROOT = pathlib.Path(__file__).resolve().parent
SCHEMAS = ROOT / "schemas"
EXAMPLES = ROOT / "examples"

# (schema file, JSON pointer inside it or "", example stem). Examples are <stem>.valid.json,
# <stem>.invalid.json (with <stem>.invalid.expect.json) and optional extra <stem>.<label>.valid.json and
# <stem>.<label>.invalid.json (with <stem>.<label>.invalid.expect.json).
CASES = [
    ("envelope.schema.json", "", "envelope"),
    ("payload.schema.json", "", "payload"),
    ("payload.schema.json", "", "payload-tunnel"),
    ("payload.schema.json", "", "payload-mode3"),
    ("payload.schema.json", "", "payload-invite"),
    ("payload.schema.json", "", "payload-card"),
    ("grant.schema.json", "", "grant"),
    ("agent-card-extension.schema.json", "", "agent-card-extension"),
    ("agent-card-extension.schema.json", "#/$defs/agent_card", "agent-card"),
    ("usage-record.schema.json", "", "usage-record"),
    ("pairing-payload.schema.json", "", "pairing-payload"),
    ("relay-client-frame.schema.json", "", "relay-client-frame"),
    ("relay-server-frame.schema.json", "", "relay-server-frame"),
    ("enc-key-statement.schema.json", "", "enc-key-statement"),
    ("blob-ref.schema.json", "", "blob-ref"),
]
SIGNED = [("grant", "grant", "provider"), ("usage-record", "usage-record", "provider")]


# ---------- encoding helpers ----------

MAX_SAFE_INTEGER = 2**53 - 1
B64U = re.compile(r"[A-Za-z0-9_-]*")


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s: str) -> bytes:
    """Strict base64url without padding: rejects padding, other characters and non-zero trailing bits."""
    if not B64U.fullmatch(s) or len(s) % 4 == 1:
        raise ValueError(f"not base64url: {s!r}")
    out = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64u(out) != s:
        raise ValueError(f"non-canonical base64url: {s!r}")
    return out


def jcs(obj) -> bytes:
    """RFC 8785 for Batonly documents: no floats, integers within +-(2^53 - 1), ASCII keys, so sorted
    compact JSON is canonical."""
    def check(o):
        if isinstance(o, float):
            raise ValueError("floats are not allowed in signed documents")
        if isinstance(o, int) and not isinstance(o, bool) and abs(o) > MAX_SAFE_INTEGER:
            raise ValueError("integer out of the safe range")
        if isinstance(o, dict):
            for k, v in o.items():
                if not k.isascii():
                    raise ValueError("keys must be ASCII")
                check(v)
        if isinstance(o, list):
            for v in o:
                check(v)
    check(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def strict_int(text: str) -> int:
    if text == "-0":
        raise ValueError("-0 is not an integer in Batonly JSON")
    n = int(text)
    if abs(n) > MAX_SAFE_INTEGER:
        raise ValueError(f"integer {text} is out of the safe range")
    return n


def strict_constant(name: str):
    raise ValueError(f"{name} is not JSON")


def loads(text: str):
    """Parse JSON as the Rust side does: no -0, no integers beyond 2^53 - 1, no NaN or Infinity."""
    return json.loads(text, parse_int=strict_int, parse_constant=strict_constant)


def load(path: pathlib.Path):
    return loads(path.read_text())


def dump(path: pathlib.Path, obj) -> None:
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n")


# ---------- test keys ----------

def seed(label: str) -> bytes:
    return hashlib.blake2b(("batonly test vector: " + label).encode(), digest_size=32).digest()


def device(who: str):
    sk = nacl.signing.SigningKey(seed("device " + who))
    enc_sk = seed("enc " + who)
    enc_pk = sodium.crypto_scalarmult_base(enc_sk)
    return {
        "sk": sk,
        "id": b64u(bytes(sk.verify_key)),
        "enc_sk": enc_sk,
        "enc_pk": enc_pk,
        "kid": b64u(hashlib.blake2b(enc_pk, digest_size=32).digest()[:8]),
    }


A, B = device("A"), device("B")
DEVICES = {A["id"]: A, B["id"]: B}


# ---------- JWS (agent-card.md#signing) ----------

def jws_sign(doc: dict, dev: dict, bty: str) -> dict:
    body = {k: v for k, v in doc.items() if k != "signatures"}
    protected = b64u(jcs({"alg": "EdDSA", "typ": "JOSE", "kid": dev["id"], "bty": bty}))
    signing_input = (protected + "." + b64u(jcs(body))).encode()
    sig = dev["sk"].sign(signing_input).signature
    return {**doc, "signatures": [{"protected": protected, "signature": b64u(sig)}]}


def jws_verify(doc: dict, kid: str, bty: str) -> None:
    body = {k: v for k, v in doc.items() if k != "signatures"}
    # The protected segment must be exactly this string: no other encoding of the header counts.
    expected = b64u(jcs({"alg": "EdDSA", "typ": "JOSE", "kid": kid, "bty": bty}))
    ok = 0
    for s in doc["signatures"]:
        if s["protected"] != expected:
            continue
        vk = nacl.signing.VerifyKey(unb64u(kid))
        vk.verify((s["protected"] + "." + b64u(jcs(body))).encode(), unb64u(s["signature"]))
        ok += 1
    if ok != 1:
        raise ValueError(f"expected exactly one valid {bty} signature by {kid}, found {ok}")


# ---------- envelopes (envelope.md) ----------

BUCKETS = [256, 1024, 4096, 16384, 65536, 262144 - 16]
CTX_ENV = b"batonly-envelope-v1"


def pad(p: bytes) -> bytes:
    size = next(b for b in BUCKETS if b >= len(p) + 1)
    return p + b"\x80" + b"\x00" * (size - len(p) - 1)


class EnvelopeError(ValueError):
    """A receiving failure with its errors.md code."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def unpad(p: bytes) -> bytes:
    """Strict: exactly one bucket long, the smallest that fits, ending 0x80 then zeros (envelope.md#padding)."""
    if len(p) not in BUCKETS:
        raise EnvelopeError("envelope.malformed")
    i = len(p.rstrip(b"\x00"))
    if i == 0 or p[i - 1] != 0x80:
        raise EnvelopeError("envelope.malformed")
    b = BUCKETS.index(len(p))
    if b > 0 and i <= BUCKETS[b - 1]:
        raise EnvelopeError("envelope.malformed")  # fits a smaller bucket
    return p[: i - 1]


def envelope_key(ss: bytes, epk: bytes, rpk: bytes) -> bytes:
    if ss == bytes(32):
        raise ValueError("all-zero shared secret")
    return hashlib.blake2b(CTX_ENV + b"\x00" + ss + epk + rpk, digest_size=32).digest()


def seal(payload: dict, sender: dict, recipient: dict, env_id: str, ts: int, ttl: int, esk: bytes, nonce: bytes):
    epk = sodium.crypto_scalarmult_base(esk)
    h = {"v": 1, "id": env_id, "from": sender["id"], "to": recipient["id"], "ts": ts, "ttl": ttl,
         "alg": "x25519-blake2b-xchacha20poly1305", "rkid": recipient["kid"], "epk": b64u(epk), "nonce": b64u(nonce)}
    ss = sodium.crypto_scalarmult(esk, recipient["enc_pk"])
    k = envelope_key(ss, epk, recipient["enc_pk"])
    pt = pad(json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode())
    ct = b64u(sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(pt, jcs(h), nonce, k))
    sig = sender["sk"].sign(CTX_ENV + b"\n" + jcs(h) + b"\n" + ct.encode()).signature
    return {"h": h, "ct": ct, "sig": b64u(sig)}, {"shared_secret": b64u(ss), "key": b64u(k), "padded_len": len(pt)}


def open_envelope(env: dict, recipient: dict) -> dict:
    """Receiving steps 2, 3, 5, 8, 9 in the checklist's order and codes (envelope.md#receiving).
    Shape (1), pairing (4), freshness (6), replay (7) and payload checks (10) are the implementations' job."""
    h = env["h"]
    if h["v"] != 1:
        raise EnvelopeError("envelope.unsupported_version")
    if h["alg"] != "x25519-blake2b-xchacha20poly1305":
        raise EnvelopeError("envelope.unsupported_alg")
    if h["to"] != recipient["id"]:
        raise EnvelopeError("envelope.misrouted")
    try:
        vk = nacl.signing.VerifyKey(unb64u(h["from"]))
        vk.verify(CTX_ENV + b"\n" + jcs(h) + b"\n" + env["ct"].encode(), unb64u(env["sig"]))
    except Exception as e:  # noqa: BLE001 - any verification failure
        raise EnvelopeError("envelope.bad_signature") from e
    if h["rkid"] != recipient["kid"]:
        raise EnvelopeError("envelope.stale_key")
    epk = unb64u(h["epk"])
    try:
        k = envelope_key(sodium.crypto_scalarmult(recipient["enc_sk"], epk), epk, recipient["enc_pk"])
        pt = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(unb64u(env["ct"]), jcs(h), unb64u(h["nonce"]), k)
    except Exception as e:  # noqa: BLE001 - AEAD failure or all-zero shared secret
        raise EnvelopeError("envelope.decrypt_failed") from e
    return json.loads(unpad(pt))


def resign(env: dict, sender: dict) -> dict:
    sig = sender["sk"].sign(CTX_ENV + b"\n" + jcs(env["h"]) + b"\n" + env["ct"].encode()).signature
    return {**env, "sig": b64u(sig)}


def check_receiving_codes(env: dict) -> None:
    """Each mutation fails with the code the checklist gives, in the checklist's order."""
    def expect(code, e):
        try:
            open_envelope(e, A)
        except EnvelopeError as err:
            if err.code != code:
                raise ValueError(f"expected {code}, got {err.code}") from err
            return
        raise ValueError(f"expected {code}, but it opened")

    h = env["h"]
    # Unknown alg is rejected before the signature (still the vector's) or decryption.
    expect("envelope.unsupported_alg", {**env, "h": {**h, "alg": "aes-256-gcm"}})
    expect("envelope.misrouted", resign({**env, "h": {**h, "to": B["id"]}}, B))
    expect("envelope.bad_signature", {**env, "h": {**h, "ttl": h["ttl"] + 1}})
    expect("envelope.stale_key", resign({**env, "h": {**h, "rkid": "AAAAAAAAAAA"}}, B))
    ct = bytearray(unb64u(env["ct"]))
    ct[0] ^= 1
    expect("envelope.decrypt_failed", resign({**env, "ct": b64u(bytes(ct))}, B))
    expect("envelope.decrypt_failed", resign({**env, "h": {**h, "epk": b64u(bytes(32))}}, B))


def check_padding() -> None:
    for n, size in [(0, 256), (255, 256), (256, 1024), (262127, 262128)]:
        p = bytes(n)
        if len(pad(p)) != size or unpad(pad(p)) != p:
            raise ValueError(f"pad/unpad of {n} bytes")
    good = pad(b"{}")
    bad = [good[:-1], good[:2] + b"\x81" + good[3:], b"{}\x80" + bytes(1021), bytes(256)]
    for p in bad:
        try:
            unpad(p)
        except EnvelopeError:
            continue
        raise ValueError("non-canonical padding accepted")


def ms(iso: str) -> int:
    return int(datetime.datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp() * 1000)


VECTOR_PAYLOAD = {
    "v": 1,
    "seq": 42,
    "type": "a2a.event",
    "body": {
        "a2a_version": "1.0",
        "event": {"statusUpdate": {
            "taskId": "tsk_8f2c1e",
            "contextId": "019a7a3e-5c00-7000-8000-0000000000c1",
            "status": {
                "state": "TASK_STATE_FAILED",
                "timestamp": "2026-11-12T14:02:30Z",
                "message": {"messageId": "019a7a3e-5c00-7000-8000-0000000000f1", "role": "ROLE_AGENT",
                            "parts": [{"text": "B's computer restarted at 14:02. You can resubmit this task."}]},
            },
            "metadata": {"https://batonly.ai/ext/task/v1": {
                "reason": "interrupted", "resubmittable": True, "interrupted_at": "2026-11-12T14:02:11Z",
                "side_effects_possible": True, "runtime_may_continue": False, "attempt": 1,
                "detail": "B's computer restarted at 14:02"}},
        }},
    },
}
VECTOR_HEADER = {"id": "019a7a3e-5c00-7000-8000-000000000001", "ts": ms("2026-11-12T14:02:30Z"), "ttl": 604800}


def build_envelope_vector():
    esk, nonce = seed("ephemeral"), seed("nonce")[:24]
    env, inter = seal(VECTOR_PAYLOAD, B, A, VECTOR_HEADER["id"], VECTOR_HEADER["ts"], VECTOR_HEADER["ttl"], esk, nonce)
    vector = {
        "description": "Envelope from B to A. TEST KEYS ONLY. X25519 secret keys are used as given (libsodium clamps them).",
        "sender": {"ed25519_seed": b64u(seed("device B")), "device_id": B["id"]},
        "recipient": {"device_id": A["id"], "x25519_sk": b64u(A["enc_sk"]), "enc_pk": b64u(A["enc_pk"]), "kid": A["kid"]},
        "ephemeral_x25519_sk": b64u(esk),
        "nonce": b64u(nonce),
        "payload": VECTOR_PAYLOAD,
        "jcs_header": jcs(env["h"]).decode(),
        **inter,
        "envelope": env,
    }
    return vector, env


# ---------- encryption key statement (pairing.md#device-identity) ----------

CTX_ENC_KEY = b"batonly-enc-key-v1"
STATEMENT_CREATED = "2026-11-12T14:00:00Z"
STATEMENT_EXPIRES = "2026-12-12T14:00:00Z"  # created_at + 30 days


def enc_key_statement(dev: dict) -> dict:
    st = {"device_id": dev["id"], "enc_pk": b64u(dev["enc_pk"]), "kid": dev["kid"],
          "created_at": STATEMENT_CREATED, "expires_at": STATEMENT_EXPIRES}
    return {**st, "sig": b64u(dev["sk"].sign(CTX_ENC_KEY + b"\n" + jcs(st)).signature)}


def verify_enc_key_statement(st: dict, pinned: str) -> None:
    body = {k: v for k, v in st.items() if k != "sig"}
    nacl.signing.VerifyKey(unb64u(pinned)).verify(CTX_ENC_KEY + b"\n" + jcs(body), unb64u(st["sig"]))
    if st["device_id"] != pinned:
        raise ValueError("statement names another device")
    if st["kid"] != b64u(hashlib.blake2b(unb64u(st["enc_pk"]), digest_size=32).digest()[:8]):
        raise ValueError("kid does not match enc_pk")
    if ms(st["expires_at"]) <= ms(st["created_at"]):
        raise ValueError("expires_at is not after created_at")


# ---------- pairing (pairing.md) ----------

def kblake(key: bytes, msg: bytes, n=32) -> bytes:
    return hashlib.blake2b(msg, digest_size=n, key=key).digest()


PAIRING_RELAY = "wss://relay.batonly.ai/v1/ws"

# The BIP-39 English wordlist (github.com/bitcoin/bips, bip-0039/english.txt, MIT), byte for byte.
# batonly-core embeds the same file and checks the same hash.
WORDLIST = ROOT / "wordlists" / "bip39-english.txt"
WORDLIST_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"


def bip39_words() -> list:
    raw = WORDLIST.read_bytes()
    if hashlib.sha256(raw).hexdigest() != WORDLIST_SHA256:
        raise ValueError("wordlists/bip39-english.txt is not the BIP-39 English wordlist")
    words = raw.decode("ascii").split("\n")
    if words[-1] != "" or len(words) != 2049:
        raise ValueError("wordlist must be 2048 LF-terminated lines")
    words = words[:-1]
    if words != sorted(set(words)) or not all(re.fullmatch("[a-z]{3,8}", w) for w in words):
        raise ValueError("wordlist must be 2048 sorted, unique, lowercase words")
    if len({w[:4] for w in words}) != 2048:
        raise ValueError("BIP-39 words are unique in their first four letters")
    return words


PAIRING_INVITER_NAME = "Sam's MacBook"
PAIRING_JOINER_NAME = "Alex's laptop"
REVERIFY_SESSION = "019a7a1e-6c00-7000-8000-000000000001"


def sas_words(h: bytes) -> list:
    """The first 66 bits of h, big-endian, as six 11-bit indices (pairing.md#safety-code)."""
    bits = int.from_bytes(h[:9], "big") >> (72 - 66)
    return [(bits >> (11 * (5 - i))) & 0x7FF for i in range(6)]


def sas(transcript: dict, committer_nonce: bytes, other_nonce: bytes) -> dict:
    """commit = BLAKE2b-256("batonly-sas-commit-v2" 0x00 nonce_committer JCS(t)),
    h = BLAKE2b-512("batonly-sas-v2" 0x00 JCS(t) nonce_other nonce_committer) (pairing.md#notation)."""
    t = jcs(transcript)
    commit = hashlib.blake2b(b"batonly-sas-commit-v2\x00" + committer_nonce + t, digest_size=32).digest()
    h = hashlib.blake2b(b"batonly-sas-v2\x00" + t + other_nonce + committer_nonce, digest_size=64).digest()
    indices = sas_words(h)
    return {"commit": b64u(commit), "h": b64u(h), "safety_code_indices": indices,
            "safety_code_words": [bip39_words()[i] for i in indices]}


def build_pairing_vector():
    s = seed("pairing secret")
    token = kblake(s, b"batonly-pair-relay-token-v1")
    transcript = {"handshake": 2, "purpose": "pair",
                  "inviter": B["id"], "inviter_enc_pk": b64u(B["enc_pk"]), "inviter_name": PAIRING_INVITER_NAME,
                  "joiner": A["id"], "joiner_enc_pk": b64u(A["enc_pk"]), "joiner_name": PAIRING_JOINER_NAME,
                  "relay": PAIRING_RELAY, "token": b64u(token)}
    nonce_i, nonce_j = seed("pairing nonce inviter"), seed("pairing nonce joiner")
    reverify = {"handshake": 2, "purpose": "reverify",
                "initiator": A["id"], "initiator_kid": A["kid"],
                "responder": B["id"], "responder_kid": B["kid"],
                "session": REVERIFY_SESSION}
    nonce_r, nonce_p = seed("reverify nonce initiator"), seed("reverify nonce responder")
    return {
        "description": "Inviter B, joiner A; re-verification initiator A, responder B. TEST KEYS AND NONCES ONLY. "
                       "Indices map to words in wordlists/bip39-english.txt.",
        "secret": b64u(s),
        "relay_token": b64u(token),
        "transcript": transcript,
        "jcs_transcript": jcs(transcript).decode(),
        "request_proof": b64u(kblake(s, b"batonly-pair-request-v2\x00" + jcs(transcript))),
        "accept_proof": b64u(kblake(s, b"batonly-pair-accept-v2\x00" + jcs(transcript))),
        "nonce_inviter": b64u(nonce_i),
        "nonce_joiner": b64u(nonce_j),
        **sas(transcript, nonce_j, nonce_i),
        "reverify": {
            "transcript": reverify,
            "jcs_transcript": jcs(reverify).decode(),
            "nonce_initiator": b64u(nonce_r),
            "nonce_responder": b64u(nonce_p),
            **sas(reverify, nonce_r, nonce_p),
        },
    }


# ---------- invite, handshake 3 (invite.md) ----------

INVITE_INVITER_NAME = "Sam"
INVITE_JOINER_KIND = "iphone"
INVITE_EXPIRES = "2026-11-13T14:00:00Z"  # 24 hours after the link was made


def build_invite_vector():
    s = seed("invite secret")
    token = kblake(s, b"batonly-invite-relay-token-v3")
    transcript = {"handshake": 3, "purpose": "invite",
                  "inviter": B["id"], "inviter_enc_pk": b64u(B["enc_pk"]), "inviter_name": INVITE_INVITER_NAME,
                  "joiner": A["id"], "joiner_enc_pk": b64u(A["enc_pk"]), "joiner_kind": INVITE_JOINER_KIND,
                  "relay": PAIRING_RELAY, "token": b64u(token)}
    t = jcs(transcript)
    return {
        "description": "Inviter (owner) B, joiner (friend) A. TEST KEYS ONLY. The six_word_* values are what the "
                       "handshake 2 labels give for the same secret and transcript: an implementation must never "
                       "accept them for an invite (invite.md § Each link is bound to its handshake).",
        "secret": b64u(s),
        "relay_token": b64u(token),
        "transcript": transcript,
        "jcs_transcript": t.decode(),
        "request_proof": b64u(kblake(s, b"batonly-invite-request-v3\x00" + t)),
        "accept_proof": b64u(kblake(s, b"batonly-invite-accept-v3\x00" + t)),
        "six_word_relay_token": b64u(kblake(s, b"batonly-pair-relay-token-v1")),
        "six_word_request_proof": b64u(kblake(s, b"batonly-pair-request-v2\x00" + t)),
        "six_word_accept_proof": b64u(kblake(s, b"batonly-pair-accept-v2\x00" + t)),
    }


def check_invite_vector() -> None:
    iv = build_invite_vector()
    if load(EXAMPLES / "invite.vector.json") != iv:
        raise ValueError("invite vector does not recompute; run with --write after an intended change")
    for k in ("relay_token", "request_proof", "accept_proof"):
        if iv[k] == iv["six_word_" + k]:
            raise ValueError(f"invite {k} equals the six-word one")
    if len({iv["request_proof"], iv["accept_proof"], iv["relay_token"]}) != 3:
        raise ValueError("invite request proof, accept proof and relay token must all differ")
    t = iv["transcript"]
    link = load(EXAMPLES / "pairing-payload.invite.valid.json")
    want = {"v": t["handshake"], "secret": iv["secret"], "relay": t["relay"], "name": t["inviter_name"],
            "device_id": t["inviter"], "enc_pk": t["inviter_enc_pk"], "expires_at": INVITE_EXPIRES}
    for k, v in want.items():
        if link.get(k) != v:
            raise ValueError(f"invite link example {k} differs from the vector")
    req = load(EXAMPLES / "payload-invite.valid.json")
    if req["type"] != "invite.request":
        raise ValueError("payload-invite.valid.json is not an invite.request")
    b = req["body"]
    if (b["token"], b["proof"], b["kind"]) != (iv["relay_token"], iv["request_proof"], t["joiner_kind"]):
        raise ValueError("invite.request example token, proof or kind differs from the vector")
    verify_enc_key_statement(b["enc_key"], t["joiner"])
    if b["enc_key"]["enc_pk"] != t["joiner_enc_pk"]:
        raise ValueError("invite.request example enc_key differs from the vector's joiner_enc_pk")
    acc = load(EXAMPLES / "payload-invite.accept.valid.json")
    b = acc["body"]
    if acc["type"] != "invite.accept" or (b["token"], b["proof"], b.get("name", "")) != (
            iv["relay_token"], iv["accept_proof"], t["inviter_name"]):
        raise ValueError("invite.accept example token, proof or name differs from the vector")
    verify_enc_key_statement(b["enc_key"], t["inviter"])
    if b["enc_key"]["enc_pk"] != t["inviter_enc_pk"]:
        raise ValueError("invite.accept example enc_key differs from the link's enc_pk")
    for name in ("payload-invite.decline.valid.json",):
        if load(EXAMPLES / name)["body"]["token"] != iv["relay_token"]:
            raise ValueError(f"{name} token differs from the vector")
    op = load(EXAMPLES / "relay-client-frame.pair-open-invite.valid.json")
    if (op.get("kind"), op["token"], op["expires_at"]) != ("invite", iv["relay_token"], ms(INVITE_EXPIRES)):
        raise ValueError("pair.open invite example kind, token or expires_at differs from the vector")



# ---------- cards (card.md) ----------

CARD_LIMITS = {"card_gap_chars": 500, "card_chars": 4000, "card_change_note_chars": 2000,
               "something_else_chars": 4000, "card_answer_chars": 2000, "card_gaps_max": 4}
# Unicode White_Space, as Rust's char::is_whitespace reads it.
WHITE_SPACE = {*range(0x09, 0x0E), 0x20, 0x85, 0xA0, 0x1680, *range(0x2000, 0x200B), 0x2028, 0x2029,
               0x202F, 0x205F, 0x3000}


# Unicode Extended_Pictographic, the emoji code points of card.md § The characters a friend may send, as
# batonly_core::text::is_pictographic reads it: the regex-syntax 0.8.11 tables in Cargo.lock (Unicode 16.0).
EMOJI = (
    (0xA9, 0xA9), (0xAE, 0xAE), (0x203C, 0x203C), (0x2049, 0x2049), (0x2122, 0x2122), (0x2139, 0x2139),
    (0x2194, 0x2199), (0x21A9, 0x21AA), (0x231A, 0x231B), (0x2328, 0x2328), (0x2388, 0x2388), (0x23CF, 0x23CF),
    (0x23E9, 0x23F3), (0x23F8, 0x23FA), (0x24C2, 0x24C2), (0x25AA, 0x25AB), (0x25B6, 0x25B6), (0x25C0, 0x25C0),
    (0x25FB, 0x25FE), (0x2600, 0x2605), (0x2607, 0x2612), (0x2614, 0x2685), (0x2690, 0x2705), (0x2708, 0x2712),
    (0x2714, 0x2714), (0x2716, 0x2716), (0x271D, 0x271D), (0x2721, 0x2721), (0x2728, 0x2728), (0x2733, 0x2734),
    (0x2744, 0x2744), (0x2747, 0x2747), (0x274C, 0x274C), (0x274E, 0x274E), (0x2753, 0x2755), (0x2757, 0x2757),
    (0x2763, 0x2767), (0x2795, 0x2797), (0x27A1, 0x27A1), (0x27B0, 0x27B0), (0x27BF, 0x27BF), (0x2934, 0x2935),
    (0x2B05, 0x2B07), (0x2B1B, 0x2B1C), (0x2B50, 0x2B50), (0x2B55, 0x2B55), (0x3030, 0x3030), (0x303D, 0x303D),
    (0x3297, 0x3297), (0x3299, 0x3299), (0x1F000, 0x1F0FF), (0x1F10D, 0x1F10F), (0x1F12F, 0x1F12F),
    (0x1F16C, 0x1F171), (0x1F17E, 0x1F17F), (0x1F18E, 0x1F18E), (0x1F191, 0x1F19A), (0x1F1AD, 0x1F1E5),
    (0x1F201, 0x1F20F), (0x1F21A, 0x1F21A), (0x1F22F, 0x1F22F), (0x1F232, 0x1F23A), (0x1F23C, 0x1F23F),
    (0x1F249, 0x1F3FA), (0x1F400, 0x1F53D), (0x1F546, 0x1F64F), (0x1F680, 0x1F6FF), (0x1F774, 0x1F77F),
    (0x1F7D5, 0x1F7FF), (0x1F80C, 0x1F80F), (0x1F848, 0x1F84F), (0x1F85A, 0x1F85F), (0x1F888, 0x1F88F),
    (0x1F8AE, 0x1F8FF), (0x1F90C, 0x1F93A), (0x1F93C, 0x1F945), (0x1F947, 0x1FAFF), (0x1FC00, 0x1FFFD),
)
SKIN_TONE = range(0x1F3FB, 0x1F400)


def is_emoji(c: str) -> bool:
    o = ord(c) if c else -1
    return any(a <= o <= b for a, b in EMOJI)


def card_char_hidden(c: str) -> bool:
    """A tab, or batonly_core::text::is_hidden (line feed aside). Mirrors is_hidden on the vector's cases
    (Cc, Cf, the other default-ignorables, Zl, Zp)."""
    import unicodedata
    o = ord(c)
    return (c == "\t" or unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp")
            or o in (0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180F, 0x2065, 0x3164, 0xFFA0)
            or 0x180B <= o <= 0x180D or 0xFE00 <= o <= 0xFE0F or 0xFFF0 <= o <= 0xFFF8 or 0xE0000 <= o <= 0xE0FFF)


def card_text_refused(t: str, gap: bool) -> bool:
    """card.md § The characters a friend may send: no line feed in a gap; U+FE0F and a skin-tone modifier
    only directly after an emoji code point; U+200D only between two emoji; everything else as is_hidden."""
    for i, c in enumerate(t):
        o = ord(c)
        prev, nxt = (t[i - 1] if i else ""), (t[i + 1] if i + 1 < len(t) else "")
        if c == "\n":
            if gap:
                return True
        elif o == 0xFE0F or o in SKIN_TONE:
            if not is_emoji(prev):
                return True
        elif o == 0x200D:
            ends_emoji = is_emoji(prev) or (i >= 2 and (ord(prev) == 0xFE0F or ord(prev) in SKIN_TONE)
                                            and is_emoji(t[i - 2]))
            if not (ends_emoji and is_emoji(nxt)):
                return True
        elif card_char_hidden(c):
            return True
    return False


def card_build(sentence: list, gaps: list, note):
    """A first pass (card.md § Building the words and § What the connector refuses: an empty note, then
    rules 4 to 7). Returns ("built", words) or ("refused", reason)."""
    if note is not None and all(ord(c) in WHITE_SPACE for c in note):
        return ("refused", "invalid_params")
    slots = [p for p in sentence if "gap" in p]
    if len(gaps) != len(slots):
        return ("refused", "card_gaps")
    if any(card_text_refused(g, gap=True) for g in gaps) or (
            note is not None and card_text_refused(note, gap=False)):
        return ("refused", "input_hidden_text")
    if any(all(ord(c) in WHITE_SPACE for c in g) for g in gaps):
        return ("refused", "card_gaps")
    if any(len(g) > CARD_LIMITS["card_gap_chars"] for g in gaps):
        return ("refused", "input_too_large")
    it = iter(gaps)
    words = "".join(p["text"] if "text" in p else next(it) for p in sentence)
    if note is not None:
        words += "\n\n" + note
    if len(words) > CARD_LIMITS["card_chars"]:
        return ("refused", "input_too_large")
    return ("built", words)


def card_free_text(kind: str, text: str):
    """A change note, "Something else" or an answer: one text part (card.md § Passing a card)."""
    limit = {"change_note": "card_change_note_chars", "something_else": "something_else_chars",
             "answer": "card_answer_chars"}[kind]
    if all(ord(c) in WHITE_SPACE for c in text):
        return ("refused", "invalid_params")
    if card_text_refused(text, gap=False):
        return ("refused", "input_hidden_text")
    if len(text) > CARD_LIMITS[limit]:
        return ("refused", "input_too_large")
    return ("ok", None)


def card_sentence_record(updates: list, grant: str):
    """card.md rule 4: per grant and card, the card_revision of the last card.update sent to that grant whose
    sentence differs from the one before it sent to that grant (or of the first sent to it). None while that
    grant has not been sent the current sentence (the last one the connector sent anyone): every pass is refused."""
    current = updates[-1]["sentence"]
    mine = [u for u in updates if u["grant"] == grant]
    if any(a["card_revision"] >= b["card_revision"] for a, b in zip(mine, mine[1:])):
        raise ValueError(f"card_revision does not increase for grant {grant}")
    if not mine or mine[-1]["sentence"] != current:
        return None
    record = None
    for i, u in enumerate(mine):
        if i == 0 or u["sentence"] != mine[i - 1]["sentence"]:
            record = u["card_revision"]
    return record


def card_admit(case: dict, skills: dict) -> str:
    """card.md § What the connector refuses, rules 2, 3 and 8 (and 4 to 7 through card_build) for one pass
    against the cards example. The friend's cards in this contextId are the connector's own record."""
    skill, card, files = case.get("skill_id"), case.get("card"), case.get("files", 0)
    if card is not None and "change_of" in card:
        state = case.get("cards", {}).get(card["change_of"])
        if state in (None, "no_longer_kept"):
            return "card_gone"
        if state == "open":
            return "invalid_params"
        return "card_file_not_allowed" if files else "admitted"
    if skill is None:
        return "card_file_not_allowed" if files else "admitted"
    entry = skills[skill]["card"]
    if card is None:
        return "card_needed"
    got = card_build(entry["sentence"], card["gaps"], None)
    if got[0] == "refused":
        return got[1]
    if files > (1 if entry["files"] else 0):
        return "card_file_not_allowed"
    return "admitted"


def check_card_vector() -> None:
    v = load(EXAMPLES / "card.vector.json")
    if v["limits"] != CARD_LIMITS:
        raise ValueError("card vector limits differ from card.md § Values as validate.py holds them")
    for case in v["first_pass"]:
        got = card_build(case["sentence"], case["gaps"], case.get("note"))
        want = ("built", case["built"]) if "built" in case else ("refused", case["refused"])
        if got != want:
            raise ValueError(f"card case {case['name']!r}: got {got[0]} {got[1]!r:.80}, want {want[0]} {want[1]!r:.80}")
    for case in v["free_text"]:
        got = card_free_text(case["kind"], case["text"])
        want = ("ok", None) if case.get("ok") else ("refused", case["refused"])
        if got != want:
            raise ValueError(f"card case {case['name']!r}: got {got}, want {want}")
    for case in v["sentence_revision"]:
        p = case["pass"]
        record = card_sentence_record(case["updates"], p["grant"])
        ok = record is not None and p["card_revision"] >= record
        if ("accepted" if ok else "card_gaps") != case["result"]:
            raise ValueError(f"card case {case['name']!r}: want {case['result']}")
    ext = load(EXAMPLES / "agent-card-extension.cards.valid.json")
    for case in v["admission"]:
        got = card_admit(case, ext["skills"])
        if got != case["result"]:
            raise ValueError(f"card case {case['name']!r}: got {got}, want {case['result']}")
    # The examples: each first pass builds against the cards example's sentence, and a change names its card twice.
    for name in ("payload-card.valid.json", "payload-card.file.valid.json"):
        b = load(EXAMPLES / name)["body"]
        sentence = ext["skills"][b["task"]["skill_id"]]["card"]["sentence"]
        texts = [p["text"] for p in b["rpc"]["params"]["message"]["parts"] if "text" in p]
        if card_build(sentence, b["task"]["card"]["gaps"], texts[0] if texts else None)[0] != "built":
            raise ValueError(f"{name}: its gaps do not build against the cards example")
        if b["task"]["card"]["card_revision"] != ext["card_revision"]:
            raise ValueError(f"{name}: card_revision differs from the cards example's")
        files = [p for p in b["rpc"]["params"]["message"]["parts"] if "url" in p]
        if files and not ext["skills"][b["task"]["skill_id"]]["card"]["files"]:
            raise ValueError(f"{name}: a file under a card whose file switch is off")
    b = load(EXAMPLES / "payload-card.change.valid.json")["body"]
    if b["rpc"]["params"]["message"].get("referenceTaskIds") != [b["task"]["card"]["change_of"]]:
        raise ValueError("payload-card.change.valid.json: referenceTaskIds is not [change_of]")

# ---------- relay auth (relay.md#device-auth) ----------

CTX_RELAY_AUTH = b"batonly-relay-auth-v1"
RELAY_ID = "relay.batonly.ai"
RELAY_TIME = ms("2026-11-12T14:02:00Z")


def relay_auth_sign(dev: dict, nonce: str, relay_id: str, ts: int) -> str:
    body = {"device_id": dev["id"], "nonce": nonce, "relay_id": relay_id, "ts": ts}
    return b64u(dev["sk"].sign(CTX_RELAY_AUTH + b"\n" + jcs(body)).signature)


def build_relay_auth():
    """The hello example's nonce and the auth example's signature by test device A."""
    nonce = b64u(seed("relay nonce"))
    ts = RELAY_TIME + 400
    return nonce, ts, relay_auth_sign(A, nonce, RELAY_ID, ts)


def verify_relay_auth(hello: dict, auth: dict) -> None:
    body = {"device_id": auth["device_id"], "nonce": hello["nonce"], "relay_id": hello["relay_id"], "ts": auth["ts"]}
    vk = nacl.signing.VerifyKey(unb64u(auth["device_id"]))
    vk.verify(CTX_RELAY_AUTH + b"\n" + jcs(body), unb64u(auth["sig"]))
    if abs(auth["ts"] - hello["time"]) > 5 * 60 * 1000:
        raise ValueError("auth ts more than 5 minutes from the hello time")


# ---------- blobs (envelope.md#large-payloads-and-blobs) ----------

BLOB_ALG = "chunked-xchacha20poly1305-v1"
BLOB_CHUNK = 65536
BLOB_MAGIC = b"BTYB\x01"
BLOB_HEADER = 24
BLOB_TAG = 16
BLOB_ID = "019a7a3e-6000-7000-8000-0000000000b1"
BLOB_EXPIRES = "2026-11-19T14:02:00Z"


def blob_ct_len(size: int) -> int:
    return BLOB_HEADER + BLOB_TAG * max(1, -(-size // BLOB_CHUNK)) + size


def blob_nonce(prefix: bytes, i: int, last: bool) -> bytes:
    return prefix + i.to_bytes(4, "big") + bytes([1 if last else 0])


def blob_seal(pt: bytes, key: bytes, prefix: bytes) -> bytes:
    header = BLOB_MAGIC + prefix
    n = max(1, -(-len(pt) // BLOB_CHUNK))
    out = [header]
    for i in range(n):
        chunk = pt[i * BLOB_CHUNK:(i + 1) * BLOB_CHUNK]
        out.append(sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(chunk, header, blob_nonce(prefix, i, i == n - 1), key))
    return b"".join(out)


def blob_open(ct: bytes, ref: dict) -> bytes:
    """Open a blob the way a reader must: check the reference, the exact length, every chunk (index and
    final flag in the nonce), then size and SHA-256. Raises ValueError on any failure."""
    if ref["alg"] != BLOB_ALG or ref["chunk"] != BLOB_CHUNK:
        raise ValueError("unsupported alg or chunk")
    key, want_sha = unb64u(ref["key"]), unb64u(ref["sha256"])
    if len(key) != 32 or len(want_sha) != 32:
        raise ValueError("bad key or sha256")
    if len(ct) != blob_ct_len(ref["size"]):
        raise ValueError("ciphertext length does not match size")
    header, body = ct[:BLOB_HEADER], ct[BLOB_HEADER:]
    if header[:len(BLOB_MAGIC)] != BLOB_MAGIC:
        raise ValueError("bad magic")
    prefix = header[len(BLOB_MAGIC):]
    sealed = BLOB_CHUNK + BLOB_TAG
    chunks = [body[i:i + sealed] for i in range(0, len(body), sealed)] or [b""]
    pt = b""
    for i, c in enumerate(chunks):
        try:
            pt += sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(c, header, blob_nonce(prefix, i, i == len(chunks) - 1), key)
        except Exception as e:  # noqa: BLE001 - any AEAD failure
            raise ValueError(f"chunk {i} does not decrypt") from e
    if len(pt) != ref["size"] or hashlib.sha256(pt).digest() != want_sha:
        raise ValueError("size or sha256 does not match")
    return pt


def blob_ref(pt: bytes, key: bytes) -> dict:
    return {"id": BLOB_ID, "size": len(pt), "sha256": b64u(hashlib.sha256(pt).digest()), "key": b64u(key),
            "alg": BLOB_ALG, "chunk": BLOB_CHUNK, "expires_at": BLOB_EXPIRES}


def blob_long_plaintext(n: int) -> bytes:
    return bytes(i % 251 for i in range(n))


def build_blob_vector():
    key, prefix = seed("blob key"), seed("blob prefix")[:19]
    short = "Q3 revenue: 1.2M. Summarise the attached notes.".encode()
    cases = []
    for name, pt in [("empty", b""), ("short", short)]:
        ct = blob_seal(pt, key, prefix)
        cases.append({"name": name, "plaintext_utf8": pt.decode(), "ciphertext": b64u(ct), "ref": blob_ref(pt, key)})
    # Two chunks: the first full and not final, the second 10 bytes and final.
    pt = blob_long_plaintext(BLOB_CHUNK + 10)
    ct = blob_seal(pt, key, prefix)
    sealed = BLOB_CHUNK + BLOB_TAG
    tags = [ct[BLOB_HEADER + sealed - BLOB_TAG:BLOB_HEADER + sealed], ct[-BLOB_TAG:]]
    cases.append({"name": "two chunks", "plaintext_length": len(pt), "plaintext_rule": "byte i is i mod 251",
                  "ciphertext_length": len(ct), "ciphertext_sha256": b64u(hashlib.sha256(ct).digest()),
                  "header": b64u(ct[:BLOB_HEADER]), "chunk_tags": [b64u(t) for t in tags], "ref": blob_ref(pt, key)})
    return {
        "description": "Blob encryption (envelope.md#large-payloads-and-blobs). TEST KEY ONLY: one key and nonce prefix for "
                       "every case, which a real sender never does. nonce_i = prefix || be32(i) || final_i; aad = header.",
        "key": b64u(key),
        "nonce_prefix": b64u(prefix),
        "cases": cases,
    }


def blob_part(vector: dict) -> dict:
    short = next(c for c in vector["cases"] if c["name"] == "short")
    return {"url": "batonly-blob:" + BLOB_ID, "filename": "notes.txt", "mediaType": "text/plain",
            "metadata": {"https://batonly.ai/ext/task/v1": {"blob": short["ref"]}}}


def check_blob_vector() -> None:
    vector = build_blob_vector()
    if load(EXAMPLES / "blob.vector.json") != vector:
        raise ValueError("blob vector does not recompute; run with --write after an intended change")
    if load(EXAMPLES / "blob-ref.valid.json") != blob_part(vector):
        raise ValueError("blob-ref.valid.json differs from the vector's short case")
    for case in vector["cases"]:
        if "ciphertext" in case:
            ct, pt = unb64u(case["ciphertext"]), case["plaintext_utf8"].encode()
        else:
            pt = blob_long_plaintext(case["plaintext_length"])
            ct = blob_seal(pt, unb64u(vector["key"]), unb64u(vector["nonce_prefix"]))
        if blob_open(ct, case["ref"]) != pt:
            raise ValueError(f"{case['name']}: does not open to its plaintext")
    # What a reader must reject.
    pt = blob_long_plaintext(2 * BLOB_CHUNK + 5)
    key, prefix = unb64u(vector["key"]), unb64u(vector["nonce_prefix"])
    ct, ref = blob_seal(pt, key, prefix), blob_ref(pt, key)
    sealed = BLOB_CHUNK + BLOB_TAG
    c0, c1, c2 = (ct[BLOB_HEADER + i * sealed:BLOB_HEADER + (i + 1) * sealed] for i in range(3))
    cut = ct[:BLOB_HEADER + 2 * sealed]
    bad = {
        "a flipped bit": ct[:-1] + bytes([ct[-1] ^ 1]),
        "reordered chunks": ct[:BLOB_HEADER] + c1 + c0 + c2,
        "truncated at a chunk boundary": cut,
        "truncated at a chunk boundary, with a matching size": (cut, {**ref, "size": 2 * BLOB_CHUNK,
                                                                       "sha256": b64u(hashlib.sha256(pt[:2 * BLOB_CHUNK]).digest())}),
        "an appended chunk": ct + c2,
        "the wrong key": (ct, {**ref, "key": b64u(seed("other key"))}),
        "the wrong sha256": (ct, {**ref, "sha256": b64u(bytes(32))}),
        "another header": ct[:5] + bytes([ct[5] ^ 1]) + ct[6:],
    }
    for why, item in bad.items():
        c, r = item if isinstance(item, tuple) else (item, ref)
        try:
            blob_open(c, r)
        except ValueError:
            continue
        raise ValueError(f"a blob with {why} opened")


# ---------- Mode 3 stream (mode3.md#31-connections-and-rendezvous, #32-frames-and-encryption) ----------

STREAM_TUNNEL_ID = "019a7a3e-7400-7000-8000-0000000000f1"
STREAM_TYPES = {"DATA": 1, "ACK": 2, "RESUME": 3, "FIN": 4, "RST": 5}


def stream_sid(secret: bytes, tunnel_id: bytes, conn: int) -> bytes:
    return kblake(secret, b"batonly-stream-id-v1\x00" + tunnel_id + conn.to_bytes(4, "big"))


def stream_key(secret: bytes, tunnel_id: bytes, conn: int, sender_id: str) -> bytes:
    return kblake(secret, b"batonly-stream-key-v1\x00" + tunnel_id + conn.to_bytes(4, "big") + unb64u(sender_id))


def stream_inner(kind: str, offset: int, ack: int, payload: bytes) -> bytes:
    return bytes([STREAM_TYPES[kind]]) + offset.to_bytes(8, "big") + ack.to_bytes(8, "big") + payload


def stream_seal(key: bytes, sid: bytes, nonce: bytes, inner: bytes) -> bytes:
    return nonce + sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(inner, b"batonly-stream-v1" + sid, nonce, key)


def stream_open(key: bytes, sid: bytes, frame: bytes) -> bytes:
    if len(frame) < 24 + 17 + 16:
        raise ValueError("frame too short")
    return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(frame[24:], b"batonly-stream-v1" + sid, frame[:24], key)


def build_stream_vector():
    secret = seed("stream secret")
    tid = bytes.fromhex(STREAM_TUNNEL_ID.replace("-", ""))
    frames = []
    cases = [
        ("RESUME from A", 0, A, "RESUME", 0, 0, b""),
        ("DATA from A", 0, A, "DATA", 0, 0, b"SSH-2.0-OpenSSH_9.9\r\n"),
        ("ACK from B", 0, B, "ACK", 0, 21, b""),
        ("FIN from B", 0, B, "FIN", 4096, 21, b""),
        ("RST from A on connection 1", 1, A, "RST", 0, 0, b""),
    ]
    for i, (name, conn, sender, kind, offset, ack, payload) in enumerate(cases):
        sid, key = stream_sid(secret, tid, conn), stream_key(secret, tid, conn, sender["id"])
        nonce = seed(f"stream nonce {i}")[:24]
        inner = stream_inner(kind, offset, ack, payload)
        frames.append({"name": name, "conn": conn, "sender": sender["id"], "type": kind, "offset": offset, "ack": ack,
                       "payload": b64u(payload), "nonce": b64u(nonce), "inner": b64u(inner),
                       "frame": b64u(stream_seal(key, sid, nonce, inner))})
    return {
        "description": "Mode 3 stream (mode3.md#3-the-stream-relay-feature). TEST SECRET AND NONCES ONLY: a real "
                       "sender draws a fresh random nonce for every frame. sid = BLAKE2b-256(key=stream_secret, "
                       "'batonly-stream-id-v1' 0x00 || tunnel_id (16 bytes) || be32(conn)); key = BLAKE2b-256("
                       "key=stream_secret, 'batonly-stream-key-v1' 0x00 || tunnel_id || be32(conn) || sender device ID "
                       "(32 raw bytes)); frame = nonce || XChaCha20-Poly1305(key, nonce, aad = 'batonly-stream-v1' || "
                       "sid, inner); inner = type (1 byte) || be64(offset) || be64(ack) || payload.",
        "stream_secret": b64u(secret),
        "tunnel_id": STREAM_TUNNEL_ID,
        "devices": {"A": A["id"], "B": B["id"]},
        "sids": [{"conn": c, "sid": b64u(stream_sid(secret, tid, c))} for c in (0, 1, 4294967295)],
        "keys": [{"conn": c, "sender": d["id"], "key": b64u(stream_key(secret, tid, c, d["id"]))}
                 for c in (0, 1) for d in (A, B)],
        "frames": frames,
    }


def check_stream_vector() -> None:
    vector = build_stream_vector()
    if load(EXAMPLES / "stream.vector.json") != vector:
        raise ValueError("stream vector does not recompute; run with --write after an intended change")
    secret = unb64u(vector["stream_secret"])
    tid = bytes.fromhex(vector["tunnel_id"].replace("-", ""))
    other = {A["id"]: B["id"], B["id"]: A["id"]}
    for f in vector["frames"]:
        conn, frame = f["conn"], unb64u(f["frame"])
        sid, key = stream_sid(secret, tid, conn), stream_key(secret, tid, conn, f["sender"])
        if stream_open(key, sid, frame) != unb64u(f["inner"]):
            raise ValueError(f"{f['name']}: does not open to its inner frame")
        bad = {
            "a flipped bit": (key, sid, frame[:-1] + bytes([frame[-1] ^ 1])),
            "a flipped nonce bit": (key, sid, bytes([frame[0] ^ 1]) + frame[1:]),
            "another sid": (key, stream_sid(secret, tid, conn + 1), frame),
            "another connection's key and sid": (stream_key(secret, tid, conn + 1, f["sender"]),
                                                 stream_sid(secret, tid, conn + 1), frame),
            "the other direction's key": (stream_key(secret, tid, conn, other[f["sender"]]), sid, frame),
            "a truncated frame": (key, sid, frame[:-1]),
        }
        for why, (k, s, fr) in bad.items():
            try:
                stream_open(k, s, fr)
            except Exception:  # noqa: BLE001 - any AEAD failure
                continue
            raise ValueError(f"{f['name']}: a frame with {why} opened")


# ---------- main ----------

def signed_examples(stem: str) -> list[pathlib.Path]:
    """A signed document's examples: <stem>.valid.json and every extra <stem>.<label>.valid.json."""
    return [EXAMPLES / f"{stem}.valid.json", *sorted(EXAMPLES.glob(f"{stem}.*.valid.json"))]


def write() -> None:
    for stem, bty, kid_field in SIGNED:
        for p in signed_examples(stem):
            doc = load(p)
            dump(p, jws_sign(doc, DEVICES[doc[kid_field]], bty))
    p = EXAMPLES / "agent-card.valid.json"
    dump(p, jws_sign(load(p), B, "agent-card"))
    vector, env = build_envelope_vector()
    dump(EXAMPLES / "envelope.vector.json", vector)
    dump(EXAMPLES / "envelope.valid.json", env)
    pv = build_pairing_vector()
    dump(EXAMPLES / "pairing.vector.json", pv)
    p = EXAMPLES / "pairing-payload.valid.json"
    dump(p, {**load(p), "relay": PAIRING_RELAY, "secret": pv["secret"], "name": PAIRING_INVITER_NAME})
    nonce, ts, sig = build_relay_auth()
    p = EXAMPLES / "relay-server-frame.valid.json"
    dump(p, {**load(p), "relay_id": RELAY_ID, "nonce": nonce, "time": RELAY_TIME})
    p = EXAMPLES / "relay-client-frame.valid.json"
    dump(p, {**load(p), "device_id": A["id"], "ts": ts, "sig": sig})
    p = EXAMPLES / "relay-client-frame.push.valid.json"
    dump(p, {**load(p), "env": env, "pair_token": pv["relay_token"]})
    dump(EXAMPLES / "enc-key-statement.valid.json", enc_key_statement(A))
    iv = build_invite_vector()
    dump(EXAMPLES / "invite.vector.json", iv)
    t = iv["transcript"]
    p = EXAMPLES / "pairing-payload.invite.valid.json"
    dump(p, {**load(p), "v": 3, "relay": t["relay"], "device_id": t["inviter"], "enc_pk": t["inviter_enc_pk"],
             "secret": iv["secret"], "expires_at": INVITE_EXPIRES, "name": t["inviter_name"]})
    p = EXAMPLES / "payload-invite.valid.json"
    d = load(p)
    dump(p, {**d, "body": {**d["body"], "token": iv["relay_token"], "enc_key": enc_key_statement(A),
                           "kind": t["joiner_kind"], "proof": iv["request_proof"]}})
    p = EXAMPLES / "payload-invite.accept.valid.json"
    d = load(p)
    dump(p, {**d, "body": {**d["body"], "token": iv["relay_token"], "enc_key": enc_key_statement(B),
                           "name": t["inviter_name"], "proof": iv["accept_proof"]}})
    p = EXAMPLES / "payload-invite.decline.valid.json"
    d = load(p)
    dump(p, {**d, "body": {**d["body"], "token": iv["relay_token"]}})
    p = EXAMPLES / "relay-client-frame.pair-open-invite.valid.json"
    dump(p, {**load(p), "kind": "invite", "token": iv["relay_token"], "expires_at": ms(INVITE_EXPIRES)})
    bv = build_blob_vector()
    dump(EXAMPLES / "blob.vector.json", bv)
    dump(EXAMPLES / "blob-ref.valid.json", blob_part(bv))
    dump(EXAMPLES / "stream.vector.json", build_stream_vector())
    print("regenerated signatures and vectors")


def pointer_of(error) -> str:
    """RFC 6901 JSON pointer of the instance location of a validation error ("" for the root)."""
    return "".join("/" + str(p).replace("~", "~0").replace("/", "~1") for p in error.absolute_path)


def error_key(error) -> tuple:
    """(instance JSON pointer, schema keyword, missing property name for `required` errors, else "")."""
    prop = ""
    if error.validator == "required":
        m = re.fullmatch(r"'(.+)' is a required property", error.message)
        prop = m.group(1) if m else error.message
    return (pointer_of(error), error.validator, prop)


def check() -> int:
    failures = 0
    registry = Registry()
    for f in sorted(SCHEMAS.glob("*.schema.json")):
        s = load(f)
        jsonschema.Draft202012Validator.check_schema(s)
        registry = registry.with_resource(s["$id"], Resource.from_contents(s))

    def validator(schema_file, pointer):
        base = load(SCHEMAS / schema_file)["$id"]
        return jsonschema.Draft202012Validator({"$ref": base + pointer}, registry=registry)

    for schema_file, pointer, stem in CASES:
        v = validator(schema_file, pointer)
        valid = [EXAMPLES / f"{stem}.valid.json", *sorted(EXAMPLES.glob(f"{stem}.*.valid.json"))]
        invalid = EXAMPLES / f"{stem}.invalid.json"
        extra_invalid = sorted(
            q for q in EXAMPLES.glob(f"{stem}.*.invalid.json") if q.name.count(".") == 3
        )
        for p in valid:
            errors = sorted(v.iter_errors(load(p)), key=lambda e: list(e.absolute_path))
            if errors:
                failures += 1
                print(f"FAIL {p.name}: should be valid")
                for e in errors:
                    print(f"     {pointer_of(e) or '<root>'}: {e.message}")
            else:
                print(f"ok   {p.name}")
        if not invalid.exists():
            failures += 1
            print(f"FAIL {invalid.name}: missing (every schema needs an invalid example)")
            continue
        for inv in [invalid, *extra_invalid]:
            got = sorted({error_key(e) for e in v.iter_errors(load(inv))})
            expect_path = inv.with_name(inv.name.removesuffix(".json") + ".expect.json")
            if not expect_path.exists():
                failures += 1
                print(f"FAIL {inv.name}: missing {expect_path.name}; it produces {got}")
                continue
            want = sorted({(e["path"], e["keyword"], e.get("property", "")) for e in load(expect_path)["errors"]})
            if got != want:
                failures += 1
                print(f"FAIL {inv.name}: errors differ from {expect_path.name}")
                for item in sorted(set(want) - set(got)):
                    print(f"     expected but missing: {item}")
                for item in sorted(set(got) - set(want)):
                    print(f"     unexpected: {item}")
            else:
                print(f"ok   {inv.name} (fails with exactly the {len(want)} expected errors)")

    def step(name, fn):
        nonlocal failures
        try:
            fn()
            print(f"ok   {name}")
        except Exception as e:  # noqa: BLE001 - report every failure
            failures += 1
            print(f"FAIL {name}: {e!r}")

    for stem, bty, kid_field in SIGNED:
        for p in signed_examples(stem):
            doc = load(p)
            step(f"{p.name.removesuffix('.valid.json')} JWS", lambda doc=doc, bty=bty, kf=kid_field: jws_verify(doc, doc[kf], bty))
    card = load(EXAMPLES / "agent-card.valid.json")
    step("agent-card JWS", lambda: jws_verify(card, B["id"], "agent-card"))

    def env_vector():
        vector, env = build_envelope_vector()
        if load(EXAMPLES / "envelope.vector.json") != vector or load(EXAMPLES / "envelope.valid.json") != env:
            raise ValueError("vector does not recompute; run with --write after an intended change")
        if open_envelope(load(EXAMPLES / "envelope.valid.json"), A) != VECTOR_PAYLOAD:
            raise ValueError("envelope does not open to the vector payload")
        errs = list(validator("payload.schema.json", "").iter_errors(VECTOR_PAYLOAD))
        if errs:
            raise ValueError(errs[0].message)
    step("envelope vector (seal, open, payload schema)", env_vector)
    step("envelope receiving codes", lambda: check_receiving_codes(load(EXAMPLES / "envelope.valid.json")))
    step("envelope padding rules", check_padding)

    def statement():
        st = load(EXAMPLES / "enc-key-statement.valid.json")
        if st != enc_key_statement(A):
            raise ValueError("statement does not recompute; run with --write after an intended change")
        verify_enc_key_statement(st, A["id"])
    step("encryption key statement", statement)

    def pair_vector():
        if load(EXAMPLES / "pairing.vector.json") != build_pairing_vector():
            raise ValueError("pairing vector does not recompute")
        payload, pv = load(EXAMPLES / "pairing-payload.valid.json"), build_pairing_vector()
        if payload["secret"] != pv["secret"]:
            raise ValueError("pairing payload secret differs from the vector")
        if payload["relay"] != pv["transcript"]["relay"]:
            raise ValueError("pairing payload relay differs from the relay in the vector's transcript")
        if payload.get("name", "") != pv["transcript"]["inviter_name"]:
            raise ValueError("pairing payload name differs from the inviter name in the vector's transcript")
        if payload["v"] != pv["transcript"]["handshake"]:
            raise ValueError("pairing payload v differs from the vector's handshake version")
    step("pairing vector and BIP-39 words", pair_vector)
    step("invite vector (handshake 3) and its examples", check_invite_vector)
    step("card vector (building the words, refusals) and its examples", check_card_vector)

    def relay_auth():
        hello, auth = load(EXAMPLES / "relay-server-frame.valid.json"), load(EXAMPLES / "relay-client-frame.valid.json")
        verify_relay_auth(hello, auth)
        nonce, ts, sig = build_relay_auth()
        if (hello["nonce"], auth["ts"], auth["sig"]) != (nonce, ts, sig):
            raise ValueError("relay auth example does not recompute; run with --write after an intended change")
        if load(EXAMPLES / "relay-client-frame.push.valid.json")["env"] != load(EXAMPLES / "envelope.valid.json"):
            raise ValueError("push example env differs from envelope.valid.json")
    step("relay auth signature and push example", relay_auth)

    def reencoded_header():
        doc = load(EXAMPLES / "grant.valid.json")
        body = {k: v for k, v in doc.items() if k != "signatures"}
        hdr = {"kid": doc["provider"], "alg": "EdDSA", "typ": "JOSE", "bty": "grant"}
        protected = b64u(json.dumps(hdr).encode())  # same parameters, other order, with spaces
        sig = B["sk"].sign((protected + "." + b64u(jcs(body))).encode()).signature
        forged = {**doc, "signatures": [{"protected": protected, "signature": b64u(sig)}]}
        try:
            jws_verify(forged, doc["provider"], "grant")
        except ValueError:
            return
        raise ValueError("a re-encoded protected header verified")
    step("JWS ignores a re-encoded protected header", reencoded_header)

    def jcs_vector():
        vector = load(EXAMPLES / "jcs.vector.json")
        for case in vector["canonical"]:
            got = jcs(loads(case["input"])).decode()
            if got != case["jcs"]:
                raise ValueError(f"{case['input']!r}: got {got!r}, want {case['jcs']!r}")
        for case in vector["rejected"]:
            try:
                jcs(loads(case["input"]))
            except (ValueError, UnicodeEncodeError):
                continue
            raise ValueError(f"{case['input']!r} should be rejected ({case['why']})")
        for s in vector["base64url_rejected"]:
            try:
                unb64u(s)
            except ValueError:
                continue
            raise ValueError(f"base64url {s!r} should be rejected")
    step("canonical JSON vector", jcs_vector)
    step("blob vector (seal, open, rejections)", check_blob_vector)
    step("stream vector (sid, keys, frames, rejections)", check_stream_vector)

    def blob_parts():
        def walk(o):
            if isinstance(o, dict):
                if str(o.get("url", "")).startswith("batonly-blob:"):
                    yield o
                for v in o.values():
                    yield from walk(v)
            elif isinstance(o, list):
                for v in o:
                    yield from walk(v)
        v = validator("blob-ref.schema.json", "")
        parts = [p for f in sorted(EXAMPLES.glob("*.valid.json")) if f.name != "blob-ref.valid.json" for p in walk(load(f))]
        if not parts:
            raise ValueError("no blob parts found in the examples")
        for p in parts:
            errs = list(v.iter_errors(p))
            if errs:
                raise ValueError(f"blob part {p['url']}: {errs[0].message}")
    step("blob parts in other examples match blob-ref.schema.json", blob_parts)

    print("all checks passed" if not failures else f"{failures} check(s) failed")
    return 1 if failures else 0


if __name__ == "__main__":
    if "--write" in sys.argv[1:]:
        write()
    sys.exit(check())
