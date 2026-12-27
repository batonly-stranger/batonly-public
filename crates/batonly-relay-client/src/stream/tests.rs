//! The stream test vector (`docs/protocol/examples/stream.vector.json`),
//! which `docs/protocol/validate.py` builds with libsodium and Python's
//! `BLAKE2b`: the Rust derivations, inner frames and sealer must give the same
//! bytes, and the opener must accept them.

use batonly_core::mode3::StreamSecret;
use batonly_core::types::{DeviceId, b64u_decode, b64u_encode};
use serde_json::Value;

use super::frame::{Inner, Kind, Opener, Sealer, TunnelId, sid, stream_key};

fn vector() -> Value {
    serde_json::from_str(include_str!(
        "../../../../docs/protocol/examples/stream.vector.json"
    ))
    .unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    b64u_decode(v.as_str().unwrap()).unwrap()
}

fn conn(v: &Value) -> u32 {
    u32::try_from(v["conn"].as_u64().unwrap()).unwrap()
}

#[test]
fn rust_matches_the_stream_vector() {
    let v = vector();
    let secret = StreamSecret::from_bytes(bytes(&v["stream_secret"]).try_into().unwrap());
    let tid: TunnelId = v["tunnel_id"].as_str().unwrap().parse().unwrap();
    let sids = v["sids"].as_array().unwrap();
    assert_eq!(sids.len(), 3);
    for s in sids {
        assert_eq!(b64u_encode(sid(&secret, &tid, conn(s))), s["sid"], "{s}");
    }
    let keys = v["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 4);
    for k in keys {
        let sender: DeviceId = k["sender"].as_str().unwrap().parse().unwrap();
        let key = stream_key(&secret, &tid, conn(k), &sender);
        assert_eq!(b64u_encode(key.as_slice()), k["key"], "{k}");
    }
    let frames = v["frames"].as_array().unwrap();
    assert_eq!(frames.len(), 5);
    for f in frames {
        let c = conn(f);
        let sender: DeviceId = f["sender"].as_str().unwrap().parse().unwrap();
        let kind = match f["type"].as_str().unwrap() {
            "DATA" => Kind::Data,
            "ACK" => Kind::Ack,
            "RESUME" => Kind::Resume,
            "FIN" => Kind::Fin,
            "RST" => Kind::Rst,
            other => panic!("{other}"),
        };
        let inner = Inner {
            kind,
            offset: f["offset"].as_u64().unwrap(),
            ack: f["ack"].as_u64().unwrap(),
            payload: bytes(&f["payload"]),
        };
        assert_eq!(inner.encode(), bytes(&f["inner"]), "{}", f["name"]);
        let id = sid(&secret, &tid, c);
        let key = stream_key(&secret, &tid, c, &sender);
        let nonce: [u8; 24] = bytes(&f["nonce"]).try_into().unwrap();
        let sealed = Sealer::new(&key, &id)
            .seal_with_nonce(&inner, &nonce)
            .unwrap();
        assert_eq!(sealed, bytes(&f["frame"]), "{}", f["name"]);
        assert_eq!(Opener::new(&key, &id).open(&sealed).unwrap(), inner);
        // The other direction's key and the next connection's sid fail.
        let other = if f["sender"] == v["devices"]["A"] {
            &v["devices"]["B"]
        } else {
            &v["devices"]["A"]
        };
        let other: DeviceId = other.as_str().unwrap().parse().unwrap();
        assert!(
            Opener::new(&stream_key(&secret, &tid, c, &other), &id)
                .open(&sealed)
                .is_err()
        );
        assert!(
            Opener::new(&key, &sid(&secret, &tid, c + 1))
                .open(&sealed)
                .is_err()
        );
    }
}

/// A stream URL the client will not dial without TLS is the same refusal
/// on every attempt, so the dial ends the connection instead of retrying
/// until [`super::Timing::give_up_after`] (ten minutes by default).
#[test]
fn a_cleartext_refusal_ends_the_dial_for_good() {
    use crate::client::ClientError;
    let e = super::DialError::from(ClientError::Cleartext("relay.example".into()));
    assert!(
        matches!(&e, super::DialError::Fatal(why) if why.contains("without TLS to relay.example")),
        "not fatal"
    );
    // A connection failure is still retried.
    let e = super::DialError::from(ClientError::Closed(None));
    assert!(matches!(e, super::DialError::Retry(_)), "not retried");
}

/// `WSS://` passes the stream URL check (schemes compare in lower case)
/// but is not `wss` to the WebSocket client, which would not use TLS for
/// it: the connection fails at its first dial, with nothing sent.
#[tokio::test]
async fn an_upper_case_scheme_is_refused_at_the_first_dial() {
    let v = vector();
    let cfg = super::StreamConfig {
        relay_url: "wss://relay.example/v1/ws".to_owned(),
        stream_url: "WSS://relay.example/v1/stream".to_owned(),
        key: ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
        peer: DeviceId::from_verifying_key(
            &ed25519_dalek::SigningKey::from_bytes(&[8; 32]).verifying_key(),
        ),
        secret: StreamSecret::from_bytes(bytes(&v["stream_secret"]).try_into().unwrap()),
        tunnel_id: v["tunnel_id"].as_str().unwrap().parse().unwrap(),
        conn: 1,
        options: crate::client::Options::default(),
        timing: super::Timing::default(),
    };
    let r = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        super::StreamConn::connect(cfg),
    )
    .await
    .expect("fails at once, not after retries");
    let e = r.expect_err("refused").to_string();
    assert!(e.contains("without TLS to relay.example"), "{e}");
}
