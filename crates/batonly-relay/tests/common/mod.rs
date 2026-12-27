//! Test harness: an in-process relay on loopback with a manual clock, test
//! device keys and signed (not really sealed) envelopes.
//!
//! The relay never decrypts, so these envelopes carry random bytes as `ct`
//! with a valid header and a valid sender signature.

#![allow(dead_code, clippy::missing_panics_doc)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use batonly_core::types::{DeviceId, b64u_encode};
use batonly_relay::config::Config;
use batonly_relay::envelope::signing_input;
use batonly_relay::mailbox::{Mailbox, MemoryMailbox};
use batonly_relay::{Running, start};
use batonly_relay_client::client::{Client, Options};
use batonly_relay_client::clock::{Clock, ManualClock};
use batonly_relay_client::frames::Mode;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};

/// Wait (at most 10 s) until `f` holds: for what the relay does after the
/// test's last call returned. A fixed sleep here is a race under load.
pub async fn until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if f() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("gave up waiting for {what}");
}

pub struct Relay {
    pub running: Running,
    pub clock: ManualClock,
    pub mailbox: Arc<dyn Mailbox>,
}

/// A config for tests: loopback, ephemeral port, `relay_id` "127.0.0.1",
/// a sweeper that never runs on its own (tests call `sweep`).
pub fn test_config() -> Config {
    let mut c = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        relay_id: "127.0.0.1".to_owned(),
        ..Config::default()
    };
    c.timeouts.sweep_ms = 3_600_000;
    c.timeouts.shutdown_grace_ms = 2_000;
    c
}

impl Relay {
    pub async fn start() -> Self {
        Self::with(test_config(), Arc::new(MemoryMailbox::new())).await
    }

    pub async fn with_config(config: Config) -> Self {
        Self::with(config, Arc::new(MemoryMailbox::new())).await
    }

    pub async fn with(config: Config, mailbox: Arc<dyn Mailbox>) -> Self {
        Self::with_clock(config, mailbox, ManualClock::at_system_time()).await
    }

    pub async fn with_clock(config: Config, mailbox: Arc<dyn Mailbox>, clock: ManualClock) -> Self {
        let running = start(config, Arc::clone(&mailbox), Arc::new(clock.clone()))
            .await
            .expect("relay starts");
        Self {
            running,
            clock,
            mailbox,
        }
    }

    pub fn url(&self) -> String {
        self.running.ws_url()
    }

    pub fn now(&self) -> i64 {
        self.clock.now_ms()
    }

    pub fn opts(&self, mode: Mode) -> Options {
        Options {
            mode,
            ts: Some(self.now()),
            ..Options::default()
        }
    }

    pub async fn connect(&self, key: &SigningKey, mode: Mode) -> Client {
        Client::connect(&self.url(), key, &self.opts(mode))
            .await
            .expect("auth succeeds")
            .0
    }

    pub async fn connect_queued(&self, key: &SigningKey, mode: Mode) -> (Client, u64) {
        let (c, ok) = Client::connect(&self.url(), key, &self.opts(mode))
            .await
            .expect("auth succeeds");
        (c, ok.queued)
    }
}

pub fn key(label: &str) -> SigningKey {
    let mut seed = [0u8; 32];
    for (i, b) in label.bytes().enumerate() {
        seed[i % 32] ^= b.wrapping_add(u8::try_from(i % 251).unwrap());
    }
    seed[31] ^= 0x5a;
    SigningKey::from_bytes(&seed)
}

pub fn id_of(k: &SigningKey) -> DeviceId {
    DeviceId::from_verifying_key(&k.verifying_key())
}

static NEXT: AtomicU64 = AtomicU64::new(1);

/// A fresh UUIDv7-shaped envelope ID.
pub fn uuid7() -> String {
    format!(
        "019a7a3e-5c00-7000-8000-{:012x}",
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

fn random(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).unwrap();
    b
}

/// An envelope from `from` to `to`, `ct_len` bytes of ciphertext.
pub fn envelope_with(
    from: &SigningKey,
    to: &DeviceId,
    id: &str,
    ts: i64,
    ttl: i64,
    ct_len: usize,
) -> Value {
    let h = json!({
        "v": 1,
        "id": id,
        "from": id_of(from).as_str(),
        "to": to.as_str(),
        "ts": ts,
        "ttl": ttl,
        "alg": "x25519-blake2b-xchacha20poly1305",
        "rkid": b64u_encode(random(8)),
        "epk": b64u_encode(random(32)),
        "nonce": b64u_encode(random(24)),
    });
    let ct = b64u_encode(random(ct_len));
    let jcs = batonly_core::jcs::to_vec(&h).unwrap();
    let sig = from.sign(&signing_input(&jcs, &ct));
    json!({"h": h, "ct": ct, "sig": b64u_encode(sig.to_bytes())})
}

/// A one-bucket (256 B) envelope with a fresh ID and a 1-hour TTL.
pub fn envelope(relay: &Relay, from: &SigningKey, to: &DeviceId) -> Value {
    envelope_with(from, to, &uuid7(), relay.now(), 3600, 272)
}
