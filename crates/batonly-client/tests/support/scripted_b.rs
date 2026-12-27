//! A scripted B for A's Mode 3 tests: a paired device that signs its own
//! grant and Agent Card (with a Mode 3 entry marking A as its own device),
//! seals envelopes to A's real `Requester` through its receive path, and opens
//! what A queued for it.
//!
//! It plays the order of the wire contract (mode3.md § 2.2, § 3.1, § 5, § 7.6):
//!
//! 1. `a2a.request` (A) answered with the task, then `tunnel.request
//!    {task_id, client_key}` once per attempt;
//! 2. A's `tunnel.offer` checked as B checks it (`validate`, the task, a fresh
//!    `tunnel_id`, `prev_tunnel_id` only after one, a live `expires_at`);
//! 3. the stream: `conn` 0, then `conn + 1` only to replace ([`ScriptedB::stream_config`]);
//! 4. the terminal task event, then `tunnel.close` ([`ScriptedB::end_task`]);
//! 5. close reasons by role: B sends `task_ended`, `start_timeout`,
//!    `unreachable`, `error`; A sends `task_ended`, `sandbox_lost`, `error`.
//!
//! The steps panic when a test script breaks the order; the `*_raw` / `*_again`
//! variants break it on purpose (for tests of A's handling).
//!
//! SEAM: `detail` for a `tunnel.close error` is a closed set of codes
//! (mode3.md § 2.2), but `batonly-core` still takes free text. Every check of a
//! detail goes through [`detail`]; when the core's code type lands, replace
//! its body (and `A_DETAIL_CODES` / `B_DETAIL_CODES`) and nothing else changes.

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};

use batonly_client::requester::{Received, Requester};
use batonly_core::crypto::{DeviceKey, EncKeyRing};
use batonly_core::envelope::{
    OpenContext, Payload, ReceiverState, SealParams, new_envelope_id, open, seal_payload,
};
use batonly_core::jws::{self, DocumentType};
use batonly_core::mode3::{
    CloseReason, Ed25519PublicKey, TUNNEL_CLOSE, TUNNEL_OFFER, TUNNEL_REQUEST, TunnelClose,
    TunnelOffer, TunnelRequest,
};
use batonly_core::pairing::{PeerRecord, Role, SafetyCode};
use batonly_core::types::{DeviceId, Timestamp, Uuid7};
use batonly_relay_client::client::Options;
use batonly_relay_client::device_dir::{DataDir, StoredPeer};
use batonly_relay_client::stream::frame::TunnelId;
use batonly_relay_client::stream::{StreamConfig, Timing};
use ed25519_dalek::SigningKey;
use serde_json::{Map, Value, json};

/// A pinned image for the fake backend (the fake never contacts a registry).
pub const IMAGE: &str =
    "alpine@sha256:1829893486be257df5049ab3b7fc95afbd0fc09d89803cbc580bda1ba5386b29";

pub const GRANT_ID: &str = "019a7a3e-4000-7000-8000-0000000000b1";

/// Task states that end a task (A2A names).
pub const TERMINAL_STATES: [&str; 4] = [
    "TASK_STATE_COMPLETED",
    "TASK_STATE_FAILED",
    "TASK_STATE_CANCELED",
    "TASK_STATE_REJECTED",
];

/// The `tunnel.close` reasons B sends.
pub const B_CLOSE_REASONS: [CloseReason; 4] = [
    CloseReason::TaskEnded,
    CloseReason::StartTimeout,
    CloseReason::Unreachable,
    CloseReason::Error,
];

/// The `tunnel.close` reasons A sends.
pub const A_CLOSE_REASONS: [CloseReason; 3] = [
    CloseReason::TaskEnded,
    CloseReason::SandboxLost,
    CloseReason::Error,
];

/// The seam for `tunnel.close` `detail` codes (see the module docs).
pub mod detail {
    /// A's codes for `error` (the build spec's proposal for the closed set;
    /// not in `batonly-core` yet).
    pub const A_DETAIL_CODES: [&str; 11] = [
        "pull_failed",
        "image_too_large",
        "disk_full",
        "backend_error",
        "input_refused",
        "no_attach",
        "churn_limit",
        "persist_failed",
        "deadline",
        "copy_failed",
        "no_sandbox_slot",
    ];

    /// B's own codes, once they are listed.
    pub const B_DETAIL_CODES: [&str; 0] = [];

    /// The shape of a code: `^[a-z][a-z0-9_]{0,63}$`.
    pub fn is_code_shaped(s: &str) -> bool {
        let b = s.as_bytes();
        (1..=64).contains(&b.len())
            && b[0].is_ascii_lowercase()
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
    }

    /// Whether `s` is a code A may send in a `tunnel.close error`.
    pub fn is_a_code(s: &str) -> bool {
        is_code_shaped(s) && A_DETAIL_CODES.contains(&s)
    }

    /// Whether `s` is a code B may send.
    pub fn is_b_code(s: &str) -> bool {
        is_code_shaped(s) && B_DETAIL_CODES.contains(&s)
    }
}

/// One envelope A queued for B, opened.
#[derive(Debug, Clone)]
pub struct FromA {
    pub kind: String,
    pub body: Map<String, Value>,
    pub envelope_id: String,
}

impl FromA {
    pub fn is(&self, kind: &str) -> bool {
        self.kind == kind
    }
}

/// What B knows of one task.
#[derive(Debug, Default)]
struct TaskScript {
    /// The `client_key` of its tunnel request (a fresh key per attempt).
    client_key: Option<SigningKey>,
    /// Tunnel IDs offered for it, oldest first.
    tunnels: Vec<Uuid7>,
    /// A terminal event was sent.
    ended: bool,
    /// A's `SendMessage` was answered with this task.
    accepted: bool,
}

pub struct ScriptedB {
    pub key: DeviceKey,
    pub ring: EncKeyRing,
    seq: u64,
    pub a_id: Option<DeviceId>,
    a_pk: Option<[u8; 32]>,
    /// Envelope IDs of A's already taken by [`Self::take_from_a`].
    seen: HashSet<String>,
    pub card_revision: u64,
    /// The grant's revision and modes (re-issue with [`Self::reissue`]).
    pub grant_revision: u64,
    pub grant_modes: Vec<u8>,
    tasks: HashMap<String, TaskScript>,
    /// The last `conn` used per tunnel (its `tunnel_id`).
    conns: HashMap<String, u32>,
}

impl Default for ScriptedB {
    fn default() -> Self {
        Self::new()
    }
}

impl ScriptedB {
    pub fn new() -> Self {
        let key = DeviceKey::generate().unwrap();
        let ring = EncKeyRing::generate(&key, Timestamp::now()).unwrap();
        Self {
            key,
            ring,
            seq: 0,
            a_id: None,
            a_pk: None,
            seen: HashSet::new(),
            card_revision: 0,
            grant_revision: 1,
            grant_modes: vec![1, 2, 3],
            tasks: HashMap::new(),
            conns: HashMap::new(),
        }
    }

    pub fn id(&self) -> DeviceId {
        self.key.device_id()
    }

    /// Pairs A's data directory `dir` with this B (as pairing leaves it) and
    /// opens A's requester there. `relay` is the relay URL in the pair record.
    pub fn pair(&mut self, dir: &std::path::Path, relay: &str) -> Requester {
        self.save_peer(dir, relay);
        Requester::open(dir).unwrap()
    }

    /// [`Self::pair`], then A's user marks B as an own device (Mode 3A needs
    /// the mark on both sides; B's side is the card's `own_device`, see
    /// [`Self::card`]).
    pub fn pair_own_device(&mut self, dir: &std::path::Path, relay: &str) -> Requester {
        let mut a = self.pair(dir, relay);
        a.mark_own_device(&self.id()).unwrap();
        a
    }

    /// Pairs A's data directory `dir` with this B without opening A's
    /// requester (a second B: then `reload_peers` on A's).
    pub fn save_peer(&mut self, dir: &std::path::Path, relay: &str) {
        let dd = DataDir::new(dir);
        let (me, _) = dd.identity(Timestamp::now()).unwrap();
        let a_id = me.device.device_id();
        self.a_pk = Some(me.enc_keys.current_statement().public_key().unwrap());
        dd.save_peer(&StoredPeer {
            record: PeerRecord {
                device_id: self.id(),
                name: Some("B".into()),
                enc_key: self.ring.current_statement().clone(),
                relay: relay.into(),
                versions: vec![1],
                features: Vec::new(),
                paired_at: Timestamp::now(),
                safety_code: SafetyCode::from_hash(&[0; 64]),
                safety_code_verified: true,
                safety_code_version: 2,
                safety_code_verified_at: None,
                role: Role::Joiner,
                own_device: false,
                joined_by_link: false,
            },
            last_seq_sent: 0,
            last_seq_received: 0,
            seen: Vec::new(),
            peer_paired_at_ms: None,
        })
        .unwrap();
        self.a_id = Some(a_id);
    }

    /// B sends `kind` with `body`; A takes it through its receive path.
    pub fn send(&mut self, a: &mut Requester, kind: &str, body: Value) -> Received {
        self.seq += 1;
        let now = Timestamp::now();
        let Value::Object(body) = body else {
            panic!("an object")
        };
        let env = seal_payload(
            &SealParams {
                sender: &self.key,
                to: self.a_id.as_ref().unwrap(),
                recipient_enc_pk: self.a_pk.as_ref().unwrap(),
                id: new_envelope_id(now).unwrap(),
                ts: u64::try_from(now.unix_millis()).unwrap(),
                ttl: 3600,
            },
            &Payload::new(self.seq, kind, body),
        )
        .unwrap()
        .to_value();
        a.receive(&env).unwrap()
    }

    fn sign(&self, mut doc: Value, ty: DocumentType) -> Value {
        doc.as_object_mut().unwrap().remove("signatures");
        let sig = jws::sign(&doc, self.key.signing_key(), ty).unwrap();
        doc["signatures"] = json!([sig]);
        doc
    }

    /// The grant: agent `research`, Modes 1 to 3 (default 2), a $2 spend cap
    /// and 4 h of wall clock.
    pub fn grant(&self) -> Value {
        self.sign(
            json!({
                "v": 1, "grant_id": GRANT_ID, "revision": self.grant_revision, "status": "active",
                "provider": self.id().as_str(),
                "requester": self.a_id.as_ref().unwrap().as_str(),
                "issued_at": "2026-11-12T14:05:00Z", "expires_at": "2030-01-01T00:00:00Z",
                "agents": [{"agent_id": "research", "skills": {"summarise": "auto"},
                            "default_skill_policy": "never", "modes": self.grant_modes, "default_mode": 2,
                            "caps": {"wall_clock_s": 3600}}],
                "caps": {"spend_usd": "2.00", "wall_clock_s": 14400, "turns": 400},
                "concurrent_tasks": 4, "timeouts": {"approval_s": 86400, "input_s": 86400},
                "restart": {"auto_resubmit_max": 1},
                "mode2": {"providers": ["openrouter"], "formats": ["openai-chat-completions"]}
            }),
            DocumentType::Grant,
        )
    }

    /// The agent's card with a Mode 3 entry whose `sandbox` is `sandbox` and
    /// whose `own_device` says B marked A.
    pub fn card(&mut self, sandbox: &Value) -> Value {
        self.card_revision += 1;
        let id = self.id();
        self.sign(
            json!({
                "name": "Research assistant", "description": "Scripted B.", "version": "1",
                "supportedInterfaces": [{"url": format!("batonly:{}/agents/research", id.as_str()),
                    "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
                "capabilities": {"extensions": [{"uri": "https://batonly.ai/ext/compute/v1",
                    "params": {"v": 1, "agent_id": "research", "provider": id.as_str(),
                        "grant_id": GRANT_ID, "grant_revision": self.grant_revision,
                        "card_revision": self.card_revision, "issued_at": "2026-11-12T14:05:00Z",
                        "runtime": {"kind": "openclaw"},
                        "modes": [{"mode": 1},
                                  {"mode": 2, "formats": ["openai-chat-completions"],
                                   "providers": ["openrouter"], "models": ["openai/gpt-4o-mini"]},
                                  {"mode": 3, "own_device": true, "sandbox": sandbox}],
                        "default_mode": 2,
                        "caps": {"spend_usd": "2.00", "wall_clock_s": 3600, "turns": 400},
                        "limits": {"accepts_files": false},
                        "behaviour": {"progress": "state-only", "cancel_stops_runtime": true}}}]},
                "skills": [{"id": "summarise", "name": "Summarise", "description": "x"}]
            }),
            DocumentType::AgentCard,
        )
    }

    /// The sandbox entry B's tests use: `IMAGE`, both platforms, small.
    pub fn sandbox(egress: &[&str]) -> Value {
        json!({"image": IMAGE, "size_mib": 64, "platforms": ["linux/arm64", "linux/amd64"],
               "resources": {"vcpus": 1, "memory_mib": 512, "disk_mib": 1024},
               "egress": egress, "tool_tunnel": "ssh"})
    }

    /// Issues the grant and a card with `sandbox` to A.
    pub fn share(&mut self, a: &mut Requester, sandbox: &Value) {
        let g = self.grant();
        let r = self.send(a, "grant.issue", json!({"grant": g}));
        assert!(matches!(r, Received::Accepted { .. }), "{r:?}");
        let c = self.card(sandbox);
        let r = self.send(a, "card.update", json!({"cards": [c]}));
        assert!(matches!(r, Received::Accepted { .. }), "{r:?}");
    }

    /// Re-issues the grant with `modes` (a newer revision).
    pub fn reissue(&mut self, a: &mut Requester, modes: &[u8]) {
        self.grant_revision += 1;
        self.grant_modes = modes.to_vec();
        let g = self.grant();
        let r = self.send(a, "grant.issue", json!({"grant": g}));
        assert!(matches!(r, Received::Accepted { .. }), "{r:?}");
    }

    /// Every envelope A queued for B that this B hasn't taken yet, opened,
    /// oldest first.
    pub fn take_from_a(&mut self, a: &Requester) -> Vec<FromA> {
        let me = self.id();
        let a_id = self.a_id.clone().unwrap();
        let state = ReceiverState::default();
        let mut out = Vec::new();
        let mut pending = a.store().outbox_pending().unwrap();
        pending.sort_by_key(|e| e.seq);
        for e in pending {
            if e.peer != me.as_str() || !self.seen.insert(e.envelope_id.clone()) {
                continue;
            }
            let is_paired = |d: &DeviceId| *d == a_id;
            let o = open(
                &e.bytes,
                &OpenContext {
                    me: &me,
                    keys: &self.ring,
                    is_paired: &is_paired,
                    provisional: &batonly_core::envelope::no_provisional,
                    state: &state,
                    now: Timestamp::now(),
                },
            )
            .unwrap_or_else(|r| panic!("A's envelope doesn't open: {r:?}"));
            out.push(FromA {
                kind: o.payload.kind.clone(),
                body: o.payload.body.clone(),
                envelope_id: e.envelope_id.clone(),
            });
        }
        out
    }

    /// Answers A's `SendMessage` (found in `from_a`) with B's task ID.
    pub fn accept_send(&mut self, a: &mut Requester, from_a: &[FromA], task_id: &str) -> Value {
        let req = from_a
            .iter()
            .find(|e| e.kind == "a2a.request" && e.body["rpc"]["method"] == "SendMessage")
            .expect("A's SendMessage");
        let rpc_id = req.body["rpc"]["id"].clone();
        let context = req.body["rpc"]["params"]["message"]["contextId"].clone();
        let r = self.send(
            a,
            "a2a.response",
            json!({"rpc": {"jsonrpc": "2.0", "id": rpc_id,
                "result": {"task": {"id": task_id, "contextId": context,
                    "status": {"state": "TASK_STATE_SUBMITTED"}}}}}),
        );
        assert!(matches!(r, Received::Accepted { .. }), "{r:?}");
        self.adopt_task(task_id);
        Value::Object(req.body.clone())
    }

    /// Records `task_id` as accepted without running A's send (for tests of
    /// the script itself; [`Self::accept_send`] calls it).
    pub fn adopt_task(&mut self, task_id: &str) {
        self.tasks.entry(task_id.to_owned()).or_default().accepted = true;
    }

    /// A status event for `task_id`.
    pub fn status(&mut self, a: &mut Requester, task_id: &str, state: &str, extra: Value) {
        let mut status = json!({"state": state});
        if let Value::Object(m) = extra {
            for (k, v) in m {
                status[k] = v;
            }
        }
        let r = self.send(
            a,
            "a2a.event",
            json!({"a2a_version": "1.0", "event": {"statusUpdate": {
                "taskId": task_id, "contextId": "c", "status": status}}}),
        );
        assert!(matches!(r, Received::Accepted { .. }), "{r:?}");
        if TERMINAL_STATES.contains(&state) {
            self.tasks.entry(task_id.to_owned()).or_default().ended = true;
        }
    }

    /// A status event for `task_id` with the task extension's metadata
    /// (`reason`, `resubmittable`, `side_effects_possible`, ...).
    pub fn status_with(&mut self, a: &mut Requester, task_id: &str, state: &str, fields: &Value) {
        let r = self.send(
            a,
            "a2a.event",
            json!({"a2a_version": "1.0", "event": {"statusUpdate": {
                "taskId": task_id, "contextId": "c", "status": {"state": state},
                "metadata": {batonly_core::a2a::TASK_EXTENSION: fields}}}}),
        );
        assert!(matches!(r, Received::Accepted { .. }), "{r:?}");
        if TERMINAL_STATES.contains(&state) {
            self.tasks.entry(task_id.to_owned()).or_default().ended = true;
        }
    }

    // ---------- the tunnel ----------

    /// The `client_key` B made for `task_id`'s attempt.
    pub fn client_key(&self, task_id: &str) -> Ed25519PublicKey {
        let k = self.tasks[task_id].client_key.as_ref().expect("a request");
        Ed25519PublicKey::from_bytes(k.verifying_key().to_bytes()).unwrap()
    }

    /// The private half of the SSH `client_key` B made for `task_id`'s
    /// attempt (a live test writes it to a file for `ssh`).
    pub fn client_signing_key(&self, task_id: &str) -> SigningKey {
        self.tasks[task_id].client_key.clone().expect("a request")
    }

    /// B's `tunnel.request {task_id, client_key}`: once per attempt, a fresh
    /// SSH client key (B keeps the private half), only for a task that has not
    /// ended. Returns what A's receive path did with it.
    pub fn request_tunnel(&mut self, a: &mut Requester, task_id: &str) -> Received {
        assert!(
            self.tasks.get(task_id).is_some_and(|t| t.accepted),
            "B sends tunnel.request only for a task A has accepted (use request_tunnel_raw for the overtake case)"
        );
        self.request_tunnel_raw(a, task_id)
    }

    /// [`Self::request_tunnel`] for a task A has not heard of yet (the request
    /// overtakes the first event, Q3): no accepted-task check.
    pub fn request_tunnel_raw(&mut self, a: &mut Requester, task_id: &str) -> Received {
        let t = self.tasks.entry(task_id.to_owned()).or_default();
        assert!(!t.ended, "B sends no tunnel.request for an ended task");
        assert!(
            t.client_key.is_none(),
            "one tunnel.request per attempt (use request_tunnel_again for a repeat)"
        );
        t.client_key = Some(fresh_ssh_key());
        self.request_tunnel_again(a, task_id)
    }

    /// The same request again (A answers a repeat with the same offer).
    pub fn request_tunnel_again(&mut self, a: &mut Requester, task_id: &str) -> Received {
        let body = serde_json::to_value(TunnelRequest {
            task_id: task_id.to_owned(),
            client_key: self.client_key(task_id),
        })
        .unwrap();
        let req: TunnelRequest = serde_json::from_value(body.clone()).unwrap();
        req.validate().expect("B's own request is valid");
        self.send(a, TUNNEL_REQUEST, body)
    }

    /// A's offer for `task_id` among `from_a`, checked as B checks it: the
    /// schema (`validate`), the task, a `tunnel_id` B has not seen, a
    /// `prev_tunnel_id` only when it names an earlier offer of this task, an
    /// `expires_at` (the sandbox's hard end, mode3.md § 2.2: creation +
    /// `wall_clock_s` + `keep_s` + 10 min; the 10 minutes of the offer's own
    /// life are the envelope's TTL) in the future and at most `max_end_s`
    /// seconds from now (the host deadline the test expects), and one offer for
    /// the task at most per call. Returns it.
    pub fn check_offer(&mut self, from_a: &[FromA], task_id: &str, max_end_s: u64) -> TunnelOffer {
        let mut offers = from_a
            .iter()
            .filter(|e| e.is(TUNNEL_OFFER) && e.body.get("task_id") == Some(&json!(task_id)));
        let e = offers.next().expect("A's tunnel.offer");
        assert!(offers.next().is_none(), "one offer per request");
        let offer: TunnelOffer =
            serde_json::from_value(Value::Object(e.body.clone())).expect("offer shape");
        offer.validate().expect("offer validates");
        assert_eq!(offer.task_id, task_id, "an offer for the task B asked for");
        let prev_known = offer
            .prev_tunnel_id
            .as_ref()
            .is_some_and(|p| self.tasks.values().any(|o| o.tunnels.contains(p)));
        let t = self.tasks.get_mut(task_id).expect("a task B knows");
        assert!(t.client_key.is_some(), "an offer answers a request");
        assert!(
            !t.tunnels.contains(&offer.tunnel_id),
            "B never accepts a reused tunnel_id"
        );
        if let Some(prev) = &offer.prev_tunnel_id {
            // An earlier offer of this task, or of the task it resubmits
            // (a resubmission is a new task on B).
            assert!(
                t.tunnels.contains(prev) || prev_known,
                "prev_tunnel_id names an earlier offer"
            );
        }
        let now = Timestamp::now().unix_millis();
        let exp = offer.expires_at.unix_millis();
        let max_ms = i64::try_from(max_end_s).unwrap() * 1000;
        assert!(exp > now, "the sandbox's end is in the future");
        assert!(
            exp <= now + max_ms + 5_000,
            "expires_at is within the host deadline the test expects"
        );
        t.tunnels.push(offer.tunnel_id.clone());
        offer
    }

    /// A's answer to a repeated request: the same offer as `first` (same
    /// tunnel, secret, host key and end), for the task. Records nothing new.
    pub fn check_repeat_offer(from_a: &[FromA], task_id: &str, first: &TunnelOffer) -> TunnelOffer {
        let e = from_a
            .iter()
            .find(|e| e.is(TUNNEL_OFFER) && e.body.get("task_id") == Some(&json!(task_id)))
            .expect("A answers a repeat with the offer");
        let again: TunnelOffer =
            serde_json::from_value(Value::Object(e.body.clone())).expect("offer shape");
        again.validate().expect("offer validates");
        assert_eq!(again.tunnel_id, first.tunnel_id, "the same tunnel");
        assert_eq!(
            again.stream_secret.as_bytes(),
            first.stream_secret.as_bytes(),
            "the same secret"
        );
        assert_eq!(again.host_key, first.host_key, "the same host key");
        assert_eq!(again.expires_at, first.expires_at, "the same end");
        again
    }

    /// B's side of one stream connection for `offer`, signed with B's device
    /// key: `conn` 0 first, then `conn + 1` only to replace (the same `conn`
    /// again is a reconnect); any other jump panics.
    pub fn stream_config(
        &mut self,
        offer: &TunnelOffer,
        relay_url: &str,
        stream_url: &str,
        conn: u32,
        timing: Timing,
    ) -> StreamConfig {
        let key = offer.tunnel_id.to_string();
        match self.conns.get(&key) {
            None => assert_eq!(conn, 0, "a tunnel's first connection is conn 0"),
            Some(&last) => assert!(
                conn == last || conn == last + 1,
                "conn {conn} after conn {last}: only conn + 1 replaces"
            ),
        }
        self.conns.insert(key, conn);
        StreamConfig {
            relay_url: relay_url.to_owned(),
            stream_url: stream_url.to_owned(),
            key: self.key.signing_key().clone(),
            peer: self.a_id.clone().unwrap(),
            secret: offer.stream_secret.clone(),
            tunnel_id: TunnelId::from(&offer.tunnel_id),
            conn,
            options: Options::default(),
            timing,
        }
    }

    /// The terminal event, then `tunnel.close` (mode3.md § 7.6 order). `fields`
    /// is the task extension's metadata; `close` is `(tunnel_id, reason,
    /// detail)` with a reason from [`B_CLOSE_REASONS`].
    pub fn end_task(
        &mut self,
        a: &mut Requester,
        task_id: &str,
        state: &str,
        fields: &Value,
        close: (Option<&Uuid7>, CloseReason, Option<&str>),
    ) -> Received {
        assert!(TERMINAL_STATES.contains(&state), "a terminal state");
        self.status_with(a, task_id, state, fields);
        self.close_tunnel(a, task_id, close.0, close.1, close.2)
    }

    /// The detach case: `FAILED sandbox_unavailable`, resubmittable with side
    /// effects possible, then `tunnel.close unreachable` (mode3.md § 5, § 10).
    pub fn detach_timeout(
        &mut self,
        a: &mut Requester,
        task_id: &str,
        tunnel_id: &Uuid7,
    ) -> Received {
        self.end_task(
            a,
            task_id,
            "TASK_STATE_FAILED",
            &json!({"reason": "sandbox_unavailable", "resubmittable": true,
                    "side_effects_possible": true}),
            (Some(tunnel_id), CloseReason::Unreachable, None),
        )
    }

    /// B's `tunnel.close`: a reason B sends, after the task's terminal event
    /// (§ 7.6), a `detail` only with `error`, and then a code from B's list.
    pub fn close_tunnel(
        &mut self,
        a: &mut Requester,
        task_id: &str,
        tunnel_id: Option<&Uuid7>,
        reason: CloseReason,
        detail_code: Option<&str>,
    ) -> Received {
        assert!(
            B_CLOSE_REASONS.contains(&reason),
            "B does not send tunnel.close {reason}"
        );
        assert!(
            self.tasks.get(task_id).is_some_and(|t| t.ended),
            "the terminal event goes before tunnel.close"
        );
        if let Some(d) = detail_code {
            assert!(
                detail::is_code_shaped(d),
                "detail is a code, never free text"
            );
        }
        self.close_raw(a, task_id, tunnel_id, reason, detail_code)
    }

    /// A `tunnel.close` with no script checks: any reason (an out-of-role one,
    /// to see A treat it as `error`), any order. Still a valid body.
    pub fn close_raw(
        &mut self,
        a: &mut Requester,
        task_id: &str,
        tunnel_id: Option<&Uuid7>,
        reason: CloseReason,
        detail_text: Option<&str>,
    ) -> Received {
        let close = TunnelClose {
            task_id: task_id.to_owned(),
            tunnel_id: tunnel_id.cloned(),
            reason,
            detail: detail_text.map(str::to_owned),
        };
        close.validate().expect("a valid tunnel.close");
        self.send(a, TUNNEL_CLOSE, serde_json::to_value(close).unwrap())
    }

    /// Checks a `tunnel.close` A sent (found in `from_a`): a reason from
    /// [`A_CLOSE_REASONS`], valid, and for `error` one of A's codes.
    pub fn check_close_from_a(from_a: &[FromA], task_id: &str) -> TunnelClose {
        let e = from_a
            .iter()
            .find(|e| e.is(TUNNEL_CLOSE) && e.body.get("task_id") == Some(&json!(task_id)))
            .expect("A's tunnel.close for the task");
        let close: TunnelClose =
            serde_json::from_value(Value::Object(e.body.clone())).expect("close shape");
        close.validate().expect("close validates");
        assert_eq!(close.task_id, task_id);
        assert!(
            A_CLOSE_REASONS.contains(&close.reason),
            "A does not send tunnel.close {}",
            close.reason
        );
        if let Some(d) = &close.detail {
            assert!(detail::is_a_code(d), "A's detail is one of its codes: {d}");
        }
        close
    }
}

/// A fresh Ed25519 signing key from the OS (the SSH client key B makes for an
/// attempt).
fn fresh_ssh_key() -> SigningKey {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    SigningKey::from_bytes(&seed)
}
