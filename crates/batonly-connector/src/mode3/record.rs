//! The B-side tunnel record's lifecycle ([mode3.md § 7.2], § 7.6): the
//! attempt's key, `tunnel.request`, A's `tunnel.offer` and `tunnel.close`,
//! the connection number, the stream registration, teardown and the orphan
//! sweep. The rows themselves are in the task store
//! ([`crate::store::TunnelRecord`]).
//!
//! **Where the secret is.** A `tunnel.offer`'s `stream_secret` is taken out
//! of the payload before the inbox stores it ([`take_stream_secret`]), held
//! in memory until the offer is acted on, then put in the key store under
//! [`secret_ref`] (the record names the entry, never the value). The key
//! store is [`batonly_core::crypto::KeyStore`]; the daemon passes the data
//! directory's `0600`-file store, as for the device identity, until the OS
//! key store implementation of that trait lands (TODO, pairing.md § Device
//! identity). A secret lost to a crash between the inbox commit and the
//! action makes the offer unusable; the start window then decides (§ 6).
//!
//! **What the wrapper sees.** The wrapper and `tunnel attach` keep finding
//! a running attempt through [`FileRegistry`]: [`Tunnels::mark_running`]
//! publishes it from the record and teardown withdraws it. They are short
//! separate processes on every tool call, and the registry's single
//! `0600` file with its checked chain ([`super::trust`]) is less for them
//! to trust than opening the connector's database.
//!
//! **One step at a time.** Beginning an attempt, acting on an offer,
//! publishing a running attempt, teardown and the sweep run under one
//! lifecycle lock, so the sweep never sees an attempt half begun (a
//! `requested` record without its queued request is then always a crash's
//! leftover), never removes the directory of an attempt being begun, and an
//! offer can't be registered with the transport after its attempt ended.
//! The steps are short and synchronous (`SQLite` and local files), so the
//! lock is never held across an `await`. Ending a record is also a
//! compare-and-set on the state the caller read
//! ([`TaskStore::end_tunnel`]).
//!
//! [mode3.md § 7.2]: ../../../../docs/protocol/mode3.md

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use batonly_core::a2a::TaskState;
use batonly_core::crypto::{KeyStore, KeyStoreError};
use batonly_core::mode3::{
    CloseReason, Ed25519PublicKey, StreamSecret, TUNNEL_OFFER, TunnelClose, TunnelOffer,
    TunnelRequest,
};
use batonly_core::types::{DeviceId, Timestamp, Uuid7};
use ed25519_dalek::SigningKey;
use serde_json::{Map, Value};
use tokio::sync::watch;
use zeroize::Zeroizing;

use super::registry::{FileRegistry, LiveAttempt};
use super::relay_transport::{RelayTunnelTransport, StreamTunnel};
use super::{AttemptName, Mode3Runtime};
use crate::orchestrator::Orchestrator;
use crate::outbox::{Outbound, OutboxMessage};
use crate::store::{OfferUpdate, StoreError, TaskStore, TunnelRecord, TunnelState};

/// The attempt's private key file in its data directory.
pub const KEY_FILE: &str = "id_ed25519";
/// The attempt's one-line `known_hosts` in its data directory.
pub const KNOWN_HOSTS_FILE: &str = "known_hosts";
/// The prefix of an attempt's key-store entry for `stream_secret`.
pub const SECRET_PREFIX: &str = "m3ss-";

/// The task store the records live in.
pub trait TunnelDb: Send + Sync {
    /// The store.
    fn store(&self) -> &TaskStore;
}

impl TunnelDb for TaskStore {
    fn store(&self) -> &TaskStore {
        self
    }
}

impl TunnelDb for Orchestrator {
    fn store(&self) -> &TaskStore {
        Orchestrator::store(self)
    }
}

/// The attempt's data directory, `<data>/mode3/<task_id>/` (§ 7.2). The
/// task ID is B-minted; anything but a `UUIDv7` is refused, so it is a safe
/// path component.
///
/// # Errors
///
/// [`RecordError::BadTaskId`].
pub fn attempt_dir(data_dir: &Path, task_id: &str) -> Result<PathBuf, RecordError> {
    task_id
        .parse::<Uuid7>()
        .map_err(|_| RecordError::BadTaskId)?;
    Ok(data_dir.join("mode3").join(task_id))
}

/// The key-store entry name for an attempt's `stream_secret`. Derived from
/// the attempt, so teardown can delete it even when a crash came before the
/// record named it.
#[must_use]
pub fn secret_ref(attempt: &AttemptName) -> String {
    format!("{SECRET_PREFIX}{attempt}")
}

/// Receiving, before the inbox commit: takes `stream_secret` out of a
/// `tunnel.offer` body (any other type is left alone). The field is always
/// removed; `None` when it was absent or not a well-formed secret.
pub fn take_stream_secret(kind: &str, body: &mut Map<String, Value>) -> Option<StreamSecret> {
    if kind != TUNNEL_OFFER {
        return None;
    }
    let v = body.remove("stream_secret")?;
    let Value::String(s) = v else {
        return None;
    };
    let s = Zeroizing::new(s);
    let bytes = Zeroizing::new(batonly_core::types::b64u_decode(&s).ok()?);
    let arr: [u8; 32] = bytes.as_slice().try_into().ok()?;
    let secret = StreamSecret::from_bytes(arr);
    // Canonical base64url only, as the wire type parses it.
    (secret.to_b64u().as_str() == s.as_str()).then_some(secret)
}

/// Offer secrets held in memory between the inbox commit and the action
/// ([`take_stream_secret`]), by envelope ID. Bounded: an entry older than an
/// offer's TTL is dropped, and at most [`HeldSecrets::CAP`] are kept (the
/// oldest goes first), so a peer can't grow it and an offer never acted on
/// doesn't keep its secret.
#[derive(Default)]
pub struct HeldSecrets(HashMap<String, (std::time::Instant, StreamSecret)>);

impl std::fmt::Debug for HeldSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HeldSecrets({} held)", self.0.len())
    }
}

impl HeldSecrets {
    /// The most entries held.
    pub const CAP: usize = 64;
    /// How long an entry is held: an offer's TTL.
    pub const TTL: std::time::Duration =
        std::time::Duration::from_secs(batonly_core::mode3::OFFER_TTL_S);

    /// Holds `secret` for envelope `id`.
    pub fn insert(&mut self, id: String, secret: StreamSecret, now: std::time::Instant) {
        self.0
            .retain(|_, (at, _)| now.saturating_duration_since(*at) < Self::TTL);
        while self.0.len() >= Self::CAP {
            let Some(oldest) = self
                .0
                .iter()
                .min_by_key(|(_, (at, _))| *at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.0.remove(&oldest);
        }
        self.0.insert(id, (now, secret));
    }

    /// Takes the secret for envelope `id`, if held and not expired.
    pub fn take(&mut self, id: &str, now: std::time::Instant) -> Option<StreamSecret> {
        let (at, s) = self.0.remove(id)?;
        (now.saturating_duration_since(at) < Self::TTL).then_some(s)
    }

    /// How many are held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether none is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// A stored `tunnel.offer` body: [`TunnelOffer`] without `stream_secret`,
/// with the same closed field set.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredOffer {
    task_id: String,
    tunnel_id: Uuid7,
    #[serde(default, deserialize_with = "present")]
    prev_tunnel_id: Option<Uuid7>,
    host_key: Ed25519PublicKey,
    expires_at: Timestamp,
}

/// An optional field that, when present, must not be `null`.
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

/// Builds the typed offer from a stored body (without the secret) and the
/// held secret, which never goes back into JSON.
fn offer_from(body: &Map<String, Value>, secret: StreamSecret) -> Result<TunnelOffer, String> {
    let o: StoredOffer =
        serde_json::from_value(Value::Object(body.clone())).map_err(|e| e.to_string())?;
    let o = TunnelOffer {
        task_id: o.task_id,
        tunnel_id: o.tunnel_id,
        prev_tunnel_id: o.prev_tunnel_id,
        stream_secret: secret,
        host_key: o.host_key,
        expires_at: o.expires_at,
    };
    o.validate().map_err(|e| e.to_string())?;
    Ok(o)
}

/// An attempt's Ed25519 client key (§ 7.2 step 1). The private half stays
/// on B, in a `0600` file `ssh` reads; only the public half is sent.
pub struct AttemptKey(SigningKey);

impl std::fmt::Debug for AttemptKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("AttemptKey").field(&self.public()).finish()
    }
}

impl AttemptKey {
    /// A fresh key from the OS random source.
    ///
    /// # Errors
    ///
    /// The random source failed.
    pub fn generate() -> Result<Self, RecordError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut_slice()).map_err(|_| RecordError::Rng)?;
        Ok(Self(SigningKey::from_bytes(&seed)))
    }

    /// The public half, as `tunnel.request` carries it.
    ///
    /// # Panics
    ///
    /// Never: a signing key's public key is a valid, non-weak point.
    #[must_use]
    pub fn public(&self) -> Ed25519PublicKey {
        Ed25519PublicKey::from_bytes(self.0.verifying_key().to_bytes())
            .expect("an Ed25519 public key")
    }

    /// The unencrypted OpenSSH private key file (`openssh-key-v1`).
    #[must_use]
    pub fn openssh_private(&self) -> Zeroizing<String> {
        fn put(buf: &mut Vec<u8>, s: &[u8]) {
            buf.extend_from_slice(&u32::try_from(s.len()).unwrap_or(0).to_be_bytes());
            buf.extend_from_slice(s);
        }
        let pk = self.0.verifying_key().to_bytes();
        let mut pub_blob = Vec::new();
        put(&mut pub_blob, b"ssh-ed25519");
        put(&mut pub_blob, &pk);
        let mut check = [0u8; 4];
        let _ = getrandom::fill(&mut check);
        let mut keypair = Zeroizing::new([0u8; 64]);
        keypair[..32].copy_from_slice(self.0.as_bytes());
        keypair[32..].copy_from_slice(&pk);
        let mut private = Zeroizing::new(Vec::with_capacity(160));
        private.extend_from_slice(&check);
        private.extend_from_slice(&check);
        put(&mut private, b"ssh-ed25519");
        put(&mut private, &pk);
        put(&mut private, keypair.as_slice());
        put(&mut private, b"");
        let mut pad = 1u8;
        while private.len() % 8 != 0 {
            private.push(pad);
            pad += 1;
        }
        let mut raw = Zeroizing::new(Vec::with_capacity(256));
        raw.extend_from_slice(b"openssh-key-v1\0");
        put(&mut raw, b"none");
        put(&mut raw, b"none");
        put(&mut raw, b"");
        raw.extend_from_slice(&1u32.to_be_bytes());
        put(&mut raw, &pub_blob);
        put(&mut raw, &private);
        let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(raw.as_slice()));
        let mut out = Zeroizing::new(String::with_capacity(b64.len() + 80));
        out.push_str("-----BEGIN OPENSSH PRIVATE KEY-----\n");
        for chunk in b64.as_bytes().chunks(70) {
            out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
            out.push('\n');
        }
        out.push_str("-----END OPENSSH PRIVATE KEY-----\n");
        out
    }
}

/// Why a record operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RecordError {
    /// The task ID isn't a `UUIDv7`.
    #[error("not a valid task ID for a Mode 3 attempt")]
    BadTaskId,
    /// The OS random source failed.
    #[error("the OS random source failed")]
    Rng,
    /// The task store.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The key store.
    #[error("key store: {0}")]
    KeyStore(#[from] KeyStoreError),
    /// A file or directory.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// The attempt isn't in the state the operation needs.
    #[error("the attempt is not {0}")]
    State(&'static str),
}

/// What [`Tunnels::begin_attempt`] needs.
#[derive(Debug, Clone)]
pub struct BeginAttempt<'a> {
    /// B's task ID (a `UUIDv7`): an open task in the store, whose sender
    /// (`requester`) becomes the only device the attempt talks to.
    pub task_id: &'a str,
    /// The runtime.
    pub runtime: Mode3Runtime,
    /// The start window, seconds (§ 5).
    pub start_window_s: u64,
    /// For a resubmission: the resubmitted attempt's `tunnel_id`
    /// ([`TaskStore::last_tunnel_id`] of the old task).
    pub prev_tunnel_id: Option<Uuid7>,
}

/// A begun attempt: the record is `requested` and `tunnel.request` queued.
#[derive(Debug, Clone)]
pub struct Begun {
    /// The attempt.
    pub attempt: AttemptName,
    /// The queued request.
    pub request: TunnelRequest,
    /// The private key file.
    pub key_path: PathBuf,
}

/// What became of an inbound `tunnel.offer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfferOutcome {
    /// Accepted: the record is `offered`.
    Accepted {
        /// The attempt.
        attempt: AttemptName,
        /// The task.
        task_id: String,
    },
    /// The same offer again (A repeats its offer for a repeated request):
    /// nothing changed.
    Duplicate {
        /// The attempt.
        attempt: AttemptName,
    },
    /// Ignored (and logged by the caller); the start window decides (§ 6).
    Refused(OfferRefusal),
}

/// What was wrong with a peer's body, as the parser or the validator said
/// it, for a refusal's text. That text can quote the body (a field name the
/// peer made up, say), and refusals are logged: it is kept in the form
/// [`batonly_core::log::untrusted`] gives it (audit M3-08).
fn peer_text(e: &dyn std::fmt::Display) -> String {
    batonly_core::log::untrusted(&e.to_string())
}

/// Why an offer was ignored. Never holds the secret.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OfferRefusal {
    /// Not a well-formed offer (including a bad `host_key`). The detail is
    /// safe for a log line (quoted, with no control characters).
    #[error("malformed tunnel.offer: {0}")]
    Malformed(String),
    /// The secret was missing or bad, or lost in a restart.
    #[error("tunnel.offer without a usable stream_secret")]
    MissingSecret,
    /// No open request for this task (unknown, or its attempt ended).
    #[error("no open tunnel.request for this task")]
    UnknownTask,
    /// The task itself has ended.
    #[error("the task has ended")]
    TaskEnded,
    /// Not from the device that sent the task.
    #[error("not from the task's sender")]
    WrongSender,
    /// The attempt already has another offer.
    #[error("the attempt already has an offer")]
    AlreadyOffered,
    /// `tunnel_id` was seen before.
    #[error("tunnel_id was used before")]
    ReusedTunnelId,
    /// `prev_tunnel_id` doesn't name the attempt this resubmits.
    #[error("prev_tunnel_id does not name the resubmitted attempt's tunnel")]
    PrevTunnelId,
    /// `expires_at` has passed.
    #[error("the sandbox's expires_at has passed")]
    Expired,
    /// The start window is over (§ 5): the attempt is ending
    /// `start_timeout`.
    #[error("the start window is over")]
    StartWindowOver,
    /// Storing it failed (store, key store or file).
    #[error("could not store the offer: {0}")]
    Failed(String),
}

/// What became of an inbound `tunnel.close`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseOutcome {
    /// Valid: the caller ends the attempt (stop the turn, end the task,
    /// [`Tunnels::teardown`] with [`TunnelEnd::ClosedByPeer`]).
    Closed {
        /// The attempt.
        attempt: AttemptName,
        /// The task.
        task_id: String,
        /// A's reason: `task_ended`, `sandbox_lost` or `error`. A reason
        /// only B sends (`start_timeout`, `unreachable`) is logged and taken
        /// as `error`.
        reason: CloseReason,
    },
    /// Ignored (and logged by the caller).
    Refused(CloseRefusal),
}

/// Why a close was ignored.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CloseRefusal {
    /// Not a well-formed close. The detail is safe for a log line (quoted,
    /// with no control characters).
    #[error("malformed tunnel.close: {0}")]
    Malformed(String),
    /// No live attempt for this task.
    #[error("no live tunnel for this task")]
    UnknownTask,
    /// Not from the device that sent the task.
    #[error("not from the task's sender")]
    WrongSender,
    /// Reading the record failed.
    #[error("could not read the tunnel record: {0}")]
    Failed(String),
    /// It names a tunnel that isn't the attempt's (or there is no offer
    /// yet), or names none after the offer.
    #[error("tunnel_id does not match the attempt's tunnel")]
    WrongTunnel,
}

/// How an attempt's tunnel ends, for [`Tunnels::teardown`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelEnd {
    /// B ends it: queue `tunnel.close` with this reason (and `detail`, for
    /// `error`).
    Close(CloseReason, Option<String>),
    /// A closed it (`tunnel.close` from A): no close back.
    ClosedByPeer(CloseReason),
    /// The request never went out (a failure while beginning): nothing to
    /// tell A.
    Abandoned,
}

/// One attempt the sweep ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Swept {
    /// The attempt.
    pub attempt: AttemptName,
    /// Its task.
    pub task_id: String,
    /// The reason sent in B's `tunnel.close` (`None`: none was sent, as the
    /// request never was). For `start_timeout`, and for `None`, the task is
    /// still open and the caller ends it `FAILED`, `sandbox_unavailable`
    /// (resubmittable).
    pub reason: Option<CloseReason>,
}

/// What a sweep did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SweepReport {
    /// Attempts ended now.
    pub ended: Vec<Swept>,
    /// Ended attempts whose cleanup finished now.
    pub cleaned: Vec<AttemptName>,
    /// `<data>/mode3/*` directories no record owns, removed.
    pub stray_dirs: Vec<PathBuf>,
    /// Registry entries for attempts not running, withdrawn.
    pub stray_published: Vec<AttemptName>,
    /// What failed (retried on the next sweep).
    pub errors: Vec<String>,
}

/// The tunnel records and everything they own.
pub struct Tunnels {
    db: Arc<dyn TunnelDb>,
    keys: Arc<dyn KeyStore>,
    data_dir: PathBuf,
    registry: FileRegistry,
    transport: Mutex<Option<Arc<RelayTunnelTransport>>>,
    conns: Mutex<HashMap<AttemptName, watch::Sender<Option<u32>>>>,
    /// The lifecycle lock (module docs).
    lifecycle: Mutex<()>,
}

impl std::fmt::Debug for Tunnels {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tunnels")
            .field("data_dir", &self.data_dir)
            .finish_non_exhaustive()
    }
}

fn store_failed(e: impl std::fmt::Display) -> OfferRefusal {
    OfferRefusal::Failed(e.to_string())
}

impl Tunnels {
    /// The records in `db`, with secrets in `keys`, attempt directories
    /// under `<data_dir>/mode3/` and the wrapper's registry under
    /// `<data_dir>/connector/mode3-attempts/`.
    #[must_use]
    pub fn new(db: Arc<dyn TunnelDb>, keys: Arc<dyn KeyStore>, data_dir: PathBuf) -> Self {
        let registry = FileRegistry::in_data_dir(&data_dir);
        Self {
            db,
            keys,
            data_dir,
            registry,
            transport: Mutex::new(None),
            conns: Mutex::new(HashMap::new()),
            lifecycle: Mutex::new(()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lifecycle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn store(&self) -> &TaskStore {
        self.db.store()
    }

    /// The registry the wrapper and `tunnel attach` read.
    #[must_use]
    pub fn registry(&self) -> &FileRegistry {
        &self.registry
    }

    /// Serve offered attempts' streams through `t` from now on, and
    /// register the attempts already offered or running (after a restart).
    /// Returns the attempts registered.
    ///
    /// Calling it again with the same transport (a relay reconnect) leaves
    /// the attempts it already serves alone: registering one again would drop
    /// its link state, which the detach rule reads.
    pub fn set_transport(&self, t: &Arc<RelayTunnelTransport>) -> Vec<AttemptName> {
        *self
            .transport
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(t));
        let mut done = Vec::new();
        let live = self
            .store()
            .tunnels_in_states(&[TunnelState::Offered, TunnelState::Running])
            .unwrap_or_default();
        for rec in live {
            if t.is_registered(&rec.attempt) {
                continue;
            }
            match self.stream_tunnel(&rec) {
                Ok(st) => {
                    t.register(rec.attempt.clone(), st);
                    done.push(rec.attempt);
                }
                Err(e) => {
                    batonly_core::elog!("mode3: attempt {}: no stream tunnel: {e}", rec.attempt);
                }
            }
        }
        done
    }

    /// Stop offering streams (the relay is gone, or does not offer the
    /// stream feature). An attempt already serving keeps its own handle to
    /// the old transport, which ends with it.
    pub fn clear_transport(&self) {
        *self
            .transport
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// The record of `attempt`, if the store has one.
    #[must_use]
    pub fn record(&self, attempt: &AttemptName) -> Option<TunnelRecord> {
        self.store().tunnel(attempt).ok().flatten()
    }

    /// The record of `task_id`'s live (not ended) attempt, if any.
    #[must_use]
    pub fn live_for_task(&self, task_id: &str) -> Option<TunnelRecord> {
        self.store().live_tunnel_for_task(task_id).ok().flatten()
    }

    /// The `tunnel_id` of the task's last attempt, for a resubmission's
    /// `prev_tunnel_id`.
    #[must_use]
    pub fn last_tunnel_id(&self, task_id: &str) -> Option<Uuid7> {
        self.store().last_tunnel_id(task_id).ok().flatten()
    }

    /// The state of `task_id`, if the store has the task (`None`: it has
    /// not, or the store can't be read).
    #[must_use]
    pub fn task_state(&self, task_id: &str) -> Option<TaskState> {
        self.store().task(task_id).ok().flatten().map(|t| t.state)
    }

    /// `Ok(None)` when the store has no such task, `None` when it can't be
    /// read.
    #[must_use]
    pub fn task_state_known(&self, task_id: &str) -> Option<Option<TaskState>> {
        self.store().task(task_id).ok().map(|t| t.map(|t| t.state))
    }

    /// Every attempt that is not `ended`; a store error reads as none (for
    /// callers that only look). A caller that must not act on a record it
    /// could not read uses [`Self::try_open_records`].
    #[must_use]
    pub fn open_records(&self) -> Vec<TunnelRecord> {
        self.try_open_records().unwrap_or_default()
    }

    /// [`Self::open_records`] that says when the records could not be read
    /// (a corrupt or missing `tunnels` table), so a decision that depends on
    /// none being open can fail closed (#279, R929-3).
    ///
    /// # Errors
    ///
    /// The store.
    pub fn try_open_records(&self) -> Result<Vec<TunnelRecord>, StoreError> {
        self.store().tunnels_in_states(&[
            TunnelState::Requested,
            TunnelState::Offered,
            TunnelState::Running,
        ])
    }

    /// The transport serving offered attempts now, if the relay offers one.
    #[must_use]
    pub fn transport(&self) -> Option<Arc<RelayTunnelTransport>> {
        self.transport
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The stream parameters of an offered attempt, with the secret from the
    /// key store.
    ///
    /// # Errors
    ///
    /// Not offered yet, or the secret is missing from the key store.
    pub fn stream_tunnel(&self, rec: &TunnelRecord) -> Result<StreamTunnel, RecordError> {
        let (Some(tunnel_id), Some(name)) = (&rec.tunnel_id, &rec.secret_ref) else {
            return Err(RecordError::State("offered"));
        };
        let bytes = self
            .keys
            .get(name)?
            .ok_or(RecordError::State("holding its stream secret"))?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| RecordError::State("holding a 32-byte stream secret"))?;
        Ok(StreamTunnel {
            tunnel_id: tunnel_id.clone(),
            stream_secret: StreamSecret::from_bytes(arr),
            peer: rec.peer.clone(),
        })
    }

    /// § 7.2 steps 1 and 2: persist the record (`requested`), write the
    /// attempt's key `0600` into `<data>/mode3/<task_id>/`, and queue
    /// `tunnel.request` to the task's sender. A failure after the record
    /// exists ends it again (and the sweep finishes any cleanup).
    ///
    /// # Errors
    ///
    /// A bad task ID, a task that already has a live attempt
    /// ([`StoreError::Duplicate`]), or a store, file or random failure.
    pub fn begin_attempt(
        &self,
        req: &BeginAttempt<'_>,
        now: Timestamp,
    ) -> Result<Begun, RecordError> {
        let _held = self.lock();
        let dir = attempt_dir(&self.data_dir, req.task_id)?;
        let peer = match self.store().task(req.task_id)? {
            Some(t) if !t.state.is_terminal() => t.requester,
            _ => return Err(RecordError::State("an open task")),
        };
        let attempt =
            AttemptName::new(&crate::ids::new_id()).map_err(|_| RecordError::State("named"))?;
        let key = AttemptKey::generate()?;
        let key_path = dir.join(KEY_FILE);
        let window = i64::try_from(req.start_window_s).unwrap_or(i64::MAX / 2000);
        let rec = TunnelRecord::requested(
            attempt.clone(),
            req.task_id.to_owned(),
            peer.clone(),
            req.runtime,
            key.public(),
            key_path.clone(),
            req.prev_tunnel_id.clone(),
            now.plus_seconds(window),
            now,
        );
        // Write-ahead: the record exists before anything outside the store.
        self.store().insert_tunnel(&rec)?;
        let request = TunnelRequest {
            task_id: req.task_id.to_owned(),
            client_key: key.public(),
        };
        let rest = (|| -> Result<(), RecordError> {
            fresh_private_dir(&self.data_dir.join("mode3"), &dir)?;
            write_private_new(&key_path, key.openssh_private().as_bytes())?;
            let out = OutboxMessage {
                id: crate::ids::new_id(),
                recipient: peer,
                reply_to: None,
                payload: Outbound::TunnelRequest {
                    request: request.clone(),
                },
            };
            if self.store().queue_tunnel_request(&attempt, &[out], now)? {
                Ok(())
            } else {
                Err(RecordError::State("requested"))
            }
        })();
        if let Err(e) = rest {
            let _ = self.teardown_locked(&attempt, None, &TunnelEnd::Abandoned, now);
            return Err(e);
        }
        Ok(Begun {
            attempt,
            request,
            key_path,
        })
    }

    /// § 7.2 step 3: acts on an inbound `tunnel.offer` (its stored body and
    /// the secret [`take_stream_secret`] held). Checks that it is from the
    /// task's sender, for a task whose attempt is `requested`, with a new
    /// `tunnel_id`, a `prev_tunnel_id` only naming the resubmitted attempt's
    /// tunnel, and well-formed keys; then puts the secret in the key store,
    /// writes `known_hosts` and moves the record to `offered`.
    pub fn on_offer(
        &self,
        sender: &DeviceId,
        body: &Map<String, Value>,
        secret: Option<StreamSecret>,
        now: Timestamp,
    ) -> OfferOutcome {
        use OfferOutcome::Refused;
        let Some(secret) = secret else {
            return Refused(OfferRefusal::MissingSecret);
        };
        let _held = self.lock();
        let offer = match offer_from(body, secret) {
            Ok(o) => o,
            Err(e) => return Refused(OfferRefusal::Malformed(peer_text(&e))),
        };
        let rec = match self.store().live_tunnel_for_task(&offer.task_id) {
            Ok(Some(r)) => r,
            Ok(None) => return Refused(OfferRefusal::UnknownTask),
            Err(e) => return Refused(store_failed(e)),
        };
        if &rec.peer != sender {
            return Refused(OfferRefusal::WrongSender);
        }
        match self.store().task(&offer.task_id) {
            Ok(Some(t)) if !t.state.is_terminal() => {}
            Ok(_) => return Refused(OfferRefusal::TaskEnded),
            Err(e) => return Refused(store_failed(e)),
        }
        if rec.state != TunnelState::Requested {
            return if rec.tunnel_id.as_ref() == Some(&offer.tunnel_id) {
                OfferOutcome::Duplicate {
                    attempt: rec.attempt,
                }
            } else {
                Refused(OfferRefusal::AlreadyOffered)
            };
        }
        if now >= rec.start_deadline {
            return Refused(OfferRefusal::StartWindowOver);
        }
        match self.store().tunnel_id_seen(&offer.tunnel_id) {
            Ok(false) => {}
            Ok(true) => return Refused(OfferRefusal::ReusedTunnelId),
            Err(e) => return Refused(store_failed(e)),
        }
        if offer.prev_tunnel_id.is_some() && offer.prev_tunnel_id != rec.prev_tunnel_id {
            return Refused(OfferRefusal::PrevTunnelId);
        }
        if offer.expires_at <= now {
            return Refused(OfferRefusal::Expired);
        }
        match self.accept_offer(&rec, &offer, now) {
            Ok(true) => OfferOutcome::Accepted {
                attempt: rec.attempt,
                task_id: rec.task_id,
            },
            Ok(false) => Refused(OfferRefusal::AlreadyOffered),
            Err(RecordError::Store(StoreError::Duplicate)) => Refused(OfferRefusal::ReusedTunnelId),
            Err(e) => Refused(store_failed(e)),
        }
    }

    fn accept_offer(
        &self,
        rec: &TunnelRecord,
        offer: &TunnelOffer,
        now: Timestamp,
    ) -> Result<bool, RecordError> {
        let name = secret_ref(&rec.attempt);
        let dir = attempt_dir(&self.data_dir, &rec.task_id)?;
        let kh = dir.join(KNOWN_HOSTS_FILE);
        self.keys.put(&name, offer.stream_secret.as_bytes())?;
        let stored = (|| -> Result<bool, RecordError> {
            write_private_replace(
                &kh,
                super::sshconf::known_hosts_line(&rec.attempt, offer.host_key.as_bytes())
                    .as_bytes(),
            )?;
            Ok(self.store().offer_tunnel(
                &rec.attempt,
                &OfferUpdate {
                    tunnel_id: &offer.tunnel_id,
                    secret_ref: &name,
                    known_hosts_path: &kh,
                    expires_at: offer.expires_at,
                },
                now,
            )?)
        })();
        match stored {
            Ok(true) => {
                if let Some(t) = self.transport() {
                    t.register(
                        rec.attempt.clone(),
                        StreamTunnel {
                            tunnel_id: offer.tunnel_id.clone(),
                            stream_secret: offer.stream_secret.clone(),
                            peer: rec.peer.clone(),
                        },
                    );
                }
                // Ended meanwhile (another process, or a teardown that
                // didn't take the lock): don't leave it served.
                self.drop_if_ended(&rec.attempt);
                Ok(true)
            }
            other => {
                // Not offered: the secret and file must not outlive that.
                let _ = self.keys.delete(&name);
                let _ = remove_file_if_present(&kh);
                other
            }
        }
    }

    /// Stops serving `attempt` and deletes its secret if its record has
    /// ended (or is gone). Returns whether it had.
    fn drop_if_ended(&self, attempt: &AttemptName) -> bool {
        let ended = !matches!(
            self.store().tunnel(attempt),
            Ok(Some(r)) if r.state != TunnelState::Ended
        );
        if ended {
            if let Some(t) = self.transport() {
                t.unregister(attempt);
            }
            let _ = self.keys.delete(&secret_ref(attempt));
        }
        ended
    }

    /// Acts on an inbound `tunnel.close` from A: checks it and names the
    /// attempt to end. It changes nothing itself: the caller stops the turn,
    /// ends the task and calls [`Self::teardown`] with no close of its own
    /// (§ 7.6).
    pub fn on_close(&self, sender: &DeviceId, body: &Map<String, Value>) -> CloseOutcome {
        use CloseOutcome::Refused;
        let close: TunnelClose = match serde_json::from_value(Value::Object(body.clone())) {
            Ok(c) => c,
            Err(e) => return Refused(CloseRefusal::Malformed(peer_text(&e))),
        };
        if let Err(e) = close.validate() {
            return Refused(CloseRefusal::Malformed(peer_text(&e)));
        }
        let rec = match self.store().live_tunnel_for_task(&close.task_id) {
            Ok(Some(r)) => r,
            Ok(None) => return Refused(CloseRefusal::UnknownTask),
            Err(e) => return Refused(CloseRefusal::Failed(e.to_string())),
        };
        if &rec.peer != sender {
            return Refused(CloseRefusal::WrongSender);
        }
        // Before an offer, A can only refuse the request (no tunnel_id);
        // after it, a close names the attempt's tunnel.
        if close.tunnel_id != rec.tunnel_id {
            return Refused(CloseRefusal::WrongTunnel);
        }
        // Only B sends these; from A they still end the attempt, as `error`.
        let reason = match close.reason {
            r @ (CloseReason::StartTimeout | CloseReason::Unreachable) => {
                batonly_core::elog!(
                    "mode3: attempt {}: tunnel.close from A with B's reason {r}; taken as error",
                    rec.attempt
                );
                CloseReason::Error
            }
            r => r,
        };
        CloseOutcome::Closed {
            attempt: rec.attempt,
            task_id: rec.task_id,
            reason,
        }
    }

    /// The SSH socket directory the attempt is about to create, noted first
    /// so the sweep finds it (§ 7.6). Only while `offered` or `running`.
    ///
    /// # Errors
    ///
    /// Not live, or a store error.
    pub fn note_socket_dir(
        &self,
        attempt: &AttemptName,
        dir: &Path,
        now: Timestamp,
    ) -> Result<(), RecordError> {
        if self.store().set_tunnel_socket_dir(attempt, dir, now)? {
            Ok(())
        } else {
            Err(RecordError::State("offered or running"))
        }
    }

    /// § 7.2 step 5: the master is up; `offered` → `running`, then publish
    /// `live` (built from the record) for the wrapper and `tunnel attach`.
    ///
    /// # Errors
    ///
    /// The attempt isn't `offered`, `live` doesn't match the record, or a
    /// store or file error (the caller tears the attempt down).
    pub fn mark_running(&self, live: &LiveAttempt, now: Timestamp) -> Result<(), RecordError> {
        let _held = self.lock();
        self.matching_record(live)?;
        if !self.store().set_tunnel_running(&live.attempt, now)? {
            return Err(RecordError::State("offered"));
        }
        self.registry.publish(live)?;
        Ok(())
    }

    /// The record `live` is built from, or why it is not.
    fn matching_record(&self, live: &LiveAttempt) -> Result<TunnelRecord, RecordError> {
        let rec = self
            .store()
            .tunnel(&live.attempt)?
            .ok_or(RecordError::State("known"))?;
        let matches = rec.runtime == live.runtime
            && rec.key_path.as_deref() == Some(live.key_path.as_path())
            && rec.known_hosts_path.as_deref() == Some(live.known_hosts_path.as_path())
            && rec.socket_dir.as_deref() == Some(live.socket_dir.as_path());
        if matches {
            Ok(rec)
        } else {
            Err(RecordError::State("matching its published entry"))
        }
    }

    /// Publishes an `offered` attempt for its first master: the master's
    /// `ProxyCommand` (`tunnel attach`) finds the attempt in the registry, so
    /// the entry has to exist before the master starts. The record stays
    /// `offered` until [`Self::mark_running`]; the sweep keeps the entry of an
    /// `offered` attempt that has noted its socket directory, and
    /// [`Self::teardown`] withdraws it.
    ///
    /// # Errors
    ///
    /// The attempt isn't `offered`, `live` doesn't match the record, or a
    /// file error.
    pub fn publish_for_master(&self, live: &LiveAttempt) -> Result<(), RecordError> {
        let _held = self.lock();
        let rec = self.matching_record(live)?;
        if rec.state != TunnelState::Offered {
            return Err(RecordError::State("offered"));
        }
        self.registry.publish(live)?;
        Ok(())
    }

    /// The attempt's persisted connection number as a watch (updated by
    /// the [`super::master::ConnHook`]), for the detach watcher.
    #[must_use]
    pub fn conn_watch(&self, attempt: &AttemptName) -> watch::Receiver<Option<u32>> {
        let mut m = self.conns.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(tx) = m.get(attempt) {
            return tx.subscribe();
        }
        let current = self
            .store()
            .tunnel(attempt)
            .ok()
            .flatten()
            .and_then(|r| r.conn);
        let (tx, rx) = watch::channel(current);
        m.insert(attempt.clone(), tx);
        rx
    }

    /// Persists `conn` (§ 3.1) and publishes it to [`Self::conn_watch`].
    ///
    /// # Errors
    ///
    /// Refused (not live, or out of order) or a store error.
    pub fn advance_conn_now(&self, attempt: &AttemptName, conn: u32) -> io::Result<()> {
        match self
            .store()
            .set_tunnel_conn(attempt, conn, Timestamp::now())
        {
            Ok(Ok(())) => {
                if let Some(tx) = self
                    .conns
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(attempt)
                {
                    tx.send_replace(Some(conn));
                }
                Ok(())
            }
            Ok(Err(r)) => Err(io::Error::new(io::ErrorKind::PermissionDenied, r)),
            Err(e) => Err(io::Error::other(e)),
        }
    }

    /// § 7.6, the record's part of teardown (the caller has stopped the
    /// turn, sent the terminal event and will stop the master and free the
    /// runtime side): moves the record to `ended` and, with `close`, queues
    /// B's `tunnel.close` in the same transaction; stops serving the stream
    /// and withdraws the attempt from the wrapper; deletes the attempt's
    /// data directory, socket directory and key-store entry; then forgets
    /// their names, keeping `tunnel_id` and `prev_tunnel_id`. Idempotent: a
    /// failed step leaves the names for the next sweep.
    ///
    /// `end` says whether B sends a close ([`TunnelEnd`]).
    ///
    /// # Errors
    ///
    /// A store error, or a cleanup step that failed (retried by the sweep).
    pub fn teardown(
        &self,
        attempt: &AttemptName,
        end: &TunnelEnd,
        now: Timestamp,
    ) -> Result<(), RecordError> {
        let _held = self.lock();
        self.teardown_locked(attempt, None, end, now).map(|_| ())
    }

    /// Teardown under the lifecycle lock. With `expected`, it ends the
    /// record only if it is still in that state (the sweep, acting on what
    /// it read); without, from whatever live state it is in. Returns
    /// whether this call ended the record (`false` also when it had already
    /// ended; its cleanup is finished either way).
    fn teardown_locked(
        &self,
        attempt: &AttemptName,
        expected: Option<TunnelState>,
        end: &TunnelEnd,
        now: Timestamp,
    ) -> Result<bool, RecordError> {
        let mut ended_now = false;
        // A state change between the read and the end retries with the new
        // state (at most a few times: each retry means the record moved on).
        for _ in 0..4 {
            let Some(rec) = self.store().tunnel(attempt)? else {
                return Ok(false);
            };
            if rec.state == TunnelState::Ended {
                break;
            }
            if expected.is_some_and(|e| e != rec.state) {
                return Ok(false);
            }
            let (reason, out) = end_payload(&rec, end);
            if self
                .store()
                .end_tunnel(attempt, rec.state, &reason, &out, now)?
                .is_some()
            {
                ended_now = true;
                break;
            }
            if expected.is_some() {
                return Ok(false);
            }
        }
        let Some(rec) = self.store().tunnel(attempt)? else {
            return Ok(ended_now);
        };
        if rec.state != TunnelState::Ended {
            return Err(RecordError::State("ending (it kept changing)"));
        }
        self.cleanup(&rec, now)?;
        Ok(ended_now)
    }

    fn cleanup(&self, rec: &TunnelRecord, now: Timestamp) -> Result<(), RecordError> {
        let attempt = &rec.attempt;
        if let Some(t) = self.transport() {
            t.unregister(attempt);
        }
        self.conns
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(attempt);
        let mut first_err: Option<RecordError> = None;
        let mut note = |r: Result<(), RecordError>| {
            if let Err(e) = r
                && first_err.is_none()
            {
                first_err = Some(e);
            }
        };
        note(self.registry.withdraw(attempt).map_err(RecordError::from));
        // The directory is the task's: a later attempt of the same task
        // may hold it already, and then it is that attempt's.
        let held_by_other = match self.store().live_tunnel_for_task(&rec.task_id) {
            Ok(other) => other.is_some_and(|o| o.attempt != *attempt),
            Err(e) => {
                note(Err(e.into()));
                true
            }
        };
        if !held_by_other && let Ok(dir) = attempt_dir(&self.data_dir, &rec.task_id) {
            note(remove_attempt_dir(&dir).map(|_| ()));
        }
        if let Some(sd) = &rec.socket_dir {
            note(remove_socket_dir(sd).map_err(RecordError::from));
        }
        note(
            self.keys
                .delete(&secret_ref(attempt))
                .map_err(RecordError::from),
        );
        if let Some(name) = &rec.secret_ref
            && *name != secret_ref(attempt)
        {
            note(self.keys.delete(name).map_err(RecordError::from));
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        self.store().forget_tunnel_files(attempt, now)?;
        Ok(())
    }

    /// The orphan sweep (§ 7.6), at connector start and every 10 minutes.
    ///
    /// - A record not ended whose task isn't open (or is gone) is torn down
    ///   (`tunnel.close`, `task_ended`).
    /// - A `requested` record past its start window is torn down
    ///   (`start_timeout`); the caller ends its task `FAILED`,
    ///   `sandbox_unavailable`, resubmittable ([`SweepReport::ended`]).
    /// - A `requested` record whose request was never queued (a crash in
    ///   [`Self::begin_attempt`]) is torn down with no close.
    /// - An ended record whose cleanup didn't finish is cleaned.
    /// - A `<data>/mode3/<dir>` no live record owns is removed, and a
    ///   registry entry for an attempt that isn't `running` is withdrawn.
    ///
    /// An `offered` or `running` record of an open task is kept: the task's
    /// own restart handling decides about it (task-lifecycle.md § On
    /// restart).
    pub fn sweep(&self, now: Timestamp) -> SweepReport {
        let _held = self.lock();
        let mut rep = SweepReport::default();
        // The directories first: an attempt creates its record before its
        // directory, so a directory listed here has a record read below.
        let dirs = list_dir_names(&self.data_dir.join("mode3"));
        let published = list_registry(self.registry.dir());
        let live = match self.store().tunnels_in_states(&[
            TunnelState::Requested,
            TunnelState::Offered,
            TunnelState::Running,
        ]) {
            Ok(l) => l,
            Err(e) => {
                rep.errors.push(e.to_string());
                return rep;
            }
        };
        let mut kept_tasks = Vec::new();
        let mut running = Vec::new();
        for rec in live {
            let open = match self.store().task(&rec.task_id) {
                Ok(t) => t.is_some_and(|t| !t.state.is_terminal()),
                // A record that does not parse (after a restart, say) is
                // judged by the state column: a task `fail_unreadable_task`
                // ended no longer keeps its tunnel open (#785).
                Err(e) => {
                    let Ok(Some(open)) = self.store().task_is_open(&rec.task_id) else {
                        rep.errors.push(e.to_string());
                        kept_tasks.push(rec.task_id.clone());
                        continue;
                    };
                    if open {
                        rep.errors.push(e.to_string());
                    }
                    open
                }
            };
            let end = if !open {
                Some(Some(CloseReason::TaskEnded))
            } else if rec.state == TunnelState::Requested && rec.request_queued_at.is_none() {
                Some(None)
            } else if rec.state == TunnelState::Requested && now >= rec.start_deadline {
                Some(Some(CloseReason::StartTimeout))
            } else {
                None
            };
            match end {
                None => {
                    kept_tasks.push(rec.task_id.clone());
                    // An `offered` attempt that has noted its socket directory
                    // is starting its master, which needs the entry.
                    if rec.state == TunnelState::Running
                        || (rec.state == TunnelState::Offered && rec.socket_dir.is_some())
                    {
                        running.push(rec.attempt.clone());
                    }
                }
                Some(reason) => {
                    let end = reason.map_or(TunnelEnd::Abandoned, |r| TunnelEnd::Close(r, None));
                    // Only from the state read above: if the record moved on
                    // meanwhile (an offer), the next sweep looks again.
                    match self.teardown_locked(&rec.attempt, Some(rec.state), &end, now) {
                        Ok(true) => rep.ended.push(Swept {
                            attempt: rec.attempt,
                            task_id: rec.task_id,
                            reason,
                        }),
                        Ok(false) => kept_tasks.push(rec.task_id.clone()),
                        Err(e) => {
                            rep.errors.push(format!("attempt {}: {e}", rec.attempt));
                            rep.ended.push(Swept {
                                attempt: rec.attempt,
                                task_id: rec.task_id,
                                reason,
                            });
                        }
                    }
                }
            }
        }
        match self.store().uncleaned_ended_tunnels() {
            Ok(recs) => {
                for rec in recs {
                    match self.cleanup(&rec, now) {
                        Ok(()) => rep.cleaned.push(rec.attempt),
                        Err(e) => rep.errors.push(format!("attempt {}: {e}", rec.attempt)),
                    }
                }
            }
            Err(e) => rep.errors.push(e.to_string()),
        }
        self.sweep_files(dirs, published, &kept_tasks, &running, &mut rep);
        rep
    }

    /// The sweep's file part: attempt directories of tasks no live record
    /// keeps, and registry entries (and temporary files) of attempts that
    /// aren't running.
    fn sweep_files(
        &self,
        dirs: Vec<String>,
        published: Vec<(AttemptName, Option<PathBuf>)>,
        kept_tasks: &[String],
        running: &[AttemptName],
        rep: &mut SweepReport,
    ) {
        for name in dirs {
            if kept_tasks.contains(&name) {
                continue;
            }
            let Ok(dir) = attempt_dir(&self.data_dir, &name) else {
                continue;
            };
            match remove_attempt_dir(&dir) {
                Ok(true) => rep.stray_dirs.push(dir),
                Ok(false) => {}
                Err(e) => rep.errors.push(format!("{}: {e}", dir.display())),
            }
        }
        for (a, tmp) in published {
            if running.contains(&a) {
                continue;
            }
            if let Some(tmp) = tmp {
                match remove_file_if_present(&tmp) {
                    Ok(()) => {}
                    Err(e) => rep.errors.push(format!("{}: {e}", tmp.display())),
                }
                continue;
            }
            match self.registry.withdraw(&a) {
                Ok(()) => rep.stray_published.push(a),
                Err(e) => rep.errors.push(format!("registry {a}: {e}")),
            }
        }
    }
}

#[cfg(unix)]
#[async_trait::async_trait]
impl super::master::ConnHook for Tunnels {
    async fn advance_conn(&self, attempt: &AttemptName, conn: u32) -> io::Result<()> {
        self.advance_conn_now(attempt, conn)
    }
}

// ---------- files ----------

/// What an attempt directory holds while its runtime side is not torn
/// down. Hermes: the home, and the spawn record that names its gateway's
/// process group (`hermes_home::HOME_DIR`, which a test keeps equal to
/// [`ATTEMPT_HOME`]). OpenClaw: the attempt's workspace
/// ([`ATTEMPT_WORKSPACE`]), which a slot's entry in B's gateway names until
/// the slot is written idle.
const GATEWAY_ENTRIES: &[&str] = &[
    ATTEMPT_HOME,
    crate::runtime::hermes::profile::SPAWN_RECORD,
    ATTEMPT_WORKSPACE,
];

/// The Hermes home's name in an attempt directory.
pub(crate) const ATTEMPT_HOME: &str = "hermes";

/// The OpenClaw workspace's name in an attempt directory
/// (`openclaw_workspace::WORKSPACE_DIR`, which a test keeps equal).
pub(crate) const ATTEMPT_WORKSPACE: &str = "openclaw";

/// Remove an attempt directory, unless its runtime side is still there.
///
/// Hermes: a directory with a home or a spawn record may have a gateway
/// running, and deleting it would lose the only record of that gateway's
/// process group. Such a directory is left for the home's own teardown and
/// sweep (`hermes_home::sweep`), which stop the gateway and check it is
/// gone before they delete anything.
///
/// OpenClaw: a directory with a workspace may still be named by a slot's
/// entry (the idle write failed, or a previous connector left the slot
/// assigned). The slot's release removes the workspace once the slot is
/// confirmed idle, and the sweep removes one no slot names
/// (`SlotPool::sweep_workspaces`); the directory goes after that.
///
/// Returns whether a directory was removed.
fn remove_attempt_dir(dir: &Path) -> Result<bool, RecordError> {
    for name in GATEWAY_ENTRIES {
        match std::fs::symlink_metadata(dir.join(name)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            // There, or not known to be absent: left in place.
            _ => {
                return Err(RecordError::Io(io::Error::other(
                    "the attempt directory still holds its runtime side (a Hermes home or spawn record, or an OpenClaw workspace); left for the sweep",
                )));
            }
        }
    }
    remove_dir_if_present(dir).map_err(RecordError::from)
}

fn list_dir_names(dir: &Path) -> Vec<String> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    rd.filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().into_string().ok())
        .collect()
}

/// The registry's entries (`<attempt>.json`, with `None`) and leftover
/// temporary files (`.<attempt>.tmp`, with their path).
fn list_registry(dir: &Path) -> Vec<(AttemptName, Option<PathBuf>)> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    rd.filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter_map(|n| {
            if let Some(a) = n.strip_suffix(".json") {
                Some((AttemptName::new(a).ok()?, None))
            } else {
                let a = n.strip_prefix('.')?.strip_suffix(".tmp")?;
                Some((AttemptName::new(a).ok()?, Some(dir.join(&n))))
            }
        })
        .collect()
}

/// The reason stored and the close queued when a record ends.
fn end_payload(rec: &TunnelRecord, end: &TunnelEnd) -> (String, Vec<OutboxMessage>) {
    match end {
        TunnelEnd::Close(reason, detail) => {
            let body = TunnelClose {
                task_id: rec.task_id.clone(),
                tunnel_id: rec.tunnel_id.clone(),
                reason: *reason,
                detail: detail.clone(),
            };
            let out = match body.validate() {
                Ok(()) => vec![OutboxMessage {
                    id: crate::ids::new_id(),
                    recipient: rec.peer.clone(),
                    reply_to: None,
                    payload: Outbound::TunnelClose { close: body },
                }],
                Err(e) => {
                    batonly_core::elog!(
                        "mode3: attempt {}: no tunnel.close sent: {e}",
                        rec.attempt
                    );
                    Vec::new()
                }
            };
            (reason.as_str().to_owned(), out)
        }
        TunnelEnd::ClosedByPeer(reason) => (format!("peer:{reason}"), Vec::new()),
        TunnelEnd::Abandoned => ("abandoned".to_owned(), Vec::new()),
    }
}

/// Removes `dir` (a symlink or file in its place is removed, not
/// followed). Returns whether anything was there.
fn remove_dir_if_present(dir: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => fs::remove_file(dir).map(|()| true),
        Ok(_) => fs::remove_dir_all(dir).map(|()| true),
    }
}

fn remove_file_if_present(p: &Path) -> io::Result<()> {
    match fs::remove_file(p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

/// Removes a recorded socket directory: only a `bt-…` directory, after
/// checking it is still this user's and private.
#[cfg(unix)]
fn remove_socket_dir(dir: &Path) -> io::Result<()> {
    use super::sockdir::{SOCKET_DIR_PREFIX, SocketDir};
    let named = dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with(SOCKET_DIR_PREFIX));
    if !named {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("not a Mode 3 socket directory: {}", dir.display()),
        ));
    }
    match SocketDir::open(dir) {
        Ok(d) => d.remove(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Mode 3 with B on Windows is deferred (§ 7.3): no socket directory is
/// ever created there; a recorded one is removed plainly.
#[cfg(not(unix))]
fn remove_socket_dir(dir: &Path) -> io::Result<()> {
    remove_dir_if_present(dir).map(|_| ())
}

/// `root` (`<data>/mode3`) exists `0700`; `dir` is created anew, `0700`,
/// replacing anything stale left by an earlier attempt of the same task.
fn fresh_private_dir(root: &Path, dir: &Path) -> io::Result<()> {
    make_private_dir(root, true)?;
    remove_dir_if_present(dir)?;
    make_private_dir(dir, false)
}

#[cfg(unix)]
fn make_private_dir(dir: &Path, recursive: bool) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    match fs::DirBuilder::new()
        .recursive(recursive)
        .mode(0o700)
        .create(dir)
    {
        Ok(()) => {}
        Err(e) if recursive && e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let m = fs::symlink_metadata(dir)?;
    if !m.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a directory", dir.display()),
        ));
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn make_private_dir(dir: &Path, recursive: bool) -> io::Result<()> {
    if recursive {
        fs::create_dir_all(dir)
    } else {
        fs::create_dir(dir)
    }
}

/// A new file, `0600`, that must not exist yet.
fn write_private_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Replaces `path` atomically with a `0600` file.
fn write_private_replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    remove_file_if_present(&tmp)?;
    write_private_new(&tmp, bytes)?;
    fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests;
