//! "Erase my relay data" (#561), A's side.
//!
//! Removes everything the relay holds for this device (`device.purge`); it
//! is not a local uninstall. Task history, saved results and the device
//! identity stay. The pairs are grouped by the relay they use, and each
//! relay is taken in turn:
//!
//! 1. The data directory's pairing lock is taken first (`busy` if held).
//! 2. Connect. A relay that can't be reached ends that relay's part here,
//!    with nothing queued, sent or changed for it.
//! 3. Tell each paired device on that relay, best effort: queue and push
//!    `pair.remove`, waiting at most [`TELL_WAIT`] for the pushes. The
//!    queued envelopes carry an `erase_pending` mark, written in the same
//!    transaction, so that an erase cut short (the process dies) can never
//!    leave them to be sent by a later, ordinary sync: [`Requester::open`]
//!    drops marked envelopes ([`drop_interrupted`]).
//! 4. `device.purge`. If the relay doesn't answer ok, whatever step 3
//!    queued is dropped again and that relay's pairs are kept. There is no
//!    "erase later" queue: the user runs it again.
//! 5. Only then, locally: the pairs of the relays that answered ok are
//!    forgotten as an unpairing by this user, their open tasks end
//!    `peer_unpaired` (by self), their queued messages are dropped and the
//!    model keys of the ended tasks are released as usual. If some relay
//!    failed, the result is [`RelayEraseError::Partial`] and says which.
//!
//! A device with no pair has no relay of its own: the caller names the one
//! to purge ([`EraseOptions::relay`]) and the preview says so
//! ([`RelayErasePreview::relay_assumed`]); nothing else is picked silently.
//!
//! The confirmation is the caller's; `confirmed` is the guard that the
//! caller asked for one (`not_confirmed`). No environment variable or
//! setting reaches this function. The confirmation is of one preview: if
//! the pairs or relays changed since, it is `preview_changed`.

use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};
use std::time::Duration;

use batonly_core::log::untrusted;
use batonly_core::pairing::PeerRecord;
use batonly_core::types::DeviceId;
use batonly_relay_client::client::{Client, ClientError};
use serde::{Deserialize, Serialize};
use serde_json::Map;
use tokio::time::timeout;

use super::{Out, Requester, RequesterError, Result as ReqResult, new_envelope_id, now};
use crate::store::Store;

/// Result code: the relay data was erased.
pub const ERASED: &str = "erased";
/// Error code: the relay could not be reached (or did not answer).
pub const RELAY_UNREACHABLE: &str = "relay_unreachable";
/// Error code: the relay answered with an error (its code and
/// `retry_after_ms` come with it).
pub const RELAY_REFUSED: &str = "relay_refused";
/// Error code: the pairing lock is held (pairing, or another command).
pub const BUSY: &str = "busy";
/// Error code: the caller did not confirm.
pub const NOT_CONFIRMED: &str = "not_confirmed";
/// Error code: the pairs or relays changed after the preview that was
/// confirmed; ask again with a new preview.
pub const PREVIEW_CHANGED: &str = "preview_changed";
/// Error code: no relay is known and the caller named none.
pub const RELAY_UNKNOWN: &str = "relay_unknown";
/// Error code: some relays were erased and some were not.
pub const PARTLY_ERASED: &str = "partly_erased";

/// Most time to wait for the pushes of `pair.remove` to the paired devices.
pub const TELL_WAIT: Duration = Duration::from_secs(10);
/// Most time to wait for a connection, and for the purge's answer.
const RELAY_WAIT: Duration = Duration::from_secs(15);

/// Meta rows marking the `pair.remove` envelopes an erase queued (the key
/// ends with the envelope ID, the value is the peer).
const ERASE_PENDING: &str = "requester/erase_pending/";

/// The host of a relay URL (`wss://relay.example/v1/ws` is
/// `relay.example`), for showing the user which relay is meant: the one
/// pairing shows beside the safety code.
pub use batonly_core::pairing::relay_host;

/// What an erase would remove or end: shown before the confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayErasePreview {
    /// Paired devices that would be forgotten.
    pub pairs: usize,
    /// Open tasks that would end.
    pub open_tasks: usize,
    /// Messages in the outbox that would be dropped.
    pub queued_messages: usize,
    /// The hosts of the relays that would be purged.
    #[serde(default)]
    pub relays: Vec<String>,
    /// No pair or pending change names a relay: the one in `relays` is the
    /// caller's choice, and the confirmation must name it.
    #[serde(default)]
    pub relay_assumed: bool,
    /// Identifies the pairs and relays above: an erase confirmed for this
    /// preview is refused (`preview_changed`) if they changed.
    #[serde(default)]
    pub plan_id: String,
}

/// What an erase did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayEraseResult {
    /// Pairs forgotten.
    pub pairs_removed: usize,
    /// Open tasks ended.
    pub tasks_ended: usize,
    /// Paired devices whose `pair.remove` the relay took before the purge.
    pub peers_told: usize,
    /// Model keys that could not be released (the provider was unreachable,
    /// or no management key is loaded): they may still be live.
    #[serde(default)]
    pub keys_pending: bool,
    /// The hosts of the relays that were purged.
    #[serde(default)]
    pub relays_erased: Vec<String>,
}

/// What the caller supplies besides the confirmation.
#[derive(Debug, Clone, Copy, Default)]
pub struct EraseOptions<'a> {
    /// The [`RelayErasePreview::plan_id`] the user confirmed. `None` skips
    /// the check.
    pub plan_id: Option<&'a str>,
    /// The relay to purge when no pair or pending change names one.
    pub relay: Option<&'a str>,
}

/// A relay that was not erased, in [`RelayEraseError::Partial`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayFailure {
    /// Its host.
    pub relay: String,
    /// The error code ([`RELAY_UNREACHABLE`], [`RELAY_REFUSED`], ...).
    pub code: &'static str,
    /// The purge request was sent to it: it may have erased.
    pub purge_sent: bool,
}

/// Why an erase did not (fully) happen. A paired device may already have
/// been told, and a purge that got no answer may have happened: the
/// variants that can say so carry it.
#[derive(Debug, thiserror::Error)]
pub enum RelayEraseError {
    /// The caller did not confirm.
    #[error("erasing needs a confirmation")]
    NotConfirmed,
    /// The pairing lock is held.
    #[error("pairing or another command is running on this data directory")]
    Busy,
    /// The pairs or relays changed after the preview.
    #[error("the paired devices changed since you were asked; ask again")]
    PreviewChanged,
    /// No relay is known and none was named.
    #[error("no relay is known for this device; name the one to erase")]
    NoRelay,
    /// No connection, or no answer. The text is the transport's, escaped.
    #[error("the relay could not be reached: {}", untrusted(.text))]
    Unreachable {
        /// The transport's text.
        text: String,
        /// Paired devices already told (they have forgotten this device).
        peers_told: usize,
        /// The purge request was sent: the relay may have erased.
        purge_sent: bool,
    },
    /// The relay answered with an error. Its text is never shown as is.
    #[error("the relay refused ({code}): {}", untrusted(.message))]
    Refused {
        /// The relay's error code (`relay.rate_limited`, ...).
        code: String,
        /// The relay's text.
        message: String,
        /// When to try again, if the relay said.
        retry_after_ms: Option<u64>,
        /// Paired devices already told.
        peers_told: usize,
        /// The purge request was sent.
        purge_sent: bool,
    },
    /// Some relays were erased (their pairs are forgotten, `done` says
    /// what) and some were not. When none was (`done.relays_erased` is
    /// empty) and there were several, this names every one that failed.
    #[error("erased on {} relays, not on {}", .done.relays_erased.len(), .failed.len())]
    Partial {
        /// What was done.
        done: RelayEraseResult,
        /// The relays that were not erased, each with its code; their pairs
        /// are kept.
        failed: Vec<RelayFailure>,
    },
    /// A local failure (the store, the data directory). After the relay
    /// purged, running the erase again finishes the local part.
    #[error("{0}")]
    Other(#[from] RequesterError),
}

impl RelayEraseError {
    /// The code, for the app and scripts. [`Self::Other`] has none.
    #[must_use]
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::NotConfirmed => Some(NOT_CONFIRMED),
            Self::Busy => Some(BUSY),
            Self::PreviewChanged => Some(PREVIEW_CHANGED),
            Self::NoRelay => Some(RELAY_UNKNOWN),
            Self::Unreachable { .. } => Some(RELAY_UNREACHABLE),
            Self::Refused { .. } => Some(RELAY_REFUSED),
            Self::Partial { .. } => Some(PARTLY_ERASED),
            Self::Other(_) => None,
        }
    }

    /// Paired devices already told when it failed.
    #[must_use]
    pub fn peers_told(&self) -> usize {
        match self {
            Self::Unreachable { peers_told, .. } | Self::Refused { peers_told, .. } => *peers_told,
            Self::Partial { done, .. } => done.peers_told,
            _ => 0,
        }
    }

    /// Whether a purge request was sent (a relay may have erased).
    #[must_use]
    pub fn purge_sent(&self) -> bool {
        match self {
            Self::Unreachable { purge_sent, .. } | Self::Refused { purge_sent, .. } => *purge_sent,
            Self::Partial { failed, .. } => failed.iter().any(|f| f.purge_sent),
            _ => false,
        }
    }

    fn at(mut self, told: usize, sent: bool) -> Self {
        if let Self::Unreachable {
            peers_told,
            purge_sent,
            ..
        }
        | Self::Refused {
            peers_told,
            purge_sent,
            ..
        } = &mut self
        {
            *peers_told = told;
            *purge_sent = sent;
        }
        self
    }

    fn unreachable(text: impl Into<String>) -> Self {
        Self::Unreachable {
            text: text.into(),
            peers_told: 0,
            purge_sent: false,
        }
    }

    fn from_client(e: ClientError) -> Self {
        match e {
            ClientError::Relay {
                code,
                message,
                retry_after_ms,
            } => Self::Refused {
                code: code.as_str().to_owned(),
                message,
                retry_after_ms,
                peers_told: 0,
                purge_sent: false,
            },
            e => Self::unreachable(e.to_string()),
        }
    }
}

type EraseResult<T> = std::result::Result<T, RelayEraseError>;

/// Which pairs go to which relay.
struct Plan {
    /// `(relay URL, its pairs)`, by relay.
    groups: Vec<(String, Vec<DeviceId>)>,
    /// The relay is the caller's choice (no pair names one).
    assumed: bool,
}

impl Plan {
    fn id(&self) -> String {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        self.groups.hash(&mut h);
        self.assumed.hash(&mut h);
        format!("{:016x}", h.finish())
    }

    fn hosts(&self) -> Vec<String> {
        self.groups.iter().map(|(r, _)| relay_host(r)).collect()
    }
}

impl Requester {
    /// What [`Self::relay_erase`] would remove or end, with nothing
    /// changed. `fallback_relay` is the relay the caller would name when no
    /// pair does (it is then shown as assumed).
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn relay_erase_preview(
        &self,
        fallback_relay: Option<&str>,
    ) -> Result<RelayErasePreview, RequesterError> {
        let plan = self.erase_plan(fallback_relay);
        Ok(RelayErasePreview {
            pairs: plan.groups.iter().map(|(_, p)| p.len()).sum(),
            open_tasks: self.store.open_tasks()?.len(),
            queued_messages: self.store.outbox_pending()?.len(),
            relays: plan.hosts(),
            relay_assumed: plan.assumed,
            plan_id: plan.id(),
        })
    }

    /// Every paired device, loaded or pinned (not one being forgotten),
    /// with the relay it is on, grouped by relay. Every relay named by an
    /// allowlist change still to make is a group of its own too (with or
    /// without pairs: a change that is dropped must not leave its relay
    /// holding the mailbox). With no relay at all, `fallback`.
    fn erase_plan(&self, fallback: Option<&str>) -> Plan {
        let retiring = self.retiring().unwrap_or_default();
        let mut by_id: BTreeMap<String, (DeviceId, String)> = BTreeMap::new();
        for (id, rec) in &self.peers {
            by_id.insert(id.as_str().to_owned(), (id.clone(), rec.relay.clone()));
        }
        for p in self.dir.load_peers().0 {
            let id = p.record.device_id.clone();
            by_id
                .entry(id.as_str().to_owned())
                .or_insert((id, p.record.relay.clone()));
        }
        let mut groups: BTreeMap<String, Vec<DeviceId>> = BTreeMap::new();
        for (id, relay) in by_id.into_values() {
            if !retiring.contains(&id) {
                groups.entry(relay).or_default().push(id);
            }
        }
        let mut assumed = false;
        for relay in self.pending_allowlist_relays() {
            groups.entry(relay).or_default();
        }
        if groups.is_empty()
            && let Some(relay) = fallback
        {
            groups.insert(relay.to_owned(), Vec::new());
            assumed = true;
        }
        Plan {
            groups: groups.into_iter().collect(),
            assumed,
        }
    }

    /// Erase this device's data on the relay(s), then forget the pairs
    /// here (module docs). `confirmed` is whether the user was asked and
    /// said yes: the caller must take it from a native dialog or a
    /// terminal, never from content a web view or a peer supplied.
    ///
    /// # Errors
    ///
    /// [`RelayEraseError`]: not confirmed, the preview changed, the pairing
    /// lock held, no relay known, a relay unreachable or refusing (nothing
    /// changed here for it), some relays done and some not, or a local
    /// failure.
    pub async fn relay_erase(
        &mut self,
        confirmed: bool,
        opts: &EraseOptions<'_>,
    ) -> EraseResult<RelayEraseResult> {
        if !confirmed {
            return Err(RelayEraseError::NotConfirmed);
        }
        let _lock = self.dir.pairing_guard().map_err(|e| {
            if self.dir.pairing_in_progress() {
                RelayEraseError::Busy
            } else {
                RelayEraseError::Other(e.into())
            }
        })?;
        // A pair added since this Requester opened (another terminal) is
        // told too: `erase_tell` only reaches the peers loaded.
        self.reload_peers()?;
        let plan = self.erase_plan(opts.relay);
        if plan.groups.is_empty() {
            return Err(RelayEraseError::NoRelay);
        }
        if opts.plan_id.is_some_and(|p| p != plan.id()) {
            return Err(RelayEraseError::PreviewChanged);
        }
        let open_before = self.store.open_tasks().map_err(RequesterError::from)?.len();

        let mut done: Vec<(String, Vec<DeviceId>)> = Vec::new();
        let mut failed: Vec<(String, RelayEraseError)> = Vec::new();
        let mut told_total = 0;
        for (relay, peers) in plan.groups {
            match self.erase_one(&relay, &peers).await {
                Ok(told) => {
                    told_total += told;
                    done.push((relay, peers));
                }
                Err(e) => {
                    told_total += e.peers_told();
                    failed.push((relay, e));
                }
            }
        }
        let failures: Vec<RelayFailure> = failed
            .iter()
            .map(|(r, e)| RelayFailure {
                relay: relay_host(r),
                code: e.code().unwrap_or("error"),
                purge_sent: e.purge_sent(),
            })
            .collect();
        if done.is_empty() {
            // Nothing erased, nothing changed here. One relay: its own
            // error. Several: every host is named.
            if failed.len() == 1 {
                let (_, e) = failed.swap_remove(0);
                let sent = e.purge_sent();
                return Err(e.at(told_total, sent));
            }
            return Err(RelayEraseError::Partial {
                done: RelayEraseResult {
                    pairs_removed: 0,
                    tasks_ended: 0,
                    peers_told: told_total,
                    keys_pending: false,
                    relays_erased: Vec::new(),
                },
                failed: failures,
            });
        }

        // Locally, now: these relays hold nothing of this device any more.
        let all_ok = failed.is_empty();
        let forgotten: Vec<DeviceId> = done.iter().flat_map(|(_, p)| p.iter().cloned()).collect();
        self.retire_all_after_erase(&forgotten, all_ok)?;
        self.erase_cleanup(all_ok, &forgotten)?;
        let open_after = self.store.open_tasks().map_err(RequesterError::from)?.len();
        // The ended tasks' model keys, as for any ended task.
        let keys_pending = self.erase_release_keys().await;
        let result = RelayEraseResult {
            pairs_removed: forgotten.len(),
            tasks_ended: open_before.saturating_sub(open_after),
            peers_told: told_total,
            keys_pending,
            relays_erased: done.iter().map(|(r, _)| relay_host(r)).collect(),
        };
        if all_ok {
            return Ok(result);
        }
        Err(RelayEraseError::Partial {
            done: result,
            failed: failures,
        })
    }

    /// One relay: connect, tell its `peers`, purge. Returns how many were
    /// told. On a failure what was queued is dropped again.
    async fn erase_one(&self, relay: &str, peers: &[DeviceId]) -> EraseResult<usize> {
        let client = self.erase_connect(relay).await?;
        let (client, queued, told) = self.erase_tell(client, peers, relay).await?;
        // The purge. Nothing changes here until it answers ok.
        let purged = match timeout(RELAY_WAIT, client.purge()).await {
            Ok(Ok(())) => return Ok(told),
            Ok(Err(e)) => RelayEraseError::from_client(e),
            Err(_) => RelayEraseError::unreachable("no answer"),
        };
        self.erase_unqueue(&queued);
        Err(purged.at(told, true))
    }

    /// After the relays that answered ok: the marked `pair.remove`
    /// envelopes go (they were pushed or are moot), and so does what was
    /// queued for the forgotten pairs (every message, if all relays were
    /// done).
    fn erase_cleanup(&self, all_ok: bool, forgotten: &[DeviceId]) -> ReqResult<()> {
        drop_interrupted(&self.store)?;
        if all_ok {
            for e in self.store.outbox_pending()? {
                self.store.outbox_done(&e.envelope_id)?;
            }
        } else {
            for p in forgotten {
                self.store.outbox_drop_peer(p.as_str(), None)?;
            }
        }
        Ok(())
    }

    /// Release the ended tasks' model keys; whether some could not be.
    async fn erase_release_keys(&mut self) -> bool {
        let failed = match self.disable_finished_keys().await {
            Ok(()) => false,
            Err(e) => {
                batonly_core::elog!("batonly: model keys: {e}");
                true
            }
        };
        failed || self.keys_unreleased()
    }

    async fn erase_connect(&self, relay: &str) -> EraseResult<Client> {
        match timeout(RELAY_WAIT, self.connect(relay)).await {
            Ok(Ok(c)) => Ok(c),
            Ok(Err(RequesterError::Relay(e))) => Err(RelayEraseError::from_client(e)),
            Ok(Err(e)) => Err(RelayEraseError::unreachable(e.to_string())),
            Err(_) => Err(RelayEraseError::unreachable("no answer")),
        }
    }

    /// Queue `pair.remove` for each of `pairs` and push them within
    /// [`TELL_WAIT`]. Returns the connection to use next (a new one if the
    /// pushes were cut off), the envelope IDs queued and how many the relay
    /// took. On a failure the queued envelopes are dropped again.
    async fn erase_tell(
        &self,
        mut client: Client,
        pairs: &[DeviceId],
        relay: &str,
    ) -> EraseResult<(Client, Vec<String>, usize)> {
        let mut queued = Vec::new();
        for peer in pairs {
            // A pair nothing can be sealed to is not told.
            if self.peers.get(peer).is_none_or(PeerRecord::enc_key_invalid) {
                continue;
            }
            match self.erase_queue_one(peer) {
                Ok(id) => queued.push(id),
                Err(e) => {
                    self.erase_unqueue(&queued);
                    return Err(e.into());
                }
            }
        }
        let pending = match self.store.outbox_pending() {
            Ok(p) => p
                .into_iter()
                .filter(|e| queued.contains(&e.envelope_id))
                .collect::<Vec<_>>(),
            Err(e) => {
                self.erase_unqueue(&queued);
                return Err(RequesterError::from(e).into());
            }
        };
        let mut told = 0;
        let pushed = timeout(TELL_WAIT, async {
            for e in &pending {
                let Ok(env) = serde_json::from_slice::<serde_json::Value>(&e.bytes) else {
                    continue;
                };
                match client.push(&env, None).await {
                    Ok(_) => told += 1,
                    // Refused (it already unpaired, or its mailbox is
                    // full): not told, and not retried.
                    Err(ClientError::Relay { .. }) => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        })
        .await;
        if !matches!(pushed, Ok(Ok(()))) {
            // Cut off (or the connection failed): the purge gets a new one.
            drop(client);
            client = match self.erase_connect(relay).await {
                Ok(c) => c,
                Err(e) => {
                    self.erase_unqueue(&queued);
                    return Err(e.at(told, false));
                }
            };
        }
        // What the relay took is done; the rest is dropped after the
        // purge, or now if the purge fails.
        Ok((client, queued, told))
    }

    /// Queue `pair.remove` for `peer`, marked in the same transaction: an
    /// interrupted erase leaves nothing for a later sync to send.
    fn erase_queue_one(&self, peer: &DeviceId) -> ReqResult<String> {
        let id = new_envelope_id(now()).map_err(|e| RequesterError::Seal(e.to_string()))?;
        let mut out = Out::new(peer, "pair.remove", Map::new());
        out.meta = vec![(
            format!("{ERASE_PENDING}{}", id.as_str()),
            peer.as_str().to_owned(),
        )];
        out.id = Some(id);
        self.queue(out)
    }

    /// Drop the `pair.remove` envelopes this erase queued, after it failed.
    fn erase_unqueue(&self, queued: &[String]) {
        // The envelope and its mark in one transaction: never an envelope
        // left without its mark (a later sync would send it). If it fails,
        // both stay, and the next open drops them ([`drop_interrupted`]).
        for id in queued {
            if let Err(e) = self
                .store
                .outbox_done_and_forget(id, &format!("{ERASE_PENDING}{id}"))
            {
                batonly_core::elog!("batonly: dropping a queued message: {e}");
            }
        }
    }
}

/// Drop the `pair.remove` envelopes an erase queued and did not finish (it
/// was cut short): called as the store opens, before anything can be sent,
/// so a later ordinary sync can never tell the paired devices a user
/// didn't finish erasing. An erase that finished removed its marks.
///
/// # Errors
///
/// The store fails.
pub(super) fn drop_interrupted(store: &Store) -> ReqResult<()> {
    for (key, _) in store.meta_prefixed(ERASE_PENDING)? {
        store.outbox_done_and_forget(&key[ERASE_PENDING.len()..], &key)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::similar_names)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    use batonly_core::crypto::DeviceKey;
    use batonly_core::pairing::{Confirmation, PairingPayload};
    use batonly_core::types::Timestamp;
    use batonly_relay::config::Config;
    use batonly_relay::mailbox::MemoryMailbox;
    use batonly_relay_client::client::Options;
    use batonly_relay_client::clock::SystemClock;
    use batonly_relay_client::device_dir::{DataDir, StoredPeer};
    use batonly_relay_client::frames::ErrorCode;
    use batonly_relay_client::pairing::{self, Decision, Device, Inviter, Paired, PairingUi};

    use super::*;
    use crate::model::TaskState;
    use crate::store::OutboxEntry;

    fn opts(url: &str) -> EraseOptions<'_> {
        EraseOptions {
            plan_id: None,
            relay: Some(url),
        }
    }

    struct SaveUi(DataDir);

    impl PairingUi for SaveUi {
        fn confirm(&self, _c: Confirmation) -> impl Future<Output = Decision> + Send {
            std::future::ready(Decision::Match)
        }

        fn persist(&self, paired: &Paired) -> Result<(), String> {
            self.0
                .save_peer(&StoredPeer::from_paired(paired))
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
    }

    async fn start_relay(control_ops_per_min: Option<u32>) -> batonly_relay::Running {
        let mut config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            relay_id: "127.0.0.1".to_owned(),
            ..Config::default()
        };
        if let Some(n) = control_ops_per_min {
            config.limits.control_ops_per_min = n;
        }
        batonly_relay::start(
            config,
            Arc::new(MemoryMailbox::new()),
            Arc::new(SystemClock),
        )
        .await
        .unwrap()
    }

    /// Pair `b_dir` (inviter) with `a_dir` (joiner). Returns B's device ID.
    async fn pair(url: &str, b_dir: &Path, a_dir: &Path) -> DeviceId {
        let (b_dd, a_dd) = (DataDir::new(b_dir), DataDir::new(a_dir));
        let (b_id, _) = b_dd.identity(Timestamp::now()).unwrap();
        let (a_id, _) = a_dd.identity(Timestamp::now()).unwrap();
        let opts = pairing::Options::default();
        let mut bc = Client::connect(url, b_id.device.signing_key(), &Options::default())
            .await
            .unwrap()
            .0;
        let mut ac = Client::connect(url, a_id.device.signing_key(), &Options::default())
            .await
            .unwrap()
            .0;
        let b_dev = Device {
            identity: &b_id,
            name: Some("B"),
            features: &[],
        };
        let a_dev = Device {
            identity: &a_id,
            name: Some("A"),
            features: &[],
        };
        let inviter = Inviter::open(&mut bc, b_dev, url, &opts).await.unwrap();
        let payload = PairingPayload::parse_link(&inviter.link()).unwrap();
        let (b_ui, a_ui) = (SaveUi(b_dd), SaveUi(a_dd));
        let (bp, ap) = tokio::join!(
            inviter.run(&mut bc, b_dev, &b_ui, &opts),
            pairing::join(payload, &mut ac, a_dev, &a_ui, &opts),
        );
        bp.unwrap();
        ap.unwrap();
        bc.close().await;
        ac.close().await;
        b_id.device.device_id()
    }

    /// Use up A's control-operation bucket on a relay started with
    /// `start_relay(Some(1))`: its next purge is refused (rate limited).
    async fn exhaust(url: &str, a_dir: &Path) {
        let key = DeviceKey::from_seed(
            &DataDir::new(a_dir)
                .identity(Timestamp::now())
                .unwrap()
                .0
                .device
                .seed(),
        );
        let mut c = Client::connect(url, key.signing_key(), &Options::default())
            .await
            .unwrap()
            .0;
        for _ in 0..20 {
            if c.peers_list().await.is_err() {
                break;
            }
        }
        c.close().await;
    }

    /// A (opened after pairing) with an open task to `b` and one queued
    /// message.
    fn a_with_work(a_dir: &Path, b: &DeviceId) -> Requester {
        let req = Requester::open(a_dir).unwrap();
        let mut t = crate::requester::tests::view();
        t.agent_key = format!("{b}/research");
        t.task_id = Some("t1".into());
        t.state = Some(TaskState::Working);
        t.touch();
        req.store.put_task(&t).unwrap();
        req.store
            .outbox_add(&OutboxEntry {
                envelope_id: "queued-1".into(),
                peer: b.as_str().to_owned(),
                seq: 900,
                bytes: b"{}".to_vec(),
                local_id: None,
                created_ms: 1,
            })
            .unwrap();
        req
    }

    /// Everything on A that an erase that didn't happen must leave alone.
    fn untouched(req: &Requester, b: &DeviceId) {
        assert!(req.knows(b), "the pair is kept");
        assert!(
            DataDir::new(req.dir.root()).load_peer(b).unwrap().is_some(),
            "its pin is kept"
        );
        assert_eq!(
            req.store.task("l").unwrap().unwrap().state,
            Some(TaskState::Working)
        );
        let outbox = req.store.outbox_pending().unwrap();
        assert_eq!(outbox.len(), 1, "the outbox is as it was");
        assert_eq!(outbox[0].envelope_id, "queued-1");
    }

    /// The relay is told in order: the paired device gets its `pair.remove`
    /// (so it came before the purge: after it, A is on no allowlist and
    /// could not push), the relay then holds nothing of A, and only then
    /// does A forget the pair, end the task and drop the outbox.
    #[tokio::test(flavor = "multi_thread")]
    async fn erase_tells_then_purges_then_forgets() {
        let relay = start_relay(None).await;
        let url = relay.ws_url();
        let (a_dir, b_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let b = pair(&url, b_dir.path(), a_dir.path()).await;
        let mut a = a_with_work(a_dir.path(), &b);
        let a_id = a.device_id();
        let preview = a.relay_erase_preview(None).unwrap();
        assert_eq!(
            preview,
            RelayErasePreview {
                pairs: 1,
                open_tasks: 1,
                queued_messages: 1,
                relays: vec![relay_host(&url)],
                relay_assumed: false,
                plan_id: preview.plan_id.clone(),
            }
        );
        let done = a.relay_erase(true, &opts(&url)).await.unwrap();
        assert_eq!(
            done,
            RelayEraseResult {
                pairs_removed: 1,
                tasks_ended: 1,
                peers_told: 1,
                keys_pending: false,
                relays_erased: vec![relay_host(&url)],
            }
        );
        // Locally: forgotten as an unpairing by this user.
        assert!(!a.knows(&b));
        assert!(DataDir::new(a_dir.path()).load_peer(&b).unwrap().is_none());
        let t = a.store.task("l").unwrap().expect("history is kept");
        assert_eq!(t.state, Some(TaskState::Canceled));
        assert_eq!(t.reason.as_deref(), Some("peer_unpaired"));
        assert_eq!(t.reason_params["by"], "self");
        assert_eq!(a.store.outbox_pending().unwrap().len(), 0);
        assert_eq!(a.device_id(), a_id, "the identity stays");
        assert_eq!(a.relay_erase_preview(None).unwrap().pairs, 0);
        drop(a);

        // On the relay: A's mailbox and allowlist are gone, B's allowlist
        // no longer holds A.
        let key = DeviceKey::from_seed(
            &DataDir::new(a_dir.path())
                .identity(Timestamp::now())
                .unwrap()
                .0
                .device
                .seed(),
        );
        let mut ac = Client::connect(&url, key.signing_key(), &Options::default())
            .await
            .unwrap()
            .0;
        assert_eq!(ac.peers_list().await.unwrap().len(), 0);
        ac.close().await;
        // B was told: it reads A's `pair.remove` and forgets A.
        let mut breq = Requester::open(b_dir.path()).unwrap();
        let mut bc = breq.connect(&url).await.unwrap();
        breq.sync(&mut bc, Duration::from_secs(2), |_| false, |_| {})
            .await
            .unwrap();
        bc.close().await;
        drop(breq);
        assert!(
            DataDir::new(b_dir.path())
                .load_peer(&a_id)
                .unwrap()
                .is_none()
        );
    }

    /// A relay that can't be reached: nothing is queued, sent or changed.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unreachable_relay_changes_nothing() {
        let relay = start_relay(None).await;
        let url = relay.ws_url();
        let (a_dir, b_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let b = pair(&url, b_dir.path(), a_dir.path()).await;
        // A's pin now names a relay nobody listens on.
        let dd = DataDir::new(a_dir.path());
        let mut pin = dd.load_peer(&b).unwrap().unwrap();
        pin.record.relay = "ws://127.0.0.1:1/v1/ws".into();
        dd.save_peer(&pin).unwrap();
        let mut a = a_with_work(a_dir.path(), &b);
        let e = a.relay_erase(true, &opts(&url)).await.unwrap_err();
        assert!(matches!(e, RelayEraseError::Unreachable { .. }), "{e}");
        assert_eq!(e.code(), Some(RELAY_UNREACHABLE));
        untouched(&a, &b);
        // Nobody was told: B's mailbox holds nothing from A.
        let mut breq = Requester::open(b_dir.path()).unwrap();
        let mut bc = breq.connect(&url).await.unwrap();
        breq.sync(&mut bc, Duration::from_millis(500), |_| false, |_| {})
            .await
            .unwrap();
        bc.close().await;
        assert!(breq.knows(&a.device_id()));
    }

    /// The relay refuses the purge: its code and `retry_after_ms` come
    /// back, and nothing changes here (what was queued for the paired
    /// device is dropped again).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refusal_carries_the_relays_code_and_changes_nothing() {
        let relay = start_relay(Some(1)).await;
        let url = relay.ws_url();
        let (a_dir, b_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let b = pair(&url, b_dir.path(), a_dir.path()).await;
        // Use up A's control-operation bucket.
        let key = DeviceKey::from_seed(
            &DataDir::new(a_dir.path())
                .identity(Timestamp::now())
                .unwrap()
                .0
                .device
                .seed(),
        );
        let mut c = Client::connect(&url, key.signing_key(), &Options::default())
            .await
            .unwrap()
            .0;
        for _ in 0..20 {
            if c.peers_list().await.is_err() {
                break;
            }
        }
        c.close().await;
        let mut a = a_with_work(a_dir.path(), &b);
        let e = a.relay_erase(true, &opts(&url)).await.unwrap_err();
        let RelayEraseError::Refused {
            ref code,
            retry_after_ms,
            ..
        } = e
        else {
            panic!("not a refusal: {e}");
        };
        assert_eq!(code, ErrorCode::RateLimited.as_str());
        assert!(retry_after_ms.is_some());
        assert_eq!(e.code(), Some(RELAY_REFUSED));
        // B was already told before the purge was refused: the error says
        // so (the UI must not claim nothing happened), and the purge
        // request was sent.
        assert_eq!(e.peers_told(), 1);
        assert!(e.purge_sent());
        untouched(&a, &b);
    }

    /// The pairing lock is held (a pairing session, another command).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_pairing_lock_is_busy() {
        let relay = start_relay(None).await;
        let url = relay.ws_url();
        let (a_dir, b_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let b = pair(&url, b_dir.path(), a_dir.path()).await;
        let mut a = a_with_work(a_dir.path(), &b);
        let held = DataDir::new(a_dir.path()).pairing_guard().unwrap();
        let e = a.relay_erase(true, &opts(&url)).await.unwrap_err();
        assert!(matches!(e, RelayEraseError::Busy), "{e}");
        assert_eq!(e.code(), Some(BUSY));
        untouched(&a, &b);
        drop(held);
        // Free again: it goes through.
        assert!(a.relay_erase(true, &opts(&url)).await.is_ok());
    }

    /// Without the caller's confirmation nothing is contacted or changed.
    #[tokio::test(flavor = "multi_thread")]
    async fn no_confirmation_is_not_confirmed() {
        let relay = start_relay(None).await;
        let url = relay.ws_url();
        let (a_dir, b_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let b = pair(&url, b_dir.path(), a_dir.path()).await;
        let mut a = a_with_work(a_dir.path(), &b);
        let e = a.relay_erase(false, &opts(&url)).await.unwrap_err();
        assert_eq!(e.code(), Some(NOT_CONFIRMED));
        untouched(&a, &b);
    }

    /// M1: an erase cut short (the process dies after `pair.remove` was
    /// queued) leaves nothing for a later, ordinary sync to send.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_interrupted_erase_leaves_no_pair_remove_to_send() {
        let relay = start_relay(None).await;
        let url = relay.ws_url();
        let (a_dir, b_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let b = pair(&url, b_dir.path(), a_dir.path()).await;
        let a = a_with_work(a_dir.path(), &b);
        let client = a.connect(&url).await.unwrap();
        let (client, queued, told) = a
            .erase_tell(client, std::slice::from_ref(&b), &url)
            .await
            .unwrap();
        assert_eq!((queued.len(), told), (1, 1));
        assert_eq!(a.store.outbox_pending().unwrap().len(), 2, "queued");
        // The process dies here: no purge, no cleanup.
        drop(client);
        drop(a);
        let a = Requester::open(a_dir.path()).unwrap();
        let left = a.store.outbox_pending().unwrap();
        assert_eq!(left.len(), 1, "only the ordinary message is left");
        assert_eq!(left[0].envelope_id, "queued-1");
        assert_eq!(a.store.meta_prefixed(ERASE_PENDING).unwrap().len(), 0);
        assert!(a.knows(&b), "nothing was forgotten");
    }

    /// M1: a failed erase drops what it queued, marks included.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_erase_drops_its_marked_envelopes() {
        let relay = start_relay(Some(1)).await;
        let url = relay.ws_url();
        let (a_dir, b_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let b = pair(&url, b_dir.path(), a_dir.path()).await;
        let key = DeviceKey::from_seed(
            &DataDir::new(a_dir.path())
                .identity(Timestamp::now())
                .unwrap()
                .0
                .device
                .seed(),
        );
        let mut c = Client::connect(&url, key.signing_key(), &Options::default())
            .await
            .unwrap()
            .0;
        for _ in 0..20 {
            if c.peers_list().await.is_err() {
                break;
            }
        }
        c.close().await;
        let mut a = a_with_work(a_dir.path(), &b);
        assert!(a.relay_erase(true, &opts(&url)).await.is_err());
        assert_eq!(a.store.meta_prefixed(ERASE_PENDING).unwrap().len(), 0);
        untouched(&a, &b);
    }

    /// M2: pairs on two relays: each relay is purged, and a relay that
    /// fails keeps its pairs (and is reported) while the others are
    /// forgotten.
    #[tokio::test(flavor = "multi_thread")]
    async fn every_relay_is_purged_and_only_the_erased_pairs_are_forgotten() {
        let (r1, r2) = (start_relay(None).await, start_relay(None).await);
        let (u1, u2) = (r1.ws_url(), r2.ws_url());
        let a_dir = tempfile::tempdir().unwrap();
        let (b1_dir, b2_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let b1 = pair(&u1, b1_dir.path(), a_dir.path()).await;
        let b2 = pair(&u2, b2_dir.path(), a_dir.path()).await;
        let mut a = Requester::open(a_dir.path()).unwrap();
        let p = a.relay_erase_preview(None).unwrap();
        assert_eq!(p.pairs, 2);
        assert_eq!(p.relays.len(), 2, "both relays are named: {p:?}");
        // The second relay goes away.
        let dd = DataDir::new(a_dir.path());
        let mut pin = dd.load_peer(&b2).unwrap().unwrap();
        pin.record.relay = "ws://127.0.0.1:1/v1/ws".into();
        dd.save_peer(&pin).unwrap();
        a.reload_peers().unwrap();
        let e = a
            .relay_erase(true, &EraseOptions::default())
            .await
            .unwrap_err();
        let RelayEraseError::Partial { done, failed } = &e else {
            panic!("not partial: {e}");
        };
        assert_eq!(e.code(), Some(PARTLY_ERASED));
        assert_eq!(done.pairs_removed, 1);
        assert_eq!(done.relays_erased, vec![relay_host(&u1)]);
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].code, RELAY_UNREACHABLE);
        assert!(!a.knows(&b1), "the erased relay's pair is forgotten");
        assert!(a.knows(&b2), "the other pair is kept");
        assert!(dd.load_peer(&b2).unwrap().is_some());
    }

    /// M2: with several relays all answering, both are purged and named.
    #[tokio::test(flavor = "multi_thread")]
    async fn two_relays_are_both_purged() {
        let (r1, r2) = (start_relay(None).await, start_relay(None).await);
        let (u1, u2) = (r1.ws_url(), r2.ws_url());
        let a_dir = tempfile::tempdir().unwrap();
        let (b1_dir, b2_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let b1 = pair(&u1, b1_dir.path(), a_dir.path()).await;
        let b2 = pair(&u2, b2_dir.path(), a_dir.path()).await;
        let mut a = Requester::open(a_dir.path()).unwrap();
        let done = a.relay_erase(true, &EraseOptions::default()).await.unwrap();
        assert_eq!(done.pairs_removed, 2);
        assert_eq!(done.peers_told, 2);
        assert_eq!(done.relays_erased.len(), 2);
        assert!(!a.knows(&b1) && !a.knows(&b2));
        // Both relays hold nothing of A.
        let key = DeviceKey::from_seed(
            &DataDir::new(a_dir.path())
                .identity(Timestamp::now())
                .unwrap()
                .0
                .device
                .seed(),
        );
        for u in [&u1, &u2] {
            let mut c = Client::connect(u, key.signing_key(), &Options::default())
                .await
                .unwrap()
                .0;
            assert_eq!(c.peers_list().await.unwrap().len(), 0);
            c.close().await;
        }
    }

    /// M2: with no pair there is no relay of its own: none is picked
    /// silently, an assumed one is shown as such, and a named one is used.
    #[tokio::test(flavor = "multi_thread")]
    async fn with_no_pair_the_relay_must_be_named() {
        let relay = start_relay(None).await;
        let url = relay.ws_url();
        let a_dir = tempfile::tempdir().unwrap();
        let mut a = Requester::open(a_dir.path()).unwrap();
        let none = a.relay_erase_preview(None).unwrap();
        assert_eq!(none.relays.len(), 0);
        let e = a
            .relay_erase(true, &EraseOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(e, RelayEraseError::NoRelay), "{e}");
        assert_eq!(e.code(), Some(RELAY_UNKNOWN));
        let shown = a.relay_erase_preview(Some(&url)).unwrap();
        assert!(shown.relay_assumed);
        assert_eq!(shown.relays, vec![relay_host(&url)]);
        let done = a.relay_erase(true, &opts(&url)).await.unwrap();
        assert_eq!(done.relays_erased, vec![relay_host(&url)]);
    }

    /// Nit 8: an erase confirmed for a preview is refused when the pairs
    /// changed since.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pair_added_after_the_preview_asks_again() {
        let relay = start_relay(None).await;
        let url = relay.ws_url();
        let a_dir = tempfile::tempdir().unwrap();
        let (b1_dir, b2_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let b1 = pair(&url, b1_dir.path(), a_dir.path()).await;
        let mut a = Requester::open(a_dir.path()).unwrap();
        let shown = a.relay_erase_preview(None).unwrap();
        let _b2 = pair(&url, b2_dir.path(), a_dir.path()).await;
        let bound = EraseOptions {
            plan_id: Some(&shown.plan_id),
            relay: None,
        };
        let e = a.relay_erase(true, &bound).await.unwrap_err();
        assert!(matches!(e, RelayEraseError::PreviewChanged), "{e}");
        assert_eq!(e.code(), Some(PREVIEW_CHANGED));
        assert!(a.knows(&b1));
        assert!(
            DataDir::new(a_dir.path()).load_peers().0.len() == 2,
            "nothing was forgotten"
        );
        // With a fresh preview it goes through.
        let fresh = a.relay_erase_preview(None).unwrap();
        assert_eq!(fresh.pairs, 2);
        let ok = EraseOptions {
            plan_id: Some(&fresh.plan_id),
            relay: None,
        };
        // The pair added after A opened is told too (nit 1: A reloads its
        // pairs once it holds the lock).
        let done = a.relay_erase(true, &ok).await.unwrap();
        assert_eq!((done.pairs_removed, done.peers_told), (2, 2));
    }

    /// Nit 2: a relay named only by a queued allowlist change is purged
    /// too, even when a pair names another relay (its rows would otherwise
    /// be dropped, leaving that relay holding the mailbox).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_relay_named_only_by_a_pending_change_is_purged_too() {
        let (r1, r2) = (start_relay(None).await, start_relay(None).await);
        let (u1, u2) = (r1.ws_url(), r2.ws_url());
        let a_dir = tempfile::tempdir().unwrap();
        let b1_dir = tempfile::tempdir().unwrap();
        let b1 = pair(&u1, b1_dir.path(), a_dir.path()).await;
        let mut a = Requester::open(a_dir.path()).unwrap();
        // An unpairing whose `peers.remove` on the second relay is still
        // to be made.
        let gone = crate::requester::peer_tests::B::new().id();
        a.store
            .set_meta(
                &format!("requester/relay_remove/{gone}"),
                &serde_json::json!({"relay": u2, "due": 0}).to_string(),
            )
            .unwrap();
        let p = a.relay_erase_preview(None).unwrap();
        assert_eq!(p.pairs, 1);
        assert_eq!(p.relays.len(), 2, "both relays are named: {p:?}");
        assert!(!p.relay_assumed);
        let done = a.relay_erase(true, &EraseOptions::default()).await.unwrap();
        assert_eq!(done.relays_erased.len(), 2);
        assert!(!a.knows(&b1));
        assert_eq!(
            a.store
                .meta_prefixed("requester/relay_remove/")
                .unwrap()
                .len(),
            0
        );
    }

    /// Nit 6: a failed relay keeps `purge_sent` in `partly_erased`, and
    /// when every relay fails each one is named.
    #[tokio::test(flavor = "multi_thread")]
    async fn partly_erased_keeps_purge_sent_and_names_every_failed_relay() {
        let (r1, r2) = (start_relay(Some(1)).await, start_relay(None).await);
        let (u1, u2) = (r1.ws_url(), r2.ws_url());
        let a_dir = tempfile::tempdir().unwrap();
        let (b1_dir, b2_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let b1 = pair(&u1, b1_dir.path(), a_dir.path()).await;
        let b2 = pair(&u2, b2_dir.path(), a_dir.path()).await;
        exhaust(&u1, a_dir.path()).await;
        let mut a = Requester::open(a_dir.path()).unwrap();
        let e = a
            .relay_erase(true, &EraseOptions::default())
            .await
            .unwrap_err();
        let RelayEraseError::Partial { done, failed } = &e else {
            panic!("not partial: {e}");
        };
        assert_eq!(done.relays_erased.len(), 1);
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].code, RELAY_REFUSED);
        assert!(failed[0].purge_sent, "the purge was sent and refused");
        assert!(e.purge_sent());
        assert!(a.knows(&b1) && !a.knows(&b2));

        // Every relay fails: no relay is erased, each is named.
        let (r3, r4) = (start_relay(Some(1)).await, start_relay(Some(1)).await);
        let (u3, u4) = (r3.ws_url(), r4.ws_url());
        let a2_dir = tempfile::tempdir().unwrap();
        let (b3_dir, b4_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let b3 = pair(&u3, b3_dir.path(), a2_dir.path()).await;
        let b4 = pair(&u4, b4_dir.path(), a2_dir.path()).await;
        exhaust(&u3, a2_dir.path()).await;
        exhaust(&u4, a2_dir.path()).await;
        let mut a2 = Requester::open(a2_dir.path()).unwrap();
        let e = a2
            .relay_erase(true, &EraseOptions::default())
            .await
            .unwrap_err();
        let RelayEraseError::Partial { done, failed } = &e else {
            panic!("not partial: {e}");
        };
        assert_eq!(e.code(), Some(PARTLY_ERASED));
        assert_eq!(done.relays_erased.len(), 0);
        assert_eq!(done.pairs_removed, 0);
        assert_eq!(failed.len(), 2, "every failed relay is named");
        assert!(
            failed
                .iter()
                .all(|f| f.purge_sent && f.code == RELAY_REFUSED)
        );
        assert!(a2.knows(&b3) && a2.knows(&b4), "nothing was forgotten");
    }

    /// Nit 5: the envelope and its mark go in one transaction: if the mark
    /// can't be removed the envelope stays too (marked, so the next open
    /// drops it), never an unmarked envelope for a later sync to send.
    #[test]
    fn unqueueing_drops_the_envelope_and_its_mark_together() {
        use crate::requester::peer_tests::{B, a_paired_with};
        let dir = tempfile::tempdir().unwrap();
        let b = B::new();
        let a = a_paired_with(dir.path(), &b);
        let id = a.erase_queue_one(&b.id()).unwrap();
        let key = format!("{ERASE_PENDING}{id}");
        let queued = |a: &Requester| {
            let env = a
                .store
                .outbox_pending()
                .unwrap()
                .iter()
                .any(|e| e.envelope_id == id);
            (env, a.store.meta(&key).unwrap().is_some())
        };
        assert_eq!(queued(&a), (true, true));
        // Removing the mark fails.
        let db = rusqlite::Connection::open(crate::requester::store_path(dir.path())).unwrap();
        db.execute_batch(
            "CREATE TRIGGER no_mark_delete BEFORE DELETE ON meta
             WHEN old.key LIKE 'requester/erase_pending/%'
             BEGIN SELECT RAISE(ABORT, 'no'); END;",
        )
        .unwrap();
        a.erase_unqueue(std::slice::from_ref(&id));
        assert_eq!(queued(&a), (true, true), "both stay, never just the mark");
        db.execute_batch("DROP TRIGGER no_mark_delete").unwrap();
        a.erase_unqueue(std::slice::from_ref(&id));
        assert_eq!(queued(&a), (false, false));
    }

    /// Text from the relay in a refusal never reaches a log line or a
    /// terminal as it is.
    #[test]
    fn text_from_the_relay_in_an_error_is_escaped() {
        let nasty = "slow down\n[2026] forged line\u{1b}[2J\u{202e}";
        let e = RelayEraseError::from_client(ClientError::Relay {
            code: ErrorCode::RateLimited,
            message: nasty.into(),
            retry_after_ms: Some(1500),
        });
        assert_eq!(e.code(), Some(RELAY_REFUSED));
        let shown = e.to_string();
        assert!(
            !shown.contains('\n') && !shown.contains('\u{1b}'),
            "{shown}"
        );
        assert!(!shown.contains('\u{202e}'), "{shown}");
        assert!(shown.contains(r"\n[2026] forged"), "{shown}");
        assert!(matches!(
            e,
            RelayEraseError::Refused {
                retry_after_ms: Some(1500),
                ..
            }
        ));
        // A transport failure's text is escaped too.
        let u = RelayEraseError::unreachable("down\r\nforged").to_string();
        assert!(!u.contains('\r') && !u.contains('\n'), "{u}");
    }

    #[test]
    fn the_codes_are_stable() {
        assert_eq!(ERASED, "erased");
        assert_eq!(RelayEraseError::Busy.code(), Some("busy"));
        assert_eq!(RelayEraseError::NotConfirmed.code(), Some("not_confirmed"));
        assert_eq!(
            RelayEraseError::unreachable("").code(),
            Some("relay_unreachable")
        );
    }
}
