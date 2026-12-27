//! A's per-attempt Mode 3 record (docs/dev/mode3-a-orchestration.md § 3,
//! § 4) and the inbox of B's `tunnel.request` and `tunnel.close`.
//!
//! Everything lives in the store's `meta`:
//!
//! - `mode3/attempt/<tunnel_id>`: one [`AttemptRecord`] per attempt, kept
//!   after the end for the audit and sandbox seconds;
//! - `mode3/inbox/request/<peer>/<task_id>` and
//!   `mode3/inbox/close/<peer>/<task_id>`: what B sent, committed with the
//!   receive (before the relay ack), until the orchestrator takes it.
//!
//! **No secret here.** A record names its `stream_secret` by the key-store
//! entry ([`AttemptRecord::secret_ref`]), never by value.

use batonly_core::mode3::{CloseReason, Ed25519PublicKey, Mode3Request};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::mode3::outputs::OutputsView;
use crate::store::{Store, StoreResult};

/// Attempt records: `<prefix><tunnel_id>`.
pub const ATTEMPT: &str = "mode3/attempt/";
/// Inbound `tunnel.request`s: `<prefix><peer>/<task_id>`.
pub const INBOX_REQUEST: &str = "mode3/inbox/request/";
/// Inbound `tunnel.close`s: `<prefix><peer>/<task_id>`.
pub const INBOX_CLOSE: &str = "mode3/inbox/close/";

/// A made a stream secret for this tunnel: `<prefix><tunnel_id>`, written
/// before the secret is stored and removed once it is gone. What the sweep
/// of secrets no attempt names goes by (the key store's names are not all
/// A's: B's side of the same data directory keeps its own there).
pub const SECRET_MADE: &str = "mode3/secret/";

/// What A sent for a Mode 3 task: `<prefix><local_id>`, written with the
/// `SendMessage` in one transaction ([`SentBlock`]).
pub const SENT: &str = "mode3/send/";

/// The Mode 3 block A sent for a task, kept for the orchestrator (the task
/// view doesn't carry it): what to pull and create, how long to keep the
/// sandbox, and A's own options for it. A's own data, never B's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentBlock {
    /// The `mode3` block of the request, as B received it.
    pub request: Mode3Request,
    /// The image's size from the card (MiB): the pull limit.
    pub size_mib: u64,
    /// Keep a failed sandbox paused 24 h for A's inspection.
    #[serde(default)]
    pub keep_for_inspection: bool,
    /// A confirmed starting the task on battery (a resubmission needs no
    /// second question).
    #[serde(default)]
    pub battery_ok: bool,
}

impl SentBlock {
    /// The meta row to write with the task's `SendMessage`.
    ///
    /// # Panics
    ///
    /// Never: the block serialises.
    #[must_use]
    pub fn row(&self, local_id: &str) -> (String, String) {
        (
            format!("{SENT}{local_id}"),
            serde_json::to_string(self).unwrap_or_default(),
        )
    }
}

/// The block A sent for `local_id`, if A holds it.
///
/// # Errors
///
/// The store fails.
pub fn sent(store: &Store, local_id: &str) -> StoreResult<Option<SentBlock>> {
    Ok(store
        .meta(&format!("{SENT}{local_id}"))?
        .and_then(|v| serde_json::from_str(&v).ok()))
}

/// Where one attempt stands (docs/dev/mode3-a-orchestration.md § 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptState {
    /// B asked; nothing made yet (waiting for a sandbox slot).
    Requested,
    /// Pulling, creating or resuming, copying inputs.
    Preparing,
    /// The offer is out; waiting for B's first connection.
    Offered,
    /// B connected at least once.
    Serving,
    /// The attempt ended: copy-out, then keep or destroy.
    Ending,
    /// Paused for a resubmission until `keep_until`.
    Kept,
    /// Paused 24 h for A's inspection.
    KeptForInspection,
    /// Gone (final). Written only after the teardown, or with
    /// [`AttemptRecord::teardown_done`] false until it is done.
    Destroyed,
    /// Couldn't be made (final); same rule as `Destroyed`.
    Failed,
}

impl AttemptState {
    /// No sandbox work is left for the attempt.
    #[must_use]
    pub fn is_final(self) -> bool {
        matches!(self, Self::Destroyed | Self::Failed)
    }

    /// The attempt is live: its key is authorised and its tunnel served.
    #[must_use]
    pub fn is_live(self) -> bool {
        matches!(self, Self::Offered | Self::Serving)
    }

    /// The sandbox exists and runs (counts against A's limit).
    #[must_use]
    pub fn runs_sandbox(self) -> bool {
        matches!(
            self,
            Self::Preparing | Self::Offered | Self::Serving | Self::Ending
        )
    }
}

/// What the orchestrator does with an attempt it finds in a stored state
/// when A's app starts (spec § 4: "A's app restarts").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recovery {
    /// Nothing: the attempt is over, or its sandbox is paused until its
    /// `keep_until` (the sweep ends it then).
    Leave,
    /// B's request was taken but nothing made: wait for a sandbox slot
    /// again.
    Requeue,
    /// A restart cut the preparation short: do it again (the sandbox of
    /// the name is reused or destroyed first; the secret is made once).
    RedoPrepare,
    /// The offer is out or served: check the own-device mark first, then
    /// restart the tunnel end with `restarted: true` and rewrite the
    /// authorised keys. A missing secret ends the attempt (`error`).
    ResumeTunnel,
    /// The attempt was ending: copy-out again from the start (the folder
    /// is cleared first), then keep or destroy.
    RedoCopyOut,
    /// A final state was written but the teardown did not finish (A's app
    /// stopped in between): destroy the sandbox (a missing one is fine),
    /// remove the key from the authorised keys, delete the secret, send
    /// the `tunnel.close` if not sent, then set `teardown_done`. Every
    /// step is idempotent.
    FinishTeardown,
}

impl AttemptState {
    /// What to do with an attempt stored in this state after a restart.
    /// A final state reads as `Leave` here; [`AttemptRecord::recovery`]
    /// adds the unfinished teardown.
    #[must_use]
    pub fn on_restart(self) -> Recovery {
        match self {
            Self::Requested => Recovery::Requeue,
            Self::Preparing => Recovery::RedoPrepare,
            Self::Offered | Self::Serving => Recovery::ResumeTunnel,
            Self::Ending => Recovery::RedoCopyOut,
            Self::Kept | Self::KeptForInspection | Self::Destroyed | Self::Failed => {
                Recovery::Leave
            }
        }
    }

    /// Whether an attempt may move from `self` to `next`. The orchestrator
    /// persists the new state before the outward act it stands for
    /// (a pull, an offer, a close), so a restart finds the record ahead
    /// of the world, never behind it. A state may be kept (`self ==
    /// next`); a final one never changes.
    #[must_use]
    pub fn can_move_to(self, next: Self) -> bool {
        use AttemptState::{
            Destroyed, Ending, Failed, Kept, KeptForInspection, Offered, Preparing, Requested,
            Serving,
        };
        if self == next {
            return !self.is_final();
        }
        match self {
            Requested => matches!(next, Preparing | Failed | Destroyed),
            Preparing => matches!(next, Offered | Ending | Failed | Destroyed),
            Offered => matches!(next, Serving | Ending),
            Serving => matches!(next, Ending),
            Ending => matches!(next, Kept | KeptForInspection | Destroyed | Failed),
            Kept | KeptForInspection => matches!(next, Destroyed),
            Destroyed | Failed => false,
        }
    }
}

/// A sandbox that holds one of A's slots while another attempt waits for
/// one (ui-contract.md § 2.6.2, `waiting_for_slot`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotHolder {
    /// A's local ID of the task the sandbox belongs to.
    pub local_id: String,
    /// `in_use` (being made, running or stopping), `kept` (paused for a
    /// resubmission of its task, which takes it without a new slot) or
    /// `kept_for_inspection` (paused for A to look at; no resubmission
    /// takes it). A kept one goes by itself at `keep_until`.
    pub state: String,
    /// When a kept sandbox is destroyed (RFC 3339).
    pub keep_until: Option<String>,
}

impl SlotHolder {
    /// [`SlotHolder::state`] of a sandbox that is not paused.
    pub const IN_USE: &'static str = "in_use";
    /// Paused for a resubmission.
    pub const KEPT: &'static str = "kept";
    /// Paused for A's inspection.
    pub const KEPT_FOR_INSPECTION: &'static str = "kept_for_inspection";
}

/// A requested attempt's wait for a sandbox slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotWait {
    /// When the wait ends the attempt (RFC 3339).
    pub until: String,
    /// The sandboxes that hold the slots, as last seen.
    pub holders: Vec<SlotHolder>,
}

/// One attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)] // independent facts of one attempt
pub struct AttemptRecord {
    /// This attempt's tunnel (`UUIDv7`, minted by A).
    pub tunnel_id: String,
    /// The attempt whose kept sandbox this one reuses.
    #[serde(default)]
    pub prev_tunnel_id: Option<String>,
    /// A's local task ID.
    pub local_id: String,
    /// B's task ID.
    pub task_id: String,
    /// B's device ID.
    pub peer: String,
    /// The sandbox's backend name.
    pub sandbox: String,
    /// The sandbox was kept from an earlier attempt.
    #[serde(default)]
    pub reused: bool,
    pub state: AttemptState,
    /// The current stream connection number (mode3.md § 3.1).
    #[serde(default)]
    pub conn: u32,
    /// B's per-attempt SSH public key.
    pub client_key: Ed25519PublicKey,
    /// The sandbox's host key, once known.
    #[serde(default)]
    pub host_key: Option<Ed25519PublicKey>,
    /// The key-store entry holding `stream_secret` (a name, not the value).
    pub secret_ref: String,
    /// Times (RFC 3339).
    pub requested_at: String,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub offered_at: Option<String>,
    #[serde(default)]
    pub attached_at: Option<String>,
    #[serde(default)]
    pub ended_at: Option<String>,
    #[serde(default)]
    pub keep_until: Option<String>,
    /// The sandbox's hard end (its `expires_at`).
    #[serde(default)]
    pub deadline: Option<String>,
    /// The `tunnel.close` reason that ended it (`end_cause`).
    #[serde(default)]
    pub end_cause: Option<String>,
    /// When B's `tunnel.close` arrived (the 60 s wait for the terminal
    /// event counts from it).
    #[serde(default)]
    pub closed_by_b_at: Option<String>,
    /// A sent its own `tunnel.close`.
    #[serde(default)]
    pub close_sent: bool,
    /// The offer of this attempt is in the outbox (set when the requester
    /// queued it; a step queues it again while it isn't, N1).
    #[serde(default)]
    pub offer_queued: bool,
    /// For `failed`: the code, and its data.
    #[serde(default)]
    pub error_code: Option<String>,
    #[serde(default)]
    pub error_params: Map<String, Value>,
    /// The image pull's progress.
    #[serde(default)]
    pub bytes_done: Option<u64>,
    #[serde(default)]
    pub bytes_total: Option<u64>,
    /// Milliseconds the VM ran for this attempt, before `running_since_ms`.
    #[serde(default)]
    pub sandbox_ms: u64,
    /// The VM runs for this attempt since (ms since the epoch).
    #[serde(default)]
    pub running_since_ms: Option<u64>,
    /// What copy-out brought back.
    #[serde(default)]
    pub outputs: Option<OutputsView>,
    /// The attempt's sandbox was lost (crashed or destroyed behind A's
    /// back): never kept.
    #[serde(default)]
    pub sandbox_lost: bool,
    /// A resubmission took over this kept sandbox.
    #[serde(default)]
    pub handed_over: bool,
    /// When the record last changed (ms), for the UI's ordering.
    #[serde(default)]
    pub updated_ms: u64,
    /// Copy-out is done (`outputs` holds what it brought back).
    #[serde(default)]
    pub copied: bool,
    /// The teardown of a final state is done (sandbox destroyed, key and
    /// secret removed, `tunnel.close` sent). False from the moment a final
    /// state is written until then: such a record still holds its slot.
    #[serde(default)]
    pub teardown_done: bool,
    /// A dismissed the wake offer.
    #[serde(default)]
    pub wake_dismissed: bool,
    /// The automatic resubmission on wake was started.
    #[serde(default)]
    pub auto_resubmitted: bool,
    /// The automatic resubmission on wake was asked for when this attempt
    /// was interrupted ("resubmit on wake" was read as on then): what a
    /// later start of the app goes by, not the setting it finds then
    /// alone (F3).
    #[serde(default)]
    pub auto_owed: bool,
    /// The attempt's secret is removed from the key store (the sweep
    /// doesn't read the store for it again).
    #[serde(default)]
    pub secret_gone: bool,
    /// While `requested` and every slot is taken: until when it waits and
    /// who holds the slots. `None` when it doesn't wait for a slot (a slot
    /// is free, or the attempt left `requested`).
    #[serde(default)]
    pub slot_wait: Option<SlotWait>,
    /// For `requested`: the wait for a slot was told to the app
    /// (`mode3_waiting_for_slot`, once per attempt).
    #[serde(default)]
    pub slot_wait_told: bool,
    /// When B sent the request (B's clock, ms), if the request said.
    #[serde(default)]
    pub request_sent_ms: Option<u64>,
}

impl AttemptRecord {
    /// Seconds the VM ran for this attempt, up to `now_ms`.
    #[must_use]
    pub fn sandbox_s(&self, now_ms: u64) -> u64 {
        let running = self
            .running_since_ms
            .map_or(0, |s| now_ms.saturating_sub(s));
        (self.sandbox_ms + running) / 1000
    }

    /// Moves to `next` if [`AttemptState::can_move_to`] allows it, and
    /// stamps `updated_ms`. A final state starts with the teardown not
    /// done. Returns whether the record changed.
    pub fn advance(&mut self, next: AttemptState, now_ms: u64) -> bool {
        if self.state == next || !self.state.can_move_to(next) {
            return false;
        }
        self.state = next;
        self.updated_ms = now_ms;
        self.teardown_done = false;
        true
    }

    /// What to do with this record after a restart.
    #[must_use]
    pub fn recovery(&self) -> Recovery {
        if self.state.is_final() && !self.teardown_done {
            Recovery::FinishTeardown
        } else {
            self.state.on_restart()
        }
    }

    /// The attempt counts against A's sandbox limit: it runs a sandbox, or
    /// is final with its teardown unfinished (the sandbox may still exist).
    #[must_use]
    pub fn holds_slot(&self) -> bool {
        self.state.runs_sandbox() || (self.state.is_final() && !self.teardown_done)
    }

    /// The attempt counts as one of A's sandboxes (`max_sandboxes`): it
    /// holds a slot, or it is a paused sandbox kept for a resubmission
    /// (disk and memory). The rule the host and the app's
    /// `running_sandboxes` share.
    #[must_use]
    pub fn counts_as_sandbox(&self) -> bool {
        self.holds_slot()
            || matches!(
                self.state,
                AttemptState::Kept | AttemptState::KeptForInspection
            )
    }

    /// Starts counting sandbox time (idempotent).
    pub fn run_from(&mut self, now_ms: u64) {
        if self.running_since_ms.is_none() {
            self.running_since_ms = Some(now_ms);
        }
    }

    /// Stops counting sandbox time.
    pub fn stop_running(&mut self, now_ms: u64) {
        if let Some(s) = self.running_since_ms.take() {
            self.sandbox_ms += now_ms.saturating_sub(s);
        }
    }
}

/// The key-store entry name of an attempt's `stream_secret`.
#[must_use]
pub fn secret_ref(tunnel_id: &str) -> String {
    format!("m3ss-{tunnel_id}")
}

/// A `tunnel.request` B sent, waiting for the orchestrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundRequest {
    pub peer: String,
    pub task_id: String,
    pub local_id: String,
    pub client_key: Ed25519PublicKey,
    /// When A received it (ms).
    pub at_ms: u64,
    /// When B sent it (its envelope's creation time, B's clock, ms). B's
    /// start window counts from about then. Absent in a row of an older
    /// build.
    #[serde(default)]
    pub sent_ms: Option<u64>,
}

/// A `tunnel.close` B sent, waiting for the orchestrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundClose {
    pub peer: String,
    pub task_id: String,
    pub tunnel_id: Option<String>,
    /// The reason as A acts on it: a reason only A sends
    /// (`sandbox_lost`) is `error`.
    pub reason: CloseReason,
    /// When A received it (ms).
    pub at_ms: u64,
}

/// A stored record this build can't read: what could be read of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreadable {
    /// The tunnel its key names (the secret's name is [`secret_ref`] of
    /// it).
    pub tunnel_id: String,
    /// Its `sandbox`, `task_id` and `local_id`, where readable.
    pub sandbox: Option<String>,
    pub task_id: Option<String>,
    pub local_id: Option<String>,
}

/// Every attempt record, and the rows that couldn't be read. A row that
/// can't be read is never treated as absent: its sandbox may be in use.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Records {
    pub list: Vec<AttemptRecord>,
    pub unreadable: Vec<Unreadable>,
}

impl Records {
    /// Whether an unreadable row may belong to B's task `task_id`.
    #[must_use]
    pub fn may_hold_task(&self, task_id: &str) -> bool {
        self.unreadable
            .iter()
            .any(|u| u.task_id.as_deref().is_none_or(|t| t == task_id))
    }

    /// Whether an unreadable row may belong to A's local task `local_id`.
    #[must_use]
    pub fn may_hold_local(&self, local_id: &str) -> bool {
        self.unreadable
            .iter()
            .any(|u| u.local_id.as_deref().is_none_or(|t| t == local_id))
    }
}

/// Every attempt record.
///
/// # Errors
///
/// The store fails.
pub fn all(store: &Store) -> StoreResult<Records> {
    let mut out = Records::default();
    for (key, v) in store.meta_prefixed(ATTEMPT)? {
        match serde_json::from_str::<AttemptRecord>(&v) {
            Ok(r) => out.list.push(r),
            Err(e) => {
                batonly_core::elog!("batonly: mode3: an attempt record can't be read ({key}): {e}");
                let raw: Option<serde_json::Value> = serde_json::from_str(&v).ok();
                let field = |f: &str| {
                    raw.as_ref()
                        .and_then(|r| r.get(f))
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                };
                out.unreadable.push(Unreadable {
                    tunnel_id: key.strip_prefix(ATTEMPT).unwrap_or_default().to_owned(),
                    sandbox: field("sandbox"),
                    task_id: field("task_id"),
                    local_id: field("local_id"),
                });
            }
        }
    }
    Ok(out)
}

fn unreadable(tunnel_id: &str) -> crate::store::StoreError {
    crate::store::StoreError::Schema(format!(
        "the attempt record of tunnel {tunnel_id} can't be read"
    ))
}

/// The record of `tunnel_id`, if it is `peer`'s: a tunnel ID another
/// peer's attempt owns reads as absent, so a message from one peer never
/// reaches another's attempt.
///
/// # Errors
///
/// The store fails, or the row exists and can't be read (never treated as
/// absent: its sandbox may be in use).
pub fn get(store: &Store, peer: &str, tunnel_id: &str) -> StoreResult<Option<AttemptRecord>> {
    let Some(v) = store.meta(&format!("{ATTEMPT}{tunnel_id}"))? else {
        return Ok(None);
    };
    let rec: AttemptRecord = serde_json::from_str(&v).map_err(|_| unreadable(tunnel_id))?;
    Ok((rec.peer == peer).then_some(rec))
}

/// Stores `rec`. A record already stored may only move forward
/// ([`AttemptState::can_move_to`]): a stale copy never takes a state back
/// (`Destroyed` to `Serving`).
///
/// # Errors
///
/// The store fails, the record can't be written, the stored one can't be
/// read, or the move is not allowed.
pub fn put(store: &Store, rec: &AttemptRecord) -> StoreResult<()> {
    let text = serde_json::to_string(rec)?;
    let mut refused = None;
    store.update_meta(&format!("{ATTEMPT}{}", rec.tunnel_id), |old| {
        if let Some(old) = old {
            match serde_json::from_str::<AttemptRecord>(old) {
                Ok(o) if o.state == rec.state || o.state.can_move_to(rec.state) => {}
                Ok(o) => {
                    refused = Some(format!("{:?} to {:?}", o.state, rec.state));
                    return None;
                }
                Err(_) => {
                    refused = Some("the stored record can't be read".to_owned());
                    return None;
                }
            }
        }
        Some(text)
    })?;
    match refused {
        Some(why) => Err(crate::store::StoreError::Schema(format!(
            "attempt {}: not stored ({why})",
            rec.tunnel_id
        ))),
        None => Ok(()),
    }
}

/// Changes the record of `tunnel_id` in one transaction (the tunnel end
/// persists `conn` beside the orchestrator). `f` returns whether it changed
/// anything; a change of `state` must be one [`AttemptState::can_move_to`]
/// allows, or nothing is written and this fails. Returns the record as
/// stored, if it exists. The orchestrator's own IDs only: a peer's
/// message goes through [`get`] first.
///
/// # Errors
///
/// The store fails, the stored row can't be read, or `f` made a move that
/// is not allowed.
pub fn update(
    store: &Store,
    tunnel_id: &str,
    f: impl FnOnce(&mut AttemptRecord) -> bool,
) -> StoreResult<Option<AttemptRecord>> {
    let mut out = None;
    let mut found = None;
    let mut problem: Option<crate::store::StoreError> = None;
    store.update_meta(&format!("{ATTEMPT}{tunnel_id}"), |old| {
        let old = old?;
        let Ok(mut rec) = serde_json::from_str::<AttemptRecord>(old) else {
            problem = Some(unreadable(tunnel_id));
            return None;
        };
        let before = rec.state;
        let changed = f(&mut rec);
        if rec.state != before && !before.can_move_to(rec.state) {
            problem = Some(crate::store::StoreError::Schema(format!(
                "attempt {tunnel_id}: {before:?} to {:?} is not allowed",
                rec.state
            )));
            return None;
        }
        found = Some(rec.clone());
        if !changed {
            return None;
        }
        let text = serde_json::to_string(&rec).ok()?;
        out = Some(rec);
        Some(text)
    })?;
    match problem {
        Some(e) => Err(e),
        None => Ok(out.or(found)),
    }
}

/// Hands the kept sandbox of attempt `kept_id` over to attempt `new_id`
/// (a resubmission taking it), in one transaction: the kept attempt becomes
/// `Destroyed` with nothing left to tear down, and the new one names its
/// sandbox, deadline and `prev_tunnel_id` and moves to `Preparing`. Either
/// both records change or neither does. `Ok(None)`: the kept attempt isn't
/// there any more (not kept, already handed over, another peer's) or the new
/// one can't move on; nothing was changed.
///
/// # Errors
///
/// The store fails, or a record can't be read.
pub fn handover(
    store: &Store,
    peer: &str,
    kept_id: &str,
    new_id: &str,
    now_ms: u64,
) -> StoreResult<Option<AttemptRecord>> {
    let mut done: Option<AttemptRecord> = None;
    // Read and written in one transaction: nothing changes between the
    // look and the write (P4).
    store.update_meta_pair(
        &format!("{ATTEMPT}{kept_id}"),
        &format!("{ATTEMPT}{new_id}"),
        |k, n| {
            let mut kept: AttemptRecord = serde_json::from_str(k?).ok()?;
            let mut new: AttemptRecord = serde_json::from_str(n?).ok()?;
            if kept.peer != peer
                || new.peer != peer
                || kept.state != AttemptState::Kept
                || kept.handed_over
            {
                return None;
            }
            kept.handed_over = true;
            kept.advance(AttemptState::Destroyed, now_ms);
            kept.teardown_done = true;
            kept.updated_ms = now_ms;
            new.reused = true;
            new.sandbox.clone_from(&kept.sandbox);
            new.prev_tunnel_id = Some(kept.tunnel_id.clone());
            new.deadline.clone_from(&kept.deadline);
            new.created_at.clone_from(&kept.created_at);
            if !new.advance(AttemptState::Preparing, now_ms) {
                return None;
            }
            let out = (
                serde_json::to_string(&kept).ok()?,
                serde_json::to_string(&new).ok()?,
            );
            done = Some(new);
            Some(out)
        },
    )?;
    Ok(done)
}

/// The attempts of B's task `task_id` from `peer`, oldest first.
///
/// # Errors
///
/// The store fails.
pub fn for_task(store: &Store, peer: &str, task_id: &str) -> StoreResult<Vec<AttemptRecord>> {
    let all = all(store)?;
    if all.may_hold_task(task_id) {
        return Err(crate::store::StoreError::Schema(format!(
            "an unreadable attempt record may belong to task {task_id}"
        )));
    }
    let mut v: Vec<AttemptRecord> = all
        .list
        .into_iter()
        .filter(|r| r.peer == peer && r.task_id == task_id)
        .collect();
    v.sort_by(|a, b| a.tunnel_id.cmp(&b.tunnel_id));
    Ok(v)
}

/// The attempts of A's local task `local_id`, oldest first.
///
/// # Errors
///
/// The store fails.
pub fn for_local(store: &Store, local_id: &str) -> StoreResult<Vec<AttemptRecord>> {
    let all = all(store)?;
    if all.may_hold_local(local_id) {
        return Err(crate::store::StoreError::Schema(format!(
            "an unreadable attempt record may belong to task {local_id}"
        )));
    }
    let mut v: Vec<AttemptRecord> = all
        .list
        .into_iter()
        .filter(|r| r.local_id == local_id)
        .collect();
    v.sort_by(|a, b| a.tunnel_id.cmp(&b.tunnel_id));
    Ok(v)
}

/// The inbox key of a request or close.
#[must_use]
pub fn inbox_key(prefix: &str, peer: &str, task_id: &str) -> String {
    format!("{prefix}{peer}/{task_id}")
}

/// One inbox row: its key, its stored text (to delete it only if
/// unchanged) and what it says.
#[derive(Debug, Clone)]
pub struct Inbox<T> {
    pub key: String,
    pub raw: String,
    pub row: T,
}

/// The parsed rows of `prefix`. A row that does not parse is removed and
/// logged (its key only): it can never be acted on, and left in place it
/// would be read again on every pass.
fn inbox<T: serde::de::DeserializeOwned>(
    store: &Store,
    prefix: &str,
) -> StoreResult<Vec<Inbox<T>>> {
    let mut rows = Vec::new();
    for (key, raw) in store.meta_prefixed(prefix)? {
        if let Ok(row) = serde_json::from_str(&raw) {
            rows.push(Inbox { key, raw, row });
        } else {
            batonly_core::elog!("batonly: mode3: removing an unreadable inbox row ({key})");
            store.delete_meta(&key)?;
        }
    }
    Ok(rows)
}

/// Every waiting request (unreadable rows are removed).
///
/// # Errors
///
/// The store fails.
pub fn requests(store: &Store) -> StoreResult<Vec<Inbox<InboundRequest>>> {
    inbox(store, INBOX_REQUEST)
}

/// Every waiting close (unreadable rows are removed).
///
/// # Errors
///
/// The store fails.
pub fn closes(store: &Store) -> StoreResult<Vec<Inbox<InboundClose>>> {
    inbox(store, INBOX_CLOSE)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "U1TDw55SP0x13ArCbIsZAvRHsG878VBGHDp-nHErxX4";

    fn rec(t: &str, task: &str) -> AttemptRecord {
        AttemptRecord {
            tunnel_id: t.into(),
            prev_tunnel_id: None,
            local_id: "l1".into(),
            task_id: task.into(),
            peer: "p".into(),
            sandbox: "bt-0123456789".into(),
            reused: false,
            state: AttemptState::Requested,
            conn: 0,
            client_key: KEY.parse().unwrap(),
            host_key: None,
            secret_ref: secret_ref(t),
            requested_at: "2026-11-19T00:00:00Z".into(),
            created_at: None,
            offered_at: None,
            attached_at: None,
            ended_at: None,
            keep_until: None,
            deadline: None,
            end_cause: None,
            closed_by_b_at: None,
            close_sent: false,
            offer_queued: false,
            error_code: None,
            error_params: Map::new(),
            bytes_done: None,
            bytes_total: None,
            sandbox_ms: 0,
            running_since_ms: None,
            outputs: None,
            sandbox_lost: false,
            handed_over: false,
            updated_ms: 0,
            copied: false,
            teardown_done: false,
            wake_dismissed: false,
            auto_resubmitted: false,
            auto_owed: false,
            secret_gone: false,
            slot_wait: None,
            slot_wait_told: false,
            request_sent_ms: None,
        }
    }

    #[test]
    fn records_round_trip_and_are_found_by_task() {
        let store = Store::open_in_memory().unwrap();
        put(&store, &rec("019a-2", "t1")).unwrap();
        put(&store, &rec("019a-1", "t1")).unwrap();
        put(&store, &rec("019a-3", "t2")).unwrap();
        let t1 = for_task(&store, "p", "t1").unwrap();
        assert_eq!(
            t1.iter().map(|r| r.tunnel_id.as_str()).collect::<Vec<_>>(),
            ["019a-1", "019a-2"]
        );
        assert_eq!(get(&store, "p", "019a-3").unwrap().unwrap().task_id, "t2");
        assert!(
            get(&store, "other", "019a-3").unwrap().is_none(),
            "bound to the peer"
        );
        // `for_task` filters by peer too.
        let mut theirs = rec("019a-4", "t1");
        theirs.peer = "other".into();
        put(&store, &theirs).unwrap();
        assert_eq!(for_task(&store, "p", "t1").unwrap().len(), 2);
        assert_eq!(for_task(&store, "other", "t1").unwrap().len(), 1);
        assert_eq!(for_task(&store, "p", "t9").unwrap().len(), 0);
        store.delete_meta(&format!("{ATTEMPT}019a-4")).unwrap();
        assert_eq!(for_local(&store, "l1").unwrap().len(), 3);
        // An unreadable row is reported, never dropped.
        store
            .set_meta(
                &format!("{ATTEMPT}bad"),
                r#"{"sandbox": "bt-kept000000", "task_id": "t2", "state": 7}"#,
            )
            .unwrap();
        let a = all(&store).unwrap();
        assert_eq!(a.list.len(), 3);
        assert_eq!(a.unreadable[0].sandbox.as_deref(), Some("bt-kept000000"));
        assert!(for_task(&store, "p", "t2").is_err(), "it may be t2's");
        assert_eq!(for_task(&store, "p", "t1").unwrap().len(), 2);
        // An unreadable row is not absent for a read, an update or a list.
        assert!(get(&store, "p", "bad").is_err());
        assert!(update(&store, "bad", |_| true).is_err());
        assert!(for_local(&store, "anyone").is_err());
    }

    #[test]
    fn the_transition_table_is_exactly_this() {
        use AttemptState::*;
        let all = [
            Requested,
            Preparing,
            Offered,
            Serving,
            Ending,
            Kept,
            KeptForInspection,
            Destroyed,
            Failed,
        ];
        // Rows: from; columns: to (other states). Everything else is no.
        let allowed: &[(AttemptState, &[AttemptState])] = &[
            (Requested, &[Preparing, Failed, Destroyed]),
            (Preparing, &[Offered, Ending, Failed, Destroyed]),
            (Offered, &[Serving, Ending]),
            (Serving, &[Ending]),
            (Ending, &[Kept, KeptForInspection, Destroyed, Failed]),
            (Kept, &[Destroyed]),
            (KeptForInspection, &[Destroyed]),
            (Destroyed, &[]),
            (Failed, &[]),
        ];
        assert_eq!(allowed.len(), all.len());
        for (from, tos) in allowed {
            for to in all.into_iter().filter(|t| t != from) {
                let want = tos.contains(&to);
                assert_eq!(from.can_move_to(to), want, "{from:?} -> {to:?}");
            }
        }
        // Staying put: allowed unless final.
        for s in all {
            assert_eq!(s.can_move_to(s), !s.is_final(), "{s:?} -> itself");
        }
    }

    #[test]
    fn restart_recovery_and_unfinished_teardown() {
        use AttemptState::*;
        assert_eq!(Requested.on_restart(), Recovery::Requeue);
        assert_eq!(Preparing.on_restart(), Recovery::RedoPrepare);
        assert_eq!(Offered.on_restart(), Recovery::ResumeTunnel);
        assert_eq!(Serving.on_restart(), Recovery::ResumeTunnel);
        assert_eq!(Ending.on_restart(), Recovery::RedoCopyOut);
        assert_eq!(Kept.on_restart(), Recovery::Leave);
        let mut r = rec("x", "t");
        assert!(r.advance(Preparing, 7));
        assert_eq!(r.updated_ms, 7);
        assert!(!r.advance(Preparing, 8), "no change");
        assert!(!r.advance(Serving, 9), "not allowed from preparing");
        assert_eq!((r.state, r.updated_ms), (Preparing, 7));
        // A final state with its teardown unfinished still holds the slot
        // and is finished after a restart; once done it leaves.
        assert!(r.advance(Failed, 10));
        assert!(!r.teardown_done && r.holds_slot());
        assert_eq!(r.recovery(), Recovery::FinishTeardown);
        r.teardown_done = true;
        assert!(!r.holds_slot());
        assert_eq!(r.recovery(), Recovery::Leave);
    }

    #[test]
    fn a_stale_write_never_takes_a_state_back() {
        use AttemptState::*;
        let store = Store::open_in_memory().unwrap();
        let mut r = rec("019a-1", "t");
        put(&store, &r).unwrap();
        let stale = {
            let mut s = r.clone();
            s.advance(Preparing, 1);
            s.advance(Offered, 2);
            s.advance(Serving, 3);
            s
        };
        // The record moves on to Ending, then Destroyed.
        for (next, t) in [(Preparing, 1), (Offered, 2), (Ending, 3)] {
            r.advance(next, t);
            put(&store, &r).unwrap();
        }
        assert!(put(&store, &stale).is_err(), "Ending to Serving");
        r.advance(Destroyed, 4);
        put(&store, &r).unwrap();
        assert!(put(&store, &stale).is_err(), "Destroyed to Serving");
        assert_eq!(
            get(&store, "p", "019a-1").unwrap().unwrap().state,
            Destroyed
        );
        // `update` refuses a move that is not allowed and writes nothing.
        assert!(
            update(&store, "019a-1", |x| {
                x.state = Serving;
                true
            })
            .is_err()
        );
        let now = get(&store, "p", "019a-1").unwrap().unwrap();
        assert_eq!(now.state, Destroyed);
        // An allowed change is stored.
        let up = update(&store, "019a-1", |x| {
            x.teardown_done = true;
            true
        })
        .unwrap()
        .unwrap();
        assert!(up.teardown_done);
        // A missing record is `None`.
        assert!(update(&store, "nope", |_| true).unwrap().is_none());
    }

    #[test]
    fn inbox_rows_that_do_not_parse_are_removed() {
        let store = Store::open_in_memory().unwrap();
        let good = InboundRequest {
            peer: "p".into(),
            task_id: "t".into(),
            local_id: "l".into(),
            client_key: KEY.parse().unwrap(),
            at_ms: 5,
            sent_ms: None,
        };
        store
            .set_meta(
                &inbox_key(INBOX_REQUEST, "p", "t"),
                &serde_json::to_string(&good).unwrap(),
            )
            .unwrap();
        store
            .set_meta(&inbox_key(INBOX_REQUEST, "p", "t2"), "{not json")
            .unwrap();
        store
            .set_meta(&inbox_key(INBOX_CLOSE, "p", "t3"), r#"{"peer": 1}"#)
            .unwrap();
        let r = requests(&store).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].row, good);
        assert!(closes(&store).unwrap().is_empty());
        assert_eq!(store.meta_prefixed("mode3/inbox/").unwrap().len(), 1);
    }

    #[test]
    fn a_record_holds_the_secret_name_never_a_value() {
        let r = rec("019a7a3e-7400-7000-8000-0000000000f1", "t");
        assert_eq!(r.secret_ref, "m3ss-019a7a3e-7400-7000-8000-0000000000f1");
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("stream_secret"));
        let back: AttemptRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(back, r);
    }

    #[test]
    fn sandbox_time_counts_only_while_running() {
        let mut r = rec("x", "t");
        r.run_from(1_000);
        r.run_from(5_000);
        assert_eq!(r.sandbox_s(11_000), 10);
        r.stop_running(11_000);
        assert_eq!(r.sandbox_s(99_000), 10, "paused time doesn't count");
        r.run_from(100_000);
        assert_eq!(r.sandbox_s(105_000), 15);
    }
}

#[cfg(test)]
mod handover_tests {
    use super::*;

    fn rec(t: &str, state: AttemptState) -> AttemptRecord {
        let mut r: AttemptRecord = serde_json::from_value(serde_json::json!({
            "tunnel_id": t, "local_id": "l", "task_id": "b", "peer": "p",
            "sandbox": "bt-0123456789", "state": state,
            "client_key": "U1TDw55SP0x13ArCbIsZAvRHsG878VBGHDp-nHErxX4",
            "secret_ref": secret_ref(t), "requested_at": "2026-11-19T00:00:00Z",
            "deadline": "2026-11-20T00:00:00Z"
        }))
        .unwrap();
        r.teardown_done = true;
        r
    }

    /// Both records change together, or neither does (H2).
    #[test]
    fn a_handover_is_all_or_nothing() {
        let store = Store::open_in_memory().unwrap();
        put(&store, &rec("019a-1", AttemptState::Kept)).unwrap();
        // The new attempt isn't there: nothing changes.
        assert!(
            handover(&store, "p", "019a-1", "019a-2", 5)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            get(&store, "p", "019a-1").unwrap().unwrap().state,
            AttemptState::Kept
        );
        // A new attempt that is already past preparing can't take it.
        put(&store, &rec("019a-2", AttemptState::Serving)).unwrap();
        assert!(
            handover(&store, "p", "019a-1", "019a-2", 5)
                .unwrap()
                .is_none()
        );
        assert!(!get(&store, "p", "019a-1").unwrap().unwrap().handed_over);
        // Another peer's kept sandbox is not found.
        put(&store, &rec("019a-3", AttemptState::Requested)).unwrap();
        assert!(
            handover(&store, "q", "019a-1", "019a-3", 5)
                .unwrap()
                .is_none()
        );
        let n = handover(&store, "p", "019a-1", "019a-3", 5)
            .unwrap()
            .unwrap();
        assert_eq!(n.state, AttemptState::Preparing);
        assert_eq!(n.prev_tunnel_id.as_deref(), Some("019a-1"));
        let k = get(&store, "p", "019a-1").unwrap().unwrap();
        assert!(k.handed_over && k.state == AttemptState::Destroyed && k.teardown_done);
        // Once only.
        assert!(
            handover(&store, "p", "019a-1", "019a-3", 6)
                .unwrap()
                .is_none()
        );
    }

    /// A kept record that is gone, kept for inspection, failed or already
    /// handed over is not taken, and nothing changes (P4).
    #[test]
    fn a_handover_needs_a_plain_kept_record() {
        let store = Store::open_in_memory().unwrap();
        put(&store, &rec("019a-2", AttemptState::Requested)).unwrap();
        for (id, state) in [
            ("019a-d", AttemptState::Destroyed),
            ("019a-i", AttemptState::KeptForInspection),
            ("019a-f", AttemptState::Failed),
        ] {
            put(&store, &rec(id, state)).unwrap();
            assert!(
                handover(&store, "p", id, "019a-2", 5).unwrap().is_none(),
                "{state:?}"
            );
            assert_eq!(get(&store, "p", id).unwrap().unwrap().state, state);
        }
        let mut h = rec("019a-h", AttemptState::Kept);
        h.handed_over = true;
        put(&store, &h).unwrap();
        assert!(
            handover(&store, "p", "019a-h", "019a-2", 5)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            get(&store, "p", "019a-2").unwrap().unwrap().state,
            AttemptState::Requested,
            "the new attempt didn't move"
        );
    }

    /// The slot rule: running, unfinished teardown and kept sandboxes
    /// count; a finished one doesn't.
    #[test]
    fn the_slot_rule_counts_kept_sandboxes() {
        let mut r = rec("019a-1", AttemptState::Kept);
        assert!(r.counts_as_sandbox());
        r.state = AttemptState::KeptForInspection;
        assert!(r.counts_as_sandbox());
        r.state = AttemptState::Serving;
        assert!(r.counts_as_sandbox());
        r.state = AttemptState::Destroyed;
        r.teardown_done = false;
        assert!(r.counts_as_sandbox());
        r.teardown_done = true;
        assert!(!r.counts_as_sandbox());
        r.state = AttemptState::Requested;
        assert!(!r.counts_as_sandbox());
    }
}
