//! The sharer's side of pairing (Phase 2B, G4b #1174; #1074), for both
//! `batonly pair show` and the running connector's control socket.
//!
//! **The library** ([`Invite`], [`take_lock`], [`save_peer`], the grant
//! offer's [`offer_spec`] and [`approved_skills`]) is what the CLI and the
//! connector share: one handshake, one place the pair is saved.
//!
//! **The connector's ops.** `pair.invite` opens an invitation and answers
//! its session; `pair.state` (a read of memory) gives the link once, then
//! the six words and how it ended; `pair.decide` is the person's *Match* or
//! *Doesn't match*; `pair.cancel` withdraws. While a session runs the
//! connector holds the data directory's pairing lock and stays off the
//! relay (one connection per device), and comes back when it ends.
//!
//! **The link is a secret.** It lives only in this module's memory until
//! `pair.state` hands it out, once. It is never a command's result (those
//! are stored on disk), never an event, never logged. An invitation whose
//! link nobody reads within [`LINK_READ_WITHIN`] is withdrawn.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use batonly_core::crypto::DeviceIdentity;
use batonly_core::grant::SkillPolicy;
use batonly_core::pairing::{Confirmation, PairingError};
use batonly_core::types::{DeviceId, Mode, Timestamp};
use batonly_relay_client::client::{self, Client, ClientError};
use batonly_relay_client::device_dir::{DataDir, PairingGuard, StoredPeer};
use batonly_relay_client::pairing::{
    self, Decision, Device, Inviter, PairError, Paired, PairingUi,
};
use serde_json::{Value, json};
use tokio::sync::{oneshot, watch};
use zeroize::Zeroizing;

use super::config::{self, AgentSpec, ConnectorConfig, GrantSpec, StarterAsk};
use super::{Shared, cmd_code, command_refusal, erase, key_hold};

/// Command op: open an invitation.
pub(crate) const OP_INVITE: &str = "pair.invite";
/// Command op: the person's answer to the safety words.
pub(crate) const OP_DECIDE: &str = "pair.decide";
/// Command op: withdraw the invitation.
pub(crate) const OP_CANCEL: &str = "pair.cancel";

/// The relay a device's first pair uses unless `BATONLY_RELAY` names one
/// (the app's `batonly_client::pairing::DEFAULT_RELAY`; a CLI test keeps
/// the two equal).
pub const DEFAULT_RELAY: &str = "wss://relay.batonly.ai/v1/ws";

/// Pairing's lock is taken: by another pairing session, or by this
/// computer's device key change while it switches keys (#220).
pub const PAIRING_LOCK_TAKEN: &str = "another pairing session, or this computer's device key change, is using this computer; wait for it to finish, then try again";

/// The longest device name given to the other device.
const NAME_MAX_CHARS: usize = 64;
/// The longest host name there is.
const RELAY_HOST_MAX_CHARS: usize = 255;
/// An invitation whose link was not read by then is withdrawn.
pub(super) const LINK_READ_WITHIN: Duration = Duration::from_secs(60);
/// A whole session, at most (the app's own limit).
pub(super) const SESSION_LIMIT: Duration = Duration::from_mins(32);
/// How long an invite waits for the connector to leave the relay, or for a
/// withdrawn session to finish.
const HANDOVER_WAIT: Duration = Duration::from_secs(15);
/// How long the grant offer's preview may take.
const OFFER_WAIT: Duration = Duration::from_secs(20);

/// The most time a friend's card may run (C28): the grant at admission's
/// and the grant offered after pairing's wall clock per card, and the most
/// admission gives any card ([`crate::policy::card_wall_clock_ceiling`]).
/// Kept with admission's ([`super::invite_admit`]); the friend's slip says
/// "60 minutes".
pub use super::invite_admit::ADMISSION_WALL_CLOCK_S;
/// A new grant's concurrency.
const OFFER_CONCURRENT: u64 = 2;
/// A new grant's lifetime, days.
const OFFER_EXPIRES_DAYS: u64 = 90;

// ----------------------------------------------------------------------
// The library the CLI and the connector share.

/// Take the data directory's pairing lock, which also keeps this device's
/// connector off the relay. Take it before the identity is loaded: a device
/// key rotation promotes only under this lock.
///
/// # Errors
///
/// [`PAIRING_LOCK_TAKEN`], or why the lock could not be taken.
pub fn take_lock(dir: &DataDir) -> Result<PairingGuard, String> {
    dir.pairing_guard().map_err(|e| {
        if dir.pairing_in_progress() {
            PAIRING_LOCK_TAKEN.to_owned()
        } else {
            e.to_string()
        }
    })
}

/// Why an invitation could not be opened. Neither names the link: there is
/// none yet.
#[derive(Debug)]
pub enum InviteError {
    /// The relay could not be reached.
    Connect(ClientError),
    /// The relay refused the invitation.
    Open(PairError),
}

/// An open invitation: the relay connection and the link it holds.
#[derive(Debug)]
pub struct Invite {
    client: Client,
    inviter: Inviter,
}

impl Invite {
    /// Connect to `relay` as `identity` and open an invitation there.
    ///
    /// # Errors
    ///
    /// [`InviteError`].
    pub async fn open(
        relay: &str,
        identity: &DeviceIdentity,
        name: Option<&str>,
        opts: &pairing::Options,
    ) -> Result<Self, InviteError> {
        let (mut client, _) = Client::connect(
            relay,
            identity.device.signing_key(),
            &client::Options::default(),
        )
        .await
        .map_err(InviteError::Connect)?;
        let device = device(identity, name);
        let inviter = Inviter::open(&mut client, device, relay, opts)
            .await
            .map_err(InviteError::Open)?;
        Ok(Self { client, inviter })
    }

    /// The https link. It carries the pairing secret.
    #[must_use]
    pub fn link(&self) -> Zeroizing<String> {
        self.inviter.link()
    }

    /// The `batonly://` form of [`Self::link`], the same secret.
    #[must_use]
    pub fn app_link(&self) -> Zeroizing<String> {
        self.inviter.invitation().payload().to_app_link()
    }

    /// When the link stops working.
    #[must_use]
    pub fn expires_at(&self) -> Timestamp {
        self.inviter.invitation().expires_at()
    }

    /// Run the session to its end and close the connection.
    ///
    /// # Errors
    ///
    /// [`PairError`]: nothing was paired.
    pub async fn run(
        self,
        identity: &DeviceIdentity,
        name: Option<&str>,
        ui: &impl PairingUi,
        opts: &pairing::Options,
    ) -> Result<Paired, PairError> {
        let Self {
            mut client,
            inviter,
        } = self;
        let result = inviter
            .run(&mut client, device(identity, name), ui, opts)
            .await;
        client.close().await;
        result
    }
}

fn device<'a>(identity: &'a DeviceIdentity, name: Option<&'a str>) -> Device<'a> {
    Device {
        identity,
        name,
        features: &[],
    }
}

/// Whether `dir` already holds a pair with `peer`; one that can't be read
/// counts as held.
#[must_use]
pub fn already_paired(dir: &Path, peer: &DeviceId) -> bool {
    !matches!(DataDir::new(dir).load_peer(peer), Ok(None))
}

/// Write `peers/<id>.json` atomically ([`DataDir::save_new_peer`]: a save
/// that reports a failure leaves no record).
///
/// # Errors
///
/// Why it was not saved.
pub fn save_peer(dir: &Path, paired: &Paired) -> Result<PathBuf, String> {
    DataDir::new(dir)
        .save_new_peer(&StoredPeer::from_paired(paired))
        .map_err(|e| e.to_string())
}

/// The modes the connector serves with this config: mode 2 only with
/// `[mode2]` (the shared agent's model is the proxy), else mode 1; and
/// mode 3 where the config sets it up
/// ([`ConnectorConfig::mode3_configured`]).
#[must_use]
pub fn offered_modes(cfg: &ConnectorConfig) -> Vec<Mode> {
    let mut modes = if cfg.mode2.is_some() {
        vec![Mode::APaysTokens]
    } else {
        vec![Mode::BHosts]
    };
    if cfg.mode3_configured() {
        modes.push(Mode::AHostsExecution);
    }
    modes
}

/// The skill IDs B approved for the shared agents (`agents` empty: all of
/// `configured`), which a new grant makes `auto` (#444). A skill ID two
/// shared agents list counts only when both approved it. An approval that
/// can't be read approves nothing, and its agent is in the second value
/// with why.
#[must_use]
pub fn approved_skills(
    dir: &Path,
    configured: &[AgentSpec],
    agents: &[String],
) -> (BTreeSet<String>, Vec<(String, String)>) {
    let cdir = super::connector_dir(dir);
    let shared: Vec<&AgentSpec> = configured
        .iter()
        .filter(|a| agents.is_empty() || agents.contains(&a.id))
        .collect();
    let mut unreadable = Vec::new();
    let mut per_agent: Vec<(&AgentSpec, BTreeSet<String>)> = Vec::new();
    for a in &shared {
        let names = match crate::shared_skills::approved(&cdir, &a.id) {
            Ok(ok) => ok.names().into_iter().collect(),
            Err(e) => {
                unreadable.push((a.id.clone(), e));
                BTreeSet::new()
            }
        };
        per_agent.push((a, names));
    }
    let listed: BTreeSet<&String> = shared
        .iter()
        .flat_map(|a| a.skills.iter().map(|k| &k.id))
        .collect();
    let approved = listed
        .into_iter()
        .filter(|id| {
            per_agent
                .iter()
                .all(|(a, names)| !a.skills.iter().any(|k| &k.id == *id) || names.contains(*id))
        })
        .cloned()
        .collect();
    (approved, unreadable)
}

/// The new grant offered after pairing, as `batonly grant issue` with no
/// options makes it: every agent, `approved` skills `auto` and the others
/// `ask`, plain chat `auto`, capped and expiring; `free_tasks` pre-ticks
/// B's starter tasks. Never over a live grant (`expect_new`).
#[must_use]
pub fn offer_spec(approved: &BTreeSet<String>, free_tasks: bool) -> GrantSpec {
    GrantSpec {
        skills: approved
            .iter()
            .map(|k| (k.clone(), SkillPolicy::Auto))
            .collect(),
        default_skill_policy: SkillPolicy::Ask,
        plain_chat: Some(SkillPolicy::Auto),
        // None named: the connector's own (mode 2 with `[mode2]`), never
        // the type's default of mode 1.
        modes: Vec::new(),
        // A card's hour (C28): the one value, kept with admission's.
        wall_clock_s: Some(ADMISSION_WALL_CLOCK_S),
        concurrent_tasks: OFFER_CONCURRENT,
        expires_in_days: Some(OFFER_EXPIRES_DAYS),
        starter: free_tasks.then(StarterAsk::default),
        expect_new: true,
        ..GrantSpec::default()
    }
}

// ----------------------------------------------------------------------
// The connector's session.

/// The code a session ended with (the app's `fail_code` values,
/// ui-contract.md § 2.2).
fn end_code(e: &PairError) -> &'static str {
    use batonly_core::pairing::DeclineReason;
    match e {
        PairError::Pairing(PairingError::NameMismatch | PairingError::EncKeyMismatch) => {
            "answer_mismatch"
        }
        PairError::Pairing(PairingError::Expired) | PairError::LinkExpiredOrUsed => {
            "link_expired_or_used"
        }
        PairError::Aborted(r) => r.error_code().unwrap_or("internal"),
        PairError::Declined(r) => match r {
            DeclineReason::Mismatch => "peer_mismatch",
            DeclineReason::Timeout => "peer_gave_up",
            DeclineReason::Cancelled => "peer_cancelled",
            r => r.error_code().unwrap_or("peer_cancelled"),
        },
        PairError::TimedOut => "pair_timeout",
        PairError::Mismatch => "self_mismatch",
        PairError::Cancelled => "pair_cancelled",
        PairError::Persist(_) | PairError::PersistNotTold(_) => "save_failed",
        PairError::AlreadyPaired(_) => "pair.already_paired",
        PairError::Relay(c) if c.code().is_none() => "relay_unreachable",
        PairError::CleanupNeeded { error, .. } => end_code(error),
        _ => "internal",
    }
}

/// The other device, as `pair.state` shows it.
#[derive(Debug, Clone)]
struct PeerShown {
    device_id: String,
    /// Untrusted text, cleaned.
    name: Option<String>,
}

#[derive(Debug, Clone)]
enum Phase {
    Waiting,
    Connecting,
    Words {
        peer: PeerShown,
        words: Vec<String>,
        code_version: u8,
        relay_host: String,
    },
    Confirming {
        peer: PeerShown,
    },
    Paired {
        peer: PeerShown,
        /// The grant at admission was issued (N6, C15).
        granted: bool,
        /// Only when it was not: the grant offered instead.
        offer: Value,
    },
    Failed {
        code: &'static str,
    },
}

impl Phase {
    fn over(&self) -> bool {
        matches!(self, Self::Paired { .. } | Self::Failed { .. })
    }
}

struct Live {
    session: String,
    phase: Phase,
    /// The link and app link, until `pair.state` has handed them out.
    link: Option<(Zeroizing<String>, Zeroizing<String>)>,
    expires_at: Timestamp,
    /// The words on screen and where the answer to them goes.
    asking: Option<(Vec<String>, oneshot::Sender<Decision>)>,
    cancel: watch::Sender<bool>,
    /// Becomes true once the session has ended and given the lock back.
    done: watch::Sender<bool>,
}

/// The connector's one invitation, in memory only.
#[derive(Default)]
pub(crate) struct Slot(Mutex<Option<Live>>);

impl std::fmt::Debug for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Slot")
    }
}

impl Slot {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Live>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Run `f` on session `session`, if it is still the current one.
    fn with<T>(&self, session: &str, f: impl FnOnce(&mut Live) -> T) -> Option<T> {
        self.lock().as_mut().filter(|l| l.session == session).map(f)
    }

    fn set(&self, session: &str, phase: Phase) {
        self.with(session, |l| {
            if phase.over() {
                l.link = None;
                l.asking = None;
            }
            l.phase = phase;
        });
    }

    /// The session's task is over, however it went (a panic too): one that
    /// set no end failed, and the next invitation may start.
    fn finished(&self, session: &str) {
        self.with(session, |l| {
            if !l.phase.over() {
                l.phase = Phase::Failed { code: "internal" };
            }
            l.link = None;
            l.asking = None;
            l.done.send_replace(true);
        });
    }

    /// The person's answer to the words of `session`. `words` is what they
    /// saw: a *Match* is refused unless it is exactly what is shown.
    fn decide(&self, session: &str, matched: bool, words: Option<&[&str]>) -> Value {
        self.with(session, |l| {
            // Withdrawn counts as ended, though the session may not have
            // got there yet.
            if l.phase.over() || *l.cancel.borrow() {
                return refuse("pair_ended", "that pairing has ended");
            }
            let Some((shown, tx)) = l.asking.take() else {
                return refuse("pair_not_asking", "no safety words wait for an answer");
            };
            let seen =
                words.is_some_and(|w| w.iter().copied().eq(shown.iter().map(String::as_str)));
            if matched && !seen {
                l.asking = Some((shown, tx));
                return refuse("pair_not_asking", "those are not the words now shown");
            }
            let answer = if matched {
                Decision::Match
            } else {
                Decision::NoMatch
            };
            // Nobody waits for it any more: the question is gone.
            if tx.send(answer).is_err() {
                return refuse("pair_ended", "that pairing has ended");
            }
            json!({"ok": true})
        })
        .unwrap_or_else(|| refuse("pair_ended", "that pairing has ended"))
    }

    /// Withdraw `session` if its link is still unread, and drop the link at
    /// once: the session takes a moment to end.
    fn withdraw_unread(&self, session: &str) {
        self.with(session, |l| {
            if l.link.take().is_some() {
                l.cancel.send_replace(true);
            }
        });
    }

    /// `pair.state` (without `seq`). The link is in the first answer only.
    pub(crate) fn view(&self) -> Value {
        let mut slot = self.lock();
        let Some(l) = slot.as_mut() else {
            return json!({"phase": "none"});
        };
        let peer = |p: &PeerShown| match &p.name {
            Some(n) => json!({"device_id": p.device_id, "name": n}),
            None => json!({"device_id": p.device_id}),
        };
        let mut v = match &l.phase {
            Phase::Waiting => json!({"phase": "waiting"}),
            Phase::Connecting => json!({"phase": "connecting"}),
            Phase::Words {
                peer: p,
                words,
                code_version,
                relay_host,
            } => json!({
                "phase": "words", "peer": peer(p), "words": words,
                "code_version": code_version, "relay_host": relay_host,
            }),
            Phase::Confirming { peer: p } => json!({"phase": "confirming", "peer": peer(p)}),
            Phase::Paired {
                peer: p,
                granted,
                offer,
            } => {
                let mut v = json!({"phase": "paired", "peer": peer(p), "granted": granted});
                if !offer.is_null() {
                    v["offer"] = offer.clone();
                }
                v
            }
            Phase::Failed { code } => json!({"phase": "failed", "code": code}),
        };
        v["session"] = json!(l.session);
        v["expires_at"] = json!(l.expires_at);
        if let Some((link, app_link)) = l.link.take() {
            v["link"] = json!(link.as_str());
            v["app_link"] = json!(app_link.as_str());
        }
        v
    }
}

/// Calls [`Slot::finished`] when dropped.
struct Finish<'a>(&'a Slot, &'a str);

impl Drop for Finish<'_> {
    fn drop(&mut self) {
        self.0.finished(self.1);
    }
}

/// The session's side of [`PairingUi`].
struct SessionUi<'a> {
    shared: &'a Shared,
    session: &'a str,
    cancel: watch::Receiver<bool>,
}

impl PairingUi for SessionUi<'_> {
    fn confirm(&self, c: Confirmation) -> impl Future<Output = Decision> + Send {
        let peer = PeerShown {
            device_id: c.peer.to_string(),
            name: c
                .name
                .as_deref()
                .map(|n| crate::notices::clean_text(n, NAME_MAX_CHARS)),
        };
        let words: Vec<String> = c.safety_code.words().map(str::to_owned).into();
        let (tx, rx) = oneshot::channel();
        self.shared.pair_slot.with(self.session, |l| {
            l.asking = Some((words.clone(), tx));
            l.phase = Phase::Words {
                peer: peer.clone(),
                words,
                code_version: c.code_version,
                relay_host: crate::notices::clean_text(&c.relay_host, RELAY_HOST_MAX_CHARS),
            };
        });
        async move {
            // The sender only goes away when the session ends.
            let d = rx.await.unwrap_or(Decision::Cancel);
            if d == Decision::Match {
                self.shared
                    .pair_slot
                    .set(self.session, Phase::Confirming { peer });
            }
            d
        }
    }

    fn connecting(&self, _peer: &DeviceId) {
        self.shared.pair_slot.set(self.session, Phase::Connecting);
    }

    fn cancelled(&self) -> impl Future<Output = ()> + Send {
        let mut cancel = self.cancel.clone();
        let mut stop = self.shared.stop.subscribe();
        async move {
            tokio::select! {
                _ = cancel.wait_for(|c| *c) => {}
                _ = stop.wait_for(|s| *s) => {}
            }
        }
    }

    fn already_paired(&self, peer: &DeviceId) -> bool {
        already_paired(&self.shared.data_dir, peer)
    }

    fn persist(&self, paired: &Paired) -> Result<(), String> {
        save_peer(&self.shared.data_dir, paired).map(|_| ())
    }
}

/// `words` of a `pair.decide`, if it is a list of text and nothing else
/// (the file queue has no type check of its own).
fn words_of(body: &Value) -> Option<Vec<&str>> {
    body.get("words")?
        .as_array()?
        .iter()
        .map(Value::as_str)
        .collect()
}

/// A refused `pair.*` command.
fn refuse(code: &str, error: impl Into<String>) -> Value {
    command_refusal(code, error, json!({}))
}

impl Shared {
    /// Wait for a session to end (at shutdown, once the stop is set).
    pub(super) async fn pair_wait_end(&self) {
        let running = self.pair_slot.lock().as_ref().map(|l| l.done.subscribe());
        if let Some(mut done) = running {
            let _ = tokio::time::timeout(HANDOVER_WAIT, done.wait_for(|d| *d)).await;
        }
    }

    /// `pair.invite`, `pair.decide`, `pair.cancel`; `None` for another op.
    pub(super) async fn pair_command(self: &Arc<Self>, op: &str, body: &Value) -> Option<Value> {
        let text = |k: &str| body.get(k).and_then(Value::as_str);
        Some(match op {
            OP_INVITE => self
                .pair_invite(text("name"))
                .await
                .unwrap_or_else(|refusal| refusal),
            OP_DECIDE => self.pair_decide(body),
            OP_CANCEL => self.pair_cancel(text("session")),
            _ => return None,
        })
    }

    async fn pair_invite(self: &Arc<Self>, name: Option<&str>) -> Result<Value, Value> {
        let name = name.map(str::trim).filter(|n| !n.is_empty());
        if name
            .is_some_and(|n| n.chars().count() > NAME_MAX_CHARS || n.chars().any(char::is_control))
        {
            return Err(command_refusal(
                "bad_name",
                "the name is too long or not one line",
                json!({"field": "name", "max_chars": NAME_MAX_CHARS}),
            ));
        }
        let name = name.map(str::to_owned);
        self.pair_previous_ended().await?;
        let dir = DataDir::new(&self.data_dir);
        // `relay.erase` holds `unpairings` from start to end and looks for
        // the pairing lock under it, so the lock is taken under it too:
        // neither can start inside the other.
        let guard = {
            let Ok(_unpairings) =
                tokio::time::timeout(erase::LOCK_WAIT, self.unpairings.lock()).await
            else {
                return Err(refuse(
                    cmd_code::COMMAND_FAILED,
                    "an unpairing or the relay erase is running; try again once it has finished",
                ));
            };
            take_lock(&dir).map_err(|e| refuse("pairing_in_progress", e))?
        };
        let identity = self.pair_identity(&dir)?;
        // A record that can't be read may name the relay this device uses.
        if self.reload_peers() > 0 {
            return Err(refuse(
                "peer_file_unreadable",
                "a paired device's record can't be read; `batonly connector doctor` names it",
            ));
        }
        let relay = self.relay_url().unwrap_or_else(|| {
            std::env::var("BATONLY_RELAY")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_RELAY.to_owned())
        });
        // A fixed sentence: the address may hold a secret, and a command's
        // result is stored on disk.
        if batonly_core::pairing::check_relay_url(&relay).is_err() {
            return Err(refuse(
                "bad_relay",
                "this computer's relay address can't be used",
            ));
        }
        if !self.pair_leave_relay().await {
            return Err(refuse(
                cmd_code::COMMAND_FAILED,
                "the connector could not leave the relay to pair; try again",
            ));
        }
        let opts = pairing::Options::default();
        let opening = Invite::open(&relay, &identity, name.as_deref(), &opts);
        // The detail may quote the relay URL, which may hold a secret.
        let Ok(Ok(invite)) = tokio::time::timeout(HANDOVER_WAIT, opening).await else {
            return Err(refuse(
                "relay_unreachable",
                "could not open an invitation on the relay",
            ));
        };
        let session = crate::ids::new_id();
        let expires_at = invite.expires_at();
        let (cancel, cancel_rx) = watch::channel(false);
        let (done, _) = watch::channel(false);
        *self.pair_slot.lock() = Some(Live {
            session: session.clone(),
            phase: Phase::Waiting,
            link: Some((invite.link(), invite.app_link())),
            expires_at,
            asking: None,
            cancel,
            done,
        });
        self.pair_withdraw_unread(session.clone());
        let me = Arc::clone(self);
        let id = session.clone();
        // The handshake's future is not `Send`, so it is driven from a
        // blocking thread, on this runtime's reactor. It ends with the
        // daemon: `cancelled` watches the stop.
        let runtime = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            runtime.block_on(me.pair_session(invite, identity, name, id, cancel_rx, guard));
        });
        Ok(json!({"ok": true, "session": session, "expires_at": expires_at}))
    }

    /// A session still running refuses a second one; one already withdrawn
    /// is waited for.
    async fn pair_previous_ended(&self) -> Result<(), Value> {
        let running =
            self.pair_slot.lock().as_ref().and_then(|l| {
                (!*l.done.borrow()).then(|| (*l.cancel.borrow(), l.done.subscribe()))
            });
        let Some((withdrawn, mut done)) = running else {
            return Ok(());
        };
        if withdrawn
            && tokio::time::timeout(HANDOVER_WAIT, done.wait_for(|d| *d))
                .await
                .is_ok()
        {
            return Ok(());
        }
        Err(refuse("pairing_in_progress", PAIRING_LOCK_TAKEN))
    }

    /// This device's identity, as `batonly pair` loads it: never under a
    /// key a sent rotation is about to replace (#220), keeping the retired
    /// keys the connector holds.
    fn pair_identity(&self, dir: &DataDir) -> Result<DeviceIdentity, Value> {
        let unreadable = |e: String| refuse("identity_error", e);
        let keys = dir.key_store().map_err(|e| unreadable(e.to_string()))?;
        if DeviceIdentity::pending_rotation(&keys)
            .map_err(|e| unreadable(e.to_string()))?
            .is_some_and(|p| p.sent())
        {
            return Err(refuse(
                "key_rotation_running",
                "this computer is changing its device key; finish that first, then pair",
            ));
        }
        let now = Timestamp::now();
        let keep = key_hold::retired_keys_kept_in(&self.data_dir, now);
        DeviceIdentity::load_or_create_keeping(&keys, now, keep)
            .map(|(id, _)| id)
            .map_err(|e| unreadable(e.to_string()))
    }

    /// End the connector's relay connection (the pairing lock is held, so
    /// the relay loop dials no other). `false`: it did not go in time.
    async fn pair_leave_relay(&self) -> bool {
        let wait = async {
            // A dial under way is waited for, then ended.
            drop(self.relay_dial.lock().await);
            if *self.connected.borrow() {
                self.relay_reset.notify_one();
            }
            let mut rx = self.connected.subscribe();
            rx.wait_for(|c| !*c).await.is_ok()
        };
        tokio::time::timeout(HANDOVER_WAIT, wait)
            .await
            .unwrap_or(false)
    }

    /// Withdraw `session` if nobody has read its link in time.
    fn pair_withdraw_unread(self: &Arc<Self>, session: String) {
        let weak = Arc::downgrade(self);
        let wait = self.pair_link_wait;
        tokio::spawn(async move {
            tokio::time::sleep(wait).await;
            if let Some(s) = weak.upgrade() {
                s.pair_slot.withdraw_unread(&session);
            }
        });
    }

    async fn pair_session(
        self: Arc<Self>,
        invite: Invite,
        identity: DeviceIdentity,
        name: Option<String>,
        session: String,
        cancel: watch::Receiver<bool>,
        guard: PairingGuard,
    ) {
        // Declared first, so it runs after the lock is given back.
        let _finish = Finish(&self.pair_slot, &session);
        let guard = guard;
        let opts = pairing::Options::default();
        let ui = SessionUi {
            shared: &self,
            session: &session,
            cancel,
        };
        let result = {
            let run = invite.run(&identity, name.as_deref(), &ui, &opts);
            tokio::pin!(run);
            tokio::select! {
                r = &mut run => r,
                () = tokio::time::sleep(self.pair_limit) => {
                    // Out of time: withdraw, so the library tells the other
                    // device and closes the invitation.
                    self.pair_slot.with(&session, |l| l.cancel.send_replace(true));
                    match tokio::time::timeout(HANDOVER_WAIT, run).await {
                        Ok(Ok(paired)) => Ok(paired),
                        _ => Err(PairError::TimedOut),
                    }
                }
            }
        };
        // Read the new pin before the lock goes: the relay loop sets the
        // relay's allowlist from the pins when it comes back.
        self.reload_peers();
        drop(guard);
        let phase = match result {
            Ok(paired) => {
                let peer = PeerShown {
                    device_id: paired.record.device_id.to_string(),
                    name: paired
                        .record
                        .name
                        .as_deref()
                        .map(|n| crate::notices::clean_text(n, NAME_MAX_CHARS)),
                };
                // N2 (C15): both sides answered "Yes, the same", which is
                // the owner's yes to this person: the grant at admission
                // (N6) is issued at once, with no offer to choose from. Only
                // if that fails is the old offer shown, for the owner to
                // give a grant by hand.
                let granted = self.pair_grant(&paired.record.device_id).await;
                let offer = if granted {
                    Value::Null
                } else {
                    self.pair_offer(&paired.record.device_id).await
                };
                Phase::Paired {
                    peer,
                    granted,
                    offer,
                }
            }
            Err(e) => Phase::Failed { code: end_code(&e) },
        };
        if let Phase::Failed { code } = &phase {
            batonly_core::elog!("batonly-connector: pairing ended without a pair ({code})");
        }
        self.pair_slot.set(&session, phase);
    }

    /// The grant at admission (N6) for a device just paired with the six
    /// words ([`super::invite_admit::admission_spec`], from the owner's
    /// switches alone, as for a device a link let in). Whether it was
    /// issued; why not is logged.
    async fn pair_grant(&self, peer: &DeviceId) -> bool {
        let (switched_on, unreadable) = approved_skills(&self.data_dir, &self.agents, &[]);
        for (agent, e) in unreadable {
            batonly_core::elog!(
                "batonly-connector: the skills switched on for agent {agent} can't be read ({e}); none is offered"
            );
        }
        let spec = super::invite_admit::admission_spec(&switched_on);
        match self.issue_at_admission(peer, &spec).await {
            Ok(_) => true,
            Err(e) => {
                batonly_core::elog!(
                    "batonly-connector: the grant for {peer}, paired with the six words, was not issued: {e}"
                );
                false
            }
        }
    }

    /// The grant offered to a newly paired device: the spec, and what
    /// `grant.preview` says of it (or why it would be refused).
    async fn pair_offer(&self, peer: &DeviceId) -> Value {
        let (approved, unreadable) = approved_skills(&self.data_dir, &self.agents, &[]);
        for (agent, why) in unreadable {
            batonly_core::elog!(
                "batonly-connector: the skills approved for agent {agent} can't be read ({why}); offered as ask"
            );
        }
        let modes: Vec<Mode> = self
            .offered_modes
            .iter()
            .copied()
            .filter(|m| *m != Mode::AHostsExecution)
            .collect();
        let key_ok = self
            .orch
            .starter_budget_view()
            .is_ok_and(|v| json!(v.key) == json!("ok"));
        let spec = offer_spec(&approved, key_ok && config::starter_modes_ok(&modes));
        let spec = json!(spec);
        let preview =
            tokio::time::timeout(OFFER_WAIT, self.grant_preview_answer(peer, Some(&spec)));
        match preview.await {
            Ok(Ok(preview)) => json!({"spec": spec, "preview": preview}),
            Ok(Err(r)) => {
                json!({"spec": spec, "refused": {"code": r["code"], "params": r["params"]}})
            }
            Err(_) => json!({"spec": spec}),
        }
    }

    fn pair_decide(&self, body: &Value) -> Value {
        let Some(session) = body.get("session").and_then(Value::as_str) else {
            return refuse(cmd_code::NO_SESSION_NAMED, "no session named");
        };
        let Some(matched) = body.get("matched").and_then(Value::as_bool) else {
            return refuse(cmd_code::BAD_REQUEST, "`matched` is true or false");
        };
        self.pair_slot
            .decide(session, matched, words_of(body).as_deref())
    }

    /// Withdraw `session` (`None`: whichever is open). Never fails.
    fn pair_cancel(&self, session: Option<&str>) -> Value {
        if let Some(l) = self.pair_slot.lock().as_mut()
            && session.is_none_or(|s| s == l.session)
        {
            l.link = None;
            l.cancel.send_replace(true);
        }
        json!({"ok": true})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn live(slot: &Slot) {
        *slot.lock() = Some(Live {
            session: "s1".into(),
            phase: Phase::Waiting,
            link: Some((
                Zeroizing::new("https://example.invalid/#secret".into()),
                Zeroizing::new("batonly://pair#secret".into()),
            )),
            expires_at: Timestamp::now(),
            asking: None,
            cancel: watch::channel(false).0,
            done: watch::channel(false).0,
        });
    }

    #[test]
    fn the_link_is_handed_out_once_and_never_printed() {
        let slot = Slot::default();
        assert_eq!(slot.view(), json!({"phase": "none"}));
        live(&slot);
        assert_eq!(format!("{slot:?}"), "Slot");
        let first = slot.view();
        assert_eq!(first["app_link"], "batonly://pair#secret");
        assert_eq!(first["phase"], "waiting");
        let second = slot.view();
        assert!(!second.to_string().contains("secret"), "{second}");
        assert_eq!(second["session"], "s1");
    }

    /// The words are asked, and the answer's receiving end returned.
    fn asking(slot: &Slot) -> oneshot::Receiver<Decision> {
        let (tx, rx) = oneshot::channel();
        slot.with("s1", |l| {
            l.asking = Some((vec!["one".into(), "two".into()], tx));
        });
        rx
    }

    #[test]
    fn a_match_takes_exactly_the_words_shown() {
        let slot = Slot::default();
        live(&slot);
        let mut rx = asking(&slot);
        let padded = json!({"words": ["one", 5, "two"]});
        assert_eq!(words_of(&padded), None);
        for body in [padded, json!({"words": ["one"]}), json!({})] {
            let v = slot.decide("s1", true, words_of(&body).as_deref());
            assert_eq!(v["code"], "pair_not_asking", "{body}: {v}");
        }
        assert!(rx.try_recv().is_err(), "nothing was answered");
        let right = json!({"words": ["one", "two"]});
        let v = slot.decide("s1", true, words_of(&right).as_deref());
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(rx.try_recv().unwrap(), Decision::Match);
    }

    #[test]
    fn an_answer_nobody_waits_for_is_refused() {
        let slot = Slot::default();
        live(&slot);
        drop(asking(&slot));
        let v = slot.decide("s1", false, None);
        assert_eq!(v["code"], "pair_ended", "{v}");
    }

    #[test]
    fn withdrawing_an_unread_link_drops_it_at_once() {
        let slot = Slot::default();
        live(&slot);
        slot.withdraw_unread("s1");
        let v = slot.view();
        assert!(v.get("link").is_none(), "{v}");
        assert!(*slot.lock().as_ref().unwrap().cancel.borrow());
        // A link already read is not withdrawn.
        live(&slot);
        slot.view();
        slot.withdraw_unread("s1");
        assert!(!*slot.lock().as_ref().unwrap().cancel.borrow());
    }

    #[test]
    fn a_session_that_panics_ends_as_failed() {
        let slot = Slot::default();
        live(&slot);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _finish = Finish(&slot, "s1");
            panic!("injected");
        }));
        assert!(r.is_err());
        let v = slot.view();
        assert_eq!(v["code"], "internal", "{v}");
        assert!(v.get("link").is_none(), "{v}");
        assert!(*slot.lock().as_ref().unwrap().done.borrow());
    }

    #[test]
    fn an_ended_session_drops_its_unread_link() {
        let slot = Slot::default();
        live(&slot);
        slot.set(
            "s1",
            Phase::Failed {
                code: "pair_timeout",
            },
        );
        let v = slot.view();
        assert_eq!(v["code"], "pair_timeout");
        assert!(!v.to_string().contains("secret"), "{v}");
    }
}
