//! The real [`AppBackend`]: A's side over the relay, for the desktop app
//! (#15). It wraps [`Requester`], which does the protocol work.
//!
//! One worker thread owns the [`Requester`] and keeps a relay connection
//! open: it pushes the outbox, takes deliveries (receiving steps 1 to 11 run
//! in the requester, which commits before the ack), reconciles open tasks,
//! checks the connection is alive and reconnects with backoff. Every network
//! step has a timeout, so the worker always gets back to the UI's commands
//! within a few seconds. Sending, cancelling and answering only queue sealed
//! envelopes, so they work offline and go out on the next connection.
//!
//! The worker finds task changes by comparing the store with what it last
//! told the UI, so changes made inside the requester (delivery state, an
//! expired request) reach the UI too.
//!
//! Reads of the task list go to a second connection to the same SQLite
//! store, so they never wait for the network.
//!
//! The worker holds the requester's lock on the data directory for as long
//! as the app runs: `batonly task` refuses to start meanwhile. While
//! `batonly pair` runs on the same directory (it uses the same device
//! identity, and the relay keeps one connection per device), the worker
//! stays off the relay, and picks up the new device afterwards. Pairing from
//! the app itself ([`crate::pairing`]) asks the worker through a [`Gate`] and
//! waits for it to close its connection first.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc as std_mpsc};
use std::time::Duration;

use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay_client::client::{Backoff, Client, ClientError};
use batonly_relay_client::device_dir::DataDir;
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout};

use crate::backend::{AppBackend, BackendError, BackendResult, EventSink};
use crate::cards;
use crate::model::{AgentNotice, AgentSummary, PeerView, SendTaskRequest, TaskState, TaskView};
use crate::pairing::{self, Gate, PairStart, PairingHost, PairingView, Session, Slot};
use crate::requester::{self, Requester, RequesterError, SendTask};
use crate::results;
use crate::settle;
use crate::store::Store;
use crate::validate;

/// How often the offline loop looks at the Mode 3 orchestrator's requests.
const MODE3_LOOK_EVERY: Duration = Duration::from_millis(500);
/// How often starting Mode 3 is tried again after it failed.
/// Starts A's Mode 3 orchestrator (a test puts a fake here).
type Mode3Start = Arc<
    dyn Fn(
            crate::mode3::wire::StartArgs,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<crate::mode3::wire::Wiring, crate::mode3::wire::Off>,
                    > + Send,
            >,
        > + Send
        + Sync,
>;

const MODE3_RETRY_EVERY: Duration = Duration::from_secs(60);
/// ... after another process held the instance.
const MODE3_BUSY_RETRY: Duration = Duration::from_secs(15);
/// ... after this computer turned out not to run it.
const MODE3_UNAVAILABLE_RETRY: Duration = Duration::from_mins(30);

/// How long one wait for a delivery lasts before the worker looks at its
/// commands again.
const POLL: Duration = Duration::from_millis(200);
/// Most time one network step (connect, push, ack, a liveness check) may
/// take before the connection counts as lost.
const NET_TIMEOUT: Duration = Duration::from_secs(10);
/// Most time to connect to the relay for a key rotation (the CLI's value).
const ROTATION_CONNECT_WAIT: Duration = Duration::from_secs(15);
/// Most time one pass of a key rotation takes (the CLI's value); what was
/// done is kept and the next pass goes on.
const ROTATION_RESUME_WAIT: Duration = Duration::from_secs(120);
/// Most time to mint a Mode 2 key at the provider.
const MINT_TIMEOUT: Duration = Duration::from_secs(60);
/// How often, connected or not, to answer B's key requests, delete keys
/// B released and sweep stale ones (the requester spaces the sweeps).
const CREDENTIALS_EVERY: Duration = Duration::from_secs(30);
/// How soon key housekeeping looks again after it stood back for a
/// management key save (#417).
const KEY_SAVE_RETRY: Duration = Duration::from_secs(2);
/// While not connected, how often to look whether key housekeeping is due
/// (a disabled key waiting to be deleted).
const KEYS_LOOK_EVERY: Duration = Duration::from_secs(5);
/// Most time one sync pass keeps taking deliveries before the worker looks
/// at its commands and the UI again.
const PASS_BUDGET: Duration = Duration::from_secs(1);
/// How often to check the relay still answers (relay.md § Connection: the
/// client pings every 30 s). A request, not a ping, so a half-open
/// connection is noticed.
const ALIVE_EVERY: Duration = Duration::from_secs(25);
/// How often to look for open tasks to reconcile; the requester itself
/// limits `GetTask` to once per task per 10 minutes.
const RECONCILE_EVERY: Duration = Duration::from_secs(60);
/// How often to look at the peers folder and the pairing lock while not
/// connected, and at the agent list and pairing lock while connected.
const LOOK_EVERY: Duration = Duration::from_secs(1);
/// The shortest wait before looking at a re-verification deadline again.
const REVERIFY_TICK_MIN: Duration = Duration::from_millis(100);
const MIN_BACKOFF: Duration = Duration::from_millis(500);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// A connection that stayed up this long starts the backoff over (#245).
const STABLE_FOR: Duration = Duration::from_secs(30);
/// Most time to upload a task's files, or to settle a finished task
/// (delete A's uploads, download B's result files).
const TRANSFER_TIMEOUT: Duration = Duration::from_mins(10);
/// While files travel, how often the worker reads the relay's deliveries
/// and disables finished Mode 2 keys ([`settle::KeyWatch`], #270): a task
/// that ends during a transfer has its key disabled within about this
/// long, not after the transfer.
const TRANSFER_KEYS_EVERY: Duration = Duration::from_secs(10);
/// What every "the worker never picked the call up" text says; callers that
/// must tell this failure apart look for it ([`is_not_run`]).
pub const NOT_RUN_MARK: &str = "nothing was done";

/// The text of a call the worker never started, by what the worker was busy
/// with. Every text holds [`NOT_RUN_MARK`] (a test checks).
#[must_use]
pub fn not_run_text(transferring: bool, minting: bool) -> &'static str {
    if transferring {
        "The app is busy sending or receiving files; nothing was done. Try again when that's finished."
    } else if minting {
        "The app is waiting for your model key provider (OpenRouter); nothing was done. Try again in a moment."
    } else {
        "The app is busy with the network; nothing was done. Try again."
    }
}

/// Whether `e` is a call the worker never started.
#[must_use]
pub fn is_not_run(e: &BackendError) -> bool {
    // Exactly one of the texts above, never any other text that happens to
    // hold the words.
    matches!(e, BackendError::Other(m)
        if [(true, false), (false, true), (false, false)]
            .iter()
            .any(|&(t, k)| m == not_run_text(t, k)))
}

/// How long a UI call waits for the worker to pick it up.
const CALL_TIMEOUT: Duration = Duration::from_secs(20);
/// Longest a resubmission waits for the old attempt's Mode 2 keys to be
/// deleted, their spend booked (a disable included: `settle_keys` never
/// runs past it). A key that reached B is deleted only once its figure has
/// settled: read 30 s after its disable, unchanged for 20 s
/// ([`requester::RENEWAL_SETTLE_AFTER_DISABLE_MS`]), so this covers that
/// with room for a booking that lands meanwhile. The worker reads nothing
/// from the relay meanwhile (it keeps the connection alive), so it is kept
/// no longer; past it the resubmission says to try again in a few minutes.
const KEY_SETTLE_WAIT: Duration =
    Duration::from_millis(requester::RENEWAL_SETTLE_AFTER_DISABLE_MS + 10_000);
/// relay.md § Close codes: another connection of this device replaced ours.
const CLOSE_REPLACED: u16 = 4009;

const PENDING: u8 = 0;
const RUNNING: u8 = 1;
const ABANDONED: u8 = 2;

/// A UI call waiting for the worker. Either the worker starts it or the
/// caller gives up on it, never both: a call the caller gave up on never
/// runs, so a retry can't send a task twice.
struct Call<T> {
    reply: std_mpsc::Sender<BackendResult<T>>,
    state: Arc<AtomicU8>,
}

impl<T> Call<T> {
    /// Take the call on, unless the caller gave up on it. A claimed call
    /// must be answered; the caller waits for that answer however long it
    /// takes.
    fn claim(&self) -> bool {
        self.state
            .compare_exchange(PENDING, RUNNING, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn answer(self, r: BackendResult<T>) {
        let _ = self.reply.send(r);
    }

    fn run(self, f: impl FnOnce() -> BackendResult<T>) {
        if self.claim() {
            let r = f();
            self.answer(r);
        }
    }
}

/// A resubmission on wake under way.
struct AutoTry {
    local: String,
    tries: u32,
    answer: Option<std_mpsc::Receiver<BackendResult<TaskView>>>,
    /// When a failed try is made again.
    retry_at: Option<Instant>,
}

/// How many times a resubmission on wake is tried, and the wait between.
const AUTO_RESUBMIT_TRIES: u32 = 5;
const AUTO_RESUBMIT_AFTER: Duration = Duration::from_secs(60);

enum Cmd {
    Agents(Call<Vec<AgentSummary>>),
    Send(Box<SendTaskRequest>, Call<TaskView>),
    Answer(String, String, Call<TaskView>),
    Cancel(String, Call<TaskView>),
    Resubmit(String, Call<TaskView>),
    /// "Send again, you pay": a free task as a new Mode 2 task, with the
    /// caps the user gave. Mints a key, so it runs async like a Mode 2 send.
    SendAgainYouPay(String, crate::model::Caps, Call<TaskView>),
    /// Set "use my key automatically" for a provider: its spend cap, or off.
    SetAutoPay(
        batonly_core::grant::Mode2Provider,
        Option<String>,
        Option<String>,
        Call<()>,
    ),
    /// Unpair a device, or discard a new key whose code A didn't confirm.
    Unpair(String, Call<()>),
    InviteJoin(String, Call<requester::InviteJoinView>),
    InviteJoins(Call<Vec<requester::InviteJoinView>>),
    InviteDismiss(String, Call<()>),
    /// "Remove" an owner (C53): unpair and erase its cards.
    RemoveOwner(String, Call<bool>),
    /// "Finish removing".
    FinishRemoving(Call<bool>),
    Removals(Call<Vec<requester::Removal>>),
    /// Mark a device as the user's own, as confirmed in the system dialog.
    MarkOwnDevice(crate::backend::OwnDeviceConfirmation, Call<()>),
    /// Withdraw a device's own-device mark.
    UnmarkOwnDevice(String, Call<()>),
    /// Re-check a device's new key: start a re-verification with it.
    ConfirmPeer(String, Call<crate::model::ReverifyView>),
    /// Start re-verifying a device.
    ReverifyStart(String, Call<crate::model::ReverifyView>),
    /// Answer a device's re-verification request (device, session).
    ReverifyRespond(String, String, bool, Call<()>),
    /// *Match* / *Doesn't match* on a re-verification's words (device,
    /// session).
    ReverifyDecide(String, String, bool, Call<()>),
    /// Cancel a running re-verification (device, session).
    ReverifyCancel(String, String, Call<()>),
    /// Dismiss a finished re-verification (device, session).
    ReverifyDismiss(String, String, Call<()>),
    /// Dismiss the notice that a device unpaired this one.
    DismissPeer(String, Call<()>),
    /// Set A's Mode 2 key ceiling, and apply it.
    SetKeyLimits(
        crate::requester::KeyCeiling,
        Call<(crate::requester::KeyCeiling, usize)>,
    ),
    /// What setting that ceiling would change, with nothing written.
    PreviewKeyLimits(
        crate::requester::KeyCeiling,
        Call<(crate::requester::KeyCeiling, usize)>,
    ),
    /// Dismiss a device's grant notice: all of it, or only if it hasn't
    /// changed since the time given (ms).
    DismissGrant(String, Option<u64>, Call<()>),
    /// What erasing the relay data would remove or end.
    RelayErasePreview(Call<requester::RelayErasePreview>),
    /// Erase the relay data (whether the user confirmed, and the plan ID
    /// of the preview they saw); runs async, off the connection
    /// (`erase_call`).
    RelayErase(bool, String, Call<requester::RelayEraseResult>),
    /// Dismiss a notice about an agent: device ID, agent ID, code.
    DismissAgentNotice(String, String, String, Call<()>),
    /// This computer's own device key rotation, as the app shows it.
    RotationStatus(Call<Option<requester::OwnRotationView>>),
    /// The notices about devices that may still trust the old key.
    OldKeyNotices(Call<Vec<requester::OldKeyNotice>>),
    /// The devices a key change would go to, for its question.
    RotationPlan(Call<crate::backend::RotationPlan>),
    /// Start a rotation (whether the user confirmed) and carry it on; runs
    /// async, off the connection (`rotation_call`).
    RotationStart(bool, Vec<String>, Call<requester::OwnRotationView>),
    /// Carry the rotation on; off the connection like the start.
    RotationResume(Call<requester::OwnRotationView>),
    /// Stop waiting for a device (whether the user confirmed, device ID).
    RotationExclude(bool, String, Call<requester::OwnRotationView>),
    /// Throw an unsent rotation away.
    RotationDiscard(Call<()>),
    /// Dismiss an old-key notice (device ID).
    DismissOldKeyNotice(String, Call<()>),
    /// Look at the pairing [`Gate`] now.
    Wake,
    Stop,
}

/// Actions given to the UI outside the worker: their key
/// ([`TaskView::actions_key`]) and the actions.
type Told = ((u64, u64), crate::model::TaskActions);

/// State shared by the worker and the UI side.
#[derive(Default)]
struct Shared {
    sink: Mutex<Option<Arc<dyn EventSink>>>,
    /// Attempts holding the keep-awake assertion, as the worker last saw it.
    mode3_awake: std::sync::atomic::AtomicUsize,
    /// The connection problem A should see, if any.
    connection: Mutex<Option<String>>,
    /// Connected to the relay: files can go up and down. False until the
    /// first connection, and from when a session ends.
    online: std::sync::atomic::AtomicBool,
    /// The requester's [`Requester::clock_off`], as the worker last saw it.
    clock_off: std::sync::atomic::AtomicBool,
    /// Tasks whose results couldn't be saved, with the error.
    save_errors: Mutex<HashMap<String, String>>,
    /// Tasks (titles) whose request for more budget has been held for a
    /// while: what they spent can't be read from OpenRouter.
    spend_holds: Mutex<Vec<String>>,
    /// Hands this device's relay connection to a pairing session.
    gate: Arc<Gate>,
    /// The app's pairing session.
    pairing: Arc<Slot>,
    /// Re-verifications, as the worker last published them.
    reverify: Mutex<Vec<crate::model::ReverifyView>>,
    /// Files are going up or down: the worker answers nothing else until
    /// that's done (at most [`TRANSFER_TIMEOUT`] per task).
    transferring: std::sync::atomic::AtomicBool,
    /// Why Mode 2 keys can't be minted, if the key file is there but
    /// unusable.
    key_problem: Mutex<Option<String>>,
    /// The management key was saved or removed: look at the key file now,
    /// not at the next housekeeping.
    keys_changed: std::sync::atomic::AtomicBool,
    /// Management key saves under way ([`KeySaveHold`]): while any is, the
    /// worker's key housekeeping mints nothing (#417).
    key_saves: std::sync::atomic::AtomicUsize,
    /// A key housekeeping pass is under way (it may mint): a save waits
    /// for it to end before it checks the new key (#417).
    key_pass: std::sync::atomic::AtomicBool,
    /// The worker is waiting for the model key provider.
    minting: std::sync::atomic::AtomicBool,
    /// The app is quitting: a long key pass stops at once.
    quit: tokio::sync::Notify,
    /// The newest actions each task was given outside the worker (a
    /// command's reply, a `tasks`/`task` snapshot): key and actions. The
    /// worker compares against these too, so the UI never keeps actions it
    /// wasn't told have changed ([`Worker::emit_changed_actions`]).
    told: Mutex<HashMap<String, Told>>,
}

/// The code of a send or resubmission A pays for when no OpenRouter
/// management key is stored (ui-contract.md § 0.3).
pub const BILLING_KEY_MISSING: &str = "billing_key_missing";
/// The same when the stored key can't be used (unreadable, refused).
pub const BILLING_KEY_UNUSABLE: &str = "billing_key_unusable";

/// Where Mode 2 keys come from: the OpenRouter management key file the CLI
/// uses too (owner-only), and the API it mints at. The data directory's own
/// file is managed by [`DataDirKeyStore`](crate::credentials::management_key::DataDirKeyStore)
/// (the OS key store once the device's secrets are there, #285); any other
/// file is read in place.
#[derive(Debug, Clone)]
pub struct ModelKeys {
    /// The management key file.
    pub file: PathBuf,
    /// The OpenRouter API base URL.
    pub api_base: String,
}

impl ModelKeys {
    /// The store the key is read from, for the data directory `data_dir`
    /// ([`crate::credentials::management_key::store_for`]).
    #[must_use]
    pub fn store(
        &self,
        data_dir: &Path,
    ) -> Arc<dyn crate::credentials::management_key::ManagementKeyStore> {
        crate::credentials::management_key::store_for(data_dir, &self.file)
    }

    /// `<data dir>/openrouter-mgmt`, at `https://openrouter.ai/api/v1`.
    #[must_use]
    pub fn in_data_dir(data_dir: &Path) -> Self {
        Self {
            file: data_dir.join("openrouter-mgmt"),
            api_base: "https://openrouter.ai/api/v1".into(),
        }
    }
}

impl Shared {
    fn sink(&self) -> Option<Arc<dyn EventSink>> {
        lock(&self.sink).clone()
    }

    /// A new `actions_rev`, higher than every one handed out before in this
    /// process, by any backend's worker or UI side: taken before reading
    /// what the actions are computed from.
    #[allow(clippy::unused_self)] // one counter for the process, on purpose
    fn next_rev(&self) -> u64 {
        ACTIONS_REV.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Whether A has no relay connection now: files need one
    /// (ui-contract.md § 2.5.8, `offline_with_files`).
    fn offline(&self) -> bool {
        !self.online.load(Ordering::Acquire)
    }

    /// Note that `t`'s actions went to the UI outside the worker.
    fn told(&self, t: &TaskView) {
        let mut told = lock(&self.told);
        let newer = told
            .get(&t.local_id)
            .is_none_or(|(key, _)| t.actions_key() > *key);
        if newer {
            told.insert(t.local_id.clone(), (t.actions_key(), t.actions));
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The data directory the CLI uses too (A's side): `$BATONLY_DATA_DIR`,
/// else `~/.config/batonly`. The connector's default is
/// [`DataDir::default_provider_root`], beside it.
#[must_use]
pub fn default_data_dir() -> PathBuf {
    DataDir::default_root()
}

/// Refuse a data directory the connector or another A-side program runs
/// on. The connector's own default is `batonly-provider` beside the app's
/// (#396, [`DataDir::default_provider_root`]), so this is only met when the
/// two genuinely share one: a connector set up before that, or one
/// `BATONLY_DATA_DIR` given to both.
fn not_in_use(dir: &DataDir, holder: requester::Holder) -> BackendResult<()> {
    let app = holder == requester::Holder::DesktopApp;
    let shown = dir.root().display();
    if dir.daemon_running() {
        return Err(BackendError::Other(if app {
            format!(
                "Batonly's connector is running on {shown}, the folder the app uses (a connector set up before connectors got their own folder, or the same BATONLY_DATA_DIR for both). Stop the connector, or start the app with BATONLY_DATA_DIR set to a folder of its own."
            )
        } else {
            format!(
                "Batonly's sharing already uses {shown}. To pass cards from this computer too, give `batonly task` a folder of its own with --data-dir."
            )
        }));
    }
    if dir.requester_running() {
        return Err(BackendError::Other(if app {
            format!(
                "Another copy of the app, or `batonly task`, is using {shown}. Close it, then open the app again."
            )
        } else {
            format!(
                "The Batonly desktop app or another `batonly` command is using {shown}. Quit it first, then run this again."
            )
        }));
    }
    Ok(())
}

/// A's side over the relay. See the module docs.
pub struct RelayBackend {
    keys: ModelKeys,
    key_store: Arc<dyn crate::credentials::management_key::ManagementKeyStore>,
    data_dir: PathBuf,
    cmds: mpsc::UnboundedSender<Cmd>,
    reader: Store,
    shared: Arc<Shared>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl std::fmt::Debug for RelayBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayBackend").finish_non_exhaustive()
    }
}

fn stopped() -> BackendError {
    BackendError::Other("the network worker has stopped".into())
}

impl RelayBackend {
    /// Open A's side on `data_dir` and start the worker. Completed tasks'
    /// results are saved under `results_base`, if given.
    ///
    /// # Errors
    ///
    /// The data directory, the identity or the store can't be opened, or
    /// the connector or `batonly task` is using this data directory.
    pub fn start(data_dir: &Path, results_base: Option<PathBuf>) -> BackendResult<Self> {
        Self::start_with_keys(data_dir, results_base, ModelKeys::in_data_dir(data_dir))
    }

    /// [`Self::start`], its store opened until `deadline` (#1340): the
    /// worker's open and the second, reading one share it, so a store that
    /// never opens costs [`batonly_core::sqlite_open::RETRY_FOR`] in all,
    /// and the caller can see that it has passed (the app then does not
    /// open the store again for its "unavailable" view).
    ///
    /// # Errors
    ///
    /// As [`Self::start`].
    pub fn start_by(
        data_dir: &Path,
        results_base: Option<PathBuf>,
        deadline: &crate::store::sqlite_open::Deadline<'_>,
    ) -> BackendResult<Self> {
        Self::start_inner(
            data_dir,
            results_base,
            ModelKeys::in_data_dir(data_dir),
            requester::Holder::DesktopApp,
            |_| {},
            deadline,
        )
    }

    /// [`Self::start`], with Mode 2 keys from `keys`.
    ///
    /// # Errors
    ///
    /// As [`Self::start`].
    pub fn start_with_keys(
        data_dir: &Path,
        results_base: Option<PathBuf>,
        keys: ModelKeys,
    ) -> BackendResult<Self> {
        Self::start_as(data_dir, results_base, keys, requester::Holder::DesktopApp)
    }

    /// [`Self::start_with_keys`] for the program `holder`: the desktop app,
    /// or the command that hosts A's side without a window
    /// (`batonly task host`, [`requester::Holder::Host`]). The same worker either way; `holder` only
    /// says who holds the data directory, for the next program that finds
    /// it taken.
    ///
    /// # Errors
    ///
    /// As [`Self::start`].
    pub fn start_as(
        data_dir: &Path,
        results_base: Option<PathBuf>,
        keys: ModelKeys,
        holder: requester::Holder,
    ) -> BackendResult<Self> {
        Self::start_configured(data_dir, results_base, keys, holder, |_| {})
    }

    /// [`Self::start_as`], with `configure` run on the requester before the
    /// worker takes it: how a test shortens a timer (such as
    /// [`Requester::set_renewal_settle`]) of the backend it started.
    ///
    /// # Errors
    ///
    /// As [`Self::start`].
    #[doc(hidden)]
    pub fn start_configured(
        data_dir: &Path,
        results_base: Option<PathBuf>,
        keys: ModelKeys,
        holder: requester::Holder,
        configure: impl FnOnce(&mut Requester),
    ) -> BackendResult<Self> {
        Self::start_inner(
            data_dir,
            results_base,
            keys,
            holder,
            configure,
            &crate::store::sqlite_open::DEFAULT.deadline(),
        )
    }

    /// [`Self::start_configured`], its two opens of the store sharing
    /// `deadline`.
    pub(crate) fn start_inner(
        data_dir: &Path,
        results_base: Option<PathBuf>,
        keys: ModelKeys,
        holder: requester::Holder,
        configure: impl FnOnce(&mut Requester),
        deadline: &crate::store::sqlite_open::Deadline<'_>,
    ) -> BackendResult<Self> {
        let dir = DataDir::new(data_dir);
        not_in_use(&dir, holder)?;
        let mut requester = Requester::open_as_by(data_dir, holder, deadline)
            .map_err(|e| start_failed(&e, holder))?;
        configure(&mut requester);
        // Key housekeeping runs in `service_keys`, with the connection kept
        // alive, not inside a sync pass and its short timeout.
        requester.set_keys_in_sync(false);
        // A second, reading connection beside the worker's: on Windows its
        // first read can fail for a moment, which `Store::open_by` rides out
        // within what is left of the start's deadline (#1340); one that
        // still fails says how to try again.
        let reader =
            requester::open_store_by(data_dir, deadline).map_err(|e| start_failed(&e, holder))?;
        let shared = Arc::new(Shared::default());
        let (tx, rx) = mpsc::unbounded_channel();
        let cmd_self = tx.downgrade();
        let key_store = keys.store(data_dir);
        let (mail, mail_server) = crate::mode3::mail::channel(crate::mode3::mail::DEFAULT_TIMEOUT);
        let worker = Worker {
            req: requester,
            dir,
            rx,
            shared: Arc::clone(&shared),
            results_base,
            last: HashMap::new(),
            agents_seen: String::new(),
            reverify_seen: u64::MAX,
            notices_seen: Vec::new(),
            invites_seen: Vec::new(),
            store_changes: u64::MAX,
            to_settle: std::collections::BTreeSet::new(),
            settle_later: std::collections::VecDeque::new(),
            settle_timeouts: HashMap::new(),
            settle_failed: std::collections::HashSet::new(),
            keys: keys.clone(),
            key_store: Arc::clone(&key_store),
            keys_stamp: None,
            // Due at once: the first pass disables finished keys and sweeps.
            keys_next: Instant::now(),
            keys_now: true,
            keys_ran_at: Instant::now(),
            watch: settle::KeyWatch::new(TRANSFER_KEYS_EVERY),
            actions_due: None,
            mail_server,
            mail: Arc::new(mail),
            mode3: None,
            mode3_retry: None,
            mode3_start: Arc::new(|a| Box::pin(crate::mode3::wire::start(a))),
            mode3_starting: None,
            mode3_relay_last: None,
            mode3_auto: Vec::new(),
            mode3_auto_scanned: false,
            cmd_self,
            mode3_told: std::collections::HashSet::new(),
        };
        let handle = std::thread::Builder::new()
            .name("batonly-relay".into())
            .spawn(move || worker.run())
            .map_err(|e| BackendError::Other(format!("couldn't start the network worker: {e}")))?;
        Ok(Self {
            keys,
            key_store,
            data_dir: data_dir.to_path_buf(),
            cmds: tx,
            reader,
            shared,
            worker: Mutex::new(Some(handle)),
        })
    }

    /// Whether the worker thread has ended (it panicked, or could not
    /// start its networking): nothing is served any more, and every call
    /// that needs it fails. A program that hosts this backend without a
    /// window uses it to stop instead of going on with nothing behind it.
    #[must_use]
    pub fn worker_stopped(&self) -> bool {
        lock(&self.worker)
            .as_ref()
            .is_none_or(std::thread::JoinHandle::is_finished)
    }

    fn call<T>(&self, make: impl FnOnce(Call<T>) -> Cmd) -> BackendResult<T> {
        let (tx, rx) = std_mpsc::channel();
        let state = Arc::new(AtomicU8::new(PENDING));
        self.cmds
            .send(make(Call {
                reply: tx,
                state: Arc::clone(&state),
            }))
            .map_err(|_| stopped())?;
        match rx.recv_timeout(CALL_TIMEOUT) {
            Ok(r) => r,
            Err(std_mpsc::RecvTimeoutError::Disconnected) => Err(stopped()),
            Err(std_mpsc::RecvTimeoutError::Timeout) => {
                if state
                    .compare_exchange(PENDING, ABANDONED, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    Err(BackendError::Other(
                        not_run_text(
                            self.shared.transferring.load(Ordering::Acquire),
                            self.shared.minting.load(Ordering::Acquire),
                        )
                        .into(),
                    ))
                } else {
                    // Already running (store work only): wait for it.
                    rx.recv().map_err(|_| stopped())?
                }
            }
        }
    }
}

/// Lets a pairing session report to the UI and nudge the worker.
struct Host {
    shared: Arc<Shared>,
    cmds: mpsc::UnboundedSender<Cmd>,
}

impl PairingHost for Host {
    fn pairing_changed(&self, view: &PairingView) {
        if let Some(sink) = self.shared.sink() {
            sink.pairing_changed(view);
        }
    }

    fn wake_worker(&self) {
        let _ = self.cmds.send(Cmd::Wake);
    }
}

impl Drop for RelayBackend {
    fn drop(&mut self) {
        // A pairing session declines and cleans up on its own thread.
        self.shared.pairing.cancel_any();
        self.shared.quit.notify_one();
        let _ = self.cmds.send(Cmd::Stop);
        if let Some(h) = lock(&self.worker).take() {
            let _ = h.join();
        }
    }
}

/// The `actions_rev` counter: one per process, so revs rise across every
/// backend the app starts in one run (the UI lives in the same process).
/// It starts at 0; the UI compares the task version the actions were
/// computed from first ([`TaskView::actions_key`]).
static ACTIONS_REV: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The earlier of `due` and when a task in `world` next changes by the
/// clock alone; with `all`, `world` holds every task, so `due` (an earlier
/// look's) is replaced.
fn next_due(
    due: Option<Instant>,
    world: &requester::ActionWorld<'_>,
    all: bool,
) -> Option<Instant> {
    let soonest = world
        .tasks()
        .filter_map(|t| world.changes_in(t))
        .min()
        // A moment after, so the window has surely closed. A time too far
        // ahead to represent (a grant expiring in decades) is no time.
        .and_then(|d| Instant::now().checked_add(d + Duration::from_millis(500)));
    let earlier = if all { None } else { due };
    match (earlier, soonest) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

fn other(e: impl std::fmt::Display) -> BackendError {
    BackendError::Other(e.to_string())
}

/// A start that failed with `e`. A store that still can't be opened after
/// trying again for a moment (#1340) also says how to try again for the
/// program that started: the app runs its backend only from its start. The
/// app's window gets words without the store's path (Dee, 14 Dec); the full
/// message, with the path, goes to the log.
fn start_failed(e: &requester::RequesterError, holder: requester::Holder) -> BackendError {
    let unopenable = matches!(
        e,
        requester::RequesterError::Store(crate::store::StoreError::Unopenable { .. })
    );
    match holder {
        requester::Holder::DesktopApp if unopenable => {
            batonly_core::elog!("batonly: {e}");
            BackendError::Other(format!(
                "{} To try again, quit Batonly and open it again.",
                batonly_core::sqlite_open::UNOPENABLE_APP_TEXT
            ))
        }
        requester::Holder::Host if unopenable => BackendError::Other(format!(
            "{e} To try again, start `batonly task host` again."
        )),
        _ => other(e),
    }
}

impl RelayBackend {
    /// `t` with its actions under what the store says of its pair, grant
    /// and conversation (ui-contract.md § 2.5.8), as every published update
    /// carries them: a command's reply must not undo them.
    ///
    /// The actions are those of the task as stored now (a command's reply
    /// may be older than an update the worker already stored), with an
    /// `actions_rev` taken before reading, so the UI can tell them from
    /// newer ones.
    fn with_actions(&self, mut t: TaskView) -> TaskView {
        let rev = self.shared.next_rev();
        let stored = self
            .reader
            .task(&t.local_id)
            .ok()
            .flatten()
            .filter(|s| s.version >= t.version);
        let base = stored.as_ref().unwrap_or(&t);
        let dir = DataDir::new(&self.data_dir);
        match requester::ActionWorld::for_views(&dir, &self.reader, std::slice::from_ref(base)) {
            Ok(world) => {
                let world = world.with_offline(self.shared.offline());
                let (actions, version) = (base.actions_with(&world.facts(base)), base.version);
                let mode3 = crate::mode3::view::TaskMode3::of(&self.reader, base);
                t.actions = actions;
                t.actions_rev = rev;
                t.actions_version = version;
                t.mode3 = mode3;
                self.shared.told(&t);
            }
            // The view keeps the actions the task alone decides.
            Err(e) => batonly_core::elog!("batonly: task actions: {e}"),
        }
        t
    }
}

impl AppBackend for RelayBackend {
    fn agents(&self) -> BackendResult<Vec<AgentSummary>> {
        self.call(Cmd::Agents)
    }

    fn tasks(&self) -> BackendResult<Vec<TaskView>> {
        // Newest first (the store's order). The rev is taken before reading.
        let rev = self.shared.next_rev();
        let mut tasks = self.reader.tasks().map_err(other)?;
        let dir = DataDir::new(&self.data_dir);
        match requester::ActionWorld::with_tasks(&dir, &self.reader, &tasks) {
            Ok(world) => {
                let world = world.with_rev(rev).with_offline(self.shared.offline());
                for t in &mut tasks {
                    world.apply(t);
                    self.shared.told(t);
                }
            }
            // The views keep the actions the task alone decides.
            Err(e) => batonly_core::elog!("batonly: task actions: {e}"),
        }
        Ok(tasks)
    }

    fn task(&self, local_id: &str) -> BackendResult<TaskView> {
        let t = self
            .reader
            .task(local_id)
            .map_err(other)?
            .ok_or_else(|| BackendError::UnknownTask(local_id.to_owned()))?;
        Ok(self.with_actions(t))
    }

    fn send(&self, request: SendTaskRequest) -> BackendResult<TaskView> {
        self.call(|c| Cmd::Send(Box::new(request), c))
            .map(|t| self.with_actions(t))
    }

    fn answer(&self, local_id: &str, text: &str) -> BackendResult<TaskView> {
        let (id, text) = (local_id.to_owned(), text.to_owned());
        self.call(|c| Cmd::Answer(id, text, c))
            .map(|t| self.with_actions(t))
    }

    fn power_status(&self) -> crate::mode3::view::PowerStatus {
        let turns = crate::mode3::record::all(&self.reader).map_or(0, |r| {
            r.list
                .iter()
                .filter(|a| {
                    a.state == crate::mode3::record::AttemptState::Serving
                        && self
                            .reader
                            .task(&a.local_id)
                            .ok()
                            .flatten()
                            .is_some_and(|t| t.state == Some(TaskState::Working))
                })
                .count()
        });
        crate::mode3::view::PowerStatus::from_parts(
            matches!(
                crate::power::KeepAwake::system().support(),
                crate::power::Support::Supported
            ),
            self.shared.mode3_awake.load(Ordering::Acquire),
            u32::try_from(turns).unwrap_or(u32::MAX),
            crate::power::on_battery(),
        )
    }

    fn cancel(&self, local_id: &str) -> BackendResult<TaskView> {
        let id = local_id.to_owned();
        self.call(|c| Cmd::Cancel(id, c))
            .map(|t| self.with_actions(t))
    }

    fn resubmit(&self, local_id: &str) -> BackendResult<TaskView> {
        let id = local_id.to_owned();
        self.call(|c| Cmd::Resubmit(id, c))
            .map(|t| self.with_actions(t))
    }

    fn auto_pay(
        &self,
        provider: batonly_core::grant::Mode2Provider,
    ) -> BackendResult<Option<requester::AutoPay>> {
        requester::auto_pay_setting(&self.reader, provider).map_err(other)
    }

    fn set_auto_pay(
        &self,
        provider: batonly_core::grant::Mode2Provider,
        spend_usd: Option<String>,
        daily_usd: Option<String>,
    ) -> BackendResult<()> {
        self.call(|c| Cmd::SetAutoPay(provider, spend_usd, daily_usd, c))
    }

    fn send_again_you_pay(
        &self,
        local_id: &str,
        caps: crate::model::Caps,
    ) -> BackendResult<TaskView> {
        let id = local_id.to_owned();
        self.call(|c| Cmd::SendAgainYouPay(id, caps, c))
            .map(|t| self.with_actions(t))
    }

    fn set_sink(&self, sink: Arc<dyn EventSink>) {
        *lock(&self.shared.sink) = Some(sink);
    }

    fn missing_model_key(&self) -> Option<String> {
        // Missing, or there but unusable (the warnings say why).
        if self.key_store.revision().is_some() && lock(&self.shared.key_problem).is_none() {
            None
        } else {
            Some(self.keys.file.display().to_string())
        }
    }

    fn model_key_warning(&self) -> Option<String> {
        lock(&self.shared.key_problem).clone()
    }

    fn model_key_changed(&self) {
        self.shared
            .keys_changed
            .store(true, std::sync::atomic::Ordering::SeqCst);
        // Out of whatever wait it is in; `keys_due` then sees the flag.
        let _ = self.cmds.send(Cmd::Wake);
    }

    fn live_model_key_handles(&self) -> BackendResult<Vec<String>> {
        Requester::live_key_handles(&self.reader).map_err(other)
    }

    fn hold_model_key_mints(&self) -> Box<dyn std::any::Any + Send> {
        Box::new(KeySaveHold::start(&self.shared))
    }

    fn relay_status(&self) -> crate::backend::RelayStatus {
        crate::backend::RelayStatus {
            clock_off: self.shared.clock_off.load(Ordering::Acquire),
        }
    }

    fn warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        if let Some(c) = lock(&self.shared.connection).clone() {
            w.push(c);
        }
        if self.shared.clock_off.load(Ordering::Acquire) {
            w.push(crate::requester::CLOCK_OFF_TEXT.to_owned());
        }
        if let Some(k) = lock(&self.shared.key_problem).clone() {
            w.push(k);
        }
        // Grant notices are not warnings here: the window has them from
        // `grant_notices`, with what it needs to dismiss them.
        for title in lock(&self.shared.spend_holds).iter() {
            w.push(format!(
                "Can't confirm with OpenRouter what \"{title}\" (or an earlier attempt of it) has spent, so more budget for it is on hold. Batonly keeps trying; if this lasts, the task ends when its current budget runs out."
            ));
        }
        for f in DataDir::new(&self.data_dir).damaged_files() {
            w.push(format!(
                "A Batonly state file was damaged and set aside as {f} in the data folder; Batonly started it again."
            ));
        }
        let errors = lock(&self.shared.save_errors);
        if let Some(example) = errors.values().next() {
            let n = errors.len();
            w.push(format!(
                "The results of {n} task{} couldn't be fully saved: {example}.",
                if n == 1 { "" } else { "s" }
            ));
        }
        w
    }

    fn pair_start(&self, start: PairStart) -> BackendResult<PairingView> {
        if self.shared.transferring.load(Ordering::Acquire) {
            return Err(BackendError::Other(
                "Files are being sent or received over the relay; pair when that's finished."
                    .into(),
            ));
        }
        Session::start(
            pairing::Context {
                data_dir: self.data_dir.clone(),
                gate: Arc::clone(&self.shared.gate),
                slot: Arc::clone(&self.shared.pairing),
                host: Arc::new(Host {
                    shared: Arc::clone(&self.shared),
                    cmds: self.cmds.clone(),
                }),
                default_relay: pairing::default_relay(),
            },
            start,
        )
    }

    fn pairing(&self) -> Option<PairingView> {
        self.shared.pairing.view()
    }

    fn pair_decide(&self, id: u64, peer: &str, matched: bool) -> BackendResult<()> {
        self.shared.pairing.decide(id, peer, matched)
    }

    fn pair_cancel(&self, id: u64) {
        self.shared.pairing.cancel(id);
    }

    fn peers(&self) -> BackendResult<Vec<PeerView>> {
        requester::peer_views(&self.data_dir, &self.reader).map_err(other)
    }

    fn unpair(&self, device_id: &str) -> BackendResult<()> {
        let id = device_id.to_owned();
        self.call(|c| Cmd::Unpair(id, c))
    }

    fn invite_join(&self, link: &str) -> BackendResult<requester::InviteJoinView> {
        let link = zeroize::Zeroizing::new(link.to_owned());
        self.call(|c| Cmd::InviteJoin(link.to_string(), c))
    }

    fn invite_joins(&self) -> BackendResult<Vec<requester::InviteJoinView>> {
        self.call(Cmd::InviteJoins)
    }

    fn invite_dismiss(&self, owner: &str) -> BackendResult<()> {
        let id = owner.to_owned();
        self.call(|c| Cmd::InviteDismiss(id, c))
    }

    fn remove_owner(&self, owner: &str) -> BackendResult<bool> {
        let id = owner.to_owned();
        self.call(|c| Cmd::RemoveOwner(id, c))
    }

    fn finish_removing(&self) -> BackendResult<bool> {
        self.call(Cmd::FinishRemoving)
    }

    fn removals(&self) -> BackendResult<Vec<requester::Removal>> {
        self.call(Cmd::Removals)
    }

    fn mark_own_device(
        &self,
        confirmation: &crate::backend::OwnDeviceConfirmation,
    ) -> BackendResult<()> {
        let confirmed = confirmation.clone();
        self.call(|c| Cmd::MarkOwnDevice(confirmed, c))
    }

    fn unmark_own_device(&self, device_id: &str) -> BackendResult<()> {
        let id = device_id.to_owned();
        self.call(|c| Cmd::UnmarkOwnDevice(id, c))
    }

    fn relay_erase_preview(&self) -> BackendResult<requester::RelayErasePreview> {
        self.call(Cmd::RelayErasePreview)
    }

    fn relay_erase(
        &self,
        confirmed: bool,
        plan_id: &str,
    ) -> BackendResult<requester::RelayEraseResult> {
        let plan_id = plan_id.to_owned();
        self.call(|c| Cmd::RelayErase(confirmed, plan_id, c))
    }

    fn confirm_peer(&self, device_id: &str) -> BackendResult<crate::model::ReverifyView> {
        let id = device_id.to_owned();
        self.call(|c| Cmd::ConfirmPeer(id, c))
    }

    fn reverifications(&self) -> BackendResult<Vec<crate::model::ReverifyView>> {
        Ok(lock(&self.shared.reverify).clone())
    }

    fn reverify_start(&self, device_id: &str) -> BackendResult<crate::model::ReverifyView> {
        let id = device_id.to_owned();
        self.call(|c| Cmd::ReverifyStart(id, c))
    }

    fn reverify_respond(&self, device_id: &str, session: &str, accept: bool) -> BackendResult<()> {
        let (id, s) = (device_id.to_owned(), session.to_owned());
        self.call(|c| Cmd::ReverifyRespond(id, s, accept, c))
    }

    fn reverify_decide(&self, device_id: &str, session: &str, matched: bool) -> BackendResult<()> {
        let (id, s) = (device_id.to_owned(), session.to_owned());
        self.call(|c| Cmd::ReverifyDecide(id, s, matched, c))
    }

    fn reverify_cancel(&self, device_id: &str, session: &str) -> BackendResult<()> {
        let (id, s) = (device_id.to_owned(), session.to_owned());
        self.call(|c| Cmd::ReverifyCancel(id, s, c))
    }

    fn reverify_dismiss(&self, device_id: &str, session: &str) -> BackendResult<()> {
        let (id, s) = (device_id.to_owned(), session.to_owned());
        self.call(|c| Cmd::ReverifyDismiss(id, s, c))
    }

    fn dismiss_peer_notice(&self, device_id: &str) -> BackendResult<()> {
        let id = device_id.to_owned();
        self.call(|c| Cmd::DismissPeer(id, c))
    }

    fn key_limits(&self) -> BackendResult<(crate::requester::KeyCeiling, bool)> {
        // An unreadable ceiling: the default, marked, so it can be shown and
        // set again (sends refuse with `ceiling_unreadable` until it is).
        match requester::key_ceiling(&self.reader) {
            Ok(c) => Ok((c, false)),
            Err(RequesterError::Coded { code, .. }) if code == requester::CEILING_UNREADABLE => {
                batonly_core::elog!(
                    "batonly: the stored model key ceiling can't be read; showing the default"
                );
                Ok((crate::requester::KeyCeiling::default(), true))
            }
            Err(e) => Err(other(e)),
        }
    }

    fn grant_notices(&self) -> BackendResult<Vec<crate::requester::GrantNoticeView>> {
        requester::grant_notice_views(&self.reader).map_err(other)
    }

    fn set_key_limits(
        &self,
        ceiling: crate::requester::KeyCeiling,
    ) -> BackendResult<(crate::requester::KeyCeiling, usize)> {
        self.call(|c| Cmd::SetKeyLimits(ceiling, c))
    }

    fn preview_key_limits(
        &self,
        ceiling: crate::requester::KeyCeiling,
    ) -> BackendResult<(crate::requester::KeyCeiling, usize)> {
        // Through the worker, like setting it: the two can't interleave,
        // so a preview and the set that follows see the same tasks and
        // keys unless something else changed them in between.
        self.call(|c| Cmd::PreviewKeyLimits(ceiling, c))
    }

    fn dismiss_grant_notice(&self, device_id: &str, shown_ms: Option<u64>) -> BackendResult<()> {
        let id = device_id.to_owned();
        self.call(|c| Cmd::DismissGrant(id, shown_ms, c))
    }

    fn agent_notices(&self) -> BackendResult<Vec<AgentNotice>> {
        requester::agent_notices(&self.reader).map_err(other)
    }

    fn dismiss_agent_notice(
        &self,
        device_id: &str,
        agent_id: &str,
        code: &str,
    ) -> BackendResult<()> {
        let (id, agent, code) = (device_id.to_owned(), agent_id.to_owned(), code.to_owned());
        self.call(|c| Cmd::DismissAgentNotice(id, agent, code, c))
    }

    fn rotation_status(&self) -> BackendResult<Option<requester::OwnRotationView>> {
        self.call(Cmd::RotationStatus)
    }

    fn old_key_notices(&self) -> BackendResult<Vec<requester::OldKeyNotice>> {
        self.call(Cmd::OldKeyNotices)
    }

    fn rotation_plan(&self) -> BackendResult<crate::backend::RotationPlan> {
        self.call(Cmd::RotationPlan)
    }

    fn rotation_start(
        &self,
        confirmed: bool,
        devices: &[String],
    ) -> BackendResult<requester::OwnRotationView> {
        let devices = devices.to_vec();
        self.call(|c| Cmd::RotationStart(confirmed, devices, c))
    }

    fn rotation_resume(&self) -> BackendResult<requester::OwnRotationView> {
        self.call(Cmd::RotationResume)
    }

    fn rotation_exclude_peer(
        &self,
        confirmed: bool,
        device_id: &str,
    ) -> BackendResult<requester::OwnRotationView> {
        let id = device_id.to_owned();
        self.call(|c| Cmd::RotationExclude(confirmed, id, c))
    }

    fn rotation_discard(&self) -> BackendResult<()> {
        self.call(Cmd::RotationDiscard)
    }

    fn dismiss_old_key_notice(&self, device_id: &str) -> BackendResult<()> {
        let id = device_id.to_owned();
        self.call(|c| Cmd::DismissOldKeyNotice(id, c))
    }
}

fn device(id: &str) -> BackendResult<DeviceId> {
    id.parse()
        .map_err(|_| BackendError::Invalid(format!("not a device ID: {id}")))
}

/// Why a session or a wait ended.
enum End {
    /// Stop the worker.
    Stop,
    /// Go round the main loop again (connect, or wait for pairing).
    Again,
    /// The connection failed; `replaced` if another connection of this
    /// device took over (close code 4009).
    Lost { why: String, replaced: bool },
}

struct Worker {
    req: Requester,
    dir: DataDir,
    rx: mpsc::UnboundedReceiver<Cmd>,
    shared: Arc<Shared>,
    results_base: Option<PathBuf>,
    /// The last view of each task the UI was told about.
    last: HashMap<String, TaskView>,
    /// What the agent list was last built from, to notice changes.
    agents_seen: String,
    /// The requester's re-verification revision last published.
    reverify_seen: u64,
    /// The grant notices as last looked at ([`Self::check_notices`]).
    notices_seen: Vec<crate::requester::GrantNoticeView>,
    /// The invite attempts the window was last told about
    /// ([`Self::publish_invites`]).
    invites_seen: Vec<requester::InviteJoinView>,
    /// The store's change count when tasks were last compared with `last`.
    store_changes: u64,
    /// Ended tasks with file work left (uploads to delete, result files to
    /// download), done when connected.
    to_settle: std::collections::BTreeSet<String>,
    /// Tasks whose settling timed out once: tried after the others.
    settle_later: std::collections::VecDeque<String>,
    /// How often each task's settling timed out in this run.
    settle_timeouts: HashMap<String, u32>,
    /// Tasks whose settling failed in this run: not retried until restart.
    settle_failed: std::collections::HashSet<String>,
    /// Where Mode 2 keys come from.
    keys: ModelKeys,
    /// The store [`Self::keys`] names.
    key_store: Arc<dyn crate::credentials::management_key::ManagementKeyStore>,
    /// The stored key's revision (for a file its stamp: times, size, and on
    /// Unix its inode, so a same-size replacement is seen too) when it was
    /// last loaded.
    keys_stamp: Option<crate::credentials::management_key::KeyRevision>,
    /// When key housekeeping is next due by the clock
    /// ([`CREDENTIALS_EVERY`]).
    keys_next: Instant,
    /// Key housekeeping is due at once (a task ended where the session's
    /// loop doesn't see it, inside a settling).
    keys_now: bool,
    /// When key housekeeping last ran: a key whose disable got no answer,
    /// due again since, makes it due.
    keys_ran_at: Instant,
    /// Key disables while files travel; what it saw is taken after each
    /// transfer ([`Self::after_transfer`]).
    watch: settle::KeyWatch,
    /// When some task's actions next change by the clock alone (B's own
    /// resubmission or a turn B's agent may run stops being possible, a
    /// grant expires): every task's actions are looked at again then.
    actions_due: Option<Instant>,
    /// The requests of the Mode 3 orchestrator, answered by this thread
    /// between deliveries ([`crate::mode3::mail`]).
    mail_server: crate::mode3::mail::MailServer,
    /// Its end for the orchestrator.
    mail: Arc<dyn crate::mode3::host::Mail>,
    /// The running orchestrator, once started.
    mode3: Option<crate::mode3::wire::Wiring>,
    /// When starting it is tried next (it isn't tried before).
    mode3_retry: Option<Instant>,
    /// Starts the orchestrator ([`crate::mode3::wire::start`]; a test puts
    /// its own here).
    mode3_start: Mode3Start,
    /// The start under way, polled by `mode3_turn`.
    mode3_starting: Option<
        tokio::task::JoinHandle<Result<crate::mode3::wire::Wiring, crate::mode3::wire::Off>>,
    >,
    /// The relay and its stream endpoint as the connected session last gave
    /// them (`None` between sessions): sent to the orchestrator whenever it
    /// starts, so one that starts inside a session is told too.
    mode3_relay_last: Option<crate::mode3::host::RelayInfo>,
    /// Resubmissions on wake that were handed to the command path and have
    /// not answered yet.
    mode3_auto: Vec<AutoTry>,
    /// The interrupted tasks were looked at once since the orchestrator
    /// started (a resubmission on wake owed from before a restart).
    mode3_auto_scanned: bool,
    /// This worker's own command queue (weak: it keeps the worker alive for
    /// no one).
    cmd_self: mpsc::WeakUnboundedSender<Cmd>,
    /// Reasons Mode 3 is off that were already logged.
    mode3_told: std::collections::HashSet<String>,
}

impl Worker {
    fn run(mut self) {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                self.set_connection(Some(format!("Couldn't start networking: {e}")));
                return;
            }
        };
        self.load_last();
        // A "Remove" cut short is finished first (C53).
        if let Err(e) = self.erase_removed() {
            batonly_core::elog!("batonly: removing cards waits: {e}");
        }
        self.catch_up_results();
        self.agents_seen = self.agents_source();
        rt.block_on(self.main());
    }

    /// One turn for the Mode 3 orchestrator: answers a bounded number of its
    /// requests (so a burst can't starve deliveries), polls its start, and
    /// takes what it says. Quick: nothing in it waits for a slow step.
    async fn mode3_turn(&mut self) {
        self.mail_server
            .serve(&self.req, crate::mode3::mail::DEFAULT_BATCH);
        if self.mode3.is_none() && self.mode3_retry.is_none_or(|t| Instant::now() >= t) {
            // Started as a task of its own, polled here: a start that takes
            // long (msb, the home, the instance lock) never holds a turn up.
            if self.mode3_starting.is_none() {
                let fut = (self.mode3_start)(crate::mode3::wire::StartArgs {
                    data_dir: self.dir.root().to_path_buf(),
                    key: self.req.device_signing_key(),
                    store: self.req.shared_store(),
                    mail: Arc::clone(&self.mail),
                    pair_reader: Some(self.req.pair_reader()),
                    results_base: self.results_base.clone(),
                });
                self.mode3_starting = Some(tokio::spawn(fut));
                self.mode3_retry = Some(Instant::now() + MODE3_RETRY_EVERY);
            }
        }
        if self
            .mode3_starting
            .as_ref()
            .is_some_and(tokio::task::JoinHandle::is_finished)
        {
            let h = self.mode3_starting.take().expect("checked above");
            let started = h
                .await
                .unwrap_or_else(|e| Err(crate::mode3::wire::Off::Failed(format!("start: {e}"))));
            self.mode3_retry = Some(Instant::now() + MODE3_RETRY_EVERY);
            match started {
                Ok(w) => {
                    // Told the relay at once: a start inside a session (the
                    // usual one) would otherwise never hear of it (B1).
                    w.host.set_relay(self.mode3_relay_last.clone());
                    self.mode3 = Some(w);
                    self.mode3_retry = None;
                }
                // Another process of this data directory runs the instance
                // (it may be stopping): soon again.
                Err(crate::mode3::wire::Off::Busy) => {
                    self.mode3_retry = Some(Instant::now() + MODE3_BUSY_RETRY);
                }
                Err(crate::mode3::wire::Off::Unavailable(why)) => {
                    // Not on this computer: noted once, tried again rarely.
                    if self.mode3_told.insert(why.clone()) {
                        batonly_core::elog!("batonly: Mode 3 is off: {why}");
                    }
                    self.mode3_retry = Some(Instant::now() + MODE3_UNAVAILABLE_RETRY);
                }
                Err(crate::mode3::wire::Off::Failed(why)) => {
                    batonly_core::elog!("batonly: Mode 3 didn't start: {why}");
                }
            }
        }
        let mut auto_wanted = Vec::new();
        let mut mode3_changed = std::collections::BTreeSet::new();
        if let Some(w) = &mut self.mode3 {
            while let Ok(e) = w.events.try_recv() {
                // Tasks the orchestrator changed reach the UI through the
                // store's change count; the outbox goes out with each pass.
                match &e {
                    crate::mode3::host::Mode3Event::Notice { kind, local_id } => {
                        batonly_core::elog!("batonly: mode3 notice {kind} {local_id}");
                    }
                    // "Resubmit on wake" goes the way a resubmission by the
                    // user goes (keys, the Minting flag, files), as a command
                    // of the worker's own (F4, R3).
                    crate::mode3::host::Mode3Event::AutoResubmit(local) => {
                        auto_wanted.push(local.clone());
                    }
                    crate::mode3::host::Mode3Event::TaskChanged(local) => {
                        mode3_changed.insert(local.clone());
                    }
                    crate::mode3::host::Mode3Event::Flush => {}
                }
            }
            // B's `tunnel.request` and `tunnel.close` are committed with the
            // delivery; the orchestrator looks at once, not at its next tick.
            let waiting = |p: &str| {
                self.req
                    .store()
                    .meta_prefixed(p)
                    .is_ok_and(|v| !v.is_empty())
            };
            if waiting(crate::mode3::record::INBOX_REQUEST)
                || waiting(crate::mode3::record::INBOX_CLOSE)
            {
                w.host.poke();
            }
        }
        if self.mode3.is_some() && !self.mode3_auto_scanned {
            self.mode3_auto_scanned = true;
            self.auto_resubmit_pending();
        }
        for local in auto_wanted {
            if !self.mode3_auto.iter().any(|t| t.local == local) {
                self.start_auto_resubmit(&local);
            }
        }
        self.emit_mode3_changes(&mode3_changed);
        if let Some(w) = &self.mode3 {
            self.shared
                .mode3_awake
                .store(w.host.awake_held(), Ordering::Release);
        }
        self.poll_auto_resubmits();
    }

    /// Tells the UI of tasks whose Mode 3 state changed (the attempt
    /// records changed, the task itself did not).
    fn emit_mode3_changes(&mut self, ids: &std::collections::BTreeSet<String>) {
        let store = self.req.shared_store();
        for id in ids {
            let Some(last) = self.last.get(id) else {
                continue;
            };
            let now = crate::mode3::view::TaskMode3::of(&store, last);
            if now == last.mode3 {
                continue;
            }
            let mut t = last.clone();
            t.mode3 = now;
            let previous = self.last.insert(id.clone(), t.clone());
            if let Some(sink) = self.shared.sink() {
                sink.task_updated(previous.as_ref(), &t);
            }
        }
    }

    /// Hands the resubmission of `local` to the command path.
    fn start_auto_resubmit(&mut self, local: &str) {
        let mut t = AutoTry {
            local: local.to_owned(),
            tries: 0,
            answer: None,
            retry_at: None,
        };
        if self.send_auto(&mut t) {
            self.mode3_auto.push(t);
        }
    }

    /// Sends the resubmission of `t` as a command of the worker's own;
    /// false when it is no longer wanted or can't be sent. Records that
    /// can't be read don't say it is wanted: that is a failed try, asked
    /// again later (F2).
    fn send_auto(&self, t: &mut AutoTry) -> bool {
        match auto_wanted(self.req.store(), &t.local) {
            Some(true) => {}
            Some(false) => return false,
            None => {
                t.tries += 1;
                t.answer = None;
                if t.tries >= AUTO_RESUBMIT_TRIES {
                    batonly_core::elog!(
                        "batonly: mode3: resubmitting {} on wake: its records can't be read, given up",
                        t.local
                    );
                    return false;
                }
                t.retry_at = Some(Instant::now() + AUTO_RESUBMIT_AFTER);
                return true;
            }
        }
        let Some(tx) = self.cmd_self.upgrade() else {
            return false;
        };
        let (reply, answer) = std_mpsc::channel();
        let call = Call {
            reply,
            state: Arc::new(AtomicU8::new(PENDING)),
        };
        if tx.send(Cmd::Resubmit(t.local.clone(), call)).is_err() {
            return false;
        }
        t.tries += 1;
        t.answer = Some(answer);
        t.retry_at = None;
        true
    }

    /// After a restart: the interrupted tasks whose resubmission on wake
    /// was asked for when they were interrupted and not done (the event
    /// that asks for it is not sent again). The conditions are the
    /// orchestrator's own: the task is still there, and "resubmit on wake"
    /// was on at the interruption (`auto_owed`); whether it is on now is
    /// read at each try ([`auto_wanted`]). A task that can't be read is
    /// left for the next start. The tries are counted per process.
    fn auto_resubmit_pending(&mut self) {
        let Ok(recs) = crate::mode3::record::all(self.req.store()) else {
            return;
        };
        let mut locals: Vec<String> = recs
            .list
            .iter()
            .filter(|r| {
                r.state == crate::mode3::record::AttemptState::Kept
                    && r.auto_owed
                    && !r.auto_resubmitted
                    && !r.wake_dismissed
                    && self
                        .req
                        .store()
                        .task(&r.local_id)
                        .ok()
                        .flatten()
                        .is_some_and(|t| {
                            r.end_cause.as_deref() == Some("unreachable")
                                || t.reason.as_deref() == Some("sandbox_unavailable")
                        })
            })
            .map(|r| r.local_id.clone())
            .collect();
        locals.sort();
        locals.dedup();
        for l in locals {
            if !self.mode3_auto.iter().any(|t| t.local == l) {
                self.start_auto_resubmit(&l);
            }
        }
    }

    /// Takes the answers of resubmissions on wake: only one that was taken
    /// marks its attempts, so a failed try is not spent; it is tried again
    /// a minute later, up to [`AUTO_RESUBMIT_TRIES`] times, whether it
    /// failed or its answer never came (N4, P5).
    fn poll_auto_resubmits(&mut self) {
        let store = self.req.shared_store();
        let mut pending = std::mem::take(&mut self.mode3_auto);
        pending.retain_mut(|t| {
            if let Some(at) = t.retry_at {
                if Instant::now() < at {
                    return true;
                }
                return self.send_auto(t);
            }
            let Some(answer) = &t.answer else {
                return false;
            };
            let failed = match answer.try_recv() {
                Ok(Ok(_)) => {
                    if let Ok(recs) = crate::mode3::record::for_local(&store, &t.local) {
                        for r in recs {
                            let _ = crate::mode3::record::update(&store, &r.tunnel_id, |x| {
                                x.auto_resubmitted = true;
                                true
                            });
                        }
                    }
                    return false;
                }
                Ok(Err(e)) => {
                    batonly_core::elog!("batonly: mode3: resubmitting {} on wake: {e}", t.local);
                    true
                }
                Err(std_mpsc::TryRecvError::Empty) => return true,
                // The command was dropped without an answer.
                Err(std_mpsc::TryRecvError::Disconnected) => true,
            };
            debug_assert!(failed);
            t.answer = None;
            if t.tries < AUTO_RESUBMIT_TRIES {
                t.retry_at = Some(Instant::now() + AUTO_RESUBMIT_AFTER);
                true
            } else {
                false
            }
        });
        pending.append(&mut self.mode3_auto);
        self.mode3_auto = pending;
    }

    /// Tells the orchestrator which relay (and stream endpoint) is
    /// connected, or that none is.
    fn mode3_relay(&mut self, up: Option<(&str, &Client)>) {
        self.mode3_relay_last = up.and_then(|(url, client)| {
            Some(crate::mode3::host::RelayInfo {
                relay_url: url.to_owned(),
                stream_url: client.hello().stream_url.clone()?,
                options: batonly_relay_client::client::Options::default(),
            })
        });
        if let Some(w) = &self.mode3 {
            w.host.set_relay(self.mode3_relay_last.clone());
        }
    }

    /// The pair with `id` is no more (unmarked, unpaired): the orchestrator
    /// ends its attempts now, not at its next look.
    fn mode3_withdraw(&self, id: &str) {
        if let (Some(w), Ok(peer)) = (&self.mode3, id.parse::<DeviceId>()) {
            w.host.withdraw(&peer);
        }
    }

    /// Take every stored task as what the UI was told, with its actions
    /// as the UI gets them, so only a change of those is published again
    /// ([`Self::emit_changed_actions`]).
    fn load_last(&mut self) {
        let rev = self.shared.next_rev();
        if let Ok(mut tasks) = self.req.store().tasks() {
            let store = self.req.shared_store();
            if let Ok(world) = requester::ActionWorld::with_tasks(&self.dir, &store, &tasks) {
                let world = world.with_rev(rev).with_offline(self.shared.offline());
                for t in &mut tasks {
                    world.apply(t);
                }
                self.actions_due = next_due(None, &world, true);
            }
            self.last = tasks.into_iter().map(|t| (t.local_id.clone(), t)).collect();
        }
    }

    async fn main(&mut self) {
        let mut backoff = Backoff::new(MIN_BACKOFF, MAX_BACKOFF, STABLE_FOR);
        loop {
            if self.pairing() {
                self.set_connection(Some(
                    "Pairing is running on this computer; the app reconnects when it's done."
                        .into(),
                ));
                if matches!(self.serve(LOOK_EVERY).await, End::Stop) {
                    return;
                }
                continue;
            }
            let _ = self.req.reload_peers();
            self.check_agents();
            let Some(url) = self.req.any_relay() else {
                // Nothing paired on this side is not a fault: no warning (C46,
                // #1447: Tess saw a red "No paired device yet" while this
                // computer shared its agent with a paired friend).
                self.set_connection(None);
                if matches!(self.serve(LOOK_EVERY).await, End::Stop) {
                    return;
                }
                continue;
            };
            if !self.shared.gate.go_online() {
                continue; // a pairing session asked for the connection
            }
            // Connected, or why not. The gate hears when the connection is
            // closed again, whichever way the session ends.
            // The relay's retry_after_ms, if it refused the connect with one
            // (a rate-limited auth): wait at least that (relay.md).
            let mut retry_after = None;
            let ended = match timeout(NET_TIMEOUT, self.req.connect(&url)).await {
                Ok(Ok(client)) => {
                    // The backoff starts over only once the connection has
                    // stayed up, not on connect (#245).
                    self.set_connection(None);
                    self.set_online(true);
                    let up = Instant::now();
                    self.mode3_relay(Some((&url, &client)));
                    let end = self.session(client).await;
                    self.mode3_relay(None);
                    backoff.connection_ended(up.elapsed());
                    Ok(end)
                }
                Ok(Err(e)) => {
                    if let RequesterError::Relay(c) = &e {
                        retry_after = c.retry_after();
                    }
                    Err(format!("Can't reach the relay ({e}). Retrying…"))
                }
                Err(_) => Err("Can't reach the relay (no answer). Retrying…".to_owned()),
            };
            // A refused connect can be what finds this computer's clock off.
            self.publish_clock();
            self.shared.gate.offline();
            if matches!(ended, Ok(End::Stop)) {
                // Quitting: nothing to publish to any more.
                self.shared.online.store(false, Ordering::Release);
                return;
            }
            self.set_online(false);
            let wait = match ended {
                Ok(End::Stop) => return,
                Ok(End::Again) => continue,
                Ok(End::Lost { replaced: true, .. }) if self.pairing() => continue,
                Ok(End::Lost { replaced: true, .. }) => {
                    self.set_connection(Some(
                        "Another program is using this computer's Batonly identity on the relay (the connector, or a copy of this data directory). Retrying in 30 seconds."
                            .into(),
                    ));
                    backoff.wait_at_least(MAX_BACKOFF)
                }
                Ok(End::Lost { why, .. }) => {
                    self.set_connection(Some(format!(
                        "Lost the connection to the relay ({why}). Reconnecting…"
                    )));
                    backoff.wait()
                }
                Err(msg) => {
                    self.set_connection(Some(msg));
                    backoff.wait_at_least(retry_after.unwrap_or_default())
                }
            };
            // Keep serving the UI while waiting to retry.
            if matches!(self.serve(wait).await, End::Stop) {
                return;
            }
        }
    }

    /// Take devices that aren't paired off this device's relay allowlist.
    /// A pairing that failed after the inviter accepted can leave the other
    /// device there when the relay call to remove it failed too
    /// (`PairError::CleanupNeeded`); the library leaves the removal to the
    /// next connection.
    ///
    /// Careful not to remove a paired device: the allowlist is read first,
    /// nothing is removed while pairing runs anywhere on this device, and a
    /// device goes only if the requester doesn't know it and its peer file
    /// surely doesn't exist ([`surely_unpaired`]). A refusal from the relay
    /// stops the tidying for this connection, without dropping it.
    async fn tidy_allowlist(&mut self, client: &mut Client) -> Result<(), End> {
        let listed = match timeout(NET_TIMEOUT, client.peers_list()).await {
            Ok(Ok(l)) => l,
            Ok(Err(e)) => return Err(lost_client(&e)),
            Err(_) => return Err(stopped_answering()),
        };
        // A relay that lost its allowlist (a lost database, a new relay):
        // allow the paired devices again (#489).
        if !self.pairing() {
            match self.req.resend_missing_allows(client, &listed).await {
                Ok(()) => {}
                Err(RequesterError::Relay(e)) => return Err(lost_client(&e)),
                Err(e) => batonly_core::elog!("batonly: relay allowlist: {e}"),
            }
        }
        let Ok(peers_dir) = self.dir.peers_dir() else {
            return Ok(());
        };
        for stray in &listed {
            let Ok(id) = stray.parse::<DeviceId>() else {
                continue;
            };
            if self.req.knows(&id) || surely_unpaired(&peers_dir, &id) != Some(true) {
                continue;
            }
            // Checked right before each removal (it briefly takes the lock).
            if self.pairing() {
                return Ok(());
            }
            match timeout(NET_TIMEOUT, client.peers_remove(&id)).await {
                Ok(Ok(())) => {}
                // Refused (e.g. rate limited): try again on the next connection.
                Ok(Err(ClientError::Relay { .. })) => return Ok(()),
                Ok(Err(e)) => return Err(lost_client(&e)),
                Err(_) => return Err(stopped_answering()),
            }
        }
        Ok(())
    }

    /// Pairing runs on this device: in the app (it paused the gate) or in
    /// `batonly pair`.
    fn pairing(&self) -> bool {
        self.shared.gate.paused() || self.dir.pairing_in_progress()
    }

    /// Serve commands with no connection for `wait`. Key housekeeping
    /// goes on meanwhile (OpenRouter doesn't need the relay): finished keys
    /// are disabled while the relay can't be reached.
    async fn serve(&mut self, wait: Duration) -> End {
        let deadline = Instant::now() + wait;
        loop {
            self.mode3_turn().await;
            self.auto_pay_tick().await;
            // Re-verification deadlines hold without the relay too: a
            // session that ran out ends now, not at the next connection.
            self.tick_reverify();
            if self.keys_due(false) {
                match self.service_keys(None).await {
                    Err(End::Stop) => return End::Stop,
                    _ => self.publish_changes(&[]),
                }
            }
            // Wake for the next key housekeeping too, and to look at keys
            // waiting to be deleted.
            let mut wake = deadline
                .min(self.keys_next)
                .min(Instant::now() + KEYS_LOOK_EVERY);
            if let Some(at) = self.req.next_disable_retry(self.keys_ran_at) {
                wake = wake.min(at);
            }
            if let Some(at) = self.actions_due {
                wake = wake.min(at);
            }
            // The Mode 3 orchestrator's requests wait for this thread.
            if self.mode3.is_some() {
                wake = wake.min(Instant::now() + MODE3_LOOK_EVERY);
            }
            // And for the next re-verification deadline (not sooner than
            // a moment from now). The engine drops an ended session before
            // its step is stored, so a store failure is not retried here;
            // the nonce marker flags such a pair at the next start.
            if let Some(due) = self.req.reverify_due_in() {
                wake = wake.min(Instant::now() + due.max(REVERIFY_TICK_MIN));
            }
            match tokio::time::timeout_at(wake, self.rx.recv()).await {
                Err(_) if Instant::now() < deadline => self.actions_if_due(),
                Ok(None | Some(Cmd::Stop)) => return End::Stop,
                // Time's up, or pairing started or ended: look again now.
                Err(_) | Ok(Some(Cmd::Wake)) => {
                    self.tick_reverify();
                    return End::Again;
                }
                // Minting needs the provider, not the relay.
                Ok(Some(Cmd::Send(req, call)))
                    if (requester::a_pays_mode(req.mode) || self.free_send(&req))
                        && req.attachments.is_empty() =>
                {
                    self.send_minting(&req, call).await;
                }
                Ok(Some(Cmd::Resubmit(id, call))) if self.is_mode2(&id) && !self.has_files(&id) => {
                    self.resubmit_minting(&id, call).await;
                }
                Ok(Some(Cmd::SendAgainYouPay(id, caps, call))) => {
                    self.send_again_minting(&id, caps, call).await;
                }
                // Off the connection, which is closed here already.
                Ok(Some(Cmd::RelayErase(confirmed, plan_id, call))) => {
                    self.erase_call(confirmed, &plan_id, call).await;
                }
                // Over its own connections, to the rotation's relay.
                Ok(Some(Cmd::RotationStart(confirmed, devices, call))) => {
                    self.rotation_call(Some((confirmed, devices)), call).await;
                    return End::Again;
                }
                Ok(Some(Cmd::RotationResume(call))) => {
                    self.rotation_call(None, call).await;
                    return End::Again;
                }
                Ok(Some(c)) => self.handle(c),
            }
        }
    }

    /// Run the waiting commands while connected over `client`: most
    /// only touch the store; sends with files upload over it, and Mode 2
    /// keys are minted first. `Err` ends the session.
    async fn commands(&mut self, mut client: Client) -> Result<Client, End> {
        while let Ok(cmd) = self.rx.try_recv() {
            match cmd {
                Cmd::Stop => {
                    let _ = timeout(NET_TIMEOUT, self.req.flush(&mut client)).await;
                    let _ = timeout(NET_TIMEOUT, client.close()).await;
                    return Err(End::Stop);
                }
                // A Mode 2 key is minted first (no relay needed), the
                // connection kept alive meanwhile.
                Cmd::Send(req, call)
                    if (requester::a_pays_mode(req.mode) || self.free_send(&req))
                        && req.attachments.is_empty() =>
                {
                    let work = self.send_minting(&req, call);
                    if let ((), Some(e)) =
                        requester::keep_alive(&mut client, requester::KEEP_ALIVE_EVERY, work).await
                    {
                        return Err(lost_client(&e));
                    }
                    self.between_commands(&mut client).await?;
                }
                // The relay connection is kept alive meanwhile: the old
                // attempt's keys and the new mint can take longer than the
                // relay lets a silent connection be.
                Cmd::SendAgainYouPay(id, caps, call) => {
                    let work = self.send_again_minting(&id, caps, call);
                    if let ((), Some(e)) =
                        requester::keep_alive(&mut client, requester::KEEP_ALIVE_EVERY, work).await
                    {
                        return Err(lost_client(&e));
                    }
                    self.between_commands(&mut client).await?;
                }
                Cmd::Resubmit(id, call) if self.is_mode2(&id) && !self.has_files(&id) => {
                    let work = self.resubmit_minting(&id, call);
                    if let ((), Some(e)) =
                        requester::keep_alive(&mut client, requester::KEEP_ALIVE_EVERY, work).await
                    {
                        return Err(lost_client(&e));
                    }
                    self.between_commands(&mut client).await?;
                }
                // Files go up over this connection first.
                Cmd::Send(req, call) if !req.attachments.is_empty() => {
                    client = match Box::pin(self.send_with_files(client, &req, call)).await {
                        Ok(c) => c,
                        Err(end) => return Err(end),
                    };
                    self.between_commands(&mut client).await?;
                }
                // Its files go up again first.
                Cmd::Resubmit(id, call) if self.has_files(&id) => {
                    client = match Box::pin(self.resubmit_with_files(client, &id, call)).await {
                        Ok(c) => c,
                        Err(end) => return Err(end),
                    };
                    self.between_commands(&mut client).await?;
                }
                // The relay keeps one connection per device: ours is closed
                // first, and the worker connects again after.
                Cmd::RelayErase(confirmed, plan_id, call) => {
                    let _ = timeout(NET_TIMEOUT, client.close()).await;
                    self.erase_call(confirmed, &plan_id, call).await;
                    return Err(End::Again);
                }
                // The same: this device's connection is closed first (the
                // relay keeps one per device ID), the rotation uses its
                // own, and the worker connects again after, as whichever
                // device ID it has by then.
                Cmd::RotationStart(confirmed, devices, call) => {
                    // What is refused before anything is dialled leaves the
                    // connection alone.
                    if !confirmed {
                        if call.claim() {
                            call.answer(Err(coded("not_confirmed")));
                        }
                        continue;
                    }
                    let _ = timeout(NET_TIMEOUT, client.close()).await;
                    self.rotation_call(Some((confirmed, devices)), call).await;
                    return Err(End::Again);
                }
                Cmd::RotationResume(call) => {
                    if matches!(self.req.rotation_status(), Ok(None)) {
                        if call.claim() {
                            call.answer(Err(coded("no_rotation")));
                        }
                        continue;
                    }
                    let _ = timeout(NET_TIMEOUT, client.close()).await;
                    self.rotation_call(None, call).await;
                    return Err(End::Again);
                }
                cmd => self.handle(cmd),
            }
        }
        Ok(client)
    }

    /// After a transfer, take what its key watch saw ([`settle::KeyWatch`]):
    /// the tasks its deliveries changed, to publish. Key housekeeping is
    /// due at once when one may have ended, or when a round's disables were
    /// cut off by the transfer's end (the watch then runs a round at once,
    /// in the next transfer or [`Self::between_commands`]). Called whether
    /// the transfer finished or was dropped at its time limit.
    fn after_transfer(&mut self) -> Vec<String> {
        let changed = self.watch.take_changed();
        if !changed.is_empty() || self.watch.cut() {
            self.keys_now = true;
        }
        changed
    }

    /// Between queued commands that used the network (a mint, a transfer),
    /// so a queue of them doesn't hold off a finished key's disable, with
    /// files or without:
    ///
    /// - B asked for or released a key (read by a transfer's round, say):
    ///   key housekeeping now ([`Self::service_keys`], disables first);
    /// - else, when the key watch is due (every 10 s, or at once after a
    ///   round a transfer's end cut off): a round, deliveries for a second
    ///   and then only the disables of finished keys, the connection kept
    ///   alive. The rest of the housekeeping waits for the session's loop.
    async fn between_commands(&mut self, client: &mut Client) -> Result<(), End> {
        if self.shared.gate.paused() {
            return Ok(());
        }
        if self.req.take_keys_wanted() {
            return self.service_keys(Some(client)).await;
        }
        if !self.watch.due_now() || !self.req.can_mint() {
            return Ok(());
        }
        let flag = Minting::start(&self.shared);
        let r = self.watch.round_over(&mut self.req, client).await;
        drop(flag);
        let changed = self.after_transfer();
        self.publish_changes(&changed);
        match r {
            Ok(()) => Ok(()),
            // The connection was lost or stopped answering.
            Err(RequesterError::Relay(e)) => Err(lost_client(&e)),
            // The store: tried again by `service_keys`.
            Err(e) => {
                batonly_core::elog!("batonly: model keys: {e}");
                Ok(())
            }
        }
    }

    async fn session(&mut self, mut client: Client) -> End {
        if let Err(end) = self.tidy_allowlist(&mut client).await {
            return end;
        }
        let _ = self.req.reconcile();
        let start = Instant::now();
        let (mut alive_at, mut reconcile_at, mut look_at) = (start, start, start);
        // Before any settling (which can take minutes): finished keys are
        // disabled first.
        if self.keys_due(false)
            && let Err(end) = self.service_keys(Some(&mut client)).await
        {
            return end;
        }
        loop {
            self.mode3_turn().await;
            self.auto_pay_tick().await;
            // Commands first.
            client = match Box::pin(self.commands(client)).await {
                Ok(c) => c,
                Err(end) => return end,
            };
            // Not while a pairing session waits for this connection.
            if (!self.to_settle.is_empty() || !self.settle_later.is_empty())
                && !self.shared.gate.paused()
            {
                client = match Box::pin(self.settle_pending(client)).await {
                    Ok(c) => c,
                    Err(end) => return end,
                };
            }
            if self.shared.gate.paused() {
                // The app's own pairing session wants this connection.
                let _ = timeout(NET_TIMEOUT, self.req.flush(&mut client)).await;
                let _ = timeout(NET_TIMEOUT, client.close()).await;
                return End::Again;
            }
            // Push the outbox, then take deliveries until idle, a task
            // changed, a command is waiting or the pass has run for
            // PASS_BUDGET. The requester commits each delivery before the
            // ack. The timeout allows the budget plus one network step, so a
            // long but healthy stream of deliveries isn't taken for a dead
            // connection.
            let changed: RefCell<Vec<String>> = RefCell::new(Vec::new());
            let rx = &self.rx;
            let pass = Instant::now();
            let r = timeout(
                PASS_BUDGET + NET_TIMEOUT,
                self.req.sync(
                    &mut client,
                    POLL,
                    |_| {
                        !changed.borrow().is_empty()
                            || !rx.is_empty()
                            || pass.elapsed() >= PASS_BUDGET
                    },
                    |t| changed.borrow_mut().push(t.local_id.clone()),
                ),
            )
            .await;
            let changed = changed.into_inner();
            self.publish_changes(&changed);
            self.publish_reverify();
            self.publish_clock();
            self.publish_invites();
            self.actions_if_due();
            match r {
                Err(_) => {
                    return End::Lost {
                        why: "the relay stopped answering".into(),
                        replaced: false,
                    };
                }
                Ok(Err(e)) => return lost(&e),
                Ok(Ok(())) => {}
            }
            if !changed.is_empty() || look_at.elapsed() >= LOOK_EVERY {
                look_at = Instant::now();
                self.check_agents();
                if self.pairing() {
                    // Let `batonly pair` have this device's connection.
                    let _ = timeout(NET_TIMEOUT, client.close()).await;
                    return End::Again;
                }
            }
            if reconcile_at.elapsed() >= RECONCILE_EVERY {
                reconcile_at = Instant::now();
                self.reconcile_and_erase();
            }
            // A task that changed (it may have ended), B's key requests
            // and releases (deliveries that change no task), a key waiting
            // for its spend to be booked (#159): soon, not on the clock.
            if self.keys_due(!changed.is_empty())
                && let Err(end) = self.service_keys(Some(&mut client)).await
            {
                return end;
            }
            if alive_at.elapsed() >= ALIVE_EVERY {
                alive_at = Instant::now();
                match timeout(NET_TIMEOUT, client.peers_list()).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => return lost_client(&e),
                    Err(_) => {
                        return End::Lost {
                            why: "the relay stopped answering".into(),
                            replaced: false,
                        };
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)] // one dispatch over commands
    fn handle(&mut self, cmd: Cmd) {
        // A resubmission also changes the ended task it resubmits.
        let mut also: Vec<String> = match &cmd {
            Cmd::Resubmit(id, _) => vec![id.clone()],
            _ => Vec::new(),
        };
        match cmd {
            Cmd::Agents(c) => c.run(|| Ok(self.agents())),
            Cmd::Send(req, c) => c.run(|| self.send(&req)),
            // Minting runs in `send_again_minting`; never reaches here.
            Cmd::SendAgainYouPay(_, _, c) => c.run(|| {
                Err(BackendError::Other(
                    "Sending again at your cost needs the model key provider.".into(),
                ))
            }),
            Cmd::SetAutoPay(provider, spend, daily, c) => c.run(|| {
                let amount = |s: Option<String>| {
                    s.map(|s| s.parse::<batonly_core::types::Usd>())
                        .transpose()
                        .map_err(|_| BackendError::Other("That isn't an amount.".into()))
                };
                let (spend, daily) = (amount(spend)?, amount(daily)?);
                self.req
                    .set_auto_pay(provider, spend.as_ref(), daily.as_ref())
                    .map_err(invalid)
            }),
            Cmd::Answer(id, text, c) => {
                c.run(|| self.req.answer_task(&id, &text).map_err(invalid));
            }
            Cmd::Cancel(id, c) => c.run(|| {
                if self.req.store().task(&id).ok().flatten().is_none() {
                    return Err(BackendError::UnknownTask(id));
                }
                self.req.cancel_task(&id).map_err(invalid)
            }),
            Cmd::Resubmit(id, c) => c.run(|| {
                if self.req.store().task(&id).ok().flatten().is_none() {
                    return Err(BackendError::UnknownTask(id));
                }
                if self.has_files(&id) {
                    return Err(BackendError::Other(
                        "A task with files can be resubmitted only while the app is connected to the relay. Try again when it's back online."
                            .into(),
                    ));
                }
                self.req
                    .resubmit_task(&id, Vec::new())
                    .map(|r| r.task)
                    .map_err(invalid)
            }),
            Cmd::Unpair(id, c) => c.run(|| {
                let r = self.req.unpair(&device(&id)?).map(|_| ()).map_err(invalid);
                // Only a change that was made ends the attempts (R1).
                if r.is_ok() {
                    self.mode3_withdraw(&id);
                }
                r
            }),
            Cmd::InviteJoin(link, c) => {
                let link = zeroize::Zeroizing::new(link);
                c.run(|| self.req.invite_join(&link).map_err(invalid));
                // An attempt to push: the connection loop wakes for it, and
                // the window reads the attempts again.
                if let Some(sink) = self.shared.sink() {
                    sink.peers_changed();
                }
            }
            Cmd::InviteJoins(c) => c.run(|| self.req.invite_joins().map_err(invalid)),
            Cmd::InviteDismiss(id, c) => c.run(|| {
                self.req.invite_dismiss(&device(&id)?).map_err(invalid)
            }),
            Cmd::RemoveOwner(id, c) => {
                c.run(|| {
                    self.req.remove_owner(&device(&id)?).map_err(invalid)?;
                    self.mode3_withdraw(&id);
                    self.erase_removed()
                });
                if let Some(sink) = self.shared.sink() {
                    sink.peers_changed();
                }
            }
            Cmd::FinishRemoving(c) => c.run(|| self.erase_removed()),
            Cmd::Removals(c) => c.run(|| self.req.removals().map_err(invalid)),
            Cmd::MarkOwnDevice(confirmed, c) => c.run(|| self.mark_own_device(&confirmed)),
            Cmd::UnmarkOwnDevice(id, c) => c.run(|| self.unmark_own_device(&id)),
            Cmd::ConfirmPeer(id, c) => self.reverify_call(c, |w| {
                w.req.confirm_peer(&device(&id)?).map_err(invalid)
            }),
            Cmd::ReverifyStart(id, c) => self.reverify_call(c, |w| {
                w.req.reverify_start(&device(&id)?).map_err(invalid)
            }),
            Cmd::ReverifyRespond(id, session, accept, c) => self.reverify_call(c, |w| {
                w.req
                    .reverify_respond(&device(&id)?, &session, accept)
                    .map(|_| ())
                    .map_err(invalid)
            }),
            Cmd::ReverifyDecide(id, session, matched, c) => self.reverify_call(c, |w| {
                w.req
                    .reverify_decide(&device(&id)?, &session, matched)
                    .map(|_| ())
                    .map_err(invalid)
            }),
            // Checked and carried out in one step, here on the worker: the
            // only thread that changes re-verifications.
            Cmd::ReverifyCancel(id, session, c) => self.reverify_call(c, |w| {
                w.req
                    .reverify_cancel_session(&device(&id)?, &session)
                    .map_err(refused)
            }),
            Cmd::ReverifyDismiss(id, session, c) => self.reverify_call(c, |w| {
                w.req
                    .reverify_dismiss_session(&device(&id)?, &session)
                    .map_err(refused)
            }),
            Cmd::DismissPeer(id, c) => {
                c.run(|| self.req.dismiss_unpaired(&device(&id)?).map_err(invalid));
            }
            Cmd::SetKeyLimits(ceiling, c) => {
                let r = self.req.set_key_ceiling(&ceiling).map_err(invalid);
                if let Ok(report) = &r {
                    // Lowered caps reach the window; released keys are
                    // disabled by the next housekeeping pass, due at once.
                    also.extend(report.tasks.iter().cloned());
                }
                c.run(|| r.map(|report| (ceiling, report.tasks_stopping)));
            }
            Cmd::PreviewKeyLimits(ceiling, c) => c.run(|| {
                self.req
                    .preview_key_ceiling(&ceiling)
                    .map(|report| (ceiling, report.tasks_stopping))
                    .map_err(invalid)
            }),
            Cmd::DismissGrant(id, shown_ms, c) => {
                c.run(|| {
                    let peer = device(&id)?;
                    match shown_ms {
                        // What A was shown: a notice that changed since
                        // stays (the rule of a send's `notices_shown_ms`).
                        Some(shown) => self.req.dismiss_grant_notice_shown(&peer, shown),
                        None => self.req.dismiss_grant_notice(&peer),
                    }
                    .map_err(invalid)
                });
                if let Some(sink) = self.shared.sink() {
                    sink.status_changed();
                }
            }
            Cmd::RelayErasePreview(c) => {
                c.run(|| {
                    self.req
                        .relay_erase_preview(Some(&pairing::default_relay()))
                        .map_err(invalid)
                });
            }
            // Served by `serve` and `commands`, off the connection.
            Cmd::RelayErase(_, _, c) => c.run(|| {
                Err(BackendError::Other(
                    "Erasing relay data is not possible right now. Try again.".into(),
                ))
            }),
            Cmd::DismissAgentNotice(id, agent, code, c) => {
                c.run(|| {
                    self.req
                        .dismiss_agent_notice(&device(&id)?, &agent, &code)
                        .map_err(invalid)
                });
            }
            Cmd::RotationStatus(c) => c.run(|| self.req.rotation_status().map_err(invalid)),
            Cmd::RotationPlan(c) => c.run(|| Ok(self.rotation_plan())),
            Cmd::OldKeyNotices(c) => c.run(|| {
                requester::old_key_notices_all(self.req.store()).map_err(other)
            }),
            // Served by `serve` and `commands`, off the connection.
            Cmd::RotationStart(_, _, c) => c.run(|| {
                Err(BackendError::Other(
                    "Changing this computer's key is not possible right now. Try again.".into(),
                ))
            }),
            Cmd::RotationResume(c) => c.run(|| {
                Err(BackendError::Other(
                    "Changing this computer's key is not possible right now. Try again.".into(),
                ))
            }),
            Cmd::RotationExclude(confirmed, id, c) => {
                c.run(|| self.rotation_exclude(confirmed, &id));
            }
            Cmd::RotationDiscard(c) => c.run(|| self.rotation_discard()),
            Cmd::DismissOldKeyNotice(id, c) => c.run(|| {
                self.req
                    .dismiss_old_key_notice(&device(&id)?)
                    .map_err(invalid)
            }),
            Cmd::Wake | Cmd::Stop => {}
        }
        self.publish_changes(&also);
        // Unpairing or confirming changes the devices and their agents.
        self.check_agents();
        self.publish_reverify();
    }

    /// Start (`Some(confirmed)`) or carry on (`None`) this computer's key
    /// rotation and answer the call. The connections are the rotation's
    /// own, to its stored relay: no relay comes from the caller.
    async fn rotation_call(
        &mut self,
        start: Option<(bool, Vec<String>)>,
        call: Call<requester::OwnRotationView>,
    ) {
        if !call.claim() {
            return;
        }
        let open: Vec<String> = self
            .req
            .store()
            .open_tasks()
            .map(|t| t.into_iter().map(|t| t.local_id).collect())
            .unwrap_or_default();
        let r = match start {
            Some((confirmed, devices)) => self.rotation_start(confirmed, &devices).await,
            None => self.rotation_resume().await,
        };
        call.answer(r);
        self.publish_changes(&open);
        self.check_agents();
        if let Some(sink) = self.shared.sink() {
            sink.peers_changed();
        }
    }

    async fn rotation_start(
        &mut self,
        confirmed: bool,
        devices: &[String],
    ) -> BackendResult<requester::OwnRotationView> {
        if !confirmed {
            return Err(coded("not_confirmed"));
        }
        let current = self.req.rotation_status().map_err(invalid)?;
        // One under way is carried on with `rotation_resume`, never started
        // over by a second press; a finished one (kept for its peers'
        // progress) is replaced.
        if current
            .as_ref()
            .is_some_and(|v| v.step != requester::OwnRotationStep::Done)
        {
            return Err(coded("rotation_under_way"));
        }
        // The paired devices' relay (the library refuses a rotation that
        // would span two).
        let relay = self.req.any_relay().ok_or_else(|| coded("relay_unknown"))?;
        let before = self.req.rotation_status().map_err(invalid)?;
        let c = self.rotation_connect(&relay).await?;
        let started = self.req.rotate_own_key(&c, &relay);
        let _ = timeout(NET_TIMEOUT, c.close()).await;
        let view = started.map_err(invalid)?;
        // The rotation goes to the devices the user was shown, no others:
        // a device paired while the question was open (it reads now, and
        // is in the rotation with nothing sent yet) throws the rotation
        // away; the next press builds a fresh list. A device whose pairing
        // record can't be read is in the rotation but never in the list
        // (nothing can show it), and holds the rotation until the user
        // unpairs it or stops waiting for it, so it is not "a device paired
        // meanwhile": only devices that read now count.
        let loaded = self.req.loaded_peers();
        let unseen = view.peers.iter().any(|p| {
            !devices.contains(&p.device_id)
                && (loaded.iter().any(|(id, _)| *id == p.device_id) || self.reads_now(&p.device_id))
        });
        // The one the library gave back is the rotation the app already had
        // (its new device ID is the earlier one's): it was confirmed before.
        let continued = before
            .as_ref()
            .is_some_and(|b| b.new_device_id == view.new_device_id);
        if plan_refused(unseen, continued) {
            // Nothing was sent. Take the new rotation back where it can be;
            // where it can't (the key store would not say), it stays,
            // visible and unsent, and the user decides in Settings.
            let _ = self.req.rotation_discard();
            return Err(coded("plan_changed"));
        }
        self.rotation_carry_on(&relay).await
    }

    async fn rotation_resume(&mut self) -> BackendResult<requester::OwnRotationView> {
        let current = self
            .req
            .rotation_status()
            .map_err(invalid)?
            .ok_or_else(|| coded("no_rotation"))?;
        let relay = resume_relay(&current.relay, self.req.any_relay())
            .ok_or_else(|| coded("relay_unknown"))?;
        self.rotation_carry_on(&relay).await
    }

    async fn rotation_connect(&mut self, relay: &str) -> BackendResult<Client> {
        match timeout(ROTATION_CONNECT_WAIT, self.req.connect(relay)).await {
            Ok(Ok(c)) => Ok(c),
            _ => Err(coded("relay_unreachable")),
        }
    }

    /// One `rotation_resume` over a fresh connection to `relay`; after the
    /// switch (`reconnect`), a second one as the new device ID, which sends
    /// the checks of which devices took the new key. A failure of that
    /// second part leaves the view as the store has it: the switch is made.
    async fn rotation_carry_on(
        &mut self,
        relay: &str,
    ) -> BackendResult<requester::OwnRotationView> {
        // `timeout` drops the library's future where it waits. That is safe
        // because `rotation_resume` writes its state in single steps (one
        // transaction each, the rotation's row and its peers' rows
        // together) and keeps nothing but that state between steps: a
        // future dropped at any await is a kill at that point, which the
        // library's own tests resume from at every step (`a_kill_at_any_step_
        // resumes_to_the_same_end`), and the next call carries on. A test
        // here drops it at several points on a real relay.
        let mut c = self.rotation_connect(relay).await?;
        let first = timeout(
            ROTATION_RESUME_WAIT,
            Box::pin(self.req.rotation_resume(&mut c)),
        )
        .await;
        let _ = timeout(NET_TIMEOUT, c.close()).await;
        let v = match first {
            Ok(r) => r.map_err(invalid)?,
            Err(_) => return Err(coded("rotation_timeout")),
        };
        if !v.reconnect {
            return Ok(v);
        }
        let after = async {
            let mut c = self.rotation_connect(relay).await?;
            let r = timeout(
                ROTATION_RESUME_WAIT,
                Box::pin(self.req.rotation_resume(&mut c)),
            )
            .await;
            let _ = timeout(NET_TIMEOUT, c.close()).await;
            match r {
                Ok(r) => r.map_err(invalid),
                Err(_) => Err(coded("rotation_timeout")),
            }
        }
        .await;
        match after {
            Ok(v) => Ok(v),
            // The switch is made, but the check of which devices took the new
            // key did not finish: `reconnect` stays true, so the page says
            // so and offers Try again.
            Err(_) => Ok(self.req.rotation_status().ok().flatten().map_or(v, |s| {
                requester::OwnRotationView {
                    reconnect: true,
                    ..s
                }
            })),
        }
    }

    /// The devices a key change would go to: the files that read now and
    /// the devices this app has loaded whose file does not read any more
    /// (the library still counts those as paired), and how many files read
    /// as no device at all.
    fn rotation_plan(&self) -> crate::backend::RotationPlan {
        use crate::backend::{RotationDevice, RotationPlan};
        let mut devices: Vec<RotationDevice> = self
            .dir
            .load_peers()
            .0
            .iter()
            .map(|p| RotationDevice {
                device_id: p.record.device_id.as_str().to_owned(),
                name: p
                    .record
                    .name
                    .as_deref()
                    .and_then(crate::cards::clean_device_name),
                readable: true,
            })
            .collect();
        // What the one-try listing above missed is read again, one device
        // at a time, with the retry (a momentary lock on Windows is not
        // "can't be read"): a device this app has loaded, listed either way.
        for (id, name) in self.req.loaded_peers() {
            if !devices.iter().any(|d| d.device_id == id) {
                let readable = self.reads_now(&id);
                devices.push(RotationDevice {
                    device_id: id,
                    name: name.as_deref().and_then(crate::cards::clean_device_name),
                    readable,
                });
            }
        }
        devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        let files = std::fs::read_dir(self.dir.root().join("peers")).map_or(0, |d| {
            d.filter_map(Result::ok)
                .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
                .filter(|e| {
                    let stem = e
                        .path()
                        .file_stem()
                        .map(|s| s.to_string_lossy().into_owned());
                    stem.is_some_and(|s| !devices.iter().any(|d| d.device_id == s))
                })
                .count()
        });
        RotationPlan {
            devices,
            unreadable_files: files,
        }
    }

    /// Whether the pairing file of `id` reads now (the read retries: a
    /// momentary lock on Windows is not "can't be read").
    fn reads_now(&self, id: &str) -> bool {
        id.parse::<DeviceId>()
            .is_ok_and(|d| matches!(self.dir.load_peer(&d), Ok(Some(s)) if s.record.device_id == d))
    }

    /// Stop waiting for `id`: only for a device the rotation waits for,
    /// and only when the user confirmed.
    fn rotation_exclude(
        &mut self,
        confirmed: bool,
        id: &str,
    ) -> BackendResult<requester::OwnRotationView> {
        if !confirmed {
            return Err(coded("not_confirmed"));
        }
        let view = self
            .req
            .rotation_status()
            .map_err(invalid)?
            .ok_or_else(|| coded("no_rotation"))?;
        let peer = view
            .peers
            .iter()
            .find(|p| p.device_id == id)
            .ok_or_else(|| coded("not_a_rotation_peer"))?;
        if peer.stop_waiting.is_none() {
            return Err(coded("not_waiting"));
        }
        self.req
            .rotation_exclude_peer(&device(id)?)
            .map_err(invalid)
    }

    /// Throw the rotation away, only while nothing was sent.
    fn rotation_discard(&mut self) -> BackendResult<()> {
        let view = self
            .req
            .rotation_status()
            .map_err(invalid)?
            .ok_or_else(|| coded("no_rotation"))?;
        if !view.discardable {
            return Err(coded("not_discardable"));
        }
        self.req.rotation_discard().map_err(invalid)
    }

    /// Erase the relay data (#561) and answer the call. The connection is
    /// not held by the worker meanwhile.
    async fn erase_call(
        &mut self,
        confirmed: bool,
        plan_id: &str,
        call: Call<requester::RelayEraseResult>,
    ) {
        if !call.claim() {
            return;
        }
        let open: Vec<String> = self
            .req
            .store()
            .open_tasks()
            .map(|t| t.into_iter().map(|t| t.local_id).collect())
            .unwrap_or_default();
        // Confirmed for the preview the user SAW (the UI passes its plan
        // ID); a later preview request changes nothing here. With no plan
        // ID it can only be `preview_changed`.
        let default = pairing::default_relay();
        let opts = requester::EraseOptions {
            plan_id: Some(plan_id),
            relay: Some(&default),
        };
        let r = self
            .req
            .relay_erase(confirmed, &opts)
            .await
            .map_err(erase_error);
        call.answer(r);
        self.publish_changes(&open);
        self.check_agents();
        if let Some(sink) = self.shared.sink() {
            sink.peers_changed();
        }
    }

    /// End the re-verifications whose deadline has passed, and tell the
    /// UI.
    fn tick_reverify(&mut self) {
        if let Err(e) = self.req.reverify_tick() {
            batonly_core::elog!("batonly: re-verification: {e}");
        }
        self.publish_reverify();
    }

    /// Run a re-verification call and publish what it changed before
    /// answering it: the UI may read [`AppBackend::reverifications`] as
    /// soon as it has the answer, and must find the call's outcome there
    /// (a session just started, an answer just given).
    fn reverify_call<T>(&mut self, call: Call<T>, f: impl FnOnce(&mut Self) -> BackendResult<T>) {
        if call.claim() {
            let r = f(self);
            self.publish_reverify();
            call.answer(r);
        }
    }

    /// The sync's minute clock: tasks reconciled, and a "Remove" left
    /// unfinished (a file in use) tried again (C53), the window told when
    /// it is done.
    fn reconcile_and_erase(&mut self) {
        let _ = self.req.reconcile();
        if self.req.removals().is_ok_and(|r| !r.is_empty())
            && let Ok(left) = self.erase_removed()
            && !left
            && let Some(sink) = self.shared.sink()
        {
            sink.peers_changed();
        }
    }

    /// Erase the cards of each owner being removed (C53): its tasks, with
    /// their saved results and downloads. Whether some is left (a file in
    /// use); the tasks erased leave the window's list.
    fn erase_removed(&mut self) -> BackendResult<bool> {
        let base = self.results_base.clone();
        let mut gone = Vec::new();
        let left = self
            .req
            .erase_tasks(|t| {
                results::remove_task_folders(t, base.as_deref())?;
                gone.push(t.local_id.clone());
                Ok(())
            })
            .map_err(invalid)?;
        for id in gone {
            self.last.remove(&id);
        }
        Ok(left)
    }

    /// Tell the window when an invite attempt changed (pushed, answered,
    /// used up, run out): `peers_changed`, and it reads them again (C53).
    fn publish_invites(&mut self) {
        let Ok(now) = self.req.invite_joins() else {
            return;
        };
        if now != self.invites_seen {
            self.invites_seen = now;
            if let Some(sink) = self.shared.sink() {
                sink.peers_changed();
            }
        }
    }

    /// Tell the window when the requester finds this device's clock off,
    /// or no longer.
    fn publish_clock(&self) {
        let now = self.req.clock_off();
        if self.shared.clock_off.swap(now, Ordering::AcqRel) != now
            && let Some(sink) = self.shared.sink()
        {
            sink.status_changed();
        }
    }

    /// Tell the UI when a re-verification changed (a prompt arrived, the
    /// words can be shown, it ended), and the devices when a record did.
    fn publish_reverify(&mut self) {
        let rev = self.req.reverify_revision();
        if rev == self.reverify_seen {
            return;
        }
        self.reverify_seen = rev;
        let views = self.req.reverify_views();
        lock(&self.shared.reverify).clone_from(&views);
        if let Some(sink) = self.shared.sink() {
            sink.reverify_changed(&views);
            sink.peers_changed();
        }
    }

    /// Load the Mode 2 key provider from the key store, if a key is there
    /// and not loaded yet. A key that can't be used is reported as a
    /// warning.
    fn load_keys(&mut self) {
        // Loaded again when the key changes (a new management key).
        let stamp = self.key_store.revision();
        if stamp.is_none() {
            // Gone: no more minting with the key it had.
            *lock(&self.shared.key_problem) = None;
            self.req.clear_credential_provider();
            self.keys_stamp = None;
        }
        if stamp.is_none() || (self.req.can_mint() && stamp == self.keys_stamp) {
            return;
        }
        self.keys_stamp = stamp;
        let provider = match self.key_store.get() {
            Ok(Some(key)) => {
                crate::credentials::OpenRouterProvider::new(&self.keys.api_base, key.to_secret())
            }
            // Gone since the revision was taken: like no key.
            Ok(None) => {
                self.req.clear_credential_provider();
                *lock(&self.shared.key_problem) = None;
                self.keys_stamp = None;
                return;
            }
            Err(problem) => Err(problem.for_file(&self.keys.file)),
        };
        match provider {
            Ok(p) => {
                self.req.set_credential_provider(Arc::new(p));
                *lock(&self.shared.key_problem) = None;
            }
            Err(e) => {
                // Not the old key either: what the file says now counts.
                self.req.clear_credential_provider();
                *lock(&self.shared.key_problem) = Some(format!(
                    "Mode 2 keys can't be minted: {e} ({})",
                    self.keys.file.display()
                ));
            }
        }
    }

    /// Answer B's key requests, delete released keys, sweep stale ones.
    ///
    /// Not cut short here: a renewal stopped mid-mint would use up one of
    /// the task's renewals. The pass bounds itself instead
    /// ([`crate::requester::KEY_PASS_BUDGET`]): it stops at the first
    /// call that finds the provider unreachable, and after one did, only
    /// disables finished keys for a while. Not while a pairing session
    /// waits for this connection. The only place the app does key
    /// housekeeping (not in its sync passes): after a task changed, every
    /// [`CREDENTIALS_EVERY`], and every few seconds while a disabled key
    /// waits to be deleted.
    ///
    /// A slow provider can still make a pass take a while (a disable is
    /// given the provider's own full timeout, up to
    /// [`crate::requester::KEY_PASS_LIMIT`]): `client` is kept alive
    /// meanwhile, so the relay doesn't close it as idle.
    ///
    /// Without `client` (not connected: OpenRouter doesn't need the relay)
    /// nothing is kept alive, and a key minted for B goes out once
    /// connected.
    async fn service_keys(&mut self, mut client: Option<&mut Client>) -> Result<(), End> {
        // A management key save is under way (#417): nothing is minted
        // meanwhile, not even a renewal, since the pass would read the key
        // file before the save stores the new key. Looked at again soon;
        // the save wakes nothing, so `keys_next` brings the pass back.
        // Nothing is taken from the flags below before this: a pass that
        // stands back leaves them for the one that runs.
        let Some(_pass) = KeyPass::start(&self.shared) else {
            self.keys_now = false;
            // As a pass that ran: a disable retry due before now is not
            // due again, so `keys_due` is not true for the whole save.
            self.keys_ran_at = Instant::now();
            self.keys_next = self.keys_ran_at + KEY_SAVE_RETRY;
            return Ok(());
        };
        // The management key was saved or removed: taken note of here,
        // where the key file is looked at, so it isn't lost when
        // housekeeping doesn't run.
        let key_changed = self
            .shared
            .keys_changed
            .swap(false, std::sync::atomic::Ordering::SeqCst);
        if client.is_some() && self.shared.gate.paused() {
            // No provider calls while pairing, but a changed key file is
            // read at once (nothing goes over the network for that).
            if key_changed {
                self.load_keys();
            }
            return Ok(());
        }
        self.keys_now = false;
        self.keys_ran_at = Instant::now();
        self.keys_next = self.keys_ran_at + CREDENTIALS_EVERY;
        self.load_keys();
        if !self.req.can_mint() {
            // No provider answers key requests: those for tasks A does not
            // hold are dropped (audit M2-08).
            if let Err(e) = self.req.drop_unheld_requests() {
                batonly_core::elog!("batonly: key requests: {e}");
            }
            // No management key: an ended task's provider figure can still
            // be final from what is noted (nothing to read).
            match self.req.note_provider_figures() {
                Ok(figures) if !figures.is_empty() => self.publish_changes(&figures),
                Ok(_) => {}
                Err(e) => batonly_core::elog!("batonly: model keys: provider figures: {e}"),
            }
            return Ok(());
        }
        // A ledger row written in the pass may change which tasks have
        // nothing left to resubmit with (`spend_used_up`).
        let ledger_writes = requester::ledger_writes();
        let flag = Minting::start(&self.shared);
        let shared = Arc::clone(&self.shared);
        let (done, ended) = {
            let work = self.req.service_credentials();
            tokio::pin!(work);
            let mut tick = tokio::time::interval(ALIVE_EVERY);
            tick.tick().await;
            let mut ended = None;
            let done = loop {
                tokio::select! {
                    r = &mut work => break r,
                    // Quitting: the pass is dropped. A key cut off
                    // mid-mint is found by the sweeper on the next start.
                    () = shared.quit.notified() => {
                        ended = Some(End::Stop);
                        break Ok(crate::requester::CredentialReport::default());
                    }
                    _ = tick.tick(), if ended.is_none() && client.is_some() => {
                        let Some(client) = client.as_deref_mut() else {
                            continue;
                        };
                        match timeout(NET_TIMEOUT, client.peers_list()).await {
                            Ok(Ok(_)) => {}
                            // The connection is gone; the pass goes on, and
                            // the session ends after it.
                            Ok(Err(e)) => ended = Some(lost_client(&e)),
                            Err(_) => ended = Some(stopped_answering()),
                        }
                    }
                }
            };
            (done, ended)
        };
        drop(flag);
        // Provider errors are logged by the requester.
        let figures = match done {
            // Views whose provider figure moved: an ended task's too.
            Ok(report) => report.figures,
            Err(e) => {
                batonly_core::elog!("batonly: model keys: {e}");
                Vec::new()
            }
        };
        // Requests for more budget held for a while: A is told.
        let holds = self.req.spend_holds();
        let changed = {
            let mut shown = lock(&self.shared.spend_holds);
            let changed = *shown != holds;
            *shown = holds;
            changed
        };
        if changed && let Some(sink) = self.shared.sink() {
            sink.status_changed();
        }
        self.publish_changes(&figures);
        if requester::ledger_writes() != ledger_writes {
            self.sweep_actions();
        }
        ended.map_or(Ok(()), Err)
    }

    /// Whether key housekeeping is due: a task changed (`changed`), one
    /// ended inside a settling, B asked for or released a key, a disabled
    /// key waits to be deleted, a key whose disable got no answer is due
    /// to be tried again, or [`CREDENTIALS_EVERY`] is up.
    fn keys_due(&mut self, changed: bool) -> bool {
        let wanted = self.req.take_keys_wanted();
        let now = Instant::now();
        // The management key was just saved or removed.
        let key_changed = self
            .shared
            .keys_changed
            .load(std::sync::atomic::Ordering::SeqCst);
        changed
            || wanted
            || key_changed
            || self.keys_now
            || now >= self.keys_next
            // A key whose disable got no answer is due to be tried again.
            || self
                .req
                .next_disable_retry(self.keys_ran_at)
                .is_some_and(|at| at <= now)
            || (self.req.can_mint() && self.req.keys_settling().unwrap_or(false))
    }

    /// No key provider for a task A pays for (Mode 2 or 3): what A should
    /// do, with a code of its own (ui-contract.md § 0.3; #762), since the
    /// user can fix it: `billing_key_missing` (no key file) or
    /// `billing_key_unusable` (a file that can't be used).
    fn no_keys(&self, mode: u8) -> BackendError {
        if let Some(problem) = lock(&self.shared.key_problem).clone() {
            return BackendError::Refused {
                code: BILLING_KEY_UNUSABLE,
                message: problem,
            };
        }
        BackendError::Refused {
            code: BILLING_KEY_MISSING,
            message: format!(
                "Mode {} needs your OpenRouter management key: save it in {} (readable only by you), then try again.",
                if mode == 3 { 3 } else { 2 },
                self.keys.file.display()
            ),
        }
    }

    /// Whether `req` is a send of one of B's free tasks: Mode 1 to an agent
    /// whose grant offers `starter` (and not Mode 1). It goes through
    /// [`Requester::send_free_task`], so that "use my key automatically",
    /// when the user turned it on, can pay when none is left.
    fn free_send(&self, req: &SendTaskRequest) -> bool {
        if req.mode != 1 {
            return false;
        }
        let Some((peer, agent)) = req.agent_key.split_once('/') else {
            return false;
        };
        let Ok(peer) = peer.parse::<DeviceId>() else {
            return false;
        };
        self.req.grant(&peer).ok().flatten().is_some_and(|g| {
            g.agent(agent).is_some_and(|a| {
                a.starter_policy().is_some()
                    && !a.modes.contains(&batonly_core::types::Mode::BHosts)
            })
        })
    }

    /// A Mode 2 send without files: mint its key, then queue it. Works
    /// without the relay.
    async fn send_minting(&mut self, req: &SendTaskRequest, call: Call<TaskView>) {
        if !call.claim() {
            return;
        }
        let (peer, task) = match self.prepare(req) {
            Ok(p) => p,
            Err(e) => {
                call.answer(Err(e));
                return;
            }
        };
        self.load_keys();
        // A free send mints nothing unless the user turned "use my key
        // automatically" on; it needs no key to go.
        let free = self.free_send(req);
        if !free && !self.req.can_mint() {
            call.answer(Err(self.no_keys(req.mode)));
            return;
        }
        let flag = Minting::start(&self.shared);
        let sending = async {
            if free {
                self.req.send_free_task(&peer, &task).await
            } else {
                self.req.send_task_minting(&peer, &task).await
            }
        };
        let r = match timeout(MINT_TIMEOUT, sending).await {
            Ok(r) => r.map_err(send_invalid),
            Err(_) => Err(BackendError::Other(
                "The model key provider didn't answer; nothing was sent.".into(),
            )),
        };
        drop(flag);
        call.answer(r);
        self.publish_changes(&[]);
    }

    /// "Send again, you pay": mint A's key and queue the free task again as
    /// a Mode 2 task, under the caps the user gave.
    async fn send_again_minting(
        &mut self,
        local_id: &str,
        caps: crate::model::Caps,
        call: Call<TaskView>,
    ) {
        if !call.claim() {
            return;
        }
        self.load_keys();
        if !self.req.can_mint() {
            call.answer(Err(self.no_keys(2)));
            return;
        }
        let flag = Minting::start(&self.shared);
        let r = self
            .req
            .send_again_you_pay(local_id, caps)
            .await
            .map_err(invalid);
        drop(flag);
        call.answer(r);
        self.publish_changes(&[local_id.to_owned()]);
    }

    /// The opted-in resend of free tasks B refused `starter_used_up`
    /// ([`Requester::auto_pay_due`]): nothing unless the user turned
    /// "use my key automatically" on and a key provider is set.
    async fn auto_pay_tick(&mut self) {
        let on = self
            .req
            .auto_pay(batonly_core::grant::Mode2Provider::OpenRouter)
            .is_ok_and(|s| s.is_some());
        if !on || self.shared.gate.paused() {
            return;
        }
        // A management key save is under way (#417): nothing is minted
        // meanwhile, so no key is minted with the old management key once
        // the save has checked the new one. Looked at again next tick.
        let Some(_pass) = KeyPass::start(&self.shared) else {
            return;
        };
        // A management key saved or removed since the last look is read in
        // now, before anything is minted. Not on every tick: this runs
        // about every 200 ms, and reading the key store costs OS calls.
        if self.shared.keys_changed.load(Ordering::SeqCst) {
            self.load_keys();
        }
        if !self.req.can_mint() {
            return;
        }
        let flag = Minting::start(&self.shared);
        let r = self.req.auto_pay_due().await;
        drop(flag);
        match r {
            Ok(sent) if !sent.is_empty() => {
                let ids: Vec<String> = sent.into_iter().map(|t| t.local_id).collect();
                self.publish_changes(&ids);
            }
            Ok(_) => {}
            Err(e) => batonly_core::elog!("batonly: paying instead of a free task: {e}"),
        }
    }

    /// A Mode 2 resubmission without files: a fresh key, then queue it.
    async fn resubmit_minting(&mut self, local_id: &str, call: Call<TaskView>) {
        if !call.claim() {
            return;
        }
        if let Err(e) = self.req.resubmit_check(local_id) {
            call.answer(Err(invalid(e)));
            return;
        }
        self.load_keys();
        if !self.req.can_mint() {
            call.answer(Err(self.no_keys(self.mode_of(local_id))));
            return;
        }
        // The old attempt's keys first, their spend booked (#159): the new
        // key's cap is what they left. Briefly ([`KEY_SETTLE_WAIT`]); if
        // they aren't done, the resubmission says to try again shortly.
        if let Err(e) = self.req.settle_keys(local_id, KEY_SETTLE_WAIT).await {
            batonly_core::elog!("batonly: model keys: {e}");
        }
        let flag = Minting::start(&self.shared);
        let r = match timeout(
            MINT_TIMEOUT,
            self.req.resubmit_task_minting(local_id, Vec::new()),
        )
        .await
        {
            Ok(r) => r.map(|r| r.task).map_err(invalid),
            Err(_) => Err(BackendError::Other(
                "The model key provider didn't answer; nothing was sent.".into(),
            )),
        };
        drop(flag);
        call.answer(r);
        self.publish_changes(&[local_id.to_owned()]);
    }

    /// Whether the task `local_id` is one A pays for: a new attempt of it
    /// needs a key (Mode 2, and Mode 3 on the same credential).
    fn is_mode2(&self, local_id: &str) -> bool {
        self.req
            .store()
            .task(local_id)
            .ok()
            .flatten()
            .is_some_and(|t| requester::a_pays_mode(t.mode))
    }

    /// The mode of the task `local_id` (2 when it can't be read).
    fn mode_of(&self, local_id: &str) -> u8 {
        self.req
            .store()
            .task(local_id)
            .ok()
            .flatten()
            .map_or(2, |t| t.mode)
    }

    /// Whether the task `local_id` has files (a resubmission uploads them again).
    fn has_files(&self, local_id: &str) -> bool {
        self.req
            .store()
            .task(local_id)
            .ok()
            .flatten()
            .is_some_and(|t| !t.attachments.is_empty())
    }

    /// Resubmit `local_id`, uploading its files again over `client`
    /// ([`settle::resubmit_with_uploads`]). Answers `call`; ends the session
    /// if the relay stops answering.
    async fn resubmit_with_files(
        &mut self,
        mut client: Client,
        local_id: &str,
        call: Call<TaskView>,
    ) -> Result<Client, End> {
        if !call.claim() {
            return Ok(client);
        }
        if self.shared.gate.paused() {
            call.answer(Err(BackendError::Other(
                "Pairing is running; resubmit when it's finished.".into(),
            )));
            return Ok(client);
        }
        // Before any upload: a Mode 2 attempt needs a key.
        self.load_keys();
        if self.is_mode2(local_id) && !self.req.can_mint() {
            call.answer(Err(self.no_keys(self.mode_of(local_id))));
            return Ok(client);
        }
        // As in `resubmit_minting`: the old attempt's keys first (#159),
        // the connection kept alive meanwhile.
        if self.is_mode2(local_id) {
            let settling = self.req.settle_keys(local_id, KEY_SETTLE_WAIT);
            let (r, lost) =
                requester::keep_alive(&mut client, requester::KEEP_ALIVE_EVERY, settling).await;
            if let Err(e) = r {
                batonly_core::elog!("batonly: model keys: {e}");
            }
            if let Some(e) = lost {
                call.answer(Err(BackendError::Other(
                    "Lost the relay connection; nothing was sent. Try again.".into(),
                )));
                return Err(lost_client(&e));
            }
        }
        let sending =
            settle::resubmit_with_uploads(&mut self.req, client, local_id, Some(&mut self.watch));
        let flag = Transferring::start(&self.shared);
        let sent = timeout(TRANSFER_TIMEOUT, Box::pin(sending)).await;
        drop(flag);
        let mut changed = self.after_transfer();
        let Ok((client, r)) = sent else {
            call.answer(Err(BackendError::Other(
                "Uploading the files took too long; nothing was sent.".into(),
            )));
            self.publish_changes(&changed);
            return Err(stopped_answering());
        };
        call.answer(r.map(|r| r.task).map_err(BackendError::Invalid));
        changed.push(local_id.to_owned());
        self.publish_changes(&changed);
        Ok(client)
    }

    /// Fire `status-updated` when the grant notices changed since last
    /// looked (a grant arrived, a send or a dismissal cleared one): the
    /// window fetches them again with the warnings.
    fn check_notices(&mut self) {
        let now = requester::grant_notice_views(self.req.store()).unwrap_or_default();
        if now != self.notices_seen {
            self.notices_seen = now;
            if let Some(sink) = self.shared.sink() {
                sink.status_changed();
            }
        }
    }

    /// Tell the UI about every task whose stored view is newer than what it
    /// was last told: open tasks, tasks that were open last time (they may
    /// have just ended), and `also` (tasks a delivery changed, which may be
    /// ended ones getting late content). Completed tasks get their results
    /// saved first.
    fn publish_changes(&mut self, also: &[String]) {
        self.check_notices();
        // Every change to a task goes through the worker's store
        // connection: nothing written, nothing to publish.
        let changes = self.req.store().changes();
        if also.is_empty() && changes == self.store_changes {
            return;
        }
        // Before reading anything: the actions published below are at least
        // this fresh.
        let rev = self.shared.next_rev();
        let mut views: HashMap<String, TaskView> = HashMap::new();
        match self.req.store().open_tasks() {
            Ok(open) => {
                // Only a successful read counts as having looked.
                self.store_changes = changes;
                views.extend(open.into_iter().map(|t| (t.local_id.clone(), t)));
            }
            Err(_) => self.store_changes = u64::MAX,
        }
        let mut more: Vec<String> = self
            .last
            .values()
            .filter(|t| !t.state.is_some_and(TaskState::is_terminal))
            .map(|t| t.local_id.clone())
            .collect();
        more.extend(also.iter().cloned());
        for id in more {
            if !views.contains_key(&id)
                && let Ok(Some(t)) = self.req.store().task(&id)
            {
                views.insert(id, t);
            }
        }
        let mut newer: Vec<TaskView> = views
            .into_values()
            .filter(|t| {
                self.last
                    .get(&t.local_id)
                    .is_none_or(|l| t.version > l.version)
            })
            .collect();
        newer.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        if newer.is_empty() {
            return;
        }
        let store = self.req.shared_store();
        let world = requester::ActionWorld::for_views(&self.dir, &store, &newer)
            .inspect_err(|e| batonly_core::elog!("batonly: task actions: {e}"))
            .ok()
            .map(|w| w.with_rev(rev).with_offline(self.shared.offline()));
        for t in newer {
            self.publish(t, world.as_ref());
        }
        // The other tasks of those conversations: a follow-up makes the
        // task it follows busy, its end frees it again.
        if let Some(w) = &world {
            self.emit_changed_actions(w, false);
        }
    }

    /// Look at the actions of every task again (a pair or grant changed,
    /// or a time-bound fact ran out) and publish those that changed.
    ///
    /// A sweep that fails (the store can't be read) is not retried by
    /// itself: the next change, pair or grant change or due time looks
    /// again, and until then the UI keeps the actions it has.
    fn sweep_actions(&mut self) {
        let rev = self.shared.next_rev();
        let store = self.req.shared_store();
        match requester::ActionWorld::load(&self.dir, &store, None) {
            Ok(world) => self.emit_changed_actions(
                &world.with_rev(rev).with_offline(self.shared.offline()),
                true,
            ),
            Err(e) => batonly_core::elog!("batonly: task actions: {e}"),
        }
    }

    /// Publish each task in `world` whose actions differ from what the UI
    /// holds, though the task itself did not change (its version didn't
    /// rise: a task that did is [`Self::publish_changes`]'s). What the UI
    /// holds is the newest of the worker's last publish and what a
    /// command's reply or a snapshot gave it (`Shared::told`), so a reply
    /// can't leave the UI on actions the worker no longer agrees with.
    /// With `all`, `world` holds every task and sets when to look again.
    fn emit_changed_actions(&mut self, world: &requester::ActionWorld<'_>, all: bool) {
        let mut changed = Vec::new();
        for s in world.tasks() {
            let Some(last) = self.last.get(&s.local_id) else {
                continue; // never told: its first publish carries them
            };
            if last.version != s.version {
                continue;
            }
            let actions = s.actions_with(&world.facts(s));
            // What the UI holds: the newest of what the worker published
            // and what a reply or snapshot gave it.
            let held = match lock(&self.shared.told).get(&s.local_id) {
                Some((key, told)) if *key > last.actions_key() => *told,
                _ => last.actions,
            };
            if held != actions {
                let mut t = last.clone();
                t.actions = actions;
                t.actions_rev = world.rev();
                t.actions_version = s.version;
                changed.push(t);
            }
        }
        self.actions_due = next_due(self.actions_due, world, all);
        changed.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        for t in changed {
            let previous = self.last.insert(t.local_id.clone(), t.clone());
            if let Some(sink) = self.shared.sink() {
                sink.task_updated(previous.as_ref(), &t);
            }
        }
    }

    /// Sweep the actions when a time-bound fact is due.
    fn actions_if_due(&mut self) {
        if self.actions_due.is_some_and(|at| Instant::now() >= at) {
            self.actions_due = None;
            self.sweep_actions();
        }
    }

    /// Tell the UI about `t`, with its actions under `world` (else the
    /// ones the task alone decides).
    fn publish(&mut self, mut t: TaskView, world: Option<&requester::ActionWorld>) {
        let (uploads, downloads) = self.needs_settle(&t);
        // A task waiting its second try stays behind the others.
        if (uploads || downloads) && !self.settle_later.contains(&t.local_id) {
            self.to_settle.insert(t.local_id.clone());
        }
        // The saved task (`task.json`) carries its Mode 3 state too.
        t.mode3 = crate::mode3::view::TaskMode3::of(self.req.store(), &t);
        // With result files to fetch, the folder is saved once they're here
        // (never without them, also after a failed try).
        if t.state == Some(TaskState::Completed) && !self.awaits_files(&t) {
            self.save_results(&mut t);
        }
        // Last: saving the results recomputes the task-local actions.
        if let Some(w) = world {
            w.apply(&mut t);
        }
        let previous = self.last.insert(t.local_id.clone(), t.clone());
        if let Some(sink) = self.shared.sink() {
            sink.task_updated(previous.as_ref(), &t);
        }
    }

    /// Save the results of tasks that completed while the app wasn't
    /// running, or whose save failed last time.
    fn catch_up_results(&mut self) {
        let missing: Vec<TaskView> = self
            .last
            .values()
            .filter(|t| t.state == Some(TaskState::Completed) && t.results_dir.is_none())
            .cloned()
            .collect();
        for mut t in missing {
            if self.needs_settle(&t).1 {
                self.to_settle.insert(t.local_id.clone());
            } else if !self.awaits_files(&t) {
                self.save_results(&mut t);
            }
            self.last.insert(t.local_id.clone(), t);
        }
        // Uploads left from tasks that ended while the app wasn't running.
        let ended: Vec<String> = self
            .last
            .values()
            .filter(|t| self.needs_settle(t).0)
            .map(|t| t.local_id.clone())
            .collect();
        self.to_settle.extend(ended);
    }

    /// Save a completed task's results (or refresh them), and record the
    /// folder in the stored view. `t` becomes the stored view.
    fn save_results(&mut self, t: &mut TaskView) {
        let Some(base) = self.results_base.clone() else {
            return;
        };
        let now = crate::clock::now_ms();
        let result = match t.results_dir.clone() {
            // Already saved: refresh it (e.g. the final usage record); tried
            // again on the task's next update.
            Some(dir) => results::save_into(t, Path::new(&dir), now).map_err(|e| e.to_string()),
            // A first save is tried again at the next start.
            None => results::save(t, &base, now)
                .map(|dir| self.record_results_dir(t, &dir.display().to_string()))
                .map_err(|e| format!("{e}; the app tries again when it next starts")),
        };
        self.note_save_problem(&t.local_id, result.err());
    }

    /// Record (or clear) a problem saving `local_id`'s results, for the
    /// warnings banner.
    fn note_save_problem(&self, local_id: &str, problem: Option<String>) {
        let changed = {
            let mut errors = lock(&self.shared.save_errors);
            let had = errors.contains_key(local_id);
            match problem {
                None => errors.remove(local_id),
                Some(e) => errors.insert(local_id.to_owned(), e),
            };
            had != errors.contains_key(local_id)
        };
        if changed && let Some(sink) = self.shared.sink() {
            sink.status_changed();
        }
    }

    /// Write `results_dir` into the stored view, on top of whatever is
    /// stored now (it may be newer than `t`). `t` becomes what was stored.
    fn record_results_dir(&self, t: &mut TaskView, dir: &str) {
        for _ in 0..3 {
            let mut v = match self.req.store().task(&t.local_id) {
                Ok(Some(v)) if v.version >= t.version => v,
                _ => t.clone(),
            };
            v.results_dir = Some(dir.to_owned());
            // Files saved into the folder: point their artifacts there.
            for saved in t.artifacts.iter().filter(|a| a.local_path.is_some()) {
                if let Some(stored) = v.artifacts.iter_mut().find(|x| x.name == saved.name) {
                    stored.local_path.clone_from(&saved.local_path);
                }
            }
            v.touch();
            match self.req.store().put_task(&v) {
                Ok(true) => {
                    *t = v;
                    return;
                }
                // Something newer was stored meanwhile: go again on top of it.
                Ok(false) => {}
                Err(e) => {
                    batonly_core::elog!("batonly: couldn't record the results folder: {e}");
                    break;
                }
            }
        }
        t.results_dir = Some(dir.to_owned());
    }

    /// The raw grants, cards and peer names the agent list comes from,
    /// and where each pair stands.
    fn agents_source(&self) -> String {
        use std::fmt::Write as _;
        let (peers, _) = self.dir.load_peers();
        let mut s = String::new();
        for (key, v) in self
            .req
            .store()
            .meta_prefixed("requester/rotation/")
            .unwrap_or_default()
            .into_iter()
            .chain(
                self.req
                    .store()
                    .meta_prefixed("requester/unpaired/")
                    .unwrap_or_default(),
            )
            .chain(
                self.req
                    .store()
                    .meta_prefixed("requester/unpair_unconfirmed/")
                    .unwrap_or_default(),
            )
            // Notices about agents (`agent_notices`) come and go with them.
            .chain(
                self.req
                    .store()
                    .meta_prefixed("requester/agent_notice/")
                    .unwrap_or_default(),
            )
        {
            let _ = write!(s, "{key}\u{1f}{v}\u{1e}");
        }
        for p in peers {
            let id = &p.record.device_id;
            let _ = write!(
                s,
                "{id}\u{1f}{}\u{1f}{}\u{1f}",
                p.record.name.as_deref().unwrap_or(""),
                p.record.safety_code_verified && !self.req.reverify_unrecorded(id)
            );
            // The own-device mark decides whether Mode 3 is offered.
            let _ = write!(s, "{:?}\u{1f}", self.req.own_device_standing(id));
            if let Ok(Some(g)) = self.req.grant(id) {
                let _ = write!(s, "{}:{}:{:?}", g.grant_id, g.revision, g.status);
            }
            for c in self.req.cards(id).unwrap_or_default() {
                s.push_str(&c.to_string());
            }
            s.push('\u{1e}');
        }
        s
    }

    /// Tell the UI when the agent list may have changed, and the tasks
    /// whose actions that changed (a grant revoked, a pair removed or its
    /// safety code changed).
    fn check_agents(&mut self) {
        let now = self.agents_source();
        if now != self.agents_seen {
            self.agents_seen = now;
            if let Some(sink) = self.shared.sink() {
                sink.agents_changed();
                sink.peers_changed();
                // A new grant may bring a notice (warnings).
                sink.status_changed();
            }
            self.sweep_actions();
        }
    }

    /// One summary per verified card from each paired device's current
    /// grant. A card that fails verification is left out. For a device
    /// whose safety code changed and isn't confirmed yet, its old key's
    /// agents are shown as unverified (nothing can be sent to them).
    fn agents(&self) -> Vec<AgentSummary> {
        let now = Timestamp::now();
        let (peers, _) = self.dir.load_peers();
        let rotations = requester::pending_rotations(self.req.store()).unwrap_or_default();
        let mut out = Vec::new();
        let mut paired_at = HashMap::new();
        for p in peers {
            // Nothing can be sent to a device whose pinned encryption key
            // can't be sealed to: its agents are left out (the device list
            // flags it, `PeerView.key_invalid`).
            if p.record.enc_key_invalid() {
                continue;
            }
            // As what is enforced: also a pair flagged apart from its
            // file (its interrupted re-verification could not be recorded).
            // A pair joined on an invite link is served as checked (C53).
            let verified =
                p.record.may_be_served() && !self.req.reverify_unrecorded(&p.record.device_id);
            let (id, unverified) = if verified {
                (&p.record.device_id, false)
            } else if let Some(r) = rotations.iter().find(|r| r.new == p.record.device_id) {
                (&r.old, true)
            } else {
                // A flagged pair: its agents are shown as unverified until a
                // re-verification matches.
                (&p.record.device_id, true)
            };
            let Ok(Some(grant)) = self.req.grant(id) else {
                continue;
            };
            paired_at.insert(id.as_str().to_owned(), p.record.paired_at.unix_millis());
            let name = p
                .record
                .name
                .as_deref()
                .and_then(crate::cards::clean_device_name)
                .unwrap_or_else(|| id.as_str().to_owned());
            // This device's half of Mode 3's own-device rule: its own
            // mark on a verified pair, never anything the device sent.
            let holds = verified && self.req.holds_own_device(&p.record.device_id);
            for card in self.req.cards(id).unwrap_or_default() {
                match cards::summarize_for(&card, &grant, id, &name, now, holds) {
                    Ok(mut s) => {
                        s.unverified = unverified;
                        // B said none is left: shown so until a newer card.
                        // Also A's own free sends no newer card counts yet.
                        if let Some(st) = s.starter.as_mut()
                            && self
                                .req
                                .adjust_starter(
                                    id,
                                    grant.grant_id.as_str(),
                                    &s.agent_id,
                                    cards::card_revision(&card),
                                    st,
                                )
                                .is_err()
                        {
                            s.starter = None;
                        }
                        // A's approval and settings on the card's offer. The
                        // machine's state (relay, backend, running
                        // sandboxes) is the orchestrator's to add.
                        if s.mode3.is_some() {
                            s.mode3 = self
                                .req
                                .mode3_offer(
                                    id,
                                    &s.agent_id,
                                    &crate::mode3::view::Mode3Env::default(),
                                )
                                .unwrap_or(None);
                        }
                        out.push(s);
                    }
                    // Kept as the agent's latest card, with nothing A's
                    // app can offer from it (a Mode 3-only agent).
                    Err(cards::CardError::NoCommonMode) => {}
                    // The name and the card's agent ID (in the error)
                    // come from B.
                    Err(e) => batonly_core::elog!(
                        "batonly: skipped an agent card from {}: {}",
                        batonly_core::log::untrusted(&name),
                        batonly_core::log::untrusted(&e.to_string())
                    ),
                }
            }
        }
        order_agents(&mut out, &paired_at);
        out
    }

    /// Mark a device as the user's own: only with the confirmation the
    /// system dialog gave, and only if the pair is still as it showed it.
    fn mark_own_device(
        &mut self,
        confirmed: &crate::backend::OwnDeviceConfirmation,
    ) -> BackendResult<()> {
        let peer = device(confirmed.device_id())?;
        self.req
            .mark_own_device_as_shown(&peer, confirmed.verified_at())
            .map_err(invalid)
    }

    /// Withdraw a device's own-device mark: always allowed.
    fn unmark_own_device(&mut self, id: &str) -> BackendResult<()> {
        let peer = device(id)?;
        let r = self
            .req
            .unmark_own_device(&peer)
            .map(|_| ())
            .map_err(invalid);
        if r.is_ok() {
            self.mode3_withdraw(id);
        }
        r
    }

    /// A's key ceiling for a send in `mode`. Only a mode A pays for mints
    /// a key, so only such a send reads the stored ceiling (and is refused
    /// with `ceiling_unreadable` when it can't be read); a Mode 1 send
    /// goes out whatever is stored, checked against the default, which it
    /// never reaches.
    fn send_ceiling(&self, mode: u8) -> BackendResult<crate::requester::KeyCeiling> {
        if requester::a_pays_mode(mode) {
            self.req.key_ceiling().map_err(send_invalid)
        } else {
            Ok(crate::requester::KeyCeiling::default())
        }
    }

    /// Check a send against the agent and build the requester's task.
    fn prepare(&self, req: &SendTaskRequest) -> BackendResult<(DeviceId, SendTask)> {
        let agent = self
            .agents()
            .into_iter()
            .find(|a| a.key == req.agent_key)
            .ok_or_else(|| BackendError::UnknownAgent(req.agent_key.clone()))?;
        validate::spend_present(req)?;
        let ceiling = self.send_ceiling(req.mode)?;
        // A refused send names its check in app.log, never the text (C53).
        validate::send_problem(&agent, &ceiling, req).map_err(|p| {
            batonly_core::elog!("batonly: send_task: send refused: {}", p.kind());
            BackendError::from(p)
        })?;
        let peer: DeviceId = req
            .agent_key
            .split('/')
            .next()
            .and_then(|p| p.parse().ok())
            .ok_or_else(|| BackendError::UnknownAgent(req.agent_key.clone()))?;
        Ok((
            peer,
            SendTask {
                text: req.prompt.clone(),
                agent_id: Some(agent.agent_id.clone()),
                skill_id: req.skill_id.clone(),
                mode: Some(req.mode),
                caps: req.caps.clone(),
                files: Vec::new(),
                resubmit_of: None,
                follow_up_of: req.follow_up_of.clone(),
                even_if_running: false,
                // When the window last showed the warnings (the grant
                // notices among them); none: nothing is dismissed.
                notices_shown_ms: req.notices_shown_ms,
                mode3: req.mode3.clone(),
                paid_instead: None,
                paid_claim: None,
                card: req.card.clone(),
            },
        ))
    }

    /// A send without files: queued, so it works offline. (With files it
    /// goes through [`Self::send_with_files`] while connected.)
    fn send(&mut self, req: &SendTaskRequest) -> BackendResult<TaskView> {
        if !req.attachments.is_empty() {
            return Err(BackendError::Other(
                "Files can be sent only while the app is connected to the relay. Try again when it's back online."
                    .into(),
            ));
        }
        let (peer, task) = self.prepare(req)?;
        self.req.send_task(&peer, &task).map_err(send_invalid)
    }

    /// Upload the files over `client`, then queue the task with them. If
    /// queuing fails, the uploads are deleted again. Answers `call`; ends
    /// the session if the relay stops answering.
    async fn send_with_files(
        &mut self,
        client: Client,
        req: &SendTaskRequest,
        call: Call<TaskView>,
    ) -> Result<Client, End> {
        if !call.claim() {
            return Ok(client);
        }
        if self.shared.gate.paused() {
            call.answer(Err(BackendError::Other(
                "Pairing is running; send the files when it's finished.".into(),
            )));
            return Ok(client);
        }
        let (peer, task) = match self.prepare(req) {
            Ok(p) => p,
            Err(e) => {
                call.answer(Err(e));
                return Ok(client);
            }
        };
        // Before any upload: a Mode 2 task needs a key.
        self.load_keys();
        if requester::a_pays_mode(req.mode) && !self.req.can_mint() {
            call.answer(Err(self.no_keys(req.mode)));
            return Ok(client);
        }
        let paths: Vec<String> = req.attachments.iter().map(|a| a.path.clone()).collect();
        // The shared order: upload, then queue (minting a Mode 2 key when
        // a provider is set), deleting the uploads if queuing fails.
        // An attachment that names its contents (size and SHA-256: a file
        // of an earlier task attached again) must be uploaded as exactly
        // those bytes, or nothing is sent.
        let expected: Vec<settle::Expected> = req
            .attachments
            .iter()
            .map(|a| a.sha256.clone().map(|h| (a.size, h)))
            .collect();
        let sending = settle::send_with_uploads_expecting(
            &mut self.req,
            client,
            &peer,
            task,
            &paths,
            &expected,
            Some(&mut self.watch),
        );
        let flag = Transferring::start(&self.shared);
        let sent = timeout(TRANSFER_TIMEOUT, sending).await;
        drop(flag);
        let changed = self.after_transfer();
        let Ok((client, r)) = sent else {
            call.answer(Err(BackendError::Other(
                "Uploading the files took too long; nothing was sent.".into(),
            )));
            self.publish_changes(&changed);
            return Err(stopped_answering());
        };
        // Coded refusals (a ceiling lowered during the upload) as send_task
        // gives them without files.
        call.answer(r.map_err(send_invalid));
        self.publish_changes(&changed);
        Ok(client)
    }

    /// A completed task whose results folder waits for B's result files.
    fn awaits_files(&self, t: &TaskView) -> bool {
        t.state == Some(TaskState::Completed)
            && t.results_dir.is_none()
            && self.results_base.is_some()
            && !self
                .req
                .result_files(&t.local_id)
                .unwrap_or_default()
                .is_empty()
    }

    /// Whether an ended task still has file work: uploads to delete, or
    /// result files to download before its results folder is saved.
    fn needs_settle(&self, t: &TaskView) -> (bool, bool) {
        if !t.state.is_some_and(TaskState::is_terminal) || self.settle_failed.contains(&t.local_id)
        {
            return (false, false);
        }
        let uploads = !self
            .req
            .uploaded_blobs(&t.local_id)
            .unwrap_or_default()
            .is_empty();
        let downloads = t.state == Some(TaskState::Completed)
            && t.results_dir.is_none()
            && self.results_base.is_some()
            && !self
                .req
                .result_files(&t.local_id)
                .unwrap_or_default()
                .is_empty();
        (uploads, downloads)
    }

    /// Settle one ended task from the list (one per pass of the session
    /// loop, so commands, pairing and Stop are seen in between): delete A's
    /// uploads, download B's result files, save the results folder with
    /// them. A download that failed for a reason that may pass leaves the
    /// folder unsaved until the next start; a timeout puts the task back.
    async fn settle_pending(&mut self, client: Client) -> Result<Client, End> {
        let Some(id) = self
            .to_settle
            .pop_first()
            .or_else(|| self.settle_later.pop_front())
        else {
            return Ok(client);
        };
        if self.settle_failed.contains(&id) {
            return Ok(client);
        }
        let Ok(Some(mut t)) = self.req.store().task(&id) else {
            return Ok(client);
        };
        // Downloads are staged in the results folder, so only when there
        // is one.
        let base = self.results_base.clone();
        let flag = Transferring::start(&self.shared);
        let work = settle::settle(
            &mut self.req,
            client,
            &mut t,
            base.as_deref(),
            Some(&mut self.watch),
        );
        let settled = timeout(TRANSFER_TIMEOUT, work).await;
        drop(flag);
        let seen = self.after_transfer();
        let Ok((client, out)) = settled else {
            self.publish_changes(&seen);
            if let Some(base) = &base {
                let _ = std::fs::remove_dir_all(settle::staging_dir(base, &id));
            }
            // Once more after the other tasks, then not again until restart.
            let n = self.settle_timeouts.entry(id.clone()).or_insert(0);
            *n += 1;
            if *n < 2 {
                self.settle_later.push_back(id);
            } else {
                self.settle_failed.insert(id.clone());
                self.note_save_problem(
                    &id,
                    Some("its files took too long to transfer; the app tries again when it next starts".into()),
                );
            }
            return Err(stopped_answering());
        };
        let mut problems = out.warnings;
        match base {
            Some(base)
                if !out.retry
                    && t.state == Some(TaskState::Completed)
                    && t.results_dir.is_none() =>
            {
                match settle::save_results(
                    &mut t,
                    &base,
                    out.staging.as_deref(),
                    crate::clock::now_ms(),
                ) {
                    Ok(dir) => self.record_results_dir(&mut t, &dir.display().to_string()),
                    Err(e) => {
                        problems.push(format!(
                            "couldn't save the results: {e}; the app tries again when it next starts"
                        ));
                        self.settle_failed.insert(id.clone());
                    }
                }
            }
            _ => {
                if let Some(s) = &out.staging {
                    let _ = std::fs::remove_dir_all(s);
                }
                if out.retry {
                    problems.push("the app tries again when it next starts".into());
                    self.settle_failed.insert(id.clone());
                }
            }
        }
        self.note_save_problem(&id, (!problems.is_empty()).then(|| problems.join("; ")));
        let mut changed = out.changed;
        // A task that changed while this one settled (it may have ended,
        // its key to be disabled): key housekeeping now, not on the clock.
        // (So does one the key watch saw: `after_transfer`.)
        if !changed.is_empty() {
            self.keys_now = true;
        }
        changed.extend(seen);
        changed.push(id);
        self.publish_changes(&changed);
        Ok(client)
    }

    /// Note whether A is connected to the relay; when that changes, the
    /// actions that need the connection (files) are published again.
    fn set_online(&mut self, online: bool) {
        if self.shared.online.swap(online, Ordering::AcqRel) != online {
            self.sweep_actions();
        }
    }

    fn set_connection(&self, msg: Option<String>) {
        let changed = {
            let mut c = lock(&self.shared.connection);
            let changed = *c != msg;
            *c = msg;
            changed
        };
        if changed && let Some(sink) = self.shared.sink() {
            sink.status_changed();
        }
    }
}

/// Raises [`Shared::transferring`] until dropped (also on a panic).
struct Transferring(Arc<Shared>);

impl Transferring {
    fn start(shared: &Arc<Shared>) -> Self {
        shared.transferring.store(true, Ordering::Release);
        Self(Arc::clone(shared))
    }
}

impl Drop for Transferring {
    fn drop(&mut self) {
        self.0.transferring.store(false, Ordering::Release);
    }
}

/// Set while the worker waits for the model key provider (for the "busy"
/// message); cleared when dropped.
struct Minting(Arc<Shared>);

impl Minting {
    fn start(shared: &Arc<Shared>) -> Self {
        shared.minting.store(true, Ordering::Release);
        Self(Arc::clone(shared))
    }
}

impl Drop for Minting {
    fn drop(&mut self) {
        self.0.minting.store(false, Ordering::Release);
    }
}

/// A management key save under way (#417): while it lives, key
/// housekeeping ([`KeyPass`]) mints nothing, so no key, renewals included,
/// is minted with the old management key once the save has checked the
/// new one. Taken ([`KeySaveHold::start`]) waits for a pass already
/// under way, so it must be taken off the async runtime.
struct KeySaveHold(Arc<Shared>);

impl KeySaveHold {
    fn start(shared: &Arc<Shared>) -> Self {
        shared.key_saves.fetch_add(1, Ordering::SeqCst);
        // A pass that began before the save is let finish (a pass always
        // ends: each of its calls is bounded), up to its own limit.
        let limit = std::time::Instant::now()
            + crate::requester::KEY_PASS_LIMIT
            + std::time::Duration::from_secs(10);
        while shared.key_pass.load(Ordering::SeqCst) && std::time::Instant::now() < limit {
            std::thread::sleep(Duration::from_millis(20));
        }
        Self(Arc::clone(shared))
    }
}

impl Drop for KeySaveHold {
    fn drop(&mut self) {
        self.0.key_saves.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A key housekeeping pass under way: none starts while a save is.
struct KeyPass(Arc<Shared>);

impl KeyPass {
    /// `None` while a management key save is under way.
    fn start(shared: &Arc<Shared>) -> Option<Self> {
        // Both sides set their flag before reading the other's (SeqCst),
        // so a pass and a save never both go on.
        shared.key_pass.store(true, Ordering::SeqCst);
        let pass = Self(Arc::clone(shared));
        (shared.key_saves.load(Ordering::SeqCst) == 0).then_some(pass)
    }
}

impl Drop for KeyPass {
    fn drop(&mut self) {
        self.0.key_pass.store(false, Ordering::SeqCst);
    }
}

fn stopped_answering() -> End {
    End::Lost {
        why: "the relay stopped answering".into(),
        replaced: false,
    }
}

/// Whether `id` surely has no peer file in `peers_dir`: `Some(true)` only
/// when the file is reported missing, `None` when that can't be told (the
/// folder can't be read, any other error).
fn surely_unpaired(peers_dir: &Path, id: &DeviceId) -> Option<bool> {
    match std::fs::symlink_metadata(peers_dir.join(format!("{id}.json"))) {
        Ok(_) => Some(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // The folder itself must be readable, so "missing" is real.
            std::fs::read_dir(peers_dir).ok().map(|_| true)
        }
        Err(_) => None,
    }
}

fn lost_client(e: &ClientError) -> End {
    End::Lost {
        why: e.to_string(),
        replaced: matches!(e, ClientError::Closed(Some(CLOSE_REPLACED))),
    }
}

fn lost(e: &RequesterError) -> End {
    match e {
        RequesterError::Relay(c) => lost_client(c),
        // Ended on purpose, to take again what a paired device sent while
        // its record couldn't be read: connect again at once.
        RequesterError::Redeliver => End::Again,
        e => End::Lost {
            why: e.to_string(),
            replaced: false,
        },
    }
}

#[allow(clippy::needless_pass_by_value)] // used as `map_err(invalid)`
/// An erase failure as the UI gets it: the code, and for a refusal the
/// relay's code and `retry_after_ms`. The relay's own text is not passed on.
fn erase_error(e: requester::RelayEraseError) -> BackendError {
    use requester::RelayEraseError as E;
    let mut params = serde_json::Map::new();
    match &e {
        E::Refused {
            code,
            retry_after_ms,
            ..
        } => {
            params.insert("relay_code".into(), serde_json::json!(code));
            params.insert("retry_after_ms".into(), serde_json::json!(retry_after_ms));
        }
        E::Partial { done, failed } => {
            params.insert(
                "pairs_removed".into(),
                serde_json::json!(done.pairs_removed),
            );
            params.insert("tasks_ended".into(), serde_json::json!(done.tasks_ended));
            params.insert("keys_pending".into(), serde_json::json!(done.keys_pending));
            params.insert(
                "relays_erased".into(),
                serde_json::json!(done.relays_erased),
            );
            let failed: Vec<_> = failed
                .iter()
                .map(|f| serde_json::json!({"relay": f.relay, "code": f.code, "purge_sent": f.purge_sent}))
                .collect();
            params.insert("relays_failed".into(), serde_json::json!(failed));
        }
        _ => {}
    }
    if let E::Other(e) = e {
        return invalid(e);
    }
    // What is already true after a failure, so the UI can say so instead of
    // "nothing changed": devices told, and a purge that was sent.
    params.insert("peers_told".into(), serde_json::json!(e.peers_told()));
    params.insert("purge_sent".into(), serde_json::json!(e.purge_sent()));
    // The relay's own text is not passed on.
    BackendError::Coded {
        code: e.code().unwrap_or(requester::ERASE_RELAY_UNREACHABLE),
        params,
    }
}

/// The relay a rotation is carried on over: the one stored with it, and
/// only when none was stored (a pending key whose state was not stored) the
/// paired devices'. Never one the caller names.
fn resume_relay(stored: &str, paired: Option<String>) -> Option<String> {
    Some(stored.to_owned()).filter(|r| !r.is_empty()).or(paired)
}

/// Whether a new rotation is refused for a device the user was not shown:
/// always, whether or not it could be thrown away; only the rotation the
/// app already had (confirmed earlier) goes on.
fn plan_refused(unseen: bool, continued: bool) -> bool {
    unseen && !continued
}

/// A refusal with a code and no parameters.
fn coded(code: &'static str) -> BackendError {
    BackendError::Coded {
        code,
        params: serde_json::Map::new(),
    }
}

/// [`invalid`] on a send's way: app.log names the requester's failure by
/// its variant (or code), never its text (C53, #1454; a Mac whose sends all
/// failed with no line).
fn send_invalid(e: RequesterError) -> BackendError {
    batonly_core::elog!("batonly: send_task: requester failed: {}", e.kind());
    invalid(e)
}

fn invalid(e: RequesterError) -> BackendError {
    match e {
        RequesterError::Coded { code, params, .. } => BackendError::Coded { code, params },
        e => BackendError::Invalid(e.to_string()),
    }
}

/// A cancel or dismiss that did nothing, with its code.
#[allow(clippy::needless_pass_by_value)] // used as `map_err(refused)`
fn refused(e: requester::ReverifyRefused) -> BackendError {
    match e.code() {
        Some(code) => BackendError::Refused {
            code,
            message: e.to_string(),
        },
        None => BackendError::Invalid(e.to_string()),
    }
}

/// The agent list in a stable order of this device's own (AD-03): by when
/// this device paired with each device (`paired_at`, ms, by device ID),
/// then by device ID, then by agent ID. Never by a name the other side
/// chose: the list's order, and the agent a new task starts on, follow a
/// key of this device's own.
fn order_agents(agents: &mut [AgentSummary], paired_at: &HashMap<String, i64>) {
    let device = |a: &AgentSummary| a.key.split('/').next().unwrap_or_default().to_owned();
    agents.sort_by_cached_key(|a| {
        let d = device(a);
        (
            paired_at.get(&d).copied().unwrap_or(i64::MAX),
            d,
            a.agent_id.clone(),
        )
    });
}

/// Whether the resubmission on wake of task `local` is still to be done:
/// "resubmit on wake" is on now, and no attempt of the task was
/// resubmitted this way already (read again at each try). `None` when the
/// setting or the task's records can't be read: not known, so not sent
/// now and asked again as a failed try (F2).
fn auto_wanted(store: &Store, local: &str) -> Option<bool> {
    match crate::mode3::approval::Mode3Settings::load(store) {
        Ok(s) if s.resubmit_on_wake => {}
        Ok(_) => return Some(false),
        Err(_) => return None,
    }
    crate::mode3::record::for_local(store, local)
        .ok()
        .map(|recs| !recs.iter().any(|r| r.auto_resubmitted))
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_not_run_text_carries_the_mark() {
        for (t, m) in [(true, false), (false, true), (false, false)] {
            assert!(
                is_not_run(&BackendError::Other(not_run_text(t, m).into())),
                "{t} {m}"
            );
        }
        assert!(!is_not_run(&BackendError::Other("something else".into())));
        assert!(!is_not_run(&BackendError::Other(
            "the relay said nothing was done".into()
        )));
    }

    use super::*;

    /// #396: an app on the default root and a connector on its default
    /// (`batonly-provider` beside it) start side by side; the clash is left
    /// only for a folder both really use.
    #[test]
    fn the_app_starts_beside_a_connector_on_the_provider_root() {
        use batonly_relay_client::device_dir::{
            ProviderRootSource, lock_file, resolve_provider_root,
        };
        let home = tempfile::tempdir().unwrap();
        let app_root = home.path().join(".config").join("batonly");
        let b = resolve_provider_root(None, home.path(), |_| Ok(false)).unwrap();
        assert_eq!(b.source, ProviderRootSource::Provider);
        assert_ne!(b.root, app_root);
        std::fs::create_dir_all(&b.root).unwrap();
        std::fs::create_dir_all(&app_root).unwrap();
        let connector = DataDir::new(&b.root);
        let _running = lock_file(&connector.daemon_lock_path()).unwrap().unwrap();
        assert!(connector.daemon_running());

        let app = DataDir::new(&app_root);
        not_in_use(&app, requester::Holder::DesktopApp).unwrap();
        drop(Requester::open_as(&app_root, requester::Holder::DesktopApp).unwrap());

        // A genuinely shared folder (a legacy connector, or one override
        // for both) is still refused, with the way out.
        let _shared = lock_file(&app.daemon_lock_path()).unwrap().unwrap();
        let e = not_in_use(&app, requester::Holder::DesktopApp).unwrap_err();
        let BackendError::Other(m) = e else {
            panic!("{e:?}")
        };
        assert!(
            m.contains("connector is running") && m.contains("BATONLY_DATA_DIR"),
            "{m}"
        );
        assert!(Requester::open_as(&app_root, requester::Holder::DesktopApp).is_err());
    }

    /// Collects every update the worker publishes: the tasks, and how
    /// many times the agents were said to have changed.
    struct Seen(Mutex<Vec<TaskView>>, AtomicU8);

    impl EventSink for Seen {
        fn task_updated(&self, _: Option<&TaskView>, current: &TaskView) {
            lock(&self.0).push(current.clone());
        }

        fn agents_changed(&self) {
            self.1.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl Seen {
        fn take(&self) -> Vec<TaskView> {
            std::mem::take(&mut *lock(&self.0))
        }
    }

    /// A worker on `dir` (no thread, no network), its sink, and a backend
    /// reading the same store (no worker behind it).
    fn worker_on(dir: &Path) -> (Worker, Arc<Seen>, RelayBackend) {
        let req = Requester::open(dir).unwrap();
        let shared = Arc::new(Shared::default());
        let seen = Arc::new(Seen(Mutex::new(Vec::new()), AtomicU8::new(0)));
        *lock(&shared.sink) = Some(Arc::clone(&seen) as Arc<dyn EventSink>);
        let (tx, rx) = mpsc::unbounded_channel();
        let cmd_self = tx.downgrade();
        let keys = ModelKeys {
            file: dir.join("no-key"),
            api_base: "http://127.0.0.1:9".into(),
        };
        let key_store = keys.store(dir);
        let backend = RelayBackend {
            keys: keys.clone(),
            key_store: Arc::clone(&key_store),
            data_dir: dir.to_path_buf(),
            cmds: tx,
            reader: requester::open_store(dir).unwrap(),
            shared: Arc::clone(&shared),
            worker: Mutex::new(None),
        };
        let w = Worker {
            req,
            dir: DataDir::new(dir),
            rx,
            shared,
            results_base: None,
            last: HashMap::new(),
            agents_seen: String::new(),
            reverify_seen: u64::MAX,
            notices_seen: Vec::new(),
            invites_seen: Vec::new(),
            store_changes: u64::MAX,
            to_settle: std::collections::BTreeSet::new(),
            settle_later: std::collections::VecDeque::new(),
            settle_timeouts: HashMap::new(),
            settle_failed: std::collections::HashSet::new(),
            keys,
            key_store,
            keys_stamp: None,
            keys_next: Instant::now(),
            keys_now: false,
            keys_ran_at: Instant::now(),
            watch: settle::KeyWatch::new(TRANSFER_KEYS_EVERY),
            actions_due: None,
            mail_server: crate::mode3::mail::channel(crate::mode3::mail::DEFAULT_TIMEOUT).1,
            mail: Arc::new(crate::mode3::mail::channel(crate::mode3::mail::DEFAULT_TIMEOUT).0),
            mode3: None,
            // Not started in the unit tests (they have no sandbox backend).
            mode3_retry: Some(Instant::now() + Duration::from_hours(24)),
            mode3_start: Arc::new(|a| Box::pin(crate::mode3::wire::start(a))),
            mode3_starting: None,
            mode3_relay_last: None,
            mode3_auto: Vec::new(),
            mode3_auto_scanned: false,
            cmd_self,
            mode3_told: std::collections::HashSet::new(),
        };
        (w, seen, backend)
    }

    fn grant_for(store: &Store, peer: &DeviceId, status: &str) {
        let mut g: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/protocol/examples/grant.valid.json"
        ))
        .unwrap();
        g["expires_at"] = serde_json::json!("2099-01-01T00:00:00Z");
        g["status"] = serde_json::json!(status);
        store
            .set_meta(&format!("requester/grant/{peer}"), &g.to_string())
            .unwrap();
    }

    fn task_to(peer: &DeviceId, id: &str, state: TaskState, at: &str) -> TaskView {
        let mut t = crate::requester::tests::view();
        t.local_id = id.into();
        t.context_id = "c1".into();
        t.agent_key = format!("{peer}/research");
        t.agent_name = "research".into();
        t.task_id = Some(format!("b-{id}"));
        t.delivery = crate::model::DeliveryState::Acked;
        t.state = Some(state);
        t.created_at = at.into();
        t.touch();
        t
    }

    /// The agent list follows when this device paired with each device,
    /// then device and agent IDs: a device's own name, however it sorts,
    /// moves none of its agents up (AD-03).
    #[test]
    fn agents_are_listed_by_when_their_device_was_paired_not_by_its_name() {
        let agent = |device: &str, id: &str, peer_name: &str| AgentSummary {
            key: format!("{device}/{id}"),
            peer_name: peer_name.into(),
            agent_id: id.into(),
            name: id.into(),
            description: String::new(),
            runtime: None,
            skills: Vec::new(),
            skills_dropped: 0,
            modes: vec![1],
            default_mode: 1,
            max_caps: crate::model::Caps::default(),
            grant_expires_at_ms: None,
            accepts_files: false,
            max_file_bytes: 0,
            plain_chat_limited_by: None,
            plain_chat: batonly_core::grant::SkillPolicy::Ask,
            cancel_stops_runtime: false,
            unverified: false,
            isolation: crate::model::Isolation::Shared,
            retention: None,
            kept_until: None,
            conversation_epoch: None,
            starter: None,
            cards: Vec::new(),
            card_revision: 0,
            mode3_own_device: None,
            mode3: None,
            mode3_card_problem: None,
        };
        let mut list = vec![
            agent("dev-late", "b", " !!! Sam's Mac"),
            agent("dev-first", "z", "Zed"),
            agent("dev-late", "a", " !!! Sam's Mac"),
            agent("dev-unknown", "a", "\u{0}"),
            agent("dev-first", "y", "Zed"),
            agent("dev-same-time-b", "a", "A"),
            agent("dev-same-time-a", "a", "B"),
        ];
        let paired_at = HashMap::from([
            ("dev-first".to_owned(), 1_000),
            ("dev-late".to_owned(), 5_000),
            ("dev-same-time-a".to_owned(), 3_000),
            ("dev-same-time-b".to_owned(), 3_000),
        ]);
        order_agents(&mut list, &paired_at);
        let keys: Vec<&str> = list.iter().map(|a| a.key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "dev-first/y",
                "dev-first/z",
                "dev-same-time-a/a",
                "dev-same-time-b/a",
                "dev-late/a",
                "dev-late/b",
                "dev-unknown/a",
            ]
        );
    }

    /// Nit 3: an erase is bound to the preview the user SAW (its plan ID is
    /// passed in), not to the last one requested: a refresh of the preview
    /// while the dialog is open, after a pair was added, changes nothing
    /// for the erase, which is `preview_changed`. An empty ID is too.
    #[test]
    fn an_erase_is_bound_to_the_preview_the_user_saw() {
        let tmp = tempfile::tempdir().unwrap();
        let b1 = requester::peer_tests::B::new();
        requester::peer_tests::pin(tmp.path(), &b1);
        let (mut w, _, backend) = worker_on(tmp.path());
        let shown = call(&mut w, &backend, AppBackend::relay_erase_preview).unwrap();
        assert_ne!(shown.plan_id, "");
        // Another pair appears, and the screen refreshes its preview.
        requester::peer_tests::pin(tmp.path(), &requester::peer_tests::B::new());
        w.req.reload_peers().unwrap();
        let refreshed = call(&mut w, &backend, AppBackend::relay_erase_preview).unwrap();
        assert_ne!(refreshed.plan_id, shown.plan_id);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut erase = |plan_id: &str| {
            let (tx, rx) = std_mpsc::channel();
            let call = Call {
                reply: tx,
                state: Arc::new(AtomicU8::new(PENDING)),
            };
            rt.block_on(w.erase_call(true, plan_id, call));
            rx.try_recv().unwrap()
        };
        for stale in [shown.plan_id.as_str(), ""] {
            let Err(BackendError::Coded { code, .. }) = erase(stale) else {
                panic!("the erase went ahead");
            };
            assert_eq!(code, requester::ERASE_PREVIEW_CHANGED);
        }
        assert_eq!(backend.peers().unwrap().len(), 2, "nothing was forgotten");
    }

    /// A start taking long never holds a turn up (F5), is begun once, and
    /// the host is told the relay at once when it arrives, whatever the
    /// session was doing meanwhile (B1).
    #[tokio::test(flavor = "current_thread")]
    async fn the_orchestrator_starts_as_a_polled_task_and_hears_of_the_relay() {
        use crate::mode3::host::{Mode3Host, RelayInfo};
        use crate::mode3::wire::Wiring;
        let tmp = tempfile::tempdir().unwrap();
        let (mut w, _, _b) = worker_on(tmp.path());
        let gate = Arc::new(tokio::sync::Notify::new());
        let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let probe = Arc::new(Mutex::new(None));
        {
            let (gate, starts, probe) =
                (Arc::clone(&gate), Arc::clone(&starts), Arc::clone(&probe));
            w.mode3_start = Arc::new(move |_| {
                let (gate, starts, probe) =
                    (Arc::clone(&gate), Arc::clone(&starts), Arc::clone(&probe));
                Box::pin(async move {
                    starts.fetch_add(1, Ordering::SeqCst);
                    gate.notified().await;
                    let (host, p) = Mode3Host::probe();
                    *lock(&probe) = Some(p);
                    let (_tx, events) = mpsc::unbounded_channel();
                    Ok(Wiring::fake(host, events))
                })
            });
        }
        w.mode3_retry = None;
        // The relay was up before the start finished.
        let info = RelayInfo {
            relay_url: "ws://127.0.0.1:1/relay".into(),
            stream_url: "ws://127.0.0.1:1/stream".into(),
            options: batonly_relay_client::client::Options::default(),
        };
        w.mode3_relay_last = Some(info.clone());
        tokio::time::timeout(Duration::from_secs(5), w.mode3_turn())
            .await
            .unwrap();
        assert!(
            w.mode3.is_none() && w.mode3_starting.is_some(),
            "the turn did not wait"
        );
        tokio::task::yield_now().await;
        tokio::time::timeout(Duration::from_secs(5), w.mode3_turn())
            .await
            .unwrap();
        assert_eq!(starts.load(Ordering::SeqCst), 1, "begun once");
        gate.notify_one();
        for _ in 0..50 {
            tokio::task::yield_now().await;
            w.mode3_turn().await;
            if w.mode3.is_some() {
                break;
            }
        }
        assert!(w.mode3.is_some() && w.mode3_starting.is_none());
        assert!(w.mode3_retry.is_none());
        let seen = lock(&probe).as_mut().unwrap().relay();
        assert_eq!(
            seen,
            Some(info.relay_url),
            "told at once, not at the next connection"
        );
    }

    /// "Resubmit on wake" is on in this worker's store.
    fn wake_on(w: &Worker) {
        crate::mode3::approval::Mode3Settings {
            resubmit_on_wake: true,
            ..Default::default()
        }
        .save(w.req.store())
        .unwrap();
    }

    /// What the orchestrator says is taken by the worker (an automatic
    /// resubmission is queued once), and a request or close of B waiting in
    /// the inbox pokes it (F4).
    #[tokio::test(flavor = "current_thread")]
    async fn the_worker_takes_what_the_orchestrator_says_and_pokes_it() {
        use crate::mode3::host::{Mode3Event, Mode3Host};
        use crate::mode3::wire::Wiring;
        let tmp = tempfile::tempdir().unwrap();
        let (mut w, _, _b) = worker_on(tmp.path());
        wake_on(&w);
        let (host, mut probe) = Mode3Host::probe();
        let (tx, events) = mpsc::unbounded_channel();
        w.mode3 = Some(Wiring::fake(host, events));
        w.mode3_retry = None;
        w.mode3_turn().await;
        assert_eq!(probe.pokes(), 0, "nothing waits");
        tx.send(Mode3Event::AutoResubmit("nobody".into())).unwrap();
        tx.send(Mode3Event::Notice {
            kind: "mode3_starting",
            local_id: "x".into(),
        })
        .unwrap();
        w.mode3_turn().await;
        let left = w.mode3.as_mut().unwrap().events.try_recv();
        assert!(left.is_err(), "all taken: {left:?}");
        assert_eq!(w.mode3_auto.len(), 1, "the resubmission was handed on");
        assert!(matches!(w.rx.try_recv(), Ok(Cmd::Resubmit(id, _)) if id == "nobody"));
        w.req
            .store()
            .set_meta(&format!("{}t1", crate::mode3::record::INBOX_CLOSE), "{}")
            .unwrap();
        w.mode3_turn().await;
        assert_eq!(probe.pokes(), 1, "a waiting delivery pokes it");
    }

    /// Records that can't be read don't make a resubmission on wake
    /// "wanted": nothing is sent, it counts as a failed try and waits for
    /// its next one, a limited number of times (F2).
    #[tokio::test(flavor = "current_thread")]
    async fn unreadable_records_are_a_failed_try_of_a_resubmission_on_wake() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut w, _, _b) = worker_on(tmp.path());
        wake_on(&w);
        assert_eq!(auto_wanted(w.req.store(), "l1"), Some(true));
        let store = w.req.shared_store();
        let fail = || store.fail_one_meta_read(crate::mode3::record::ATTEMPT, 0);
        fail();
        assert_eq!(auto_wanted(w.req.store(), "l1"), None);
        // A setting that can't be read is not "off" either: a failed try.
        store.fail_one_meta_read(crate::mode3::approval::SETTINGS, 0);
        assert_eq!(auto_wanted(w.req.store(), "l1"), None);
        store.fail_one_meta_read(crate::mode3::approval::SETTINGS, 0);
        let mut t = AutoTry {
            local: "l1".into(),
            tries: 0,
            answer: None,
            retry_at: None,
        };
        assert!(w.send_auto(&mut t), "kept for a later try");
        assert!(t.retry_at.is_some() && t.answer.is_none());
        assert!(w.rx.try_recv().is_err(), "nothing was sent");
        fail();
        w.start_auto_resubmit("l1");
        assert!(w.rx.try_recv().is_err(), "nothing was sent");
        assert_eq!(w.mode3_auto.len(), 1, "kept for a later try");
        assert_eq!(w.mode3_auto[0].tries, 1);
        assert!(w.mode3_auto[0].retry_at.is_some());
        // The last try allowed: dropped, still nothing sent.
        let mut t = w.mode3_auto.pop().unwrap();
        t.tries = AUTO_RESUBMIT_TRIES - 1;
        fail();
        assert!(!w.send_auto(&mut t));
        assert!(w.rx.try_recv().is_err());
        // Readable again: sent.
        t.tries = 1;
        assert!(w.send_auto(&mut t));
        assert!(matches!(w.rx.try_recv(), Ok(Cmd::Resubmit(id, _)) if id == "l1"));
    }

    /// A resubmission on wake that failed is tried again later, a limited
    /// number of times, and spent (marked on its attempts) only when it was
    /// taken (N4).
    #[tokio::test(flavor = "current_thread")]
    async fn a_failed_resubmission_on_wake_is_tried_again_and_a_taken_one_is_marked() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut w, _, _b) = worker_on(tmp.path());
        wake_on(&w);
        let rec: crate::mode3::record::AttemptRecord = serde_json::from_value(serde_json::json!({
            "tunnel_id": "019a-1", "local_id": "l1", "task_id": "t1", "peer": "p",
            "sandbox": "bt-0123456789", "state": "kept",
            "client_key": "U1TDw55SP0x13ArCbIsZAvRHsG878VBGHDp-nHErxX4",
            "secret_ref": "m3ss-x", "requested_at": "2026-11-19T00:00:00Z"
        }))
        .unwrap();
        crate::mode3::record::put(w.req.store(), &rec).unwrap();
        let mut t = AutoTry {
            local: "l1".into(),
            tries: 0,
            answer: None,
            retry_at: None,
        };
        assert!(w.send_auto(&mut t));
        w.mode3_auto.push(t);
        for round in 1..AUTO_RESUBMIT_TRIES {
            // The command fails.
            let Ok(Cmd::Resubmit(_, call)) = w.rx.try_recv() else {
                panic!("round {round}: no command");
            };
            call.answer(Err(BackendError::Other("no".into())));
            w.poll_auto_resubmits();
            assert_eq!(w.mode3_auto.len(), 1, "kept for another try");
            assert!(w.mode3_auto[0].retry_at.is_some());
            assert!(w.rx.try_recv().is_err(), "not at once");
            w.mode3_auto[0].retry_at = Some(Instant::now());
            w.poll_auto_resubmits();
            assert_eq!(w.mode3_auto[0].tries, round + 1);
        }
        // The last try fails too: given up, nothing marked.
        let Ok(Cmd::Resubmit(_, call)) = w.rx.try_recv() else {
            panic!("no last command");
        };
        call.answer(Err(BackendError::Other("no".into())));
        w.poll_auto_resubmits();
        assert!(w.mode3_auto.is_empty());
        let marked = |w: &Worker| {
            crate::mode3::record::get(w.req.store(), "p", "019a-1")
                .unwrap()
                .unwrap()
                .auto_resubmitted
        };
        assert!(!marked(&w));
        // One that was taken marks the attempts.
        let mut t = AutoTry {
            local: "l1".into(),
            tries: 0,
            answer: None,
            retry_at: None,
        };
        assert!(w.send_auto(&mut t));
        w.mode3_auto.push(t);
        let Ok(Cmd::Resubmit(_, call)) = w.rx.try_recv() else {
            panic!("no command");
        };
        let task: TaskView = serde_json::from_value(serde_json::json!({
            "local_id": "l2", "task_id": null, "context_id": "c1",
            "agent_key": "peer/agent", "agent_name": "agent", "peer_name": "B",
            "skill_id": null, "mode": 3, "caps": {}, "title": "t", "prompt": "p",
            "attachments": [], "delivery": "sending", "state": null,
            "reason": null, "waiting_on": null, "status_message": null,
            "resubmittable": null, "artifacts": [], "usage": null, "timeline": [],
            "results_dir": null, "created_at": "2026-11-18T00:00:00Z",
            "updated_at": "2026-11-18T00:00:00Z", "version": 0,
            "status": "sending", "status_label": ""
        }))
        .unwrap();
        call.answer(Ok(task));
        w.poll_auto_resubmits();
        assert!(w.mode3_auto.is_empty());
        assert!(marked(&w));
    }

    /// A resubmission on wake whose answer never came is tried again, one
    /// that is no longer wanted (the setting is off now) is dropped, and
    /// after a restart the ones still owed are found in the records (P5).
    #[tokio::test(flavor = "current_thread")]
    async fn a_dropped_answer_is_retried_a_switched_off_setting_stops_it_and_a_restart_finds_it() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut w, _, _b) = worker_on(tmp.path());
        wake_on(&w);
        let mut t = AutoTry {
            local: "l1".into(),
            tries: 0,
            answer: None,
            retry_at: None,
        };
        assert!(w.send_auto(&mut t));
        w.mode3_auto.push(t);
        // The command is dropped without an answer.
        drop(w.rx.try_recv().unwrap());
        w.poll_auto_resubmits();
        assert_eq!(w.mode3_auto.len(), 1, "kept for another try");
        assert!(w.mode3_auto[0].retry_at.is_some());
        // Switched off meanwhile: the next try doesn't go out.
        crate::mode3::approval::Mode3Settings::default()
            .save(w.req.store())
            .unwrap();
        w.mode3_auto[0].retry_at = Some(Instant::now());
        w.poll_auto_resubmits();
        assert!(w.mode3_auto.is_empty());
        assert!(w.rx.try_recv().is_err());
        // A restart: a kept, interrupted attempt that was not resubmitted
        // is found in the records, when its resubmission was asked for at
        // the interruption and its task is still there (F3).
        wake_on(&w);
        let put = |w: &Worker, n: u8, owed: bool| {
            let rec: crate::mode3::record::AttemptRecord =
                serde_json::from_value(serde_json::json!({
                    "tunnel_id": format!("019a-{n}"), "local_id": format!("l{n}"),
                    "task_id": format!("t{n}"), "peer": "p",
                    "sandbox": "bt-0123456789", "state": "kept", "end_cause": "unreachable",
                    "auto_owed": owed,
                    "client_key": "U1TDw55SP0x13ArCbIsZAvRHsG878VBGHDp-nHErxX4",
                    "secret_ref": "m3ss-x", "requested_at": "2026-11-19T00:00:00Z"
                }))
                .unwrap();
            crate::mode3::record::put(w.req.store(), &rec).unwrap();
        };
        let task = |w: &Worker, n: u8| {
            let t: TaskView = serde_json::from_value(serde_json::json!({
                "local_id": format!("l{n}"), "task_id": format!("t{n}"), "context_id": "c1",
                "agent_key": "peer/agent", "agent_name": "agent", "peer_name": "B",
                "skill_id": null, "mode": 3, "caps": {}, "title": "t", "prompt": "p",
                "attachments": [], "delivery": "acked", "state": "TASK_STATE_FAILED",
                "reason": "peer_offline", "waiting_on": null, "status_message": null,
                "resubmittable": true, "artifacts": [], "usage": null, "timeline": [],
                "results_dir": null, "created_at": "2026-11-18T00:00:00Z",
                "updated_at": "2026-11-18T00:00:00Z", "version": 1,
                "status": "failed", "status_label": ""
            }))
            .unwrap();
            assert!(w.req.store().put_task(&t).unwrap());
        };
        // Interrupted while the setting was off: not tried.
        put(&w, 7, false);
        task(&w, 7);
        // Its task is gone: not tried.
        put(&w, 8, true);
        put(&w, 9, true);
        task(&w, 9);
        w.auto_resubmit_pending();
        assert_eq!(w.mode3_auto.len(), 1);
        assert!(matches!(w.rx.try_recv(), Ok(Cmd::Resubmit(id, _)) if id == "l9"));
        assert!(w.rx.try_recv().is_err(), "the one resubmission only");
    }

    /// A resubmission on wake that was taken marks every attempt of its
    /// task, not the first one only; and the first turn with the
    /// orchestrator running looks once for the ones a restart left owed.
    #[tokio::test(flavor = "current_thread")]
    async fn a_taken_resubmission_marks_every_attempt_and_the_first_turn_scans_once() {
        use crate::mode3::host::Mode3Host;
        use crate::mode3::wire::Wiring;
        let tmp = tempfile::tempdir().unwrap();
        let (mut w, _, _b) = worker_on(tmp.path());
        wake_on(&w);
        let put = |w: &Worker, tunnel: &str, state: &str| {
            let rec: crate::mode3::record::AttemptRecord =
                serde_json::from_value(serde_json::json!({
                    "tunnel_id": tunnel, "local_id": "l1", "task_id": "t1", "peer": "p",
                    "sandbox": "bt-0123456789", "state": state, "end_cause": "unreachable",
                    "auto_owed": true,
                    "client_key": "U1TDw55SP0x13ArCbIsZAvRHsG878VBGHDp-nHErxX4",
                    "secret_ref": "m3ss-x", "requested_at": "2026-11-19T00:00:00Z"
                }))
                .unwrap();
            crate::mode3::record::put(w.req.store(), &rec).unwrap();
        };
        put(&w, "019a-1", "destroyed");
        put(&w, "019a-2", "kept");
        let task: TaskView = serde_json::from_value(serde_json::json!({
            "local_id": "l1", "task_id": "t1", "context_id": "c1",
            "agent_key": "peer/agent", "agent_name": "agent", "peer_name": "B",
            "skill_id": null, "mode": 3, "caps": {}, "title": "t", "prompt": "p",
            "attachments": [], "delivery": "acked", "state": "TASK_STATE_FAILED",
            "reason": "peer_offline", "waiting_on": null, "status_message": null,
            "resubmittable": true, "artifacts": [], "usage": null, "timeline": [],
            "results_dir": null, "created_at": "2026-11-18T00:00:00Z",
            "updated_at": "2026-11-18T00:00:00Z", "version": 1,
            "status": "failed", "status_label": ""
        }))
        .unwrap();
        assert!(w.req.store().put_task(&task).unwrap());
        // The first turn with the orchestrator running finds it.
        let (host, _probe) = Mode3Host::probe();
        let (_tx, events) = mpsc::unbounded_channel();
        w.mode3 = Some(Wiring::fake(host, events));
        w.mode3_retry = None;
        assert!(!w.mode3_auto_scanned);
        w.mode3_turn().await;
        assert!(w.mode3_auto_scanned);
        let Ok(Cmd::Resubmit(id, call)) = w.rx.try_recv() else {
            panic!("the owed resubmission was not found");
        };
        assert_eq!(id, "l1");
        // Taken: both attempts are marked, and a later turn asks nothing.
        call.answer(Ok(task));
        w.mode3_turn().await;
        assert!(w.mode3_auto.is_empty());
        for t in ["019a-1", "019a-2"] {
            let r = crate::mode3::record::get(w.req.store(), "p", t)
                .unwrap()
                .unwrap();
            assert!(r.auto_resubmitted, "{t}");
        }
        w.mode3_turn().await;
        assert!(w.rx.try_recv().is_err(), "scanned once");
    }

    /// Each way the start fails sets when it is tried again.
    #[tokio::test(flavor = "current_thread")]
    async fn a_start_that_fails_is_tried_again_by_why() {
        use crate::mode3::wire::Off;
        let tmp = tempfile::tempdir().unwrap();
        let (mut w, _, _b) = worker_on(tmp.path());
        for (off, soon) in [
            (Off::Busy, MODE3_BUSY_RETRY),
            (Off::Unavailable("no msb".into()), MODE3_UNAVAILABLE_RETRY),
            (Off::Failed("x".into()), MODE3_RETRY_EVERY),
        ] {
            let o = off.clone();
            w.mode3_start = Arc::new(move |_| {
                let o = o.clone();
                Box::pin(async move { Err(o) })
            });
            w.mode3_retry = None;
            let t0 = Instant::now();
            for _ in 0..50 {
                w.mode3_turn().await;
                tokio::task::yield_now().await;
                if w.mode3_starting.is_none()
                    && w.mode3_retry
                        .is_some_and(|t| t > t0 + Duration::from_secs(1))
                {
                    break;
                }
            }
            assert!(w.mode3.is_none());
            let due = w.mode3_retry.expect("a retry is set");
            assert!(due <= Instant::now() + soon, "{off:?}");
            assert!(due > t0 + soon / 2, "{off:?}: not at once");
        }
        assert!(w.mode3_told.contains("no msb"), "said once");
    }

    /// A pair flagged apart from its file (its interrupted re-verification
    /// could not be recorded) is listed as unverified, as it is treated.
    #[test]
    fn a_pair_flagged_apart_from_its_file_is_listed_as_unverified() {
        use crate::model::PeerStatus;
        let tmp = tempfile::tempdir().unwrap();
        let b = requester::peer_tests::B::new();
        requester::peer_tests::pin(tmp.path(), &b);
        let (w, _, backend) = worker_on(tmp.path());
        assert_eq!(backend.peers().unwrap()[0].status, PeerStatus::Paired);
        assert!(!w.req.reverify_unrecorded(&b.id()));
        let before = w.agents_source();
        w.req
            .store()
            .set_meta(&format!("requester/reverify_unrecorded/{}", b.id()), "1")
            .unwrap();
        assert!(w.req.reverify_unrecorded(&b.id()));
        assert_eq!(backend.peers().unwrap()[0].status, PeerStatus::Unverified);
        // The window is told: the agent list's source changed with it.
        assert_ne!(w.agents_source(), before);
    }

    /// A stored key ceiling that can't be read refuses the sends that mint
    /// a key (Modes 2 and 3), not a Mode 1 send.
    #[test]
    fn an_unreadable_ceiling_refuses_only_the_sends_a_pays_for() {
        let tmp = tempfile::tempdir().unwrap();
        let (w, _, backend) = worker_on(tmp.path());
        for row in [
            "not a ceiling",
            r#"{"spend_usd":"1000000","lifetime_s":172800}"#,
        ] {
            w.req
                .store()
                .set_meta("requester/key_ceiling", row)
                .unwrap();
            assert_eq!(
                w.send_ceiling(1).unwrap(),
                crate::requester::KeyCeiling::default(),
                "{row}"
            );
            for mode in [2, 3] {
                match w.send_ceiling(mode).unwrap_err() {
                    BackendError::Coded { code, .. } => {
                        assert_eq!(code, requester::CEILING_UNREADABLE, "{row}");
                    }
                    e => panic!("{row}: {e}"),
                }
            }
            // The settings still open, with the default marked unreadable.
            let (shown, unreadable) = backend.key_limits().unwrap();
            assert!(unreadable, "{row}");
            assert_eq!(shown, crate::requester::KeyCeiling::default());
        }
        // Set again: read as stored.
        let five = crate::requester::KeyCeiling {
            spend_usd: "5".parse().unwrap(),
            ..crate::requester::KeyCeiling::default()
        };
        w.req.set_key_ceiling(&five).unwrap();
        assert_eq!(w.send_ceiling(2).unwrap(), five);
        assert_eq!(backend.key_limits().unwrap(), (five, false));
    }

    /// #762: a send A pays for with no usable key is refused with a code
    /// of its own, and the text the app shows is kept.
    #[test]
    fn a_send_without_a_model_key_is_refused_with_a_code() {
        let tmp = tempfile::tempdir().unwrap();
        let (w, _, _) = worker_on(tmp.path());
        assert!(!w.req.can_mint());
        match w.no_keys(3) {
            BackendError::Refused { code, message } => {
                assert_eq!(code, "billing_key_missing");
                assert!(
                    message.starts_with("Mode 3 needs your OpenRouter management key")
                        && message.contains("no-key"),
                    "{message}"
                );
            }
            e => panic!("{e}"),
        }
        // A key file that is there and can't be used.
        assert!(
            w.no_keys(2)
                .to_string()
                .starts_with("Mode 2 needs your OpenRouter management key")
        );
        *lock(&w.shared.key_problem) = Some("Mode 2 keys can't be minted: unreadable".into());
        let e = w.no_keys(3);
        assert_eq!(e.code(), Some("billing_key_unusable"));
        assert_eq!(e.to_string(), "Mode 2 keys can't be minted: unreadable");
    }

    /// The answer of the worker to one command.
    fn ask<T>(w: &mut Worker, make: impl FnOnce(Call<T>) -> Cmd) -> BackendResult<T> {
        let (tx, rx) = std_mpsc::channel();
        w.handle(make(Call {
            reply: tx,
            state: Arc::new(AtomicU8::new(PENDING)),
        }));
        rx.try_recv().unwrap()
    }

    /// A live key of task `local`, with `limit`, of which `spent` is noted
    /// as spent, in the worker's ledger.
    fn live_key(w: &Worker, id: &str, local: &str, limit: &str, spent: &str) {
        let now = crate::clock::now_ms();
        let row = serde_json::json!({
            "credential_id": id,
            "name": format!("batonly-test-{id}"),
            "handle": format!("h-{id}"),
            "local_id": local,
            "peer": "nobody",
            "deadline_ms": now + 3_600_000,
            "state": "live",
            "created_ms": now,
            "limit_usd": limit,
            "usage_usd": spent,
        });
        w.req
            .store()
            .set_meta(&format!("requester/ledger/{id}"), &row.to_string())
            .unwrap();
    }

    /// The preview of a lower ceiling answers what setting it then does,
    /// through the worker, and leaves the store as it was.
    #[test]
    fn a_ceiling_preview_matches_the_set_and_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut w, seen, backend) = worker_on(tmp.path());
        let peer: DeviceId = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            .parse()
            .unwrap();
        for (id, spend, spent, state) in [
            ("big", "50", "7", TaskState::Working),
            ("mid", "20", "0", TaskState::Working),
            ("small", "1", "0", TaskState::Working),
            ("done", "40", "0", TaskState::Completed),
        ] {
            let mut t = task_to(&peer, id, state, "2026-11-01T00:00:00Z");
            t.mode = 2;
            t.caps.spend_usd = Some(spend.parse().unwrap());
            w.req.store().put_task(&t).unwrap();
            live_key(&w, &format!("k-{id}"), id, spend, spent);
        }
        let rows = |w: &Worker| {
            (
                w.req.store().meta_prefixed("requester/").unwrap(),
                w.req.store().tasks().unwrap(),
            )
        };
        let before = rows(&w);
        let five = crate::requester::KeyCeiling {
            spend_usd: "5".parse().unwrap(),
            ..crate::requester::KeyCeiling::default()
        };
        // The window is first told of the stored tasks; after that, only
        // of what changes.
        let high = crate::requester::KeyCeiling {
            spend_usd: "1000".parse().unwrap(),
            ..crate::requester::KeyCeiling::default()
        };
        assert_eq!(
            ask(&mut w, |c| Cmd::PreviewKeyLimits(high.clone(), c)).unwrap(),
            (high, 0)
        );
        seen.take();
        let previewed = ask(&mut w, |c| Cmd::PreviewKeyLimits(five.clone(), c)).unwrap();
        // The running $50 task has already spent more than the new
        // ceiling: it stops. The $20 one goes on with a lower key limit,
        // and the ended one's key goes, but neither is a task that stops.
        assert_eq!(previewed, (five.clone(), 1));
        assert_eq!(rows(&w), before, "a preview writes nothing");
        assert!(seen.take().is_empty(), "and publishes nothing");
        assert_eq!(
            backend.key_limits().unwrap(),
            (crate::requester::KeyCeiling::default(), false)
        );
        let set = ask(&mut w, |c| Cmd::SetKeyLimits(five.clone(), c)).unwrap();
        assert_eq!(set, previewed);
        assert_ne!(rows(&w), before);
        assert_eq!(backend.key_limits().unwrap(), (five.clone(), false));
        // Nothing left for a second one to stop.
        assert_eq!(
            ask(&mut w, |c| Cmd::PreviewKeyLimits(five.clone(), c)).unwrap(),
            (five, 0)
        );
    }

    /// "Use my key automatically" (A3) is off by default, takes only the
    /// user's own positive cap within the key ceiling, and a free send of an
    /// agent that offers `starter` is the worker's to route (a send with no
    /// grant for the agent is not).
    #[test]
    fn the_auto_pay_setting_goes_through_the_worker_and_is_off_by_default() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut w, _seen, backend) = worker_on(tmp.path());
        let p = batonly_core::grant::Mode2Provider::OpenRouter;
        assert_eq!(backend.auto_pay(p).unwrap(), None);
        for bad in ["0", "abc", "10.01"] {
            assert!(
                ask(&mut w, |c| Cmd::SetAutoPay(p, Some(bad.into()), None, c)).is_err(),
                "{bad}"
            );
        }
        assert_eq!(backend.auto_pay(p).unwrap(), None);
        ask(&mut w, |c| Cmd::SetAutoPay(p, Some("0.40".into()), None, c)).unwrap();
        assert_eq!(
            backend
                .auto_pay(p)
                .unwrap()
                .map(|a| a.spend.to_string())
                .as_deref(),
            Some("0.40")
        );
        ask(&mut w, |c| Cmd::SetAutoPay(p, None, None, c)).unwrap();
        assert_eq!(backend.auto_pay(p).unwrap(), None);
        let req = SendTaskRequest {
            agent_key: format!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/{}", "research"),
            skill_id: None,
            mode: 1,
            caps: crate::model::Caps::default(),
            prompt: "x".into(),
            attachments: Vec::new(),
            follow_up_of: None,
            notices_shown_ms: None,
            mode3: None,
            card: None,
        };
        assert!(!w.free_send(&req), "no grant: not a free send");
    }

    /// The key rotation's calls through the worker (#220, U-35): nothing
    /// without the user's confirmation, nothing for a rotation that is not
    /// there, an old-key notice stays until dismissed.
    #[test]
    fn the_rotation_calls_refuse_what_is_not_confirmed_or_not_there() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut w, _seen, _backend) = worker_on(tmp.path());
        let peer = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(ask(&mut w, Cmd::RotationStatus).unwrap(), None);
        assert_eq!(ask(&mut w, Cmd::OldKeyNotices).unwrap(), Vec::new());
        assert_eq!(
            rotation_code(ask(&mut w, |c| Cmd::RotationExclude(false, peer.into(), c))),
            "not_confirmed"
        );
        assert_eq!(
            rotation_code(ask(&mut w, |c| Cmd::RotationExclude(true, peer.into(), c))),
            "no_rotation"
        );
        assert_eq!(
            rotation_code(ask(&mut w, Cmd::RotationDiscard)),
            "no_rotation"
        );
        // The async ones, as the worker runs them: no yes, no start; no
        // device paired, no relay to start on or carry on over.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert_eq!(
            rotation_code(rt.block_on(w.rotation_start(false, &[]))),
            "not_confirmed"
        );
        assert_eq!(
            rotation_code(rt.block_on(w.rotation_start(true, &[]))),
            "relay_unknown"
        );
        assert_eq!(
            rotation_code(rt.block_on(w.rotation_resume())),
            "no_rotation"
        );
        // A notice stays until dismissed; dismissing again is no error.
        w.req
            .store()
            .set_meta(
                &format!("requester/old_key_notice/{peer}"),
                r#"{"why":"excluded","name":"Sam","at":"2026-11-24T00:00:00Z"}"#,
            )
            .unwrap();
        let n = ask(&mut w, Cmd::OldKeyNotices).unwrap();
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].device_id, peer);
        assert_eq!(n[0].why, "excluded");
        assert!(!n[0].dismissed);
        ask(&mut w, |c| Cmd::DismissOldKeyNotice(peer.into(), c)).unwrap();
        // Dismissed, not deleted: it is listed again, marked.
        let n = ask(&mut w, Cmd::OldKeyNotices).unwrap();
        assert_eq!(n.len(), 1);
        assert!(n[0].dismissed);
        ask(&mut w, |c| Cmd::DismissOldKeyNotice(peer.into(), c)).unwrap();
        assert_eq!(ask(&mut w, Cmd::OldKeyNotices).unwrap().len(), 1);
    }

    fn rotation_code<T>(r: BackendResult<T>) -> String {
        match r {
            Err(BackendError::Coded { code, .. }) => code.to_owned(),
            Err(e) => panic!("not a coded error: {e:?}"),
            Ok(_) => panic!("expected an error"),
        }
    }

    /// The relay a rotation is carried on over is the one stored with it;
    /// the paired devices' only when none was stored; never anything else.
    #[test]
    fn a_rotation_is_resumed_over_its_stored_relay() {
        let paired = Some("wss://paired.example".to_owned());
        assert_eq!(
            resume_relay("wss://stored.example", paired.clone()).as_deref(),
            Some("wss://stored.example")
        );
        assert_eq!(
            resume_relay("", paired).as_deref(),
            Some("wss://paired.example")
        );
        assert_eq!(resume_relay("", None), None);
    }

    /// A new rotation is refused for any device the user was not shown,
    /// whether or not it can be thrown away; only the one already confirmed
    /// goes on.
    #[test]
    fn a_new_rotation_is_refused_for_an_unseen_device_always() {
        assert!(plan_refused(true, false));
        assert!(!plan_refused(true, true));
        assert!(!plan_refused(false, false));
        assert!(!plan_refused(false, true));
    }

    /// An in-process relay and A's data directory with two paired devices:
    /// `waits` does not allow A at the relay (the relay refuses what is
    /// pushed to it), `takes` does.
    struct World {
        relay: batonly_relay::Running,
        clock: batonly_relay_client::clock::ManualClock,
        dir: tempfile::TempDir,
        waits: batonly_core::crypto::DeviceIdentity,
        takes: batonly_core::crypto::DeviceIdentity,
    }

    impl World {
        async fn new() -> Self {
            use batonly_relay_client::clock::{Clock, ManualClock};
            let clock = ManualClock::at_system_time();
            let relay = batonly_relay::start(
                batonly_relay::config::Config {
                    listen: "127.0.0.1:0".parse().unwrap(),
                    relay_id: "127.0.0.1".to_owned(),
                    ..batonly_relay::config::Config::default()
                },
                Arc::new(batonly_relay::mailbox::MemoryMailbox::new()),
                Arc::new(clock.clone()),
            )
            .await
            .unwrap();
            let now = batonly_core::types::Timestamp::from_unix_millis(clock.now_ms());
            let dir = tempfile::tempdir().unwrap();
            let dd = batonly_relay_client::device_dir::DataDir::new(dir.path());
            let _ = dd.identity(now.plus_seconds(-3600)).unwrap();
            let waits =
                batonly_core::crypto::DeviceIdentity::generate(now.plus_seconds(-7200)).unwrap();
            let takes =
                batonly_core::crypto::DeviceIdentity::generate(now.plus_seconds(-7200)).unwrap();
            let world = Self {
                relay,
                clock,
                dir,
                waits,
                takes,
            };
            world.pin(&world.waits, "Waits", now);
            world.pin(&world.takes, "Takes", now);
            world
        }

        fn url(&self) -> String {
            self.relay.ws_url()
        }

        fn pin(
            &self,
            id: &batonly_core::crypto::DeviceIdentity,
            name: &str,
            now: batonly_core::types::Timestamp,
        ) {
            use batonly_core::pairing::{PeerRecord, Role, SafetyCode};
            let at = now.plus_seconds(-3600);
            batonly_relay_client::device_dir::DataDir::new(self.dir.path())
                .save_peer(&batonly_relay_client::device_dir::StoredPeer {
                    record: PeerRecord {
                        device_id: id.device.device_id(),
                        name: Some(name.into()),
                        enc_key: id.enc_keys.current_statement().clone(),
                        relay: self.url(),
                        versions: vec![1],
                        features: Vec::new(),
                        paired_at: at,
                        safety_code: SafetyCode::from_hash(&[0; 64]),
                        safety_code_verified: true,
                        safety_code_version: 2,
                        safety_code_verified_at: None,
                        role: Role::Inviter,
                        own_device: false,
                        joined_by_link: false,
                    },
                    last_seq_sent: 0,
                    last_seq_received: 0,
                    seen: Vec::new(),
                    peer_paired_at_ms: None,
                })
                .unwrap();
        }

        /// The device allows A (the old ID) at the relay.
        async fn allow(
            &self,
            id: &batonly_core::crypto::DeviceIdentity,
            a: &batonly_core::types::DeviceId,
        ) {
            use batonly_relay_client::clock::Clock;
            let opts = batonly_relay_client::client::Options {
                mode: batonly_relay_client::frames::Mode::Pull,
                ts: Some(self.clock.now_ms()),
                ..batonly_relay_client::client::Options::default()
            };
            let (mut c, _) = batonly_relay_client::client::Client::connect(
                &self.url(),
                id.device.signing_key(),
                &opts,
            )
            .await
            .unwrap();
            c.peers_allow(a).await.unwrap();
        }
    }

    /// The whole flow through the worker on a real relay: a plan that is not
    /// the one shown starts nothing; one under way is not started over; only
    /// a device the rotation waits for can be stopped being waited for; and
    /// what was sent can't be thrown away.
    #[test]
    fn a_rotation_through_the_worker_follows_the_plan_and_its_guards() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let world = World::new().await;
            let (mut w, _seen, _backend) = worker_on(world.dir.path());
            let a = w.req.device_id();
            world.allow(&world.takes, &a).await;
            let waits = world.waits.device.device_id().as_str().to_owned();
            let takes = world.takes.device.device_id().as_str().to_owned();
            // A device that was not shown: nothing is sent, the rotation is
            // thrown away.
            assert_eq!(
                rotation_code(w.rotation_start(true, std::slice::from_ref(&takes)).await),
                "plan_changed"
            );
            assert!(w.req.rotation_status().unwrap().is_none());
            // The shown plan.
            let v = w
                .rotation_start(true, &[waits.clone(), takes.clone()])
                .await
                .unwrap();
            assert_ne!(v.step, requester::OwnRotationStep::Done, "{v:?}");
            assert_eq!(v.relay, world.url());
            // Not started over.
            assert_eq!(
                rotation_code(
                    w.rotation_start(true, &[waits.clone(), takes.clone()])
                        .await
                ),
                "rotation_under_way"
            );
            // Only a device it waits for can be stopped being waited for.
            assert_eq!(
                rotation_code(w.rotation_exclude(true, "no-such-device")),
                "not_a_rotation_peer"
            );
            assert_eq!(
                rotation_code(w.rotation_exclude(true, &takes)),
                "not_waiting"
            );
            // What was sent can't be thrown away.
            assert_eq!(rotation_code(w.rotation_discard()), "not_discardable");
            // Resume goes on over the stored relay and is safe to repeat.
            let again = w.rotation_resume().await.unwrap();
            assert_eq!(again.relay, world.url());
            // Without its confirmation nothing is changed.
            assert_eq!(
                rotation_code(w.rotation_exclude(false, &waits)),
                "not_confirmed"
            );
            let excluded = w.rotation_exclude(true, &waits).unwrap();
            let p = excluded
                .peers
                .iter()
                .find(|p| p.device_id == waits)
                .unwrap();
            assert_eq!(p.status, requester::OwnRotationPeerStatus::Excluded);
        });
    }

    /// A pairing record that can't be read is in the rotation but is not a
    /// device paired while the question was open: the start goes on, the
    /// rotation holds for that device, and nothing is sent to it.
    #[test]
    fn an_unreadable_pairing_record_does_not_block_the_start() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let world = World::new().await;
            let (mut w, _seen, _backend) = worker_on(world.dir.path());
            let a = w.req.device_id();
            world.allow(&world.waits, &a).await;
            world.allow(&world.takes, &a).await;
            let broken = batonly_core::crypto::DeviceIdentity::generate(
                batonly_core::types::Timestamp::from_unix_millis(
                    i64::try_from(crate::clock::now_ms()).unwrap() - 7_200_000,
                ),
            )
            .unwrap()
            .device
            .device_id();
            std::fs::write(
                world
                    .dir
                    .path()
                    .join("peers")
                    .join(format!("{}.json", broken.as_str())),
                b"not json at all",
            )
            .unwrap();
            let waits = world.waits.device.device_id().as_str().to_owned();
            let takes = world.takes.device.device_id().as_str().to_owned();
            // The plan counts the unreadable file, and says no device is
            // listed for it.
            let plan = w.rotation_plan();
            assert_eq!(plan.unreadable_files, 1);
            assert_eq!(plan.devices.len(), 2);
            assert!(plan.devices.iter().all(|d| d.readable));
            let v = w.rotation_start(true, &[waits, takes]).await.unwrap();
            assert_eq!(v.step, requester::OwnRotationStep::Held, "{v:?}");
            assert!(v.discardable, "nothing was sent: it can be thrown away");
            let held = v.peers.iter().find(|p| p.device_id == broken.as_str());
            assert!(held.is_some(), "the unreadable device is in the rotation");
            assert_ne!(
                held.unwrap().status,
                requester::OwnRotationPeerStatus::Accepted,
                "nothing is sent to a device that can't be read"
            );
            assert!(
                w.req.rotation_status().unwrap().is_some(),
                "it was not thrown away"
            );
        });
    }

    /// The plan hands the desktop a cleaned name: a control character in the
    /// name a device chose (a readable file, or a loaded one that stopped
    /// reading) does not reach it (AD-03 class, #756).
    #[test]
    fn the_plan_names_are_cleaned() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let world = World::new().await;
            let now = batonly_core::types::Timestamp::from_unix_millis(
                batonly_relay_client::clock::Clock::now_ms(&world.clock),
            );
            world.pin(&world.waits, "Wa\u{7}its\u{1b}[31m\nx", now);
            world.pin(&world.takes, "Ta\u{0}kes", now);
            let (w, _seen, _backend) = worker_on(world.dir.path());
            let waits = world.waits.device.device_id().as_str().to_owned();
            let takes = world.takes.device.device_id().as_str().to_owned();
            // One file stops reading after the app loaded it.
            std::fs::write(
                world.dir.path().join("peers").join(format!("{takes}.json")),
                b"not json at all",
            )
            .unwrap();
            let plan = w.rotation_plan();
            for d in &plan.devices {
                let name = d.name.as_deref().unwrap_or("");
                assert!(!name.chars().any(char::is_control), "{name:?}");
            }
            let find = |id: &str| plan.devices.iter().find(|d| d.device_id == id).unwrap();
            assert!(find(&waits).readable);
            assert!(!find(&takes).readable);
            assert!(
                find(&takes)
                    .name
                    .as_deref()
                    .is_some_and(|n| n.starts_with("Ta"))
            );
        });
    }

    /// A device the app loaded when it opened, whose pairing file later
    /// stops reading, is still a paired device to the library: it is in the
    /// plan (unreadable), the start must be shown it, and a start that was
    /// not shown it is a changed plan.
    #[test]
    fn a_loaded_device_whose_file_stops_reading_is_listed() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let world = World::new().await;
            let (mut w, _seen, _backend) = worker_on(world.dir.path());
            let a = w.req.device_id();
            world.allow(&world.waits, &a).await;
            world.allow(&world.takes, &a).await;
            let waits = world.waits.device.device_id().as_str().to_owned();
            let takes = world.takes.device.device_id().as_str().to_owned();
            // Its file stops reading after the app loaded it.
            std::fs::write(
                world.dir.path().join("peers").join(format!("{waits}.json")),
                b"not json at all",
            )
            .unwrap();
            let plan = w.rotation_plan();
            let find = |id: &str| plan.devices.iter().find(|d| d.device_id == id);
            assert_eq!(find(&waits).map(|d| d.readable), Some(false), "{plan:?}");
            assert_eq!(find(&takes).map(|d| d.readable), Some(true), "{plan:?}");
            assert_eq!(plan.unreadable_files, 0, "it is listed, not counted again");
            // A question that did not show it is a changed plan.
            assert_eq!(
                rotation_code(w.rotation_start(true, std::slice::from_ref(&takes)).await),
                "plan_changed"
            );
            assert!(w.req.rotation_status().unwrap().is_none());
            // One that did goes on.
            let v = w
                .rotation_start(true, &[waits.clone(), takes])
                .await
                .unwrap();
            assert!(v.peers.iter().any(|p| p.device_id == waits));
        });
    }

    /// The 120 s limit drops the library's future wherever it waits. Dropped
    /// at several points on a real relay, the rotation is still where it
    /// was, and the next calls carry it to the end.
    #[test]
    fn a_rotation_dropped_mid_step_resumes_to_the_end() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let world = World::new().await;
            let (mut w, _seen, _backend) = worker_on(world.dir.path());
            let a = w.req.device_id();
            world.allow(&world.waits, &a).await;
            world.allow(&world.takes, &a).await;
            let url = world.url();
            let c = w.req.connect(&url).await.unwrap();
            w.req.rotate_own_key(&c, &url).unwrap();
            c.close().await;
            // Dropped after exactly `polls` wake-ups of the future: no clock
            // is involved, and each count reaches a later await.
            let mut dropped = 0;
            let mut steps = std::collections::BTreeSet::new();
            for polls in 1..=14_usize {
                let mut c = w.req.connect(&url).await.unwrap();
                let finished = {
                    let mut fut = Box::pin(w.req.rotation_resume(&mut c));
                    let mut n = 0;
                    std::future::poll_fn(|cx| {
                        if std::pin::Pin::new(&mut fut).poll(cx).is_ready() {
                            return std::task::Poll::Ready(true);
                        }
                        n += 1;
                        if n >= polls {
                            return std::task::Poll::Ready(false);
                        }
                        std::task::Poll::Pending
                    })
                    .await
                };
                if !finished {
                    dropped += 1;
                }
                let _ = timeout(NET_TIMEOUT, c.close()).await;
                // Whatever was dropped, the record reads and says where it is.
                let v = w
                    .req
                    .rotation_status()
                    .unwrap()
                    .expect("the rotation is kept");
                steps.insert(format!("{:?}", v.step));
            }
            assert!(dropped >= 3, "futures were dropped mid-step: {dropped}");
            assert!(!steps.is_empty());
            let mut done = false;
            for _ in 0..8 {
                match w.rotation_resume().await {
                    Ok(v) if v.step == requester::OwnRotationStep::Done => {
                        done = true;
                        break;
                    }
                    Ok(_) => {}
                    Err(e) => panic!("{e:?}"),
                }
            }
            assert!(done, "the rotation never finished");
        });
    }

    /// #425: dismissing an agent notice goes through the worker, takes it
    /// off `agent_notices`, and tells the UI the agents changed
    /// (`agents-updated`, which re-fetches the notices). Dismissing one
    /// that isn't there is no error; a bad device ID is refused.
    #[test]
    fn an_agent_notice_is_dismissed_through_the_worker() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut w, seen, backend) = worker_on(tmp.path());
        let peer = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        w.req
            .store()
            .set_meta(
                &format!("requester/agent_notice/{peer}/research/agent_became_shared"),
                r#"{"at":"2026-11-19T10:00:00Z"}"#,
            )
            .unwrap();
        w.agents_seen = w.agents_source();
        let n = backend.agent_notices().unwrap();
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].code, "agent_became_shared");
        assert_eq!(n[0].params["device_id"], peer);
        assert_eq!(n[0].params["agent_id"], "research");
        let before = seen.1.load(Ordering::SeqCst);
        let dismiss = |w: &mut Worker, id: &str| {
            ask(w, |c| {
                Cmd::DismissAgentNotice(
                    id.to_owned(),
                    "research".into(),
                    "agent_became_shared".into(),
                    c,
                )
            })
        };
        dismiss(&mut w, peer).unwrap();
        assert_eq!(backend.agent_notices().unwrap().len(), 0);
        assert_eq!(seen.1.load(Ordering::SeqCst), before + 1, "agents-updated");
        // Again: nothing to dismiss, no error, nothing changed.
        dismiss(&mut w, peer).unwrap();
        assert_eq!(seen.1.load(Ordering::SeqCst), before + 1);
        assert!(matches!(
            dismiss(&mut w, "nobody"),
            Err(BackendError::Invalid(_))
        ));
    }

    /// A dismiss with the time the notices were shown leaves a notice
    /// that changed after it; without a time, or shown since, it goes.
    #[test]
    fn a_grant_notice_dismissed_as_shown_keeps_later_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut w, _, backend) = worker_on(tmp.path());
        let peer = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let notice = |w: &Worker, at_ms: u64| {
            w.req
                .store()
                .set_meta(
                    &format!("requester/grant_notice/{peer}"),
                    &serde_json::json!({
                        "peer": peer,
                        "at": "",
                        "at_ms": at_ms,
                        "changes": [{"agent_id": "research", "change": "mode2_added"}],
                    })
                    .to_string(),
                )
                .unwrap();
        };
        let dismiss = |w: &mut Worker, shown: Option<u64>| {
            ask(w, |c| Cmd::DismissGrant(peer.to_owned(), shown, c)).unwrap();
        };
        let left = || backend.grant_notices().unwrap();
        notice(&w, 5_000);
        // Shown before its last change: it stays, as it is.
        dismiss(&mut w, Some(4_999));
        assert_eq!(left().len(), 1);
        assert_eq!(left()[0].since_ms, 5_000);
        assert_eq!(left()[0].changes.len(), 1);
        // Shown at (or after) its last change: gone.
        dismiss(&mut w, Some(5_000));
        assert_eq!(left().len(), 0);
        // Nothing there: still fine.
        dismiss(&mut w, Some(5_000));
        // Without a time, whatever it holds.
        notice(&w, u64::MAX);
        dismiss(&mut w, Some(u64::MAX - 1));
        assert_eq!(left().len(), 1);
        dismiss(&mut w, None);
        assert_eq!(left().len(), 0);
        // Not a device ID: the command's one error.
        assert!(matches!(
            ask(&mut w, |c| Cmd::DismissGrant("nobody".into(), Some(1), c)),
            Err(BackendError::Invalid(_))
        ));
    }

    /// #386: what the UI gets carries the facts beyond the task (`tasks()`,
    /// `task()`, every publish), and a task whose facts change without
    /// itself changing is published again: a follow-up makes the task it
    /// follows busy, a revoked grant blocks it.
    #[test]
    fn actions_reach_the_ui_and_follow_other_tasks_and_the_grant() {
        use crate::model::WhyNot as W;
        let tmp = tempfile::tempdir().unwrap();
        let b = requester::peer_tests::B::new();
        requester::peer_tests::pin(tmp.path(), &b);
        let peer = b.id();
        let (mut w, seen, backend) = worker_on(tmp.path());
        grant_for(w.req.store(), &peer, "active");
        let parent = task_to(&peer, "p", TaskState::Completed, "2026-11-18T00:00:00Z");
        w.req.store().put_task(&parent).unwrap();
        w.load_last();
        w.agents_seen = w.agents_source();
        assert!(w.last["p"].actions.follow_up.allowed);

        // A follow-up goes out: it is published, and so is the task it
        // follows, at the same version, now busy.
        let mut child = task_to(&peer, "f", TaskState::Working, "2026-11-18T01:00:00Z");
        child.follow_up_of = Some("p".into());
        child.touch();
        w.req.store().put_task(&child).unwrap();
        w.publish_changes(&["f".into()]);
        let out = seen.take();
        let p = out
            .iter()
            .find(|t| t.local_id == "p")
            .expect("parent again");
        assert_eq!(p.version, parent.version);
        assert_eq!(p.actions.follow_up.why_not, Some(W::ConversationBusy));
        assert!(out.iter().any(|t| t.local_id == "f"));
        // Nothing changed since: nothing more.
        w.publish_changes(&["f".into()]);
        assert_eq!(seen.take().len(), 0);

        // Each computation has a higher rev than the one before.
        let rev_busy = p.actions_rev;
        assert!(rev_busy > 0);

        // A command's reply that is older than what is stored: its actions
        // are those of the stored task, with a newer rev.
        let stale_reply = w.req.store().task("f").unwrap().unwrap();
        let mut done = stale_reply.clone();
        done.state = Some(TaskState::Completed);
        done.touch();
        w.req.store().put_task(&done).unwrap();
        let reply = backend.with_actions(stale_reply.clone());
        assert_eq!(reply.version, stale_reply.version);
        assert_eq!(reply.actions.cancel.why_not, Some(W::AlreadyEnded));
        assert!(reply.actions_rev > rev_busy);
        w.publish_changes(&["f".into()]);
        let out = seen.take();
        // `p` is free again (its follow-up ended).
        let p = out
            .iter()
            .find(|t| t.local_id == "p")
            .expect("parent again");
        assert!(p.actions.follow_up.allowed);
        assert!(p.actions_rev > reply.actions_rev);
        // Busy again for the reads below.
        let mut again = task_to(&peer, "g", TaskState::Working, "2026-11-18T02:00:00Z");
        again.follow_up_of = Some("f".into());
        again.touch();
        w.req.store().put_task(&again).unwrap();
        w.publish_changes(&["g".into()]);
        seen.take();

        // The backend's own reads agree.
        let listed = backend.tasks().unwrap();
        let p = listed.iter().find(|t| t.local_id == "p").unwrap();
        assert_eq!(p.actions.follow_up.why_not, Some(W::ConversationBusy));
        assert_eq!(
            backend.task("g").unwrap().actions.send_again.why_not,
            Some(W::NotEnded)
        );

        // A row that isn't JSON doesn't stop a sweep of every task.
        w.req
            .store()
            .lock_for_tests()
            .execute(
                "INSERT INTO tasks (local_id, version, terminal, created_at, view, context_id) \
                 VALUES ('junk', 1, 1, '2026-11-18T00:00:00Z', 'not json', 'c1')",
                [],
            )
            .unwrap();

        // B revokes the grant: both tasks are published again with it.
        grant_for(w.req.store(), &peer, "revoked");
        w.check_agents();
        let out = seen.take();
        for id in ["p", "g"] {
            let t = out.iter().find(|t| t.local_id == id).expect(id);
            assert_eq!(t.actions.follow_up.why_not, Some(W::GrantRevoked), "{id}");
        }
        assert_eq!(
            backend.task("p").unwrap().actions.follow_up.why_not,
            Some(W::GrantRevoked)
        );
        // Task-local actions alone would have allowed it.
        assert!(
            w.req
                .store()
                .task("p")
                .unwrap()
                .unwrap()
                .actions
                .follow_up
                .allowed,
            "the store alone knows only the task"
        );
    }

    /// #386: the connection is a fact of the actions: until the first
    /// connection and after a session ends, an attempt with files can't
    /// be re-run (and a follow-up still waits for it); each change of the
    /// connection publishes the tasks whose actions it changed.
    #[test]
    fn a_change_of_connection_republishes_what_needs_files() {
        use crate::model::{Attachment, WhyNot as W};
        let tmp = tempfile::tempdir().unwrap();
        let b = requester::peer_tests::B::new();
        requester::peer_tests::pin(tmp.path(), &b);
        let peer = b.id();
        let (mut w, seen, backend) = worker_on(tmp.path());
        grant_for(w.req.store(), &peer, "active");
        let mut t = task_to(&peer, "f", TaskState::Failed, "2026-11-18T00:00:00Z");
        t.reason = Some("interrupted".into());
        t.resubmittable = Some(true);
        t.attachments.push(Attachment {
            path: "/f".into(),
            name: "f".into(),
            size: 1,
            sha256: None,
        });
        t.touch();
        w.req.store().put_task(&t).unwrap();
        let plain = task_to(&peer, "p", TaskState::Completed, "2026-11-18T01:00:00Z");
        let mut plain = plain;
        plain.context_id = "c2".into();
        plain.touch();
        w.req.store().put_task(&plain).unwrap();
        w.load_last();
        assert_eq!(
            w.last["f"].actions.resubmit.why_not,
            Some(W::OfflineWithFiles),
            "not connected yet"
        );
        assert_eq!(w.last["f"].actions.follow_up.why_not, Some(W::CanResubmit));
        assert_eq!(
            backend.task("f").unwrap().actions.resubmit.why_not,
            Some(W::OfflineWithFiles)
        );

        // (online, f's resubmit why_not, published)
        let steps = [
            (true, None, true),
            (true, None, false),
            (false, Some(W::OfflineWithFiles), true),
            (false, Some(W::OfflineWithFiles), false),
        ];
        for (online, why_not, published) in steps {
            w.set_online(online);
            let out = seen.take();
            assert!(
                out.iter().all(|t| t.local_id == "f"),
                "only the one with files"
            );
            assert_eq!(!out.is_empty(), published, "online {online}");
            assert_eq!(w.last["f"].actions.resubmit.why_not, why_not);
            assert_eq!(w.last["f"].actions.follow_up.why_not, Some(W::CanResubmit));
            assert_eq!(
                backend.task("f").unwrap().actions.resubmit.why_not,
                why_not,
                "the backend's own reads agree"
            );
        }
    }

    /// The interleaving of round 3: the worker takes its rev, a command's
    /// reply then takes a later one but reads version N+1, and the worker
    /// publishes N+2. The UI's key (`actions_version`, `actions_rev`) puts the
    /// worker's N+2 actions first. And a reply the worker didn't see is
    /// part of what it compares with: when the facts go back to what the
    /// worker last published, it publishes them again.
    #[test]
    fn a_later_reply_from_an_older_version_never_wins_and_never_strands_the_ui() {
        use crate::model::WhyNot as W;
        let tmp = tempfile::tempdir().unwrap();
        let b = requester::peer_tests::B::new();
        requester::peer_tests::pin(tmp.path(), &b);
        let peer = b.id();
        let (mut w, seen, backend) = worker_on(tmp.path());
        grant_for(w.req.store(), &peer, "active");
        let parent = task_to(&peer, "p", TaskState::Completed, "2026-11-18T00:00:00Z");
        w.req.store().put_task(&parent).unwrap();
        let mut child = task_to(&peer, "f", TaskState::Working, "2026-11-18T01:00:00Z");
        child.follow_up_of = Some("p".into());
        child.touch();
        w.req.store().put_task(&child).unwrap();
        w.load_last();
        w.agents_seen = w.agents_source();
        assert_eq!(
            w.last["p"].actions.follow_up.why_not,
            Some(W::ConversationBusy)
        );

        // Worker takes R1; the reply takes R2 > R1 and reads version N+1.
        let r1 = w.shared.next_rev();
        let reply = backend.with_actions(w.req.store().task("f").unwrap().unwrap());
        assert!(reply.actions_rev > r1);
        assert!(reply.actions.cancel.allowed, "N+1 is still working");
        // N+2: the task ended. The worker's view of it, with R1.
        let mut ended = w.req.store().task("f").unwrap().unwrap();
        ended.state = Some(TaskState::Completed);
        ended.touch();
        w.req.store().put_task(&ended).unwrap();
        let store = w.req.shared_store();
        let world = requester::ActionWorld::for_views(&w.dir, &store, std::slice::from_ref(&ended))
            .unwrap()
            .with_rev(r1);
        let mut event = ended.clone();
        world.apply(&mut event);
        assert!(event.actions_key() > reply.actions_key(), "N+2 wins");
        assert!(!event.actions.cancel.allowed);

        // The UI asks for `p` before the worker publishes `f`'s end: the
        // reply says `p` is free (the worker's baseline still says busy).
        let p_reply = backend.task("p").unwrap();
        assert!(p_reply.actions.follow_up.allowed);
        // A new follow-up makes `p` busy again before the worker looked: the
        // worker compares with the reply the UI holds, not its own baseline
        // (which already says busy), so `p` goes out.
        let mut next = task_to(&peer, "g", TaskState::Working, "2026-11-18T02:00:00Z");
        next.follow_up_of = Some("f".into());
        next.touch();
        w.req.store().put_task(&next).unwrap();
        w.publish_changes(&["g".into()]);
        let out = seen.take();
        let p = out.iter().find(|t| t.local_id == "p").expect("p again");
        assert_eq!(p.actions.follow_up.why_not, Some(W::ConversationBusy));
        assert!(p.actions_key() > p_reply.actions_key());
    }

    /// A fact that runs out by the clock (B's agent may still run a turn
    /// it couldn't stop) sets when the worker looks again.
    #[test]
    fn a_time_bound_fact_sets_when_to_look_again() {
        let tmp = tempfile::tempdir().unwrap();
        let b = requester::peer_tests::B::new();
        requester::peer_tests::pin(tmp.path(), &b);
        let (mut w, _seen, _backend) = worker_on(tmp.path());
        grant_for(w.req.store(), &b.id(), "active");
        w.load_last();
        assert!(w.actions_due.is_none());
        let mut t = task_to(&b.id(), "s", TaskState::Canceled, "2026-11-18T00:00:00Z");
        t.reason = Some("canceled_by_requester".into());
        t.runtime_may_continue = Some(true);
        t.updated_at = Timestamp::now().to_string();
        t.touch();
        w.req.store().put_task(&t).unwrap();
        w.load_last();
        let due = w.actions_due.expect("due");
        assert!(due > Instant::now() + Duration::from_secs(60));
        assert!(
            due <= Instant::now() + Duration::from_millis(requester::MAY_CONTINUE_FOR_MS + 1000)
        );
        assert_eq!(
            w.last["s"].actions.follow_up.why_not,
            Some(crate::model::WhyNot::RuntimeMayContinue)
        );
    }

    #[cfg(unix)]
    #[test]
    fn only_a_surely_missing_peer_file_counts_as_unpaired() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let id: DeviceId = "LSC0DxfQhAr30jXK7jQZpi_uLhT2_fp5u4CR37yAXv0"
            .parse()
            .unwrap();
        assert_eq!(surely_unpaired(&dir, &id), Some(true));
        std::fs::write(dir.join(format!("{id}.json")), "{}").unwrap();
        assert_eq!(
            surely_unpaired(&dir, &id),
            Some(false),
            "a file, even a bad one"
        );
        std::fs::remove_file(dir.join(format!("{id}.json"))).unwrap();
        // A folder that can't be listed (the file reads as missing): can't tell.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o300)).unwrap();
        let unlistable = surely_unpaired(&dir, &id);
        // Nor when the file can't even be looked up.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let unreadable = surely_unpaired(&dir, &id);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(unlistable, None);
        assert_eq!(unreadable, None);
        assert_eq!(surely_unpaired(&dir, &id), None, "folder gone");
    }

    /// Run one backend call the way the app does: the caller waits on its
    /// own thread while the worker takes the command.
    fn call<T: Send>(
        w: &mut Worker,
        backend: &RelayBackend,
        f: impl FnOnce(&RelayBackend) -> T + Send,
    ) -> T {
        std::thread::scope(|s| {
            let caller = s.spawn(|| f(backend));
            let cmd = w.rx.blocking_recv().expect("a command");
            w.handle(cmd);
            caller.join().unwrap()
        })
    }

    /// A re-verification call's outcome is in `reverifications()` by the
    /// time the call returns: start then list holds the new one (the
    /// same view the call returned), and so for cancel and dismiss.
    #[test]
    fn a_reverification_is_listed_as_soon_as_its_call_returns() {
        use crate::model::ReverifyStage;
        let tmp = tempfile::tempdir().unwrap();
        let b = requester::peer_tests::B::new();
        requester::peer_tests::pin(tmp.path(), &b);
        let peer = b.id();
        let (mut w, _seen, backend) = worker_on(tmp.path());
        assert_eq!(backend.reverifications().unwrap(), Vec::new());

        // Start, then list at once.
        let (started, listed) = call(&mut w, &backend, |b| {
            let started = b.reverify_start(peer.as_str());
            (started, b.reverifications().unwrap())
        });
        let started = started.unwrap();
        assert_eq!(started.device_id, peer.as_str());
        assert_eq!(started.stage, ReverifyStage::WaitingForPeer);
        assert!(started.expires_at.is_some());
        assert_eq!(listed, vec![started.clone()]);

        // A second start is refused and leaves the list as it was.
        let (again, listed) = call(&mut w, &backend, |b| {
            let again = b.reverify_start(peer.as_str());
            (again, b.reverifications().unwrap())
        });
        assert!(again.is_err());
        assert_eq!(listed, vec![started]);

        // Cancel: ended in the list at once. Dismiss: gone at once.
        let session = listed[0].session.clone();
        let listed = call(&mut w, &backend, |b| {
            b.reverify_cancel(peer.as_str(), &session).unwrap();
            b.reverifications().unwrap()
        });
        assert!(matches!(
            &listed[0].stage,
            ReverifyStage::Done { outcome, .. } if outcome == "cancelled"
        ));
        assert_eq!(listed[0].expires_at, None);
        let listed = call(&mut w, &backend, |b| {
            b.reverify_dismiss(peer.as_str(), &session).unwrap();
            b.reverifications().unwrap()
        });
        assert_eq!(listed, Vec::new());
    }

    /// Cancel and dismiss name the session the user was shown: with
    /// another session's ID they do nothing and are refused with a code;
    /// a running session isn't dismissed, an ended one isn't cancelled.
    #[test]
    fn cancel_and_dismiss_of_another_session_are_refused_with_a_code() {
        use crate::model::ReverifyStage;
        let tmp = tempfile::tempdir().unwrap();
        let b = requester::peer_tests::B::new();
        requester::peer_tests::pin(tmp.path(), &b);
        let peer = b.id();
        let (mut w, _seen, backend) = worker_on(tmp.path());
        let stale = "019a9b00-0000-7000-8000-0000000000aa";
        let started = call(&mut w, &backend, |b| b.reverify_start(peer.as_str())).unwrap();
        let queued = w.req.store().outbox_pending().unwrap().len();

        // The code it was refused with, and the list afterwards.
        let refused = |w: &mut Worker, cancel: bool, session: &str| {
            let (r, listed) = call(w, &backend, |b| {
                let r = if cancel {
                    b.reverify_cancel(peer.as_str(), session)
                } else {
                    b.reverify_dismiss(peer.as_str(), session)
                };
                (r, b.reverifications().unwrap())
            });
            let e = r.expect_err("refused");
            assert_ne!(e.to_string(), "");
            (e.code(), listed)
        };
        // A stale session: nothing cancelled, nothing sent.
        let (code, listed) = refused(&mut w, true, stale);
        assert_eq!(code, Some("reverify_session_mismatch"));
        assert_eq!(listed, vec![started.clone()]);
        assert_eq!(listed[0].stage, ReverifyStage::WaitingForPeer);
        assert_eq!(w.req.store().outbox_pending().unwrap().len(), queued);
        let (code, listed) = refused(&mut w, false, stale);
        assert_eq!(code, Some("reverify_session_mismatch"));
        assert_eq!(listed, vec![started.clone()]);
        // Running: not dismissed.
        let (code, listed) = refused(&mut w, false, &started.session);
        assert_eq!(code, Some("reverify_running"));
        assert_eq!(listed, vec![started.clone()]);

        // Its own ID cancels it; then it has ended.
        call(&mut w, &backend, |b| {
            b.reverify_cancel(peer.as_str(), &started.session)
        })
        .unwrap();
        let (code, listed) = refused(&mut w, true, &started.session);
        assert_eq!(code, Some("reverify_not_running"));
        assert!(matches!(listed[0].stage, ReverifyStage::Done { .. }));
        // Ended: a stale ID doesn't dismiss it, its own does.
        let (code, listed) = refused(&mut w, false, stale);
        assert_eq!(code, Some("reverify_session_mismatch"));
        assert_eq!(listed.len(), 1);
        let listed = call(&mut w, &backend, |b| {
            b.reverify_dismiss(peer.as_str(), &started.session).unwrap();
            b.reverifications().unwrap()
        });
        assert_eq!(listed, Vec::new());
    }

    /// A re-verification's deadline holds while the app is not connected
    /// (no relay, or pairing has the connection): the loop that serves the
    /// UI then ends the session when it runs out, waking for it, and
    /// publishes that.
    #[test]
    fn a_deadline_is_enforced_while_not_connected() {
        use crate::model::ReverifyStage;
        const MINUTE_MS: i64 = 60_000;
        let tmp = tempfile::tempdir().unwrap();
        let b = requester::peer_tests::B::new();
        requester::peer_tests::pin(tmp.path(), &b);
        let peer = b.id();
        let (mut w, _seen, backend) = worker_on(tmp.path());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let timed_out = |v: &[crate::model::ReverifyView]| {
            matches!(
                &v[0].stage,
                ReverifyStage::Done { outcome, by_peer: false, flagged: false, .. }
                    if outcome == "timeout"
            )
        };

        // Already past its deadline when the loop comes round.
        call(&mut w, &backend, |b| b.reverify_start(peer.as_str())).unwrap();
        requester::tests::advance_clock(15 * MINUTE_MS + 1);
        assert!(matches!(
            rt.block_on(w.serve(Duration::from_millis(50))),
            End::Again
        ));
        let listed = backend.reverifications().unwrap();
        assert!(timed_out(&listed), "{listed:?}");
        assert_eq!(listed[0].expires_at, None);

        // Running out while the loop waits: it wakes for the deadline,
        // well before its own look at the clock would be due.
        let session = listed[0].session.clone();
        call(&mut w, &backend, |b| {
            b.reverify_dismiss(peer.as_str(), &session)
        })
        .unwrap();
        call(&mut w, &backend, |b| b.reverify_start(peer.as_str())).unwrap();
        requester::tests::advance_clock(15 * MINUTE_MS - 300);
        assert_eq!(
            backend.reverifications().unwrap()[0].stage,
            ReverifyStage::WaitingForPeer
        );
        let waited = std::time::Instant::now();
        rt.block_on(async {
            // Nothing else is due for seconds; stop once it has ended.
            let serve = w.serve(Duration::from_secs(4));
            tokio::pin!(serve);
            loop {
                tokio::select! {
                    _ = &mut serve => break,
                    () = tokio::time::sleep(Duration::from_millis(20)) => {
                        let ended = lock(&backend.shared.reverify)
                            .first()
                            .is_some_and(|v| matches!(v.stage, ReverifyStage::Done { .. }));
                        if ended {
                            break;
                        }
                    }
                }
            }
        });
        assert!(waited.elapsed() < Duration::from_secs(3), "woke for it");
        let listed = backend.reverifications().unwrap();
        assert!(timed_out(&listed), "{listed:?}");
    }

    /// Notes, each time the re-verifications are published, whether the
    /// call that caused it had been answered already.
    struct Order {
        reply: Mutex<std_mpsc::Receiver<BackendResult<crate::model::ReverifyView>>>,
        answered_first: Mutex<Vec<bool>>,
        published: Mutex<Vec<Vec<crate::model::ReverifyView>>>,
    }

    impl EventSink for Order {
        fn task_updated(&self, _: Option<&TaskView>, _: &TaskView) {}

        fn reverify_changed(&self, views: &[crate::model::ReverifyView]) {
            lock(&self.answered_first).push(lock(&self.reply).try_recv().is_ok());
            lock(&self.published).push(views.to_vec());
        }
    }

    /// The order itself: `reverify_start` publishes the new
    /// re-verification (the list and the event) and only then answers, so
    /// no caller can read the old list after the answer.
    #[test]
    fn reverify_start_publishes_before_it_answers() {
        let tmp = tempfile::tempdir().unwrap();
        let b = requester::peer_tests::B::new();
        requester::peer_tests::pin(tmp.path(), &b);
        let peer = b.id();
        let (mut w, _seen, backend) = worker_on(tmp.path());
        let (tx, rx) = std_mpsc::channel();
        let order = Arc::new(Order {
            reply: Mutex::new(rx),
            answered_first: Mutex::new(Vec::new()),
            published: Mutex::new(Vec::new()),
        });
        *lock(&w.shared.sink) = Some(Arc::clone(&order) as Arc<dyn EventSink>);
        w.handle(Cmd::ReverifyStart(
            peer.as_str().to_owned(),
            Call {
                reply: tx,
                state: Arc::new(AtomicU8::new(PENDING)),
            },
        ));
        assert_eq!(
            *lock(&order.answered_first),
            [false],
            "published once, before the answer"
        );
        let started = lock(&order.reply)
            .try_recv()
            .expect("answered")
            .expect("started");
        assert_eq!(*lock(&order.published), [vec![started.clone()]]);
        assert_eq!(backend.reverifications().unwrap(), vec![started]);
    }

    #[test]
    fn a_call_the_caller_gave_up_on_never_runs() {
        let (tx, rx) = std_mpsc::channel::<BackendResult<u8>>();
        let state = Arc::new(AtomicU8::new(ABANDONED));
        let mut ran = false;
        Call { reply: tx, state }.run(|| {
            ran = true;
            Ok(1)
        });
        assert!(!ran);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn a_pending_call_runs_once_and_can_no_longer_be_abandoned() {
        let (tx, rx) = std_mpsc::channel::<BackendResult<u8>>();
        let state = Arc::new(AtomicU8::new(PENDING));
        Call {
            reply: tx,
            state: Arc::clone(&state),
        }
        .run(|| Ok(7));
        assert_eq!(rx.try_recv().unwrap().unwrap(), 7);
        assert!(
            state
                .compare_exchange(PENDING, ABANDONED, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        );
    }

    /// #417: a save waits for a housekeeping pass already under way
    /// (which may be minting) before it goes on.
    #[test]
    fn a_save_waits_for_a_pass_under_way() {
        let shared = Arc::new(Shared::default());
        shared.key_pass.store(true, Ordering::SeqCst);
        let ender = {
            let shared = Arc::clone(&shared);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(300));
                shared.key_pass.store(false, Ordering::SeqCst);
            })
        };
        let started = std::time::Instant::now();
        let hold = KeySaveHold::start(&shared);
        assert!(
            started.elapsed() >= Duration::from_millis(250),
            "the save did not wait for the pass"
        );
        ender.join().unwrap();
        // And a pass starting now stands back, until the hold is gone.
        assert!(KeyPass::start(&shared).is_none());
        shared.key_pass.store(false, Ordering::SeqCst);
        drop(hold);
        assert!(KeyPass::start(&shared).is_some());
    }

    /// #417: a pass that stands back for a save keeps what it was told
    /// (the key was changed) and counts as having looked, so a due disable
    /// retry doesn't keep it due for the whole save.
    #[tokio::test]
    async fn a_pass_that_stands_back_keeps_the_flags_and_counts_as_looked() {
        let dir = tempfile::tempdir().unwrap();
        let (mut w, _seen, _backend) = worker_on(dir.path());
        w.shared.keys_changed.store(true, Ordering::SeqCst);
        w.keys_now = true;
        let before = Instant::now() - Duration::from_secs(60);
        w.keys_ran_at = before;
        let hold = KeySaveHold::start(&w.shared);
        assert!(w.service_keys(None).await.is_ok());
        assert!(
            w.shared.keys_changed.load(Ordering::SeqCst),
            "the change was lost"
        );
        assert!(!w.keys_now);
        assert!(w.keys_ran_at > before, "not counted as looked");
        assert!(w.keys_next > Instant::now(), "due again at once");
        drop(hold);
        assert!(w.service_keys(None).await.is_ok());
        assert!(
            !w.shared.keys_changed.load(Ordering::SeqCst),
            "the pass after the save took the change"
        );
    }

    /// A worker with "use my key automatically" on and a management key
    /// file in place that it has not read yet.
    fn auto_pay_worker_with_unread_key(dir: &Path) -> Worker {
        let (mut w, _seen, _backend) = worker_on(dir);
        let p = batonly_core::grant::Mode2Provider::OpenRouter;
        ask(&mut w, |c| Cmd::SetAutoPay(p, Some("0.40".into()), None, c)).unwrap();
        // Not a real key.
        std::fs::write(dir.join("no-key"), "sk-or-v1-test-0123456789abwxyz").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(dir.join("no-key"), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        assert!(!w.req.can_mint(), "the key was read already");
        w
    }

    /// #957 (N3): the automatic send leaves the keys alone while a
    /// management key save is under way, and takes the pass back after.
    #[tokio::test]
    async fn the_automatic_send_stands_back_for_a_key_save() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = auto_pay_worker_with_unread_key(dir.path());
        w.shared.keys_changed.store(true, Ordering::SeqCst);
        let hold = KeySaveHold::start(&w.shared);
        w.auto_pay_tick().await;
        assert!(!w.req.can_mint(), "keys were read during the save");
        assert!(
            w.shared.keys_changed.load(Ordering::SeqCst),
            "the change was lost"
        );
        drop(hold);
        w.auto_pay_tick().await;
        assert!(w.req.can_mint(), "the key was not read after the save");
    }

    /// #957 (N3): the keys are read again before an automatic send only
    /// when a management key was saved or removed, not on every tick.
    #[tokio::test]
    async fn the_automatic_send_reads_keys_only_after_a_change() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = auto_pay_worker_with_unread_key(dir.path());
        w.auto_pay_tick().await;
        assert!(!w.req.can_mint(), "keys were read without a change");
        w.shared.keys_changed.store(true, Ordering::SeqCst);
        w.auto_pay_tick().await;
        assert!(w.req.can_mint(), "the changed key was not read");
    }

    /// #957 (N3): with the setting off, a tick reads nothing.
    #[tokio::test]
    async fn the_automatic_send_does_nothing_with_the_setting_off() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = auto_pay_worker_with_unread_key(dir.path());
        let p = batonly_core::grant::Mode2Provider::OpenRouter;
        ask(&mut w, |c| Cmd::SetAutoPay(p, None, None, c)).unwrap();
        w.shared.keys_changed.store(true, Ordering::SeqCst);
        w.auto_pay_tick().await;
        assert!(!w.req.can_mint(), "keys were read with the setting off");
    }
}
