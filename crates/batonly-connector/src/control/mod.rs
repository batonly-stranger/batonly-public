//! B's control socket (#387, PR E, slice E1; ui-contract.md § 5.1 to
//! § 5.3): how B's app and CLI reach the running connector.
//!
//! - [`path`]: where the socket lives, the folder checks, the bind (0600
//!   from its first reachable moment) and the pointer file
//!   `connector/control.path`.
//! - [`frame`]: one JSON object per line, the request and `hello` shapes,
//!   the refusal line.
//! - [`server`]: the same-user check on every connection, the whole-socket
//!   limits, and the ops: `hello`, `status.get`, `approvals.list`, (from
//!   E2b) every op of the executor's table but `test.*`, through the
//!   command queue (D8), each with its own allow-list of `params`, and
//!   (from F1) `events.subscribe`, which streams the daemon's event log
//!   ([`crate::daemon::events`]), and (from G1) `activity.list`,
//!   `peers.list`, `grants.list` ([`crate::daemon::lists`]) and
//!   `command.status`, (from G2) `grant.preview`, which the daemon
//!   answers through [`GrantPreviewer`], and (from H1) `config.get` and
//!   `config.diff` ([`crate::daemon::config_ops`]). Every other op is
//!   `unknown_command`.
//!
//! On Unix the endpoint is the socket; on Windows (slice E2c) the named
//! pipe `\\.\pipe\batonly-connector-<h>` ([`path::pipe_name`]), whose
//! instances, access list and same-user checks are in `batonly-winpipe`.
//! Both run the same [`server::Server`] over their own [`server::Accept`].
//! The daemon starts the server once it holds `daemon.lock` ([`start`])
//! and stops it first at a clean stop ([`Running::shutdown`]), which
//! removes the pointer file and, on Unix, the socket (a pipe goes when its
//! last handle closes).

#[cfg(test)]
mod doc_methods_tests;
pub(crate) mod frame;
pub(crate) mod path;
pub(crate) mod server;
#[cfg(all(test, unix))]
mod tests;
#[cfg(test)]
mod tests_pipe;

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use crate::daemon::DaemonLock;
use batonly_core::types::{DeviceId, Timestamp};
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::daemon::activity::ActivityQuery;
use crate::daemon::events::EventLog;
use crate::daemon::status::StatusBoard;
use crate::daemon::wire::WireStore;
#[cfg(unix)]
use server::OsPeer;
use server::{Backend, CommandStatus, HelloInfo, Limits, Server};

/// A `grant.preview` answer on its way: the result (without `seq`) or the
/// refusal (without `id`).
pub(crate) type PreviewFuture = Pin<Box<dyn Future<Output = Result<Value, Value>> + Send>>;

/// The running daemon's `grant.preview` (#387 PR G2): the peer and the
/// body's `spec` (absent: `None`). It needs the daemon's memory (its
/// agents, modes, peers and runtime), so the daemon hands it to the socket.
pub(crate) type GrantPreviewer =
    Arc<dyn Fn(DeviceId, Option<Value>) -> PreviewFuture + Send + Sync>;

/// The daemon's side of the socket: its own connection to the wire store
/// (the same `commands` table the CLI's file queue uses), the executor's
/// wake-up, and the sink's "a command started or finished".
pub(crate) struct DaemonLink {
    data_dir: PathBuf,
    wire: WireStore,
    wake: Arc<Notify>,
    done: Arc<Notify>,
    /// The daemon's event log (#387 PR F1): its `boot` is this start's.
    events: Arc<EventLog>,
    /// The daemon's status board (#387 PR F2): the relay, the runtime, the
    /// warnings, the memory-only counts and `restart_needed`.
    board: Arc<StatusBoard>,
    started_at: Timestamp,
    started: Instant,
    /// `grant.preview`, when the daemon gave it ([`Self::with_preview`]).
    preview: Option<GrantPreviewer>,
    /// The daemon's open invitation, for `pair.state`
    /// ([`Self::with_pair_slot`]).
    pair: Arc<crate::daemon::pair_invite::Slot>,
    /// The links `invite.make` made and nobody took yet, for `invite.link`
    /// ([`Self::with_invite_links`]).
    invite_links: Arc<crate::daemon::invites_ctl::Links>,
    /// The pages the lookup tool opened, per card, for `lookup.opened`
    /// ([`Self::with_lookup_counts`]).
    lookups: Arc<crate::daemon::lookup_count::LookupCounts>,
    /// Web search's key and state (C63), when the daemon gave it
    /// ([`Self::with_web_search`]).
    web_search: Option<Arc<crate::daemon::web_search::WebSearch>>,
    /// The home's public addresses (C74), when the daemon gave them
    /// ([`Self::with_home`]).
    home: Option<Arc<crate::daemon::home_addresses::HomeAddresses>>,
    /// "Check again" for friends' cards (C16 part 4), when the connector
    /// serves them ([`Self::with_friends_check`]).
    friends_check: Option<Arc<crate::daemon::friends_check::FriendsCheck>>,
    /// The connector runs on a `--config` file other than the data
    /// directory's: the config reads are refused
    /// ([`Self::with_other_config_file`]).
    other_config_file: bool,
    /// The names the agents' cards give their skills (C46,
    /// [`Self::with_card_names`]).
    card_names: Arc<crate::owner_window::CardNames>,
    /// The connector's own device key, for `status.get`'s
    /// `connector.device_id` ([`Self::with_device`]).
    device: Option<crate::identity_handle::IdentityHandle>,
    /// Whether the six-word check is offered to friends in a browser, for
    /// `peers.list`'s `browser_check` (C40, [`Self::with_browser_check`]).
    browser_check: bool,
}

impl DaemonLink {
    /// # Errors
    ///
    /// The wire store cannot be opened.
    pub(crate) fn new(
        data_dir: &Path,
        wake: Arc<Notify>,
        done: Arc<Notify>,
        events: Arc<EventLog>,
        board: Arc<StatusBoard>,
    ) -> Result<Self, crate::daemon::wire::WireError> {
        let wire = WireStore::open(&crate::daemon::connector_dir(data_dir).join("wire.sqlite"))?;
        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            wire,
            wake,
            done,
            events,
            board,
            started_at: Timestamp::now(),
            started: Instant::now(),
            preview: None,
            pair: Arc::default(),
            invite_links: Arc::default(),
            lookups: Arc::default(),
            web_search: None,
            home: None,
            friends_check: None,
            other_config_file: false,
            card_names: Arc::default(),
            device: None,
            browser_check: crate::invites::six_words::BROWSER_SIX_WORD_CHECK,
        })
    }

    /// Whether the daemon offers the six-word check to friends in a browser
    /// (C40): the daemon's own answer, never a second copy of the switch.
    #[must_use]
    pub(crate) fn with_browser_check(mut self, on: bool) -> Self {
        self.browser_check = on;
        self
    }

    /// Serve `grant.preview` through `p` (without it the op is refused
    /// `unknown_command`).
    #[must_use]
    pub(crate) fn with_preview(mut self, p: GrantPreviewer) -> Self {
        self.preview = Some(p);
        self
    }

    /// Serve `pair.state` from `slot`.
    #[must_use]
    pub(crate) fn with_pair_slot(mut self, slot: Arc<crate::daemon::pair_invite::Slot>) -> Self {
        self.pair = slot;
        self
    }

    /// Serve `invite.link` from `links`.
    #[must_use]
    pub(crate) fn with_invite_links(
        mut self,
        links: Arc<crate::daemon::invites_ctl::Links>,
    ) -> Self {
        self.invite_links = links;
        self
    }

    /// Count `lookup.opened` in `counts` (C26).
    #[must_use]
    pub(crate) fn with_lookup_counts(
        mut self,
        counts: Arc<crate::daemon::lookup_count::LookupCounts>,
    ) -> Self {
        self.lookups = counts;
        self
    }

    /// Serve `lookup.home_addresses` from `home` (C74).
    #[must_use]
    pub(crate) fn with_home(
        mut self,
        home: Arc<crate::daemon::home_addresses::HomeAddresses>,
    ) -> Self {
        self.home = Some(home);
        self
    }

    /// Serve the web search ops from `w` (C63).
    #[must_use]
    pub(crate) fn with_web_search(mut self, w: Arc<crate::daemon::web_search::WebSearch>) -> Self {
        self.web_search = Some(w);
        self
    }

    /// Serve `friends.check` from `c` (C16 part 4); with none it is
    /// refused `friends_not_served`.
    #[must_use]
    pub(crate) fn with_friends_check(
        mut self,
        c: Option<Arc<crate::daemon::friends_check::FriendsCheck>>,
    ) -> Self {
        self.friends_check = c;
        self
    }

    /// Name cards in `approvals.list` and `activity.list` by `names`
    /// (C46).
    #[must_use]
    pub(crate) fn with_card_names(mut self, names: Arc<crate::owner_window::CardNames>) -> Self {
        self.card_names = names;
        self
    }

    /// `status.get` says this device ID (read at each call: a key change
    /// changes it). The app refuses its own computer's invite links with it
    /// (C53, ui-contract.md § 2.2.2).
    pub(crate) fn with_device(mut self, keys: crate::identity_handle::IdentityHandle) -> Self {
        self.device = Some(keys);
        self
    }

    /// With `other`, `config.get` and `config.diff` are refused
    /// ([`crate::daemon::config_ops::other_file`]).
    #[must_use]
    pub(crate) fn with_other_config_file(mut self, other: bool) -> Self {
        self.other_config_file = other;
        self
    }

    /// `store_error`: the detail goes to the connector's log only, never
    /// to the client (it can name a store path).
    fn store_error(e: &impl std::fmt::Display) -> Value {
        batonly_core::elog!("batonly-connector: control socket: store: {e}");
        frame::refusal(
            None,
            frame::code::STORE_ERROR,
            "the connector's store could not be read or written",
            json!({}),
        )
    }
}

impl DaemonLink {
    fn own_config_file(&self) -> Result<(), Value> {
        if self.other_config_file {
            return Err(Self::config_error(crate::daemon::config_ops::other_file()));
        }
        Ok(())
    }

    fn config_error(e: crate::daemon::config_ops::OpError) -> Value {
        match e {
            crate::daemon::config_ops::OpError::Store(e) => Self::store_error(&e),
            crate::daemon::config_ops::OpError::Refused(v) => v,
        }
    }
}

impl Backend for DaemonLink {
    fn hello(&self) -> HelloInfo {
        HelloInfo {
            connector_version: env!("CARGO_PKG_VERSION").to_owned(),
            boot: self.events.boot().to_owned(),
            started_at: self.started_at.to_string(),
            restart_needed: self.board.restart_needed(),
        }
    }

    fn status(&self) -> Result<Value, Value> {
        let paused = crate::daemon::activity::sharing_paused(&self.data_dir)
            .map_err(|e| Self::store_error(&e))?;
        let mut rest = crate::daemon::status::read(&self.board, &self.data_dir, &self.wire)
            .map_err(|e| Self::store_error(&e))?;
        let multiple = rest
            .remove("multiple_requesters")
            .unwrap_or(Value::Bool(false));
        let h = self.hello();
        let mut v = json!({
            "connector": {
                "running": true,
                "version": h.connector_version,
                "boot": h.boot,
                "started_at": h.started_at,
                "restart_needed": h.restart_needed,
                "pid": std::process::id(),
                "uptime_s": self.started.elapsed().as_secs(),
                "device_id": self.device.as_ref().map(|k| k.device_id().as_str().to_owned()),
            },
            "sharing": {
                "paused_since": paused.map(|t| t.to_string()),
                "multiple_requesters": multiple,
            },
        });
        if let Value::Object(m) = &mut v {
            m.extend(rest);
        }
        Ok(v)
    }

    fn paused(&self) -> Result<bool, Value> {
        crate::daemon::activity::sharing_paused(&self.data_dir)
            .map(|p| p.is_some())
            .map_err(|e| Self::store_error(&e))
    }

    fn sharing_after(&self, n: i64) -> Result<bool, Value> {
        self.wire
            .command_with_op_prefix_after(n, "sharing.")
            .map_err(|e| Self::store_error(&e))
    }

    fn approvals(&self) -> Result<Vec<Value>, Value> {
        let mut items =
            crate::daemon::pending_approvals(&self.data_dir).map_err(|e| Self::store_error(&e))?;
        // Oldest deadline first; those without one last, oldest wait first.
        items.sort_by_key(|a| (a.deadline.is_none(), a.deadline, a.wait_started));
        // C46: the card's name and the person.
        let people = crate::owner_window::People::read(&self.data_dir);
        items
            .iter()
            .map(|a| {
                let mut v = serde_json::to_value(a).map_err(|e| Self::store_error(&e))?;
                if let Value::Object(m) = &mut v {
                    crate::owner_window::fill_item(m, &self.card_names, &people);
                }
                Ok(v)
            })
            .collect()
    }

    fn activity(&self, query: ActivityQuery) -> Result<Value, Value> {
        let mut m = crate::daemon::lists::activity(&self.data_dir, query, Timestamp::now())
            .map_err(|e| Self::store_error(&e))?;
        // C46: the card's name and the person.
        let people = crate::owner_window::People::read(&self.data_dir);
        crate::owner_window::fill_activity(&mut m, &self.card_names, &people);
        Ok(Value::Object(m))
    }

    fn peers(&self) -> Result<Value, Value> {
        crate::daemon::lists::peers(&self.data_dir, self.browser_check)
            .map(Value::Object)
            .map_err(|e| Self::store_error(&e))
    }

    fn notices(&self) -> Result<Value, Value> {
        crate::daemon::owner_notices::list(&self.data_dir)
            .map(Value::Object)
            .map_err(|e| Self::store_error(&e))
    }

    fn reverify_view(&self, peer: &DeviceId) -> Result<Value, Value> {
        let view = crate::daemon::reverify::view(&self.data_dir, peer)
            .map_err(|e| Self::store_error(&e))?;
        Ok(json!({
            "peer": peer,
            "check": view.as_ref().map(crate::daemon::reverify::check_value),
        }))
    }

    fn grants(&self) -> Result<Value, Value> {
        crate::daemon::lists::grants(&self.data_dir, &self.wire, self.board.now())
            .map(Value::Object)
            .map_err(|e| Self::store_error(&e))
    }

    fn config_get(&self) -> Result<Value, Value> {
        self.own_config_file()?;
        crate::daemon::config_ops::get(&self.data_dir).map_err(Self::config_error)
    }

    fn config_diff(&self, patch: &Value) -> Result<Value, Value> {
        self.own_config_file()?;
        crate::daemon::config_ops::diff(&self.data_dir, patch).map_err(Self::config_error)
    }

    fn grant_preview(&self, peer: DeviceId, spec: Option<Value>) -> PreviewFuture {
        match &self.preview {
            Some(p) => p(peer, spec),
            None => server::no_preview(),
        }
    }

    fn lookup_opened(&self, agent: &str) -> Value {
        json!({"counted": self.lookups.opened(agent)})
    }

    fn lookup_paused(&self, agent: &str, why: crate::lookup::paused::Paused) -> Value {
        json!({"marked": self.lookups.paused(agent, why)})
    }

    fn home_addresses(&self) -> Result<Value, Value> {
        let refused = || {
            frame::refusal(
                None,
                crate::daemon::cmd_code::COMMAND_FAILED,
                "the connector does not know the home's addresses now",
                json!({}),
            )
        };
        let Some(home) = &self.home else {
            return Err(refused());
        };
        // Called on a blocking thread (`read_op`): the network is read on a
        // runtime of its own here.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| refused())?;
        let view = rt
            .block_on(home.view_now(&crate::lookup::net::SystemNet))
            .ok_or_else(refused)?;
        serde_json::to_value(view).map_err(|_| refused())
    }

    fn web_search(
        &self,
        op: &str,
        params: &serde_json::Map<String, Value>,
    ) -> Result<Value, Value> {
        let Some(w) = &self.web_search else {
            return Err(frame::refusal(
                None,
                crate::daemon::cmd_code::UNKNOWN_COMMAND,
                "the connector does not serve this op on its control socket",
                json!({}),
            ));
        };
        let text = |k: &str| params.get(k).and_then(Value::as_str).unwrap_or_default();
        let confirmed = params.get("confirmed") == Some(&Value::Bool(true));
        match op {
            "websearch.state" => w.state(),
            // Called on a blocking thread (`read_op`): the check with
            // Tavily runs on a runtime of its own here, whatever runtime
            // the socket runs on.
            "websearch.key.set" => match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt.block_on(w.set(text("key"), confirmed)),
                Err(e) => Err(Self::store_error(&e)),
            },
            "websearch.key.remove" => w.remove(confirmed),
            _ => {
                let outcome = crate::lookup::search::Outcome::from_word(text("outcome"));
                match (text("agent"), outcome) {
                    (agent, Some(o)) if !agent.is_empty() => Ok(w.searched(agent, o)),
                    _ => Err(frame::refusal(
                        None,
                        crate::daemon::cmd_code::BAD_REQUEST,
                        "`websearch.searched` needs `agent` and `outcome` (done, no_key, used_up or key_refused)",
                        json!({}),
                    )),
                }
            }
        }
    }

    fn friends_check(&self) -> Result<Value, Value> {
        use crate::daemon::friends_check as fc;
        let Some(c) = &self.friends_check else {
            return Err(frame::refusal(
                None,
                fc::CHECK_NOT_SERVED,
                crate::daemon::friends_check::NOT_SERVED_WHY,
                json!({}),
            ));
        };
        // Called on a blocking thread (`read_op`): the check runs on the
        // proxy's runtime.
        c.check_again_blocking().map_err(|(code, params)| {
            let why = if code == fc::CHECK_BUSY {
                "a check is running"
            } else {
                "checked a moment ago; try again in a little while"
            };
            frame::refusal(None, code, why, params)
        })
    }

    fn pair_state(&self) -> Value {
        self.pair.view()
    }

    fn invite_link(&self, id: &str, terminal: bool) -> Result<Value, Value> {
        self.invite_links.view(id, terminal)
    }

    fn command_status(&self, n: i64) -> Result<CommandStatus, Value> {
        let done = |w: &WireStore| w.command_result(n).map_err(|e| Self::store_error(&e));
        if let Some(r) = done(&self.wire)? {
            return Ok(CommandStatus::Done(r));
        }
        if self
            .wire
            .command_pending(n)
            .map_err(|e| Self::store_error(&e))?
        {
            return Ok(if crate::daemon::command_started(&self.wire, n) {
                CommandStatus::Running
            } else {
                CommandStatus::Waiting
            });
        }
        // Finished between the two reads, or no such row.
        Ok(done(&self.wire)?.map_or(CommandStatus::Unknown, CommandStatus::Done))
    }

    fn enqueue(&self, body: &Value) -> Result<i64, Value> {
        self.wire
            .enqueue_command(body, Timestamp::now())
            .map_err(|e| Self::store_error(&e))
    }

    fn result(&self, n: i64) -> Result<Option<Value>, Value> {
        self.wire
            .command_result(n)
            .map_err(|e| Self::store_error(&e))
    }

    fn started(&self, n: i64) -> bool {
        crate::daemon::command_started(&self.wire, n)
    }

    fn wake(&self) {
        self.wake.notify_one();
    }

    fn done(&self) -> &Notify {
        &self.done
    }

    fn events(&self) -> &EventLog {
        &self.events
    }
}

/// The running server: stop it with [`Self::shutdown`]; dropped without,
/// its task is aborted and the files stay (as at a crash: the next start
/// replaces the stale socket; a pipe goes with its handles).
pub(crate) struct Running {
    server: Arc<Server>,
    task: Option<tokio::task::JoinHandle<()>>,
    #[cfg(unix)]
    bound: path::Bound,
    data_dir: PathBuf,
}

impl Running {
    /// The socket's path.
    #[cfg(all(test, unix))]
    pub(crate) fn path(&self) -> &Path {
        &self.bound.path
    }

    /// Stop within [`Limits::stop_within`]: waiting requests are answered
    /// `connector_stopping`, connections close, the pointer file and (Unix)
    /// the socket are removed. On Windows the pipe's last instance closes
    /// with the server's task.
    pub(crate) async fn shutdown(mut self) {
        self.server.request_stop();
        if let Some(mut t) = self.task.take()
            && tokio::time::timeout(self.server.stop_within(), &mut t)
                .await
                .is_err()
        {
            t.abort();
        }
        // The pointer first: a client never reads a path whose socket is
        // already gone.
        path::remove_pointer(&self.data_dir);
        #[cfg(unix)]
        self.bound.remove();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

/// Why there is no socket: logged, and written to the pointer file.
fn no_socket(data_dir: &Path, why: &path::NoSocket) {
    batonly_core::elog!(
        "batonly-connector: running without a control socket: {why}; the CLI and the app use the file queue"
    );
    if let Err(e) = path::write_pointer(data_dir, &why.pointer()) {
        batonly_core::elog!("batonly-connector: control.path: {e}");
    }
}

/// Write the pointer file for the endpoint `text` and start serving on
/// `listener`: the part both transports share.
fn launch<A: server::Accept>(
    data_dir: &Path,
    backend: Arc<dyn Backend>,
    limits: Limits,
    listener: A,
    text: &str,
) -> (Arc<Server>, tokio::task::JoinHandle<()>) {
    let boot = backend.hello().boot;
    if let Err(e) = path::write_pointer(data_dir, &json!({"path": text, "boot": boot})) {
        batonly_core::elog!("batonly-connector: control.path: {e}");
    }
    let server = Server::new(limits, backend);
    let task = tokio::spawn(Arc::clone(&server).accept_loop(listener));
    (server, task)
}

/// Start the control socket for the connector holding `lock` (on its data
/// directory). A stale pointer file is removed first; with no usable path the
/// pointer file carries the code and the connector runs without a socket
/// (`None`).
#[cfg(unix)]
pub(crate) fn start(
    lock: &DaemonLock,
    backend: Arc<dyn Backend>,
    limits: Limits,
) -> Option<Running> {
    start_with(lock, backend, limits, Arc::new(OsPeer), &|k| {
        std::env::var_os(k)
    })
}

#[cfg(unix)]
pub(crate) fn start_with(
    lock: &DaemonLock,
    backend: Arc<dyn Backend>,
    limits: Limits,
    peers: Arc<dyn server::PeerUid>,
    env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> Option<Running> {
    let data_dir = lock.data_dir();
    let uid = rustix::process::geteuid().as_raw();
    path::remove_pointer(data_dir);
    let bound = path::socket_path(data_dir, uid, env).and_then(|(socket, fallback)| {
        if let Some(f) = &fallback {
            path::make_fallback(f, uid)?;
        }
        path::bind(&socket, uid, fallback, lock)
    });
    let (listener, bound) = match bound {
        Ok(b) => b,
        Err(why) => {
            no_socket(data_dir, &why);
            return None;
        }
    };
    let listener = match listener
        .set_nonblocking(true)
        .and_then(|()| tokio::net::UnixListener::from_std(listener))
    {
        Ok(l) => l,
        Err(e) => {
            bound.remove();
            no_socket(data_dir, &path::NoSocket::Io(e));
            return None;
        }
    };
    // `socket_path` refused a path that is not UTF-8; checked again here
    // so the pointer never names a mangled path.
    let Some(text) = bound.path.to_str() else {
        bound.remove();
        no_socket(data_dir, &path::NoSocket::NotUtf8);
        return None;
    };
    let accept = server::UnixAccept {
        listener,
        peers,
        uid,
    };
    let (server, task) = launch(data_dir, backend, limits, accept, text);
    Some(Running {
        server,
        task: Some(task),
        bound,
        data_dir: data_dir.to_path_buf(),
    })
}

/// Start the control pipe for the connector holding `lock` (Windows, PR
/// E2c): `\\.\pipe\batonly-connector-<h>`, its first instance made with
/// `FILE_FLAG_FIRST_PIPE_INSTANCE`, so a pipe of that name another process
/// made first is refused (`control_path_unsafe` with `pipe_taken`), never
/// joined. With no pipe the pointer file carries the code and the
/// connector runs without one (`None`). The lock is the proof that this is
/// the data directory's one connector.
#[cfg(windows)]
pub(crate) fn start(
    lock: &DaemonLock,
    backend: Arc<dyn Backend>,
    limits: Limits,
) -> Option<Running> {
    let data_dir = lock.data_dir();
    path::remove_pointer(data_dir);
    let made = path::pipe_name(data_dir).and_then(|name| {
        let (pipe, first) = batonly_winpipe::OwnerOnlyPipe::create_first(&name)
            .map_err(|e| path::pipe_refused(&name, e))?;
        let user = batonly_winpipe::current_user().map_err(path::NoSocket::Io)?;
        Ok((name, server::PipeAccept::new(pipe, first, user)))
    });
    let (name, accept) = match made {
        Ok(m) => m,
        Err(why) => {
            no_socket(data_dir, &why);
            return None;
        }
    };
    let (server, task) = launch(data_dir, backend, limits, accept, &name);
    Some(Running {
        server,
        task: Some(task),
        data_dir: data_dir.to_path_buf(),
    })
}
