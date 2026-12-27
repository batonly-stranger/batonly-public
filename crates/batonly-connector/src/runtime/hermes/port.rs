//! The gateway's A2A port to itself (hermes-NEW-1).
//!
//! On Windows the port must be the gateway's alone: the supervisor sends
//! there only while the OS's TCP tables show the verified gateway, and
//! nothing else, on it. [`PortWatch`] is that rule:
//!
//! - **Listeners** ([`PortWatch::listeners`], before every send): every
//!   listener on the port, on any address, must be the gateway's process,
//!   in one row (a second row, even under its pid, is shared, #573); a
//!   listener table that stays unreadable for
//!   [`LISTENERS_UNREADABLE_AFTER`] is `hermes_port_unreadable`.
//! - **Connections** ([`PortWatch::connection`], on every new connection,
//!   before a byte is written on it): the process that owns its far end
//!   must be the gateway's.
//! - **The gateway's process** is its pid and its start time
//!   ([`started_as_reported`]), in both checks: a pid the OS gave to a
//!   later process is another process.
//! - **A sighting** of anything else closes the port: nothing is sent
//!   there until it has been free of other processes for [`PORT_QUIET`].
//!   Another process that accepted a connection also restarts the gateway,
//!   once per closure, so it serves a new listener name and token. One
//!   that only listens does not, and neither does a connection that merely
//!   could not be shown to have reached the gateway: nothing was written
//!   on it, and a restart would only interrupt the turns in progress.
//! - **A gateway that is gone is not a sighting:** a connection without a
//!   row whose gateway could not be shown to run, or no longer listens, is refused
//!   and nothing else follows (the gateway exited between the connect and
//!   the read).
//! - **Nothing is taken for granted:** a table that cannot be read, a
//!   start time the OS does not give, or a connection that is not IPv4
//!   refuses that send.
//!
//! The tables come through [`PortTables`]: readers the supervisor's Windows
//! backend supplies (`batonly-winpipe`, `sysinfo`). The rule itself touches
//! no OS API, so it builds and is tested on every platform.

use std::net::SocketAddr;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::identity::{
    ConnRow, GateState, GatewayIdentity, GatewayRefusal, PortHolders, PortListener, accepting_pid,
    port_holders, started_as_reported,
};

/// After another process was seen on the gateway's port, how long the port
/// must be free of it before anything is sent there again.
pub const PORT_QUIET: Duration = Duration::from_secs(60);

/// How long after a connection had no row in the connection table the table
/// is read again, once (the row of a connection just made can lag).
pub const ROW_REREAD_AFTER: Duration = Duration::from_millis(10);

/// How long the IPv4 listener table may stay unreadable, with the gateway
/// otherwise ready, before the gate refuses with the coded
/// [`GatewayRefusal::PortUnreadable`] instead of reading "starting" (#573).
/// The core's readiness window (`runtime_not_ready_window_s`) is the same 60 s.
pub const LISTENERS_UNREADABLE_AFTER: Duration = Duration::from_secs(60);

/// The longest pause between two failed listener reads that still count as
/// one outage ([`LISTENERS_UNREADABLE_AFTER`]). The supervisor verifies
/// about every second, a round taking up to about 5 s (the identify and
/// status calls wait up to 2 s each), so 15 s leaves a margin.
pub const LISTENERS_UNREADABLE_GAP: Duration = Duration::from_secs(15);

/// A reader of one OS table.
pub type Rows<T> = Box<dyn Fn() -> Result<Vec<T>, String> + Send + Sync>;

/// What [`PortWatch`] reads the OS through.
pub struct PortTables {
    /// The IPv4 listening TCP sockets.
    pub listeners_v4: Rows<PortListener>,
    /// The IPv6 listening TCP sockets.
    pub listeners_v6: Rows<PortListener>,
    /// The IPv4 TCP connections, each end with the process that owns it.
    pub connections_v4: Rows<ConnRow>,
    /// When the process with this pid started, seconds since the Unix
    /// epoch; `None` when no such process runs or the OS will not say. A
    /// start time of 0 is no start time (what a process API gives for a
    /// process it could not open) and counts as `None`.
    pub started: Box<dyn Fn(u32) -> Option<u64> + Send + Sync>,
    /// Wait this long (before the connection table is read again).
    pub pause: Box<dyn Fn(Duration) + Send + Sync>,
    /// The time now.
    pub now: Box<dyn Fn() -> Instant + Send + Sync>,
}

impl std::fmt::Debug for PortTables {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortTables").finish_non_exhaustive()
    }
}

/// The gateway a check is made for.
#[derive(Debug, Clone, Copy)]
pub struct Bound<'a> {
    /// The gateway bound to the supervisor's current spawn.
    pub id: &'a GatewayIdentity,
    /// Gateways the connector started before this one (they may not have
    /// stopped yet): one of them on the port is named as such.
    pub earlier: &'a [GatewayIdentity],
    /// The home, for the refusal's words.
    pub home: &'a str,
}

/// What was seen on the port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    /// In the listener table: another process listens on the port, or the
    /// gateway's own holds a second row on it.
    Listening,
    /// In the connection table: another process owns the far end of a
    /// connection the connector made to the port.
    Accepted,
    /// A connection the connector made to the port had no row in the
    /// connection table, read twice, while the gateway ran and listened:
    /// it could not be shown to have reached the gateway. No process is
    /// named.
    Unshown,
}

/// What the supervisor does about a sighting: log it, record it for
/// `doctor`, and restart the gateway when `restart` says so. Returned for
/// the first sighting of a closure, and for the first [`Seen::Accepted`]
/// one of a closure that began otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// What was seen.
    pub seen: Seen,
    /// The port.
    pub port: u16,
    /// The other processes; none for [`Seen::Unshown`];
    /// [`super::identity::SECOND_SOCKET`] alone for a second listener row under the
    /// gateway's pid.
    pub pids: Vec<u32>,
    /// Those of `pids` that are earlier gateways of the connector.
    pub earlier: Vec<u32>,
    /// Restart the gateway: only ever for [`Seen::Accepted`].
    pub restart: bool,
}

/// The last sighting.
#[derive(Debug)]
struct Last {
    at: Instant,
    pids: Vec<u32>,
    earlier: Vec<u32>,
    /// Whether the gateway was restarted for this closure already.
    restarted: bool,
}

/// Why [`PortWatch::listeners`] last answered `Starting` without a verdict
/// on the port: logged when it begins, not on every ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Waiting {
    /// The listener table could not be read.
    Listeners,
    /// The OS did not say when the listening process started.
    StartTime,
}

#[derive(Debug, Default)]
struct State {
    /// The port the last verdict covered.
    port: Option<u16>,
    last: Option<Last>,
    /// The unreadable IPv6 table was logged.
    v6_warned: bool,
    /// What [`PortWatch::listeners`] is waiting on, if anything.
    waiting: Option<Waiting>,
    /// The listener table's current run of failed reads, without a
    /// successful read between and with no gap longer than
    /// [`LISTENERS_UNREADABLE_GAP`]: `(first, latest)` failed read.
    listeners_unreadable: Option<(Instant, Instant)>,
    /// The error of the last read of the connection table, while it has
    /// not been read since ([`PortWatch::connections_unreadable`]).
    conns_error: Option<String>,
}

/// The rule of this module, over [`PortTables`].
#[derive(Debug)]
pub struct PortWatch {
    tables: PortTables,
    state: Mutex<State>,
}

fn log(msg: &str) {
    batonly_core::elog!("batonly-connector: hermes gateway: {msg}");
}

impl PortWatch {
    /// A watch that reads the OS through `tables`.
    #[must_use]
    pub fn new(tables: PortTables) -> Self {
        Self {
            tables,
            state: Mutex::new(State::default()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The gateway's A2A port, from the home ([`Self::listeners`] checks
    /// this one).
    pub fn set_port(&self, port: u16) {
        self.lock().port = Some(port);
    }

    /// The processes of the last sighting, while it is younger than
    /// [`PORT_QUIET`]: the port is closed.
    fn closed(&self) -> Option<(Vec<u32>, Vec<u32>)> {
        let now = (self.tables.now)();
        self.lock()
            .last
            .as_ref()
            .filter(|l| now.saturating_duration_since(l.at) < PORT_QUIET)
            .map(|l| (l.pids.clone(), l.earlier.clone()))
    }

    /// Whether the process with `pid` now is the gateway `id`: `None` when
    /// the OS does not say when it started (no such process, or a start
    /// time of 0).
    fn is_gateway(&self, id: &GatewayIdentity, pid: u32) -> Option<bool> {
        (self.tables.started)(pid)
            .filter(|s| *s != 0)
            .map(|s| pid == id.pid && started_as_reported(id, s))
    }

    /// Every listening TCP socket, IPv4 and IPv6. An unreadable IPv6 table
    /// is logged once and the IPv4 one stands alone (the gateway listens
    /// on 127.0.0.1 only, and every connection is checked by
    /// [`Self::connection`]).
    fn listener_rows(&self) -> Result<Vec<PortListener>, String> {
        let mut rows = (self.tables.listeners_v4)()?;
        match (self.tables.listeners_v6)() {
            Ok(v6) => rows.extend(v6),
            Err(e) => {
                if !std::mem::replace(&mut self.lock().v6_warned, true) {
                    log(&format!(
                        "WARNING: could not read the IPv6 TCP listeners ({e}); checking the gateway's port against the IPv4 listeners only (it listens on 127.0.0.1)"
                    ));
                }
            }
        }
        Ok(rows)
    }

    /// [`Self::listeners`] has no verdict because of `why`: `true` when
    /// that has just begun (the caller logs it then, not on every ask).
    fn waits_on(&self, why: Waiting) -> bool {
        self.lock().waiting.replace(why) != Some(why)
    }

    /// The process at the far end of the connection from `ours` to
    /// `server`, from the connection table; an unreadable table is
    /// remembered until it reads again ([`Self::connections_unreadable`]).
    fn far_end(&self, ours: SocketAddr, server: SocketAddr) -> Result<Option<u32>, String> {
        let read = (self.tables.connections_v4)();
        self.lock().conns_error = read.as_ref().err().cloned();
        read.map(|rows| accepting_pid(&rows, ours, server))
    }

    /// The error of the connection table, when the last connection check
    /// could not read it and it still cannot be read now. While that
    /// lasts every connection would be refused, so the gate says so
    /// ([`GatewayRefusal::PortUnreadable`]) instead of opening.
    fn connections_unreadable(&self) -> Option<String> {
        self.lock().conns_error.as_ref()?;
        let error = (self.tables.connections_v4)().err();
        self.lock().conns_error.clone_from(&error);
        error
    }

    /// The gate for sending to the port now: `Verified` only while the
    /// gateway `gw.id` (pid and start time) alone listens on it, no
    /// sighting is younger than [`PORT_QUIET`], and the connection table
    /// is not known to be unreadable. Another listener is a sighting and
    /// refused; so is a closed port. `Starting` while nobody listens, the
    /// port is not known yet, the listener table cannot be read (refused
    /// with [`GatewayRefusal::PortUnreadable`] once that has lasted
    /// [`LISTENERS_UNREADABLE_AFTER`]), or the OS
    /// does not say when the listening process started (the last two are
    /// logged when they begin).
    #[must_use]
    pub fn listeners(&self, gw: &Bound<'_>) -> (GateState, Option<Notice>) {
        let Some(port) = self.lock().port else {
            return (GateState::Starting, None);
        };
        let rows = match self.listener_rows() {
            Ok(rows) => {
                self.lock().listeners_unreadable = None;
                rows
            }
            Err(e) => {
                if self.waits_on(Waiting::Listeners) {
                    log(&format!(
                        "could not read the listeners on port {port} ({e}); nothing is sent to it until they can be read"
                    ));
                }
                let now = (self.tables.now)();
                let since = {
                    let mut st = self.lock();
                    // Failures far apart (no read in between, say across a
                    // gateway restart) are not one long outage.
                    let (first, _) = st
                        .listeners_unreadable
                        .filter(|(_, last)| {
                            now.saturating_duration_since(*last) <= LISTENERS_UNREADABLE_GAP
                        })
                        .unwrap_or((now, now));
                    st.listeners_unreadable = Some((first, now));
                    first
                };
                // Past the readiness window "starting" would hide it.
                if now.saturating_duration_since(since) >= LISTENERS_UNREADABLE_AFTER {
                    return (
                        GateState::Refused(GatewayRefusal::PortUnreadable {
                            home: gw.home.to_owned(),
                            port,
                            error: format!("listener table: {e}"),
                        }),
                        None,
                    );
                }
                return (GateState::Starting, None);
            }
        };
        let others = match port_holders(&rows, port, gw.id.pid) {
            PortHolders::Nobody => {
                self.lock().waiting = None;
                return (GateState::Starting, None);
            }
            PortHolders::Others(pids) => pids,
            PortHolders::Gateway => match self.is_gateway(gw.id, gw.id.pid) {
                Some(true) => {
                    self.lock().waiting = None;
                    let gate = if let Some((pids, earlier)) = self.closed() {
                        shared(gw.home, port, pids, earlier)
                    } else if let Some(error) = self.connections_unreadable() {
                        GateState::Refused(GatewayRefusal::PortUnreadable {
                            home: gw.home.to_owned(),
                            port,
                            error,
                        })
                    } else {
                        GateState::Verified
                    };
                    return (gate, None);
                }
                // The pid is another process's now.
                Some(false) => vec![gw.id.pid],
                None => {
                    if self.waits_on(Waiting::StartTime) {
                        log(&format!(
                            "could not read when the process listening on port {port} (pid {}) started; nothing is sent to the port until it can be read",
                            gw.id.pid
                        ));
                    }
                    return (GateState::Starting, None);
                }
            },
        };
        self.lock().waiting = None;
        let (earlier, notice) = self.sighted(Seen::Listening, port, &others, gw);
        (shared(gw.home, port, others, earlier), notice)
    }

    /// The check of one new connection from `ours` to the port at `server`,
    /// before anything is written on it: `Ok` only when the connection
    /// table's row for its far end belongs to the gateway `gw.id` (pid and
    /// start time) and the port is not closed. A row of another process is
    /// a sighting. No row at all, after the table was read again
    /// [`ROW_REREAD_AFTER`] later, is judged by [`Self::unshown`]. Refused
    /// without a sighting: no verified gateway, a connection that is not
    /// IPv4 (the table read is IPv4's), a table that cannot be read, a
    /// start time the OS does not give.
    ///
    /// # Errors
    ///
    /// Why nothing may be sent on the connection.
    pub fn connection(
        &self,
        gw: Option<&Bound<'_>>,
        ours: SocketAddr,
        server: SocketAddr,
    ) -> (Result<(), String>, Option<Notice>) {
        let Some(gw) = gw else {
            return (Err("the gateway is not verified".into()), None);
        };
        let port = server.port();
        if let Some((pids, earlier)) = self.closed() {
            return (Err(refusal(gw.home, port, pids, earlier)), None);
        }
        if !(ours.is_ipv4() && server.is_ipv4()) {
            return (
                Err(format!(
                    "the connection to port {port} is not over IPv4, so the process that accepted it cannot be read; nothing is sent on it"
                )),
                None,
            );
        }
        let unreadable = |e: String| {
            format!("could not read the TCP connections ({e}); nothing is sent on the connection")
        };
        let mut found = match self.far_end(ours, server) {
            Ok(found) => found,
            Err(e) => return (Err(unreadable(e)), None),
        };
        if found.is_none() {
            (self.tables.pause)(ROW_REREAD_AFTER);
            found = match self.far_end(ours, server) {
                Ok(found) => found,
                Err(e) => return (Err(unreadable(e)), None),
            };
        }
        let (seen, others) = match found {
            Some(pid) if pid == gw.id.pid => match self.is_gateway(gw.id, pid) {
                Some(true) => return (Ok(()), None),
                // The pid is another process's now.
                Some(false) => (Seen::Accepted, vec![pid]),
                None => {
                    return (
                        Err(format!(
                            "could not read when the process that accepted the connection to port {port} (pid {pid}) started; nothing is sent on it"
                        )),
                        None,
                    );
                }
            },
            Some(pid) => (Seen::Accepted, vec![pid]),
            None => match self.unshown(gw, port) {
                Ok(sighting) => sighting,
                Err(e) => return (Err(e), None),
            },
        };
        let (earlier, notice) = self.sighted(seen, port, &others, gw);
        (Err(refusal(gw.home, port, others, earlier)), notice)
    }

    /// A connection to `port` had no row in the connection table, twice.
    /// What that is depends on the gateway now:
    ///
    /// - its process could not be shown to run (its pid has no start time, or
    ///   another's), or it no longer listens on the port, or the listener
    ///   table cannot be read: the gateway went away between the connect
    ///   and the read, or nothing can be told. That send is refused and
    ///   nothing else follows: `Err`, no sighting.
    /// - another process listens on the port: a [`Seen::Listening`]
    ///   sighting of it.
    /// - the gateway runs and alone listens: the connection could not be
    ///   shown to have reached it, a [`Seen::Unshown`] sighting with no
    ///   pid (the port closes; nothing is restarted).
    fn unshown(&self, gw: &Bound<'_>, port: u16) -> Result<(Seen, Vec<u32>), String> {
        if self.is_gateway(gw.id, gw.id.pid) != Some(true) {
            return Err(format!(
                "the gateway's process (pid {}) could not be shown to run, so the connection to port {port} could not be shown to have reached it; nothing is sent on it",
                gw.id.pid
            ));
        }
        let rows = self.listener_rows().map_err(|e| {
            format!(
                "could not read the listeners on port {port} ({e}); nothing is sent on the connection"
            )
        })?;
        match port_holders(&rows, port, gw.id.pid) {
            PortHolders::Nobody => Err(format!(
                "the gateway no longer listens on port {port}, so the connection did not reach it; nothing is sent on it"
            )),
            PortHolders::Others(pids) => Ok((Seen::Listening, pids)),
            PortHolders::Gateway => Ok((Seen::Unshown, Vec::new())),
        }
    }

    /// Something other than the gateway was seen on `port`: the processes
    /// `pids`, or for [`Seen::Unshown`] none. Nothing is sent there until
    /// [`PORT_QUIET`] after the last sighting ([`Self::closed`]). Returns
    /// which of `pids` are earlier gateways of the connector (pid and
    /// start time), and what the supervisor must do: a [`Notice`] for the
    /// first sighting of a closure, and a restart for the first
    /// [`Seen::Accepted`] one, never for the other two.
    fn sighted(
        &self,
        seen: Seen,
        port: u16,
        pids: &[u32],
        gw: &Bound<'_>,
    ) -> (Vec<u32>, Option<Notice>) {
        let earlier: Vec<u32> = pids
            .iter()
            .copied()
            .filter(|p| {
                gw.earlier
                    .iter()
                    .any(|g| g.pid == *p && self.is_gateway(g, *p) == Some(true))
            })
            .collect();
        let now = (self.tables.now)();
        let mut st = self.lock();
        let open = st
            .last
            .as_ref()
            .filter(|l| now.saturating_duration_since(l.at) < PORT_QUIET);
        let first = open.is_none();
        let restarted = open.is_some_and(|l| l.restarted);
        let restart = seen == Seen::Accepted && !restarted;
        st.last = Some(Last {
            at: now,
            pids: pids.to_vec(),
            earlier: earlier.clone(),
            restarted: restarted || restart,
        });
        drop(st);
        let notice = (first || restart).then(|| Notice {
            seen,
            port,
            pids: pids.to_vec(),
            earlier: earlier.clone(),
            restart,
        });
        (earlier, notice)
    }
}

fn shared(home: &str, port: u16, pids: Vec<u32>, earlier: Vec<u32>) -> GateState {
    GateState::Refused(GatewayRefusal::PortShared {
        home: home.to_owned(),
        port,
        pids,
        earlier,
    })
}

/// [`shared`]'s refusal, in words.
fn refusal(home: &str, port: u16, pids: Vec<u32>, earlier: Vec<u32>) -> String {
    GatewayRefusal::PortShared {
        home: home.to_owned(),
        port,
        pids,
        earlier,
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use crate::runtime::hermes::identity::SECOND_SOCKET;
    use std::net::IpAddr;
    use std::sync::Arc;

    use super::*;

    const PORT: u16 = 19900;
    /// The gateway: pid 40, started at 1 800 000 000 s.
    const GW: u32 = 40;
    const GW_START: u64 = 1_800_000_000;

    /// The OS as a test sets it.
    #[derive(Default)]
    struct Os {
        v4: Option<Vec<PortListener>>,
        v6: Option<Vec<PortListener>>,
        /// What each read of the connection table gives, in order (the
        /// last one repeats); `None` is a read that fails.
        conns: Vec<Option<Vec<ConnRow>>>,
        conn_reads: usize,
        started: Vec<(u32, u64)>,
        pauses: Vec<Duration>,
        /// Seconds the clock has been moved on.
        clock_s: u64,
    }

    fn id(pid: u32, start_secs: u64) -> GatewayIdentity {
        GatewayIdentity {
            pid,
            start_time: (start_secs * 100).to_string(),
        }
    }

    fn listener(pid: u32) -> PortListener {
        PortListener {
            addr: IpAddr::from([127, 0, 0, 1]),
            port: PORT,
            pid,
        }
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn ours() -> SocketAddr {
        addr("127.0.0.1:50000")
    }

    fn server() -> SocketAddr {
        addr("127.0.0.1:19900")
    }

    /// The far end of the connector's connection, owned by `pid`.
    fn far(pid: u32) -> ConnRow {
        ConnRow {
            local: server(),
            remote: ours(),
            pid,
        }
    }

    /// A watch on [`PORT`] over an OS where the gateway alone listens, its
    /// start time readable, and the connection table empty.
    fn watch() -> (PortWatch, Arc<Mutex<Os>>) {
        let os = Arc::new(Mutex::new(Os {
            v4: Some(vec![listener(GW)]),
            v6: Some(Vec::new()),
            conns: vec![Some(Vec::new())],
            started: vec![(GW, GW_START)],
            ..Os::default()
        }));
        let base = Instant::now();
        let shared = || Arc::clone(&os);
        let (v4, v6, conns) = (shared(), shared(), shared());
        let (starts, pauses, clock) = (shared(), shared(), shared());
        let unreadable = || "unreadable".to_owned();
        let w = PortWatch::new(PortTables {
            listeners_v4: Box::new(move || v4.lock().unwrap().v4.clone().ok_or_else(unreadable)),
            listeners_v6: Box::new(move || v6.lock().unwrap().v6.clone().ok_or_else(unreadable)),
            connections_v4: Box::new(move || {
                let mut os = conns.lock().unwrap();
                let i = os.conn_reads.min(os.conns.len() - 1);
                os.conn_reads += 1;
                os.conns[i].clone().ok_or_else(unreadable)
            }),
            started: Box::new(move |pid| {
                starts
                    .lock()
                    .unwrap()
                    .started
                    .iter()
                    .find(|(p, _)| *p == pid)
                    .map(|(_, s)| *s)
            }),
            pause: Box::new(move |wait| pauses.lock().unwrap().pauses.push(wait)),
            now: Box::new(move || base + Duration::from_secs(clock.lock().unwrap().clock_s)),
        });
        w.set_port(PORT);
        (w, os)
    }

    fn gw_id() -> GatewayIdentity {
        id(GW, GW_START)
    }

    fn bound<'a>(id: &'a GatewayIdentity, earlier: &'a [GatewayIdentity]) -> Bound<'a> {
        Bound {
            id,
            earlier,
            home: "/h",
        }
    }

    fn shared_with(pids: &[u32]) -> GateState {
        shared("/h", PORT, pids.to_vec(), Vec::new())
    }

    fn advance(os: &Arc<Mutex<Os>>, secs: u64) {
        os.lock().unwrap().clock_s += secs;
    }

    /// The gateway alone on its port, pid and start time: sends go.
    #[test]
    fn the_gateway_alone_on_its_port_is_verified() {
        let (w, _) = watch();
        let g = gw_id();
        assert_eq!(w.listeners(&bound(&g, &[])), (GateState::Verified, None));
    }

    /// #573: a second listener row on the port is shared even when it
    /// carries the gateway's pid.
    #[test]
    fn two_listener_rows_on_the_port_are_shared_even_with_the_gateways_pid() {
        let (w, os) = watch();
        let g = gw_id();
        os.lock().unwrap().v6 = Some(vec![PortListener {
            addr: IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
            port: PORT,
            pid: GW,
        }]);
        let (gate, notice) = w.listeners(&bound(&g, &[]));
        assert_eq!(gate, shared_with(&[SECOND_SOCKET]));
        let GateState::Refused(refusal) = &gate else {
            panic!("{gate:?}");
        };
        let text = refusal.to_string();
        assert!(
            text.contains("more than one socket listens") && !text.contains("another process"),
            "{text}"
        );
        assert_eq!(
            notice.map(|n| (n.seen, n.restart)),
            Some((Seen::Listening, false))
        );
        // Twice on IPv4 is the same.
        let (w, os) = watch();
        os.lock().unwrap().v4 = Some(vec![listener(GW), listener(GW)]);
        assert_eq!(
            w.listeners(&bound(&g, &[])).0,
            shared_with(&[SECOND_SOCKET])
        );
    }

    /// Nothing is sent before the port is known, while nobody listens, or
    /// while the IPv4 table cannot be read; none of these is a sighting.
    #[test]
    fn an_unknown_port_no_listener_or_an_unreadable_table_waits() {
        let (w, os) = watch();
        let g = gw_id();
        os.lock().unwrap().v4 = Some(Vec::new());
        assert_eq!(w.listeners(&bound(&g, &[])), (GateState::Starting, None));
        os.lock().unwrap().v4 = None;
        assert_eq!(w.listeners(&bound(&g, &[])), (GateState::Starting, None));
        // Readable again and the gateway alone: nothing was latched.
        os.lock().unwrap().v4 = Some(vec![listener(GW)]);
        assert_eq!(w.listeners(&bound(&g, &[])), (GateState::Verified, None));
        let unset = PortWatch::new(PortTables {
            listeners_v4: Box::new(|| Ok(vec![listener(GW)])),
            listeners_v6: Box::new(|| Ok(Vec::new())),
            connections_v4: Box::new(|| Ok(Vec::new())),
            started: Box::new(|_| Some(GW_START)),
            pause: Box::new(|_| {}),
            now: Box::new(Instant::now),
        });
        assert_eq!(
            unset.listeners(&bound(&g, &[])),
            (GateState::Starting, None)
        );
    }

    /// #573: an IPv4 listener table that stays unreadable past the window
    /// is the coded refusal, not "starting"; reading again clears it.
    #[test]
    fn a_listener_table_that_stays_unreadable_is_refused_with_its_code() {
        let (w, os) = watch();
        let g = gw_id();
        os.lock().unwrap().v4 = None;
        // Read every 2 s, within a verify round's pace: starting for 58 s.
        for _ in 0..30 {
            assert_eq!(w.listeners(&bound(&g, &[])), (GateState::Starting, None));
            advance(&os, 2);
        }
        let (gate, notice) = w.listeners(&bound(&g, &[]));
        assert_eq!(
            gate,
            GateState::Refused(GatewayRefusal::PortUnreadable {
                home: "/h".into(),
                port: PORT,
                error: "listener table: unreadable".into(),
            })
        );
        assert_eq!(gate.refusal().unwrap().code, "hermes_port_unreadable");
        assert_eq!(notice, None);
        assert!(w.closed().is_none(), "not a sighting");
        // Readable again: open, and a later failure starts a new window.
        os.lock().unwrap().v4 = Some(vec![listener(GW)]);
        assert_eq!(w.listeners(&bound(&g, &[])), (GateState::Verified, None));
        os.lock().unwrap().v4 = None;
        assert_eq!(w.listeners(&bound(&g, &[])).0, GateState::Starting);
    }

    /// #573 review: 10 s between failed reads is one outage (refused after
    /// the window); 16 s is a new one each time (never refused).
    #[test]
    fn the_outage_gap_is_between_ten_and_sixteen_seconds() {
        let g = gw_id();
        let (w, os) = watch();
        os.lock().unwrap().v4 = None;
        for _ in 0..6 {
            assert_eq!(w.listeners(&bound(&g, &[])).0, GateState::Starting);
            advance(&os, 10);
        }
        assert_eq!(
            w.listeners(&bound(&g, &[])).0.refusal().unwrap().code,
            "hermes_port_unreadable"
        );
        let (w, os) = watch();
        os.lock().unwrap().v4 = None;
        for _ in 0..10 {
            assert_eq!(w.listeners(&bound(&g, &[])).0, GateState::Starting);
            advance(&os, 16);
        }
    }

    /// #573 review: a connection row of pid 0 (an endpoint no process owns)
    /// is another process that accepted, never the second-socket marker.
    #[test]
    fn a_connection_row_of_pid_0_is_another_process_not_a_second_socket() {
        let (w, os) = watch();
        let g = gw_id();
        os.lock().unwrap().conns = vec![Some(vec![far(0)])];
        let (r, notice) = w.connection(Some(&bound(&g, &[])), ours(), server());
        let why = r.unwrap_err();
        assert!(
            why.contains("another process (pid 0)") && !why.contains("more than one socket"),
            "{why}"
        );
        assert_eq!(
            notice.map(|n| (n.seen, n.restart)),
            Some((Seen::Accepted, true))
        );
    }

    /// #573 review: failed reads far apart (a gateway restart between, no
    /// read made) are not one outage; reads a few seconds apart are.
    #[test]
    fn failed_listener_reads_far_apart_do_not_add_up() {
        let (w, os) = watch();
        let g = gw_id();
        os.lock().unwrap().v4 = None;
        for _ in 0..3 {
            // One failure, then a 50 s silence: never refused.
            assert_eq!(w.listeners(&bound(&g, &[])).0, GateState::Starting);
            advance(&os, 50);
        }
        // Consecutive failures every 2 s do add up to the window.
        let (w, os) = watch();
        os.lock().unwrap().v4 = None;
        for i in 0..30 {
            let gate = w.listeners(&bound(&g, &[])).0;
            assert_eq!(gate, GateState::Starting, "at {} s", i * 2);
            advance(&os, 2);
        }
        assert_eq!(
            w.listeners(&bound(&g, &[])).0.refusal().unwrap().code,
            "hermes_port_unreadable"
        );
    }

    /// An unreadable IPv6 table leaves the IPv4 one to decide, both ways.
    #[test]
    fn an_unreadable_ipv6_table_leaves_ipv4_to_decide() {
        let (w, os) = watch();
        let g = gw_id();
        os.lock().unwrap().v6 = None;
        assert_eq!(w.listeners(&bound(&g, &[])), (GateState::Verified, None));
        os.lock().unwrap().v4 = Some(vec![listener(GW), listener(9)]);
        assert_eq!(w.listeners(&bound(&g, &[])).0, shared_with(&[9]));
    }

    /// hermes-NEW-1: the listening process is the gateway only with its
    /// start time.
    /// Another start time is another process (a sighting); a start time
    /// the OS does not give refuses without one.
    #[test]
    fn a_listener_with_the_gateways_pid_needs_its_start_time() {
        let (w, os) = watch();
        let g = gw_id();
        os.lock().unwrap().started.clear();
        assert_eq!(w.listeners(&bound(&g, &[])), (GateState::Starting, None));
        os.lock().unwrap().started = vec![(GW, GW_START)];
        assert_eq!(w.listeners(&bound(&g, &[])), (GateState::Verified, None));
        // The pid now belongs to a process started an hour later.
        os.lock().unwrap().started = vec![(GW, GW_START + 3600)];
        let (gate, notice) = w.listeners(&bound(&g, &[]));
        assert_eq!(gate, shared_with(&[GW]));
        let notice = notice.expect("a sighting");
        assert_eq!((notice.seen, notice.restart), (Seen::Listening, false));
        assert_eq!(notice.pids, vec![GW]);
    }

    /// hermes-NEW-1: another listener closes the port for [`PORT_QUIET`]
    /// after it
    /// was last seen, with one notice and no restart, however often it is
    /// seen.
    #[test]
    fn another_listener_closes_the_port_and_restarts_nothing() {
        let (w, os) = watch();
        let g = gw_id();
        os.lock().unwrap().v4 = Some(vec![listener(GW), listener(9)]);
        let (gate, notice) = w.listeners(&bound(&g, &[]));
        assert_eq!(gate, shared_with(&[9]));
        assert_eq!(
            notice,
            Some(Notice {
                seen: Seen::Listening,
                port: PORT,
                pids: vec![9],
                earlier: Vec::new(),
                restart: false,
            })
        );
        // Seen again 30 s later: still closed, no second notice.
        advance(&os, 30);
        assert_eq!(w.listeners(&bound(&g, &[])), (shared_with(&[9]), None));
        // Gone: the port stays closed until 60 s after it was last seen,
        // for sends and for connections (the table is not even read).
        os.lock().unwrap().v4 = Some(vec![listener(GW)]);
        advance(&os, 59);
        assert_eq!(w.listeners(&bound(&g, &[])), (shared_with(&[9]), None));
        os.lock().unwrap().conns = vec![Some(vec![far(GW)])];
        let (r, notice) = w.connection(Some(&bound(&g, &[])), ours(), server());
        assert!(r.unwrap_err().contains("pid 9"));
        assert_eq!(notice, None);
        assert_eq!(os.lock().unwrap().conn_reads, 0);
        advance(&os, 1);
        assert_eq!(w.listeners(&bound(&g, &[])), (GateState::Verified, None));
        assert_eq!(
            w.connection(Some(&bound(&g, &[])), ours(), server()),
            (Ok(()), None)
        );
        // A new sighting after the quiet time is a new closure: a notice
        // again, still no restart.
        os.lock().unwrap().v4 = Some(vec![listener(9)]);
        let (_, notice) = w.listeners(&bound(&g, &[]));
        assert_eq!(notice.map(|n| n.restart), Some(false));
    }

    /// The connection the gateway accepted (pid and start time) passes.
    #[test]
    fn a_connection_the_gateway_accepted_passes() {
        let (w, os) = watch();
        let g = gw_id();
        os.lock().unwrap().conns = vec![Some(vec![
            // The connector's own end, and another connection to the port.
            ConnRow {
                local: ours(),
                remote: server(),
                pid: 1,
            },
            ConnRow {
                local: server(),
                remote: addr("127.0.0.1:50001"),
                pid: 9,
            },
            far(GW),
        ])];
        assert_eq!(
            w.connection(Some(&bound(&g, &[])), ours(), server()),
            (Ok(()), None)
        );
        assert_eq!(os.lock().unwrap().pauses, Vec::<Duration>::new());
    }

    /// hermes-NEW-1: a connection another process accepted is refused,
    /// closes the
    /// port and restarts the gateway, once per closure.
    #[test]
    fn a_connection_another_process_accepted_restarts_the_gateway_once() {
        let (w, os) = watch();
        let g = gw_id();
        os.lock().unwrap().conns = vec![Some(vec![far(9)])];
        let (r, notice) = w.connection(Some(&bound(&g, &[])), ours(), server());
        let why = r.unwrap_err();
        assert!(why.contains("pid 9") && why.contains("19900"), "{why}");
        assert_eq!(
            notice,
            Some(Notice {
                seen: Seen::Accepted,
                port: PORT,
                pids: vec![9],
                earlier: Vec::new(),
                restart: true,
            })
        );
        // The port is closed: the gate refuses though the gateway alone
        // listens, and a second connection is refused unread.
        assert_eq!(w.listeners(&bound(&g, &[])), (shared_with(&[9]), None));
        let reads = os.lock().unwrap().conn_reads;
        let (r, notice) = w.connection(Some(&bound(&g, &[])), ours(), server());
        assert!(r.is_err());
        assert_eq!(notice, None);
        assert_eq!(os.lock().unwrap().conn_reads, reads);
        // After the quiet time it happens again: a new closure restarts.
        advance(&os, 60);
        let (_, notice) = w.connection(Some(&bound(&g, &[])), ours(), server());
        assert_eq!(notice.map(|n| n.restart), Some(true));
    }

    /// hermes-NEW-1: a closure that began with a listener restarts the
    /// gateway when,
    /// within it, another process is seen to accept a connection (a check
    /// that was past the closed-port test when the listener was seen), and
    /// only once.
    #[test]
    fn an_acceptor_seen_within_a_listeners_closure_still_restarts_once() {
        let (w, os) = watch();
        let g = gw_id();
        let gw = bound(&g, &[]);
        let (_, first) = w.sighted(Seen::Listening, PORT, &[9], &gw);
        assert_eq!(first.map(|n| n.restart), Some(false));
        let (_, accepted) = w.sighted(Seen::Accepted, PORT, &[9], &gw);
        let accepted = accepted.expect("a notice for the restart");
        assert_eq!((accepted.seen, accepted.restart), (Seen::Accepted, true));
        assert_eq!(w.sighted(Seen::Accepted, PORT, &[9], &gw).1, None);
        assert_eq!(w.sighted(Seen::Listening, PORT, &[9], &gw).1, None);
        // The closure counts from the last sighting.
        advance(&os, 59);
        assert!(w.closed().is_some());
        advance(&os, 1);
        assert!(w.closed().is_none());
    }

    /// A connection without a row is read again once, a little later, and
    /// a row then decides.
    #[test]
    fn a_connection_without_a_row_is_read_again() {
        let (w, os) = watch();
        let g = gw_id();
        // The row shows up on the second read.
        os.lock().unwrap().conns = vec![Some(Vec::new()), Some(vec![far(GW)])];
        assert_eq!(
            w.connection(Some(&bound(&g, &[])), ours(), server()),
            (Ok(()), None)
        );
        assert_eq!(os.lock().unwrap().conn_reads, 2);
        assert_eq!(os.lock().unwrap().pauses, vec![ROW_REREAD_AFTER]);
        // It shows another process on the second read.
        let (w, os) = watch();
        os.lock().unwrap().conns = vec![Some(Vec::new()), Some(vec![far(9)])];
        let (r, notice) = w.connection(Some(&bound(&g, &[])), ours(), server());
        assert!(r.unwrap_err().contains("pid 9"));
        assert_eq!(notice.map(|n| (n.pids, n.restart)), Some((vec![9], true)));
    }

    /// No row twice while the gateway runs and alone listens: the
    /// connection could not be shown to have reached it. The port closes
    /// for [`PORT_QUIET`]; the gateway is not restarted, however often it
    /// happens.
    #[test]
    fn a_connection_never_shown_closes_the_port_and_restarts_nothing() {
        let (w, os) = watch();
        let g = gw_id();
        let (r, notice) = w.connection(Some(&bound(&g, &[])), ours(), server());
        let why = r.unwrap_err();
        assert!(why.contains("could not be shown to have reached"), "{why}");
        assert_eq!(os.lock().unwrap().conn_reads, 2);
        assert_eq!(os.lock().unwrap().pauses.len(), 1);
        assert_eq!(
            notice,
            Some(Notice {
                seen: Seen::Unshown,
                port: PORT,
                pids: Vec::new(),
                earlier: Vec::new(),
                restart: false,
            })
        );
        // Closed, for sends and for connections.
        assert_eq!(w.listeners(&bound(&g, &[])), (shared_with(&[]), None));
        let (r, notice) = w.connection(Some(&bound(&g, &[])), ours(), server());
        assert!(r.is_err());
        assert_eq!(notice, None);
        // Open again after the quiet time; the same again is a new
        // closure, and still no restart.
        advance(&os, 60);
        assert_eq!(w.listeners(&bound(&g, &[])), (GateState::Verified, None));
        let (_, notice) = w.connection(Some(&bound(&g, &[])), ours(), server());
        assert_eq!(
            notice.map(|n| (n.seen, n.restart)),
            Some((Seen::Unshown, false))
        );
    }

    /// No row twice and the gateway is gone (its process could not be shown to run,
    /// its pid is another process's, or it no longer listens): that send
    /// is refused and nothing else follows. No sighting, no closure, no
    /// restart: the gateway exited between the connect and the read.
    #[test]
    fn a_connection_without_a_row_to_a_gateway_that_is_gone_is_only_refused() {
        let g = gw_id();
        let gone = |set: &dyn Fn(&mut Os)| {
            let (w, os) = watch();
            set(&mut os.lock().unwrap());
            let (r, notice) = w.connection(Some(&bound(&g, &[])), ours(), server());
            assert_eq!(notice, None);
            assert!(w.closed().is_none(), "no closure");
            assert_eq!(os.lock().unwrap().conn_reads, 2);
            r.unwrap_err()
        };
        // Its process could not be shown to run (the OS gave no start time).
        let why = gone(&|os| os.started.clear());
        assert!(why.contains("could not be shown to run"), "{why}");
        // Its pid is a later process's.
        let why = gone(&|os| os.started = vec![(GW, GW_START + 3600)]);
        assert!(why.contains("could not be shown to run"), "{why}");
        // It runs and no longer listens.
        let why = gone(&|os| os.v4 = Some(Vec::new()));
        assert!(why.contains("no longer listens"), "{why}");
        // Whether it listens cannot be read.
        let why = gone(&|os| os.v4 = None);
        assert!(why.contains("could not read the listeners"), "{why}");
        // Afterwards a connection the gateway accepted passes at once.
        let (w, os) = watch();
        os.lock().unwrap().started.clear();
        assert!(
            w.connection(Some(&bound(&g, &[])), ours(), server())
                .0
                .is_err()
        );
        {
            let mut os = os.lock().unwrap();
            os.started = vec![(GW, GW_START)];
            os.conns = vec![Some(vec![far(GW)])];
        }
        assert_eq!(
            w.connection(Some(&bound(&g, &[])), ours(), server()),
            (Ok(()), None)
        );
        assert_eq!(w.listeners(&bound(&g, &[])), (GateState::Verified, None));
    }

    /// No row twice while another process listens on the port beside the
    /// gateway: a sighting of that listener (the port closes), and no
    /// restart, as for any listener.
    #[test]
    fn a_connection_without_a_row_beside_another_listener_is_that_listeners_sighting() {
        let (w, os) = watch();
        let g = gw_id();
        os.lock().unwrap().v4 = Some(vec![listener(GW), listener(9)]);
        let (r, notice) = w.connection(Some(&bound(&g, &[])), ours(), server());
        assert!(r.unwrap_err().contains("pid 9"));
        assert_eq!(
            notice.map(|n| (n.seen, n.pids, n.restart)),
            Some((Seen::Listening, vec![9], false))
        );
        assert!(w.closed().is_some());
    }

    /// A start time of 0 is no start time (a process the OS would not
    /// open): the send is refused, and the port is not closed.
    #[test]
    fn a_start_time_of_zero_is_no_start_time() {
        let (w, os) = watch();
        let g = gw_id();
        {
            let mut os = os.lock().unwrap();
            os.started = vec![(GW, 0)];
            os.conns = vec![Some(vec![far(GW)])];
        }
        assert_eq!(w.listeners(&bound(&g, &[])), (GateState::Starting, None));
        let (r, notice) = w.connection(Some(&bound(&g, &[])), ours(), server());
        assert!(r.unwrap_err().contains("started"));
        assert_eq!(notice, None);
        assert!(w.closed().is_none());
        // A gateway whose reported start time is 0 does not match it
        // either.
        let zero = id(GW, 0);
        assert_eq!(w.listeners(&bound(&zero, &[])), (GateState::Starting, None));
    }

    /// A state in which the gate can only wait (the listener table cannot
    /// be read, or the listening process has no start time) is logged when
    /// it begins, not on every ask, and again after it has ended once.
    #[test]
    fn a_wait_is_logged_when_it_begins_not_on_every_ask() {
        let (w, os) = watch();
        let g = gw_id();
        os.lock().unwrap().v4 = None;
        assert_eq!(w.listeners(&bound(&g, &[])).0, GateState::Starting);
        assert_eq!(w.lock().waiting, Some(Waiting::Listeners));
        // Asked again in the same state: nothing new to log.
        assert!(!w.waits_on(Waiting::Listeners));
        assert_eq!(w.listeners(&bound(&g, &[])).0, GateState::Starting);
        assert!(!w.waits_on(Waiting::Listeners));
        // Another reason is a change, and is logged.
        {
            let mut os = os.lock().unwrap();
            os.v4 = Some(vec![listener(GW)]);
            os.started.clear();
        }
        assert_eq!(w.listeners(&bound(&g, &[])).0, GateState::Starting);
        assert_eq!(w.lock().waiting, Some(Waiting::StartTime));
        assert!(!w.waits_on(Waiting::StartTime));
        // A verdict ends the wait; the same trouble later is logged again.
        os.lock().unwrap().started = vec![(GW, GW_START)];
        assert_eq!(w.listeners(&bound(&g, &[])).0, GateState::Verified);
        assert_eq!(w.lock().waiting, None);
        assert!(w.waits_on(Waiting::StartTime));
    }

    /// A connection table that could not be read at the last connection
    /// check, and still cannot, closes the gate with a refusal of its own
    /// (a code the app and `doctor` show); once it reads again the gate
    /// opens. It is not a sighting.
    #[test]
    fn an_unreadable_connection_table_is_a_refusal_at_the_gate() {
        let (w, os) = watch();
        let g = gw_id();
        assert_eq!(w.listeners(&bound(&g, &[])), (GateState::Verified, None));
        os.lock().unwrap().conns = vec![None];
        let (r, notice) = w.connection(Some(&bound(&g, &[])), ours(), server());
        assert!(
            r.unwrap_err()
                .contains("could not read the TCP connections")
        );
        assert_eq!(notice, None);
        let (gate, notice) = w.listeners(&bound(&g, &[]));
        assert_eq!(
            gate,
            GateState::Refused(GatewayRefusal::PortUnreadable {
                home: "/h".into(),
                port: PORT,
                error: "unreadable".into(),
            })
        );
        assert_eq!(gate.refusal().unwrap().code, "hermes_port_unreadable");
        assert_eq!(notice, None);
        assert!(w.closed().is_none());
        // Readable again: the gate opens without a connection having to
        // be tried first, and connections pass.
        os.lock().unwrap().conns = vec![Some(vec![far(GW)])];
        assert_eq!(w.listeners(&bound(&g, &[])), (GateState::Verified, None));
        assert_eq!(
            w.connection(Some(&bound(&g, &[])), ours(), server()),
            (Ok(()), None)
        );
        // A table that reads at the connection check never costs the gate
        // a read of it.
        let reads = os.lock().unwrap().conn_reads;
        assert_eq!(w.listeners(&bound(&g, &[])), (GateState::Verified, None));
        assert_eq!(os.lock().unwrap().conn_reads, reads);
    }

    /// hermes-NEW-1: the accepting process is the gateway only with its
    /// start time.
    #[test]
    fn an_acceptor_with_the_gateways_pid_needs_its_start_time() {
        let (w, os) = watch();
        let g = gw_id();
        os.lock().unwrap().conns = vec![Some(vec![far(GW)])];
        // The OS does not say when it started: refused, no sighting.
        os.lock().unwrap().started.clear();
        let (r, notice) = w.connection(Some(&bound(&g, &[])), ours(), server());
        assert!(r.unwrap_err().contains("started"));
        assert_eq!(notice, None);
        assert!(w.closed().is_none());
        // Another start time: another process holds the pid.
        os.lock().unwrap().started = vec![(GW, GW_START + 3600)];
        let (r, notice) = w.connection(Some(&bound(&g, &[])), ours(), server());
        assert!(r.is_err());
        assert_eq!(notice.map(|n| (n.pids, n.restart)), Some((vec![GW], true)));
    }

    /// Nothing passes by default: no verified gateway, a table that cannot
    /// be read (on the first read or the second), a connection that is not
    /// IPv4. None of them is a sighting.
    #[test]
    fn a_connection_that_cannot_be_checked_is_refused() {
        let (w, os) = watch();
        let g = gw_id();
        os.lock().unwrap().conns = vec![Some(vec![far(GW)])];
        let (r, notice) = w.connection(None, ours(), server());
        assert_eq!(r.unwrap_err(), "the gateway is not verified");
        assert_eq!(notice, None);
        os.lock().unwrap().conns = vec![None];
        let (r, notice) = w.connection(Some(&bound(&g, &[])), ours(), server());
        assert!(
            r.unwrap_err()
                .contains("could not read the TCP connections")
        );
        assert_eq!(notice, None);
        os.lock().unwrap().conns = vec![Some(Vec::new()), None];
        os.lock().unwrap().conn_reads = 0;
        let (r, notice) = w.connection(Some(&bound(&g, &[])), ours(), server());
        assert!(
            r.unwrap_err()
                .contains("could not read the TCP connections")
        );
        assert_eq!(notice, None);
        os.lock().unwrap().conns = vec![Some(vec![ConnRow {
            local: addr("[::1]:19900"),
            remote: addr("[::1]:50000"),
            pid: GW,
        }])];
        let (r, notice) = w.connection(
            Some(&bound(&g, &[])),
            addr("[::1]:50000"),
            addr("[::1]:19900"),
        );
        assert!(r.unwrap_err().contains("not over IPv4"));
        assert_eq!(notice, None);
        assert!(w.closed().is_none());
        // And the gateway's own connection still passes afterwards.
        os.lock().unwrap().conns = vec![Some(vec![far(GW)])];
        assert_eq!(
            w.connection(Some(&bound(&g, &[])), ours(), server()),
            (Ok(()), None)
        );
    }

    /// hermes-NEW-1: a process on the port that is a gateway the connector
    /// started
    /// earlier (its pid and its start time) is named as that, in the
    /// refusal and the notice; the same pid with another start time is
    /// not.
    #[test]
    fn an_earlier_gateway_of_the_connector_on_the_port_is_named() {
        let (w, os) = watch();
        let g = gw_id();
        let old = [id(31, GW_START - 500), id(GW, GW_START)];
        {
            let mut os = os.lock().unwrap();
            os.v4 = Some(vec![listener(GW), listener(31), listener(9)]);
            os.started.push((31, GW_START - 500));
        }
        let (gate, notice) = w.listeners(&bound(&g, &old));
        let GateState::Refused(refusal) = &gate else {
            panic!("{gate:?}");
        };
        assert_eq!(
            refusal,
            &GatewayRefusal::PortShared {
                home: "/h".into(),
                port: PORT,
                pids: vec![9, 31],
                earlier: vec![31],
            }
        );
        let text = refusal.to_string();
        assert!(
            text.contains("pid 31 is an earlier Hermes gateway this connector started"),
            "{text}"
        );
        assert_eq!(notice.map(|n| n.earlier), Some(vec![31]));
        // Pid 31 now belongs to a later process: not named as ours.
        let (w, os) = watch();
        {
            let mut os = os.lock().unwrap();
            os.v4 = Some(vec![listener(GW), listener(31)]);
            os.started.push((31, GW_START + 900));
        }
        let (gate, _) = w.listeners(&bound(&g, &old));
        assert_eq!(gate, shared_with(&[31]));
    }
}
