//! Linux: whether the desktop has somewhere to show a tray icon.
//!
//! The icon is a `StatusNotifierItem`. A desktop without a host for those
//! (stock GNOME without the `AppIndicator` extension, a Plasma panel
//! without a System Tray) accepts the item and shows nothing, and a window
//! hidden then would be lost. The watcher on the session bus knows whether
//! a host is registered (`IsStatusNotifierHostRegistered`).
//!
//! It is asked with `dbus-send`, on a thread of its own, never on the UI
//! thread (`background.rs` caches the answer and refreshes it):
//!
//! - only on a bus that is already there ([`bus_address`]): the one
//!   `DBUS_SESSION_BUS_ADDRESS` names, else the socket systemd keeps at
//!   `$XDG_RUNTIME_DIR/bus`. An address that would have libdbus start
//!   something (`autolaunch:`, `unixexec:`) is not used, so nothing here
//!   can start a bus (asking the notification server what it can do may
//!   have the bus start that server, as showing a notification would);
//! - from a fixed list of absolute paths ([`DBUS_SEND`]), not through
//!   `PATH`, so neither `PATH` nor the working directory decides what runs;
//! - with a hard time limit: the process is killed when it takes longer.
//!
//! Whenever it can't tell (no bus address, no `dbus-send`, no watcher, an
//! error, a timeout) the answer is no, and closing the window quits, as it
//! did before there was a tray.
//!
//! The code is plain `std` and compiles on every platform, so it is built
//! and tested where the app is developed; only Linux calls [`present`].

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Where `dbus-send` is looked for, in order.
pub const DBUS_SEND: [&str; 4] = [
    "/usr/bin/dbus-send",
    "/bin/dbus-send",
    "/usr/local/bin/dbus-send",
    "/run/current-system/sw/bin/dbus-send",
];

/// The whole query may take this long, connecting to the bus included.
pub const LIMIT: Duration = Duration::from_secs(3);

/// How often the process is looked at while it runs.
const POLL: Duration = Duration::from_millis(25);

/// The first of [`DBUS_SEND`] that is a file.
#[must_use]
pub fn dbus_send() -> Option<PathBuf> {
    DBUS_SEND.iter().map(PathBuf::from).find(|p| p.is_file())
}

/// The session bus to ask, if one is already there: `address`
/// (`DBUS_SESSION_BUS_ADDRESS`) when it is set, else the socket `bus` in
/// `runtime_dir` (`XDG_RUNTIME_DIR`) when `exists` says it is there, as
/// systemd sessions have it. An address with an `autolaunch:` or
/// `unixexec:` transport anywhere in its list is refused: libdbus would
/// start a bus, or run a program, to connect.
#[must_use]
pub fn bus_address(
    address: Option<&OsStr>,
    runtime_dir: Option<&OsStr>,
    exists: impl FnOnce(&Path) -> bool,
) -> Option<std::ffi::OsString> {
    if let Some(address) = address.filter(|a| !a.is_empty()) {
        let starts_something = address.to_string_lossy().split(';').any(|transport| {
            let transport = transport.trim_start();
            transport.starts_with("autolaunch:") || transport.starts_with("unixexec:")
        });
        return (!starts_something).then(|| address.to_owned());
    }
    let socket = Path::new(runtime_dir.filter(|d| !d.is_empty())?).join("bus");
    if !socket.is_absolute() || !exists(&socket) {
        return None;
    }
    let mut address = std::ffi::OsString::from("unix:path=");
    address.push(escaped_path(&socket)?);
    Some(address)
}

/// `path` as the value of a D-Bus address: every byte outside the set an
/// address may hold as it is (`-0-9A-Za-z_/.`) as `%XX`. A path with a
/// `;` or `,` (they separate addresses and keys), or a control character,
/// is refused outright: no runtime directory has one, and no escaping
/// has to be trusted to keep such a path from becoming a second address.
fn escaped_path(path: &Path) -> Option<String> {
    use std::fmt::Write as _;
    let mut out = String::new();
    for &b in path.as_os_str().as_encoded_bytes() {
        match b {
            b';' | b',' => return None,
            b if b.is_ascii_control() => return None,
            b'-' | b'_' | b'/' | b'.' => out.push(char::from(b)),
            b if b.is_ascii_alphanumeric() => out.push(char::from(b)),
            b => {
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    Some(out)
}

/// `dbus-send` on the session bus at `bus`, with `args` after the common
/// ones. It gets the bus address and nothing else of the environment but
/// `HOME` (cookie authentication on a `tcp:` bus reads a file there).
fn dbus_send_on(tool: &Path, bus: &OsStr, args: &[&str]) -> Command {
    let mut cmd = Command::new(tool);
    cmd.args([
        "--session",
        "--type=method_call",
        "--print-reply",
        "--reply-timeout=1000",
    ])
    .args(args)
    .env_clear()
    .env("DBUS_SESSION_BUS_ADDRESS", bus);
    if let Some(home) = std::env::var_os("HOME") {
        cmd.env("HOME", home);
    }
    cmd
}

/// `dbus-send` asking the watcher whether a host is registered.
#[must_use]
pub fn query(tool: &Path, bus: &OsStr) -> Command {
    dbus_send_on(
        tool,
        bus,
        &[
            "--dest=org.kde.StatusNotifierWatcher",
            "/StatusNotifierWatcher",
            "org.freedesktop.DBus.Properties.Get",
            "string:org.kde.StatusNotifierWatcher",
            "string:IsStatusNotifierHostRegistered",
        ],
    )
}

/// `dbus-send` asking the notification server what it can do.
#[must_use]
pub fn capabilities_query(tool: &Path, bus: &OsStr) -> Command {
    dbus_send_on(
        tool,
        bus,
        &[
            "--dest=org.freedesktop.Notifications",
            "/org/freedesktop/Notifications",
            "org.freedesktop.Notifications.GetCapabilities",
        ],
    )
}

/// Whether a `GetCapabilities` reply lists a capability with which the
/// server parses the body: `body-markup`, and also `body-hyperlinks` or
/// `body-images` alone (a server that lists only those still reads `<a>`
/// or `<img>`).
#[must_use]
pub fn reads_markup(reply: &str) -> bool {
    reply.lines().any(|l| {
        matches!(
            l.trim(),
            "string \"body-markup\"" | "string \"body-hyperlinks\"" | "string \"body-images\""
        )
    })
}

/// Whether the notification server says it shows the body as plain text:
/// it answered, and without `body-markup`. No answer (no bus, no tool, a
/// timeout) is not a no, and the body is then escaped as for markup.
/// Blocks for up to [`LIMIT`].
#[must_use]
pub fn body_is_plain_text() -> bool {
    let bus = session_bus();
    let (Some(bus), Some(tool)) = (bus.as_deref(), dbus_send()) else {
        return false;
    };
    run_limited(&mut capabilities_query(&tool, bus), LIMIT)
        .is_some_and(|reply| !reads_markup(&reply))
}

/// [`bus_address`] from this process's environment.
fn session_bus() -> Option<std::ffi::OsString> {
    bus_address(
        std::env::var_os("DBUS_SESSION_BUS_ADDRESS").as_deref(),
        std::env::var_os("XDG_RUNTIME_DIR").as_deref(),
        |socket| std::fs::metadata(socket).is_ok(),
    )
}

/// Whether `dbus-send --print-reply` printed a property value of true
/// (`variant       boolean true`).
#[must_use]
pub fn host_registered(reply: &str) -> bool {
    reply.lines().any(|l| {
        let mut words = l.split_whitespace().rev();
        words.next() == Some("true") && words.next() == Some("boolean")
    })
}

/// Run `cmd` and return what it printed, if it ended well within `limit`.
/// It is killed when it takes longer; its input and error output go
/// nowhere.
#[must_use]
pub fn run_limited(cmd: &mut Command, limit: Duration) -> Option<String> {
    use std::io::Read as _;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < limit => std::thread::sleep(POLL),
            // Too slow, or it can't be watched: stop it and reap it.
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    // It has ended, so this can't wait: a reply fits the pipe's buffer, and
    // a process that printed more than that never ended above.
    let mut out = String::new();
    child.stdout.take()?.read_to_string(&mut out).ok()?;
    Some(out)
}

/// Whether a host is registered, asked with `tool` on the session bus at
/// `bus` ([`bus_address`]) through `run`. Without a bus or a tool nothing
/// is run.
pub fn probe(
    bus: Option<&OsStr>,
    tool: Option<&Path>,
    run: impl FnOnce(&mut Command) -> Option<String>,
) -> bool {
    let (Some(bus), Some(tool)) = (bus, tool) else {
        return false;
    };
    run(&mut query(tool, bus)).is_some_and(|reply| host_registered(&reply))
}

/// What is known about the desktop's tray host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Host {
    /// Not known yet (the app just started), or the last answer was a
    /// first "no" after a "yes" and is being checked again. Neither is a
    /// reason to quit on close, nor one to hide the window.
    Checking,
    /// A host shows tray icons.
    Present,
    /// There is none (two answers in a row said so).
    Absent,
}

/// How long until the next question after a settled answer, and the least
/// time between a "no" and the "no" that confirms it.
pub const REFRESH: Duration = Duration::from_secs(30);
pub const RECHECK: Duration = Duration::from_secs(3);
/// After a host was lost, it is asked for this often, for this long: a
/// panel that restarts is back within seconds.
pub const AFTER_LOSS: Duration = Duration::from_secs(5);
pub const AFTER_LOSS_FOR: Duration = Duration::from_secs(60);

/// What one answer led to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Observed {
    pub host: Host,
    /// A host that was there is now gone for good (confirmed): a window
    /// hidden in the tray has to come back.
    pub lost: bool,
    /// When to ask again.
    pub next: Duration,
}

/// Turns the answers of [`present`] into what the app acts on. One "no"
/// decides nothing: a slow bus after a resume, or a panel restarting,
/// gives one. Only a second "no" at least [`RECHECK`] after the first
/// counts, however soon it was asked for.
#[derive(Debug)]
pub struct HostWatch {
    host: Host,
    /// When the first "no" of the current run of them came.
    first_miss: Option<Instant>,
    /// A host was there before the current run of "no" answers.
    had_host: bool,
    /// When a host was last lost, while it hasn't come back.
    lost_at: Option<Instant>,
}

impl Default for HostWatch {
    fn default() -> Self {
        Self {
            host: Host::Checking,
            first_miss: None,
            had_host: false,
            lost_at: None,
        }
    }
}

impl HostWatch {
    /// Take one answer, given at `now`, into account.
    pub fn observe(&mut self, present: bool, now: Instant) -> Observed {
        if present {
            *self = Self {
                host: Host::Present,
                first_miss: None,
                had_host: true,
                lost_at: None,
            };
            return Observed {
                host: self.host,
                lost: false,
                next: REFRESH,
            };
        }
        if self.host == Host::Absent {
            return Observed {
                host: self.host,
                lost: false,
                next: self.pace(now),
            };
        }
        let since_first = self.first_miss.map(|at| now.saturating_duration_since(at));
        match since_first {
            Some(waited) if waited >= RECHECK => {
                let lost = self.had_host;
                self.host = Host::Absent;
                self.first_miss = None;
                self.had_host = false;
                self.lost_at = lost.then_some(now);
                Observed {
                    host: self.host,
                    lost,
                    next: self.pace(now),
                }
            }
            // The first "no", or one asked for too soon after it (a close
            // or a setting woke the watcher): not believed yet.
            waited => {
                self.first_miss.get_or_insert(now);
                self.host = Host::Checking;
                Observed {
                    host: self.host,
                    lost: false,
                    next: RECHECK.saturating_sub(waited.unwrap_or_default()),
                }
            }
        }
    }

    /// How soon to ask again while there is no host: often for a while
    /// after one was lost, else at the usual pace.
    fn pace(&self, now: Instant) -> Duration {
        let recent = self
            .lost_at
            .is_some_and(|at| now.saturating_duration_since(at) < AFTER_LOSS_FOR);
        if recent { AFTER_LOSS } else { REFRESH }
    }

    /// Start over: the answers so far are stale (nothing was asked for a
    /// while).
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

/// Whether the desktop shows tray icons now. Blocks for up to [`LIMIT`]:
/// never call it on the UI thread.
#[must_use]
pub fn present() -> bool {
    probe(session_bus().as_deref(), dbus_send().as_deref(), |cmd| {
        run_limited(cmd, LIMIT)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_registered_host_counts() {
        assert!(host_registered(
            "method return time=1.2 sender=:1.40 -> destination=:1.99 serial=3 reply_serial=2\n   variant       boolean true\n"
        ));
        assert!(!host_registered(
            "method return time=1.2 sender=:1.40 -> destination=:1.99 serial=3 reply_serial=2\n   variant       boolean false\n"
        ));
        assert!(!host_registered(""));
        assert!(!host_registered(
            "Error org.freedesktop.DBus.Error.ServiceUnknown: The name is not activatable"
        ));
        // Not fooled by the word elsewhere on a line.
        assert!(!host_registered("   string \"boolean true story\""));
    }

    #[test]
    fn without_a_bus_or_a_tool_nothing_is_run() {
        let tool = Path::new("/usr/bin/dbus-send");
        let never = |_: &mut Command| -> Option<String> { panic!("must not run anything") };
        assert!(!probe(None, Some(tool), never));
        assert!(!probe(Some(OsStr::new("unix:path=/run/bus")), None, never));
    }

    // D-Bus and its Unix socket paths exist only on Linux/BSD; on Windows
    // `/run/...` and `/usr/bin/...` aren't absolute paths, so this can't hold.
    #[cfg(unix)]
    #[test]
    fn only_a_bus_that_is_already_there_is_asked() {
        let os = OsStr::new;
        let no_socket = |_: &Path| false;
        let socket = |p: &Path| p == Path::new("/run/user/1000/bus");
        // The address the session gave.
        assert_eq!(
            bus_address(Some(os("unix:path=/run/user/1000/bus")), None, no_socket).as_deref(),
            Some(os("unix:path=/run/user/1000/bus"))
        );
        assert_eq!(
            bus_address(Some(os("tcp:host=localhost,port=4000")), None, no_socket).as_deref(),
            Some(os("tcp:host=localhost,port=4000"))
        );
        // Anything that would start a bus or run a program, wherever it
        // stands in the list: refused, and no fallback either.
        for starts in [
            "autolaunch:",
            "autolaunch:scope=x",
            "unix:path=/gone;autolaunch:",
            "unix:path=/gone; autolaunch:",
            "unixexec:path=/bin/evil",
            "unix:path=/gone;unixexec:path=/bin/evil,argv1=-x",
        ] {
            assert_eq!(
                bus_address(Some(os(starts)), Some(os("/run/user/1000")), socket),
                None,
                "{starts}"
            );
        }
        // No address: systemd's socket, when it is there.
        let found = bus_address(None, Some(os("/run/user/1000")), socket);
        assert_eq!(found.as_deref(), Some(os("unix:path=/run/user/1000/bus")));
        assert_eq!(
            bus_address(Some(os("")), Some(os("/run/user/1000")), socket),
            found
        );
        assert_eq!(
            bus_address(None, Some(os("/run/user/1000")), no_socket),
            None
        );
        assert_eq!(bus_address(None, Some(os("run/user")), |_| true), None);
        // A runtime directory can't smuggle in a second address, whatever
        // exists on disk under that name ...
        for smuggles in [
            "/home/u/x;unixexec:path=/home/u/e",
            "/home/u/x;autolaunch:",
            "/home/u/x,guid=1",
            "/home/u/x\n",
        ] {
            assert_eq!(
                bus_address(None, Some(os(smuggles)), |_| true),
                None,
                "{smuggles}"
            );
        }
        // ... and other unusual characters are escaped, not passed on.
        assert_eq!(
            bus_address(None, Some(os("/run/my user/50%=é")), |_| true).as_deref(),
            Some(os("unix:path=/run/my%20user/50%25%3D%C3%A9/bus"))
        );
        assert_eq!(bus_address(None, Some(os("")), |_| true), None);
        assert_eq!(bus_address(None, None, |_| true), None);
    }

    /// `secs` seconds after `start`.
    fn at(start: Instant, secs: u64) -> Instant {
        start + Duration::from_secs(secs)
    }

    #[test]
    fn one_no_decides_nothing_and_a_second_three_seconds_later_does() {
        let t0 = Instant::now();
        let mut watch = HostWatch::default();
        let seen = |o: Observed| (o.host, o.lost, o.next);
        // At start: unknown until two answers, 3 s apart, agree on none.
        assert_eq!(
            seen(watch.observe(false, t0)),
            (Host::Checking, false, RECHECK)
        );
        assert_eq!(
            seen(watch.observe(false, at(t0, 3))),
            (Host::Absent, false, REFRESH)
        );
        // Nothing was lost: there never was a host. Later answers of no
        // stay settled, at the slow pace.
        assert_eq!(
            seen(watch.observe(false, at(t0, 33))),
            (Host::Absent, false, REFRESH)
        );

        // A host appears (the extension was turned on).
        assert_eq!(
            seen(watch.observe(true, at(t0, 63))),
            (Host::Present, false, REFRESH)
        );

        // One failed probe (a slow bus after a resume): asked again soon,
        // nothing lost.
        assert_eq!(
            seen(watch.observe(false, at(t0, 93))),
            (Host::Checking, false, RECHECK)
        );
        assert_eq!(
            seen(watch.observe(true, at(t0, 96))),
            (Host::Present, false, REFRESH)
        );

        // Really gone: the second no says so, once.
        assert_eq!(watch.observe(false, at(t0, 126)).host, Host::Checking);
        let gone = watch.observe(false, at(t0, 129));
        assert_eq!((gone.host, gone.lost), (Host::Absent, true));
        assert!(!watch.observe(false, at(t0, 134)).lost, "reported once");

        // After a pause in asking, the old answers don't count.
        watch.observe(true, at(t0, 200));
        watch.reset();
        assert_eq!(watch.observe(false, at(t0, 300)).host, Host::Checking);
        let none = watch.observe(false, at(t0, 303));
        assert_eq!((none.host, none.lost), (Host::Absent, false));
    }

    #[test]
    fn a_second_no_asked_for_too_soon_confirms_nothing() {
        let t0 = Instant::now();
        let mut watch = HostWatch::default();
        watch.observe(true, t0);
        // One probe times out after a resume ...
        let first = watch.observe(false, at(t0, 30));
        assert_eq!((first.host, first.next), (Host::Checking, RECHECK));
        // ... the user clicks close, which wakes the watcher at once, and
        // again a second later: the bus is still slow, but it is too soon
        // to believe it. The schedule stays where it was.
        let woken = watch.observe(false, at(t0, 30) + Duration::from_millis(40));
        assert_eq!((woken.host, woken.lost), (Host::Checking, false));
        assert_eq!(woken.next, Duration::from_millis(2960));
        let again = watch.observe(false, at(t0, 31));
        assert_eq!(
            (again.host, again.next),
            (Host::Checking, Duration::from_secs(2))
        );
        // The bus recovered by the time the real recheck is due.
        assert_eq!(watch.observe(true, at(t0, 33)).host, Host::Present);
        // And when it hasn't, only then is the host gone.
        watch.observe(false, at(t0, 60));
        assert_eq!(watch.observe(false, at(t0, 61)).host, Host::Checking);
        let gone = watch.observe(false, at(t0, 63));
        assert_eq!((gone.host, gone.lost), (Host::Absent, true));
    }

    #[test]
    fn after_a_loss_the_host_is_asked_for_often_for_a_minute() {
        let t0 = Instant::now();
        let mut watch = HostWatch::default();
        watch.observe(true, t0);
        watch.observe(false, at(t0, 30));
        // The panel restarts: lost, and asked for again in seconds.
        let lost = watch.observe(false, at(t0, 33));
        assert_eq!(
            (lost.host, lost.lost, lost.next),
            (Host::Absent, true, AFTER_LOSS)
        );
        assert_eq!(watch.observe(false, at(t0, 38)).next, AFTER_LOSS);
        // Back five seconds later, not thirty.
        let back = watch.observe(true, at(t0, 43));
        assert_eq!((back.host, back.next), (Host::Present, REFRESH));

        // Lost and never back: after a minute, the usual pace.
        watch.observe(false, at(t0, 73));
        assert!(watch.observe(false, at(t0, 76)).lost);
        assert_eq!(watch.observe(false, at(t0, 130)).next, AFTER_LOSS);
        assert_eq!(watch.observe(false, at(t0, 136)).next, REFRESH);
        // A desktop that never had a host is never asked often.
        let mut never = HostWatch::default();
        never.observe(false, t0);
        assert_eq!(never.observe(false, at(t0, 3)).next, REFRESH);
    }

    #[test]
    fn only_a_server_that_lists_body_markup_reads_markup() {
        let caps = "method return time=1.2 sender=:1.30 -> destination=:1.99 serial=5 reply_serial=2\n   array [\n      string \"actions\"\n      string \"body\"\n      string \"body-markup\"\n   ]\n";
        assert!(reads_markup(caps));
        // Hyperlinks or images alone are parsed too.
        for only in ["body-hyperlinks", "body-images"] {
            let caps = format!(
                "method return\n   array [\n      string \"body\"\n      string \"{only}\"\n   ]\n"
            );
            assert!(reads_markup(&caps), "{only}");
        }
        let plain = "method return\n   array [\n      string \"actions\"\n      string \"body\"\n      string \"x-body-markup-not\"\n   ]\n";
        assert!(!reads_markup(plain));
        assert!(!reads_markup(""));
        let query = capabilities_query(Path::new("/usr/bin/dbus-send"), OsStr::new("unix:path=/b"));
        let args: Vec<_> = query
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args.last().map(String::as_str),
            Some("org.freedesktop.Notifications.GetCapabilities")
        );
    }

    #[test]
    fn the_query_asks_the_watcher_for_a_host_with_only_the_bus_address() {
        let bus = OsStr::new("unix:path=/run/user/1000/bus");
        let mut seen = None;
        let found = probe(Some(bus), Some(Path::new("/usr/bin/dbus-send")), |cmd| {
            seen = Some((
                cmd.get_program().to_owned(),
                cmd.get_args()
                    .map(|a| a.to_string_lossy().into_owned())
                    .collect::<Vec<_>>(),
                cmd.get_envs()
                    .map(|(k, v)| (k.to_owned(), v.map(OsStr::to_owned)))
                    .collect::<Vec<_>>(),
            ));
            Some("   variant       boolean true\n".into())
        });
        assert!(found);
        let (program, args, envs) = seen.unwrap();
        assert_eq!(program, "/usr/bin/dbus-send", "an absolute path, not PATH");
        assert!(args.contains(&"--session".to_owned()));
        assert!(args.contains(&"--dest=org.kde.StatusNotifierWatcher".to_owned()));
        assert_eq!(
            args.last().map(String::as_str),
            Some("string:IsStatusNotifierHostRegistered")
        );
        // The bus address, and HOME when there is one: nothing else.
        let mut expected = vec![(
            std::ffi::OsString::from("DBUS_SESSION_BUS_ADDRESS"),
            Some(bus.to_owned()),
        )];
        if let Some(home) = std::env::var_os("HOME") {
            expected.push(("HOME".into(), Some(home)));
        }
        assert_eq!(envs, expected);
        // A reply that says no, an error, a timeout: no host.
        let tool = Some(Path::new("/usr/bin/dbus-send"));
        assert!(!probe(Some(bus), tool, |_| Some(
            "   variant       boolean false\n".into()
        )));
        assert!(!probe(Some(bus), tool, |_| None));
    }

    // D-Bus and its Unix socket paths exist only on Linux/BSD; on Windows
    // `/run/...` and `/usr/bin/...` aren't absolute paths, so this can't hold.
    #[cfg(unix)]
    #[test]
    fn every_candidate_is_an_absolute_path() {
        assert!(DBUS_SEND.iter().all(|p| Path::new(p).is_absolute()));
    }

    #[cfg(unix)]
    #[test]
    fn a_command_that_ends_in_time_gives_its_output() {
        let mut echo = Command::new("/bin/sh");
        echo.args(["-c", "echo '   variant       boolean true'"]);
        let out = run_limited(&mut echo, Duration::from_secs(10)).unwrap();
        assert!(host_registered(&out), "{out:?}");
        // A failure gives nothing, whatever it printed.
        let mut fails = Command::new("/bin/sh");
        fails.args(["-c", "echo boolean true; exit 1"]);
        assert_eq!(run_limited(&mut fails, Duration::from_secs(10)), None);
        // So does a program that isn't there.
        let mut missing = Command::new("/nonexistent/dbus-send");
        assert_eq!(run_limited(&mut missing, Duration::from_secs(10)), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_command_that_hangs_is_killed_at_the_limit() {
        let mut hangs = Command::new("/bin/sh");
        hangs.args(["-c", "exec sleep 30"]);
        let started = Instant::now();
        assert_eq!(run_limited(&mut hangs, Duration::from_millis(200)), None);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "returned after {:?}, not after the sleep",
            started.elapsed()
        );
    }
}
