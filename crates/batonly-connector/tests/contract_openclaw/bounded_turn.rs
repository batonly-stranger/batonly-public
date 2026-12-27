//! A CLI run with a hard bound (#1860). `openclaw agent --timeout <s>` is
//! OpenClaw's own limit on the turn, and `Command::output` waits for the
//! CLI however long it takes: on trains 206 and 207 a C70 stage ran 25 to
//! 30 min (once until the runner's watchdog killed the test). [`run`] kills
//! the run's whole process group after `within`, so a turn that gets no
//! answer fails in minutes with what the CLI printed so far.

use std::io::Read;
use std::os::unix::process::CommandExt as _;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::contract;

/// How long one `openclaw agent` turn may run before it is killed: the
/// 120 s `--timeout` C70 sends, plus room for the CLI to start and print.
pub(super) const TURN_KILL: Duration = Duration::from_secs(150);

/// What a bounded run printed and how it ended.
pub(super) struct Ran {
    /// Standard output, then standard error.
    pub out: String,
    /// The process exited 0.
    pub ok: bool,
    /// It was still running after `within` and was killed.
    pub killed: bool,
}

/// Run `cmd` in a process group of its own, with standard input closed and
/// both outputs read; kill the group (TERM, then KILL after 5 s) if it is
/// still running after `within`.
pub(super) fn run(mut cmd: Command, within: Duration) -> Ran {
    let mut child = cmd
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let reader = |p: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut p) = p {
                let _ = p.read_to_end(&mut buf);
            }
            buf
        })
    };
    let stdout = reader(child.stdout.take().map(|p| Box::new(p) as _));
    let stderr = reader(child.stderr.take().map(|p| Box::new(p) as _));
    let t0 = Instant::now();
    let mut killed = false;
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if t0.elapsed() >= within {
            killed = true;
            contract::kill_group(child.id(), Duration::from_secs(5));
            break child.wait().unwrap();
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let text = |h: std::thread::JoinHandle<Vec<u8>>| {
        String::from_utf8_lossy(&h.join().unwrap_or_default()).into_owned()
    };
    Ran {
        out: format!("{} {}", text(stdout), text(stderr)),
        ok: status.success() && !killed,
        killed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_quick_run_keeps_its_output() {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", "echo out; echo err >&2"]);
        let r = run(c, Duration::from_secs(30));
        assert!(r.ok && !r.killed, "{}", r.out);
        assert!(r.out.contains("out") && r.out.contains("err"), "{}", r.out);
    }

    #[test]
    fn a_failed_run_is_not_ok() {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", "echo nope; exit 3"]);
        let r = run(c, Duration::from_secs(30));
        assert!(!r.ok && !r.killed, "{}", r.out);
        assert!(r.out.contains("nope"), "{}", r.out);
    }

    #[test]
    fn a_hung_run_is_killed_with_what_it_printed() {
        // A child of the run (the backgrounded sleep) holds the pipes too:
        // the whole group goes, or the readers would wait for it.
        let mut c = Command::new("/bin/sh");
        c.args(["-c", "echo started; sleep 600 & sleep 600"]);
        let t0 = Instant::now();
        let r = run(c, Duration::from_secs(1));
        assert!(r.killed && !r.ok, "{}", r.out);
        assert!(r.out.contains("started"), "{}", r.out);
        assert!(t0.elapsed() < Duration::from_secs(20), "{:?}", t0.elapsed());
    }
}
