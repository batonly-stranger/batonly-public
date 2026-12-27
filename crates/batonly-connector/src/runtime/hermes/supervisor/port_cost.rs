//! #599: what one Hermes port-gate call costs, measured. An `#[ignore]`d
//! test: it changes nothing in the gate, it only times it.
//!
//! The gate ([`super::Inner::port_now`], called from the gate closure on an
//! async worker) reads the IPv4 and IPv6 listener tables and asks the OS when
//! the listening process started (`sysinfo` on Windows). This builds a
//! [`PortWatch`] over the real readers, binds a listener in this process so
//! the gate takes its full pass path (the gateway alone on the port, start
//! time checked), and times `PortWatch::listeners` N times, then each reader
//! on its own. N is 200 unless `BATONLY_GATE_N` says otherwise.
//!
//! Windows (the real answer) uses `batonly_winpipe` and `sysinfo`, exactly as
//! the supervisor does. Elsewhere the connector has no listener-table
//! reader, so a stand-in is timed (a `netstat` run per IPv4 table, `sysinfo`
//! for the start time): those numbers prove the harness, not Windows.
//!
//! ```text
//! cargo test -p batonly-connector --lib port_gate_cost -- --ignored --nocapture
//! ```

use std::net::TcpListener;
use std::time::{Duration, Instant};

use super::super::identity::{GateState, GatewayIdentity};
use super::super::port::{Bound, PortTables, PortWatch};

#[cfg(windows)]
fn tables(_port: u16) -> PortTables {
    super::sys::port_tables()
}

/// Stand-in readers for macOS and Linux: one `netstat` run for the IPv4
/// table (a process spawn Windows does not pay), plus a row for this
/// process's own listener so the gate reaches the start-time check.
#[cfg(not(windows))]
fn tables(port: u16) -> PortTables {
    use super::super::identity::{ConnRow, PortListener};
    PortTables {
        listeners_v4: Box::new(move || {
            let out = std::process::Command::new("netstat")
                .arg("-an")
                .output()
                .map_err(|e| e.to_string())?;
            std::hint::black_box(out.stdout.len());
            Ok(vec![PortListener {
                addr: [127, 0, 0, 1].into(),
                port,
                pid: std::process::id(),
            }])
        }),
        listeners_v6: Box::new(|| Ok(Vec::new())),
        connections_v4: Box::new(|| Ok(Vec::<ConnRow>::new())),
        started: Box::new(started_secs),
        pause: Box::new(std::thread::sleep),
        now: Box::new(Instant::now),
    }
}

/// The same refresh the Windows backend does for a process's start time.
#[cfg(not(windows))]
fn started_secs(pid: u32) -> Option<u64> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
    let pid = Pid::from_u32(pid);
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing(),
    );
    sys.process(pid)
        .map(sysinfo::Process::start_time)
        .filter(|s| *s != 0)
}

/// One line: min / median / p95 / max of `samples`, in milliseconds.
fn summary(name: &str, mut samples: Vec<Duration>) -> String {
    samples.sort();
    let ms = |d: Duration| d.as_secs_f64() * 1000.0;
    let at = |pct: usize| samples[(samples.len() * pct).div_ceil(100).clamp(1, samples.len()) - 1];
    format!(
        "{name:<22} n={:<4} min {:>8.3}  median {:>8.3}  p95 {:>8.3}  max {:>8.3}  (ms)",
        samples.len(),
        ms(samples[0]),
        ms(at(50)),
        ms(at(95)),
        ms(samples[samples.len() - 1]),
    )
}

fn time<T>(n: usize, mut f: impl FnMut() -> T) -> Vec<Duration> {
    (0..n)
        .map(|_| {
            let t = Instant::now();
            std::hint::black_box(f());
            t.elapsed()
        })
        .collect()
}

#[test]
#[ignore = "a measurement (#599), run by hand: see the module docs"]
fn port_gate_cost() {
    let n: usize = std::env::var("BATONLY_GATE_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200);
    // A listener of this process stands for the gateway.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let pid = std::process::id();
    let started = (tables(port).started)(pid).expect("this process's start time");
    let id = GatewayIdentity {
        pid,
        start_time: (started * 100).to_string(),
    };

    let watch = PortWatch::new(tables(port));
    watch.set_port(port);
    let bound = Bound {
        id: &id,
        earlier: &[],
        home: "measure",
    };
    // The full pass path, or the numbers are for something else.
    let (gate, _) = watch.listeners(&bound);
    assert_eq!(
        gate,
        GateState::Verified,
        "the gate did not take its pass path"
    );

    let t = tables(port);
    println!(
        "port gate cost ({}, {} {}), listener on 127.0.0.1:{port}",
        if cfg!(windows) {
            "real readers"
        } else {
            "STAND-IN readers, not Windows"
        },
        std::env::consts::OS,
        std::env::consts::ARCH,
    );
    println!(
        "{}",
        summary("gate (whole call)", time(n, || watch.listeners(&bound)))
    );
    println!(
        "{}",
        summary("  listeners IPv4", time(n, || (t.listeners_v4)()))
    );
    println!(
        "{}",
        summary("  listeners IPv6", time(n, || (t.listeners_v6)()))
    );
    println!(
        "{}",
        summary("  start time (sysinfo)", time(n, || (t.started)(pid)))
    );
}
