//! The machine readings the Hermes copies' guards need (instances.md § 7.2):
//! available memory before a gateway start, and a running gateway's RSS.
//!
//! Each reading runs a system tool with a cleared environment and a short
//! timeout, never a program from B's `PATH`: `/bin/ps` and `vm_stat` on
//! macOS, `/proc/meminfo` and `/bin/ps` on Linux, `tasklist` and PowerShell
//! from the system directory on Windows. A reading that fails is `None`:
//! the memory guard then lets the start go ahead (it guards B's machine, and
//! a broken reading must not stop every copy; the warning is not shown),
//! and no RSS restart happens.

use std::time::Duration;

use async_trait::async_trait;

use super::super::profile::HermesHome;

/// Memory and RSS readings (tests swap them).
#[async_trait]
pub trait HostProbe: Send + Sync + 'static {
    /// Memory available for a new process, MiB.
    async fn available_memory_mb(&self) -> Option<u64>;
    /// The resident memory of the gateway serving `home`, MiB: Unix, the
    /// sum over the process group its spawn record names; Windows, the
    /// gateway the supervisor verified (`verified_pid`).
    async fn gateway_rss_mb(&self, home: &HermesHome, verified_pid: Option<u32>) -> Option<u64>;
}

/// The readings of this machine.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemProbe;

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Run `bin args` with a cleared environment; its standard output.
async fn output(bin: &str, args: &[&str]) -> Option<String> {
    let mut c = tokio::process::Command::new(bin);
    c.args(args)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        c.creation_flags(CREATE_NO_WINDOW);
    }
    let out = tokio::time::timeout(PROBE_TIMEOUT, c.output())
        .await
        .ok()?
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// `MemAvailable` from `/proc/meminfo`, MiB.
#[must_use]
pub fn parse_meminfo(text: &str) -> Option<u64> {
    let kb: u64 = text
        .lines()
        .find_map(|l| l.strip_prefix("MemAvailable:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    Some(kb / 1024)
}

/// Free, inactive and speculative pages from macOS's `vm_stat`, MiB.
#[must_use]
pub fn parse_vm_stat(text: &str) -> Option<u64> {
    let page: u64 = text
        .lines()
        .next()?
        .split("page size of ")
        .nth(1)?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    let pages = |key: &str| -> Option<u64> {
        text.lines()
            .find_map(|l| l.strip_prefix(key))?
            .trim()
            .trim_end_matches('.')
            .parse()
            .ok()
    };
    let total = pages("Pages free:")?
        + pages("Pages inactive:")?
        + pages("Pages speculative:").unwrap_or(0);
    Some(total.saturating_mul(page) / (1024 * 1024))
}

/// The summed RSS (KiB in `ps`) of the processes of group `pgid` in
/// `ps -A -o pgid=,rss=` output, MiB.
#[must_use]
pub fn parse_ps_group(text: &str, pgid: u32) -> Option<u64> {
    let mut kb = 0u64;
    let mut any = false;
    for l in text.lines() {
        let mut it = l.split_whitespace();
        let (Some(g), Some(r)) = (it.next(), it.next()) else {
            continue;
        };
        if g.parse::<u32>().ok() == Some(pgid) {
            kb += r.parse::<u64>().ok()?;
            any = true;
        }
    }
    any.then_some(kb / 1024)
}

/// The memory column of `tasklist /FO CSV /NH` for one process
/// (`"python.exe","1234","Console","1","123,456 K"`), MiB.
#[must_use]
pub fn parse_tasklist(text: &str) -> Option<u64> {
    let line = text.lines().find(|l| l.starts_with('"'))?;
    let mem = line.rsplit("\",\"").next()?.trim_end_matches('"');
    let kb: u64 = mem
        .chars()
        .filter(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .ok()?;
    Some(kb / 1024)
}

#[async_trait]
impl HostProbe for SystemProbe {
    async fn available_memory_mb(&self) -> Option<u64> {
        #[cfg(target_os = "linux")]
        {
            parse_meminfo(&tokio::fs::read_to_string("/proc/meminfo").await.ok()?)
        }
        #[cfg(target_os = "macos")]
        {
            parse_vm_stat(&output("/usr/bin/vm_stat", &[]).await?)
        }
        #[cfg(windows)]
        {
            let root = super::super::profile::windows_system_root(std::env::var_os("SystemRoot"));
            let ps = format!(r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe");
            let kb: u64 = output(
                &ps,
                &[
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "(Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory",
                ],
            )
            .await?
            .trim()
            .parse()
            .ok()?;
            Some(kb / 1024)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            None
        }
    }

    async fn gateway_rss_mb(&self, home: &HermesHome, verified_pid: Option<u32>) -> Option<u64> {
        #[cfg(unix)]
        {
            let _ = verified_pid;
            let g = super::super::supervisor::recorded_group(home)?;
            parse_ps_group(&output("/bin/ps", &["-A", "-o", "pgid=,rss="]).await?, g)
        }
        #[cfg(windows)]
        {
            let _ = home;
            let pid = verified_pid?;
            let root = super::super::profile::windows_system_root(std::env::var_os("SystemRoot"));
            let tl = format!(r"{root}\System32\tasklist.exe");
            parse_tasklist(
                &output(&tl, &["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"]).await?,
            )
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (home, verified_pid);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readings_parse() {
        assert_eq!(
            parse_meminfo("MemTotal: 8000000 kB\nMemAvailable:    2097152 kB\n"),
            Some(2048)
        );
        assert_eq!(parse_meminfo("MemTotal: 1 kB\n"), None);
        let vm = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free:                               65536.\nPages active:  1.\nPages inactive:                           65536.\nPages speculative:                            0.\n";
        assert_eq!(parse_vm_stat(vm), Some(2048));
        let ps = "  100  2048\n  100  1024\n  200 999999\n";
        assert_eq!(parse_ps_group(ps, 100), Some(3));
        assert_eq!(parse_ps_group(ps, 300), None);
        assert_eq!(
            parse_tasklist("\"python.exe\",\"1234\",\"Console\",\"1\",\"1,572,864 K\"\r\n"),
            Some(1536)
        );
        assert_eq!(parse_tasklist("INFO: No tasks are running\r\n"), None);
    }

    #[tokio::test]
    async fn this_machine_has_a_memory_reading() {
        if cfg!(any(target_os = "linux", target_os = "macos")) {
            assert!(
                SystemProbe
                    .available_memory_mb()
                    .await
                    .is_some_and(|m| m > 0)
            );
        }
    }
}
