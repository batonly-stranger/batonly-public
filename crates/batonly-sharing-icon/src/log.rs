//! The icon's own log (#1481): `connector/logs/sharing-icon.log` under the
//! data folder, beside the sharing part's `connector.log`.
//!
//! The sharing part starts the icon with its standard error going nowhere,
//! so anything the icon only printed there was lost (#1481: "Open Batonly"
//! did nothing and left no trace). Every line goes to the file as well.
//!
//! The file is small and kept small: past [`MAX_BYTES`] it becomes
//! `sharing-icon.log.old` (one kept) and a new one starts. The icon never
//! creates the folder: it is the sharing part's, and when it is missing the
//! line goes to standard error only. A link in the file's place is refused
//! on Windows. Writing the log never fails the icon.

use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// The file's name in `connector/logs`.
pub const FILE: &str = "sharing-icon.log";
/// The size past which the file is set aside as `.old` before a write.
pub const MAX_BYTES: u64 = 256 * 1024;
/// The longest message kept on one line (in characters).
const MAX_CHARS: usize = 1000;

/// The icon's log.
#[derive(Debug, Clone)]
pub struct Log {
    path: PathBuf,
}

impl Log {
    /// The log for the data folder `data_dir`.
    #[must_use]
    pub fn new(data_dir: &Path) -> Self {
        Self {
            path: path(data_dir),
        }
    }

    /// The file this log writes.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Write `msg` (one line, now) to the file and to standard error.
    pub fn line(&self, msg: &str) {
        let line = format_line(SystemTime::now(), msg);
        eprint!("{line}");
        let _ = self.append(&line);
    }

    /// Append a finished line, setting a full file aside first.
    ///
    /// # Errors
    /// The file could not be set aside, opened or written.
    pub fn append(&self, line: &str) -> io::Result<()> {
        if fs::metadata(&self.path).is_ok_and(|m| m.len() > MAX_BYTES) {
            let mut old = self.path.clone().into_os_string();
            old.push(".old");
            // When it can't be set aside (held open elsewhere), the line is
            // still written: a longer file beats a lost line.
            let _ = fs::rename(&self.path, old);
        }
        // Not `create_dir_all`: the folder is the sharing part's.
        let mut options = OpenOptions::new();
        options.append(true).create(true);
        // On Windows the file is opened as itself, not what a link in its
        // place points to, and then a link is refused (as the connector
        // opens its own log).
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            /// `FILE_FLAG_OPEN_REPARSE_POINT`.
            const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            options.custom_flags(OPEN_REPARSE_POINT);
        }
        let mut f = options.open(&self.path)?;
        if !f.metadata()?.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the log is not a plain file",
            ));
        }
        f.write_all(line.as_bytes())
    }
}

/// The log's path for the data folder `data_dir`.
#[must_use]
pub fn path(data_dir: &Path) -> PathBuf {
    data_dir.join("connector").join("logs").join(FILE)
}

/// `2026-12-12T18:38:11Z batonly-sharing: <msg>` and a newline. The message
/// is kept on one line: line breaks and other control characters (Windows's
/// error texts end with one) become spaces, and a very long one is cut.
#[must_use]
pub fn format_line(at: SystemTime, msg: &str) -> String {
    let msg: String = msg
        .trim()
        .chars()
        .map(|c| if c.is_control() || hidden(c) { ' ' } else { c })
        .take(MAX_CHARS)
        .collect();
    format!("{} batonly-sharing: {msg}\n", utc(at))
}

/// A character that changes how a line shows without showing itself: the
/// bidirectional controls, zero-width characters and the byte-order mark.
fn hidden(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

/// `at` as `YYYY-MM-DDTHH:MM:SSZ` (UTC, as the connector's log). Before
/// 1970: the epoch.
#[must_use]
pub fn utc(at: SystemTime) -> String {
    let secs = at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let (y, m, d) = civil(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// The date of `days` since 1970-01-01 (Howard Hinnant's `civil_from_days`).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    // Both are small and positive by construction.
    (
        y,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    #[test]
    fn times_are_utc_like_the_connectors_log() {
        assert_eq!(utc(at(0)), "1970-01-01T00:00:00Z");
        // Tess's process log: 2026-12-12T18:38:11Z.
        assert_eq!(utc(at(1_797_100_691)), "2026-12-12T18:38:11Z");
        // A leap day and the turn of a year.
        assert_eq!(utc(at(951_782_400)), "2000-02-29T00:00:00Z");
        assert_eq!(utc(at(1_798_761_599)), "2026-12-31T23:59:59Z");
        assert_eq!(
            utc(UNIX_EPOCH - Duration::from_secs(5)),
            "1970-01-01T00:00:00Z"
        );
    }

    #[test]
    fn a_line_is_one_line() {
        let l = format_line(at(0), "Access is denied. (os error 5)\r\n");
        assert_eq!(
            l,
            "1970-01-01T00:00:00Z batonly-sharing: Access is denied. (os error 5)\n"
        );
        let l = format_line(at(0), "a\nb\tc");
        assert_eq!(l.lines().count(), 1);
        assert!(l.ends_with("a b c\n"));
        let l = format_line(at(0), "a\u{202E}b\u{200B}c\u{2066}d\u{FEFF}e");
        assert!(l.ends_with("a b c d e\n"), "{l:?}");
        let long = "x".repeat(5000);
        assert!(format_line(at(0), &long).len() < MAX_CHARS + 60);
    }

    #[test]
    fn lines_are_appended_beside_the_connectors_log() {
        let dir = tempfile::tempdir().unwrap();
        let log = Log::new(dir.path());
        assert_eq!(
            log.path(),
            dir.path()
                .join("connector")
                .join("logs")
                .join("sharing-icon.log")
        );
        // The folder is not the icon's to make: without it, nothing is written.
        log.line("lost");
        assert!(log.append("x\n").is_err());
        assert!(!dir.path().join("connector").exists());

        fs::create_dir_all(dir.path().join("connector").join("logs")).unwrap();
        log.line("one");
        log.line("two");
        let text = fs::read_to_string(log.path()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].ends_with(" batonly-sharing: one"));
        assert!(lines[1].ends_with(" batonly-sharing: two"));
    }

    #[test]
    fn a_full_log_is_set_aside_once() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("connector").join("logs")).unwrap();
        let log = Log::new(dir.path());
        let old = dir
            .path()
            .join("connector")
            .join("logs")
            .join("sharing-icon.log.old");
        fs::write(log.path(), vec![b'a'; usize::try_from(MAX_BYTES).unwrap()]).unwrap();
        // At the limit: still the same file.
        log.append("b\n").unwrap();
        assert!(!old.exists());
        // Past it: set aside, a new file starts; an older .old is replaced.
        fs::write(&old, "older").unwrap();
        log.append("c\n").unwrap();
        assert_eq!(fs::read_to_string(log.path()).unwrap(), "c\n");
        assert_eq!(
            fs::metadata(&old).unwrap().len(),
            MAX_BYTES + 2,
            "the full file became .old"
        );
    }

    #[test]
    fn a_full_log_that_cant_be_set_aside_still_takes_the_line() {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("connector").join("logs");
        fs::create_dir_all(&logs).unwrap();
        let log = Log::new(dir.path());
        fs::write(
            log.path(),
            vec![b'a'; usize::try_from(MAX_BYTES).unwrap() + 1],
        )
        .unwrap();
        // A non-empty folder in the `.old` place: the rename fails everywhere.
        fs::create_dir_all(logs.join("sharing-icon.log.old").join("x")).unwrap();
        log.append("kept\n").unwrap();
        assert!(fs::read_to_string(log.path()).unwrap().ends_with("akept\n"));
    }
}
