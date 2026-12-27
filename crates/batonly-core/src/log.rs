//! Timestamped diagnostic lines on stderr (#181).
//!
//! The connector and the CLI's long-running relay loops write their
//! diagnostics to stderr, which the service manager keeps as the log file.
//! [`elog!`](crate::elog) prefixes each line with the UTC time in RFC 3339
//! with milliseconds, so the lines can be matched against the relay's
//! journald and Cloudflare's logs:
//!
//! ```text
//! 2026-11-16T09:41:07.312Z batonly-connector: relay disconnected: ...
//! ```
//!
//! No logging framework: one line per call, written with stderr locked so
//! lines from different tasks never interleave.
//!
//! Text that another party chose (a paired device, the relay, a runtime)
//! goes into a line through [`untrusted`], which keeps it on one line,
//! inside quotes and free of terminal control characters.

use std::fmt;
use std::fmt::Write as _;
use std::io::Write;

use crate::types::Timestamp;

/// The current UTC time in RFC 3339 with milliseconds, always three digits:
/// `2026-11-16T09:41:07.312Z`.
#[must_use]
pub fn stamp() -> String {
    stamp_at(Timestamp::now().unix_millis())
}

/// [`stamp`] for a given time, ms since the Unix epoch.
#[must_use]
pub fn stamp_at(unix_ms: i64) -> String {
    // `Timestamp` drops ".000"; log lines keep a fixed width.
    let whole = Timestamp::from_unix_seconds(unix_ms.div_euclid(1000)).to_string();
    let base = whole.strip_suffix('Z').unwrap_or(&whole);
    format!("{base}.{:03}Z", unix_ms.rem_euclid(1000))
}

/// The most characters of the text [`untrusted`] keeps; the rest is counted.
pub const UNTRUSTED_MAX_CHARS: usize = 240;

/// Text another party chose, in a form that is safe inside one log line (or
/// one line of terminal output).
///
/// Use it for every string in a log line that a paired device, the relay or
/// a runtime supplied, directly or through an error's text:
///
/// ```
/// use batonly_core::log::untrusted;
///
/// assert_eq!(untrusted("replay"), r#""replay""#);
/// assert_eq!(untrusted("a\nb\u{1b}[2J"), r#""a\nb\u{1b}[2J""#);
/// ```
///
/// The result is the text between double quotes with:
///
/// - line breaks and tabs written as `\n`, `\r` and `\t`, so the text
///   cannot start a line of its own;
/// - every other control character (C0, DEL and C1: ESC, the one-byte CSI
///   U+009B and so on), the Unicode line and paragraph separators, the
///   bidirectional controls and the other characters that draw nothing
///   ([`crate::text::is_hidden`]) written as `\u{..}`, so a terminal acts
///   on none of them;
/// - `"` and `\` escaped, so the quotes mark where the text ends and an
///   escape the text itself contains cannot pass for one written here;
/// - at most [`UNTRUSTED_MAX_CHARS`] characters kept; what was cut is
///   counted after the closing quote (`"…" (+1234 bytes)`).
///
/// It is for diagnostics, not for decisions: the escaped form is not meant
/// to be parsed back.
#[must_use]
pub fn untrusted(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(UNTRUSTED_MAX_CHARS) + 2);
    out.push('"');
    let mut cut = 0;
    for (n, (at, c)) in text.char_indices().enumerate() {
        if n == UNTRUSTED_MAX_CHARS {
            cut = text.len() - at;
            break;
        }
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if crate::text::is_hidden(c) => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    if cut > 0 {
        let _ = write!(out, " (+{cut} bytes)");
    }
    out
}

/// Write one timestamped line to stderr, or to the log file installed with
/// [`install_file`]. Use [`elog!`](crate::elog).
pub fn line(args: fmt::Arguments<'_>) {
    if let Ok(mut guard) = SINK.lock()
        && let Some(sink) = guard.as_mut()
    {
        let text = bounded_line(&format!("{} {args}", stamp()));
        if sink.file.append(&text).is_ok() {
            if sink.mirror {
                let _ = writeln!(std::io::stderr().lock(), "{text}");
            }
            return;
        }
        // The file can't be written (disk full, folder gone): stderr
        // still gets the line, cut the same way (it may be the service
        // manager's handle on the log).
        let _ = writeln!(std::io::stderr().lock(), "{text}");
        return;
    }
    let mut err = std::io::stderr().lock();
    let _ = writeln!(err, "{} {args}", stamp());
}

/// The most bytes of one line in a log file; the rest is counted.
pub const FILE_LINE_MAX: usize = 1024;

/// `text` as the log writer writes one line of a log file: control and
/// hidden characters as escapes, at most [`FILE_LINE_MAX`] bytes. For text
/// read back from a log file before it is shown (the service's log tail).
#[must_use]
pub fn file_line(text: &str) -> String {
    bounded_line(text)
}

/// `text` as one plain line for a log file: line breaks and other control
/// characters written as escapes (so a value cannot start a line of its
/// own), and cut at [`FILE_LINE_MAX`] bytes with the cut counted. The log
/// file is bounded by this and by [`Rotation`], whatever a line's
/// arguments hold.
fn bounded_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(FILE_LINE_MAX + 32));
    for (i, c) in text.char_indices() {
        if out.len() + c.len_utf8() > FILE_LINE_MAX {
            let _ = write!(out, "...(+{} bytes)", text.len() - i);
            return out;
        }
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push('\t'),
            c if c.is_control() || crate::text::is_hidden(c) => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

/// How a log file is kept bounded: when it would pass `max_bytes`, it
/// becomes `<name>.1`, the older ones move up (`.1` to `.2`...), and the
/// one past `keep` is deleted. The most disk the files use is
/// `max_bytes * (keep + 1)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rotation {
    /// The size at which the file is rotated.
    pub max_bytes: u64,
    /// How many rotated files are kept.
    pub keep: u32,
}

/// The connector's log: 5 MiB a file, 3 rotated, so at most 20 MiB. A
/// connector writes a few lines for each task and for each relay
/// reconnect, about 150 bytes each: 5 MiB is weeks of lines, and 20 MiB
/// costs nothing on a disk.
pub const CONNECTOR_ROTATION: Rotation = Rotation {
    max_bytes: 5 * 1024 * 1024,
    keep: 3,
};

/// The desktop app's log: 1 MiB a file, 2 rotated, so at most 3 MiB. The app
/// writes a line only for a notice or a failure; a month of them is a few
/// KiB.
pub const APP_ROTATION: Rotation = Rotation {
    max_bytes: 1024 * 1024,
    keep: 2,
};

/// A log file that rotates by size ([`Rotation`]). Owner-only (`0600`).
#[derive(Debug)]
pub struct RotatingFile {
    path: std::path::PathBuf,
    rotation: Rotation,
    file: std::fs::File,
    size: u64,
}

impl RotatingFile {
    /// Open `path` for appending (created owner-only with its folder), and
    /// rotate it at once if it is already `max_bytes` or more.
    ///
    /// # Errors
    ///
    /// The file or its folder can't be created or opened.
    pub fn open(path: &std::path::Path, rotation: Rotation) -> std::io::Result<Self> {
        if let Some(dir) = path.parent() {
            create_private_dir(dir)?;
        }
        let (file, size) = open_append(path)?;
        let mut f = Self {
            path: path.to_path_buf(),
            rotation,
            file,
            size,
        };
        if f.size >= rotation.max_bytes {
            f.rotate()?;
        }
        Ok(f)
    }

    /// Append `line` and a line break, rotating first if the file would
    /// pass its size.
    ///
    /// # Errors
    ///
    /// The write failed.
    pub fn append(&mut self, line: &str) -> std::io::Result<()> {
        let n = line.len() as u64 + 1;
        if self.size > 0 && self.size + n > self.rotation.max_bytes {
            self.rotate()?;
        }
        // One write, so a line is never split by another writer's.
        let mut buf = String::with_capacity(line.len() + 1);
        buf.push_str(line);
        buf.push('\n');
        self.file.write_all(buf.as_bytes())?;
        self.size += n;
        Ok(())
    }

    fn numbered(&self, n: u32) -> std::path::PathBuf {
        let mut name = self.path.clone().into_os_string();
        name.push(format!(".{n}"));
        name.into()
    }

    fn rotate(&mut self) -> std::io::Result<()> {
        let keep = self.rotation.keep;
        let moved = (|| -> std::io::Result<()> {
            if keep == 0 {
                return std::fs::remove_file(&self.path);
            }
            let _ = std::fs::remove_file(self.numbered(keep));
            for n in (1..keep).rev() {
                match std::fs::rename(self.numbered(n), self.numbered(n + 1)) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
            }
            std::fs::rename(&self.path, self.numbered(1))
        })();
        if moved.is_err() {
            // A file that can't be moved (another program holds it open on
            // Windows) is emptied instead: the log stays bounded.
            self.file.set_len(0)?;
            self.size = 0;
            return Ok(());
        }
        let (file, size) = open_append(&self.path)?;
        self.file = file;
        self.size = size;
        Ok(())
    }
}

fn create_private_dir(dir: &std::path::Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(dir)?;
    // The log folder itself, not a link to another; an existing one is
    // made owner-only.
    let meta = std::fs::symlink_metadata(dir)?;
    if !meta.is_dir() {
        return Err(std::io::Error::other(format!(
            "{} is not a folder (a link?)",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if meta.permissions().mode() & 0o077 != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

/// Open the log for appending: never through a link (`O_NOFOLLOW`), only a
/// plain file, and owner-only (an existing file is tightened).
fn open_append(path: &std::path::Path) -> std::io::Result<(std::fs::File, u64)> {
    let mut o = std::fs::OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let f = o.open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::other(format!(
            "{} is not a plain file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if meta.permissions().mode() & 0o077 != 0 {
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok((f, meta.len()))
}

struct Sink {
    file: RotatingFile,
    /// Also write each line to stderr (an app run from a terminal).
    mirror: bool,
}

static SINK: std::sync::Mutex<Option<Sink>> = std::sync::Mutex::new(None);

/// From now on [`elog!`](crate::elog) lines go to the rotating file at
/// `path` (each cut and made one plain line, [`FILE_LINE_MAX`]), and also
/// to stderr when `mirror`. Replaces an earlier file. The desktop app's
/// log uses this.
///
/// # Errors
///
/// The file can't be opened; lines then keep going to stderr.
pub fn install_file(
    path: &std::path::Path,
    rotation: Rotation,
    mirror: bool,
) -> std::io::Result<()> {
    let file = RotatingFile::open(path, rotation)?;
    if let Ok(mut s) = SINK.lock() {
        *s = Some(Sink { file, mirror });
    }
    Ok(())
}

/// For a process the service manager started with its stderr on the log
/// file at `path`: take that file over, so it can be rotated. The manager
/// keeps its own handle, which follows a renamed file; this process then
/// writes its [`elog!`](crate::elog) lines to the new one. Does nothing,
/// and returns `false`, when stderr is not that file (run in a terminal,
/// say), or on Windows, where there is no service yet.
#[must_use]
pub fn adopt_service_log(path: &std::path::Path, rotation: Rotation) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let Ok(on_disk) = std::fs::metadata(path) else {
            return false;
        };
        let Ok(err) = rustix::fs::fstat(rustix::stdio::stderr()) else {
            return false;
        };
        // `st_dev` is `u64` on Linux but `i32` on macOS: the conversion is
        // needed there and a no-op here.
        #[allow(clippy::useless_conversion)]
        let dev = u64::try_from(err.st_dev).ok();
        let same = err.st_ino == on_disk.ino() && dev == Some(on_disk.dev());
        same && install_file(path, rotation, false).is_ok()
    }
    #[cfg(not(unix))]
    {
        let _ = (path, rotation);
        false
    }
}

/// `eprintln!` with an RFC 3339 UTC timestamp in front (see [`log`](crate::log)).
#[macro_export]
macro_rules! elog {
    ($($arg:tt)*) => {
        $crate::log::line(::std::format_args!($($arg)*))
    };
}

/// Whether debug lines ([`dlog!`](crate::dlog)) are written:
/// `BATONLY_DEBUG=1` in the environment, read once.
#[must_use]
pub fn debug_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("BATONLY_DEBUG").is_some_and(|v| v == "1"))
}

/// [`elog!`](crate::elog), only when [`debug_enabled`]: detail that is
/// noise in a normal log (a retried call, say).
#[macro_export]
macro_rules! dlog {
    ($($arg:tt)*) => {
        if $crate::log::debug_enabled() {
            $crate::log::line(::std::format_args!($($arg)*))
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(dir: &std::path::Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn a_log_rotates_by_size_and_keeps_the_newest_files_only() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("logs").join("x.log");
        let rot = Rotation {
            max_bytes: 100,
            keep: 2,
        };
        let mut f = RotatingFile::open(&p, rot).unwrap();
        for i in 0..40 {
            // 19 bytes with the line break: five lines fill a file.
            f.append(&format!("line {i:03} 0123456789")).unwrap();
        }
        assert_eq!(names(p.parent().unwrap()), ["x.log", "x.log.1", "x.log.2"]);
        let read = |n: &str| std::fs::read_to_string(p.parent().unwrap().join(n)).unwrap();
        // Newest in the file, older in .1 and .2; nothing older kept.
        assert!(read("x.log").contains("line 039"));
        assert!(read("x.log.1").contains("line 03"));
        assert!(!read("x.log.2").contains("line 039"));
        let all = [read("x.log"), read("x.log.1"), read("x.log.2")].concat();
        assert!(!all.contains("line 000"), "the oldest line is gone");
        for n in ["x.log", "x.log.1", "x.log.2"] {
            let len = std::fs::metadata(p.parent().unwrap().join(n))
                .unwrap()
                .len();
            assert!(len <= rot.max_bytes, "{n}: {len}");
        }
    }

    #[test]
    fn an_oversized_log_is_rotated_when_opened() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("c.log");
        std::fs::write(&p, "x".repeat(500)).unwrap();
        let rot = Rotation {
            max_bytes: 100,
            keep: 1,
        };
        let mut f = RotatingFile::open(&p, rot).unwrap();
        f.append("fresh").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "fresh\n");
        assert_eq!(
            std::fs::metadata(d.path().join("c.log.1")).unwrap().len(),
            500
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_log_and_its_folder_are_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("logs").join("a.log");
        let _f = RotatingFile::open(&p, APP_ROTATION).unwrap();
        let mode = |q: &std::path::Path| std::fs::metadata(q).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&p), 0o600);
        assert_eq!(mode(p.parent().unwrap()), 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_log_is_refused_and_a_loose_one_tightened() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = tempfile::tempdir().unwrap();
        let other = d.path().join("other.txt");
        std::fs::write(&other, "keep").unwrap();
        let link = d.path().join("l.log");
        std::os::unix::fs::symlink(&other, &link).unwrap();
        assert!(RotatingFile::open(&link, APP_ROTATION).is_err());
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "keep");
        let loose = d.path().join("loose.log");
        std::fs::write(&loose, "").unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o644)).unwrap();
        let _f = RotatingFile::open(&loose, APP_ROTATION).unwrap();
        let mode = std::fs::metadata(&loose).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // A linked log folder is refused too.
        let real = d.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, d.path().join("logs")).unwrap();
        assert!(RotatingFile::open(&d.path().join("logs").join("a.log"), APP_ROTATION).is_err());
    }

    #[test]
    fn a_file_line_is_one_plain_bounded_line() {
        let s = bounded_line("a\nb\r\u{1b}[2J\u{202e}c");
        assert_eq!(s, "a\\nb\\r\\u{1b}[2J\\u{202e}c");
        let long = bounded_line(&"é".repeat(2000));
        assert!(long.len() <= FILE_LINE_MAX + 24, "{}", long.len());
        assert!(long.ends_with(" bytes)"), "{long}");
        assert_eq!(bounded_line("plain\ttext"), "plain\ttext");
    }

    #[test]
    fn rotation_numbers_are_the_documented_ones() {
        assert_eq!(
            CONNECTOR_ROTATION.max_bytes * u64::from(CONNECTOR_ROTATION.keep + 1),
            20 << 20
        );
        assert_eq!(
            APP_ROTATION.max_bytes * u64::from(APP_ROTATION.keep + 1),
            3 << 20
        );
    }

    #[test]
    fn stamps_are_rfc3339_utc_with_millis() {
        assert_eq!(stamp_at(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(stamp_at(1_794_822_067_312), "2026-11-16T09:41:07.312Z");
        assert_eq!(stamp_at(1_794_822_067_000), "2026-11-16T09:41:07.000Z");
        let now = stamp();
        assert_eq!(now.len(), 24, "{now}");
        assert!(now.parse::<Timestamp>().is_ok(), "{now}");
    }

    #[test]
    fn untrusted_text_is_quoted_and_plain_text_is_kept() {
        assert_eq!(untrusted(""), r#""""#);
        assert_eq!(untrusted("peer_unknown"), r#""peer_unknown""#);
        assert_eq!(untrusted("naïve 文字 ok"), "\"naïve 文字 ok\"");
    }

    #[test]
    fn untrusted_text_stays_on_one_line() {
        let s = untrusted("a\nb\r\nc\td\u{85}e\u{2028}f\u{2029}g\u{b}h\u{c}i");
        assert_eq!(s, r#""a\nb\r\nc\td\u{85}e\u{2028}f\u{2029}g\u{b}h\u{c}i""#);
        assert_eq!(s.lines().count(), 1);
        assert!(
            !s.chars()
                .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
        );
    }

    #[test]
    fn untrusted_text_holds_no_control_or_invisible_character() {
        // Every C0, DEL and C1 control, the bidirectional controls and a tag.
        let mut all: String = (0u32..=0x9f)
            .filter(|n| *n < 0x20 || *n >= 0x7f)
            .filter_map(char::from_u32)
            .collect();
        all.push_str("\u{202e}\u{2066}\u{200b}\u{feff}\u{e0041}");
        let s = untrusted(&all);
        assert!(s.is_ascii(), "{s}");
        assert!(!s.chars().any(char::is_control), "{s}");
        assert!(s.contains(r"\u{1b}") && s.contains(r"\u{9b}") && s.contains(r"\u{7f}"));
        assert!(s.contains(r"\u{202e}") && s.contains(r"\u{e0041}"));
    }

    #[test]
    fn untrusted_text_cannot_close_its_own_quotes_or_fake_an_escape() {
        assert_eq!(untrusted(r#"a" b"#), r#""a\" b""#);
        // A backslash the text holds is doubled: `\n` written by the sender
        // does not read as a line break escaped here.
        assert_eq!(untrusted(r"a\nb"), r#""a\\nb""#);
    }

    #[test]
    fn untrusted_text_is_cut_and_the_cut_is_counted() {
        let long = "é".repeat(UNTRUSTED_MAX_CHARS + 10);
        let s = untrusted(&long);
        assert_eq!(
            s,
            format!("\"{}\" (+20 bytes)", "é".repeat(UNTRUSTED_MAX_CHARS))
        );
        let exact = "x".repeat(UNTRUSTED_MAX_CHARS);
        assert_eq!(untrusted(&exact), format!("\"{exact}\""));
    }
}
