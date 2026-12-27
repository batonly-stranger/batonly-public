//! Keeping a failed Mode 3 attempt's gateway logs (`[mode3]
//! keep_failure_logs`, off by default).
//!
//! An attempt's Hermes home is deleted at teardown, and with it the only
//! record of why the turn failed. With the switch on, the host copies the
//! home's log files, before the teardown, to
//! `<data>/connector/diagnostics/mode3/<attempt>/`:
//!
//! - **Only log files.** Regular files with one link, directly in the
//!   home's `logs/` directory, whose names end in `.log`; never
//!   `config.yaml`, `.env`, sessions, transcripts, state or anything a
//!   symbolic link points to (files are opened without following links and
//!   checked after the open).
//! - **Redacted.** Every line goes through [`crate::redact`], with the
//!   attempt's own secrets (the gateway's environment) removed by value.
//! - **Bounded.** At most [`MAX_FILES`] files, the last [`MAX_FILE_BYTES`]
//!   of each (read, and again after redaction, so a kept file is at most
//!   that plus one note line), and the newest [`KEEP_ATTEMPTS`] attempts;
//!   older ones are deleted.
//! - **Private.** Directories `0700`, files `0600`.
//!
//! **Why it is off by default.** The gateway's logs are not only Hermes's
//! own words: they can quote the task (A's text, tool output from A's
//! sandbox, the model's reply), which B otherwise keeps no copy of once the
//! attempt ends. Redaction removes what looks like a key, not that text.
//! So B turns this on to find a fault and turns it off again.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::AttemptName;

/// The most log files copied from one attempt.
pub const MAX_FILES: usize = 5;
/// The most bytes read from the end of one log file.
pub const MAX_FILE_BYTES: u64 = 256 * 1024;
/// How many attempts' logs are kept; older ones are deleted.
pub const KEEP_ATTEMPTS: usize = 10;
/// `<connector>/diagnostics/mode3`.
pub const DIAGNOSTICS_DIR: &str = "diagnostics/mode3";
/// The directory of an attempt home that holds its logs.
const LOGS_DIR: &str = "logs";

/// What [`keep_failure_logs`] kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// The attempt's directory.
    pub dir: PathBuf,
    /// The files written there, by name.
    pub files: Vec<String>,
    /// Older attempts' directories removed for the retention cap.
    pub removed: usize,
    /// Why the retention cap could not be applied, if it could not (the
    /// attempt's own logs are kept all the same).
    pub prune_error: Option<String>,
}

fn private_dir(p: &Path) -> io::Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(p) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let m = fs::symlink_metadata(p)?;
    if !m.is_dir() {
        return Err(io::Error::other(format!(
            "{} is not a directory",
            p.display()
        )));
    }
    fs::set_permissions(p, fs::Permissions::from_mode(0o700))
}

/// A log file's name: ends in `.log`, plain characters only.
fn log_name(name: &str) -> bool {
    name.len() <= 64
        && name.len() > ".log".len()
        && Path::new(name).extension().is_some_and(|e| e == "log")
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The last [`MAX_FILE_BYTES`] of the regular, singly linked file at
/// `path`, from a line start when the file was cut. `None` when it is
/// anything else.
fn read_tail(path: &Path) -> io::Result<Option<(String, bool)>> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.nlink() != 1 {
        return Ok(None);
    }
    let cut = m.len() > MAX_FILE_BYTES;
    if cut {
        f.seek(SeekFrom::Start(m.len() - MAX_FILE_BYTES))?;
    }
    let mut buf = Vec::new();
    // Bounded even when the file grows while it is read.
    f.take(MAX_FILE_BYTES).read_to_end(&mut buf)?;
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if cut {
        // The cut may be inside a line (and inside a secret): start at the
        // next whole line.
        text = text
            .split_once('\n')
            .map(|(_, rest)| rest.to_owned())
            .unwrap_or_default();
    }
    Ok(Some((text, cut)))
}

/// The first line of a kept file whose start was left out.
const CUT_NOTE: &str = "[batonly: earlier lines were left out]\n";

/// The end of `text` that fits [`MAX_FILE_BYTES`], from a line start, and
/// whether anything was left out.
fn last_lines(text: String) -> (String, bool) {
    let cap = usize::try_from(MAX_FILE_BYTES).unwrap_or(usize::MAX);
    if text.len() <= cap {
        return (text, false);
    }
    let mut at = text.len() - cap;
    while !text.is_char_boundary(at) {
        at += 1;
    }
    let kept = text[at..]
        .split_once('\n')
        .map(|(_, rest)| rest.to_owned())
        .unwrap_or_default();
    (kept, true)
}

fn write_private(path: &Path, text: &str) -> io::Result<()> {
    let mut f: File = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    f.write_all(text.as_bytes())?;
    f.set_permissions(fs::Permissions::from_mode(0o600))
}

/// Delete all but the newest [`KEEP_ATTEMPTS`] attempt directories in
/// `base` (by modification time, then name), never `keep`. Returns how
/// many went. Entries that are not attempt directories are left alone.
fn prune(base: &Path, keep: &str) -> io::Result<usize> {
    let mut dirs: Vec<(i64, i64, String)> = Vec::new();
    for e in fs::read_dir(base)? {
        let e = e?;
        let Ok(name) = e.file_name().into_string() else {
            continue;
        };
        if AttemptName::new(&name).is_err() {
            continue;
        }
        let m = fs::symlink_metadata(e.path())?;
        if m.is_dir() {
            dirs.push((m.mtime(), m.mtime_nsec(), name));
        }
    }
    dirs.sort();
    let mut removed = 0;
    let mut extra = dirs.len().saturating_sub(KEEP_ATTEMPTS);
    for (_, _, name) in dirs {
        if extra == 0 {
            break;
        }
        if name == keep {
            continue;
        }
        fs::remove_dir_all(base.join(&name))?;
        removed += 1;
        extra -= 1;
    }
    Ok(removed)
}

/// Copy the log files of the attempt home at `home` (its `HERMES_HOME`) to
/// `<connector_dir>/diagnostics/mode3/<attempt>/`, redacted and bounded as
/// the module docs say. `secrets` are the attempt's own secret values.
/// `Ok(None)` when the home has no log file to keep.
///
/// # Errors
///
/// The first file-system failure; what was written before it stays (it is
/// redacted already) and falls under the retention cap.
pub fn keep_failure_logs(
    connector_dir: &Path,
    attempt: &AttemptName,
    home: &Path,
    secrets: &[&str],
) -> io::Result<Option<Kept>> {
    let logs = home.join(LOGS_DIR);
    match fs::symlink_metadata(&logs) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    }
    let mut names: Vec<String> = fs::read_dir(&logs)?
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| log_name(n))
        .collect();
    names.sort();
    let mut texts = Vec::new();
    for name in names {
        if texts.len() == MAX_FILES {
            break;
        }
        // A link, a FIFO or a file that went meanwhile is skipped.
        let Ok(Some((text, cut))) = read_tail(&logs.join(&name)) else {
            continue;
        };
        // Redaction can lengthen a line (a control byte becomes a
        // three-byte mark): the kept text is held to the cap too.
        let (redacted, cut_again) = last_lines(crate::redact::redact_text(&text, secrets));
        let mut out = String::new();
        if cut || cut_again {
            out.push_str(CUT_NOTE);
        }
        out.push_str(&redacted);
        texts.push((name, out));
    }
    if texts.is_empty() {
        return Ok(None);
    }
    // The connector's own directory is checked, never made or changed.
    if !fs::symlink_metadata(connector_dir)?.is_dir() {
        return Err(io::Error::other(format!(
            "{} is not a directory",
            connector_dir.display()
        )));
    }
    let mut base = connector_dir.to_owned();
    for part in DIAGNOSTICS_DIR.split('/') {
        base.push(part);
        private_dir(&base)?;
    }
    let dir = base.join(attempt.as_str());
    // Fresh each time: an attempt's name is used once.
    match fs::symlink_metadata(&dir) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(&dir)?,
        Ok(_) => fs::remove_file(&dir)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    let mut files = Vec::new();
    for (name, text) in texts {
        write_private(&dir.join(&name), &text)?;
        files.push(name);
    }
    let (removed, prune_error) = match prune(&base, attempt.as_str()) {
        Ok(n) => (n, None),
        Err(e) => (0, Some(e.to_string())),
    };
    Ok(Some(Kept {
        dir,
        files,
        removed,
        prune_error,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attempt(n: usize) -> AttemptName {
        AttemptName::new(&format!("01a21749-8a5a-776e-ac6d-{n:012}")).unwrap()
    }

    fn mode(p: &Path) -> u32 {
        fs::symlink_metadata(p).unwrap().mode() & 0o7777
    }

    /// A home with `logs/` holding `files`, and the things beside it that
    /// must never be copied.
    fn home(root: &Path, files: &[(&str, &str)]) -> PathBuf {
        let home = root.join("home");
        fs::create_dir_all(home.join("logs")).unwrap();
        fs::create_dir_all(home.join("sessions")).unwrap();
        fs::write(home.join(".env"), "PRIVATE_ENV_LINE=1\n").unwrap();
        fs::write(home.join("config.yaml"), "private_config: 1\n").unwrap();
        fs::write(home.join("sessions/s.json"), "private session\n").unwrap();
        for (n, t) in files {
            fs::write(home.join("logs").join(n), t).unwrap();
        }
        home
    }

    #[test]
    fn only_log_files_are_copied_redacted_and_private() {
        let d = tempfile::tempdir().unwrap();
        let key = format!("sk-or-v1-{}", "ab12".repeat(16));
        let own = "attempt-own-secret-value";
        let h = home(
            d.path(),
            &[
                (
                    "agent.log",
                    &format!("turn failed: HTTP 404\nkey {key}\nenv {own} end\n"),
                ),
                ("errors.log", "Authorization: Bearer abc.def\n"),
                ("state.db", "not a log\n"),
                ("notes.txt", "not a log either\n"),
                (".hidden.log", "hidden\n"),
            ],
        );
        fs::create_dir_all(h.join("logs/sub.log")).unwrap();
        fs::write(h.join("logs/sub.log/inner.log"), "nested\n").unwrap();
        std::os::unix::fs::symlink(h.join(".env"), h.join("logs/link.log")).unwrap();
        fs::hard_link(h.join("config.yaml"), h.join("logs/hard.log")).unwrap();
        let cdir = d.path().join("connector");
        fs::create_dir_all(&cdir).unwrap();

        let kept = keep_failure_logs(&cdir, &attempt(1), &h, &[own])
            .unwrap()
            .unwrap();
        assert_eq!(kept.files, ["agent.log", "errors.log"]);
        assert_eq!(kept.removed, 0);
        assert_eq!(
            kept.dir,
            cdir.join("diagnostics/mode3").join(attempt(1).as_str())
        );
        let on_disk: Vec<String> = {
            let mut v: Vec<String> = fs::read_dir(&kept.dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            v.sort();
            v
        };
        assert_eq!(on_disk, ["agent.log", "errors.log"]);
        let agent = fs::read_to_string(kept.dir.join("agent.log")).unwrap();
        assert_eq!(
            agent,
            "turn failed: HTTP 404\nkey [redacted]\nenv [redacted] end\n"
        );
        assert_eq!(
            fs::read_to_string(kept.dir.join("errors.log")).unwrap(),
            "Authorization: Bearer [redacted]\n"
        );
        // Nothing of the files beside the logs, by any route.
        let all = format!(
            "{agent}{}",
            fs::read_to_string(kept.dir.join("errors.log")).unwrap()
        );
        for private in [
            "PRIVATE_ENV_LINE",
            "private_config",
            "private session",
            &key,
            own,
        ] {
            assert!(!all.contains(private), "{private}");
        }
        // Private all the way down.
        for p in [
            cdir.join("diagnostics"),
            cdir.join("diagnostics/mode3"),
            kept.dir.clone(),
        ] {
            assert_eq!(mode(&p), 0o700, "{}", p.display());
        }
        for f in &kept.files {
            assert_eq!(mode(&kept.dir.join(f)), 0o600, "{f}");
        }
    }

    #[test]
    fn a_home_without_logs_keeps_nothing() {
        let d = tempfile::tempdir().unwrap();
        let cdir = d.path().join("connector");
        fs::create_dir_all(&cdir).unwrap();
        // No logs directory at all.
        let bare = d.path().join("bare");
        fs::create_dir_all(&bare).unwrap();
        assert_eq!(
            keep_failure_logs(&cdir, &attempt(1), &bare, &[]).unwrap(),
            None
        );
        // A logs directory with no log file.
        let h = home(d.path(), &[("state.db", "x")]);
        assert_eq!(
            keep_failure_logs(&cdir, &attempt(1), &h, &[]).unwrap(),
            None
        );
        // `logs` as a link to a directory of logs: not followed.
        let linked = d.path().join("linked");
        fs::create_dir_all(&linked).unwrap();
        std::os::unix::fs::symlink(h.join("sessions"), linked.join("logs")).unwrap();
        assert_eq!(
            keep_failure_logs(&cdir, &attempt(1), &linked, &[]).unwrap(),
            None
        );
        assert!(!cdir.join("diagnostics").exists(), "nothing was created");
    }

    #[test]
    fn a_long_log_keeps_its_end_from_a_whole_line() {
        let d = tempfile::tempdir().unwrap();
        let line = "0123456789 the same line again\n";
        let cap = usize::try_from(MAX_FILE_BYTES).unwrap();
        let mut text = String::from("FIRST LINE\n");
        while text.len() < cap * 2 {
            text.push_str(line);
        }
        text.push_str("LAST LINE\n");
        let h = home(d.path(), &[("gateway.log", &text), ("small.log", "one\n")]);
        let cdir = d.path().join("connector");
        fs::create_dir_all(&cdir).unwrap();
        let kept = keep_failure_logs(&cdir, &attempt(1), &h, &[])
            .unwrap()
            .unwrap();
        let out = fs::read_to_string(kept.dir.join("gateway.log")).unwrap();
        assert!(out.len() <= cap + 64, "{}", out.len());
        assert!(out.len() > cap / 2);
        assert!(out.starts_with(CUT_NOTE));
        assert!(out.ends_with("LAST LINE\n"));
        assert!(!out.contains("FIRST LINE"));
        // Every kept line is a whole one.
        for l in out.lines().skip(1) {
            assert!(l == line.trim_end() || l == "LAST LINE", "{l}");
        }
        assert_eq!(
            fs::read_to_string(kept.dir.join("small.log")).unwrap(),
            "one\n"
        );
    }

    /// A secret that the cut point falls inside: the cut line goes whole,
    /// so no piece of it is kept (a piece would be too short to look like
    /// a secret).
    #[test]
    fn a_secret_across_the_cut_is_not_kept_in_part() {
        let d = tempfile::tempdir().unwrap();
        let cap = usize::try_from(MAX_FILE_BYTES).unwrap();
        let key = format!("sk-or-v1-{}", "Qz7".repeat(20));
        let tail = "tail line\n".repeat(100);
        // The last `cap` bytes start 10 bytes into the key.
        let after_key = "\n".len() + tail.len();
        let before = "x".repeat(1000) + "\nkey=";
        let pad = "p".repeat(cap - after_key - (key.len() - 10));
        let text = format!("{before}{key}{pad}\n{tail}");
        assert_eq!(text.len() - cap, before.len() + 10);
        let h = home(d.path(), &[("agent.log", &text)]);
        let cdir = d.path().join("connector");
        fs::create_dir_all(&cdir).unwrap();
        let kept = keep_failure_logs(&cdir, &attempt(1), &h, &[])
            .unwrap()
            .unwrap();
        let out = fs::read_to_string(kept.dir.join("agent.log")).unwrap();
        assert_eq!(out, format!("{CUT_NOTE}{tail}"));
        assert!(!out.contains("Qz7"));
    }

    /// Control bytes become a three-byte mark each: the kept file still
    /// fits the cap (plus the note line).
    #[test]
    fn a_log_of_control_bytes_still_fits_the_cap() {
        let d = tempfile::tempdir().unwrap();
        let cap = usize::try_from(MAX_FILE_BYTES).unwrap();
        let line = "\u{1b}".repeat(99) + "\n";
        let text = line.repeat(cap / line.len());
        assert!(text.len() <= cap);
        let h = home(d.path(), &[("agent.log", &text)]);
        let cdir = d.path().join("connector");
        fs::create_dir_all(&cdir).unwrap();
        let kept = keep_failure_logs(&cdir, &attempt(1), &h, &[])
            .unwrap()
            .unwrap();
        let out = fs::read_to_string(kept.dir.join("agent.log")).unwrap();
        assert!(out.len() <= cap + CUT_NOTE.len(), "{}", out.len());
        assert!(out.len() > cap / 2);
        assert!(out.starts_with(CUT_NOTE));
        let mark = "\u{fffd}".repeat(99);
        assert!(out.lines().skip(1).all(|l| l == mark));
        assert!(!out.contains('\u{1b}'));
    }

    /// The connector's directory is never made or changed here.
    #[test]
    fn a_missing_connector_directory_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let h = home(d.path(), &[("agent.log", "x\n")]);
        let cdir = d.path().join("connector");
        assert!(keep_failure_logs(&cdir, &attempt(1), &h, &[]).is_err());
        assert!(!cdir.exists());
        fs::create_dir_all(&cdir).unwrap();
        fs::set_permissions(&cdir, fs::Permissions::from_mode(0o750)).unwrap();
        keep_failure_logs(&cdir, &attempt(1), &h, &[])
            .unwrap()
            .unwrap();
        assert_eq!(mode(&cdir), 0o750, "left as it was");
    }

    /// Retention deletes real attempt directories only: an attempt-named
    /// link is neither counted nor followed, and its target stays.
    #[test]
    fn retention_leaves_an_attempt_named_link_alone() {
        let d = tempfile::tempdir().unwrap();
        let h = home(d.path(), &[("agent.log", "x\n")]);
        let cdir = d.path().join("connector");
        let base = cdir.join(DIAGNOSTICS_DIR);
        fs::create_dir_all(&base).unwrap();
        let outside = d.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep.txt"), "x").unwrap();
        // Named as the oldest attempt would be.
        let link = base.join(attempt(0).as_str());
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let mut removed = 0;
        for n in 1..=KEEP_ATTEMPTS + 1 {
            let kept = keep_failure_logs(&cdir, &attempt(n), &h, &[])
                .unwrap()
                .unwrap();
            assert_eq!(kept.prune_error, None);
            removed += kept.removed;
            let t = std::time::SystemTime::UNIX_EPOCH
                + std::time::Duration::from_secs(1_000_000_000 + u64::try_from(n).unwrap());
            File::open(&kept.dir).unwrap().set_modified(t).unwrap();
        }
        assert_eq!(removed, 1);
        assert!(!base.join(attempt(1).as_str()).exists());
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert!(outside.join("keep.txt").exists());
    }

    #[test]
    fn at_most_five_files_are_copied() {
        let d = tempfile::tempdir().unwrap();
        let files: Vec<(String, String)> = (0..8)
            .map(|i| (format!("l{i}.log"), format!("{i}\n")))
            .collect();
        let refs: Vec<(&str, &str)> = files
            .iter()
            .map(|(n, t)| (n.as_str(), t.as_str()))
            .collect();
        let h = home(d.path(), &refs);
        let cdir = d.path().join("connector");
        fs::create_dir_all(&cdir).unwrap();
        let kept = keep_failure_logs(&cdir, &attempt(1), &h, &[])
            .unwrap()
            .unwrap();
        assert_eq!(kept.files.len(), MAX_FILES);
        assert_eq!(
            kept.files,
            ["l0.log", "l1.log", "l2.log", "l3.log", "l4.log"]
        );
        assert_eq!(fs::read_dir(&kept.dir).unwrap().count(), MAX_FILES);
    }

    #[test]
    fn only_the_newest_ten_attempts_are_kept() {
        let d = tempfile::tempdir().unwrap();
        let h = home(d.path(), &[("agent.log", "x\n")]);
        let cdir = d.path().join("connector");
        fs::create_dir_all(&cdir).unwrap();
        let base = cdir.join(DIAGNOSTICS_DIR);
        let mut removed = 0;
        for n in 1..=KEEP_ATTEMPTS + 3 {
            let kept = keep_failure_logs(&cdir, &attempt(n), &h, &[])
                .unwrap()
                .unwrap();
            removed += kept.removed;
            // Distinct modification times in the past, oldest first.
            let t = std::time::SystemTime::UNIX_EPOCH
                + std::time::Duration::from_secs(1_000_000_000 + u64::try_from(n).unwrap());
            File::open(&kept.dir).unwrap().set_modified(t).unwrap();
        }
        assert_eq!(removed, 3);
        // Something that is not an attempt's directory is left alone.
        fs::write(base.join("README"), "x").unwrap();
        let mut left: Vec<String> = fs::read_dir(&base)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n != "README")
            .collect();
        left.sort();
        let want: Vec<String> = (4..=KEEP_ATTEMPTS + 3)
            .map(|n| attempt(n).as_str().to_owned())
            .collect();
        assert_eq!(left, want);
        // The same attempt again replaces its own directory.
        let again = keep_failure_logs(&cdir, &attempt(KEEP_ATTEMPTS + 3), &h, &[])
            .unwrap()
            .unwrap();
        assert_eq!(again.removed, 0);
        assert!(base.join("README").exists());
    }
}
