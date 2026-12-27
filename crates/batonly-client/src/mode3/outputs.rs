//! Copy-out (mode3.md § 8): the regular files under `/home/batonly/work/out/`
//! brought back to A as untrusted bytes, after A stopped every guest process.
//!
//! The guest is B's: its listing is checked by the provider
//! ([`SandboxProvider::list_outputs`]), each file is read through the
//! backend's agent into a file A names and creates itself, with A's limits
//! enforced while reading ([`CopyLimits`]: 1 GiB per file, 4 GiB and 256
//! files per attempt, 10 minutes for the whole copy). A file that doesn't
//! come back whole is deleted and reported.
//!
//! Names on A's disk are A's choice (AP-1): every directory component goes
//! through [`crate::results::safe_file_name`], the file name through
//! [`crate::results::result_name`] (the allow list: anything that is not a
//! known document or media type gets `.txt`), and a name that collides
//! with an earlier one, ignoring case, gets `-2`, `-3`, ... The guest's
//! own name only reaches A's UI as text with hidden characters removed.

use std::path::{Path, PathBuf};
use std::time::Duration;

use batonly_sandbox::{SandboxName, SandboxProvider};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt as _;

/// What copy-out brought back (the data behind `TaskView.mode3.outputs`).
/// Codes and numbers only; every name is text from the guest, shown
/// verbatim as data and never as a path to open.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputsView {
    /// Files saved whole.
    #[serde(default)]
    pub files: Vec<OutputFile>,
    /// Files listed but not saved, with the reason code.
    #[serde(default)]
    pub failed: Vec<FailedOutput>,
    /// Entries the listing left out (bad names, past the 256-file cap).
    #[serde(default)]
    pub dropped: usize,
    /// The attempt ended before the guest finished (a detach or A's sleep):
    /// the files are what `out/` held then.
    #[serde(default)]
    pub partial: bool,
    /// The folder on A's disk (A's private folder for this attempt).
    #[serde(default)]
    pub dir: Option<String>,
}

/// One saved output file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputFile {
    /// The path under [`OutputsView::dir`], with `/` separators: A's name,
    /// not the guest's.
    pub name: String,
    /// Bytes saved.
    pub size: u64,
    /// The guest's name (cleaned of hidden and control characters, at most
    /// 255 bytes) when A saved it under a different one; `None` when equal.
    #[serde(default)]
    pub guest_name: Option<String>,
    /// `.txt` was added so the file cannot be opened as a program.
    #[serde(default)]
    pub renamed: bool,
}

/// A listed file that was not saved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedOutput {
    /// The guest's name, cleaned (see [`OutputFile::guest_name`]).
    pub name: String,
    /// `too_many`, `timeout`, `total_too_large`, `too_large` or
    /// `read_failed`.
    pub why: String,
}

/// A's copy-out limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyLimits {
    /// Per file.
    pub file_bytes: u64,
    /// All files together.
    pub total_bytes: u64,
    /// Files.
    pub files: usize,
    /// The whole copy.
    pub time: Duration,
}

impl Default for CopyLimits {
    /// Spec § 8 (1 GiB per file, 4 GiB and 256 files, 10 minutes), within
    /// what one task may make A store (`blobs::MAX_RESULT_BYTES`,
    /// `MAX_RESULT_FILES`, AC-01/02): 1 GiB and 256 files.
    fn default() -> Self {
        Self {
            file_bytes: (1 << 30).min(crate::blobs::MAX_RESULT_BYTES),
            total_bytes: (4u64 << 30).min(crate::blobs::MAX_RESULT_BYTES),
            files: batonly_sandbox::MAX_OUTPUTS.min(crate::blobs::MAX_RESULT_FILES),
            time: Duration::from_mins(10),
        }
    }
}

/// The folder of one attempt's outputs: `<base>/<tunnel_id>`. The tunnel
/// ID is A's own (a `UUIDv7`), checked here so no value can name another
/// place; `None` for anything else.
#[must_use]
pub fn outputs_dir(base: &Path, tunnel_id: &str) -> Option<PathBuf> {
    let ok = !tunnel_id.is_empty()
        && tunnel_id.len() <= 64
        && tunnel_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    ok.then(|| base.join(tunnel_id))
}

/// Copies the sandbox's outputs into `outputs_dir(base, tunnel_id)`
/// (created `0700`). That folder is A's own and for this attempt only:
/// whatever is in it is removed first, so a copy cut short by a restart
/// never leaves files mistaken for new ones. Call it after the tunnel end
/// is frozen and the guest's processes are stopped. `partial` is recorded
/// in the result, nothing else.
///
/// # Errors
///
/// `tunnel_id` is not an ID, listing failed, or the folder couldn't be
/// made; what was copied before a later failure stays reported in the
/// result. The host maps an error to the `copy_failed` detail code, never
/// the backend's text.
pub async fn copy_out(
    provider: &dyn SandboxProvider,
    name: &SandboxName,
    base: &Path,
    tunnel_id: &str,
    limits: CopyLimits,
    partial: bool,
) -> Result<OutputsView, batonly_sandbox::SandboxError> {
    let dir =
        outputs_dir(base, tunnel_id).ok_or(batonly_sandbox::SandboxError::Invalid("tunnel_id"))?;
    let dir = dir.as_path();
    let started = tokio::time::Instant::now();
    let listing = provider.list_outputs(name).await?;
    if dir.exists() {
        std::fs::remove_dir_all(dir)?;
    }
    crate::localfs::create_private_dir_all(dir)?;
    let mut view = OutputsView {
        dropped: listing.dropped,
        partial,
        dir: Some(dir.to_string_lossy().into_owned()),
        ..OutputsView::default()
    };
    let mut total: u64 = 0;
    // Case-folded host paths taken so far (a first guess at what the file
    // system folds; the file system itself decides, see `create_unique`).
    let mut taken: Vec<String> = Vec::new();
    for rel in listing.paths {
        if view.files.len() >= limits.files {
            view.failed.push(failed(&rel, "too_many"));
            continue;
        }
        let left = limits.time.saturating_sub(started.elapsed());
        if left.is_zero() {
            view.failed.push(failed(&rel, "timeout"));
            continue;
        }
        let room = limits.total_bytes.saturating_sub(total);
        if room == 0 {
            view.failed.push(failed(&rel, "total_too_large"));
            continue;
        }
        let (file, host_rel, renamed) = match create_unique(dir, &rel, &mut taken) {
            Ok(x) => x,
            Err(e) => {
                batonly_core::elog!("batonly: mode3 copy-out: {e}");
                view.failed.push(failed(&rel, "read_failed"));
                continue;
            }
        };
        let path = dir.join(&host_rel);
        let cap = limits.file_bytes.min(room);
        match read_one(provider, name, &rel, file, &path, cap, left).await {
            Ok(Some(n)) => {
                total += n;
                let saved = host_rel.to_string_lossy().replace('\\', "/");
                let guest = clean_name(&rel);
                view.files.push(OutputFile {
                    guest_name: (guest != saved).then_some(guest),
                    name: saved,
                    size: n,
                    renamed,
                });
            }
            Ok(None) => {
                let why = if cap < limits.file_bytes {
                    "total_too_large"
                } else {
                    "too_large"
                };
                view.failed.push(failed(&rel, why));
            }
            Err(why) => view.failed.push(failed(&rel, why)),
        }
    }
    Ok(view)
}

fn failed(rel: &str, why: &str) -> FailedOutput {
    FailedOutput {
        name: clean_name(rel),
        why: why.to_owned(),
    }
}

/// A guest's name for A's UI: B's text, without hidden, bidirectional or
/// control characters, at most 255 bytes.
fn clean_name(rel: &str) -> String {
    let mut out = String::new();
    for c in rel
        .chars()
        .filter(|c| !batonly_core::text::is_hidden(*c) && !c.is_control())
    {
        if out.len() + c.len_utf8() > 255 {
            break;
        }
        out.push(c);
    }
    out
}

/// Reads `rel` into `file`, which this copy just created at `path`:
/// `Ok(Some(bytes))` when whole, `Ok(None)` when over `cap`, `Err(why)`
/// otherwise. Unless whole, `path` is removed: it is the file this call
/// owns, never another's.
async fn read_one(
    provider: &dyn SandboxProvider,
    name: &SandboxName,
    rel: &str,
    file: std::fs::File,
    path: &Path,
    cap: u64,
    timeout: Duration,
) -> Result<Option<u64>, &'static str> {
    let mut sink = tokio::fs::File::from_std(file);
    let read = tokio::time::timeout(
        timeout,
        provider.read_output(name, rel, &mut sink, cap, timeout),
    )
    .await;
    let mut r = match read {
        Err(_) | Ok(Err(batonly_sandbox::SandboxError::Timeout { .. })) => Err("timeout"),
        Ok(Ok(o)) if o.complete => Ok(Some(o.written)),
        Ok(Ok(o)) if o.written >= cap => Ok(None),
        Ok(Err(_) | Ok(_)) => Err("read_failed"),
    };
    if sink.flush().await.is_err() {
        r = Err("read_failed");
    }
    drop(sink);
    if !matches!(r, Ok(Some(_))) {
        let _ = std::fs::remove_file(path);
    }
    r
}

/// Creates `path`, failing if anything is there (never following a link).
fn create_new(path: &Path) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600);
    }
    o.open(path)
}

/// The names to try for `name`: itself, then `stem-2.ext`, `stem-3.ext`...
fn candidate(name: &str, n: usize) -> String {
    if n <= 1 {
        return name.to_owned();
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, format!(".{e}")),
        _ => (name, String::new()),
    };
    format!("{stem}-{n}{ext}")
}

/// Most names tried for one file before giving up.
const MAX_TRIES: usize = 1000;

/// Creates the file for the guest's `rel` under `dir` and returns it with
/// its path relative to `dir` and whether `.txt` was added: the
/// directories made safe, the file name by the results allow list. The
/// file system decides what collides: a name that already exists
/// (`create_new` fails with `AlreadyExists`, whatever the case or Unicode
/// folding the file system applies) takes the next `-n` name, so a file
/// saved earlier is never reused, replaced or deleted. `taken` only skips
/// names known to collide.
fn create_unique(
    dir: &Path,
    rel: &str,
    taken: &mut Vec<String>,
) -> std::io::Result<(std::fs::File, PathBuf, bool)> {
    let mut parts: Vec<&str> = rel.split('/').collect();
    let last = parts.pop().expect("at least one component");
    let base: PathBuf = parts
        .iter()
        .map(|c| crate::results::safe_file_name(c, "dir"))
        .collect();
    let (name, renamed) = crate::results::result_name(last, "file");
    crate::localfs::create_private_dir_all(&dir.join(&base))?;
    let key = |n: &str| base.join(n).to_string_lossy().to_lowercase();
    for n in 1..=MAX_TRIES {
        let cand = candidate(&name, n);
        if taken.contains(&key(&cand)) {
            continue;
        }
        let rel_path = base.join(&cand);
        match create_new(&dir.join(&rel_path)) {
            Ok(f) => {
                taken.push(key(&cand));
                return Ok((f, rel_path, renamed));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => taken.push(key(&cand)),
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other("no free name"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use batonly_sandbox::{
        ExecOutput, ExecRequest, ImageRef, Listing, PullLimit, PullReport, ReadOutcome,
        SandboxError, SandboxSpec, SandboxState,
    };
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[test]
    fn names_are_host_chosen_and_never_reuse_a_file() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path();
        let mut taken = Vec::new();
        let mut make = |rel: &str| {
            let (_f, p, renamed) = create_unique(dir, rel, &mut taken).unwrap();
            (p, renamed)
        };
        assert_eq!(make("a/b.txt"), (PathBuf::from("a/b.txt"), false));
        assert_eq!(make("A/B.TXT"), (PathBuf::from("A/B-2.TXT"), false));
        assert_eq!(
            make("x/\u{202e}evil.txt"),
            (PathBuf::from("x/evil.txt.txt"), true)
        );
        // Not on the allow list: `.txt` added, never dropped.
        assert_eq!(make("run.sh"), (PathBuf::from("run.sh.txt"), true));
        assert_eq!(
            make("../../etc/x.png"),
            (PathBuf::from("dir/dir/etc/x.png"), false)
        );
        // A file that exists on disk but is not in `taken` (the file
        // system folds names the guess does not) takes the next name and
        // is left as it was.
        std::fs::write(dir.join("keep.png"), b"first").unwrap();
        let mut fresh = Vec::new();
        let (_f, p, _) = create_unique(dir, "keep.png", &mut fresh).unwrap();
        assert_eq!(p, PathBuf::from("keep-2.png"));
        assert_eq!(std::fs::read(dir.join("keep.png")).unwrap(), b"first");
    }

    #[test]
    fn the_folder_comes_from_the_tunnel_id_only() {
        let base = Path::new("/data/out");
        assert_eq!(
            outputs_dir(base, "019a7a3e-7400-7000-8000-0000000000f1"),
            Some(base.join("019a7a3e-7400-7000-8000-0000000000f1"))
        );
        for bad in [
            "",
            "..",
            "a/b",
            "a\\b",
            "../x",
            "/etc",
            "a b",
            &"x".repeat(65),
        ] {
            assert_eq!(outputs_dir(base, bad), None, "{bad:?}");
        }
    }

    #[test]
    fn failed_names_lose_hidden_and_bidi_characters() {
        assert_eq!(clean_name("a\u{202e}txt.exe\u{200b}\n"), "atxt.exe");
        assert!(clean_name(&"x".repeat(400)).len() <= 255);
    }

    /// A sandbox with a fixed `out/`: file name to bytes.
    struct Fake {
        files: BTreeMap<String, Vec<u8>>,
        dropped: usize,
        /// Files whose read ends with an error.
        broken: Vec<String>,
        /// Files whose read never ends.
        stall: Vec<String>,
        reads: Mutex<Vec<String>>,
    }

    impl Fake {
        fn new(files: &[(&str, &[u8])]) -> Self {
            Self {
                files: files
                    .iter()
                    .map(|(n, b)| ((*n).to_owned(), b.to_vec()))
                    .collect(),
                dropped: 0,
                broken: Vec::new(),
                stall: Vec::new(),
                reads: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl SandboxProvider for Fake {
        async fn pull(&self, _: &ImageRef, _: PullLimit) -> Result<PullReport, SandboxError> {
            unreachable!()
        }
        async fn create(&self, _: &SandboxSpec) -> Result<(), SandboxError> {
            unreachable!()
        }
        async fn exec(&self, _: &SandboxName, _: &ExecRequest) -> Result<ExecOutput, SandboxError> {
            unreachable!()
        }
        async fn write_file(&self, _: &SandboxName, _: &str, _: &[u8]) -> Result<(), SandboxError> {
            unreachable!()
        }
        async fn pause(&self, _: &SandboxName) -> Result<(), SandboxError> {
            unreachable!()
        }
        async fn resume(&self, _: &SandboxName) -> Result<(), SandboxError> {
            unreachable!()
        }
        async fn stop(&self, _: &SandboxName) -> Result<(), SandboxError> {
            unreachable!()
        }
        async fn destroy(&self, _: &SandboxName) -> Result<(), SandboxError> {
            unreachable!()
        }
        async fn state(&self, _: &SandboxName) -> Result<Option<SandboxState>, SandboxError> {
            unreachable!()
        }
        async fn stop_guest_processes(&self, _: &SandboxName) -> Result<(), SandboxError> {
            unreachable!()
        }
        async fn list_outputs(&self, _: &SandboxName) -> Result<Listing, SandboxError> {
            Ok(Listing {
                paths: self.files.keys().cloned().collect(),
                dropped: self.dropped,
            })
        }
        async fn read_output(
            &self,
            _: &SandboxName,
            rel: &str,
            sink: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
            cap: u64,
            _: Duration,
        ) -> Result<ReadOutcome, SandboxError> {
            self.reads.lock().unwrap().push(rel.to_owned());
            if self.stall.iter().any(|b| b == rel) {
                std::future::pending::<()>().await;
            }
            let bytes = &self.files[rel];
            let n = bytes.len().min(usize::try_from(cap).unwrap());
            sink.write_all(&bytes[..n]).await?;
            if self.broken.iter().any(|b| b == rel) {
                return Err(SandboxError::Backend {
                    op: "read",
                    detail: "secret backend text".into(),
                });
            }
            Ok(ReadOutcome {
                written: n as u64,
                complete: bytes.len() as u64 <= cap,
            })
        }
        async fn list_own(&self) -> Result<Vec<SandboxName>, SandboxError> {
            unreachable!()
        }
    }

    fn sb() -> SandboxName {
        SandboxName::parse("bt-0123456789").unwrap()
    }

    fn limits(file: u64, total: u64, files: usize) -> CopyLimits {
        CopyLimits {
            file_bytes: file,
            total_bytes: total,
            files,
            time: Duration::from_secs(60),
        }
    }

    #[test]
    fn default_limits_are_the_spec_caps() {
        let l = CopyLimits::default();
        assert_eq!(l.file_bytes, 1 << 30);
        assert_eq!(l.files, 256);
        assert_eq!(l.time, Duration::from_mins(10));
        assert!(l.total_bytes <= 4u64 << 30);
    }

    #[tokio::test]
    async fn files_come_back_under_host_chosen_names() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("out");
        // A stale file of an earlier, cut-short copy goes.
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("stale.txt"), b"old").unwrap();
        let fake = Fake::new(&[
            ("report.pdf", b"pdf"),
            ("run.sh", b"#!/bin/sh"),
            ("sub/Notes.MD", b"md"),
            ("sub/notes.md", b"md2"),
        ]);
        let v = copy_out(&fake, &sb(), d.path(), "out", CopyLimits::default(), true)
            .await
            .unwrap();
        assert!(v.partial && v.failed.is_empty());
        let names: Vec<_> = v.files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            names,
            ["report.pdf", "run.sh.txt", "sub/Notes.MD", "sub/notes-2.md"]
        );
        let run = v.files.iter().find(|f| f.name == "run.sh.txt").unwrap();
        assert!(run.renamed);
        assert_eq!(run.guest_name.as_deref(), Some("run.sh"));
        assert_eq!(std::fs::read(dir.join("sub/notes-2.md")).unwrap(), b"md2");
        assert!(!dir.join("stale.txt").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let m = std::fs::metadata(dir.join("report.pdf")).unwrap();
            assert_eq!(m.permissions().mode() & 0o777, 0o600);
        }
    }

    #[tokio::test]
    async fn the_caps_are_enforced_and_reported() {
        let d = tempfile::tempdir().unwrap();
        let fake = Fake::new(&[
            ("a.txt", b"1234"),
            ("b.txt", b"123456789"),
            ("c.txt", b"12"),
            ("d.txt", b"12"),
        ]);
        // Per file: 5 bytes. b is too large; a and c fit; the count stops d.
        let v = copy_out(&fake, &sb(), d.path(), "o1", limits(5, 100, 2), false)
            .await
            .unwrap();
        let ok: Vec<_> = v.files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(ok, ["a.txt", "c.txt"]);
        let bad: Vec<_> = v
            .failed
            .iter()
            .map(|f| (f.name.as_str(), f.why.as_str()))
            .collect();
        assert_eq!(bad, [("b.txt", "too_large"), ("d.txt", "too_many")]);
        assert!(!d.path().join("o1/b.txt").exists(), "partial file removed");
        // Total: 6 bytes. a (4) fits, b is cut by the room left, c (2) fits.
        let v = copy_out(&fake, &sb(), d.path(), "o2", limits(100, 6, 10), false)
            .await
            .unwrap();
        let ok: Vec<_> = v.files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(ok, ["a.txt", "c.txt"]);
        assert_eq!(v.failed[0].why, "total_too_large");
        assert_eq!(v.failed[1].why, "total_too_large");
    }

    #[tokio::test]
    async fn a_failed_read_deletes_the_file_and_shows_no_backend_text() {
        let d = tempfile::tempdir().unwrap();
        let mut fake = Fake::new(&[("a.txt", b"1"), ("b.txt", b"2")]);
        fake.broken = vec!["a.txt".into()];
        fake.dropped = 3;
        let v = copy_out(&fake, &sb(), d.path(), "o", CopyLimits::default(), false)
            .await
            .unwrap();
        assert_eq!(v.dropped, 3);
        assert_eq!(v.files.len(), 1);
        assert_eq!(v.failed[0].why, "read_failed");
        assert!(!d.path().join("o/a.txt").exists());
        assert!(
            !serde_json::to_string(&v)
                .unwrap()
                .contains("secret backend")
        );
    }

    #[tokio::test]
    async fn the_time_limit_stops_the_copy() {
        let d = tempfile::tempdir().unwrap();
        let fake = Fake::new(&[("a.txt", b"1")]);
        let l = CopyLimits {
            time: Duration::ZERO,
            ..CopyLimits::default()
        };
        let v = copy_out(&fake, &sb(), d.path(), "o", l, false)
            .await
            .unwrap();
        assert_eq!(v.files.len(), 0);
        assert_eq!(v.failed[0].why, "timeout");
        assert!(fake.reads.lock().unwrap().is_empty());
    }

    /// Tokio's clock is paused: a read that never ends reaches the limit as
    /// soon as nothing else can run, at once and without waiting; a real
    /// read of a.txt never spends the budget, however loaded the machine is.
    #[tokio::test(start_paused = true)]
    async fn a_read_that_never_ends_times_out_and_removes_only_its_file() {
        let d = tempfile::tempdir().unwrap();
        let mut fake = Fake::new(&[("a.txt", b"1"), ("b.txt", b"2")]);
        fake.stall = vec!["b.txt".into()];
        let l = CopyLimits {
            time: Duration::from_secs(30),
            ..CopyLimits::default()
        };
        let t = tokio::time::Instant::now();
        let v = copy_out(&fake, &sb(), d.path(), "o", l, false)
            .await
            .unwrap();
        assert!(
            t.elapsed() <= Duration::from_secs(31),
            "the stalled read ended at the limit"
        );
        assert_eq!(v.files.len(), 1);
        assert_eq!(v.files[0].name, "a.txt");
        assert_eq!(v.failed.len(), 1);
        assert_eq!(
            (v.failed[0].name.as_str(), v.failed[0].why.as_str()),
            ("b.txt", "timeout")
        );
        assert!(d.path().join("o/a.txt").exists(), "an earlier file stays");
        assert!(!d.path().join("o/b.txt").exists());
    }

    /// Names the file system may fold together (APFS, NTFS) never make one
    /// file replace or delete another, whatever the guest calls them.
    #[tokio::test]
    async fn names_a_file_system_folds_together_keep_every_file() {
        let d = tempfile::tempdir().unwrap();
        let fake = Fake::new(&[
            ("s.png", b"one"),
            ("\u{17f}.png", b"two"),
            ("stra\u{df}e.png", b"three"),
            ("strasse.png", b"four"),
            ("\u{3c3}.png", b"five"),
            ("\u{3c2}.png", b"six"),
            ("\u{fb01}.png", b"seven"),
            ("fi.png", b"eight"),
        ]);
        let v = copy_out(&fake, &sb(), d.path(), "o", CopyLimits::default(), false)
            .await
            .unwrap();
        assert_eq!(v.files.len(), 8, "{v:?}");
        assert!(v.failed.is_empty(), "{v:?}");
        let mut seen = std::collections::BTreeSet::new();
        for f in &v.files {
            let path = d.path().join("o").join(&f.name);
            let bytes = std::fs::read(&path).unwrap_or_else(|_| panic!("{} is missing", f.name));
            assert_eq!(bytes.len() as u64, f.size, "{}", f.name);
            seen.insert(bytes);
        }
        assert_eq!(seen.len(), 8, "no file holds another's bytes");
    }
}
