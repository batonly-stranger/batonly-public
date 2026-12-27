//! A's side of Mode 3, where B's agent runs its tools in a sandbox on A's
//! machine (docs/protocol/mode3.md, #22).
//!
//! - [`approval`]: the card's offer, A's approval per agent and A's
//!   settings.
//! - [`awake`]: one attempt's hold on the keep-awake assertion.
//! - [`host`]: the orchestrator: one sandbox per B request, from the
//!   offer to the teardown.
//! - [`outputs`]: copy-out, as untrusted bytes.
//! - [`record`]: the per-attempt record and B's inbox.
//! - [`secrets`]: each attempt's `stream_secret`, in the key store only.
//! - [`view`]: what A's app shows of Mode 3 (ui-contract.md § 2.6).
//! - [`tunnel_end`]: A's end of the tool tunnel: it serves B's stream
//!   connections from the sandbox's host-side SSH server.

pub mod approval;
pub mod awake;
pub mod host;
pub mod mail;
pub mod outputs;
pub mod record;
pub mod secrets;
pub mod tunnel_end;
pub mod view;
pub mod wire;

/// The file in A's data directory naming its Mode 3 instance.
pub const INSTANCE_FILE: &str = "mode3-instance";

/// This data directory's Mode 3 instance ID: its sandboxes' owner on a
/// Microsandbox home other data directories may share (`[a-f0-9]{16}`).
/// Random, made once (`0600`), and kept across device key rotations.
///
/// # Errors
///
/// The file can't be read or written, or no randomness.
pub fn instance_id(data_dir: &std::path::Path) -> std::io::Result<String> {
    let path = data_dir.join(INSTANCE_FILE);
    if let Some(id) = read_instance(&path) {
        return Ok(id);
    }
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|e| std::io::Error::other(e.to_string()))?;
    let id = bytes.iter().fold(String::new(), |mut s, b| {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
        s
    });
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600);
    }
    match o.open(&path) {
        Ok(mut f) => {
            std::io::Write::write_all(&mut f, id.as_bytes())?;
            f.sync_all()?;
            Ok(id)
        }
        // Made meanwhile by another start: that one.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => read_instance(&path).ok_or(e),
        Err(e) => Err(e),
    }
}

/// The instance ID in `path`, if it holds a well-formed one.
#[must_use]
pub fn read_instance(path: &std::path::Path) -> Option<String> {
    read_instance_text(&std::fs::read_to_string(path).ok()?)
}

fn read_instance_text(text: &str) -> Option<String> {
    let id = text.trim();
    (id.len() == 16
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then(|| id.to_owned())
}

/// How long an instance's data directory is not found before the instance
/// is forgotten.
pub const GONE_AFTER: std::time::Duration = std::time::Duration::from_hours(30 * 24);

/// What [`gone_check`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gone {
    /// The directory is there (a note of it being away is removed): go on
    /// to the file check.
    Present,
    /// It couldn't be looked at (not "not found"): the instance is left.
    Unknown,
    /// Not found, and noted now.
    NoteWritten,
    /// Not found, and noted less than [`GONE_AFTER`] ago.
    Waiting,
    /// Not found, noted [`GONE_AFTER`] ago or longer: forget the instance.
    Forget,
}

/// The N7 rule for an instance's data directory (`marker` is the note,
/// holding the time it was written as seconds since the epoch).
#[must_use]
pub fn gone_check(
    data_dir: &std::path::Path,
    marker: &std::path::Path,
    now: std::time::SystemTime,
) -> Gone {
    match std::fs::metadata(data_dir) {
        Ok(m) if m.is_dir() => {
            let _ = std::fs::remove_file(marker);
            Gone::Present
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let secs = |t: std::time::SystemTime| {
                t.duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs())
            };
            match std::fs::read_to_string(marker) {
                Ok(t) => match t.trim().parse::<u64>() {
                    Ok(then) if secs(now).saturating_sub(then) >= GONE_AFTER.as_secs() => {
                        Gone::Forget
                    }
                    Ok(then) if then <= secs(now) => Gone::Waiting,
                    // A time in the future or unreadable: not trusted, the
                    // note is made again.
                    _ => write_note(marker, secs(now)),
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => write_note(marker, secs(now)),
                Err(_) => Gone::Unknown,
            }
        }
        // Something else there (a file) or any other error: not proof.
        Ok(_) | Err(_) => Gone::Unknown,
    }
}

fn write_note(marker: &std::path::Path, secs: u64) -> Gone {
    let _ = std::fs::remove_file(marker);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    match o
        .open(marker)
        .and_then(|mut f| std::io::Write::write_all(&mut f, secs.to_string().as_bytes()))
    {
        Ok(()) => Gone::NoteWritten,
        Err(_) => Gone::Unknown,
    }
}

/// The other A instances on this Microsandbox home: one that no longer
/// exists (its data directory is gone, or names another instance now: a
/// data directory's earlier ID) loses its sandboxes, keys, proxy port and
/// credentials; one that exists but doesn't run loses only its authorised
/// keys (it serves no connection; it writes them again when it starts).
/// One that runs is left alone. A registry that can't be read is not
/// acted on.
/// What `tidy_instances` does next with an instance, from its data
/// directory's look.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    CheckFile,
    Skip,
    Forget,
}

fn gone_next(g: Gone) -> Next {
    match g {
        Gone::Present => Next::CheckFile,
        Gone::Unknown | Gone::Waiting | Gone::NoteWritten => Next::Skip,
        Gone::Forget => Next::Forget,
    }
}

/// Why this user's sandbox SSH keys can't be written now, or `None`. While
/// they can't, the other computer can't attach to a new Mode 3 sandbox
/// here. Creates no folder.
#[must_use]
pub fn keys_write_problem() -> Option<String> {
    batonly_sandbox::msb::MsbHome::default_path()
        .and_then(|h| batonly_sandbox::ssh::keys_write_problem(&h))
}

/// What tidying does to another instance: the provider's calls (a test
/// stands in for them).
trait InstanceOps {
    /// [`batonly_sandbox::msb::MsbProvider::forget_instance`].
    async fn forget(
        &self,
        id: &str,
        data_dir: &std::path::Path,
    ) -> Result<(), batonly_sandbox::SandboxError>;
    /// [`batonly_sandbox::msb::forget_idle_instance_keys`].
    fn forget_idle_keys(&self, id: &str) -> Result<(), batonly_sandbox::SandboxError>;
}

struct MsbOps<'a>(
    &'a batonly_sandbox::msb::MsbProvider,
    &'a batonly_sandbox::msb::MsbHome,
);

impl InstanceOps for MsbOps<'_> {
    async fn forget(
        &self,
        id: &str,
        data_dir: &std::path::Path,
    ) -> Result<(), batonly_sandbox::SandboxError> {
        self.0.forget_instance(id, data_dir).await
    }

    fn forget_idle_keys(&self, id: &str) -> Result<(), batonly_sandbox::SandboxError> {
        batonly_sandbox::msb::forget_idle_instance_keys(self.1, id)
    }
}

pub async fn tidy_instances(
    provider: &batonly_sandbox::msb::MsbProvider,
    home: &batonly_sandbox::msb::MsbHome,
    current: &str,
) {
    let others = match batonly_sandbox::msb::other_instances(home, current) {
        Ok(o) => o,
        Err(e) => {
            batonly_core::elog!("batonly: mode3: reading the other instances: {e}");
            return;
        }
    };
    tidy_listed(
        others,
        &home.path().join("instances"),
        &MsbOps(provider, home),
        std::time::SystemTime::now(),
    )
    .await;
}

/// [`tidy_instances`] over the instances read (ID, data directory, whether
/// it runs), with the notes kept in `notes`.
async fn tidy_listed(
    others: Vec<(String, std::path::PathBuf, bool)>,
    notes: &std::path::Path,
    ops: &impl InstanceOps,
    now: std::time::SystemTime,
) {
    for (id, data_dir, running) in others {
        if running {
            continue;
        }
        // Gone only when its file is not there, or names another instance;
        // a read that fails otherwise (a disk that is away) leaves it (H12).
        // The directory itself must be there (N7): an error other than "not
        // found" leaves the instance; "not found" is written down
        // (`instances/<id>.gone`, with the time) and the instance is
        // forgotten only when that note is [`GONE_AFTER`] old and the
        // directory is still not found; seeing the directory again, or the
        // instance starting, removes the note.
        let marker = notes.join(format!("{id}.gone"));
        let gone = gone_check(&data_dir, &marker, now);
        match gone_next(gone) {
            // There: on to the file check below.
            Next::CheckFile => {}
            Next::Skip => {
                if gone == Gone::NoteWritten {
                    batonly_core::elog!(
                        "batonly: mode3: instance {id}: its data directory is not there; noted"
                    );
                }
                continue;
            }
            Next::Forget => {
                if let Err(e) = ops.forget(&id, &data_dir).await {
                    batonly_core::elog!("batonly: mode3: forgetting instance {id}: {e}");
                } else {
                    let _ = std::fs::remove_file(&marker);
                }
                continue;
            }
        }
        let file = std::fs::read_to_string(data_dir.join(INSTANCE_FILE));
        let exists = match &file {
            Ok(t) => {
                let Some(found) = read_instance_text(t) else {
                    // A file that reads but holds no well-formed ID is not
                    // proof the instance is gone (H12).
                    batonly_core::elog!(
                        "batonly: mode3: instance {id}: its file holds no ID; left"
                    );
                    continue;
                };
                found == id
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => {
                batonly_core::elog!("batonly: mode3: instance {id}: can't tell if it exists: {e}");
                continue;
            }
        };
        let r = if exists {
            ops.forget_idle_keys(&id)
        } else {
            ops.forget(&id, &data_dir).await
        };
        if let Err(e) = r {
            batonly_core::elog!("batonly: mode3: tidying instance {id}: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    /// Records what tidying asked for.
    #[derive(Default)]
    struct Asked(std::sync::Mutex<Vec<String>>);

    impl super::InstanceOps for Asked {
        async fn forget(
            &self,
            id: &str,
            _: &std::path::Path,
        ) -> Result<(), batonly_sandbox::SandboxError> {
            tokio::task::yield_now().await;
            self.0.lock().unwrap().push(format!("forget {id}"));
            Ok(())
        }

        fn forget_idle_keys(&self, id: &str) -> Result<(), batonly_sandbox::SandboxError> {
            self.0.lock().unwrap().push(format!("keys {id}"));
            Ok(())
        }
    }

    /// What tidying does with each kind of instance (N7, H12): one whose
    /// data directory is not found is only noted, then waited for, and
    /// forgotten when the note is old; one that runs is left; one whose
    /// file names it loses its keys only; one whose file holds no ID is
    /// left; one whose directory holds no file, or another ID, is
    /// forgotten.
    #[tokio::test]
    async fn tidying_leaves_an_instance_whose_directory_is_newly_missing() {
        use std::time::{Duration, UNIX_EPOCH};
        let d = tempfile::tempdir().unwrap();
        let notes = d.path().join("instances");
        std::fs::create_dir(&notes).unwrap();
        let t0 = 1_800_000_000u64;
        let at = |s: u64| UNIX_EPOCH + Duration::from_secs(s);
        let dir = |n: &str| d.path().join(n);
        for (n, text) in [
            ("same", Some("aaaaaaaaaaaaaaaa")),
            ("other", Some("bbbbbbbbbbbbbbbb")),
            ("junk", Some("not an id")),
            ("empty", None),
            ("runs", None),
        ] {
            std::fs::create_dir(dir(n)).unwrap();
            if let Some(t) = text {
                std::fs::write(dir(n).join(super::INSTANCE_FILE), t).unwrap();
            }
        }
        std::fs::write(notes.join("young.gone"), (t0 - 86_400).to_string()).unwrap();
        let old = t0 - super::GONE_AFTER.as_secs();
        std::fs::write(notes.join("old.gone"), old.to_string()).unwrap();
        let others = vec![
            ("new".to_owned(), dir("missing-1"), false),
            ("young".to_owned(), dir("missing-2"), false),
            ("old".to_owned(), dir("missing-3"), false),
            ("runs".to_owned(), dir("runs"), true),
            ("aaaaaaaaaaaaaaaa".to_owned(), dir("same"), false),
            ("cccccccccccccccc".to_owned(), dir("other"), false),
            ("dddddddddddddddd".to_owned(), dir("junk"), false),
            ("eeeeeeeeeeeeeeee".to_owned(), dir("empty"), false),
        ];
        let asked = Asked::default();
        super::tidy_listed(others, &notes, &asked, at(t0)).await;
        assert_eq!(
            *asked.0.lock().unwrap(),
            [
                "forget old",
                "keys aaaaaaaaaaaaaaaa",
                "forget cccccccccccccccc",
                "forget eeeeeeeeeeeeeeee"
            ]
        );
        assert_eq!(
            std::fs::read_to_string(notes.join("new.gone")).unwrap(),
            t0.to_string(),
            "noted"
        );
        assert!(notes.join("young.gone").exists());
        assert!(!notes.join("old.gone").exists(), "forgotten: the note goes");
    }

    #[test]
    fn the_instance_id_is_made_once_and_kept() {
        let d = tempfile::tempdir().unwrap();
        let a = super::instance_id(d.path()).unwrap();
        assert_eq!(a.len(), 16);
        assert_eq!(super::instance_id(d.path()).unwrap(), a);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let m = std::fs::metadata(d.path().join(super::INSTANCE_FILE)).unwrap();
            assert_eq!(m.permissions().mode() & 0o777, 0o600);
        }
        // A file that holds no well-formed ID is an error, never replaced
        // (another start may be writing it).
        std::fs::write(d.path().join(super::INSTANCE_FILE), "not an id").unwrap();
        assert!(super::instance_id(d.path()).is_err());
    }

    /// Only a present directory is checked further, and only an old note
    /// forgets: a note just written, a young one and a look that failed all
    /// leave the instance alone.
    #[test]
    fn each_look_at_a_data_directory_has_its_next_step() {
        use super::{Gone, Next, gone_next};
        assert_eq!(gone_next(Gone::Present), Next::CheckFile);
        assert_eq!(gone_next(Gone::Unknown), Next::Skip);
        assert_eq!(gone_next(Gone::Waiting), Next::Skip);
        assert_eq!(gone_next(Gone::NoteWritten), Next::Skip);
        assert_eq!(gone_next(Gone::Forget), Next::Forget);
    }

    /// The N7 rule, arm by arm: a directory that is there (and its note
    /// removed), a directory that can't be looked at, a first "not found"
    /// (noted), a young note (waits), an old note (forget), and a note that
    /// can't be trusted (made again).
    #[test]
    fn a_missing_data_directory_is_forgotten_only_after_its_note_is_old() {
        use super::{GONE_AFTER, Gone, gone_check};
        use std::time::{Duration, SystemTime, UNIX_EPOCH};
        let d = tempfile::tempdir().unwrap();
        let (dir, marker) = (d.path().join("data"), d.path().join("x.gone"));
        let at = |s: u64| UNIX_EPOCH + Duration::from_secs(s);
        let t0 = 1_800_000_000u64;
        // Not found: noted.
        assert_eq!(gone_check(&dir, &marker, at(t0)), Gone::NoteWritten);
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), t0.to_string());
        // Young note: waits, and the note stays as it was.
        assert_eq!(gone_check(&dir, &marker, at(t0 + 86_400)), Gone::Waiting);
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), t0.to_string());
        // Old note and still not found: forget.
        let late = at(t0 + GONE_AFTER.as_secs());
        assert_eq!(gone_check(&dir, &marker, late), Gone::Forget);
        // A note from the future can't be trusted: made again.
        std::fs::write(&marker, (t0 + 10 * GONE_AFTER.as_secs()).to_string()).unwrap();
        assert_eq!(gone_check(&dir, &marker, at(t0)), Gone::NoteWritten);
        std::fs::write(&marker, "junk").unwrap();
        assert_eq!(gone_check(&dir, &marker, late), Gone::NoteWritten);
        // The directory is back: the note goes.
        std::fs::create_dir(&dir).unwrap();
        assert_eq!(gone_check(&dir, &marker, late), Gone::Present);
        assert!(!marker.exists());
        // A file where the directory should be: not proof.
        std::fs::remove_dir(&dir).unwrap();
        std::fs::write(&dir, b"x").unwrap();
        assert_eq!(gone_check(&dir, &marker, late), Gone::Unknown);
        let _ = SystemTime::now();
    }
}
