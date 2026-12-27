//! The desktop app's own settings: a small JSON file in the data directory
//! (`desktop-settings.json`, next to the stores), read and written only by
//! the Rust side. The web view asks through commands; no setting is kept
//! in its `localStorage`. Unsent drafts and the name given when pairing
//! are kept on this side too, in their own file (`kept.rs`).

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// The file's name in the data directory.
pub const FILE: &str = "desktop-settings.json";

/// What the file holds. A field the file lacks takes its default, and
/// fields this version doesn't know are dropped on the next save.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Closing the window hides it and the app keeps running, so results
    /// and questions still arrive. Off: closing the window quits.
    pub keep_running: bool,
    /// The one-time notice on the first close was shown.
    pub close_notice_shown: bool,
    /// The beta terms this person accepted on this computer, if any
    /// ([`crate::terms`]). A value that isn't a version and a time reads as
    /// none, without touching the other settings.
    #[serde(deserialize_with = "crate::terms::lenient")]
    pub terms: Option<crate::terms::Acceptance>,
    /// C44: the `sharing` window opened by itself on "What should your
    /// agent offer?" once (or that first time passed with someone already
    /// let in). It never opens by itself again ([`crate::first_open`]).
    pub sharing_opened_once: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            keep_running: true,
            close_notice_shown: false,
            terms: None,
            sharing_opened_once: false,
        }
    }
}

/// The settings and the file they are saved to.
///
/// Reading and changing them only touches memory, so both are safe on the
/// UI thread. Saving ([`Self::persist`]) writes the file and flushes it to
/// disk: call it, and the `update` methods that include it, off the UI
/// thread.
#[derive(Debug)]
pub struct Store {
    path: PathBuf,
    current: Mutex<Current>,
    /// Held while the file is written, never together with `current`:
    /// each save writes the settings as they are when it gets its turn,
    /// so the file always ends on the newest.
    saving: Mutex<()>,
}

/// The settings now, and the number of the newest change the window asked
/// for ([`Store::update_in_order`]).
#[derive(Debug)]
struct Current {
    settings: Settings,
    seq: u64,
}

/// The furthest a change's number may run ahead of the last one applied.
/// The window counts up by one; a number far beyond that is not a click,
/// and applying it would shut out every later change.
pub const SEQ_AHEAD_MAX: u64 = 1000;

/// What [`Store::update_in_order`] did with a change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ordered {
    /// The settings now.
    pub settings: Settings,
    /// The change was dropped: a newer one had already been applied.
    pub superseded: bool,
}

/// Why [`Store::update_in_order`] changed nothing, or couldn't save.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrderedError {
    /// A number too far ahead of the last one applied (nothing changed).
    OutOfOrder,
    /// The file couldn't be written; the change holds until the app quits.
    Save(std::io::ErrorKind),
}

impl std::fmt::Display for OrderedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OutOfOrder => f.write_str("That change is out of order; open Settings again."),
            Self::Save(kind) => write!(f, "The setting couldn't be saved: {kind}"),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Store {
    /// The settings in `data_dir`. A missing file means the defaults; so
    /// does one that can't be read, which is left as it is until a setting
    /// changes. Temporary files an interrupted save left behind are
    /// removed.
    #[must_use]
    pub fn open(data_dir: &Path) -> Self {
        let path = data_dir.join(FILE);
        remove_stale(data_dir, FILE);
        let current = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
                batonly_core::elog!("batonly: {FILE} can't be read ({e}); using the defaults");
                Settings::default()
            }),
            Err(_) => Settings::default(),
        };
        Self {
            path,
            current: Mutex::new(Current {
                settings: current,
                seq: 0,
            }),
            saving: Mutex::new(()),
        }
    }

    /// The folder the settings live in (the app's data folder).
    #[must_use]
    pub fn dir(&self) -> &Path {
        self.path.parent().unwrap_or_else(|| Path::new("."))
    }

    #[must_use]
    pub fn get(&self) -> Settings {
        lock(&self.current).settings.clone()
    }

    /// The number of the newest change applied through
    /// [`Self::update_in_order`]; the window numbers its next one above it.
    #[must_use]
    pub fn seq(&self) -> u64 {
        lock(&self.current).seq
    }

    /// Change the settings in memory only; [`Self::persist`] saves them.
    pub fn change(&self, change: impl FnOnce(&mut Settings)) -> Settings {
        let mut current = lock(&self.current);
        change(&mut current.settings);
        current.settings.clone()
    }

    /// Save the settings with `change` applied, and only then apply it in
    /// memory: while the file is being written (and if it can't be) the
    /// settings everyone reads are the old ones. `change` runs twice, on
    /// the copy that is saved and on the live settings, so it must give the
    /// same result both times. `during` runs after the copy is made and
    /// before it is written (a test looks at the live settings there).
    /// Blocks on the disk.
    ///
    /// # Errors
    ///
    /// A message for the user when the file can't be written; nothing
    /// changed then.
    pub fn commit_during(
        &self,
        change: impl Fn(&mut Settings),
        during: impl FnOnce(),
    ) -> Result<(), String> {
        let _turn = lock(&self.saving);
        let mut candidate = self.get();
        change(&mut candidate);
        during();
        save(&self.path, &candidate).map_err(|e| format!("The setting couldn't be saved: {e}"))?;
        self.change(change);
        Ok(())
    }

    /// Save the settings as they are now. Blocks on the disk.
    ///
    /// # Errors
    ///
    /// A message for the user when the file can't be written.
    pub fn persist(&self) -> Result<(), String> {
        self.persist_io()
            .map_err(|e| format!("The setting couldn't be saved: {e}"))
    }

    fn persist_io(&self) -> std::io::Result<()> {
        let _turn = lock(&self.saving);
        // Read after the wait: a save that had to queue writes what the
        // changes made meanwhile left, not an older copy.
        let settings = self.get();
        save(&self.path, &settings)
    }

    /// Change the settings and save them. The change holds for this run
    /// even when it can't be saved. Blocks on the disk.
    ///
    /// # Errors
    ///
    /// A message for the user when the file can't be written.
    #[cfg(test)]
    pub fn update(&self, change: impl FnOnce(&mut Settings)) -> Result<Settings, String> {
        let changed = self.change(change);
        self.persist()?;
        Ok(changed)
    }

    /// [`Self::update`] for changes the window makes one after another:
    /// each carries a number, and one that arrives after a newer one was
    /// applied is dropped and reported as superseded (the calls run on
    /// threads of their own, so they can overtake each other). What is
    /// saved and shown is then always the last click.
    ///
    /// # Errors
    ///
    /// A number more than [`SEQ_AHEAD_MAX`] ahead (nothing changes), or
    /// the file can't be written.
    pub fn update_in_order(
        &self,
        seq: u64,
        change: impl FnOnce(&mut Settings),
    ) -> Result<Ordered, OrderedError> {
        let settings = {
            let mut current = lock(&self.current);
            if seq <= current.seq {
                return Ok(Ordered {
                    settings: current.settings.clone(),
                    superseded: true,
                });
            }
            if seq - current.seq > SEQ_AHEAD_MAX {
                return Err(OrderedError::OutOfOrder);
            }
            current.seq = seq;
            change(&mut current.settings);
            current.settings.clone()
        };
        self.persist_io()
            .map_err(|e| OrderedError::Save(e.kind()))?;
        Ok(Ordered {
            settings,
            superseded: false,
        })
    }
}

/// The temporary files of the file named `file` (this settings file, or
/// `kept.rs`'s): `desktop-settings.json.`, then anything, then `.tmp`.
fn is_temporary(file: &str, name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .and_then(|n| n.strip_prefix(file))
        .is_some_and(|rest| {
            rest.starts_with('.') && rest.rsplit_once('.').is_some_and(|(_, end)| end == "tmp")
        })
}

/// A temporary file older than this was left by a save that was cut
/// short; a younger one may be a save in flight (another copy of the app
/// on the same data directory: a development build next to the installed
/// one).
pub const STALE_AFTER: std::time::Duration = std::time::Duration::from_mins(10);

/// Whether a file last written at `modified` is old enough at `now` to be
/// a leftover. A time in the future (a clock that was set back) isn't.
fn is_stale(modified: std::time::SystemTime, now: std::time::SystemTime) -> bool {
    now.duration_since(modified)
        .is_ok_and(|age| age >= STALE_AFTER)
}

/// Remove what a save of `file` that was cut short (a crash, the power)
/// left in `dir`: files by that name, older than [`STALE_AFTER`]. A link
/// is removed, not followed (its own age counts, not its target's).
pub(crate) fn remove_stale(dir: &Path, file: &str) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        if !is_temporary(file, &entry.file_name()) {
            continue;
        }
        let old = entry
            .metadata()
            .is_ok_and(|m| !m.is_dir() && m.modified().is_ok_and(|at| is_stale(at, now)));
        if old {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Write `settings` to a new temporary file next to `path`, flush it to
/// disk, then rename it over: a crash leaves the old file or the whole new
/// one. The data directory is created owner-only if it isn't there, as the
/// CLI and the stores make it.
fn save(path: &Path, settings: &Settings) -> std::io::Result<()> {
    use std::io::Write as _;
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = path.parent();
    if let Some(dir) = dir {
        batonly_relay_client::device_dir::private_dir(dir)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
    }
    let mut text = serde_json::to_string_pretty(settings).map_err(std::io::Error::other)?;
    text.push('\n');
    // A name of this process's own, opened only if nothing is there: a
    // file or link someone left under it is never written through.
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("json.{}-{n}.tmp", std::process::id()));
    let written = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return written;
    }
    // The rename itself reaches the disk with the directory (where a
    // directory can be opened and flushed; not on Windows).
    if let Some(dir) = dir
        && let Ok(dir) = std::fs::File::open(dir)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_first_run_keeps_running_and_has_not_shown_the_notice() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path());
        assert_eq!(
            store.get(),
            Settings {
                keep_running: true,
                close_notice_shown: false,
                ..Settings::default()
            }
        );
        assert!(!dir.path().join(FILE).exists(), "reading writes nothing");
    }

    #[test]
    fn a_change_is_saved_and_read_back_by_the_next_run() {
        let dir = tempfile::tempdir().unwrap();
        // The data directory may not exist yet.
        let data = dir.path().join("batonly");
        let store = Store::open(&data);
        let saved = store.update(|s| s.keep_running = false).unwrap();
        assert!(!saved.keep_running);
        store.update(|s| s.close_notice_shown = true).unwrap();

        let again = Store::open(&data);
        assert_eq!(
            again.get(),
            Settings {
                keep_running: false,
                close_notice_shown: true,
                ..Settings::default()
            }
        );
        let names: Vec<_> = std::fs::read_dir(&data)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [FILE], "no temporary file is left");
    }

    #[test]
    fn a_damaged_or_older_file_means_defaults_and_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        std::fs::write(&path, b"{ not json").unwrap();
        assert_eq!(Store::open(dir.path()).get(), Settings::default());
        assert_eq!(std::fs::read(&path).unwrap(), b"{ not json");

        // A file from a version with fewer (or other) fields.
        std::fs::write(&path, br#"{"keep_running": false, "theme": "dark"}"#).unwrap();
        assert_eq!(
            Store::open(dir.path()).get(),
            Settings {
                keep_running: false,
                close_notice_shown: false,
                ..Settings::default()
            }
        );
    }

    #[test]
    fn changes_from_the_window_apply_in_click_order_whatever_order_they_arrive_in() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path());
        assert_eq!(store.seq(), 0);
        // Off (1) then on (2) were clicked; the second call lands first.
        let on = store.update_in_order(2, |s| s.keep_running = true).unwrap();
        assert!(on.settings.keep_running && !on.superseded);
        let late = store
            .update_in_order(1, |s| s.keep_running = false)
            .unwrap();
        assert!(late.settings.keep_running, "the older click is dropped");
        assert!(late.superseded, "and says so");
        assert_eq!(store.seq(), 2);
        assert!(Store::open(dir.path()).get().keep_running, "and not saved");
        // The same number twice changes nothing either; a newer one does.
        let again = store
            .update_in_order(2, |s| s.keep_running = false)
            .unwrap();
        assert!(again.superseded && store.get().keep_running);
        store
            .update_in_order(3, |s| s.keep_running = false)
            .unwrap();
        assert!(!Store::open(dir.path()).get().keep_running);
    }

    #[test]
    fn a_number_far_ahead_is_refused_and_shuts_nothing_out() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path());
        store
            .update_in_order(1, |s| s.keep_running = false)
            .unwrap();
        for wild in [u64::MAX, 1 + SEQ_AHEAD_MAX + 1] {
            let e = store
                .update_in_order(wild, |s| s.keep_running = true)
                .unwrap_err();
            assert_eq!(e, OrderedError::OutOfOrder);
            assert!(e.to_string().contains("out of order"), "{e}");
        }
        assert_eq!((store.seq(), store.get().keep_running), (1, false));
        // The next real click still applies; so does one at the limit.
        let next = store.update_in_order(2, |s| s.keep_running = true).unwrap();
        assert!(next.settings.keep_running && !next.superseded);
        store
            .update_in_order(2 + SEQ_AHEAD_MAX, |s| s.keep_running = false)
            .unwrap();
        assert!(!Store::open(dir.path()).get().keep_running);
    }

    #[test]
    fn a_change_in_memory_is_seen_at_once_and_saved_by_the_next_persist() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path());
        let changed = store.change(|s| s.close_notice_shown = true);
        assert!(changed.close_notice_shown && store.get().close_notice_shown);
        assert!(!dir.path().join(FILE).exists(), "nothing touched the disk");
        store.persist().unwrap();
        assert!(Store::open(dir.path()).get().close_notice_shown);
    }

    #[test]
    fn saves_that_overlap_leave_the_newest_settings_in_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(Store::open(dir.path()));
        let savers: Vec<_> = (1..=16u64)
            .map(|seq| {
                let store = std::sync::Arc::clone(&store);
                std::thread::spawn(move || {
                    let _ = store.update_in_order(seq, |s| s.keep_running = seq % 2 == 0);
                })
            })
            .collect();
        for saver in savers {
            saver.join().unwrap();
        }
        // Whatever order they ran in: number 16 was applied last or
        // superseded the rest, and the file agrees with memory.
        assert_eq!(store.seq(), 16);
        assert!(store.get().keep_running);
        assert_eq!(Store::open(dir.path()).get(), store.get());
    }

    #[test]
    fn what_an_interrupted_save_left_is_removed_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        // Not ours, or ours but young: another copy of the app may be
        // saving right now.
        let keep = [
            "requester.sqlite",
            "desktop-settings.json.bak",
            "x.tmp",
            "desktop-settings.json.777-3.tmp",
        ];
        let stale = [
            "desktop-settings.json.4242-0.tmp",
            "desktop-settings.json.tmp",
        ];
        let long_ago = std::time::SystemTime::now() - STALE_AFTER - STALE_AFTER;
        for name in keep.iter().chain(&stale) {
            let path = dir.path().join(name);
            std::fs::write(&path, b"x").unwrap();
            if stale.contains(name) || *name == "x.tmp" {
                let file = std::fs::File::options().write(true).open(&path).unwrap();
                file.set_modified(long_ago).unwrap();
            }
        }
        std::fs::write(dir.path().join(FILE), br#"{"keep_running": false}"#).unwrap();
        let store = Store::open(dir.path());
        assert!(!store.get().keep_running);
        let mut names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "desktop-settings.json",
                "desktop-settings.json.777-3.tmp",
                "desktop-settings.json.bak",
                "requester.sqlite",
                "x.tmp"
            ]
        );
        let now = std::time::SystemTime::now();
        assert!(is_stale(now - STALE_AFTER, now));
        assert!(!is_stale(now - STALE_AFTER / 2, now));
        assert!(!is_stale(now + STALE_AFTER, now), "a clock set back");
    }

    #[cfg(unix)]
    #[test]
    fn an_existing_data_directory_others_could_read_becomes_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("batonly");
        std::fs::create_dir(&data).unwrap();
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o755)).unwrap();
        Store::open(&data)
            .update(|s| s.keep_running = false)
            .unwrap();
        let mode = std::fs::metadata(&data).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn a_new_data_directory_is_owner_only_and_a_planted_temp_link_is_not_followed() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("batonly");
        let store = Store::open(&data);
        store.update(|s| s.keep_running = false).unwrap();
        let mode = std::fs::metadata(&data).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);

        // The old fixed temporary name, as a link to another file.
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"untouched").unwrap();
        std::os::unix::fs::symlink(&victim, data.join("desktop-settings.json.tmp")).unwrap();
        store.update(|s| s.keep_running = true).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
        assert!(Store::open(&data).get().keep_running);
    }

    #[test]
    fn a_change_that_cannot_be_saved_still_holds_and_says_so() {
        let dir = tempfile::tempdir().unwrap();
        // The data directory's place is taken by a file.
        let blocked = dir.path().join("blocked");
        std::fs::write(&blocked, b"x").unwrap();
        let store = Store::open(&blocked);
        let e = store.update(|s| s.keep_running = false).unwrap_err();
        assert!(e.contains("couldn't be saved"), "{e}");
        assert!(!store.get().keep_running);

        // In order: the same, as a code with the kind (`save_failed`).
        let e = store
            .update_in_order(1, |s| s.keep_running = true)
            .unwrap_err();
        assert!(matches!(e, OrderedError::Save(_)), "{e:?}");
        assert!(e.to_string().contains("couldn't be saved"), "{e}");
        assert!(store.get().keep_running);
    }
}
