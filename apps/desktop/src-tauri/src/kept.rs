//! What the window keeps between runs (AD-10): the unsent draft for each
//! agent, the name this computer gives when pairing, and that the
//! "Sharing at work?" card was dismissed. They live in the
//! data directory (`desktop-kept.json`, owner-only like the stores next to
//! it), read and written only by the Rust side, never in the web view's
//! own storage. The window loads them once (`kept_values`) and writes each
//! change through `keep_value`.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The file's name in the data directory.
pub const FILE: &str = "desktop-kept.json";

/// The keys the window may keep: one draft per agent, under this prefix
/// and the agent's key (`<device ID>/<agent ID>`) ...
pub const DRAFT_PREFIX: &str = "batonly.draft.v1:";
/// ... the name given when pairing ...
pub const PAIR_NAME: &str = "batonly.pairing.name";
/// ... and that the "Sharing at work?" card was dismissed (the value is `1`).
pub const TEAMS_CARD_DISMISSED: &str = "batonly.card.teams.dismissed";
/// The date of the terms this app last agreed to by passing a friend's
/// card (C53, as the friend's page keeps it: `hands/terms-agree.mjs`).
pub const FRIEND_TERMS_AGREED: &str = "batonly.friend.terms-agreed";

/// Most characters of a key (the prefix and an agent's key).
const KEY_MAX: usize = 512;
/// Most bytes of one value: a draft holds up to 64 K characters of text.
pub const VALUE_MAX: usize = 512 * 1024;
/// Most values kept: drafts are per agent and forgotten after 14 days.
pub const ENTRIES_MAX: usize = 200;
/// A draft is forgotten this long after it was saved (`resend.ts`,
/// `DRAFT_TTL_MS`), here as in the window.
pub const DRAFT_TTL_MS: i64 = 14 * 24 * 60 * 60 * 1000;

/// Now, in ms since the epoch.
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Whether the value under `key` is a draft that has expired at `now`
/// (ms), or one whose time can't be read: as the window's `parseDraft`
/// takes it.
fn expired(key: &str, value: &str, now: i64) -> bool {
    if !key.starts_with(DRAFT_PREFIX) {
        return false;
    }
    serde_json::from_str::<serde_json::Value>(value)
        .ok()
        .and_then(|v| v.get("savedAt").and_then(serde_json::Value::as_i64))
        .is_none_or(|at| now.saturating_sub(at) >= DRAFT_TTL_MS)
}

/// The draft `value` under `key` with a time saved after `now` (a clock
/// that was set back) given `now` instead, so it expires on time; None
/// when there is nothing to change.
fn clamp_future(key: &str, value: &str, now: i64) -> Option<String> {
    if !key.starts_with(DRAFT_PREFIX) {
        return None;
    }
    let mut v: serde_json::Value = serde_json::from_str(value).ok()?;
    let at = v.get("savedAt")?.as_i64()?;
    if at <= now {
        return None;
    }
    v["savedAt"] = serde_json::json!(now);
    Some(v.to_string())
}

/// Most change numbers remembered per key; past it the oldest are
/// forgotten, and a change no newer than the newest forgotten is dropped.
const SEQ_MAX: usize = 2 * ENTRIES_MAX;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Whether the window may keep a value under `key`.
#[must_use]
pub fn allowed_key(key: &str) -> bool {
    key.len() <= KEY_MAX
        && (key == PAIR_NAME
            || key == TEAMS_CARD_DISMISSED
            || key == FRIEND_TERMS_AGREED
            || key
                .strip_prefix(DRAFT_PREFIX)
                .is_some_and(|agent| !agent.is_empty()))
}

/// The values and the file they are saved to. As `settings::Store`: a
/// change is made in memory first, and each save writes what is there
/// when it gets its turn, so the file always ends on the newest.
#[derive(Debug)]
pub struct Kept {
    path: PathBuf,
    current: Mutex<Current>,
    saving: Mutex<()>,
}

#[derive(Debug, Default)]
struct Current {
    values: BTreeMap<String, String>,
    /// The number of the newest change applied, per key: the window
    /// numbers its changes, and the calls can overtake each other.
    seq: HashMap<String, u64>,
    /// The newest change number forgotten from `seq`: nothing at or below
    /// it is applied any more.
    floor: u64,
    /// The newest change number applied, of any key.
    newest: u64,
}

impl Kept {
    /// The values kept in `data_dir`. A missing or unreadable file means
    /// none; an entry this version would not accept is dropped.
    #[must_use]
    pub fn open(data_dir: &Path) -> Self {
        let path = data_dir.join(FILE);
        // What a save cut short left behind.
        crate::settings::remove_stale(data_dir, FILE);
        let values: BTreeMap<String, String> = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let now = now_ms();
        let values = values
            .into_iter()
            .filter(|(k, v)| allowed_key(k) && v.len() <= VALUE_MAX && !expired(k, v, now))
            .take(ENTRIES_MAX)
            .map(|(k, v)| {
                let v = clamp_future(&k, &v, now).unwrap_or(v);
                (k, v)
            })
            .collect();
        Self {
            path,
            current: Mutex::new(Current {
                values,
                seq: HashMap::new(),
                floor: 0,
                newest: 0,
            }),
            saving: Mutex::new(()),
        }
    }

    /// Forget the drafts that have expired at `now` (ms). Changes memory
    /// only.
    pub fn prune(&self, now: i64) {
        let mut current = lock(&self.current);
        current.values.retain(|k, v| !expired(k, v, now));
        for (k, v) in &mut current.values {
            if let Some(clamped) = clamp_future(k, v, now) {
                *v = clamped;
            }
        }
    }

    /// Everything kept.
    #[must_use]
    pub fn values(&self) -> BTreeMap<String, String> {
        lock(&self.current).values.clone()
    }

    /// The number of the newest change applied, of any key: a window
    /// that was loaded again numbers its next change above it.
    #[must_use]
    pub fn seq(&self) -> u64 {
        lock(&self.current).newest
    }

    /// Keep `value` under `key` (`None` removes it), as the window's
    /// change number `seq`; an older change than one already applied for
    /// the key is dropped. Changes memory only: [`Self::persist`] saves.
    ///
    /// # Errors
    ///
    /// A key the window may not keep, a value too long, or too many.
    pub fn set(&self, key: &str, value: Option<String>, seq: u64) -> Result<bool, &'static str> {
        if !allowed_key(key) {
            return Err("kept_key");
        }
        if value.as_ref().is_some_and(|v| v.len() > VALUE_MAX) {
            return Err("kept_too_long");
        }
        let mut current = lock(&self.current);
        if seq <= current.floor || current.seq.get(key).is_some_and(|&last| seq <= last) {
            return Ok(false);
        }
        match value {
            Some(v) => {
                if !current.values.contains_key(key) && current.values.len() >= ENTRIES_MAX {
                    return Err("kept_full");
                }
                current.values.insert(key.to_owned(), v);
            }
            None => {
                current.values.remove(key);
            }
        }
        current.seq.insert(key.to_owned(), seq);
        current.newest = current.newest.max(seq);
        if current.seq.len() > SEQ_MAX {
            // Forget the oldest numbers, down to half.
            let mut all: Vec<u64> = current.seq.values().copied().collect();
            all.sort_unstable();
            let cut = all[current.seq.len() - SEQ_MAX / 2 - 1];
            current.seq.retain(|_, s| *s > cut);
            current.floor = current.floor.max(cut);
        }
        Ok(true)
    }

    /// Forget the drafts written for the agents of `device` (unpaired).
    /// Changes memory only.
    pub fn drop_device(&self, device: &str) -> bool {
        let prefix = format!("{DRAFT_PREFIX}{device}/");
        let mut current = lock(&self.current);
        let before = current.values.len();
        current.values.retain(|k, _| !k.starts_with(&prefix));
        current.values.len() != before
    }

    /// Save the values as they are now. Blocks on the disk.
    ///
    /// # Errors
    ///
    /// The file can't be written.
    pub fn persist(&self) -> std::io::Result<()> {
        let _turn = lock(&self.saving);
        self.prune(now_ms());
        let values = self.values();
        save(&self.path, &values)
    }
}

/// Write `values` to `path` whole: a new owner-only file renamed over the
/// old, in the data directory made owner-only first.
fn save(path: &Path, values: &BTreeMap<String, String>) -> std::io::Result<()> {
    use std::io::Write as _;
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    if let Some(dir) = path.parent() {
        batonly_relay_client::device_dir::private_dir(dir)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
    }
    let text = serde_json::to_vec(values).map_err(std::io::Error::other)?;
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("json.{}-{n}.tmp", std::process::id()));
    let written = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&tmp)?;
        file.write_all(&text)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return written;
    }
    // The rename itself reaches the disk with the directory (where a
    // directory can be opened and flushed; not on Windows).
    if let Some(dir) = path.parent()
        && let Ok(dir) = std::fs::File::open(dir)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DRAFT: &str = "batonly.draft.v1:dev-a/research";

    /// A draft as the window keeps it, saved `ago` ms before now.
    fn draft(prompt: &str, ago: i64) -> String {
        serde_json::json!({ "prompt": prompt, "savedAt": now_ms() - ago }).to_string()
    }

    #[test]
    fn values_are_kept_across_a_restart_in_an_owner_only_file() {
        let dir = tempfile::tempdir().unwrap();
        let kept = Kept::open(dir.path());
        assert!(kept.values().is_empty());
        let hi = draft("hi", 0);
        assert_eq!(kept.set(DRAFT, Some(hi.clone()), 1), Ok(true));
        assert_eq!(kept.set(PAIR_NAME, Some("Sam's Mac".into()), 1), Ok(true));
        kept.persist().unwrap();
        let again = Kept::open(dir.path());
        assert_eq!(again.values().get(DRAFT).unwrap(), &hi);
        assert_eq!(again.values().get(PAIR_NAME).unwrap(), "Sam's Mac");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(dir.path().join(FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Removed, and gone after a restart too.
        assert_eq!(again.set(DRAFT, None, 2), Ok(true));
        again.persist().unwrap();
        assert!(!Kept::open(dir.path()).values().contains_key(DRAFT));
    }

    #[test]
    fn only_drafts_and_the_pairing_name_are_kept_within_limits() {
        let dir = tempfile::tempdir().unwrap();
        let kept = Kept::open(dir.path());
        for key in [
            "anything",
            "batonly.draft.v1:",
            "batonly.settings",
            &format!("{DRAFT_PREFIX}{}", "x".repeat(600)),
        ] {
            assert_eq!(kept.set(key, Some("v".into()), 1), Err("kept_key"), "{key}");
        }
        assert_eq!(
            kept.set(DRAFT, Some("x".repeat(VALUE_MAX + 1)), 1),
            Err("kept_too_long")
        );
        for i in 0..ENTRIES_MAX {
            assert_eq!(
                kept.set(&format!("{DRAFT_PREFIX}d/{i}"), Some("v".into()), 1),
                Ok(true)
            );
        }
        assert_eq!(kept.set(DRAFT, Some("v".into()), 1), Err("kept_full"));
        // Replacing or removing one is still allowed.
        assert_eq!(
            kept.set(&format!("{DRAFT_PREFIX}d/0"), Some("w".into()), 2),
            Ok(true)
        );
        assert_eq!(kept.set(&format!("{DRAFT_PREFIX}d/0"), None, 3), Ok(true));
    }

    #[test]
    fn an_older_change_never_overwrites_a_newer_one() {
        let dir = tempfile::tempdir().unwrap();
        let kept = Kept::open(dir.path());
        assert_eq!(kept.set(DRAFT, Some("new".into()), 5), Ok(true));
        assert_eq!(kept.set(DRAFT, Some("old".into()), 4), Ok(false));
        assert_eq!(kept.set(DRAFT, None, 5), Ok(false));
        assert_eq!(kept.values().get(DRAFT).unwrap(), "new");
        assert_eq!(kept.seq(), 5);
    }

    #[test]
    fn unpairing_a_device_drops_its_drafts_only() {
        let dir = tempfile::tempdir().unwrap();
        let kept = Kept::open(dir.path());
        kept.set(DRAFT, Some("a".into()), 1).unwrap();
        kept.set("batonly.draft.v1:dev-ab/research", Some("b".into()), 1)
            .unwrap();
        kept.set(PAIR_NAME, Some("n".into()), 1).unwrap();
        assert!(kept.drop_device("dev-a"));
        let keys: Vec<String> = kept.values().into_keys().collect();
        assert_eq!(keys, ["batonly.draft.v1:dev-ab/research", PAIR_NAME]);
        assert!(!kept.drop_device("dev-a"));
    }

    #[test]
    fn drafts_expire_here_as_in_the_window() {
        let dir = tempfile::tempdir().unwrap();
        let kept = Kept::open(dir.path());
        let old = "batonly.draft.v1:dev-a/old";
        let bad = "batonly.draft.v1:dev-a/bad";
        kept.set(DRAFT, Some(draft("fresh", DRAFT_TTL_MS - 60_000)), 1)
            .unwrap();
        kept.set(old, Some(draft("old", DRAFT_TTL_MS)), 1).unwrap();
        kept.set(bad, Some("not a draft".into()), 1).unwrap();
        kept.set(PAIR_NAME, Some("Sam's Mac".into()), 1).unwrap();
        // Saved, then read back: only what hasn't expired is there.
        kept.persist().unwrap();
        let keys: Vec<String> = Kept::open(dir.path()).values().into_keys().collect();
        assert_eq!(keys, [DRAFT, PAIR_NAME]);
        // An app left running forgets one once its time is up.
        kept.prune(now_ms() + 61_000);
        assert!(!kept.values().contains_key(DRAFT));
        assert!(expired(DRAFT, &draft("x", 0), now_ms() + DRAFT_TTL_MS));
        assert!(!expired(PAIR_NAME, "anything", 0));
    }

    #[test]
    fn the_teams_card_flag_is_kept_and_never_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let kept = Kept::open(dir.path());
        assert_eq!(
            kept.set(TEAMS_CARD_DISMISSED, Some("1".into()), 1),
            Ok(true)
        );
        kept.persist().unwrap();
        let again = Kept::open(dir.path());
        assert_eq!(again.values().get(TEAMS_CARD_DISMISSED).unwrap(), "1");
        // Not a draft: it does not expire, even long after.
        again.prune(now_ms() + DRAFT_TTL_MS * 10);
        assert!(again.values().contains_key(TEAMS_CARD_DISMISSED));
        // Only that exact key: a neighbour is refused.
        assert!(!allowed_key("batonly.card.teams.dismissed.x"));
        assert!(!allowed_key("batonly.card.other"));
    }

    #[test]
    fn a_draft_saved_in_the_future_counts_from_now() {
        let dir = tempfile::tempdir().unwrap();
        let kept = Kept::open(dir.path());
        kept.set(DRAFT, Some(draft("later", -DRAFT_TTL_MS * 10)), 1)
            .unwrap();
        kept.persist().unwrap();
        let again = Kept::open(dir.path());
        let v: serde_json::Value = serde_json::from_str(&again.values()[DRAFT]).unwrap();
        let at = v["savedAt"].as_i64().unwrap();
        assert!(at <= now_ms(), "{at}");
        assert_eq!(v["prompt"], "later");
        // So it expires on time.
        again.prune(now_ms() + DRAFT_TTL_MS);
        assert!(again.values().is_empty());
        assert_eq!(clamp_future(PAIR_NAME, "x", 0), None);
        assert_eq!(
            clamp_future(DRAFT, &draft("now", 0), now_ms() + 1_000),
            None
        );
    }

    #[test]
    fn change_numbers_are_kept_bounded_and_old_ones_stay_refused() {
        let dir = tempfile::tempdir().unwrap();
        let kept = Kept::open(dir.path());
        let total = u64::try_from(SEQ_MAX * 3).unwrap();
        for i in 1..=total {
            let key = format!("{DRAFT_PREFIX}d/{i}");
            assert_eq!(kept.set(&key, None, i), Ok(true));
        }
        let current = lock(&kept.current);
        assert!(current.seq.len() <= SEQ_MAX, "{}", current.seq.len());
        assert!(current.floor > 0);
        let floor = current.floor;
        drop(current);
        assert_eq!(kept.seq(), total);
        // A change no newer than one forgotten is taken as late.
        assert_eq!(
            kept.set(&format!("{DRAFT_PREFIX}d/new"), Some("v".into()), floor),
            Ok(false)
        );
        assert_eq!(
            kept.set(&format!("{DRAFT_PREFIX}d/new"), Some("v".into()), total + 1),
            Ok(true)
        );
    }

    #[test]
    fn a_save_cut_short_is_cleaned_up_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let left = dir.path().join(format!("{FILE}.123-0.tmp"));
        std::fs::write(&left, "{}").unwrap();
        let old = std::time::SystemTime::now() - crate::settings::STALE_AFTER;
        std::fs::File::options()
            .write(true)
            .open(&left)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let young = dir.path().join(format!("{FILE}.124-0.tmp"));
        std::fs::write(&young, "{}").unwrap();
        let _ = Kept::open(dir.path());
        assert!(!left.exists());
        // One that may be a save in flight is left alone.
        assert!(young.exists());
    }

    #[test]
    fn a_damaged_file_or_entry_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(FILE), "not json").unwrap();
        assert!(Kept::open(dir.path()).values().is_empty());
        std::fs::write(
            dir.path().join(FILE),
            serde_json::json!({ DRAFT: draft("ok", 0), "other": "x" }).to_string(),
        )
        .unwrap();
        let keys: Vec<String> = Kept::open(dir.path()).values().into_keys().collect();
        assert_eq!(keys, [DRAFT]);
    }
}
