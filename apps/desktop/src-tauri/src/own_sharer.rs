//! This computer's sharing part, as the app's "Open" sees it (C53, #1454):
//! an invite link it made is refused before anything is sent, so pasting
//! it here never spends it (ui-contract.md § 2.2.2, `invite.own_link`).
//!
//! The sharing part's device ID comes from `status.get`
//! (`connector.device_id`). It is kept in a file in the app's data folder
//! (`sharing-device-id`) at every `status.get` the app reads ([`observe`],
//! from the control client, so from the first time the sharing part runs
//! while the app is open), and at each "Open". So the check still holds
//! while the sharing part is stopped. A device ID is not a secret.
//!
//! Fails closed: with a sharing part set up on this computer that doesn't
//! answer, and no ID ever seen, nobody can tell whose link it is, and the
//! link is refused ([`Whose::Unknown`], `invite.own_unknown`), never sent.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use batonly_core::pairing::invite::InviteLink;

/// The file the last seen ID is kept in, in the app's data folder.
pub(crate) const FILE: &str = "sharing-device-id";

/// The longest ID file read: a device ID is 43 characters.
const MOST: u64 = 256;

/// The app's data folder, set once at start ([`set_dir`]).
static DIR: OnceLock<PathBuf> = OnceLock::new();

/// Whose link it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Whose {
    /// This computer's sharing part made it.
    Mine,
    /// Another device made it (or it is no invite link).
    Other,
    /// A sharing part is set up here, it doesn't answer, and its ID was
    /// never seen: refused, nothing sent.
    Unknown,
}

/// The app's data folder, where the ID is kept. Called once at start.
pub(crate) fn set_dir(dir: PathBuf) {
    let _ = DIR.set(dir);
}

/// At start: where the sharing part's device ID is kept from each
/// `status.get` ([`set_dir`]).
pub(crate) fn start<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    use tauri::Manager;
    if let Ok(dir) = app.path().app_data_dir() {
        set_dir(dir);
    }
}

/// A `status.get` the app read: its ID is kept at once (best effort).
pub(crate) fn observe(status: &serde_json::Value) {
    if let (Some(id), Some(dir)) = (of_status(status), DIR.get()) {
        keep(dir, &id);
    }
}

/// Whose `link` is. `now` is the ID `status.get` gave (`None`: no
/// answer), `dir` the app's data folder (where a new ID is kept and an
/// earlier one read back), `sharing_set_up` whether a sharing part is set
/// up on this computer.
pub(crate) fn whose(
    link: &str,
    now: Option<&str>,
    dir: Option<&Path>,
    sharing_set_up: bool,
) -> Whose {
    let Ok(parsed) = InviteLink::parse_link(link.trim()) else {
        return Whose::Other;
    };
    let kept = dir.and_then(|d| read(&d.join(FILE)));
    if let (Some(now), Some(dir)) = (now, dir) {
        keep(dir, now);
    }
    let owner = parsed.device_id.as_str();
    // The sharing part's answer decides when it gives one (its key may
    // have changed since the kept one); the kept ID only while it doesn't.
    match now.or(kept.as_deref()) {
        Some(id) if id == owner => Whose::Mine,
        None if sharing_set_up => Whose::Unknown,
        _ => Whose::Other,
    }
}

/// `connector.device_id` of a `status.get` answer.
pub(crate) fn of_status(status: &serde_json::Value) -> Option<String> {
    status
        .get("connector")?
        .get("device_id")?
        .as_str()
        .map(str::to_owned)
}

/// Keep `id` in `dir`, unless it is kept already. Best effort: the ID is
/// seen again at the next read.
fn keep(dir: &Path, id: &str) {
    let file = dir.join(FILE);
    if read(&file).as_deref() != Some(id) {
        let _ = std::fs::create_dir_all(dir);
        let _ = std::fs::write(file, id);
    }
}

fn read(file: &Path) -> Option<String> {
    use std::io::Read;
    let mut s = String::new();
    std::fs::File::open(file)
        .ok()?
        .take(MOST)
        .read_to_string(&mut s)
        .ok()?;
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_owned())
}

/// The app's data folder, as set at start, else from `app`.
pub(crate) fn dir<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> Option<PathBuf> {
    use tauri::Manager;
    DIR.get()
        .cloned()
        .or_else(|| app.path().app_data_dir().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use batonly_core::crypto::{DeviceKey, EncryptionSecret};
    use batonly_core::types::Timestamp;

    fn link_of(seed: u8) -> (String, String) {
        let key = DeviceKey::from_seed(&[seed; 32]);
        let enc = EncryptionSecret::from_bytes([seed.wrapping_add(100); 32]);
        let link = InviteLink::create(
            "wss://relay.example",
            key.device_id(),
            enc.public_key(),
            Some("Sam".to_owned()),
            vec![],
            Timestamp::now(),
        )
        .expect("link");
        (
            link.to_link().to_string(),
            key.device_id().as_str().to_owned(),
        )
    }

    /// Running: the ID `status.get` gives decides, and is kept.
    #[test]
    fn running_the_answer_decides_and_is_kept() {
        let dir = tempfile::tempdir().expect("dir");
        let (link, id) = link_of(1);
        let (other, _) = link_of(2);
        assert_eq!(whose(&link, Some(&id), Some(dir.path()), true), Whose::Mine);
        assert_eq!(
            whose(&other, Some(&id), Some(dir.path()), true),
            Whose::Other
        );
        assert_eq!(std::fs::read_to_string(dir.path().join(FILE)).unwrap(), id);
    }

    /// Seen once, then stopped: the kept ID decides.
    #[test]
    fn seen_then_stopped_the_kept_id_decides() {
        let dir = tempfile::tempdir().expect("dir");
        let (link, id) = link_of(3);
        let (other, _) = link_of(4);
        keep(dir.path(), &id);
        assert_eq!(whose(&link, None, Some(dir.path()), true), Whose::Mine);
        assert_eq!(whose(&other, None, Some(dir.path()), true), Whose::Other);
        // A newer ID replaces it.
        let (_, newer) = link_of(5);
        assert_eq!(
            whose(&link, Some(&newer), Some(dir.path()), true),
            Whose::Other
        );
        assert_eq!(whose(&link, None, Some(dir.path()), true), Whose::Other);
    }

    /// Never seen and stopped: refused (fails closed), whatever the link;
    /// with no sharing part set up, nothing here made it.
    #[test]
    fn never_seen_and_stopped_fails_closed() {
        let dir = tempfile::tempdir().expect("dir");
        let (link, _) = link_of(6);
        assert_eq!(whose(&link, None, Some(dir.path()), true), Whose::Unknown);
        assert_eq!(whose(&link, None, None, true), Whose::Unknown);
        assert_eq!(whose(&link, None, Some(dir.path()), false), Whose::Other);
        assert_eq!(
            whose("not a link", None, Some(dir.path()), true),
            Whose::Other
        );
    }

    /// A `status.get` read keeps the ID ([`observe`]).
    #[test]
    fn the_id_is_read_from_status() {
        let s = serde_json::json!({"connector": {"device_id": "abc"}});
        assert_eq!(of_status(&s).as_deref(), Some("abc"));
        assert_eq!(of_status(&serde_json::json!({"connector": {}})), None);
    }
}
