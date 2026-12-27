//! "Remove everyone's access" (Phase 2D, C52, #1453): `sharing.remove_all`.
//!
//! One press ends every friend's access and every invite link (Dee's line:
//! "Ends every friend's access and every invite link not opened yet."). It
//! only lowers exposure, so it is [`Confirm::Never`](super::commands::Confirm)
//! and a safety command (never refused for load); the app asks its own
//! question in the window first.
//!
//! Who counts, store by store (each read where the truth is):
//! - **Paired devices**: the pin files on disk (`peers/<id>.json`), the
//!   store every pairing writes first and the loaded map is reloaded from;
//!   joined with the loaded map, for a pin whose file went while the
//!   connector ran. A device pinned on disk but not loaded yet is removed
//!   too. A pin file that can't be read, or that names another device, is
//!   named in `remaining`. When the folder itself can't be listed, nobody
//!   can be named, so the op refuses (`peers_unreadable`) before anything
//!   is touched, links included.
//! - **Grants**: revoked per device by the removal. A grant with no pin
//!   admits nothing: every envelope is checked against a pin
//!   (`Sealer::peer`), and nothing can be sealed to a device without one.
//! - **Invite links**: the invite store, by `invite.stop {all: true}`.
//! - **Links a friend holds**: withdrawn by each removal (C13).
//!
//! In order:
//! 1. **Every link** is withdrawn (`invite.stop {all: true}`'s work), so
//!    nobody new gets in while the people are removed. A failure here
//!    refuses the op before anyone is touched.
//! 2. **Every friend** is removed as "Remove" removes one
//!    ([`Shared::unpair_by_user`], C13, C14): the grant revoked (cards with
//!    the agent stop), `pair.remove` sealed, what they wrote erased, the
//!    pin forgotten, and any link they hold withdrawn. Each names the pin
//!    on disk at the press, so a device paired again meanwhile is not
//!    removed (it is named in `remaining`).
//! 3. **The owner's own devices** (`own_device`, C16) are not friends and
//!    keep their access.
//!
//! The answer is `{ok, links_stopped, removed, remaining}`: `remaining`
//! lists the device IDs still in (a pin that can't be read, a removal that
//! failed, or one whose copy could not be ended yet), sorted, so the app
//! can say "Not everyone was removed." with those people still listed.

use batonly_core::types::DeviceId;
use serde_json::{Value, json};

use super::Shared;
use super::peers::{PinShown, PinStamp, UnpairOutcome};

/// Command op: remove every friend and stop every link.
pub(crate) const OP_REMOVE_ALL: &str = "sharing.remove_all";

/// What [`Shared::remove_all`] does with one paired device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The owner's own device: kept.
    Keep,
    /// A friend, by the pin shown now.
    Remove(PinShown),
    /// Its pin can't be read: never "not paired", so it stays and is named.
    Unreadable,
}

impl Shared {
    /// `sharing.remove_all` ([module docs](self)).
    pub(super) async fn remove_all(&self) -> Value {
        let Some(on_disk) = pinned_in(&self.sealer.dir.root().join("peers")) else {
            return super::command_refusal(
                "peers_unreadable",
                "the paired devices can't be listed; nothing was changed",
                json!({}),
            );
        };
        let links = self
            .invite_command(super::invites_ctl::OP_STOP, &json!({"all": true}))
            .await;
        let Some(links) = links else {
            unreachable!("invite.stop is an invite op");
        };
        if links.get("ok").and_then(Value::as_bool) != Some(true) {
            return links;
        }
        let links_stopped = links.get("stopped").cloned().unwrap_or(json!(0));
        let mut ids = self.sealer.peer_ids();
        ids.extend(on_disk);
        ids.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        ids.dedup();
        let mut removed = 0_usize;
        let mut remaining: Vec<DeviceId> = Vec::new();
        for id in ids {
            match self.remove_all_step(&id) {
                Step::Keep => {}
                Step::Unreadable => remaining.push(id),
                Step::Remove(pin) => match self.unpair_by_user(&id, pin).await {
                    // A copy not ended yet keeps the pin for the tick to
                    // finish: still listed, so still named.
                    Ok(u)
                        if u.outcome == UnpairOutcome::Unpaired
                            && !self.unpairing_end_owed(&id) =>
                    {
                        removed += 1;
                    }
                    Ok(u) if u.outcome == UnpairOutcome::NotPaired => {}
                    Ok(_) => remaining.push(id),
                    Err(e) => {
                        batonly_core::elog!(
                            "batonly-connector: remove everyone: {id} was not removed: {e}"
                        );
                        remaining.push(id);
                    }
                },
            }
        }
        batonly_core::elog!(
            "batonly-connector: removed everyone's access: {removed} removed, {} remaining, {links_stopped} links stopped",
            remaining.len()
        );
        json!({
            "ok": true,
            "links_stopped": links_stopped,
            "removed": removed,
            "remaining": remaining,
        })
    }

    fn remove_all_step(&self, id: &DeviceId) -> Step {
        match self.sealer.dir.load_peer(id) {
            Err(_) => Step::Unreadable,
            // A file that names another device: not this one's pin, and
            // not "not paired" either.
            Ok(Some(p)) if p.record.device_id != *id => Step::Unreadable,
            Ok(file) => {
                let own = file.as_ref().is_some_and(|p| p.record.own_device)
                    || self.sealer.peer(id).is_some_and(|r| r.own_device);
                if own {
                    Step::Keep
                } else {
                    Step::Remove(
                        file.as_ref()
                            .map_or(PinShown::NoFile, |p| PinShown::Pin(PinStamp::of(p))),
                    )
                }
            }
        }
    }
}

/// The devices named by a pin file in the `peers` folder `dir`, readable
/// or not (`None`: the folder, or an entry of it, can't be listed). No
/// folder pins nobody. A name that is no device ID pins nobody either: the
/// reload skips it.
fn pinned_in(dir: &std::path::Path) -> Option<Vec<DeviceId>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(Vec::new()),
        Err(e) => {
            batonly_core::elog!(
                "batonly-connector: remove everyone: the paired devices can't be listed: {e}"
            );
            return None;
        }
    };
    let mut ids = Vec::new();
    for e in entries {
        let e = match e {
            Ok(e) => e,
            Err(e) => {
                batonly_core::elog!(
                    "batonly-connector: remove everyone: a paired device can't be listed: {e}"
                );
                return None;
            }
        };
        let name = e.file_name();
        if let Some(id) = name
            .to_str()
            .and_then(|n| n.strip_suffix(".json"))
            .and_then(|n| n.parse::<DeviceId>().ok())
        {
            ids.push(id);
        }
    }
    Some(ids)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> DeviceId {
        batonly_core::types::b64u_encode([n; 32]).parse().unwrap()
    }

    #[test]
    fn every_pin_file_on_disk_is_named_readable_or_not() {
        let dir = tempfile::tempdir().unwrap();
        let peers = dir.path().join("peers");
        // No folder: nobody is pinned.
        assert_eq!(pinned_in(&peers), Some(vec![]));
        std::fs::create_dir(&peers).unwrap();
        // A pin no connector has loaded, and one that can't be read: both
        // named, since the disk is where pins live.
        std::fs::write(peers.join(format!("{}.json", id(1))), "{}").unwrap();
        std::fs::write(peers.join(format!("{}.json", id(2))), "not a pin").unwrap();
        // A temporary file of a save, and names that are no device: no pin.
        std::fs::write(peers.join(format!(".{}.json.abc.tmp", id(3))), "").unwrap();
        std::fs::write(peers.join("notes.json"), "{}").unwrap();
        std::fs::write(peers.join(id(4).as_str()), "{}").unwrap();
        let mut got = pinned_in(&peers).unwrap();
        got.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        let mut want = vec![id(1), id(2)];
        want.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        assert_eq!(got, want);
    }

    #[test]
    fn a_folder_that_cant_be_listed_names_nobody_and_refuses() {
        let dir = tempfile::tempdir().unwrap();
        // A file where the folder should be: it can't be listed.
        let peers = dir.path().join("peers");
        std::fs::write(&peers, "").unwrap();
        assert_eq!(pinned_in(&peers), None);
    }
}
