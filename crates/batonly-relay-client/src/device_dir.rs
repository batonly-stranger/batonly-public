//! A device's data directory, shared by every program that acts as that
//! device: the `batonly` CLI (`pair`, `task`), A's requester side
//! (`batonly-client`) and B's connector daemon (`batonly-connector`).
//!
//! ```text
//! <root>/keys/              device identity (DeviceKeyStore: the OS key
//!                           store once moved there, else 0600 files)
//! <root>/peers/<id>.json    one pinned peer each (0600, in a 0700 folder)
//! <root>/reverify.json      re-verification requests presented, per peer (0600)
//! <root>/used-links.json    pairing links this device answered, until they expire (0600)
//! <root>/update-seen.json   newest release signing time `batonly update` verified, per update channel,
//!                           and the release key IDs seen retired (the key floor, #263) (0600)
//! <root>/*.lock             who runs on this directory (pairing, A, B)
//! ```
//!
//! `<root>` is `$BATONLY_DATA_DIR`, else `~/.config/batonly`, kept owner-only
//! (`0700`), with every store in it `0600` ([`private_dir`], [`private_file`]). Peer files are
//! written by pairing (#9) and updated when a peer's encryption key changes
//! (`identity.update`). The seq counters and seen rows in a peer file are
//! where pairing left them: the programs that send and receive afterwards
//! import them once into their own stores and keep counting there.
//!
//! On Windows another open handle (a reader in another Batonly process, an
//! antivirus scan) can briefly refuse a rename or remove of these files, or
//! the open of one being deleted: they go through
//! [`batonly_core::fsretry`], which tries again for about a second (#521).

use std::fs;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

use batonly_core::crypto::{
    DeviceIdentity, DeviceKeyStore, KEY_STORE_SERVICE, KeyStorePreference, Maintenance,
};
use batonly_core::envelope::SeenRow;
use batonly_core::fsretry;
use batonly_core::pairing::PeerRecord;
use batonly_core::pairing::reverify::{PresentedLog, RecordChange};
use batonly_core::types::{DeviceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::pairing::Paired;

/// A data directory failure, with the path in the message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct DataDirError(pub String);

fn err(p: &Path, e: impl std::fmt::Display) -> DataDirError {
    DataDirError(format!("{}: {e}", p.display()))
}

/// What [`DataDir::update_peer_key`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerKeyUpdate {
    /// The newer statement is pinned: the peer's file as written.
    Pinned(Box<StoredPeer>),
    /// The statement is the one already pinned (a second delivery, or the
    /// probe after the peer's device key rotation): nothing changed.
    AlreadyPinned,
}

/// What `peers/<device id>.json` holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredPeer {
    /// The pinned peer.
    pub record: PeerRecord,
    /// Last `seq` sent to it by pairing.
    pub last_seq_sent: u64,
    /// Highest `seq` received from it by pairing.
    pub last_seq_received: u64,
    /// Seen-set rows of its pairing envelopes, so a receiver loaded from
    /// this file drops a redelivered `pair.confirm` as a replay.
    #[serde(default)]
    pub seen: Vec<SeenRow>,
    /// When the pair was made by the **peer's** clock, ms
    /// ([`Paired::peer_paired_at_ms`]; for the new key of a device key
    /// rotation, the rotation's `at`). A `pair.remove` the peer sealed
    /// before it is of an earlier pair. Absent from pins made before it
    /// was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_paired_at_ms: Option<u64>,
}

impl StoredPeer {
    /// The file contents for a completed pair.
    #[must_use]
    pub fn from_paired(paired: &Paired) -> Self {
        Self {
            record: paired.record.clone(),
            last_seq_sent: paired.last_seq_sent,
            last_seq_received: paired.last_seq_received,
            seen: paired.seen.clone(),
            peer_paired_at_ms: Some(paired.peer_paired_at_ms),
        }
    }
}

/// An exclusive lock on a file of the data directory, held until dropped.
#[derive(Debug)]
pub struct LockGuard {
    _file: fs::File,
}

/// Held while a pairing session runs ([`DataDir::pairing_guard`]).
pub type PairingGuard = LockGuard;

/// `p` naming the entry itself: trailing separators and `.` components
/// dropped, so `link/` and `link/.` are `link` (a status read on them
/// would follow the link). A path ending in `..`, or just `.` or `/`,
/// names a real folder whatever leads there: it is resolved.
///
/// # Errors
///
/// `p` is empty, or ends in `..` and can't be resolved.
pub fn own_path(p: &Path) -> io::Result<PathBuf> {
    let cleaned: PathBuf = p.components().collect();
    match cleaned.components().next_back() {
        Some(std::path::Component::Normal(_)) => Ok(cleaned),
        None => Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path")),
        Some(_) => cleaned.canonicalize(),
    }
}

/// What a checked folder is for. It names the setting that moves the
/// folder, for a refusal this user can't fix where it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// The data directory (`BATONLY_DATA_DIR`).
    DataDir,
    /// The results folder (`BATONLY_RESULTS_DIR`).
    Results,
}

impl Purpose {
    /// What to do about a folder that is not this user's to change (a
    /// container's home that another uid owns, a folder mounted from a
    /// host): keep the data somewhere else.
    #[must_use]
    pub fn elsewhere(self) -> &'static str {
        match self {
            Self::DataDir => "set BATONLY_DATA_DIR to a folder only you can write",
            Self::Results => "set BATONLY_RESULTS_DIR to a folder only you can write",
        }
    }
}

/// `p` for a message: quoted, on one line, control characters escaped
/// ([`batonly_core::log::untrusted`]). A folder on the way can be named
/// by someone else.
#[cfg(unix)]
fn shown(p: &Path) -> String {
    batonly_core::log::untrusted(&p.display().to_string())
}

/// A refusal of `p`, the path [`shown`].
#[cfg(unix)]
fn refused(p: &Path, why: impl std::fmt::Display) -> DataDirError {
    DataDirError(format!("{}: {why}", shown(p)))
}

/// `p` as one word of a shell command: in single quotes, a `'` in it as
/// `'\''`. `None` for a path that is not text, or has a character a
/// terminal acts on or does not show: that one is never printed as it is.
#[cfg(unix)]
fn shell_word(p: &Path) -> Option<String> {
    let s = p.to_str()?;
    if s.chars()
        .any(|c| matches!(c, '\n' | '\t') || batonly_core::text::is_hidden(c))
    {
        return None;
    }
    Some(format!("'{}'", s.replace('\'', "'\\''")))
}

/// Why another user could replace what is in a folder.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
enum Risk {
    /// It is another user's (root's is fine).
    OtherOwner,
    /// Everyone may write to it, and it has no sticky bit.
    OthersWrite,
    /// Its group may write to it, it has no sticky bit, and the group is
    /// not known to be this user's alone. The group's name, or its number
    /// when the group list has no name for it.
    GroupWrite(String),
}

/// The system's user and group lists, as far as [`Judge::folder_risk`]
/// reads them. A trait so that tests can name groups that do not exist
/// here.
#[cfg(unix)]
trait Accounts {
    /// User `uid`'s name and primary group.
    fn user(&self, uid: u32) -> Option<(String, u32)>;
    /// Group `gid`'s name and its listed members.
    fn group(&self, gid: u32) -> Option<(String, Vec<String>)>;
}

/// The lists the system answers from (`getpwuid_r`, `getgrgid_r`).
#[cfg(unix)]
struct SystemAccounts;

#[cfg(unix)]
impl Accounts for SystemAccounts {
    fn user(&self, uid: u32) -> Option<(String, u32)> {
        let u = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)).ok()??;
        Some((u.name, u.gid.as_raw()))
    }

    fn group(&self, gid: u32) -> Option<(String, Vec<String>)> {
        let g = nix::unistd::Group::from_gid(nix::unistd::Gid::from_raw(gid)).ok()??;
        Some((g.name, g.mem))
    }
}

/// The uid that stands for root besides 0, from the text of
/// `/proc/self/uid_map` and `/proc/sys/kernel/overflowuid` (`None`: not
/// readable). Inside a Linux user namespace that maps no uid 0 (a
/// bubblewrap or Flatpak sandbox), everything an unmapped user owns shows
/// as the overflow uid, `/` and `/home` of the real root included, so
/// there the overflow uid (65534 unless the kernel says otherwise) counts
/// as root. Where uid 0 is mapped, or the map can't be read, only 0 does.
///
/// The price: inside such a namespace **every** user the namespace does not
/// map shows as the overflow uid, not only root, so a folder of another
/// real user on the way (a shared `/home/other`, a host folder bound in)
/// passes as root's. The check can't tell them apart from in there; it
/// still refuses such a folder that everyone, or a group not this user's
/// alone, can write.
#[cfg(all(unix, any(target_os = "linux", test)))]
fn root_alias(uid_map: Option<&str>, overflow_uid: Option<&str>) -> Option<u32> {
    // Each line: first uid inside, first uid outside, how many.
    let maps_root = uid_map?.lines().any(|line| {
        let mut fields = line.split_whitespace();
        fields.next() == Some("0")
            && fields
                .nth(1)
                .and_then(|n| n.parse::<u64>().ok())
                .is_some_and(|n| n > 0)
    });
    if maps_root {
        return None;
    }
    Some(
        overflow_uid
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(65_534),
    )
}

/// [`root_alias`] of this process, read once. Linux only.
#[cfg(unix)]
fn system_root_alias() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        static ALIAS: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
        *ALIAS.get_or_init(|| {
            root_alias(
                fs::read_to_string("/proc/self/uid_map").ok().as_deref(),
                fs::read_to_string("/proc/sys/kernel/overflowuid")
                    .ok()
                    .as_deref(),
            )
        })
    }
    #[cfg(not(target_os = "linux"))]
    None
}

/// Whether `uid` is root here: 0, or inside a Linux user namespace that
/// maps no uid 0 the overflow uid ([`root_alias`]). Always `false` off
/// Unix, where there are no uids.
#[must_use]
pub fn counts_as_root(uid: u32) -> bool {
    #[cfg(unix)]
    return uid == 0 || system_root_alias() == Some(uid);
    #[cfg(not(unix))]
    {
        let _ = uid;
        false
    }
}

/// Who judges a folder: this user, what else counts as root, and the
/// user and group lists to read.
#[cfg(unix)]
struct Judge<'a> {
    me: u32,
    /// [`root_alias`].
    root_alias: Option<u32>,
    accounts: &'a dyn Accounts,
    /// Group 0 may write without its members being looked at: on Linux,
    /// where it is root's group (`root`) and a container's folders carry
    /// it. Elsewhere (macOS, the BSDs) group 0 is `wheel`, which folders
    /// made under `/tmp` inherit: there it passes only with no listed
    /// member besides root and this user.
    trust_gid0: bool,
}

#[cfg(unix)]
impl Judge<'_> {
    /// This process on this system.
    fn system() -> Judge<'static> {
        Judge::system_as(rustix::process::geteuid().as_raw())
    }

    /// User `me` on this system.
    fn system_as(me: u32) -> Judge<'static> {
        Judge {
            me,
            root_alias: system_root_alias(),
            accounts: &SystemAccounts,
            trust_gid0: cfg!(target_os = "linux"),
        }
    }

    fn is_root(&self, uid: u32) -> bool {
        uid == 0 || self.root_alias == Some(uid)
    }

    /// Whether another user could replace what is in a folder with this
    /// `owner`, `group` and `mode`:
    ///
    /// - it is neither this user's nor root's;
    /// - everyone may write to it, without the sticky bit (with it, as
    ///   `/tmp`, only an entry's owner can replace the entry);
    /// - its group may write to it, without the sticky bit, unless the
    ///   group is group 0 on Linux (root's, the usual group of a
    ///   container's folders; elsewhere group 0 with no listed member but
    ///   root and this user, [`Judge::trust_gid0`]) or is this user's
    ///   alone: the user's primary group, with the user's name, and no
    ///   listed member other than the user (the per-user group that Linux
    ///   systems with a `002` umask give each user). A group that can't be
    ///   looked up is not known to be this user's alone.
    ///
    /// Not seen: access lists (ACLs), which can let others write whatever
    /// the mode says, and users who have the group as their primary group
    /// without being listed in it.
    fn folder_risk(&self, owner: u32, group: u32, mode: u32) -> Option<Risk> {
        if owner != self.me && !self.is_root(owner) {
            return Some(Risk::OtherOwner);
        }
        if mode & 0o1000 != 0 {
            return None;
        }
        if mode & 0o002 != 0 {
            return Some(Risk::OthersWrite);
        }
        if mode & 0o020 == 0 || (group == 0 && self.trust_gid0) {
            return None;
        }
        let found = self.accounts.group(group);
        let mine_alone = match (&found, self.accounts.user(self.me)) {
            (Some((_, members)), Some((my_name, _))) if group == 0 => {
                members.iter().all(|m| *m == my_name || m == "root")
            }
            (Some((name, members)), Some((my_name, my_group))) => {
                my_group == group && *name == my_name && members.iter().all(|m| *m == my_name)
            }
            _ => false,
        };
        if mine_alone {
            return None;
        }
        Some(Risk::GroupWrite(
            found.map_or_else(|| group.to_string(), |(name, _)| name),
        ))
    }

    /// [`Judge::folder_risk`] of the entry `m` describes. A link has no
    /// mode that counts, but whoever owns it chooses where the path goes:
    /// it must be this user's or root's. What it leads to is judged
    /// through the resolved path.
    fn entry_risk(&self, m: &fs::Metadata) -> Option<Risk> {
        use std::os::unix::fs::MetadataExt as _;
        if m.file_type().is_symlink() {
            return (m.uid() != self.me && !self.is_root(m.uid())).then_some(Risk::OtherOwner);
        }
        self.folder_risk(m.uid(), m.gid(), m.mode())
    }

    /// [`Judge::judge_entry`], never lenient.
    #[cfg(test)]
    fn judge(&self, p: &Path, d: &Path, purpose: Purpose) -> Result<(), DataDirError> {
        self.judge_entry(p, d, purpose, false).map(drop)
    }

    /// Refuse `p` if the entry `d` on its way fails [`Judge::entry_risk`],
    /// saying what to do: the `chmod` to run when `d` is this user's to
    /// change, else to keep the data elsewhere ([`Purpose::elsewhere`]).
    /// With `lenient`, a folder only its group may write to
    /// ([`Risk::GroupWrite`]) is let through: the warning is returned.
    fn judge_entry(
        &self,
        p: &Path,
        d: &Path,
        purpose: Purpose,
        lenient: bool,
    ) -> Result<Option<String>, DataDirError> {
        use std::os::unix::fs::MetadataExt as _;
        let m = fs::symlink_metadata(d).map_err(|e| refused(d, e))?;
        let Some(risk) = self.entry_risk(&m) else {
            return Ok(None);
        };
        // Only the owner can change a folder's mode.
        let fix = |bits: &str| {
            if m.uid() == self.me {
                match shell_word(d) {
                    Some(word) => format!("run chmod {bits} {word}"),
                    None => format!("run chmod {bits} on it"),
                }
            } else {
                purpose.elsewhere().to_owned()
            }
        };
        Err(match risk {
            Risk::OtherOwner => refused(
                d,
                format_args!("belongs to another user; {}", purpose.elsewhere()),
            ),
            Risk::OthersWrite => refused(
                d,
                format_args!("other users can write to it; {}", fix("o-w")),
            ),
            // Named by the folder alone: the same for every folder of the
            // data directory, so it is said once.
            Risk::GroupWrite(group) if lenient => {
                return Ok(Some(format!(
                    "{} is writable by group {}, whose members could swap the folders in it; the data directory in it is used, as it is owner-only and yours; {}",
                    shown(d),
                    batonly_core::log::untrusted(&group),
                    fix("g-w"),
                )));
            }
            Risk::GroupWrite(group) => DataDirError(format!(
                "{} can't be used: {} is writable by group {}; {}",
                shown(p),
                shown(d),
                batonly_core::log::untrusted(&group),
                fix("g-w"),
            )),
        })
    }

    /// [`check_ancestors`] (`itself` not set) or [`check_folder`] (set).
    fn check_chain(&self, p: &Path, itself: bool, purpose: Purpose) -> Result<(), DataDirError> {
        self.check_chain_below(p, itself, purpose, None).map(drop)
    }

    /// [`Judge::check_chain`], lenient above `anchor` ([`Judge::walk`]):
    /// the warnings for what was let through.
    fn check_chain_below(
        &self,
        p: &Path,
        itself: bool,
        purpose: Purpose,
        anchor: Option<&Path>,
    ) -> Result<Vec<String>, DataDirError> {
        let abs = std::path::absolute(p).map_err(|e| refused(p, e))?;
        let target = if itself {
            abs.as_path()
        } else {
            match abs.parent() {
                Some(t) if !t.as_os_str().is_empty() => t,
                _ => return Ok(Vec::new()),
            }
        };
        self.walk(p, target, purpose, anchor)
    }

    /// Judge every entry the system passes on its way to the absolute
    /// `target` (for the refusals, on the way to `p`), from `/` down, one
    /// component at a time: each folder once those above it have passed;
    /// a link by its owner, after which its target takes its place in the
    /// path and every folder that target passes through is judged in turn
    /// (so a link that leads through another link, or through a folder
    /// others can write, is caught there). More than [`MAX_LINK_HOPS`]
    /// links is refused, as a loop.
    ///
    /// With `anchor` (a real path, no link in it), a folder above it that
    /// only its group may write to is let through with a warning, returned;
    /// the anchor itself and everything below it are judged in full.
    fn walk(
        &self,
        p: &Path,
        target: &Path,
        purpose: Purpose,
        anchor: Option<&Path>,
    ) -> Result<Vec<String>, DataDirError> {
        let mut warnings = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut visit = |d: &Path| -> Result<(), DataDirError> {
            if seen.insert(d.to_path_buf()) {
                // `d` is spelled as walked and the anchor resolved: where
                // they differ only in case (macOS's case-insensitive disk),
                // `starts_with` fails and the folder is judged in full:
                // closed, never more lenient.
                let lenient = anchor.is_some_and(|a| a != d && a.starts_with(d));
                if let Some(w) = self.judge_entry(p, d, purpose, lenient)? {
                    warnings.push(w);
                }
            }
            Ok(())
        };
        // `at` is a real folder: links before it are already resolved.
        let mut at = PathBuf::from("/");
        visit(&at)?;
        let mut todo: Vec<Step> = steps(target).rev().collect();
        let mut hops = 0;
        while let Some(step) = todo.pop() {
            let name = match step {
                Step::Root => {
                    at = PathBuf::from("/");
                    continue;
                }
                Step::Up => {
                    at.pop();
                    continue;
                }
                Step::Name(name) => name,
            };
            let next = at.join(name);
            visit(&next)?;
            let m = fs::symlink_metadata(&next).map_err(|e| refused(&next, e))?;
            if !m.file_type().is_symlink() {
                at = next;
                continue;
            }
            hops += 1;
            if hops > MAX_LINK_HOPS {
                return Err(refused(
                    p,
                    format_args!(
                        "more than {MAX_LINK_HOPS} links on the way to it (a loop of links?); {}",
                        purpose.elsewhere()
                    ),
                ));
            }
            let to = fs::read_link(&next).map_err(|e| refused(&next, e))?;
            // Relative to the folder the link is in (`at`), or from `/`.
            todo.extend(steps(&to).rev());
        }
        Ok(warnings)
    }
}

/// Most links followed on the way to one folder, as Linux's own limit;
/// more is refused as a loop.
#[cfg(unix)]
const MAX_LINK_HOPS: u32 = 40;

/// One step of a path [`Judge::walk`] follows.
#[cfg(unix)]
enum Step {
    /// Back to `/`.
    Root,
    /// `..`: up one folder.
    Up,
    /// Into the entry of this name.
    Name(std::ffi::OsString),
}

/// The steps of `p` (`.` is none).
#[cfg(unix)]
fn steps(p: &Path) -> impl DoubleEndedIterator<Item = Step> + '_ {
    use std::path::Component;
    p.components().filter_map(|c| match c {
        Component::RootDir => Some(Step::Root),
        Component::ParentDir => Some(Step::Up),
        Component::Normal(n) => Some(Step::Name(n.to_owned())),
        Component::CurDir | Component::Prefix(_) => None,
    })
}

/// Folders (real paths) [`private_dir`] accepted in this process as an
/// existing data directory, or a folder in one, with a folder above it
/// that its group can write to: a folder created in one of them gets the
/// same rule ([`create_private`]).
#[cfg(unix)]
static ACCEPTED: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

/// The [`ACCEPTED`] folder `d` is in (or is), if any, while it is still
/// owner-only: one opened since (a kubelet adding group access at a
/// remount) gets no leniency.
#[cfg(unix)]
fn accepted_around(d: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;
    let real = d.canonicalize().ok()?;
    let found = ACCEPTED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|a| real.starts_with(a))
        .cloned()?;
    let m = fs::symlink_metadata(&found).ok()?;
    (m.is_dir() && m.permissions().mode() & 0o777 == 0o700).then_some(found)
}

/// Windows: whether `data_dir` is outside the user's profile folder. The
/// files in it get no ACL of their own (no `unsafe` code), so they are as
/// private as the folder they are in: the profile admits only the user,
/// SYSTEM and Administrators; a folder such as `C:\batonly` usually admits
/// every local user (audit CN-15). Always `false` elsewhere, where the
/// owner-only modes keep other users out.
///
/// Both paths are resolved to their full long form first. Windows can hand
/// out the same folder as an 8.3 short name (`C:\WINDOWS\SERVIC~1\NETWOR~1`,
/// e.g. in `%TEMP%` for a service account), and a text comparison of a short
/// and a long spelling would wrongly call a folder inside the profile
/// exposed. A folder that doesn't exist yet (first launch) is resolved
/// through its nearest existing parent.
///
/// Resolving also follows junctions and symlinks, which another local user
/// could plant (e.g. `C:\batonly` created by someone else as a junction into
/// this profile, later repointed). So when any existing part of the path is
/// a link, the folder counts as exposed if either its spelled-out path or
/// its resolved path is outside the profile.
///
/// Known limit, on the safe side: a profile reached through a link with a
/// different spelling (e.g. `HOME=C:\Users\Robin` as a junction to the real
/// `D:\Users\Robin`) is flagged too, because without reading ACLs a junction
/// the administrator made can't be told from one another user planted.
///
/// The profile is `%USERPROFILE%`, else the one Windows has on record for
/// the account ([`profile_from`]), so a service started with an empty
/// environment is judged against its own profile.
#[cfg(windows)]
#[must_use]
pub fn exposed_outside_profile(data_dir: &Path) -> bool {
    let absolute = |p: &Path| std::path::absolute(p).unwrap_or_else(|_| p.to_owned());
    let text = |p: &Path| p.to_string_lossy().into_owned();
    let dir = absolute(data_dir);
    let (resolved_dir, dir_has_link) = resolve_long(&dir);
    let profile = profile_from(|k| std::env::var_os(k), std::env::home_dir).map(|p| absolute(&p));
    let resolved_profile = profile.as_deref().map(|p| resolve_long(p).0);
    let resolved_outside = outside_profile(
        &text(&resolved_dir),
        resolved_profile.as_deref().map(text).as_deref(),
    );
    if dir_has_link {
        let spelled_outside = outside_profile(&text(&dir), profile.as_deref().map(text).as_deref());
        resolved_outside || spelled_outside
    } else {
        resolved_outside
    }
}

/// Windows: `path` in its long, resolved form, through its nearest existing
/// parent (the rest is appended as spelled), and whether any existing part
/// of it is a link (a reparse point: junction or symlink).
#[cfg(windows)]
fn resolve_long(path: &Path) -> (std::path::PathBuf, bool) {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    // `ancestors()` yields `C:\a\b`, `C:\a`, `C:\`, never the
    // drive-relative `C:`. A part that exists but can't be read is treated as
    // a link (fail closed): a planted junction its owner hides from this
    // user must not pass as a plain folder.
    let has_link = path
        .ancestors()
        .any(|part| match std::fs::symlink_metadata(part) {
            Ok(meta) => meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0,
            Err(e) => e.kind() != std::io::ErrorKind::NotFound,
        });
    let mut existing = path.to_owned();
    let mut rest = Vec::new();
    loop {
        if let Ok(resolved) = std::fs::canonicalize(&existing) {
            let mut out = resolved;
            for part in rest.iter().rev() {
                out.push(part);
            }
            return (out, has_link);
        }
        match (
            existing.file_name().map(std::borrow::ToOwned::to_owned),
            existing.parent(),
        ) {
            (Some(name), Some(parent)) => {
                rest.push(name);
                existing = parent.to_owned();
            }
            _ => return (path.to_owned(), has_link),
        }
    }
}

/// Elsewhere the owner-only modes keep other users out, wherever the
/// folder is.
#[cfg(not(windows))]
#[must_use]
pub fn exposed_outside_profile(_: &Path) -> bool {
    false
}

/// The user's profile folder: `%USERPROFILE%` when set and not empty, else
/// the account's own (`account`: `std::env::home_dir`, which on Windows
/// asks the system for the profile), if it is an absolute path.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn profile_from(
    var: impl Fn(&str) -> Option<std::ffi::OsString>,
    account: impl FnOnce() -> Option<PathBuf>,
) -> Option<PathBuf> {
    var("USERPROFILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| account().filter(|p| p.is_absolute()))
}

/// Whether the Windows path `dir` is outside the profile folder `profile`
/// (no profile known: outside). Case and slash direction don't matter.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn outside_profile(dir: &str, profile: Option<&str>) -> bool {
    let norm = |p: &str| {
        let p = p.replace('/', "\\").to_lowercase();
        // The same folder, with or without the long-path prefix; a network
        // share's long form `\\?\UNC\srv\share` is `\\srv\share`.
        let p = match p.strip_prefix("\\\\?\\unc\\") {
            Some(rest) => format!("\\\\{rest}"),
            None => p.strip_prefix("\\\\?\\").unwrap_or(&p).to_owned(),
        };
        p.trim_end_matches('\\').to_owned()
    };
    let Some(profile) = profile.map(norm).filter(|p| !p.is_empty()) else {
        return true;
    };
    let dir = norm(dir);
    !(dir == profile || dir.starts_with(&format!("{profile}\\")))
}

/// Say `warning` on stderr (the connector's log), once per process.
fn warn_once(warning: &str) {
    static SAID: std::sync::Mutex<std::collections::BTreeSet<String>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    let new = SAID
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(warning.to_owned());
    if new {
        batonly_core::elog!("warning: {warning}");
    }
}

/// Check that no other user can swap `p` for something else: every folder
/// the system passes through on the way to it (those a link on the way
/// leads through too, link after link: `Judge::walk`) is root's or this
/// user's and written to by them alone (or has the sticky bit, as `/tmp`;
/// a group of this user alone, or group 0 on Linux, may write too:
/// `Judge::folder_risk`), and every link on the way is root's or this
/// user's. Nothing is changed. Nothing is checked on Windows.
///
/// # Errors
///
/// Which folder another user controls, with what to do about it, or one
/// that can't be read. For a folder of this user's that a group can write
/// to: `<p> can't be used: <folder> is writable by group <name>; run
/// chmod g-w '<folder>'`. For one this user can't change:
/// [`Purpose::elsewhere`].
pub fn check_ancestors(p: &Path, purpose: Purpose) -> Result<(), DataDirError> {
    #[cfg(unix)]
    return Judge::system().check_chain(p, false, purpose);
    #[cfg(not(unix))]
    {
        let _ = (p, purpose);
        Ok(())
    }
}

/// [`check_ancestors`], and the folder `p` itself by the same rule: for a
/// folder that things are created in.
///
/// # Errors
///
/// As [`check_ancestors`].
pub fn check_folder(p: &Path, purpose: Purpose) -> Result<(), DataDirError> {
    #[cfg(unix)]
    return Judge::system().check_chain(p, true, purpose);
    #[cfg(not(unix))]
    {
        let _ = (p, purpose);
        Ok(())
    }
}

/// Create the missing `p` and its missing parents owner-only (`0700`),
/// after checking the nearest folder that exists ([`check_folder`]):
/// nothing is made in a folder another user controls. An existing `p`,
/// whatever it is, is left for the caller to judge.
///
/// For the data directory, a folder made in an existing data directory
/// [`private_dir`] accepted with a warning gets the same rule: a folder
/// above that data directory that only its group can write to is a
/// warning, not a refusal.
///
/// # Errors
///
/// As [`check_folder`], or it cannot be created.
pub fn create_private(p: &Path, purpose: Purpose) -> Result<(), DataDirError> {
    #[cfg(unix)]
    {
        create_private_with(&Judge::system(), p, purpose)?
            .iter()
            .for_each(|w| warn_once(w));
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = purpose;
        if fs::symlink_metadata(p).is_ok() {
            return Ok(());
        }
        // Each missing folder, top down, is created owner-only in the same
        // call that creates it (#668, audit CN-15). Only "not found" counts
        // as missing; one that appeared meanwhile must be owner-only.
        let missing: Vec<&Path> = p
            .ancestors()
            .take_while(|a| {
                !a.as_os_str().is_empty()
                    && matches!(fs::symlink_metadata(a), Err(e) if e.kind() == io::ErrorKind::NotFound)
            })
            .collect();
        for dir in missing.into_iter().rev() {
            let created =
                batonly_winpipe::acl::create_owner_only_dir(dir).map_err(|e| err(dir, e))?;
            if !created {
                let found = batonly_winpipe::acl::owner_only(dir).map_err(|e| err(dir, e))?;
                if found != batonly_winpipe::acl::OwnerOnly::Yes {
                    return Err(err(
                        dir,
                        "appeared while it was being created, and is not private to this account",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// [`create_private`], judged by `judge`: the warnings, not yet said.
#[cfg(unix)]
fn create_private_with(
    judge: &Judge,
    p: &Path,
    purpose: Purpose,
) -> Result<Vec<String>, DataDirError> {
    if fs::symlink_metadata(p).is_ok() {
        return Ok(Vec::new());
    }
    let abs = std::path::absolute(p).map_err(|e| err(p, e))?;
    let mut warnings = Vec::new();
    if let Some(nearest) = abs
        .ancestors()
        .skip(1)
        .find(|d| fs::symlink_metadata(d).is_ok())
    {
        let anchor = (purpose == Purpose::DataDir)
            .then(|| accepted_around(nearest))
            .flatten();
        warnings = judge.check_chain_below(nearest, true, purpose, anchor.as_deref())?;
    }
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(p).map_err(|e| err(p, e))?;
    Ok(warnings)
}

/// Make the existing `p` mode `mode`, through a handle on the entry
/// itself (opened without following a link, so it is the entry whose
/// owner was checked that changes): one that is not user `me`'s, or a
/// link, is refused before anything is changed (as root, too). `false`
/// when the mode was set but did not hold (a file system without Unix
/// permissions, such as exFAT or some network shares). A plain file its
/// owner may not read (mode `0260`, say) can't be opened to read:
/// `tighten_unreadable`.
#[cfg(unix)]
fn tighten_as(p: &Path, me: u32, mode: u32) -> Result<bool, DataDirError> {
    use rustix::fs::{Mode, OFlags};
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let m = fs::symlink_metadata(p).map_err(|e| err(p, e))?;
    if m.uid() != me {
        return Err(refused(p, "belongs to another user"));
    }
    if m.file_type().is_symlink() {
        return Err(refused(p, "a symlink"));
    }
    if !open_to_others(&m) {
        return Ok(true);
    }
    // NONBLOCK: never waits on a FIFO put there meanwhile.
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let f = match rustix::fs::open(p, flags, Mode::empty()) {
        Ok(fd) => fs::File::from(fd),
        Err(rustix::io::Errno::ACCESS) if m.file_type().is_file() => {
            return tighten_unreadable(p, &m, me, mode);
        }
        Err(e) => return Err(err(p, io::Error::from(e))),
    };
    let m = f.metadata().map_err(|e| err(p, e))?;
    if m.uid() != me {
        return Err(refused(p, "belongs to another user"));
    }
    f.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|e| err(p, e))?;
    let m = f.metadata().map_err(|e| err(p, e))?;
    Ok(!open_to_others(&m))
}

/// Its group or others have any access to the entry `m` describes.
#[cfg(unix)]
fn open_to_others(m: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    m.permissions().mode() & 0o077 != 0
}

/// [`tighten_as`] for the plain file `p` of user `me` (`before`, read
/// without following a link) that its owner may not read: through a handle
/// opened to write, if the owner may write; else by path (without following
/// a link where the system can, as macOS; on Linux the path is followed, but
/// a moment ago it was this plain file). Either way the handle's own status
/// (`fstat`) must show the same file, still `me`'s, or it is refused.
#[cfg(unix)]
fn tighten_unreadable(
    p: &Path,
    before: &fs::Metadata,
    me: u32,
    mode: u32,
) -> Result<bool, DataDirError> {
    use rustix::fs::{AtFlags, CWD, Mode, OFlags};
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let same = |m: &fs::Metadata| {
        m.file_type().is_file()
            && m.dev() == before.dev()
            && m.ino() == before.ino()
            && m.uid() == me
    };
    let changed = || refused(p, "changed while its permissions were being set");
    let base = OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    if let Ok(fd) = rustix::fs::open(p, OFlags::WRONLY | base, Mode::empty()) {
        let f = fs::File::from(fd);
        if !same(&f.metadata().map_err(|e| err(p, e))?) {
            return Err(changed());
        }
        f.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| err(p, e))?;
        return Ok(!open_to_others(&f.metadata().map_err(|e| err(p, e))?));
    }
    // The owner's bits of `mode` (the modes set here are owner-only).
    let bits = [
        (0o400, Mode::RUSR),
        (0o200, Mode::WUSR),
        (0o100, Mode::XUSR),
    ]
    .into_iter()
    .filter(|(bit, _)| mode & bit != 0)
    .fold(Mode::empty(), |all, (_, m)| all | m);
    match rustix::fs::chmodat(CWD, p, bits, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(()) => {}
        Err(e) if e == rustix::io::Errno::PERM || e == rustix::io::Errno::ACCESS => {
            return Err(err(p, io::Error::from(e)));
        }
        // Not supported without following (Linux): by path.
        Err(_) => {
            fs::set_permissions(p, fs::Permissions::from_mode(mode)).map_err(|e| err(p, e))?;
        }
    }
    let f = rustix::fs::open(p, OFlags::RDONLY | base, Mode::empty())
        .map(fs::File::from)
        .map_err(|e| err(p, io::Error::from(e)))?;
    let m = f.metadata().map_err(|e| err(p, e))?;
    if !same(&m) {
        return Err(changed());
    }
    Ok(!open_to_others(&m))
}

/// Make the existing `p` owner-only (`mode`), after checking it is this
/// user's (`tighten_as`); `false` if the file system did not keep the
/// mode. Always `true` on Windows, where nothing is changed.
///
/// # Errors
///
/// `p` is another user's or a link, or can't be read or changed.
pub fn tighten(p: &Path, mode: u32) -> Result<bool, DataDirError> {
    #[cfg(unix)]
    return tighten_as(p, rustix::process::geteuid().as_raw(), mode);
    #[cfg(not(unix))]
    {
        let _ = (p, mode);
        Ok(true)
    }
}

/// Create `p` (and missing parents, once the nearest existing folder has
/// passed [`check_folder`]) owner-only, and make an existing one
/// owner-only too, after checking it: a directory, not a symlink (`p/` and
/// `p/.` included, [`own_path`]), this user's (checked before its mode is
/// changed), and no folder above it another user controls
/// ([`check_ancestors`]).
///
/// One exception, for containers (a home bind-mounted from the host, a
/// Kubernetes `fsGroup` volume, an `OpenShift` arbitrary uid): when `p`
/// **existed already**, is this user's (as root: root's) and is owner-only
/// (`0700`) itself, a folder above it that only its group can write to
/// (not everyone, and not another user's, and no link of another user's
/// on the way) is a warning on stderr, once per process, with the
/// `chmod g-w` to run, not a refusal. So is one above an accepted data
/// directory when a folder is created in it ([`create_private`]). A new
/// data directory, and A's results folder, are still refused.
///
/// On Windows, which has no mode bits, the folder gets an owner-only access
/// list instead (#668, audit CN-15; [`batonly_winpipe::acl`]): this user
/// owns it, and only this user and SYSTEM may open it, with nothing
/// inherited from its parent. A missing folder is created so; an existing
/// one this user owns (or the Administrators group, when this user is a
/// member: what an elevated run gives)
/// is made so (its files and folders keep the access lists they have). A
/// link or junction is refused, and so are another account's folder and a
/// drive without access lists (FAT, exFAT).
/// Ancestors are not checked on Windows.
///
/// # Errors
///
/// It cannot be created or made private, or it belongs to another user.
pub fn private_dir(p: &Path) -> Result<(), DataDirError> {
    #[cfg(unix)]
    let owner = rustix::process::geteuid().as_raw();
    #[cfg(not(unix))]
    let owner = 0;
    private_dir_of(p, owner)
}

/// [`private_dir`] for the user `owner` (a Unix user ID; unused elsewhere):
/// who must own the folder, and as whom its mode is changed.
fn private_dir_of(p: &Path, owner: u32) -> Result<(), DataDirError> {
    #[cfg(unix)]
    {
        private_dir_with(&Judge::system_as(owner), p)?
            .iter()
            .for_each(|w| warn_once(w));
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = owner;
        create_private(p, Purpose::DataDir)?;
        let p = &own_path(p).map_err(|e| err(p, e))?;
        // Owner-only: this user owns it (or Administrators, the user being
        // a member), and only this user and SYSTEM may
        // open it (#668, audit CN-15); an existing folder is made so.
        batonly_winpipe::acl::ensure_owner_only_dir(p).map_err(|e| match e.kind() {
            _ if batonly_winpipe::acl::is_owned_by_other(&e) => err(
                p,
                "belongs to another account; keep the data somewhere of your own",
            ),
            io::ErrorKind::InvalidInput => err(p, "not a directory (or a link or junction)"),
            io::ErrorKind::PermissionDenied => err(
                p,
                "can't be created or opened to make it private (your account may not be allowed to create it in its parent folder, or its access list leaves your account out); give your account full control of it, or keep the data somewhere else",
            ),
            _ => err(p, e),
        })?;
        Ok(())
    }
}

/// [`private_dir`] as `judge.me`, judged by `judge`: the warnings, not yet
/// said.
#[cfg(unix)]
fn private_dir_with(judge: &Judge, p: &Path) -> Result<Vec<String>, DataDirError> {
    use std::os::unix::fs::MetadataExt as _;
    let existed = own_path(p).is_ok_and(|q| fs::symlink_metadata(q).is_ok());
    let mut warnings = create_private_with(judge, p, Purpose::DataDir)?;
    let p = &own_path(p).map_err(|e| err(p, e))?;
    let m = fs::symlink_metadata(p).map_err(|e| err(p, e))?;
    if !m.file_type().is_dir() {
        return Err(err(p, "not a directory (or a symlink)"));
    }
    // Before the mode is touched: a folder someone else made is not
    // adopted, whatever its mode says.
    if m.uid() != judge.me {
        return Err(refused(
            p,
            format_args!("belongs to another user; {}", Purpose::DataDir.elsewhere()),
        ));
    }
    // An existing one, ours and owner-only already: lenient above it. One
    // in a folder accepted so: lenient above that folder.
    // Owner-only by its permission bits: setgid, setuid and sticky don't
    // count. Linux passes setgid on to folders made in a setgid folder (a
    // Kubernetes `fsGroup` volume: `2700`), setuid on a folder is ignored
    // by Linux and macOS, and sticky on a folder only its owner can write
    // changes nothing.
    let anchor = if existed && m.mode() & 0o777 == 0o700 {
        Some(p.canonicalize().map_err(|e| err(p, e))?)
    } else {
        accepted_around(p)
    };
    for w in judge.check_chain_below(p, false, Purpose::DataDir, anchor.as_deref())? {
        if !warnings.contains(&w) {
            warnings.push(w);
        }
    }
    if !tighten_as(p, judge.me, 0o700)? {
        return Err(err(
            p,
            "is accessible to other users: its disk keeps no owner-only permissions",
        ));
    }
    if let Some(a) = anchor.filter(|_| !warnings.is_empty()) {
        let mut accepted = ACCEPTED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !accepted.contains(&a) {
            accepted.push(a);
        }
    }
    Ok(warnings)
}

/// This user's home folder: `$HOME`, else `%USERPROFILE%`, else the one the
/// operating system has on record for the account, so a process started
/// with an empty environment (a service, `env -i`) still finds its own.
/// `None` when none of them names a folder.
#[must_use]
pub fn home_dir() -> Option<PathBuf> {
    home_from(|k| std::env::var_os(k), std::env::home_dir)
}

fn home_from(
    var: impl Fn(&str) -> Option<std::ffi::OsString>,
    account: impl FnOnce() -> Option<PathBuf>,
) -> Option<PathBuf> {
    ["HOME", "USERPROFILE"]
        .into_iter()
        .filter_map(var)
        .find(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| account().filter(|p| p.is_absolute()))
}

/// Create the file `p` owner-only (`0600`) if it does not exist, make an
/// existing one owner-only (after checking it is this user's), and check
/// it is a regular file, not a symlink. SQLite creates a database's `-wal`
/// and `-shm` files with the database file's mode, so pre-creating a
/// database this way covers them too.
///
/// # Errors
///
/// It cannot be created or made private.
pub fn private_file(p: &Path) -> Result<(), DataDirError> {
    if fs::symlink_metadata(p).is_err() {
        let mut o = fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        match o.open(p) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(err(p, e)),
        }
    }
    let m = fs::symlink_metadata(p).map_err(|e| err(p, e))?;
    if !m.file_type().is_file() {
        return Err(err(p, "not a regular file (or a symlink)"));
    }
    if !tighten(p, 0o600)? {
        return Err(err(p, "is accessible to other users"));
    }
    Ok(())
}

/// Take the exclusive lock on file `p` (created owner-only, in an
/// owner-only folder). `None` when another process (or handle) holds it.
///
/// # Errors
///
/// The file cannot be created or opened.
pub fn lock_file(p: &Path) -> Result<Option<LockGuard>, DataDirError> {
    if let Some(dir) = p.parent() {
        private_dir(dir)?;
    }
    private_file(p)?;
    lock_open(p)
}

/// [`lock_file`] on a file that is already there and private.
fn lock_open(p: &Path) -> Result<Option<LockGuard>, DataDirError> {
    let f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(p)
        .map_err(|e| err(p, e))?;
    // A probe ([`is_locked`]) holds the lock for an instant; retry so it is
    // never mistaken for a running holder.
    for i in 0..PROBE_TRIES {
        if f.try_lock().is_ok() {
            return Ok(Some(LockGuard { _file: f }));
        }
        if i + 1 < PROBE_TRIES {
            std::thread::sleep(PROBE_GAP);
        }
    }
    Ok(None)
}

/// Tries before a lock counts as held (another process's probe takes it for
/// an instant).
const PROBE_TRIES: u32 = 5;
const PROBE_GAP: std::time::Duration = std::time::Duration::from_millis(20);

/// Whether someone holds the lock on file `p`. The probe takes the lock
/// for an instant: a failed try is retried, so two probes at once (or a
/// probe racing [`lock_file`], which retries too) are not mistaken for a
/// holder.
#[must_use]
pub fn is_locked(p: &Path) -> bool {
    let Ok(f) = fs::OpenOptions::new().read(true).write(true).open(p) else {
        return false;
    };
    for i in 0..PROBE_TRIES {
        if f.try_lock().is_ok() {
            let _ = f.unlock();
            return false;
        }
        if i + 1 < PROBE_TRIES {
            std::thread::sleep(PROBE_GAP);
        }
    }
    true
}

static PREFERENCE: std::sync::Mutex<KeyStorePreference> =
    std::sync::Mutex::new(KeyStorePreference::Files);

/// Whether this process moves data directories' secrets into the OS key
/// store (#285, `docs/dev/key-storage.md`). Only programs acting as A set
/// it (the desktop app, `batonly task`); libraries and tests never do, so
/// their data directories stay files. Every process follows a directory
/// that was moved already.
pub fn set_key_store_preference(p: KeyStorePreference) {
    *PREFERENCE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = p;
}

/// This process's [`set_key_store_preference`], unless
/// `BATONLY_KEY_STORE` is `file`, `auto` or `os`. A data directory already
/// moved stays in the OS key store whatever this says.
#[must_use]
pub fn key_store_preference() -> KeyStorePreference {
    match std::env::var("BATONLY_KEY_STORE").as_deref() {
        Ok("file" | "files") => KeyStorePreference::Files,
        Ok("auto") => KeyStorePreference::Auto,
        Ok("os") => KeyStorePreference::Os,
        _ => *PREFERENCE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    }
}

/// The folder name of the connector's default data directory, beside the
/// app's `batonly` ([`DataDir::default_provider_root`]).
pub const PROVIDER_DIR_NAME: &str = "batonly-provider";

/// `<root>/connector/connector.toml` (the same path as
/// `batonly_connector::daemon::config_path`, which this crate can't depend
/// on).
#[must_use]
pub fn connector_config_path(root: &Path) -> PathBuf {
    root.join("connector").join("connector.toml")
}

/// `<root>/connector/tasks.sqlite`: the connector's task store. It is there
/// for a connector run with `--config FILE` kept elsewhere, whose identity,
/// peers and tasks are still in `root`.
#[must_use]
pub fn connector_tasks_path(root: &Path) -> PathBuf {
    root.join("connector").join("tasks.sqlite")
}

/// `<home>/.config/batonly-provider`: the connector's default root on a
/// fresh install (not made absolute).
#[must_use]
pub fn provider_dir_under(home: &Path) -> PathBuf {
    home.join(".config").join(PROVIDER_DIR_NAME)
}

/// Whether `root` holds connector state: its config
/// ([`connector_config_path`]) or its task store ([`connector_tasks_path`]).
/// Identity and peers alone don't count: they are A's too. A path that
/// can't be looked at (a folder on the way this user can't search) is an
/// error, never "no state".
///
/// # Errors
///
/// Either path can't be looked at for a reason other than not existing.
pub fn has_connector_state(root: &Path) -> Result<bool, DataDirError> {
    for p in [connector_config_path(root), connector_tasks_path(root)] {
        match fs::symlink_metadata(&p) {
            Ok(_) => return Ok(true),
            // Not there, or `connector` (or a folder above) is a file.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(e) => {
                return Err(DataDirError(format!(
                    "{}: can't tell whether a connector was set up here ({e}); make it readable, or pass --data-dir",
                    p.display()
                )));
            }
        }
    }
    Ok(false)
}

/// Why [`DataDir::default_provider_root`] chose its root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderRootSource {
    /// `$BATONLY_DATA_DIR` was set: the app and the connector both use it.
    Override,
    /// `batonly-provider`: it holds connector state, or neither folder
    /// does (a fresh install).
    Provider,
    /// The old shared root (`~/.config/batonly`): it holds connector state
    /// ([`has_connector_state`]) and `batonly-provider` doesn't, so a
    /// connector set up before #396 keeps it, even if an empty
    /// `batonly-provider` appears later.
    Legacy,
}

/// The connector's data directory, from [`DataDir::default_provider_root`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderRoot {
    /// Absolute.
    pub root: PathBuf,
    /// Why this one.
    pub source: ProviderRootSource,
}

impl ProviderRoot {
    /// The one line to show when the old root is kept, else `None`.
    #[must_use]
    pub fn notice(&self) -> Option<String> {
        (self.source == ProviderRootSource::Legacy).then(|| {
            format!(
                "batonly: the connector keeps its data directory {}, set up before connectors got their own folder ({}). Nothing was moved. The desktop app uses the same folder, so it can't run while this connector does; start the app with BATONLY_DATA_DIR set to a folder of its own.",
                self.root.display(),
                self.root.with_file_name(PROVIDER_DIR_NAME).display()
            )
        })
    }
}

/// [`DataDir::default_provider_root`] with its inputs given:
/// `data_dir_env` (`$BATONLY_DATA_DIR`), `home` (the default roots are
/// under `<home>/.config`) and `has_state` (whether a root holds connector
/// state, [`has_connector_state`]). Only existing connector state counts,
/// never an existing folder, so the choice doesn't change when a folder
/// appears on its own. An old root with only identity and peers (a B that
/// paired but never set a connector up) is not a connector's: the new root
/// is used, and that B pairs again there.
///
/// # Errors
///
/// Both roots hold connector state, `has_state` fails for either, or the
/// root can't be made absolute.
pub fn resolve_provider_root(
    data_dir_env: Option<std::ffi::OsString>,
    home: &Path,
    has_state: impl Fn(&Path) -> Result<bool, DataDirError>,
) -> Result<ProviderRoot, DataDirError> {
    let absolute = |p: PathBuf| std::path::absolute(&p).map_err(|e| err(&p, e));
    if let Some(dir) = data_dir_env {
        return Ok(ProviderRoot {
            root: absolute(PathBuf::from(dir))?,
            source: ProviderRootSource::Override,
        });
    }
    let legacy = home.join(".config").join("batonly");
    let provider = provider_dir_under(home);
    let (root, source) = match (has_state(&legacy)?, has_state(&provider)?) {
        (true, true) => {
            return Err(DataDirError(format!(
                "both {} and {} hold a connector (connector.toml or tasks.sqlite in their connector folder); Batonly won't pick one. Keep the one you use and move the other's connector folder away, or pass --data-dir.",
                legacy.display(),
                provider.display()
            )));
        }
        (true, false) => (legacy, ProviderRootSource::Legacy),
        (false, _) => (provider, ProviderRootSource::Provider),
    };
    Ok(ProviderRoot {
        root: absolute(root)?,
        source,
    })
}

/// One device's data directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataDir {
    root: PathBuf,
}

impl DataDir {
    /// The directory at `root` (not created until something is written).
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// `$BATONLY_DATA_DIR`, else `~/.config/batonly` under [`home_dir`].
    /// Only when no home is known at all is it under the system's
    /// temporary folder, where [`private_dir`] still refuses a folder
    /// another user made.
    #[must_use]
    pub fn default_root() -> PathBuf {
        if let Some(dir) = std::env::var_os("BATONLY_DATA_DIR") {
            return PathBuf::from(dir);
        }
        home_dir()
            .unwrap_or_else(std::env::temp_dir)
            .join(".config")
            .join("batonly")
    }

    /// The connector's (provider's, B's) data directory when none is
    /// given (#395, #396): `$BATONLY_DATA_DIR`, else `batonly-provider`
    /// beside [`Self::default_root`] (`~/.config/batonly-provider`), so the
    /// desktop app (A, on [`Self::default_root`]) and a connector on the
    /// same computer don't share one. A connector set up before that keeps
    /// its old root (see [`ProviderRootSource::Legacy`]); nothing is moved.
    /// The path is absolute, for a service unit or plist to keep.
    ///
    /// # Errors
    ///
    /// Both the old root and `batonly-provider` hold connector state
    /// (Batonly won't pick one), either can't be looked at, or the path
    /// can't be made absolute.
    pub fn default_provider_root() -> Result<ProviderRoot, DataDirError> {
        resolve_provider_root(
            std::env::var_os("BATONLY_DATA_DIR"),
            &home_dir().unwrap_or_else(std::env::temp_dir),
            has_connector_state,
        )
    }

    /// The root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The key store, `<root>/keys`: in the OS key store once this
    /// directory's secrets were moved there, else `0600` files. Moves them
    /// when this process prefers it ([`key_store_preference`]); a reason
    /// they stay in files is printed once per directory.
    ///
    /// # Errors
    ///
    /// The folder cannot be created or has unsafe permissions, or the
    /// secrets are in an OS key store that can't be reached.
    pub fn key_store(&self) -> Result<DeviceKeyStore, DataDirError> {
        self.ensure_root()?;
        let p = self.root.join("keys");
        let store = DeviceKeyStore::open(
            &p,
            KEY_STORE_SERVICE,
            std::sync::Arc::new(batonly_core::crypto::native_backend),
            key_store_preference(),
        )
        .map_err(|e| err(&p, format!("key store: {e}")))?;
        if let Some(notice) = store.notice() {
            static TOLD: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());
            let mut told = TOLD
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !told.contains(&p) {
                told.push(p.clone());
                batonly_core::elog!("warning: {notice}");
            }
        }
        Ok(store)
    }

    /// Load the device identity, creating it on first use, and rotate the
    /// encryption key if due ([`Maintenance::rotated`] then holds the new
    /// statement to send to every peer).
    ///
    /// # Errors
    ///
    /// Key store failures or a corrupt identity.
    pub fn identity(&self, now: Timestamp) -> Result<(DeviceIdentity, Maintenance), DataDirError> {
        let store = self.key_store()?;
        DeviceIdentity::load_or_create(&store, now)
            .map_err(|e| DataDirError(format!("device identity: {e}")))
    }

    /// Create the root owner-only (or make it so). On Windows, a root
    /// outside the user profile ([`exposed_outside_profile`]) is a warning
    /// on stderr, once per process.
    ///
    /// # Errors
    ///
    /// As [`private_dir`].
    pub fn ensure_root(&self) -> Result<(), DataDirError> {
        private_dir(&self.root)?;
        // The folder itself is owner-only now (#668), but files that were
        // in a data directory outside the user profile before keep the
        // access they had, which may let other users of the computer in.
        if exposed_outside_profile(&self.root) {
            warn_once(&format!(
                "the data directory {} is outside your user profile; Batonly limits the folder to your account, but files already in it may still be open to other users of this computer (keys, tasks, the command queue); move it under your profile",
                batonly_core::log::untrusted(&self.root.display().to_string())
            ));
        }
        Ok(())
    }

    fn pairing_lock_path(&self) -> PathBuf {
        self.root.join("pairing.lock")
    }

    /// `<root>/connector/daemon.lock`: held while B's connector runs.
    #[must_use]
    pub fn daemon_lock_path(&self) -> PathBuf {
        self.root.join("connector").join("daemon.lock")
    }

    /// `<root>/requester.lock`: held while A's side (`batonly task`) runs.
    #[must_use]
    pub fn requester_lock_path(&self) -> PathBuf {
        self.root.join("requester.lock")
    }

    /// Whether the connector daemon runs on this directory.
    #[must_use]
    pub fn daemon_running(&self) -> bool {
        is_locked(&self.daemon_lock_path())
    }

    /// Whether A's side runs on this directory.
    #[must_use]
    pub fn requester_running(&self) -> bool {
        is_locked(&self.requester_lock_path())
    }

    /// Mark a pairing session as running on this device until the guard is
    /// dropped. The relay keeps one connection per device and closes the
    /// older one (4009), so the device's long-running connection (the
    /// connector daemon) stays off the relay while this is held
    /// ([`Self::pairing_in_progress`]).
    ///
    /// # Errors
    ///
    /// Another pairing session holds it, or the file cannot be created.
    pub fn pairing_guard(&self) -> Result<PairingGuard, DataDirError> {
        self.ensure_root()?;
        lock_file(&self.pairing_lock_path())?
            .ok_or_else(|| DataDirError("another pairing session is running on this device".into()))
    }

    /// Whether a [`Self::pairing_guard`] is held (by any process).
    #[must_use]
    pub fn pairing_in_progress(&self) -> bool {
        is_locked(&self.pairing_lock_path())
    }

    fn peers_path(&self) -> PathBuf {
        self.root.join("peers")
    }

    /// The `peers` folder, created owner-only (`0700`) like the key store's,
    /// on Unix; on Windows it gets the owner-only access list instead
    /// (#668; see [`private_dir`]), and ancestors are not checked. The folder
    /// is tightened when this runs, not on reads.
    ///
    /// # Errors
    ///
    /// The folder cannot be created.
    pub fn peers_dir(&self) -> Result<PathBuf, DataDirError> {
        self.ensure_root()?;
        let peers = self.peers_path();
        private_dir(&peers)?;
        Ok(peers)
    }

    /// Every readable peer file, oldest pair first, plus a warning for each
    /// file that could not be read.
    ///
    /// Each file is read once, with no wait on Windows for one another
    /// handle refuses ([`fsretry`]): this runs every couple of seconds (the
    /// connector's reload) and a file skipped now is read on the next pass.
    /// Such a file gets a warning that says so; one being removed, or
    /// removed since it was listed, is not a peer. A `peers` folder that
    /// does not exist holds no peers; one that can't be listed, or an
    /// entry that can't be read, gets a warning (pins it may hold are not
    /// "not paired").
    #[must_use]
    pub fn load_peers(&self) -> (Vec<StoredPeer>, Vec<String>) {
        let mut out = Vec::new();
        let mut warnings = Vec::new();
        let dir = self.peers_path();
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return (out, warnings),
            Err(e) => {
                warnings.push(err(&dir, format_args!("can't list the paired devices: {e}")).0);
                return (out, warnings);
            }
        };
        for e in entries {
            let e = match e {
                Ok(e) => e,
                Err(e) => {
                    warnings.push(err(&dir, format_args!("can't list a paired device: {e}")).0);
                    continue;
                }
            };
            let path = e.path();
            if path.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            match read_peer(&path, Tries::Once) {
                // Removed since it was listed (an unpairing): not a peer.
                Ok(None) => {}
                Ok(Some(p)) => {
                    // The file name must be the peer it pins.
                    let expected = format!("{}.json", p.record.device_id);
                    if path.file_name().and_then(|n| n.to_str()) == Some(expected.as_str()) {
                        out.push(p);
                    } else {
                        warnings.push(format!("{}: names another device; ignored", path.display()));
                    }
                }
                Err(e) => warnings.push(e.0),
            }
        }
        out.sort_by_key(|p| p.record.paired_at);
        (out, warnings)
    }

    /// One peer's file, if it exists.
    ///
    /// # Errors
    ///
    /// The file exists but cannot be read.
    pub fn load_peer(&self, id: &DeviceId) -> Result<Option<StoredPeer>, DataDirError> {
        // No `exists()` first: a file removed between that check and the
        // read (an unpairing) must read as gone, not as an error.
        read_peer(&self.peers_path().join(format!("{id}.json")), Tries::Retry)
    }

    /// Find a peer by device ID, by a prefix of it (at least 4 characters),
    /// or by its exact display name.
    ///
    /// # Errors
    ///
    /// No peer or more than one matches. When none does, the error names
    /// the peer files that could not be read ([`Self::load_peers`]): the
    /// device may be one of them, so "no match" is not "not paired".
    pub fn find_peer(&self, query: &str) -> Result<StoredPeer, DataDirError> {
        let (peers, warnings) = self.load_peers();
        let q = query.trim();
        if let Some(p) = peers.iter().find(|p| p.record.device_id.as_str() == q) {
            return Ok(p.clone());
        }
        let matches: Vec<&StoredPeer> = peers
            .iter()
            .filter(|p| {
                (q.len() >= 4 && p.record.device_id.as_str().starts_with(q))
                    || p.record.name.as_deref() == Some(q)
            })
            .collect();
        match matches.as_slice() {
            [one] => Ok((*one).clone()),
            [] if warnings.is_empty() => Err(DataDirError(format!(
                "no paired device matches {q:?}; see `batonly pair list`"
            ))),
            [] => Err(DataDirError(format!(
                "no paired device matches {q:?} among the peer files that could be read; \
                 these could not, and it may be one of them: {}",
                warnings.join("; ")
            ))),
            _ => Err(DataDirError(format!(
                "{q:?} matches more than one paired device; use more of its device ID"
            ))),
        }
    }

    /// Write `peers/<id>.json` atomically: a new `0600` temporary file
    /// with a random name (`.<id>.json.<random>.tmp`, so two saves at once
    /// never write the same one, and [`Self::load_peers`] skips it),
    /// fsynced, renamed over the old one, then the folder fsynced.
    ///
    /// # Errors
    ///
    /// Any I/O failure; the old file is then unchanged and the temporary
    /// one removed.
    pub fn save_peer(&self, stored: &StoredPeer) -> Result<PathBuf, DataDirError> {
        let peers = self.peers_dir()?;
        let id = &stored.record.device_id;
        let text = serde_json::to_string_pretty(stored).map_err(|e| err(&peers, e))? + "\n";
        let path = peers.join(format!("{id}.json"));
        #[cfg(feature = "test-hooks")]
        if test_hooks::save_blocked(&path) {
            return Err(err(&path, "save blocked by a test"));
        }
        let tmp = peers.join(format!(".{id}.json.{}.tmp", random_suffix(&peers)?));
        let written = (|| {
            let mut o = fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
            let mut f = o.open(&tmp).map_err(|e| err(&tmp, e))?;
            f.write_all(text.as_bytes()).map_err(|e| err(&tmp, e))?;
            f.sync_all().map_err(|e| err(&tmp, e))?;
            drop(f);
            fsretry::rename(&tmp, &path).map_err(|e| err(&path, e))
        })();
        if written.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        written?;
        #[cfg(feature = "test-hooks")]
        if test_hooks::fails_after_rename(&path) {
            return Err(err(&path, "folder sync failed (a test)"));
        }
        #[cfg(unix)]
        fs::File::open(&peers)
            .and_then(|d| d.sync_all())
            .map_err(|e| err(&peers, e))?;
        Ok(path)
    }

    /// [`Self::save_peer`] for a pair that is new (nothing is pinned for the
    /// peer, as a pairing session checks first): if the save reports a
    /// failure, the file it may already have written (the failure can come
    /// after the rename, from the folder's fsync) is removed again, best
    /// effort, so a pair whose save failed leaves no record that would later
    /// refuse pairing again (#333). A record that stood before the save is
    /// never removed.
    ///
    /// # Errors
    ///
    /// As [`Self::save_peer`].
    pub fn save_new_peer(&self, stored: &StoredPeer) -> Result<PathBuf, DataDirError> {
        // Only a file the save made: one that stood before is not touched.
        let existed = !matches!(self.load_peer(&stored.record.device_id), Ok(None));
        self.save_peer(stored).inspect_err(|_| {
            if !existed && let Err(e) = self.remove_peer(&stored.record.device_id) {
                tracing::warn!("could not remove the record of a pair that was not saved: {e}");
            }
        })
    }

    /// Apply a re-verification's change to a peer's record (pairing.md §
    /// Re-verifying an existing pair: only this device's own user, or a
    /// failed or incomplete check on this device, changes it). Returns the
    /// record as saved, or `None` when the peer is not pinned.
    ///
    /// # Errors
    ///
    /// The file cannot be read or written.
    pub fn apply_reverify(
        &self,
        peer: &DeviceId,
        change: &RecordChange,
    ) -> Result<Option<PeerRecord>, DataDirError> {
        let Some(mut stored) = self.load_peer(peer)? else {
            return Ok(None);
        };
        if change.apply(&mut stored.record) {
            self.save_peer(&stored)?;
        }
        Ok(Some(stored.record))
    }

    fn used_links_path(&self) -> PathBuf {
        self.root.join("used-links.json")
    }

    /// Record that this device answers the pairing link with relay token
    /// `token` (base64url), which expires at `expires_at`; refuse a link it
    /// answered before. A joiner commits once per link: answering one
    /// again (a restart, a second click) would be a second commitment
    /// (pairing.md § Aborts and timeouts). Entries go once their link has
    /// expired.
    ///
    /// A damaged list is set aside ([`Self::damaged_files`]) and started
    /// again: a link answered twice is still caught by the inviter, which
    /// ends the session on a second, different commitment.
    ///
    /// # Errors
    ///
    /// The link was used here already ("this pairing link was already
    /// used on this device; ask for a new one"), or the list cannot be
    /// read (then no link is answered: the check fails closed) or written.
    pub fn use_link(
        &self,
        token: &str,
        expires_at: Timestamp,
        now: Timestamp,
    ) -> Result<(), DataDirError> {
        self.ensure_root()?;
        let path = self.used_links_path();
        let mut used: std::collections::BTreeMap<String, i64> = match read_text(&path) {
            Ok(t) => {
                if let Ok(m) = serde_json::from_str(&t) {
                    m
                } else {
                    set_aside(&path, now)?;
                    std::collections::BTreeMap::new()
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => std::collections::BTreeMap::new(),
            Err(e) => return Err(err(&path, e)),
        };
        used.retain(|_, until| *until > now.unix_millis());
        if used.contains_key(token) {
            return Err(DataDirError(
                "this pairing link was already used on this device; ask for a new one".into(),
            ));
        }
        used.insert(token.to_owned(), expires_at.unix_millis());
        let text = serde_json::to_string(&used).map_err(|e| err(&path, e))?;
        write_private(&self.root.join(".used-links.json.tmp"), &path, &text)
    }

    fn reverify_path(&self) -> PathBuf {
        self.root.join("reverify.json")
    }

    fn update_seen_path(&self) -> PathBuf {
        self.root.join("update-seen.json")
    }

    fn update_seen_lock_path(&self) -> PathBuf {
        self.root.join("update-seen.lock")
    }

    /// The newest release signing time `batonly update` has verified on
    /// each update channel, unix seconds by channel name (SC-07). A missing
    /// file (or data directory) records none, and nothing is created or
    /// changed here. A damaged one is set aside ([`Self::damaged_files`])
    /// and records none; the second value is then `true`, for a warning.
    ///
    /// Damaged means: not a JSON object, larger than
    /// [`UPDATE_SEEN_MAX_BYTES`], a channel's time that isn't a whole
    /// number, a key other than `stable`, `beta` and `retired_keys`, or a
    /// malformed retired list ([`UpdateSeen`]). A time later than `now`
    /// plus [`UPDATE_SEEN_MAX_AHEAD`] is an error, never lowered: the check
    /// fails closed. (A time is only
    /// recorded when it is at most that far past the clock then, so the
    /// likely cause is a clock that is now behind; the person checks it,
    /// and deletes the file only if the clock is right.)
    ///
    /// On Unix the data directory and the file must belong to this user and
    /// be writable by no one else, and must not be symlinks, as
    /// [`Self::record_update_seen`] requires before it writes; the file is
    /// opened without following a symlink and without waiting (a FIFO put
    /// there can't hang the command), and checked on the open handle. On
    /// Windows neither the owner check nor the no-follow open exists. This read doesn't lock: a command that may find the
    /// file damaged takes [`Self::load_update_seen_locked`], so it can't set
    /// aside a file another check has just written.
    ///
    /// # Errors
    ///
    /// The file or the directory belongs to someone else or isn't a plain
    /// file or directory, the file exists but cannot be read, or holds a
    /// time past the clock's bound (the caller then stops: the check
    /// fails closed), or a damaged one cannot be set aside.
    pub fn load_update_seen(
        &self,
        now: Timestamp,
    ) -> Result<(std::collections::BTreeMap<String, u64>, bool), DataDirError> {
        self.load_update_record(now)
            .map(|(seen, damaged)| (seen.times, damaged))
    }

    /// The whole of `update-seen.json`: the signing times
    /// ([`Self::load_update_seen`], whose rules apply) and the release key
    /// IDs seen retired (the key floor, #263; [`UpdateSeen`]). A malformed
    /// list is damage like any other: the file is set aside and the floor
    /// is lost with the times (docs/dev/releases.md, "Trust rules in the
    /// clients").
    ///
    /// # Errors
    ///
    /// As [`Self::load_update_seen`].
    pub fn load_update_record(&self, now: Timestamp) -> Result<(UpdateSeen, bool), DataDirError> {
        let path = self.update_seen_path();
        check_owned(&self.root, true)?;
        let read = open_update_seen(&path).and_then(|f| {
            let mut text = String::new();
            f.take(UPDATE_SEEN_MAX_BYTES + 1)
                .read_to_string(&mut text)?;
            Ok(text)
        });
        match read {
            Ok(text) => match parse_update_seen(&text, now) {
                Ok(seen) => Ok((seen, false)),
                Err(Unparsed::Ahead) => Err(err(
                    &path,
                    "the record is ahead of this computer's clock: check that the computer's clock is correct first, and only if it is, delete update-seen.json to reset the record",
                )),
                Err(Unparsed::Damaged) => {
                    set_aside(&path, now)?;
                    Ok((UpdateSeen::default(), true))
                }
            },
            // Not valid UTF-8: damaged like any other text that doesn't parse.
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                set_aside(&path, now)?;
                Ok((UpdateSeen::default(), true))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((UpdateSeen::default(), false)),
            Err(e) => Err(err(&path, e)),
        }
    }

    /// [`Self::load_update_seen`] under the record's lock (waited for), so a
    /// damaged file is set aside only if no other check is writing it. A
    /// data directory that isn't there is not created: nothing is read.
    ///
    /// # Errors
    ///
    /// As [`Self::load_update_seen`], or the lock stays held.
    pub fn load_update_seen_locked(
        &self,
        now: Timestamp,
    ) -> Result<(std::collections::BTreeMap<String, u64>, bool), DataDirError> {
        self.load_update_record_locked(now)
            .map(|(seen, damaged)| (seen.times, damaged))
    }

    /// [`Self::load_update_record`] under the record's lock, as
    /// [`Self::load_update_seen_locked`].
    ///
    /// # Errors
    ///
    /// As [`Self::load_update_record`], or the lock stays held.
    pub fn load_update_record_locked(
        &self,
        now: Timestamp,
    ) -> Result<(UpdateSeen, bool), DataDirError> {
        let _lock = self.lock_update_seen(false)?;
        self.load_update_record(now)
    }

    /// The record's lock, waited for a few seconds; `None` (no lock taken)
    /// when `create` is false and the data directory isn't there.
    fn lock_update_seen(&self, create: bool) -> Result<Option<LockGuard>, DataDirError> {
        if create {
            self.ensure_root()?;
        } else if fs::symlink_metadata(&self.root).is_err() {
            return Ok(None);
        }
        let lock_path = self.update_seen_lock_path();
        let mut held = None;
        for i in 0..UPDATE_SEEN_LOCK_TRIES {
            held = if create {
                lock_file(&lock_path)?
            } else {
                check_owned(&self.root, true)?;
                private_file(&lock_path)?;
                lock_open(&lock_path)?
            };
            if held.is_some() {
                break;
            }
            if i + 1 < UPDATE_SEEN_LOCK_TRIES {
                std::thread::sleep(UPDATE_SEEN_LOCK_GAP);
            }
        }
        held.map(Some)
            .ok_or_else(|| err(&lock_path, "another update check holds the record"))
    }

    /// Record `signed_at` (unix seconds) as the newest release signing time
    /// verified on `channel` (`stable` or `beta`), unless a later one is
    /// recorded already: the recorded time never goes back. Under a lock
    /// (`update-seen.lock`, waited for a few seconds, so two checks at once
    /// don't lose each other's time), the file is read again, then written
    /// atomically (`0600`) through a temporary file with a random name,
    /// creating the data directory (`0700`) if needed.
    ///
    /// # Errors
    ///
    /// Any I/O failure, an unknown channel, a time more than
    /// [`UPDATE_SEEN_MAX_AHEAD`] past `now`, or the lock staying held; the
    /// old file is then unchanged.
    pub fn record_update_seen(
        &self,
        channel: &str,
        signed_at: u64,
        now: Timestamp,
    ) -> Result<(), DataDirError> {
        self.record_update_seen_in(channel, signed_at, now, true)
            .map(|_| ())
    }

    /// [`Self::record_update_seen`] for a command that only looks
    /// (`batonly update --check`): it neither creates the data directory
    /// nor changes its mode. Returns `false`, writing nothing, when the
    /// directory isn't there.
    ///
    /// # Errors
    ///
    /// As [`Self::record_update_seen`].
    pub fn record_update_seen_if_present(
        &self,
        channel: &str,
        signed_at: u64,
        now: Timestamp,
    ) -> Result<bool, DataDirError> {
        self.record_update_seen_in(channel, signed_at, now, false)
    }

    fn record_update_seen_in(
        &self,
        channel: &str,
        signed_at: u64,
        now: Timestamp,
        create: bool,
    ) -> Result<bool, DataDirError> {
        let path = self.update_seen_path();
        if !UPDATE_SEEN_CHANNELS.contains(&channel) {
            return Err(err(&path, format!("{channel:?} isn't an update channel")));
        }
        if signed_at > update_seen_bound(now) {
            return Err(err(&path, "the signing time is too far past the clock"));
        }
        self.change_update_record(now, create, |seen| {
            if seen.times.get(channel).is_some_and(|&t| t >= signed_at) {
                return false;
            }
            seen.times.insert(channel.to_owned(), signed_at);
            true
        })
    }

    /// Record `key_id` (a release key ID as minisign prints it, 16
    /// uppercase hex digits) as retired on this computer (the key floor,
    /// #263): `batonly update` refuses a release signed by it from now on.
    /// The list only grows (an ID already there is kept where it is); past
    /// [`RETIRED_KEYS_MAX`] the oldest is dropped. Written like
    /// [`Self::record_update_seen`], keeping the signing times.
    ///
    /// # Errors
    ///
    /// As [`Self::record_update_seen`], or `key_id` isn't a key ID.
    pub fn record_retired_key(&self, key_id: &str, now: Timestamp) -> Result<(), DataDirError> {
        self.record_retired_key_in(key_id, now, true).map(|_| ())
    }

    /// [`Self::record_retired_key`] for a command that only looks
    /// (`batonly update --check`), as [`Self::record_update_seen_if_present`]:
    /// `false`, writing nothing, when the data directory isn't there.
    ///
    /// # Errors
    ///
    /// As [`Self::record_retired_key`].
    pub fn record_retired_key_if_present(
        &self,
        key_id: &str,
        now: Timestamp,
    ) -> Result<bool, DataDirError> {
        self.record_retired_key_in(key_id, now, false)
    }

    fn record_retired_key_in(
        &self,
        key_id: &str,
        now: Timestamp,
        create: bool,
    ) -> Result<bool, DataDirError> {
        if !is_key_id(key_id) {
            return Err(err(
                &self.update_seen_path(),
                format!("{key_id:?} isn't a release key ID"),
            ));
        }
        self.change_update_record(now, create, |seen| {
            if seen.retired_keys.iter().any(|k| k == key_id) {
                return false;
            }
            seen.retired_keys.push(key_id.to_owned());
            if seen.retired_keys.len() > RETIRED_KEYS_MAX {
                seen.retired_keys.remove(0);
            }
            true
        })
    }

    /// Under the record's lock, read `update-seen.json` again, apply
    /// `change` (which says whether it changed anything) and write it back
    /// atomically. `Ok(false)` when `create` is false and the data
    /// directory isn't there.
    fn change_update_record(
        &self,
        now: Timestamp,
        create: bool,
        change: impl FnOnce(&mut UpdateSeen) -> bool,
    ) -> Result<bool, DataDirError> {
        let path = self.update_seen_path();
        let Some(_lock) = self.lock_update_seen(create)? else {
            return Ok(false);
        };
        let (mut seen, _) = self.load_update_record(now)?;
        if !change(&mut seen) {
            return Ok(true);
        }
        let text = update_seen_text(&seen).map_err(|e| err(&path, e))?;
        let tmp = self.root.join(format!(
            ".update-seen.json.{}.tmp",
            random_suffix(&self.root)?
        ));
        let written = write_private(&tmp, &path, &text);
        if written.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        written.map(|()| true)
    }

    /// The re-verification requests this device presented, per peer (for
    /// the limit of 3 a day). A missing file is an empty log. A damaged one
    /// is set aside ([`Self::damaged_files`]) and replaced, on disk, by a
    /// log that counts the limit as reached for every peer for 24 hours
    /// from `now` ([`PresentedLog::after_damage`]): a lost count never lifts
    /// the limit, and the feature comes back on its own.
    ///
    /// # Errors
    ///
    /// The file exists but cannot be read (the caller then presents
    /// nothing), or a damaged one cannot be set aside or replaced.
    pub fn load_presented(&self, now: Timestamp) -> Result<PresentedLog, DataDirError> {
        let path = self.reverify_path();
        match read_text(&path) {
            Ok(text) => {
                if let Ok(log) = serde_json::from_str(&text) {
                    return Ok(log);
                }
                set_aside(&path, now)?;
                let log = PresentedLog::after_damage(now);
                self.save_presented(&log)?;
                Ok(log)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(PresentedLog::default()),
            Err(e) => Err(err(&path, e)),
        }
    }

    /// State files that were damaged and set aside, for a warning ("… was
    /// damaged and was set aside as …; Batonly started it again").
    #[must_use]
    pub fn damaged_files(&self) -> Vec<String> {
        let Ok(entries) = fs::read_dir(&self.root) else {
            return Vec::new();
        };
        let mut out: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(str::to_owned))
            .filter(|n| n.contains(".corrupt-"))
            .collect();
        out.sort();
        out
    }

    /// Write the presented-requests log atomically (`0600`), before the
    /// request it counts is shown.
    ///
    /// # Errors
    ///
    /// Any I/O failure; the old file is then unchanged.
    pub fn save_presented(&self, log: &PresentedLog) -> Result<(), DataDirError> {
        self.ensure_root()?;
        let path = self.reverify_path();
        let tmp = self.root.join(".reverify.json.tmp");
        let text = serde_json::to_string_pretty(log).map_err(|e| err(&path, e))? + "\n";
        write_private(&tmp, &path, &text)
    }

    /// Replace a peer's pinned encryption key with a newer statement it
    /// sent in `identity.update` (pairing.md § Key rotation). The statement
    /// must verify against the pinned device ID and be newer than the one
    /// pinned. The pinned statement itself, received again, is
    /// [`PeerKeyUpdate::AlreadyPinned`]: nothing is written.
    ///
    /// # Errors
    ///
    /// The peer is unknown, the statement does not verify, it is neither
    /// newer nor the pinned one, or the file cannot be written.
    pub fn update_peer_key(
        &self,
        peer: &DeviceId,
        statement: &serde_json::Value,
    ) -> Result<PeerKeyUpdate, DataDirError> {
        use batonly_core::crypto::{EncKeyStatement, StatementUpdate};
        let mut stored = self
            .load_peer(peer)?
            .ok_or_else(|| DataDirError(format!("{peer} is not paired")))?;
        let next = match EncKeyStatement::check_update(statement, peer, &stored.record.enc_key)
            .map_err(|e| DataDirError(format!("identity.update from {peer}: {e}")))?
        {
            StatementUpdate::Newer(next) => next,
            StatementUpdate::AlreadyPinned => return Ok(PeerKeyUpdate::AlreadyPinned),
        };
        stored.record.enc_key = next;
        self.save_peer(&stored)?;
        Ok(PeerKeyUpdate::Pinned(Box::new(stored)))
    }

    /// Delete `peers/<id>.json` (unpairing, or the old key of a device key
    /// rotation), then fsync the folder. Returns whether a file was there.
    ///
    /// # Errors
    ///
    /// The file exists but cannot be removed.
    pub fn remove_peer(&self, id: &DeviceId) -> Result<bool, DataDirError> {
        let peers = self.peers_path();
        let path = peers.join(format!("{id}.json"));
        match fsretry::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(err(&path, e)),
        }
        #[cfg(unix)]
        fs::File::open(&peers)
            .and_then(|d| d.sync_all())
            .map_err(|e| err(&peers, e))?;
        Ok(true)
    }
}

/// The largest `update-seen.json` read (it holds two numbers and at most
/// [`RETIRED_KEYS_MAX`] key IDs, under 1 KiB).
const UPDATE_SEEN_MAX_BYTES: u64 = 4096;
/// The update channels, the keys of `update-seen.json` besides
/// [`RETIRED_KEYS`].
const UPDATE_SEEN_CHANNELS: [&str; 2] = ["stable", "beta"];
/// How far past the clock a recorded signing time is believed, seconds (the
/// updater's `MAX_CLOCK_SKEW`: one day).
const UPDATE_SEEN_MAX_AHEAD: i64 = 86_400;
/// Tries (each already waits a moment) and the pause between them, for the
/// lock on the record.
const UPDATE_SEEN_LOCK_TRIES: u32 = 20;
const UPDATE_SEEN_LOCK_GAP: std::time::Duration = std::time::Duration::from_millis(100);

/// The latest signing time believed at `now`, unix seconds.
fn update_seen_bound(now: Timestamp) -> u64 {
    u64::try_from(now.unix_millis() / 1000 + UPDATE_SEEN_MAX_AHEAD).unwrap_or(0)
}

/// The most retired key IDs `update-seen.json` keeps (the oldest go
/// first). Release keys change rarely, so this is many years of rotations.
const RETIRED_KEYS_MAX: usize = 32;
/// The key of the retired list in `update-seen.json`.
const RETIRED_KEYS: &str = "retired_keys";

/// What `update-seen.json` holds (SC-07, #263).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpdateSeen {
    /// The newest release signing time verified, unix seconds, by update
    /// channel (`stable`, `beta`).
    pub times: std::collections::BTreeMap<String, u64>,
    /// The release key IDs this computer has seen retired (the key floor:
    /// a release signed by the standby key retires the current one), in
    /// the order seen, as minisign prints them (16 uppercase hex digits).
    /// `batonly update` refuses a release signed by any of them.
    pub retired_keys: Vec<String>,
}

/// A release key ID as minisign prints it: 16 uppercase hex digits.
fn is_key_id(s: &str) -> bool {
    s.len() == 16
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

/// Why `update-seen.json`'s text isn't a usable record.
enum Unparsed {
    /// Not what the file holds: set aside.
    Damaged,
    /// A time past the clock's bound: an error, never lowered.
    Ahead,
}

/// `update-seen.json`'s text as a record (see
/// [`DataDir::load_update_record`]): an object whose keys are the channels,
/// each a whole number, and `retired_keys`, a list of distinct key IDs (at
/// most [`RETIRED_KEYS_MAX`]). Anything else is damage.
fn parse_update_seen(text: &str, now: Timestamp) -> Result<UpdateSeen, Unparsed> {
    if u64::try_from(text.len()).map_or(true, |n| n > UPDATE_SEEN_MAX_BYTES) {
        return Err(Unparsed::Damaged);
    }
    let object: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(text).map_err(|_| Unparsed::Damaged)?;
    let mut seen = UpdateSeen::default();
    for (key, value) in object {
        if key == RETIRED_KEYS {
            let list = value.as_array().ok_or(Unparsed::Damaged)?;
            if list.len() > RETIRED_KEYS_MAX {
                return Err(Unparsed::Damaged);
            }
            for id in list {
                let id = id
                    .as_str()
                    .filter(|s| is_key_id(s))
                    .ok_or(Unparsed::Damaged)?;
                if seen.retired_keys.iter().any(|k| k == id) {
                    return Err(Unparsed::Damaged);
                }
                seen.retired_keys.push(id.to_owned());
            }
        } else if UPDATE_SEEN_CHANNELS.contains(&key.as_str()) {
            let time = value.as_u64().ok_or(Unparsed::Damaged)?;
            seen.times.insert(key, time);
        } else {
            return Err(Unparsed::Damaged);
        }
    }
    if seen.times.values().any(|&t| t > update_seen_bound(now)) {
        return Err(Unparsed::Ahead);
    }
    Ok(seen)
}

/// The text `update-seen.json` is written as.
fn update_seen_text(seen: &UpdateSeen) -> serde_json::Result<String> {
    let mut object = serde_json::Map::new();
    for (channel, &time) in &seen.times {
        object.insert(channel.clone(), time.into());
    }
    if !seen.retired_keys.is_empty() {
        object.insert(RETIRED_KEYS.to_owned(), seen.retired_keys.clone().into());
    }
    Ok(serde_json::to_string_pretty(&object)? + "\n")
}

/// Open `update-seen.json` for reading without following a symlink (where
/// the platform has that), and check what was opened, not the name: a plain
/// file, on Unix owned by this user. `NotFound` when it isn't there.
fn open_update_seen(path: &Path) -> io::Result<fs::File> {
    #[cfg(unix)]
    let f = {
        use std::os::unix::fs::OpenOptionsExt as _;
        fs::OpenOptions::new()
            .read(true)
            // NONBLOCK: a FIFO put there meanwhile is opened at once and
            // refused below, not waited on while the lock is held.
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK)
                    .bits()
                    .cast_signed(),
            )
            .open(path)?
    };
    #[cfg(not(unix))]
    let f = fsretry::open_read(path)?;
    let m = f.metadata()?;
    if !m.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        use std::os::unix::fs::PermissionsExt as _;
        if m.uid() != rustix::process::geteuid().as_raw() {
            return Err(io::Error::other("belongs to another user"));
        }
        if m.permissions().mode() & 0o022 != 0 {
            return Err(io::Error::other(format!(
                "writable by group or others; fix it with: chmod 600 {}",
                path.display()
            )));
        }
    }
    Ok(f)
}

/// What a state file's owner must be: nothing missing is an error; what is
/// there must be a plain directory (`dir`) or file, not a symlink, and on
/// Unix owned by this user: the check [`private_dir`] and [`private_file`]
/// make before writing, made without changing anything.
fn check_owned(p: &Path, dir: bool) -> Result<(), DataDirError> {
    let m = match fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(err(p, e)),
    };
    let t = m.file_type();
    if dir && !t.is_dir() {
        return Err(err(p, "not a directory (or a symlink)"));
    }
    if !dir && !t.is_file() {
        return Err(err(p, "not a regular file (or a symlink)"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if m.uid() != rustix::process::geteuid().as_raw() {
            return Err(err(p, "belongs to another user"));
        }
        if m.permissions().mode() & 0o022 != 0 {
            let fix = if dir { "chmod 700" } else { "chmod 600" };
            return Err(err(
                p,
                format!(
                    "writable by group or others; fix it with: {fix} {}",
                    p.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Move a damaged state file aside, to `<name>.corrupt-<ms>`, so the
/// feature it serves can start again and the file is kept for a look.
fn set_aside(path: &Path, now: Timestamp) -> Result<(), DataDirError> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let aside = path.with_file_name(format!("{name}.corrupt-{}", now.unix_millis()));
    fsretry::rename(path, &aside).map_err(|e| err(path, e))?;
    tracing::warn!(
        "{} was damaged; set aside as {}",
        path.display(),
        aside.display()
    );
    Ok(())
}

/// [`fs::read_to_string`] through [`fsretry::open_read`].
fn read_text(path: &Path) -> io::Result<String> {
    let mut text = String::new();
    fsretry::open_read(path)?.read_to_string(&mut text)?;
    Ok(text)
}

/// Write `text` to `path` atomically, owner-only: through `tmp`, fsynced,
/// then renamed.
fn write_private(tmp: &Path, path: &Path, text: &str) -> Result<(), DataDirError> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(tmp).map_err(|e| err(tmp, e))?;
    f.write_all(text.as_bytes()).map_err(|e| err(tmp, e))?;
    f.sync_all().map_err(|e| err(tmp, e))?;
    drop(f);
    fsretry::rename(tmp, path).map_err(|e| err(path, e))
}

/// 16 random hex digits, for a temporary file's name.
/// Test-only: make [`DataDir::save_peer`] fail for chosen files, so a test
/// in another crate can show what happens when one pair's file can't be
/// written (the temporary file's name is random, so a test can no longer
/// block it by occupying that name). Only with the `test-hooks` feature,
/// which only dev-dependencies enable.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub mod test_hooks {
    use std::collections::HashSet;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    static BLOCKED: Mutex<Option<HashSet<PathBuf>>> = Mutex::new(None);

    /// From now on, saving the file `peers/<id>.json` at `path` fails
    /// (`true`), or works again (`false`).
    pub fn block_save(path: &Path, blocked: bool) {
        let mut g = BLOCKED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let set = g.get_or_insert_with(HashSet::new);
        if blocked {
            set.insert(path.to_path_buf());
        } else {
            set.remove(path);
        }
    }

    static AFTER_RENAME: Mutex<Option<HashSet<PathBuf>>> = Mutex::new(None);

    /// From now on, saving the file `peers/<id>.json` at `path` writes and
    /// renames it, and then reports a failure (`true`), or works again
    /// (`false`): a folder fsync that fails.
    pub fn fail_after_rename(path: &Path, fails: bool) {
        let mut g = AFTER_RENAME
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let set = g.get_or_insert_with(HashSet::new);
        if fails {
            set.insert(path.to_path_buf());
        } else {
            set.remove(path);
        }
    }

    pub(super) fn fails_after_rename(path: &Path) -> bool {
        AFTER_RENAME
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_some_and(|s| s.contains(path))
    }

    pub(super) fn save_blocked(path: &Path) -> bool {
        BLOCKED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_some_and(|s| s.contains(path))
    }
}

fn random_suffix(dir: &Path) -> Result<String, DataDirError> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).map_err(|e| err(dir, e))?;
    Ok(b.iter().fold(String::with_capacity(16), |mut s, x| {
        use std::fmt::Write as _;
        let _ = write!(s, "{x:02x}");
        s
    }))
}

/// How [`read_peer`] opens a file.
#[derive(Clone, Copy)]
enum Tries {
    /// Wait out a refusal on Windows ([`fsretry::open_read`]).
    Retry,
    /// One try: a refusal is an error at once.
    Once,
}

/// A peer file, or `None` if there is none (also when it is removed while
/// being opened). On Windows the handle never blocks a removal or replace;
/// with [`Tries::Retry`] a file being removed (delete pending) is waited
/// out to `None` ([`fsretry::open_read`]), with [`Tries::Once`] it is an
/// error saying the file is in use.
fn read_peer(path: &Path, tries: Tries) -> Result<Option<StoredPeer>, DataDirError> {
    let mut text = String::new();
    let opened = match tries {
        Tries::Retry => fsretry::open_read(path),
        Tries::Once => fsretry::read_options().open(path),
    };
    match opened.and_then(|mut f| f.read_to_string(&mut text)) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if matches!(tries, Tries::Once) && fsretry::is_busy(&e) => {
            return Err(err(
                path,
                format_args!("in use by another program ({e}); read again on the next pass"),
            ));
        }
        Err(e) => return Err(err(path, e)),
    }
    serde_json::from_str(&text)
        .map(Some)
        .map_err(|e| err(path, e))
}

// Unix only: the test needs a dangling symlink. On Windows the module would be
// empty and its `use super::*` an unused import, which clippy denies.
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn mode(p: &Path) -> u32 {
        fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn a_trailing_separator_or_dot_names_the_entry_itself() {
        assert_eq!(own_path(Path::new("a/link/")).unwrap(), Path::new("a/link"));
        assert_eq!(
            own_path(Path::new("a/link/.")).unwrap(),
            Path::new("a/link")
        );
        assert_eq!(
            own_path(Path::new("a/./link/./")).unwrap(),
            Path::new("a/link")
        );
        assert!(own_path(Path::new("")).is_err());
        let here = std::env::current_dir().unwrap().canonicalize().unwrap();
        assert_eq!(own_path(Path::new(".")).unwrap(), here);
    }

    #[test]
    fn a_linked_private_dir_is_refused_however_it_is_written() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        for spelled in ["link", "link/", "link/.", "link//./"] {
            let p = PathBuf::from(format!("{}/{spelled}", root.path().display()));
            let e = private_dir(&p).unwrap_err();
            assert!(e.0.contains("symlink"), "{spelled}: {e}");
        }
        assert_eq!(mode(&real), 0o755, "never changed through the link");
    }

    #[test]
    fn a_folder_others_can_write_above_it_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        // Named by real path in the refusals (`/var` is a link on macOS).
        let root = tmp.path().canonicalize().unwrap();
        let shared = root.as_path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
        let e = private_dir(&shared.join("mine")).unwrap_err();
        assert!(e.0.contains("other users can write"), "{e}");
        // It is this user's to fix, so the refusal says how.
        let fix = format!("run chmod o-w '{}'", shared.display());
        assert!(e.0.ends_with(&fix), "{e}");
        // Checked before anything is made in it.
        assert!(!shared.join("mine").exists());
        let e = create_private(&shared.join("a").join("b"), Purpose::Results).unwrap_err();
        assert!(e.0.contains("other users can write"), "{e}");
        assert!(!shared.join("a").exists());
        // With the sticky bit (as /tmp), others can't replace what is ours.
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
        private_dir(&shared.join("mine")).unwrap();
        // Reached through a link: the folder it leads to is judged.
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
        let via = root.as_path().join("via");
        std::os::unix::fs::symlink(&shared, &via).unwrap();
        assert!(check_ancestors(&via.join("mine"), Purpose::DataDir).is_err());
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o700)).unwrap();
        check_ancestors(&via.join("mine"), Purpose::DataDir).unwrap();
    }

    /// The user and group lists of a made-up system.
    #[derive(Default)]
    struct Lists {
        /// uid, name, primary group.
        users: Vec<(u32, &'static str, u32)>,
        /// gid, name, listed members.
        groups: Vec<(u32, &'static str, Vec<&'static str>)>,
    }

    impl Accounts for Lists {
        fn user(&self, uid: u32) -> Option<(String, u32)> {
            let (_, name, group) = self.users.iter().find(|u| u.0 == uid)?;
            Some(((*name).to_owned(), *group))
        }

        fn group(&self, gid: u32) -> Option<(String, Vec<String>)> {
            let (_, name, members) = self.groups.iter().find(|g| g.0 == gid)?;
            let members = members.iter().map(|m| (*m).to_owned()).collect();
            Some(((*name).to_owned(), members))
        }
    }

    /// User `me` judging with `lists`, where only uid 0 is root and group
    /// 0 is trusted (as on Linux).
    fn judge(me: u32, lists: &Lists) -> Judge<'_> {
        Judge {
            me,
            root_alias: None,
            accounts: lists,
            trust_gid0: true,
        }
    }

    /// A Linux system with a group per user: `sam` (1000) and `kim`
    /// (1001), and the groups they share.
    fn linux() -> Lists {
        Lists {
            users: vec![(0, "root", 0), (1000, "sam", 1000), (1001, "kim", 1001)],
            groups: vec![
                (0, "root", vec![]),
                (1000, "sam", vec![]),
                (1001, "kim", vec!["sam"]),
                (27, "sudo", vec!["sam"]),
                (100, "users", vec![]),
                (2000, "devs", vec!["sam", "kim"]),
            ],
        }
    }

    #[test]
    fn a_group_writable_folder_passes_only_with_this_users_own_group() {
        let sys = linux();
        let sam = |owner, group, mode| judge(1000, &sys).folder_risk(owner, group, mode);
        let by = |name: &str| Some(Risk::GroupWrite(name.to_owned()));
        // A home or ~/.config made under umask 002: the group is sam's
        // alone, whether or not it lists sam as a member.
        assert_eq!(sam(1000, 1000, 0o775), None);
        assert_eq!(sam(1000, 1000, 0o770), None);
        let listed = Lists {
            groups: vec![(1000, "sam", vec!["sam"])],
            ..linux()
        };
        assert_eq!(judge(1000, &listed).folder_risk(1000, 1000, 0o775), None);
        // Group 0 (a container's folders, root's own).
        assert_eq!(sam(1000, 0, 0o775), None);
        assert_eq!(sam(0, 0, 0o775), None);
        assert_eq!(judge(0, &sys).folder_risk(0, 0, 0o775), None);
        // A group with other members, or one sam is only a member of.
        assert_eq!(sam(1000, 2000, 0o775), by("devs"));
        assert_eq!(sam(1000, 27, 0o770), by("sudo"));
        assert_eq!(sam(0, 100, 0o775), by("users"));
        // Sam's primary group, but someone else is listed in it, or it
        // does not carry sam's name (one shared primary group for all).
        let joined = Lists {
            groups: vec![(1000, "sam", vec!["sam", "kim"])],
            ..linux()
        };
        assert_eq!(
            judge(1000, &joined).folder_risk(1000, 1000, 0o775),
            by("sam")
        );
        let staff = Lists {
            users: vec![(501, "sam", 20)],
            groups: vec![(20, "staff", vec!["root"])],
        };
        assert_eq!(judge(501, &staff).folder_risk(501, 20, 0o775), by("staff"));
        // Another user's own group is not sam's (kim's lists sam, even).
        assert_eq!(sam(1000, 1001, 0o775), by("kim"));
        // A group or a user the lists don't have: not known to be sam's
        // alone; the number stands for the name.
        assert_eq!(sam(1000, 4242, 0o775), by("4242"));
        let nobody = Lists {
            users: Vec::new(),
            ..linux()
        };
        assert_eq!(
            judge(1000, &nobody).folder_risk(1000, 1000, 0o775),
            by("sam")
        );
        assert_eq!(judge(1000, &nobody).folder_risk(1000, 0, 0o775), None);
        // With the sticky bit only an entry's owner replaces it.
        assert_eq!(sam(0, 2000, 0o1775), None);
        // Not group-writable: the group is never looked at.
        for mode in [0o700, 0o750, 0o755] {
            assert_eq!(sam(1000, 2000, mode), None);
            assert_eq!(sam(0, 2000, mode), None);
            assert_eq!(judge(501, &staff).folder_risk(501, 20, mode), None);
        }
        // The owner and everyone's write bit count first.
        assert_eq!(sam(1001, 1000, 0o700), Some(Risk::OtherOwner));
        assert_eq!(sam(1000, 1000, 0o777), Some(Risk::OthersWrite));
        assert_eq!(sam(0, 0, 0o1777), None);
    }

    /// Off Linux group 0 is `wheel`, which folders under `/tmp` inherit:
    /// it may write only with no listed member but root and this user.
    #[test]
    fn group_0_is_trusted_on_linux_only() {
        let with = |members: Vec<&'static str>| Lists {
            users: vec![(0, "root", 0), (501, "sam", 20)],
            groups: vec![(0, "wheel", members), (20, "staff", vec![])],
        };
        let wheel = |lists: &Lists, trusted: bool| {
            Judge {
                me: 501,
                root_alias: None,
                accounts: lists,
                trust_gid0: trusted,
            }
            .folder_risk(501, 0, 0o775)
        };
        let by_wheel = Some(Risk::GroupWrite("wheel".to_owned()));
        for members in [vec![], vec!["root"], vec!["root", "sam"], vec!["sam"]] {
            assert_eq!(wheel(&with(members.clone()), false), None, "{members:?}");
        }
        let kim = with(vec!["root", "kim"]);
        assert_eq!(wheel(&kim, false), by_wheel);
        assert_eq!(wheel(&kim, true), None, "Linux: group 0 is root's");
        // A group 0 the lists don't have, or a user they don't: not known.
        let none = Lists {
            users: vec![(501, "sam", 20)],
            groups: vec![],
        };
        assert_eq!(wheel(&none, false), Some(Risk::GroupWrite("0".into())));
        let no_me = Lists {
            users: vec![],
            ..with(vec!["root"])
        };
        assert_eq!(wheel(&no_me, false), by_wheel);
        // As the system judges here.
        assert_eq!(
            Judge::system().trust_gid0,
            cfg!(target_os = "linux"),
            "trusted on Linux only"
        );
    }

    /// Inside a user namespace that maps no uid 0, what the real root
    /// owns shows as the overflow uid, and counts as root's.
    #[test]
    fn in_a_user_namespace_without_root_the_overflow_uid_is_root() {
        // The first namespace, and a container whose root is mapped.
        assert_eq!(
            root_alias(Some("         0          0 4294967295\n"), None),
            None
        );
        assert_eq!(root_alias(Some("0 100000 65536\n"), Some("65534\n")), None);
        // A sandbox that maps only the user: the kernel's overflow uid,
        // 65534 when it can't be read.
        let only_me = Some("      1000       1000          1\n");
        assert_eq!(root_alias(only_me, Some("65534\n")), Some(65_534));
        assert_eq!(root_alias(only_me, Some("4242\n")), Some(4242));
        assert_eq!(root_alias(only_me, None), Some(65_534));
        assert_eq!(root_alias(only_me, Some("?")), Some(65_534));
        // A map of nothing, or one starting at 0 that maps no uid.
        assert_eq!(root_alias(Some(""), None), Some(65_534));
        assert_eq!(root_alias(Some("0 0 0\n"), None), Some(65_534));
        // No map to read (not Linux, no /proc): only 0 is root.
        assert_eq!(root_alias(None, Some("65534\n")), None);

        let sys = linux();
        let inside = Judge {
            me: 1000,
            root_alias: root_alias(only_me, None),
            accounts: &sys,
            trust_gid0: true,
        };
        // `/` and `/home` there: owned by "nobody", as root's are.
        assert_eq!(inside.folder_risk(65_534, 65_534, 0o755), None);
        assert_eq!(inside.folder_risk(1000, 1000, 0o700), None);
        assert_eq!(
            inside.folder_risk(65_534, 65_534, 0o777),
            Some(Risk::OthersWrite)
        );
        assert_eq!(
            inside.folder_risk(1001, 1001, 0o755),
            Some(Risk::OtherOwner)
        );
        // Outside one, "nobody" is just another user.
        assert_eq!(
            judge(1000, &sys).folder_risk(65_534, 65_534, 0o755),
            Some(Risk::OtherOwner)
        );
    }

    /// The system's own lists answer for the user running the tests.
    #[test]
    fn the_systems_lists_name_this_user_and_its_primary_group() {
        let said = |args: &[&str]| {
            let out = std::process::Command::new("id").args(args).output().ok()?;
            let text = String::from_utf8(out.stdout).ok()?;
            (out.status.success() && !text.trim().is_empty()).then(|| text.trim().to_owned())
        };
        let me = rustix::process::geteuid().as_raw();
        let Some((name, gid)) = SystemAccounts.user(me) else {
            assert_eq!(said(&["-un"]), None, "`id` names a user the lists don't");
            eprintln!("skipped: uid {me} is not in this system's user list");
            return;
        };
        assert_eq!(said(&["-un"]), Some(name.clone()));
        let (group, _members) = SystemAccounts.group(gid).expect("the primary group");
        assert_eq!(said(&["-gn", &name]), Some(group));
        // Root, and nothing for a uid and a gid nobody has.
        assert_eq!(SystemAccounts.user(0).map(|u| u.1), Some(0));
        assert_eq!(SystemAccounts.user(u32::MAX - 7), None);
        assert_eq!(SystemAccounts.group(u32::MAX - 7), None);
    }

    /// The lists of a system where user `me` is `sam` and group `gid` is
    /// `name`, with `members`, as sam's primary group or not.
    fn lists_for(me: u32, gid: u32, name: &'static str, members: &[&'static str]) -> Lists {
        Lists {
            users: vec![(me, "sam", if name == "sam" { gid } else { gid + 1 })],
            groups: vec![(gid, name, members.to_vec())],
        }
    }

    #[test]
    fn a_folder_a_shared_group_can_write_above_it_is_refused_with_what_to_run() {
        use std::os::unix::fs::MetadataExt as _;
        let tmp = tempfile::tempdir().unwrap();
        // Named by real path in the refusals (`/var` is a link on macOS).
        let root = tmp.path().canonicalize().unwrap();
        let home = root.as_path().join("home");
        let data = home.join(".config").join("batonly");
        fs::create_dir_all(&data).unwrap();
        for d in [&data, &home.join(".config")] {
            fs::set_permissions(d, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::set_permissions(&home, fs::Permissions::from_mode(0o775)).unwrap();
        let me = rustix::process::geteuid().as_raw();
        let gid = fs::symlink_metadata(&home).unwrap().gid();
        if gid == 0 {
            // Group 0 passes whatever the lists say (root's test run).
            let none = Lists::default();
            return judge(me, &none)
                .check_chain(&data, true, Purpose::DataDir)
                .unwrap();
        }
        // Sam's own group: the data directory and the results folder pass.
        let own = lists_for(me, gid, "sam", &[]);
        for itself in [false, true] {
            judge(me, &own)
                .check_chain(&data, itself, Purpose::DataDir)
                .unwrap();
        }
        // A group sam shares: refused, with the folder and what to run.
        let shared = lists_for(me, gid, "devs", &["sam", "kim"]);
        let sam = judge(me, &shared);
        let said = format!(
            "\"{}\" can't be used: \"{h}\" is writable by group \"devs\"; run chmod g-w '{h}'",
            data.display(),
            h = home.display()
        );
        for itself in [false, true] {
            let e = sam.check_chain(&data, itself, Purpose::DataDir);
            assert_eq!(e.unwrap_err().0, said);
        }
        assert_eq!(mode(&home), 0o775, "never changed");
        // The folder itself counts only where things are created in it.
        fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&data, fs::Permissions::from_mode(0o775)).unwrap();
        sam.check_chain(&data, false, Purpose::DataDir).unwrap();
        let e = sam.check_chain(&data, true, Purpose::Results).unwrap_err();
        assert!(e.0.contains("run chmod g-w '"), "{e}");
        // Doing what it says is enough.
        fs::set_permissions(&data, fs::Permissions::from_mode(0o755)).unwrap();
        sam.check_chain(&data, true, Purpose::Results).unwrap();
    }

    /// A folder that is root's (here: one the judge takes for root's)
    /// can't be fixed by this user: the refusal says to keep the data
    /// elsewhere, naming the setting for what the folder is for.
    #[test]
    fn a_folder_this_user_cant_change_is_refused_with_where_else() {
        use std::os::unix::fs::MetadataExt as _;
        let root = tempfile::tempdir().unwrap();
        let mount = root.path().join("mount");
        fs::create_dir(&mount).unwrap();
        fs::set_permissions(&mount, fs::Permissions::from_mode(0o775)).unwrap();
        let m = fs::symlink_metadata(&mount).unwrap();
        let (owner, gid) = (m.uid(), m.gid());
        if owner == 0 {
            eprintln!("skipped: as root, the test's folder is root's own");
            return;
        }
        let p = mount.join("data");
        // Another user's: a container's home made for a different uid, a
        // folder of the host's user mounted into a container run as root.
        let lists = lists_for(owner + 1, gid, "devs", &[]);
        for (me, purpose, var) in [
            (owner + 1, Purpose::DataDir, "BATONLY_DATA_DIR"),
            (owner + 1, Purpose::Results, "BATONLY_RESULTS_DIR"),
            (0, Purpose::DataDir, "BATONLY_DATA_DIR"),
        ] {
            let e = judge(me, &lists).judge(&p, &mount, purpose).unwrap_err().0;
            let said = format!(
                "\"{}\": belongs to another user; set {var} to a folder only you can write",
                mount.display()
            );
            assert_eq!(e, said);
        }
        if gid == 0 {
            return;
        }
        // Root's, with a group that can write: no `chmod` this user
        // could run.
        let as_roots = Judge {
            me: owner + 1,
            root_alias: Some(owner),
            accounts: &lists,
            trust_gid0: true,
        };
        let e = as_roots.judge(&p, &mount, Purpose::DataDir).unwrap_err().0;
        assert!(
            e.ends_with(
                "is writable by group \"devs\"; set BATONLY_DATA_DIR to a folder only you can write"
            ),
            "{e}"
        );
        fs::set_permissions(&mount, fs::Permissions::from_mode(0o777)).unwrap();
        let e = as_roots.judge(&p, &mount, Purpose::Results).unwrap_err().0;
        assert!(
            e.ends_with(
                ": other users can write to it; set BATONLY_RESULTS_DIR to a folder only you can write"
            ),
            "{e}"
        );
        fs::set_permissions(&mount, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn a_name_in_the_refusal_is_quoted_and_escaped() {
        use std::os::unix::fs::MetadataExt as _;
        // In the command to run: one shell word, or no path at all.
        assert_eq!(shell_word(Path::new("/h/it's")).unwrap(), r"'/h/it'\''s'");
        assert_eq!(shell_word(Path::new("/h/a b$c")).unwrap(), "'/h/a b$c'");
        for odd in ["/h/a\nb", "/h/a\u{1b}[2J", "/h/a\u{202e}b", "/h/a\tb"] {
            assert_eq!(shell_word(Path::new(odd)), None, "{odd:?}");
        }

        let root = tempfile::tempdir().unwrap();
        let me = rustix::process::geteuid().as_raw();
        for (name, shown, command) in [
            ("a\n\u{1b}[2Jb", "a\\n\\u{1b}[2Jb", None),
            ("it's", "it's", Some("it'\\''s")),
        ] {
            let odd = root.path().join(name);
            fs::create_dir(&odd).unwrap();
            fs::set_permissions(&odd, fs::Permissions::from_mode(0o775)).unwrap();
            let gid = fs::symlink_metadata(&odd).unwrap().gid();
            if gid == 0 {
                return;
            }
            let shared = lists_for(me, gid, "de\u{1b}vs", &[]);
            let sam = judge(me, &shared);
            let e = sam
                .check_chain(&odd.join("data"), false, Purpose::DataDir)
                .unwrap_err()
                .0;
            assert!(
                e.contains(&format!(
                    "{shown}\" is writable by group \"de\\u{{1b}}vs\"; run chmod g-w "
                )),
                "{e}"
            );
            match command {
                Some(c) => assert!(e.ends_with(&format!("/{c}'")), "{e}"),
                None => assert!(e.ends_with("run chmod g-w on it"), "{e}"),
            }
            assert!(!e.chars().any(char::is_control), "{e:?}");
            // The other refusals name the folder the same way.
            fs::set_permissions(&odd, fs::Permissions::from_mode(0o777)).unwrap();
            let e = sam
                .check_chain(&odd.join("data"), false, Purpose::DataDir)
                .unwrap_err()
                .0;
            assert!(
                e.contains(&format!("{shown}\": other users can write to it")),
                "{e}"
            );
            assert!(!e.chars().any(char::is_control), "{e:?}");
        }
    }

    #[test]
    fn a_link_on_the_way_must_be_this_users_or_roots() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let me = rustix::process::geteuid().as_raw();
        let none = Lists::default();
        let p = link.join("data");
        // This user's link: fine, and what it leads to is judged.
        check_ancestors(&p, Purpose::DataDir).unwrap();
        let m = fs::symlink_metadata(&link).unwrap();
        assert_eq!(judge(me, &none).entry_risk(&m), None);
        judge(me, &none).judge(&p, &link, Purpose::DataDir).unwrap();
        if me == 0 {
            // To root every link here is root's own.
            eprintln!("skipped: as root, no link is another user's");
            return;
        }
        // Seen by another user, it is a link someone else made: refused
        // at the link itself, whatever it leads to.
        let other = judge(me + 1, &none);
        assert_eq!(other.entry_risk(&m), Some(Risk::OtherOwner));
        let e = other.judge(&p, &link, Purpose::DataDir).unwrap_err().0;
        assert_eq!(
            e,
            format!(
                "\"{}\": belongs to another user; set BATONLY_DATA_DIR to a folder only you can write",
                link.display()
            )
        );
        // And the whole check stops there or above it, never past it.
        assert!(other.check_chain(&p, false, Purpose::DataDir).is_err());
    }

    /// From `/` down: the highest folder that fails is the one named.
    #[test]
    fn the_folders_are_checked_from_the_top_down() {
        let tmp = tempfile::tempdir().unwrap();
        // Named by real path in the refusals (`/var` is a link on macOS).
        let root = tmp.path().canonicalize().unwrap();
        let upper = root.as_path().join("upper");
        let lower = upper.join("lower");
        fs::create_dir_all(&lower).unwrap();
        for d in [&upper, &lower] {
            fs::set_permissions(d, fs::Permissions::from_mode(0o777)).unwrap();
        }
        let e = check_ancestors(&lower.join("data"), Purpose::DataDir).unwrap_err();
        assert!(e.0.starts_with(&format!("\"{}\":", upper.display())), "{e}");
        fs::set_permissions(&upper, fs::Permissions::from_mode(0o700)).unwrap();
        let e = check_ancestors(&lower.join("data"), Purpose::DataDir).unwrap_err();
        assert!(e.0.starts_with(&format!("\"{}\":", lower.display())), "{e}");
    }

    #[test]
    fn ownership_is_checked_before_the_mode_is_changed() {
        let root = tempfile::tempdir().unwrap();
        let d = root.path().join("d");
        fs::create_dir(&d).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
        let me = rustix::process::geteuid().as_raw();
        // As if another user's (or root's run on a user's folder):
        // refused, and left exactly as it was.
        let e = tighten_as(&d, me.wrapping_add(1), 0o700).unwrap_err();
        assert!(e.0.contains("another user"), "{e}");
        assert_eq!(mode(&d), 0o755);
        assert!(tighten_as(&d, me, 0o700).unwrap());
        assert_eq!(mode(&d), 0o700);
    }

    /// The mode is changed on the entry itself: a link there is refused,
    /// and what it points to keeps its mode.
    #[test]
    fn a_mode_is_never_changed_through_a_link() {
        let root = tempfile::tempdir().unwrap();
        let me = rustix::process::geteuid().as_raw();
        let target = root.path().join("target");
        fs::create_dir(&target).unwrap();
        let file = target.join("f");
        fs::write(&file, b"x").unwrap();
        for (to, kept) in [(&target, 0o755), (&file, 0o644)] {
            fs::set_permissions(to, fs::Permissions::from_mode(kept)).unwrap();
            let link = root.path().join("link");
            std::os::unix::fs::symlink(to, &link).unwrap();
            let e = tighten_as(&link, me, 0o700).unwrap_err();
            assert!(e.0.contains("symlink"), "{e}");
            assert_eq!(mode(to), kept);
            fs::remove_file(&link).unwrap();
        }
        // A file and a folder of this user's are changed by handle.
        assert!(tighten_as(&file, me, 0o600).unwrap());
        assert_eq!(mode(&file), 0o600);
        assert!(tighten_as(&target, me, 0o700).unwrap());
        assert_eq!(mode(&target), 0o700);
    }

    /// As root (here: judged as uid 0), a folder and a link of another
    /// user are refused, and the folder's mode is left alone.
    #[test]
    fn as_root_a_folder_of_another_user_is_left_alone() {
        let root = tempfile::tempdir().unwrap();
        let d = root.path().join("theirs");
        fs::create_dir(&d).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
        let real = root.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        if rustix::process::geteuid().is_root() {
            // Run as root: give them to another user for real.
            std::os::unix::fs::chown(&d, Some(65_534), None).unwrap();
            std::os::unix::fs::lchown(&link, Some(65_534), None).unwrap();
        }
        // Otherwise they are this user's, which is another user to root.
        let e = private_dir_of(&d, 0).unwrap_err();
        assert!(e.0.contains("set BATONLY_DATA_DIR"), "{e}");
        assert_eq!(mode(&d), 0o755);
        // A link another user made, on the way to a folder of root's.
        let none = Lists::default();
        let as_root = judge(0, &none);
        let m = fs::symlink_metadata(&link).unwrap();
        assert_eq!(as_root.entry_risk(&m), Some(Risk::OtherOwner));
        let e = as_root
            .judge(&link.join("data"), &link, Purpose::DataDir)
            .unwrap_err();
        assert!(e.0.contains("belongs to another user"), "{e}");
    }

    /// A link on the way is followed one hop at a time: where its target
    /// leads through a folder others can write, or through a further
    /// link, every folder on the way is judged, so a path that reaches a
    /// refused folder through links of this user's is refused too.
    #[test]
    fn a_link_that_leads_through_an_open_folder_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().canonicalize().unwrap();
        // `mine_link -> open/hop/target`, `open` 0777, `hop` a link.
        let open = base.join("open");
        let real = base.join("real");
        let sub = base.join("sub");
        fs::create_dir_all(real.join("target")).unwrap();
        for d in [&real, &real.join("target"), &sub] {
            fs::create_dir_all(d).unwrap();
            fs::set_permissions(d, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::create_dir(&open).unwrap();
        std::os::unix::fs::symlink(&real, open.join("hop")).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
        let mine = base.join("mine_link");
        std::os::unix::fs::symlink(open.join("hop").join("target"), &mine).unwrap();
        let said = format!("\"{}\": other users can write to it", open.display());
        // The direct path, and the one through the link, both refused.
        for p in [
            open.join("hop").join("target").join("data"),
            mine.join("data"),
        ] {
            let e = check_ancestors(&p, Purpose::DataDir).unwrap_err();
            assert!(e.0.starts_with(&said), "{}: {e}", p.display());
            let e = private_dir(&p).unwrap_err();
            assert!(e.0.starts_with(&said), "{}: {e}", p.display());
            assert!(!p.exists(), "nothing made: {}", p.display());
        }
        let e = check_folder(&mine.join("res"), Purpose::Results).unwrap_err();
        assert!(e.0.starts_with(&said), "{e}");
        let e = check_folder(&mine, Purpose::Results).unwrap_err();
        assert!(e.0.starts_with(&said), "{e}");
        // A relative link that climbs out with `..` is followed the same way.
        let relative = sub.join("rel_link");
        std::os::unix::fs::symlink("../open/hop/target", &relative).unwrap();
        let e = check_ancestors(&relative.join("data"), Purpose::DataDir).unwrap_err();
        assert!(e.0.starts_with(&said), "{e}");
        // The way through closed: all pass, and what they lead to too.
        fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
        for p in [mine.join("data"), relative.join("data")] {
            check_ancestors(&p, Purpose::DataDir).unwrap();
        }
        check_folder(&mine, Purpose::Results).unwrap();
        private_dir(&mine.join("data")).unwrap();
        assert_eq!(mode(&real.join("target").join("data")), 0o700);
    }

    /// A loop of links is refused, saying so, and never followed forever.
    #[test]
    fn a_loop_of_links_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        // Named by real path in the refusals (`/var` is a link on macOS).
        let root = tmp.path().canonicalize().unwrap();
        let a = root.as_path().join("a");
        let b = root.as_path().join("b");
        std::os::unix::fs::symlink(&b, &a).unwrap();
        std::os::unix::fs::symlink(&a, &b).unwrap();
        let me_too = root.as_path().join("self");
        std::os::unix::fs::symlink("self", &me_too).unwrap();
        for p in [a.join("data"), me_too.join("data")] {
            let e = check_ancestors(&p, Purpose::DataDir).unwrap_err();
            assert!(
                e.0.contains(&format!(
                    "more than {MAX_LINK_HOPS} links on the way to it (a loop of links?); set BATONLY_DATA_DIR"
                )),
                "{e}"
            );
        }
        // A long chain within the limit is fine.
        let real = root.as_path().join("real");
        fs::create_dir(&real).unwrap();
        let mut to = real;
        for n in 0..MAX_LINK_HOPS {
            let link = root.as_path().join(format!("chain{n}"));
            std::os::unix::fs::symlink(&to, &link).unwrap();
            to = link;
        }
        check_ancestors(&to.join("data"), Purpose::DataDir).unwrap();
        let one_more = root.as_path().join("chain-over");
        std::os::unix::fs::symlink(&to, &one_more).unwrap();
        assert!(check_ancestors(&one_more.join("data"), Purpose::DataDir).is_err());
    }

    /// An existing data directory, this user's and `0700`, under a folder
    /// a shared group can write to (a container's volume): used, with a
    /// warning naming the folder and the `chmod` to run. Not for a new data
    /// directory, one that is not `0700`, a folder others can write, or
    /// the results folder; a folder created in an accepted data directory
    /// is used too.
    #[test]
    fn an_existing_private_data_dir_under_a_group_writable_folder_is_used_with_a_warning() {
        use std::os::unix::fs::MetadataExt as _;
        let root = tempfile::tempdir().unwrap();
        let vol = root.path().canonicalize().unwrap().join("vol");
        fs::create_dir(&vol).unwrap();
        fs::set_permissions(&vol, fs::Permissions::from_mode(0o775)).unwrap();
        let me = rustix::process::geteuid().as_raw();
        let gid = fs::symlink_metadata(&vol).unwrap().gid();
        // The volume's group is shared (as an fsGroup); group 0 not trusted
        // either, so the test means the same on every system.
        let shared = lists_for(me, gid, "devs", &["sam", "kim"]);
        let sam = Judge {
            me,
            root_alias: None,
            accounts: &shared,
            trust_gid0: false,
        };
        let data = vol.join("data");
        let hint = format!(
            "is writable by group \"devs\"; run chmod g-w '{}'",
            vol.display()
        );
        // New: refused, nothing made.
        let e = private_dir_with(&sam, &data).unwrap_err();
        assert!(e.0.contains("can't be used") && e.0.ends_with(&hint), "{e}");
        assert!(!data.exists());
        // Existing but not owner-only: refused, its mode left alone.
        fs::create_dir(&data).unwrap();
        fs::set_permissions(&data, fs::Permissions::from_mode(0o755)).unwrap();
        let e = private_dir_with(&sam, &data).unwrap_err();
        assert!(e.0.ends_with(&hint), "{e}");
        assert_eq!(mode(&data), 0o755);
        // Existing, ours and 0700: used, with one warning.
        fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
        let warned = private_dir_with(&sam, &data).unwrap();
        assert_eq!(
            warned,
            vec![format!(
                "\"{}\" is writable by group \"devs\", whose members could swap the folders in it; the data directory in it is used, as it is owner-only and yours; run chmod g-w '{}'",
                vol.display(),
                vol.display()
            )]
        );
        // A folder made in it, and one in that: used, with the warning.
        let peers = data.join("peers");
        let w = private_dir_with(&sam, &peers).unwrap();
        assert_eq!(w, warned, "the same warning, once");
        assert_eq!(mode(&peers), 0o700);
        private_dir_with(&sam, &peers.join("deeper")).unwrap();
        // A new data directory next to it is still refused.
        let other = vol.join("other");
        assert!(private_dir_with(&sam, &other).is_err());
        assert!(!other.exists());
        // The results folder is never lenient.
        let e = sam.check_chain(&data, true, Purpose::Results).unwrap_err();
        assert!(e.0.ends_with(&hint), "{e}");
        // Writable by everyone: refused, existing and 0700 or not.
        fs::set_permissions(&vol, fs::Permissions::from_mode(0o777)).unwrap();
        let e = private_dir_with(&sam, &data).unwrap_err();
        assert!(e.0.contains("other users can write to it"), "{e}");
        assert!(private_dir_with(&sam, &peers).is_err());
        // Another user's: refused.
        fs::set_permissions(&vol, fs::Permissions::from_mode(0o775)).unwrap();
        let as_other = Judge { me: me + 1, ..sam };
        assert!(private_dir_with(&as_other, &data).is_err());
        // A folder below the data directory is judged in full: a group-
        // writable one there is refused.
        let inner = data.join("inner");
        fs::create_dir(&inner).unwrap();
        fs::set_permissions(&inner, fs::Permissions::from_mode(0o775)).unwrap();
        let e = private_dir_with(&sam, &inner.join("x")).unwrap_err();
        assert!(e.0.contains("can't be used"), "{e}");
    }

    /// A Kubernetes `fsGroup` volume: setgid on the volume (`2775`), so a
    /// data directory made in it with `mkdir -m 700` is `2700`. That counts
    /// as owner-only: used with the warning. One kubelet opened to the
    /// group (`2770`) is not.
    #[test]
    fn a_setgid_data_dir_under_a_setgid_volume_is_used_with_a_warning() {
        use std::os::unix::fs::MetadataExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let vol = tmp.path().canonicalize().unwrap().join("vol");
        fs::create_dir(&vol).unwrap();
        fs::set_permissions(&vol, fs::Permissions::from_mode(0o2775)).unwrap();
        let me = rustix::process::geteuid().as_raw();
        let gid = fs::symlink_metadata(&vol).unwrap().gid();
        let shared = lists_for(me, gid, "devs", &["sam", "kim"]);
        let sam = Judge {
            me,
            root_alias: None,
            accounts: &shared,
            trust_gid0: false,
        };
        let data = vol.join("data");
        let full_mode = |p: &Path| fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777;
        // New: refused, as any new data directory.
        assert!(private_dir_with(&sam, &data).is_err());
        assert!(!data.exists());
        fs::create_dir(&data).unwrap();
        for owner_only in [0o2700, 0o1700, 0o700] {
            fs::set_permissions(&data, fs::Permissions::from_mode(owner_only)).unwrap();
            let w = private_dir_with(&sam, &data).unwrap();
            assert_eq!(w.len(), 1, "{owner_only:o}: {w:?}");
            assert!(w[0].contains("is writable by group \"devs\""), "{w:?}");
            assert_eq!(full_mode(&data), owner_only, "left as it is");
            // A folder made in it (setgid passed on, on Linux): used too.
            let peers = data.join(format!("peers{owner_only:o}"));
            private_dir_with(&sam, &peers).unwrap();
            assert_eq!(mode(&peers), 0o700);
        }
        // Opened to the group (kubelet's `fsGroupChangePolicy: Always`):
        // not owner-only, so the volume above it is refused.
        fs::set_permissions(&data, fs::Permissions::from_mode(0o2770)).unwrap();
        let e = private_dir_with(&sam, &data).unwrap_err();
        assert!(e.0.contains("can't be used"), "{e}");
        assert_eq!(full_mode(&data), 0o2770);
    }

    /// A plain file its owner may not read (`0260`, `0060`) is still made
    /// owner-only.
    #[test]
    fn an_unreadable_file_of_this_users_is_still_closed() {
        let root = tempfile::tempdir().unwrap();
        let me = rustix::process::geteuid().as_raw();
        for odd in [0o260, 0o060, 0o020] {
            let f = root.path().join(format!("f{odd:o}"));
            fs::write(&f, b"x").unwrap();
            fs::set_permissions(&f, fs::Permissions::from_mode(odd)).unwrap();
            assert!(tighten_as(&f, me, 0o600).unwrap(), "{odd:o}");
            assert_eq!(mode(&f), 0o600, "{odd:o}");
            private_file(&f).unwrap();
        }
        // Not this user's: refused before anything changes.
        let f = root.path().join("theirs");
        fs::write(&f, b"x").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o260)).unwrap();
        assert!(tighten_as(&f, me + 1, 0o600).is_err());
        assert_eq!(mode(&f), 0o260);
        fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// The home is taken from the environment first, then from the
    /// account; an empty variable is no home, and neither is a relative
    /// path from the account.
    #[test]
    fn the_home_comes_from_the_environment_then_the_account() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| std::ffi::OsString::from(v))
            }
        };
        let account = || Some(PathBuf::from("/Users/account"));
        let abs = |s: &str| Some(PathBuf::from(s));
        assert_eq!(home_from(env(&[("HOME", "/h")]), account), abs("/h"));
        assert_eq!(
            home_from(env(&[("HOME", "/h"), ("USERPROFILE", "/u")]), account),
            abs("/h")
        );
        assert_eq!(home_from(env(&[("USERPROFILE", "/u")]), account), abs("/u"));
        assert_eq!(
            home_from(env(&[("HOME", ""), ("USERPROFILE", "/u")]), account),
            abs("/u")
        );
        assert_eq!(home_from(env(&[]), account), abs("/Users/account"));
        assert_eq!(
            home_from(env(&[("HOME", "")]), account),
            abs("/Users/account")
        );
        assert_eq!(home_from(env(&[]), || None), None);
        assert_eq!(home_from(env(&[]), || Some(PathBuf::from("rel"))), None);
        assert_eq!(home_from(env(&[]), || Some(PathBuf::new())), None);
    }

    /// A folder is private only if this user owns it: one that belongs to
    /// someone else is refused even with an owner-only mode, and its mode
    /// is left alone.
    #[cfg(unix)]
    #[test]
    fn a_folder_of_another_user_is_not_private() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("data");
        private_dir(&dir).unwrap();
        let me = fs::metadata(&dir).unwrap().uid();
        assert_eq!(me, rustix::process::geteuid().as_raw());
        private_dir_of(&dir, me).unwrap();

        let e = private_dir_of(&dir, me + 1).unwrap_err();
        assert!(e.0.contains("belongs to another user"), "{e:?}");

        // Checked before the mode is changed.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(private_dir_of(&dir, me + 1).is_err());
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o755
        );
        private_dir(&dir).unwrap();
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    /// A link answered once is refused again until it expires; an
    /// unreadable list refuses every link.
    #[test]
    fn a_used_link_is_refused_until_it_expires() {
        let root = tempfile::tempdir().unwrap();
        let dd = DataDir::new(root.path());
        let now = Timestamp::from_unix_seconds(1_763_000_000);
        let until = now.plus_seconds(900);
        dd.use_link("tok", until, now).unwrap();
        assert!(dd.use_link("tok", until, now.plus_seconds(60)).is_err());
        dd.use_link("other", until, now).unwrap();
        // Expired: forgotten.
        dd.use_link("tok", until.plus_seconds(900), until).unwrap();
        // A damaged list is set aside and started again, with a warning.
        fs::write(root.path().join("used-links.json"), "not json").unwrap();
        dd.use_link("new", until, now).unwrap();
        assert!(dd.use_link("new", until, now).is_err(), "recorded again");
        let aside = dd.damaged_files();
        assert_eq!(aside.len(), 1);
        assert!(
            aside[0].starts_with("used-links.json.corrupt-"),
            "{aside:?}"
        );
        assert_eq!(
            fs::read_to_string(root.path().join(&aside[0])).unwrap(),
            "not json"
        );
    }

    /// A damaged presented-requests log is set aside, and the limit counts
    /// as reached for every peer for 24 hours, saved to disk, then lifts.
    #[test]
    fn a_damaged_count_blocks_for_a_day_then_resets() {
        let root = tempfile::tempdir().unwrap();
        let dd = DataDir::new(root.path());
        let now = Timestamp::from_unix_seconds(1_763_000_000);
        let peer: DeviceId = "yVc3nVHCLcWAQ0QTXrpHsYtZfYnIZ1s94HN6rF1Sh0o"
            .parse()
            .unwrap();
        fs::write(root.path().join("reverify.json"), "{broken").unwrap();
        let log = dd.load_presented(now).unwrap();
        assert!(!log.allows(&peer, now));
        assert_eq!(dd.damaged_files().len(), 1);
        // Saved: read again later, still blocked; a day on, allowed.
        let again = dd.load_presented(now.plus_seconds(3600)).unwrap();
        assert!(!again.allows(&peer, now.plus_seconds(3600)));
        assert!(again.allows(&peer, now.plus_seconds(24 * 3600)));
        assert_eq!(dd.damaged_files().len(), 1, "set aside once");
    }

    /// The newest signing time seen per channel (SC-07): none at first,
    /// recorded owner-only, never lowered, kept per channel; a damaged file
    /// is set aside and reads as none, with the flag set.
    #[test]
    fn the_newest_update_signing_time_only_goes_forward() {
        use std::collections::BTreeMap;
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        let dd = DataDir::new(root.path().join("data"));
        let now = Timestamp::from_unix_seconds(1_796_000_000);
        // No data directory yet: nothing recorded, and nothing created.
        assert_eq!(dd.load_update_seen(now).unwrap(), (BTreeMap::new(), false));
        assert!(!dd.root().exists());

        dd.record_update_seen("stable", 1_795_000_000, now).unwrap();
        let path = dd.root().join("update-seen.json");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(dd.root()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // Older or equal: unchanged. Newer: taken. Per channel.
        dd.record_update_seen("stable", 1_794_000_000, now).unwrap();
        dd.record_update_seen("stable", 1_795_000_000, now).unwrap();
        dd.record_update_seen("beta", 1_796_000_000, now).unwrap();
        let want = BTreeMap::from([
            ("beta".to_owned(), 1_796_000_000),
            ("stable".to_owned(), 1_795_000_000),
        ]);
        assert_eq!(dd.load_update_seen(now).unwrap(), (want, false));
        dd.record_update_seen("stable", 1_795_000_001, now).unwrap();
        assert_eq!(dd.load_update_seen(now).unwrap().0["stable"], 1_795_000_001);
        assert!(no_temp_files(dd.root()));

        // Damaged (not JSON, a negative or fractional time): set aside, read
        // as none recorded, flagged; recording starts again.
        for (i, broken) in ["{broken", r#"{"stable": -1}"#, r#"{"stable": 1.5}"#]
            .into_iter()
            .enumerate()
        {
            fs::write(&path, broken).unwrap();
            let later = now.plus_seconds(i64::try_from(i).unwrap() + 1);
            assert_eq!(
                dd.load_update_seen(later).unwrap(),
                (BTreeMap::new(), true),
                "{broken}"
            );
            assert!(!path.exists());
            assert_eq!(dd.damaged_files().len(), i + 1);
        }
        dd.record_update_seen("stable", 1_795_000_000, now).unwrap();
        assert_eq!(dd.load_update_seen(now).unwrap().0["stable"], 1_795_000_000);

        // A file that is there but can't be read is an error, not "none".
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&path).is_err() {
            assert!(dd.load_update_seen(now).is_err());
            assert!(dd.record_update_seen("stable", 1_796_000_000, now).is_err());
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// The key floor (#263): the release key IDs seen retired, kept in
    /// `update-seen.json` beside the signing times, in the order seen, only
    /// added to, capped; a malformed list is damage like any other.
    #[test]
    fn retired_release_keys_are_kept_beside_the_times() {
        use std::collections::BTreeMap;
        let root = tempfile::tempdir().unwrap();
        let dd = DataDir::new(root.path().join("data"));
        let now = Timestamp::from_unix_seconds(1_796_000_000);
        let (a, b) = ("0706050403020101", "0706050403020102");
        // `--check` on a data directory that isn't there: nothing created.
        assert!(!dd.record_retired_key_if_present(a, now).unwrap());
        assert!(!dd.root().exists());
        assert_eq!(
            dd.load_update_record(now).unwrap(),
            (UpdateSeen::default(), false)
        );

        dd.record_update_seen("stable", 1_795_000_000, now).unwrap();
        dd.record_retired_key(a, now).unwrap();
        // Recorded again: kept once. Times stay as they were.
        dd.record_retired_key(a, now).unwrap();
        assert!(dd.record_retired_key_if_present(b, now).unwrap());
        let (seen, damaged) = dd.load_update_record(now).unwrap();
        assert!(!damaged);
        assert_eq!(seen.retired_keys, [a, b]);
        assert_eq!(
            seen.times,
            BTreeMap::from([("stable".to_owned(), 1_795_000_000)])
        );
        // The times-only view is unchanged, and a time write keeps the list.
        assert_eq!(dd.load_update_seen(now).unwrap().0, seen.times);
        dd.record_update_seen("beta", 1_795_000_100, now).unwrap();
        assert_eq!(dd.load_update_record(now).unwrap().0.retired_keys, [a, b]);
        let text = fs::read_to_string(dd.root().join("update-seen.json")).unwrap();
        assert!(text.contains(r#""retired_keys": ["#), "{text}");

        // Only the printed key ID form is recorded.
        for bad in ["0706050403020a01", "07060504030201", "", "070605040302010G"] {
            assert!(dd.record_retired_key(bad, now).is_err(), "{bad}");
        }
        // Capped: the oldest goes first; the file stays within its bound.
        for i in 0..40u32 {
            dd.record_retired_key(&format!("{i:016X}"), now).unwrap();
        }
        let kept = dd.load_update_record(now).unwrap().0.retired_keys;
        assert_eq!(kept.len(), 32);
        assert_eq!(kept.first().unwrap(), &format!("{:016X}", 8));
        assert_eq!(kept.last().unwrap(), &format!("{:016X}", 39));

        // A malformed list is damage: set aside, the floor and the times
        // lost (docs/dev/releases.md, "Trust rules in the clients").
        let path = dd.root().join("update-seen.json");
        let too_many = format!(
            r#"{{"retired_keys": [{}]}}"#,
            (0..33)
                .map(|i| format!(r#""{i:016X}""#))
                .collect::<Vec<_>>()
                .join(",")
        );
        let cases = [
            r#"{"retired_keys": "0706050403020101"}"#.to_owned(),
            r#"{"retired_keys": [1]}"#.to_owned(),
            r#"{"retired_keys": ["0706050403020a01"]}"#.to_owned(),
            r#"{"retired_keys": ["0706050403020101", "0706050403020101"]}"#.to_owned(),
            r#"{"stable": "1795000000"}"#.to_owned(),
            too_many,
        ];
        for (i, broken) in cases.iter().enumerate() {
            fs::write(&path, broken).unwrap();
            let at = now.plus_seconds(i64::try_from(i).unwrap() + 1);
            assert_eq!(
                dd.load_update_record(at).unwrap(),
                (UpdateSeen::default(), true),
                "{broken}"
            );
            assert!(!path.exists());
        }
    }

    /// An existing `peers` folder with loose permissions is closed to
    /// owner-only (#334); one already owner-only is left alone, and a
    /// regular file or a symlink in its place is refused, not followed.
    #[test]
    fn an_existing_peers_folder_with_loose_permissions_ends_0700() {
        let root = tempfile::tempdir().unwrap();
        let dd = DataDir::new(root.path());
        let peers = root.path().join("peers");
        fs::create_dir(&peers).unwrap();
        for loose in [0o755, 0o750, 0o777, 0o705] {
            fs::set_permissions(&peers, fs::Permissions::from_mode(loose)).unwrap();
            assert_eq!(dd.peers_dir().unwrap(), peers);
            assert_eq!(mode(&peers), 0o700, "from {loose:o}");
        }
        // Already closed: unchanged, and a peer file inside is untouched.
        let file = peers.join("keep.json");
        fs::write(&file, "{}").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        dd.peers_dir().unwrap();
        assert_eq!(mode(&peers), 0o700);
        assert_eq!(mode(&file), 0o600);
        // (A 0644 file from an older build inside the folder stays 0644
        // when the folder is closed, but cannot be reached by path: that
        // is for the closing note, not asserted here.)
        // A regular file in place of the folder is refused as such.
        let plain = tempfile::tempdir().unwrap();
        fs::write(plain.path().join("peers"), "x").unwrap();
        let e = DataDir::new(plain.path()).peers_dir().unwrap_err();
        assert!(e.0.contains("not a directory"), "{e:?}");
        // A link in its place is refused by the directory check (it is not
        // a directory), not by `tighten_as`; what it points at is unchanged.
        let real = root.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
        let other = tempfile::tempdir().unwrap();
        let dd2 = DataDir::new(other.path());
        std::os::unix::fs::symlink(&real, other.path().join("peers")).unwrap();
        assert!(dd2.peers_dir().is_err());
        assert_eq!(mode(&real), 0o755);
    }

    /// No `.tmp` file is left in `dir`.
    fn no_temp_files(dir: &Path) -> bool {
        fs::read_dir(dir)
            .unwrap()
            .all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".tmp"))
    }

    /// S3: a value read is bounded. Unknown channels, a file that is too
    /// large and one that isn't text are damaged; a time far past the clock
    /// is an error that names the file, and is never lowered or written
    /// over.
    #[test]
    fn the_update_seen_file_is_bounded_on_read() {
        use std::collections::BTreeMap;
        let root = tempfile::tempdir().unwrap();
        let dd = DataDir::new(root.path().join("data"));
        dd.ensure_root().unwrap();
        let path = dd.root().join("update-seen.json");
        let now = Timestamp::from_unix_seconds(1_796_000_000);
        // At the bound: believed. Past it: an error, the file untouched.
        fs::write(&path, r#"{"stable": 1796086400, "beta": 5}"#).unwrap();
        assert_eq!(
            dd.load_update_seen(now).unwrap(),
            (
                BTreeMap::from([("beta".to_owned(), 5), ("stable".to_owned(), 1_796_086_400)]),
                false
            )
        );
        let ahead = format!(r#"{{"stable": {}, "beta": 5}}"#, u64::MAX);
        fs::write(&path, &ahead).unwrap();
        let e = dd.load_update_seen(now).unwrap_err().to_string();
        assert!(e.contains("ahead of this computer's clock"), "{e}");
        assert!(
            e.contains("check that the computer's clock is correct"),
            "{e}"
        );
        assert!(e.contains("delete update-seen.json"), "{e}");
        assert!(dd.load_update_seen_locked(now).is_err());
        // Recording stops on it too, and never lowers or rewrites it.
        assert!(dd.record_update_seen("beta", 1_796_000_000, now).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), ahead);
        assert_eq!(dd.damaged_files().len(), 0);
        let big = format!(r#"{{"stable": 1796000000{}}}"#, " ".repeat(5000));
        let cases: [&[u8]; 3] = [br#"{"nightly": 1796000000}"#, big.as_bytes(), b"{\xff\xfe}"];
        for (i, damaged_text) in cases.into_iter().enumerate() {
            fs::write(&path, damaged_text).unwrap();
            // A new time each round: the set-aside name is made from it.
            let at = now.plus_seconds(i64::try_from(i).unwrap() + 1);
            assert_eq!(dd.load_update_seen(at).unwrap(), (BTreeMap::new(), true));
            assert_eq!(dd.damaged_files().len(), i + 1);
        }
        // A write never lowers a stored value (other channels are kept).
        fs::write(&path, r#"{"stable": 1796000100, "beta": 1796000200}"#).unwrap();
        dd.record_update_seen("stable", 1_796_000_000, now).unwrap();
        dd.record_update_seen("beta", 1_796_000_300, now).unwrap();
        assert_eq!(
            dd.load_update_seen(now).unwrap().0,
            BTreeMap::from([
                ("beta".to_owned(), 1_796_000_300),
                ("stable".to_owned(), 1_796_000_100)
            ])
        );
        // Writing: an unknown channel, or a time past the bound, is refused.
        assert!(
            dd.record_update_seen("nightly", 1_796_000_000, now)
                .is_err()
        );
        assert!(dd.record_update_seen("stable", 1_796_086_401, now).is_err());
        dd.record_update_seen("stable", 1_796_086_400, now).unwrap();
        assert_eq!(dd.load_update_seen(now).unwrap().0["stable"], 1_796_086_400);
    }

    /// A planted FIFO in place of the record doesn't hang the read, and a
    /// record or directory others can write to is refused.
    #[test]
    fn the_update_seen_file_is_not_waited_on_or_writable_by_others() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        let now = Timestamp::from_unix_seconds(1_796_000_000);
        let dd = DataDir::new(root.path().join("data"));
        dd.ensure_root().unwrap();
        let path = dd.root().join("update-seen.json");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        assert!(dd.load_update_seen(now).is_err());
        fs::remove_file(&path).unwrap();
        fs::write(&path, r#"{"stable": 1795000000}"#).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o664)).unwrap();
        let e = dd.load_update_seen(now).unwrap_err().to_string();
        assert!(e.contains(&format!("chmod 600 {}", path.display())), "{e}");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(dd.load_update_seen(now).is_ok());
        fs::set_permissions(dd.root(), fs::Permissions::from_mode(0o770)).unwrap();
        let e = dd.load_update_seen(now).unwrap_err().to_string();
        assert!(
            e.contains(&format!("chmod 700 {}", dd.root().display())),
            "{e}"
        );
        assert!(
            dd.record_update_seen_if_present("stable", 1_795_000_001, now)
                .is_err()
        );
    }

    /// S4: what is checked before a write is checked on read too: a
    /// symlink for the file or the directory is refused (the owner check
    /// itself needs another user, which a test can't be).
    #[test]
    fn the_update_seen_file_is_checked_on_read_as_on_write() {
        let root = tempfile::tempdir().unwrap();
        let now = Timestamp::from_unix_seconds(1_796_000_000);
        let real = root.path().join("real");
        fs::write(&real, r#"{"stable": 1796000000}"#).unwrap();
        let dd = DataDir::new(root.path().join("data"));
        dd.ensure_root().unwrap();
        std::os::unix::fs::symlink(&real, dd.root().join("update-seen.json")).unwrap();
        assert!(dd.load_update_seen(now).is_err());
        assert!(dd.record_update_seen("stable", 1_796_000_000, now).is_err());

        let link = DataDir::new(root.path().join("link"));
        let target = root.path().join("target");
        fs::create_dir(&target).unwrap();
        std::os::unix::fs::symlink(&target, link.root()).unwrap();
        assert!(link.load_update_seen(now).is_err());
        assert!(
            link.record_update_seen_if_present("stable", 1_796_000_000, now)
                .is_err()
        );
        assert!(!target.join("update-seen.json").exists());
    }

    /// S3: two checks at once don't lose a time, no temporary file is left,
    /// and a check waits for the lock a moment.
    #[test]
    fn recording_the_update_time_is_locked_and_uses_unique_temp_files() {
        let root = tempfile::tempdir().unwrap();
        let dd = std::sync::Arc::new(DataDir::new(root.path().join("data")));
        let now = Timestamp::from_unix_seconds(1_796_000_000);
        dd.ensure_root().unwrap();
        let threads: Vec<_> = (0..8_u64)
            .map(|i| {
                let dd = std::sync::Arc::clone(&dd);
                std::thread::spawn(move || {
                    let channel = if i % 2 == 0 { "stable" } else { "beta" };
                    dd.record_update_seen(channel, 1_795_000_000 + i, now)
                        .unwrap();
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let (seen, _) = dd.load_update_seen(now).unwrap();
        assert_eq!(seen["stable"], 1_795_000_006);
        assert_eq!(seen["beta"], 1_795_000_007);
        assert!(no_temp_files(dd.root()));

        // Held by another check for a moment: waited for.
        let held = lock_file(&dd.update_seen_lock_path()).unwrap().unwrap();
        let waiter = {
            let dd = std::sync::Arc::clone(&dd);
            std::thread::spawn(move || dd.record_update_seen("stable", 1_795_000_100, now))
        };
        std::thread::sleep(std::time::Duration::from_millis(300));
        drop(held);
        waiter.join().unwrap().unwrap();
        assert_eq!(dd.load_update_seen(now).unwrap().0["stable"], 1_795_000_100);
    }

    /// S5: `--check`'s record neither creates the directory nor changes its
    /// mode.
    #[test]
    fn recording_if_present_never_creates_or_changes_the_directory() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        let now = Timestamp::from_unix_seconds(1_796_000_000);
        let dd = DataDir::new(root.path().join("data"));
        assert!(
            !dd.record_update_seen_if_present("stable", 1_795_000_000, now)
                .unwrap()
        );
        assert!(!dd.root().exists());
        fs::create_dir(dd.root()).unwrap();
        fs::set_permissions(dd.root(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            dd.record_update_seen_if_present("stable", 1_795_000_000, now)
                .unwrap()
        );
        assert_eq!(
            fs::metadata(dd.root()).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(dd.load_update_seen(now).unwrap().0["stable"], 1_795_000_000);
    }

    /// A peer file removed while it is read (an unpairing in another
    /// thread or process) reads as no peer, not as an error: a dangling
    /// link stands for one listed, or checked for, and then gone.
    #[test]
    fn a_peer_file_removed_while_read_is_gone_not_an_error() {
        let root = tempfile::tempdir().unwrap();
        let dd = DataDir::new(root.path());
        let peers = dd.peers_dir().unwrap();
        let id: DeviceId = "yVc3nVHCLcWAQ0QTXrpHsYtZfYnIZ1s94HN6rF1Sh0o"
            .parse()
            .unwrap();
        std::os::unix::fs::symlink(peers.join("removed.json"), peers.join(format!("{id}.json")))
            .unwrap();
        assert_eq!(dd.load_peer(&id), Ok(None));
        let (found, warnings) = dd.load_peers();
        assert_eq!(found, Vec::<StoredPeer>::new());
        assert_eq!(warnings, Vec::<String>::new());
        // A save's temporary file (`.<id>.json.<random>.tmp`) is not a peer.
        fs::write(
            peers.join(format!(".{id}.json.0123456789abcdef.tmp")),
            "half written",
        )
        .unwrap();
        assert_eq!(dd.load_peers(), (Vec::new(), Vec::new()));
        // A file that is there but unreadable is still an error.
        fs::remove_file(peers.join(format!("{id}.json"))).unwrap();
        fs::write(peers.join(format!("{id}.json")), "not json").unwrap();
        assert!(dd.load_peer(&id).is_err());
    }

    /// No match among the readable peer files is not "not paired" when
    /// some could not be read: the error names them (#521 review).
    #[test]
    fn find_peer_names_the_peer_files_it_could_not_read() {
        let root = tempfile::tempdir().unwrap();
        let dd = DataDir::new(root.path());
        let peers = dd.peers_dir().unwrap();
        let id: DeviceId = "yVc3nVHCLcWAQ0QTXrpHsYtZfYnIZ1s94HN6rF1Sh0o"
            .parse()
            .unwrap();
        let e = dd.find_peer(id.as_str()).unwrap_err().0;
        assert!(e.starts_with("no paired device matches"), "{e}");
        assert!(!e.contains("could not"), "{e}");
        fs::write(peers.join(format!("{id}.json")), "not json").unwrap();
        let e = dd.find_peer(id.as_str()).unwrap_err().0;
        assert!(e.contains("these could not"), "{e}");
        assert!(e.contains(&format!("{id}.json")), "{e}");
    }

    /// A `peers` folder that can't be listed holds no readable peer, with
    /// a warning; one that does not exist holds none, quietly (#521
    /// review).
    #[test]
    fn a_peers_folder_that_cant_be_listed_warns() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        let dd = DataDir::new(root.path());
        assert_eq!(dd.load_peers(), (Vec::new(), Vec::new()));
        let peers = dd.peers_dir().unwrap();
        fs::set_permissions(&peers, fs::Permissions::from_mode(0o000)).unwrap();
        let listed = fs::read_dir(&peers).is_ok();
        let (found, warnings) = dd.load_peers();
        fs::set_permissions(&peers, fs::Permissions::from_mode(0o700)).unwrap();
        if listed {
            // Permissions don't bind this user (root): nothing to test.
            return;
        }
        assert_eq!(found, Vec::<StoredPeer>::new());
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("can't list the paired devices"),
            "{warnings:?}"
        );
    }

    /// `identity.update {"enc_key"}`: a newer statement replaces the pin;
    /// the pinned statement again changes nothing and is not an error; an
    /// older statement, or one of the pinned time for another key, is
    /// refused and the pin stays.
    #[test]
    fn a_peer_key_update_pins_only_a_newer_statement() {
        use batonly_core::crypto::{DeviceKey, EncKeyStatement};
        use batonly_core::pairing::{Role, SafetyCode};
        let root = tempfile::tempdir().unwrap();
        let dd = DataDir::new(root.path());
        let key = DeviceKey::from_seed(&[8; 32]);
        let now = Timestamp::from_unix_seconds(1_763_000_000);
        let first = StoredPeer {
            record: PeerRecord {
                device_id: key.device_id(),
                name: Some("x".into()),
                enc_key: EncKeyStatement::sign(&key, &[9u8; 32], now),
                relay: "wss://relay.example".into(),
                versions: vec![1],
                features: Vec::new(),
                paired_at: now,
                safety_code: SafetyCode::from_hash(&[0; 64]),
                safety_code_verified: true,
                safety_code_version: 2,
                safety_code_verified_at: None,
                role: Role::Inviter,
                own_device: false,
                joined_by_link: false,
            },
            last_seq_sent: 0,
            last_seq_received: 0,
            seen: Vec::new(),
            peer_paired_at_ms: None,
        };
        let id = first.record.device_id.clone();
        dd.save_peer(&first).unwrap();
        let path = dd.peers_dir().unwrap().join(format!("{id}.json"));
        let before = fs::read(&path).unwrap();

        // The pinned statement, again.
        assert_eq!(
            dd.update_peer_key(&id, &first.record.enc_key.to_value()),
            Ok(PeerKeyUpdate::AlreadyPinned)
        );
        assert_eq!(fs::read(&path).unwrap(), before, "nothing was written");

        // Not newer, and not the pinned one.
        let older = EncKeyStatement::sign(&key, &[9u8; 32], now.plus_seconds(-1));
        let same_time = EncKeyStatement::sign(&key, &[7u8; 32], now);
        for st in [older, same_time] {
            let e = dd.update_peer_key(&id, &st.to_value()).unwrap_err();
            assert!(
                e.to_string()
                    .contains("not newer than the pinned statement"),
                "{e}"
            );
            assert_eq!(fs::read(&path).unwrap(), before, "the pin stays");
        }

        // Newer: pinned.
        let newer = EncKeyStatement::sign(&key, &[7u8; 32], now.plus_seconds(1));
        let PeerKeyUpdate::Pinned(stored) = dd.update_peer_key(&id, &newer.to_value()).unwrap()
        else {
            panic!("a newer statement is pinned");
        };
        assert_eq!(stored.record.enc_key, newer);
        assert_eq!(dd.load_peer(&id).unwrap().unwrap(), *stored);
        // The statement it replaced is now older: refused.
        assert!(
            dd.update_peer_key(&id, &first.record.enc_key.to_value())
                .is_err()
        );
    }
}

/// Windows: another handle on a peer file only delays its removal or
/// replacement, and a read of a file being removed waits it out (#521).
#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use batonly_core::crypto::{DeviceKey, EncKeyStatement};
    use batonly_core::pairing::{Role, SafetyCode};
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::time::{Duration, Instant};

    /// S3, S5, S7: the record of the newest signing time on Windows: written
    /// through a unique temporary file, replacing the file while another
    /// handle holds it open (read, sharing delete), no `.tmp` left, never
    /// lowered, a far-future record an error, and `--check`'s variant
    /// creates nothing.
    #[test]
    fn the_update_seen_record_works_on_windows() {
        let root = tempfile::tempdir().unwrap();
        let now = Timestamp::from_unix_seconds(1_796_000_000);
        let dd = DataDir::new(root.path().join("data"));
        assert!(
            !dd.record_update_seen_if_present("stable", 1_795_000_000, now)
                .unwrap()
        );
        assert!(!dd.root().exists());
        dd.record_update_seen("stable", 1_795_000_000, now).unwrap();
        dd.record_update_seen("stable", 1_794_000_000, now).unwrap();
        // 0x7: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE.
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(0x7)
            .open(dd.root().join("update-seen.json"))
            .unwrap();
        dd.record_update_seen("beta", 1_795_500_000, now).unwrap();
        drop(held);
        let (seen, damaged) = dd.load_update_seen(now).unwrap();
        assert!(!damaged);
        assert_eq!(
            (seen["stable"], seen["beta"]),
            (1_795_000_000, 1_795_500_000)
        );
        assert!(dd.record_update_seen("stable", u64::MAX, now).is_err());
        assert!(
            dd.record_update_seen_if_present("stable", 1_795_000_001, now)
                .unwrap()
        );
        assert!(
            fs::read_dir(dd.root()).unwrap().all(|e| !e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp"))
        );
        // A value far past the clock is an error, not lowered.
        fs::write(
            dd.root().join("update-seen.json"),
            r#"{"stable": 99999999999}"#,
        )
        .unwrap();
        assert!(dd.load_update_seen(now).is_err());
    }

    fn peer(name: &str) -> StoredPeer {
        let key = DeviceKey::from_seed(&[8; 32]);
        let now = Timestamp::from_unix_seconds(1_763_000_000);
        StoredPeer {
            record: PeerRecord {
                device_id: key.device_id(),
                name: Some(name.into()),
                enc_key: EncKeyStatement::sign(&key, &[9u8; 32], now),
                relay: "wss://relay.example".into(),
                versions: vec![1],
                features: Vec::new(),
                paired_at: now,
                safety_code: SafetyCode::from_hash(&[0; 64]),
                safety_code_verified: true,
                safety_code_version: 2,
                safety_code_verified_at: None,
                role: Role::Inviter,
                own_device: false,
                joined_by_link: false,
            },
            last_seq_sent: 0,
            last_seq_received: 0,
            seen: Vec::new(),
            peer_paired_at_ms: None,
        }
    }

    /// An outside reader that doesn't share deleting (some scanners open
    /// files so): a rename or delete of the file fails while it is open.
    fn hold(path: &Path) -> fs::File {
        let f = fs::OpenOptions::new()
            .read(true)
            .share_mode(0x1)
            .open(path)
            .unwrap();
        let refused = fs::remove_file(path).unwrap_err().raw_os_error();
        assert!(
            refused.is_some_and(fsretry::is_windows_busy_code),
            "{refused:?}"
        );
        f
    }

    fn release_after(f: fs::File, ms: u64) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(ms));
            drop(f);
        })
    }

    #[test]
    fn a_removal_waits_out_a_reader_that_lets_go() {
        let root = tempfile::tempdir().unwrap();
        let dd = DataDir::new(root.path());
        let p = peer("b");
        let path = dd.save_peer(&p).unwrap();
        let t = release_after(hold(&path), 150);
        assert_eq!(dd.remove_peer(&p.record.device_id), Ok(true));
        t.join().unwrap();
        assert_eq!(dd.load_peer(&p.record.device_id), Ok(None));
    }

    #[test]
    fn a_replace_waits_out_a_reader_that_lets_go() {
        let root = tempfile::tempdir().unwrap();
        let dd = DataDir::new(root.path());
        let path = dd.save_peer(&peer("old")).unwrap();
        let t = release_after(hold(&path), 150);
        let new = peer("new");
        dd.save_peer(&new).unwrap();
        t.join().unwrap();
        assert_eq!(dd.load_peer(&new.record.device_id), Ok(Some(new)));
        let left: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left.len(), 1, "no temporary file left: {left:?}");
    }

    #[test]
    fn a_reader_held_past_the_retries_fails_the_removal_clearly() {
        let root = tempfile::tempdir().unwrap();
        let dd = DataDir::new(root.path());
        let p = peer("b");
        let path = dd.save_peer(&p).unwrap();
        let held = hold(&path);
        let started = Instant::now();
        let e = dd.remove_peer(&p.record.device_id).unwrap_err();
        assert!(started.elapsed() >= Duration::from_millis(800), "retried");
        assert!(e.0.contains(&path.display().to_string()), "{e}");
        assert!(dd.load_peer(&p.record.device_id).unwrap().is_some(), "kept");
        drop(held);
        assert_eq!(dd.remove_peer(&p.record.device_id), Ok(true));
    }

    /// The race seen in CI: B removes the file while its own reload holds
    /// it open (sharing deleting, as every Batonly reader does), and a
    /// read in between finds it delete pending. `load_peer` waits it out
    /// and reads it as gone; `load_peers` doesn't wait, and skips it.
    ///
    /// `fs::remove_file` may use POSIX delete semantics, under which the
    /// name goes at once and nothing is pending; a delete-on-close handle
    /// always leaves the old kind, so the state here is certain.
    #[test]
    fn a_peer_file_being_removed_reads_as_gone() {
        const DELETE: u32 = 0x0001_0000;
        const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
        let root = tempfile::tempdir().unwrap();
        let dd = DataDir::new(root.path());
        let p = peer("b");
        let path = dd.save_peer(&p).unwrap();
        let reader = fsretry::open_read(&path).unwrap();
        drop(
            fs::OpenOptions::new()
                .access_mode(DELETE)
                .share_mode(0x1 | 0x2 | 0x4)
                .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
                .open(&path)
                .unwrap(),
        );
        assert_eq!(
            fs::File::open(&path).unwrap_err().raw_os_error(),
            Some(fsretry::ERROR_ACCESS_DENIED),
            "delete pending while the reader is open"
        );
        let started = Instant::now();
        let (found, warnings) = dd.load_peers();
        // `load_peers` doesn't wait the file out. The reader is still held,
        // so waiting would spend the whole retry budget (the sum of
        // `fsretry::DELAYS`, 910 ms) and still fail; half of it is a bound
        // a loaded runner meets (a fixed 100 ms bound did not, in CI).
        let budget: Duration = batonly_core::fsretry::DELAYS.iter().sum();
        assert!(
            started.elapsed() < budget / 2,
            "no retry: {:?}",
            started.elapsed()
        );
        assert_eq!(found, Vec::<StoredPeer>::new());
        assert!(
            warnings.len() == 1 && warnings[0].contains("in use"),
            "{warnings:?}"
        );
        let started = Instant::now();
        let t = release_after(reader, 150);
        assert_eq!(dd.load_peer(&p.record.device_id), Ok(None));
        assert!(
            started.elapsed() >= Duration::from_millis(100),
            "waited for the reader: {:?}",
            started.elapsed()
        );
        t.join().unwrap();
        assert!(!path.exists());
        let (found, warnings) = dd.load_peers();
        assert!(found.is_empty() && warnings.is_empty(), "{warnings:?}");
    }
}

/// Audit CN-15: where a Windows data directory counts as exposed.
#[cfg(test)]
mod profile_tests {
    use super::*;

    /// With no `USERPROFILE` (a service's empty environment), the
    /// account's own profile is used.
    #[test]
    fn the_profile_falls_back_to_the_accounts_own() {
        let here = std::env::current_dir().unwrap();
        let set = |v: &'static str| move |k: &str| (k == "USERPROFILE").then(|| v.into());
        assert_eq!(
            profile_from(set("C:/Users/Robin"), || Some(here.clone())),
            Some(PathBuf::from("C:/Users/Robin"))
        );
        assert_eq!(
            profile_from(set(""), || Some(here.clone())),
            Some(here.clone())
        );
        assert_eq!(
            profile_from(|_| None, || Some(here.clone())),
            Some(here.clone())
        );
        assert_eq!(profile_from(|_| None, || Some(PathBuf::from("rel"))), None);
        assert_eq!(profile_from(|_| None, || None), None);
    }

    /// The CI case: a folder inside the profile, possibly spelled with 8.3
    /// short names (as `%TEMP%` is for NETWORK SERVICE), isn't exposed; and
    /// a folder that doesn't exist yet is judged by its existing parent.
    #[cfg(windows)]
    #[test]
    fn a_temp_folder_inside_the_profile_is_not_exposed() {
        let Some(profile) = std::env::var_os("USERPROFILE") else {
            return;
        };
        let tmp = tempfile::tempdir_in(&profile).unwrap();
        assert!(!exposed_outside_profile(tmp.path()));
        assert!(!exposed_outside_profile(
            &tmp.path().join("not-yet").join("deeper")
        ));
    }

    /// A junction from outside the profile into it (as another user could
    /// plant at `C:\batonly`) is still exposed: the spelled path is outside.
    /// `mklink /J` needs no admin rights.
    #[cfg(windows)]
    #[test]
    fn a_junction_from_outside_into_the_profile_is_exposed() {
        let Some(profile) = std::env::var_os("USERPROFILE") else {
            return;
        };
        let target = tempfile::tempdir_in(&profile).unwrap();
        let outside = tempfile::tempdir_in(std::env::var_os("SystemDrive").map_or_else(
            || std::path::PathBuf::from(r"C:\"),
            |d| std::path::PathBuf::from(format!("{}\\", d.to_string_lossy())),
        ));
        // Not every runner lets a test write at the drive root.
        let Ok(outside) = outside else {
            return;
        };
        if outside_profile(
            &outside.path().to_string_lossy(),
            Some(&std::path::Path::new(&profile).to_string_lossy()),
        ) {
            let link = outside.path().join("j");
            let made = std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(&link)
                .arg(target.path())
                .status()
                .is_ok_and(|s| s.success());
            if made {
                assert!(exposed_outside_profile(&link.join("batonly")));
            }
        }
    }

    /// Review m3, audit CN-15: on Windows the data directory's files are as
    /// private as their folder.
    #[test]
    fn a_windows_data_dir_outside_the_profile_is_flagged() {
        let profile = Some(r"C:\Users\Robin");
        for inside in [
            r"C:\Users\Robin\.config\batonly",
            r"c:\users\robin\.config\batonly\",
            r"C:/Users/Robin/AppData/Roaming/batonly",
            r"\\?\C:\Users\Robin\.config\batonly",
            r"C:\Users\Robin",
        ] {
            assert!(!outside_profile(inside, profile), "{inside}");
        }
        // A network share's long form matches its plain form.
        assert!(!outside_profile(
            r"\\?\UNC\srv\share\Robin\.config\batonly",
            Some(r"\\srv\share\Robin")
        ));
        assert!(outside_profile(
            r"\\?\UNC\srv\share\Robin\.config\batonly",
            Some(r"\\srv\share\Robin2")
        ));
        for outside in [
            r"C:\batonly",
            r"C:\Users\Robin2\.config\batonly",
            r"C:\Users\Public\batonly",
            r"D:\Users\Robin\batonly",
            r"C:\Windows\Temp\.config\batonly",
        ] {
            assert!(outside_profile(outside, profile), "{outside}");
        }
        // No profile known (the `temp_dir()` fallback): assume the worst.
        assert!(outside_profile(r"C:\Users\Robin\.config\batonly", None));
        assert!(outside_profile(r"C:\x", Some("")));
        // Elsewhere the file's mode does the work.
        #[cfg(not(windows))]
        assert!(!exposed_outside_profile(Path::new("/srv/batonly")));
    }
}

/// #395, #396: where the connector's data directory is when none is given.
#[cfg(test)]
mod provider_root_tests {
    use super::*;

    /// A config probe over the roots named.
    fn configs(roots: &[PathBuf]) -> impl Fn(&Path) -> bool + '_ {
        move |r| roots.iter().any(|c| c == r)
    }

    fn resolve(
        env: Option<&str>,
        home: &Path,
        has: impl Fn(&Path) -> bool,
    ) -> Result<ProviderRoot, DataDirError> {
        resolve_provider_root(env.map(Into::into), home, |r| Ok(has(r)))
    }

    /// A probe that fails is an error, never "no connector here".
    #[test]
    fn a_probe_that_fails_is_an_error() {
        let home = PathBuf::from("/home/b");
        let legacy = home.join(".config").join("batonly");
        let e = resolve_provider_root(None, &home, |r| {
            if r == legacy {
                Err(DataDirError("denied".into()))
            } else {
                Ok(false)
            }
        })
        .unwrap_err();
        assert_eq!(e.0, "denied");
        // The override never probes.
        let r = resolve_provider_root(Some("/d".into()), &home, |_| {
            Err(DataDirError("probed".into()))
        });
        assert!(r.is_ok(), "{r:?}");
    }

    /// A connector run with `--config FILE` elsewhere has no
    /// `connector.toml` in its root, but its task store is there: it keeps
    /// the old root.
    #[test]
    fn on_disk_a_task_store_alone_marks_a_legacy_connector() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let legacy = home.join(".config").join("batonly");
        fs::create_dir_all(legacy.join("connector")).unwrap();
        assert!(!has_connector_state(&legacy).unwrap());
        fs::write(connector_tasks_path(&legacy), "").unwrap();
        assert!(has_connector_state(&legacy).unwrap());
        let r = resolve_provider_root(None, home, has_connector_state).unwrap();
        assert_eq!(
            (r.root.as_path(), r.source),
            (legacy.as_path(), ProviderRootSource::Legacy)
        );
        // With a task store in the provider root too: refused.
        let provider = provider_dir_under(home);
        fs::create_dir_all(provider.join("connector")).unwrap();
        fs::write(connector_tasks_path(&provider), "").unwrap();
        let e = resolve_provider_root(None, home, has_connector_state).unwrap_err();
        assert!(e.0.contains("won't pick"), "{e}");
    }

    /// Identity and peers alone (a B that paired but never set a connector
    /// up) are not a connector's: the new root is used.
    #[test]
    fn on_disk_identity_and_peers_alone_are_not_a_connector() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let legacy = home.join(".config").join("batonly");
        fs::create_dir_all(legacy.join("keys")).unwrap();
        fs::create_dir_all(legacy.join("peers")).unwrap();
        fs::write(legacy.join("peers").join("x.json"), "{}").unwrap();
        let r = resolve_provider_root(None, home, has_connector_state).unwrap();
        assert_eq!(r.source, ProviderRootSource::Provider);
        assert_eq!(r.root, provider_dir_under(home));
    }

    /// A connector folder this user can't look into is an error, not "no
    /// connector": that connector would otherwise get an empty new root.
    #[cfg(unix)]
    #[test]
    fn on_disk_an_unreadable_connector_folder_is_an_error() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let legacy = home.join(".config").join("batonly");
        let cdir = legacy.join("connector");
        fs::create_dir_all(&cdir).unwrap();
        fs::write(connector_config_path(&legacy), "").unwrap();
        fs::set_permissions(&cdir, fs::Permissions::from_mode(0o000)).unwrap();
        // Root can look anyway: nothing to test then.
        let blocked = fs::symlink_metadata(connector_config_path(&legacy)).is_err();
        let got = has_connector_state(&legacy);
        let resolved = resolve_provider_root(None, home, has_connector_state);
        fs::set_permissions(&cdir, fs::Permissions::from_mode(0o700)).unwrap();
        if blocked {
            let e = got.unwrap_err();
            assert!(e.0.contains("can't tell"), "{e}");
            assert!(resolved.is_err(), "{resolved:?}");
        } else {
            assert!(got.unwrap());
        }
    }

    /// A `connector` that is a file, not a folder, holds no state.
    #[test]
    fn on_disk_a_connector_file_is_no_state() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("connector"), "").unwrap();
        assert!(!has_connector_state(tmp.path()).unwrap());
    }

    /// The provider default is `batonly-provider` beside the app's
    /// `batonly`, never inside it, on macOS, Linux and Windows home shapes.
    #[test]
    fn a_fresh_install_gets_the_sibling_on_every_platform_shape() {
        for home in ["/Users/b", "/home/b", r"C:\Users\b"] {
            let home = PathBuf::from(home);
            let r = resolve(None, &home, |_| false).unwrap();
            assert_eq!(r.source, ProviderRootSource::Provider);
            assert!(r.root.is_absolute(), "{}", r.root.display());
            let want = home.join(".config").join("batonly-provider");
            assert!(
                r.root.ends_with(&want),
                "{} vs {}",
                r.root.display(),
                want.display()
            );
            let app = std::path::absolute(home.join(".config").join("batonly")).unwrap();
            assert!(!r.root.starts_with(&app), "{}", r.root.display());
            assert_eq!(r.root.parent(), app.parent());
            assert_eq!(r.notice(), None);
        }
    }

    #[test]
    fn a_legacy_connector_keeps_the_old_root_with_one_notice() {
        let home = PathBuf::from("/home/b");
        let legacy = home.join(".config").join("batonly");
        let r = resolve(None, &home, configs(std::slice::from_ref(&legacy))).unwrap();
        assert_eq!(r.source, ProviderRootSource::Legacy);
        assert!(r.root.ends_with(&legacy));
        let n = r.notice().unwrap();
        assert!(!n.contains('\n'), "{n}");
        assert!(
            n.contains("Nothing was moved") && n.contains("batonly-provider"),
            "{n}"
        );
    }

    #[test]
    fn a_provider_config_alone_is_used() {
        let home = PathBuf::from("/Users/b");
        let provider = home.join(".config").join("batonly-provider");
        let r = resolve(None, &home, configs(std::slice::from_ref(&provider))).unwrap();
        assert_eq!(r.source, ProviderRootSource::Provider);
        assert!(r.root.ends_with(&provider));
    }

    #[test]
    fn two_connector_configs_are_an_error_never_a_pick() {
        let home = PathBuf::from("/Users/b");
        let both = [
            home.join(".config").join("batonly"),
            home.join(".config").join("batonly-provider"),
        ];
        let e = resolve(None, &home, configs(&both)).unwrap_err();
        assert!(e.0.contains("won't pick"), "{e}");
        assert!(e.0.contains("batonly-provider"), "{e}");
    }

    #[test]
    fn the_override_wins_over_both_configs_and_is_made_absolute() {
        let home = PathBuf::from("/Users/b");
        let both = [
            home.join(".config").join("batonly"),
            home.join(".config").join("batonly-provider"),
        ];
        let r = resolve(Some("rel/data"), &home, configs(&both)).unwrap();
        assert_eq!(r.source, ProviderRootSource::Override);
        assert_eq!(
            r.root,
            std::env::current_dir().unwrap().join("rel").join("data")
        );
        let abs = std::env::temp_dir().join("bt-override");
        let r = resolve(abs.to_str(), &home, |_| false).unwrap();
        assert_eq!((r.root, r.source), (abs, ProviderRootSource::Override));
        // An empty override names no folder: an error, not a default.
        assert!(resolve(Some(""), &home, |_| false).is_err());
    }

    /// On disk: a stray `batonly-provider` doesn't move a legacy connector;
    /// only a config there counts.
    #[test]
    fn on_disk_a_stray_provider_dir_keeps_the_legacy_root() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let probe = |r: &Path| has_connector_state(r).unwrap();
        let legacy = home.join(".config").join("batonly");
        let provider = home.join(".config").join(PROVIDER_DIR_NAME);
        let at = |root: &Path, source| {
            let r = resolve(None, home, probe).unwrap();
            assert_eq!((r.root.as_path(), r.source), (root, source));
        };
        // Fresh: nothing on disk.
        at(&provider, ProviderRootSource::Provider);
        // The app's own folder (keys, no connector) is not a connector's.
        fs::create_dir_all(legacy.join("keys")).unwrap();
        at(&provider, ProviderRootSource::Provider);
        // A connector set up before #396.
        fs::create_dir_all(legacy.join("connector")).unwrap();
        fs::write(connector_config_path(&legacy), "").unwrap();
        at(&legacy, ProviderRootSource::Legacy);
        // A stray provider folder, even with a connector folder: no change.
        fs::create_dir_all(provider.join("connector")).unwrap();
        at(&legacy, ProviderRootSource::Legacy);
        // A config there too: refused.
        fs::write(connector_config_path(&provider), "").unwrap();
        assert!(resolve(None, home, probe).is_err());
        // The user moved the old one away: the provider one is used.
        fs::remove_file(connector_config_path(&legacy)).unwrap();
        at(&provider, ProviderRootSource::Provider);
    }

    #[test]
    fn the_config_path_is_the_connectors() {
        assert_eq!(
            connector_config_path(Path::new("/d")),
            Path::new("/d").join("connector").join("connector.toml")
        );
    }
}
