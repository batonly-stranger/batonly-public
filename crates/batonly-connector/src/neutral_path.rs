//! The neutral path (#395): what a runtime is told about where the connector's
//! data lives never shows B's login name.
//!
//! The connector's data directory is under B's home by default
//! (`~/.config/batonly-provider`), so every path a runtime shows its model
//! (Hermes: `HOME`, the working directory, the scratch and profile
//! directories) carries B's login name. The data stays where it is (the
//! #833 resolver is unchanged). What changes is the string handed to the
//! runtime: an alias, a folder of its own that the connector creates and
//! that resolves to the data directory (a symlink on Unix, a junction on
//! Windows; no root, no admin). The connector keeps using the real path for
//! everything it does itself.
//!
//! An alias is a new thing the connector trusts, so it is checked, not
//! assumed: [`Alias::verify`] resolves it and compares the answer with the
//! data directory, and the owner and the folder it sits in are checked too.
//! A swapped alias would point the shared agent's workspace at another of
//! B's directories, so it is refused ([`NeutralError::Tampered`]) at every
//! start and in every live check, never repaired in place. What the
//! connector cannot create (no writable place) is [`NeutralError::Unavailable`]:
//! `auto` then goes on to the next place and, when none works, the caller
//! starts without an alias and says so; an explicit directory never falls
//! back.
//!
//! Where the alias goes, for `neutral_path = "auto"`, first one that works:
//! 1. Unix: `/srv/batonly/provider`, only if B already made it (it needs
//!    root) and it is the data directory.
//! 2. A folder beside the data directory, only if the path of that folder
//!    shows none of [`Names`] (a data directory under the home does not
//!    qualify: the home is the login name).
//! 3. macOS `/Users/Shared`; other Unix `$XDG_RUNTIME_DIR`, else a private
//!    `/tmp/batonly-provider-<uid>`. Windows has no shared place: a folder
//!    like `C:\Users\Public` is writable by other interactive users, who
//!    could swap a junction between two checks, and the connector cannot
//!    read an owner or an ACL without a Win32 call. So on Windows `auto`
//!    uses only a folder beside the data directory that shows no name (and
//!    otherwise the caller starts without an alias, with a warning), and any
//!    folder an alias goes in (`auto` or explicit) is checked once, when the
//!    alias is made or found: its DACL (`icacls /save`, read as SDDL) must
//!    give no write, delete or ACL-change right to anyone but SYSTEM,
//!    Administrators, the creator owner and the connector's own account
//!    ([`sddl_writable_by_others`]). The owner of the folder and of the
//!    junction is not read on Windows, and the live checks there are the
//!    resolve-and-compare only.
//!
//! The alias is named `batonly-provider-<8 hex>`, the hex taken from the
//! data directory's path, so two connectors (or a moved data directory)
//! never share one. The name is predictable: another user of a shared
//! machine can make `/Users/Shared/batonly-provider-<hex>` (or the private
//! `/tmp` folder) first. The connector then refuses to start with a
//! [`NeutralError::Tampered`] message (the safe direction), and B, who
//! cannot remove another user's entry from a sticky folder, needs an
//! administrator to, or sets `neutral_path` to another place.

use std::path::{Path, PathBuf};

use crate::runtime::hermes::profile::without_verbatim;

/// The alias's name, before the suffix taken from the data directory.
pub const ALIAS_STEM: &str = "batonly-provider";

/// The alias B may have made by hand (Unix; `/srv` needs root).
#[cfg(unix)]
pub const PREMADE_ALIAS: &str = "/srv/batonly/provider";

/// `[runtime] neutral_path`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum NeutralSetting {
    /// Pick a place ([the module docs](self)); the default.
    #[default]
    Auto,
    /// No alias: runtimes are told the real path (B opted out).
    Off,
    /// The alias is exactly this absolute path (a symlink or junction the
    /// connector creates, or one B made that resolves to the data
    /// directory). Never falls back.
    Path(PathBuf),
}

impl NeutralSetting {
    /// `auto`, `off`, or an absolute path.
    ///
    /// # Errors
    ///
    /// A relative path, or one with the list separator in it
    /// (`GIT_CEILING_DIRECTORIES` cannot carry it).
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "auto" => Ok(Self::Auto),
            "off" => Ok(Self::Off),
            p => {
                let path = PathBuf::from(p);
                if !path.is_absolute() {
                    return Err(format!(
                        "neutral_path must be \"auto\", \"off\" or an absolute path, not {p:?}"
                    ));
                }
                check_path_text(&path).map_err(|e| e.to_string())?;
                Ok(Self::Path(path))
            }
        }
    }

    /// The text [`Self::parse`] reads.
    #[must_use]
    pub fn as_text(&self) -> String {
        match self {
            Self::Auto => "auto".into(),
            Self::Off => "off".into(),
            Self::Path(p) => p.to_string_lossy().into_owned(),
        }
    }

    /// Whether this is the default.
    #[must_use]
    pub fn is_auto(&self) -> bool {
        *self == Self::Auto
    }
}

impl serde::Serialize for NeutralSetting {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.as_text())
    }
}

impl<'de> serde::Deserialize<'de> for NeutralSetting {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Why there is no (usable) alias.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NeutralError {
    /// None could be made here: the caller may start without one, with a
    /// warning ([`NeutralSetting::Auto`] only).
    #[error("{0}")]
    Unavailable(String),
    /// An alias exists and is not what the connector made, or no longer
    /// resolves to the data directory, or its owner or folder is not B's.
    /// Never repaired; the start (or the live check) is refused.
    #[error("{0}")]
    Tampered(String),
}

/// Words a neutral path must not show: B's login name and the computer
/// name. Lower case; matched as substrings of the whole path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Names {
    words: Vec<String>,
}

/// Words shorter than this are not looked for (they would match anywhere).
const MIN_WORD: usize = 3;

impl Names {
    /// These words (any case).
    #[must_use]
    pub fn from_words<I, S>(words: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut v: Vec<String> = Vec::new();
        for w in words {
            let w = w.as_ref().trim().to_lowercase();
            if w.chars().count() >= MIN_WORD && !v.contains(&w) {
                v.push(w);
            }
        }
        Self { words: v }
    }

    /// This process's account: `USER`, `LOGNAME`, `USERNAME`, the account
    /// database's name for the user, and the home directory's last name.
    /// (The computer name is the doctor's job, #395 PR 6.)
    #[must_use]
    pub fn gather() -> Self {
        let mut words: Vec<String> = ["USER", "LOGNAME", "USERNAME", "HOSTNAME", "COMPUTERNAME"]
            .iter()
            .filter_map(|k| std::env::var(k).ok())
            .collect();
        #[cfg(unix)]
        if let Ok(Some(u)) = nix::unistd::User::from_uid(nix::unistd::Uid::effective()) {
            words.push(u.name);
        }
        // An empty `HOME` must not hide `USERPROFILE` (R7's own lookup).
        let home = crate::runtime::r7_home(|k| std::env::var_os(k));
        if let Some(n) = home
            .as_deref()
            .map(Path::new)
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
        {
            words.push(n.to_owned());
        }
        Self::from_words(words)
    }

    /// The words `path` shows (empty: it is neutral).
    #[must_use]
    pub fn shown_in(&self, path: &Path) -> Vec<&str> {
        let text = path.to_string_lossy().to_lowercase();
        self.words
            .iter()
            .filter(|w| text.contains(w.as_str()))
            .map(String::as_str)
            .collect()
    }
}

/// The list separator of `GIT_CEILING_DIRECTORIES`, which cannot be escaped.
const LIST_SEP: char = if cfg!(windows) { ';' } else { ':' };

fn check_path_text(p: &Path) -> Result<(), NeutralError> {
    if p.to_string_lossy().contains(LIST_SEP) {
        return Err(NeutralError::Unavailable(format!(
            "the neutral path {} has {LIST_SEP:?} in it (a list separator)",
            p.display()
        )));
    }
    Ok(())
}

/// An alias that is in place: the link, and the data directory it resolves
/// to. [`Self::verify`] re-checks both; make it part of every start and every
/// live check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alias {
    link: PathBuf,
    /// The data directory, resolved.
    target: PathBuf,
    /// The data directory as the connector spelled it (not resolved), for
    /// mapping the paths it holds.
    given: PathBuf,
    kind: Kind,
}

/// Who made the link, which sets how strictly it is compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The connector made it: a link whose text is the resolved data
    /// directory, owned by B.
    Made,
    /// B made it (a link of any shape): it must resolve to the same
    /// directory as the data directory, owned by B or root.
    Premade,
}

impl Alias {
    /// The alias path runtimes are told.
    #[must_use]
    pub fn link(&self) -> &Path {
        &self.link
    }

    /// The data directory, resolved.
    #[must_use]
    pub fn target(&self) -> &Path {
        &self.target
    }

    /// `real` (a path under the data directory) as a runtime is told it: the
    /// same path under the alias. `None` when it is not under the data
    /// directory.
    #[must_use]
    pub fn visible(&self, real: &Path) -> Option<PathBuf> {
        let real = without_verbatim(real);
        let rest = real
            .strip_prefix(&self.target)
            .or_else(|_| real.strip_prefix(&self.given))
            .ok()?;
        Some(self.link.join(rest))
    }

    /// Check that the alias is still the one that was made.
    ///
    /// # Errors
    ///
    /// [`NeutralError::Tampered`] when it is gone, no longer a link, no
    /// longer resolves to the data directory, or is not owned by B; or the
    /// folder it sits in lets another user replace it.
    pub fn verify(&self) -> Result<(), NeutralError> {
        self.verify_with(Owners::all(own_uid()))
    }

    /// [`Self::verify`] with the user each of the three must belong to (the
    /// tests give one of them another, to see each check alone).
    fn verify_with(&self, uid: Owners) -> Result<(), NeutralError> {
        let bad = |why: String| {
            NeutralError::Tampered(format!(
                "the neutral path {} {why}; the connector will not tell the runtime to use it (remove it to have the connector make a new one)",
                self.link.display()
            ))
        };
        let meta = std::fs::symlink_metadata(&self.link)
            .map_err(|e| bad(format!("cannot be read ({e})")))?;
        self.check_link_owner(&meta, uid.link).map_err(bad)?;
        // Resolve it and compare: the one check that sees a swap, a
        // dangling link, a link through another link.
        let resolved = std::fs::canonicalize(&self.link)
            .map(|p| without_verbatim(&p))
            .map_err(|e| bad(format!("does not resolve ({e})")))?;
        if !same_dir(&resolved, &self.target) {
            return Err(bad(format!(
                "resolves to {}, not to the connector's data directory",
                resolved.display()
            )));
        }
        #[cfg(unix)]
        if self.kind == Kind::Made {
            let text =
                std::fs::read_link(&self.link).map_err(|e| bad(format!("cannot be read ({e})")))?;
            if text != self.target {
                return Err(bad(format!(
                    "points at {}, not at the connector's data directory",
                    text.display()
                )));
            }
        }
        // A directory the data directory sits in may be anyone's to
        // change; the data directory itself is B's.
        let data = std::fs::metadata(&self.target)
            .map_err(|e| bad(format!("has a data directory that cannot be read ({e})")))?;
        check_owner(&data, uid.data, false)
            .map_err(|why| bad(format!("has a data directory {why}")))?;
        if let Some(parent) = self.link.parent() {
            check_parent(parent, uid.parent).map_err(bad)?;
        }
        Ok(())
    }
}

impl Alias {
    /// The link belongs to B; a link B made (not the connector) may also be
    /// root's.
    fn check_link_owner(&self, meta: &std::fs::Metadata, uid: Owner) -> Result<(), String> {
        check_owner(meta, uid, self.kind == Kind::Premade)
    }
}

/// Resolved paths compare equal, ignoring case on Windows.
fn same_dir(a: &Path, b: &Path) -> bool {
    if cfg!(windows) {
        a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
    } else {
        a == b
    }
}

/// The user a link, the data directory or a folder must belong to. Tests
/// give another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner(u32);

/// The user each of the three checks of [`Alias::verify`] expects.
#[derive(Debug, Clone, Copy)]
struct Owners {
    link: Owner,
    data: Owner,
    parent: Owner,
}

impl Owners {
    fn all(o: Owner) -> Self {
        Self {
            link: o,
            data: o,
            parent: o,
        }
    }
}

fn own_uid() -> Owner {
    #[cfg(unix)]
    {
        Owner(rustix::process::geteuid().as_raw())
    }
    #[cfg(not(unix))]
    {
        Owner(0)
    }
}

/// `meta`'s owner is `uid` (or root, with `allow_root`). Windows: nothing
/// is checked here (the resolve-and-compare is the guard there; the
/// owner of a junction is not read).
#[cfg_attr(not(unix), allow(unused_variables, clippy::unnecessary_wraps))]
fn check_owner(meta: &std::fs::Metadata, uid: Owner, allow_root: bool) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = meta.uid();
        if owner != uid.0 && !(allow_root && owner == 0) {
            return Err(format!(
                "is owned by user {owner}, not by the connector's user"
            ));
        }
    }
    Ok(())
}

/// The folder the alias sits in must not let another user replace it:
/// owned by B or root, and not writable by group or others unless sticky
/// (`/Users/Shared`, `/tmp`: a sticky folder lets only the owner of an entry
/// remove it).
#[cfg_attr(not(unix), allow(unused_variables, clippy::unnecessary_wraps))]
fn check_parent(parent: &Path, uid: Owner) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(parent)
            .map_err(|e| format!("sits in {}, which cannot be read ({e})", parent.display()))?;
        if m.uid() != uid.0 && m.uid() != 0 {
            return Err(format!(
                "sits in {}, which belongs to user {}",
                parent.display(),
                m.uid()
            ));
        }
        let mode = m.mode();
        if mode & 0o022 != 0 && mode & 0o1000 == 0 {
            return Err(format!(
                "sits in {}, which other users can write to (and without the sticky bit)",
                parent.display()
            ));
        }
    }
    Ok(())
}

/// The suffix that tells data directories apart: 8 hex of the SHA-256 of
/// the resolved path.
fn suffix(target: &Path) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    let d = Sha256::digest(target.to_string_lossy().as_bytes());
    d[..4].iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Make (or check) the alias for `data_dir`.
///
/// `Ok(None)` for [`NeutralSetting::Off`]. Otherwise the alias that was
/// made or found, verified.
///
/// # Errors
///
/// [`NeutralError::Tampered`] when something is in the alias's place that is
/// not ours (stop, in every setting). [`NeutralError::Unavailable`] when no
/// place works; [`NeutralSetting::Auto`] has tried them all by then.
pub fn establish(
    setting: &NeutralSetting,
    data_dir: &Path,
    names: &Names,
) -> Result<Option<Alias>, NeutralError> {
    let unavailable = NeutralError::Unavailable;
    if *setting == NeutralSetting::Off {
        return Ok(None);
    }
    let given = without_verbatim(data_dir);
    if !given.is_absolute() {
        return Err(unavailable(format!(
            "the data directory {} is not an absolute path",
            given.display()
        )));
    }
    let target = std::fs::canonicalize(&given)
        .map(|p| without_verbatim(&p))
        .map_err(|e| unavailable(format!("cannot resolve {} ({e})", given.display())))?;
    if !target.is_dir() {
        return Err(unavailable(format!(
            "{} is not a directory",
            target.display()
        )));
    }
    let candidates = match setting {
        NeutralSetting::Path(p) => vec![Candidate::explicit(p.clone())],
        NeutralSetting::Auto => auto_candidates(&target, names),
        NeutralSetting::Off => Vec::new(),
    };
    let mut why = Vec::new();
    for c in candidates {
        match try_candidate(&c, &given, &target, names) {
            Ok(alias) => return Ok(Some(alias)),
            // Never past a swapped or foreign alias.
            Err(e @ NeutralError::Tampered(_)) => return Err(e),
            Err(NeutralError::Unavailable(w)) => {
                if c.explicit {
                    return Err(NeutralError::Unavailable(w));
                }
                why.push(w);
            }
        }
    }
    Err(unavailable(format!(
        "no place for a neutral path worked: {}",
        why.join("; ")
    )))
}

/// One place to try.
struct Candidate {
    /// The alias path; `None` until the folder it goes in is made.
    link: Option<PathBuf>,
    /// The folder to make private first (Unix `/tmp` fallback).
    private_dir: Option<PathBuf>,
    /// The name inside `private_dir` or the parent chosen at try time.
    leaf_in: Option<PathBuf>,
    explicit: bool,
    premade_only: bool,
}

impl Candidate {
    fn explicit(link: PathBuf) -> Self {
        Self {
            link: Some(link),
            private_dir: None,
            leaf_in: None,
            explicit: true,
            premade_only: false,
        }
    }

    fn in_dir(dir: PathBuf) -> Self {
        Self {
            link: None,
            private_dir: None,
            leaf_in: Some(dir),
            explicit: false,
            premade_only: false,
        }
    }
}

fn auto_candidates(target: &Path, names: &Names) -> Vec<Candidate> {
    let mut v = Vec::new();
    #[cfg(unix)]
    v.push(Candidate {
        link: Some(PathBuf::from(PREMADE_ALIAS)),
        private_dir: None,
        leaf_in: None,
        explicit: false,
        premade_only: true,
    });
    // Beside the data directory, if that place shows no name.
    if let Some(parent) = target.parent()
        && names.shown_in(parent).is_empty()
    {
        v.push(Candidate::in_dir(parent.to_path_buf()));
    }
    #[cfg(target_os = "macos")]
    v.push(Candidate::in_dir(PathBuf::from("/Users/Shared")));
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(x) = std::env::var_os("XDG_RUNTIME_DIR").filter(|x| !x.is_empty()) {
            v.push(Candidate::in_dir(PathBuf::from(x)));
        }
        let uid = rustix::process::geteuid().as_raw();
        v.push(Candidate {
            link: None,
            private_dir: Some(std::env::temp_dir().join(format!("{ALIAS_STEM}-{uid}"))),
            leaf_in: None,
            explicit: false,
            premade_only: false,
        });
    }
    v
}

fn try_candidate(
    c: &Candidate,
    given: &Path,
    target: &Path,
    names: &Names,
) -> Result<Alias, NeutralError> {
    let unavailable = NeutralError::Unavailable;
    let link = match (&c.link, &c.private_dir, &c.leaf_in) {
        (Some(l), _, _) => l.clone(),
        (None, Some(dir), _) => {
            make_private_dir(dir)?;
            dir.join(format!("{ALIAS_STEM}-{}", suffix(target)))
        }
        (None, None, Some(dir)) => dir.join(format!("{ALIAS_STEM}-{}", suffix(target))),
        (None, None, None) => return Err(unavailable("no place".into())),
    };
    check_path_text(&link)?;
    let shown = names.shown_in(&link);
    if !shown.is_empty() {
        return Err(unavailable(format!(
            "the path {} shows {}",
            link.display(),
            shown.join(", ")
        )));
    }
    // The folder is looked at resolved (`/tmp` is a link on macOS), so the
    // alias is named as the kernel will find it.
    let parent = link
        .parent()
        .ok_or_else(|| unavailable(format!("{} has no folder", link.display())))?;
    let parent = std::fs::canonicalize(parent)
        .map(|p| without_verbatim(&p))
        .map_err(|e| unavailable(format!("{} ({e})", parent.display())))?;
    let link = parent.join(link.file_name().unwrap_or_default());
    if link.starts_with(target) {
        return Err(unavailable(format!(
            "{} is inside the data directory",
            link.display()
        )));
    }
    let mut alias = Alias {
        link,
        target: target.to_path_buf(),
        given: given.to_path_buf(),
        kind: Kind::Made,
    };
    // Windows: the folder's ACL, once, as the alias is made or found (the
    // data directory is B's, so the scratch file goes there).
    #[cfg(windows)]
    windows_parent_safe(&parent, target).map_err(unavailable)?;
    match std::fs::symlink_metadata(&alias.link) {
        Ok(_) => {
            // Something is there. A link B made (`/srv/batonly/provider`,
            // or an explicit path) may be a link of any shape or a bind
            // mount; one the connector made is exactly its own link.
            match alias.verify() {
                Ok(()) => {}
                Err(e) if c.premade_only || c.explicit => {
                    alias.kind = Kind::Premade;
                    if alias.verify().is_err() {
                        return Err(if c.premade_only {
                            // Not ours, not this data directory's: leave
                            // it alone and try the next place.
                            unavailable(format!(
                                "{} exists and is not this data directory",
                                alias.link.display()
                            ))
                        } else {
                            e
                        });
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if c.premade_only {
                return Err(unavailable(format!(
                    "{} was not made",
                    alias.link.display()
                )));
            }
            // Before making it: the folder must be one nobody else can
            // swap an entry in.
            check_parent(&parent, own_uid()).map_err(unavailable)?;
            create_link(&alias.link, target).map_err(unavailable)?;
            alias.verify()?;
        }
        Err(e) => {
            return Err(unavailable(format!("{}: {e}", alias.link.display())));
        }
    }
    Ok(alias)
}

/// A `0700` folder of the connector's user at `dir` (made, or found as such).
#[cfg(unix)]
fn make_private_dir(dir: &Path) -> Result<(), NeutralError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // Whoever made it first: it is ours only if it is B's own
            // folder, closed to others, and not a link.
            let m = std::fs::symlink_metadata(dir)
                .map_err(|e| NeutralError::Unavailable(format!("{}: {e}", dir.display())))?;
            if !m.is_dir() || m.uid() != own_uid().0 || m.mode() & 0o077 != 0 {
                return Err(NeutralError::Tampered(format!(
                    "{} exists and is not a private folder of the connector's user (it might have been made by someone else)",
                    dir.display()
                )));
            }
            Ok(())
        }
        Err(e) => Err(NeutralError::Unavailable(format!("{}: {e}", dir.display()))),
    }
}

#[cfg(not(unix))]
fn make_private_dir(dir: &Path) -> Result<(), NeutralError> {
    Err(NeutralError::Unavailable(format!(
        "{}: no private folder is made on this platform",
        dir.display()
    )))
}

/// Whether the DACL in `sddl` (the text `icacls /save` writes: a `D:` part
/// of `(type;flags;rights;;;sid)` entries) lets anyone but SYSTEM,
/// Administrators, the creator owner and `me` (the connector's own SID) write
/// into the folder, delete from it, or change its ACL. `Some(why)` when it
/// does, or when the text cannot be read as a DACL (fail closed); `None` when
/// it does not. A SACL part after the entries (`S:`, as `C:\` has one: its
/// integrity label) is cut off before the entries are read, only when it is
/// well formed ([`sacl_is_well_formed`]) and starts right after a whole
/// entry; it grants nothing. Deny, audit and label entries and entries that only reach
/// files (object-inherit-only) are not counted; an entry that reaches
/// containers is counted even when inherit-only (the alias inherits it); an
/// allow entry of another shape (object, conditional, too few fields, an
/// unknown type) refuses; a right it does not know is counted as a write.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn sddl_writable_by_others(sddl: &str, me: &str) -> Option<String> {
    // A mask's write rights: FILE_WRITE_DATA, APPEND, WRITE_EA, DELETE_CHILD,
    // WRITE_ATTRIBUTES, DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_ALL and WRITE.
    const WRITE_BITS: u32 = 0x2
        | 0x4
        | 0x10
        | 0x40
        | 0x100
        | 0x1_0000
        | 0x4_0000
        | 0x8_0000
        | 0x1000_0000
        | 0x4000_0000;
    // The two-letter rights that only read. The directory-object letters
    // name bits that mean other things on files and folders: `SW` (0x8) is
    // FILE_READ_EA and `LO` (0x80) FILE_READ_ATTRIBUTES, which read; but
    // `LC` (0x4) is FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY, `RP` (0x10)
    // FILE_WRITE_EA and `CR` (0x100) FILE_WRITE_ATTRIBUTES, which write, as
    // `WRITE_BITS` counts them as a number (#1362).
    const READ_ONLY: &[&str] = &["FR", "FX", "GR", "GX", "RC", "LO", "SW"];
    const SKIPPED_TYPES: &[&str] = &["D", "OD", "XD", "AU", "OU", "XU", "AL", "ML"];
    const TRUSTED: &[&str] = &["SY", "BA", "CO", "S-1-5-18", "S-1-5-32-544", "S-1-3-0"];
    let Some(dacl) = sddl.find("D:").map(|i| &sddl[i + 2..]) else {
        return Some("it has no DACL".into());
    };
    let Some(first) = dacl.find('(') else {
        return Some("its DACL has no entries".into());
    };
    // Before the first entry, only the list's flags: no other text (an
    // `S:` part before the entries, say) is passed over.
    if !is_acl_flags(&dacl[..first]) {
        return Some("its DACL holds something that is not an entry".into());
    }
    let dacl = without_sacl(dacl);
    // A list cut off in the middle of an entry (a short read) must not be
    // judged by the entries before the cut.
    if dacl.matches('(').count() != dacl.matches(')').count() {
        return Some("its DACL is cut off (unbalanced entries)".into());
    }
    let mut any = false;
    let pieces: Vec<&str> = dacl[first..].split(')').collect();
    // Every piece before the last must be one whole entry, and what follows
    // the last `)` must be empty: text that is not an entry is never skipped.
    let (tail, entries) = pieces.split_last().unwrap_or((&"", &[]));
    if !tail.trim().is_empty() || entries.iter().any(|a| !a.trim().starts_with('(')) {
        return Some("its DACL holds something that is not an entry".into());
    }
    for ace in entries.iter().filter_map(|a| a.trim().strip_prefix('(')) {
        any = true;
        let f: Vec<&str> = ace.split(';').collect();
        // Only entries that clearly grant nothing are skipped: deny, audit
        // and label entries. Anything else (an allow entry of any kind, an
        // unknown type) must be read as a plain allow entry, or refuses.
        if SKIPPED_TYPES.contains(&f[0]) {
            continue;
        }
        if f[0] != "A" || f.len() < 6 {
            return Some(format!("it has an entry the connector cannot read ({ace})"));
        }
        // An inherit-only entry is not on the folder itself, but the alias
        // is a folder inside it and inherits every entry that reaches
        // containers; only an object-inherit-only entry (files) is skipped.
        if f[1].contains("IO") && !f[1].contains("CI") {
            continue;
        }
        let (rights, sid) = (f[2], f[5].trim());
        // An entry with no rights or no account is not one Windows writes:
        // refused, not read as granting nothing.
        if rights.is_empty() || sid.is_empty() {
            return Some(format!("it has an entry the connector cannot read ({ace})"));
        }
        if TRUSTED.contains(&sid) || is_me(sid, me) {
            continue;
        }
        let writes = if let Some(hex) = rights.strip_prefix("0x") {
            u32::from_str_radix(hex, 16).map_or(true, |m| m & WRITE_BITS != 0)
        } else {
            rights.len() % 2 != 0
                || rights
                    .as_bytes()
                    .chunks(2)
                    .any(|t| !READ_ONLY.contains(&std::str::from_utf8(t).unwrap_or("")))
        };
        if writes {
            return Some(format!("{sid} may write there ({rights})"));
        }
    }
    (!any).then(|| "its DACL has no entries".into())
}

/// Whether the account `sid` of an entry is `me`, as its SID or as the alias
/// SDDL writes for it: Windows writes NETWORK SERVICE (`S-1-5-20`) as `NS`
/// and LOCAL SERVICE (`S-1-5-19`) as `LS`, never as the number. The built-in
/// Administrator (`LA`) and Guest (`LG`) are not matched: which machine's
/// they are can't be told from the text, so a list naming them for `me` is
/// refused (#1362). One rule, also for the trust check (#1342).
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn is_me(sid: &str, me: &str) -> bool {
    let alias = match me {
        "S-1-5-20" => Some("NS"),
        "S-1-5-19" => Some("LS"),
        _ => None,
    };
    sid.eq_ignore_ascii_case(me) || alias.is_some_and(|a| sid == a)
}

/// `dacl` (the text after `D:`) without the S part that follows its last
/// entry (`C:\`'s integrity label, `S:P(ML;OINPIO;NW;;;HI)`, is one). The
/// entries are walked one whole entry at a time; only when all that follows
/// them is a well-formed S part ([`sacl_is_well_formed`]) is it cut off.
/// So an `S:` inside an entry (an account field) is never a cut, and no
/// entry of the list is ever cut with it. Anything else stays in the list,
/// where the reader refuses it. One copy, for this check and the program
/// trust check (#1342, #1362).
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn without_sacl(dacl: &str) -> &str {
    let Some(mut end) = dacl.find('(') else {
        return dacl;
    };
    while dacl[end..].starts_with('(') {
        match dacl[end..].find(')') {
            Some(close) => end += close + 1,
            None => break,
        }
    }
    if sacl_is_well_formed(&dacl[end..]) {
        &dacl[..end]
    } else {
        dacl
    }
}

/// An access list's flags as SDDL writes them: `P`, `AI`, `AR`, each at most
/// once, or none.
fn is_acl_flags(mut flags: &str) -> bool {
    let mut seen = Vec::new();
    while !flags.is_empty() {
        match ["AI", "AR", "P"].iter().find(|f| flags.starts_with(**f)) {
            Some(f) if !seen.contains(f) => {
                seen.push(*f);
                flags = &flags[f.len()..];
            }
            _ => return false,
        }
    }
    true
}

/// An S part as Windows writes it after a DACL: `S:`, its flags
/// ([`is_acl_flags`]), then one or more whole entries of a type that grants
/// no access (audit `AU`, alarm `AL`, their object forms `OU` and `OL`,
/// label `ML`, scoped policy `SP`; six fields, rights and an account, no
/// other parenthesis), and nothing after them. Or a null SACL: `S:`, its
/// flags, then exactly `NO_ACCESS_CONTROL` and nothing after it, which
/// holds no entry at all (#1383: a fresh Windows 11 24H2 writes
/// `S:AINO_ACCESS_CONTROL` after the entries of `C:\Users`). Anything else
/// is not an S part.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn sacl_is_well_formed(text: &str) -> bool {
    const SACL_TYPES: &[&str] = &["AU", "AL", "OU", "OL", "ML", "SP"];
    let Some(rest) = text.strip_prefix("S:") else {
        return false;
    };
    if let Some(flags) = rest.strip_suffix("NO_ACCESS_CONTROL")
        && !flags.contains('(')
    {
        return is_acl_flags(flags);
    }
    let Some(first) = rest.find('(') else {
        return false;
    };
    if !is_acl_flags(&rest[..first]) {
        return false;
    }
    let mut entries = &rest[first..];
    while !entries.is_empty() {
        let Some(body) = entries.strip_prefix('(') else {
            return false;
        };
        let Some(close) = body.find(')') else {
            return false;
        };
        let ace = &body[..close];
        let f: Vec<&str> = ace.split(';').collect();
        // The account is trimmed before it is looked at, as the readers of
        // the D part trim theirs (`sddl_writable_by_others`, and the trust
        // check's `others_hold`): an account of only spaces is no account
        // there either, so both read an entry alike.
        if ace.contains('(')
            || f.len() != 6
            || !SACL_TYPES.contains(&f[0])
            || f[2].is_empty()
            || f[5].trim().is_empty()
        {
            return false;
        }
        entries = &body[close + 1..];
    }
    true
}

/// A program of the system folder with an empty environment, and no console
/// window.
#[cfg(windows)]
fn system_command(exe: &str) -> std::process::Command {
    let root = std::env::var_os("SystemRoot")
        .filter(|r| !r.is_empty())
        .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let mut c = std::process::Command::new(root.join("System32").join(exe));
    c.env_clear().env("SystemRoot", &root);
    // `CREATE_NO_WINDOW`.
    std::os::windows::process::CommandExt::creation_flags(&mut c, 0x0800_0000);
    c
}

/// The text of an `icacls /save` file. It is UTF-16LE; Windows has written it
/// both with a byte-order mark and without one (a current Windows 11 writes
/// none: the first bytes are `62 00 61 00`, not `ff fe`), so a missing mark
/// is not taken for UTF-8. Anything else is read as UTF-8.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn decode_icacls_save(bytes: &[u8]) -> String {
    let utf16 = |body: &[u8]| {
        let units: Vec<u16> = body
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_le_bytes(*b))
            .collect();
        String::from_utf16_lossy(&units)
    };
    if bytes.starts_with(&[0xff, 0xfe]) {
        return utf16(&bytes[2..]);
    }
    // No mark: the file always holds ASCII (the `D:` line and the SDDL), which
    // in UTF-16LE has a zero byte after every character, and no UTF-8 text
    // holds a zero byte at all. So any zero byte means UTF-16LE, whatever
    // script the folder name on the first line is in (CJK, Cyrillic, Greek).
    if bytes.contains(&0) {
        return utf16(bytes);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// What a finished child process said, for an error message: its stderr
/// (where `icacls`, `whoami` and `cmd` put a failure) and then its stdout,
/// each trimmed, joined by " / "; "nothing" when both are empty.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn child_said(out: &std::process::Output) -> String {
    let said: Vec<String> = [&out.stderr, &out.stdout]
        .iter()
        .map(|b| String::from_utf8_lossy(b).trim().to_owned())
        .filter(|t| !t.is_empty())
        .collect();
    if said.is_empty() {
        "nothing".to_owned()
    } else {
        said.join(" / ")
    }
}

/// Whether an `icacls /save` file is whole: its first line (the name, which
/// is empty for a drive root such as `C:\`) ended by a line break, then the
/// `D:` line ended by its line break, then nothing or blank lines only. A
/// file cut anywhere (in the name, in an entry, between two entries, after
/// the last entry's `)`, or between the CR and the LF) lacks that last line
/// break and is never judged.
///
/// The evidence (#1362): the files `icacls /save` wrote on a Windows 11 PC
/// for a person's own folder (438 bytes), `AppData\Local` (218), `C:\`
/// (472), the installed program's folder (794) and the program (252) are
/// UTF-16 LE with no mark and CRLF line breaks, and each ends `29 00 0D 00
/// 0A 00`: the `)` of the last entry (or of the `S:` part), CR, LF, with no
/// blank line after. The rule of #1323 wanted a blank line at the end; the
/// fixture it rested on had one written by hand, and every real file was
/// refused as cut short. A blank line after the list is still read as whole,
/// in case another Windows writes one.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn icacls_save_is_complete(text: &str) -> bool {
    let Some((_name, rest)) = text.split_once('\n') else {
        return false;
    };
    let Some((dacl, after)) = rest.split_once('\n') else {
        return false;
    };
    dacl.starts_with("D:")
        && after
            .split('\n')
            .all(|l| l.strip_suffix('\r').unwrap_or(l).is_empty())
}

/// The `D:` line of the bytes of an `icacls /save` file, once they are read
/// as text ([`decode_icacls_save`]) and found whole
/// ([`icacls_save_is_complete`]); `Err` when they are not whole.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn icacls_saved_dacl(bytes: &[u8]) -> Result<String, &'static str> {
    let text = decode_icacls_save(bytes);
    if !icacls_save_is_complete(&text) {
        return Err("is cut short");
    }
    Ok(icacls_save_dacl_line(&text).to_owned())
}

/// The `D:` line of a whole `icacls /save` file: always its second line
/// (the first is the folder's name, which may itself start `D:`). Any other
/// shape gives "" (read as "no DACL": refused), never a line found elsewhere.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn icacls_save_dacl_line(text: &str) -> &str {
    text.lines()
        .nth(1)
        .filter(|l| l.starts_with("D:"))
        .unwrap_or("")
}

/// How many access lists a process keeps at most (#1497); past that, all
/// are forgotten and icacls runs again as needed.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
const ICACLS_KEPT_MAX: usize = 4096;

/// The access lists (`D:` SDDL) icacls has confirmed in this process
/// (#1497). Before icacls runs, the folder's list is also read in this
/// process (Windows' own conversion, no program). Only when icacls' `D:`
/// line is exactly that text is it kept; later, a folder whose list reads
/// as a kept text gets that answer without another icacls. A list that
/// changed in any way reads as another text, and icacls runs again. The
/// answer kept always equals its key, so no change made while icacls ran
/// can file one list's answer under another's. Failures, lists that could
/// not be read and answers that differ from the read are never kept.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
#[derive(Debug, Default)]
pub(crate) struct IcaclsKept {
    confirmed: std::collections::HashSet<String>,
}

/// The DACL answer for a folder whose list read in this process as `read_here`
/// (`None`: it could not be read, so nothing is kept or reused): that same
/// text when icacls has confirmed it before, else what `icacls` (one run)
/// gives, kept only when it equals `read_here`. The lock is not held while
/// icacls runs.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn kept_or_read(
    kept: &std::sync::Mutex<IcaclsKept>,
    read_here: Option<String>,
    icacls: impl FnOnce() -> Result<String, String>,
) -> Result<String, String> {
    let lock = || {
        kept.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    let Some(read_here) = read_here else {
        return icacls();
    };
    if lock().confirmed.contains(&read_here) {
        return Ok(read_here);
    }
    let answer = icacls()?;
    if answer == read_here {
        let mut kept = lock();
        if kept.confirmed.len() >= ICACLS_KEPT_MAX {
            kept.confirmed.clear();
        }
        kept.confirmed.insert(read_here);
    }
    Ok(answer)
}

/// Windows: the DACL of `folder` as `icacls /save` writes it; `scratch` (our
/// own folder) holds that file for a moment. icacls runs only for a list
/// it has not confirmed in this process ([`IcaclsKept`], #1497).
#[cfg(windows)]
pub(crate) fn folder_sddl(folder: &Path, scratch: &Path) -> Result<String, String> {
    static KEPT: std::sync::LazyLock<std::sync::Mutex<IcaclsKept>> =
        std::sync::LazyLock::new(std::sync::Mutex::default);
    let read_here = batonly_winpipe::acl::dacl_sddl(folder).ok();
    kept_or_read(&KEPT, read_here, || icacls_sddl(folder, scratch))
}

/// Windows: one `icacls /save` of `folder`, read as [`folder_sddl`] says.
#[cfg(windows)]
fn icacls_sddl(folder: &Path, scratch: &Path) -> Result<String, String> {
    // A name of this call's own: checks that share `scratch` (the doctor
    // and the connector) never read each other's file (#1342).
    let out = scratch.join(format!(
        ".batonly-acl-check-{}",
        crate::ids::new_id().replace(|c: char| !c.is_ascii_alphanumeric(), "")
    ));
    let _ = std::fs::remove_file(&out);
    let run_out = system_command("icacls.exe")
        .arg(folder)
        .arg("/save")
        .arg(&out)
        .output()
        .map_err(|e| format!("icacls: {e}"))?;
    let bytes = std::fs::read(&out);
    let _ = std::fs::remove_file(&out);
    let bytes = bytes.map_err(|e| {
        format!(
            "cannot read the ACL of {} ({e}; icacls said {})",
            folder.display(),
            child_said(&run_out)
        )
    })?;
    if !run_out.status.success() {
        return Err(format!(
            "icacls could not save the ACL of {} (it exited with {}; it said {})",
            folder.display(),
            run_out.status,
            child_said(&run_out)
        ));
    }
    icacls_saved_dacl(&bytes).map_err(|why| {
        format!(
            "the ACL file icacls wrote for {} {why} ({} bytes)",
            folder.display(),
            bytes.len()
        )
    })
}

/// The account's SID from `whoami /user /fo csv /nh`: one line,
/// `"name","S-1-…"`. Only the last field, the SID, is checked: it must be
/// quoted at both ends and well formed; the name is not read (a comma in it
/// cannot move the SID, which is always the last field). Anything else (more
/// lines, a SID cut short or not quoted) is not read.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn whoami_sid(out: &str) -> Option<String> {
    let line = out.trim();
    if line.lines().count() != 1 {
        return None;
    }
    let sid = line.rsplit(',').next()?.trim();
    let sid = sid.strip_prefix('"')?.strip_suffix('"')?;
    // `S-1-` then numbers, one dash between each: no empty part, no other
    // character (an empty tail would pass a check over its characters).
    let tail = sid.strip_prefix("S-1-")?;
    tail.split('-')
        .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .then(|| sid.to_owned())
}

/// Windows: the folder `parent` an alias goes in is closed to other users
/// ([`sddl_writable_by_others`]).
#[cfg(windows)]
fn windows_parent_safe(parent: &Path, scratch: &Path) -> Result<(), String> {
    let who = system_command("whoami.exe")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .map_err(|e| format!("whoami: {e}"))?;
    if !who.status.success() {
        return Err(format!(
            "cannot read the connector's account (whoami exited with {}; it said {})",
            who.status,
            child_said(&who)
        ));
    }
    let me = whoami_sid(&String::from_utf8_lossy(&who.stdout))
        .ok_or_else(|| "cannot read the connector's account".to_owned())?;
    let sddl = folder_sddl(parent, scratch)?;
    match sddl_writable_by_others(&sddl, &me) {
        None => Ok(()),
        Some(why) => Err(format!(
            "{} is not closed to other users: {why}",
            parent.display()
        )),
    }
}

/// Make the link, failing if anything is already there (a symlink call does
/// not replace an entry, so a squatter's is never overwritten).
#[cfg(unix)]
fn create_link(link: &Path, target: &Path) -> Result<(), String> {
    std::os::unix::fs::symlink(target, link).map_err(|e| format!("{}: {e}", link.display()))
}

/// A junction (`mklink /J`: no administrator needed, unlike a symlink). The
/// paths go to `cmd.exe` in quotes, so any character it treats as an operator
/// inside them is refused first.
#[cfg(windows)]
fn create_link(link: &Path, target: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const REFUSED: &[char] = &['"', '&', '%', '^', '|', '<', '>', '\n', '\r'];
    for p in [link, target] {
        if p.to_string_lossy().contains(REFUSED) {
            return Err(format!(
                "{} has a character cmd.exe would act on",
                p.display()
            ));
        }
    }
    let root = std::env::var_os("SystemRoot")
        .filter(|r| !r.is_empty())
        .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let out = std::process::Command::new(root.join("System32").join("cmd.exe"))
        .env_clear()
        .env("SystemRoot", &root)
        .args(["/D", "/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        // `CREATE_NO_WINDOW`: cmd.exe is a console program.
        .creation_flags(0x0800_0000)
        .output()
        .map_err(|e| format!("mklink: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "mklink /J {}: {}",
            link.display(),
            child_said(&out)
        ))
    }
}

#[cfg(not(any(unix, windows)))]
fn create_link(link: &Path, _target: &Path) -> Result<(), String> {
    Err(format!("{}: no links on this platform", link.display()))
}

#[cfg(all(test, unix))]
#[allow(clippy::assert_is_empty)] // `shown_in` returns a Vec of words
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    /// A resolved temp dir holding a `data` directory and a `place` folder.
    struct Fix {
        _t: tempfile::TempDir,
        data: PathBuf,
        place: PathBuf,
    }

    fn fix() -> Fix {
        let t = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(t.path()).unwrap();
        let data = root.join("data");
        let place = root.join("place");
        std::fs::create_dir(&data).unwrap();
        std::fs::create_dir(&place).unwrap();
        std::fs::set_permissions(&place, std::fs::Permissions::from_mode(0o700)).unwrap();
        Fix { _t: t, data, place }
    }

    fn explicit(f: &Fix) -> NeutralSetting {
        NeutralSetting::Path(f.place.join("alias"))
    }

    fn make(f: &Fix) -> Alias {
        establish(&explicit(f), &f.data, &Names::default())
            .unwrap()
            .unwrap()
    }

    #[test]
    fn setting_text_round_trips_and_refuses_the_bad() {
        assert_eq!(NeutralSetting::parse("auto").unwrap(), NeutralSetting::Auto);
        assert_eq!(NeutralSetting::parse("off").unwrap(), NeutralSetting::Off);
        assert_eq!(
            NeutralSetting::parse("/srv/batonly/provider").unwrap(),
            NeutralSetting::Path("/srv/batonly/provider".into())
        );
        assert!(NeutralSetting::parse("relative/dir").is_err());
        assert!(NeutralSetting::parse("/has:colon").is_err());
        let s: NeutralSetting = serde_json::from_str("\"/x/y\"").unwrap();
        assert_eq!(serde_json::to_string(&s).unwrap(), "\"/x/y\"");
        assert!(serde_json::from_str::<NeutralSetting>("\"nope\"").is_err());
    }

    #[test]
    fn off_makes_nothing() {
        let f = fix();
        assert_eq!(
            establish(&NeutralSetting::Off, &f.data, &Names::default()).unwrap(),
            None
        );
        assert_eq!(std::fs::read_dir(&f.place).unwrap().count(), 0);
    }

    #[test]
    fn made_alias_resolves_to_the_data_directory_and_maps_paths() {
        let f = fix();
        let a = make(&f);
        assert!(
            std::fs::symlink_metadata(a.link())
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::canonicalize(a.link()).unwrap(), f.data);
        std::fs::create_dir_all(f.data.join("batonly-shared/hermes/x")).unwrap();
        assert_eq!(
            a.visible(&f.data.join("batonly-shared/hermes/x")).unwrap(),
            f.place.join("alias/batonly-shared/hermes/x")
        );
        // Not under the data directory: no alias form (never a guess).
        assert_eq!(a.visible(&f.place.join("other")), None);
        a.verify().unwrap();
    }

    #[test]
    fn a_second_start_finds_its_own_alias() {
        let f = fix();
        let first = make(&f);
        let second = make(&f);
        assert_eq!(first, second);
    }

    #[test]
    fn a_swapped_alias_is_refused_at_start_and_in_the_live_check() {
        let f = fix();
        let a = make(&f);
        let other = f.place.join("elsewhere");
        std::fs::create_dir(&other).unwrap();
        std::fs::remove_file(a.link()).unwrap();
        symlink(&other, a.link()).unwrap();
        // The live check of the alias already in hand.
        assert!(matches!(a.verify(), Err(NeutralError::Tampered(_))));
        // The next start.
        assert!(matches!(
            establish(&explicit(&f), &f.data, &Names::default()),
            Err(NeutralError::Tampered(_))
        ));
    }

    #[test]
    fn a_link_through_another_link_is_not_the_link_the_connector_made() {
        let f = fix();
        let a = make(&f);
        // alias -> hop -> data resolves right, but `hop` can be swapped.
        let hop = f.place.join("hop");
        symlink(&f.data, &hop).unwrap();
        std::fs::remove_file(a.link()).unwrap();
        symlink(&hop, a.link()).unwrap();
        assert!(matches!(a.verify(), Err(NeutralError::Tampered(_))));
    }

    #[test]
    fn a_dangling_alias_is_refused() {
        let f = fix();
        let a = make(&f);
        std::fs::remove_dir(&f.data).unwrap();
        assert!(matches!(a.verify(), Err(NeutralError::Tampered(_))));
    }

    #[test]
    fn a_squatter_directory_or_file_in_the_place_is_never_replaced() {
        let f = fix();
        let link = f.place.join("alias");
        std::fs::create_dir(&link).unwrap();
        assert!(matches!(
            establish(&explicit(&f), &f.data, &Names::default()),
            Err(NeutralError::Tampered(_))
        ));
        assert!(
            link.is_dir()
                && !std::fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink()
        );
        std::fs::remove_dir(&link).unwrap();
        std::fs::write(&link, "x").unwrap();
        assert!(matches!(
            establish(&explicit(&f), &f.data, &Names::default()),
            Err(NeutralError::Tampered(_))
        ));
        assert_eq!(std::fs::read_to_string(&link).unwrap(), "x");
    }

    /// Each of the three owner checks of `verify`, with only its user
    /// wrong: the link's, the data directory's, the folder's.
    #[test]
    fn each_owner_check_of_verify_alone() {
        let f = fix();
        let a = make(&f);
        let me = own_uid();
        let other = Owner(me.0.wrapping_add(1));
        a.verify_with(Owners::all(me)).unwrap();
        for (name, o) in [
            (
                "link",
                Owners {
                    link: other,
                    ..Owners::all(me)
                },
            ),
            (
                "data",
                Owners {
                    data: other,
                    ..Owners::all(me)
                },
            ),
            (
                "parent",
                Owners {
                    parent: other,
                    ..Owners::all(me)
                },
            ),
        ] {
            assert!(
                matches!(a.verify_with(o), Err(NeutralError::Tampered(_))),
                "{name}"
            );
        }
        // Only the data directory's message names the data directory.
        let e = a
            .verify_with(Owners {
                data: other,
                ..Owners::all(me)
            })
            .unwrap_err();
        assert!(e.to_string().contains("has a data directory"), "{e}");
    }

    /// A link the connector made must be B's; root's is allowed only for a
    /// link B made by hand (`/srv/batonly/provider`).
    #[test]
    fn a_root_owned_link_is_only_allowed_for_a_premade_alias() {
        let f = fix();
        let mut a = make(&f);
        let root_owned = std::fs::metadata("/").unwrap();
        if own_uid().0 == 0 {
            return;
        }
        assert!(a.check_link_owner(&root_owned, own_uid()).is_err());
        a.kind = Kind::Premade;
        assert!(a.check_link_owner(&root_owned, own_uid()).is_ok());
    }

    /// `visible` also maps a path spelled through a link to the data
    /// directory (what the connector was given), not only the resolved one.
    #[test]
    fn visible_maps_the_spelled_data_directory_too() {
        let f = fix();
        let spelled = f.place.join("spelled");
        symlink(&f.data, &spelled).unwrap();
        let a = establish(&explicit(&f), &spelled, &Names::default())
            .unwrap()
            .unwrap();
        assert_eq!(a.target(), f.data);
        assert_eq!(
            a.visible(&spelled.join("x/y")).unwrap(),
            a.link().join("x/y")
        );
        assert_eq!(
            a.visible(&f.data.join("x/y")).unwrap(),
            a.link().join("x/y")
        );
    }

    #[test]
    fn the_acl_reader_refuses_a_folder_others_can_write() {
        let me = "S-1-5-21-1-2-3-1001";
        // Owner-only: SYSTEM, Administrators and me, full control.
        assert_eq!(
            sddl_writable_by_others(
                &format!("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me})"),
                me
            ),
            None
        );
        // Users may modify (the shape of `C:\Users\Public`).
        assert!(
            sddl_writable_by_others("D:PAI(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;BU)", me).is_some()
        );
        assert!(sddl_writable_by_others("D:(A;;GW;;;WD)", me).is_some());
        assert!(sddl_writable_by_others("D:(A;;FA;;;AU)", me).is_some());
        // Read and execute only is fine; deny entries and entries that only
        // reach files are not counted; the account's SID matches in any case.
        assert_eq!(
            sddl_writable_by_others(
                &format!(
                    "D:(A;;0x1200a9;;;BU)(A;OIIO;FA;;;BU)(D;;FA;;;WD)(A;;FA;;;{})",
                    me.to_lowercase()
                ),
                me
            ),
            None
        );
        // Inherit-only entries that reach containers are inherited by the
        // alias, so they count.
        assert!(sddl_writable_by_others("D:PAI(A;OICI;FA;;;SY)(A;CIIO;FA;;;BU)", me).is_some());
        assert!(sddl_writable_by_others("D:PAI(A;OICI;FA;;;SY)(A;OICIIO;FA;;;BU)", me).is_some());
        // An allow entry that is not a plain, complete one refuses, for
        // Everyone with full control: too few fields, an unknown type, an
        // object entry, a conditional entry.
        for odd in [
            "(A;;FA;;WD)",
            "(ZZ;;FA;;;WD)",
            "(OA;;FA;;;WD)",
            "(XA;;FA;;;WD;(Member_of{SID(BA)}))",
            "(A)",
        ] {
            assert!(
                sddl_writable_by_others(&format!("D:PAI(A;OICI;FA;;;SY){odd}"), me).is_some(),
                "{odd}"
            );
        }
        // Clearly deny and audit entries may be skipped.
        assert_eq!(
            sddl_writable_by_others(
                "D:(A;OICI;FA;;;SY)(D;;FA;;;WD)(OD;;FA;;;WD)(AU;SA;FA;;;WD)",
                me
            ),
            None
        );
        // Fail closed: nothing readable, an unknown right, a bad mask.
        assert!(sddl_writable_by_others("", me).is_some());
        assert!(sddl_writable_by_others("D:", me).is_some());
        assert!(sddl_writable_by_others("D:(A;;XX;;;BU)", me).is_some());
        assert!(sddl_writable_by_others("D:(A;;0xZZ;;;BU)", me).is_some());
    }

    /// The owner check on its own (the folder's owner check would otherwise
    /// also catch the user it is given).
    #[test]
    fn the_owner_check_alone() {
        let f = fix();
        let a = make(&f);
        let meta = std::fs::symlink_metadata(a.link()).unwrap();
        let me = own_uid();
        assert!(check_owner(&meta, me, false).is_ok());
        assert!(check_owner(&meta, Owner(me.0.wrapping_add(1)), false).is_err());
        assert!(check_owner(&meta, Owner(me.0.wrapping_add(1)), true).is_err());
        // Root's entries are allowed only where asked (a premade alias).
        let root = std::fs::metadata("/").unwrap();
        assert!(check_owner(&root, me, false).is_err() || me.0 == 0);
        assert!(check_owner(&root, me, true).is_ok());
    }

    #[test]
    fn a_folder_others_can_write_without_sticky_is_refused_and_sticky_is_fine() {
        let f = fix();
        std::fs::set_permissions(&f.place, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            establish(&explicit(&f), &f.data, &Names::default()),
            Err(NeutralError::Unavailable(_))
        ));
        assert_eq!(std::fs::read_dir(&f.place).unwrap().count(), 0);
        std::fs::set_permissions(&f.place, std::fs::Permissions::from_mode(0o1777)).unwrap();
        make(&f).verify().unwrap();
        // The folder turning writable afterwards fails the live check.
        let a = make(&f);
        std::fs::set_permissions(&f.place, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(a.verify(), Err(NeutralError::Tampered(_))));
    }

    #[test]
    fn a_missing_data_directory_or_place_is_unavailable_not_tampered() {
        let f = fix();
        let gone = f.data.join("nope");
        assert!(matches!(
            establish(&explicit(&f), &gone, &Names::default()),
            Err(NeutralError::Unavailable(_))
        ));
        let s = NeutralSetting::Path(f.place.join("no/such/alias"));
        assert!(matches!(
            establish(&s, &f.data, &Names::default()),
            Err(NeutralError::Unavailable(_))
        ));
    }

    #[test]
    fn an_alias_inside_the_data_directory_is_refused() {
        let f = fix();
        let s = NeutralSetting::Path(f.data.join("alias"));
        assert!(matches!(
            establish(&s, &f.data, &Names::default()),
            Err(NeutralError::Unavailable(_))
        ));
    }

    #[test]
    fn a_path_that_shows_the_login_name_is_refused() {
        let f = fix();
        let t = std::fs::canonicalize(f.place.parent().unwrap()).unwrap();
        // The temp dir's own name stands in for the login name.
        let word = t.file_name().unwrap().to_str().unwrap().to_owned();
        let names = Names::from_words([word.clone()]);
        assert!(matches!(
            establish(&explicit(&f), &f.data, &names),
            Err(NeutralError::Unavailable(w)) if w.contains(&word.to_lowercase())
        ));
    }

    #[test]
    fn a_premade_alias_may_be_a_link_of_any_shape_but_must_be_the_data_directory() {
        let f = fix();
        let hop = f.place.join("hop");
        symlink(&f.data, &hop).unwrap();
        let link = f.place.join("alias");
        symlink(&hop, &link).unwrap();
        // A link B made, through another link: the same directory.
        let a = establish(
            &NeutralSetting::Path(link.clone()),
            &f.data,
            &Names::default(),
        )
        .unwrap()
        .unwrap();
        a.verify().unwrap();
        // Another directory behind it: not this data directory's.
        let other = f.place.join("other");
        std::fs::create_dir(&other).unwrap();
        std::fs::remove_file(&hop).unwrap();
        symlink(&other, &hop).unwrap();
        assert!(establish(&NeutralSetting::Path(link), &f.data, &Names::default()).is_err());
    }

    #[test]
    fn the_private_tmp_folder_is_refused_when_it_is_not_ours() {
        let f = fix();
        let dir = f.place.join("private");
        make_private_dir(&dir).unwrap();
        make_private_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            make_private_dir(&dir),
            Err(NeutralError::Tampered(_))
        ));
        let lnk = f.place.join("lnk");
        symlink(&dir, &lnk).unwrap();
        assert!(matches!(
            make_private_dir(&lnk),
            Err(NeutralError::Tampered(_))
        ));
    }

    #[test]
    fn auto_goes_on_past_a_place_that_shows_a_name_and_names_differ_per_data_dir() {
        let f = fix();
        // Every parent is named: auto must not use "beside the data dir".
        let parent = f.data.parent().unwrap().to_path_buf();
        let word = parent.file_name().unwrap().to_str().unwrap().to_owned();
        let names = Names::from_words([word]);
        let cands = auto_candidates(&f.data, &names);
        assert!(
            cands
                .iter()
                .all(|c| c.leaf_in.as_deref() != Some(parent.as_path())),
            "beside the data directory is used although its path shows a name"
        );
        // And with nothing to hide, beside is a candidate.
        let cands = auto_candidates(&f.data, &Names::default());
        assert!(
            cands
                .iter()
                .any(|c| c.leaf_in.as_deref() == Some(parent.as_path()))
        );
        // Two data directories, two aliases.
        let d2 = f.place.join("data2");
        std::fs::create_dir(&d2).unwrap();
        assert_ne!(suffix(&f.data), suffix(&d2));
    }

    #[test]
    fn names_match_case_insensitively_and_skip_short_words() {
        let n = Names::from_words(["Sam", "ab", "Canary-User-7f3a"]);
        assert_eq!(n.shown_in(Path::new("/Users/SAM/x")), vec!["sam"]);
        assert!(n.shown_in(Path::new("/Users/ab/x")).is_empty());
        assert_eq!(
            n.shown_in(Path::new("/h/canary-user-7F3A/.c")),
            vec!["canary-user-7f3a"]
        );
        assert!(
            n.shown_in(Path::new("/Users/Shared/batonly-provider-1234abcd"))
                .is_empty()
        );
    }
}

/// `icacls /save` files, as a current Windows 11 writes them (no byte-order
/// mark: found on the first real Windows pass, 9 Dec 2026) and as older ones
/// did (a mark). The program's access list must be read either way, or
/// "Keep sharing" refuses a program in Program Files as having no DACL.
#[cfg(test)]
mod icacls_decode_tests {
    use super::icacls_fixtures as fx;
    use super::{
        child_said, decode_icacls_save, icacls_save_dacl_line, icacls_save_is_complete,
        sddl_writable_by_others, whoami_sid,
    };

    /// `batonly-connectorw.exe` in C:\Program Files\Batonly on that machine.
    const EXE_SDDL: &str = fx::PROGRAM.dacl;
    /// The made-up account the tests use, never a person's.
    const ME: &str = fx::ME;

    /// The program's file as captured (#1362): no blank line at the end.
    /// The blank line this fixture had before was written by hand.
    fn saved(with_mark: bool) -> Vec<u8> {
        let text = format!("batonly-connectorw.exe\r\n{EXE_SDDL}\r\n");
        let mut bytes = if with_mark {
            vec![0xff, 0xfe]
        } else {
            Vec::new()
        };
        bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        bytes
    }

    fn sddl_line(text: &str) -> &str {
        text.lines()
            .find(|l| l.starts_with("D:") && !l.starts_with("D:\\"))
            .unwrap_or("")
    }

    #[test]
    fn a_file_with_a_byte_order_mark_is_read() {
        let text = decode_icacls_save(&saved(true));
        assert_eq!(sddl_line(&text), EXE_SDDL);
    }

    #[test]
    fn a_file_without_a_byte_order_mark_is_read_too() {
        let bytes = saved(false);
        // What the real file started with: "ba" in UTF-16LE.
        assert_eq!(&bytes[..4], &[0x62, 0x00, 0x61, 0x00]);
        let text = decode_icacls_save(&bytes);
        assert_eq!(sddl_line(&text), EXE_SDDL);
    }

    #[test]
    fn a_utf8_file_is_still_read() {
        let text = decode_icacls_save(format!("name\r\n{EXE_SDDL}\r\n").as_bytes());
        assert_eq!(sddl_line(&text), EXE_SDDL);
    }

    #[test]
    fn the_real_programs_list_is_closed_to_others_without_a_mark_and_with_one() {
        for with_mark in [false, true] {
            let text = decode_icacls_save(&saved(with_mark));
            assert_eq!(sddl_writable_by_others(sddl_line(&text), ME), None);
        }
    }

    #[test]
    fn nothing_read_is_still_refused() {
        // No DACL at all must still fail closed, mark or none.
        for with_mark in [false, true] {
            let mut bytes = if with_mark {
                vec![0xff, 0xfe]
            } else {
                Vec::new()
            };
            bytes.extend("name\r\n".encode_utf16().flat_map(u16::to_le_bytes));
            let text = decode_icacls_save(&bytes);
            assert_eq!(
                sddl_writable_by_others(sddl_line(&text), ME).as_deref(),
                Some("it has no DACL")
            );
        }
        assert_eq!(decode_icacls_save(&[]), "");
    }

    #[test]
    fn a_non_ascii_folder_name_is_still_read_without_a_mark() {
        let sddl = "D:AI(A;ID;FA;;;SY)";
        let bytes: Vec<u8> = format!("用户 Müller\r\n{sddl}\r\n")
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let text = decode_icacls_save(&bytes);
        assert_eq!(sddl_line(&text), sddl);
    }

    #[test]
    fn a_folder_name_with_no_latin_letters_is_still_read_without_a_mark() {
        let sddl = "D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)";
        for name in ["用户文档", "Пользователь", "Χρήστης", "ユーザー\\書類"]
        {
            let bytes: Vec<u8> = format!("{name}\r\n{sddl}\r\n")
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect();
            let text = decode_icacls_save(&bytes);
            assert_eq!(sddl_line(&text), sddl, "{name}");
            // Closed to others still reads as closed; open still refuses.
            let open = "D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BU)";
            let bytes: Vec<u8> = format!("{name}\r\n{open}\r\n")
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect();
            let line = sddl_line(&decode_icacls_save(&bytes)).to_owned();
            assert_eq!(line, open, "{name}: the list itself was read");
            let why = sddl_writable_by_others(&line, ME).expect("an open list is refused");
            assert_ne!(
                why, "it has no DACL",
                "{name}: refused for the right reason"
            );
        }
    }

    fn utf16le(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn an_odd_byte_count_drops_the_stray_byte_and_still_reads_the_list() {
        let sddl = "D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)";
        let mut bytes = utf16le(&format!("name\r\n{sddl}\r\n"));
        bytes.push(0x41);
        let text = decode_icacls_save(&bytes);
        assert_eq!(sddl_line(&text), sddl);
        assert_eq!(sddl_writable_by_others(sddl_line(&text), ME), None);
    }

    #[test]
    fn a_file_cut_short_without_a_mark_is_never_taken_as_safe() {
        let full = utf16le("name\r\nD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)\r\n");
        let sddl = "D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)";
        // Cut anywhere, on or between characters: it is refused, or it is
        // a whole-entry prefix of the real list (a cut exactly between two
        // entries cannot be told from a shorter list; icacls writes the file
        // in one go, so that is not a case a short read produces in practice).
        for cut in 0..full.len() {
            let text = decode_icacls_save(&full[..cut]);
            let line = sddl_line(&text).trim_end();
            if sddl_writable_by_others(line, ME).is_none() {
                assert!(
                    sddl.starts_with(line) && line.ends_with(')'),
                    "cut at {cut}: {line:?}"
                );
            }
        }
    }

    #[test]
    fn a_whole_entry_prefix_is_not_a_complete_file() {
        // A file cut exactly after an entry is a balanced list that reads as
        // closed; only the missing ending tells it was cut.
        for with_mark in [false, true] {
            let full = decode_icacls_save(&saved(with_mark));
            assert!(icacls_save_is_complete(&full));
            let line_end = full.find(EXE_SDDL).unwrap() + EXE_SDDL.len();
            for cut in 0..full.len() {
                if !full.is_char_boundary(cut) {
                    continue;
                }
                assert!(
                    !icacls_save_is_complete(&full[..cut]),
                    "cut at {cut} of {line_end}"
                );
            }
        }
        // Cut right after an entry, the list reads as closed: only the
        // missing line break after it tells the cut.
        let prefix = "name\r\nD:AI(A;ID;FA;;;SY)";
        assert_eq!(sddl_writable_by_others(sddl_line(prefix), ME), None);
        assert!(!icacls_save_is_complete(prefix));
        assert!(!icacls_save_is_complete(&format!("{prefix}\r")));
    }

    #[test]
    fn text_that_is_not_an_entry_in_the_list_is_refused() {
        for sddl in [
            "D:AI(A;ID;FA;;;SY)junk(A;ID;FA;;;BA)",
            "D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)junk",
            "D:AI(A;ID;FA;;;SY)x",
        ] {
            let why = sddl_writable_by_others(sddl, ME);
            assert!(why.is_some(), "{sddl}");
            assert_ne!(why.unwrap(), "it has no DACL");
        }
        assert_eq!(
            sddl_writable_by_others("D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)", ME),
            None
        );
    }

    #[test]
    fn the_dacl_is_the_second_line_only() {
        let text = decode_icacls_save(&saved(false));
        assert_eq!(icacls_save_dacl_line(&text), EXE_SDDL);
        // A first line (the folder's name) that starts `D:` is never taken.
        assert_eq!(icacls_save_dacl_line("D:x\r\nname\r\n\r\n"), "");
        assert_eq!(
            icacls_save_dacl_line("name\r\n\r\nD:AI(A;ID;FA;;;SY)\r\n"),
            ""
        );
        assert_eq!(icacls_save_dacl_line("name\r\n"), "");
    }

    #[test]
    fn whoami_is_read_only_when_whole() {
        let sid = "S-1-5-21-1-2-3-1001";
        assert_eq!(
            whoami_sid(&format!("\"pc\\sam\",\"{sid}\"\r\n")).as_deref(),
            Some(sid)
        );
        for bad in [
            String::new(),
            format!("\"pc\\sam\",\"{}", &sid[..12]),
            format!("\"pc\\sam\",{sid}"),
            format!("\"pc\\sam\",\"{sid}\"\r\n\"pc\\other\",\"S-1-5-18\""),
            "\"pc\\sam\",\"S-1-5-21-x\"".to_owned(),
            "\"pc\\sam\",\"S-1-\"".to_owned(),
            "\"pc\\sam\",\"S-1-5--18\"".to_owned(),
            "\"pc\\sam\",\"S-1-5-18-\"".to_owned(),
            "\"pc\\sam\",\"S-1--5\"".to_owned(),
        ] {
            assert_eq!(whoami_sid(&bad), None, "{bad:?}");
        }
    }

    #[test]
    fn an_entry_with_no_rights_or_no_account_is_refused() {
        for sddl in [
            "D:AI(A;ID;FA;;;SY)(A;;;;;BU)",
            "D:AI(A;ID;FA;;;SY)(A;;FA;;;)",
        ] {
            assert!(sddl_writable_by_others(sddl, ME).is_some(), "{sddl}");
        }
    }

    #[test]
    fn a_child_is_quoted_from_stderr_then_stdout() {
        use std::process::{ExitStatus, Output};
        #[cfg(unix)]
        let status = <ExitStatus as std::os::unix::process::ExitStatusExt>::from_raw(256);
        #[cfg(windows)]
        let status = <ExitStatus as std::os::windows::process::ExitStatusExt>::from_raw(1);
        let out = |e: &str, o: &str| Output {
            status,
            stdout: o.as_bytes().to_vec(),
            stderr: e.as_bytes().to_vec(),
        };
        assert_eq!(
            child_said(&out("Access is denied.\r\n", "")),
            "Access is denied."
        );
        assert_eq!(
            child_said(&out("bad\n", "Failed processing 1 files\n")),
            "bad / Failed processing 1 files"
        );
        assert_eq!(child_said(&out("", "")), "nothing");
    }

    #[test]
    fn a_writable_list_is_still_refused_without_a_mark() {
        let sddl = "D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;BU)";
        let mut bytes = Vec::new();
        bytes.extend(
            format!("x\r\n{sddl}\r\n")
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        let text = decode_icacls_save(&bytes);
        assert!(sddl_writable_by_others(sddl_line(&text), ME).is_some());
    }
}

/// `icacls /save` files for the tests (#1362), as Windows writes them: UTF-16
/// LE, no byte-order mark, CRLF, the name, the `D:` line and one line break
/// at the end (`29 00 0D 00 0A 00`), no blank line after.
///
/// Captured: the text was read from the real files of a Windows 11 PC and
/// checked against their sizes. Built: the shape and size of the real file
/// are known, but its list was not captured; it is built from the usual
/// entries of such a folder. A person's account in a list is replaced by the
/// made-up [`ME`]; no name of a person or a computer is kept.
#[cfg(test)]
pub(crate) mod icacls_fixtures {
    /// The made-up account the tests use as "this account".
    pub(crate) const ME: &str = "S-1-5-21-1-2-3-1001";

    /// One saved file: its first line (the name) and its `D:` line.
    pub(crate) struct Captured {
        pub(crate) name: &'static str,
        pub(crate) dacl: &'static str,
        /// The size of the real file, when the text is the real file's.
        pub(crate) size: Option<usize>,
    }

    impl Captured {
        /// The bytes as Windows wrote them, with a byte-order mark or not.
        pub(crate) fn bytes(&self, with_mark: bool) -> Vec<u8> {
            let mut out = if with_mark {
                vec![0xff, 0xfe]
            } else {
                Vec::new()
            };
            out.extend(
                format!("{}\r\n{}\r\n", self.name, self.dacl)
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes),
            );
            out
        }
    }

    /// Captured: `C:\`, 472 bytes. Its name line is empty, and an `S:` part
    /// (its integrity label) follows the entries.
    pub(crate) const DRIVE_ROOT: Captured = Captured {
        name: "",
        dacl: "D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)(A;OICIIO;SDGXGWGR;;;AU)(A;;LC;;;AU)(A;;0x1000a1;;;S-1-15-3-65536-1888954469-739942743-1668119174-2468466756-4239452838-1296943325-355587736-700089176)S:P(ML;OINPIO;NW;;;HI)",
        size: Some(472),
    };

    /// Captured: the installed program's folder, `C:\Program Files\Batonly`,
    /// 794 bytes.
    pub(crate) const PROGRAM_FOLDER: Captured = Captured {
        name: "Batonly",
        dacl: "D:AI(A;ID;FA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)(A;CIIOID;GA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)(A;ID;FA;;;SY)(A;OICIIOID;GA;;;SY)(A;ID;FA;;;BA)(A;OICIIOID;GA;;;BA)(A;ID;0x1200a9;;;BU)(A;OICIIOID;GXGR;;;BU)(A;OICIIOID;GA;;;CO)(A;ID;0x1200a9;;;AC)(A;OICIIOID;GXGR;;;AC)(A;ID;0x1200a9;;;S-1-15-2-2)(A;OICIIOID;GXGR;;;S-1-15-2-2)",
        size: Some(794),
    };

    /// Captured: the installed program, `batonly-connectorw.exe`, 252 bytes.
    pub(crate) const PROGRAM: Captured = Captured {
        name: "batonly-connectorw.exe",
        dacl: "D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;BU)(A;ID;0x1200a9;;;AC)(A;ID;0x1200a9;;;S-1-15-2-2)",
        size: Some(252),
    };

    /// Built: a person's own folder (the real file is 438 bytes, `D:P(...)`):
    /// protected, SYSTEM, Administrators and the person full control, and the
    /// app-container capability of `C:\` pass-through only (`0x100020`), as
    /// icacls lists that folder. With a person's account of the usual 46
    /// characters and a five-letter name, this text is 438 bytes.
    pub(crate) const OWN_FOLDER: Captured = Captured {
        name: "ada",
        dacl: "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-1-2-3-1001)(A;;0x100020;;;S-1-15-3-65536-1888954469-739942743-1668119174-2468466756-4239452838-1296943325-355587736-700089176)",
        size: None,
    };

    /// Built: `AppData\Local` in it (the real file is 218 bytes, `D:(...)`):
    /// SYSTEM, Administrators and the person, inherited. With the name
    /// `Local` and a person's account of the usual 46 characters, this text
    /// is exactly 218 bytes.
    pub(crate) const APPDATA_LOCAL: Captured = Captured {
        name: "Local",
        dacl: "D:(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;S-1-5-21-1-2-3-1001)",
        size: None,
    };

    /// Every fixture.
    pub(crate) const ALL: [&Captured; 5] = [
        &DRIVE_ROOT,
        &PROGRAM_FOLDER,
        &PROGRAM,
        &OWN_FOLDER,
        &APPDATA_LOCAL,
    ];
}

/// #1362: the rule for a whole file, and the `S:` part, against the files
/// Windows really writes.
#[cfg(test)]
mod icacls_whole_tests {
    use super::icacls_fixtures::{self as fx, ME};
    use super::{icacls_saved_dacl, sacl_is_well_formed, sddl_writable_by_others, without_sacl};

    #[test]
    fn the_captured_files_have_their_real_size_and_ending() {
        for f in fx::ALL {
            let bytes = f.bytes(false);
            if let Some(size) = f.size {
                assert_eq!(bytes.len(), size, "{}", f.name);
            }
            assert!(
                bytes.ends_with(&[0x29, 0x00, 0x0d, 0x00, 0x0a, 0x00]),
                "{}",
                f.name
            );
        }
    }

    #[test]
    fn every_real_file_is_whole_and_its_list_is_read() {
        for f in fx::ALL {
            for with_mark in [false, true] {
                assert_eq!(
                    icacls_saved_dacl(&f.bytes(with_mark)).as_deref(),
                    Ok(f.dacl),
                    "{} {with_mark}",
                    f.name
                );
                // Blank lines after the list may be there.
                for blank in ["\r\n", "\r\n\r\n", "\n"] {
                    let mut bytes = f.bytes(with_mark);
                    bytes.extend(blank.encode_utf16().flat_map(u16::to_le_bytes));
                    assert_eq!(
                        icacls_saved_dacl(&bytes).as_deref(),
                        Ok(f.dacl),
                        "{} {blank:?}",
                        f.name
                    );
                }
            }
        }
    }

    /// Every cut, at every byte, with a mark and without: only the whole file
    /// is read. A cut after the CR and before the LF is a cut.
    #[test]
    fn every_cut_file_is_refused() {
        for f in fx::ALL {
            for with_mark in [false, true] {
                let bytes = f.bytes(with_mark);
                for cut in 0..bytes.len() {
                    assert!(
                        icacls_saved_dacl(&bytes[..cut]).is_err(),
                        "{} {with_mark}: cut at {cut} of {}",
                        f.name,
                        bytes.len()
                    );
                }
                // The CR is there and the LF is not (whole, and half of it).
                let n = bytes.len();
                assert!(icacls_saved_dacl(&bytes[..n - 2]).is_err());
                assert!(icacls_saved_dacl(&bytes[..n - 1]).is_err());
            }
        }
    }

    /// Text after the list's line that is not a blank line is not a whole
    /// file of this shape.
    #[test]
    fn text_after_the_list_line_is_refused() {
        let mut bytes = fx::PROGRAM.bytes(false);
        bytes.extend("x\r\n".encode_utf16().flat_map(u16::to_le_bytes));
        assert!(icacls_saved_dacl(&bytes).is_err());
        // A first line and no `D:` line.
        assert!(icacls_saved_dacl(&utf16("name\r\nx\r\n")).is_err());
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn the_drive_roots_label_is_cut_off_and_its_list_is_judged() {
        let line = icacls_saved_dacl(&fx::DRIVE_ROOT.bytes(false)).unwrap();
        let why = sddl_writable_by_others(&line, ME).expect("C:\\ is open to others");
        // Refused for an entry of its list (Authenticated Users may add and
        // change in folders below it), not for the label.
        assert!(why.starts_with("AU may write there"), "{why}");
        // The label alone after a closed list grants nothing.
        assert_eq!(
            sddl_writable_by_others(
                "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)S:P(ML;OINPIO;NW;;;HI)",
                ME
            ),
            None
        );
    }

    #[test]
    fn the_s_part_is_cut_off_whole_and_only_whole() {
        let d = fx::DRIVE_ROOT.dacl;
        let (d_part, _) = d.split_once("S:").unwrap();
        assert_eq!(without_sacl(&d[2..]), &d_part[2..]);
        // Nothing to cut: the list as it is.
        assert_eq!(without_sacl(&fx::PROGRAM.dacl[2..]), &fx::PROGRAM.dacl[2..]);
        // Cut anywhere in the S part: nothing is cut off, and the reader
        // refuses what is left, after a list that is closed.
        let closed = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)S:P(ML;OINPIO;NW;;;HI)";
        let s_at = closed.find("S:").unwrap();
        assert_eq!(sddl_writable_by_others(closed, ME), None);
        assert_eq!(sddl_writable_by_others(&closed[..s_at], ME), None);
        for cut in s_at + 1..closed.len() {
            let line = &closed[..cut];
            assert_eq!(without_sacl(&line[2..]), &line[2..], "cut at {cut}");
            assert!(sddl_writable_by_others(line, ME).is_some(), "cut at {cut}");
        }
    }

    /// `LC`, `RP` and `CR` write on files and folders (0x4 append or make a
    /// folder, 0x10 write extended attributes, 0x100 write attributes), in
    /// letters as in a number; `SW` and `LO` (0x8, 0x80) only read.
    #[test]
    fn rights_are_counted_by_what_they_do_on_files_in_both_spellings() {
        for (letters, number) in [("LC", "0x4"), ("RP", "0x10"), ("CR", "0x100")] {
            for rights in [letters, number] {
                let why = sddl_writable_by_others(
                    &format!("D:PAI(A;OICI;FA;;;SY)(A;;{rights};;;AU)"),
                    ME,
                );
                assert_eq!(
                    why,
                    Some(format!("AU may write there ({rights})")),
                    "{rights}"
                );
            }
        }
        for (letters, number) in [("SW", "0x8"), ("LO", "0x80")] {
            for rights in [letters, number] {
                assert_eq!(
                    sddl_writable_by_others(
                        &format!("D:PAI(A;OICI;FA;;;SY)(A;;{rights};;;AU)"),
                        ME
                    ),
                    None,
                    "{rights}"
                );
            }
        }
        // `C:\`'s own "Authenticated Users may make folders" counts now.
        let line = icacls_saved_dacl(&fx::DRIVE_ROOT.bytes(false)).unwrap();
        let without_modify = line.replace("(A;OICIIO;SDGXGWGR;;;AU)", "");
        assert_eq!(
            sddl_writable_by_others(&without_modify, ME).as_deref(),
            Some("AU may write there (LC)")
        );
        // The real lists of the installed program and the person's folders
        // still pass (the program's, the whole way, in the service tests).
        for f in [&fx::PROGRAM, &fx::OWN_FOLDER, &fx::APPDATA_LOCAL] {
            let line = icacls_saved_dacl(&f.bytes(false)).unwrap();
            assert_eq!(sddl_writable_by_others(&line, ME), None, "{}", f.name);
        }
    }

    /// A service account's own entry, as Windows writes it (an alias), is
    /// its own; for anyone else the alias is another account.
    #[test]
    fn a_service_accounts_own_alias_is_its_own() {
        for (alias, sid) in [("NS", "S-1-5-20"), ("LS", "S-1-5-19")] {
            let list = format!("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{alias})");
            assert_eq!(sddl_writable_by_others(&list, sid), None, "{alias}");
            assert_eq!(
                sddl_writable_by_others(&list, ME),
                Some(format!("{alias} may write there (FA)"))
            );
        }
        // An alias that is not this account's own, and the built-in
        // Administrator's, are another account.
        assert!(sddl_writable_by_others("D:(A;;FA;;;LS)", "S-1-5-20").is_some());
        assert!(sddl_writable_by_others("D:(A;;FA;;;LA)", "S-1-5-21-1-2-3-500").is_some());
    }

    #[test]
    fn the_own_folders_are_closed_and_read_as_closed() {
        for f in [&fx::OWN_FOLDER, &fx::APPDATA_LOCAL] {
            let line = icacls_saved_dacl(&f.bytes(false)).unwrap();
            assert_eq!(sddl_writable_by_others(&line, ME), None, "{}", f.name);
        }
    }

    #[test]
    fn only_a_well_formed_sacl_is_cut_off() {
        for good in [
            "S:P(ML;OINPIO;NW;;;HI)",
            "S:(ML;;NW;;;LW)",
            "S:AI(AU;SA;FA;;;WD)(ML;;NW;;;HI)",
            "S:PAI(AL;;FA;;;WD)",
            "S:(OU;SA;FA;;;WD)(OL;;FA;;;WD)(SP;;0x1;;;S-1-17-1)",
            // A null SACL (#1383: `C:\Users` on Windows 11 24H2).
            "S:AINO_ACCESS_CONTROL",
            "S:NO_ACCESS_CONTROL",
            "S:PAINO_ACCESS_CONTROL",
        ] {
            assert!(sacl_is_well_formed(good), "{good}");
            assert_eq!(
                sddl_writable_by_others(&format!("D:PAI(A;OICI;FA;;;SY){good}"), ME),
                None,
                "{good}"
            );
        }
        for bad in [
            "S:",
            "S:P",
            "S:X(ML;;NW;;;HI)",
            "S:P(ML;;NW;;HI)",
            "S:P(ML;;NW;;;HI;x)",
            "S:P(A;;FA;;;WD)",
            "S:P(ML;;NW;;;HI)junk",
            "S:P(ML;;NW;;;HI)(A;;FA;;;WD)",
            "S:P(ML;;NW;;;HI)S:P(ML;;NW;;;HI)",
            "S:P(ML;;;;;HI)",
            "S:P(ML;;NW;;;)",
            "S:P(ML;;NW;;;(HI))",
            "S:P(ML;;NW;;;HI",
            " S:P(ML;;NW;;;HI)",
            "S",
            "S:P(",
            "S:PP(ML;;NW;;;HI)",
            "S:IA(ML;;NW;;;HI)",
            "S:P(XU;SA;FA;;;WD;(x))",
            "S:P(ML;OINPIO;NW;;;HI)S:(AU;SA;FA;;;WD)",
            "x S:P(ML;OINPIO;NW;;;HI)",
            // A null SACL is the whole S part, or it is not one: nothing
            // before or after it, no other flags, no entry with it.
            "S:AINO_ACCESS_CONTROLx",
            "S:AINO_ACCESS_CONTROL(A;;FA;;;WD)",
            "S:(A;;FA;;;WD)NO_ACCESS_CONTROL",
            "S:(ML;;NW;;;HI)NO_ACCESS_CONTROL",
            "S:XNO_ACCESS_CONTROL",
            "S:AIAINO_ACCESS_CONTROL",
            "S:AINO_ACCESS_CONTROLS:AINO_ACCESS_CONTROL",
            "S:AINO_ACCESS_CONTROL S:AINO_ACCESS_CONTROL",
            " S:AINO_ACCESS_CONTROL",
            "S:AI NO_ACCESS_CONTROL",
            "S:AINO_ACCESS",
            "S:AIno_access_control",
        ] {
            assert!(!sacl_is_well_formed(bad), "{bad}");
            // After a closed list, a part that is not a well-formed SACL is
            // never cut off: it is read as part of the list and refused.
            let why = sddl_writable_by_others(&format!("D:PAI(A;OICI;FA;;;SY){bad}"), ME);
            assert!(why.is_some(), "{bad}");
        }
    }

    /// An `S:` can never hide an entry of the list: not an `S:` in an entry
    /// or an account, not an entry after the `S:` part, not an `S:` inside a
    /// cut-off entry.
    #[test]
    fn an_s_part_never_hides_an_entry() {
        for sddl in [
            // An entry for Everyone after a well-formed label.
            "D:PAI(A;OICI;FA;;;SY)S:P(ML;;NW;;;HI)(A;OICI;FA;;;WD)",
            // `S:` in an account field.
            "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;S:P(ML;;NW;;;HI))",
            "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;WD S:P(ML;;NW;;;HI))",
            // A label before an entry of the list.
            "D:PAIS:P(ML;;NW;;;HI)(A;OICI;FA;;;WD)",
            // A label and no entry of the list at all.
            "D:PS:P(ML;OINPIO;NW;;;HI)",
            // Flags that are not flags.
            "D:PX(A;OICI;FA;;;SY)",
            "D:PP(A;OICI;FA;;;SY)",
            // An entry cut short, then what looks like a label.
            "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;WDS:P(ML;;NW;;;HI)",
            // A conditional entry with a label inside it.
            "D:PAI(A;OICI;FA;;;SY)(XA;;FA;;;WD;(x)S:P(ML;;NW;;;HI))",
        ] {
            assert!(sddl_writable_by_others(sddl, ME).is_some(), "{sddl}");
        }
    }
}

/// #1497: icacls runs once per access list the process has not had it
/// confirm, however many folders share it and however often they are
/// checked; and nothing it did not confirm is ever reused.
#[cfg(test)]
mod icacls_kept_tests {
    use super::{ICACLS_KEPT_MAX, IcaclsKept, kept_or_read};
    use std::cell::Cell;
    use std::sync::Mutex;

    const OWN: &str = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;S-1-5-21-1-2-3-1001)";
    const OPEN: &str = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;WD)";

    fn ask(
        kept: &Mutex<IcaclsKept>,
        runs: &Cell<usize>,
        read_here: Option<&str>,
        icacls: Result<&str, &str>,
    ) -> Result<String, String> {
        kept_or_read(kept, read_here.map(str::to_owned), || {
            runs.set(runs.get() + 1);
            icacls.map(str::to_owned).map_err(str::to_owned)
        })
    }

    #[test]
    fn a_check_every_minute_of_65_folders_runs_icacls_once_per_list() {
        let kept = Mutex::default();
        let runs = Cell::new(0);
        // 65 folders, as on Tess's PC, sharing 3 lists; checked at start and
        // then 30 more times.
        let lists = [OWN, "D:AI(A;ID;FA;;;SY)", "D:AI(A;ID;0x1200a9;;;BU)"];
        for _ in 0..31 {
            for folder in 0..65 {
                let list = lists[folder % 3];
                assert_eq!(ask(&kept, &runs, Some(list), Ok(list)).as_deref(), Ok(list));
            }
        }
        assert_eq!(runs.get(), 3);
    }

    #[test]
    fn a_changed_list_runs_icacls_again_and_is_judged_as_it_is_now() {
        let kept = Mutex::default();
        let runs = Cell::new(0);
        assert_eq!(ask(&kept, &runs, Some(OWN), Ok(OWN)).as_deref(), Ok(OWN));
        // Someone gives Everyone full control: the list reads as other text.
        assert_eq!(ask(&kept, &runs, Some(OPEN), Ok(OPEN)).as_deref(), Ok(OPEN));
        assert_eq!(runs.get(), 2);
    }

    /// The race the review found: the list is open when read here and
    /// switched to a safe one before icacls reads it (or the other way).
    /// icacls' answer is used for this check, as before, and kept under
    /// neither text.
    #[test]
    fn an_answer_that_differs_from_the_list_read_here_is_never_kept() {
        let kept = Mutex::default();
        let runs = Cell::new(0);
        assert_eq!(ask(&kept, &runs, Some(OPEN), Ok(OWN)).as_deref(), Ok(OWN));
        assert_eq!(ask(&kept, &runs, Some(OWN), Ok(OPEN)).as_deref(), Ok(OPEN));
        assert!(kept.lock().unwrap().confirmed.is_empty());
        // So the open list, read again, runs icacls again.
        assert_eq!(ask(&kept, &runs, Some(OPEN), Ok(OPEN)).as_deref(), Ok(OPEN));
        assert_eq!(runs.get(), 3);
    }

    #[test]
    fn a_list_that_cannot_be_read_here_runs_icacls_every_time_and_keeps_nothing() {
        let kept = Mutex::default();
        let runs = Cell::new(0);
        for _ in 0..3 {
            assert_eq!(ask(&kept, &runs, None, Ok(OWN)).as_deref(), Ok(OWN));
        }
        assert_eq!(runs.get(), 3);
        assert!(kept.lock().unwrap().confirmed.is_empty());
    }

    #[test]
    fn a_failed_icacls_is_not_kept_and_is_tried_again() {
        let kept = Mutex::default();
        let runs = Cell::new(0);
        let failed = ask(&kept, &runs, Some(OWN), Err("icacls: cut short"));
        assert_eq!(failed, Err("icacls: cut short".to_owned()));
        assert!(ask(&kept, &runs, Some(OWN), Err("icacls: cut short")).is_err());
        assert_eq!(ask(&kept, &runs, Some(OWN), Ok(OWN)).as_deref(), Ok(OWN));
        assert_eq!(runs.get(), 3);
    }

    #[test]
    fn the_kept_lists_are_bounded() {
        let kept = Mutex::default();
        let runs = Cell::new(0);
        for n in 0..=ICACLS_KEPT_MAX {
            let list = format!("D:(A;;FA;;;S-1-5-21-{n})");
            ask(&kept, &runs, Some(&list), Ok(&list)).unwrap();
        }
        assert!(kept.lock().unwrap().confirmed.len() <= ICACLS_KEPT_MAX);
        assert_eq!(runs.get(), ICACLS_KEPT_MAX + 1);
    }
}
