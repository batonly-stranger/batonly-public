//! Save a finished task's results to a local task folder (#15: "results saved
//! to a local task folder").
//!
//! Layout: `<base>/<YYYY-MM-DD>-<slug>-<id>/` with `result.md` (the text
//! artifacts, newest last), every file artifact, and `task.json` (the task as
//! A's app saw it, the request included). On Unix the folders a save creates
//! are `0700` and the files it writes `0600` (A's downloads moved in are
//! `0600` already), so other users of the computer can't read what a save
//! makes. The base the user chose keeps its mode ([`results_base`] checks
//! it and the folders above it, and changes nothing); a task folder an
//! older version saved is made `0700` on the next save into it and when
//! the app starts ([`prepare_base`]), while the files in it that a save
//! doesn't rewrite keep theirs. Nothing is set on Windows, where files
//! and folders get the parent folder's ACL.
//! Artifact names come from B's side and are untrusted, so a
//! name never chooses a path outside the folder, and file artifacts are never
//! followed through symlinks (spike #4: a guest can plant a symlink to
//! `/etc/shadow`; A's app must not follow links when collecting artifacts).

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use crate::model::TaskView;
use crate::{clock, localfs};

/// A file name from an untrusted artifact name: the last path component,
/// normalised to NFC, with separators, look-alike slashes, control and
/// format characters (bidi overrides included) removed, every dot and
/// space at either end removed (so the name is never hidden and never
/// only an extension), a Windows device name or a leading `-` prefixed
/// with `_`, and at most [`NAME_MAX_BYTES`] bytes. Never empty.
#[must_use]
pub fn safe_file_name(name: &str, fallback: &str) -> String {
    use unicode_normalization::UnicodeNormalization as _;
    let last = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let cleaned: String = last
        .nfc()
        .filter_map(|c| match c {
            ':' | '*' | '?' | '"' | '<' | '>' | '|' => None,
            c if c.is_control() || is_format(c) => None,
            c if is_slash_like(c) => Some('_'),
            c => Some(c),
        })
        .collect();
    // In one pass, so no order of dots and spaces leaves a dot in front
    // (`. .bashrc`).
    let cleaned = cleaned.trim_matches(|c: char| c == '.' || c.is_whitespace());
    if cleaned.is_empty() {
        return fallback.to_owned();
    }
    // Trimmed again after the cut: it may end on a dot or a space, which
    // Windows would drop (`x.exe.` saved as `x.exe`, past `result_name`).
    let fitted = fit(cleaned, NAME_MAX_BYTES)
        .trim_end_matches(|c: char| c == '.' || c.is_whitespace())
        .to_owned();
    if fitted.is_empty() {
        return fallback.to_owned();
    }
    // A leading `-` would read as an option to a command run on the
    // folder with a wildcard.
    if is_device_name(&fitted) || fitted.starts_with('-') {
        format!("_{fitted}")
    } else {
        fitted
    }
}

/// The most bytes a saved file name takes before `-<n>` and `.txt` are
/// added, well inside the 255 most file systems allow.
pub const NAME_MAX_BYTES: usize = 200;

/// Unicode format characters (category Cf): invisible, and the bidi ones
/// reorder how a name is shown (`invoice\u{202e}fdp.exe` shows as
/// `invoiceexe.pdf`).
fn is_format(c: char) -> bool {
    matches!(c,
        '\u{00AD}'
        | '\u{0600}'..='\u{0605}'
        | '\u{061C}'
        | '\u{06DD}'
        | '\u{070F}'
        | '\u{0890}'..='\u{0891}'
        | '\u{08E2}'
        | '\u{180E}'
        | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206F}'
        | '\u{FEFF}'
        | '\u{FFF9}'..='\u{FFFB}'
        | '\u{110BD}'
        | '\u{110CD}'
        | '\u{13430}'..='\u{1343F}'
        | '\u{1BCA0}'..='\u{1BCA3}'
        | '\u{1D173}'..='\u{1D17A}'
        | '\u{E0001}'
        | '\u{E0020}'..='\u{E007F}')
}

/// Characters that look like `/` or `\` in a file manager.
fn is_slash_like(c: char) -> bool {
    matches!(
        c,
        '\u{2044}' // fraction slash
            | '\u{2215}' // division slash
            | '\u{2216}' // set minus
            | '\u{29F5}' // reverse solidus operator
            | '\u{29F8}' // big solidus
            | '\u{29F9}' // big reverse solidus
            | '\u{FE68}' // small reverse solidus
            | '\u{FF0F}' // fullwidth solidus
            | '\u{FF3C}' // fullwidth reverse solidus
    )
}

/// `name` cut to at most `max` bytes on a character boundary, keeping a
/// short extension.
fn fit(name: &str, max: usize) -> String {
    if name.len() <= max {
        return name.to_owned();
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && e.len() < 16 => (s, &name[s.len()..]),
        _ => (name, ""),
    };
    let mut out = String::new();
    for c in stem.chars() {
        if out.len() + c.len_utf8() + ext.len() > max {
            break;
        }
        out.push(c);
    }
    out.push_str(ext);
    out
}

/// Whether Windows treats `name` as a device (`CON`, `nul.txt`, `COM1`…),
/// whatever its extension.
fn is_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or_default().trim_end();
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let mut chars = upper.chars();
    let head: String = chars.by_ref().take(3).collect();
    let rest: String = chars.collect();
    (head == "COM" || head == "LPT")
        && matches!(
            rest.as_str(),
            "0" | "1"
                | "2"
                | "3"
                | "4"
                | "5"
                | "6"
                | "7"
                | "8"
                | "9"
                | "\u{B9}"
                | "\u{B2}"
                | "\u{B3}"
        )
}

/// The extensions a saved result file may keep (#605): documents,
/// images, audio and video. An allow list, owner decision 2026-11-24:
/// installed apps add handlers for extensions no deny list can track
/// (`ipa`, `rdpw`, `class`…), so every other extension, and a name with
/// none, gets `.txt` added ([`result_name`]). Not on it on purpose: `html`,
/// `htm`, `svg` and `xml` (they can carry script), every archive, the
/// office types that carry macros (`docm`, `xlsm`, `pptm`, and the
/// `OpenDocument` `odt`, `ods`, `odp`, which carry them under the same
/// extension), and `rtf` (embedded objects; coordinator decision
/// 2026-11-24, docs/mvp-decisions.md). A change is not retroactive for
/// folders an older build saved.
#[rustfmt::skip]
const ALLOWED: &[&str] = &[
    // Documents
    "txt", "md", "markdown", "rst", "csv", "tsv", "json", "jsonl", "yaml", "yml", "toml", "log",
    "pdf", "docx", "xlsx", "pptx",
    // Images
    "png", "jpg", "jpeg", "gif", "webp", "bmp", "tif", "tiff", "heic", "avif",
    // Audio
    "mp3", "wav", "flac", "ogg", "opus", "m4a", "aac",
    // Video
    "mp4", "mov", "webm", "mkv", "m4v",
];

/// Whether `ext` is on [`ALLOWED`], ignoring ASCII case.
fn allowed_ext(ext: &str) -> bool {
    ALLOWED.iter().any(|a| a.eq_ignore_ascii_case(ext))
}

/// Characters that show as nothing or as a blank but are not a plain
/// space: default-ignorable fillers (Hangul fillers, the Khmer inherent
/// vowels, Mongolian and other variation selectors, the combining
/// grapheme joiner), the Braille blank, line and paragraph separators,
/// and the no-break and typographic spaces. Category Cf is
/// [`is_format`].
fn is_blank_like(c: char) -> bool {
    matches!(c,
        '\u{00A0}'
        | '\u{034F}'
        | '\u{115F}'..='\u{1160}'
        | '\u{1680}'
        | '\u{17B4}'..='\u{17B5}'
        | '\u{180B}'..='\u{180D}'
        | '\u{180F}'
        | '\u{2000}'..='\u{200A}'
        | '\u{2028}'..='\u{2029}'
        | '\u{202F}'
        | '\u{205F}'
        | '\u{2800}'
        | '\u{3000}'
        | '\u{3164}'
        | '\u{FE00}'..='\u{FE0F}'
        | '\u{FFA0}'
        | '\u{E0100}'..='\u{E01EF}')
}

/// The part after the last dot, when there is one with something before it.
fn extension(name: &str) -> Option<&str> {
    name.rsplit_once('.')
        .filter(|(stem, _)| !stem.is_empty())
        .map(|(_, ext)| ext)
}

/// Whether B's name for a file (`raw`, before [`safe_file_name`]) has
/// something that makes the saved copy get `.txt` whatever its extension:
/// a trailing dot or space (Windows drops it: `a.exe.` runs as `a.exe`), a
/// character Windows refuses in a name (`:` names an NTFS alternate
/// stream), a control or format character (bidi overrides reorder how a
/// name shows) or one that shows as nothing or as a blank other than a
/// plain space ([`is_blank_like`]), a Windows device name as the stem
/// (`CON`, `nul.txt`), a leading dot with no other extension (`.bashrc`),
/// or an empty stem (`..pdf`). Only the last path component counts, as
/// for the saved name. The trailing-character, leading-dot and empty-stem
/// checks are a second layer: today [`result_name`]'s extension rules
/// rename those names too, and the tests pin each check on its own.
fn name_needs_txt(raw: &str) -> bool {
    use unicode_normalization::UnicodeNormalization as _;
    let last: String = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .nfc()
        .collect();
    let odd_end = last.ends_with(|c: char| c == '.' || c.is_whitespace());
    let odd_char = last.chars().any(|c| {
        matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|')
            || c.is_control()
            || is_format(c)
            || is_blank_like(c)
    });
    let trimmed = last.trim_matches(|c: char| c == '.' || c.is_whitespace());
    let device = is_device_name(trimmed);
    // `.bashrc`: after its leading dots, no other dot.
    let leading_dot_only = last.starts_with('.') && !trimmed.contains('.');
    let empty_stem = last.rsplit_once('.').is_some_and(|(stem, _)| {
        stem.trim_matches(|c: char| c == '.' || c.is_whitespace())
            .is_empty()
    });
    odd_end || odd_char || device || leading_dot_only || empty_stem
}

/// The name a file artifact B named `raw` is saved under, and whether
/// `.txt` was added to it. The name is [`safe_file_name`]'s; it keeps
/// its extension only when no check in `name_needs_txt` hits B's name,
/// its last extension is on [`ALLOWED`] (ignoring ASCII case) and is the
/// extension B gave (a cut to [`NAME_MAX_BYTES`] can't make a name
/// allowed). Anything else is saved with `.txt` added, never dropped.
#[must_use]
pub fn result_name(raw: &str, fallback: &str) -> (String, bool) {
    let name = safe_file_name(raw, fallback);
    let raw_last = raw.rsplit(['/', '\\']).next().unwrap_or_default();
    let keeps = !name_needs_txt(raw)
        && extension(&name).is_some_and(|ext| {
            allowed_ext(ext) && extension(raw_last).is_some_and(|r| r.eq_ignore_ascii_case(ext))
        });
    if keeps {
        (name, false)
    } else {
        (format!("{name}.txt"), true)
    }
}

/// `name` as a relative URL path: every byte but `A-Z a-z 0-9 - . _ ~`
/// percent-encoded, so no character reference, scheme or space survives.
fn url_path(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// `s` as Markdown text on one line: what Markdown would read as a link,
/// image, emphasis, code or HTML is escaped, and line breaks become spaces.
fn md_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            // `:` and `@` too, so a viewer that turns bare addresses into
            // links (`https://…`, `x@y.z`) finds none.
            '\\' | '`' | '*' | '_' | '[' | ']' | '(' | ')' | '<' | '>' | '!' | '#' | '|' | '~'
            | '&' | ':' | '@' => {
                out.push('\\');
                out.push(c);
            }
            // The dot after `www` (any case), for the same reason.
            '.' if out
                .get(out.len().saturating_sub(3)..)
                .is_some_and(|t| t.eq_ignore_ascii_case("www")) =>
            {
                out.push_str("\\.");
            }
            c if c.is_control() || is_format(c) || is_blank_like(c) => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// A short folder-name slug from the task title.
#[must_use]
pub fn slug(title: &str) -> String {
    let mut out = String::new();
    for c in title.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= 40 {
            break;
        }
    }
    let out = out.trim_end_matches('-').to_owned();
    if out.is_empty() { "task".into() } else { out }
}

fn unique(path: PathBuf) -> PathBuf {
    if !path.exists() {
        return path;
    }
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let ext = path
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    let parent = path.parent().map(Path::to_path_buf).unwrap_or_default();
    (2..10_000)
        .map(|n| parent.join(format!("{stem}-{n}{ext}")))
        .find(|p| !p.exists())
        .unwrap_or(path)
}

/// Where earlier versions saved results without a home folder: the temp
/// folder, which other users share. Nothing is saved there now.
const OLD_TEMP_NAME: &str = "Batonly";

/// `q` with links resolved: the nearest folder of it that exists, resolved,
/// and the rest as written. `None` if it can't be made absolute.
fn real_path(q: &Path) -> Option<PathBuf> {
    let abs: PathBuf = std::path::absolute(q).ok()?.components().collect();
    let mut rest: Vec<&std::ffi::OsStr> = Vec::new();
    let mut at = abs.as_path();
    loop {
        if let Ok(real) = at.canonicalize() {
            return Some(rest.iter().rev().fold(real, |r, n| r.join(n)));
        }
        // A `..` that can't be resolved: as written.
        let (Some(name), Some(up)) = (at.file_name(), at.parent()) else {
            return Some(abs);
        };
        rest.push(name);
        at = up;
    }
}

/// The real temp folder `temp` (resolved), unless it is not one: the home
/// folder itself or a folder above it (`TMPDIR` set to `$HOME`, or `/`).
fn real_temp(temp: &Path, home: Option<&Path>) -> Option<PathBuf> {
    let temp = real_path(temp)?;
    let home = home.and_then(real_path);
    (!home.is_some_and(|h| h.starts_with(&temp))).then_some(temp)
}

/// `p` is in `<temp>/Batonly`, both with links resolved, for a real temp
/// folder ([`real_temp`]).
fn in_old_temp_location(p: &Path, temp: &Path, home: Option<&Path>) -> bool {
    let Some(old) = real_temp(temp, home).map(|t| t.join(OLD_TEMP_NAME)) else {
        return false;
    };
    real_path(p).is_some_and(|p| p.starts_with(&old))
}

fn refuse_old_temp_location(p: &Path) -> io::Result<()> {
    let home = batonly_relay_client::device_dir::home_dir();
    if in_old_temp_location(p, &std::env::temp_dir(), home.as_deref()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{}: results are no longer kept in the temp folder, which other users share",
                p.display()
            ),
        ));
    }
    Ok(())
}

fn dir_err(e: batonly_relay_client::device_dir::DataDirError) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, e.0)
}

/// Why a folder on a disk that keeps no permissions can't hold results:
/// on an exFAT or FAT disk (and some network shares) every folder shows
/// as open to everyone, and making one owner-only changes nothing.
fn no_permissions(dir: &Path) -> String {
    format!(
        "{} is on a disk that keeps no permissions, so other users of this computer could read or change what is saved there. Choose a disk that keeps permissions: set BATONLY_RESULTS_DIR to a folder on one.",
        dir.display()
    )
}

/// Whether the file system of `dir` (a folder of this user's) keeps Unix
/// permissions: a folder made owner-only in it shows as owner-only. The
/// folder made to find out is removed again. `None` if none could be made.
#[cfg(unix)]
fn keeps_permissions(dir: &Path) -> Option<bool> {
    use std::os::unix::fs::PermissionsExt as _;
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let probe = dir.join(format!(".batonly-check-{}-{n}", std::process::id()));
    let mut b = fs::DirBuilder::new();
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(&probe).ok()?;
    let open = fs::symlink_metadata(&probe).map(|m| m.permissions().mode() & 0o077 != 0);
    let _ = fs::remove_dir(&probe);
    Some(!open.ok()?)
}

/// What to say when the results folder `dir` (this user's, of mode
/// `mode`) was refused with `refusal`: if its group or everyone can write
/// to it because its disk keeps no permissions (`keeps`, asked only
/// then), that, as no `chmod` would help; else `refusal`.
#[cfg(unix)]
fn refusal_reason(
    dir: &Path,
    mode: u32,
    refusal: String,
    keeps: impl FnOnce(&Path) -> Option<bool>,
) -> String {
    let open = mode & 0o1000 == 0 && mode & 0o022 != 0;
    if open && keeps(dir) == Some(false) {
        no_permissions(dir)
    } else {
        refusal
    }
}

/// The folder results are saved under, checked: created owner-only (with
/// any missing parents, once the nearest existing folder has passed the
/// check) if it doesn't exist, and an existing one never changed, as the
/// user may have chosen it ([`prepare_base`] tightens Batonly's own
/// default when the app starts). A link (however it is written: `link/`
/// and `link/.` too) of this user's or root's is followed, and the folder
/// it leads to is judged; another user's link is refused, naming where it
/// leads. Refused: something other than a folder, another user's folder,
/// a folder another user can swap or write into, or one above it or on
/// the way through a link that they can
/// ([`batonly_relay_client::device_dir::check_folder`]), a folder on a
/// disk that keeps no permissions, and the temp folder location earlier
/// versions used. Returns the folder as checked (where a link leads).
///
/// This is the check for saving. Reading what was saved (listing or
/// showing tasks) needs none of it, so a refused folder can still be read.
///
/// On Windows only the kind of entry and the old location are checked: the
/// folder keeps the access list it inherits (under the user's profile, the
/// default, that is the user, SYSTEM and administrators).
///
/// # Errors
///
/// Why the folder can't be used.
pub fn results_base(base: &Path) -> io::Result<PathBuf> {
    #[cfg(unix)]
    let me = rustix::process::geteuid().as_raw();
    #[cfg(not(unix))]
    let me = 0;
    results_base_as(base, me)
}

/// Where the results folder `written` (as [`own_path`] gives it) leads: a
/// link of user `me`'s or root's is resolved (what it leads to is judged
/// next); another user's is refused, naming its target. Not a link: as it
/// is. On Windows a link is never followed, and is refused next.
///
/// [`own_path`]: batonly_relay_client::device_dir::own_path
#[cfg(unix)]
fn through_link(written: &Path, me: u32) -> io::Result<PathBuf> {
    use batonly_relay_client::device_dir::Purpose;
    use std::os::unix::fs::MetadataExt as _;
    let m = fs::symlink_metadata(written)?;
    if !m.file_type().is_symlink() {
        return Ok(written.to_path_buf());
    }
    if m.uid() != me && !batonly_relay_client::device_dir::counts_as_root(m.uid()) {
        let to = fs::read_link(written)?;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is a link another user made, to {}; {}",
                batonly_core::log::untrusted(&written.display().to_string()),
                batonly_core::log::untrusted(&to.display().to_string()),
                Purpose::Results.elsewhere(),
            ),
        ));
    }
    written
        .canonicalize()
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", written.display())))
}

/// [`results_base`] as user `me` (a Unix user ID; unused elsewhere).
fn results_base_as(base: &Path, me: u32) -> io::Result<PathBuf> {
    use batonly_relay_client::device_dir::{Purpose, check_folder, create_private, own_path};
    refuse_old_temp_location(base)?;
    create_private(base, Purpose::Results).map_err(dir_err)?;
    let written = own_path(base)?;
    #[cfg(unix)]
    let dir = through_link(&written, me)?;
    #[cfg(not(unix))]
    let dir = {
        let _ = me;
        written.clone()
    };
    let m = fs::symlink_metadata(&dir)?;
    if !m.file_type().is_dir() {
        return Err(io::Error::other(format!(
            "{}: not a folder (or a symlink)",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if m.uid() != me {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{}: belongs to another user; {}",
                    dir.display(),
                    Purpose::Results.elsewhere()
                ),
            ));
        }
    }
    // The folder itself and every one above it, through the link as
    // written (its folder, its owner, each folder it leads through): the
    // task folders go in it.
    if let Err(e) = check_folder(&written, Purpose::Results) {
        #[cfg(unix)]
        let e = {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = m.permissions().mode();
            batonly_relay_client::device_dir::DataDirError(refusal_reason(
                &dir,
                mode,
                e.0,
                keeps_permissions,
            ))
        };
        return Err(dir_err(e));
    }
    Ok(dir)
}

/// A task's folder in a checked results folder ([`results_base`]):
/// created owner-only, or, when `create` is not set, one saved before
/// (never made again). Refused like the results folder, and when it is not
/// this user's (checked before its mode is changed). An existing one is
/// made owner-only; one that does not stay so (a disk that keeps no
/// permissions) is refused.
fn task_folder(dir: &Path, create: bool) -> io::Result<()> {
    use batonly_relay_client::device_dir::{Purpose, check_ancestors, own_path, tighten};
    refuse_old_temp_location(dir)?;
    if create {
        let mut b = fs::DirBuilder::new();
        // Only the task's own folder: the results folder exists, checked.
        b.recursive(false);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        match b.create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(io::Error::new(e.kind(), format!("{}: {e}", dir.display())));
            }
        }
    }
    let dir = own_path(dir)?;
    let m = fs::symlink_metadata(&dir)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", dir.display())))?;
    if !m.file_type().is_dir() {
        return Err(io::Error::other(format!(
            "{}: not a folder (or a symlink)",
            dir.display()
        )));
    }
    check_ancestors(&dir, Purpose::Results).map_err(dir_err)?;
    if !tighten(&dir, 0o700).map_err(dir_err)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            no_permissions(&dir),
        ));
    }
    Ok(())
}

/// What [`prepare_base`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseCheck {
    /// Results can be saved there.
    pub usable: bool,
    /// One line for the user: why results are not saved, or what to know
    /// about the folder.
    pub note: Option<String>,
}

/// The folder Batonly's own results folder is in: `~/Batonly/Tasks`.
const OWN_FOLDER: &str = "Batonly";

/// Batonly's own results folder (`~/Batonly/Tasks`) and, when it has that
/// shape, the `Batonly` folder it is in: created owner-only, and existing
/// ones made owner-only, so that one made under an open umask (or left
/// open by an earlier version) is fixed here, not refused by
/// [`results_base`]. Each is changed only after its owner was checked, the
/// folders above them are checked first, and nothing is created in a
/// folder another user controls. A link, or something else that is not a
/// folder, is left as it is for [`results_base`] to judge.
fn own_default(base: &Path) -> Result<(), String> {
    use batonly_relay_client::device_dir::{
        Purpose, check_ancestors, create_private, own_path, tighten,
    };
    let is_folder = |p: &Path| fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_dir());
    let close = |d: &Path| {
        check_ancestors(d, Purpose::Results).map_err(|e| e.0)?;
        match tighten(d, 0o700) {
            Ok(true) => Ok(()),
            Ok(false) => Err(no_permissions(d)),
            Err(e) => Err(e.0),
        }
    };
    refuse_old_temp_location(base).map_err(|e| e.to_string())?;
    // First the one above: `Tasks` may have to be created in it.
    if let Some(above) = base
        .parent()
        .filter(|p| p.file_name().is_some_and(|n| n == OWN_FOLDER) && is_folder(p))
    {
        close(above)?;
    }
    create_private(base, Purpose::Results).map_err(|e| e.0)?;
    match own_path(base) {
        Ok(dir) if is_folder(&dir) => close(&dir),
        _ => Ok(()),
    }
}

/// In a results folder the user chose: make the task folders Batonly
/// saved there owner-only (an earlier version made them open to others).
/// Only real folders named as Batonly names a task's folder
/// (`<date>-<slug>-<short ID>`, [`names_task_folder`]) that hold a
/// `task.json` file whose `local_id` gives that short ID, and only this
/// user's (checked before the mode is changed); nothing else in the user's
/// folder is touched, and a link is never followed.
fn close_saved_tasks(dir: &Path) {
    use batonly_relay_client::device_dir::tighten;
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name();
        let is_dir = fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_dir());
        if is_dir
            && let Some(id) = saved_local_id(&p)
            && names_task_folder(&name.to_string_lossy(), &short_of(&id))
        {
            let _ = tighten(&p, 0o700);
        }
    }
}

/// The `local_id` in the `task.json` of the folder `dir`: a regular file
/// (not a link), of a sane size, that parses.
fn saved_local_id(dir: &Path) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Saved {
        local_id: String,
    }
    let json = dir.join("task.json");
    let m = fs::symlink_metadata(&json).ok()?;
    if !m.is_file() || m.len() >= 16 << 20 {
        return None;
    }
    let f = localfs::open_regular(&json).ok()?;
    let saved: Saved = serde_json::from_reader(io::BufReader::new(f)).ok()?;
    Some(saved.local_id)
}

/// Whether `name` is a task folder's name Batonly gives for the short ID
/// `short`: `<YYYY-MM-DD>-<slug>-<short>` or, made unique, with `-<n>`
/// after it ([`save_staged`]).
fn names_task_folder(name: &str, short: &str) -> bool {
    let b = name.as_bytes();
    let dated = b.len() > 11
        && b[..11].iter().enumerate().all(|(i, c)| match i {
            4 | 7 | 10 => *c == b'-',
            _ => c.is_ascii_digit(),
        });
    dated && !short.is_empty() && names_short(&name[11..], short)
}

/// Whether `name` ends with the short ID `short`: `…-<short>` or, made
/// unique, `…-<short>-<n>` (the short ID may itself be all digits, so
/// both readings are tried).
fn names_short(name: &str, short: &str) -> bool {
    let tail = format!("-{short}");
    name.ends_with(&tail)
        || name
            .rsplit_once('-')
            .filter(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            .is_some_and(|(head, _)| head.ends_with(&tail))
}

/// Check the results folder when the app (or the CLI) starts.
///
/// - `chosen` (`BATONLY_RESULTS_DIR`, `--results-dir`): the user's folder is
///   never changed. If other users can open it, the note says so. Each
///   task's folder in it is owner-only: new ones are created so, and the
///   ones saved there before are made so here (`close_saved_tasks`).
/// - Otherwise it is Batonly's own (`~/Batonly/Tasks`): created or made
///   owner-only, with the `Batonly` folder it is in (`own_default`).
///
/// Either way a folder [`results_base`] refuses is not used, with the
/// reason in the note: on a disk that keeps no permissions, say.
#[must_use]
pub fn prepare_base(base: &Path, chosen: bool) -> BaseCheck {
    let unusable = |why: String| BaseCheck {
        usable: false,
        note: Some(format!("Results are not saved: {why}")),
    };
    if !chosen && let Err(why) = own_default(base) {
        return unusable(why);
    }
    let dir = match results_base(base) {
        Ok(d) => d,
        Err(e) => return unusable(e.to_string()),
    };
    if !chosen {
        return BaseCheck {
            usable: true,
            note: None,
        };
    }
    close_saved_tasks(&dir);
    BaseCheck {
        usable: true,
        note: open_to_others(&dir).then(|| {
            format!(
                "{} can be opened by other users of this computer. Batonly leaves it as it is and keeps each task's folder in it private.",
                dir.display()
            )
        }),
    }
}

/// Other users may list or open `dir` (its mode; Unix only).
fn open_to_others(dir: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::symlink_metadata(dir).is_ok_and(|m| m.permissions().mode() & 0o077 != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        false
    }
}

/// Results an earlier version saved in the temp folder (`<temp>/Batonly`,
/// used then without a home folder): made owner-only if they are this
/// user's, otherwise a note says where they are. Nothing is saved there
/// again ([`results_base`]).
#[must_use]
pub fn old_temp_results() -> Option<String> {
    let home = batonly_relay_client::device_dir::home_dir();
    #[cfg(unix)]
    let me = rustix::process::geteuid().as_raw();
    #[cfg(not(unix))]
    let me = 0;
    old_temp_results_in(&std::env::temp_dir(), home.as_deref(), me)
}

/// [`old_temp_results`] in `temp`, for user `me` (a Unix user ID; unused
/// elsewhere) whose home is `home`. Nothing is said about an entry of
/// another user's there (theirs to deal with, and nothing `me` could
/// clear), nor when `temp` is not a real temp folder ([`real_temp`]).
fn old_temp_results_in(temp: &Path, home: Option<&Path>, me: u32) -> Option<String> {
    use batonly_relay_client::device_dir::tighten;
    let old = real_temp(temp, home)?.join(OLD_TEMP_NAME);
    let m = fs::symlink_metadata(&old).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if m.uid() != me {
            return None;
        }
    }
    #[cfg(not(unix))]
    let _ = me;
    let say = |why: &str| {
        Some(format!(
            "Results saved by an earlier version are in {} ({why}): move them somewhere private or delete them.",
            old.display()
        ))
    };
    if !m.file_type().is_dir() {
        return say("not a folder");
    }
    match tighten(&old, 0o700) {
        Ok(true) => {}
        Ok(false) => return say("its permissions can't be changed"),
        Err(e) => return say(e.0.rsplit(": ").next().unwrap_or("can't be made private")),
    }
    let tasks = old.join("Tasks");
    if fs::symlink_metadata(&tasks).is_ok_and(|m| m.file_type().is_dir()) {
        let _ = tighten(&tasks, 0o700);
    }
    None
}

/// Make a file A's own download is moved from owner-only, through its open
/// handle (never through a link). Downloads are written `0600` already.
fn owner_only(file: &fs::File) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .is_ok()
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        true
    }
}

/// Why a file artifact wasn't put in the results folder.
enum PutError {
    /// The source isn't a regular file A can read (a symlink, a folder, a
    /// FIFO): it never will be, so the save goes on without it.
    Source(io::Error),
    /// Writing it failed (the disk is full, say): it may pass, so the
    /// save fails and is tried again later.
    Dest(io::Error),
}

/// Put one file artifact at `dest` without following symlinks
/// ([`localfs::open_regular`]), marked as downloaded from elsewhere. A
/// file in `staging` (A's own download) is moved there, which takes no
/// space on the same disk; anything else, or a move across disks, is
/// copied, only if [`crate::blobs::MIN_FREE_DISK_BYTES`] stays free after.
fn put_no_follow(src: &Path, dest: &Path, staging: Option<&Path>) -> Result<(), PutError> {
    let mut file = localfs::open_regular(src).map_err(PutError::Source)?;
    if staging.is_some_and(|s| src.starts_with(s)) {
        let _ = localfs::mark_downloaded(&file, src);
        // `rename` replaces whatever is at `dest` (a planted symlink
        // too), never writing through it.
        if owner_only(&file) && fs::rename(src, dest).is_ok() {
            return Ok(());
        }
    }
    let size = file.metadata().map_err(PutError::Source)?.len();
    let free = crate::blobs::free_bytes(dest.parent().unwrap_or(dest));
    if free.is_some_and(|f| {
        size.checked_add(crate::blobs::MIN_FREE_DISK_BYTES)
            .is_none_or(|need| f < need)
    }) {
        return Err(PutError::Dest(io::Error::new(
            io::ErrorKind::StorageFull,
            "not enough free disk space",
        )));
    }
    write_atomically(dest, true, |out| io::copy(&mut file, out).map(|_| ())).map_err(PutError::Dest)
}

/// Write `dest` through a new temporary file in the same folder, renamed
/// over `dest` when complete: a file at `dest` is always a whole one, and a
/// symlink planted at `dest` is replaced, never written through. With
/// `mark`, the file carries the OS's "downloaded" mark from before it
/// appears at `dest` ([`localfs::mark_downloaded`]). The file is
/// owner-only (`0600`) on Unix.
fn write_atomically(
    dest: &Path,
    mark: bool,
    fill: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> io::Result<()> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // A crashed run with this process ID may have left a temp file of the
    // same name: take the next number.
    let mut attempt = 0;
    let (tmp, mut out) = loop {
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = dest.with_file_name(format!(".{name}.{}-{n}.part", std::process::id()));
        let mut o = fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        match o.open(&tmp) {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt < 8 => attempt += 1,
            Err(e) => return Err(e),
        }
    };
    if mark {
        // Best effort (see `mark_downloaded`): names off the allow list are renamed
        // whether or not the volume can hold the mark.
        let _ = localfs::mark_downloaded(&out, &tmp);
    }
    // Whole before it's renamed into place (the folder itself isn't synced).
    let written = fill(&mut out).and_then(|()| out.sync_data());
    drop(out);
    match written.and_then(|()| fs::rename(&tmp, dest)) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// File names A's app writes itself; an artifact may not take them.
const RESERVED: [&str; 2] = ["result.md", "task.json"];

/// The key two saved names collide on: NFKC, then lower-, upper- and
/// lower-cased again (`ẞ`, `ß` and `SS`; `ﬁ` and `fi`), wider than any
/// file system's folding, so two artifacts never land on one file.
/// Folding too much only adds `-2`.
fn collision_key(name: &str) -> String {
    use unicode_normalization::UnicodeNormalization as _;
    name.nfkc()
        .collect::<String>()
        .to_lowercase()
        .to_uppercase()
        .to_lowercase()
}

/// Choose a file name for each file artifact: [`result_name`]'s, not
/// reserved, and unique among the artifacts ([`collision_key`]),
/// deterministically, so a re-save picks the same names. With each name,
/// whether [`result_name`] added `.txt` (`Artifact::renamed`).
#[must_use]
pub fn file_names(task: &TaskView) -> Vec<Option<(String, bool)>> {
    let mut used: std::collections::HashSet<String> =
        RESERVED.iter().map(|r| collision_key(r)).collect();
    task.artifacts
        .iter()
        .enumerate()
        .map(|(i, a)| {
            a.local_path.as_ref()?;
            let (base, renamed) = result_name(&a.name, &format!("artifact-{}", i + 1));
            let (stem, ext) = match base.rsplit_once('.') {
                Some((s, e)) if !s.is_empty() => (s.to_owned(), format!(".{e}")),
                _ => (base.clone(), String::new()),
            };
            let name = std::iter::once(base.clone())
                .chain((2..10_000).map(|n| format!("{stem}-{n}{ext}")))
                .find(|n| !used.contains(&collision_key(n)))
                .unwrap_or(base);
            used.insert(collision_key(&name));
            Some((name, renamed))
        })
        .collect()
}

/// Write the task's results. Returns the folder.
///
/// # Errors
///
/// When the folder or a file can't be written, or the folder can't be
/// used ([`results_base`], `task_folder`). A file
/// artifact that is a symlink or missing is skipped and noted in
/// `result.md`, not an error.
pub fn save(task: &TaskView, base: &Path, now_ms: u64) -> io::Result<PathBuf> {
    save_staged(task, base, None, now_ms)
}

/// [`save`], moving the files that are in `staging` (A's downloads) into
/// the folder rather than copying them.
///
/// # Errors
///
/// As [`save`]; also when a file couldn't be written (the folder is kept
/// with what was saved, and a later save adds the rest).
pub fn save_staged(
    task: &TaskView,
    base: &Path,
    staging: Option<&Path>,
    now_ms: u64,
) -> io::Result<PathBuf> {
    let base = &results_base(base)?;
    // Saved before, but the folder wasn't recorded (the store failed, or
    // the app stopped in between): use that folder again, not a second one.
    if let Some(dir) = find_saved(task, base) {
        task_folder(&dir, false)?;
        write_results(task, &dir, now_ms, Files::Put { staging })?;
        return Ok(dir);
    }
    let short = short_id(task);
    let dir = unique(base.join(format!(
        "{}-{}-{short}",
        clock::date(now_ms),
        slug(&task.title)
    )));
    task_folder(&dir, true)?;
    write_results(task, &dir, now_ms, Files::Put { staging })?;
    Ok(dir)
}

/// The last six letters and digits of the local ID, in folder names.
fn short_id(task: &TaskView) -> String {
    short_of(&task.local_id)
}

/// [`short_id`] of the local ID `local_id`.
fn short_of(local_id: &str) -> String {
    local_id
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .rev()
        .take(6)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect()
}

/// A folder under `base` this task's results were saved in before: its
/// name carries the task's short ID and its `task.json` the task's local
/// ID. Symlinks are not followed.
fn find_saved(task: &TaskView, base: &Path) -> Option<PathBuf> {
    #[derive(serde::Deserialize)]
    struct Saved {
        local_id: String,
    }
    let short = short_id(task);
    // `<date>-<slug>-<short>` or, made unique, `…-<short>-<n>`.
    let names_this_task = |name: &str| names_short(name, &short);
    let mut found: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    for entry in fs::read_dir(base).ok()?.flatten() {
        let name = entry.file_name();
        if !names_this_task(&name.to_string_lossy()) || !entry.file_type().is_ok_and(|t| t.is_dir())
        {
            continue;
        }
        let json = entry.path().join("task.json");
        if let Ok(m) = fs::symlink_metadata(&json)
            && m.is_file()
            && m.len() < 16 << 20
            && let Ok(text) = fs::read_to_string(&json)
            && serde_json::from_str::<Saved>(&text).is_ok_and(|s| s.local_id == task.local_id)
        {
            found.push((m.modified().unwrap_or(std::time::UNIX_EPOCH), entry.path()));
        }
    }
    // Folders from before this was fixed may hold the task twice: the newest.
    found.into_iter().max_by_key(|(t, _)| *t).map(|(_, p)| p)
}

/// Write (or rewrite) a task's results into an existing folder. Used again when
/// the final usage record arrives after `COMPLETED` (usage.md: records are
/// cumulative and the final one may follow the terminal event).
///
/// # Errors
///
/// When a file can't be written, or the folder is gone or refused
/// (`task_folder`; one in the old temp location, say).
pub fn save_into(task: &TaskView, dir: &Path, now_ms: u64) -> io::Result<()> {
    task_folder(dir, false)?;
    // Files were copied on the first save; only the summary and task.json change.
    write_results(task, dir, now_ms, Files::List)
}

/// Saves a Mode 3 attempt's outputs (mode3.md § 8) into the task's results
/// folder (the one [`save`] uses, made now if the task has none), under
/// `outputs/` (`outputs-2/`, ... for a later attempt of the same task).
/// `staging` is the attempt's copy-out folder: [`crate::mode3::outputs`]
/// already gave every file a name of A's own (AP-1: allow-listed
/// extensions, no hidden or bidirectional characters, no collisions), so
/// each path component is only made safe again here, never trusted. A file
/// is moved (or copied) without following links, with the OS's
/// "downloaded" mark. Returns the folder of the outputs and the files as
/// saved (names relative to it); a file that could not be saved is left
/// out.
///
/// # Errors
///
/// The results folder can't be made or used.
pub fn save_outputs(
    task: &TaskView,
    base: &Path,
    staging: &Path,
    files: &[crate::mode3::outputs::OutputFile],
    now_ms: u64,
) -> io::Result<(PathBuf, Vec<crate::mode3::outputs::OutputFile>)> {
    let resolved = results_base(base)?;
    let folder = match find_saved(task, &resolved) {
        Some(dir) => {
            task_folder(&dir, false)?;
            dir
        }
        None => save_staged(task, base, None, now_ms)?,
    };
    let out = unique(folder.join("outputs"));
    task_folder(&out, true)?;
    let mut saved = Vec::new();
    for f in files {
        let mut rel = PathBuf::new();
        let parts: Vec<&str> = f.name.split('/').collect();
        let Some((last, dirs)) = parts.split_last() else {
            continue;
        };
        for d in dirs {
            rel.push(safe_file_name(d, "folder"));
        }
        let name = safe_file_name(last, "file");
        let dest_dir = out.join(&rel);
        if fs::create_dir_all(&dest_dir).is_err()
            || !fs::symlink_metadata(&dest_dir).is_ok_and(|m| m.is_dir())
        {
            continue;
        }
        let dest = dest_dir.join(&name);
        match put_no_follow(&staging.join(&f.name), &dest, Some(staging)) {
            Ok(()) => {
                if let Ok(file) = localfs::open_regular(&dest) {
                    let _ = localfs::mark_downloaded(&file, &dest);
                }
                saved.push(crate::mode3::outputs::OutputFile {
                    name: rel.join(&name).to_string_lossy().replace('\\', "/"),
                    ..f.clone()
                });
            }
            Err(PutError::Source(e) | PutError::Dest(e)) => {
                batonly_core::elog!("batonly: mode3: an output file couldn't be saved: {e}");
            }
        }
    }
    Ok((out, saved))
}

/// What [`write_results`] does with the file artifacts.
#[derive(Clone, Copy)]
enum Files<'a> {
    /// List those already in the folder.
    List,
    /// Put them in the folder; `staging` is where A's downloads are.
    Put { staging: Option<&'a Path> },
}

fn write_results(task: &TaskView, dir: &Path, now_ms: u64, files: Files<'_>) -> io::Result<()> {
    // Files that couldn't be written: the save fails after the summary.
    let mut unwritten: Vec<String> = Vec::new();
    let mut md = format!(
        "# {}\n\n- Agent: {} (shared by {})\n- Status: {}\n- Sent: {}\n- Finished: {}\n",
        task.title,
        md_text(&task.agent_name),
        md_text(&task.peer_name),
        task.status_label,
        task.created_at,
        clock::rfc3339(now_ms)
    );
    // Writing to a String can't fail.
    if let Some(u) = &task.usage {
        // B wrote the figure. The header is this app's own text, so the
        // cost goes in only as a decimal amount ("paid by" B's name when
        // B's key paid); anything else reads "cost unknown".
        let _ = writeln!(md, "- Usage: {}", u.summary_for(&md_text(&task.peer_name)));
    }
    let _ = write!(md, "\n## Your request\n\n{}\n", task.prompt);

    let names = file_names(task);
    for (i, a) in task.artifacts.iter().enumerate() {
        let fallback = format!("artifact-{}", i + 1);
        if let Some(text) = &a.text {
            let _ = write!(
                md,
                "\n## {}\n\n{text}\n",
                md_text(&safe_file_name(&a.name, &fallback))
            );
        }
        if let (Some(src), Some(Some((name, renamed)))) = (&a.local_path, names.get(i)) {
            let dest = dir.join(name);
            // A folder saved before already holds its copies (regular files,
            // whole: they were renamed into place). Anything else at the name
            // (a symlink, a folder) is replaced or refused, never listed.
            let is_copy = |d: &Path| fs::symlink_metadata(d).is_ok_and(|m| m.is_file());
            let copied = match files {
                Files::Put { staging } if !is_copy(&dest) => {
                    match put_no_follow(Path::new(src), &dest, staging) {
                        Ok(()) => Ok(()),
                        Err(PutError::Source(e)) => Err(e),
                        Err(PutError::Dest(e)) => {
                            unwritten.push(format!("{name}: {e}"));
                            Err(e)
                        }
                    }
                }
                _ => Ok(()),
            };
            // B chose the name: escaped in the label, and percent-encoded
            // in the target (Markdown decodes `&#58;` and the like there),
            // so it can only ever name this file.
            let label = md_text(name);
            let target = url_path(name);
            let _ = match copied {
                Ok(()) if is_copy(&dest) => {
                    if *renamed {
                        // B's name as text: escaped, its control, format and
                        // blank-like characters shown as spaces. The reason
                        // only when the extension was off the list.
                        let off_list = !extension(&safe_file_name(&a.name, &fallback))
                            .is_some_and(allowed_ext);
                        let why = if off_list {
                            " so it can't be run by accident"
                        } else {
                            ""
                        };
                        write!(
                            md,
                            "\n- File: [{label}]({target}) (saved as {label}{why}; the sender called it {})\n",
                            md_text(&a.name)
                        )
                    } else {
                        write!(md, "\n- File: [{label}]({target})\n")
                    }
                }
                Ok(()) => write!(md, "\n- File {} was not saved\n", md_text(&a.name)),
                Err(e) => write!(
                    md,
                    "\n- File {} was not saved: {}\n",
                    md_text(&a.name),
                    md_text(&e.to_string())
                ),
            };
        }
    }
    write_atomically(&dir.join("result.md"), false, |f| {
        f.write_all(md.as_bytes())
    })?;
    // Where A's files came from stays on this device: results folders get
    // shared.
    let mut kept = task.clone();
    for a in &mut kept.attachments {
        a.path.clear();
    }
    let json = serde_json::to_string_pretty(&kept).map_err(io::Error::other)?;
    write_atomically(&dir.join("task.json"), false, |f| {
        f.write_all(json.as_bytes())
    })?;
    if unwritten.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{} file(s) couldn't be saved ({})",
            unwritten.len(),
            unwritten.join("; ")
        )))
    }
}

/// Delete a task's folders (C53, "Remove"): its saved results
/// (`results_dir`) and, under `base`, its download folder. A link is
/// removed, never followed; a folder already gone is no error. Fails when
/// something can't be deleted, such as a file another program holds open
/// on Windows: the caller keeps the task and tries again.
///
/// # Errors
///
/// A folder or file that can't be deleted.
pub fn remove_task_folders(task: &TaskView, base: Option<&Path>) -> io::Result<()> {
    let short = short_id(task);
    // Only the task's own folder: its name carries the task's short ID
    // (`<date>-<slug>-<short>`, [`save_staged`]); a row naming any other
    // path (a parent, a folder of someone else's) deletes nothing.
    let mut dirs: Vec<PathBuf> = task
        .results_dir
        .iter()
        .map(PathBuf::from)
        .filter(|d| {
            d.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.contains(&format!("-{short}")))
        })
        .collect();
    if let Some(b) = base {
        dirs.push(crate::settle::staging_dir(b, &task.local_id));
    }
    for d in dirs {
        match fs::symlink_metadata(&d) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
            // A link (a Windows junction or directory link too) is removed
            // itself, never followed: `remove_file` for a file link,
            // `remove_dir` for a directory one on Windows.
            Ok(m) if m.file_type().is_symlink() => {
                fs::remove_file(&d).or_else(|_| fs::remove_dir(&d))?;
            }
            Ok(m) if m.is_dir() => fs::remove_dir_all(&d)?,
            Ok(_) => fs::remove_file(&d)?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Artifact, Caps, DeliveryState, DisplayStatus, TaskState};

    fn task(artifacts: Vec<Artifact>) -> TaskView {
        let mut t = TaskView {
            local_id: "local-000123".into(),
            task_id: Some("tsk_1".into()),
            context_id: "ctx-1".into(),
            agent_key: "p/research".into(),
            agent_name: "Research assistant".into(),
            peer_name: "Sam".into(),
            skill_id: None,
            mode: 1,
            caps: Caps {
                spend_usd: None,
                wall_clock_s: None,
                turns: None,
            },
            b_caps: None,
            wall_clock_started_at: None,
            title: "Summarise the Q3 report!".into(),
            prompt: "Summarise the Q3 report".into(),
            attachments: vec![],
            delivery: DeliveryState::Acked,
            state: Some(TaskState::Completed),
            reason: None,
            waiting_on: None,
            status_message: None,
            resubmittable: None,
            runtime_may_continue: None,
            may_continue_until: None,
            context_restarted: false,
            last_sign_of_life_at: None,
            turn_ended: false,
            conversation_epoch: None,
            starter: None,
            paid_instead: None,
            auto_pay_note: None,
            isolation: None,
            grant_id: None,
            waiting_until: None,
            follow_up_of: None,
            resubmit_of: None,
            resubmitted: false,
            artifacts,
            usage: None,
            provider_figure: None,
            trimmed: crate::bounds::Trimmed::default(),
            timeline: vec![],
            results_dir: None,
            created_at: "2026-11-12T14:00:00Z".into(),
            updated_at: "2026-11-12T14:05:00Z".into(),
            version: 1,
            status: DisplayStatus::Done,
            status_label: String::new(),
            reason_params: serde_json::Map::new(),
            actions: crate::model::TaskActions::default(),
            actions_rev: 0,
            actions_version: 0,
            mode3: None,
        };
        t.refresh_status();
        t
    }

    #[test]
    fn saving_again_reuses_the_folder_of_the_same_task() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().to_path_buf();
        let t = task(Vec::new());
        let first = save(&t, &base, 1_762_956_120_000).unwrap();
        // Another task whose short ID matches is not this one.
        let mut other = task(Vec::new());
        other.local_id = "other-000123".into();
        let theirs = save(&other, &base, 1_762_956_120_000).unwrap();
        assert_ne!(theirs, first);
        // A day later (the app restarted), the same task: same folder.
        let again = save(&t, &base, 1_763_042_520_000).unwrap();
        assert_eq!(again, first);
        assert_eq!(fs::read_dir(&base).unwrap().count(), 2);
        // No temporary files left behind.
        assert!(
            fs::read_dir(&first)
                .unwrap()
                .flatten()
                .all(|e| !e.file_name().to_string_lossy().ends_with(".part"))
        );
    }

    #[test]
    fn only_a_folder_named_for_the_task_is_reused() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().to_path_buf();
        let t = task(Vec::new());
        let first = save(&t, &base, 1_762_956_120_000).unwrap();
        // A copy whose name only contains the short ID ("… copy") is not it.
        let copy = base.join(format!(
            "{} copy",
            first.file_name().unwrap().to_string_lossy()
        ));
        fs::create_dir(&copy).unwrap();
        fs::copy(first.join("task.json"), copy.join("task.json")).unwrap();
        fs::remove_dir_all(&first).unwrap();
        let again = save(&t, &base, 1_762_956_120_000).unwrap();
        assert_ne!(again, copy);
    }

    #[cfg(unix)]
    #[test]
    fn a_planted_symlink_in_a_reused_folder_is_replaced_not_followed() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().to_path_buf();
        let t = task(Vec::new());
        let dir = save(&t, &base, 1_762_956_120_000).unwrap();
        let target = base.join("elsewhere.txt");
        fs::write(&target, "keep me").unwrap();
        fs::remove_file(dir.join("result.md")).unwrap();
        std::os::unix::fs::symlink(&target, dir.join("result.md")).unwrap();
        assert_eq!(save(&t, &base, 1_762_956_120_000).unwrap(), dir);
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep me");
        assert!(
            fs::symlink_metadata(dir.join("result.md"))
                .unwrap()
                .is_file()
        );
    }

    #[cfg(unix)]
    fn mode(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn results_folders_and_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        // Missing parents are made private too (`~/Batonly` for `~/Batonly/Tasks`).
        let base = root.path().join("Batonly").join("Tasks");
        let staging = base.join(".incoming-x");
        let elsewhere = tempfile::tempdir().unwrap();
        let other = elsewhere.path().join("b.csv");
        fs::write(&other, b"def").unwrap();
        let t = task(vec![file_artifact("b.csv", &other)]);
        let dir = save(&t, &base, 1_794_492_131_000).unwrap();
        assert_eq!(mode(&root.path().join("Batonly")), 0o700);
        assert_eq!(mode(&base), 0o700);
        assert_eq!(mode(&dir), 0o700);
        for f in ["result.md", "task.json", "b.csv"] {
            assert_eq!(mode(&dir.join(f)), 0o600, "{f}");
        }

        // A staged download is moved in owner-only, whatever its mode was.
        fs::create_dir_all(&staging).unwrap();
        let staged = staging.join("1-a.csv");
        fs::write(&staged, b"abc").unwrap();
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o644)).unwrap();
        let mut t2 = task(vec![file_artifact("a.csv", &staged)]);
        t2.local_id = "local-000456".into();
        let dir2 = save_staged(&t2, &base, Some(&staging), 1_794_492_131_000).unwrap();
        assert!(!staged.exists(), "moved");
        assert_eq!(mode(&dir2.join("a.csv")), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn a_chosen_folder_is_left_as_it_is_and_task_folders_are_tightened() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        let base = root.path().join("mine");
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
        let t = task(Vec::new());
        let dir = save(&t, &base, 1_794_492_131_000).unwrap();
        assert_eq!(mode(&base), 0o755, "saving never changes the folder itself");
        assert_eq!(mode(&dir), 0o700);
        // A task folder an earlier version saved open: closed on the next
        // save into it, and on a re-save that finds it again.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        save_into(&t, &dir, 1_794_492_131_000).unwrap();
        assert_eq!(mode(&dir), 0o700);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(save(&t, &base, 1_794_492_131_000).unwrap(), dir);
        assert_eq!(mode(&dir), 0o700);
        // A folder that is gone is not made again by a refresh.
        fs::remove_dir_all(&dir).unwrap();
        assert!(save_into(&t, &dir, 1_794_492_131_000).is_err());
        assert!(!dir.exists());

        // At start: a chosen folder is noted, not changed.
        let check = prepare_base(&base, true);
        assert!(check.usable);
        assert!(check.note.unwrap().contains("other users"));
        assert_eq!(mode(&base), 0o755);
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            prepare_base(&base, true),
            BaseCheck {
                usable: true,
                note: None
            }
        );
        // Batonly's own default is made owner-only (an earlier version's
        // open one too), or created so.
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(prepare_base(&base, false).usable);
        assert_eq!(mode(&base), 0o700);
        let fresh = root.path().join("Batonly").join("Tasks");
        assert!(prepare_base(&fresh, false).usable);
        assert_eq!(mode(&fresh), 0o700);
    }

    /// A results folder that is a link of this user's (`~/Batonly/Tasks`
    /// moved to another disk, say) is followed, however it is written, and
    /// what it leads to is judged; another user's link is refused, naming
    /// where it leads.
    #[cfg(unix)]
    #[test]
    fn a_symlinked_results_folder_is_followed_only_when_it_is_this_users() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
        let link = root.path().join("Tasks");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let t = task(Vec::new());
        let me = rustix::process::geteuid().as_raw();
        let real_path = real.canonicalize().unwrap();
        for spelled in ["Tasks", "Tasks/", "Tasks/.", "Tasks//./"] {
            let p = PathBuf::from(format!("{}/{spelled}", root.path().display()));
            assert_eq!(results_base(&p).unwrap(), real_path, "{spelled}");
            assert!(prepare_base(&p, true).usable, "{spelled}");
            assert!(prepare_base(&p, false).usable, "{spelled}");
            // Seen by another user, it is a link someone else made.
            let e = results_base_as(&p, me + 1).unwrap_err().to_string();
            assert!(
                e.contains("is a link another user made, to \"")
                    && e.contains(&real.display().to_string())
                    && e.ends_with("set BATONLY_RESULTS_DIR to a folder only you can write"),
                "{spelled}: {e}"
            );
        }
        let dir = save(&t, &link, 1_794_492_131_000).unwrap();
        assert!(dir.starts_with(&real_path), "{}", dir.display());
        assert_eq!(mode(&real), 0o755, "the folder it leads to is not changed");
        assert_eq!(mode(&dir), 0o700);
        // Where it leads is judged: open to everyone, refused.
        fs::set_permissions(&real, fs::Permissions::from_mode(0o777)).unwrap();
        let e = results_base(&link).unwrap_err();
        assert!(e.to_string().contains("other users can write"), "{e}");
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        // A task folder swapped for a link is refused too, `dir/` included.
        let base = root.path().join("base");
        let dir = save(&t, &base, 1_794_492_131_000).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(&real, &dir).unwrap();
        assert!(save_into(&t, &dir, 1_794_492_131_000).is_err());
        let slashed = PathBuf::from(format!("{}/", dir.display()));
        assert!(save_into(&t, &slashed, 1_794_492_131_000).is_err());
        assert_eq!(fs::read_dir(&real).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn a_results_folder_others_can_swap_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        let shared = root.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
        let t = task(Vec::new());
        // Others can write into a folder above it ...
        let e = save(&t, &shared.join("Tasks"), 1_794_492_131_000).unwrap_err();
        assert!(e.to_string().contains("other users can write"), "{e}");
        // ... or into the folder itself, where the task folders go.
        let e = save(&t, &shared, 1_794_492_131_000).unwrap_err();
        assert!(e.to_string().contains("other users can write"), "{e}");
        assert!(!prepare_base(&shared, true).usable);
        // A task folder saved there before is not refreshed either.
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o700)).unwrap();
        let dir = save(&t, &shared, 1_794_492_131_000).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(save_into(&t, &dir, 1_794_492_131_000).is_err());
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o700)).unwrap();
    }

    /// Batonly's own folders made under an open umask (or by an earlier
    /// version) are closed at start, not refused; a folder above them
    /// that is not Batonly's is never changed.
    #[cfg(unix)]
    #[test]
    fn the_default_folder_made_open_is_closed_at_start() {
        use std::os::unix::fs::PermissionsExt as _;
        let open = |d: &Path, mode| fs::set_permissions(d, fs::Permissions::from_mode(mode));
        let home = tempfile::tempdir().unwrap();
        let own = home.path().join("Batonly");
        let tasks = own.join("Tasks");
        for made in [0o777, 0o775] {
            fs::create_dir_all(&tasks).unwrap();
            for d in [&own, &tasks] {
                open(d, made).unwrap();
            }
            // Saving alone changes nothing, so it refuses them as they are.
            assert!(results_base(&tasks).is_err() || made == 0o775);
            assert_eq!(
                prepare_base(&tasks, false),
                BaseCheck {
                    usable: true,
                    note: None
                }
            );
            assert_eq!((mode(&own), mode(&tasks)), (0o700, 0o700));
            results_base(&tasks).unwrap();
            fs::remove_dir_all(&own).unwrap();
        }
        // `Batonly` open and `Tasks` not made yet: closed, then created.
        fs::create_dir(&own).unwrap();
        open(&own, 0o777).unwrap();
        assert!(prepare_base(&tasks, false).usable);
        assert_eq!((mode(&own), mode(&tasks)), (0o700, 0o700));
        // A folder above that is not Batonly's own stays as it is, and
        // nothing is made in it.
        let other = home.path().join("shared");
        fs::create_dir(&other).unwrap();
        open(&other, 0o777).unwrap();
        let check = prepare_base(&other.join("Tasks"), false);
        assert!(!check.usable, "{check:?}");
        assert_eq!(mode(&other), 0o777);
        assert!(!other.join("Tasks").exists());
        // A linked `Batonly` is not changed through the link.
        let real = home.path().join("real");
        fs::create_dir(&real).unwrap();
        open(&real, 0o755).unwrap();
        fs::remove_dir_all(&own).unwrap();
        std::os::unix::fs::symlink(&real, &own).unwrap();
        assert!(prepare_base(&tasks, false).usable);
        assert_eq!(mode(&real), 0o755);
        assert_eq!(mode(&real.join("Tasks")), 0o700);
    }

    /// In a folder the user chose, the task folders saved there before
    /// are closed at start; nothing else in it is touched.
    #[cfg(unix)]
    #[test]
    fn saved_task_folders_in_a_chosen_folder_are_closed_at_start() {
        use std::os::unix::fs::PermissionsExt as _;
        let open = |d: &Path| fs::set_permissions(d, fs::Permissions::from_mode(0o755)).unwrap();
        let root = tempfile::tempdir().unwrap();
        let base = root.path().join("chosen");
        fs::create_dir(&base).unwrap();
        // Saved by an earlier version: open to others.
        let saved = save(&task(Vec::new()), &base, 1_794_492_131_000).unwrap();
        // The user's own folder, a folder with a `task.json` that is a
        // folder, and a link to a folder that looks like a task.
        let own = base.join("notes");
        fs::create_dir(&own).unwrap();
        let odd = base.join("odd");
        fs::create_dir_all(odd.join("task.json")).unwrap();
        let elsewhere = root.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::write(elsewhere.join("task.json"), b"{}").unwrap();
        std::os::unix::fs::symlink(&elsewhere, base.join("link")).unwrap();
        // Folders with a `task.json` that Batonly did not name so: a
        // folder of the user's own (its JSON even names the task), a dated
        // one for another short ID, and one whose JSON has no local ID.
        let json = |d: &Path, text: &str| {
            fs::create_dir(d).unwrap();
            fs::write(d.join("task.json"), text).unwrap();
        };
        let named = r#"{"local_id":"local-000123"}"#;
        let unrelated = base.join("project");
        json(&unrelated, named);
        let other_id = base.join("2026-11-12-research-999999");
        json(&other_id, named);
        let no_id = base.join("2026-11-12-research-000123-2");
        json(&no_id, "{}");
        let undated = base.join("research-000123");
        json(&undated, named);
        let fakes = [&unrelated, &other_id, &no_id, &undated];
        for d in [&base, &saved, &own, &odd, &elsewhere]
            .into_iter()
            .chain(fakes)
        {
            open(d);
        }
        let check = prepare_base(&base, true);
        assert!(check.usable);
        let note = check.note.unwrap();
        assert!(
            note.contains("other users") && note.ends_with("in it private."),
            "{note}"
        );
        assert_eq!(mode(&saved), 0o700, "Batonly's task folder");
        for kept in [&base, &own, &odd, &elsewhere].into_iter().chain(fakes) {
            assert_eq!(mode(kept), 0o755, "{}", kept.display());
        }
    }

    /// A disk that keeps no permissions shows every folder as open to
    /// everyone: the refusal says so, not which `chmod` to run.
    #[cfg(unix)]
    #[test]
    fn a_disk_that_keeps_no_permissions_is_named_as_the_reason() {
        let dir = Path::new("/Volumes/USB/Tasks");
        let refusal = || "the refusal".to_owned();
        let said = refusal_reason(dir, 0o777, refusal(), |_| Some(false));
        assert!(
            said.contains("keeps no permissions")
                && said.contains("Choose a disk that keeps permissions")
                && said.contains("BATONLY_RESULTS_DIR"),
            "{said}"
        );
        assert_eq!(said, no_permissions(dir));
        assert_eq!(refusal_reason(dir, 0o775, refusal(), |_| Some(false)), said);
        // A disk that keeps them, or one that could not be asked: the
        // refusal as it was.
        for keeps in [Some(true), None] {
            assert_eq!(refusal_reason(dir, 0o777, refusal(), |_| keeps), refusal());
        }
        // Not open by its mode (refused for a folder above, say), or with
        // the sticky bit: the disk is not asked.
        for mode in [0o700, 0o755, 0o1777] {
            let never = |_: &Path| -> Option<bool> { panic!("asked for {mode:o}") };
            assert_eq!(refusal_reason(dir, mode, refusal(), never), refusal());
        }
        // This disk keeps permissions, and asking leaves nothing behind.
        let root = tempfile::tempdir().unwrap();
        assert_eq!(keeps_permissions(root.path()), Some(true));
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
        assert_eq!(keeps_permissions(&root.path().join("missing")), None);
    }

    /// A task folder's name: `<YYYY-MM-DD>-<slug>-<short ID>[-<n>]`.
    #[test]
    fn a_task_folder_name_has_the_date_and_the_short_id() {
        for name in [
            "2026-11-12-research-000123",
            "2026-11-12-research-000123-2",
            "2026-11-12-task-000123-17",
        ] {
            assert!(names_task_folder(name, "000123"), "{name}");
        }
        for name in [
            "research-000123",
            "2026-11-1x-research-000123",
            "2026/11/12-research-000123",
            "2026-11-12-research-000124",
            "2026-11-12-research-000123-x",
            "2026-11-12",
            "",
        ] {
            assert!(!names_task_folder(name, "000123"), "{name}");
        }
        assert!(!names_task_folder("2026-11-12-research-", ""));
        assert_eq!(short_of("local-000123"), "000123");
        assert_eq!(short_of("--"), "");
    }

    #[cfg(unix)]
    #[test]
    fn the_old_temp_location_is_never_written_and_is_closed_at_start() {
        use std::os::unix::fs::PermissionsExt as _;
        let temp = tempfile::tempdir().unwrap();
        let me = rustix::process::geteuid().as_raw();
        let old = temp.path().join("Batonly");
        let tasks = old.join("Tasks");
        let home = Path::new("/home/someone");
        assert!(in_old_temp_location(&tasks, temp.path(), Some(home)));
        assert!(in_old_temp_location(
            &tasks.join("2026-x"),
            temp.path(),
            None
        ));
        assert!(!in_old_temp_location(
            &temp.path().join("Other"),
            temp.path(),
            None
        ));
        // Reached through a link to the temp folder: the same place.
        let root = tempfile::tempdir().unwrap();
        let via = root.path().join("via");
        std::os::unix::fs::symlink(temp.path(), &via).unwrap();
        assert!(in_old_temp_location(
            &via.join("Batonly").join("Tasks"),
            temp.path(),
            None
        ));
        // A temp folder that is the home (`TMPDIR=$HOME`), or above it, is
        // not a real one: `~/Batonly/Tasks` is the default, not refused.
        for not_temp in [temp.path().to_path_buf(), temp.path().join("h")] {
            assert!(!in_old_temp_location(&tasks, temp.path(), Some(&not_temp)));
            let via_home = via.join("h");
            assert!(!in_old_temp_location(&tasks, temp.path(), Some(&via_home)));
        }
        assert_eq!(
            old_temp_results_in(temp.path(), None, me),
            None,
            "nothing there"
        );
        fs::create_dir_all(tasks.join("2026-x")).unwrap();
        for d in [&old, &tasks] {
            fs::set_permissions(d, fs::Permissions::from_mode(0o755)).unwrap();
        }
        // Not a real temp folder: not looked at.
        assert_eq!(
            old_temp_results_in(temp.path(), Some(temp.path()), me),
            None
        );
        assert_eq!(mode(&old), 0o755);
        // Ours: closed to others, nothing to say.
        assert_eq!(old_temp_results_in(temp.path(), None, me), None);
        assert_eq!(mode(&old), 0o700);
        assert_eq!(mode(&tasks), 0o700);
        // A link there: said, never followed.
        fs::remove_dir_all(&old).unwrap();
        let elsewhere = temp.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &old).unwrap();
        assert!(
            old_temp_results_in(temp.path(), None, me)
                .unwrap()
                .contains("Batonly")
        );
        // Another user's: nothing to say, as nothing this user could do.
        assert_eq!(old_temp_results_in(temp.path(), None, me + 1), None);
        // The real temp folder's location is refused for saving.
        let real_old = std::env::temp_dir().join("Batonly").join("Tasks");
        let e = results_base(&real_old).unwrap_err();
        assert!(e.to_string().contains("temp folder"), "{e}");
        assert!(save_into(&task(Vec::new()), &real_old.join("x"), 1).is_err());
    }

    #[test]
    fn a_file_is_not_a_results_folder() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("Tasks");
        fs::write(&file, b"x").unwrap();
        assert!(results_base(&file).is_err());
        assert!(save(&task(Vec::new()), &file, 1_794_492_131_000).is_err());
    }

    #[test]
    fn names_cannot_escape_the_folder() {
        assert_eq!(safe_file_name("../../etc/passwd", "x"), "passwd");
        assert_eq!(safe_file_name("..\\..\\boot.ini", "x"), "boot.ini");
        assert_eq!(safe_file_name(".bashrc", "x"), "bashrc");
        assert_eq!(safe_file_name("..", "x"), "x");
        assert_eq!(safe_file_name("a\u{0}b:c.txt", "x"), "abc.txt");
        // Dots and spaces in front, in any order: never a hidden file,
        // never only an extension.
        for (name, want) in [
            (". .bashrc", "bashrc"),
            ("..  .git", "git"),
            (" . . .envrc", "envrc"),
            (".\u{a0}.npmrc", "npmrc"),
            ("\u{3000}.\t.DS_Store", "DS_Store"),
            (". .bat", "bat"),
            (". . ", "x"),
            ("...", "x"),
            ("a.txt . .", "a.txt"),
            (" report .pdf ", "report .pdf"),
        ] {
            let got = safe_file_name(name, "x");
            assert_eq!(got, want, "{name:?}");
            assert!(!got.starts_with('.'), "{name:?}");
        }
        // Never an option to a command run on the folder.
        assert_eq!(safe_file_name("-rf", "x"), "_-rf");
        assert_eq!(
            safe_file_name("--checkpoint-action=x.sh", "x"),
            "_--checkpoint-action=x.sh"
        );
        assert_eq!(safe_file_name(". -n", "x"), "_-n");
        assert_eq!(safe_file_name("a-b", "x"), "a-b");
        assert_eq!(slug("Summarise the Q3 report!"), "summarise-the-q3-report");
        assert_eq!(slug("!!!"), "task");
    }

    fn file_artifact(name: &str, path: &Path) -> Artifact {
        Artifact {
            name: name.into(),
            media_type: "application/octet-stream".into(),
            text: None,
            local_path: Some(path.display().to_string()),
            size: 3,
            renamed: false,
            unavailable: false,
        }
    }

    #[test]
    fn staged_downloads_are_moved_into_the_folder_others_copied() {
        let base = tempfile::tempdir().unwrap();
        let staging = base.path().join(".incoming-x");
        fs::create_dir_all(&staging).unwrap();
        let staged = staging.join("1-a.csv");
        fs::write(&staged, b"abc").unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let other = elsewhere.path().join("b.csv");
        fs::write(&other, b"def").unwrap();
        let t = task(vec![
            file_artifact("a.csv", &staged),
            file_artifact("b.csv", &other),
        ]);
        let dir = save_staged(&t, base.path(), Some(&staging), 1_794_492_131_000).unwrap();
        assert_eq!(fs::read(dir.join("a.csv")).unwrap(), b"abc");
        assert!(
            !staged.exists(),
            "moved, so it takes no second copy's space"
        );
        assert_eq!(fs::read(dir.join("b.csv")).unwrap(), b"def");
        assert!(
            other.exists(),
            "a file outside the staging folder is copied"
        );
    }

    #[test]
    fn a_file_that_cant_be_written_fails_the_save_and_is_added_later() {
        let base = tempfile::tempdir().unwrap();
        let staging = base.path().join(".incoming-y");
        fs::create_dir_all(&staging).unwrap();
        let staged = staging.join("1-a.csv");
        fs::write(&staged, b"abc").unwrap();
        let t = task(vec![file_artifact("a.csv", &staged)]);
        // Something that isn't a file holds the name: writing it fails.
        let first = save(&task(vec![]), base.path(), 1_794_492_131_000).unwrap();
        let blocker = first.join("a.csv");
        fs::create_dir_all(blocker.join("inside")).unwrap();
        let e = save_staged(&t, base.path(), Some(&staging), 1_794_492_131_000).unwrap_err();
        assert!(e.to_string().contains("couldn't be saved"), "{e}");
        assert!(staged.exists(), "still staged");
        // Once the name is free, a later save puts it in the same folder.
        fs::remove_dir_all(&blocker).unwrap();
        let dir = save_staged(&t, base.path(), Some(&staging), 1_794_492_131_000).unwrap();
        assert_eq!(dir, first);
        assert_eq!(fs::read(dir.join("a.csv")).unwrap(), b"abc");
    }

    /// What a save creates is for this user only: the folders (missing
    /// parents of the base too) and every file in the task's folder. A
    /// base that was there keeps its mode.
    #[cfg(unix)]
    #[test]
    fn results_are_saved_for_this_user_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777;
        let root = tempfile::tempdir().unwrap();
        let src = tempfile::tempdir().unwrap();
        let real = src.path().join("chart.png");
        fs::write(&real, b"png").unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o644)).unwrap();
        let t = task(vec![file_artifact("chart.png", &real)]);

        let base = root.path().join("Batonly").join("Tasks");
        let dir = save(&t, &base, 1_794_492_131_000).unwrap();
        for folder in [&dir, &base, &root.path().join("Batonly")] {
            assert_eq!(mode(folder), 0o700, "{}", folder.display());
        }
        let mut seen = 0;
        for entry in fs::read_dir(&dir).unwrap() {
            let p = entry.unwrap().path();
            assert_eq!(mode(&p), 0o600, "{}", p.display());
            seen += 1;
        }
        assert_eq!(seen, 3, "result.md, task.json and the file");
        // Written again (a later usage record): still private.
        save_into(&t, &dir, 1_794_492_132_000).unwrap();
        assert_eq!(mode(&dir.join("result.md")), 0o600);

        let shared = root.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();
        let mut other = t.clone();
        other.local_id = "local-000456".into();
        let dir = save(&other, &shared, 1_794_492_131_000).unwrap();
        assert_eq!(mode(&shared), 0o755, "the user's own folder is left alone");
        assert_eq!(mode(&dir), 0o700);
    }

    #[test]
    fn saves_text_and_files_and_skips_symlinks() {
        let base = tempfile::tempdir().unwrap();
        let src = tempfile::tempdir().unwrap();
        let real = src.path().join("chart.png");
        fs::write(&real, b"png").unwrap();
        let secret = src.path().join("secret");
        fs::write(&secret, b"do not copy").unwrap();
        let link = src.path().join("link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&secret, &link).unwrap();

        let t = task(vec![
            Artifact {
                name: "summary.md".into(),
                media_type: "text/markdown".into(),
                text: Some("- point one".into()),
                local_path: None,
                size: 11,
                renamed: false,
                unavailable: false,
            },
            Artifact {
                name: "../chart.png".into(),
                media_type: "image/png".into(),
                text: None,
                local_path: Some(real.display().to_string()),
                size: 3,
                renamed: false,
                unavailable: false,
            },
            Artifact {
                name: "notes.txt".into(),
                media_type: "text/plain".into(),
                text: None,
                local_path: Some(link.display().to_string()),
                size: 0,
                renamed: false,
                unavailable: false,
            },
        ]);
        let dir = save(&t, base.path(), 1_794_492_131_000).unwrap();

        assert_eq!(dir.parent().unwrap(), base.path());
        assert!(
            dir.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("2026-11-12-summarise-the-q3-report-")
        );
        let md = fs::read_to_string(dir.join("result.md")).unwrap();
        assert!(md.contains("- point one"));
        assert!(md.contains("Status: Done"));
        assert_eq!(fs::read(dir.join("chart.png")).unwrap(), b"png");
        assert!(
            !dir.join("notes.txt").exists(),
            "a symlinked artifact is not followed"
        );
        #[cfg(unix)]
        assert!(md.contains("notes.txt was not saved"));
        assert!(dir.join("task.json").exists());

        // Saving the same task again uses its folder (no second copy), and
        // keeps the files already copied there.
        let again = save(&t, base.path(), 1_794_492_131_000).unwrap();
        assert_eq!(again, dir);
        assert_eq!(fs::read(dir.join("chart.png")).unwrap(), b"png");
        let md = fs::read_to_string(dir.join("result.md")).unwrap();
        assert!(md.contains("- File: [chart.png](chart.png)"), "{md}");
    }

    #[test]
    fn reserved_names_and_resaving() {
        let base = tempfile::tempdir().unwrap();
        let src = tempfile::tempdir().unwrap();
        let a = src.path().join("a");
        let b = src.path().join("b");
        fs::write(&a, b"A").unwrap();
        fs::write(&b, b"B").unwrap();
        let file = |name: &str, p: &Path| Artifact {
            name: name.into(),
            media_type: "application/octet-stream".into(),
            text: None,
            local_path: Some(p.display().to_string()),
            size: 1,
            renamed: false,
            unavailable: false,
        };
        let t = task(vec![
            file("task.json", &a),
            file("report.pdf", &a),
            file("report.pdf", &b),
        ]);
        let dir = save(&t, base.path(), 1_794_492_131_000).unwrap();
        // The artifact named task.json doesn't overwrite A's own task.json.
        assert_eq!(fs::read(dir.join("task-2.json")).unwrap(), b"A");
        assert!(
            fs::read_to_string(dir.join("task.json"))
                .unwrap()
                .contains("local-000123")
        );
        assert_eq!(fs::read(dir.join("report.pdf")).unwrap(), b"A");
        assert_eq!(fs::read(dir.join("report-2.pdf")).unwrap(), b"B");

        // Re-saving (final usage arrived) copies nothing again and links the same names.
        save_into(&t, &dir, 1_794_492_131_000).unwrap();
        let mut names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "report-2.pdf",
                "report.pdf",
                "result.md",
                "task-2.json",
                "task.json"
            ]
        );
        let md = fs::read_to_string(dir.join("result.md")).unwrap();
        assert!(
            md.contains("[report-2.pdf](report-2.pdf)")
                && md.contains("[task-2.json](task-2.json)")
        );
    }

    #[test]
    fn names_lose_unicode_tricks_and_windows_traps() {
        // Bidi override and other invisible format characters.
        assert_eq!(
            safe_file_name("invoice\u{202e}fdp.exe", "x"),
            "invoicefdp.exe"
        );
        assert_eq!(safe_file_name("a\u{200b}b\u{feff}.txt", "x"), "ab.txt");
        // Look-alike slashes.
        assert_eq!(safe_file_name("etc\u{2215}passwd", "x"), "etc_passwd");
        assert_eq!(safe_file_name("a\u{ff0f}b", "x"), "a_b");
        // Trailing dots and spaces, which Windows drops.
        assert_eq!(safe_file_name("report.pdf. . ", "x"), "report.pdf");
        assert_eq!(safe_file_name(" . ", "x"), "x");
        // Device names, whatever the case or extension.
        assert_eq!(safe_file_name("CON", "x"), "_CON");
        assert_eq!(safe_file_name("nul.txt", "x"), "_nul.txt");
        assert_eq!(safe_file_name("com1.log", "x"), "_com1.log");
        assert_eq!(safe_file_name("lpt\u{b9}", "x"), "_lpt\u{b9}");
        assert_eq!(safe_file_name("console.txt", "x"), "console.txt");
        assert_eq!(safe_file_name("com10", "x"), "com10");
        // Bytes, not characters, keeping the extension.
        let long = format!("{}.pdf", "\u{00e9}".repeat(150));
        let cut = safe_file_name(&long, "x");
        assert!(cut.len() <= NAME_MAX_BYTES, "{}", cut.len());
        assert_eq!(cut.rsplit_once('.').map(|(_, e)| e), Some("pdf"));
        // A cut that ends on a dot is trimmed again, so `result_name` still
        // sees the extension Windows would use.
        let tricky = format!("{}.exe.{}", "a".repeat(195), "b".repeat(20));
        let cut = safe_file_name(&tricky, "x");
        assert!(!cut.ends_with('.'), "{cut}");
        assert_eq!(result_name(&tricky, "x"), (format!("{cut}.txt"), true));
        // NFC: a decomposed é is the same name as a composed one.
        assert_eq!(safe_file_name("cafe\u{301}.txt", "x"), "caf\u{e9}.txt");
    }

    /// The deny list this allow list replaced (#143, #148), kept so every
    /// extension it renamed is shown to be renamed still (#605).
    const OLD_DENY_LIST: [&str; 202] = [
        "app",
        "command",
        "tool",
        "terminal",
        "term",
        "fileloc",
        "webloc",
        "inetloc",
        "afploc",
        "ftploc",
        "vncloc",
        "nfsloc",
        "mailloc",
        "atloc",
        "newsloc",
        "webarchive",
        "sparseimage",
        "sparsebundle",
        "cdr",
        "scpt",
        "scptd",
        "applescript",
        "workflow",
        "action",
        "pkg",
        "mpkg",
        "dmg",
        "prefpane",
        "saver",
        "osax",
        "kext",
        "plugin",
        "bundle",
        "jar",
        "jnlp",
        "mobileconfig",
        "shortcut",
        "mobile",
        "configprofile",
        "provisionprofile",
        "asif",
        "udif",
        "dmgpart",
        "dvdr",
        "toast",
        "nslloc",
        "wflow",
        "webbookmark",
        "webhistory",
        "internetconnect",
        "networkconnect",
        "savedsearch",
        "backupbundle",
        "crwebloc",
        "exe",
        "com",
        "scr",
        "pif",
        "bat",
        "cmd",
        "cpl",
        "msc",
        "msi",
        "msp",
        "mst",
        "msix",
        "msixbundle",
        "appx",
        "appxbundle",
        "appref-ms",
        "application",
        "gadget",
        "hta",
        "js",
        "jse",
        "vbs",
        "vbe",
        "wsf",
        "wsh",
        "wsc",
        "ps1",
        "ps1xml",
        "ps2",
        "psc1",
        "psm1",
        "psd1",
        "reg",
        "inf",
        "lnk",
        "url",
        "scf",
        "chm",
        "hlp",
        "library-ms",
        "search-ms",
        "accdr",
        "accda",
        "ppkg",
        "msu",
        "wsb",
        "udl",
        "contact",
        "xsl",
        "xslt",
        "searchconnector-ms",
        "settingcontent-ms",
        "diagcab",
        "xll",
        "iso",
        "img",
        "vhd",
        "vhdx",
        "py",
        "pyw",
        "pyc",
        "pyz",
        "pl",
        "rb",
        "rdp",
        "appinstaller",
        "msappinstaller",
        "mht",
        "mhtml",
        "xbap",
        "website",
        "theme",
        "themepack",
        "deskthemepack",
        "iqy",
        "slk",
        "ws",
        "cab",
        "vsto",
        "ade",
        "adp",
        "mde",
        "mda",
        "accde",
        "sct",
        "pyzw",
        "pyo",
        "rbw",
        "wll",
        "dqy",
        "oqy",
        "rqy",
        "odc",
        "mdb",
        "accdb",
        "msrcincident",
        "osdx",
        "shs",
        "shb",
        "xnk",
        "ins",
        "isp",
        "prf",
        "ps2xml",
        "psc2",
        "cdxml",
        "diagcfg",
        "diagpkg",
        "mad",
        "maf",
        "mag",
        "mam",
        "maq",
        "mar",
        "mas",
        "mat",
        "mau",
        "mav",
        "maw",
        "mdt",
        "mdw",
        "mdz",
        "printerexport",
        "webpnp",
        "asx",
        "its",
        "cnt",
        "hpj",
        "osd",
        "ops",
        "cer",
        "crt",
        "der",
        "desktop",
        "sh",
        "bash",
        "zsh",
        "csh",
        "ksh",
        "run",
        "bin",
        "appimage",
        "deb",
        "rpm",
        "flatpakref",
        "flatpakrepo",
        "flatpak",
        "snap",
    ];

    /// A full copy of the `ALLOWED` list, written out, so a merge that
    /// drops or adds an entry fails by name (#605).
    #[rustfmt::skip]
    const EXPECTED_ALLOWED: [&str; 38] = [
        "txt", "md", "markdown", "rst", "csv", "tsv", "json", "jsonl", "yaml", "yml", "toml", "log",
        "pdf", "docx", "xlsx", "pptx",
        "png", "jpg", "jpeg", "gif", "webp", "bmp", "tif", "tiff", "heic", "avif",
        "mp3", "wav", "flac", "ogg", "opus", "m4a", "aac",
        "mp4", "mov", "webm", "mkv", "m4v",
    ];

    /// Taken off the list by the coordinator's decision of 2026-11-24
    /// (macros under the same extension, embedded objects): renamed.
    #[test]
    fn rtf_and_opendocument_get_txt() {
        for ext in ["rtf", "odt", "ods", "odp", "RTF", "Odt"] {
            let name = format!("x.{ext}");
            assert_eq!(result_name(&name, "x"), (format!("{name}.txt"), true));
        }
    }

    /// Each check of `name_needs_txt` on its own, so dropping one fails a
    /// test even where the extension rules would rename the name anyway.
    #[test]
    fn each_name_check_hits_on_its_own() {
        let hits = [
            // Trailing dot or space.
            "a.pdf.",
            "a.pdf ",
            "a.pdf\u{3000}",
            "a.pdf\u{a0}",
            // Characters Windows refuses.
            "a:b.pdf",
            "a*b.pdf",
            "a?b.pdf",
            "a\"b.pdf",
            "a<b.pdf",
            "a>b.pdf",
            "a|b.pdf",
            // Control and format characters.
            "a\u{0}b.pdf",
            "a\u{1b}b.pdf",
            "a\u{85}b.pdf",
            "a\u{202e}b.pdf",
            "a\u{200b}b.pdf",
            "a\u{feff}b.pdf",
            "a\u{e0041}b.pdf",
            // Blank-like characters, mid-name.
            "a\u{34f}b.pdf",
            "a\u{115f}b.pdf",
            "a\u{1160}b.pdf",
            "a\u{3164}b.pdf",
            "a\u{ffa0}b.pdf",
            "a\u{17b4}b.pdf",
            "a\u{17b5}b.pdf",
            "a\u{180b}b.pdf",
            "a\u{180f}b.pdf",
            "a\u{fe0f}b.pdf",
            "a\u{e0100}b.pdf",
            "a\u{2800}b.pdf",
            "a\u{2028}b.pdf",
            "a\u{2029}b.pdf",
            "a\u{a0}b.pdf",
            "a\u{2000}b.pdf",
            "a\u{200a}b.pdf",
            "a\u{3000}b.pdf",
            "report.pdf\u{3164}\u{3164}.exe",
            // Windows device stems.
            "CON.pdf",
            "con",
            "PRN.md",
            "aux.tar.gz",
            "NUL",
            "COM1.png",
            "com9",
            "LPT1.txt",
            "lpt9.md",
            "conin$.txt",
            // Leading dot with no other extension.
            ".bashrc",
            ".pdf",
            "..md",
            // Empty stem.
            "..pdf",
            " .pdf",
            ". .md",
        ];
        for raw in hits {
            assert!(name_needs_txt(raw), "{raw:?}");
            assert!(result_name(raw, "x").1, "{raw:?}");
        }
        let passes = [
            "report.pdf",
            "a b.pdf",
            "con-notes.md",
            "console.txt",
            "com10.md",
            "lpt.md",
            ".bashrc.txt",
            "dir/a.pdf",
            "a.b.c.json",
            "caf\u{e9}.md",
            // CJK, Hangul and emoji names pass; only the blank-like or
            // format characters among them (U+3000, U+3164, U+FE0F, U+200D…)
            // hit.
            "\u{62a5}\u{544a}.pdf",
            "\u{5831}\u{544a} 2026.docx",
            "\u{30ec}\u{30dd}\u{30fc}\u{30c8}.md",
            "\u{bcf4}\u{ace0}\u{c11c}.xlsx",
            "\u{1f600}.png",
            "\u{1f389} notes.md",
        ];
        // An emoji joined with U+200D (a format character) is renamed.
        assert!(name_needs_txt("\u{1f468}\u{200d}\u{1f4bb}.md"));
        for raw in passes {
            assert!(!name_needs_txt(raw), "{raw:?}");
        }
    }

    #[test]
    fn the_allow_list_is_exactly_the_reviewed_one() {
        for ext in EXPECTED_ALLOWED {
            assert!(ALLOWED.contains(&ext), "{ext} dropped from ALLOWED");
        }
        for ext in ALLOWED {
            assert!(EXPECTED_ALLOWED.contains(ext), "{ext} added to ALLOWED");
        }
        assert_eq!(EXPECTED_ALLOWED.len(), ALLOWED.len());
        // Every entry keeps its name, whatever its case.
        for ext in EXPECTED_ALLOWED {
            for e in [ext.to_owned(), ext.to_uppercase(), mixed_case(ext)] {
                let name = format!("report.{e}");
                assert_eq!(result_name(&name, "x"), (name.clone(), false), "{name}");
            }
        }
    }

    fn mixed_case(s: &str) -> String {
        s.chars()
            .enumerate()
            .map(|(i, c)| {
                if i % 2 == 0 {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            })
            .collect()
    }

    #[test]
    fn names_off_the_allow_list_or_failing_a_check_get_txt() {
        let long_pdf = format!("{}.pdf", "a".repeat(300));
        let long_exe = format!("{}.exe", "a".repeat(300));
        // (B's name, saved name, renamed)
        let cases: &[(&str, &str, bool)] = &[
            // Kept: on the list, last extension only.
            ("report.pdf", "report.pdf", false),
            ("Chart.PNG", "Chart.PNG", false),
            ("data.v2.CsV", "data.v2.CsV", false),
            ("archive.tar.json", "archive.tar.json", false),
            ("song.m4a", "song.m4a", false),
            ("dir/sub/notes.md", "notes.md", false),
            ("..\\..\\notes.md", "notes.md", false),
            (".bashrc.txt", "bashrc.txt", false),
            // Off the list.
            ("report.pdf.exe", "report.pdf.exe.txt", true),
            ("page.html", "page.html.txt", true),
            ("page.HTM", "page.HTM.txt", true),
            ("logo.svg", "logo.svg.txt", true),
            ("feed.xml", "feed.xml.txt", true),
            ("bundle.zip", "bundle.zip.txt", true),
            ("bundle.tar.gz", "bundle.tar.gz.txt", true),
            ("bundle.7z", "bundle.7z.txt", true),
            ("budget.xlsm", "budget.xlsm.txt", true),
            ("letter.docm", "letter.docm.txt", true),
            ("deck.pptm", "deck.pptm.txt", true),
            ("app.ipa", "app.ipa.txt", true),
            ("remote.rdpw", "remote.rdpw.txt", true),
            ("Main.class", "Main.class.txt", true),
            ("Setup.EXE", "Setup.EXE.txt", true),
            ("go.Command", "go.Command.txt", true),
            ("README", "README.txt", true),
            ("pdf", "pdf.txt", true),
            ("../../etc/passwd", "passwd.txt", true),
            // Name checks, whatever the extension.
            ("a.exe.", "a.exe.txt", true),
            ("a.exe ", "a.exe.txt", true),
            ("report.pdf.", "report.pdf.txt", true),
            ("report.pdf ", "report.pdf.txt", true),
            ("report.pdf. . ", "report.pdf.txt", true),
            ("a.txt:stream", "a.txtstream.txt", true),
            ("a:b.pdf", "ab.pdf.txt", true),
            ("what?.pdf", "what.pdf.txt", true),
            ("a|b.png", "ab.png.txt", true),
            ("invoice\u{202e}fdp.exe", "invoicefdp.exe.txt", true),
            ("report\u{202e}txt.pdf", "reporttxt.pdf.txt", true),
            ("a\u{200b}b.txt", "ab.txt.txt", true),
            ("tab\there.md", "tabhere.md.txt", true),
            ("CON.txt", "_CON.txt.txt", true),
            ("con", "_con.txt", true),
            ("nul", "_nul.txt", true),
            ("Nul.Pdf", "_Nul.Pdf.txt", true),
            ("COM1.png", "_COM1.png.txt", true),
            ("lpt9.md", "_lpt9.md.txt", true),
            ("lpt\u{b9}.md", "_lpt\u{b9}.md.txt", true),
            ("AUX .md", "_AUX .md.txt", true),
            (".bashrc", "bashrc.txt", true),
            (".pdf", "pdf.txt", true),
            (".PNG", "PNG.txt", true),
            ("..pdf", "pdf.txt", true),
            (" .pdf", "pdf.txt", true),
            ("", "x.txt", true),
            ("...", "x.txt", true),
            // Look-alike dots are not dots.
            ("report\u{2024}pdf", "report\u{2024}pdf.txt", true),
            ("report.pdf\u{2024}exe", "report.pdf\u{2024}exe.txt", true),
            ("report\u{ff0e}pdf", "report\u{ff0e}pdf.txt", true),
            (
                "report.\u{ff50}\u{ff44}\u{ff46}",
                "report.\u{ff50}\u{ff44}\u{ff46}.txt",
                true,
            ),
            // NFC makes the Kelvin sign a `K`; B's extension was not `mkv`.
            ("film.m\u{212a}v", "film.mKv.txt", true),
            // Not device names: kept.
            ("console.txt", "console.txt", false),
            ("com10.txt", "com10.txt", false),
        ];
        for (raw, saved, renamed) in cases {
            assert_eq!(
                result_name(raw, "x"),
                ((*saved).to_owned(), *renamed),
                "{raw:?}"
            );
        }
        // A very long name is cut, keeping its extension, before the list.
        let (cut, renamed) = result_name(&long_pdf, "x");
        assert!(
            !renamed && extension(&cut) == Some("pdf") && cut.len() <= NAME_MAX_BYTES,
            "{cut}"
        );
        let (cut, renamed) = result_name(&long_exe, "x");
        assert!(renamed && cut.ends_with(".exe.txt"), "{cut}");
        // A cut that leaves an allowed extension B didn't give is renamed.
        let made_pdf = format!("{}.pdf{}", "a".repeat(196), "b".repeat(20));
        assert_eq!(
            safe_file_name(&made_pdf, "x"),
            format!("{}.pdf", "a".repeat(196))
        );
        assert!(result_name(&made_pdf, "x").1);
    }

    #[test]
    fn every_extension_the_old_deny_list_renamed_is_renamed() {
        for ext in OLD_DENY_LIST {
            assert!(!ALLOWED.contains(&ext), "{ext}");
            for e in [ext.to_owned(), ext.to_uppercase(), mixed_case(ext)] {
                let name = format!("x.{e}");
                assert_eq!(
                    result_name(&name, "x"),
                    (format!("{name}.txt"), true),
                    "{name}"
                );
                // Only an extension: still that type on Windows.
                let bare = format!(".{e}");
                assert!(result_name(&bare, "x").1, "{bare}");
            }
        }
    }

    proptest::proptest! {
        /// An extension not on the list always gets `.txt`, whatever the
        /// stem.
        #[test]
        fn an_extension_off_the_list_always_gets_txt(
            stem in "[A-Za-z0-9 _.-]{1,40}",
            ext in "[^./\\\\]{1,12}",
        ) {
            proptest::prop_assume!(!ALLOWED.iter().any(|a| a.eq_ignore_ascii_case(&ext)));
            let raw = format!("{stem}.{ext}");
            let (saved, renamed) = result_name(&raw, "x");
            proptest::prop_assert!(renamed, "{raw:?} -> {saved:?}");
            proptest::prop_assert!(extension(&saved) == Some("txt"), "{raw:?} -> {saved:?}");
        }

        /// Whatever B names a file, built from stems, hostile characters,
        /// allowed and other extensions, trailing junk and lengths over the
        /// cap: the saved name either keeps an allowed extension that is
        /// B's own last extension, or ends in the `.txt` this app added.
        #[test]
        fn a_saved_name_is_allowed_or_ends_in_added_txt(raw in hostile_name()) {
            let (saved, renamed) = result_name(&raw, "x");
            if renamed {
                proptest::prop_assert!(extension(&saved) == Some("txt"), "{raw:?} -> {saved:?}");
            } else {
                let ext = extension(&saved).unwrap_or_default();
                proptest::prop_assert!(allowed_ext(ext), "{raw:?} -> {saved:?}");
                let raw_last = raw.rsplit(['/', '\\']).next().unwrap_or_default();
                proptest::prop_assert_eq!(extension(raw_last), Some(ext), "{:?}", raw);
                proptest::prop_assert!(!name_needs_txt(&raw), "{raw:?}");
            }
        }
    }

    /// Names mixed from the pieces B could use against the rule.
    fn hostile_name() -> impl proptest::strategy::Strategy<Value = String> {
        use proptest::prelude::*;
        let stem = prop_oneof![
            4 => "[A-Za-z0-9 _-]{1,20}",
            1 => "\\PC{1,20}",
            1 => Just("CON".to_owned()),
            1 => Just("nul".to_owned()),
            1 => Just(String::new()),
            1 => (150usize..260).prop_map(|n| "a".repeat(n)),
            1 => (40usize..90).prop_map(|n| "\u{e9}".repeat(n)),
        ];
        let junk = prop_oneof![
            Just(""),
            Just(""),
            Just(""),
            Just("."),
            Just(" "),
            Just(":"),
            Just(":stream"),
            Just("\u{202e}"),
            Just("\u{200b}"),
            Just("\u{3164}"),
            Just("\u{a0}"),
            Just("\u{fe0f}"),
            Just("\u{2024}"),
            Just("\u{ff0e}"),
            Just("/"),
            Just("\\"),
            Just("*"),
            Just("\u{0}"),
        ];
        let ext = prop_oneof![
            3 => proptest::sample::select(ALLOWED.to_vec()).prop_map(str::to_owned),
            1 => proptest::sample::select(ALLOWED.to_vec()).prop_map(str::to_uppercase),
            2 => proptest::sample::select(OLD_DENY_LIST.to_vec()).prop_map(str::to_owned),
            1 => Just("rtf".to_owned()),
            1 => Just("html".to_owned()),
            1 => "[a-z0-9]{1,20}",
            1 => "\\PC{1,6}",
        ];
        let part =
            (junk.clone(), ext.clone(), junk.clone()).prop_map(|(a, e, b)| format!("{a}.{e}{b}"));
        (
            junk.clone(),
            stem,
            proptest::collection::vec(part, 0..3),
            junk,
        )
            .prop_map(|(lead, stem, parts, tail)| format!("{lead}{stem}{}{tail}", parts.concat()))
    }

    #[test]
    fn renamed_files_stay_unique_and_say_why() {
        let file = |name: &str| Artifact {
            name: name.into(),
            media_type: "application/octet-stream".into(),
            text: None,
            local_path: Some("/nowhere".into()),
            size: 1,
            renamed: false,
            unavailable: false,
        };
        let t = task(vec![
            file("go.command"),
            file("go.command.txt"),
            file("cafe\u{301}.md"),
            file("CAF\u{c9}.md"),
            file("report.ipa"),
            file("report.ipa.txt"),
            file("stra\u{df}e.md"),
            file("STRASSE.md"),
            file("\u{fb01}le.md"),
            file("dir/notes.md"),
            file("\u{1e9e}.md"),
            file("\u{df}.md"),
            file("fi.md"),
            file("\u{fb01}.md"),
        ]);
        let got: Vec<_> = file_names(&t).into_iter().map(Option::unwrap).collect();
        // Renamed only where `.txt` was added, not for `-2` or a dropped path.
        let flags: Vec<_> = got.iter().map(|(_, r)| *r).collect();
        assert_eq!(
            flags,
            [
                true, false, false, false, true, false, false, false, false, false, false, false,
                false, false
            ]
        );
        let names: Vec<_> = got.into_iter().map(|(n, _)| n).collect();
        assert_eq!(
            names,
            [
                "go.command.txt",
                "go.command-2.txt",
                "caf\u{e9}.md",
                "CAF\u{c9}-2.md",
                "report.ipa.txt",
                "report.ipa-2.txt",
                // NFKC and both case mappings: one file on any file system.
                "stra\u{df}e.md",
                "STRASSE-2.md",
                "\u{fb01}le.md",
                "notes.md",
                "\u{1e9e}.md",
                "\u{df}-2.md",
                "fi.md",
                "\u{fb01}-2.md",
            ]
        );
    }

    #[test]
    fn result_md_escapes_what_b_named() {
        let base = tempfile::tempdir().unwrap();
        let src = tempfile::tempdir().unwrap();
        let f = src.path().join("f");
        fs::write(&f, b"x").unwrap();
        let mut t = task(vec![
            Artifact {
                name: "a](https://evil.example)[b.pdf".into(),
                media_type: "application/pdf".into(),
                text: None,
                local_path: Some(f.display().to_string()),
                size: 1,
                renamed: false,
                unavailable: false,
            },
            Artifact {
                name: "run.command".into(),
                media_type: "application/octet-stream".into(),
                text: None,
                local_path: Some(f.display().to_string()),
                size: 1,
                renamed: false,
                unavailable: false,
            },
            Artifact {
                name: "invoice\u{202e}fdp.exe".into(),
                media_type: "application/pdf".into(),
                text: None,
                local_path: Some(f.display().to_string()),
                size: 1,
                renamed: false,
                unavailable: false,
            },
        ]);
        t.agent_name = "[Batonly](https://evil.example)".into();
        let dir = save(&t, base.path(), 1_794_492_131_000).unwrap();
        let md = fs::read_to_string(dir.join("result.md")).unwrap();
        assert!(!md.contains("](https://evil"), "{md}");
        // Only the last path component is kept, and its brackets are text.
        assert!(
            md.contains(r"- File: [evil.example\)\[b.pdf](evil.example%29%5Bb.pdf)"),
            "{md}"
        );
        assert!(
            md.contains("Agent: \\[Batonly\\]\\(https\\://evil.example\\)"),
            "{md}"
        );
        assert!(
            md.contains(
                "[run.command.txt](run.command.txt) (saved as run.command.txt so it can't be run by accident; the sender called it run.command)"
            ),
            "{md}"
        );
        assert!(dir.join("run.command.txt").exists());
        assert!(!dir.join("run.command").exists());
        // B's name is shown without its bidi override.
        assert!(
            md.contains("the sender called it invoice fdp.exe)") && !md.contains('\u{202e}'),
            "{md}"
        );
        assert!(dir.join("invoicefdp.exe.txt").exists());
    }

    #[test]
    fn the_reason_is_given_only_for_an_extension_off_the_list() {
        let base = tempfile::tempdir().unwrap();
        let src = tempfile::tempdir().unwrap();
        let f = src.path().join("f");
        fs::write(&f, b"x").unwrap();
        let file = |name: &str| Artifact {
            name: name.into(),
            media_type: "application/pdf".into(),
            text: None,
            local_path: Some(f.display().to_string()),
            size: 1,
            renamed: false,
            unavailable: false,
        };
        let t = task(vec![file("report.pdf "), file("a?.txt")]);
        let dir = save(&t, base.path(), 1_794_492_131_000).unwrap();
        let md = fs::read_to_string(dir.join("result.md")).unwrap();
        assert!(
            md.contains("(saved as report.pdf.txt; the sender called it report.pdf )"),
            "{md}"
        );
        assert!(
            md.contains("(saved as a.txt.txt; the sender called it a?.txt)"),
            "{md}"
        );
        assert!(!md.contains("by accident"), "{md}");
    }

    #[test]
    fn markdown_text_has_no_bare_links_and_no_blank_tricks() {
        assert_eq!(md_text("https://x.example/a"), "https\\://x.example/a");
        assert_eq!(md_text("see WWW.x.example"), "see WWW\\.x.example");
        assert_eq!(md_text("me@x.example"), "me\\@x.example");
        assert_eq!(md_text("wwwx"), "wwwx");
        assert_eq!(md_text("\u{e9}\u{e9}.pdf"), "\u{e9}\u{e9}.pdf");
        for c in [
            '\u{3164}',
            '\u{fe0f}',
            '\u{2028}',
            '\u{a0}',
            '\u{2800}',
            '\u{e0100}',
        ] {
            assert_eq!(md_text(&format!("a{c}b")), "a b", "{c:?}");
        }
    }

    /// The usage line of the header takes the cost only as a decimal
    /// amount: a figure that is anything else adds no text of its own, on
    /// that line or after it.
    #[test]
    fn the_header_takes_a_cost_only_as_an_amount() {
        use crate::model::Payer;
        let base = tempfile::tempdir().unwrap();
        let header = |n: u32, cost: Option<&str>, source: &str, payer: Payer| {
            let mut t = task(vec![]);
            t.local_id = format!("local-{n:06}");
            t.usage = Some(crate::model::Usage {
                seq: 1,
                is_final: true,
                wall_clock_s: 12,
                turns: 3,
                cost_usd: cost.map(str::to_owned),
                cost_source: source.into(),
                cap_hit: None,
                payer,
            });
            let dir = save(&t, base.path(), 1_794_492_131_000).unwrap();
            let md = fs::read_to_string(dir.join("result.md")).unwrap();
            let (head, request) = md.split_once("\n## Your request\n").unwrap();
            assert!(!request.contains("## Your request"), "{md}");
            head.to_owned()
        };
        let plain = header(1, None, "provider_reported", Payer::Requester);
        assert!(plain.ends_with("- Usage: 3 turns, 12 s\n"), "{plain}");
        let amount = header(2, Some("0.0125"), "provider_reported", Payer::Requester);
        assert!(
            amount.ends_with("- Usage: 3 turns, 12 s, $0.0125\n"),
            "{amount}"
        );
        // A's own spend is bare; B's (Mode 1) names B, and one that doesn't
        // say who paid says so.
        let theirs = header(3, Some("0.40"), "provider_reported", Payer::Provider);
        assert!(
            theirs.ends_with("- Usage: 3 turns, 12 s, $0.40, paid by Sam\n"),
            "{theirs}"
        );
        let unsaid = header(4, Some("0.40"), "computed", Payer::Unknown);
        assert!(
            unsaid.ends_with("- Usage: 3 turns, 12 s, $0.40 (who paid is unknown)\n"),
            "{unsaid}"
        );
        // An unpriced Mode 1 model: "cost unknown", never "$0.00".
        let unpriced = header(5, Some("0"), "unknown", Payer::Provider);
        assert!(
            unpriced.ends_with("- Usage: 3 turns, 12 s, cost unknown, paid by Sam\n"),
            "{unpriced}"
        );
        for (n, odd) in [
            "1.5\n- Status: Failed\n\n## Your request\n\n[open](https://example.invalid/x)",
            "1.5 [open](https://example.invalid/x)",
            "<b>1</b>",
            "1e3",
            "-1",
            "",
        ]
        .into_iter()
        .enumerate()
        {
            // Anything but an amount adds no text of B's: "cost unknown".
            let got = header(
                10 + u32::try_from(n).unwrap(),
                Some(odd),
                "provider_reported",
                Payer::Requester,
            );
            assert_eq!(
                got,
                plain.replace("12 s\n", "12 s, cost unknown\n"),
                "{odd:?}"
            );
        }
    }

    #[test]
    fn link_targets_decode_to_nothing_but_the_name() {
        // Markdown decodes character references in link targets.
        assert_eq!(
            url_path("javascript&#58;alert(1)"),
            "javascript%26%2358%3Balert%281%29"
        );
        assert_eq!(url_path("my report.pdf"), "my%20report.pdf");
        assert_eq!(url_path("caf\u{e9}.md"), "caf%C3%A9.md");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn saved_files_carry_the_quarantine_mark() {
        let base = tempfile::tempdir().unwrap();
        let src = tempfile::tempdir().unwrap();
        let f = src.path().join("f");
        fs::write(&f, b"x").unwrap();
        let t = task(vec![Artifact {
            name: "report.pdf".into(),
            media_type: "application/pdf".into(),
            text: None,
            local_path: Some(f.display().to_string()),
            size: 1,
            renamed: false,
            unavailable: false,
        }]);
        let dir = save(&t, base.path(), 1_794_492_131_000).unwrap();
        let q = xattr::get(dir.join("report.pdf"), localfs::QUARANTINE)
            .unwrap()
            .expect("quarantined");
        assert!(q.starts_with(b"0081;"), "{}", String::from_utf8_lossy(&q));
        // A's own files are not marked.
        assert!(
            xattr::get(dir.join("result.md"), localfs::QUARANTINE)
                .unwrap()
                .is_none()
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_artifact_is_refused_without_hanging() {
        let base = tempfile::tempdir().unwrap();
        let src = tempfile::tempdir().unwrap();
        let fifo = src.path().join("pipe");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let dest = base.path().join("out");
        let Err(PutError::Source(err)) = put_no_follow(&fifo, &dest, None) else {
            panic!("a FIFO is refused as a source")
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        // A symlink is refused by the open itself, not just by the lstat check.
        let target = src.path().join("real");
        fs::write(&target, b"x").unwrap();
        let link = src.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(localfs::open_no_follow(&link).is_err());
    }

    /// "Remove" deletes a task's results folder and its downloads; a file
    /// held open without delete sharing (Windows) makes it fail, and it
    /// goes once the file is closed.
    #[test]
    fn remove_task_folders_deletes_and_waits_for_a_locked_file() {
        let base = tempfile::tempdir().unwrap();
        let mut t = task(Vec::new());
        let saved = base
            .path()
            .join(format!("2026-12-16-card-{}", short_id(&t)));
        fs::create_dir_all(&saved).unwrap();
        fs::write(saved.join("result.md"), "x").unwrap();
        t.results_dir = Some(saved.display().to_string());
        let incoming = crate::settle::staging_dir(base.path(), &t.local_id);
        fs::create_dir_all(&incoming).unwrap();
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            let held = fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(saved.join("result.md"))
                .unwrap();
            assert!(remove_task_folders(&t, Some(base.path())).is_err());
            assert!(saved.join("result.md").exists());
            drop(held);
        }
        remove_task_folders(&t, Some(base.path())).unwrap();
        assert!(!saved.exists());
        assert!(!incoming.exists());
        // Gone already: no error.
        remove_task_folders(&t, Some(base.path())).unwrap();
    }

    /// A results folder that is a link: the link goes, never its target
    /// (a directory link on Windows too: removed with `remove_dir`). On
    /// Windows a link may not be creatable (no developer mode): then the
    /// test only checks the folder of someone else's below.
    #[test]
    fn remove_task_folders_never_follows_a_link_nor_leaves_its_folder() {
        let base = tempfile::tempdir().unwrap();
        let target = base.path().join("elsewhere");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("keep.txt"), "x").unwrap();
        let mut t = task(Vec::new());
        let link = base
            .path()
            .join(format!("2026-12-16-card-{}", short_id(&t)));
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(&target, &link).is_ok();
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_dir(&target, &link).is_ok();
        if made {
            t.results_dir = Some(link.display().to_string());
            remove_task_folders(&t, None).unwrap();
            assert!(fs::symlink_metadata(&link).is_err(), "the link is gone");
            assert!(target.join("keep.txt").exists(), "never its target");
        }
        // A row naming a folder that isn't the task's own deletes nothing.
        t.results_dir = Some(target.display().to_string());
        remove_task_folders(&t, None).unwrap();
        assert!(target.join("keep.txt").exists());
    }
}
