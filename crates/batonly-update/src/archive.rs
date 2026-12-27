//! Taking the `batonly` binary out of a release archive.
//!
//! `scripts/release/package.py` writes one folder, `batonly-<v>-<platform>`,
//! holding regular files only (the binaries and `BUILDINFO.txt`); the
//! `.tar.gz` also has an entry for the folder. Anything else (a link, a
//! device, a nested or absolute path, `..`, a second copy of the binary, an
//! encrypted zip entry) means the archive isn't one a release run wrote,
//! and the whole archive is refused. Only the binary's bytes are read out;
//! nothing is written to disk here, so no entry can choose where it lands.

use std::io::{Cursor, Read};

use crate::UpdateError;
use crate::sums::plain_name;

/// At most this many entries.
const MAX_ENTRIES: usize = 64;
/// At most this much decompressed `.tar` data in all (a bound on a
/// compression bomb's work; the binary itself has its own limit).
const MAX_TAR: u64 = 1024 * 1024 * 1024;

fn bad(why: impl Into<String>) -> UpdateError {
    UpdateError::BadArchive(why.into())
}

/// What an entry's path is: the root folder, or a plain file in it.
enum Place<'a> {
    Root,
    File(&'a str),
}

fn place<'a>(path: &'a [u8], root: &str) -> Result<Place<'a>, UpdateError> {
    let shown = String::from_utf8_lossy(path);
    let path = std::str::from_utf8(path).map_err(|_| bad(format!("{shown:?}: not UTF-8")))?;
    if path == root || path.strip_suffix('/') == Some(root) {
        return Ok(Place::Root);
    }
    match path
        .strip_prefix(root)
        .and_then(|rest| rest.strip_prefix('/'))
    {
        Some(name) if plain_name(name) => Ok(Place::File(name)),
        _ => Err(bad(format!("{path:?} is not a file in {root}/"))),
    }
}

/// The bytes of `<root>/<exe>` from `data` (a `.zip` if `zip`, else a
/// `.tar.gz`), at most `max` bytes.
///
/// # Errors
///
/// [`UpdateError::BadArchive`]: a malformed archive, any entry that isn't
/// the root folder or a regular file in it, no binary, or two.
pub fn extract(
    data: &[u8],
    zip: bool,
    root: &str,
    exe: &str,
    max: u64,
) -> Result<Vec<u8>, UpdateError> {
    let found = if zip {
        extract_zip(data, root, exe, max)?
    } else {
        extract_tar_gz(data, root, exe, max)?
    };
    found.ok_or_else(|| bad(format!("no {root}/{exe} in it")))
}

fn read_limited(r: impl Read, max: u64, exe: &str) -> Result<Vec<u8>, UpdateError> {
    let mut out = Vec::new();
    r.take(max + 1)
        .read_to_end(&mut out)
        .map_err(|e| bad(format!("{exe}: {e}")))?;
    if out.len() as u64 > max {
        return Err(bad(format!("{exe} is larger than {max} bytes")));
    }
    Ok(out)
}

fn extract_tar_gz(
    data: &[u8],
    root: &str,
    exe: &str,
    max: u64,
) -> Result<Option<Vec<u8>>, UpdateError> {
    let gz = flate2::read::GzDecoder::new(data).take(MAX_TAR);
    let mut tar = tar::Archive::new(gz);
    let mut found = None;
    let entries = tar.entries().map_err(|e| bad(e.to_string()))?;
    for (n, entry) in entries.enumerate() {
        if n >= MAX_ENTRIES {
            return Err(bad("too many entries"));
        }
        let entry = entry.map_err(|e| bad(e.to_string()))?;
        let kind = entry.header().entry_type();
        let path = entry.path_bytes().into_owned();
        let shown = String::from_utf8_lossy(&path).into_owned();
        match place(&path, root)? {
            Place::Root if kind.is_dir() => {}
            Place::Root => return Err(bad(format!("{shown:?} is not a folder"))),
            Place::File(name) => {
                // Regular files only: no symlinks, hard links, devices,
                // FIFOs, sparse files or unknown kinds.
                if kind != tar::EntryType::Regular {
                    return Err(bad(format!("{shown:?} is not a regular file ({kind:?})")));
                }
                if name == exe {
                    if found.is_some() {
                        return Err(bad(format!("{shown:?} appears twice")));
                    }
                    found = Some(read_limited(entry, max, exe)?);
                }
            }
        }
    }
    Ok(found)
}

fn extract_zip(
    data: &[u8],
    root: &str,
    exe: &str,
    max: u64,
) -> Result<Option<Vec<u8>>, UpdateError> {
    let mut z = zip::ZipArchive::new(Cursor::new(data)).map_err(|e| bad(e.to_string()))?;
    if z.len() > MAX_ENTRIES {
        return Err(bad("too many entries"));
    }
    let mut at = None;
    for i in 0..z.len() {
        let f = z.by_index_raw(i).map_err(|e| bad(e.to_string()))?;
        let path = f.name_raw().to_vec();
        let shown = String::from_utf8_lossy(&path).into_owned();
        let mode = f.unix_mode().map(|m| m & 0o170_000);
        if f.encrypted() {
            return Err(bad(format!("{shown:?} is encrypted")));
        }
        match place(&path, root)? {
            Place::Root if f.is_dir() && mode.is_none_or(|m| m == 0o040_000) => {}
            Place::Root => return Err(bad(format!("{shown:?} is not a folder"))),
            Place::File(name) => {
                let regular =
                    !f.is_dir() && !f.is_symlink() && mode.is_none_or(|m| m == 0o100_000 || m == 0);
                if !regular {
                    return Err(bad(format!("{shown:?} is not a regular file")));
                }
                if name == exe {
                    if at.is_some() {
                        return Err(bad(format!("{shown:?} appears twice")));
                    }
                    at = Some(i);
                }
            }
        }
    }
    let Some(i) = at else { return Ok(None) };
    let f = z.by_index(i).map_err(|e| bad(e.to_string()))?;
    if f.size() > max {
        return Err(bad(format!("{exe} is larger than {max} bytes")));
    }
    read_limited(f, max, exe).map(Some)
}
