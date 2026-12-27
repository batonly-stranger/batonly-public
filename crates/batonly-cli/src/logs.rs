//! `batonly logs export`: one redacted bundle of the log files, for support
//! (#286, #404).
//!
//! What is read: the connector's `<provider dir>/connector/logs/connector.log`
//! and the desktop app's `<app dir>/logs/app.log`, with their rotated
//! `.1`, `.2`... files, and nothing else into the bundle. Never the audit
//! files (the hash-chained `audit/*.jsonl` and `connector-audit.jsonl`),
//! the stores or the results folder, where task text lives. Secret files
//! (`keys/`, `openrouter-mgmt`, `connector/mode2-profile-token`, the shared
//! Hermes homes' `.env`) are read only to learn the values to remove, held
//! in memory and wiped; a file that is not text is skipped. The peers'
//! files are read for the names to remove.
//!
//! What is written: ONE text file, created new (never over an existing
//! file; owner-only: mode 0600 on Unix, an access list for the user and
//! `SYSTEM` on Windows, where a FAT or exFAT drive keeps none). It opens with what was removed, by rule and
//! count, and what is NOT removed, then each log file under a heading.
//!
//! It refuses, and writes nothing, when a log file (or its folder) exists
//! that it cannot read or is a link or not a plain file, when a peer's file
//! cannot be read or parsed while peer names are to be hidden, when a
//! secret file cannot be read, or when there is no log file at all.
//!
//! The redaction is [`redact::Redactor`]. It is a second line behind logs
//! that are written without secrets, and it cannot promise to catch a
//! secret that looks like ordinary text: read the bundle before sending it.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use serde_json::json;
use zeroize::Zeroizing;

use crate::commands::{clean_line, print_json};
use crate::exit;

mod redact;
#[cfg(test)]
mod tests;

pub(crate) use redact::{Env, Redactor};

/// The most bytes read from the end of one log file. A log kept by the
/// rotation is smaller than this; an older, never-rotated one is cut, its
/// first partial line dropped, and the bundle says so.
const READ_MAX: u64 = 8 * 1024 * 1024;

/// The shortest part of a secret file that is searched for in the logs.
const KEY_PART_MIN: usize = 16;

/// The shortest whole value of a `.env` line that is searched for.
const ENV_VALUE_MIN: usize = 8;

/// The largest secret file read for its values.
const SECRET_FILE_MAX: u64 = 64 * 1024;

/// What the bundle says is NOT removed (also in the docs).
pub(crate) const NOT_REMOVED: &[&str] = &[
    "IP addresses",
    "host names other than this computer's (relay hosts included)",
    "email addresses",
    "names of devices no longer paired, or with a one-letter name",
    "a one-letter login name",
    "another user's name in a home folder path that has a space in it",
    "a device name written in another Unicode form (STRASSE for Straße) or with escaped quotes",
    "task text under a field name that is not exactly one of the listed ones (user_prompt, messages, args, stdout stay), after `prompt:` with no quotes, in Python triple quotes, or in JSON escaped twice",
    "a lowercase word under a name that is just `code` (`code=abcdefgh`; kept for error codes)",
    "a device name written right next to text with no spaces between words (Chinese, Japanese)",
    "the markers themselves, if a device is named like one (`redacted`, `user`, `peer 1`)",
    "in an old log without time stamps: the lines after a cut value that start like a time stamp",
    "a secret that looks like ordinary text (a short value with no name before it)",
];

#[derive(Debug, Args)]
pub struct LogsArgs {
    #[command(subcommand)]
    command: LogsCommand,
}

#[derive(Debug, Subcommand)]
enum LogsCommand {
    /// Write the connector's and the app's logs into one file, with the
    /// login name, home folder, computer name, keys, tokens, pairing links
    /// and words, and peer names taken out. Read it before you send it.
    Export {
        /// The file to write; it must not exist yet
        /// [default: batonly-logs-<time>.txt here]
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
        /// The connector's data directory [default: as `connector run`]
        #[arg(long, value_name = "DIR")]
        connector_dir: Option<PathBuf>,
        /// The desktop app's data directory [default: as `pair`]
        #[arg(long, value_name = "DIR")]
        app_dir: Option<PathBuf>,
        /// Keep the names of paired devices (by default each becomes
        /// `[peer N]`).
        #[arg(long)]
        include_peer_names: bool,
    },
}

pub fn run(args: LogsArgs, json: bool) -> u8 {
    match args.command {
        LogsCommand::Export {
            out,
            connector_dir,
            app_dir,
            include_peer_names,
        } => export_cmd(out, connector_dir, app_dir, include_peer_names, json),
    }
}

fn fail(msg: &str) -> u8 {
    eprintln!("error: {}", clean_line(msg));
    exit::USAGE
}

/// How the written file is protected, as said to the user.
const PROTECTED: &str = if cfg!(unix) {
    " (owner-only)"
} else if cfg!(windows) {
    " (owner-only, if the drive keeps access lists: not FAT or exFAT)"
} else {
    ""
};

fn export_cmd(
    out: Option<PathBuf>,
    connector_dir: Option<PathBuf>,
    app_dir: Option<PathBuf>,
    include_peer_names: bool,
    json: bool,
) -> u8 {
    let connector_root = match crate::data_dir::provider_dir(connector_dir) {
        Ok(c) => c.root,
        Err(e) => return fail(&e),
    };
    let app_root = app_dir.unwrap_or_else(crate::pair::default_data_dir);
    let out = out.unwrap_or_else(|| {
        PathBuf::from(format!(
            "batonly-logs-{}.txt",
            batonly_core::log::stamp().replace([':', '.', '-'], "")
        ))
    });
    let roots = [connector_root, app_root];
    let bundle = match build(&roots, include_peer_names, &Env::current()) {
        Ok(b) => b,
        Err(e) => return fail(&e),
    };
    if let Err(e) = write_new(&out, bundle.text.as_bytes()) {
        return fail(&format!("could not write {}: {e}", out.display()));
    }
    if json {
        print_json(&json!({
            "written": out.display().to_string(),
            "files": bundle.files,
            "redacted": bundle.counts,
            "not_removed": NOT_REMOVED,
            "peer_names": if include_peer_names { "included" } else { "removed" },
        }));
    } else {
        println!("Wrote {}{PROTECTED}.", out.display());
        for f in &bundle.files {
            println!("  from {f}");
        }
        println!("Removed:");
        for (rule, n) in &bundle.counts {
            println!("  {rule}: {n}");
        }
        println!("Not removed: {}.", NOT_REMOVED.join("; "));
        println!("Read the file before you send it.");
    }
    exit::DONE
}

/// A new file (owner-only: mode 0600 on Unix, an access list for the user
/// and `SYSTEM` on Windows): refuses a file that exists (and does not follow
/// a link planted there).
fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(windows)]
    let mut f = batonly_winpipe::acl::create_owner_only_file(path)?;
    #[cfg(not(windows))]
    let mut f = {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        o.open(path)?
    };
    f.write_all(bytes)?;
    f.sync_all()
}

/// The bundle and what it holds.
#[derive(Debug)]
pub(crate) struct Bundle {
    pub text: String,
    /// The files read, as shown in the bundle (no folder names).
    pub files: Vec<String>,
    pub counts: BTreeMap<&'static str, usize>,
}

/// A folder that must be a real folder when it exists: `Ok(false)` when it
/// does not.
fn real_dir(dir: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() => Ok(true),
        Ok(_) => Err(format!(
            "could not read {}: it is not a folder (a link?)",
            dir.display()
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("could not read {}: {e}", dir.display())),
    }
}

/// The log files in `root` that are the connector's or the app's, newest
/// first: `connector.log`, `connector.log.1`..., `app.log`...
fn log_files(root: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut found = Vec::new();
    for (dir, stem, label) in [
        (
            root.join("connector").join("logs"),
            "connector.log",
            "connector",
        ),
        (root.join("logs"), "app.log", "app"),
    ] {
        if !real_dir(&dir)? {
            continue;
        }
        let Some(names) = list_dir(&dir)? else {
            continue;
        };
        let mut mine: Vec<(u32, String)> = names
            .into_iter()
            .filter_map(|n| {
                if n == stem {
                    return Some((0, n));
                }
                let k: u32 = n.strip_prefix(stem)?.strip_prefix('.')?.parse().ok()?;
                (k >= 1).then_some((k, n))
            })
            .collect();
        mine.sort();
        for (_, n) in mine {
            found.push((format!("{label}/{n}"), dir.join(n)));
        }
    }
    Ok(found)
}

/// File names in `dir`; `None` when the folder does not exist.
fn list_dir(dir: &Path) -> Result<Option<Vec<String>>, String> {
    match std::fs::read_dir(dir) {
        Ok(rd) => rd
            .map(|e| {
                e.map(|e| e.file_name().to_string_lossy().into_owned())
                    .map_err(|e| format!("could not read {}: {e}", dir.display()))
            })
            .collect::<Result<_, _>>()
            .map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("could not read {}: {e}", dir.display())),
    }
}

/// Open a plain file for reading, never through a link.
fn open_plain(path: &Path) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.custom_flags(libc_nofollow());
    }
    let f = o.open(path)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::other("it is not a plain file"));
    }
    Ok(f)
}

#[cfg(unix)]
fn libc_nofollow() -> i32 {
    rustix::fs::OFlags::NOFOLLOW.bits().cast_signed()
}

/// The last [`READ_MAX`] bytes of a plain file, and how many came before
/// them. A link or another kind of file is refused.
fn read_log(path: &Path) -> Result<(String, u64), String> {
    let err = |e: &dyn std::fmt::Display| format!("could not read {}: {e}", path.display());
    let meta = std::fs::symlink_metadata(path).map_err(|e| err(&e))?;
    if !meta.is_file() {
        return Err(err(&"it is not a plain file"));
    }
    let mut f = open_plain(path).map_err(|e| err(&e))?;
    let len = f.metadata().map_err(|e| err(&e))?.len();
    let skipped = len.saturating_sub(READ_MAX);
    f.seek(SeekFrom::Start(skipped)).map_err(|e| err(&e))?;
    let mut bytes = Vec::new();
    f.take(READ_MAX)
        .read_to_end(&mut bytes)
        .map_err(|e| err(&e))?;
    Ok((String::from_utf8_lossy(&bytes).into_owned(), skipped))
}

/// Every string under a key with `name` in it, in the JSON files of
/// `<root>/peers`. A file that can't be read or parsed stops the export:
/// its name could not be removed.
fn peer_names(root: &Path) -> Result<Vec<String>, String> {
    fn walk(v: &serde_json::Value, out: &mut Vec<String>) {
        match v {
            serde_json::Value::Object(m) => {
                for (k, v) in m {
                    if let (true, Some(s)) = (k.contains("name"), v.as_str()) {
                        out.push(s.to_owned());
                    }
                    walk(v, out);
                }
            }
            serde_json::Value::Array(a) => a.iter().for_each(|v| walk(v, out)),
            _ => {}
        }
    }
    let dir = root.join("peers");
    if !real_dir(&dir)? {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    for n in list_dir(&dir)?.unwrap_or_default() {
        if Path::new(&n).extension().is_none_or(|e| e != "json") {
            continue;
        }
        let p = dir.join(&n);
        let mut text = String::new();
        open_plain(&p)
            .and_then(|mut f| f.read_to_string(&mut text))
            .map_err(|e| format!("could not read {}: {e}", p.display()))?;
        let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| {
            format!(
                "could not read {}: {e}; its device's name could not be removed (pass --include-peer-names to keep names)",
                p.display()
            )
        })?;
        let before = names.len();
        walk(&v, &mut names);
        if names[before..]
            .iter()
            .any(|n| n.chars().count() > redact::PEER_NAME_MAX)
        {
            return Err(format!(
                "{} holds a name over {} characters (pairing allows 64): edit or remove the file, or pass --include-peer-names",
                p.display(),
                redact::PEER_NAME_MAX
            ));
        }
    }
    Ok(names)
}

/// The text of a secret file, `None` when it is missing or not text (it
/// is skipped; nothing of it is ever written). One that can't be read
/// stops the export.
fn secret_text(p: &Path) -> Result<Option<Zeroizing<String>>, String> {
    let meta = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("could not read {}: {e}", p.display())),
    };
    if !meta.is_file() || meta.len() > SECRET_FILE_MAX {
        return Ok(None);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    open_plain(p)
        .and_then(|mut f| f.read_to_end(&mut bytes))
        .map_err(|e| format!("could not read {}: {e}", p.display()))?;
    Ok(std::str::from_utf8(&bytes)
        .ok()
        .map(|s| Zeroizing::new(s.to_owned())))
}

/// The values in a data directory's secret files, to be removed wherever
/// they stand. Only held in memory, and wiped.
fn key_values(root: &Path) -> Result<Vec<Zeroizing<String>>, String> {
    let mut files: Vec<(PathBuf, bool)> = Vec::new();
    let keys = root.join("keys");
    if real_dir(&keys)? {
        for n in list_dir(&keys)?.unwrap_or_default() {
            files.push((keys.join(n), false));
        }
    }
    files.push((root.join("openrouter-mgmt"), false));
    files.push((root.join("connector").join("mode2-profile-token"), false));
    let hermes = root.join("connector").join("batonly-shared").join("hermes");
    if real_dir(&hermes)? {
        for n in list_dir(&hermes)?.unwrap_or_default() {
            files.push((hermes.join(n).join(".env"), true));
        }
    }
    let mut out = Vec::new();
    for (p, env) in files {
        let Some(text) = secret_text(&p)? else {
            continue;
        };
        if env {
            // Only values under a secret's name: `MODEL=...` or
            // `HOST=localhost` would take ordinary words out of every line.
            for line in text.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    let k = k.trim().trim_start_matches("export ").trim();
                    let v = v.trim().trim_matches(['"', '\'']);
                    if redact::secret_name(k) && v.len() >= ENV_VALUE_MIN {
                        out.push(Zeroizing::new(v.to_owned()));
                    }
                }
            }
            continue;
        }
        for part in text.split(|c: char| !(c.is_ascii_alphanumeric() || "+/=_-.".contains(c))) {
            if part.len() >= KEY_PART_MIN {
                out.push(Zeroizing::new(part.to_owned()));
            }
        }
    }
    Ok(out)
}

/// Read the files under `roots` and make the bundle.
pub(crate) fn build(roots: &[PathBuf], include_peers: bool, env: &Env) -> Result<Bundle, String> {
    let mut seen = Vec::new();
    let mut files = Vec::new();
    let mut names = Vec::new();
    let mut keys = Vec::new();
    for root in roots {
        if seen.contains(root) {
            continue;
        }
        seen.push(root.clone());
        files.extend(log_files(root)?);
        if !include_peers {
            names.extend(peer_names(root)?);
        }
        keys.extend(key_values(root)?);
    }
    if files.is_empty() {
        return Err(format!(
            "no log file found (looked in {})",
            roots
                .iter()
                .map(|r| r.display().to_string())
                .collect::<Vec<_>>()
                .join(" and ")
        ));
    }
    // Read all first: one that can't be read stops the export.
    let mut read = Vec::new();
    for (label, path) in &files {
        read.push((label.clone(), read_log(path)?));
    }
    let mut r = Redactor::new(env, names, keys);
    let mut body = String::new();
    for (label, (text, skipped)) in &read {
        let _ = writeln!(body, "=== {label} ===");
        let mut text = text.as_str();
        if *skipped > 0 {
            // The cut can land inside a line: that line's start (a field's
            // name, say) is gone, so the rest of it is not shown either.
            text = text.split_once('\n').map_or("", |(_, rest)| rest);
            let _ = writeln!(
                body,
                "(the first {skipped} bytes of the file, and the partial line after them, are not included)"
            );
        }
        body.push_str(&r.text(text));
        body.push_str("=== end ===\n\n");
    }
    let counts = r.counts.clone();
    let mut text = String::new();
    text.push_str("# Batonly log bundle, with secrets taken out as far as the rules below can\n");
    text.push_str("# READ IT BEFORE YOU SEND IT: the rules can miss a secret.\n");
    let _ = writeln!(text, "# made: {}", batonly_core::log::stamp());
    let _ = writeln!(text, "# batonly: {}", batonly_core::VERSION);
    let _ = writeln!(
        text,
        "# peer names: {}",
        if include_peers {
            "included"
        } else {
            "removed (names of paired devices only)"
        }
    );
    text.push_str("# never read into this file: audit files, key files, stores, task results\n");
    text.push_str("# NOT removed:\n");
    for n in NOT_REMOVED {
        let _ = writeln!(text, "#   {n}");
    }
    text.push_str("# removed:\n");
    for (rule, n) in &counts {
        let _ = writeln!(text, "#   {rule}: {n}");
    }
    text.push('\n');
    text.push_str(&body);
    Ok(Bundle {
        text,
        files: read.iter().map(|(l, _)| l.clone()).collect(),
        counts,
    })
}
