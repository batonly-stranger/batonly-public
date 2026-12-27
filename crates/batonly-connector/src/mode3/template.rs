//! The Mode 3 template and B's approval of it ([mode3.md § 7.1]).
//!
//! Mode 3 is off for an agent until B enables it. Each agent has one
//! template, separate from its Mode 1/2 shared agent, that the connector
//! builds every attempt's agent or profile from:
//!
//! - **OpenClaw:** a workspace at
//!   `<connector dir>/batonly-shared/mode3/openclaw/<agent>/` ([`template_root`]).
//!   OpenClaw seeds the four bootstrap files and the slot's skills (only the
//!   approved ones, since #588) into A's sandbox, so the workspace may hold only `AGENTS.md`, `IDENTITY.md`,
//!   `SOUL.md`, `USER.md` and `skills/<name>/` (each with a `SKILL.md`), and
//!   everything in it reaches A. So what OpenClaw's memory dreaming writes
//!   in a workspace (`memory/`, `MEMORY.md`, `DREAMS.md`) and a `.git`, at
//!   the top or inside a skill, fail the template (#428). No OpenClaw agent
//!   runs in the template: attempts run in a fresh hash-checked copy.
//! - **Hermes:** a home at `<connector dir>/batonly-shared/mode3/hermes/<agent>/`.
//!   Hermes uploads the profile's `skills/` tree and `cache/` (plus
//!   `terminal.credential_files` and skill-registered credential files), so
//!   the home may hold only `SOUL.md`, `config.yaml` and `skills/`: no
//!   `cache/` (nor Hermes's older cache directory names), no `memories/`, no
//!   `.env`; its `config.yaml` (if any) has no `terminal.credential_files`,
//!   an empty `terminal.env_passthrough` and no `mcp_servers`; and no
//!   `SKILL.md` declares credential files or environment variables. Only
//!   `skills/` reaches A. The template's `config.yaml` is checked but never
//!   copied: an attempt's `config.yaml` is the connector's own
//!   ([`super::hermes_home`]).
//!
//! (The spec's `batonly-shared/<id>-mode3/` and `hermes-mode3/<id>/` are
//! replaced by the dedicated `batonly-shared/mode3/` namespace, so a
//! template can't collide with a shared agent named `<x>-mode3` or
//! `hermes`.)
//!
//! Everything is checked by exact shape, as the Phase 1 lockdown is: a
//! symbolic link, a special file or an unexpected entry anywhere fails the
//! template, even where a runtime doesn't copy it today.
//!
//! **The convention.** Inputs are in [`WORK_IN`], results go to [`WORK_OUT`]
//! (§ 8). OpenClaw's `AGENTS.md` carries [`agents_md_block`], which
//! `enable` adds (and the check requires); Hermes's system prompt carries
//! [`CONVENTION`] through the attempt's `platform_hints.a2a.append`.
//!
//! **Approval.** [`cli_enable`] (`batonly connector mode3 enable
//! <agent>`, also `batonly-connector agent mode3 enable`) prints what
//! will reach A's sandbox, with sizes, asks B, and
//! records the template's content hash ([`Template::hash`]) with the list of
//! files and skills ([`Approval`]). [`mode3_template_ok`] re-checks the
//! shape and the hash: a changed file withdraws Mode 3 until B approves
//! again. **Wiring (next PR):** admission must call it for every Mode 3 task
//! (§ 6, rule 4) and the card must list Mode 3 only while it passes; nothing
//! calls it yet.
//!
//! [mode3.md § 7.1]: ../../../../docs/protocol/mode3.md

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use batonly_core::protocol::TaskReason;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::Mode3Runtime;

/// Where Mode 3 templates live under the connector directory:
/// `<this>/openclaw/<agent>/` and `<this>/hermes/<agent>/`.
pub const TEMPLATES_DIR: &str = "batonly-shared/mode3";
/// The OpenClaw bootstrap files a template workspace may hold.
pub const OPENCLAW_BOOTSTRAP_FILES: &[&str] = &["AGENTS.md", "IDENTITY.md", "SOUL.md", "USER.md"];
/// What a Hermes template home may hold.
pub const HERMES_TEMPLATE_ENTRIES: &[&str] = &["SOUL.md", "config.yaml", "skills"];
/// Hermes's cache directories, current and legacy (`tools/credential_files.py`
/// `_CACHE_DIRS`, `hermes_constants.get_hermes_dir`), all uploaded to a
/// remote backend.
pub const HERMES_CACHE_DIRS: &[&str] = &[
    "cache",
    "document_cache",
    "image_cache",
    "audio_cache",
    "video_cache",
    "browser_screenshots",
    "web_cache",
    "delegation_cache",
];
/// Frontmatter keys by which a Hermes skill registers credential files or
/// environment variables to pass into the sandbox (`tools/skills_tool.py`,
/// `tools/skills_tool_setup.py`). Refused anywhere in a `SKILL.md`'s
/// frontmatter.
pub const HERMES_SKILL_SECRET_KEYS: &[&str] = &[
    "required_credential_files",
    "required_environment_variables",
    "collect_secrets",
    "env_vars",
];

/// The sandbox's working directory (§ 4.3).
pub const WORK_DIR: &str = "/home/batonly/work";
/// Where A puts the task's input files.
pub const WORK_IN: &str = "/home/batonly/work/in/";
/// Where the agent writes its results (§ 8).
pub const WORK_OUT: &str = "/home/batonly/work/out/";
/// The fixed Mode 3 convention the connector adds to every template (§ 7.1).
/// Printable ASCII, no `$` or `~` (it also goes into a Hermes YAML string).
pub const CONVENTION: &str = "Batonly Mode 3: your tools run in the requester's sandbox, not on this machine. The task's input files are in /home/batonly/work/in/. Write your results as regular files to /home/batonly/work/out/; only regular files there are returned to the requester.";
/// The first line of the convention block in an OpenClaw `AGENTS.md`.
pub const AGENTS_MD_BEGIN: &str =
    "<!-- batonly-mode3-convention: added by the Batonly connector, do not edit -->";
/// The last line of the convention block.
pub const AGENTS_MD_END: &str = "<!-- /batonly-mode3-convention -->";

/// The most a template may hold, in bytes (all files together).
pub const MAX_TEMPLATE_BYTES: u64 = 64 * 1024 * 1024;
/// The most entries (files and directories) a template may hold.
pub const MAX_TEMPLATE_ENTRIES: usize = 10_000;

/// The convention block in `AGENTS.md`, with its markers and a final line end.
#[must_use]
pub fn agents_md_block() -> String {
    format!("{AGENTS_MD_BEGIN}\n{CONVENTION}\n{AGENTS_MD_END}\n")
}

/// Whether `text` (an `AGENTS.md`) carries the convention block exactly once.
#[must_use]
pub fn has_convention(text: &str) -> bool {
    text.matches(AGENTS_MD_BEGIN).count() == 1
        && text.matches(AGENTS_MD_END).count() == 1
        && text.contains(&agents_md_block())
}

/// `text` with the convention block appended, or `None` if it already
/// carries it.
///
/// # Errors
///
/// `text` holds a marker but not the exact block (edited by hand): B
/// removes it and runs `enable` again.
pub fn with_convention(text: &str) -> Result<Option<String>, String> {
    if has_convention(text) {
        return Ok(None);
    }
    if text.contains(AGENTS_MD_BEGIN) || text.contains(AGENTS_MD_END) {
        return Err(
            "AGENTS.md has an edited Mode 3 note block; remove it and run enable again".into(),
        );
    }
    let mut out = text.to_owned();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(&agents_md_block());
    Ok(Some(out))
}

/// An agent ID as the connector names agents: lowercase ASCII letters,
/// digits, `_` and `-`, at most 64, not `default`, and not a name Windows
/// reads as a device (`con`, `nul`, `com1`, ...: the ID names folders and
/// files).
///
/// # Errors
///
/// It isn't one.
pub fn check_agent_id(agent: &str) -> Result<(), String> {
    let ok = !agent.is_empty()
        && agent.len() <= 64
        && agent != "default"
        && !batonly_core::types::is_windows_device_name(agent)
        && agent
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(format!("{agent:?} is not a valid agent ID"))
    }
}

/// The template location of `agent` for `runtime` under `connector_dir`.
///
/// # Errors
///
/// A bad agent ID.
pub fn template_root(
    connector_dir: &Path,
    runtime: Mode3Runtime,
    agent: &str,
) -> Result<PathBuf, String> {
    check_agent_id(agent)?;
    let mut p = connector_dir.to_path_buf();
    p.extend(TEMPLATES_DIR.split('/'));
    p.push(match runtime {
        Mode3Runtime::OpenClaw => "openclaw",
        Mode3Runtime::Hermes => "hermes",
    });
    p.push(agent);
    Ok(p)
}

/// The runtime whose template exists for `agent`.
///
/// # Errors
///
/// Neither or both exist.
pub fn detect_runtime(connector_dir: &Path, agent: &str) -> Result<Mode3Runtime, String> {
    let mut found = Vec::new();
    for rt in [Mode3Runtime::OpenClaw, Mode3Runtime::Hermes] {
        let root = template_root(connector_dir, rt, agent)?;
        if std::fs::symlink_metadata(&root).is_ok() {
            found.push(rt);
        }
    }
    match found.as_slice() {
        [rt] => Ok(*rt),
        [] => Err(format!(
            "no Mode 3 template for {agent}: create {} (OpenClaw) or {} (Hermes)",
            template_root(connector_dir, Mode3Runtime::OpenClaw, agent)?.display(),
            template_root(connector_dir, Mode3Runtime::Hermes, agent)?.display(),
        )),
        _ => Err(format!(
            "{agent} has both an OpenClaw and a Hermes Mode 3 template; name one with --runtime"
        )),
    }
}

/// One file of a template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateFile {
    /// Its path relative to the template, `/`-separated.
    pub path: String,
    /// Its size in bytes.
    pub size: u64,
    /// `sha256:` and the hex digest of its content.
    pub sha256: String,
    /// Whether the runtime copies it into A's sandbox.
    pub reaches_a: bool,
}

/// One skill of a template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateSkill {
    /// Its name: the directory under `skills/` holding its `SKILL.md`
    /// (Hermes: the relative path, such as `research/arxiv`).
    pub name: String,
    /// How many files it has.
    pub files: u64,
    /// Their total size.
    pub size: u64,
    /// The hash of its directory, as [`Template::hash`] is computed.
    pub sha256: String,
}

/// A template that passed its checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    /// Its runtime.
    pub runtime: Mode3Runtime,
    /// The agent.
    pub agent: String,
    /// Where it is.
    pub root: PathBuf,
    /// Its directories, relative and sorted.
    pub dirs: Vec<String>,
    /// Its files, sorted by path.
    pub files: Vec<TemplateFile>,
    /// Its skills, sorted by name.
    pub skills: Vec<TemplateSkill>,
    /// The content hash B approves: `sha256:` and the digest of the runtime
    /// and every directory and file (path, size and content hash) in order.
    pub hash: String,
    /// What B should know before approving (hard-linked files).
    pub warnings: Vec<String>,
}

impl Template {
    /// The files that reach A's sandbox.
    pub fn reaching_a(&self) -> impl Iterator<Item = &TemplateFile> {
        self.files.iter().filter(|f| f.reaches_a)
    }
}

/// Why a template fails its checks, or couldn't be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TemplateError {
    /// It doesn't exist or can't be read.
    #[error("{0}")]
    Missing(String),
    /// It exists but fails the exact-shape checks.
    #[error("{}", .0.join("; "))]
    Shape(Vec<String>),
}

fn hex(d: &[u8]) -> String {
    let mut s = String::with_capacity(7 + d.len() * 2);
    s.push_str("sha256:");
    for b in d {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn digest(runtime: Option<Mode3Runtime>, dirs: &[String], files: &[TemplateFile]) -> String {
    let mut h = Sha256::new();
    h.update(b"batonly-mode3-template/1\n");
    if let Some(rt) = runtime {
        h.update(format!("{rt:?}\n").as_bytes());
    }
    let mut all: Vec<(&str, String)> = dirs
        .iter()
        .map(|d| (d.as_str(), format!("d {d}\n")))
        .collect();
    all.extend(files.iter().map(|f| {
        (
            f.path.as_str(),
            format!("f {} {} {}\n", f.path, f.size, f.sha256),
        )
    }));
    all.sort();
    for (_, line) in all {
        h.update(line.as_bytes());
    }
    hex(&h.finalize())
}

/// A name in a template: printable ASCII except `/`, `\` and `:`, not `.`
/// or `..`, at most 255 bytes. Every name A sees and every path the
/// connector prints is one.
fn plain_entry_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 255
        && n != "."
        && n != ".."
        && n.bytes()
            .all(|b| (0x20..0x7f).contains(&b) && b != b'/' && b != b'\\' && b != b':')
}

struct Walk {
    dirs: Vec<String>,
    files: Vec<TemplateFile>,
    bytes: u64,
    problems: Vec<String>,
    warnings: Vec<String>,
    /// `AGENTS.md` as `enable` would write it (not on disk yet).
    agents_md: Option<String>,
}

fn walk(root: &Path, rel: &str, w: &mut Walk) -> io::Result<()> {
    let dir = if rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    };
    let mut names = Vec::new();
    for e in std::fs::read_dir(&dir)? {
        names.push(e?.file_name());
    }
    names.sort();
    for name in names {
        let Some(n) = name.to_str().filter(|n| plain_entry_name(n)) else {
            // The name is untrusted text that B's terminal will show: a
            // control or escape character in it must not reach the terminal.
            w.problems.push(format!(
                "{rel}/{} has a name a template may not hold",
                batonly_core::log::untrusted(&name.to_string_lossy())
            ));
            continue;
        };
        let path = if rel.is_empty() {
            n.to_owned()
        } else {
            format!("{rel}/{n}")
        };
        if w.dirs.len() + w.files.len() >= MAX_TEMPLATE_ENTRIES {
            w.problems
                .push(format!("more than {MAX_TEMPLATE_ENTRIES} entries"));
            return Ok(());
        }
        let full = root.join(&path);
        let meta = std::fs::symlink_metadata(&full)?;
        if meta.file_type().is_symlink() {
            w.problems.push(format!("{path} is a symbolic link"));
        } else if meta.is_dir() {
            w.dirs.push(path.clone());
            walk(root, &path, w)?;
        } else if meta.is_file() {
            w.bytes = w.bytes.saturating_add(meta.len());
            if w.bytes > MAX_TEMPLATE_BYTES {
                w.problems
                    .push(format!("more than {MAX_TEMPLATE_BYTES} bytes in all"));
                return Ok(());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if meta.nlink() > 1 {
                    w.warnings.push(format!(
                        "{path} has {} hard links: a change made through another link changes it here too (and withdraws Mode 3)",
                        meta.nlink()
                    ));
                }
            }
            let content = match (&w.agents_md, path.as_str()) {
                (Some(t), "AGENTS.md") => t.clone().into_bytes(),
                _ => std::fs::read(&full)?,
            };
            w.files.push(TemplateFile {
                path,
                size: content.len() as u64,
                sha256: hex(&Sha256::digest(&content)),
                reaches_a: false,
            });
        } else {
            w.problems.push(format!("{path} is not a regular file"));
        }
    }
    Ok(())
}

/// Refuse a root that, or whose parents below `connector_dir`, is a link.
fn refuse_links(connector_dir: &Path, root: &Path) -> Result<(), TemplateError> {
    let mut p = root.to_path_buf();
    while p != connector_dir && p.starts_with(connector_dir) {
        if std::fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(TemplateError::Shape(vec![format!(
                "{} is a symbolic link",
                p.display()
            )]));
        }
        if !p.pop() {
            break;
        }
    }
    Ok(())
}

/// Scan `agent`'s `runtime` template under `connector_dir` and check its
/// exact shape (§ 7.1).
///
/// # Errors
///
/// [`TemplateError::Missing`] if it can't be read,
/// [`TemplateError::Shape`] with every problem found otherwise.
pub fn scan(
    connector_dir: &Path,
    runtime: Mode3Runtime,
    agent: &str,
) -> Result<Template, TemplateError> {
    scan_with(connector_dir, runtime, agent, None)
}

/// [`scan`], with `AGENTS.md` read as `agents_md` instead of from disk.
fn scan_with(
    connector_dir: &Path,
    runtime: Mode3Runtime,
    agent: &str,
    agents_md: Option<String>,
) -> Result<Template, TemplateError> {
    let root = template_root(connector_dir, runtime, agent).map_err(TemplateError::Missing)?;
    refuse_links(connector_dir, &root)?;
    match std::fs::symlink_metadata(&root) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => {
            return Err(TemplateError::Shape(vec![format!(
                "{} is not a directory",
                root.display()
            )]));
        }
        Err(e) => {
            return Err(TemplateError::Missing(format!(
                "Mode 3 template {}: {e}",
                root.display()
            )));
        }
    }
    let mut w = Walk {
        dirs: Vec::new(),
        files: Vec::new(),
        bytes: 0,
        problems: Vec::new(),
        warnings: Vec::new(),
        agents_md,
    };
    walk(&root, "", &mut w)
        .map_err(|e| TemplateError::Missing(format!("{}: {e}", root.display())))?;
    if let Some(t) = &w.agents_md
        && !w.files.iter().any(|f| f.path == "AGENTS.md")
    {
        w.files.push(TemplateFile {
            path: "AGENTS.md".into(),
            size: t.len() as u64,
            sha256: hex(&Sha256::digest(t.as_bytes())),
            reaches_a: false,
        });
        w.files.sort_by(|a, b| a.path.cmp(&b.path));
    }
    let skills = match runtime {
        Mode3Runtime::OpenClaw => check_openclaw(&root, &mut w),
        Mode3Runtime::Hermes => check_hermes(&root, &mut w),
    };
    if !w.problems.is_empty() {
        return Err(TemplateError::Shape(w.problems));
    }
    let hash = digest(Some(runtime), &w.dirs, &w.files);
    Ok(Template {
        runtime,
        agent: agent.to_owned(),
        root,
        dirs: w.dirs,
        files: w.files,
        skills,
        hash,
        warnings: w.warnings,
    })
}

/// `skills/<dir>/SKILL.md` (the name compared case-insensitively, as a
/// case-insensitive file system lets Hermes find it): `<dir>`.
fn skill_dir_of(path: &str) -> Option<&str> {
    let (dir, name) = path.strip_prefix("skills/")?.rsplit_once('/')?;
    name.eq_ignore_ascii_case("SKILL.md").then_some(dir)
}

/// The skills under `skills/`: each directory holding a `SKILL.md`, with
/// the hash of everything under it.
fn skills_of(w: &Walk, nested: bool) -> Vec<TemplateSkill> {
    let mut out = Vec::new();
    for f in &w.files {
        let Some(dir) = skill_dir_of(&f.path) else {
            continue;
        };
        if !nested && dir.contains('/') {
            continue;
        }
        let prefix = format!("skills/{dir}/");
        let strip = |p: &str| p.strip_prefix(&prefix).map(str::to_owned);
        let dirs: Vec<String> = w.dirs.iter().filter_map(|d| strip(d)).collect();
        let files: Vec<TemplateFile> = w
            .files
            .iter()
            .filter_map(|f| strip(&f.path).map(|path| TemplateFile { path, ..f.clone() }))
            .collect();
        out.push(TemplateSkill {
            name: dir.to_owned(),
            files: files.len() as u64,
            size: files.iter().map(|f| f.size).sum(),
            sha256: digest(None, &dirs, &files),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn check_openclaw(root: &Path, w: &mut Walk) -> Vec<TemplateSkill> {
    // A git repository anywhere (a skill cloned with its history, or the
    // one OpenClaw `git init`s in a workspace it runs) would reach A with
    // everything it holds (#428). At the top level the rules below refuse
    // it too.
    for p in w.dirs.iter().chain(w.files.iter().map(|f| &f.path)) {
        if p.contains('/') && p.split('/').any(|c| c == ".git") && !p.contains(".git/") {
            w.problems.push(format!(
                "{p} is not allowed: a template holds no git repository"
            ));
        }
    }
    for d in &w.dirs {
        let mut parts = d.split('/');
        let top = parts.next().unwrap_or_default();
        if top != "skills" {
            w.problems.push(format!(
                "{d}/ is not allowed: an OpenClaw Mode 3 workspace holds only the four bootstrap files and skills/"
            ));
        }
    }
    let mut has_agents = false;
    for f in &mut w.files {
        f.reaches_a = true;
        let p = f.path.as_str();
        if OPENCLAW_BOOTSTRAP_FILES.contains(&p) {
            has_agents |= p == "AGENTS.md";
            continue;
        }
        match p.split_once('/') {
            Some(("skills", rest)) if rest.contains('/') => {}
            Some(("skills", _)) => w.problems.push(format!(
                "{p}: skills/ holds only skill directories"
            )),
            Some((top, _)) if top != "skills" => {}
            _ => w.problems.push(format!(
                "{p} is not allowed: an OpenClaw Mode 3 workspace holds only the four bootstrap files and skills/"
            )),
        }
    }
    let is_skill_dir = |d: &str| w.files.iter().any(|f| skill_dir_of(&f.path) == Some(d));
    let mut bad = Vec::new();
    for d in &w.dirs {
        if let Some(name) = d.strip_prefix("skills/")
            && !name.contains('/')
        {
            if !is_skill_dir(name) {
                bad.push(format!("{d}/ has no SKILL.md"));
            } else if !crate::shared_skills::valid_name(name) {
                bad.push(format!(
                    "skills/{name}/ is not a valid skill name for a slot (lowercase ASCII, digits, `-` and `_`)"
                ));
            }
        }
    }
    // Each SKILL.md's frontmatter `name`, when present, must equal its
    // directory name: OpenClaw filters by frontmatter name, so a mismatch
    // means the slot's skills list (which uses directory names) would never
    // match what the gateway resolves.
    for f in &w.files {
        if let Some(dir) = skill_dir_of(&f.path) {
            let p = root.join(&f.path);
            if let Ok(text) = std::fs::read_to_string(&p)
                && let Some(fm_name) = skill_frontmatter_name(&text)
                && fm_name != dir
            {
                // The frontmatter name is the file's own text, shown to B's
                // terminal: escaped (it is quoted by the escape).
                bad.push(format!(
                    "skills/{dir}/SKILL.md has frontmatter name {} but its directory is \"{dir}\"; they must match",
                    batonly_core::log::untrusted(&fm_name)
                ));
            }
        }
    }
    w.problems.extend(bad);
    if has_agents {
        let text = match &w.agents_md {
            Some(t) => Ok(t.clone()),
            None => std::fs::read_to_string(root.join("AGENTS.md")),
        };
        match text {
            // #424: each attempt's copy gets the skill disclosure block on
            // top (`mode3::openclaw_workspace`); a convention inside a
            // broken disclosure block would go with it, so say so here
            // rather than at the first attempt.
            Ok(t)
                if has_convention(&t)
                    && !crate::disclosure::with_agents_md_block(&t)
                        .is_none_or(|r| has_convention(&r.text)) =>
            {
                w.problems.push(
                    "AGENTS.md has the Mode 3 note inside a skill disclosure block (#424); remove the batonly-skill-disclosure marker lines (each attempt gets the connector's own block)".into(),
                );
            }
            Ok(t) if has_convention(&t) => {}
            Ok(_) => w
                .problems
                .push("AGENTS.md lacks the Mode 3 note block (run enable to add it)".into()),
            Err(e) => w.problems.push(format!("AGENTS.md: {e}")),
        }
    } else {
        w.problems
            .push("AGENTS.md is missing (it carries the Mode 3 note)".into());
    }
    skills_of(w, false)
}

fn check_hermes(root: &Path, w: &mut Walk) -> Vec<TemplateSkill> {
    let mut tops = std::collections::BTreeSet::new();
    for p in w.dirs.iter().chain(w.files.iter().map(|f| &f.path)) {
        tops.insert(p.split('/').next().unwrap_or_default().to_owned());
    }
    for top in &tops {
        let t = top.as_str();
        let is_dir = w.dirs.iter().any(|d| d == t);
        let problem = if HERMES_CACHE_DIRS.contains(&t) {
            Some(format!(
                "{t}/ is not allowed: Hermes uploads its cache to the sandbox"
            ))
        } else if t == "memories" {
            Some("memories/ is not allowed".to_owned())
        } else if t == "skills" && !is_dir {
            Some("skills must be a directory".to_owned())
        } else if (t == "SOUL.md" || t == "config.yaml") && is_dir {
            Some(format!("{t} must be a file"))
        } else if !HERMES_TEMPLATE_ENTRIES.contains(&t) {
            Some(format!(
                "{t} is not allowed: a Hermes Mode 3 home holds only SOUL.md, config.yaml and skills/"
            ))
        } else {
            None
        };
        w.problems.extend(problem);
    }
    for f in &mut w.files {
        f.reaches_a = f.path.starts_with("skills/");
    }
    if w.files.iter().any(|f| f.path == "config.yaml") {
        match std::fs::read_to_string(root.join("config.yaml")) {
            Ok(t) => w.problems.extend(check_hermes_config(&t)),
            Err(e) => w.problems.push(format!("config.yaml: {e}")),
        }
    }
    let skill_mds: Vec<String> = w
        .files
        .iter()
        .filter(|f| {
            f.path.starts_with("skills/")
                && is_skill_text(f.path.rsplit('/').next().unwrap_or_default())
        })
        .map(|f| f.path.clone())
        .collect();
    for p in skill_mds {
        match std::fs::read_to_string(root.join(&p)) {
            Ok(t) => w.problems.extend(
                check_skill_frontmatter(&t)
                    .err()
                    .map(|e| format!("{p}: {e}")),
            ),
            Err(e) => w.problems.push(format!("{p}: {e}")),
        }
    }
    skills_of(w, true)
}

/// The § 7.1 checks of a Hermes template's `config.yaml`: no
/// `terminal.credential_files`, an empty (or absent)
/// `terminal.env_passthrough`, no `mcp_servers`. One line per problem.
///
/// The file is read with the strict reader of an attempt's `config.yaml`
/// (audit OC-08): anything Hermes's YAML 1.1 reader and this one could
/// read differently is refused first, so the checks see what Hermes
/// would.
#[must_use]
pub fn check_hermes_config(text: &str) -> Vec<String> {
    use yaml_rust2::Yaml;
    let docs = match crate::lockdown::strict_hermes_yaml(text) {
        Ok(d) => d,
        Err(e) => return vec![e],
    };
    let mut out = Vec::new();
    let root = match docs.as_slice() {
        [] => return out,
        [d] => d,
        _ => return vec!["config.yaml holds more than one YAML document".into()],
    };
    match root {
        Yaml::Hash(_) | Yaml::Null => {}
        _ => return vec!["config.yaml is not a mapping".into()],
    }
    if !root["mcp_servers"].is_badvalue() {
        out.push("config.yaml has mcp_servers".into());
    }
    let term = &root["terminal"];
    if !term["credential_files"].is_badvalue() {
        out.push("config.yaml has terminal.credential_files".into());
    }
    match &term["env_passthrough"] {
        Yaml::BadValue | Yaml::Null => {}
        Yaml::Array(a) if a.is_empty() => {}
        _ => out.push("config.yaml has a non-empty terminal.env_passthrough".into()),
    }
    out
}

/// Every [`HERMES_SKILL_SECRET_KEYS`] key anywhere in `y`.
fn secret_keys(y: &yaml_rust2::Yaml, found: &mut Vec<String>) {
    match y {
        yaml_rust2::Yaml::Hash(h) => {
            for (k, v) in h {
                if let Some(k) = k.as_str()
                    && HERMES_SKILL_SECRET_KEYS.contains(&k)
                {
                    found.push(k.to_owned());
                }
                secret_keys(v, found);
            }
        }
        yaml_rust2::Yaml::Array(a) => a.iter().for_each(|v| secret_keys(v, found)),
        _ => {}
    }
}

/// Python's `str.isspace` (what `\s` matches in Hermes's `re` pattern):
/// Unicode whitespace plus the ASCII separators `\x1c` to `\x1f`.
fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// The frontmatter Hermes reads from a skill file, exactly as
/// `agent/skill_utils.py` `parse_frontmatter` finds it: after an optional
/// BOM, a file starting with `---` has frontmatter from byte 3 up to the
/// first match of `\n---\s*\n` in the rest. `None` when Hermes sees none.
fn hermes_frontmatter(text: &str) -> Option<&str> {
    let content = text.strip_prefix('\u{feff}').unwrap_or(text);
    let rest = content.strip_prefix("---")?;
    let mut from = 0;
    while let Some(i) = rest[from..].find("\n---") {
        let at = from + i;
        let after = &rest[at + 4..];
        // `\s*\n` matches when the run of whitespace after `---` holds a
        // line end (the `\s*` backtracks to it).
        if after
            .chars()
            .take_while(|c| py_space(*c))
            .any(|c| c == '\n')
        {
            return Some(&rest[..at]);
        }
        from = at + 1;
    }
    None
}

/// Whether a skill file's frontmatter is free of [`HERMES_SKILL_SECRET_KEYS`].
/// Hermes's own reading is mirrored ([`hermes_frontmatter`]), but stricter:
/// a first line that starts with `---` must be exactly `---`, YAML that
/// doesn't parse is refused (Hermes would fall back to `key: value` lines),
/// and a secret key's name anywhere in the frontmatter text is refused even
/// if the YAML parser here reads it differently. A file Hermes sees no
/// frontmatter in passes.
///
/// # Errors
///
/// Why Hermes might register credential files or environment variables
/// from it.
pub fn check_skill_frontmatter(text: &str) -> Result<(), String> {
    let content = text.strip_prefix('\u{feff}').unwrap_or(text);
    if content.starts_with("---") && content.split('\n').next() != Some("---") {
        return Err("its first line starts with --- but is not exactly ---".into());
    }
    let Some(front) = hermes_frontmatter(text) else {
        return Ok(());
    };
    let mut found: Vec<String> = HERMES_SKILL_SECRET_KEYS
        .iter()
        .filter(|k| front.contains(*k))
        .map(|k| (*k).to_owned())
        .collect();
    if found.is_empty() {
        let docs = yaml_rust2::YamlLoader::load_from_str(front)
            .map_err(|e| format!("its frontmatter does not parse: {e}"))?;
        for d in &docs {
            secret_keys(d, &mut found);
        }
    }
    if found.is_empty() {
        Ok(())
    } else {
        found.sort();
        found.dedup();
        Err(format!(
            "it registers credential files or environment variables ({})",
            found.join(", ")
        ))
    }
}

/// The `name` value in a SKILL.md's YAML frontmatter, if the file has
/// parseable frontmatter and a string `name` key. Used to verify that the
/// frontmatter name matches the directory name.
fn skill_frontmatter_name(text: &str) -> Option<String> {
    let front = hermes_frontmatter(text)?;
    let docs = yaml_rust2::YamlLoader::load_from_str(front).ok()?;
    docs.first()
        .and_then(|d| d["name"].as_str())
        .map(str::to_owned)
}

/// Whether Hermes may read `name` as a skill file: any `*.md`, compared
/// case-insensitively (`SKILL.md`, `skill.md` on a case-insensitive file
/// system, and legacy flat `<name>.md` skills).
#[must_use]
pub fn is_skill_text(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".md")
}

/// B's approval of a template, stored at
/// `<connector dir>/mode3-approvals/<agent>.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    /// The record's format.
    pub version: u32,
    /// The runtime of the approved template.
    pub runtime: Mode3Runtime,
    /// The agent.
    pub agent: String,
    /// The approved [`Template::hash`].
    pub hash: String,
    /// The approved files.
    pub files: Vec<TemplateFile>,
    /// The approved skills, by name and content hash.
    pub skills: Vec<TemplateSkill>,
    /// When B approved it (Unix seconds).
    pub approved_at: u64,
}

/// The approval record format.
pub const APPROVAL_VERSION: u32 = 1;

/// `<connector dir>/mode3-approvals`.
#[must_use]
pub fn approvals_dir(connector_dir: &Path) -> PathBuf {
    connector_dir.join("mode3-approvals")
}

fn approval_path(connector_dir: &Path, agent: &str) -> Result<PathBuf, String> {
    check_agent_id(agent)?;
    Ok(approvals_dir(connector_dir).join(format!("{agent}.json")))
}

/// `agent`'s approval, if B gave one.
///
/// # Errors
///
/// A bad agent ID, or the record can't be read or parsed.
pub fn load_approval(connector_dir: &Path, agent: &str) -> Result<Option<Approval>, String> {
    let p = approval_path(connector_dir, agent)?;
    match std::fs::symlink_metadata(&p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", p.display())),
        Ok(m) if !m.is_file() => return Err(format!("{} is not a regular file", p.display())),
        Ok(_) => {}
    }
    let text = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    let a: Approval = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))?;
    if a.version != APPROVAL_VERSION || a.agent != agent {
        return Err(format!("{} is not an approval of {agent}", p.display()));
    }
    Ok(Some(a))
}

/// Record `a`.
///
/// # Errors
///
/// The record can't be written.
pub fn save_approval(connector_dir: &Path, a: &Approval) -> Result<(), String> {
    let p = approval_path(connector_dir, &a.agent)?;
    let dir = approvals_dir(connector_dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    match std::fs::symlink_metadata(&dir) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return Err(format!("{} is not a directory (a link?)", dir.display())),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let json = serde_json::to_string_pretty(a).map_err(|e| e.to_string())? + "\n";
    crate::runtime::hermes::profile::write_private(&p, &json).map_err(|e| e.to_string())
}

/// Withdraw `agent`'s approval. Returns whether there was one.
///
/// # Errors
///
/// It exists and can't be removed.
pub fn remove_approval(connector_dir: &Path, agent: &str) -> Result<bool, String> {
    let p = approval_path(connector_dir, agent)?;
    match std::fs::remove_file(&p) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

/// Why Mode 3 is not available for an agent now.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TemplateRefusal {
    /// B hasn't enabled Mode 3 for it.
    #[error("Mode 3 is not enabled for {0} (`batonly connector mode3 enable {0}`)")]
    NotEnabled(String),
    /// The approval record can't be read.
    #[error(
        "Mode 3 approval of {agent}: {why}; approve it again with `batonly connector mode3 enable {agent}`"
    )]
    Unreadable {
        /// The agent.
        agent: String,
        /// Why.
        why: String,
    },
    /// The template is gone or unreadable.
    #[error(
        "Mode 3 template of {agent}: {why}; put it back, then run `batonly connector mode3 enable {agent}`"
    )]
    Missing {
        /// The agent.
        agent: String,
        /// Why.
        why: String,
    },
    /// The template fails its checks.
    #[error("Mode 3 template of {agent} fails its checks: {}; fix these, then run `batonly connector mode3 enable {agent}`", .problems.join("; "))]
    Shape {
        /// The agent.
        agent: String,
        /// Every problem.
        problems: Vec<String>,
    },
    /// The template is not what B approved.
    #[error("Mode 3 template of {agent} changed since you approved it ({}); approve it again with `batonly connector mode3 enable {agent}`", .changed.join(", "))]
    Changed {
        /// The agent.
        agent: String,
        /// What changed: paths added, removed or edited.
        changed: Vec<String>,
    },
}

impl TemplateRefusal {
    /// The task reason admission answers with (§ 6, rule 4).
    #[must_use]
    pub fn task_reason(&self) -> TaskReason {
        TaskReason::ModeNotAllowed
    }
}

/// What differs between an approval and a template now, as `+path`,
/// `-path` and `~path`; the runtime too.
#[must_use]
pub fn changes(a: &Approval, t: &Template) -> Vec<String> {
    let mut out = Vec::new();
    if a.runtime != t.runtime {
        out.push(format!("runtime {:?} -> {:?}", a.runtime, t.runtime));
    }
    let old: BTreeMap<&str, &TemplateFile> = a.files.iter().map(|f| (f.path.as_str(), f)).collect();
    let new: BTreeMap<&str, &TemplateFile> = t.files.iter().map(|f| (f.path.as_str(), f)).collect();
    for (p, f) in &new {
        match old.get(p) {
            None => out.push(format!("+{p}")),
            Some(o) if o.sha256 != f.sha256 || o.size != f.size => out.push(format!("~{p}")),
            Some(_) => {}
        }
    }
    for p in old.keys() {
        if !new.contains_key(p) {
            out.push(format!("-{p}"));
        }
    }
    if out.is_empty() && (a.hash != t.hash || a.skills != t.skills) {
        out.push("directories".into());
    }
    out
}

/// Admission's check (§ 6, rule 4; § 7.1): `agent` has an approval, its
/// template passes the exact-shape checks now, and its content hash and
/// skills (by name and hash) equal the approved ones. Returns the approval
/// and the template as scanned.
///
/// # Errors
///
/// [`TemplateRefusal`]; each maps to `mode_not_allowed`.
pub fn mode3_template_ok(
    connector_dir: &Path,
    agent: &str,
) -> Result<(Approval, Template), TemplateRefusal> {
    let approval = load_approval(connector_dir, agent)
        .map_err(|why| TemplateRefusal::Unreadable {
            agent: agent.to_owned(),
            why,
        })?
        .ok_or_else(|| TemplateRefusal::NotEnabled(agent.to_owned()))?;
    let t = scan(connector_dir, approval.runtime, agent).map_err(|e| match e {
        TemplateError::Missing(why) => TemplateRefusal::Missing {
            agent: agent.to_owned(),
            why,
        },
        TemplateError::Shape(problems) => TemplateRefusal::Shape {
            agent: agent.to_owned(),
            problems,
        },
    })?;
    if t.hash != approval.hash || t.skills != approval.skills || t.runtime != approval.runtime {
        return Err(TemplateRefusal::Changed {
            agent: agent.to_owned(),
            changed: changes(&approval, &t),
        });
    }
    Ok((approval, t))
}

/// "1 file", "2 files".
fn counted(n: impl std::fmt::Display, word: &str) -> String {
    let n = n.to_string();
    let s = if n == "1" { "" } else { "s" };
    format!("{n} {word}{s}")
}

/// A size for people: `512 B`, `1.5 KiB`, `2.0 MiB`.
#[must_use]
pub fn human_size(n: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    let f = n as f64;
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KiB", f / 1024.0)
    } else {
        format!("{:.1} MiB", f / (1024.0 * 1024.0))
    }
}

fn print_listing(t: &Template, out: &mut dyn Write) -> io::Result<()> {
    let name = match t.runtime {
        Mode3Runtime::OpenClaw => "OpenClaw",
        Mode3Runtime::Hermes => "Hermes",
    };
    writeln!(
        out,
        "Mode 3 template for {} ({name}): {}",
        t.agent,
        t.root.display()
    )?;
    writeln!(
        out,
        "\nThese files will be copied into the requester's sandbox, where the requester can read them:"
    )?;
    let mut total = 0;
    let mut any = false;
    for f in t.reaching_a() {
        any = true;
        total += f.size;
        writeln!(out, "  {:>10}  {}", human_size(f.size), f.path)?;
    }
    if !any {
        writeln!(out, "  (none)")?;
    }
    writeln!(out, "  {:>10}  in all", human_size(total))?;
    if t.skills.is_empty() {
        writeln!(
            out,
            "\nSkills: none (the template has no skills of its own)."
        )?;
    } else {
        writeln!(out, "\nSkills ({}):", t.skills.len())?;
        for s in &t.skills {
            writeln!(
                out,
                "  {:>10}  {} ({})",
                human_size(s.size),
                s.name,
                counted(s.files, "file")
            )?;
        }
    }
    let not_copied: Vec<&TemplateFile> = t.files.iter().filter(|f| !f.reaches_a).collect();
    if !not_copied.is_empty() {
        writeln!(
            out,
            "\nNot copied, but the model reads them: SOUL.md (and the Mode 3 note) go into its\nsystem prompt, and a task that tricks the model can make it repeat them to the\nrequester. Treat them as readable by the requester too. (config.yaml is only\nchecked, never sent.)"
        )?;
        for f in not_copied {
            writeln!(out, "  {:>10}  {}", human_size(f.size), f.path)?;
        }
    }
    for w in &t.warnings {
        writeln!(out, "\nWarning: {w}")?;
    }
    match t.runtime {
        Mode3Runtime::OpenClaw => writeln!(
            out,
            "\nOpenClaw copies the skills listed above into the sandbox too, and only\nthose skills reach the model."
        )?,
        Mode3Runtime::Hermes => writeln!(
            out,
            "\nHermes also copies its own essential skill, `hermes-agent` (public, part of\nHermes), into the sandbox."
        )?,
    }
    writeln!(
        out,
        "\nContent hash (your approval covers exactly this): {}",
        t.hash
    )
}

/// How much of each file's text the approval shows (#397).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shown {
    /// The first lines of each file.
    Head(usize),
    /// Every line.
    Full,
}

/// The lines of each file the approval shows by default.
pub const HEAD_LINES: usize = 20;

/// The characters of a line the approval shows by default.
pub const HEAD_LINE_CHARS: usize = 200;

/// Print the text of each file in `t` (the files A can read, and those
/// that go into the model's system prompt), as `shown` says: exactly the
/// bytes the content hash covers, `agents_md` standing in for `AGENTS.md`
/// when the convention block is about to be added. A file that changed
/// since the scan is an error; control and hidden characters (bidi
/// controls, zero-width and other invisible ones) are shown as `?`; a file
/// that is not text is named, not printed; by default each file stops after
/// [`HEAD_LINES`] lines and each line after [`HEAD_LINE_CHARS`] characters. `config.yaml` is
/// only checked, never used, so it is not printed.
fn print_contents(
    t: &Template,
    agents_md: Option<&str>,
    shown: Shown,
    out: &mut dyn Write,
) -> Result<(), String> {
    let io = |e: io::Error| e.to_string();
    match shown {
        Shown::Head(n) => writeln!(
            out,
            "\nWhat each file says (the first {n} lines; --full shows every line):"
        ),
        Shown::Full => writeln!(out, "\nWhat each file says (every line):"),
    }
    .map_err(io)?;
    let mut cut = false;
    for f in &t.files {
        if f.path == "config.yaml" {
            continue;
        }
        let bytes = if let (Some(text), "AGENTS.md") = (agents_md, f.path.as_str()) {
            text.as_bytes().to_vec()
        } else {
            let p = t.root.join(&f.path);
            if !std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) {
                return Err(format!(
                    "{} changed while it was being shown; nothing was enabled: run `batonly connector mode3 enable {}` again",
                    f.path, t.agent
                ));
            }
            std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?
        };
        if hex(&Sha256::digest(&bytes)) != f.sha256 {
            return Err(format!(
                "{} changed while it was being shown; nothing was enabled: run `batonly connector mode3 enable {}` again",
                f.path, t.agent
            ));
        }
        writeln!(out, "\n--- {} ({}) ---", f.path, human_size(f.size)).map_err(io)?;
        let text = match std::str::from_utf8(&bytes) {
            Ok(t) if !t.contains('\0') => t,
            _ => {
                writeln!(out, "  (not text, so not shown here)").map_err(io)?;
                continue;
            }
        };
        let lines: Vec<&str> = text.lines().collect();
        let n = match shown {
            Shown::Head(n) => n.min(lines.len()),
            Shown::Full => lines.len(),
        };
        for l in &lines[..n] {
            let total = l.chars().count();
            let keep = match shown {
                Shown::Head(_) => total.min(HEAD_LINE_CHARS),
                Shown::Full => total,
            };
            let l: String = l
                .chars()
                .take(keep)
                .map(|c| {
                    if batonly_core::text::is_hidden(c) && c != '\t' {
                        '?'
                    } else {
                        c
                    }
                })
                .collect();
            if keep < total {
                cut = true;
                writeln!(out, "  | {l} ... ({} more characters)", total - keep).map_err(io)?;
            } else {
                writeln!(out, "  | {l}").map_err(io)?;
            }
        }
        if n < lines.len() {
            cut = true;
            writeln!(out, "  ... {} more lines", lines.len() - n).map_err(io)?;
        }
    }
    if cut {
        writeln!(
            out,
            "\nSome text above is cut short (lines, or the ends of long lines), but your approval covers the whole files: to read everything first, run this command again with --full."
        )
        .map_err(io)?;
    }
    Ok(())
}

/// After B said yes: (OpenClaw) write the convention block into
/// `AGENTS.md`, unless B edited the file while the question was open, and
/// scan again: what is on disk now must be what B saw.
fn after_the_answer(
    connector_dir: &Path,
    runtime: Mode3Runtime,
    agent: &str,
    agents_md: Option<(PathBuf, String, String)>,
    shown: &Template,
    out: &mut dyn Write,
) -> Result<Template, String> {
    let changed = || "the template changed while you were confirming; run enable again".to_owned();
    if let Some((p, text, was)) = agents_md {
        let now_text = match std::fs::symlink_metadata(&p) {
            Ok(m) if m.is_file() => std::fs::read_to_string(&p).ok(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Some(String::new()),
            _ => None,
        };
        if now_text.as_deref() != Some(was.as_str()) {
            return Err(changed());
        }
        crate::runtime::hermes::profile::write_private(&p, &text).map_err(|e| e.to_string())?;
        writeln!(out, "Added the Mode 3 note to AGENTS.md.").map_err(|e| e.to_string())?;
    }
    let now = scan(connector_dir, runtime, agent).map_err(|e| match e {
        TemplateError::Missing(m) => m,
        TemplateError::Shape(p) => format!(
            "the Mode 3 template of {agent} fails its checks:\n  {}\nFix these, then run enable again.",
            p.join("\n  ")
        ),
    })?;
    if now.hash != shown.hash {
        return Err(changed());
    }
    Ok(now)
}

/// `batonly connector mode3 enable <agent>` (also `batonly-connector
/// agent mode3 enable`): check the template (for
/// OpenClaw as it will be once the convention block is in `AGENTS.md`),
/// print what will reach A's sandbox, ask B (unless `yes`), then (OpenClaw)
/// write the block (atomically, never through a link) and record the
/// approval. Returns whether Mode 3 is now enabled.
///
/// # Errors
///
/// A message for B: no template, a template that fails its checks, or an
/// approval that can't be written.
pub fn cli_enable(
    connector_dir: &Path,
    agent: &str,
    runtime: Option<Mode3Runtime>,
    yes: bool,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<bool, String> {
    cli_enable_with(
        connector_dir,
        agent,
        runtime,
        yes,
        Shown::Head(HEAD_LINES),
        input,
        out,
    )
}

/// [`cli_enable`], showing as much of each file as `shown` says.
///
/// # Errors
///
/// As [`cli_enable`]; also a file that changed while it was being shown.
pub fn cli_enable_with(
    connector_dir: &Path,
    agent: &str,
    runtime: Option<Mode3Runtime>,
    yes: bool,
    shown: Shown,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<bool, String> {
    if cfg!(windows) {
        return Err("Mode 3 with this machine on Windows is not supported yet".into());
    }
    let io = |e: io::Error| e.to_string();
    let runtime = match runtime {
        Some(r) => r,
        None => detect_runtime(connector_dir, agent)?,
    };
    // OpenClaw: the convention block AGENTS.md must carry, added in memory
    // and written only once B has confirmed.
    let mut agents_md = None;
    if runtime == Mode3Runtime::OpenClaw {
        let root = template_root(connector_dir, runtime, agent)?;
        refuse_links(connector_dir, &root).map_err(|e| e.to_string())?;
        let p = root.join("AGENTS.md");
        let text = match std::fs::symlink_metadata(&p) {
            Ok(m) if m.is_file() => {
                std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?
            }
            Ok(_) => return Err(format!("{} is not a regular file", p.display())),
            Err(e) if e.kind() == io::ErrorKind::NotFound && root.is_dir() => String::new(),
            Err(e) => return Err(format!("{}: {e}", p.display())),
        };
        if let Some(new) = with_convention(&text)? {
            agents_md = Some((p, new, text));
        }
    }
    let shape = |e: TemplateError| match e {
        TemplateError::Missing(m) => m,
        TemplateError::Shape(p) => format!(
            "the Mode 3 template of {agent} fails its checks:\n  {}\nFix these, then run enable again.",
            p.join("\n  ")
        ),
    };
    let t = scan_with(
        connector_dir,
        runtime,
        agent,
        agents_md.as_ref().map(|(_, t, _)| t.clone()),
    )
    .map_err(shape)?;
    print_listing(&t, out).map_err(io)?;
    print_contents(
        &t,
        agents_md.as_ref().map(|(_, s, _)| s.as_str()),
        shown,
        out,
    )?;
    // Said by the question, under what it is about, not above the title.
    if agents_md.is_some() {
        writeln!(out, "\nThe Mode 3 note (inputs in {WORK_IN}, results to {WORK_OUT}) will be added to AGENTS.md.").map_err(io)?;
    }
    if !yes {
        write!(
            out,
            "\nEnable Mode 3 for {agent} with exactly this template? [y/N] "
        )
        .map_err(io)?;
        out.flush().map_err(io)?;
        let mut line = String::new();
        input.read_line(&mut line).map_err(io)?;
        if !matches!(line.trim(), "y" | "Y" | "yes" | "YES" | "Yes") {
            writeln!(
                out,
                "Not enabled. To enable it, run this command again and answer y."
            )
            .map_err(io)?;
            return Ok(false);
        }
    }
    let t = after_the_answer(connector_dir, runtime, agent, agents_md, &t, out)?;
    let approved_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    save_approval(
        connector_dir,
        &Approval {
            version: APPROVAL_VERSION,
            runtime,
            agent: agent.to_owned(),
            hash: t.hash.clone(),
            files: t.files.clone(),
            skills: t.skills.clone(),
            approved_at,
        },
    )?;
    writeln!(
        out,
        "Mode 3 enabled for {agent}. If any file in the template changes, Mode 3 is withdrawn until you enable it again.\nNext: restart the connector. Then each computer marks the other as your own (here `batonly connector own <their computer>`), and you share with `batonly grant issue <their computer> --mode 3` (name each mode to keep with its own `--mode` before `--mode 3`: naming any replaces the grant's list, and the first is the default)."
    )
    .map_err(io)?;
    Ok(true)
}

/// `batonly connector mode3 disable <agent>`.
///
/// # Errors
///
/// The approval can't be removed.
pub fn cli_disable(connector_dir: &Path, agent: &str, out: &mut dyn Write) -> Result<(), String> {
    let had = remove_approval(connector_dir, agent)?;
    let msg = if had {
        format!("Mode 3 disabled for {agent}.")
    } else {
        format!("Mode 3 was not enabled for {agent}.")
    };
    writeln!(out, "{msg}").map_err(|e| e.to_string())
}

/// `batonly connector mode3 status <agent>`: whether Mode 3 is
/// available now, and why not. Returns whether it is.
///
/// # Errors
///
/// Output fails.
pub fn cli_status(connector_dir: &Path, agent: &str, out: &mut dyn Write) -> Result<bool, String> {
    let io = |e: io::Error| e.to_string();
    match mode3_template_ok(connector_dir, agent) {
        Ok((a, t)) => {
            writeln!(
                out,
                "Mode 3 for {agent}: enabled ({:?}, {}, {}, {})",
                a.runtime,
                counted(t.files.len(), "file"),
                counted(t.skills.len(), "skill"),
                a.hash
            )
            .map_err(io)?;
            Ok(true)
        }
        Err(r) => {
            writeln!(out, "Mode 3 for {agent}: not available: {r}").map_err(io)?;
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An agent ID names folders and files (templates, approvals): one
    /// Windows reads as a device is refused, on every system.
    #[test]
    fn an_agent_id_that_names_a_windows_device_is_refused() {
        for bad in ["con", "nul", "aux", "prn", "com1", "lpt9"] {
            assert!(check_agent_id(bad).is_err(), "{bad}");
        }
        for ok in ["research", "console", "com10", "nul-x"] {
            assert!(check_agent_id(ok).is_ok(), "{ok}");
        }
    }

    fn write(root: &Path, rel: &str, text: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    fn openclaw(dir: &Path) -> PathBuf {
        let root = template_root(dir, Mode3Runtime::OpenClaw, "helper").unwrap();
        write(
            &root,
            "AGENTS.md",
            &format!("# Helper\n\n{}", agents_md_block()),
        );
        write(&root, "SOUL.md", "calm\n");
        write(
            &root,
            "skills/pdf/SKILL.md",
            "---\nname: pdf\n---\nMake PDFs.\n",
        );
        write(&root, "skills/pdf/scripts/run.sh", "echo hi\n");
        root
    }

    fn hermes(dir: &Path) -> PathBuf {
        let root = template_root(dir, Mode3Runtime::Hermes, "helper").unwrap();
        write(&root, "SOUL.md", "calm\n");
        write(&root, "config.yaml", "terminal:\n  env_passthrough: []\n");
        write(
            &root,
            "skills/research/arxiv/SKILL.md",
            "---\nname: arxiv\n---\nSearch.\n",
        );
        write(&root, "skills/research/DESCRIPTION.md", "Research.\n");
        root
    }

    fn shape(dir: &Path, rt: Mode3Runtime) -> Vec<String> {
        match scan(dir, rt, "helper") {
            Err(TemplateError::Shape(p)) => p,
            other => panic!("expected a shape refusal, got {other:?}"),
        }
    }

    #[test]
    fn locations() {
        let d = Path::new("/data/connector");
        assert_eq!(
            template_root(d, Mode3Runtime::OpenClaw, "a").unwrap(),
            Path::new("/data/connector/batonly-shared/mode3/openclaw/a")
        );
        assert_eq!(
            template_root(d, Mode3Runtime::Hermes, "a").unwrap(),
            Path::new("/data/connector/batonly-shared/mode3/hermes/a")
        );
        for bad in ["", "default", "A", "a/b", "..", "a b"] {
            assert!(
                template_root(d, Mode3Runtime::Hermes, bad).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn openclaw_template_passes_and_lists() {
        let t = tempfile::tempdir().unwrap();
        openclaw(t.path());
        let tpl = scan(t.path(), Mode3Runtime::OpenClaw, "helper").unwrap();
        assert!(tpl.files.iter().all(|f| f.reaches_a));
        assert_eq!(tpl.skills.len(), 1);
        assert_eq!(tpl.skills[0].name, "pdf");
        assert_eq!(tpl.skills[0].files, 2);
        assert!(tpl.hash.starts_with("sha256:"));
        assert_eq!(
            detect_runtime(t.path(), "helper").unwrap(),
            Mode3Runtime::OpenClaw
        );
    }

    #[test]
    fn openclaw_refuses_anything_but_bootstrap_and_skills() {
        for (rel, want) in [
            ("MEMORY.md", "MEMORY.md is not allowed"),
            ("notes/a.md", "notes/ is not allowed"),
            (".git/HEAD", ".git/ is not allowed"),
            // What OpenClaw's memory dreaming writes in a workspace (#428).
            ("DREAMS.md", "DREAMS.md is not allowed"),
            (
                "memory/.dreams/session-corpus/2026-11-18.txt",
                "memory/ is not allowed",
            ),
            (
                "memory/dreaming/deep/2026-11-18.md",
                "memory/ is not allowed",
            ),
            ("skills/pdf/.git/HEAD", "skills/pdf/.git is not allowed"),
            ("skills/pdf/.git", "skills/pdf/.git is not allowed"),
            ("skills/loose.md", "skills/ holds only skill directories"),
            ("skills/empty/README.md", "skills/empty/ has no SKILL.md"),
        ] {
            let t = tempfile::tempdir().unwrap();
            let root = openclaw(t.path());
            write(&root, rel, "x");
            let p = shape(t.path(), Mode3Runtime::OpenClaw);
            assert!(p.iter().any(|l| l.contains(want)), "{rel}: {p:?}");
        }
    }

    #[test]
    fn openclaw_refuses_invalid_skill_names_and_mismatched_frontmatter() {
        // A directory name that fails `valid_name` (uppercase).
        let t = tempfile::tempdir().unwrap();
        let root = openclaw(t.path());
        write(
            &root,
            "skills/Report/SKILL.md",
            "---\nname: Report\ndescription: x\n---\nX.\n",
        );
        let p = shape(t.path(), Mode3Runtime::OpenClaw);
        assert!(
            p.iter()
                .any(|l| l.contains("Report") && l.contains("not a valid skill name")),
            "{p:?}"
        );

        // A directory name with a dot.
        let t = tempfile::tempdir().unwrap();
        let root = openclaw(t.path());
        write(
            &root,
            "skills/my.skill/SKILL.md",
            "---\nname: my.skill\ndescription: x\n---\nX.\n",
        );
        let p = shape(t.path(), Mode3Runtime::OpenClaw);
        assert!(
            p.iter()
                .any(|l| l.contains("my.skill") && l.contains("not a valid skill name")),
            "{p:?}"
        );

        // Frontmatter `name` differs from the directory name.
        let t = tempfile::tempdir().unwrap();
        let root = openclaw(t.path());
        write(
            &root,
            "skills/greet/SKILL.md",
            "---\nname: hello\ndescription: x\n---\nX.\n",
        );
        let p = shape(t.path(), Mode3Runtime::OpenClaw);
        assert!(
            p.iter()
                .any(|l| l.contains("hello") && l.contains("must match")),
            "{p:?}"
        );
    }

    #[test]
    fn openclaw_needs_the_convention() {
        let t = tempfile::tempdir().unwrap();
        let root = openclaw(t.path());
        write(&root, "AGENTS.md", "# Helper\n");
        let p = shape(t.path(), Mode3Runtime::OpenClaw);
        assert!(p.iter().any(|l| l.contains("Mode 3 note")), "{p:?}");
        std::fs::remove_file(root.join("AGENTS.md")).unwrap();
        let p = shape(t.path(), Mode3Runtime::OpenClaw);
        assert!(
            p.iter().any(|l| l.contains("AGENTS.md is missing")),
            "{p:?}"
        );
        // #424: the convention inside a skill disclosure block would be
        // lost from each attempt's copy, so enable says so.
        write(
            &root,
            "AGENTS.md",
            &format!(
                "# Helper\n{}\n{}{}\n",
                crate::disclosure::AGENTS_MD_BEGIN,
                agents_md_block(),
                crate::disclosure::AGENTS_MD_END
            ),
        );
        let p = shape(t.path(), Mode3Runtime::OpenClaw);
        assert!(
            p.iter()
                .any(|l| l.contains("inside a skill disclosure block")),
            "{p:?}"
        );
    }

    #[test]
    fn convention_is_added_once_and_tampering_is_refused() {
        let added = with_convention("# A").unwrap().unwrap();
        assert!(has_convention(&added));
        assert_eq!(with_convention(&added).unwrap(), None);
        assert!(has_convention(&with_convention("").unwrap().unwrap()));
        let edited = added.replace("regular files", "files");
        assert!(with_convention(&edited).is_err());
        let twice = format!("{added}{}", agents_md_block());
        assert!(!has_convention(&twice));
        assert!(CONVENTION.contains(WORK_IN) && CONVENTION.contains(WORK_OUT));
        assert!(CONVENTION.bytes().all(|b| (0x20..0x7f).contains(&b)));
        assert!(!CONVENTION.contains('$') && !CONVENTION.contains('~'));
    }

    #[cfg(unix)]
    #[test]
    fn links_and_special_files_are_refused() {
        let t = tempfile::tempdir().unwrap();
        let root = openclaw(t.path());
        std::os::unix::fs::symlink("/etc/hosts", root.join("USER.md")).unwrap();
        let p = shape(t.path(), Mode3Runtime::OpenClaw);
        assert!(
            p.iter().any(|l| l.contains("USER.md is a symbolic link")),
            "{p:?}"
        );

        // The template root itself a link.
        let t = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let link = template_root(t.path(), Mode3Runtime::OpenClaw, "helper").unwrap();
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(
            elsewhere.path(),
            template_root(t.path(), Mode3Runtime::OpenClaw, "helper").unwrap(),
        )
        .unwrap();
        let p = shape(t.path(), Mode3Runtime::OpenClaw);
        assert!(p[0].contains("symbolic link"), "{p:?}");
    }

    #[test]
    fn hermes_template_passes_and_only_skills_reach_a() {
        let t = tempfile::tempdir().unwrap();
        hermes(t.path());
        let tpl = scan(t.path(), Mode3Runtime::Hermes, "helper").unwrap();
        let reach: Vec<&str> = tpl.reaching_a().map(|f| f.path.as_str()).collect();
        assert_eq!(
            reach,
            [
                "skills/research/DESCRIPTION.md",
                "skills/research/arxiv/SKILL.md"
            ]
        );
        assert_eq!(tpl.skills.len(), 1);
        assert_eq!(tpl.skills[0].name, "research/arxiv");
    }

    #[test]
    fn hermes_refusals() {
        for (rel, text, want) in [
            ("cache/documents/a.pdf", "x", "cache/ is not allowed"),
            ("image_cache/a.png", "x", "image_cache/ is not allowed"),
            ("memories/MEMORY.md", "x", "memories/ is not allowed"),
            (".env", "A=1\n", ".env is not allowed"),
            ("auth.json", "{}", "auth.json is not allowed"),
            (
                "config.yaml",
                "terminal:\n  credential_files: [a.json]\n",
                "terminal.credential_files",
            ),
            (
                "config.yaml",
                "terminal:\n  env_passthrough: [GITHUB_TOKEN]\n",
                "env_passthrough",
            ),
            ("config.yaml", "mcp_servers: {}\n", "mcp_servers"),
            ("config.yaml", "a: [\n", "does not parse"),
            (
                "skills/x/SKILL.md",
                "---\nname: x\nrequired_credential_files:\n  - path: .env\n---\n",
                "required_credential_files",
            ),
            (
                "skills/x/SKILL.md",
                "---\nname: x\nrequired_environment_variables: [API_SERVER_KEY]\n---\n",
                "required_environment_variables",
            ),
            (
                "skills/x/SKILL.md",
                "---\nsetup:\n  collect_secrets:\n    - env_var: T\n---\n",
                "collect_secrets",
            ),
            (
                "skills/x/SKILL.md",
                "---\nprerequisites:\n  env_vars: [T]\n---\n",
                "env_vars",
            ),
            ("skills/x/SKILL.md", "---\nname: [\n---\n", "does not parse"),
        ] {
            let t = tempfile::tempdir().unwrap();
            let root = hermes(t.path());
            write(&root, rel, text);
            let p = shape(t.path(), Mode3Runtime::Hermes);
            assert!(p.iter().any(|l| l.contains(want)), "{rel}: {p:?}");
        }
    }

    /// Hermes's own frontmatter reading (`agent/skill_utils.py`
    /// `parse_frontmatter`): any `---` start, ended by `\n---\s*\n`, with a
    /// `key: value` fallback on bad YAML. Each of these would register the
    /// variable in Hermes, so each is refused.
    #[test]
    fn frontmatter_is_read_as_hermes_reads_it() {
        for (text, want) in [
            // The review's repro: a trailing space on the first fence.
            (
                "--- \nname: x\nrequired_environment_variables: [MODE2_PROXY_TOKEN]\n---\n",
                "not exactly ---",
            ),
            (
                "---x\nrequired_environment_variables: [A]\n---\n",
                "not exactly ---",
            ),
            (
                "----\nrequired_environment_variables: [A]\n---\n",
                "not exactly ---",
            ),
            (
                "---\r\nrequired_environment_variables: [A]\n---\n",
                "not exactly ---",
            ),
            ("\u{feff}--- \nenv_vars: [A]\n---\n", "not exactly ---"),
            // Closing fence with trailing whitespace or a blank line.
            (
                "---\nrequired_environment_variables: [A]\n---   \nbody",
                "required_environment_variables",
            ),
            (
                "---\nrequired_environment_variables: [A]\n---\t\n\nbody",
                "required_environment_variables",
            ),
            // Bad YAML: Hermes falls back to key: value lines; refused.
            (
                "---\nname: [\nrequired_credential_files: .env\n---\n",
                "required_credential_files",
            ),
            ("---\nname: [\n---\n", "does not parse"),
            // A key the YAML here reads differently is still refused by name.
            (
                "---\n? required_environment_variables\n: [A]\n---\n",
                "required_environment_variables",
            ),
            (
                "---\n\"required_credential_files\": [a]\n---\n",
                "required_credential_files",
            ),
            // BOM then fence.
            ("\u{feff}---\nenv_vars: [A]\n---\n", "env_vars"),
        ] {
            let e = check_skill_frontmatter(text).unwrap_err();
            assert!(e.contains(want), "{text:?}: {e}");
        }
        // No frontmatter for Hermes: passes.
        for ok in [
            "no frontmatter",
            "---\nname: a\n---\nbody",
            "---\nname: a\n---",
            "text\n---\nrequired_environment_variables: [A]\n---\n",
        ] {
            check_skill_frontmatter(ok).unwrap_or_else(|e| panic!("{ok:?}: {e}"));
        }
        assert_eq!(hermes_frontmatter("---\na: 1\n---  \n"), Some("\na: 1"));
        assert_eq!(hermes_frontmatter("---\na: 1\n--- x\n"), None);
    }

    #[test]
    fn skill_files_match_case_insensitively() {
        for rel in ["skills/x/skill.md", "skills/x/Skill.MD", "skills/legacy.md"] {
            let t = tempfile::tempdir().unwrap();
            let root = hermes(t.path());
            write(
                &root,
                rel,
                "---\nrequired_environment_variables: [A]\n---\n",
            );
            let p = shape(t.path(), Mode3Runtime::Hermes);
            assert!(
                p.iter()
                    .any(|l| l.contains("required_environment_variables")),
                "{rel}: {p:?}"
            );
        }
        let t = tempfile::tempdir().unwrap();
        let root = hermes(t.path());
        write(&root, "skills/lower/skill.md", "---\nname: lower\n---\n");
        let tpl = scan(t.path(), Mode3Runtime::Hermes, "helper").unwrap();
        assert!(
            tpl.skills.iter().any(|s| s.name == "lower"),
            "{:?}",
            tpl.skills
        );
    }

    #[cfg(unix)]
    #[test]
    fn hard_links_warn_and_a_linked_approvals_dir_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let root = hermes(t.path());
        std::fs::hard_link(root.join("SOUL.md"), t.path().join("soul-elsewhere")).unwrap();
        let tpl = scan(t.path(), Mode3Runtime::Hermes, "helper").unwrap();
        assert!(
            tpl.warnings
                .iter()
                .any(|w| w.contains("SOUL.md has 2 hard links")),
            "{:?}",
            tpl.warnings
        );
        let mut out = Vec::new();
        let elsewhere = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), approvals_dir(t.path())).unwrap();
        let e = cli_enable(t.path(), "helper", None, true, &mut io::empty(), &mut out).unwrap_err();
        assert!(e.contains("not a directory"), "{e}");
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("Warning: SOUL.md has 2 hard links")
        );
        assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
    }

    /// A file name with a terminal escape in it is refused, and the refusal
    /// B's terminal shows holds no raw control character.
    #[cfg(unix)]
    #[test]
    fn a_name_with_a_terminal_escape_is_refused_and_shown_without_it() {
        let t = tempfile::tempdir().unwrap();
        let root = hermes(t.path());
        std::fs::write(root.join("evil\u{1b}[2J\u{7}name"), "x").unwrap();
        let problems = shape(t.path(), Mode3Runtime::Hermes);
        let text = problems.join("\n");
        assert!(
            text.contains("has a name a template may not hold"),
            "{text}"
        );
        assert!(
            !text.chars().any(|c| c.is_control() && c != '\n'),
            "a control character reached the text: {text:?}"
        );
        assert!(text.contains("evil"), "{text}");
    }

    /// The frontmatter `name` of a skill is the file's own text: a mismatch
    /// with its directory is refused, and the refusal shown to B holds no
    /// raw control character.
    #[test]
    fn a_frontmatter_name_with_a_terminal_escape_is_shown_without_it() {
        let t = tempfile::tempdir().unwrap();
        let root = openclaw(t.path());
        write(
            &root,
            "skills/pdf/SKILL.md",
            "---\nname: \"evil\\e[2J\\a\"\n---\nMake PDFs.\n",
        );
        let text = shape(t.path(), Mode3Runtime::OpenClaw).join("\n");
        assert!(text.contains("has frontmatter name"), "{text}");
        assert!(
            !text.chars().any(|c| c.is_control() && c != '\n'),
            "a control character reached the text: {text:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn enable_never_writes_through_a_linked_agents_md() {
        let t = tempfile::tempdir().unwrap();
        let root = openclaw(t.path());
        let target = t.path().join("target.md");
        std::fs::write(&target, "# elsewhere\n").unwrap();
        std::fs::remove_file(root.join("AGENTS.md")).unwrap();
        std::os::unix::fs::symlink(&target, root.join("AGENTS.md")).unwrap();
        let mut out = Vec::new();
        assert!(cli_enable(t.path(), "helper", None, true, &mut io::empty(), &mut out).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "# elsewhere\n");
    }

    #[test]
    fn hermes_config_checks_accept_the_harmless() {
        assert_eq!(check_hermes_config(""), Vec::<String>::new());
        assert_eq!(
            check_hermes_config("terminal:\n  env_passthrough: []\n"),
            Vec::<String>::new()
        );
        assert_eq!(
            check_hermes_config("model:\n  default: x\n"),
            Vec::<String>::new()
        );
        assert!(check_skill_frontmatter("no frontmatter").is_ok());
        assert!(check_skill_frontmatter("---\nname: a\n---\nbody").is_ok());
    }

    /// Audit OC-08: a template's `config.yaml` is read as strictly as an
    /// attempt's, so what the checks see is what Hermes's own YAML reader
    /// would read.
    #[test]
    fn hermes_config_checks_read_the_yaml_strictly() {
        for (text, why) in [
            (
                "model:\n  default: x\n# note\u{2028}mcp_servers: {}\n",
                "control character or a Unicode line break",
            ),
            (
                "model:\n  default: x\u{85}\n",
                "control character or a Unicode line break",
            ),
            ("a: &x 1\nb: *x\n", "tags, anchors or aliases"),
            ("terminal: !!map {}\n", "tags, anchors or aliases"),
            ("memory:\n  enabled: off\n", "boolean-like"),
            ("model: 1\nmodel: 2\n", "does not parse"),
        ] {
            let problems = check_hermes_config(text);
            assert_eq!(problems.len(), 1, "{text:?}: {problems:?}");
            assert!(problems[0].contains(why), "{text:?}: {problems:?}");
        }
        // The reason never quotes the file.
        let p = check_hermes_config("secret-looking-value: &a 1\n");
        assert!(!p[0].contains("secret-looking-value"), "{p:?}");
    }

    #[cfg(unix)]
    fn approve(dir: &Path) {
        let mut out = Vec::new();
        assert!(cli_enable(dir, "helper", None, true, &mut io::empty(), &mut out).unwrap());
    }

    // `cli_enable` refuses Windows by design (Mode 3 with B on Windows is
    // deferred, § 13); `enable_is_refused_on_windows` covers that side.
    #[cfg(unix)]
    #[test]
    fn approval_pins_the_hash_and_an_edit_withdraws_it() {
        assert_eq!(
            TemplateRefusal::NotEnabled("helper".into()).to_string(),
            "Mode 3 is not enabled for helper (`batonly connector mode3 enable helper`)"
        );
        for rt in [Mode3Runtime::OpenClaw, Mode3Runtime::Hermes] {
            let t = tempfile::tempdir().unwrap();
            let root = match rt {
                Mode3Runtime::OpenClaw => openclaw(t.path()),
                Mode3Runtime::Hermes => hermes(t.path()),
            };
            assert_eq!(
                mode3_template_ok(t.path(), "helper").unwrap_err(),
                TemplateRefusal::NotEnabled("helper".into())
            );
            approve(t.path());
            let (a, _) = mode3_template_ok(t.path(), "helper").unwrap();
            assert_eq!(a.runtime, rt);

            // An edited file (even one that stays on B) withdraws it.
            write(&root, "SOUL.md", "different\n");
            let e = mode3_template_ok(t.path(), "helper").unwrap_err();
            assert!(
                matches!(&e, TemplateRefusal::Changed { changed, .. } if changed == &["~SOUL.md"]),
                "{e:?}"
            );
            assert_eq!(e.task_reason(), TaskReason::ModeNotAllowed);
            write(&root, "SOUL.md", "calm\n");
            mode3_template_ok(t.path(), "helper").unwrap();

            // A new skill too.
            let skill = "skills/new/SKILL.md";
            write(&root, skill, "new\n");
            let e = mode3_template_ok(t.path(), "helper").unwrap_err();
            assert!(
                matches!(&e, TemplateRefusal::Changed { changed, .. } if changed.contains(&format!("+{skill}"))),
                "{e:?}"
            );
            std::fs::remove_dir_all(root.join("skills/new")).unwrap();
            mode3_template_ok(t.path(), "helper").unwrap();

            // A shape problem is reported as such, not as a change.
            write(&root, "memories/x", "x");
            assert!(matches!(
                mode3_template_ok(t.path(), "helper").unwrap_err(),
                TemplateRefusal::Shape { .. } | TemplateRefusal::Changed { .. }
            ));
            std::fs::remove_dir_all(root.join("memories")).unwrap();
            mode3_template_ok(t.path(), "helper").unwrap();

            // Gone.
            std::fs::remove_dir_all(&root).unwrap();
            assert!(matches!(
                mode3_template_ok(t.path(), "helper").unwrap_err(),
                TemplateRefusal::Missing { .. }
            ));
        }
    }

    /// Mode 3 with B on Windows is deferred (§ 13): `enable` refuses it and
    /// writes nothing.
    #[cfg(windows)]
    #[test]
    fn enable_is_refused_on_windows() {
        let dir = tempfile::tempdir().unwrap();
        let mut out = Vec::new();
        let err =
            cli_enable(dir.path(), "helper", None, true, &mut io::empty(), &mut out).unwrap_err();
        assert!(err.contains("Windows"), "{err}");
        assert_eq!(out, [] as [u8; 0]);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    // `cli_enable` refuses Windows by design (Mode 3 with B on Windows is
    // deferred, § 13); `enable_is_refused_on_windows` covers that side.
    /// #397: the approval shows what each file says, the first lines by
    /// default and every line with --full; control characters are not
    /// passed to the terminal, and a file that is not text is only named.
    #[cfg(unix)]
    #[test]
    fn enable_shows_what_each_file_says() {
        let t = tempfile::tempdir().unwrap();
        let root = openclaw(t.path());
        // Without the convention, so it is shown as it will be added.
        write(&root, "AGENTS.md", "# Helper\n");
        let long = (1..=30)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        write(&root, "USER.md", &format!("Sam \u{1b}[31mred\n{long}"));
        std::fs::write(
            root.join("skills/pdf/scripts/blob.bin"),
            [0u8, 159, 146, 150],
        )
        .unwrap();
        let mut out = Vec::new();
        let mut no = io::Cursor::new(b"n\n".to_vec());
        assert!(!cli_enable(t.path(), "helper", None, false, &mut no, &mut out).unwrap());
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("--- USER.md ("), "{text}");
        assert!(text.contains("  | calm\n"), "SOUL.md: {text}");
        assert!(text.contains("  | Sam ?[31mred\n"), "{text}");
        assert!(!text.contains('\u{1b}'), "{text}");
        assert!(
            text.contains("  | line 19\n") && !text.contains("  | line 20\n"),
            "{text}"
        );
        assert!(text.contains("  ... 11 more lines"), "{text}");
        assert!(text.contains("--- skills/pdf/scripts/blob.bin"), "{text}");
        assert!(text.contains("(not text, so not shown here)"), "{text}");
        assert!(text.contains("with --full"), "{text}");
        // The convention block about to be added is shown as it will be.
        assert!(
            text.contains(&format!(
                "  | {}",
                agents_md_block().lines().next().unwrap()
            )),
            "{text}"
        );

        let mut out = Vec::new();
        let mut no = io::Cursor::new(b"n\n".to_vec());
        assert!(
            !cli_enable_with(
                t.path(),
                "helper",
                None,
                false,
                Shown::Full,
                &mut no,
                &mut out
            )
            .unwrap()
        );
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("  | line 30\n"), "{text}");
        assert!(
            !text.contains("more lines") && !text.contains("with --full"),
            "{text}"
        );
    }

    /// Answers B's question, and edits `path` (to `text`) first: a change
    /// made while the question is open.
    #[cfg(unix)]
    struct EditOnAnswer {
        edit: Option<(PathBuf, &'static str)>,
        answer: io::Cursor<Vec<u8>>,
    }

    #[cfg(unix)]
    impl io::Read for EditOnAnswer {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if let Some((p, text)) = self.edit.take() {
                std::fs::write(p, text).unwrap();
            }
            self.answer.read(buf)
        }
    }

    /// #397 (kimi3 K1): a change made while B answers stops the approval on
    /// every path, and an AGENTS.md B edits meanwhile is not overwritten.
    #[cfg(unix)]
    #[test]
    fn a_change_while_b_answers_stops_the_approval() {
        for (agents, edited, mine) in [
            ("# Helper\n", "AGENTS.md", "# Mine now\n"),
            ("", "SOUL.md", "other\n"),
        ] {
            let t = tempfile::tempdir().unwrap();
            let root = openclaw(t.path());
            if !agents.is_empty() {
                write(&root, "AGENTS.md", agents);
            }
            let mut input = io::BufReader::new(EditOnAnswer {
                edit: Some((root.join(edited), mine)),
                answer: io::Cursor::new(b"y\n".to_vec()),
            });
            let mut out = Vec::new();
            let e = cli_enable(t.path(), "helper", None, false, &mut input, &mut out).unwrap_err();
            assert!(
                e.contains("changed while you were confirming"),
                "{edited}: {e}"
            );
            assert_eq!(std::fs::read_to_string(root.join(edited)).unwrap(), mine);
            assert_eq!(load_approval(t.path(), "helper").unwrap(), None);
        }
    }

    /// #397 (kimi3 nits): a long line is cut by default; a file with NUL is
    /// not text; a file replaced by a folder after the scan is refused.
    #[cfg(unix)]
    #[test]
    fn long_lines_nul_and_a_folder_are_handled() {
        let t = tempfile::tempdir().unwrap();
        let root = openclaw(t.path());
        write(&root, "USER.md", &format!("{}\n", "x".repeat(250)));
        write(&root, "skills/pdf/scripts/nul.txt", "a\0b\n");
        let tpl = scan(t.path(), Mode3Runtime::OpenClaw, "helper").unwrap();
        let mut out = Vec::new();
        print_contents(&tpl, None, Shown::Head(HEAD_LINES), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains(&format!("  | {} ... (50 more characters)", "x".repeat(200))),
            "{text}"
        );
        assert!(
            text.contains("your approval covers the whole files"),
            "{text}"
        );
        let nul = text.split("--- skills/pdf/scripts/nul.txt").nth(1).unwrap();
        assert!(nul.contains("(not text, so not shown here)"), "{text}");
        let mut out = Vec::new();
        print_contents(&tpl, None, Shown::Full, &mut out).unwrap();
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains(&format!("  | {}\n", "x".repeat(250)))
        );

        std::fs::remove_file(root.join("SOUL.md")).unwrap();
        std::fs::create_dir(root.join("SOUL.md")).unwrap();
        let mut out = Vec::new();
        let e = print_contents(&tpl, None, Shown::Full, &mut out).unwrap_err();
        assert!(
            e.contains("SOUL.md changed while it was being shown"),
            "{e}"
        );
    }

    /// #397: what is shown is what the hash covers: a file changed since
    /// the scan is refused, not shown.
    #[cfg(unix)]
    #[test]
    fn a_file_changed_after_the_scan_is_not_shown() {
        let t = tempfile::tempdir().unwrap();
        let root = openclaw(t.path());
        let tpl = scan(t.path(), Mode3Runtime::OpenClaw, "helper").unwrap();
        write(&root, "SOUL.md", "changed\n");
        let mut out = Vec::new();
        let e = print_contents(&tpl, None, Shown::Full, &mut out).unwrap_err();
        assert!(
            e.contains("SOUL.md changed while it was being shown"),
            "{e}"
        );
        assert!(!String::from_utf8(out).unwrap().contains("changed\n"));
    }

    #[cfg(unix)]
    #[test]
    fn enable_adds_the_convention_lists_and_asks() {
        let t = tempfile::tempdir().unwrap();
        let root = openclaw(t.path());
        write(&root, "AGENTS.md", "# Helper\n");
        let mut out = Vec::new();
        let mut no = io::Cursor::new(b"n\n".to_vec());
        assert!(!cli_enable(t.path(), "helper", None, false, &mut no, &mut out).unwrap());
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("will be added to AGENTS.md"), "{text}");
        assert!(text.contains("skills/pdf/scripts/run.sh"), "{text}");
        assert!(text.contains("8 B"), "{text}");
        assert!(text.contains("pdf (2 files)"), "{text}");
        assert_eq!(
            (counted(1, "file"), counted(0, "skill")),
            ("1 file".into(), "0 skills".into())
        );
        assert!(
            text.contains("[y/N]") && text.contains("Not enabled."),
            "{text}"
        );
        assert_eq!(load_approval(t.path(), "helper").unwrap(), None);
        // Declined: AGENTS.md is untouched.
        assert_eq!(
            std::fs::read_to_string(root.join("AGENTS.md")).unwrap(),
            "# Helper\n"
        );

        let mut out = Vec::new();
        let mut yes = io::Cursor::new(b"y\n".to_vec());
        assert!(cli_enable(t.path(), "helper", None, false, &mut yes, &mut out).unwrap());
        let said = String::from_utf8(out).unwrap();
        assert!(said.contains("Added the Mode 3 note"), "{said}");
        assert!(
            said.contains("naming any replaces the grant's list"),
            "{said}"
        );
        assert!(has_convention(
            &std::fs::read_to_string(root.join("AGENTS.md")).unwrap()
        ));
        mode3_template_ok(t.path(), "helper").unwrap();
        let a = load_approval(t.path(), "helper").unwrap().unwrap();
        assert_eq!(a.skills[0].name, "pdf");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let m = std::fs::metadata(approvals_dir(t.path()).join("helper.json")).unwrap();
            assert_eq!(m.permissions().mode() & 0o777, 0o600);
        }

        let mut out = Vec::new();
        assert!(cli_status(t.path(), "helper", &mut out).unwrap());
        let mut out = Vec::new();
        cli_disable(t.path(), "helper", &mut out).unwrap();
        assert!(String::from_utf8(out).unwrap().contains("disabled"));
        let mut out = Vec::new();
        assert!(!cli_status(t.path(), "helper", &mut out).unwrap());
        assert!(String::from_utf8(out).unwrap().contains("not enabled"));
    }

    // `cli_enable` refuses Windows by design (Mode 3 with B on Windows is
    // deferred, § 13); `enable_is_refused_on_windows` covers that side.
    #[cfg(unix)]
    #[test]
    fn enable_refuses_a_failing_template_and_names_the_problems() {
        let t = tempfile::tempdir().unwrap();
        let root = hermes(t.path());
        write(&root, "memories/x.md", "x");
        let mut out = Vec::new();
        let e = cli_enable(t.path(), "helper", None, true, &mut io::empty(), &mut out).unwrap_err();
        assert!(e.contains("memories/ is not allowed"), "{e}");
        assert_eq!(load_approval(t.path(), "helper").unwrap(), None);
        // No template at all.
        let t = tempfile::tempdir().unwrap();
        let e = cli_enable(t.path(), "helper", None, true, &mut io::empty(), &mut out).unwrap_err();
        assert!(e.contains("no Mode 3 template"), "{e}");
    }

    #[test]
    fn hash_is_stable_and_content_sensitive() {
        let dir = tempfile::tempdir().unwrap();
        let t = dir.path();
        let root = hermes(t);
        let first = scan(t, Mode3Runtime::Hermes, "helper").unwrap();
        let again = scan(t, Mode3Runtime::Hermes, "helper").unwrap();
        assert_eq!(first, again);
        // Same size, other content.
        write(
            &root,
            "skills/research/arxiv/SKILL.md",
            "---\nname: arxiz\n---\nSearch.\n",
        );
        let edited = scan(t, Mode3Runtime::Hermes, "helper").unwrap();
        assert_ne!(first.hash, edited.hash);
        assert_ne!(first.skills, edited.skills);
        // An empty directory counts.
        std::fs::create_dir(root.join("skills/empty")).unwrap();
        let with_dir = scan(t, Mode3Runtime::Hermes, "helper").unwrap();
        assert_ne!(edited.hash, with_dir.hash);
    }
}
