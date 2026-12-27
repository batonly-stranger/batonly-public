//! An OpenClaw attempt's workspace ([mode3.md § 7.2] step 4): a fresh copy
//! of B's approved template workspace at `<data>/mode3/<task>/openclaw/`,
//! which the attempt's slot agent's `workspace` names
//! ([`crate::runtime::openclaw::slots`]).
//!
//! [`build`] re-checks the template against B's approval
//! ([`super::template::mode3_template_ok`]) and hashes every byte it copies
//! against the approval, so a file B edited after approving it never
//! reaches A's sandbox (OpenClaw seeds the bootstrap files and the skills
//! mirror into it, even with `workspaceAccess: "none"`). The copy is made
//! with `0700` directories and `0600` files, never following a link, into a
//! directory that must not exist yet. [`remove`] deletes it again. The
//! copy's `AGENTS.md` gets the skill disclosure block on top (#424), after
//! the hash check.
//!
//! [mode3.md § 7.2]: ../../../../docs/protocol/mode3.md

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use sha2::Digest as _;

use super::template::{self, TemplateRefusal};
use super::{AttemptName, Mode3Runtime};

/// Attempt directories live in `<data>/mode3/` (as for Hermes).
pub const ATTEMPTS_DIR: &str = "mode3";
/// The OpenClaw workspace inside an attempt directory.
pub const WORKSPACE_DIR: &str = "openclaw";

/// Why a workspace can't be built or removed.
#[derive(Debug, thiserror::Error)]
pub enum WorkspaceError {
    /// The template isn't approved as it is now.
    #[error(transparent)]
    Template(#[from] TemplateRefusal),
    /// A bad value or an unsafe place.
    #[error("Mode 3 OpenClaw workspace: {0}")]
    Refused(String),
    /// I/O.
    #[error("Mode 3 OpenClaw workspace: {path}: {source}")]
    Io {
        /// Where.
        path: PathBuf,
        /// What.
        source: io::Error,
    },
}

fn refused(why: impl Into<String>) -> WorkspaceError {
    WorkspaceError::Refused(why.into())
}

fn io_at(path: &Path) -> impl FnOnce(io::Error) -> WorkspaceError + '_ {
    move |source| WorkspaceError::Io {
        path: path.to_owned(),
        source,
    }
}

/// The workspace and the approved template's skill names.
#[derive(Debug, Clone)]
pub struct BuiltWorkspace {
    /// The canonical workspace path.
    pub path: PathBuf,
    /// The approved skill names, sorted and distinct.
    pub skills: Vec<String>,
}

/// `<data>/mode3/<task>/openclaw`, for an absolute data directory and a task
/// ID that is a safe file name (the [`AttemptName`] rules).
///
/// # Errors
///
/// A relative data directory or a bad task ID.
pub fn workspace_dir(data_dir: &Path, task: &str) -> Result<PathBuf, WorkspaceError> {
    if !data_dir.is_absolute() {
        return Err(refused("the data directory must be absolute"));
    }
    AttemptName::new(task).map_err(|_| refused(format!("{task:?} is not a usable task ID")))?;
    Ok(data_dir.join(ATTEMPTS_DIR).join(task).join(WORKSPACE_DIR))
}

fn mkdir_private(p: &Path) -> Result<(), WorkspaceError> {
    match fs::DirBuilder::new().mode(0o700).create(p) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(io_at(p)(e)),
    }
    let m = fs::symlink_metadata(p).map_err(io_at(p))?;
    if !m.is_dir() {
        return Err(refused(format!("{} is not a directory", p.display())));
    }
    fs::set_permissions(p, fs::Permissions::from_mode(0o700)).map_err(io_at(p))
}

fn write_new(p: &Path, bytes: &[u8]) -> Result<(), WorkspaceError> {
    use std::io::Write as _;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(p)
        .map_err(io_at(p))?;
    f.write_all(bytes).map_err(io_at(p))
}

/// Build `agent`'s attempt workspace for `task` from its approved OpenClaw
/// template under `connector_dir`. Returns the canonical path and the
/// approved template's skill names (sorted, distinct), taken from the same
/// template it copies from (no second read of B's folder). The path holds
/// no `$` (OpenClaw's config has no substitution) and is UTF-8. On failure
/// nothing of the workspace is left.
///
/// # Errors
///
/// [`WorkspaceError::Template`] when the template isn't approved as it is
/// (or isn't an OpenClaw one), [`WorkspaceError`] otherwise.
pub fn build(
    data_dir: &Path,
    connector_dir: &Path,
    agent: &str,
    task: &str,
) -> Result<BuiltWorkspace, WorkspaceError> {
    let ws = workspace_dir(data_dir, task)?;
    let (approval, tpl) = template::mode3_template_ok(connector_dir, agent)?;
    if approval.runtime != Mode3Runtime::OpenClaw {
        return Err(refused(format!(
            "{agent}'s Mode 3 template is not an OpenClaw one"
        )));
    }
    // Skill names from the approval, sorted and distinct.
    let mut skills: Vec<String> = approval.skills.iter().map(|s| s.name.clone()).collect();
    skills.sort();
    skills.dedup();
    let Some(dir) = ws.parent() else {
        return Err(refused("no attempt directory"));
    };
    mkdir_private(&data_dir.join(ATTEMPTS_DIR))?;
    mkdir_private(dir)?;
    super::trust::check_chain(dir).map_err(io_at(dir))?;
    match fs::symlink_metadata(&ws) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_at(&ws)(e)),
        Ok(_) => return Err(refused(format!("{} already exists", ws.display()))),
    }
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&ws)
        .map_err(io_at(&ws))?;
    let built = (|| {
        copy(&tpl, &approval, &ws)?;
        let real = fs::canonicalize(&ws).map_err(io_at(&ws))?;
        match real.to_str() {
            Some(t) if !t.contains('$') => Ok(real),
            _ => Err(refused(
                "the workspace path is not UTF-8 or holds '$' (OpenClaw's config has no substitution)",
            )),
        }
    })();
    if built.is_err() {
        let _ = fs::remove_dir_all(&ws);
    }
    Ok(BuiltWorkspace {
        path: built?,
        skills,
    })
}

/// Copy every directory and file of the approved template into `root`,
/// checking every byte against the approval.
fn copy(
    tpl: &template::Template,
    approval: &template::Approval,
    root: &Path,
) -> Result<(), WorkspaceError> {
    for d in &tpl.dirs {
        mkdir_private(&root.join(d))?;
    }
    let approved: BTreeMap<&str, &template::TemplateFile> = approval
        .files
        .iter()
        .map(|f| (f.path.as_str(), f))
        .collect();
    for f in &tpl.files {
        let src = tpl.root.join(&f.path);
        let m = fs::symlink_metadata(&src).map_err(io_at(&src))?;
        if !m.is_file() {
            return Err(refused(format!("{} is no longer a regular file", f.path)));
        }
        let bytes = fs::read(&src).map_err(io_at(&src))?;
        let mut sha = String::from("sha256:");
        for b in sha2::Sha256::digest(&bytes) {
            let _ = write!(sha, "{b:02x}");
        }
        let ok = approved
            .get(f.path.as_str())
            .is_some_and(|a| a.sha256 == sha && a.size == bytes.len() as u64);
        if !ok {
            return Err(TemplateRefusal::Changed {
                agent: approval.agent.clone(),
                changed: vec![format!("~{}", f.path)],
            }
            .into());
        }
        // #424: the skill disclosure rule on top of `AGENTS.md`, added to
        // the copy after the hash check, so B's approval (of the template
        // as B wrote it) is unaffected; the template itself keeps any text
        // the block's rewrite drops, so the copy needs no backup. In Mode 3
        // the approved skill files are in A's sandbox by design; the rule
        // only discourages pasting the persona and instructions into a
        // reply. The copy must still carry the Mode 3 convention exactly
        // once: a convention block inside a broken disclosure block would
        // go with it, and the attempt is refused then.
        if f.path == "AGENTS.md" {
            let text =
                std::str::from_utf8(&bytes).map_err(|_| refused("AGENTS.md is not UTF-8"))?;
            let with_rule = crate::disclosure::with_agents_md_block(text)
                .map_or_else(|| text.to_owned(), |r| r.text);
            if !template::has_convention(&with_rule) {
                return Err(refused(
                    "AGENTS.md loses the Mode 3 note when the skill disclosure block is put on top (the note is inside a broken disclosure block); remove the disclosure markers from the template and run enable again",
                ));
            }
            write_new(&root.join(&f.path), with_rule.as_bytes())?;
            continue;
        }
        write_new(&root.join(&f.path), &bytes)?;
    }
    Ok(())
}

/// Remove `task`'s workspace, if any. A link in its place is unlinked,
/// never followed; anything else that isn't a directory is refused.
///
/// # Errors
///
/// A bad task ID, or it can't be removed.
pub fn remove(data_dir: &Path, task: &str) -> Result<(), WorkspaceError> {
    let ws = workspace_dir(data_dir, task)?;
    match fs::symlink_metadata(&ws) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_at(&ws)(e)),
        Ok(m) if m.file_type().is_symlink() => fs::remove_file(&ws).map_err(io_at(&ws)),
        Ok(m) if m.is_dir() => fs::remove_dir_all(&ws).map_err(io_at(&ws)),
        Ok(_) => Err(refused(format!("{} is not a directory", ws.display()))),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// An approved OpenClaw template for `agent` under `connector_dir`.
    pub(crate) fn approved_template(connector_dir: &Path, agent: &str) {
        approved_template_with(
            connector_dir,
            agent,
            &format!("# Agent\n{}", template::agents_md_block()),
        );
    }

    /// [`approved_template`] with `agents_md` as its `AGENTS.md`.
    fn approved_template_with(connector_dir: &Path, agent: &str, agents_md: &str) {
        let root = template::template_root(connector_dir, Mode3Runtime::OpenClaw, agent).unwrap();
        fs::create_dir_all(root.join("skills/greet")).unwrap();
        fs::write(root.join("AGENTS.md"), agents_md).unwrap();
        fs::write(root.join("SOUL.md"), "soul\n").unwrap();
        fs::write(
            root.join("skills/greet/SKILL.md"),
            "---\nname: greet\ndescription: greets\n---\nSay hi.\n",
        )
        .unwrap();
        let t = template::scan(connector_dir, Mode3Runtime::OpenClaw, agent).unwrap();
        template::save_approval(
            connector_dir,
            &template::Approval {
                version: template::APPROVAL_VERSION,
                runtime: Mode3Runtime::OpenClaw,
                agent: agent.into(),
                hash: t.hash.clone(),
                files: t.files.clone(),
                skills: t.skills.clone(),
                approved_at: 0,
            },
        )
        .unwrap();
    }

    /// #424 review: a Mode 3 convention inside a broken skill disclosure
    /// block would go with it when the copy gets the block on top. `mode3
    /// enable` refuses such a template (`template::scan`), and the copy
    /// checks the convention again anyway: here a template that changed
    /// after the check, with an approval forged to match it.
    #[test]
    fn a_copy_that_would_lose_the_convention_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let data = fs::canonicalize(d.path()).unwrap();
        let conn = data.join("connector");
        approved_template(&conn, "research");
        let (mut approval, mut tpl) = template::mode3_template_ok(&conn, "research").unwrap();
        // Enable now refuses it.
        let bad = format!(
            "# Agent\n{}\n{}{}\n",
            crate::disclosure::AGENTS_MD_BEGIN,
            template::agents_md_block(),
            crate::disclosure::AGENTS_MD_END
        );
        fs::write(tpl.root.join("AGENTS.md"), &bad).unwrap();
        assert!(template::scan(&conn, Mode3Runtime::OpenClaw, "research").is_err());
        let mut sha = String::from("sha256:");
        for b in sha2::Sha256::digest(bad.as_bytes()) {
            let _ = write!(sha, "{b:02x}");
        }
        for f in tpl.files.iter_mut().chain(approval.files.iter_mut()) {
            if f.path == "AGENTS.md" {
                f.sha256.clone_from(&sha);
                f.size = bad.len() as u64;
            }
        }
        let ws = data.join("copy");
        fs::create_dir(&ws).unwrap();
        let e = copy(&tpl, &approval, &ws).unwrap_err();
        assert!(e.to_string().contains("Mode 3 note"), "{e}");
        assert!(!ws.join("AGENTS.md").exists());
    }

    #[test]
    fn builds_a_hash_checked_copy_and_removes_it() {
        let d = tempfile::tempdir().unwrap();
        let data = fs::canonicalize(d.path()).unwrap();
        let conn = data.join("connector");
        approved_template(&conn, "research");
        let built = build(&data, &conn, "research", "t1").unwrap();
        assert_eq!(built.skills, vec!["greet"]);
        let ws = built.path;
        assert_eq!(ws, data.join("mode3/t1/openclaw"));
        let agents = fs::read_to_string(ws.join("AGENTS.md")).unwrap();
        assert!(agents.contains(template::CONVENTION));
        // #424: the disclosure block on top of the copy, B's text below it,
        // and the approved template itself unchanged (still approved).
        assert!(crate::disclosure::has_agents_md_block(&agents), "{agents}");
        assert!(agents.contains("# Agent\n"), "{agents}");
        let tpl = template::template_root(&conn, Mode3Runtime::OpenClaw, "research").unwrap();
        assert!(
            !fs::read_to_string(tpl.join("AGENTS.md"))
                .unwrap()
                .contains(crate::disclosure::AGENTS_MD_BEGIN)
        );
        template::mode3_template_ok(&conn, "research").unwrap();
        assert!(ws.join("skills/greet/SKILL.md").is_file());
        let m = fs::metadata(ws.join("SOUL.md")).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            fs::metadata(&ws).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // Never over an existing workspace.
        assert!(build(&data, &conn, "research", "t1").is_err());
        remove(&data, "t1").unwrap();
        remove(&data, "t1").unwrap();
        assert!(!ws.exists());
        assert!(build(&data, &conn, "research", "../x").is_err());
        assert!(build(Path::new("rel"), &conn, "research", "t2").is_err());
    }

    #[test]
    fn an_edited_or_unapproved_template_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let data = fs::canonicalize(d.path()).unwrap();
        let conn = data.join("connector");
        assert!(matches!(
            build(&data, &conn, "research", "t1"),
            Err(WorkspaceError::Template(TemplateRefusal::NotEnabled(_)))
        ));
        approved_template(&conn, "research");
        let root = template::template_root(&conn, Mode3Runtime::OpenClaw, "research").unwrap();
        fs::write(root.join("SOUL.md"), "edited after approval\n").unwrap();
        assert!(matches!(
            build(&data, &conn, "research", "t1"),
            Err(WorkspaceError::Template(TemplateRefusal::Changed { .. }))
        ));
        assert!(!data.join("mode3/t1/openclaw").exists());
    }

    /// #428: memory dreaming's files appearing in an approved template
    /// (as if OpenClaw had run in it) withdraw it: no attempt workspace is
    /// built from it. And an attempt's workspace is never reused: one left
    /// with dreaming's output refuses the build until it is removed, and
    /// the next build is a fresh copy.
    #[test]
    fn dreaming_output_never_reaches_an_attempt() {
        for (rel, dir) in [
            ("DREAMS.md", false),
            ("MEMORY.md", false),
            ("memory/.dreams/session-corpus", true),
            (".git", true),
        ] {
            let d = tempfile::tempdir().unwrap();
            let data = fs::canonicalize(d.path()).unwrap();
            let conn = data.join("connector");
            approved_template(&conn, "research");
            let root = template::template_root(&conn, Mode3Runtime::OpenClaw, "research").unwrap();
            if dir {
                fs::create_dir_all(root.join(rel)).unwrap();
            } else {
                fs::write(root.join(rel), "a requester's turn").unwrap();
            }
            assert!(
                matches!(
                    build(&data, &conn, "research", "t1"),
                    Err(WorkspaceError::Template(_))
                ),
                "{rel}"
            );
            assert!(!data.join("mode3/t1/openclaw").exists(), "{rel}");
        }
        let d = tempfile::tempdir().unwrap();
        let data = fs::canonicalize(d.path()).unwrap();
        let conn = data.join("connector");
        approved_template(&conn, "research");
        let ws = build(&data, &conn, "research", "t1").unwrap().path;
        fs::create_dir_all(ws.join("memory/.dreams")).unwrap();
        fs::write(ws.join("MEMORY.md"), "a requester's turn").unwrap();
        assert!(build(&data, &conn, "research", "t1").is_err());
        assert!(ws.join("MEMORY.md").exists(), "never built over");
        remove(&data, "t1").unwrap();
        let ws = build(&data, &conn, "research", "t1").unwrap().path;
        let mut names: Vec<String> = fs::read_dir(&ws)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["AGENTS.md", "SOUL.md", "skills"]);
    }
}
