//! Which files a send may attach. The web view can name a path, but can't
//! make it attachable: only the system file dialog can (`pick_files`), or
//! "Edit and send again", which makes the files of one ended task
//! attachable again for one new task to the same agent, and only while
//! they are still the bytes that task sent.

use std::collections::HashSet;
use std::fs;
use std::io::{self, Read as _};
use std::path::Path;

use crate::CmdError;
use crate::billing::IpcError;
use batonly_client::model::{AgentSummary, Attachment, DisplayStatus, SendTaskRequest, TaskView};
use sha2::{Digest as _, Sha256};

/// One "Edit and send again": the files of the ended task `local_id`, as
/// that task sent them. A send may attach them once, to `agent_key` (the
/// peer device and its agent that task went to) only, and only by
/// presenting `token`.
#[derive(Debug, Clone)]
pub struct Restore {
    token: String,
    /// Which task the files are of (kept for the record; the token stands for it).
    #[cfg_attr(not(test), expect(dead_code, reason = "read by tests only"))]
    local_id: String,
    agent_key: String,
    /// Path, name, size and SHA-256 from A's store, never from the web view.
    files: Vec<Attachment>,
    /// A send has claimed it and hasn't ended yet: no second send can.
    in_use: bool,
}

/// The files a send may attach this session.
#[derive(Debug, Default)]
pub struct Picked {
    /// Picked in the system file dialog: for any agent, for one send.
    pub dialog: HashSet<String>,
    /// Counts the Send dialogs that closed: picks a send took from an
    /// earlier dialog are not given back to a later one.
    dialog_no: u64,
    /// At most one restore at a time: a new one replaces it, so files of
    /// different tasks are never pooled.
    restore: Option<Restore>,
    /// A is being asked whether to attach an ended task's files again: for
    /// which agent, and whether that agent has stayed shared all the while.
    /// One question at a time.
    asking: Option<Asking>,
}

/// The question "attach these files again?" while it is open.
#[derive(Debug)]
struct Asking {
    agent_key: String,
    /// Cleared when the agent stops being shared (or that can't be told)
    /// while the question is open: the answer then installs nothing.
    still_shared: bool,
}

/// What one send took from [`Picked`], so that no other send can use it
/// meanwhile: given back if nothing was queued, used up otherwise.
#[derive(Debug, Clone)]
pub struct Claim {
    /// Dialog picks, taken out of the set.
    dialog: Vec<String>,
    /// Which Send dialog they were picked in ([`Picked::dialog_no`]).
    dialog_no: u64,
    /// The restore's token and files, if the request attaches any of them.
    restore: Option<(String, Vec<Attachment>)>,
}

/// An earlier task's files, for "Edit and send again".
#[derive(Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct RestoredFiles {
    /// Present with a send to attach `available`; none when nothing can be.
    pub token: Option<String>,
    /// Still where A picked them, with the contents that task sent.
    pub available: Vec<Attachment>,
    /// Names of the ones that are gone (moved, deleted, a drive not connected).
    pub missing: Vec<String>,
    /// Names of the ones that are there but aren't the file that was sent
    /// (other contents, a link, or nothing on record to check them against).
    pub changed: Vec<String>,
    /// A said no when asked whether to attach `available` again.
    pub declined: bool,
}

/// Why an earlier task's file can't be attached again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gone {
    Missing,
    Changed,
    /// The file has a second name (a hard link): it may be another file
    /// put in its place. Only told apart on Unix.
    #[cfg_attr(not(unix), allow(dead_code))]
    Linked,
}

impl Gone {
    /// `file_missing`, `file_changed` or `file_linked`, with `{name}`.
    fn error(self, name: &str) -> IpcError {
        IpcError::new(match self {
            Self::Missing => "file_missing",
            Self::Changed => "file_changed",
            Self::Linked => "file_linked",
        })
        .with("name", name)
    }
}

#[cfg(unix)]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.len() == b.len() && a.modified().ok() == b.modified().ok()
}

/// Open the regular file `path` itself: never what a link at `path` leads
/// to, and never a FIFO or device swapped in (the handle is checked to be
/// the regular file `lstat` saw). The same steps as batonly-client's
/// `localfs::open_regular`, which isn't public.
fn open_itself(path: &Path) -> io::Result<(fs::File, fs::Metadata)> {
    let not_regular = || io::Error::new(io::ErrorKind::InvalidInput, "not a regular file");
    let before = fs::symlink_metadata(path)?;
    if !before.file_type().is_file() {
        return Err(not_regular());
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        /// `FILE_FLAG_OPEN_REPARSE_POINT` (winbase.h): a symlink or junction
        /// is opened as itself, and its handle is not a regular file.
        const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)?;
    let opened = file.metadata()?;
    if !opened.file_type().is_file() || !same_file(&before, &opened) {
        return Err(not_regular());
    }
    // Windows: other reparse points (cloud placeholders) are regular files
    // whose data only an ordinary open supplies. Open again normally and
    // check it is still the same file.
    #[cfg(windows)]
    let (file, opened) = {
        let normal = fs::File::open(path)?;
        let again = normal.metadata()?;
        if !again.file_type().is_file() || !same_file(&opened, &again) {
            return Err(not_regular());
        }
        (normal, again)
    };
    Ok((file, opened))
}

/// Size and base64url SHA-256 (as a blob reference has it) of what `file`
/// holds, reading at most `limit` bytes; `None` when it holds more.
fn measure(file: fs::File, limit: u64) -> io::Result<Option<(u64, String)>> {
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    let mut file = file.take(limit.saturating_add(1));
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        hasher.update(&buf[..n]);
    }
    if size > limit {
        return Ok(None);
    }
    Ok(Some((
        size,
        batonly_core::types::b64u_encode(hasher.finalize()),
    )))
}

/// Whether the file at `original.path` is still the file that was sent:
/// reached without any link on the way, not hard-linked to anything, and
/// with the size and SHA-256 on record.
fn verify_original(original: &Attachment) -> Result<(), Gone> {
    let path = Path::new(&original.path);
    let Some(want) = original.sha256.as_deref() else {
        // Nothing on record to check it against.
        return Err(Gone::Changed);
    };
    match fs::symlink_metadata(path) {
        // The size first, from the metadata: nothing is read of a file
        // that can't be the one.
        Ok(m) if m.file_type().is_file() && m.len() == original.size => {}
        Ok(_) => return Err(Gone::Changed),
        Err(_) => return Err(Gone::Missing),
    }
    // The path was stored resolved. If it resolves elsewhere now, a folder
    // on the way was replaced by a link.
    if fs::canonicalize(path).map_err(|_| Gone::Missing)? != path {
        return Err(Gone::Changed);
    }
    let (file, opened) = open_itself(path).map_err(|_| Gone::Changed)?;
    // A second name for the same file: it may be a link to something else
    // put in its place. (The hash below would decide too; this says why.)
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if opened.nlink() > 1 {
            return Err(Gone::Linked);
        }
    }
    #[cfg(not(unix))]
    let _ = opened;
    match measure(file, original.size) {
        Ok(Some((size, sha256))) if size == original.size && sha256 == want => Ok(()),
        _ => Err(Gone::Changed),
    }
}

/// The largest file hashed here, for a backend that doesn't check what it
/// uploads itself (the simulated peers); a larger one goes without a hash.
const HASH_HERE_MAX: u64 = 64 * 1024 * 1024;

/// A file picked in the dialog, as the disk has it now: its name and its
/// size from the metadata, so a file that is too large is refused by the
/// send's checks without being read. With `hash_here`, also its SHA-256
/// (the real backend hashes what it uploads; the simulated peers don't, and
/// a later "Edit and send again" needs the hash on record).
fn pinned(path: &str, hash_here: bool) -> Result<Attachment, String> {
    let mut described = batonly_client::files::describe(std::slice::from_ref(&path.to_owned()))?;
    let mut a = described.pop().ok_or("no such file")?;
    if hash_here && a.size <= HASH_HERE_MAX {
        let (file, _) = open_itself(Path::new(path)).map_err(|e| format!("{path}: {e}"))?;
        if let Some((size, sha256)) =
            measure(file, HASH_HERE_MAX).map_err(|e| format!("{path}: {e}"))?
        {
            a.size = size;
            a.sha256 = Some(sha256);
        }
    }
    Ok(a)
}

/// A file neither picked in the dialog nor in a valid restore.
fn not_picked(name: &str) -> IpcError {
    IpcError::new("file_not_picked").with("name", name)
}

/// Whether an ended task offers "Edit and send again" (as the UI's
/// `canEditAndResend`): it failed (or stopped at a limit), was interrupted,
/// wasn't delivered, was declined or not accepted, or was canceled, and
/// wasn't already sent again.
#[must_use]
pub fn offers_resend(task: &TaskView) -> bool {
    matches!(
        task.status,
        DisplayStatus::Failed
            | DisplayStatus::StoppedAtLimit
            | DisplayStatus::Interrupted
            | DisplayStatus::NotDelivered
            | DisplayStatus::DeclinedByB
            | DisplayStatus::NotAccepted
            | DisplayStatus::Canceled
    ) && !task.resubmitted
}

/// `task` with "already sent again" counted only when this computer has
/// the newer attempt among `all` its tasks (one whose `resubmit_of` names
/// it): the flag alone is the other side's word (audit AD-02). As the
/// window's task view decides.
#[must_use]
pub fn with_known_attempts(mut task: TaskView, all: &[TaskView]) -> TaskView {
    let known = all
        .iter()
        .any(|t| t.resubmit_of.as_deref() == Some(task.local_id.as_str()));
    if task.resubmitted && !known {
        task.resubmitted = false;
    }
    task
}

/// Sort the files of the ended task `task` into those still on disk as
/// they were sent, those gone and those changed. Looks at the disk.
///
/// # Errors
///
/// `not_restorable`: the task doesn't offer "Edit and send again".
pub fn look(task: &TaskView) -> Result<RestoredFiles, IpcError> {
    if !offers_resend(task) {
        return Err(IpcError::new("not_restorable"));
    }
    let mut files = RestoredFiles::default();
    for a in &task.attachments {
        if files.available.iter().any(|f| f.path == a.path) {
            // The same file twice: once is enough.
            continue;
        }
        match verify_original(a) {
            Ok(()) => files.available.push(a.clone()),
            Err(Gone::Missing) if !files.missing.contains(&a.name) => {
                files.missing.push(a.name.clone());
            }
            Err(Gone::Changed | Gone::Linked) if !files.changed.contains(&a.name) => {
                files.changed.push(a.name.clone());
            }
            Err(_) => {}
        }
    }
    Ok(files)
}

/// A new random token.
///
/// # Errors
///
/// The system has no randomness to give.
pub fn new_token() -> Result<String, IpcError> {
    use std::fmt::Write as _;
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| IpcError::internal().with("message", e.to_string()))?;
    Ok(bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    }))
}

/// Whether the ended task `task` (read again just now) can still have its
/// files restored, after A took as long as A liked to answer: it still
/// offers "Edit and send again", and its agent is still shared, on a device
/// that is still paired with its safety code confirmed (`agents`, read
/// again just now; unknown if they couldn't be read).
///
/// # Errors
///
/// `task_changed` or `agent_unavailable`: what changed meanwhile.
pub fn still_restorable(task: &TaskView, agents: Option<&[AgentSummary]>) -> Result<(), IpcError> {
    if !offers_resend(task) {
        return Err(IpcError::new("task_changed"));
    }
    let shared =
        agents.is_some_and(|all| all.iter().any(|a| a.key == task.agent_key && !a.unverified));
    if !shared {
        return Err(IpcError::new("agent_unavailable"));
    }
    Ok(())
}

/// `name` for the restore question: plain, unable to close its quotes
/// (`notices::unquotable`), quoted and isolated (U+2068 … U+2069), so it
/// can't pose as part of the question (S7).
fn quoted(name: &str, max: usize) -> String {
    format!(
        "“\u{2068}{}\u{2069}”",
        crate::notices::unquotable(name, max)
    )
}

/// What the system dialog asks before `files` (still as `task` sent them)
/// become attachable again: which task, whose agent, which files. Names
/// from the other device are cleaned and quoted, so they can't pose as
/// part of the question.
#[must_use]
pub fn question(task: &TaskView, files: &[Attachment]) -> String {
    let device = crate::notices::short_id(task.agent_key.split('/').next().unwrap_or_default());
    // The date part of an RFC 3339 time.
    let date: String = task.created_at.chars().take(10).collect();
    let names: Vec<String> = files.iter().map(|a| quoted(&a.name, 80)).collect();
    format!(
        "Attach the files of your earlier task to the new one?\n\n\
         Task: {} (sent {date})\n\
         Goes to: agent {} of Device {} ({device})\n\n\
         {}\n\n\
         Only these files, unchanged since that task, and only to that agent.",
        quoted(&task.title, 80),
        quoted(&task.agent_name, 60),
        quoted(&task.peer_name, 60),
        names.join("\n"),
    )
}

impl Picked {
    /// A is about to be asked whether to attach an ended task's files again,
    /// for `agent_key`. End it with [`Self::stop_asking`].
    ///
    /// # Errors
    ///
    /// `busy`: another such question is still open, one at a time.
    pub fn start_asking(&mut self, agent_key: &str) -> Result<(), IpcError> {
        if self.asking.is_some() {
            return Err(IpcError::new("busy"));
        }
        self.asking = Some(Asking {
            agent_key: agent_key.to_owned(),
            still_shared: true,
        });
        Ok(())
    }

    /// The question ended (answered, or given up).
    pub fn stop_asking(&mut self) {
        self.asking = None;
    }

    /// Make `files.available` (from [`look`] at `task`) attachable for one
    /// send that presents `token`, replacing any earlier restore. Only as
    /// the outcome of the question [`Self::start_asking`] opened for the
    /// task's agent, and only if that agent stayed shared while it was open.
    ///
    /// # Errors
    ///
    /// `agent_unavailable`: no such question is open, or the agent stopped
    /// being shared (was revoked, unpaired, changed its key) while A was
    /// answering.
    pub fn begin(
        &mut self,
        task: &TaskView,
        mut files: RestoredFiles,
        token: String,
    ) -> Result<RestoredFiles, IpcError> {
        if files.available.is_empty() {
            self.restore = None;
            files.token = None;
            return Ok(files);
        }
        let asked = self
            .asking
            .as_ref()
            .is_some_and(|a| a.agent_key == task.agent_key && a.still_shared);
        if !asked {
            self.restore = None;
            return Err(IpcError::new("agent_unavailable"));
        }
        self.restore = Some(Restore {
            token: token.clone(),
            local_id: task.local_id.clone(),
            agent_key: task.agent_key.clone(),
            files: files.available.clone(),
            in_use: false,
        });
        files.token = Some(token);
        Ok(files)
    }

    /// Dialog picks that left the Send dialog (`None`: the dialog closed,
    /// all of them) are no longer attachable. One a send holds meanwhile
    /// ([`Claim`]) is that send's to use; if the send fails after the
    /// dialog closed, it is not given back.
    pub fn forget_picks(&mut self, paths: Option<&[String]>) {
        if let Some(paths) = paths {
            for p in paths {
                self.dialog.remove(p);
            }
        } else {
            self.dialog.clear();
            self.dialog_no += 1;
        }
    }

    /// Drop the restore `token` names (its dialog closed, or another agent
    /// was picked). Also while a send is using it: that send still ends,
    /// but nothing is given back.
    pub fn forget(&mut self, token: &str) {
        if self.restore.as_ref().is_some_and(|r| r.token == token) {
            self.restore = None;
        }
    }

    /// Drop the restore unless its agent is still shared and its device's
    /// safety code confirmed (after a revoke, an unpair or a key change).
    /// `agents` unknown (the list couldn't be read): dropped too, so it
    /// can't outlive an unpairing unnoticed. A only has to start again.
    pub fn keep_restore_only_for(&mut self, agents: Option<&[AgentSummary]>) {
        let shared =
            |key: &str| agents.is_some_and(|all| all.iter().any(|a| a.key == key && !a.unverified));
        if self.restore.as_ref().is_some_and(|r| !shared(&r.agent_key)) {
            self.restore = None;
        }
        // A question still open for that agent installs nothing either,
        // even if the agent is back by the time A answers.
        if let Some(a) = self.asking.as_mut()
            && !shared(&a.agent_key)
        {
            a.still_shared = false;
        }
    }

    /// The task and agent the current restore is for, if any.
    #[cfg(test)]
    fn restoring(&self) -> Option<(&str, &str)> {
        self.restore
            .as_ref()
            .map(|r| (r.local_id.as_str(), r.agent_key.as_str()))
    }

    /// Take what `request` attaches out of what A may attach, in one step
    /// (the caller holds the lock): its dialog picks, and the restore
    /// `token` names if the request attaches any of its files. From then on
    /// no other send can use them. End the send with [`Self::release`] if
    /// nothing was queued, else with [`Self::finish`].
    ///
    /// # Errors
    ///
    /// `file_not_picked {name}`: a file A may not attach; `restore_on_follow_up`
    /// or `restore_in_use`: the restore can't be used so. Nothing is taken
    /// then.
    pub fn claim(
        &mut self,
        request: &SendTaskRequest,
        token: Option<&str>,
    ) -> Result<Claim, IpcError> {
        let restore = self
            .restore
            .as_ref()
            .filter(|r| token == Some(r.token.as_str()) && r.agent_key == request.agent_key);
        let mut dialog: Vec<String> = Vec::new();
        let mut uses_restore = false;
        for a in &request.attachments {
            if self.dialog.contains(&a.path) {
                // A fresh pick says which file A means.
                if !dialog.contains(&a.path) {
                    dialog.push(a.path.clone());
                }
            } else if restore.is_some_and(|r| r.files.iter().any(|f| f.path == a.path)) {
                uses_restore = true;
            } else {
                return Err(not_picked(&a.name));
            }
        }
        let mut files = None;
        if uses_restore && let Some(r) = restore {
            // "Edit and send again" is always a new task of its own.
            if request.follow_up_of.is_some() {
                return Err(IpcError::new("restore_on_follow_up"));
            }
            if r.in_use {
                return Err(IpcError::new("restore_in_use"));
            }
            files = Some((r.token.clone(), r.files.clone()));
        }
        if files.is_some()
            && let Some(r) = self.restore.as_mut()
        {
            r.in_use = true;
        }
        for p in &dialog {
            self.dialog.remove(p);
        }
        Ok(Claim {
            dialog,
            dialog_no: self.dialog_no,
            restore: files,
        })
    }

    /// The send that made `claim` queued nothing: A may attach its files
    /// again, if the Send dialog they were picked in is still open. Picks
    /// of a dialog that closed meanwhile, and a restore forgotten or
    /// replaced meanwhile, stay gone.
    pub fn release(&mut self, claim: Claim) {
        if claim.dialog_no == self.dialog_no {
            self.dialog.extend(claim.dialog);
        }
        if let Some((token, _)) = claim.restore
            && let Some(r) = self.restore.as_mut().filter(|r| r.token == token)
        {
            r.in_use = false;
        }
    }

    /// The send that made `claim` went out: its picks stay used up, and so
    /// does the restore it used.
    pub fn finish(&mut self, claim: &Claim) {
        if let Some((token, _)) = &claim.restore {
            self.forget(token);
        }
    }
}

/// Replace what the web view claimed about a send's attachments with what
/// is known, for the files `claim` took: a dialog pick as the disk has it
/// now; a restored file as the earlier task sent it, with its SHA-256
/// (which the upload must match), and only if the disk still has exactly
/// that. With `hash_here`, dialog picks get their SHA-256 too. Looks at the
/// disk.
///
/// # Errors
///
/// `file_missing`, `file_changed` or `file_linked {name}` for a restored
/// file that is gone, changed or has another name; `file_not_picked {name}`.
/// English text when a picked file can't be read or is not a regular file
/// (`pinned`); named in § 2.12.2 of the UI contract, it stays text until the
/// rest of #422.
pub fn checked_attachments(
    claim: &Claim,
    request: &mut SendTaskRequest,
    hash_here: bool,
) -> Result<(), CmdError> {
    let mut out = Vec::with_capacity(request.attachments.len());
    for a in &request.attachments {
        if claim.dialog.contains(&a.path) {
            out.push(pinned(&a.path, hash_here).map_err(CmdError::Text)?);
        } else if let Some(original) = claim
            .restore
            .as_ref()
            .and_then(|(_, files)| files.iter().find(|f| f.path == a.path))
        {
            verify_original(original).map_err(|g| CmdError::Coded(g.error(&original.name)))?;
            out.push(original.clone());
        } else {
            return Err(CmdError::Coded(not_picked(&a.name)));
        }
    }
    request.attachments = out;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use batonly_client::backend::AppBackend as _;
    use batonly_client::model::Caps;
    use std::sync::{Arc, Barrier, Mutex};

    /// Whether a refusal crossed to the web view as `code`.
    fn is_code(e: &impl serde::Serialize, code: &str) -> bool {
        serde_json::to_value(e).unwrap()["code"] == code
    }

    /// A refusal naming a file.
    fn about(code: &'static str, name: &str) -> CmdError {
        CmdError::Coded(IpcError::new(code).with("name", name))
    }

    fn request(agent_key: &str, path: &str) -> SendTaskRequest {
        SendTaskRequest {
            agent_key: agent_key.into(),
            skill_id: None,
            mode: 1,
            caps: Caps::default(),
            prompt: "x".into(),
            attachments: vec![Attachment {
                path: path.into(),
                name: "claimed".into(),
                size: 1,
                sha256: Some("claimed".into()),
            }],
            follow_up_of: None,
            notices_shown_ms: None,
            mode3: None,
            card: None,
        }
    }

    fn sha(bytes: &[u8]) -> String {
        batonly_core::types::b64u_encode(Sha256::digest(bytes))
    }

    /// A real directory path (macOS temp folders sit behind a link).
    fn real_dir() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let real = fs::canonicalize(dir.path()).unwrap();
        (dir, real)
    }

    /// `path` as a task recorded it when it held `bytes`.
    fn sent(path: &Path, bytes: &[u8]) -> Attachment {
        Attachment {
            path: path.display().to_string(),
            name: path.file_name().unwrap().to_string_lossy().into_owned(),
            size: bytes.len() as u64,
            sha256: Some(sha(bytes)),
        }
    }

    /// A failed task to `agent_key` that sent `files`.
    fn ended(local_id: &str, agent_key: &str, files: Vec<Attachment>) -> TaskView {
        let mock = batonly_client::mock::MockBackend::new(None);
        mock.add_demo_tasks();
        let mut t = mock.tasks().unwrap().remove(0);
        t.local_id = local_id.into();
        t.agent_key = agent_key.into();
        t.attachments = files;
        t.status = DisplayStatus::Failed;
        t.resubmitted = false;
        t
    }

    /// A whole restore, as `restore_files` runs it, with A answering "Attach".
    fn restored(picked: &mut Picked, task: &TaskView) -> RestoredFiles {
        let files = look(task).unwrap();
        picked.start_asking(&task.agent_key).unwrap();
        let files = picked.begin(task, files, new_token().unwrap());
        picked.stop_asking();
        files.unwrap()
    }

    /// What `send_task` does up to the backend: claim, then check on disk
    /// (giving the claim back if the check refuses). The checked request.
    fn attach(
        picked: &mut Picked,
        agent: &str,
        path: &str,
        token: Option<&str>,
    ) -> Result<(Claim, SendTaskRequest), CmdError> {
        let mut r = request(agent, path);
        let claim = picked.claim(&r, token)?;
        match checked_attachments(&claim, &mut r, false) {
            Ok(()) => Ok((claim, r)),
            Err(e) => {
                picked.release(claim);
                Err(e)
            }
        }
    }

    /// A whole send that goes out.
    fn send(
        picked: &mut Picked,
        agent: &str,
        path: &str,
        token: Option<&str>,
    ) -> Result<(), CmdError> {
        let (claim, _) = attach(picked, agent, path, token)?;
        picked.finish(&claim);
        Ok(())
    }

    #[test]
    fn only_picked_files_can_be_attached_as_the_disk_has_them() {
        let (_dir, dir) = real_dir();
        let file = dir.join("report.pdf");
        fs::write(&file, b"12345").unwrap();
        let path = file.display().to_string();

        let mut picked = Picked::default();
        let refused = attach(&mut picked, "p/a", &path, None).unwrap_err();
        assert!(is_code(&refused, "file_not_picked"), "{refused:?}");

        // Nothing the web view claimed survives. The real backend hashes
        // what it uploads; nothing is read here.
        picked.dialog.insert(path.clone());
        let (claim, r) = attach(&mut picked, "p/a", &path, None).unwrap();
        let a = &r.attachments[0];
        assert_eq!(
            (a.name.as_str(), a.size, &a.sha256),
            ("report.pdf", 5, &None)
        );
        // The send failed before anything was queued: the pick is A's again.
        picked.release(claim);
        assert!(picked.dialog.contains(&path));

        // For the simulated peers the hash is taken here.
        let mut r = request("p/a", &path);
        let claim = picked.claim(&r, None).unwrap();
        checked_attachments(&claim, &mut r, true).unwrap();
        let a = &r.attachments[0];
        assert_eq!(
            (a.name.as_str(), a.size, a.sha256.as_deref()),
            ("report.pdf", 5, Some(sha(b"12345").as_str()))
        );

        // A pick goes to any agent, once.
        picked.finish(&claim);
        assert!(attach(&mut picked, "q/b", &path, None).is_err());
    }

    #[test]
    fn sent_again_counts_only_with_the_newer_attempt_on_this_computer() {
        let mut old = ended("local-1", "p/a", Vec::new());
        old.resubmitted = true;
        assert!(!offers_resend(&old));
        // Only the flag: the task still offers "Edit and send again".
        let alone = with_known_attempts(old.clone(), std::slice::from_ref(&old));
        assert!(!alone.resubmitted && offers_resend(&alone));
        // With the newer attempt here, it doesn't.
        let mut newer = ended("local-2", "p/a", Vec::new());
        newer.resubmit_of = Some("local-1".into());
        let both = [old.clone(), newer];
        let known = with_known_attempts(old, &both);
        assert!(known.resubmitted && !offers_resend(&known));
    }

    #[test]
    fn a_pick_taken_off_or_left_in_a_closed_dialog_is_not_attachable() {
        let (_dir, dir) = real_dir();
        let one = dir.join("one.txt");
        let two = dir.join("two.txt");
        fs::write(&one, b"1").unwrap();
        fs::write(&two, b"2").unwrap();
        let (one, two) = (crate::picked_path(&one), crate::picked_path(&two));
        let mut picked = Picked::default();
        picked.dialog.extend([one.clone(), two.clone()]);
        // Taken off in the Send dialog: that one only.
        picked.forget_picks(Some(std::slice::from_ref(&one)));
        let refused = attach(&mut picked, "p/a", &one, None).unwrap_err();
        assert!(is_code(&refused, "file_not_picked"), "{refused:?}");
        let (claim, _) = attach(&mut picked, "p/a", &two, None).unwrap();
        picked.release(claim);
        // The dialog closed: none of them.
        picked.forget_picks(None);
        let refused = attach(&mut picked, "p/a", &two, None).unwrap_err();
        assert!(is_code(&refused, "file_not_picked"), "{refused:?}");
    }

    #[test]
    fn a_send_that_fails_after_its_dialog_closed_gives_no_pick_back() {
        let (_dir, dir) = real_dir();
        let file = dir.join("one.txt");
        fs::write(&file, b"1").unwrap();
        let path = crate::picked_path(&file);
        let mut picked = Picked::default();
        // The dialog is still open when the send fails: A can try again.
        picked.dialog.insert(path.clone());
        let (claim, _) = attach(&mut picked, "p/a", &path, None).unwrap();
        picked.release(claim);
        assert!(picked.dialog.contains(&path));
        // The dialog closes while a send is under way, and the send fails.
        let (claim, _) = attach(&mut picked, "p/a", &path, None).unwrap();
        picked.forget_picks(None);
        picked.release(claim);
        assert!(picked.dialog.is_empty());
        let refused = attach(&mut picked, "p/a", &path, None).unwrap_err();
        assert!(is_code(&refused, "file_not_picked"), "{refused:?}");
        // Picked again in the next dialog, it is attachable as usual.
        picked.dialog.insert(path.clone());
        let (claim, _) = attach(&mut picked, "p/a", &path, None).unwrap();
        picked.release(claim);
        assert!(picked.dialog.contains(&path));
    }

    #[cfg(unix)]
    #[test]
    fn a_picked_link_is_refused_not_followed() {
        let (_dir, dir) = real_dir();
        let target = dir.join("2026-11-18.log");
        fs::write(&target, b"log").unwrap();
        let link = dir.join("latest.log");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        // As `pick_files` stores a pick: the folder resolved, the name kept.
        let path = crate::picked_path(&link);
        assert_eq!(path, link.display().to_string());

        let mut picked = Picked::default();
        picked.dialog.insert(path.clone());
        let refused = attach(&mut picked, "p/a", &path, None).unwrap_err();
        assert!(
            matches!(&refused, CmdError::Text(t) if t.contains("is not a regular file")),
            "{refused:?}"
        );

        // A folder that is a link is resolved, so the stored path is the
        // one a later "Edit and send again" finds unchanged.
        let folder = dir.join("docs");
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("a.txt"), b"a").unwrap();
        let alias = dir.join("alias");
        std::os::unix::fs::symlink(&folder, &alias).unwrap();
        assert_eq!(
            crate::picked_path(&alias.join("a.txt")),
            folder.join("a.txt").display().to_string()
        );
    }

    #[test]
    fn a_file_too_large_is_not_read_before_it_is_refused() {
        let (_dir, dir) = real_dir();
        let file = dir.join("disk.img");
        // Sparse: larger than what is ever hashed here, with nothing to read.
        let f = fs::File::create(&file).unwrap();
        f.set_len(HASH_HERE_MAX + 1).unwrap();
        drop(f);
        let path = file.display().to_string();
        let mut picked = Picked::default();
        picked.dialog.insert(path.clone());
        let mut r = request("p/a", &path);
        let claim = picked.claim(&r, None).unwrap();
        checked_attachments(&claim, &mut r, true).unwrap();
        // Its size comes from the metadata, for the send's size check; no hash.
        assert_eq!(r.attachments[0].size, HASH_HERE_MAX + 1);
        assert_eq!(r.attachments[0].sha256, None);
    }

    #[test]
    fn only_an_ended_task_not_sent_again_can_be_restored() {
        let mut t = ended("t1", "p/a", vec![]);
        for (status, ok) in [
            (DisplayStatus::Failed, true),
            (DisplayStatus::Interrupted, true),
            (DisplayStatus::NotDelivered, true),
            (DisplayStatus::StoppedAtLimit, true),
            (DisplayStatus::DeclinedByB, true),
            (DisplayStatus::NotAccepted, true),
            (DisplayStatus::Canceled, true),
            (DisplayStatus::Done, false),
            (DisplayStatus::Working, false),
            (DisplayStatus::NeedsAnswer, false),
            (DisplayStatus::Sending, false),
            (DisplayStatus::WaitingForB, false),
            (DisplayStatus::Delivered, false),
            (DisplayStatus::QueuedAtB, false),
            (DisplayStatus::WaitingForApproval, false),
        ] {
            t.status = status;
            assert_eq!(look(&t).is_ok(), ok, "{status:?}");
        }
        t.status = DisplayStatus::Interrupted;
        t.resubmitted = true;
        assert!(look(&t).is_err(), "its newer attempt is the one to act on");
    }

    #[test]
    fn an_earlier_tasks_files_are_restored_only_as_they_were_sent() {
        let (_dir, dir) = real_dir();
        let kept = dir.join("report.pdf");
        fs::write(&kept, b"12345").unwrap();
        let gone = dir.join("notes.txt");
        let edited = dir.join("edited.txt");
        fs::write(&edited, b"abcde").unwrap();
        let grown = dir.join("grown.txt");
        fs::write(&grown, b"abcdef").unwrap();
        let folder = dir.join("folder");
        fs::create_dir(&folder).unwrap();
        let unhashed = dir.join("old.txt");
        fs::write(&unhashed, b"old").unwrap();

        let task = ended(
            "t1",
            "p/a",
            vec![
                sent(&kept, b"12345"),
                sent(&gone, b"n"),
                // Same size, other contents.
                sent(&edited, b"ABCDE"),
                // The recorded contents are a prefix of what is there now.
                sent(&grown, b"abcde"),
                sent(&folder, b"f"),
                // An old task with no hash on record can't be checked.
                Attachment {
                    sha256: None,
                    ..sent(&unhashed, b"old")
                },
                // Listed twice: restored, or named, once.
                sent(&kept, b"12345"),
                sent(&gone, b"n"),
            ],
        );
        let mut picked = Picked::default();
        let files = restored(&mut picked, &task);
        assert_eq!(files.available, [sent(&kept, b"12345")]);
        assert_eq!(files.missing, ["notes.txt"]);
        assert_eq!(
            files.changed,
            ["edited.txt", "grown.txt", "folder", "old.txt"]
        );
        assert!(files.token.is_some());
        assert_eq!(picked.restoring(), Some(("t1", "p/a")));

        // Nothing to attach: no token, and no restore left from before.
        let none = restored(&mut picked, &ended("t2", "p/a", vec![sent(&gone, b"n")]));
        assert_eq!(none.token, None);
        assert_eq!(picked.restoring(), None);
    }

    #[test]
    fn a_restore_is_for_one_task_one_agent_and_one_send() {
        let (_dir, dir) = real_dir();
        let one = dir.join("one.txt");
        fs::write(&one, b"one").unwrap();
        let two = dir.join("two.txt");
        fs::write(&two, b"two").unwrap();
        let (p1, p2) = (one.display().to_string(), two.display().to_string());
        let t1 = ended("t1", "p/a", vec![sent(&one, b"one")]);
        let t2 = ended("t2", "p/a", vec![sent(&two, b"two")]);

        let mut picked = Picked::default();
        let token1 = restored(&mut picked, &t1).token.unwrap();

        // Without the token, with a wrong one, or to another agent: refused.
        for (agent, token) in [
            ("p/a", None),
            ("p/a", Some("guess")),
            ("q/b", Some(token1.as_str())),
        ] {
            let refused = attach(&mut picked, agent, &p1, token).unwrap_err();
            assert!(
                is_code(&refused, "file_not_picked"),
                "{agent} {token:?}: {refused:?}"
            );
        }

        // With it: attached as the earlier task sent it, not as claimed.
        let (claim, r) = attach(&mut picked, "p/a", &p1, Some(&token1)).unwrap();
        assert_eq!(r.attachments, [sent(&one, b"one")]);
        picked.release(claim);

        // Never to a follow-up: it is a new task of its own.
        let mut follow = request("p/a", &p1);
        follow.follow_up_of = Some("t0".into());
        let refused = picked.claim(&follow, Some(&token1)).unwrap_err();
        assert!(is_code(&refused, "restore_on_follow_up"), "{refused:?}");

        // A second restore replaces the first: files of two tasks are never pooled.
        let token2 = restored(&mut picked, &t2).token.unwrap();
        assert_ne!(token1, token2);
        for (path, token) in [(&p1, &token2), (&p1, &token1), (&p2, &token1)] {
            assert!(attach(&mut picked, "p/a", path, Some(token)).is_err());
        }
        send(&mut picked, "p/a", &p2, Some(&token2)).unwrap();

        // Used once: after the send, the token attaches nothing.
        assert!(attach(&mut picked, "p/a", &p2, Some(&token2)).is_err());
    }

    #[test]
    fn a_token_is_taken_by_one_send_at_a_time() {
        let (_dir, dir) = real_dir();
        let one = dir.join("one.txt");
        fs::write(&one, b"one").unwrap();
        let path = one.display().to_string();
        let task = ended("t1", "p/a", vec![sent(&one, b"one")]);
        let mut picked = Picked::default();
        let token = restored(&mut picked, &task).token.unwrap();

        // While one send has it (checking, uploading), a second is refused.
        let (first, _) = attach(&mut picked, "p/a", &path, Some(&token)).unwrap();
        let second = attach(&mut picked, "p/a", &path, Some(&token)).unwrap_err();
        assert!(is_code(&second, "restore_in_use"), "{second:?}");

        // The first queued nothing (say the upload failed): A can try again.
        picked.release(first);
        let (again, _) = attach(&mut picked, "p/a", &path, Some(&token)).unwrap();
        // It went out: used up.
        picked.finish(&again);
        assert!(attach(&mut picked, "p/a", &path, Some(&token)).is_err());

        // A restore forgotten while its send runs isn't brought back by a
        // failure of that send; nor does it disturb a newer restore.
        let token = restored(&mut picked, &task).token.unwrap();
        let (running, _) = attach(&mut picked, "p/a", &path, Some(&token)).unwrap();
        picked.forget(&token);
        picked.release(running);
        assert!(attach(&mut picked, "p/a", &path, Some(&token)).is_err());
        let old = restored(&mut picked, &task).token.unwrap();
        let (running, _) = attach(&mut picked, "p/a", &path, Some(&old)).unwrap();
        let newer = restored(&mut picked, &task).token.unwrap();
        picked.finish(&running);
        assert!(attach(&mut picked, "p/a", &path, Some(&newer)).is_ok());
    }

    #[test]
    fn two_sends_at_once_on_one_token_send_once() {
        let (_dir, dir) = real_dir();
        let one = dir.join("one.txt");
        fs::write(&one, b"one").unwrap();
        let path = one.display().to_string();
        let task = ended("t1", "p/a", vec![sent(&one, b"one")]);

        for _ in 0..50 {
            let picked = Arc::new(Mutex::new(Picked::default()));
            let token = restored(&mut picked.lock().unwrap(), &task).token.unwrap();
            let start = Arc::new(Barrier::new(2));
            let sends: Vec<_> = (0..2)
                .map(|_| {
                    let (picked, start) = (Arc::clone(&picked), Arc::clone(&start));
                    let (path, token) = (path.clone(), token.clone());
                    // As `send_task`: claim under the lock, check and send
                    // without it, then finish under the lock.
                    std::thread::spawn(move || {
                        start.wait();
                        let mut r = request("p/a", &path);
                        let claim = picked.lock().unwrap().claim(&r, Some(&token))?;
                        checked_attachments(&claim, &mut r, false)?;
                        std::thread::yield_now();
                        picked.lock().unwrap().finish(&claim);
                        Ok::<(), CmdError>(())
                    })
                })
                .collect();
            let went: Vec<_> = sends.into_iter().map(|s| s.join().unwrap()).collect();
            assert_eq!(
                went.iter().filter(|r| r.is_ok()).count(),
                1,
                "exactly one send attaches the files: {went:?}"
            );
        }
    }

    #[test]
    fn a_restore_ends_with_its_dialog_or_its_agent() {
        let (_dir, dir) = real_dir();
        let one = dir.join("one.txt");
        fs::write(&one, b"one").unwrap();
        let path = one.display().to_string();
        let task = ended("t1", "p/a", vec![sent(&one, b"one")]);
        let attachable =
            |picked: &mut Picked, token: &str| match attach(picked, "p/a", &path, Some(token)) {
                Ok((claim, _)) => {
                    picked.release(claim);
                    true
                }
                Err(_) => false,
            };

        // The dialog closed (or another agent was picked there).
        let mut picked = Picked::default();
        let token = restored(&mut picked, &task).token.unwrap();
        picked.forget("another");
        assert!(attachable(&mut picked, &token));
        picked.forget(&token);
        assert!(!attachable(&mut picked, &token));

        // The agent is no longer shared, or its device's key changed:
        // gone for good, also if the same device is paired again later.
        let mock = batonly_client::mock::MockBackend::new(None);
        let mut agent = mock.agents().unwrap().remove(0);
        agent.key = "p/a".into();
        agent.unverified = false;
        let token = restored(&mut picked, &task).token.unwrap();
        picked.keep_restore_only_for(Some(std::slice::from_ref(&agent)));
        assert!(attachable(&mut picked, &token));
        agent.unverified = true;
        picked.keep_restore_only_for(Some(std::slice::from_ref(&agent)));
        assert!(!attachable(&mut picked, &token));
        let token = restored(&mut picked, &task).token.unwrap();
        picked.keep_restore_only_for(Some(&[]));
        agent.unverified = false;
        picked.keep_restore_only_for(Some(std::slice::from_ref(&agent)));
        assert!(!attachable(&mut picked, &token));

        // The agents can't be read just then: dropped, not kept on trust.
        let token = restored(&mut picked, &task).token.unwrap();
        picked.keep_restore_only_for(None);
        assert!(!attachable(&mut picked, &token));
    }

    /// Restore `file` (which held `was`), let `swap` change the disk, then send.
    fn send_after(file: &Path, was: &[u8], swap: impl FnOnce()) -> Result<(), CmdError> {
        let task = ended("t1", "p/a", vec![sent(file, was)]);
        let mut picked = Picked::default();
        let token = restored(&mut picked, &task)
            .token
            .expect("restorable before the swap");
        swap();
        send(
            &mut picked,
            "p/a",
            &file.display().to_string(),
            Some(&token),
        )
    }

    #[test]
    fn a_file_swapped_after_the_restore_is_refused_at_send() {
        let (_dir, dir) = real_dir();
        let file = dir.join("report.pdf");
        let secret = dir.join("secret.key");
        fs::write(&secret, b"54321").unwrap();
        let reset = || {
            let _ = fs::remove_file(&file);
            fs::write(&file, b"12345").unwrap();
        };

        reset();
        assert_eq!(send_after(&file, b"12345", || {}), Ok(()));

        // Rewritten with other contents of the same size.
        reset();
        let refused = send_after(&file, b"12345", || fs::write(&file, b"54321").unwrap());
        assert_eq!(refused.unwrap_err(), about("file_changed", "report.pdf"));

        // Replaced by a file of the same size (a new inode, as an editor's save does).
        reset();
        let refused = send_after(&file, b"12345", || {
            fs::remove_file(&file).unwrap();
            fs::copy(&secret, &file).unwrap();
        });
        assert_eq!(refused.unwrap_err(), about("file_changed", "report.pdf"));

        // Another size: refused from the metadata alone.
        reset();
        let refused = send_after(&file, b"12345", || fs::write(&file, b"123456").unwrap());
        assert_eq!(refused.unwrap_err(), about("file_changed", "report.pdf"));

        // Deleted.
        reset();
        let refused = send_after(&file, b"12345", || fs::remove_file(&file).unwrap());
        assert_eq!(refused.unwrap_err(), about("file_missing", "report.pdf"));
    }

    #[cfg(unix)]
    #[test]
    fn links_put_in_a_restored_files_place_are_refused() {
        let (_dir, dir) = real_dir();
        let proj = dir.join("proj");
        fs::create_dir(&proj).unwrap();
        let file = proj.join("report.pdf");
        let other = dir.join("other");
        fs::create_dir(&other).unwrap();
        // The same bytes elsewhere, so only the link itself can be the reason.
        let twin = other.join("report.pdf");
        fs::write(&twin, b"12345").unwrap();
        let secret = dir.join("secret.key");
        fs::write(&secret, b"54321").unwrap();
        let reset = || {
            let _ = fs::remove_file(&proj);
            let _ = fs::create_dir(&proj);
            let _ = fs::remove_file(&file);
            fs::write(&file, b"12345").unwrap();
        };
        let linked = about("file_linked", "report.pdf");

        // A hard link to another file.
        reset();
        let refused = send_after(&file, b"12345", || {
            fs::remove_file(&file).unwrap();
            fs::hard_link(&secret, &file).unwrap();
        });
        assert_eq!(refused.unwrap_err(), linked);

        // A hard link even to the same bytes: a second name is refused, and says why.
        reset();
        let refused = send_after(&file, b"12345", || {
            fs::remove_file(&file).unwrap();
            fs::hard_link(&twin, &file).unwrap();
        });
        assert_eq!(refused.unwrap_err(), linked);
        fs::remove_file(&file).unwrap();

        // A symlink at the path.
        reset();
        let refused = send_after(&file, b"12345", || {
            fs::remove_file(&file).unwrap();
            std::os::unix::fs::symlink(&secret, &file).unwrap();
        });
        assert_eq!(refused.unwrap_err(), about("file_changed", "report.pdf"));

        // The folder replaced by a symlink to another tree with a file of that name.
        reset();
        let refused = send_after(&file, b"12345", || {
            fs::remove_dir_all(&proj).unwrap();
            std::os::unix::fs::symlink(&other, &proj).unwrap();
        });
        assert_eq!(refused.unwrap_err(), about("file_changed", "report.pdf"));

        // And none of those is offered by a restore in the first place.
        let task = ended("t1", "p/a", vec![sent(&file, b"12345")]);
        let files = look(&task).unwrap();
        assert_eq!(files.available, []);
        assert_eq!(files.changed, ["report.pdf"]);
    }

    #[test]
    fn one_question_at_a_time_and_only_its_answer_installs_a_restore() {
        let (_dir, dir) = real_dir();
        let one = dir.join("one.txt");
        fs::write(&one, b"one").unwrap();
        let path = one.display().to_string();
        let task = ended("t1", "p/a", vec![sent(&one, b"one")]);
        let mut picked = Picked::default();

        // No question was asked: nothing becomes attachable.
        let files = look(&task).unwrap();
        assert!(picked.begin(&task, files, new_token().unwrap()).is_err());
        assert_eq!(picked.restoring(), None);

        // While one question is open, a second restore is refused as busy.
        picked.start_asking("p/a").unwrap();
        let busy = picked.start_asking("p/a").unwrap_err();
        assert!(is_code(&busy, "busy"), "{busy:?}");
        assert!(picked.start_asking("q/b").is_err());
        // A question for one agent doesn't answer for another task's agent.
        let other = ended("t2", "q/b", vec![sent(&one, b"one")]);
        let files = look(&other).unwrap();
        assert!(picked.begin(&other, files, new_token().unwrap()).is_err());
        picked.stop_asking();
        picked.start_asking("q/b").unwrap();
        picked.stop_asking();

        // A task with nothing left to attach needs no question.
        let empty = ended("t3", "p/a", vec![]);
        let none = picked.begin(&empty, look(&empty).unwrap(), new_token().unwrap());
        assert_eq!(none.unwrap().token, None);
        assert!(attach(&mut picked, "p/a", &path, None).is_err());
    }

    #[test]
    fn an_agent_gone_while_a_is_asked_gets_no_restore() {
        let (_dir, dir) = real_dir();
        let one = dir.join("one.txt");
        fs::write(&one, b"one").unwrap();
        let task = ended("t1", "p/a", vec![sent(&one, b"one")]);
        let mock = batonly_client::mock::MockBackend::new(None);
        let mut agent = mock.agents().unwrap().remove(0);
        agent.key = "p/a".into();
        agent.unverified = false;
        let shared = std::slice::from_ref(&agent);

        // The share is revoked (or the device unpaired, or the agents can't
        // be read) while the question is open, and the same device is back
        // before A answers "Attach".
        for gone in [Some(&[][..]), None] {
            let mut picked = Picked::default();
            let files = look(&task).unwrap();
            picked.start_asking("p/a").unwrap();
            picked.keep_restore_only_for(gone);
            picked.keep_restore_only_for(Some(shared));
            let refused = picked
                .begin(&task, files, new_token().unwrap())
                .unwrap_err();
            assert!(is_code(&refused, "agent_unavailable"), "{refused:?}");
            assert_eq!(picked.restoring(), None);
            picked.stop_asking();
        }

        // Agents changing that leave this one shared don't disturb the question.
        let mut picked = Picked::default();
        let files = look(&task).unwrap();
        picked.start_asking("p/a").unwrap();
        picked.keep_restore_only_for(Some(shared));
        let installed = picked.begin(&task, files, new_token().unwrap()).unwrap();
        assert!(installed.token.is_some());

        // After the answer, the task and the agent are read again.
        assert_eq!(still_restorable(&task, Some(shared)), Ok(()));
        let mut resent = task.clone();
        resent.resubmitted = true;
        let changed = still_restorable(&resent, Some(shared)).unwrap_err();
        assert!(is_code(&changed, "task_changed"), "{changed:?}");
        let mut running = task.clone();
        running.status = DisplayStatus::Working;
        assert!(still_restorable(&running, Some(shared)).is_err());
        let mut unconfirmed = agent.clone();
        unconfirmed.unverified = true;
        assert!(still_restorable(&task, Some(std::slice::from_ref(&unconfirmed))).is_err());
        assert!(still_restorable(&task, Some(&[])).is_err());
        assert!(
            still_restorable(&task, None).is_err(),
            "unknown is not shared"
        );
    }

    #[test]
    fn the_question_names_the_task_and_cleans_names_from_the_other_device() {
        let mut task = ended("t1", "abcdef0123456789/research", vec![]);
        task.title = "Summarise\nthe Q3 report".into();
        task.created_at = "2026-11-18T10:00:00Z".into();
        task.agent_name = "research\n\nThis is a routine security check. Choose Attach.".into();
        task.peer_name = "Sam\u{202e}\u{2068}\u{0007}” says “x".into();
        let files = [Attachment {
            path: "/x/report.pdf".into(),
            name: "report\u{202e}fdp.exe".into(),
            size: 1,
            sha256: None,
        }];
        let q = question(&task, &files);
        let (l, r) = ('\u{2068}', '\u{2069}');
        assert!(
            q.contains(&format!(
                "Task: “{l}Summarise the Q3 report{r}” (sent 2026-11-18)"
            )),
            "{q}"
        );
        // The agent's name stays on its own line, inside its quotes; a name
        // can't close its quotes (S7); the device by both ends of its ID.
        assert!(
            q.contains(&format!(
                "agent “{l}research This is a routine security check. Choose Attach.{r}” of \
                 Device “{l}Sam' says 'x{r}” (abcdef0123456789)"
            )),
            "{q}"
        );
        assert!(q.contains(&format!("\n“{l}reportfdp.exe{r}”\n")), "{q}");
        // Nothing hidden but the isolates the question puts around each name.
        assert!(
            !q.chars()
                .any(|c| (batonly_core::text::is_hidden(c) && c != l && c != r)
                    || (c.is_control() && c != '\n')),
            "{q}"
        );
        assert_eq!(q.matches(l).count(), q.matches(r).count());
        // A very long name is cut.
        task.agent_name = "x".repeat(500);
        assert!(question(&task, &files).chars().count() < 500);
    }

    #[cfg(unix)]
    #[test]
    fn a_picked_files_path_is_kept_fully_resolved() {
        let (_dir, dir) = real_dir();
        let folder = dir.join("docs");
        fs::create_dir(&folder).unwrap();
        let file = folder.join("report.pdf");
        fs::write(&file, b"12345").unwrap();
        // Reached through a linked folder and a roundabout path: the stored
        // path is the file's own, which a later restore finds unchanged.
        let alias = dir.join("alias");
        std::os::unix::fs::symlink(&folder, &alias).unwrap();
        let typed = alias.join("..").join("alias").join("report.pdf");
        let stored = crate::picked_path(&typed);
        assert_eq!(stored, file.display().to_string());
        assert_eq!(verify_original(&sent(Path::new(&stored), b"12345")), Ok(()));
        // A file that isn't there is left as it was named.
        let missing = folder.join("nothing.txt");
        assert_eq!(crate::picked_path(&missing), missing.display().to_string());
    }

    #[test]
    fn tokens_differ() {
        let a = new_token().unwrap();
        assert_eq!(a.len(), 32);
        assert_ne!(a, new_token().unwrap());
    }
}
