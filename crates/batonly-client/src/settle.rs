//! File transfers around a task, shared by the `batonly task` CLI and the
//! desktop app's worker ([`crate::relay_backend`]):
//!
//! - [`upload_files`]: check A's files against the agent's card, then
//!   encrypt and upload them for B ([`crate::blobs::upload`]).
//! - [`settle`]: once a task has ended, delete the files A uploaded for it,
//!   and download the result files B sent into a staging folder (asking B
//!   once for fresh references if one has expired at the relay).
//! - [`save_results`]: save the results folder, taking the staged files.
//!
//! Each borrows A's relay connection by value and hands it back. Given a
//! [`KeyWatch`] (the desktop app), each also reads the relay's deliveries
//! and disables finished Mode 2 keys every [`KeyWatch`] period while its
//! files travel (#270).

use std::path::{Path, PathBuf};
use std::time::Duration;

use batonly_core::types::DeviceId;
use batonly_relay_client::client::{Client, ClientError};

use crate::blobs;
use crate::files;
use crate::model::{TaskState, TaskView};
use crate::requester::{KEEP_ALIVE_EVERY, Requester, RequesterError, SyncKeys, keep_alive};
use crate::results;

/// How long to wait for B to answer `GetTask` with fresh references.
const REFRESH_WAIT: Duration = Duration::from_secs(30);

/// Longest a [`KeyWatch`] round waits for the relay connection (the
/// transfer's own `blob.*` call may hold it). Past it the round reads no
/// deliveries, but still disables the keys of tasks already ended; the
/// next round tries again.
const WATCH_LOCK_WAIT: Duration = Duration::from_secs(5);
/// How long a [`KeyWatch`] round keeps taking deliveries.
const WATCH_SYNC_BUDGET: Duration = Duration::from_secs(1);
/// A [`KeyWatch`] round stops taking deliveries once none came for this
/// long.
const WATCH_SYNC_IDLE: Duration = Duration::from_millis(250);
/// Longest a [`KeyWatch`] round's delivery reading runs (the budget plus
/// a network step): past it the relay is taken as not answering for this
/// round, which then only disables keys. The next round reads again: one
/// slow answer (a loaded machine, a relay hiccup) must not leave a task
/// that ends later unknown for the rest of a transfer that hangs.
const WATCH_SYNC_LIMIT: Duration = Duration::from_secs(5);

/// Mode 2 key disables while files travel (#270). A transfer holds A's
/// requester and relay connection for up to the caller's time limit
/// (10 min in the desktop app). With a watch, a round runs every `every`
/// for the whole transfer (all its files, deletes or downloads):
///
/// 1. it takes the relay's deliveries for at most [`WATCH_SYNC_BUDGET`]
///    (locking the connection between the transfer's own short `blob.*`
///    calls, never during the HTTP bytes), so a task that ended is known;
/// 2. then, with the connection free again, it disables the finished keys
///    that aren't yet ([`Requester::disable_finished_keys`]): no mint,
///    spend read, delete or sweep, since the transfer can be dropped at its
///    time limit and a mint must never be cut off.
///
/// The watch outlives one transfer: rounds keep their pace across queued
/// transfers and commands, and a round cut off by the end of a transfer
/// is due again at once (the next transfer runs it first, or the caller
/// between commands with [`KeyWatch::round_over`]). What it saw is left in
/// it for the caller, even if the transfer was dropped.
#[derive(Debug)]
pub struct KeyWatch {
    every: Duration,
    next: tokio::time::Instant,
    /// Tasks that deliveries read during rounds changed (they may have
    /// ended): for the caller to publish, and do full key housekeeping.
    changed: Vec<String>,
    /// A round was under way when its transfer ended, and was dropped:
    /// due again at once. Cleared when a round finishes.
    cut: bool,
    /// How long a round's delivery reading may run ([`WATCH_SYNC_LIMIT`]).
    sync_limit: Duration,
    /// Readings started (tests).
    #[cfg(test)]
    reads: u32,
}

impl KeyWatch {
    /// A watch with a round every `every`; the first is due at once.
    #[must_use]
    pub fn new(every: Duration) -> Self {
        Self {
            every,
            next: tokio::time::Instant::now(),
            changed: Vec::new(),
            cut: false,
            sync_limit: WATCH_SYNC_LIMIT,
            #[cfg(test)]
            reads: 0,
        }
    }

    /// The tasks the rounds saw change since the last look.
    pub fn take_changed(&mut self) -> Vec<String> {
        std::mem::take(&mut self.changed)
    }

    /// Whether a round was cut off and none has finished since: finished
    /// keys may be waiting for their disable.
    #[must_use]
    pub fn cut(&self) -> bool {
        self.cut
    }

    /// When the next round is due: at once after a cut-off round.
    fn due_at(&self) -> tokio::time::Instant {
        if self.cut {
            tokio::time::Instant::now()
        } else {
            self.next
        }
    }

    /// Whether a round is due now.
    #[must_use]
    pub fn due_now(&self) -> bool {
        self.due_at() <= tokio::time::Instant::now()
    }

    /// A round starts: the next is `every` from now. `cut` stays set until
    /// it finishes, so one dropped midway is due again at once.
    fn start(&mut self) {
        self.next = tokio::time::Instant::now() + self.every;
        self.cut = true;
    }

    /// Take deliveries over `c` for at most [`WATCH_SYNC_BUDGET`].
    ///
    /// # Errors
    ///
    /// The connection or the store failed, or the relay didn't answer
    /// within [`WATCH_SYNC_LIMIT`].
    async fn read(&mut self, req: &mut Requester, c: &mut Client) -> Result<(), RequesterError> {
        #[cfg(test)]
        {
            self.reads += 1;
        }
        let start = tokio::time::Instant::now();
        let changed = &mut self.changed;
        let limit = self.sync_limit;
        tokio::time::timeout(
            limit,
            req.sync_with(
                c,
                WATCH_SYNC_IDLE,
                SyncKeys::Off,
                |_| start.elapsed() >= WATCH_SYNC_BUDGET,
                |v| changed.push(v.local_id.clone()),
            ),
        )
        .await
        .unwrap_or(Err(RequesterError::Relay(ClientError::Timeout(limit))))
    }

    /// One round over a connection the caller holds, between transfers or
    /// queued commands: deliveries for a second, then the disables of
    /// finished keys with `c` kept alive. Nothing without a provider.
    ///
    /// # Errors
    ///
    /// The connection was lost or stopped answering, or the store failed.
    pub async fn round_over(
        &mut self,
        req: &mut Requester,
        c: &mut Client,
    ) -> Result<(), RequesterError> {
        if !req.can_mint() {
            return Ok(());
        }
        self.start();
        self.read(req, c).await?;
        req.disable_finished_over(c).await?;
        self.cut = false;
        Ok(())
    }
}

/// A transfer's [`KeyWatch`] rounds, with the requester they need.
struct Rounds<'a> {
    req: &'a mut Requester,
    watch: Option<&'a mut KeyWatch>,
}

impl<'a> Rounds<'a> {
    fn new(req: &'a mut Requester, watch: Option<&'a mut KeyWatch>) -> Self {
        Self { req, watch }
    }

    /// A round now over `c`, the transfer's connection, if one is due
    /// (between a transfer and what follows it, such as a mint).
    async fn if_due(&mut self, c: Client) -> Client {
        if blobs::Alongside::due(self).is_none_or(|at| at > tokio::time::Instant::now()) {
            return c;
        }
        // With the connection kept alive during the disables, which can
        // take up to the disable limit. A failure is found by the next use
        // of the connection.
        let mut c = c;
        if let Some(w) = self.watch.as_deref_mut()
            && let Err(e) = w.round_over(self.req, &mut c).await
        {
            batonly_core::elog!("batonly: model keys: {e}");
        }
        c
    }
}

impl blobs::Alongside for Rounds<'_> {
    fn due(&self) -> Option<tokio::time::Instant> {
        // Nothing to disable without a provider.
        self.watch
            .as_deref()
            .filter(|_| self.req.can_mint())
            .map(KeyWatch::due_at)
    }

    async fn round(&mut self, relay: &tokio::sync::Mutex<Client>) {
        let Some(w) = self.watch.as_deref_mut() else {
            return;
        };
        w.start();
        // Only while the transfer isn't using the connection. A reading
        // that failed or got no answer in time is tried again by the next
        // round (a broken connection is found by the transfer's own calls).
        if let Ok(mut c) = tokio::time::timeout(WATCH_LOCK_WAIT, relay.lock()).await
            && let Err(e) = w.read(self.req, &mut c).await
        {
            batonly_core::elog!("batonly: key watch: reading deliveries: {e}");
        }
        // The connection is free again: the disables don't hold up the
        // transfer, and it is pinged meanwhile.
        if let Err(e) = self.req.disable_finished_keys().await {
            batonly_core::elog!("batonly: model keys: {e}");
        }
        w.cut = false;
    }
}

/// The agent a task goes to: `agent`, or the grant's only one.
#[must_use]
pub fn agent_for(req: &Requester, peer: &DeviceId, agent: Option<&str>) -> Option<String> {
    agent.map(str::to_owned).or_else(|| {
        let g = req.grant(peer).ok().flatten()?;
        match g.agents.as_slice() {
            [one] => Some(one.agent_id.as_str().to_owned()),
            _ => None,
        }
    })
}

/// Check the files at `paths` against `agent`'s card (accepted at all, size,
/// media type), then upload them, readable by `peer` only.
pub async fn upload_files(
    req: &mut Requester,
    c: Client,
    peer: &DeviceId,
    agent: Option<&str>,
    paths: &[String],
    watch: Option<&mut KeyWatch>,
) -> (Client, Result<Vec<blobs::SentFile>, String>) {
    let picked = match files::describe(paths) {
        Ok(p) => p,
        Err(e) => return (c, Err(e)),
    };
    let Some(agent) = agent_for(req, peer, agent) else {
        return (
            c,
            Err("there is no usable grant from that device yet; sync and try again".into()),
        );
    };
    let (max, types) = match req.file_limits(peer, &agent) {
        Ok(Some(l)) => l,
        Ok(None) => {
            return (
                c,
                Err(format!(
                    "agent {agent} does not accept files (its Agent Card says so, or none has arrived yet)"
                )),
            );
        }
        Err(e) => return (c, Err(e.to_string())),
    };
    for f in &picked {
        if f.size > max {
            return (
                c,
                Err(format!(
                    "{} is {} bytes; agent {agent} takes files up to {max} bytes",
                    f.name, f.size
                )),
            );
        }
        let media = blobs::media_type_for(&f.name);
        if !blobs::media_type_accepted(media, &types) {
            return (
                c,
                Err(format!(
                    "{} is {media}; agent {agent} takes {}",
                    f.name,
                    types.join(", ")
                )),
            );
        }
    }
    let url = match req.relay_for(peer) {
        Ok(u) => u,
        Err(e) => return (c, Err(e.to_string())),
    };
    let mut rounds = Rounds::new(req, watch);
    blobs::upload_with(c, &url, peer, &picked, max, &mut rounds).await
}

/// Delete blobs uploaded for a send that then failed (best effort).
/// `watch`: key disables during the deletes.
pub async fn discard_uploads(
    req: &mut Requester,
    c: Client,
    peer: &DeviceId,
    sent: &[blobs::SentFile],
    watch: Option<&mut KeyWatch>,
) -> Client {
    if sent.is_empty() {
        return c;
    }
    let Ok(url) = req.relay_for(peer) else {
        return c;
    };
    let ids: Vec<String> = sent.iter().map(|f| f.blob.id.clone()).collect();
    let mut rounds = Rounds::new(req, watch);
    blobs::delete_with(c, &url, &ids, &mut rounds).await
}

/// Before the mint that follows an upload (not watched: a mint must never
/// be cut off, and for a resubmission it first reads the old keys'
/// spend): a [`KeyWatch`] round over `c` if one is due, so a round cut off
/// by the upload's end isn't left until after the mint.
async fn round_before_mint(req: &mut Requester, c: Client, watch: Option<&mut KeyWatch>) -> Client {
    Rounds::new(req, watch).if_due(c).await
}

/// Send a task with its files, in the order every front end uses: upload
/// the files at `paths` (if any), then queue the task (for Mode 2, minting
/// its key first, [`Requester::send_task_minting`]; uploads are recorded
/// before the task is queued). If anything after the upload fails, the
/// uploads are deleted again. `watch`: key disables during the upload.
pub async fn send_with_uploads(
    req: &mut Requester,
    c: Client,
    peer: &DeviceId,
    task: crate::requester::SendTask,
    paths: &[String],
    watch: Option<&mut KeyWatch>,
) -> (Client, Result<TaskView, String>) {
    // Files as they are at their paths: nothing is expected of any of them.
    let expected = vec![None; paths.len()];
    let (c, r) = send_with_uploads_expecting(req, c, peer, task, paths, &expected, watch).await;
    (c, r.map_err(|e| e.to_string()))
}

/// What the file at one path must be, when a send has to carry exactly
/// that file: its size and the base64url SHA-256 of its contents, as a
/// blob reference has them. `None`: whatever is at the path.
pub type Expected = Option<(u64, String)>;

/// `sent` (what was just encrypted and uploaded, in order) against what
/// each file had to be. The size and hash are the sealer's, taken from the
/// very bytes that were uploaded, so a file swapped at any moment before
/// is caught.
///
/// # Errors
///
/// A message naming the first file that isn't the expected one, or saying
/// that the two lists don't pair up (one expectation per uploaded file, in
/// order: a file without its expectation would go unchecked).
pub fn check_expected(sent: &[blobs::SentFile], expected: &[Expected]) -> Result<(), String> {
    if sent.len() != expected.len() {
        return Err(format!(
            "{} file(s) were uploaded but {} were expected; nothing was sent",
            sent.len(),
            expected.len()
        ));
    }
    for (f, want) in sent.iter().zip(expected) {
        if let Some((size, sha256)) = want
            && (f.blob.size != *size || f.blob.sha256 != *sha256)
        {
            return Err(format!(
                "{} is not the file that was attached; attach it again",
                f.filename
            ));
        }
    }
    Ok(())
}

/// [`send_with_uploads`] where some files must be exactly the ones named
/// by `expected` (one entry per path, in order; `None` expects nothing):
/// the files of an earlier task attached again to a new one. They are
/// checked after the upload, against what was uploaded ([`check_expected`]);
/// on a mismatch the uploads are deleted and nothing is sent.
///
/// The requester's refusal comes back as it is, so a coded one (such as
/// `spend_over_ceiling`, a ceiling lowered while the files uploaded) stays
/// coded; failures of the upload itself are
/// [`crate::requester::RequesterError::Invalid`].
pub async fn send_with_uploads_expecting(
    req: &mut Requester,
    c: Client,
    peer: &DeviceId,
    mut task: crate::requester::SendTask,
    paths: &[String],
    expected: &[Expected],
    mut watch: Option<&mut KeyWatch>,
) -> (Client, Result<TaskView, crate::requester::RequesterError>) {
    use crate::requester::RequesterError;
    let mut c = c;
    if !paths.is_empty() {
        // Refused before any file is read or encrypted (Mode 3 takes none).
        if let Err(e) = req.precheck_mode3_files(peer, &task, paths.len()) {
            return (c, Err(e));
        }
        let (back, up) = Box::pin(upload_files(
            req,
            c,
            peer,
            task.agent_id.as_deref(),
            paths,
            watch.as_deref_mut(),
        ))
        .await;
        c = back;
        match up {
            Ok(f) => task.files = f,
            Err(e) => return (c, Err(RequesterError::Invalid(e))),
        }
        if let Err(e) = check_expected(&task.files, expected) {
            let c = discard_uploads(req, c, peer, &task.files, watch).await;
            return (c, Err(RequesterError::Invalid(e)));
        }
        c = round_before_mint(req, c, watch.as_deref_mut()).await;
    }
    // The mint (and the key housekeeping before it) can take longer than
    // the relay lets a silent connection be: kept alive meanwhile. A
    // connection lost meanwhile is found by the caller's next use of it.
    let (minted, _) = keep_alive(
        &mut c,
        KEEP_ALIVE_EVERY,
        Box::pin(req.send_task_minting(peer, &task)),
    )
    .await;
    match minted {
        Ok(v) => {
            if paths.is_empty() {
                return (c, Ok(v));
            }
            // For a resubmission: where the files came from.
            match req.remember_paths(&v.local_id, paths) {
                Ok(Some(t)) => (c, Ok(t)),
                _ => (c, Ok(v)),
            }
        }
        Err(e) => {
            let c = discard_uploads(req, c, peer, &task.files, watch).await;
            (c, Err(e))
        }
    }
}

/// Resubmit the task `local_id` ([`Requester::resubmit_task_minting`]):
/// upload its files again from where they were sent, then queue the new
/// attempt. If anything after the upload fails, the uploads are deleted
/// again. `watch`: key disables during the upload.
pub async fn resubmit_with_uploads(
    req: &mut Requester,
    c: Client,
    local_id: &str,
    mut watch: Option<&mut KeyWatch>,
) -> (Client, Result<crate::requester::Resubmitted, String>) {
    let old = match req.resubmit_check(local_id) {
        Ok(t) => t,
        Err(e) => return (c, Err(e.to_string())),
    };
    let Some(peer) = peer_of(&old) else {
        return (c, Err("the task's peer is unknown".into()));
    };
    // Before any upload: nothing to mint the new attempt's key with.
    if crate::requester::a_pays_mode(old.mode) && !req.can_mint() {
        return (
            c,
            Err(format!(
                "mode {} needs a model key provider (an OpenRouter management key) for the new attempt's key",
                old.mode
            )),
        );
    }
    let paths: Vec<String> = old.attachments.iter().map(|a| a.path.clone()).collect();
    if paths.iter().any(String::is_empty) {
        return (
            c,
            Err(
                "this device didn't keep where the task's files came from; send it as a new task"
                    .into(),
            ),
        );
    }
    let mut c = c;
    let mut files = Vec::new();
    if !paths.is_empty() {
        let agent = old.agent_key.split_once('/').map(|(_, a)| a.to_owned());
        let (back, up) = Box::pin(upload_files(
            req,
            c,
            &peer,
            agent.as_deref(),
            &paths,
            watch.as_deref_mut(),
        ))
        .await;
        c = back;
        match up {
            Ok(f) => files = f,
            Err(e) => return (c, Err(e)),
        }
        c = round_before_mint(req, c, watch.as_deref_mut()).await;
    }
    // As in `send_with_uploads`: the connection kept alive meanwhile.
    let (minted, _) = keep_alive(
        &mut c,
        KEEP_ALIVE_EVERY,
        Box::pin(req.resubmit_task_minting(local_id, files.clone())),
    )
    .await;
    match minted {
        Ok(r) => (c, Ok(r)),
        Err(e) => {
            let c = discard_uploads(req, c, &peer, &files, watch).await;
            (c, Err(e.to_string()))
        }
    }
}

/// What [`settle`] did.
#[derive(Debug, Default)]
pub struct Settled {
    /// Where the result files were staged (to pass to [`save_results`]).
    pub staging: Option<PathBuf>,
    /// Problems to tell the user (a file that couldn't be downloaded).
    pub warnings: Vec<String>,
    /// A download failed for a reason that may pass (network, disk), as
    /// opposed to a file B no longer has: try again later rather than save
    /// the folder without it.
    pub retry: bool,
    /// Other tasks that deliveries changed while waiting for B.
    pub changed: Vec<String>,
}

/// The task's peer, from its agent key (`<device id>/<agent id>`).
#[must_use]
pub fn peer_of(t: &TaskView) -> Option<DeviceId> {
    t.agent_key.split('/').next()?.parse().ok()
}

/// After `t` has ended: delete the files A uploaded for it; if it
/// completed, has no results folder yet and there is a `results_dir`
/// (checked first, [`results::results_base`]), download B's result
/// files into a staging folder under it, and point
/// their artifacts at the staged files. A blob that expired at the relay is
/// asked for again once (`GetTask`). Does nothing for a task that hasn't
/// ended. `watch`: key disables during the deletes and downloads.
pub async fn settle(
    req: &mut Requester,
    mut c: Client,
    t: &mut TaskView,
    results_dir: Option<&Path>,
    mut watch: Option<&mut KeyWatch>,
) -> (Client, Settled) {
    let mut out = Settled::default();
    if !t.state.is_some_and(TaskState::is_terminal) {
        return (c, out);
    }
    let Some(peer) = peer_of(t) else {
        return (c, out);
    };
    let url = match req.relay_for(&peer) {
        Ok(url) => url,
        Err(e) => return (c, unreachable_files(req, &peer, t, results_dir, &e, out)),
    };
    let uploaded = req.uploaded_blobs(&t.local_id).unwrap_or_default();
    if !uploaded.is_empty() {
        let mut rounds = Rounds::new(req, watch.as_deref_mut());
        c = blobs::delete_with(c, &url, &uploaded, &mut rounds).await;
        let _ = req.forget_uploads(&t.local_id);
    }
    let Some(staging) = results_dir
        .filter(|_| t.state == Some(TaskState::Completed) && t.results_dir.is_none())
        .and_then(|dir| fresh_staging(dir, t, &mut out))
    else {
        return (c, out);
    };
    let mut done: Vec<String> = Vec::new();
    for attempt in 0..2 {
        // Within A's limits per task again (references stored before
        // they were checked on arrival, too).
        let (files, refused) = blobs::admit(&[], req.result_files(&t.local_id).unwrap_or_default());
        if attempt == 0 {
            out.warnings.extend(refusal_warnings(t, &files, &refused));
        }
        let files: Vec<_> = files
            .into_iter()
            .filter(|f| !done.contains(&f.key))
            .collect();
        if files.is_empty() {
            break;
        }
        // Staged under a per-attempt index, so two files of the same name
        // never collide; the results folder picks the final names. Staged
        // under the saved name's rule already (#605), so a copy left here
        // by a crash before the save never has an extension off the list.
        let index = std::cell::Cell::new(0usize);
        let mut rounds = Rounds::new(req, watch.as_deref_mut());
        let (back, got) = blobs::download_with(
            c,
            &url,
            &files,
            &staging.join(attempt.to_string()),
            |f| {
                index.set(index.get() + 1);
                staged_name(index.get(), &f.name)
            },
            &mut rounds,
        )
        .await;
        c = back;
        // The files the relay no longer has, on the first try.
        let mut expired: Vec<&str> = Vec::new();
        for (f, r) in files.iter().zip(got) {
            match r {
                Ok(p) => {
                    took_download(req, t, &f.name, &p, &mut out);
                    done.push(f.key.clone());
                }
                Err(blobs::DownloadError::Expired) if attempt == 0 => expired.push(&f.name),
                Err(blobs::DownloadError::Expired) => out.warnings.push(format!(
                    "{} expired at the relay and B did not send it again",
                    f.name
                )),
                Err(blobs::DownloadError::DiskLow) => {
                    out.retry = true;
                    out.warnings.push(format!(
                        "not enough free disk space for {} (A keeps {} MiB free)",
                        f.name,
                        blobs::MIN_FREE_DISK_BYTES / (1024 * 1024)
                    ));
                }
                Err(blobs::DownloadError::Failed(e)) => {
                    out.retry = true;
                    out.warnings
                        .push(format!("couldn't download {}: {e}", f.name));
                }
            }
        }
        if expired.is_empty() {
            break;
        }
        if let Err(e) = req.refresh_task(&t.local_id) {
            not_asked_again(req, &peer, t, &expired, &e, &mut out);
            break;
        }
        // B answers GetTask with fresh references.
        await_fresh_refs(req, &mut c, &t.local_id, &mut out.changed).await;
    }
    out.staging = Some(staging);
    (c, out)
}

/// [`settle`] downloaded `name` to `p`: the first file artifact of that
/// name not downloaded yet points at it. One recorded as no longer
/// available is unmarked, on `t` and on the stored task (#958).
fn took_download(req: &Requester, t: &mut TaskView, name: &str, p: &Path, out: &mut Settled) {
    let Some(a) = t
        .artifacts
        .iter_mut()
        .find(|a| a.name == name && a.text.is_none() && a.local_path.is_none())
    else {
        return;
    };
    a.local_path = Some(p.display().to_string());
    if !a.unavailable {
        return;
    }
    a.unavailable = false;
    if let Err(e) = req.mark_results_available(&t.local_id, &[name]) {
        out.warnings.push(format!(
            "couldn't record that {name} was downloaded after all: {e}"
        ));
    }
}

/// [`settle`]'s files that expired at the relay (`expired`, by name) when
/// B can't be asked for fresh references (`why`). When the device was
/// forgotten meanwhile (a key change or an unpairing) they end here, said
/// once, not as a stuck download; otherwise B may still send them, so the
/// folder waits for a later try.
fn not_asked_again(
    req: &Requester,
    peer: &DeviceId,
    t: &mut TaskView,
    expired: &[&str],
    why: &RequesterError,
    out: &mut Settled,
) {
    if req.peer_forgotten(peer) {
        record_unavailable(req, t, expired, out);
        out.warnings
            .extend(expired.iter().map(|name| no_longer_available(name)));
    } else {
        out.retry = true;
        out.warnings.extend(expired.iter().map(|name| {
            format!(
                "{name} expired at the relay, and B couldn't be asked to send it again now ({why})"
            )
        }));
    }
}

/// What a completed task's result file that can't be fetched any more
/// says: its device was forgotten (B changed its device key, which wipes
/// what its old key uploaded on the relay, #279; or the pair was removed).
#[must_use]
pub fn no_longer_available(name: &str) -> String {
    format!(
        "{name} is no longer available: B's computer changed its device key or the pair was removed before it was downloaded"
    )
}

/// Mark `names` as no longer available on `t` and on the stored task, so
/// the task says so after a restart too (#958). A store that fails leaves
/// it only on `t` (the warning still says it now) and says so.
fn record_unavailable(req: &Requester, t: &mut TaskView, names: &[&str], out: &mut Settled) {
    crate::requester::mark_unavailable(&mut t.artifacts, names);
    if let Err(e) = req.mark_results_unavailable(&t.local_id, names) {
        out.warnings
            .push(format!("couldn't record which result files are gone: {e}"));
    }
}

/// [`settle`] for a task whose device A can't reach (`relay_for` refused
/// with `why`): nothing to delete or download. A completed task with
/// result files still to fetch: when the device is gone for good
/// ([`Requester::peer_forgotten`]), each file is named as no longer
/// available and the results folder is saved without them. Otherwise (its
/// pin can't be read now, or reads but isn't loaded yet) the folder waits
/// for a later try (`retry`), never saved without files that may still
/// come, and the warning is `why`, which says what is wrong and how to
/// end it (`not_loaded`: make the file readable, or delete it and pair
/// again; or just try again).
fn unreachable_files(
    req: &Requester,
    peer: &DeviceId,
    t: &mut TaskView,
    results_dir: Option<&Path>,
    why: &RequesterError,
    mut out: Settled,
) -> Settled {
    if results_dir.is_none() || t.state != Some(TaskState::Completed) || t.results_dir.is_some() {
        return out;
    }
    let files = req.result_files(&t.local_id).unwrap_or_default();
    if files.is_empty() {
        return out;
    }
    if req.peer_forgotten(peer) {
        // Only what A would have downloaded is lost to the device going:
        // files A refuses itself (over its limits, or a duplicate) say so
        // as they do on any download (#958 review).
        let (files, refused) = blobs::admit(&[], files);
        out.warnings.extend(refusal_warnings(t, &files, &refused));
        let names: Vec<&str> = files.iter().map(|f| f.name.as_str()).collect();
        record_unavailable(req, t, &names, &mut out);
        out.warnings
            .extend(files.iter().map(|f| no_longer_available(&f.name)));
    } else {
        out.retry = true;
        out.warnings
            .push(format!("couldn't download the result files now: {why}"));
    }
    out
}

/// `t`'s staging folder under `results_dir`, emptied, once the results
/// folder is checked ([`results::results_base`]): downloads land in it.
/// It is made again new, owner-only; one left there that is not this
/// user's alone (another user may make it in a results folder with the
/// sticky bit, between two tries) is refused, never used
/// ([`crate::localfs::own_private_dir`]). `None`, to try again later, if
/// it can't be used.
fn fresh_staging(results_dir: &Path, t: &TaskView, out: &mut Settled) -> Option<PathBuf> {
    if let Err(e) = results::results_base(results_dir) {
        out.retry = true;
        out.warnings
            .push(format!("couldn't use the results folder: {e}"));
        return None;
    }
    let staging = staging_dir(results_dir, &t.local_id);
    let _ = std::fs::remove_dir_all(&staging);
    if let Err(e) = crate::localfs::own_private_dir(&staging) {
        out.retry = true;
        out.warnings
            .push(format!("couldn't use the download folder: {e}"));
        return None;
    }
    Some(staging)
}

/// What to tell A about result files of `t` it doesn't download: those
/// `refused` now, and file artifacts with no reference among `taken` (B's
/// references A refused when they arrived, [`blobs::admit`]).
fn refusal_warnings(
    t: &TaskView,
    taken: &[blobs::ResultFile],
    refused: &[(blobs::ResultFile, blobs::Refusal)],
) -> Vec<String> {
    let mut out: Vec<String> = refused
        .iter()
        .map(|(f, why)| match why {
            blobs::Refusal::Duplicate => {
                format!(
                    "{} is the same file as another result file: downloaded once",
                    f.name
                )
            }
            _ => format!("{} was not downloaded ({})", f.name, why.code()),
        })
        .collect();
    let unreferenced = t
        .artifacts
        .iter()
        .filter(|a| a.text.is_none() && a.local_path.is_none())
        .filter(|a| {
            !taken
                .iter()
                .chain(refused.iter().map(|(f, _)| f))
                .any(|f| f.name == a.name)
        })
        .count();
    if unreferenced > 0 {
        out.push(format!(
            "{unreferenced} result file(s) were not downloaded: over this device's limits for one task ({} files, {} MiB), or the same file as another",
            blobs::MAX_RESULT_FILES,
            blobs::MAX_RESULT_BYTES / (1024 * 1024)
        ));
    }
    // Many refusals read as one line each: keep the message short.
    if out.len() > 5 {
        let more = out.len() - 4;
        out.truncate(4);
        out.push(format!("and {more} more file(s) were not downloaded"));
    }
    out
}

/// Wait up to [`REFRESH_WAIT`] for B's fresh references to task
/// `local_id`'s result files (after `GetTask`), taking deliveries over `c`;
/// the tasks they change go in `changed`.
async fn await_fresh_refs(
    req: &mut Requester,
    c: &mut Client,
    local_id: &str,
    changed: &mut Vec<String>,
) {
    let before = req.result_files(local_id).unwrap_or_default();
    let deadline = tokio::time::Instant::now() + REFRESH_WAIT;
    while tokio::time::Instant::now() < deadline
        && req.result_files(local_id).unwrap_or_default() == before
    {
        // A task that ends meanwhile has its keys disabled now, not once
        // this (possibly long) settling is over, even where the caller does
        // key housekeeping itself. Only the disables: the caller may drop
        // this settling midway (a time limit), and a mint must not be cut
        // off; the rest waits for the caller.
        if req
            .sync_with(
                c,
                Duration::from_secs(1),
                SyncKeys::Disables,
                |_| false,
                |v| changed.push(v.local_id.clone()),
            )
            .await
            .is_err()
        {
            break;
        }
    }
}

/// Save a completed task's results folder under `results_dir`, taking the
/// files [`settle`] staged (then removing the staging folder). The file
/// artifacts then point at their copies in the folder, and `t.results_dir`
/// at the folder.
///
/// # Errors
///
/// The folder can't be written; `t` keeps no results folder then.
pub fn save_results(
    t: &mut TaskView,
    results_dir: &Path,
    staging: Option<&Path>,
    now_ms: u64,
) -> std::io::Result<PathBuf> {
    let saved = results::save_staged(t, results_dir, staging, now_ms);
    if let Some(s) = staging {
        let _ = std::fs::remove_dir_all(s);
    }
    let p = match saved {
        Ok(p) => p,
        Err(e) => {
            if let Some(s) = staging {
                forget_staged(t, s);
            }
            return Err(e);
        }
    };
    // The files now live in the task's folder.
    let names = results::file_names(t);
    for (a, n) in t.artifacts.iter_mut().zip(names) {
        if a.local_path.is_some() {
            let renamed = n.as_ref().is_some_and(|(_, renamed)| *renamed);
            a.local_path = n
                .map(|(n, _)| p.join(n))
                .filter(|f| f.exists())
                .map(|f| f.display().to_string());
            a.renamed = renamed && a.local_path.is_some();
        }
    }
    t.results_dir = Some(p.display().to_string());
    Ok(p)
}

/// The name a download is staged under: its index in the attempt, then
/// the name the results folder would give it (`results::result_name`), so
/// a staged copy never has an extension off the list (#605).
fn staged_name(index: usize, name: &str) -> String {
    format!("{index}-{}", results::result_name(name, "file").0)
}

/// The staged copies in `staging` are gone (removed unsaved): `t`'s
/// artifacts no longer point at them, so those files are downloaded again
/// on the next try.
pub fn forget_staged(t: &mut TaskView, staging: &Path) {
    for a in &mut t.artifacts {
        if a.local_path
            .as_deref()
            .is_some_and(|l| Path::new(l).starts_with(staging))
        {
            a.local_path = None;
        }
    }
}

/// Where [`settle`] stages a task's downloads under `results_dir`.
#[must_use]
pub fn staging_dir(results_dir: &Path, local_id: &str) -> PathBuf {
    let short = local_id
        .get(local_id.len().saturating_sub(12)..)
        .unwrap_or(local_id);
    results_dir.join(format!(".incoming-{short}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sent(name: &str, size: u64, sha256: &str) -> blobs::SentFile {
        blobs::SentFile {
            blob: batonly_core::blob::BlobRef {
                id: "b".into(),
                size,
                sha256: sha256.into(),
                key: String::new(),
                alg: batonly_core::blob::ALG.into(),
                chunk: batonly_core::blob::CHUNK as u64,
                expires_at: batonly_core::types::Timestamp::from_unix_millis(0),
            },
            filename: name.into(),
            media_type: "text/plain".into(),
        }
    }

    fn result(key: &str, name: &str, blob: &str, size: u64) -> blobs::ResultFile {
        let mut b = sent(name, size, "h").blob;
        b.id = blob.into();
        blobs::ResultFile {
            key: key.into(),
            name: name.into(),
            media_type: "application/octet-stream".into(),
            blob: b,
        }
    }

    /// A completed task of `b` with one result file still to fetch, as A
    /// stores it when B's `COMPLETED` arrives. The blob ID is one the
    /// relay never had (as after B's wipe of its old ID).
    fn completed_with_a_file(req: &Requester) -> TaskView {
        let mut t = req.store().task("l").unwrap().unwrap();
        t.state = Some(TaskState::Completed);
        t.touch();
        req.store().put_task(&t).unwrap();
        let mut f = result(
            "a1/0",
            "report.pdf",
            "019a7a3e-4000-7000-8000-0000000000ff",
            10,
        );
        // Well formed: 32 bytes each, base64url.
        f.blob.key = "A".repeat(43);
        f.blob.sha256 = "A".repeat(43);
        req.store()
            .set_meta(
                &format!("requester/result_blob/{}/{}", t.local_id, f.key),
                &serde_json::to_string(&f).unwrap(),
            )
            .unwrap();
        assert_eq!(req.result_files(&t.local_id).unwrap().len(), 1);
        t
    }

    /// [`unreachable_files`] with the refusal `relay_for` gives now.
    fn unreachable(a: &Requester, peer: &DeviceId, t: &TaskView, base: &Path) -> Settled {
        let why = a.relay_for(peer).expect_err("not reachable");
        unreachable_files(
            a,
            peer,
            &mut t.clone(),
            Some(base),
            &why,
            Settled::default(),
        )
    }

    /// #279 PR 5, S-9: B completed a task, then changed its device key
    /// before A downloaded the result (B's wipe of its old ID deletes the
    /// blob). Once A applied the change, the old key is forgotten: the
    /// file is named as no longer available and nothing waits to be tried
    /// again, so the results folder is saved without it (a clear ending,
    /// not a stuck download). The same for a device unpaired meanwhile.
    #[test]
    fn a_result_from_a_device_that_changed_its_key_ends_clearly() {
        use crate::requester::peer_tests::{B, a_paired_with, rotate_to};
        let base = tempfile::tempdir().unwrap();
        for unpair in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut b = B::new();
            let mut a = a_paired_with(dir.path(), &b);
            let t = completed_with_a_file(&a);
            if unpair {
                a.unpair(&b.id()).unwrap();
            } else {
                rotate_to(&mut a, &mut b, &B::new());
            }
            assert!(a.peer_forgotten(&b.id()));
            let t = a.store().task(&t.local_id).unwrap().unwrap();
            assert_eq!(t.state, Some(TaskState::Completed), "a result stays");
            let out = unreachable(&a, &b.id(), &t, base.path());
            assert!(!out.retry, "{out:?}");
            assert_eq!(
                out.warnings,
                [
                    "report.pdf is no longer available: B's computer changed its device key or the pair was removed before it was downloaded"
                ]
            );
            // Without a results folder, or once it is saved, nothing is said.
            let why = a.relay_for(&b.id()).unwrap_err();
            let none =
                unreachable_files(&a, &b.id(), &mut t.clone(), None, &why, Settled::default());
            let mut saved = t.clone();
            saved.results_dir = Some("/x".into());
            let none = unreachable_files(&a, &b.id(), &mut saved, Some(base.path()), &why, none);
            assert!(none.warnings.is_empty() && !none.retry, "{none:?}");
        }
    }

    /// A device whose pin can't be read now is not gone: its result files
    /// may still come, so the folder waits for a later try (`retry`), and
    /// the warning says how to end the wait (make the file readable, or
    /// delete it and pair again). One whose pin reads but isn't loaded yet
    /// waits too, and is never said to be unreadable.
    #[test]
    fn a_result_from_a_device_whose_pin_cant_be_read_waits_and_says_the_way_out() {
        use crate::requester::peer_tests::{B, a_paired_with, pin};
        let base = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let b = B::new();
        let a = a_paired_with(dir.path(), &b);
        let t = completed_with_a_file(&a);
        drop(a);
        let pin_file = dir.path().join("peers").join(format!("{}.json", b.id()));
        std::fs::write(&pin_file, b"not a pin").unwrap();
        let a = Requester::open(dir.path()).unwrap();
        assert!(!a.peer_forgotten(&b.id()));
        let out = unreachable(&a, &b.id(), &t, base.path());
        assert!(out.retry, "{out:?}");
        assert_eq!(out.warnings.len(), 1);
        let w = &out.warnings[0];
        assert!(w.contains("can't be read"), "{w}");
        assert!(w.contains("Make that file readable again"), "{w}");
        assert!(w.contains("delete the file"), "{w}");

        // A pin that reads, written after this process loaded its pins.
        let late = B::new();
        pin(dir.path(), &late);
        assert!(!a.knows(&late.id()));
        assert!(!a.peer_forgotten(&late.id()));
        let mut t2 = t.clone();
        t2.agent_key = format!("{}/research", late.id());
        let out = unreachable(&a, &late.id(), &t2, base.path());
        assert!(out.retry, "{out:?}");
        let w = &out.warnings[0];
        assert!(!w.contains("can't be read"), "{w}");
        assert!(w.contains("isn't loaded yet; try again"), "{w}");
    }

    /// A device being forgotten (its `RETIRE` row recorded, not yet carried
    /// out) is forgotten already, even while this process still has it
    /// loaded, as `pin_hold` counts it.
    #[test]
    fn a_device_being_forgotten_counts_as_forgotten() {
        use crate::requester::peer_tests::{B, a_paired_with};
        let dir = tempfile::tempdir().unwrap();
        let b = B::new();
        let a = a_paired_with(dir.path(), &b);
        assert!(!a.peer_forgotten(&b.id()));
        retire_row(&a, &b.id());
        assert!(a.knows(&b.id()), "still loaded");
        assert!(a.peer_forgotten(&b.id()));
    }

    /// Record that `peer` is being forgotten, as a key change does, without
    /// carrying it out.
    fn retire_row(a: &Requester, peer: &DeviceId) {
        a.store()
            .set_meta(
                &format!("requester/retire/{peer}"),
                r#"{"reason":"peer_key_rotated"}"#,
            )
            .unwrap();
    }

    /// A reading of a round that got no answer in time doesn't end the
    /// readings: the next round reads again. (Once it did, for the rest of
    /// the transfer: a task that ended after one slow answer stayed unknown,
    /// its key live, while a download hung.) The first reading is given no
    /// time at all, the second the usual limit.
    #[tokio::test]
    async fn a_round_reads_again_after_one_that_got_no_answer_in_time() {
        use crate::blobs::Alongside as _;
        use crate::requester::peer_tests::{B, a_paired_with};
        let relay = relay_with_blobs().await;
        let dir = tempfile::tempdir().unwrap();
        let mut a = a_paired_with(dir.path(), &B::new());
        let c = a.connect(&relay.ws_url()).await.unwrap();
        let c = tokio::sync::Mutex::new(c);
        let mut w = KeyWatch::new(Duration::from_secs(10));
        w.sync_limit = Duration::ZERO;
        // One transfer's rounds: the same `Rounds`.
        let mut rounds = Rounds::new(&mut a, Some(&mut w));
        rounds.round(&c).await;
        assert_eq!(rounds.watch.as_deref().unwrap().reads, 1);
        rounds.watch.as_deref_mut().unwrap().sync_limit = WATCH_SYNC_LIMIT;
        rounds.round(&c).await;
        let w = rounds.watch.as_deref().unwrap();
        assert_eq!(w.reads, 2, "the second round didn't read");
        assert!(!w.cut());
        c.into_inner().close().await;
    }

    /// An in-process relay with a blob store.
    async fn relay_with_blobs() -> batonly_relay::Running {
        let mut c = batonly_relay::config::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            relay_id: "127.0.0.1".to_owned(),
            ..batonly_relay::config::Config::default()
        };
        c.blobs.backend = batonly_relay::config::BlobBackend::Memory;
        batonly_relay::start(
            c,
            std::sync::Arc::new(batonly_relay::mailbox::MemoryMailbox::new()),
            std::sync::Arc::new(batonly_relay_client::clock::SystemClock),
        )
        .await
        .unwrap()
    }

    /// [`settle`] of a completed task whose result blob the relay no
    /// longer has, and whose device can't be asked for it again (no task
    /// ID to ask about). `forgotten`: its device is being forgotten.
    async fn settle_expired(forgotten: bool) -> Settled {
        use crate::requester::peer_tests::{B, a_paired_with};
        let relay = relay_with_blobs().await;
        let dir = tempfile::tempdir().unwrap();
        let b = B::new();
        let mut a = a_paired_with(dir.path(), &b);
        let mut t = completed_with_a_file(&a);
        t.task_id = None;
        t.touch();
        assert!(a.store().put_task(&t).unwrap());
        if forgotten {
            retire_row(&a, &b.id());
        }
        assert!(a.refresh_task(&t.local_id).is_err());
        let root = tempfile::tempdir().unwrap();
        let base = root.path().join("Tasks");
        crate::localfs::create_private_dir_all(&base).unwrap();
        let c = a.connect(&relay.ws_url()).await.unwrap();
        let (_c, out) = settle(&mut a, c, &mut t, Some(&base), None).await;
        out
    }

    /// #279 PR 5: through [`settle`], a result blob gone at the relay whose
    /// device was forgotten (B's key change wiped it) is named as no
    /// longer available and not tried again.
    #[tokio::test]
    async fn settle_names_a_wiped_result_of_a_forgotten_device_as_gone() {
        let out = Box::pin(settle_expired(true)).await;
        assert!(!out.retry, "{out:?}");
        assert_eq!(out.warnings.len(), 1, "{out:?}");
        assert!(
            out.warnings[0].starts_with("report.pdf is no longer available"),
            "{out:?}"
        );
    }

    /// #958 item 2: a result file found gone with its device is recorded
    /// on the stored task (`Artifact::unavailable`), so the task still
    /// says so after a restart, when nothing is settled again: through
    /// the download path (the device still loaded, being forgotten) and
    /// through the unreachable one (forgotten already).
    #[tokio::test]
    async fn a_result_gone_with_its_device_is_recorded_on_the_task_across_a_reopen() {
        use crate::requester::peer_tests::{B, a_paired_with};
        let relay = relay_with_blobs().await;
        for loaded in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let b = B::new();
            let mut a = a_paired_with(dir.path(), &b);
            let mut t = completed_with_a_file(&a);
            t.task_id = None;
            t.artifacts = vec![crate::model::Artifact {
                name: "report.pdf".into(),
                media_type: "application/octet-stream".into(),
                text: None,
                local_path: None,
                size: 10,
                renamed: false,
                unavailable: false,
            }];
            t.touch();
            assert!(a.store().put_task(&t).unwrap());
            retire_row(&a, &b.id());
            if !loaded {
                a.finish_retirements().unwrap();
                assert!(!a.knows(&b.id()));
            }
            let root = tempfile::tempdir().unwrap();
            let base = root.path().join("Tasks");
            crate::localfs::create_private_dir_all(&base).unwrap();
            let c = a.connect(&relay.ws_url()).await.unwrap();
            let (c, out) = settle(&mut a, c, &mut t, Some(&base), None).await;
            c.close().await;
            assert!(!out.retry, "{loaded}: {out:?}");
            assert_eq!(
                out.warnings,
                [no_longer_available("report.pdf")],
                "{loaded}"
            );
            assert!(t.artifacts[0].unavailable, "{loaded}: on the view in hand");
            drop(a);

            // Reopened, as after a restart: the stored task says it.
            let a = Requester::open(dir.path()).unwrap();
            let stored = a.store().task(&t.local_id).unwrap().unwrap();
            assert!(stored.artifacts[0].unavailable, "{loaded}: {stored:?}");
            assert_eq!(stored.artifacts[0].local_path, None);
            // Marked once: settling again changes nothing more.
            let version = stored.version;
            a.mark_results_unavailable(&t.local_id, &["report.pdf"])
                .unwrap();
            assert_eq!(
                a.store().task(&t.local_id).unwrap().unwrap().version,
                version
            );
        }
    }

    /// #958 review: a file A refuses itself (here: too large) is not said
    /// to be lost to its device going, and is not marked so; the file A
    /// would have downloaded is. A file marked gone that is downloaded
    /// after all is unmarked on the stored task.
    #[test]
    fn only_files_a_would_download_are_marked_gone_and_a_download_unmarks() {
        use crate::requester::peer_tests::{B, a_paired_with};
        let dir = tempfile::tempdir().unwrap();
        let b = B::new();
        let mut a = a_paired_with(dir.path(), &b);
        let mut t = completed_with_a_file(&a);
        let mut big = result(
            "a1/1",
            "big.bin",
            "019a7a3e-4000-7000-8000-0000000000fe",
            blobs::MAX_DOWNLOAD_BYTES + 1,
        );
        big.blob.key = "A".repeat(43);
        big.blob.sha256 = "B".repeat(43);
        a.store()
            .set_meta(
                &format!("requester/result_blob/{}/{}", t.local_id, big.key),
                &serde_json::to_string(&big).unwrap(),
            )
            .unwrap();
        let file = |name: &str| crate::model::Artifact {
            name: name.into(),
            media_type: "application/octet-stream".into(),
            text: None,
            local_path: None,
            size: 10,
            renamed: false,
            unavailable: false,
        };
        t.artifacts = vec![file("report.pdf"), file("big.bin")];
        t.touch();
        assert!(a.store().put_task(&t).unwrap());
        a.unpair(&b.id()).unwrap();
        assert!(a.peer_forgotten(&b.id()));
        let base = tempfile::tempdir().unwrap();
        let out = unreachable(&a, &b.id(), &t, base.path());
        assert!(!out.retry, "{out:?}");
        assert_eq!(
            out.warnings,
            [
                "big.bin was not downloaded (too_large)".to_owned(),
                no_longer_available("report.pdf"),
            ]
        );
        let stored = a.store().task(&t.local_id).unwrap().unwrap();
        let gone: Vec<(&str, bool)> = stored
            .artifacts
            .iter()
            .map(|a| (a.name.as_str(), a.unavailable))
            .collect();
        assert_eq!(gone, [("report.pdf", true), ("big.bin", false)]);

        // Downloaded after all: unmarked.
        a.mark_results_available(&t.local_id, &["report.pdf"])
            .unwrap();
        let stored = a.store().task(&t.local_id).unwrap().unwrap();
        assert!(stored.artifacts.iter().all(|a| !a.unavailable));
    }

    /// Through [`settle`]: a result blob gone at the relay whose device is
    /// still paired, when B can't be asked for it again now, is not said
    /// to be gone for a key change or an unpairing: it says it expired,
    /// and the folder waits for a later try.
    #[tokio::test]
    async fn settle_keeps_an_expired_result_of_a_paired_device_for_a_later_try() {
        let out = Box::pin(settle_expired(false)).await;
        assert!(out.retry, "{out:?}");
        assert_eq!(out.warnings.len(), 1, "{out:?}");
        let w = &out.warnings[0];
        assert!(
            w.starts_with("report.pdf expired at the relay, and B couldn't be asked"),
            "{w}"
        );
        assert!(!w.contains("changed its device key"), "{w}");
    }

    /// The staging folder is made new, owner-only; one left there that
    /// can't be removed and is not this user's alone is refused, so
    /// nothing is downloaded into a folder someone else could change.
    #[cfg(unix)]
    #[test]
    fn a_staging_folder_left_there_is_used_only_when_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let root = tempfile::tempdir().unwrap();
        let base = root.path().join("Tasks");
        std::fs::create_dir(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let t = crate::requester::tests::view();
        let mut out = Settled::default();
        let staging = fresh_staging(&base, &t, &mut out).unwrap();
        assert_eq!(staging, staging_dir(&base, &t.local_id));
        assert_eq!(mode(&staging), 0o700);
        assert!(out.warnings.is_empty() && !out.retry, "{out:?}");
        // Left open with something in it, in a folder it can't be removed
        // from (as another user's in a folder with the sticky bit).
        std::fs::write(staging.join("planted"), b"x").unwrap();
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o777)).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o500)).unwrap();
        let mut out = Settled::default();
        let refused = fresh_staging(&base, &t, &mut out);
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        if rustix::process::geteuid().is_root() {
            // Root removes it anyway: made new.
            assert_eq!(refused, Some(staging.clone()));
            return;
        }
        assert_eq!(refused, None);
        assert!(out.retry, "tried again later");
        assert!(
            out.warnings
                .iter()
                .any(|w| w.starts_with("couldn't use the download folder")
                    && w.contains("not owner-only")),
            "{out:?}"
        );
        assert_eq!(mode(&staging), 0o777, "left as it is");
    }

    #[test]
    fn a_download_is_staged_under_the_saved_name_rule() {
        assert_eq!(staged_name(1, "x.ipa"), "1-x.ipa.txt");
        assert_eq!(staged_name(2, "dir/r.pdf"), "2-r.pdf");
    }

    #[test]
    fn a_saved_file_says_whether_txt_was_added() {
        let base = tempfile::tempdir().unwrap();
        let src = tempfile::tempdir().unwrap();
        let mut t = crate::requester::tests::view();
        let file = |name: &str| {
            let p = src.path().join(name.replace('/', "_"));
            std::fs::write(&p, b"x").unwrap();
            crate::model::Artifact {
                name: name.into(),
                media_type: "application/octet-stream".into(),
                text: None,
                local_path: Some(p.display().to_string()),
                size: 1,
                renamed: false,
                unavailable: false,
            }
        };
        t.artifacts = vec![
            file("report.ipa"),
            file("report.pdf"),
            file("dir/report.pdf"),
            file("notes.md "),
        ];
        let dir = save_results(&mut t, base.path(), None, 1_794_492_131_000).unwrap();
        let got: Vec<_> = t
            .artifacts
            .iter()
            .map(|a| {
                let saved = Path::new(a.local_path.as_deref().unwrap());
                assert!(saved.starts_with(&dir), "{saved:?}");
                (
                    saved.file_name().unwrap().to_string_lossy().into_owned(),
                    a.renamed,
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                ("report.ipa.txt".to_owned(), true),
                ("report.pdf".to_owned(), false),
                // Unique and without the path: not renamed for safety.
                ("report-2.pdf".to_owned(), false),
                ("notes.md.txt".to_owned(), true),
            ]
        );
        // B's name stays as B sent it.
        assert_eq!(t.artifacts[0].name, "report.ipa");
        // Only when set, in what the app and the store see.
        let json = serde_json::to_value(&t.artifacts).unwrap();
        assert_eq!(json[0]["renamed"], true);
        assert!(json[1].get("renamed").is_none());
        let back: crate::model::Artifact = serde_json::from_value(json[1].clone()).unwrap();
        assert!(!back.renamed);
    }

    #[test]
    fn files_not_downloaded_for_a_limit_are_named_in_few_lines() {
        let mut t = crate::requester::tests::view();
        let file = |name: &str| crate::model::Artifact {
            name: name.into(),
            media_type: "application/octet-stream".into(),
            text: None,
            local_path: None,
            size: 1,
            renamed: false,
            unavailable: false,
        };
        t.artifacts = vec![file("kept"), file("refused-on-arrival"), file("big")];
        let taken = [result("a/0", "kept", "b0", 1)];
        let refused = [(
            result("a/2", "big", "b2", blobs::MAX_DOWNLOAD_BYTES + 1),
            blobs::Refusal::TooLarge,
        )];
        let w = refusal_warnings(&t, &taken, &refused);
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(w[0].contains("big") && w[0].contains("too_large"));
        assert!(w[1].starts_with("1 result file(s) were not downloaded"));
        // Duplicates are fetched once, and said so.
        let dup = [(result("a/1", "copy", "b0", 1), blobs::Refusal::Duplicate)];
        t.artifacts.truncate(1);
        let w = refusal_warnings(&t, &taken, &dup);
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("same file as another"), "{w:?}");
        // Many refusals: a few lines and a count.
        let many: Vec<_> = (0..20)
            .map(|i| {
                (
                    result(&format!("x/{i}"), &format!("f{i}"), &format!("x{i}"), 1),
                    blobs::Refusal::TooManyFiles,
                )
            })
            .collect();
        let w = refusal_warnings(&t, &taken, &many);
        assert_eq!(w.len(), 5);
        assert_eq!(w[4], "and 16 more file(s) were not downloaded");
    }

    #[test]
    fn a_file_that_must_be_an_earlier_one_is_checked_as_uploaded() {
        let up = [sent("a.txt", 3, "h"), sent("b.txt", 5, "g")];
        let want = |size: u64, sha: &str| Some((size, sha.to_owned()));
        // Nothing expected (files picked now): anything goes.
        assert!(check_expected(&up, &[None, None]).is_ok());
        assert!(check_expected(&[], &[]).is_ok());
        assert!(check_expected(&up, &[want(3, "h"), want(5, "g")]).is_ok());
        // Only the second one must be an earlier file.
        assert!(check_expected(&up, &[None, want(5, "g")]).is_ok());
        // Same size, other contents; and other size, same hash claimed.
        let edited = check_expected(&up, &[want(3, "x"), None]).unwrap_err();
        assert!(edited.contains("a.txt") && edited.contains("attach it again"));
        assert!(check_expected(&up, &[want(4, "h"), None]).is_err());
        assert!(check_expected(&up, &[None, want(5, "h")]).is_err());
    }

    #[test]
    fn every_uploaded_file_needs_its_expectation() {
        let up = [sent("a.txt", 3, "h"), sent("b.txt", 5, "g")];
        let want = |size: u64, sha: &str| Some((size, sha.to_owned()));
        // Fewer expectations than files: the rest would go unchecked.
        for short in [&[][..], &[want(3, "h")][..], &[None][..]] {
            let refused = check_expected(&up, short).unwrap_err();
            assert!(refused.contains("2 file(s) were uploaded"), "{refused}");
        }
        // More expectations than files (an upload that dropped one).
        assert!(check_expected(&up[..1], &[want(3, "h"), want(5, "g")]).is_err());
        assert!(check_expected(&[], &[None]).is_err());
    }
}
