//! The adapter's durable record of what it sent to which OpenClaw session.
//!
//! After a restart the core only hands [`super::OpenClawAdapter`] a session
//! key ([`crate::runtime::RuntimeAdapter::follow_session`]). To find *its*
//! turn in that session's transcript, the adapter needs the A2A `messageId`
//! it sent: OpenClaw records it on the user message
//! (`__openclaw.transport.messageId`). This journal keeps that mapping. It
//! is written, and synced to disk, before the message goes out.
//!
//! The `messageId` sent is not A's: it is derived from A's with a secret
//! kept in the journal ([`Journal::wire_id`]): the ID OpenClaw records is
//! the adapter's own, and a retried submission still sends the same one
//! (OpenClaw then returns the same task).

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::runtime::AdapterError;

/// Finished entries kept per session (the newest). Entries whose turn is
/// not done are not dropped for this limit.
const PER_SESSION: usize = 16;
/// Open entries kept per session (the newest): a bound for entries whose
/// end the adapter never saw. Dropping one is logged.
const OPEN_PER_SESSION: usize = 256;
/// Entries older than this are dropped.
const MAX_AGE_MS: i64 = 30 * 24 * 3600 * 1000;

/// One message sent to OpenClaw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Sent {
    /// The A2A `messageId` sent to OpenClaw ([`Journal::wire_id`], or A's
    /// own in entries written before).
    pub message_id: String,
    /// OpenClaw's task ID, once `SendMessage` returned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    pub at_ms: i64,
    /// The adapter saw the turn end.
    #[serde(default)]
    pub done: bool,
    /// The gateway's process ID (`status`) when the message was sent, if
    /// it named one (OC-07): a result read from another process is not
    /// this turn's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_pid: Option<u64>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct File {
    version: u32,
    /// The key [`Journal::wire_id`] derives sent IDs with (hex); made on
    /// first open.
    #[serde(default)]
    secret: String,
    sessions: BTreeMap<String, Vec<Sent>>,
}

#[derive(Debug)]
pub(crate) struct Journal {
    path: PathBuf,
    state: Mutex<File>,
}

impl Journal {
    /// Open (or start) the journal at `path`.
    pub(crate) fn open(path: &Path) -> Result<Self, AdapterError> {
        let mut state: File = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| AdapterError::Protocol(format!("journal {}: {e}", path.display())))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => File {
                version: 1,
                ..File::default()
            },
            Err(e) => {
                return Err(AdapterError::Protocol(format!(
                    "journal {}: {e}",
                    path.display()
                )));
            }
        };
        let fresh = state.secret.is_empty();
        if fresh {
            let mut b = [0u8; 32];
            getrandom::fill(&mut b)
                .map_err(|e| AdapterError::Protocol(format!("no randomness: {e}")))?;
            state.secret = super::hex(&b);
        }
        let me = Self {
            path: path.to_owned(),
            state: Mutex::new(state),
        };
        if fresh {
            me.persist(&me.lock())?;
        }
        Ok(me)
    }

    /// The `messageId` to send OpenClaw for A's message `a_message_id` in
    /// `session_key`: a keyed hash of both, the same on every retry and
    /// unknown to A.
    pub(crate) fn wire_id(&self, session_key: &str, a_message_id: &str) -> String {
        let f = self.lock();
        let mut h = Sha256::new();
        for part in [f.secret.as_str(), session_key, a_message_id] {
            h.update((part.len() as u64).to_be_bytes());
            h.update(part.as_bytes());
        }
        let d = h.finalize();
        format!("bt-m-{}", super::hex(&d[..16]))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, File> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Record a message about to be sent, to the gateway process
    /// `gateway_pid` if known. Durable when this returns. A message sent
    /// again keeps its first send time and takes this send's gateway
    /// process: its answer comes from the process it was last sent to.
    pub(crate) fn record(
        &self,
        session_key: &str,
        message_id: &str,
        now_ms: i64,
        gateway_pid: Option<u64>,
    ) -> Result<(), AdapterError> {
        let mut f = self.lock();
        let list = f.sessions.entry(session_key.to_owned()).or_default();
        match list.iter_mut().find(|s| s.message_id == message_id) {
            Some(s) => s.gateway_pid = gateway_pid,
            None => list.push(Sent {
                message_id: message_id.to_owned(),
                task_id: None,
                at_ms: now_ms,
                done: false,
                gateway_pid,
            }),
        }
        Self::prune(&mut f, now_ms);
        self.persist(&f)
    }

    /// Drop entries older than [`MAX_AGE_MS`], and the oldest finished
    /// entries of a session beyond [`PER_SESSION`]. An entry whose turn is
    /// not done stays (its task still needs it).
    fn prune(f: &mut File, now_ms: i64) {
        for (key, list) in &mut f.sessions {
            let mut finished = list.iter().filter(|s| s.done).count();
            let mut open = list.len() - finished;
            list.retain(|s| {
                if s.done && finished > PER_SESSION {
                    finished -= 1;
                    false
                } else if !s.done && open > OPEN_PER_SESSION {
                    open -= 1;
                    // The message ID is the requester's own string.
                    batonly_core::elog!(
                        "batonly-connector: warning: OpenClaw journal: over {OPEN_PER_SESSION} unfinished messages in session {}; dropping the oldest ({})",
                        batonly_core::log::untrusted(key),
                        batonly_core::log::untrusted(&s.message_id)
                    );
                    false
                } else {
                    true
                }
            });
        }
        f.sessions.retain(|_, l| {
            l.retain(|s| now_ms - s.at_ms < MAX_AGE_MS);
            !l.is_empty()
        });
    }

    /// Note OpenClaw's task ID for a sent message.
    pub(crate) fn set_task(&self, session_key: &str, message_id: &str, task_id: &str) {
        let mut f = self.lock();
        if let Some(s) = f
            .sessions
            .get_mut(session_key)
            .and_then(|l| l.iter_mut().find(|s| s.message_id == message_id))
        {
            s.task_id = Some(task_id.to_owned());
            // Best effort: losing the task ID only costs a lookup.
            let _ = self.persist(&f);
        }
    }

    /// Note that the turn of OpenClaw task `task_id` (or of message
    /// `message_id`) ended.
    pub(crate) fn mark_done(&self, session_key: &str, id: &str) {
        let mut f = self.lock();
        if let Some(s) = f.sessions.get_mut(session_key).and_then(|l| {
            l.iter_mut()
                .find(|s| s.message_id == id || s.task_id.as_deref() == Some(id))
        }) && !s.done
        {
            s.done = true;
            let _ = self.persist(&f);
        }
    }

    /// When `message_id` was sent in `session_key`, if the journal has it.
    pub(crate) fn sent_at(&self, session_key: &str, message_id: &str) -> Option<i64> {
        let f = self.lock();
        f.sessions
            .get(session_key)?
            .iter()
            .find(|s| s.message_id == message_id)
            .map(|s| s.at_ms)
    }

    /// The gateway process the message of OpenClaw task `task_id` in
    /// `session_key` was sent to, if the journal knows it.
    pub(crate) fn gateway_pid_of_task(&self, session_key: &str, task_id: &str) -> Option<u64> {
        let f = self.lock();
        f.sessions
            .get(session_key)?
            .iter()
            .find(|s| s.task_id.as_deref() == Some(task_id))
            .and_then(|s| s.gateway_pid)
    }

    /// Note that message `message_id` in `session_key` is now followed in
    /// gateway process `gateway_pid` (OC-07: its turn was found there after
    /// a restart). Durable when this returns.
    pub(crate) fn set_gateway_pid(
        &self,
        session_key: &str,
        message_id: &str,
        gateway_pid: Option<u64>,
    ) -> Result<(), AdapterError> {
        let mut f = self.lock();
        if let Some(s) = f
            .sessions
            .get_mut(session_key)
            .and_then(|l| l.iter_mut().find(|s| s.message_id == message_id))
        {
            s.gateway_pid = gateway_pid;
            return self.persist(&f);
        }
        Ok(())
    }

    /// The gateway process message `message_id` in `session_key` was last
    /// sent to or followed in, if the journal knows it.
    pub(crate) fn gateway_pid_of_message(
        &self,
        session_key: &str,
        message_id: &str,
    ) -> Option<u64> {
        let f = self.lock();
        f.sessions
            .get(session_key)?
            .iter()
            .find(|s| s.message_id == message_id)
            .and_then(|s| s.gateway_pid)
    }

    /// The message whose OpenClaw task is `task_id` in `session_key`.
    pub(crate) fn message_of_task(&self, session_key: &str, task_id: &str) -> Option<String> {
        let f = self.lock();
        f.sessions
            .get(session_key)?
            .iter()
            .find(|s| s.task_id.as_deref() == Some(task_id))
            .map(|s| s.message_id.clone())
    }

    /// Up to `n` sessions whose key starts with `prefix` in which OpenClaw
    /// accepted a message (it returned a task ID), newest first. The prefix
    /// is one agent's (`agent:<id>:a2a:…`): the journal also holds the
    /// Mode 3 slots' sessions, which have their own model and tools and
    /// are none of the shared agent's.
    pub(crate) fn accepted_sessions(&self, prefix: &str, n: usize) -> Vec<String> {
        let f = self.lock();
        let mut v: Vec<(i64, &String)> = f
            .sessions
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .filter_map(|(k, l)| {
                l.iter()
                    .filter(|s| s.task_id.is_some())
                    .map(|s| s.at_ms)
                    .max()
                    .map(|at| (at, k))
            })
            .collect();
        v.sort_by(|a, b| b.cmp(a));
        v.into_iter().take(n).map(|(_, k)| k.clone()).collect()
    }

    /// Forget the sessions `keys`: a removed friend's sessions are deleted in
    /// OpenClaw, so the live check never asks `tools.effective` about them
    /// again ([`Self::accepted_sessions`]; item F2). Durable when this
    /// returns; a write that fails is logged and the next call tries again.
    pub(crate) fn forget_sessions<'a>(&self, keys: impl IntoIterator<Item = &'a String>) {
        let mut f = self.lock();
        let mut any = false;
        for k in keys {
            any |= f.sessions.remove(k).is_some();
        }
        if any && let Err(e) = self.persist(&f) {
            batonly_core::elog!("batonly-connector: warning: {e}");
        }
    }

    /// The message whose turn the core asks about after a restart: the one
    /// unfinished message in the session sent at or after `since_ms`
    /// (older unfinished ones are stale: the adapter passes a cutoff well
    /// past its follow deadline). `None` when there is none (every turn the adapter sent
    /// there was seen to end, so the asking task's turn cannot be told apart
    /// from an older one) or more than one (the adapter cannot tell which
    /// task asks). The core then ends the task interrupted with
    /// `runtime_may_continue`, which is safe.
    pub(crate) fn candidate(&self, session_key: &str, since_ms: i64) -> Option<Sent> {
        let f = self.lock();
        let list = f.sessions.get(session_key)?;
        let open: Vec<&Sent> = list
            .iter()
            .filter(|s| !s.done && s.at_ms >= since_ms)
            .collect();
        match open.as_slice() {
            [one] => Some((*one).clone()),
            _ => None,
        }
    }

    fn persist(&self, f: &File) -> Result<(), AdapterError> {
        let io = |e: std::io::Error| {
            AdapterError::Protocol(format!("journal {}: {e}", self.path.display()))
        };
        let bytes = serde_json::to_vec(f).map_err(|e| AdapterError::Protocol(e.to_string()))?;
        let tmp = self.path.with_extension("tmp");
        {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut out = opts.open(&tmp).map_err(io)?;
            out.write_all(&bytes).map_err(io)?;
            out.sync_all().map_err(io)?;
        }
        std::fs::rename(&tmp, &self.path).map_err(io)?;
        if let Some(dir) = self.path.parent()
            && let Ok(d) = std::fs::File::open(dir)
        {
            let _ = d.sync_all();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn survives_reopen_and_picks_the_open_message() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("j.json");
        let j = Journal::open(&p).unwrap();
        j.record("k", "m1", 1, None).unwrap();
        j.set_task("k", "m1", "t1");
        j.mark_done("k", "t1");
        j.record("k", "m2", 2, None).unwrap();
        drop(j);
        let j = Journal::open(&p).unwrap();
        assert_eq!(j.candidate("k", 0).unwrap().message_id, "m2");
        j.record("k", "m3", 3, None).unwrap();
        assert!(j.candidate("k", 0).is_none(), "two open: ambiguous");
        j.mark_done("k", "m2");
        j.mark_done("k", "m3");
        // All done: never guess the newest (it may be another task's turn).
        assert!(j.candidate("k", 0).is_none());
        assert!(j.candidate("other", 0).is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    /// OC-07: the gateway process a message went to survives a reopen,
    /// and a resend records the process of that send.
    #[test]
    fn the_gateway_pid_is_kept_per_task() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("j.json");
        let j = Journal::open(&p).unwrap();
        j.record("k", "m1", 1, Some(4242)).unwrap();
        j.record("k", "m1", 2, Some(9999)).unwrap();
        j.set_task("k", "m1", "t1");
        j.record("k", "m2", 3, None).unwrap();
        j.set_task("k", "m2", "t2");
        drop(j);
        let j = Journal::open(&p).unwrap();
        assert_eq!(j.gateway_pid_of_task("k", "t1"), Some(9999));
        assert_eq!(j.sent_at("k", "m1"), Some(1));
        assert_eq!(j.gateway_pid_of_task("k", "t2"), None);
        assert_eq!(j.gateway_pid_of_task("k", "t3"), None);
        assert_eq!(j.gateway_pid_of_task("other", "t1"), None);
        // A turn followed in another process after a restart: recorded,
        // and kept over a reopen.
        j.set_gateway_pid("k", "m2", Some(5150)).unwrap();
        drop(j);
        let j = Journal::open(&p).unwrap();
        assert_eq!(j.gateway_pid_of_message("k", "m2"), Some(5150));
        assert_eq!(j.gateway_pid_of_message("k", "m9"), None);
    }

    #[test]
    fn accepted_sessions_are_newest_first_and_need_a_task() {
        let dir = tempfile::tempdir().unwrap();
        let j = Journal::open(&dir.path().join("j.json")).unwrap();
        j.record("never-accepted", "m0", 30, None).unwrap();
        j.record("old", "m1", 10, None).unwrap();
        j.set_task("old", "m1", "t1");
        j.record("new", "m2", 20, None).unwrap();
        j.set_task("new", "m2", "t2");
        assert_eq!(j.accepted_sessions("", 5), ["new", "old"]);
        assert_eq!(j.accepted_sessions("", 1), ["new"]);
        // Only one agent's: a Mode 3 slot's sessions are not the shared
        // agent's, however new they are.
        j.record(
            "agent:rh-slot-0:a2a:default:direct:rh-slot-0:c",
            "m3",
            40,
            None,
        )
        .unwrap();
        j.set_task("agent:rh-slot-0:a2a:default:direct:rh-slot-0:c", "m3", "t3");
        j.record("agent:shared:a2a:default:direct:bt-x:c", "m4", 5, None)
            .unwrap();
        j.set_task("agent:shared:a2a:default:direct:bt-x:c", "m4", "t4");
        assert_eq!(
            j.accepted_sessions("agent:shared:a2a:", 1),
            ["agent:shared:a2a:default:direct:bt-x:c"]
        );
        assert_eq!(j.accepted_sessions("agent:rh-slot-0:a2a:", 5).len(), 1);
    }

    #[test]
    fn prunes_old_and_excess_entries() {
        let dir = tempfile::tempdir().unwrap();
        let j = Journal::open(&dir.path().join("j.json")).unwrap();
        j.record("old", "m", 0, None).unwrap();
        for i in 0..40 {
            j.record("k", &format!("m{i}"), MAX_AGE_MS + i, None)
                .unwrap();
            if i > 0 {
                j.mark_done("k", &format!("m{i}"));
            }
        }
        assert!(j.candidate("old", 0).is_none());
        j.record("k", "last", MAX_AGE_MS + 40, None).unwrap();
        // The finished ones are cut to the limit; the open ones stay.
        let list = &j.lock().sessions["k"];
        assert_eq!(list.iter().filter(|s| s.done).count(), PER_SESSION);
        assert!(list.iter().any(|s| s.message_id == "m0" && !s.done));
        assert!(list.iter().any(|s| s.message_id == "last" && !s.done));
    }

    #[test]
    fn stale_open_entries_do_not_hide_the_candidate_and_are_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let j = Journal::open(&dir.path().join("j.json")).unwrap();
        j.record("k", "stale-1", 1, None).unwrap();
        j.record("k", "stale-2", 2, None).unwrap();
        j.record("k", "live", 100, None).unwrap();
        assert!(j.candidate("k", 0).is_none(), "three open: ambiguous");
        assert_eq!(j.candidate("k", 50).unwrap().message_id, "live");
        for i in 0..300 {
            j.record("b", &format!("m{i}"), 1000 + i, None).unwrap();
        }
        let list = &j.lock().sessions["b"];
        assert_eq!(list.len(), OPEN_PER_SESSION);
        assert_eq!(list[0].message_id, "m44", "the oldest open ones went");
    }

    #[test]
    fn wire_ids_are_stable_per_journal_and_keyed() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("j.json");
        let j = Journal::open(&p).unwrap();
        let a = j.wire_id("k", "a-1");
        assert!(a.starts_with("bt-m-") && a.len() == 37, "{a}");
        assert_ne!(a, "a-1");
        assert_eq!(j.wire_id("k", "a-1"), a);
        assert_ne!(j.wire_id("k", "a-2"), a);
        assert_ne!(j.wire_id("k2", "a-1"), a);
        drop(j);
        // The secret is kept: the same ID after a restart.
        let j = Journal::open(&p).unwrap();
        assert_eq!(j.wire_id("k", "a-1"), a);
        // Another journal (another connector) derives other IDs.
        let other = Journal::open(&dir.path().join("j2.json")).unwrap();
        assert_ne!(other.wire_id("k", "a-1"), a);
    }
}

#[cfg(test)]
#[path = "journal_erase_tests.rs"]
mod erase_tests;
