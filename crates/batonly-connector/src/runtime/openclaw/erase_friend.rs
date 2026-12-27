//! The erase of one friend's conversations in the shared OpenClaw agent
//! (C16, #1417; Sam, 15 Dec 2026): for the first OpenClaw friend, who has no
//! copy of their own. Their sessions are the ones whose key names their peer
//! (`agent:<agent>:a2a:default:direct:<peer>:<context>`, [`super::session_key`]):
//! each is stopped if a run is active, then deleted (`sessions.delete`); then
//! the transcript files OpenClaw keeps for it in
//! `<state>/agents/<agent>/sessions/`, the live `<session>.jsonl` and the
//! archives `sessions.delete` leaves (`<session>.jsonl.deleted.<time>.<hash>.zst`,
//! spike #1405 § 4), and its entry in that folder's `sessions.json` if
//! OpenClaw left one. The agent's folder is never deleted while it serves:
//! `agent/openclaw-agent.sqlite` there can hold the owner's sign-in for the
//! agent (`auth_profile_store`). Turn text OpenClaw keeps in that database is
//! not reached here (Steerer, 15 Dec 2026: OpenClaw's database is never
//! edited); part B measures it on a real gateway.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use batonly_core::types::DeviceId;
use serde_json::Value;

use super::{OpenClawAdapter, parse_session_key, peer_name};
use crate::runtime::AdapterError;

/// How much history is read to find a session's ID and whether it runs.
const SESSION_READ: u32 = 1;

impl OpenClawAdapter {
    /// [`crate::runtime::RuntimeAdapter::erase_friend_sessions`] for the
    /// shared agent (see the module).
    pub(super) async fn erase_friend_sessions_in_shared(
        &self,
        peer: &DeviceId,
        session_keys: &[String],
        whole_peer: bool,
    ) -> Result<(), AdapterError> {
        let agent = self.cfg.agent_id.clone();
        let name = peer_name(peer);
        let mine = |k: &str| parse_session_key(&agent, k).is_some_and(|(p, _)| p == name);
        let mut keys: BTreeSet<String> = session_keys.iter().filter(|k| mine(k)).cloned().collect();
        if whole_peer {
            match self.control.list_sessions(&agent).await {
                Ok(listed) => keys.extend(listed.into_iter().filter(|k| mine(k))),
                // A control that cannot list: the recorded keys only.
                Err(AdapterError::Unsupported(_)) => {}
                Err(e) => return Err(e),
            }
        }
        // Every session's ID is read before any is deleted: once deleted,
        // `chat.history` no longer names it, and its files could not be found
        // on a retry.
        let mut ids = BTreeSet::new();
        let mut running = BTreeSet::new();
        for k in &keys {
            if let Some(h) = self.control.chat_history(k, SESSION_READ).await? {
                if let Some(id) = session_id(&h) {
                    ids.insert(id.to_owned());
                }
                if super::session::session_active(&h) != Some(false) {
                    running.insert(k.clone());
                }
            }
        }
        let mut first_err = None;
        // The sessions OpenClaw let go of (or never had): the journal forgets
        // them, so the live check does not ask about an erased friend's
        // session on every poll (item F2).
        let mut gone = Vec::new();
        for k in &keys {
            if running.contains(k) {
                let _ = self.control.abort_session(&agent, k, None).await;
            }
            match self.control.delete_session(&agent, k).await {
                Ok(_) | Err(AdapterError::NotFound) => gone.push(k.clone()),
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        self.journal.forget_sessions(&gone);
        // The files of every session found, whatever failed above: a
        // session not deleted yet keeps its live transcript, which the retry
        // deletes again with its archive.
        if let Some(dir) = self.shared_sessions_dir() {
            if let Err(e) = remove_transcripts(&dir, &ids) {
                first_err.get_or_insert(AdapterError::Protocol(format!(
                    "a removed friend's conversation files could not be deleted: {e}"
                )));
            }
            if let Err(e) = drop_index_entries(&dir.join("sessions.json"), &keys) {
                first_err.get_or_insert(AdapterError::Protocol(format!(
                    "a removed friend's sessions could not be taken out of OpenClaw's session index: {e}"
                )));
            }
        } else if !ids.is_empty() {
            batonly_core::elog!(
                "batonly-connector: warning: OpenClaw's state directory can't be told (set [runtime] state_dir), so a removed friend's transcript archives are left there"
            );
        }
        first_err.map_or(Ok(()), Err)
    }

    /// `<state>/agents/<shared agent>/sessions`, when the state directory
    /// can be told.
    fn shared_sessions_dir(&self) -> Option<PathBuf> {
        let state = crate::runtime::subscription::openclaw_state_dir(
            self.cfg.state_dir.as_deref(),
            &self.cfg.config_path,
            &|k| std::env::var_os(k),
        )?;
        Some(
            state
                .join("agents")
                .join(&self.cfg.agent_id)
                .join("sessions"),
        )
    }
}

/// The session's ID in a `chat.history` result, if it is one a file may be
/// named by (no path parts).
fn session_id(history: &Value) -> Option<&str> {
    history
        .get("sessionId")
        .or_else(|| history.pointer("/sessionInfo/sessionId"))
        .and_then(Value::as_str)
        .filter(|s| {
            !s.is_empty()
                && *s != "."
                && *s != ".."
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        })
}

/// Delete each `<id>.jsonl` and every file named `<id>.jsonl.<more>` (the
/// archives) directly in `dir`. A missing folder holds none. Links are
/// removed, never followed.
pub(super) fn remove_transcripts(dir: &Path, ids: &BTreeSet<String>) -> std::io::Result<()> {
    if ids.is_empty() {
        return Ok(());
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    for e in entries {
        let e = e?;
        let file = e.file_name();
        let Some(file) = file.to_str() else {
            continue;
        };
        let ours = ids.iter().any(|id| {
            file.strip_prefix(id.as_str())
                .and_then(|rest| rest.strip_prefix(".jsonl"))
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
        });
        let kind = e.file_type()?;
        if !ours || kind.is_dir() {
            continue;
        }
        // A link is removed, never followed (a directory link on Windows is
        // removed as a directory).
        let gone = std::fs::remove_file(e.path()).or_else(|err| {
            if kind.is_symlink() {
                std::fs::remove_dir(e.path())
            } else {
                Err(err)
            }
        });
        match gone {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Take `keys` out of OpenClaw's session index `path` when it is a JSON
/// object keyed by session key and still names one of them; anything else
/// is left as it is. Written whole through a temporary file, and not when
/// OpenClaw changed the file meanwhile (a short window remains between that
/// look and the rename; part B checks how a real gateway keeps the index).
pub(super) fn drop_index_entries(path: &Path, keys: &BTreeSet<String>) -> std::io::Result<()> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let Ok(Value::Object(mut index)) = serde_json::from_str::<Value>(&text) else {
        return Ok(());
    };
    let before = index.len();
    index.retain(|k, _| !keys.contains(k));
    if index.len() == before {
        return Ok(());
    }
    let out = serde_json::to_string_pretty(&Value::Object(index)).map_err(std::io::Error::other)?;
    let tmp = path.with_extension("json.batonly-erase.tmp");
    std::fs::write(&tmp, out)?;
    // OpenClaw wrote it meanwhile: left for the retry, never overwritten.
    if std::fs::read_to_string(path).ok().as_deref() != Some(text.as_str()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(std::io::Error::other(
            "the session index changed while it was edited",
        ));
    }
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests;
