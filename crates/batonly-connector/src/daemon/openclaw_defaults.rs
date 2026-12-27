//! The app's "remove OpenClaw's setup settings" (#1516), for the OpenClaw
//! that `connector.toml` in a data folder shares: what may be offered, the
//! removal itself (backed up first, recorded), and putting the file back
//! from that backup. The question to B is the caller's: nothing here asks.
//! And putting back what sharing changed when sharing stops ([`put_back`],
//! C61), which asks nothing either.

use std::path::{Path, PathBuf};

use super::config::{ConnectorConfig, RuntimeConfig};
use crate::runtime::openclaw::CliControl;
use crate::runtime::openclaw::onboard_defaults::{
    self, Offer, RECORD_FILE, Removal, RemoveDefaultsError, RestoreError,
};
use crate::runtime::openclaw::put_back::{self as put_back_mod, PutBack, PutBackError};

/// The shared OpenClaw of a data folder, ready to be asked and written.
pub struct Shared {
    data_dir: PathBuf,
    config_path: PathBuf,
    agent: String,
    control: CliControl,
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared")
            .field("config_path", &self.config_path)
            .field("agent", &self.agent)
            .finish_non_exhaustive()
    }
}

/// The OpenClaw that `data_dir`'s `connector.toml` shares, with the CLI the
/// connector runs (found and checked as a start does).
///
/// # Errors
///
/// No connector config, another runtime, no OpenClaw config path, or the
/// CLI can't be used.
pub async fn shared(data_dir: &Path) -> Result<Shared, RemoveDefaultsError> {
    let setup = RemoveDefaultsError::Setup;
    let cfg =
        ConnectorConfig::load(&super::config_path(data_dir)).map_err(|e| setup(e.to_string()))?;
    let RuntimeConfig::Openclaw {
        gateway_url,
        openclaw_bin,
        node_bin,
        config_path,
        state_dir,
        ..
    } = &cfg.runtime
    else {
        return Err(setup(
            "the connector does not share an OpenClaw agent".into(),
        ));
    };
    let (config_path, env) =
        super::config::openclaw_paths(config_path.as_ref(), state_dir.as_ref(), gateway_url)
            .map_err(|e| setup(e.to_string()))?;
    let (mut control, _, _) = super::config::openclaw_control_off_thread(
        openclaw_bin.as_ref(),
        node_bin.as_deref(),
        env,
        &super::connector_dir(data_dir),
    )
    .await
    .map_err(|e| setup(e.to_string()))?;
    // The removal takes its own backup first, a copy of its own that the
    // restore can name (`onboard_defaults::remove`): no backup, no write
    // still holds, there.
    control.unbacked_writes = true;
    Ok(Shared {
        data_dir: data_dir.to_owned(),
        config_path,
        agent: cfg.agents[0].id.clone(),
        control,
    })
}

impl Shared {
    /// What may be offered now ([`onboard_defaults::offer`]). Reads only.
    ///
    /// # Errors
    ///
    /// OpenClaw's config can't be read.
    pub async fn offer(&self) -> Result<Offer, RemoveDefaultsError> {
        onboard_defaults::offer_for(&self.control, &self.config_path, &self.agent).await
    }

    /// Remove exactly `expected` (what B said yes to), backed up first and
    /// added to [`RECORD_FILE`] in the connector's folder in the same step,
    /// and say in the log where both are.
    ///
    /// # Errors
    ///
    /// [`RemoveDefaultsError`]; nothing was changed unless it is
    /// `NotRestored`.
    pub async fn remove(&self, expected: &[String]) -> Result<Removal, RemoveDefaultsError> {
        let store = crate::config_backup::Store::open(&self.data_dir).map_err(|e| {
            RemoveDefaultsError::Failed(format!("the backups can't be opened: {e}"))
        })?;
        let connector_dir = super::connector_dir(&self.data_dir);
        let record = connector_dir.join(RECORD_FILE);
        let out = onboard_defaults::remove(
            &self.control,
            &store,
            &self.config_path,
            &self.agent,
            expected,
            &record,
        )
        .await;
        match &out {
            Ok(r) => batonly_core::elog!(
                "batonly-connector: removed {} from {} at the owner's yes; the file as it was is backup {} in {} (`batonly connector config list` shows it), and what was removed, with its values, is recorded in {}",
                expected.join(", "),
                self.config_path.display(),
                r.backup,
                connector_dir.join("config-backups").display(),
                record.display()
            ),
            Err(e) => batonly_core::elog!(
                "batonly-connector: OpenClaw's setup settings were not removed from {}: {e}",
                self.config_path.display()
            ),
        }
        out
    }

    /// Whether `backup` is a removal's backup of this OpenClaw's config, with
    /// a copy to put back. Reads only (no store is created).
    #[must_use]
    pub fn is_removal_backup(&self, backup: &str) -> bool {
        crate::config_backup::Store::open_existing(&self.data_dir)
            .ok()
            .flatten()
            .and_then(|store| onboard_defaults::removal_copy(&store, &self.config_path, backup))
            .is_some()
    }

    /// Put OpenClaw's config back as backup `backup` (a removal's) holds
    /// it ([`onboard_defaults::restore`]), and log the result.
    ///
    /// # Errors
    ///
    /// [`RestoreError`].
    pub fn restore(&self, backup: &str) -> Result<(), RestoreError> {
        let store =
            crate::config_backup::Store::open(&self.data_dir).map_err(|e| RestoreError::Other {
                why: format!("the backups can't be opened: {e}"),
                copy: None,
            })?;
        let out = onboard_defaults::restore(&store, &self.config_path, backup);
        match &out {
            Ok(()) => batonly_core::elog!(
                "batonly-connector: put {} back as backup {backup} holds it, at the owner's yes",
                self.config_path.display()
            ),
            Err(e) => batonly_core::elog!(
                "batonly-connector: could not put {} back from backup {backup}: {e}",
                self.config_path.display()
            ),
        }
        out
    }
}

/// How long [`put_back`] waits for a connector that is stopping to let go
/// of the data folder.
const STOPPING_WAIT: std::time::Duration = std::time::Duration::from_secs(20);

/// Put back what sharing changed on the owner's own OpenClaw agents (C61),
/// for the OpenClaw that `data_dir`'s `connector.toml` shares: the four
/// switches as they were before sharing, and the settings removed at the
/// owner's yes with the values they had
/// ([`crate::runtime::openclaw::put_back::put_back`]). Called when sharing
/// stops (turned off, or removed), when the app starts after a put-back
/// failed, and by the app's "Put them back". No question, no terminal.
/// With `wait`, waits up to [`STOPPING_WAIT`] for a connector that is
/// stopping; it holds the connector's lock meanwhile, so no connector
/// starts and writes the file at the same time. The write is backed up
/// first, like every connector write. A failure is marked
/// ([`put_back_mod::FAILED_FILE`], for the app's line) and logged; a
/// put-back that works removes the mark. The copy's path never goes to the
/// log.
///
/// # Errors
///
/// [`PutBackError`]; what was not put back stays recorded.
pub async fn put_back(data_dir: &Path, wait: bool) -> Result<PutBack, PutBackError> {
    let connector_dir = super::connector_dir(data_dir);
    let mark = connector_dir.join(put_back_mod::FAILED_FILE);
    // Nothing recorded: no OpenClaw program is run at all.
    if !put_back_mod::anything_recorded(&connector_dir) {
        let _ = std::fs::remove_file(&mark);
        return Ok(PutBack::default());
    }
    let out = put_back_with_lock(data_dir, &connector_dir, wait).await;
    match &out {
        Ok(p) => {
            let _ = std::fs::remove_file(&mark);
            if !p.restored.is_empty() {
                batonly_core::elog!(
                    "batonly-connector: sharing stopped: put back in your OpenClaw settings what sharing had changed: {}",
                    p.restored.join(", ")
                );
            }
            if !p.left.is_empty() {
                batonly_core::elog!(
                    "batonly-connector: sharing stopped: left as you set them while sharing: {}",
                    p.left.join(", ")
                );
            }
        }
        Err(e) => {
            if let Err(w) = crate::config_backup::write_via_temp(&mark, b"", None) {
                batonly_core::elog!(
                    "batonly-connector: warning: could not mark the failed put-back: {w}"
                );
            }
            batonly_core::elog!(
                "batonly-connector: sharing stopped, but your OpenClaw settings were not put back (tried again when Batonly starts, at the next stop, or with \"Put them back\"): {}",
                e.why
            );
        }
    }
    out
}

/// [`put_back`]: the lock, then the work, with the failure's cause.
async fn put_back_with_lock(
    data_dir: &Path,
    connector_dir: &Path,
    wait: bool,
) -> Result<PutBack, PutBackError> {
    use put_back_mod::FailCause;
    let other = |why: String| PutBackError {
        cause: FailCause::Other,
        why,
        copy: None,
    };
    let store = crate::config_backup::Store::open(data_dir).map_err(|e| other(e.to_string()))?;
    let deadline = std::time::Instant::now()
        + if wait {
            STOPPING_WAIT
        } else {
            std::time::Duration::ZERO
        };
    let _lock = loop {
        match store.connector_lock() {
            Ok(l) => break l,
            Err(crate::config_backup::BackupError::Running)
                if std::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
            Err(crate::config_backup::BackupError::Running) => {
                return Err(PutBackError {
                    cause: FailCause::Running,
                    why: "a connector runs on this data folder".into(),
                    copy: None,
                });
            }
            Err(e) => return Err(other(e.to_string())),
        }
    };
    let (control, config_path) = control_for(data_dir, connector_dir).await.map_err(other)?;
    put_back_mod::put_back(&control, &config_path, connector_dir)
        .await
        .map_err(|why| PutBackError {
            cause: put_back_mod::write_cause(&config_path),
            why,
            copy: store
                .newest(&config_path)
                .ok()
                .flatten()
                .and_then(|b| store.copy_of(&b)),
        })
}

/// The shared OpenClaw's CLI, with the connector's backups attached, and
/// its config file.
async fn control_for(
    data_dir: &Path,
    connector_dir: &Path,
) -> Result<(CliControl, PathBuf), String> {
    let cfg = ConnectorConfig::load(&super::config_path(data_dir)).map_err(|e| e.to_string())?;
    let RuntimeConfig::Openclaw {
        gateway_url,
        openclaw_bin,
        node_bin,
        config_path,
        state_dir,
        ..
    } = &cfg.runtime
    else {
        return Err("the connector does not share an OpenClaw agent".into());
    };
    let (config_path, env) =
        super::config::openclaw_paths(config_path.as_ref(), state_dir.as_ref(), gateway_url)
            .map_err(|e| e.to_string())?;
    let (mut control, _, _) = super::config::openclaw_control_off_thread(
        openclaw_bin.as_ref(),
        node_bin.as_deref(),
        env,
        connector_dir,
    )
    .await
    .map_err(|e| e.to_string())?;
    // Backed up first, like every other connector write (#393).
    control.backups = Some(
        super::config::openclaw_backups(connector_dir, &config_path).map_err(|e| e.to_string())?,
    );
    Ok((control, config_path))
}

/// Whether the last put-back of `data_dir` failed: the app's line next to
/// the sharing switch (C61). Reads only.
#[must_use]
pub fn put_back_failed(data_dir: &Path) -> bool {
    put_back_mod::put_back_failed(&super::connector_dir(data_dir))
}

/// Whether Batonly really took the tool profile out of the OpenClaw that
/// `data_dir`'s `connector.toml` shares, and has not put it back: the
/// sharing screen then names "the optional tools that plugins add" (C44,
/// C48, C61). Reads only; false when the setup or the record can't be read.
#[must_use]
pub fn tool_profile_removed(data_dir: &Path) -> bool {
    let Ok(cfg) = ConnectorConfig::load(&super::config_path(data_dir)) else {
        return false;
    };
    let RuntimeConfig::Openclaw {
        gateway_url,
        config_path,
        state_dir,
        ..
    } = &cfg.runtime
    else {
        return false;
    };
    let Ok((config_path, _)) =
        super::config::openclaw_paths(config_path.as_ref(), state_dir.as_ref(), gateway_url)
    else {
        return false;
    };
    onboard_defaults::tool_profile_removed(
        &super::connector_dir(data_dir).join(RECORD_FILE),
        &config_path,
    )
}
