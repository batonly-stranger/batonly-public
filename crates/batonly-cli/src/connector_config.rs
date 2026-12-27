//! `batonly connector config`: the backups the connector takes before it
//! edits B's runtime config (`openclaw.json`), what changed since each, and
//! undo (#393).

use std::path::Path;

use batonly_connector::config_backup::{Backup, BackupError, Store};
use clap::Subcommand;
use serde_json::json;

use crate::commands::{clean, print_json};
use crate::exit;

#[derive(Debug, Subcommand)]
pub enum ConnectorConfigCommand {
    /// List the backups the connector took before it edited your runtime's
    /// config, oldest first. The one marked first is the file as you had it
    /// before Batonly; it is kept for good.
    List,
    /// Show what changed in the file since a backup, one line per setting
    /// (+ added, - removed, ~ changed). Secret values are never shown.
    Diff {
        /// The backup [default: the first, so the whole change Batonly made]
        id: Option<String>,
    },
    /// Put a backup back. The file as it is now is backed up first, so an
    /// undo can be undone. Refuses while the connector runs (it would write
    /// the config again at its next start), and over changes made since
    /// Batonly last wrote the file unless --force.
    Undo {
        /// The backup to put back (`batonly connector config list`).
        id: String,
        /// Put it back even over changes made since Batonly's last write.
        #[arg(long)]
        force: bool,
    },
}

const NO_BACKUPS: &str = "No backups: the connector has not edited your runtime's config here.";

fn fail(e: &BackupError, json: bool) -> u8 {
    if json {
        print_json(&json!({ "error": e.code(), "message": e.to_string() }));
    } else {
        eprintln!("error: {}", clean(&e.to_string()));
    }
    match e {
        BackupError::NoSuch(_) => exit::USAGE,
        _ => exit::NOT_DONE,
    }
}

fn line(b: &Backup) -> String {
    let state = match (b.first, b.before.is_none()) {
        (true, true) => " (first: the file did not exist)",
        (true, false) => " (first: the file as you had it)",
        (false, true) => " (the file did not exist)",
        (false, false) => "",
    };
    clean(&format!(
        "{}  {}  {}{state}",
        b.id,
        b.path.display(),
        b.reason
    ))
}

pub fn run(dir: &Path, command: &ConnectorConfigCommand, json: bool) -> u8 {
    // `list` and `diff` change nothing: no folder is made for them.
    // Nothing is made for a mistyped --data-dir either: no store, no backup.
    let opened = Store::open_existing(dir);
    let store = match opened {
        Ok(Some(s)) => s,
        Ok(None) => {
            if let ConnectorConfigCommand::Undo { id, .. } = command {
                return fail(&BackupError::NoSuch(id.clone()), json);
            }
            if json {
                print_json(&json!({ "backups": [] }));
            } else {
                println!("{NO_BACKUPS}");
            }
            return exit::DONE;
        }
        Err(e) => return fail(&e, json),
    };
    match command {
        ConnectorConfigCommand::List => match store.list() {
            Ok(all) if json => {
                print_json(&json!({ "backups": all }));
                exit::DONE
            }
            Ok(all) if all.is_empty() => {
                println!("{NO_BACKUPS}");
                exit::DONE
            }
            Ok(all) => {
                for b in &all {
                    println!("{}", line(b));
                }
                exit::DONE
            }
            Err(e) => fail(&e, json),
        },
        ConnectorConfigCommand::Diff { id } => {
            let id = match id {
                Some(id) => id.clone(),
                None => match store
                    .list()
                    .map(|all| all.iter().find(|b| b.first).or(all.first()).cloned())
                {
                    Ok(Some(b)) => b.id,
                    Ok(None) => {
                        println!("{NO_BACKUPS}");
                        return exit::DONE;
                    }
                    Err(e) => return fail(&e, json),
                },
            };
            match store.diff(&id) {
                Ok(changes) if json => {
                    let lines: Vec<String> = changes.iter().map(ToString::to_string).collect();
                    print_json(&json!({ "id": id, "changes": lines }));
                    exit::DONE
                }
                Ok(changes) if changes.is_empty() => {
                    println!("No change since {id}.");
                    exit::DONE
                }
                Ok(changes) => {
                    for c in &changes {
                        println!("{}", clean(&c.to_string()));
                    }
                    exit::DONE
                }
                Err(e) => fail(&e, json),
            }
        }
        ConnectorConfigCommand::Undo { id, force } => match store.undo(id, *force) {
            Ok(saved) => {
                if json {
                    print_json(&json!({
                        "restored": id,
                        "path": saved.path,
                        "backup_of_replaced": saved.id,
                    }));
                } else {
                    println!(
                        "{}",
                        clean(&format!(
                            "Put back {id} in {}. The file as it was is backup {}; `batonly connector config undo {}` brings it back.",
                            saved.path.display(),
                            saved.id,
                            saved.id
                        ))
                    );
                }
                exit::DONE
            }
            Err(e) => fail(&e, json),
        },
    }
}
