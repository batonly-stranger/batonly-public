//! `batonly connector service install|uninstall|status|start|stop|restart|log`:
//! the command around
//! [`batonly_connector::service`], which holds the units, the service
//! manager calls and the error codes (#13, #387).

use std::path::{Path, PathBuf};

use batonly_connector::daemon;
use batonly_connector::service::{
    Action, Env, Platform, ServiceError, ServiceErrorCode, ServiceSpec, Status, SystemRunner,
    install, log_tail, restart, spec_for, start, status, stop, uninstall,
};
use clap::Subcommand;
use serde_json::json;

use crate::commands::{clean, print_json};
use crate::exit;

#[derive(Debug, Subcommand)]
pub enum ServiceCommand {
    /// Install and start the connector as a per-user service (launchd on
    /// macOS, systemd --user on Linux). Safe to run again.
    Install {
        /// Also copy this environment variable's current value into the
        /// service (repeat for more), such as the variable `api_key_env`
        /// names in connector.toml. The unit file is owner-only, but the
        /// value is stored in it in clear.
        #[arg(long = "env", value_name = "NAME")]
        env: Vec<String>,
        /// Write the unit but do not load or start it.
        #[arg(long)]
        no_start: bool,
    },
    /// Stop the service and remove its unit (only one this command wrote).
    Uninstall,
    /// Show whether the service is installed and running.
    Status,
    /// Start the installed service (nothing to do if it runs).
    Start,
    /// Stop the installed service and wait until it has stopped. It stays
    /// installed and stopped until `start`, or until the service manager
    /// starts it again (macOS: your next login; Linux: when your user
    /// manager starts, that is a login with no other session, or boot with
    /// lingering on); `uninstall` keeps it off.
    Stop,
    /// Stop the installed service (waiting) and start it again; this also
    /// picks up a unit that `install --no-start` changed.
    Restart,
    /// Print the last lines of the service's log (control characters
    /// escaped, at most 8 KiB).
    Log {
        /// How many lines, at most.
        #[arg(long, value_name = "N", default_value_t = 50,
              value_parser = clap::value_parser!(u32).range(1..=10_000))]
        lines: u32,
    },
}

/// The `batonly connector service` command.
pub fn run(dir: &Path, command: &ServiceCommand, json: bool) -> u8 {
    // C79: a service turns sharing on at every sign-in, where nobody can
    // answer: the Beta Terms are asked about here first, at a terminal,
    // and without one these refuse.
    let just_agreed = if matches!(
        command,
        ServiceCommand::Install { .. } | ServiceCommand::Start | ServiceCommand::Restart
    ) {
        match crate::terms::before_sharing(true) {
            Ok(just) => just,
            Err(code) => return code,
        }
    } else {
        false
    };
    match command {
        ServiceCommand::Install {
            env: vars,
            no_start,
        } => with_env(json, |env| {
            let spec = install_spec(dir, vars)?;
            if daemon::is_running(dir) && !*no_start {
                env.say(
                    "Note: a connector is already running on this data directory; the service's connector starts once it stops (a terminal `batonly connector run`: press Ctrl-C).",
                );
            }
            for (k, v) in &spec.env {
                if k == "PATH" {
                    env.say(format!("Environment: PATH={}", clean(v)));
                } else if vars.contains(k) {
                    env.say(format!("Environment: {k} (copied, value not shown)"));
                } else {
                    env.say(format!("Environment: {k}={}", clean(v)));
                }
            }
            env.say(if env.platform == Platform::Windows {
                format!(
                    "Runs: {} --data-dir {}",
                    spec.exe
                        .with_file_name(batonly_connector::service::WINDOWLESS)
                        .display(),
                    spec.data_dir.display()
                )
            } else {
                format!(
                    "Runs: {} connector run --data-dir {}",
                    spec.exe.display(),
                    spec.data_dir.display()
                )
            });
            install(env, &spec, *no_start)
                .map(|()| json!({"installed": true}))
                .map_err(|e| e.to_string())
        }),
        ServiceCommand::Uninstall => with_env(json, |env| {
            uninstall(env)
                .map(|()| json!({"installed": false}))
                .map_err(|e| e.to_string())
        }),
        ServiceCommand::Status => with_env(json, |env| {
            status(env)
                .map(|s| {
                    if !json {
                        print_status(&s, dir);
                    }
                    serde_json::to_value(&s).unwrap_or_default()
                })
                .map_err(|e| e.to_string())
        }),
        ServiceCommand::Start => with_env(json, |env| action(start(env, dir))),
        ServiceCommand::Stop => with_env(json, |env| action(stop(env, dir))),
        // `restart` is the command the terms refusal names: with no service
        // installed, a "yes" just given was saved, and that is said, not a
        // failure (Dee, 15 Dec 2026).
        ServiceCommand::Restart => with_env(json, |env| match restart(env, dir) {
            Err(e) if just_agreed && e.code == ServiceErrorCode::NotInstalled => {
                if !json {
                    println!("{}", batonly_connector::terms::SAVED_NO_SERVICE);
                }
                Ok(json!({"action": "none", "terms": "saved", "installed": false}))
            }
            r => action(r),
        }),
        // The log needs no service manager: it is a file in the data
        // directory.
        ServiceCommand::Log { lines } => print_log(dir, *lines, json),
    }
}

/// What came of starting sharing again after the AI key was saved or
/// removed from the terminal (C102), as the app's `ai_key::Restart`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Restart {
    /// No connector runs on the data directory: it reads the key file at
    /// its next start.
    NotOn,
    /// The service was started again: it reads the key file anew.
    Done,
    /// A connector runs and could not be started again (no service of
    /// ours for a connector run by hand, no service manager, a restart that
    /// failed): it keeps the key it read at its start until it stops.
    Failed,
}

/// Start sharing again when a connector runs on `dir`, so it reads the key
/// file anew, with no question: the owner's command asked for this, as the
/// app's press does (`ai_key::restart_if_on`). Its lines are not printed.
pub(crate) fn restart_if_on(dir: &Path) -> Restart {
    if !daemon::is_running(dir) {
        return Restart::NotOn;
    }
    let Ok(platform) = Platform::current() else {
        return Restart::Failed;
    };
    let Some(home) = batonly_connector::service::service_home().filter(|h| h.is_absolute()) else {
        return Restart::Failed;
    };
    let mut runner = SystemRunner;
    let mut env = Env {
        platform,
        home,
        xdg_config_home: std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
        runner: &mut runner,
        log: Vec::new(),
    };
    match restart(&mut env, dir) {
        Ok(_) => Restart::Done,
        Err(_) => Restart::Failed,
    }
}

/// Run `f` against this computer's service manager, then print its
/// lines and result (`--json`: the lines on stderr, the result on stdout).
fn with_env(
    json: bool,
    f: impl FnOnce(&mut Env<'_, SystemRunner>) -> Result<serde_json::Value, String>,
) -> u8 {
    let platform = match Platform::current() {
        Ok(p) => p,
        Err(e) => return fail(&e.to_string()),
    };
    // `%USERPROFILE%` on Windows, which sets no `HOME`.
    let Some(home) = batonly_connector::service::service_home().filter(|h| h.is_absolute()) else {
        return fail("$HOME is not set to an absolute path");
    };
    let mut runner = SystemRunner;
    let mut env = Env {
        platform,
        home,
        xdg_config_home: std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
        runner: &mut runner,
        log: Vec::new(),
    };
    let result = f(&mut env);
    let lines = std::mem::take(&mut env.log);
    match result {
        Ok(v) => {
            for l in lines {
                if json {
                    eprintln!("{l}");
                } else {
                    println!("{l}");
                }
            }
            if json {
                print_json(&v);
            }
            exit::DONE
        }
        Err(e) => {
            for l in lines {
                eprintln!("{l}");
            }
            fail(&e)
        }
    }
}

/// A start, stop or restart's `--json` result: `{"action": "stopped"}`.
fn action(r: Result<Action, ServiceError>) -> Result<serde_json::Value, String> {
    r.map(|a| json!({"action": a.as_str()}))
        .map_err(|e| e.to_string())
}

/// `batonly connector service log`: the lines, or `--json`
/// `{"log": path, "lines": [...]}`.
fn print_log(dir: &Path, lines: u32, json: bool) -> u8 {
    let log = batonly_connector::service::log_path(dir);
    match log_tail(dir, usize::try_from(lines).unwrap_or(usize::MAX)) {
        Ok(tail) => {
            if json {
                print_json(&json!({"log": log.to_string_lossy(), "lines": tail}));
            } else if tail.is_empty() {
                println!("No log lines yet ({}).", clean(&log.to_string_lossy()));
            } else {
                // Escaped by `log_tail` already: one plain line each.
                for l in tail {
                    println!("{l}");
                }
            }
            exit::DONE
        }
        Err(e) => fail(&e.to_string()),
    }
}

/// [`spec_for`] with this executable as the program the service runs, its
/// warnings printed.
fn install_spec(dir: &Path, vars: &[String]) -> Result<ServiceSpec, String> {
    // Absolute, as `spec_for` wants it, also if the system reports the
    // program by a relative path.
    let current = std::env::current_exe()
        .and_then(std::path::absolute)
        .map_err(|e| format!("could not find this batonly executable: {e}"))?;
    let mut warnings = Vec::new();
    let spec = spec_for(dir, &current, vars, &mut warnings);
    for w in warnings {
        eprintln!("warning: {w}");
    }
    spec.map_err(|e| e.to_string())
}

/// The first line of `service status`, the app's words for the state (Dee,
/// 17 Dec 2026, C102): on while a connector runs on the data directory the
/// unit serves (else the one asked about).
pub(crate) fn sharing_line(running: bool) -> &'static str {
    if running {
        "Sharing is on."
    } else {
        "Sharing is off."
    }
}

fn print_status(s: &Status, dir: &Path) {
    // The data directory the unit serves, else the one asked about.
    let served = s
        .data_dir
        .as_deref()
        .map_or_else(|| dir.to_path_buf(), PathBuf::from);
    let running = daemon::is_running(&served);
    println!("{}", sharing_line(running));
    println!("Unit: {}", clean(&s.unit.to_string_lossy()));
    match s.installed {
        "none" => println!("Not installed (`batonly connector service install`)."),
        "foreign" => println!("A file there was not written by batonly."),
        _ => {
            if let Some(d) = &s.data_dir {
                println!("Data directory: {}", clean(d));
            }
            println!(
                "Loaded: {}{}{}",
                if s.loaded { "yes" } else { "no" },
                s.state
                    .as_deref()
                    .map_or_else(String::new, |st| format!(", {}", clean(st))),
                s.pid.map_or_else(String::new, |p| format!(", pid {p}"))
            );
            if let Some(e) = &s.last_exit {
                println!("Last exit: {}", clean(e));
            }
            if s.domains.len() > 1 {
                println!(
                    "Warning: loaded {} times; run `batonly connector service install` (keeps one) or `uninstall` (removes all):",
                    s.domains.len()
                );
                for d in &s.domains {
                    println!(
                        "  {}: {}{}",
                        d.target,
                        d.state.as_deref().map_or("?", |st| st),
                        d.pid.map_or_else(String::new, |p| format!(", pid {p}"))
                    );
                }
            }
            if !s.model_key_in_unit.is_empty() {
                println!(
                    "Warning: the unit still sets {} (the model key, in clear) although connector.toml now reads it from api_key_file: run `batonly connector service install` again without `--env` for it, and unset it in your shell.",
                    s.model_key_in_unit.join(", ")
                );
            }
            if !s.starter_key_in_unit.is_empty() {
                println!(
                    "Warning: the unit still sets {} (a starter key, in clear) although connector.toml now reads it from a file: run `batonly connector service install` again without `--env` for it, and unset it in your shell.",
                    s.starter_key_in_unit.join(", ")
                );
            }
            if let Some(l) = &s.log {
                println!("Log: {}", clean(&l.to_string_lossy()));
            }
        }
    }
    if let Some(e) = &s.error {
        println!("Status unknown: {}", clean(e));
    }
    if running {
        println!(
            "A connector is running on {}.",
            clean(&served.to_string_lossy())
        );
        // C87: OpenClaw's gateway has not answered for a while: the app's line, without its button.
        if let Some(copies) = daemon::gateway_not_answering(&served) {
            println!("{}", daemon::gateway_line(copies));
        }
    }
}

fn fail(msg: &str) -> u8 {
    eprintln!("error: {}", crate::commands::clean_line(msg));
    exit::USAGE
}

// The tests use Unix paths; the service is macOS and Linux only.
#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn install_writes_the_absolute_resolved_provider_folder() {
        // The folder the shared resolver chose (a fresh install's
        // `batonly-provider`) goes into the unit and plist by its absolute
        // path, so a later release with another default can't move a running
        // service.
        let home = tempfile::tempdir().unwrap();
        let chosen = crate::data_dir::provider_dir_in(
            None,
            None,
            home.path(),
            batonly_relay_client::device_dir::has_connector_state,
        )
        .unwrap();
        let c = daemon::config_path(&chosen.root);
        std::fs::create_dir_all(c.parent().unwrap()).unwrap();
        std::fs::write(
            &c,
            "[runtime]\nkind = \"openclaw\"\ngateway_url = \"http://127.0.0.1:18789\"\n[[agents]]\nid = \"a\"\n",
        )
        .unwrap();
        let spec = install_spec(&chosen.root, &[]).unwrap();
        assert!(spec.data_dir.is_absolute());
        assert_eq!(
            spec.data_dir.file_name().unwrap(),
            batonly_relay_client::device_dir::PROVIDER_DIR_NAME
        );
        let shown = spec.data_dir.to_string_lossy().into_owned();
        assert!(spec.systemd_unit().contains(&shown), "unit");
        assert!(spec.launchd_plist().contains(&shown), "plist");
        // A connector kept in the old root installs that folder, unmoved.
        let old = home.path().join(".config").join("batonly");
        let oc = daemon::config_path(&old);
        std::fs::create_dir_all(oc.parent().unwrap()).unwrap();
        std::fs::rename(&c, &oc).unwrap();
        let chosen = crate::data_dir::provider_dir_in(
            None,
            None,
            home.path(),
            batonly_relay_client::device_dir::has_connector_state,
        )
        .unwrap();
        let spec = install_spec(&chosen.root, &[]).unwrap();
        assert_eq!(spec.data_dir, old);
    }
}
