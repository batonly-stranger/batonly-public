//! Batonly relay: end-to-end encrypted mailbox with store-and-forward delivery.
//!
//! ```text
//! batonly-relay serve --listen 127.0.0.1:8443 --db relay.db
//! batonly-relay serve --config /etc/batonly-relay.toml
//! ```
//!
//! Settings come from the config file, then environment variables
//! (`BATONLY_RELAY_*`), then flags; later ones win.
//!
//! Blob store credentials (`[blobs] backend = "s3"`, #12) are best given as
//! `BATONLY_RELAY_S3_ACCESS_KEY_ID` and `BATONLY_RELAY_S3_SECRET_ACCESS_KEY`
//! rather than in the file; they override it, and are never logged. The
//! bucket MUST have a lifecycle rule expiring every object after
//! `limits.blob_max_ttl` plus a day (8 days by default): it is the backstop
//! for an upload that outlives the sweeper's deletes (relay.md § Blobs).
//!
//! Logging: `BATONLY_RELAY_LOG` takes an `EnvFilter` directive; the default
//! is `warn,batonly_relay=info`. The relay's own messages never carry device
//! IDs, IP addresses or frame contents. Do not turn on `debug` or `trace` for
//! dependencies (hyper, tungstenite, rustls) on a production relay: their
//! debug output can include connection details the relay is meant to keep
//! out of logs. Every `timeouts.stats_ms` (5 minutes by default) the relay
//! logs one `stats` line of counters (`batonly_relay::stats` target).
//! Colours are used only when stderr is a terminal, so journald gets plain
//! text.
//!
//! Behind Cloudflare, set `[proxy] trusted = "cloudflare"` so per-IP limits
//! and the connection log use `CF-Connecting-IP`, believed only from
//! Cloudflare's own addresses (see `batonly_relay::proxy`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use batonly_relay::config::{Config, TlsConfig};
use batonly_relay::mailbox::{Mailbox, MemoryMailbox, SqliteMailbox};
use batonly_relay_client::clock::SystemClock;
use clap::{Parser, Subcommand};

/// Run the Batonly relay.
#[derive(Debug, Parser)]
#[command(name = "batonly-relay", version = batonly_core::VERSION, about)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Serve the relay until SIGINT or SIGTERM.
    Serve(Serve),
    /// Print the owner's usage-vitals summary (funnel, versions, crash
    /// codes). Reads the vitals database; no web page.
    Vitals(VitalsSummary),
}

#[derive(Debug, clap::Args)]
struct VitalsSummary {
    /// The relay's TOML config file: the vitals database is the one it names.
    #[arg(long, env = "BATONLY_RELAY_CONFIG", conflicts_with = "vitals_db")]
    config: Option<PathBuf>,
    /// The vitals database file itself.
    #[arg(long)]
    vitals_db: Option<PathBuf>,
    /// Days to report (the raw rows are kept 90).
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u32).range(1..=90))]
    days: u32,
}

fn vitals_summary(v: &VitalsSummary) -> Result<String, String> {
    let path = match (&v.vitals_db, &v.config) {
        (Some(p), _) => p.clone(),
        (None, Some(c)) => {
            let cfg = Config::from_file(c).map_err(|e| e.to_string())?;
            cfg.vitals
                .path(cfg.db.as_deref())
                .ok_or("the config has no database file, so no vitals file to read")?
        }
        (None, None) => return Err("pass --config or --vitals-db".to_owned()),
    };
    if !path.exists() {
        return Err(format!("{} does not exist", path.display()));
    }
    let now = batonly_relay_client::clock::Clock::now_ms(&SystemClock) / 1000;
    batonly_relay::vitals::summary(&path, now, v.days).map_err(|e| e.to_string())
}

#[derive(Debug, clap::Args)]
struct Serve {
    /// TOML config file.
    #[arg(long, env = "BATONLY_RELAY_CONFIG")]
    config: Option<PathBuf>,
    /// Address to listen on.
    #[arg(long, env = "BATONLY_RELAY_LISTEN")]
    listen: Option<SocketAddr>,
    /// SQLite database file.
    #[arg(long, env = "BATONLY_RELAY_DB")]
    db: Option<PathBuf>,
    /// Keep the mailbox in memory (nothing survives a restart). For trying the relay out.
    #[arg(long, conflicts_with = "db")]
    in_memory: bool,
    /// Host name clients dial, which they sign in `auth`.
    #[arg(long, env = "BATONLY_RELAY_ID")]
    relay_id: Option<String>,
    /// TLS certificate chain, PEM.
    #[arg(long, env = "BATONLY_RELAY_TLS_CERT", requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    /// TLS private key, PEM.
    #[arg(long, env = "BATONLY_RELAY_TLS_KEY", requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// Plain ws:// behind a TLS-terminating proxy on the same host: the
    /// client IP is the last X-Forwarded-For entry, and --listen must be
    /// a loopback address.
    #[arg(long, env = "BATONLY_RELAY_BEHIND_PROXY")]
    behind_proxy: bool,
}

fn config(s: &Serve) -> Result<Config, String> {
    let mut c = match &s.config {
        Some(p) => Config::from_file(p).map_err(|e| e.to_string())?,
        None => Config::default(),
    };
    if let Some(l) = s.listen {
        c.listen = l;
    }
    if let Some(d) = &s.db {
        c.db = Some(d.clone());
    }
    if s.in_memory {
        c.db = None;
    }
    if let Some(r) = &s.relay_id {
        c.relay_id.clone_from(r);
    }
    if let (Some(cert), Some(key)) = (&s.tls_cert, &s.tls_key) {
        c.tls = Some(TlsConfig {
            cert: cert.clone(),
            key: key.clone(),
        });
    }
    if s.behind_proxy {
        c.behind_proxy = true;
    }
    if let Ok(v) = std::env::var("BATONLY_RELAY_S3_ACCESS_KEY_ID") {
        c.blobs.s3.access_key_id = v;
    }
    if let Ok(v) = std::env::var("BATONLY_RELAY_S3_SECRET_ACCESS_KEY") {
        c.blobs.s3.secret_access_key = batonly_relay::config::Secret::new(v);
    }
    if c.db.is_none() && !s.in_memory {
        return Err("set --db (or db in the config file), or pass --in-memory".to_owned());
    }
    c.validate().map_err(|e| e.to_string())?;
    Ok(c)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = term => {}
    }
}

async fn serve(s: Serve) -> Result<(), String> {
    let c = config(&s)?;
    let mailbox: Arc<dyn Mailbox> = match &c.db {
        Some(p) => Arc::new(SqliteMailbox::open(p).map_err(|e| e.to_string())?),
        None => Arc::new(MemoryMailbox::new()),
    };
    let running = batonly_relay::start(c, mailbox, Arc::new(SystemClock))
        .await
        .map_err(|e| e.to_string())?;
    running
        .run_until(shutdown_signal())
        .await
        .map_err(|e| e.to_string())?;
    tracing::info!("relay stopped");
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Some(Command::Vitals(v)) = &cli.command {
        return match vitals_summary(v) {
            Ok(text) => {
                print!("{text}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("batonly-relay: {e}");
                ExitCode::FAILURE
            }
        };
    }
    let Some(Command::Serve(s)) = cli.command else {
        println!(
            "batonly-relay {}: run `batonly-relay serve --help`",
            batonly_core::VERSION
        );
        return ExitCode::SUCCESS;
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("BATONLY_RELAY_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn,batonly_relay=info")),
        )
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_writer(std::io::stderr)
        .init();
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("batonly-relay: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(serve(s)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("batonly-relay: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn flags_override_file_and_db_is_required() {
        let cli =
            Cli::try_parse_from(["batonly-relay", "serve", "--listen", "127.0.0.1:9999"]).unwrap();
        let Some(Command::Serve(s)) = cli.command else {
            panic!()
        };
        assert!(config(&s).is_err(), "no --db");
        let cli = Cli::try_parse_from([
            "batonly-relay",
            "serve",
            "--listen",
            "127.0.0.1:9999",
            "--db",
            "x.db",
            "--relay-id",
            "r.example",
        ])
        .unwrap();
        let Some(Command::Serve(s)) = cli.command else {
            panic!()
        };
        let c = config(&s).unwrap();
        assert_eq!(c.listen.port(), 9999);
        assert_eq!(c.relay_id, "r.example");
    }
}
