//! `batonly-proxy`: run the Mode 2 proxy by hand, for manual testing.
//!
//! Reads A's key from the environment variable named by `--key-env`
//! (default `BATONLY_PROXY_KEY`), never from a file or the command line,
//! starts one session with an ephemeral signing key and placeholder task
//! IDs, prints the base URL and per-task secret on stderr, and prints each
//! usage record as one JSON line on stdout. Ctrl-C stops the session and
//! prints the final record.

use std::process::ExitCode;

use batonly_core::grant::Caps;
use batonly_core::types::DeviceId;
use batonly_proxy::{
    Credential, OPENROUTER_BASE_URL, Proxy, ProxyConfig, Secret, SessionEvent, SessionParams,
    TaskRef,
};
use clap::Parser;
use ed25519_dalek::SigningKey;

#[derive(Parser)]
#[command(version, about = "Batonly Mode 2 proxy (manual testing)")]
struct Args {
    /// Loopback port (0 picks one).
    #[arg(long, default_value_t = 0)]
    port: u16,
    /// Upstream OpenAI-compatible base URL.
    #[arg(long, default_value = OPENROUTER_BASE_URL)]
    upstream: String,
    /// Environment variable holding A's model key.
    #[arg(long, default_value = "BATONLY_PROXY_KEY")]
    key_env: String,
    /// Spend cap in USD, as a decimal string.
    #[arg(long, default_value = "0.01")]
    spend_usd: String,
    /// Turn cap (upstream requests).
    #[arg(long)]
    turns: Option<u64>,
    /// Wall-clock cap in seconds.
    #[arg(long)]
    wall_clock_s: Option<u64>,
}

fn random_key() -> SigningKey {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("OS random number generator");
    SigningKey::from_bytes(&seed)
}

#[tokio::main]
async fn main() -> ExitCode {
    batonly_core::panic_hook::install_location_only();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "batonly_proxy=info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let args = Args::parse();
    let Ok(key) = std::env::var(&args.key_env) else {
        eprintln!("set {} to the model key", args.key_env);
        return ExitCode::FAILURE;
    };
    let Ok(spend) = args.spend_usd.parse() else {
        eprintln!("--spend-usd must be a decimal string such as 0.01");
        return ExitCode::FAILURE;
    };
    let proxy = match Proxy::bind(ProxyConfig {
        port: args.port,
        upstream_base_url: args.upstream,
        ..ProxyConfig::default()
    })
    .await
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let requester = DeviceId::from_verifying_key(&random_key().verifying_key());
    let params = SessionParams {
        task: TaskRef {
            requester,
            grant_id: "019a7a3e-4000-7000-8000-000000000001"
                .parse()
                .expect("valid UUIDv7"),
            task_id: "tsk_manual".into(),
            context_id: "ctx_manual".into(),
            attempt: 1,
        },
        credential: Credential {
            api_key: Secret::new(key),
            expires_at: None,
        },
        payer: batonly_proxy::Payer::Requester,
        caps: Caps {
            spend_usd: Some(spend),
            wall_clock_s: args.wall_clock_s,
            turns: args.turns,
        },
        started_at: None,
        signer: random_key(),
        prior: batonly_proxy::UsageTotals::default(),
        prior_seq: 0,
        upstream_base_url: None,
        model: None,
        end_on_byok: false,
        starter: false,
    };
    let (session, mut events) = match proxy.start_session(params) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!("base URL: {}", session.base_url());
    eprintln!("per-task secret: {}", session.secret().expose());
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            ev = events.recv() => match ev {
                Some(SessionEvent::Usage(r)) => {
                    println!("{}", r.document);
                    if r.is_final { break; }
                }
                Some(SessionEvent::CapHit(reason)) => eprintln!("cap hit: {reason}"),
                Some(SessionEvent::Ended(cause)) => eprintln!("proxy ended the task: {cause:?}"),
                Some(SessionEvent::Privacy(p)) => eprintln!("privacy event: {} {}", p.code(), p.params()),
                Some(SessionEvent::StarterKeyFailed(reason, status)) => eprintln!("starter key refused ({status}): {reason}"),
                Some(SessionEvent::FriendsKeyFailed(cause, status)) => eprintln!("owner's key refused ({status}): {}", cause.code()),
                Some(SessionEvent::FriendsServed) => eprintln!("owner's key answered a friend's card"),
                None => break,
            },
        }
    }
    let last = session.stop(None).await;
    println!("{}", last.document);
    proxy.shutdown().await;
    ExitCode::SUCCESS
}
