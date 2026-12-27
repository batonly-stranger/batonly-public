//! Connection churn against a relay, logging every disconnect with its
//! cause (#181).
//!
//! ```text
//! cargo run -p batonly-relay --example relay_churn -- \
//!     <wss://host:port/v1/ws> [--minutes N] [--devices N] [--ca cert.pem] [--ping-only]
//! ```
//!
//! Each throwaway device connects like the connector (push mode, a ping
//! every 25 s, a dead connection after 60 s of silence) and holds the
//! connection for a random 20 to 180 s. It then ends it one of three ways,
//! at random: a normal close, a drop without a close (a killed process), or
//! a second connection for the same device (the relay closes the first).
//! Unless `--ping-only`, it also sends `peers.list` every few seconds under
//! a random timeout of a few ms, cancelling requests mid-write as a
//! `select!` or `timeout` would. Every connect and disconnect is logged
//! with a timestamp and the client's classification of the cause.
//!
//! `--ping-only` sends nothing but `auth`, pings and the final
//! `device.purge`: safe against a shared relay. `--ca` trusts a self-signed
//! certificate (a local relay); otherwise the platform's roots are used.
//! At the end, or on Ctrl-C, each device is purged; a second Ctrl-C quits
//! at once and leaves the devices on the relay.

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use batonly_core::elog;
use batonly_relay_client::client::{Client, ClientError, DisconnectCause, Options};
use batonly_relay_client::frames::Mode;
use ed25519_dalek::SigningKey;
use tokio::time::{Instant, sleep, timeout};

const PING: Duration = Duration::from_secs(25);
const SILENT_FOR: Duration = Duration::from_secs(60);
const STEP: Duration = Duration::from_secs(30);

struct Rng(u64);

impl Rng {
    fn new() -> Self {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).expect("system randomness");
        Self(u64::from_le_bytes(b) | 1)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}

fn throwaway_key() -> SigningKey {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("system randomness");
    SigningKey::from_bytes(&seed)
}

#[derive(Clone)]
struct Run {
    url: String,
    opts: Options,
    until: Instant,
    ping_only: bool,
    /// Set on Ctrl-C: end now, and purge.
    stop: tokio::sync::watch::Receiver<bool>,
}

impl Run {
    fn over(&self) -> bool {
        Instant::now() >= self.until || *self.stop.borrow()
    }
}

/// How a held connection ended.
enum End {
    /// The relay or the network ended it.
    Lost,
    /// Time to end it on purpose.
    Done,
}

async fn hold(run: &Run, n: usize, c: &mut Client, rng: &mut Rng, for_: Duration) -> End {
    let end = (Instant::now() + for_).min(run.until);
    let mut stop = run.stop.clone();
    let mut ping = tokio::time::interval(PING);
    ping.tick().await;
    let mut poke = tokio::time::interval(Duration::from_secs(3));
    poke.tick().await;
    loop {
        let lost = tokio::select! {
            () = tokio::time::sleep_until(end) => return End::Done,
            Ok(()) = stop.changed() => return End::Done,
            e = c.next_event() => match e {
                Ok(_) => continue,
                Err(e) => c.disconnect_cause(&e),
            },
            _ = ping.tick() => {
                let silent = c.last_heard().elapsed();
                if silent >= SILENT_FOR {
                    DisconnectCause::PingTimeout(silent)
                } else if let Err(e) = c.ping().await {
                    c.disconnect_cause(&e)
                } else {
                    continue;
                }
            }
            _ = poke.tick(), if !run.ping_only => {
                let wait = Duration::from_millis(rng.below(8));
                match timeout(wait, c.peers_list()).await {
                    Ok(Err(e)) if e.code().is_none() => c.disconnect_cause(&e),
                    _ => continue,
                }
            }
        };
        elog!("device {n}: disconnected: {}", c.disconnect_report(&lost));
        return End::Lost;
    }
}

async fn connect(run: &Run, n: usize, key: &SigningKey) -> Option<Client> {
    match timeout(STEP, Client::connect(&run.url, key, &run.opts)).await {
        Ok(Ok((c, _))) => {
            elog!(
                "device {n}: connected ({})",
                c.tls_summary().unwrap_or_else(|| "no TLS".to_owned())
            );
            Some(c)
        }
        Ok(Err(e)) => {
            elog!(
                "device {n}: could not connect: {e} (cause={})",
                DisconnectCause::of(&e)
            );
            None
        }
        Err(_) => {
            elog!("device {n}: could not connect: timed out");
            None
        }
    }
}

async fn device(run: Run, n: usize) -> (u32, u32) {
    let key = throwaway_key();
    let mut rng = Rng::new();
    let (mut connects, mut lost) = (0u32, 0u32);
    let mut current: Option<Client> = None;
    while !run.over() {
        let mut c = if let Some(c) = current.take() {
            c
        } else {
            let Some(c) = connect(&run, n, &key).await else {
                sleep(Duration::from_secs(5)).await;
                continue;
            };
            connects += 1;
            c
        };
        let for_ = Duration::from_secs(20 + rng.below(160));
        match hold(&run, n, &mut c, &mut rng, for_).await {
            End::Lost => {
                lost += 1;
                sleep(Duration::from_millis(250)).await;
            }
            End::Done if run.over() => current = Some(c),
            End::Done => match rng.below(3) {
                0 => {
                    elog!("device {n}: closing normally");
                    c.close().await;
                }
                1 => {
                    elog!("device {n}: dropping without a close");
                    drop(c);
                }
                _ => {
                    elog!("device {n}: connecting again (the relay replaces the old one)");
                    let newer = connect(&run, n, &key).await;
                    if newer.is_some() {
                        connects += 1;
                    }
                    // The old one should now see the relay's close.
                    match timeout(Duration::from_secs(10), c.closed()).await {
                        Ok(code) => {
                            elog!("device {n}: old connection closed by the relay ({code:?})");
                        }
                        Err(_) => elog!("device {n}: old connection: no close within 10 s"),
                    }
                    current = newer;
                }
            },
        }
    }
    // Purge the throwaway device.
    let c = match current {
        Some(c) => Some(c),
        None => connect(&run, n, &key).await,
    };
    if let Some(c) = c {
        match timeout(STEP, c.purge()).await {
            Ok(Ok(()) | Err(ClientError::Closed(_))) => elog!("device {n}: purged"),
            Ok(Err(e)) => elog!("device {n}: purge failed: {e}"),
            Err(_) => elog!("device {n}: purge: no answer"),
        }
    }
    (connects, lost)
}

fn tls_trusting(path: &str) -> Result<Arc<rustls::ClientConfig>, String> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(path).map_err(|e| format!("{path}: {e}"))? {
        roots
            .add(cert.map_err(|e| format!("{path}: {e}"))?)
            .map_err(|e| format!("{path}: {e}"))?;
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Arc::new(config))
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(url) = args.next() else {
        eprintln!(
            "usage: relay_churn <wss://host:port/v1/ws> [--minutes N] [--devices N] [--ca cert.pem] [--ping-only]"
        );
        return ExitCode::from(2);
    };
    let (mut minutes, mut devices, mut ca, mut ping_only) = (10u64, 2usize, None, false);
    while let Some(a) = args.next() {
        let mut value = || args.next().unwrap_or_default();
        match a.as_str() {
            "--minutes" => minutes = value().parse().unwrap_or(minutes),
            "--devices" => devices = value().parse().unwrap_or(devices),
            "--ca" => ca = Some(value()),
            "--ping-only" => ping_only = true,
            other => {
                eprintln!("unknown argument {other}");
                return ExitCode::from(2);
            }
        }
    }
    let tls = match ca.as_deref().map(tls_trusting).transpose() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let (stop_tx, stop) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            elog!("churn: interrupted; purging the devices (Ctrl-C again to quit now)");
            let _ = stop_tx.send(true);
            if tokio::signal::ctrl_c().await.is_ok() {
                elog!("churn: quitting without purging");
                std::process::exit(130);
            }
        }
    });
    let run = Run {
        url,
        opts: Options {
            mode: Mode::Push,
            tls,
            ..Options::default()
        },
        until: Instant::now() + Duration::from_secs(minutes * 60),
        ping_only,
        stop,
    };
    elog!(
        "churn: {devices} device(s) for {minutes} min against {}{}",
        run.url,
        if ping_only { " (ping only)" } else { "" }
    );
    let tasks: Vec<_> = (0..devices)
        .map(|n| tokio::spawn(device(run.clone(), n)))
        .collect();
    let (mut connects, mut lost) = (0, 0);
    for t in tasks {
        if let Ok((c, l)) = t.await {
            connects += c;
            lost += l;
        }
    }
    elog!("churn: done: {connects} connection(s), {lost} lost unexpectedly");
    ExitCode::SUCCESS
}
