//! The Prometheus metrics endpoint (#38): `GET /metrics` in the text
//! exposition format, on its own loopback listener (`[metrics] listen`).
//!
//! It is never routed on the public listener, and [`crate::config`] refuses
//! a non-loopback `metrics.listen`, so only someone on the relay's host can
//! read it. Every metric is a relay-wide aggregate. The only labels are
//! `version` (the build), `state` (`authed`, `stream` or `preauth` for
//! connections; `waiting` or `attached` for streams) and `bucket` (a
//! rate-limit name from [`BUCKETS`]): never a device ID, IP address, envelope
//! or frame field, so the metadata minimisation rules of relay.md § What the
//! relay can and cannot see hold for anything that scrapes it.

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::Router;
use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::blob::BlobIndex;
use crate::mailbox::{Mailbox, MailboxTotals};
use crate::server::{Shared, stopped};

/// Rate-limit buckets, the values of the `bucket` label on
/// `batonly_relay_rate_limited_total`. `other` catches a refusal whose
/// message is not in [`bucket_of`] (a test checks there is none).
pub const BUCKETS: [&str; 16] = [
    "push",
    "fetch",
    "ack",
    "pair_open",
    "blob_ops",
    "control_ops",
    "auth_per_device",
    "new_devices_per_ip",
    "browser_new_devices_per_ip",
    "dedup_per_sender",
    "preauth_per_ip",
    "upgrades_per_ip",
    "blob_transfers_per_device",
    "stream_open",
    "stream_opens_per_peer",
    "other",
];

/// The [`BUCKETS`] index of a `relay.rate_limited` refusal, from the
/// message the relay sends with it. The messages are the relay's own
/// constants, one per bucket.
#[must_use]
pub fn bucket_of(message: &str) -> usize {
    let name = match message {
        "push rate limit" => "push",
        "fetch rate limit" => "fetch",
        "ack rate limit" => "ack",
        "pair.open rate limit" => "pair_open",
        "blob rate limit" => "blob_ops",
        "control operation rate limit" => "control_ops",
        "too many connections for this device" => "auth_per_device",
        "too many new devices from this address" => "new_devices_per_ip",
        "too many new browser devices from this address" => "browser_new_devices_per_ip",
        "too many recent envelopes from this device" => "dedup_per_sender",
        "too many unauthenticated connections from this address" => "preauth_per_ip",
        "too many connections from this address" => "upgrades_per_ip",
        "too many blob transfers for this device" => "blob_transfers_per_device",
        "too many open streams for this device" => "stream_open",
        "too many stream opens" => "stream_opens_per_peer",
        _ => "other",
    };
    BUCKETS
        .iter()
        .position(|b| *b == name)
        .unwrap_or(BUCKETS.len() - 1)
}

/// Start serving `/metrics` on `tcp` until `stop` holds `true`.
pub(crate) fn serve(
    tcp: TcpListener,
    shared: Arc<Shared>,
    mut stop: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let app = Router::new()
        .route("/metrics", get(metrics))
        .with_state(shared);
    tokio::spawn(async move {
        let r = axum::serve(tcp, app)
            .with_graceful_shutdown(async move { stopped(&mut stop).await })
            .await;
        if let Err(e) = r {
            tracing::warn!("metrics listener stopped: {e}");
        }
    })
}

async fn metrics(State(shared): State<Arc<Shared>>) -> Response {
    let mailbox = shared.mb(Mailbox::totals).await.ok();
    let blobs = match shared.bi(BlobIndex::totals).await {
        None => BlobTotals::Off,
        Some(Ok((items, bytes))) => BlobTotals::Read { items, bytes },
        Some(Err(_)) => BlobTotals::Failed,
    };
    let body = render(&shared, mailbox, blobs);
    (
        [
            (
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

/// The blob totals for one scrape.
#[derive(Debug, Clone, Copy)]
pub(crate) enum BlobTotals {
    /// Blobs are off: no blob metrics.
    Off,
    /// The blob index could not be read.
    Failed,
    /// Records and ciphertext bytes held.
    Read { items: u64, bytes: u64 },
}

/// A Prometheus text exposition being written.
struct Out(String);

impl Out {
    fn head(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {help}");
        let _ = writeln!(self.0, "# TYPE {name} {kind}");
    }

    fn gauge(&mut self, name: &str, help: &str, v: u64) {
        self.head(name, "gauge", help);
        let _ = writeln!(self.0, "{name} {v}");
    }

    fn counter(&mut self, name: &str, help: &str, c: &AtomicU64) {
        self.head(name, "counter", help);
        let _ = writeln!(self.0, "{name} {}", c.load(Ordering::Relaxed));
    }
}

/// A label value, escaped as the text format requires.
fn label(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// The exposition. `mailbox` is `None` when reading the totals failed (the
/// `_stats_ok` gauge says so).
pub(crate) fn render(shared: &Shared, mailbox: Option<MailboxTotals>, blobs: BlobTotals) -> String {
    let mut o = Out(String::with_capacity(4096));
    process(&mut o, shared);
    traffic(&mut o, shared);
    storage(&mut o, shared, mailbox, blobs);
    o.0
}

/// Build, uptime, health and live connections.
fn process(o: &mut Out, shared: &Shared) {
    o.head(
        "batonly_relay_build_info",
        "gauge",
        "The relay build; always 1.",
    );
    let _ = writeln!(
        o.0,
        "batonly_relay_build_info{{version=\"{}\"}} 1",
        label(batonly_core::VERSION)
    );
    o.head(
        "batonly_relay_uptime_seconds",
        "gauge",
        "Seconds since the relay started.",
    );
    let _ = writeln!(
        o.0,
        "batonly_relay_uptime_seconds {:.3}",
        shared.stats.started.elapsed().as_secs_f64()
    );
    o.gauge(
        "batonly_relay_healthy",
        "1 while the last mailbox sweep worked (what /health answers), else 0.",
        u64::from(shared.healthy.load(Ordering::Relaxed)),
    );
    // `active` counts every upgraded WebSocket; `online` the authenticated
    // devices among them.
    let active = shared.active.load(Ordering::SeqCst) as u64;
    let online = shared.online().len() as u64;
    let streams = shared.stats.streams_authed.load(Ordering::Relaxed);
    o.head(
        "batonly_relay_connections",
        "gauge",
        "Open WebSocket connections: authed (a device's mailbox connection), stream (an authenticated /v1/stream connection) or preauth (not yet authenticated, or replaced).",
    );
    let _ = writeln!(
        o.0,
        "batonly_relay_connections{{state=\"authed\"}} {online}"
    );
    let _ = writeln!(
        o.0,
        "batonly_relay_connections{{state=\"stream\"}} {streams}"
    );
    let _ = writeln!(
        o.0,
        "batonly_relay_connections{{state=\"preauth\"}} {}",
        active.saturating_sub(online).saturating_sub(streams)
    );
    let (waiting, attached) = shared.streams().counts();
    o.head(
        "batonly_relay_streams",
        "gauge",
        "Stream connections after stream.open: waiting (for the peer, first or after a detach) or attached.",
    );
    let _ = writeln!(o.0, "batonly_relay_streams{{state=\"waiting\"}} {waiting}");
    let _ = writeln!(
        o.0,
        "batonly_relay_streams{{state=\"attached\"}} {attached}"
    );
}

/// Counters since start.
fn traffic(o: &mut Out, shared: &Shared) {
    let s = &shared.stats;
    o.counter(
        "batonly_relay_websocket_upgrades_total",
        "WebSocket upgrades accepted since start.",
        &s.connections,
    );
    o.counter(
        "batonly_relay_auths_total",
        "Successful auths since start.",
        &s.auths,
    );
    o.counter(
        "batonly_relay_auth_failures_total",
        "Auths refused with relay.auth_failed (bad signature, relay ID or time) since start.",
        &s.auth_failures,
    );
    o.counter(
        "batonly_relay_envelopes_pushed_total",
        "Envelopes accepted into a mailbox since start (duplicates not counted).",
        &s.envelopes_stored,
    );
    o.counter(
        "batonly_relay_items_delivered_total",
        "Mailbox items (envelopes and notices) sent to recipients since start; a redelivery counts again.",
        &s.items_delivered,
    );
    o.counter(
        "batonly_relay_envelopes_expired_total",
        "Envelopes that expired unacked since start.",
        &s.envelopes_expired,
    );
    o.counter(
        "batonly_relay_refused_total",
        "err answers of any code since start.",
        &s.refused,
    );
    o.counter(
        "batonly_relay_origins_refused_total",
        "WebSocket upgrades refused with 403 for an Origin not in browser.origins since start.",
        &s.origins_refused,
    );
    o.counter(
        "batonly_relay_browser_devices_removed_total",
        "Browser devices removed by the cleanup (on no allowlist for 14 days, or not signed in for 180 days) since start.",
        &s.browser_devices_removed,
    );
    o.counter(
        "batonly_relay_app_devices_removed_total",
        "Devices of the apps removed after 12 months without a sign-in (APP_SILENT_DAYS) since start.",
        &s.app_devices_removed,
    );
    o.head(
        "batonly_relay_rate_limited_total",
        "counter",
        "Requests refused by a rate limit since start, by bucket.",
    );
    for (b, c) in BUCKETS.iter().zip(&s.rate_limited_by) {
        let _ = writeln!(
            o.0,
            "batonly_relay_rate_limited_total{{bucket=\"{b}\"}} {}",
            c.load(Ordering::Relaxed)
        );
    }
    o.counter(
        "batonly_relay_stream_opens_total",
        "stream.open requests accepted since start.",
        &s.stream_opens,
    );
    o.counter(
        "batonly_relay_stream_attaches_total",
        "Stream pairings (stream.attached to both ends) since start.",
        &s.stream_attaches,
    );
    o.counter(
        "batonly_relay_stream_timeouts_total",
        "Stream connections closed with relay.stream_timeout since start.",
        &s.stream_timeouts,
    );
    o.counter(
        "batonly_relay_stream_bytes_total",
        "Stream bytes forwarded since start, both directions.",
        &s.stream_bytes,
    );
    o.counter(
        "batonly_relay_internal_errors_total",
        "Storage errors (mailbox, blob index, sweeps) since start.",
        &s.internal_errors,
    );
    o.head(
        "batonly_relay_unreadable_items_dropped_total",
        "counter",
        "Stored mailbox items dropped since start because they could no longer be read.",
    );
    let _ = writeln!(
        o.0,
        "batonly_relay_unreadable_items_dropped_total {}",
        shared.mailbox.dropped_unreadable()
    );
}

/// Mailbox and blob totals, with the limits to compare them against.
fn storage(o: &mut Out, shared: &Shared, mailbox: Option<MailboxTotals>, blobs: BlobTotals) {
    let l = &shared.config.limits;
    o.gauge(
        "batonly_relay_mailbox_stats_ok",
        "1 if the mailbox totals were read for this scrape, else 0.",
        u64::from(mailbox.is_some()),
    );
    if let Some(t) = mailbox {
        o.gauge(
            "batonly_relay_mailbox_devices",
            "Devices with a mailbox.",
            t.devices,
        );
        o.gauge(
            "batonly_relay_mailbox_items",
            "Items held across all mailboxes.",
            t.items,
        );
        o.gauge(
            "batonly_relay_mailbox_bytes",
            "Body bytes held across all mailboxes.",
            t.bytes,
        );
        o.gauge(
            "batonly_relay_mailbox_max_items",
            "Items in the fullest mailbox.",
            t.max_items,
        );
        o.gauge(
            "batonly_relay_mailbox_max_bytes",
            "Bytes in the fullest mailbox.",
            t.max_bytes,
        );
    }
    o.gauge(
        "batonly_relay_mailbox_items_limit",
        "limits.mailbox_items: the most items one mailbox may hold.",
        l.mailbox_items,
    );
    o.gauge(
        "batonly_relay_mailbox_bytes_limit",
        "limits.mailbox_bytes: the most bytes one mailbox may hold.",
        l.mailbox_bytes,
    );
    if matches!(blobs, BlobTotals::Off) {
        return;
    }
    o.counter(
        "batonly_relay_blob_transfer_timeouts_total",
        "Memory-backend blob uploads and downloads cut at their deadline since start.",
        &shared.stats.blob_transfer_timeouts,
    );
    o.gauge(
        "batonly_relay_blob_stats_ok",
        "1 if the blob totals were read for this scrape, else 0.",
        u64::from(matches!(blobs, BlobTotals::Read { .. })),
    );
    if let BlobTotals::Read { items, bytes } = blobs {
        o.gauge(
            "batonly_relay_blobs",
            "Blob records held (doomed ones storage may still hold included).",
            items,
        );
        o.gauge(
            "batonly_relay_blob_bytes",
            "Blob ciphertext bytes held (doomed ones storage may still hold included).",
            bytes,
        );
    }
    // The tighter of the relay-wide quota and the memory backend's size.
    let cfg = &shared.config.blobs;
    let memory = shared
        .blobs
        .as_ref()
        .is_some_and(|x| x.memory.is_some())
        .then_some(cfg.memory_max_bytes);
    let limit = match (cfg.max_total_bytes, memory) {
        (Some(t), Some(m)) => Some(t.min(m)),
        (t, m) => t.or(m),
    };
    if let Some(limit) = limit {
        o.gauge(
            "batonly_relay_blob_limit_bytes",
            "Blob bytes the relay may hold: the smaller of blobs.max_total_bytes and, for the memory backend, blobs.memory_max_bytes.",
            limit,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_rate_limited_message_has_a_bucket() {
        // Every `ErrorCode::RateLimited` the connection code sends is
        // followed by its message literal; none may fall into `other`.
        let sources = [
            include_str!("conn.rs"),
            include_str!("conn/blob_ops.rs"),
            include_str!("conn/stream.rs"),
            include_str!("server.rs"),
            include_str!("blob/memory.rs"),
        ];
        let mut seen = 0;
        for src in sources {
            let sites = src
                .match_indices("ErrorCode::RateLimited,")
                .chain(src.match_indices("too_many("))
                .filter(|(at, _)| !src[..*at].ends_with("fn "));
            for (at, _) in sites {
                let rest = &src[at..];
                let open = rest.find('"').expect("a message follows");
                let close = rest[open + 1..].find('"').expect("closed");
                let msg = &rest[open + 1..open + 1 + close];
                assert_ne!(
                    BUCKETS[bucket_of(msg)],
                    "other",
                    "rate-limit message {msg:?} has no bucket in metrics::bucket_of"
                );
                seen += 1;
            }
        }
        assert!(seen >= 13, "found only {seen} rate-limit refusals");
        assert_eq!(BUCKETS[bucket_of("something new")], "other");
        // Every bucket but `other` is reachable.
        for (i, b) in BUCKETS.iter().enumerate().take(BUCKETS.len() - 1) {
            assert!(
                [
                    "push rate limit",
                    "fetch rate limit",
                    "ack rate limit",
                    "pair.open rate limit",
                    "blob rate limit",
                    "control operation rate limit",
                    "too many connections for this device",
                    "too many new devices from this address",
                    "too many new browser devices from this address",
                    "too many recent envelopes from this device",
                    "too many unauthenticated connections from this address",
                    "too many connections from this address",
                    "too many blob transfers for this device",
                    "too many open streams for this device",
                    "too many stream opens",
                ]
                .iter()
                .any(|m| bucket_of(m) == i),
                "{b} unreachable"
            );
        }
    }

    #[test]
    fn labels_are_escaped() {
        assert_eq!(label(r#"a"b\c"#), r#"a\"b\\c"#);
        assert_eq!(label("x\ny"), "x\\ny");
    }
}
