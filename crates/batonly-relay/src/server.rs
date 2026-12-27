//! The relay server: HTTP routes (`/v1/ws`, `/v1/stream`, `/health`, and
//! `/v1/blobs/` for the memory blob backend), the registry of live connections, rate-limit
//! state, the expiry sweeper and graceful shutdown.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use axum::Extension;
use axum::Router;
use axum::extract::{ConnectInfo, State, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use batonly_core::types::DeviceId;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;

use crate::blob::{BlobIndex, Blobs};
use crate::config::Config;
use crate::http_conn::HttpConn;
use crate::ip_limits::{IpSlots, PeerGate, PreAuth};
use crate::listener::{PeerAddr, RelayListener};
use crate::mailbox::{Mailbox, MailboxError, OldDedupPass};
use crate::proxy::TrustedRanges;
use crate::rate::Bucket;
use batonly_relay_client::clock::Clock;
use batonly_relay_client::frames::{Receipt, STREAM_PATH, SUBPROTOCOL, WHOAMI_PATH, WS_PATH};

/// Storage deletes one blob sweep runs at once.
const BLOB_SWEEP_BATCH: u32 = 8;

/// Something the relay tells a live connection from outside it.
#[derive(Debug)]
pub(crate) enum Control {
    /// Send this receipt.
    Receipt(Receipt),
}

/// A live, authenticated connection.
#[derive(Debug, Clone)]
pub(crate) struct Online {
    pub conn_id: u64,
    pub tx: mpsc::Sender<Control>,
    pub wake: Arc<Notify>,
    pub close: watch::Sender<Option<u16>>,
}

/// Per-device rate limit state. Kept in memory: a relay restart refills
/// every bucket (recorded in docs/mvp-decisions.md).
#[derive(Debug)]
pub(crate) struct DeviceRates {
    pub pushes: Bucket,
    pub push_bytes: Bucket,
    pub pair_opens: Bucket,
    pub fetches: Bucket,
    pub acks: Bucket,
    pub auths: Bucket,
    pub blob_ops: Bucket,
    /// `peers.*`, `pair.close` and `device.purge`, shared (#145).
    pub control_ops: Bucket,
    /// Stream bytes sent and received (#22).
    pub stream_bytes: Bucket,
}

impl DeviceRates {
    fn all_full(&mut self, now: i64) -> bool {
        self.pushes.is_full(now)
            && self.push_bytes.is_full(now)
            && self.pair_opens.is_full(now)
            && self.fetches.is_full(now)
            && self.acks.is_full(now)
            && self.auths.is_full(now)
            && self.blob_ops.is_full(now)
            && self.control_ops.is_full(now)
            && self.stream_bytes.is_full(now)
    }
}

/// The key for the per-IP new-device limit: the address for IPv4, its /64
/// for IPv6 (one host usually holds a whole /64).
#[must_use]
pub fn ip_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                let s = v6.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        }
    }
}

/// State shared by every connection.
pub(crate) struct Shared {
    pub config: Config,
    pub mailbox: Arc<dyn Mailbox>,
    pub clock: Arc<dyn Clock>,
    pub online: Mutex<HashMap<DeviceId, Online>>,
    pub rates: Mutex<HashMap<DeviceId, DeviceRates>>,
    pub new_device_rates: Mutex<HashMap<IpAddr, Bucket>>,
    /// The same for devices whose first `auth` came over a browser
    /// connection, counted apart (`[browser]`, N12).
    pub browser_new_device_rates: Mutex<HashMap<IpAddr, Bucket>>,
    /// Per-IP pre-auth slots (#145 M1).
    pub preauth: Arc<IpSlots>,
    /// Per-IP bucket for WebSocket upgrades and failed auths (#145 M1).
    pub upgrade_rates: Mutex<HashMap<IpAddr, Bucket>>,
    pub next_conn: AtomicU64,
    pub active: AtomicUsize,
    pub drained: Notify,
    pub shutdown: watch::Receiver<bool>,
    /// Whether the last mailbox sweep worked; `/health` reads only this, so
    /// it never waits on the mailbox lock.
    pub healthy: AtomicBool,
    /// Whether the "X-Forwarded-For without `behind_proxy`" warning was
    /// logged (once per run, #492).
    pub xff_warned: AtomicBool,
    /// The blob store, when enabled (#12).
    pub blobs: Option<Blobs>,
    /// Proxy ranges whose `CF-Connecting-IP` is believed (#38).
    pub trusted: Option<TrustedRanges>,
    /// The vitals collector, when enabled (G22a).
    pub vitals: Option<crate::vitals::Vitals>,
    /// Counters, logged every `timeouts.stats_ms` (#38).
    pub stats: Stats,
    /// Stream connections (#22).
    pub streams: Mutex<crate::stream::Streams>,
    /// Stream bytes per pair of devices (lower device ID first) (#22).
    pub stream_pair_rates: Mutex<HashMap<(DeviceId, DeviceId), Bucket>>,
    /// Stream opens per `(device, peer)`: `peer` is on `device`'s own
    /// allowlist, or is `device` itself for every other open (#22). Apart
    /// from `auths`, so streams never use the mailbox connection's budget.
    pub stream_open_rates: Mutex<HashMap<(DeviceId, DeviceId), Bucket>>,
}

/// Counters since the relay started. They hold no device IDs or addresses,
/// so the stats line is safe to log and `/metrics` safe to scrape.
#[derive(Debug)]
pub(crate) struct Stats {
    /// When the relay started, for `batonly_relay_uptime_seconds`.
    pub started: std::time::Instant,
    /// WebSocket upgrades accepted.
    pub connections: AtomicU64,
    /// Successful `auth`s.
    pub auths: AtomicU64,
    /// Envelopes stored (duplicates not counted).
    pub envelopes_stored: AtomicU64,
    /// Items (envelopes and notices) sent to a recipient, pushed or fetched.
    pub items_delivered: AtomicU64,
    /// `err` answers of any code.
    pub refused: AtomicU64,
    /// `err` answers with `relay.rate_limited`.
    pub rate_limited: AtomicU64,
    /// The same, by bucket ([`crate::metrics::BUCKETS`]).
    pub rate_limited_by: [AtomicU64; crate::metrics::BUCKETS.len()],
    /// `err` answers with `relay.auth_failed`.
    pub auth_failures: AtomicU64,
    /// Envelopes that expired unacked.
    pub envelopes_expired: AtomicU64,
    /// Storage errors.
    pub internal_errors: AtomicU64,
    /// Memory-backend blob transfers cut at their deadline (#200).
    pub blob_transfer_timeouts: AtomicU64,
    /// Authenticated stream connections now (a gauge) (#22).
    pub streams_authed: AtomicU64,
    /// Accepted `stream.open`s (#22).
    pub stream_opens: AtomicU64,
    /// Pairings: each `stream.attached` pair counts once (#22).
    pub stream_attaches: AtomicU64,
    /// Stream connections closed with `relay.stream_timeout` (#22).
    pub stream_timeouts: AtomicU64,
    /// Stream bytes forwarded, both directions (#22).
    pub stream_bytes: AtomicU64,
    /// WebSocket upgrades refused for their `Origin` (N12).
    pub origins_refused: AtomicU64,
    /// Browser devices removed by the cleanup (N12, C11).
    pub browser_devices_removed: AtomicU64,
    /// Devices of the apps removed after 12 months without a sign-in (C77).
    pub app_devices_removed: AtomicU64,
}

impl Default for Stats {
    fn default() -> Self {
        Self {
            started: std::time::Instant::now(),
            connections: AtomicU64::default(),
            auths: AtomicU64::default(),
            envelopes_stored: AtomicU64::default(),
            items_delivered: AtomicU64::default(),
            refused: AtomicU64::default(),
            rate_limited: AtomicU64::default(),
            rate_limited_by: std::array::from_fn(|_| AtomicU64::default()),
            auth_failures: AtomicU64::default(),
            envelopes_expired: AtomicU64::default(),
            internal_errors: AtomicU64::default(),
            blob_transfer_timeouts: AtomicU64::default(),
            streams_authed: AtomicU64::default(),
            stream_opens: AtomicU64::default(),
            stream_attaches: AtomicU64::default(),
            stream_timeouts: AtomicU64::default(),
            stream_bytes: AtomicU64::default(),
            origins_refused: AtomicU64::default(),
            browser_devices_removed: AtomicU64::default(),
            app_devices_removed: AtomicU64::default(),
        }
    }
}

impl Stats {
    pub fn bump(c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add(c: &AtomicU64, n: u64) {
        c.fetch_add(n, Ordering::Relaxed);
    }

    /// Count a rate-limit refusal sent with `message`, in the total and in
    /// its bucket ([`crate::metrics::bucket_of`]).
    pub fn count_rate_limited(&self, message: &str) {
        Self::bump(&self.rate_limited);
        Self::bump(&self.rate_limited_by[crate::metrics::bucket_of(message)]);
    }
}

/// Resolve once `rx` holds `true`, holding no borrow of it afterwards.
pub(crate) async fn stopped(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|s| *s).await;
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Shared {
    pub fn now(&self) -> i64 {
        self.clock.now_ms()
    }

    pub fn online(&self) -> MutexGuard<'_, HashMap<DeviceId, Online>> {
        lock(&self.online)
    }

    pub fn rates(&self) -> MutexGuard<'_, HashMap<DeviceId, DeviceRates>> {
        lock(&self.rates)
    }

    pub fn new_device_rates(&self) -> MutexGuard<'_, HashMap<IpAddr, Bucket>> {
        lock(&self.new_device_rates)
    }

    /// Take one token for a new device from `ip`'s address: from the
    /// browser count when the device's first `auth` came over a browser
    /// connection (`[browser]`, N12), otherwise from the apps' count.
    /// `Err` is the wait in milliseconds.
    pub fn take_new_device(&self, ip: IpAddr, browser: bool, now: i64) -> Result<(), u64> {
        let key = ip_key(ip);
        let (map, per_hour) = if browser {
            let b = &self.config.browser;
            let per_hour = match key {
                IpAddr::V4(_) => b.new_devices_per_ipv4_per_hour,
                IpAddr::V6(_) => b.new_devices_per_ipv6_per_hour,
            };
            (&self.browser_new_device_rates, per_hour)
        } else {
            (
                &self.new_device_rates,
                self.config.limits.new_devices_per_ip_per_hour,
            )
        };
        let per_hour = u64::from(per_hour);
        lock(map)
            .entry(key)
            .or_insert_with(|| Bucket::new(per_hour, per_hour, 3_600_000, now))
            .take(1, now)
    }

    pub fn streams(&self) -> MutexGuard<'_, crate::stream::Streams> {
        lock(&self.streams)
    }

    /// Charge `n` bytes a detached stream end sent (dropped, since there is
    /// no peer) to its device's hourly bucket, so a waiting stream is no
    /// free upload. Over the limit the bucket is emptied and `Err` is the
    /// milliseconds until it has room again; the caller stops reading.
    pub fn charge_device(&self, device: &DeviceId, n: u64) -> Result<(), u64> {
        let now = self.now();
        let fresh = self.device_rates(now);
        let mut rates = self.rates();
        let b = &mut rates.entry(device.clone()).or_insert(fresh).stream_bytes;
        b.take(n, now).inspect_err(|_| {
            b.take_saturating(n, now);
        })
    }

    /// Charge `n` stream bytes from `from` to `to`: to both devices'
    /// hourly buckets, the pair's, and the stream's own rate bucket. All or
    /// nothing; on `Err` the milliseconds until all four have room.
    pub fn charge_stream(
        &self,
        from: &DeviceId,
        to: &DeviceId,
        n: u64,
        stream: &Mutex<Bucket>,
    ) -> Result<(), u64> {
        let now = self.now();
        let l = &self.config.limits;
        let mut rates = self.rates();
        for d in [from, to] {
            if !rates.contains_key(d) {
                rates.insert(d.clone(), self.device_rates(now));
            }
        }
        let key = if from < to {
            (from.clone(), to.clone())
        } else {
            (to.clone(), from.clone())
        };
        let mut pairs = lock(&self.stream_pair_rates);
        let pair = pairs.entry(key).or_insert_with(|| {
            Bucket::new(
                l.stream_pair_bytes_per_hour,
                l.stream_pair_bytes_per_hour,
                3_600_000,
                now,
            )
        });
        let mut stream = lock(stream);
        let mut wait = 0;
        for d in [from, to] {
            let b = &mut rates.get_mut(d).expect("inserted above").stream_bytes;
            wait = wait.max(b.check(n, now).err().unwrap_or(0));
        }
        wait = wait.max(pair.check(n, now).err().unwrap_or(0));
        wait = wait.max(stream.check(n, now).err().unwrap_or(0));
        if wait > 0 {
            return Err(wait);
        }
        for d in [from, to] {
            let b = &mut rates.get_mut(d).expect("inserted above").stream_bytes;
            let _ = b.take(n, now);
        }
        let _ = pair.take(n, now);
        let _ = stream.take(n, now);
        Stats::add(&self.stats.stream_bytes, n);
        Ok(())
    }

    /// Whether `device`'s bucket toward `toward` has a stream open left;
    /// `Err` is the milliseconds until it has.
    pub fn check_stream_open(&self, device: &DeviceId, toward: &DeviceId) -> Result<(), u64> {
        let now = self.now();
        let mut rates = lock(&self.stream_open_rates);
        rates
            .get_mut(&(device.clone(), toward.clone()))
            .map_or(Ok(()), |b| b.check(1, now))
    }

    /// Take one stream open from `device`'s bucket toward `toward` (a peer
    /// on its own allowlist, or `device` itself for any other open). With
    /// `saturating`, take it even if that empties the bucket (an open the
    /// relay refuses anyway). `Err` is the milliseconds until there is one.
    pub fn take_stream_open(
        &self,
        device: &DeviceId,
        toward: &DeviceId,
        saturating: bool,
    ) -> Result<(), u64> {
        let now = self.now();
        let per_hour = u64::from(self.config.limits.stream_opens_per_peer_per_hour);
        let mut rates = lock(&self.stream_open_rates);
        let b = rates
            .entry((device.clone(), toward.clone()))
            .or_insert_with(|| Bucket::new(per_hour, per_hour, 3_600_000, now));
        if saturating {
            b.take_saturating(1, now);
            Ok(())
        } else {
            b.take(1, now)
        }
    }

    /// Take `n` tokens from the per-IP upgrade bucket of `ip` (#145 M1);
    /// with `saturating`, take them even if that empties it (a failed
    /// `auth`, charged after the fact).
    pub fn take_upgrade(&self, ip: IpAddr, n: u64, saturating: bool) -> Result<(), u64> {
        let now = self.now();
        let per_min = u64::from(self.config.limits.upgrades_per_ip_per_min);
        let mut rates = lock(&self.upgrade_rates);
        let b = rates
            .entry(ip_key(ip.to_canonical()))
            .or_insert_with(|| Bucket::new(2 * per_min, per_min, 60_000, now));
        if saturating {
            b.take_saturating(n, now);
            Ok(())
        } else {
            b.take(n, now)
        }
    }

    pub fn device_rates(&self, now: i64) -> DeviceRates {
        let l = &self.config.limits;
        DeviceRates {
            pushes: Bucket::new(
                u64::from(l.push_burst),
                u64::from(l.push_per_min),
                60_000,
                now,
            ),
            push_bytes: Bucket::new(l.push_bytes_per_hour, l.push_bytes_per_hour, 3_600_000, now),
            pair_opens: Bucket::new(
                u64::from(l.pair_open_per_hour),
                u64::from(l.pair_open_per_hour),
                3_600_000,
                now,
            ),
            fetches: Bucket::new(
                2 * u64::from(l.fetch_per_min),
                u64::from(l.fetch_per_min),
                60_000,
                now,
            ),
            acks: Bucket::new(
                2 * u64::from(l.ack_per_min),
                u64::from(l.ack_per_min),
                60_000,
                now,
            ),
            auths: Bucket::new(
                u64::from(l.auth_per_hour),
                u64::from(l.auth_per_hour),
                3_600_000,
                now,
            ),
            blob_ops: Bucket::new(
                2 * u64::from(l.blob_ops_per_min),
                u64::from(l.blob_ops_per_min),
                60_000,
                now,
            ),
            control_ops: Bucket::new(
                2 * u64::from(l.control_ops_per_min),
                u64::from(l.control_ops_per_min),
                60_000,
                now,
            ),
            stream_bytes: Bucket::new(
                l.stream_bytes_per_hour,
                l.stream_bytes_per_hour,
                3_600_000,
                now,
            ),
        }
    }

    /// Take one token from one of `device`'s buckets.
    pub fn take(
        &self,
        device: &DeviceId,
        now: i64,
        pick: fn(&mut DeviceRates) -> &mut Bucket,
    ) -> Result<(), u64> {
        let fresh = self.device_rates(now);
        let mut rates = self.rates();
        pick(rates.entry(device.clone()).or_insert(fresh)).take(1, now)
    }

    /// Whether `device`'s `auth` bucket has a token, without taking one or
    /// making an entry for a device that has none (#319).
    pub fn auth_available(&self, device: &DeviceId, now: i64) -> Result<(), u64> {
        self.rates()
            .get_mut(device)
            .map_or(Ok(()), |r| r.auths.check(1, now))
    }

    /// Run a mailbox call on the blocking pool.
    pub async fn mb<T, F>(&self, f: F) -> Result<T, MailboxError>
    where
        T: Send + 'static,
        F: FnOnce(&dyn Mailbox) -> Result<T, MailboxError> + Send + 'static,
    {
        let mb = Arc::clone(&self.mailbox);
        tokio::task::spawn_blocking(move || f(mb.as_ref()))
            .await
            .map_err(|e| MailboxError(format!("mailbox task failed: {e}")))?
    }

    /// Run a blob index call on the blocking pool. `None` when blobs are off.
    pub async fn bi<T, F>(&self, f: F) -> Option<Result<T, MailboxError>>
    where
        T: Send + 'static,
        F: FnOnce(&BlobIndex) -> Result<T, MailboxError> + Send + 'static,
    {
        let ix = Arc::clone(&self.blobs.as_ref()?.index);
        Some(
            tokio::task::spawn_blocking(move || f(&ix))
                .await
                .map_err(|e| MailboxError(format!("blob index task failed: {e}")))
                .and_then(|r| r),
        )
    }

    /// One blob sweep, on its own task so the mailbox sweep never waits on
    /// storage: doom expired blobs, then delete doomed blobs from storage
    /// once no upload through their URLs can still be running
    /// ([`BlobIndex::doomed`]), `BLOB_SWEEP_BATCH` at a time, for at most
    /// `timeouts.blob_sweep_budget_ms`. Each object is deleted twice, an
    /// upload grace apart ([`BlobIndex::deleted`]). The sweep stops at the
    /// first storage failure, and a failed delete is retried later with
    /// backoff (`BlobIndex::delete_failed`), so a bad object cannot block
    /// the backlog. A delete cut off by the budget is backed off like a failed one.
    pub async fn sweep_blobs(&self) -> Result<(), MailboxError> {
        let Some(blobs) = &self.blobs else {
            return Ok(());
        };
        let deadline = tokio::time::Instant::now() + self.config.timeouts.blob_sweep_budget();
        let now = self.now();
        let (put_ttl, grace) = self.blob_windows_ms();
        self.bi(move |ix| ix.expire(now)).await.unwrap_or(Ok(0))?;
        loop {
            let ids = self
                .bi(move |ix| ix.doomed(now, put_ttl, grace, BLOB_SWEEP_BATCH))
                .await
                .unwrap_or(Ok(Vec::new()))?;
            if ids.is_empty() {
                return Ok(());
            }
            let results = futures_util::future::join_all(ids.into_iter().map(|id| async move {
                let r = tokio::time::timeout_at(deadline, blobs.store.delete(&id, now)).await;
                (id, r)
            }))
            .await;
            let mut stop = false;
            for (id, r) in results {
                match r {
                    Ok(Ok(())) => {
                        self.bi(move |ix| ix.deleted(&id, now, grace).map(drop))
                            .await
                            .unwrap_or(Ok(()))?;
                    }
                    Ok(Err(e)) => {
                        stop = true;
                        tracing::warn!("blob sweep: {e}");
                        self.bi(move |ix| ix.delete_failed(&id, now))
                            .await
                            .unwrap_or(Ok(()))?;
                    }
                    // Cut off by the budget: back off like a failed delete, so
                    // a hanging object cannot sit first in the queue and block
                    // the backlog behind it (#319).
                    Err(_) => {
                        stop = true;
                        tracing::warn!("blob sweep: delete cut off by the sweep budget");
                        self.bi(move |ix| ix.delete_failed(&id, now))
                            .await
                            .unwrap_or(Ok(()))?;
                    }
                }
            }
            if stop || tokio::time::Instant::now() >= deadline {
                return Ok(());
            }
        }
    }

    /// The upload URL lifetime and the upload grace after it, ms
    /// ([`BlobIndex::doomed`]).
    pub fn blob_windows_ms(&self) -> (i64, i64) {
        let ms = |secs: u64| i64::try_from(secs).unwrap_or(i64::MAX / 1000) * 1000;
        let b = &self.config.blobs;
        (ms(b.put_url_ttl_secs), ms(b.upload_grace_secs))
    }

    /// Log the counters as one `info` line under the `batonly_relay::stats`
    /// target: totals since start, plus live connections and online devices.
    pub fn log_stats(&self) {
        let s = &self.stats;
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        tracing::info!(
            target: "batonly_relay::stats",
            active = self.active.load(Ordering::SeqCst),
            online = self.online().len(),
            streams = get(&s.streams_authed),
            stream_bytes = get(&s.stream_bytes),
            connections = get(&s.connections),
            auths = get(&s.auths),
            envelopes_stored = get(&s.envelopes_stored),
            items_delivered = get(&s.items_delivered),
            refused = get(&s.refused),
            rate_limited = get(&s.rate_limited),
            auth_failures = get(&s.auth_failures),
            envelopes_expired = get(&s.envelopes_expired),
            internal_errors = get(&s.internal_errors),
            healthy = self.healthy.load(Ordering::Relaxed),
            "stats"
        );
    }

    /// Wake a device's connection so it sends new items.
    pub fn wake(&self, device: &DeviceId) {
        if let Some(o) = self.online().get(device) {
            o.wake.notify_one();
        }
    }

    /// Send a receipt to a device if it is online. Best effort: dropped if
    /// its queue is full.
    pub fn receipt(&self, to_sender: &DeviceId, receipt: Receipt) {
        if let Some(o) = self.online().get(to_sender) {
            let _ = o.tx.try_send(Control::Receipt(receipt));
        }
    }

    /// One sweep: expire envelopes (leaving notices), tokens, de-dup entries
    /// and old connection logs; forget full rate buckets; remove stale
    /// browser devices ([`crate::browser_cleanup`]) and devices of the apps
    /// silent for 12 months ([`crate::app_cleanup`]).
    pub async fn sweep(&self) -> Result<(), MailboxError> {
        let now = self.now();
        let notice_ttl = i64::try_from(self.config.limits.max_ttl).unwrap_or(i64::MAX) * 1000;
        let log_cutoff = now - i64::from(self.config.conn_log_days) * 86_400_000;
        let result = self
            .mb(move |m| {
                let e = m.expire(now, notice_ttl)?;
                m.prune_connection_logs(log_cutoff)?;
                Ok(e)
            })
            .await;
        self.healthy.store(result.is_ok(), Ordering::Relaxed);
        let expired = result?;
        Stats::add(&self.stats.envelopes_expired, expired.len() as u64);
        for e in expired.iter().filter(|e| e.noticed) {
            self.wake(&e.from);
        }
        self.rates().retain(|_, r| !r.all_full(now));
        self.new_device_rates().retain(|_, b| !b.is_full(now));
        lock(&self.browser_new_device_rates).retain(|_, b| !b.is_full(now));
        lock(&self.upgrade_rates).retain(|_, b| !b.is_full(now));
        lock(&self.stream_pair_rates).retain(|_, b| !b.is_full(now));
        lock(&self.stream_open_rates).retain(|_, b| !b.is_full(now));
        // N12 (C11): short-lived browser devices do not pile up.
        self.sweep_browser_devices().await?;
        // C77: a computer's record goes 12 months after it last connected.
        self.sweep_silent_app_devices().await?;
        Ok(())
    }
}

/// Counts a live connection for graceful shutdown.
pub(crate) struct ActiveGuard(Arc<Shared>);

impl ActiveGuard {
    pub fn new(shared: &Arc<Shared>) -> Self {
        shared.active.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(shared))
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        if self.0.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.drained.notify_waiters();
        }
    }
}

/// A running relay.
pub struct Running {
    addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    shared: Arc<Shared>,
    stop: watch::Sender<bool>,
    task: JoinHandle<std::io::Result<()>>,
}

impl std::fmt::Debug for Running {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Running")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

impl Running {
    /// The address the relay listens on.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// The address `/metrics` is served on, when `metrics.listen` is set.
    #[must_use]
    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    /// How many devices have rate-limit state in memory. For tests.
    #[must_use]
    pub fn rate_entries(&self) -> usize {
        self.shared.rates().len()
    }

    /// Pre-auth slots `ip`'s address holds now (#145). For tests.
    #[must_use]
    pub fn preauth_held(&self, ip: IpAddr) -> u32 {
        self.shared.preauth.held(ip)
    }

    /// Addresses with per-IP upgrade-rate state in memory. For tests.
    #[must_use]
    pub fn upgrade_rate_entries(&self) -> usize {
        lock(&self.shared.upgrade_rates).len()
    }

    /// The `ws://` (or `wss://`) URL of the WebSocket endpoint.
    #[must_use]
    pub fn ws_url(&self) -> String {
        let scheme = if self.shared.config.tls.is_some() {
            "wss"
        } else {
            "ws"
        };
        format!("{scheme}://{}{WS_PATH}", self.addr)
    }

    /// The `ws://` (or `wss://`) URL of the stream endpoint (#22).
    #[must_use]
    pub fn stream_url(&self) -> String {
        self.ws_url().replace(WS_PATH, STREAM_PATH)
    }

    /// Stream connections in the registry (waiting, attached) (#22). For
    /// tests.
    #[must_use]
    pub fn stream_counts(&self) -> (u64, u64) {
        self.shared.streams().counts()
    }

    /// Objects held by the memory blob backend, `None` with another
    /// backend or none. For tests.
    #[must_use]
    pub fn memory_blob_objects(&self) -> Option<usize> {
        Some(self.shared.blobs.as_ref()?.memory.as_ref()?.len())
    }

    /// Signed uploads and downloads in flight on the memory blob backend
    /// (#200), `None` with another backend or none. For tests.
    #[must_use]
    pub fn memory_blob_transfers(&self) -> Option<u32> {
        Some(
            self.shared
                .blobs
                .as_ref()?
                .memory
                .as_ref()?
                .transfers_in_flight(),
        )
    }

    /// Store `bytes` through a memory-backend upload URL (its path and
    /// query) as a completed upload would, with the same checks but
    /// without the HTTP transfer, its slot and its deadline. For tests
    /// whose transfer deadline is shorter than uploading their blob may
    /// take on a loaded machine (#200). `Err` is the status an upload
    /// would get.
    ///
    /// # Errors
    ///
    /// The upload's status when the URL or the bytes are refused, or `404`
    /// with another blob backend.
    #[doc(hidden)]
    pub async fn memory_blob_store(
        &self,
        path_and_query: &str,
        bytes: Vec<u8>,
    ) -> Result<(), StatusCode> {
        crate::blob::store_signed(&self.shared, path_and_query, bytes.into()).await
    }

    /// Blob records held for `device` (count, ciphertext bytes), doomed
    /// ones included; `None` when blobs are off. For operators and tests.
    ///
    /// # Errors
    ///
    /// Storage failure.
    pub async fn blob_usage(&self, device: &DeviceId) -> Option<Result<(u64, u64), MailboxError>> {
        let d = device.clone();
        self.shared.bi(move |ix| ix.usage(&d)).await
    }

    /// Run one expiry sweep now (tests use this with a manual clock).
    ///
    /// # Errors
    ///
    /// Storage failure.
    pub async fn sweep(&self) -> Result<(), MailboxError> {
        self.shared.sweep().await?;
        self.shared.sweep_blobs().await
    }

    /// Stop: refuse new connections, close live ones with 1012, wait for them
    /// (up to the configured grace), then return.
    ///
    /// # Errors
    ///
    /// The server task failed.
    pub async fn shutdown(self) -> std::io::Result<()> {
        let _ = self.stop.send(true);
        match self.task.await {
            Ok(r) => r,
            Err(e) => Err(std::io::Error::other(e)),
        }
    }

    /// Wait until the server stops on its own (only after [`Running::shutdown`]
    /// from elsewhere, or a fatal error), or `signal` resolves, then shut down.
    ///
    /// # Errors
    ///
    /// The server task failed.
    pub async fn run_until(
        self,
        signal: impl std::future::Future<Output = ()>,
    ) -> std::io::Result<()> {
        signal.await;
        self.shutdown().await
    }
}

/// Start the relay.
#[allow(clippy::too_many_lines)]
///
/// # Errors
///
/// The configuration is invalid, the address cannot be bound, or the TLS
/// files cannot be loaded.
pub async fn start(
    config: Config,
    mailbox: Arc<dyn Mailbox>,
    clock: Arc<dyn Clock>,
) -> std::io::Result<Running> {
    start_inner(config, mailbox, clock, None).await
}

#[doc(hidden)]
/// Start the relay with blobs kept in `store` instead of the backend the
/// configuration names (which must not be `off`). For tests of storage
/// behaviour (a store that fails or is slow); the memory backend's
/// `/v1/blobs/` routes are not served.
///
/// # Errors
///
/// As [`start`], or blobs are off in `config`.
pub async fn start_with_store(
    config: Config,
    mailbox: Arc<dyn Mailbox>,
    clock: Arc<dyn Clock>,
    store: Arc<dyn crate::blob::ObjectStore>,
) -> std::io::Result<Running> {
    if config.blobs.backend == crate::config::BlobBackend::Off {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "blobs.backend is off",
        ));
    }
    start_inner(config, mailbox, clock, Some(store)).await
}

#[allow(clippy::too_many_lines)]
async fn start_inner(
    config: Config,
    mailbox: Arc<dyn Mailbox>,
    clock: Arc<dyn Clock>,
    store: Option<Arc<dyn crate::blob::ObjectStore>>,
) -> std::io::Result<Running> {
    config
        .validate()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    // Bound first, so a taken port fails the start before the public
    // listener exists.
    let metrics_tcp = match config.metrics.listen {
        Some(m) => Some(tokio::net::TcpListener::bind(m).await?),
        None => None,
    };
    let trusted = TrustedRanges::load(&config.proxy)?;
    if let Some(t) = &trusted {
        tracing::info!(
            "client IP from CF-Connecting-IP when the peer is in {} trusted ranges",
            t.len()
        );
    }
    let tcp = tokio::net::TcpListener::bind(config.listen).await?;
    let preauth = IpSlots::new(config.limits.preauth_per_ip);
    let gate = Arc::new(PeerGate::new(
        Arc::clone(&preauth),
        trusted.clone(),
        config.behind_proxy,
    ));
    let max_conns = usize::try_from(config.limits.max_connections).unwrap_or(usize::MAX);
    let listener = match &config.tls {
        #[cfg(feature = "tls")]
        Some(t) => RelayListener::tls(
            tcp,
            crate::listener::tls_acceptor(&t.cert, &t.key)?,
            max_conns,
            usize::try_from(config.limits.max_tls_handshakes).unwrap_or(usize::MAX),
            gate,
        )?,
        #[cfg(not(feature = "tls"))]
        Some(_) => {
            return Err(std::io::Error::other("built without TLS support"));
        }
        None => RelayListener::plain(tcp, max_conns, gate),
    };
    let addr = axum::serve::Listener::local_addr(&listener)?;
    let blobs = match store {
        Some(store) => Blobs::build(&config, addr)?.map(|b| Blobs {
            store,
            memory: None,
            ..b
        }),
        None => Blobs::build(&config, addr)?,
    };
    if config.blobs.backend == crate::config::BlobBackend::Off {
        tracing::warn!(
            "blobs are off: file transfers fail with \"blob operations are not enabled\", and \
             hello omits the \"blobs\" feature. Set [blobs] backend to enable them"
        );
    }
    if config.blobs.backend == crate::config::BlobBackend::Memory {
        let room = config
            .blobs
            .max_total_bytes
            .unwrap_or(u64::MAX)
            .min(config.blobs.memory_max_bytes);
        if config.limits.blob_bytes > room / 2 {
            tracing::warn!(
                "limits.blob_bytes is over half the blob store ({room} bytes): \
                 one pair of devices can fill it for everyone (#145)"
            );
        }
    }
    if let Some(w) = config.dedup_budget_warning() {
        tracing::warn!("{w}");
    }
    // pairing-NEW-3: de-dup entries a relay from before it left at their
    // full length after an ack, a purge or an expiry. Best effort: if it
    // fails or is skipped, they end with their envelopes' lifetimes.
    {
        let (mb, now) = (Arc::clone(&mailbox), clock.now_ms());
        let started = std::time::Instant::now();
        let result = tokio::task::spawn_blocking(move || mb.shorten_old_dedup_entries(now)).await;
        let ms = started.elapsed().as_millis();
        match result {
            Ok(Ok(OldDedupPass::Shortened(n))) => tracing::info!(
                "de-dup pass at start: shortened {n} entries of acknowledged, purged or \
                 expired envelopes left long by an older relay, in {ms} ms"
            ),
            Ok(Ok(OldDedupPass::ClockBehind { newest })) => tracing::warn!(
                "de-dup pass at start skipped: the clock ({now} ms) is behind the newest \
                 device registration or connection start on record ({newest} ms); entries \
                 an older relay left long end with their envelopes' stated lifetimes"
            ),
            Ok(Err(e)) => {
                tracing::warn!("de-dup pass at start failed after {ms} ms: {e}");
            }
            Err(e) => {
                tracing::warn!("de-dup pass at start failed after {ms} ms: {e}");
            }
        }
    }
    let vitals = if config.vitals.enabled {
        let store = match config.vitals.path(config.db.as_deref()) {
            Some(p) => crate::vitals::Store::open(&p),
            None => crate::vitals::Store::in_memory(),
        }
        .map_err(|e| std::io::Error::other(e.to_string()))?;
        tracing::info!("usage vitals are on: POST {}", crate::vitals::PATH);
        Some(crate::vitals::Vitals::new(
            store,
            &config.vitals,
            clock.now_ms(),
        ))
    } else {
        None
    };
    let (stop, stop_rx) = watch::channel(false);
    let shared = Arc::new(Shared {
        config,
        mailbox,
        clock,
        online: Mutex::new(HashMap::new()),
        rates: Mutex::new(HashMap::new()),
        new_device_rates: Mutex::new(HashMap::new()),
        browser_new_device_rates: Mutex::new(HashMap::new()),
        preauth,
        upgrade_rates: Mutex::new(HashMap::new()),
        next_conn: AtomicU64::new(1),
        active: AtomicUsize::new(0),
        drained: Notify::new(),
        shutdown: stop_rx.clone(),
        healthy: AtomicBool::new(true),
        xff_warned: AtomicBool::new(false),
        blobs,
        trusted,
        vitals,
        stats: Stats::default(),
        streams: Mutex::new(crate::stream::Streams::default()),
        stream_pair_rates: Mutex::new(HashMap::new()),
        stream_open_rates: Mutex::new(HashMap::new()),
    });

    let mut app = Router::new()
        .route(WS_PATH, get(ws_handler))
        .route(WHOAMI_PATH, get(whoami))
        .route("/health", get(health));
    if shared.config.stream.enabled {
        app = app.route(STREAM_PATH, get(stream_handler));
    }
    if shared.vitals.is_some() {
        app = app.route(
            crate::vitals::PATH,
            axum::routing::post(crate::vitals::post),
        );
    }
    if shared.blobs.as_ref().is_some_and(|b| b.memory.is_some()) {
        app = app.route(
            "/v1/blobs/{key}",
            put(crate::blob::serve_put)
                .get(crate::blob::serve_get)
                .options(crate::blob::serve_preflight),
        );
    }
    let app = app.fallback(not_found).with_state(Arc::clone(&shared));

    // `/metrics` lives only on its own loopback listener (#38), never on
    // the public one above.
    let mut metrics_addr = None;
    let metrics_task = match metrics_tcp {
        Some(tcp) => {
            let a = tcp.local_addr()?;
            metrics_addr = Some(a);
            tracing::info!("metrics on http://{a}/metrics");
            Some(crate::metrics::serve(
                tcp,
                Arc::clone(&shared),
                stop_rx.clone(),
            ))
        }
        None => None,
    };

    if let Some(every) = shared.config.timeouts.stats() {
        let shared = Arc::clone(&shared);
        let mut stop_rx = stop_rx.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            loop {
                tokio::select! {
                    _ = tick.tick() => shared.log_stats(),
                    () = stopped(&mut stop_rx) => {
                        shared.log_stats();
                        return;
                    }
                }
            }
        });
    }

    let sweeper = {
        let shared = Arc::clone(&shared);
        let mut stop_rx = stop_rx.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(shared.config.timeouts.sweep());
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        if let Err(e) = shared.sweep().await {
                            Stats::bump(&shared.stats.internal_errors);
                            tracing::warn!("sweep failed: {e}");
                        }
                    }
                    () = stopped(&mut stop_rx) => return,
                }
            }
        })
    };
    // Old raw vitals rows are deleted at start and then every hour.
    let vitals_pruner = shared.vitals.is_some().then(|| {
        let shared = Arc::clone(&shared);
        let mut stop_rx = stop_rx.clone();
        tokio::spawn(async move {
            let mut tick =
                tokio::time::interval(std::time::Duration::from_secs(crate::vitals::PRUNE_EVERY_S));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        let Some(v) = shared.vitals.as_ref() else { return };
                        let (store, days, now) =
                            (Arc::clone(&v.store), v.cfg.retention_days, shared.now() / 1000);
                        match tokio::task::spawn_blocking(move || store.prune(now, days)).await {
                            Ok(Ok(_)) => {}
                            Ok(Err(e)) => tracing::warn!("vitals prune failed: {e}"),
                            Err(_) => tracing::warn!("vitals prune task failed"),
                        }
                    }
                    () = stopped(&mut stop_rx) => return,
                }
            }
        })
    });
    // Blob storage can be slow or down; it never delays the mailbox sweep.
    let blob_sweeper = shared.blobs.is_some().then(|| {
        let shared = Arc::clone(&shared);
        let mut stop_rx = stop_rx.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(shared.config.timeouts.sweep());
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        if let Err(e) = shared.sweep_blobs().await {
                            Stats::bump(&shared.stats.internal_errors);
                            tracing::warn!("blob sweep failed: {e}");
                        }
                    }
                    () = stopped(&mut stop_rx) => return,
                }
            }
        })
    });

    let task = {
        let shared = Arc::clone(&shared);
        let mut stop_rx = stop_rx;
        tokio::spawn(async move {
            let header_timeout = shared.config.timeouts.header();
            let mut listener = listener;
            loop {
                let (io, peer) = tokio::select! {
                    a = axum::serve::Listener::accept(&mut listener) => a,
                    () = stopped(&mut stop_rx) => break,
                };
                let preauth = io.preauth();
                let http = HttpConn::default();
                let svc = TowerToHyperService::new(
                    app.clone()
                        .layer(Extension(preauth))
                        .layer(Extension(http.clone()))
                        .layer(Extension(ConnectInfo(PeerAddr(peer)))),
                );
                let shared = Arc::clone(&shared);
                tokio::spawn(async move {
                    // The header timeout bounds slow clients before the
                    // upgrade (and before auth's own 10 s), including while a
                    // kept-alive connection waits for its next request.
                    let conn = hyper::server::conn::http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(header_timeout)
                        .serve_connection(TokioIo::new(io), svc)
                        .with_upgrades();
                    // A memory-backend blob transfer past its deadline
                    // (#200): drop the connection, wherever hyper is stuck.
                    tokio::select! {
                        _ = conn => {}
                        () = http.expired() => Stats::bump(&shared.stats.blob_transfer_timeouts),
                    }
                    http.release();
                });
            }
            drop(listener);
            let served: std::io::Result<()> = Ok(());
            // Live WebSockets saw the stop signal and are closing with 1012.
            let grace = shared.config.timeouts.shutdown_grace();
            let _ = tokio::time::timeout(grace, async {
                loop {
                    let drained = shared.drained.notified();
                    if shared.active.load(Ordering::SeqCst) == 0 {
                        break;
                    }
                    drained.await;
                }
            })
            .await;
            sweeper.abort();
            let _ = sweeper.await;
            if let Some(b) = blob_sweeper {
                b.abort();
                let _ = b.await;
            }
            if let Some(v) = vitals_pruner {
                v.abort();
                let _ = v.await;
            }
            if let Some(m) = metrics_task {
                m.abort();
                let _ = m.await;
            }
            served
        })
    };
    tracing::info!("relay listening on {addr}");
    Ok(Running {
        addr,
        metrics_addr,
        shared,
        stop,
        task,
    })
}

/// The client's IP address ([`crate::proxy::client_ip`]): `None` when the
/// proxy in front did not give one.
fn client_ip(shared: &Shared, peer: SocketAddr, headers: &HeaderMap) -> Option<IpAddr> {
    // #492: a reverse proxy on this host that sends X-Forwarded-For while
    // `behind_proxy` is off shares every client's per-IP limits.
    if !shared.config.behind_proxy
        && shared.trusted.is_none()
        && peer.ip().to_canonical().is_loopback()
        && headers.contains_key("x-forwarded-for")
        && !shared.xff_warned.swap(true, Ordering::Relaxed)
    {
        tracing::warn!(
            "a loopback peer sent X-Forwarded-For but behind_proxy is off: every client behind \
             that proxy shares one IP's limits (and without [tls] the stream URL is ws://, \
             which clients refuse). Set behind_proxy = true"
        );
    }
    crate::proxy::client_ip(
        shared.trusted.as_ref(),
        shared.config.behind_proxy,
        peer.ip(),
        headers,
    )
}

async fn ws_handler(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(PeerAddr(peer)): ConnectInfo<PeerAddr>,
    Extension(preauth): Extension<PreAuth>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let (ip, preauth, browser) = match upgrade_checks(&shared, peer, preauth, &headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let max = shared.config.limits.max_frame * 2;
    let hello = crate::conn::HelloInfo::new(&shared, &headers)
        .seen_from(believed_client(&shared, peer, &headers).then_some(ip));
    ws.protocols([SUBPROTOCOL])
        .max_message_size(max)
        .max_frame_size(max)
        .on_upgrade(move |socket| crate::conn::run(shared, socket, ip, preauth, hello, browser))
}

/// `/v1/stream` (Mode 3, #22): the same subprotocol, real-IP, pre-auth and
/// upgrade limits as `/v1/ws`. Messages are read up to `stream_frame_max`
/// plus a small margin; anything larger is refused by the WebSocket layer
/// before it is buffered, and closed with 1009 like any oversized frame.
async fn stream_handler(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(PeerAddr(peer)): ConnectInfo<PeerAddr>,
    Extension(preauth): Extension<PreAuth>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let (ip, preauth, browser) = match upgrade_checks(&shared, peer, preauth, &headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let max = shared.config.limits.stream_frame_max + STREAM_MESSAGE_MARGIN;
    let hello = crate::conn::HelloInfo::new(&shared, &headers);
    ws.protocols([SUBPROTOCOL])
        .max_message_size(max)
        .max_frame_size(max)
        .on_upgrade(move |socket| {
            crate::conn::run_stream(shared, socket, ip, preauth, hello, browser)
        })
}

/// Read beyond `stream_frame_max` on a stream connection, bytes: room for
/// the `auth` and `stream.open` text frames (`stream_frame_max` is at least
/// 1024), and nothing like a second frame.
const STREAM_MESSAGE_MARGIN: usize = 1024;

/// The checks every WebSocket upgrade passes (#145 M1): an allowed
/// `Origin` if it has one (N12), the subprotocol, not shutting down, a
/// pre-auth slot and an upgrade token for the client's address. The
/// client's address, its slot and whether it is a browser connection, or
/// the refusal.
#[allow(clippy::result_large_err)] // the refusal is returned at once
fn upgrade_checks(
    shared: &Shared,
    peer: SocketAddr,
    preauth: PreAuth,
    headers: &HeaderMap,
) -> Result<(IpAddr, PreAuth, bool), Response> {
    // N12: first, so a page that is not listed leaves no state behind.
    let Some(browser) = browser_origin(&shared.config.browser, headers) else {
        Stats::bump(&shared.stats.origins_refused);
        let r = (
            StatusCode::FORBIDDEN,
            "this web page may not connect to the relay",
        )
            .into_response();
        return Err(close_if_unauthenticated(r, Some(&preauth)));
    };
    let offered = headers
        .get_all(header::SEC_WEBSOCKET_PROTOCOL)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|p| p.trim() == SUBPROTOCOL);
    if !offered {
        return Err((
            StatusCode::BAD_REQUEST,
            "WebSocket subprotocol batonly.relay.v1 required",
        )
            .into_response());
    }
    if *shared.shutdown.borrow() {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "relay shutting down").into_response());
    }
    let Some(ip) = client_ip(shared, peer, headers) else {
        // Per-address limits cannot be kept for a client with no address.
        return Err((
            StatusCode::BAD_REQUEST,
            "the last X-Forwarded-For entry is not an IP address",
        )
            .into_response());
    };
    // #145 M1: per-IP limits before auth, on the address the proxy reports:
    // a pre-auth slot (taken at accept when the peer is the client), then a
    // token from the upgrade bucket.
    let preauth = if preauth.is_held() {
        // Taken at accept: the TCP peer is the client.
        preauth
    } else {
        // Behind a trusted proxy: one slot per upgrade, keyed by the client.
        match shared.preauth.try_acquire(ip) {
            Some(slot) => PreAuth::held(slot),
            None => {
                return Err(too_many(
                    shared,
                    1000,
                    "too many unauthenticated connections from this address",
                ));
            }
        }
    };
    if let Err(wait) = shared.take_upgrade(ip, 1, false) {
        return Err(too_many(
            shared,
            wait,
            "too many connections from this address",
        ));
    }
    Stats::bump(&shared.stats.connections);
    Ok((ip, preauth, browser))
}

/// Whether an upgrade with `headers` is a browser connection (N12): `false`
/// with no `Origin` header (the apps and the connector), `true` with one
/// `Origin` that `[browser] origins` lists, and `None` (refused) for
/// anything else: an origin not listed, `null`, more than one `Origin`, or
/// one that is not text.
pub(crate) fn browser_origin(
    browser: &crate::config::BrowserConfig,
    headers: &HeaderMap,
) -> Option<bool> {
    let mut all = headers.get_all(header::ORIGIN).iter();
    let Some(first) = all.next() else {
        return Some(false);
    };
    if all.next().is_some() {
        return None;
    }
    let origin = first.to_str().ok()?;
    browser.allows(origin).then_some(true)
}

/// HTTP 429 with `Retry-After` (whole seconds, at least 1).
pub(crate) fn too_many(shared: &Shared, wait_ms: u64, why: &'static str) -> Response {
    shared.stats.count_rate_limited(why);
    let secs = wait_ms.div_ceil(1000).max(1).to_string();
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::RETRY_AFTER, secs)],
        why,
    )
        .into_response()
}

/// `/health`: 200 `{"status":"ok"}` while the last mailbox sweep worked,
/// 503 otherwise. `no-store`, so a CDN in front (Cloudflare, #38) never
/// answers from cache.
///
/// A connection still holding a per-IP pre-auth slot is closed after the
/// answer (#145), so kept-alive health checks cannot pile up slots.
async fn health(
    State(shared): State<Arc<Shared>>,
    preauth: Option<Extension<PreAuth>>,
) -> Response {
    let headers = [
        (header::CONTENT_TYPE, "application/json"),
        (header::CACHE_CONTROL, "no-store"),
    ];
    let r = if shared.healthy.load(Ordering::Relaxed) {
        (headers, r#"{"status":"ok"}"#).into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            headers,
            r#"{"status":"unavailable"}"#,
        )
            .into_response()
    };
    close_if_unauthenticated(r, preauth.as_ref().map(|e| &e.0))
}

/// Whether the relay can believe the address it works out for a client
/// (C74): not when a loopback peer sends `X-Forwarded-For` while
/// `behind_proxy` is off and no proxy ranges are trusted (#492): the
/// address is then the proxy's on this host, shared by every client
/// behind it, and telling it to a client as its own would be wrong.
fn believed_client(shared: &Shared, peer: SocketAddr, headers: &HeaderMap) -> bool {
    !(!shared.config.behind_proxy
        && shared.trusted.is_none()
        && peer.ip().to_canonical().is_loopback()
        && headers.contains_key("x-forwarded-for"))
}

/// `GET /v1/whoami` (C74, #1622): the client's address as the relay sees
/// it, so a connector that asks over IPv4 learns its home's public IPv4
/// address. The answer is `{"seen_from": "<IPv4>"}`, or
/// `{"seen_from": null}` when the relay sees the client on IPv6: nothing
/// else is echoed. `no-store, private`, so no cache keeps or shares it; no
/// `Access-Control-Allow-Origin`, so a web page cannot read it. Limited
/// per client address with the upgrade bucket (the address the proxy
/// reports, not the proxy's own); a client with no address is refused 400,
/// as the WebSocket path does, and so is the #492 case
/// ([`believed_client`]). The address is never logged.
async fn whoami(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(PeerAddr(peer)): ConnectInfo<PeerAddr>,
    preauth: Option<Extension<PreAuth>>,
    headers: HeaderMap,
) -> Response {
    let preauth = preauth.as_ref().map(|e| &e.0);
    let ip =
        client_ip(&shared, peer, &headers).filter(|_| believed_client(&shared, peer, &headers));
    let Some(ip) = ip else {
        let r = (
            StatusCode::BAD_REQUEST,
            [(header::CACHE_CONTROL, "no-store, private")],
            "the relay cannot tell this client's address",
        )
            .into_response();
        return close_if_unauthenticated(r, preauth);
    };
    if let Err(wait) = shared.take_upgrade(ip, 1, false) {
        let mut r = too_many(&shared, wait, "too many connections from this address");
        r.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store, private"),
        );
        return close_if_unauthenticated(r, preauth);
    }
    let body = match ip.to_canonical() {
        IpAddr::V4(a) => format!(r#"{{"seen_from":"{a}"}}"#),
        IpAddr::V6(_) => r#"{"seen_from":null}"#.to_owned(),
    };
    let r = (
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store, private"),
        ],
        body,
    )
        .into_response();
    close_if_unauthenticated(r, preauth)
}

/// Any other path: 404, and the connection is closed after it while it
/// holds a pre-auth slot (#145).
async fn not_found(preauth: Option<Extension<PreAuth>>) -> Response {
    close_if_unauthenticated(
        StatusCode::NOT_FOUND.into_response(),
        preauth.as_ref().map(|e| &e.0),
    )
}

/// Add `Connection: close` to a plain HTTP answer on a connection that
/// still holds a pre-auth slot, or whose TCP peer is the client (#145): a
/// direct connection serves one HTTP request, so neither cheap requests nor
/// signed blob requests (whose URLs are reusable) can keep it open and use
/// up `max_connections` from one address. Behind a trusted proxy the proxy
/// owns the connections and they stay kept alive.
pub(crate) fn close_if_unauthenticated(mut r: Response, preauth: Option<&PreAuth>) -> Response {
    if preauth.is_some_and(|p| p.is_held() || p.is_direct()) {
        r.headers_mut().insert(
            header::CONNECTION,
            header::HeaderValue::from_static("close"),
        );
    }
    r
}
