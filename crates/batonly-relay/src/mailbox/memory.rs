//! In-memory mailbox, for tests. Same rules as the SQLite one; nothing
//! survives the process.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Mutex, MutexGuard};

use batonly_core::types::DeviceId;

use super::{
    Acked, AllowOutcome, Body, BrowserCleanup, Expired, Item, Mailbox, MailboxTotals, NewEnvelope,
    OpenOutcome, Quota, Result, SilentAppDevice, StaleBrowserDevice, StoreOutcome, TokenKind,
    TokenOpen, dedup_end, expired_notice,
};

#[derive(Debug)]
struct Stored {
    origin: Option<(DeviceId, String)>,
    body: Body,
    size: u64,
    expires_at: i64,
}

#[derive(Debug, Default)]
struct Device {
    next_cursor: u64,
    items: BTreeMap<u64, Stored>,
    peers: BTreeSet<DeviceId>,
    tokens: HashMap<String, Token>,
    /// Its first `auth` came over a browser connection (N12, C11).
    browser: bool,
    /// Its last sign-in, ms.
    signed_in_at: i64,
    /// Since when it is on no other device's allowlist, ms.
    unallowed_since: Option<i64>,
}

#[derive(Debug, Clone, Copy)]
struct Token {
    kind: TokenKind,
    expires_at: i64,
    uses_left: u32,
}

impl Token {
    fn live(&self, now: i64) -> bool {
        self.expires_at > now && self.uses_left > 0
    }
}

impl Device {
    fn insert(&mut self, item: Stored) -> u64 {
        let cursor = self.next_cursor;
        self.next_cursor += 1;
        self.items.insert(cursor, item);
        cursor
    }
}

#[derive(Debug)]
struct Dedup {
    expires_at: i64,
    keep_until: i64,
}

#[derive(Debug, Default)]
struct Inner {
    devices: HashMap<DeviceId, Device>,
    dedup: HashMap<(DeviceId, String), Dedup>,
    conn_log: BTreeMap<i64, (DeviceId, String, i64, Option<i64>)>,
    next_log: i64,
}

impl Inner {
    /// Whether another device has `id` on its allowlist.
    fn allowed_by_other(&self, id: &DeviceId) -> bool {
        self.devices
            .iter()
            .any(|(d, dev)| d != id && dev.peers.contains(id))
    }

    fn register(&mut self, device: &DeviceId, now: i64, browser: bool) -> bool {
        if self.devices.contains_key(device) {
            return false;
        }
        let unallowed_since = (!self.allowed_by_other(device)).then_some(now);
        self.devices.insert(
            device.clone(),
            Device {
                next_cursor: 1,
                browser,
                signed_in_at: now,
                unallowed_since,
                ..Device::default()
            },
        );
        true
    }

    /// [`Mailbox::purge_device`].
    fn purge(&mut self, device: &DeviceId, now: i64) {
        if let Some(d) = self.devices.remove(device) {
            // pairing-NEW-3, as in the SQLite mailbox.
            for it in d.items.into_values() {
                if let Some(origin) = &it.origin {
                    self.shorten_dedup(origin, it.expires_at, now);
                }
            }
        }
        for other in self.devices.values_mut() {
            other.peers.remove(device);
        }
        self.dedup.retain(|(from, _), _| from != device);
    }

    /// As `shorten_dedup` in the SQLite mailbox: the entry of an envelope
    /// that left its mailbox at `now` by an ack, a purge or an expiry ends
    /// at [`dedup_end`] at the latest. Never extends it, and leaves alone a
    /// newer entry for the same `(from, id)` (one with another expiry).
    fn shorten_dedup(&mut self, origin: &(DeviceId, String), expires_at: i64, now: i64) {
        let keep_until = dedup_end(now, expires_at);
        if let Some(e) = self
            .dedup
            .get_mut(origin)
            .filter(|e| e.expires_at == expires_at)
        {
            e.keep_until = e.keep_until.min(keep_until);
        }
    }
}

/// The in-memory mailbox.
#[derive(Debug, Default)]
pub struct MemoryMailbox {
    inner: Mutex<Inner>,
}

impl MemoryMailbox {
    /// An empty mailbox.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn body_size(body: &Body) -> u64 {
    match body {
        Body::Envelope(raw) => raw.len() as u64,
        Body::Notice(n) => serde_json::to_string(n).map_or(0, |s| s.len() as u64),
    }
}

impl Mailbox for MemoryMailbox {
    fn register_device(&self, device: &DeviceId, now: i64) -> Result<bool> {
        Ok(self.lock().register(device, now, false))
    }

    fn register_browser_device(&self, device: &DeviceId, now: i64) -> Result<bool> {
        Ok(self.lock().register(device, now, true))
    }

    fn sign_in(&self, device: &DeviceId, now: i64) -> Result<bool> {
        Ok(self
            .lock()
            .devices
            .get_mut(device)
            .map(|d| d.signed_in_at = now)
            .is_some())
    }

    fn stale_browser_devices(
        &self,
        rules: &BrowserCleanup,
        after: Option<&DeviceId>,
        limit: u32,
        now: i64,
    ) -> Result<Vec<StaleBrowserDevice>> {
        let mut g = self.lock();
        let browsers: Vec<DeviceId> = g
            .devices
            .iter()
            .filter(|(_, d)| d.browser)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &browsers {
            let allowed = g.allowed_by_other(id);
            if let Some(d) = g.devices.get_mut(id) {
                if allowed {
                    d.unallowed_since = None;
                } else if d.unallowed_since.is_none() {
                    d.unallowed_since = Some(now);
                }
            }
        }
        let mut out: Vec<StaleBrowserDevice> = g
            .devices
            .iter()
            .filter(|(id, d)| {
                d.browser
                    && after.is_none_or(|a| id.as_str() > a.as_str())
                    && (d.signed_in_at <= rules.signed_in_before
                        || d.unallowed_since
                            .is_some_and(|t| t <= rules.unallowed_since))
            })
            .map(|(id, d)| StaleBrowserDevice {
                device: id.clone(),
                signed_in_at: d.signed_in_at,
            })
            .collect();
        out.sort_by(|a, b| a.device.as_str().cmp(b.device.as_str()));
        out.truncate(limit as usize);
        Ok(out)
    }

    fn remove_stale_browser_device(
        &self,
        stale: &StaleBrowserDevice,
        rules: &BrowserCleanup,
        now: i64,
    ) -> Result<bool> {
        let mut g = self.lock();
        let allowed = g.allowed_by_other(&stale.device);
        let still = g.devices.get(&stale.device).is_some_and(|d| {
            d.browser
                && d.signed_in_at == stale.signed_in_at
                && (d.signed_in_at <= rules.signed_in_before
                    || (!allowed
                        && d.unallowed_since
                            .is_some_and(|t| t <= rules.unallowed_since)))
        });
        if still {
            g.purge(&stale.device, now);
        }
        Ok(still)
    }

    fn silent_app_devices(
        &self,
        signed_in_before: i64,
        after: Option<&DeviceId>,
        limit: u32,
        now: i64,
    ) -> Result<Vec<SilentAppDevice>> {
        let mut g = self.lock();
        for d in g.devices.values_mut() {
            if !d.browser && d.signed_in_at == 0 {
                d.signed_in_at = now;
            }
        }
        let mut out: Vec<SilentAppDevice> = g
            .devices
            .iter()
            .filter(|(id, d)| {
                !d.browser
                    && after.is_none_or(|a| id.as_str() > a.as_str())
                    && d.signed_in_at <= signed_in_before
            })
            .map(|(id, d)| SilentAppDevice {
                device: id.clone(),
                signed_in_at: d.signed_in_at,
            })
            .collect();
        out.sort_by(|a, b| a.device.as_str().cmp(b.device.as_str()));
        out.truncate(limit as usize);
        Ok(out)
    }

    fn remove_silent_app_device(
        &self,
        silent: &SilentAppDevice,
        signed_in_before: i64,
        now: i64,
    ) -> Result<bool> {
        let mut g = self.lock();
        let still = g.devices.get(&silent.device).is_some_and(|d| {
            !d.browser
                && d.signed_in_at == silent.signed_in_at
                && d.signed_in_at <= signed_in_before
        });
        if still {
            g.purge(&silent.device, now);
        }
        Ok(still)
    }

    fn device_exists(&self, device: &DeviceId) -> Result<bool> {
        Ok(self.lock().devices.contains_key(device))
    }

    fn purge_device(&self, device: &DeviceId, now: i64) -> Result<()> {
        self.lock().purge(device, now);
        Ok(())
    }

    fn allow_peer(&self, device: &DeviceId, peer: &DeviceId, max: u32) -> Result<AllowOutcome> {
        let mut g = self.lock();
        let Some(d) = g.devices.get_mut(device) else {
            return Ok(AllowOutcome::Full);
        };
        if d.peers.contains(peer) {
            return Ok(AllowOutcome::Allowed);
        }
        if d.peers.len() as u64 >= u64::from(max) {
            return Ok(AllowOutcome::Full);
        }
        d.peers.insert(peer.clone());
        // N12: it is on another device's allowlist now.
        if peer != device
            && let Some(p) = g.devices.get_mut(peer)
        {
            p.unallowed_since = None;
        }
        Ok(AllowOutcome::Allowed)
    }

    fn remove_peer(&self, device: &DeviceId, peer: &DeviceId) -> Result<()> {
        if let Some(d) = self.lock().devices.get_mut(device) {
            d.peers.remove(peer);
        }
        Ok(())
    }

    fn peers(&self, device: &DeviceId) -> Result<Vec<DeviceId>> {
        Ok(self
            .lock()
            .devices
            .get(device)
            .map(|d| d.peers.iter().cloned().collect())
            .unwrap_or_default())
    }

    fn is_peer(&self, device: &DeviceId, peer: &DeviceId) -> Result<bool> {
        Ok(self
            .lock()
            .devices
            .get(device)
            .is_some_and(|d| d.peers.contains(peer)))
    }

    fn open_pair_token(
        &self,
        device: &DeviceId,
        token: &str,
        open: &TokenOpen,
    ) -> Result<OpenOutcome> {
        let &TokenOpen {
            kind,
            expires_at,
            max_uses,
            max_live_invites,
            now,
        } = open;
        let mut g = self.lock();
        let Some(d) = g.devices.get_mut(device) else {
            return Ok(OpenOutcome::Opened);
        };
        // A token that no longer admits anything (expired or used up, not
        // swept yet) is gone: opening it again is a new token.
        if d.tokens.get(token).is_some_and(|t| !t.live(now)) {
            d.tokens.remove(token);
        }
        if let Some(e) = d.tokens.get_mut(token) {
            e.expires_at = e.expires_at.min(expires_at);
            e.uses_left = e.uses_left.min(max_uses);
            return Ok(OpenOutcome::Opened);
        }
        if kind == TokenKind::Invite {
            let live = d
                .tokens
                .values()
                .filter(|t| t.kind == TokenKind::Invite && t.live(now))
                .count();
            if live >= max_live_invites as usize {
                return Ok(OpenOutcome::TooMany);
            }
        }
        d.tokens.insert(
            token.to_owned(),
            Token {
                kind,
                expires_at,
                uses_left: max_uses,
            },
        );
        Ok(OpenOutcome::Opened)
    }

    fn close_pair_token(&self, device: &DeviceId, token: &str) -> Result<()> {
        if let Some(d) = self.lock().devices.get_mut(device) {
            d.tokens.remove(token);
        }
        Ok(())
    }

    fn store(
        &self,
        env: &NewEnvelope<'_>,
        pair_token: Option<&str>,
        quota: &Quota,
        now: i64,
    ) -> Result<StoreOutcome> {
        let mut g = self.lock();
        let key = (env.from.clone(), env.id.to_owned());
        if let Some(d) = g.dedup.get(&key).filter(|d| d.keep_until > now) {
            return Ok(StoreOutcome::Duplicate {
                expires_at: d.expires_at,
            });
        }
        let Some(dev) = g.devices.get_mut(env.to) else {
            return Ok(StoreOutcome::NotAllowed);
        };
        let allowlisted = dev.peers.contains(env.from);
        let use_token = match pair_token {
            Some(t) if !allowlisted => dev
                .tokens
                .get(t)
                .filter(|t| t.live(now))
                .map(|_| t.to_owned()),
            _ => None,
        };
        if !allowlisted && use_token.is_none() {
            return Ok(StoreOutcome::NotAllowed);
        }
        let size = env.raw.len() as u64;
        let (mut items, mut bytes, mut s_items, mut s_bytes) = (0u64, 0u64, 0u64, 0u64);
        for it in dev.items.values() {
            items += 1;
            bytes += it.size;
            if it.origin.as_ref().is_some_and(|(f, _)| f == env.from) {
                s_items += 1;
                s_bytes += it.size;
            }
        }
        if items + 1 > quota.items
            || bytes + size > quota.bytes
            || s_items + 1 > quota.sender_items
            || s_bytes + size > quota.sender_bytes
        {
            return Ok(StoreOutcome::MailboxFull);
        }
        let live = g
            .dedup
            .iter()
            .filter(|((f, _), d)| f == env.from && d.keep_until > now)
            .count() as u64;
        if live >= quota.dedup_per_sender {
            return Ok(StoreOutcome::SenderBusy);
        }
        let dev = g.devices.get_mut(env.to).expect("checked above");
        let cursor = dev.insert(Stored {
            origin: Some((env.from.clone(), env.id.to_owned())),
            body: Body::Envelope(env.raw.to_owned()),
            size,
            expires_at: env.expires_at,
        });
        if let Some(t) = use_token {
            let left = dev.tokens.get_mut(&t).map_or(0, |e| {
                e.uses_left -= 1;
                e.uses_left
            });
            if left == 0 {
                dev.tokens.remove(&t);
            }
        }
        g.dedup.insert(
            key,
            Dedup {
                expires_at: env.expires_at,
                keep_until: env.dedup_until,
            },
        );
        Ok(StoreOutcome::Stored {
            cursor,
            expires_at: env.expires_at,
            allowlisted,
        })
    }

    fn fetch(
        &self,
        device: &DeviceId,
        after: u64,
        limit: u32,
        max_bytes: usize,
        now: i64,
    ) -> Result<Vec<Item>> {
        let g = self.lock();
        let Some(d) = g.devices.get(device) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        let mut used = 0usize;
        for (&cursor, it) in d
            .items
            .range(after.saturating_add(1)..)
            .filter(|(_, it)| it.expires_at > now)
            .take(limit as usize)
        {
            let size = usize::try_from(it.size).unwrap_or(usize::MAX);
            if !out.is_empty() && used.saturating_add(size) > max_bytes {
                break;
            }
            used = used.saturating_add(size);
            out.push(Item {
                cursor,
                origin: it.origin.clone(),
                body: it.body.clone(),
            });
        }
        Ok(out)
    }

    fn count_after(&self, device: &DeviceId, after: u64, now: i64) -> Result<u64> {
        Ok(self.lock().devices.get(device).map_or(0, |d| {
            u64::from(
                d.items
                    .range(after.saturating_add(1)..)
                    .any(|(_, it)| it.expires_at > now),
            )
        }))
    }

    fn count(&self, device: &DeviceId, now: i64) -> Result<u64> {
        Ok(self.lock().devices.get(device).map_or(0, |d| {
            d.items.values().filter(|it| it.expires_at > now).count() as u64
        }))
    }

    fn ack(&self, device: &DeviceId, cursors: &[u64], now: i64) -> Result<Vec<Acked>> {
        let mut g = self.lock();
        let Some(d) = g.devices.get_mut(device) else {
            return Ok(Vec::new());
        };
        let gone: Vec<_> = cursors
            .iter()
            .filter_map(|c| d.items.remove(c))
            .filter_map(|it| it.origin.map(|o| (o, it.expires_at)))
            .collect();
        let mut out = Vec::with_capacity(gone.len());
        for (origin, expires_at) in gone {
            // pairing-NEW-3, as in the SQLite mailbox.
            g.shorten_dedup(&origin, expires_at, now);
            let (from, id) = origin;
            out.push(Acked { from, id });
        }
        Ok(out)
    }

    fn expire(&self, now: i64, notice_ttl_ms: i64) -> Result<Vec<Expired>> {
        let mut g = self.lock();
        let mut gone = Vec::new();
        for (to, d) in &mut g.devices {
            let dead: Vec<u64> = d
                .items
                .iter()
                .filter(|(_, it)| it.expires_at <= now)
                .map(|(&c, _)| c)
                .collect();
            for c in dead {
                if let Some(it) = d.items.remove(&c)
                    && let Some((from, id)) = it.origin
                {
                    gone.push((from, to.clone(), id, it.expires_at));
                }
            }
            d.tokens.retain(|_, t| t.live(now));
        }
        gone.sort_by_key(|g| g.3);
        let mut out = Vec::new();
        for (from, to, id, expired_at) in gone {
            // pairing-NEW-3, as in the SQLite mailbox.
            let origin = (from, id);
            g.shorten_dedup(&origin, expired_at, now);
            let (from, id) = origin;
            let noticed = if let Some(s) = g.devices.get_mut(&from) {
                let body = Body::Notice(expired_notice(&id, &to, expired_at));
                let size = body_size(&body);
                s.insert(Stored {
                    origin: None,
                    body,
                    size,
                    expires_at: now + notice_ttl_ms,
                });
                true
            } else {
                false
            };
            out.push(Expired {
                from,
                to,
                id,
                noticed,
            });
        }
        g.dedup.retain(|_, d| d.keep_until > now);
        Ok(out)
    }

    fn log_connect(&self, device: &DeviceId, ip: &str, at: i64) -> Result<i64> {
        let mut g = self.lock();
        g.next_log += 1;
        let id = g.next_log;
        g.conn_log
            .insert(id, (device.clone(), ip.to_owned(), at, None));
        Ok(id)
    }

    fn log_disconnect(&self, log_id: i64, at: i64) -> Result<()> {
        if let Some(e) = self.lock().conn_log.get_mut(&log_id) {
            e.3 = Some(at);
        }
        Ok(())
    }

    fn prune_connection_logs(&self, before: i64) -> Result<u64> {
        let mut g = self.lock();
        let n = g.conn_log.len();
        g.conn_log.retain(|_, e| e.2 >= before);
        Ok((n - g.conn_log.len()) as u64)
    }

    fn connection_logs(&self, device: &DeviceId) -> Result<Vec<(String, i64, Option<i64>)>> {
        Ok(self
            .lock()
            .conn_log
            .values()
            .filter(|e| &e.0 == device)
            .map(|e| (e.1.clone(), e.2, e.3))
            .collect())
    }

    fn totals(&self) -> Result<MailboxTotals> {
        let g = self.lock();
        let mut t = MailboxTotals {
            devices: g.devices.len() as u64,
            ..MailboxTotals::default()
        };
        for d in g.devices.values() {
            let items = d.items.len() as u64;
            let bytes: u64 = d.items.values().map(|it| it.size).sum();
            t.items += items;
            t.bytes += bytes;
            t.max_items = t.max_items.max(items);
            t.max_bytes = t.max_bytes.max(bytes);
        }
        Ok(t)
    }
}
