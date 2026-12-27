//! How the orchestrator reaches A's `Requester` (mode3.md § 2.2; spec § 2
//! step 4): by requests over a channel, served by the app's worker thread,
//! which owns the requester.
//!
//! - [`ChannelMail`] is the orchestrator's end ([`super::host::Mail`]). Every
//!   call sends a request and waits for the answer for at most
//!   [`ChannelMail::timeout`]; no answer says so in the type
//!   ("unknown", `None`, `Err`), and the orchestrator skips the step the
//!   call was for. It never waits forever, never panics, and never
//!   blocks the thread it runs on.
//! - [`MailServer`] is the worker's end. [`MailServer::serve`] answers at
//!   most `max` requests per call, so a burst of them can't starve the
//!   worker's deliveries; the rest wait for the next turn. A request whose
//!   asker has stopped waiting is answered into the void.
//!
//! The requester stays the only sealer: an offer or a close is queued by
//! the worker with `queue_tunnel_offer` and `queue_tunnel_close`.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use async_trait::async_trait;
use batonly_core::mode3::{ACloseReason, TunnelOffer};
use batonly_core::types::{DeviceId, Uuid7};
use tokio::sync::{mpsc, oneshot};

use super::host::{Mail, PairStanding};
use super::tunnel_end::Gates;
use crate::requester::Requester;

/// How long the orchestrator waits for one answer.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
/// How many requests the worker answers in one turn of its loop.
pub const DEFAULT_BATCH: usize = 16;

type Reply<T> = oneshot::Sender<T>;

/// One request to the requester.
pub enum Call {
    Offer(DeviceId, Box<TunnelOffer>, Reply<Result<(), String>>),
    Close(
        DeviceId,
        String,
        Option<Uuid7>,
        ACloseReason,
        Reply<Result<(), String>>,
    ),
    Standing(DeviceId, Reply<PairStanding>),
    CancelOwed(String, Reply<Option<bool>>),
    Allowed(DeviceId, String, String, Reply<bool>),
    DropOffers(DeviceId, String, Reply<usize>),
    Tidy(Reply<()>),
    Gate(DeviceId, Arc<AtomicBool>, Reply<Gates>),
    Bind(DeviceId, String, Reply<Result<Option<String>, String>>),
}

impl std::fmt::Debug for Call {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Call")
    }
}

impl Call {
    /// Answers the request with `req`. Never panics; an asker that has gone
    /// is ignored.
    pub fn answer(self, req: &Requester) {
        match self {
            // An asker that gave up isn't served later: the actor treats its
            // timeout as "not done" and asks again, so executing the old
            // request would queue the envelope twice (R2).
            Self::Offer(_, _, r) | Self::Close(_, _, _, _, r) if r.is_closed() => {}
            Self::Offer(peer, offer, r) => {
                let _ = r.send(
                    req.queue_tunnel_offer(&peer, &offer)
                        .map(|_| ())
                        .map_err(|e| e.to_string()),
                );
            }
            Self::Close(peer, task, tunnel, why, r) => {
                let _ = r.send(
                    req.queue_tunnel_close(&peer, &task, tunnel.as_ref(), why)
                        .map(|_| ())
                        .map_err(|e| e.to_string()),
                );
            }
            Self::Standing(peer, r) => {
                let _ = r.send(req.mode3_pair_standing(&peer));
            }
            Self::CancelOwed(local, r) => {
                let _ = r.send(req.mode3_cancel_owed(&local).ok());
            }
            Self::Allowed(peer, agent, image, r) => {
                let ok = req.mode3_send_allowed(&peer, &agent).is_ok()
                    && req
                        .mode3_approval(&peer, &agent)
                        .ok()
                        .flatten()
                        .is_some_and(|a| a.image.as_str() == image);
                let _ = r.send(ok);
            }
            Self::DropOffers(peer, task, r) => {
                let n = match req.drop_unpushed_offers(&peer, &task) {
                    Ok(n) => n,
                    Err(e) => {
                        batonly_core::elog!("batonly: mode3: taking back an unpushed offer: {e}");
                        0
                    }
                };
                let _ = r.send(n);
            }
            Self::Tidy(r) => {
                if let Err(e) = req.tidy_mode3_rows() {
                    batonly_core::elog!("batonly: mode3: tidying rows: {e}");
                }
                let _ = r.send(());
            }
            Self::Gate(peer, latch, r) => {
                let _ = r.send(req.tunnel_gates(&peer, latch));
            }
            Self::Bind(peer, task, r) => {
                let a = match req.mode3_task(&peer, &task) {
                    Ok(t) => Ok(t.map(|t| t.local_id)),
                    Err(e) => {
                        batonly_core::elog!("batonly: mode3: binding a request to its task: {e}");
                        Err(e.to_string())
                    }
                };
                let _ = r.send(a);
            }
        }
    }
}

/// The orchestrator's end.
#[derive(Clone, Debug)]
pub struct ChannelMail {
    tx: mpsc::UnboundedSender<Call>,
    /// How long one answer is waited for.
    pub timeout: Duration,
}

/// The worker's end.
#[derive(Debug)]
pub struct MailServer {
    rx: mpsc::UnboundedReceiver<Call>,
}

/// A connected pair.
#[must_use]
pub fn channel(timeout: Duration) -> (ChannelMail, MailServer) {
    let (tx, rx) = mpsc::unbounded_channel();
    (ChannelMail { tx, timeout }, MailServer { rx })
}

impl MailServer {
    /// Answers at most `max` waiting requests with `req`; returns how many.
    /// Never waits.
    pub fn serve(&mut self, req: &Requester, max: usize) -> usize {
        let mut n = 0;
        while n < max
            && let Ok(call) = self.rx.try_recv()
        {
            call.answer(req);
            n += 1;
        }
        n
    }

    /// The next request, waiting for it on the calling (non-async) thread;
    /// `None` once every [`ChannelMail`] is gone. For a thread that serves
    /// requests by itself (the tests' requester thread).
    pub fn next_blocking(&mut self) -> Option<Call> {
        self.rx.blocking_recv()
    }

    /// Whether requests are waiting (the worker wakes for them).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rx.is_empty()
    }
}

impl ChannelMail {
    /// Sends the request `make` builds and waits for its answer, at most
    /// [`Self::timeout`]. `None`: the worker is gone or too busy.
    async fn ask<T>(&self, make: impl FnOnce(Reply<T>) -> Call) -> Option<T> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(make(tx)).ok()?;
        tokio::time::timeout(self.timeout, rx).await.ok()?.ok()
    }
}

#[async_trait]
impl Mail for ChannelMail {
    async fn offer(&self, peer: &DeviceId, offer: &TunnelOffer) -> Result<(), String> {
        self.ask(|r| Call::Offer(peer.clone(), Box::new(offer.clone()), r))
            .await
            .unwrap_or_else(|| Err("no answer from the requester".into()))
    }

    async fn close(
        &self,
        peer: &DeviceId,
        task_id: &str,
        tunnel_id: Option<&Uuid7>,
        why: ACloseReason,
    ) -> Result<(), String> {
        self.ask(|r| Call::Close(peer.clone(), task_id.to_owned(), tunnel_id.cloned(), why, r))
            .await
            .unwrap_or_else(|| Err("no answer from the requester".into()))
    }

    async fn pair_standing(&self, peer: &DeviceId) -> PairStanding {
        self.ask(|r| Call::Standing(peer.clone(), r))
            .await
            .unwrap_or(PairStanding::Unknown)
    }

    async fn cancel_owed(&self, local_id: &str) -> Option<bool> {
        self.ask(|r| Call::CancelOwed(local_id.to_owned(), r))
            .await
            .flatten()
    }

    async fn allowed(&self, peer: &DeviceId, agent: &str, image: &str) -> Option<bool> {
        self.ask(|r| Call::Allowed(peer.clone(), agent.to_owned(), image.to_owned(), r))
            .await
    }

    async fn drop_unpushed_offers(&self, peer: &DeviceId, task_id: &str) -> usize {
        self.ask(|r| Call::DropOffers(peer.clone(), task_id.to_owned(), r))
            .await
            .unwrap_or(0)
    }

    async fn tidy_rows(&self) {
        let _ = self.ask(Call::Tidy).await;
    }

    async fn attach_gate(&self, peer: &DeviceId, latch: Arc<AtomicBool>) -> Option<Gates> {
        self.ask(|r| Call::Gate(peer.clone(), latch, r)).await
    }

    async fn bind(&self, peer: &DeviceId, task_id: &str) -> Result<Option<String>, String> {
        self.ask(|r| Call::Bind(peer.clone(), task_id.to_owned(), r))
            .await
            .unwrap_or_else(|| Err("no answer from the requester".into()))
    }
}
