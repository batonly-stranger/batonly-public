//! The daemon's relay connection: push mode, reconnect with backoff, push
//! the outbox, open and commit each delivery, then ack it.
//!
//! In push mode the relay sends every unacked item again after each
//! (re)connect, so the daemon keeps no fetch cursor of its own; it records
//! the last acked cursor for diagnostics only.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use batonly_core::elog;
use batonly_core::log::untrusted;
use batonly_core::types::DeviceId;
use batonly_relay_client::client::{Backoff, Client, ClientError, DisconnectCause, Event};
use batonly_relay_client::frames::ErrorCode as RelayCode;
use tokio::sync::mpsc;
use tokio::time::{Instant, interval, sleep_until};

use super::blobs::SlotRequest;
use super::status::{self, RelayState};
use super::wire::WireStore;
use super::{ReceiveOutcome, Shared, until_set};

/// The [`DisconnectCause::Local`] reason when the daemon stops.
const STOPPING: &str = "stopping";
/// The [`DisconnectCause::Local`] reason when this device's key change
/// closed the old ID's session for good.
const KEY_CHANGED: &str = "the device key changed";
/// Why the connection ended for `pair.invite` ([`super::pair_invite`]).
const PAIRING: &str = "this computer is pairing";
/// Most rounds of [`drain_mailbox`]: 100 items each.
const DRAIN_ROUNDS: usize = 50;
/// First wait between connection attempts (before jitter).
const MIN_BACKOFF: Duration = Duration::from_millis(250);
/// Longest wait between connection attempts, unless the relay asks for
/// longer with `retry_after_ms`.
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// A connection that stayed up this long starts the backoff over (#245).
const STABLE_FOR: Duration = Duration::from_secs(30);
/// How often a device barred from signing in looks again.
const BARRED_LOOK: Duration = Duration::from_secs(2);

#[allow(clippy::too_many_lines)] // the dial, with its two guard checks
pub(super) async fn run(
    shared: Arc<Shared>,
    slots: Arc<tokio::sync::Mutex<mpsc::Receiver<SlotRequest>>>,
) {
    // Held for the run; a restart (after a panic) takes it again.
    let mut slots = slots.lock().await;
    let mut backoff = Backoff::new(MIN_BACKOFF, MAX_BACKOFF, STABLE_FOR);
    // The relay URL the client last refused to dial without TLS, so the
    // refusal is logged once, not on every look.
    let mut refused: Option<String> = None;
    // Why this device may not sign in (a key change closed the old ID's
    // session), so it is logged once.
    let mut barred: Option<String> = None;
    // A fixed auth timestamp (tests with a manual relay clock) moves on
    // with the daemon's clock, so a reconnect after it moved still signs
    // in: the time given, plus how far the daemon's clock moved since.
    let started = shared.now().unix_millis();
    loop {
        if shared.stopped() {
            return;
        }
        // Tests: the relay loop ends here, as a panic would (#279: a
        // restart of the loop while a key change closes or wipes the old ID
        // must never sign in as it).
        #[cfg(any(test, feature = "test-util"))]
        shared.fault_task("relay_dial");
        // The relay keeps one connection per device: while `batonly pair`
        // runs on this device, stay off so the two do not replace each other.
        if shared.sealer.dir.pairing_in_progress() {
            shared
                .status
                .set_relay(RelayState::OffForPairing, None, None);
            shared.sleep_or_stop(Duration::from_secs(2)).await;
            continue;
        }
        // An erase has purged the relay and is forgetting the pairs: a
        // connection made now would outlive the last pair.
        if shared.erasing.load(std::sync::atomic::Ordering::SeqCst) {
            shared.sleep_or_stop(Duration::from_millis(100)).await;
            continue;
        }
        let Some(url) = shared.relay_url_to_dial() else {
            // Nobody paired yet: wait for a peer file.
            shared.status.set_relay(RelayState::NoRelay, None, None);
            shared.reload_peers();
            shared.sleep_or_stop(Duration::from_secs(2)).await;
            continue;
        };
        // Before every connect, and so at start: a key change that closed
        // the old ID's session for good (plan § 2.3 6c) allows no sign-in as
        // that ID. Nothing is refused without a key change.
        //
        // Held from this first ask to the end of the second (after the
        // connection is up) and the `connected` flag: step 6c takes it after
        // writing its mark, so a sign-in already under way is waited for
        // and ended, and none begins after (#279, P2-2).
        let mut dial = Some(shared.relay_dial.lock().await);
        // A pairing that began since the look above: `pair.invite` takes
        // `relay_dial` after its lock, so this look cannot miss it.
        if shared.sealer.dir.pairing_in_progress() {
            continue;
        }
        let key = match shared.sealer.keys.signer().sign_in_key() {
            Ok(k) => k,
            Err(e) => {
                // Said once per reason, not on every look.
                if barred.as_deref() != Some(e.0.as_str()) {
                    elog!("batonly-connector: relay: {e}");
                    barred = Some(e.0);
                }
                // Looked at again every 2 s: no `retry_at`, so the state
                // stays one value (and one event) while it lasts.
                shared.status.set_relay(
                    RelayState::Retrying,
                    None,
                    Some(status::CAUSE_SIGN_IN_BARRED),
                );
                drop(dial.take());
                shared.sleep_or_stop(BARRED_LOOK).await;
                continue;
            }
        };
        barred = None;
        let key = key.signing_key().clone();
        // The relay's retry_after_ms, if it refused this attempt with one
        // (a rate-limited auth): wait at least that (relay.md).
        let mut retry_after = None;
        // Why the attempt failed, for the status (a code, never text).
        let mut cause = None;
        let mut opts = shared.client_opts.clone();
        opts.ts = opts
            .ts
            .map(|ts| ts.saturating_add(shared.now().unix_millis().saturating_sub(started)));
        shared.status.set_relay(RelayState::Connecting, None, None);
        // Bounded (P2-2c): a hung sign-in must not hold the dial lock for
        // ever. A connect that times out is dropped with its connection.
        let connected = match tokio::time::timeout(
            super::own_rotation::RELAY_CONNECT_LIMIT,
            Client::connect(&url, &key, &opts),
        )
        .await
        {
            Ok(r) => r,
            Err(_) => Err(ClientError::Timeout(
                super::own_rotation::RELAY_CONNECT_LIMIT,
            )),
        };
        match connected {
            Ok((client, ok)) => {
                // C74: the address the relay saw this connection come from,
                // kept only while an agent has the lookup tool.
                if let Some(seen) = ok.seen_from.as_deref()
                    && shared
                        .owner_skills
                        .as_ref()
                        .is_some_and(|s| !s.lookups.is_empty())
                    && let Ok(own) =
                        crate::lookup::net::NetView::own_networks(&crate::lookup::net::SystemNet)
                            .await
                {
                    shared.home.seen_from(seen, &own);
                }
                // Tests: the window between the first ask and this one.
                shared.rotation_point("relay_connected").await;
                // The guard asked once more, now that the connection is up
                // (R929-5): the step that closes the old ID's session for
                // good (#279, 6c) may have written its mark between the
                // first ask and this connection. The loop then ends the
                // connection it just made, and `serve` ends one made after
                // the mark by its reset signal.
                if let Err(e) = shared.sealer.keys.signer().sign_in_key() {
                    if barred.as_deref() != Some(e.0.as_str()) {
                        elog!("batonly-connector: relay: {e}");
                        barred = Some(e.0);
                    }
                    shared.status.set_relay(
                        RelayState::Retrying,
                        None,
                        Some(status::CAUSE_SIGN_IN_BARRED),
                    );
                    client.close().await;
                    drop(dial.take());
                    shared.sleep_or_stop(BARRED_LOOK).await;
                    continue;
                }
                // Not reset here: a relay that accepts and then closes at
                // once would get a reconnect every 250 ms (#245).
                elog!(
                    "batonly-connector: relay connected ({})",
                    client.tls_summary().unwrap_or_else(|| "no TLS".to_owned())
                );
                shared.connected.send_replace(true);
                shared.status.set_relay(RelayState::Connected, None, None);
                drop(dial.take());
                let started = Instant::now();
                *shared
                    .relay_now
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(url.clone());
                refused = None;
                // Read before the client moves into the session.
                offer_stream(&shared, &client, &url, &opts);
                session(&shared, client, &mut slots).await;
                connection_ended(&shared);
                shared.connected.send_replace(false);
                backoff.connection_ended(started.elapsed());
            }
            // Not a connection failure: the same answer every time, until
            // the URL changes (another pairing) or its host resolves to
            // this computer again. Said once, then looked at again at the
            // longest wait, without the backoff's log line each time.
            Err(e @ ClientError::Cleartext(_)) => {
                if refused.as_deref() != Some(url.as_str()) {
                    elog!(
                        "batonly-connector: relay {}: not connecting: {}",
                        super::relay_url::origin(&url),
                        untrusted(&e.to_string())
                    );
                    refused = Some(url);
                }
                shared.status.set_relay(
                    RelayState::Retrying,
                    Some(MAX_BACKOFF),
                    Some(status::CAUSE_NOT_TLS),
                );
                drop(dial.take());
                shared.sleep_or_stop(MAX_BACKOFF).await;
                continue;
            }
            Err(e) => {
                // The relay's scheme, host and port: a path or query is
                // not for the log.
                // The error and its cause can carry the relay's own text
                // (an error message, a close reason): audit CN-06.
                elog!(
                    "batonly-connector: relay {}: could not connect: {} (cause={})",
                    super::relay_url::origin(&url),
                    untrusted(&e.to_string()),
                    untrusted(&DisconnectCause::of(&e).to_string())
                );
                retry_after = e.retry_after();
                cause = Some(status::relay_cause(&e));
            }
        }
        drop(dial.take());
        if shared.stopped() {
            return;
        }
        let wait = backoff.wait_at_least(retry_after.unwrap_or_default());
        // A session that ended has no cause the loop knows: none is given.
        shared
            .status
            .set_relay(RelayState::Retrying, Some(wait), cause);
        shared.sleep_or_stop(wait).await;
    }
}

/// The `stream_url` of `hello` that Mode 3 may use: the relay has the
/// stream feature and the URL passes
/// [`check_stream_url`](batonly_relay_client::stream::url::check_stream_url)
/// against `relay_url`. Anything else is `None` (fail closed).
fn stream_url_of<'a>(
    hello: &'a batonly_relay_client::frames::Hello,
    relay_url: &str,
) -> Option<&'a str> {
    hello
        .stream_url
        .as_deref()
        .filter(|_| {
            hello
                .features
                .iter()
                .any(|f| f == batonly_relay_client::frames::FEATURE_STREAM)
        })
        .filter(
            |u| match batonly_relay_client::stream::url::check_stream_url(u, relay_url) {
                Ok(()) => true,
                Err(e) => {
                    elog!(
                        "batonly-connector: relay stream_url refused: {}",
                        untrusted(&e.to_string())
                    );
                    false
                }
            },
        )
}

/// The relay's hello says whether it carries Mode 3 streams and where
/// (mode3.md § 3.1). Only a `stream_url` that passes
/// [`check_stream_url`](batonly_relay_client::stream::url::check_stream_url)
/// against the relay URL is used; anything else leaves Mode 3 off for this
/// connection. The live value is what admission reads
/// ([`crate::orchestrator::Orchestrator::set_relay_stream`]).
fn offer_stream(
    shared: &Shared,
    client: &Client,
    relay_url: &str,
    opts: &batonly_relay_client::client::Options,
) {
    use crate::mode3::relay_transport::{RelayEndpoint, RelayTunnelTransport};
    let url = stream_url_of(client.hello(), relay_url);
    let Some(stream_url) = url else {
        withdraw_stream(shared);
        return;
    };
    // The same relay and stream URL as before: the transport is kept, with
    // the link state of every attempt's open connection. Streams are
    // connections of their own, so a reconnect of this one says nothing
    // about them, and the 60 s detach rule must not see one as lost.
    if shared
        .mode3
        .transport()
        .is_some_and(|t| t.same_endpoint(relay_url, stream_url))
    {
        shared.orch.set_relay_stream(true);
        return;
    }
    // Another endpoint (or none yet): a new transport; `set_transport`
    // registers the attempts still offered or running from their records
    // and key-store secrets.
    let transport = Arc::new(RelayTunnelTransport::new(RelayEndpoint {
        relay_url: relay_url.to_owned(),
        stream_url: stream_url.to_owned(),
        key: shared.sealer.keys.signer().clone(),
        options: opts.clone(),
        timing: batonly_relay_client::stream::Timing::default(),
    }));
    shared.mode3.set_transport(&transport);
    shared.orch.set_relay_stream(true);
}

/// The relay offers no stream (its hello has none that may be used): no
/// Mode 3 task is admitted and the attempts lose their transport.
fn withdraw_stream(shared: &Shared) {
    shared.orch.set_relay_stream(false);
    shared.mode3.clear_transport();
}

/// The connection ended: no new Mode 3 task is admitted until the next
/// hello. The transport stays, so the streams of running attempts (which
/// are connections of their own) keep their link state; the next hello
/// keeps it for the same endpoint and replaces or withdraws it otherwise.
pub(super) fn connection_ended(shared: &Shared) {
    shared.orch.set_relay_stream(false);
}

/// One connection, until it fails or the daemon stops. Every end is logged
/// with its cause, the connection's age and traffic (#181).
async fn session(shared: &Shared, mut client: Client, slots: &mut mpsc::Receiver<SlotRequest>) {
    let cause = serve(shared, &mut client, slots).await;
    let report = client.disconnect_report(&cause);
    let stopping = matches!(&cause, DisconnectCause::Local(why) if why == STOPPING);
    // A normal close from the relay (1000) is routine; so is stopping.
    if stopping
        || matches!(
            cause,
            DisconnectCause::WsClose {
                code: Some(1000),
                ..
            }
        )
    {
        elog!("batonly-connector: relay closed: {}", untrusted(&report));
    } else {
        elog!(
            "batonly-connector: relay disconnected: {}",
            untrusted(&report)
        );
    }
    if stopping {
        client.close().await;
    }
}

/// One relay call that gives up only after `limit` with no progress (no
/// byte either way; [`batonly_relay_client::client::within`]), so a slow link
/// that keeps moving is never cut off. `Err`: the connection must end (no
/// progress, or a connection failure); `Ok(Err(..))` is the relay's
/// refusal. A call given up may leave the rest of its frame unsent; that
/// is safe only because the caller then drops the connection.
pub(super) async fn bounded<T>(
    limit: Duration,
    client: &mut Client,
    call: impl AsyncFnOnce(&mut Client) -> Result<T, ClientError>,
) -> Result<Result<T, ClientError>, DisconnectCause> {
    match batonly_relay_client::client::within(client, limit, call).await {
        Err(e) if e.code().is_none() => Err(client.disconnect_cause(&e)),
        r => Ok(r),
    }
}

/// One timed line for a task's event that went to the relay (C101): its size and how long it took from the moment it
/// was sealed (the result ready) to the relay taking it (`refused` is the relay's refusal code). Only for an `a2a.event`
/// of a task; never any of its content, a name or a key: the task's short ID, bytes and milliseconds.
fn log_result_sent(shared: &Shared, w: &Waiting, refused: Option<&str>) {
    let (true, Some(task)) = (
        w.row.kind == "a2a.event" && w.row.final_event,
        w.row.task_id.as_deref(),
    ) else {
        return;
    };
    let took = shared.now().unix_millis().saturating_sub(w.sealed_ms);
    let task = crate::notices::short_task(task);
    match refused {
        None => elog!(
            "batonly-connector: task {task}: result sent ({} bytes) in {took} ms",
            w.row.envelope.to_string().len()
        ),
        Some(code) => elog!(
            "batonly-connector: task {task}: result not taken by the relay after {took} ms ({code})"
        ),
    }
}

/// A relay call that takes at least this long is named in the log
/// ([`bounded_as`]).
const SLOW_CALL: Duration = Duration::from_secs(5);

/// [`bounded`], and a call that took [`SLOW_CALL`] or more is logged with
/// its name (what it was, and the device it was about): the log then says
/// which call held the one relay connection, for a command waiting behind it
/// (C100, #1818). Only the call's name and a device ID, never a payload.
pub(super) async fn bounded_as<T>(
    what: String,
    limit: Duration,
    client: &mut Client,
    call: impl AsyncFnOnce(&mut Client) -> Result<T, ClientError>,
) -> Result<Result<T, ClientError>, DisconnectCause> {
    let started = std::time::Instant::now();
    let r = bounded(limit, client, call).await;
    let took = started.elapsed();
    if took >= SLOW_CALL {
        elog!(
            "batonly-connector: relay call {what} took {} ms{}",
            took.as_millis(),
            if r.is_err() {
                " and ended the connection"
            } else {
                ""
            }
        );
    }
    r
}

/// The body of [`session`]: returns why the connection ended.
///
/// Every request (and ping) ends the connection after
/// `relay_timing.request` with no progress, and a connection with no byte
/// received for `relay_timing.silent_for` ends, so a
/// half-open connection never waits for TCP to give up. Every write is
/// awaited in the branch that won, never raced against another branch:
/// only `next_event` (a read, which keeps a partial frame in tungstenite's
/// buffer) is cancelled; a write cut short by its time limit ends the
/// connection.
async fn serve(
    shared: &Shared,
    client: &mut Client,
    slots: &mut mpsc::Receiver<SlotRequest>,
) -> DisconnectCause {
    let t = shared.relay_timing;
    let mut stop = shared.stop.subscribe();
    let mut ping = interval(t.ping);
    ping.tick().await;
    // Once per connection: a relay that lost its allowlist gets it again.
    if let Err(cause) = super::peers::resend_missing_allows(shared, client, t.request).await {
        return cause;
    }
    loop {
        #[cfg(any(test, feature = "test-util"))]
        shared.fault_task("relay");
        // This device's key change reads this connection's old mailbox to
        // the end, on this session (#279, step 5).
        if let Some(reply) = super::own_rotation::take_drain_request(shared) {
            match drain_mailbox(shared, client, t.request).await {
                Ok(done) => {
                    if done {
                        shared
                            .rotation_drains
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    let _ = reply.send(done);
                }
                Err(cause) => {
                    let _ = reply.send(false);
                    return cause;
                }
            }
        }
        // Unpairing and confirmed key rotations change the allowlist.
        if let Err(cause) = super::peers::apply_allowlist(shared, client, t.request).await {
            return cause;
        }
        if let Err(cause) = push_pending(shared, client, t.request).await {
            return cause;
        }
        // Invite tokens `invite.make` waits for (C12).
        if let Err(cause) = super::invites_ctl::open_pending(shared, client, t.request).await {
            return cause;
        }
        // Stopped links nobody used free their place at the relay (C82).
        if let Err(cause) = super::invites_ctl::close_stopped(shared, client, t.request).await {
            return cause;
        }
        let silent_at = Instant::from_std(client.last_received() + t.silent_for);
        tokio::select! {
            () = until_set(&mut stop) => {
                return DisconnectCause::Local(STOPPING.into());
            }
            ev = client.next_event() => match ev {
                Ok(Event::Deliver(d)) => {
                    let outcome = match &d.env {
                        Some(env) => shared.receive_guarded(env),
                        // An `expired` notice for something this device sent:
                        // A learns from GetTask; nothing to do here.
                        None => ReceiveOutcome::Dropped(batonly_core::envelope::ErrorCode::Malformed),
                    };
                    if outcome == ReceiveOutcome::StoreFailed {
                        // Not acked: drop the connection so the relay
                        // delivers it again on the next one.
                        return DisconnectCause::Local("could not store a delivery".into());
                    }
                    match bounded(t.request, client, async |c| c.ack(&[d.cursor]).await).await {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => return client.disconnect_cause(&e),
                        Err(cause) => return cause,
                    }
                    let _ = shared
                        .sealer
                        .wire
                        .set_meta("relay/last_acked_cursor", &d.cursor.to_string());
                }
                Ok(Event::Receipt { .. }) => {}
                Err(e) => return client.disconnect_cause(&e),
            },
            () = shared.sealer.notify.notified() => {}
            // This device's key change closed the old ID's session for good
            // (#279, 6c): end this connection. The marks are written first,
            // so the next sign-in is refused.
            () = shared.relay_reset.notified() => {
                let why = if shared.sealer.dir.pairing_in_progress() {
                    PAIRING
                } else {
                    KEY_CHANGED
                };
                return DisconnectCause::Local(why.into());
            }
            // A blob request from the orchestrator (`DaemonSlots`).
            Some(req) = slots.recv() => {
                if let Err(cause) = req.run(client, t.request).await {
                    return cause;
                }
            }
            _ = ping.tick() => {
                if let Err(cause) = bounded(t.request, client, async |c| c.ping().await).await {
                    return cause;
                }
            }
            // Checked at the deadline itself, not on the ping timer.
            () = sleep_until(silent_at) => {
                let silent = client.last_received().elapsed();
                if silent >= t.silent_for {
                    return DisconnectCause::PingTimeout(silent);
                }
            }
        }
    }
}

/// Read this connection's mailbox to the end: every item the relay still
/// holds for this device (queued, or delivered and not acked) is received
/// like a delivery and acked, until `fetch` answers nothing and no more
/// (#279 step 5; the push-mode deliveries it overlaps are received again
/// later and dropped as replays). `Ok(true)`: the mailbox is empty.
/// `Ok(false)`: it did not empty (a delivery could not be stored, the relay
/// refused, or it did not empty within [`DRAIN_ROUNDS`]).
async fn drain_mailbox(
    shared: &Shared,
    client: &mut Client,
    limit: Duration,
) -> Result<bool, DisconnectCause> {
    for _ in 0..DRAIN_ROUNDS {
        let (items, more) = match bounded(limit, client, async |c| c.fetch(0, 100).await).await? {
            Ok(v) => v,
            Err(ClientError::Relay { .. }) => return Ok(false),
            Err(e) => return Err(client.disconnect_cause(&e)),
        };
        if items.is_empty() && !more {
            return Ok(true);
        }
        for d in items {
            if let Some(env) = &d.env
                && shared.receive_guarded(env) == ReceiveOutcome::StoreFailed
            {
                return Ok(false);
            }
            match bounded(limit, client, async |c| c.ack(&[d.cursor]).await).await? {
                Ok(()) => {}
                Err(ClientError::Relay { .. }) => return Ok(false),
                Err(e) => return Err(client.disconnect_cause(&e)),
            }
            let _ = shared
                .sealer
                .wire
                .set_meta("relay/last_acked_cursor", &d.cursor.to_string());
        }
    }
    Ok(false)
}

/// A row sealed this long ago (or this far ahead, after the clock moved
/// back) is sealed again just before it is pushed: the relay refuses an
/// envelope whose `ts` is more than 15 minutes from its own clock
/// (`relay.clock_skew`, relay.md § push rule 5).
const RESEAL_AFTER_MS: i64 = 10 * 60 * 1000;
/// A row refused for its clock that is younger than this is not the cause:
/// this computer's clock is off from the relay's.
const FRESH_MS: i64 = 60 * 1000;
/// How long every push waits after a fresh row was refused for its clock
/// (this computer's clock is off: every envelope would get that answer).
const CLOCK_WAIT: Duration = Duration::from_secs(15);
/// Answers for one envelope that the relay is in trouble
/// (`relay.internal`, `relay.unavailable`, or a code this build does not
/// know) in one pass, after which the pass ends.
const RELAY_FAULTS_PER_PASS: usize = 3;
/// The wait after a row could not be sealed again for now.
const RESEAL_RETRY: Duration = Duration::from_secs(30);
/// The relay takes an envelope whose `ts` is this far from its clock at
/// most (relay.md § push rule 5), ms.
const RELAY_WINDOW_MS: i64 = 15 * 60 * 1000;
/// The shortest pause after `relay.rate_limited`, whatever the relay
/// asks.
const RATE_LIMIT_WAIT_MIN: Duration = Duration::from_secs(3);

/// How long every push waits after `relay.rate_limited`: the relay's
/// `retry_after`, and no less than [`RATE_LIMIT_WAIT_MIN`].
fn rate_limit_wait(retry_after: Option<Duration>) -> Duration {
    retry_after.unwrap_or_default().max(RATE_LIMIT_WAIT_MIN)
}

/// After a device-wide `relay.rate_limited` (pushes paused for `wait`):
/// the envelopes that the peers who drew much of this device's recent
/// sending ([`Sealer::heavy_drawers`](super::Sealer)) drew wait past the
/// end of the pause, 5 s more, twice as long for each such hold within ten
/// minutes of the one before, up to 5 minutes
/// ([`DrawerHolds`](super::refusals::DrawerHolds)). This device's own
/// envelopes to them (an unpairing, a grant or revocation, a key
/// statement, a re-verification step) and what their tasks send are not
/// held, nor anything to other peers: they go first once the pause ends
/// (#572). The relay's answer names no recipient and covers the device's
/// whole push allowance, so the pause itself stays for every push: a push
/// in it would be refused as well, and count toward the relay's violation
/// limit.
fn hold_heavy_drawers(shared: &Shared, wait: Duration) {
    let sealer = &shared.sealer;
    let now = std::time::Instant::now();
    for p in sealer.heavy_drawers() {
        let held = sealer.holds.hold(&p, now + wait, now);
        elog!(
            "batonly-connector: holding back what {p} drew for {} s: the relay limits this device's pushes, and it drew much of what this device sent lately",
            held.as_secs()
        );
    }
}

/// When an outbox row's envelope says it was sealed, and when its lifetime
/// ends (`h.ts`, `h.ts + h.ttl`), ms.
fn sealed_and_ends(envelope: &serde_json::Value) -> Option<(i64, i64)> {
    let h = envelope.get("h")?;
    let ts = i64::try_from(h.get("ts")?.as_u64()?).ok()?;
    let ttl = i64::try_from(h.get("ttl")?.as_u64()?).ok()?;
    Some((ts, ts.checked_add(ttl.checked_mul(1000)?)?))
}

/// Give up on outbox row `row`, logged with its recipient, type, `seq`,
/// why, and what its loss means; a state-carrying one is noted, so the
/// current state goes again once the peer is back.
fn drop_row(shared: &Shared, row: &super::wire::OutboxRow, why: &str) {
    elog!(
        "batonly-connector: dropped a {} envelope for {} (seq {}): {}; {}",
        row.kind,
        row.peer,
        row.seq,
        untrusted(why),
        super::refusals::loss_note(&row.kind)
    );
    // Before the row is given up, which clears its kept payload: a lost
    // revocation's reason goes again with it.
    let reason = if row.kind == "grant.revoke" {
        shared
            .sealer
            .wire
            .outbox_payload(&row.envelope_id)
            .ok()
            .flatten()
            .and_then(|p| {
                p.pointer("/body/reason")
                    .and_then(|r| r.as_str().map(str::to_owned))
            })
    } else {
        None
    };
    let _ = shared
        .sealer
        .wire
        .mark_pushed(&row.envelope_id, shared.now());
    if row.kind == "pair.remove" {
        // For `batonly pair remove`: not delivered (`peers`).
        shared.note_pair_remove(super::peers::PAIR_REMOVE_DROPPED, &row.envelope_id);
    }
    shared.reverify_pushed(&row.envelope_id, false);
    shared
        .sealer
        .note_lost_state(&row.peer, &row.kind, reason.as_deref());
}

/// What one relay answer to a push means for the row and the pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    /// Refused for its clock: seal it again and push once more, unless it
    /// is fresh or was just sealed again (then [`Action::ClockOff`]).
    Reseal,
    /// This computer's clock is off: every push waits.
    ClockOff,
    /// The recipient refused it: hold back that recipient.
    Hold,
    /// The relay is in trouble with it: hold back that recipient, and
    /// count toward ending the pass.
    Fault,
    /// The device is over its rate limit: every push waits.
    Pause,
    /// The connection itself is refused: end the pass, keep the row.
    Stop,
    /// It can never be taken (expired, malformed, too large): drop it.
    Drop,
}

/// What `code` means for a row sealed `age_ms` ago, `resealed` in this
/// pass already.
fn action(code: RelayCode, age_ms: u64, resealed: bool) -> Action {
    match code {
        RelayCode::ClockSkew if resealed || age_ms < FRESH_MS.unsigned_abs() => Action::ClockOff,
        RelayCode::ClockSkew => Action::Reseal,
        RelayCode::NotAllowed | RelayCode::MailboxFull => Action::Hold,
        RelayCode::RateLimited => Action::Pause,
        RelayCode::Unauthenticated | RelayCode::AuthFailed => Action::Stop,
        RelayCode::BadRequest
        | RelayCode::TooLarge
        | RelayCode::BadSignature
        | RelayCode::Forbidden
        | RelayCode::UnsupportedVersion => Action::Drop,
        // `relay.internal`, `relay.unavailable`, and anything a push should
        // never get: may pass later.
        _ => Action::Fault,
    }
}

/// Push every sealed envelope not yet confirmed, each recipient's in
/// order, the recipients taking turns (one row each per round, starting
/// with a different one each pass). The relay's answer about one envelope
/// acts on that envelope or its recipient; only the device-wide answers
/// below act on every push (pairing-NEW-1):
///
/// - a row whose lifetime ended is dropped (as the relay's mailbox would
///   have dropped it), and logged, also while its recipient is held back;
/// - just before it is pushed, a row sealed 10 minutes ago or more is
///   sealed again ([`Sealer::reseal`](super::Sealer)), and so is a row the
///   relay refuses for its clock (`relay.clock_skew`) once it is a minute
///   old; a row that can never be sealed again is dropped, one that can't
///   be for now is kept. A fresh row refused for its clock means this
///   computer's clock is off: logged, and every push waits 15 s;
/// - a refusal that depends on the recipient (not allowed, mailbox full,
///   or a relay fault answered for one envelope) holds back that
///   recipient's envelopes, in order, for a wait that grows with each
///   refusal ([`refusals`](super::refusals)); the others go on;
/// - the device's own rate limit pauses every push for the time the relay
///   asks, 3 s at least, and the envelopes heavy drawers drew wait longer
///   ([`hold_heavy_drawers`]), skipped in their recipient's queue while
///   the rest of it goes on; an answer that the connection itself is refused
///   (`relay.unauthenticated`, `relay.auth_failed`) ends the pass, the row
///   kept; an answer that can never change (expired, malformed, too
///   large) drops the row.
///
/// Every refusal is logged with its recipient, type and code. A
/// connection failure, or a push with no answer within `limit`, ends the
/// session.
async fn push_pending(
    shared: &Shared,
    client: &mut Client,
    limit: Duration,
) -> Result<(), DisconnectCause> {
    let refusals = &shared.sealer.refusals;
    if refusals.paused() {
        return Ok(());
    }
    let Ok(rows) = shared.sealer.wire.pending_outbox() else {
        return Ok(());
    };
    // A recipient with nothing waiting starts afresh.
    let waiting: HashSet<String> = rows.iter().map(|r| r.peer.clone()).collect();
    refusals.keep_only(|p| waiting.contains(p));
    // Every row's lifetime first, held back or not.
    let now = shared.now().unix_millis();
    let rows: Vec<Waiting> = rows
        .into_iter()
        .filter_map(|r| Waiting::of(shared, r, now))
        .collect();
    let mut queues = take_turns(rows, refusals.next_turn());
    let mut faults = 0;
    loop {
        let mut any = false;
        for q in &mut queues {
            let Some(peer) = q.front().map(|w| w.row.peer.clone()) else {
                continue;
            };
            any = true;
            let held = shared.sealer.holds.held(&peer, std::time::Instant::now());
            let Some(w) = next_to_push(q, refusals.waiting(&peer), held) else {
                continue;
            };
            match push_row(shared, client, limit, w).await? {
                Pushed::Done => {}
                Pushed::Held => q.clear(),
                Pushed::Fault => {
                    q.clear();
                    faults += 1;
                    if faults >= RELAY_FAULTS_PER_PASS {
                        return Ok(());
                    }
                }
                Pushed::Stop => return Ok(()),
            }
        }
        if !any {
            return Ok(());
        }
    }
}

/// `rows` (oldest first) as one queue per recipient, each in order, the
/// recipients in the order of their oldest row, rotated by `turn`.
fn take_turns<T: HasPeer>(rows: Vec<T>, turn: usize) -> Vec<VecDeque<T>> {
    let mut order: Vec<String> = Vec::new();
    let mut by_peer: std::collections::HashMap<String, VecDeque<T>> =
        std::collections::HashMap::new();
    for r in rows {
        let p = r.peer().to_owned();
        if !by_peer.contains_key(&p) {
            order.push(p.clone());
        }
        by_peer.entry(p).or_default().push_back(r);
    }
    if !order.is_empty() {
        let n = turn % order.len();
        order.rotate_left(n);
    }
    order
        .into_iter()
        .filter_map(|p| by_peer.remove(&p))
        .collect()
}

/// Something queued for one recipient.
trait HasPeer {
    fn peer(&self) -> &str;
    /// Drawn by its recipient ([`super::wire::OutboxRow::drawn`]).
    fn drawn(&self) -> bool;
}

/// The next row of one recipient's queue `q` to push this round, if any.
/// A recipient `waiting` out a refusal has its whole queue put off. One
/// whose drawn envelopes are `held` after `relay.rate_limited` (#572) has
/// those skipped for this pass, in order, and the first row that is not
/// drawn goes: B's own envelopes and its tasks' go on.
fn next_to_push<T: HasPeer>(q: &mut VecDeque<T>, waiting: bool, held: bool) -> Option<T> {
    if waiting {
        q.clear();
        return None;
    }
    while let Some(w) = q.pop_front() {
        if !(held && w.drawn()) {
            return Some(w);
        }
    }
    None
}

/// An outbox row still to be pushed, with when its envelope was sealed and
/// when its lifetime ends, ms.
struct Waiting {
    row: super::wire::OutboxRow,
    sealed_ms: i64,
    ends_ms: i64,
    resealed: bool,
}

impl HasPeer for Waiting {
    fn peer(&self) -> &str {
        &self.row.peer
    }

    fn drawn(&self) -> bool {
        self.row.drawn
    }
}

impl Waiting {
    /// `row` at `now`, or `None` when it was dropped: its header does not
    /// parse, or its lifetime ended.
    fn of(shared: &Shared, row: super::wire::OutboxRow, now: i64) -> Option<Self> {
        let Some((sealed_ms, ends_ms)) = sealed_and_ends(&row.envelope) else {
            drop_row(shared, &row, "its envelope header does not parse");
            return None;
        };
        if ends_ms.saturating_sub(now) < 60_000 {
            drop_row(shared, &row, "its lifetime ended before the relay took it");
            return None;
        }
        Some(Self {
            row,
            sealed_ms,
            ends_ms,
            resealed: false,
        })
    }

    /// Seal the row again ([`Sealer::reseal`](super::Sealer)). `None`: it
    /// was, go on. Otherwise what the pass does with it: dropped (it never
    /// can be), or held back with its recipient (it can't be for now).
    fn reseal(&mut self, shared: &Shared) -> Option<Pushed> {
        match shared.sealer.reseal(&self.row, self.ends_ms) {
            Ok(env) => {
                self.sealed_ms = sealed_and_ends(&env).map_or(self.sealed_ms, |(ts, _)| ts);
                self.row.envelope = env;
                self.resealed = true;
                None
            }
            Err(e) if e.lasting => {
                drop_row(
                    shared,
                    &self.row,
                    &format!("it could not be sealed again: {}", e.why),
                );
                Some(Pushed::Done)
            }
            Err(e) => {
                elog!(
                    "batonly-connector: a {} envelope for {} (seq {}) could not be sealed again for now: {}; kept",
                    self.row.kind,
                    self.row.peer,
                    self.row.seq,
                    untrusted(&e.why)
                );
                shared.sealer.refusals.refused(
                    &self.row.peer,
                    "connector.reseal",
                    shared.now(),
                    Some(RESEAL_RETRY),
                );
                Some(Pushed::Held)
            }
        }
    }
}

/// What pushing one row came to, for the rest of the pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pushed {
    /// Taken, or dropped: go on.
    Done,
    /// Held back with its recipient: skip the recipient's other rows.
    Held,
    /// The relay answered a fault for it: as [`Pushed::Held`], and it
    /// counts toward ending the pass.
    Fault,
    /// Every push would get the same answer now: end the pass.
    Stop,
}

/// Push one row, sealing it again first when it is old, and once more if
/// the relay refuses it for its clock.
#[allow(clippy::too_many_lines)] // one push and every answer to it
async fn push_row(
    shared: &Shared,
    client: &mut Client,
    limit: Duration,
    mut w: Waiting,
) -> Result<Pushed, DisconnectCause> {
    let sealer = &shared.sealer;
    let age = shared.now().unix_millis().abs_diff(w.sealed_ms);
    // A row from before payloads were kept can't be sealed again: while
    // the relay may still take it as it is, it is pushed as it was sealed
    // (refused for its clock, it is dropped like any row that can't be).
    let old = age >= RESEAL_AFTER_MS.unsigned_abs();
    let as_sealed = old
        && age < RELAY_WINDOW_MS.unsigned_abs()
        && matches!(sealer.wire.outbox_payload(&w.row.envelope_id), Ok(None));
    if old
        && !as_sealed
        && let Some(p) = w.reseal(shared)
    {
        return Ok(p);
    }
    let pair_remove = (w.row.kind == "pair.remove")
        .then(|| w.row.peer.parse::<DeviceId>().ok())
        .flatten();
    loop {
        // B's own unpairing: never once the device is paired again, looked
        // at just before each push (`peers`).
        if let Some(peer) = &pair_remove {
            match shared.pair_remove_check(peer, &w.row.envelope_id) {
                super::peers::PushCheck::Push => {}
                super::peers::PushCheck::Drop => {
                    drop_row(
                        shared,
                        &w.row,
                        "the device was paired again since it was unpaired",
                    );
                    return Ok(Pushed::Done);
                }
                // Its record or pin can't be read now: held, looked at
                // again on a later pass.
                super::peers::PushCheck::Hold => {
                    sealer.refusals.refused(
                        &w.row.peer,
                        "connector.unpairing",
                        shared.now(),
                        Some(RESEAL_RETRY),
                    );
                    return Ok(Pushed::Held);
                }
            }
        }
        if pair_remove.is_some() {
            shared.rotation_point("pair_remove_push").await;
        }
        let answer = bounded_as(
            format!("push to {}", w.row.peer),
            limit,
            client,
            async |c| c.push(&w.row.envelope, None).await,
        )
        .await?;
        // Taken, or `duplicate: true`: the relay already holds this envelope
        // ID (a copy pushed before, its answer lost with a connection). The
        // row is done either way.
        let Err(e) = answer else {
            log_result_sent(shared, &w, None);
            // Its payload is kept for a stale-key refusal, by type, while
            // its peer is paired (#446).
            let paired = w.row.peer.parse().is_ok_and(|p| sealer.still_paired(&p));
            // B's own `pair.remove`: the note that the relay took it goes
            // in the same transaction as the row being done, so no reader
            // (the erase's count, `batonly pair remove`) ever sees the row
            // done without it (#1331). If the write fails, neither is
            // written and the row is pushed again (`duplicate`).
            let notes = pair_remove
                .as_ref()
                .map(|_| shared.pair_remove_taken_note(&w.row.envelope_id))
                .into_iter()
                .collect();
            let _ = shared
                .rotation_mark_taken(&w.row.envelope_id, &w.row.kind, paired, notes)
                .await;
            if pair_remove.is_some() {
                shared.rotation_point("pair_remove_row_done").await;
            }
            shared.reverify_pushed(&w.row.envelope_id, true);
            if let Ok(peer) = w.row.peer.parse() {
                shared.peer_took(&peer);
            }
            return Ok(Pushed::Done);
        };
        let retry_after = e.retry_after();
        let (code, message) = match e {
            ClientError::Relay { code, message, .. } => (code, message),
            e => return Err(client.disconnect_cause(&e)),
        };
        log_result_sent(shared, &w, Some(code.as_str()));
        elog!(
            "batonly-connector: the relay refused a {} envelope for {} (seq {}): {} ({})",
            w.row.kind,
            w.row.peer,
            w.row.seq,
            code.as_str(),
            untrusted(&message)
        );
        // B's own `pair.remove` to a device that took B off its allowlist
        // (it unpaired B too): never taken, so dropped with its record now,
        // as A drops its own.
        if let Some(peer) = &pair_remove
            && code == RelayCode::NotAllowed
        {
            drop_row(shared, &w.row, "the device no longer allows this one");
            shared.pair_remove_refused(peer, &w.row.envelope_id);
            return Ok(Pushed::Done);
        }
        // The relay's own answer to a key change notice from the old ID:
        // unknown, not a failure (recorded for the user; it changes nothing
        // else, the push goes on as for any refusal).
        if code == RelayCode::NotAllowed && w.row.kind == "identity.update" {
            shared.rotation_notice_refused(&w.row.envelope_id);
        }
        let age = shared.now().unix_millis().abs_diff(w.sealed_ms);
        match action(code, age, w.resealed) {
            Action::Reseal => {
                if let Some(p) = w.reseal(shared) {
                    return Ok(p);
                }
            }
            Action::ClockOff => {
                sealer.refusals.pause(CLOCK_WAIT);
                if sealer.refusals.warn_clock() {
                    elog!(
                        "batonly-connector: warning: this computer's clock is more than 15 minutes off the relay's; nothing can be sent until it is set right"
                    );
                }
                return Ok(Pushed::Stop);
            }
            Action::Hold => {
                let wait =
                    sealer
                        .refusals
                        .refused(&w.row.peer, code.as_str(), shared.now(), retry_after);
                elog!(
                    "batonly-connector: holding back envelopes for {} for {} s",
                    w.row.peer,
                    wait.as_secs()
                );
                return Ok(Pushed::Held);
            }
            Action::Fault => {
                sealer
                    .refusals
                    .refused(&w.row.peer, code.as_str(), shared.now(), retry_after);
                return Ok(Pushed::Fault);
            }
            Action::Pause => {
                let wait = rate_limit_wait(retry_after);
                sealer.refusals.pause(wait);
                hold_heavy_drawers(shared, wait);
                return Ok(Pushed::Stop);
            }
            Action::Stop => return Ok(Pushed::Stop),
            Action::Drop => {
                drop_row(
                    shared,
                    &w.row,
                    &format!("the relay refused it ({})", code.as_str()),
                );
                return Ok(Pushed::Done);
            }
        }
    }
}

/// Meta key of the one envelope whose receive panicked last:
/// `<envelope id> <panics so far>` (#866). Deliveries are taken in order and
/// a panic ends the attempt, so one slot is enough.
const RECV_PANIC_KEY: &str = "relay/recv_panic";
/// Panics of one envelope's receive after which it is set aside: acked and
/// dropped, like an inbox row after three panics.
const RECV_MAX_PANICS: u32 = 3;

impl Shared {
    /// [`Shared::receive`] with a panic caught and counted per envelope
    /// (#866).
    pub(super) fn receive_guarded(&self, env: &serde_json::Value) -> ReceiveOutcome {
        guard_receive(
            &self.sealer.wire,
            env,
            |e| self.receive(e),
            |id, set_aside| {
                // What `receive` took into memory before it panicked (A's
                // Mode 2 key, the Mode 3 stream secret) is not kept: a
                // redelivery brings them again.
                self.drop_held(id, true);
                if set_aside {
                    let now = self.now().unix_millis();
                    if let Err(e) =
                        super::supervise::record_delivery_set_aside(&self.sealer.wire, id, now)
                    {
                        elog!("batonly-connector: recording a set-aside delivery: {e}");
                    }
                    self.publish_health();
                }
            },
        )
    }
}

/// Run `receive`; a panic is caught. Below [`RECV_MAX_PANICS`] it answers
/// [`ReceiveOutcome::StoreFailed`] (not acked: the connection drops and the
/// relay delivers the envelope again); at the limit the envelope is set
/// aside (a log line naming it, never its content, and a record that
/// `connector doctor` lists, see `on_panic`) and dropped, so it is
/// acked and the ones behind it go on. The count is in the wire store, so a
/// restart does not reset it. If it cannot be written, nothing is counted
/// and the envelope is tried again, as before.
fn guard_receive(
    wire: &WireStore,
    env: &serde_json::Value,
    receive: impl FnOnce(&serde_json::Value) -> ReceiveOutcome,
    on_panic: impl FnOnce(&str, bool),
) -> ReceiveOutcome {
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| receive(env)));
    let Ok(outcome) = run else {
        let id = env
            .pointer("/h/id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("?");
        let before = wire
            .meta(RECV_PANIC_KEY)
            .ok()
            .flatten()
            .and_then(|v| {
                let (i, n) = v.rsplit_once(' ')?;
                (i == id).then(|| n.parse::<u32>().ok()).flatten()
            })
            .unwrap_or(0);
        let n = before + 1;
        let _ = wire.set_meta(RECV_PANIC_KEY, &format!("{id} {n}"));
        on_panic(id, n >= RECV_MAX_PANICS);
        if n >= RECV_MAX_PANICS {
            elog!(
                "batonly-connector: receiving envelope {} panicked {n} times; set aside (dropped and acked)",
                untrusted(id)
            );
            let _ = wire.delete_meta(RECV_PANIC_KEY);
            return ReceiveOutcome::Dropped(batonly_core::envelope::ErrorCode::Malformed);
        }
        elog!(
            "batonly-connector: receiving envelope {} panicked ({n} of {RECV_MAX_PANICS}); the relay delivers it again",
            untrusted(id)
        );
        return ReceiveOutcome::StoreFailed;
    };
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(id: &str) -> serde_json::Value {
        serde_json::json!({"h": {"id": id}})
    }

    /// An envelope whose receive keeps panicking is not acked twice over:
    /// the first two panics ask for a redelivery, the third sets it aside
    /// (dropped, so acked), and the next envelope is received normally. The
    /// count is in the store, so a fresh guard call on the same store
    /// continues it.
    #[test]
    fn a_receive_that_panics_is_set_aside_after_three_and_later_ones_proceed() {
        let wire = WireStore::open_in_memory().unwrap();
        let boom = |_: &serde_json::Value| -> ReceiveOutcome { panic!("quoting a body") };
        let ok = |_: &serde_json::Value| ReceiveOutcome::Accepted;
        let bad = env("bad");
        assert_eq!(
            guard_receive(&wire, &bad, boom, |_, _| {}),
            ReceiveOutcome::StoreFailed
        );
        assert_eq!(
            guard_receive(&wire, &bad, boom, |_, _| {}),
            ReceiveOutcome::StoreFailed
        );
        assert_eq!(wire.meta(RECV_PANIC_KEY).unwrap().as_deref(), Some("bad 2"));
        assert!(matches!(
            guard_receive(&wire, &bad, boom, |_, _| {}),
            ReceiveOutcome::Dropped(_)
        ));
        assert_eq!(wire.meta(RECV_PANIC_KEY).unwrap(), None);
        assert_eq!(
            guard_receive(&wire, &env("next"), ok, |_, _| {}),
            ReceiveOutcome::Accepted
        );
    }

    /// A panic of another envelope starts its own count.
    #[test]
    fn the_receive_panic_count_is_per_envelope() {
        let wire = WireStore::open_in_memory().unwrap();
        let boom = |_: &serde_json::Value| -> ReceiveOutcome { panic!("x") };
        for id in ["a", "b", "a", "b"] {
            assert_eq!(
                guard_receive(&wire, &env(id), boom, |_, _| {}),
                ReceiveOutcome::StoreFailed
            );
        }
    }

    fn hello(features: &[&str], stream_url: Option<&str>) -> batonly_relay_client::frames::Hello {
        batonly_relay_client::frames::Hello {
            op: "hello".into(),
            v: 1,
            versions: vec![1],
            relay_id: "relay.batonly.ai".into(),
            nonce: String::new(),
            time: 0,
            limits: batonly_relay_client::limits::Limits::default(),
            features: features.iter().map(|f| (*f).to_owned()).collect(),
            stream_url: stream_url.map(str::to_owned),
        }
    }

    /// Mode 3 uses a relay's stream only when the hello offers the feature
    /// and a `stream_url` that belongs to the relay.
    #[test]
    fn the_hello_offers_the_stream_only_with_the_feature_and_a_matching_url() {
        use batonly_relay_client::frames::FEATURE_STREAM;
        let relay = "wss://relay.batonly.ai/v1/ws";
        let url = "wss://relay.batonly.ai/v1/stream";
        assert_eq!(
            stream_url_of(&hello(&[FEATURE_STREAM], Some(url)), relay),
            Some(url)
        );
        // No feature, no URL, or a URL that is not the relay's: no stream.
        assert_eq!(stream_url_of(&hello(&[], Some(url)), relay), None);
        assert_eq!(stream_url_of(&hello(&[FEATURE_STREAM], None), relay), None);
        assert_eq!(
            stream_url_of(
                &hello(&[FEATURE_STREAM], Some("wss://elsewhere.example/v1/stream")),
                relay
            ),
            None
        );
        assert_eq!(
            stream_url_of(
                &hello(&[FEATURE_STREAM], Some("ws://relay.batonly.ai/v1/stream")),
                relay
            ),
            None
        );
    }

    struct R(&'static str, u32);

    impl HasPeer for R {
        fn peer(&self) -> &str {
            self.0
        }

        /// In these tests, an odd number is a drawn row.
        fn drawn(&self) -> bool {
            self.1 % 2 == 1
        }
    }

    /// #572 (R12N-05): a held recipient's drawn rows are skipped and its
    /// other rows go, in order; one not held has every row go; one waiting
    /// out a refusal has its whole queue put off.
    #[test]
    fn a_held_recipients_drawn_rows_are_skipped_and_its_own_go() {
        let queue = || VecDeque::from([R("a", 1), R("a", 2), R("a", 3), R("a", 4), R("a", 5)]);
        let mut q = queue();
        let mut went = Vec::new();
        while let Some(r) = next_to_push(&mut q, false, true) {
            went.push(r.1);
        }
        assert_eq!(went, [2, 4], "only the rows not drawn");
        assert!(q.is_empty());
        let mut q = queue();
        assert_eq!(next_to_push(&mut q, false, false).map(|r| r.1), Some(1));
        assert_eq!(q.len(), 4);
        let mut q = queue();
        assert!(next_to_push(&mut q, true, false).is_none());
        assert!(q.is_empty(), "put off whole");
        assert!(next_to_push(&mut VecDeque::<R>::new(), false, true).is_none());
    }

    /// Each recipient's rows stay in order; the recipients take turns,
    /// starting with a different one each pass.
    #[test]
    fn recipients_take_turns_and_keep_their_order() {
        let rows = || {
            vec![
                R("a", 1),
                R("a", 2),
                R("a", 3),
                R("b", 1),
                R("c", 1),
                R("b", 2),
            ]
        };
        let flat = |qs: Vec<VecDeque<R>>| -> Vec<(&'static str, u32)> {
            qs.into_iter()
                .flat_map(|q| q.into_iter().map(|r| (r.0, r.1)))
                .collect()
        };
        let q = take_turns(rows(), 0);
        assert_eq!(q.len(), 3);
        assert_eq!(
            flat(q),
            [("a", 1), ("a", 2), ("a", 3), ("b", 1), ("b", 2), ("c", 1)]
        );
        let q = take_turns(rows(), 1);
        assert_eq!(q[0][0].0, "b");
        assert_eq!(q[2][0].0, "a");
        let q = take_turns(rows(), 5);
        assert_eq!(q[0][0].0, "c");
        assert!(take_turns(Vec::<R>::new(), 3).is_empty());
    }

    /// What each relay answer means: clock (sealed again once, unless fresh
    /// or just sealed again), the recipient's refusals, relay faults, the
    /// rate limit, and answers that never change.
    #[test]
    fn each_relay_answer_has_its_action() {
        let old = 5 * 60 * 1000;
        assert_eq!(action(RelayCode::ClockSkew, old, false), Action::Reseal);
        assert_eq!(action(RelayCode::ClockSkew, old, true), Action::ClockOff);
        assert_eq!(action(RelayCode::ClockSkew, 1_000, false), Action::ClockOff);
        assert_eq!(action(RelayCode::NotAllowed, old, false), Action::Hold);
        assert_eq!(action(RelayCode::MailboxFull, old, false), Action::Hold);
        assert_eq!(action(RelayCode::Internal, old, false), Action::Fault);
        assert_eq!(action(RelayCode::Unavailable, old, false), Action::Fault);
        assert_eq!(action(RelayCode::QuotaExceeded, old, false), Action::Fault);
        assert_eq!(action(RelayCode::RateLimited, old, false), Action::Pause);
        assert_eq!(action(RelayCode::Unauthenticated, old, false), Action::Stop);
        for c in [
            RelayCode::BadRequest,
            RelayCode::TooLarge,
            RelayCode::BadSignature,
            RelayCode::Forbidden,
        ] {
            assert_eq!(action(c, old, false), Action::Drop);
        }
    }

    /// The pause after the device's rate limit is the relay's, and 3 s at
    /// least.
    #[test]
    fn the_rate_limit_pause_has_a_floor() {
        assert_eq!(rate_limit_wait(None), RATE_LIMIT_WAIT_MIN);
        assert_eq!(
            rate_limit_wait(Some(Duration::from_millis(500))),
            RATE_LIMIT_WAIT_MIN
        );
        assert_eq!(
            rate_limit_wait(Some(Duration::from_secs(10))),
            Duration::from_secs(10)
        );
    }

    #[test]
    fn a_header_gives_when_it_was_sealed_and_when_it_ends() {
        let env = serde_json::json!({"h": {"ts": 1_000, "ttl": 60}});
        assert_eq!(sealed_and_ends(&env), Some((1_000, 61_000)));
        assert_eq!(sealed_and_ends(&serde_json::json!({"h": {}})), None);
    }
}
