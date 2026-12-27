//! The detach rule ([mode3.md § 5] step 3, § 7.5): when B's end of the
//! stream has been detached for 60 s while a turn runs, B stops the turn,
//! ends the task `FAILED`, `sandbox_unavailable` (resubmittable, side
//! effects possible), and tears down with `tunnel.close` `unreachable`.
//!
//! [`detach_decision`] is the rule; [`watch_detach`] times it over the
//! transport's link state ([`LinkSource`]) without polling, and returns when
//! it fires. The caller does the rest ([`DETACH_END`]).
//!
//! The 60 s count from the last frame B received from A while the link was
//! open (the relay client's `Detached { since }`), from the moment the
//! current connection was found dead or missing (the master is down: the
//! rule still applies), and never from before the turn started: with no
//! turn running the link may stay down as long as it likes (§ 5 step 5).
//!
//! [mode3.md § 5]: ../../../../docs/protocol/mode3.md

use std::time::Duration;

use batonly_core::mode3::CloseReason;
use batonly_relay_client::stream::LinkState;
use tokio::sync::watch;
use tokio::time::Instant;

use super::AttemptName;
use super::relay_transport::RelayTunnelTransport;

/// How long the stream may stay detached during a turn.
pub const DETACH_LIMIT: Duration = Duration::from_secs(60);

/// How often [`watch_detach`] looks for the current connection's link
/// while a turn runs and the transport has none yet (before `connect`
/// returned). With no turn running it doesn't look until one starts.
pub const NO_LINK_RECHECK: Duration = Duration::from_secs(1);

/// How the attempt ends when the rule fires (§ 5 step 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetachEnd {
    /// The task reason.
    pub task_reason: &'static str,
    /// `resubmittable`.
    pub resubmittable: bool,
    /// `side_effects_possible`.
    pub side_effects_possible: bool,
    /// B's `tunnel.close` reason.
    pub close: CloseReason,
}

/// [`DetachEnd`] for the 60 s rule.
pub const DETACH_END: DetachEnd = DetachEnd {
    task_reason: "sandbox_unavailable",
    resubmittable: true,
    side_effects_possible: true,
    close: CloseReason::Unreachable,
};

/// The link as the rule sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkView {
    /// Attached: bytes flow.
    Up,
    /// Down since this instant (detached, dead, or no connection).
    Down {
        /// Since when.
        since: Instant,
    },
}

/// What the rule says now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetachDecision {
    /// Nothing to do (no turn, or the link is up).
    Fine,
    /// The rule fires at this instant unless something changes.
    EndAt(Instant),
    /// The rule fired: end the attempt ([`DETACH_END`]).
    End,
}

/// The rule: with a turn running since `turn_started` and the link down
/// since `since`, the attempt ends at `max(since, turn_started) + 60 s`.
#[must_use]
pub fn detach_decision(
    turn_started: Option<Instant>,
    link: LinkView,
    now: Instant,
) -> DetachDecision {
    let (Some(turn), LinkView::Down { since }) = (turn_started, link) else {
        return DetachDecision::Fine;
    };
    let at = since.max(turn) + DETACH_LIMIT;
    if now >= at {
        DetachDecision::End
    } else {
        DetachDecision::EndAt(at)
    }
}

/// Where the link state of an attempt's connection comes from.
pub trait LinkSource: Send + Sync {
    /// The link state of connection `conn` of `attempt`, once open.
    fn link_state(&self, attempt: &AttemptName, conn: u32) -> Option<watch::Receiver<LinkState>>;
}

impl LinkSource for RelayTunnelTransport {
    fn link_state(&self, attempt: &AttemptName, conn: u32) -> Option<watch::Receiver<LinkState>> {
        RelayTunnelTransport::link_state(self, attempt, conn)
    }
}

/// The rule fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetachFired {
    /// Down since.
    pub since: Instant,
    /// The connection that was current.
    pub conn: Option<u32>,
}

/// Times the rule for one attempt until it fires. `conn` is the attempt's
/// persisted connection number ([`super::record::Tunnels::conn_watch`]);
/// `turn` is when the current turn started, `None` while no turn runs (the
/// caller sets it when it submits a turn and clears it when the turn ends).
/// Returns when the rule fires; drop the future to stop watching
/// (teardown). If a watch's sender is dropped, its last value stays.
pub async fn watch_detach(
    links: &dyn LinkSource,
    attempt: &AttemptName,
    mut conn: watch::Receiver<Option<u32>>,
    mut turn: watch::Receiver<Option<Instant>>,
) -> DetachFired {
    let mut down_since: Option<Instant> = Some(Instant::now());
    // The last state seen: the connection and its `Detached { since }`
    // (`None` for attached). The watch coalesces, so `Attached` between two
    // detaches can go unseen; a new `since` on the same connection means a
    // frame arrived while the link was open, so it was up then.
    let mut last_seen: Option<(u32, Option<Instant>)> = None;
    let mut conn_open = true;
    let mut turn_open = true;
    loop {
        let current = *conn.borrow_and_update();
        let started = *turn.borrow_and_update();
        let mut link = current.and_then(|c| links.link_state(attempt, c));
        let now = Instant::now();
        let state = link.as_mut().map(|l| *l.borrow_and_update());
        match (state, current) {
            (Some(LinkState::Attached), Some(c)) => {
                down_since = None;
                last_seen = Some((c, None));
            }
            (Some(LinkState::Detached { since }), Some(c)) => {
                let same_conn_new_since =
                    matches!(last_seen, Some((lc, prev)) if lc == c && prev != Some(since));
                down_since = if same_conn_new_since {
                    Some(since)
                } else {
                    // First look at this connection: count from the earlier
                    // of its `since` and what the previous one left.
                    Some(down_since.map_or(since, |d| d.min(since)))
                };
                last_seen = Some((c, Some(since)));
            }
            _ => down_since = Some(down_since.unwrap_or(now)),
        }
        let view = down_since.map_or(LinkView::Up, |since| LinkView::Down { since });
        let deadline = match detach_decision(started, view, now) {
            DetachDecision::End => {
                return DetachFired {
                    since: down_since.unwrap_or(now),
                    conn: current,
                };
            }
            DetachDecision::EndAt(at) => Some(at),
            DetachDecision::Fine => None,
        };
        let recheck = (link.is_none() && current.is_some() && started.is_some())
            .then(|| now + NO_LINK_RECHECK);
        let wake = match (deadline, recheck) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let link_changed = async {
            let changed = match link.as_mut() {
                Some(l) => l.changed().await.is_ok(),
                None => false,
            };
            if !changed {
                // A finished link (sender gone) or none: nothing to wait for.
                std::future::pending::<()>().await;
            }
        };
        let conn_changed = async {
            if !conn_open || conn.changed().await.is_err() {
                conn_open = false;
                std::future::pending::<()>().await;
            }
        };
        let turn_changed = async {
            if !turn_open || turn.changed().await.is_err() {
                turn_open = false;
                std::future::pending::<()>().await;
            }
        };
        let sleep = async {
            match wake {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            () = link_changed => {}
            () = conn_changed => {}
            () = turn_changed => {}
            () = sleep => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;

    #[test]
    fn the_rule() {
        let t0 = Instant::now();
        let s = |n: u64| t0 + Duration::from_secs(n);
        let down = |n| LinkView::Down { since: s(n) };
        // No turn: never.
        assert_eq!(
            detach_decision(None, down(0), s(1000)),
            DetachDecision::Fine
        );
        // Up: never.
        assert_eq!(
            detach_decision(Some(s(0)), LinkView::Up, s(1000)),
            DetachDecision::Fine
        );
        // Down during the turn: 60 s from the drop.
        assert_eq!(
            detach_decision(Some(s(0)), down(10), s(20)),
            DetachDecision::EndAt(s(70))
        );
        assert_eq!(
            detach_decision(Some(s(0)), down(10), s(69)),
            DetachDecision::EndAt(s(70))
        );
        assert_eq!(
            detach_decision(Some(s(0)), down(10), s(70)),
            DetachDecision::End
        );
        // Down before the turn started: 60 s from the turn's start (§ 5.5).
        assert_eq!(
            detach_decision(Some(s(100)), down(0), s(120)),
            DetachDecision::EndAt(s(160))
        );
        assert_eq!(
            detach_decision(Some(s(100)), down(0), s(160)),
            DetachDecision::End
        );
    }

    #[derive(Default)]
    struct FakeLinks(Mutex<HashMap<u32, watch::Receiver<LinkState>>>);

    impl FakeLinks {
        fn open(&self, conn: u32, state: LinkState) -> watch::Sender<LinkState> {
            let (tx, rx) = watch::channel(state);
            self.0.lock().unwrap().insert(conn, rx);
            tx
        }
    }

    impl LinkSource for FakeLinks {
        fn link_state(&self, _a: &AttemptName, conn: u32) -> Option<watch::Receiver<LinkState>> {
            self.0.lock().unwrap().get(&conn).cloned()
        }
    }

    fn attempt() -> AttemptName {
        AttemptName::new("a1").unwrap()
    }

    async fn fired_within(
        links: &FakeLinks,
        conn: watch::Receiver<Option<u32>>,
        turn: watch::Receiver<Option<Instant>>,
        limit: Duration,
    ) -> Option<DetachFired> {
        tokio::time::timeout(limit, watch_detach(links, &attempt(), conn, turn))
            .await
            .ok()
    }

    #[tokio::test(start_paused = true)]
    async fn attached_never_fires_and_no_turn_never_fires() {
        let links = FakeLinks::default();
        let _up = links.open(0, LinkState::Attached);
        let (_c, conn) = watch::channel(Some(0));
        let (_t, turn) = watch::channel(Some(Instant::now()));
        assert!(
            fired_within(&links, conn, turn, Duration::from_secs(600))
                .await
                .is_none()
        );
        let links = FakeLinks::default();
        let _down = links.open(
            0,
            LinkState::Detached {
                since: Instant::now(),
            },
        );
        let (_c, conn) = watch::channel(Some(0));
        let (_t, turn) = watch::channel(None);
        assert!(
            fired_within(&links, conn, turn, Duration::from_secs(600))
                .await
                .is_none()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn sixty_seconds_detached_during_a_turn_fires() {
        let links = FakeLinks::default();
        let link = links.open(0, LinkState::Attached);
        let (_c, conn) = watch::channel(Some(0));
        let start = Instant::now();
        let (_t, turn) = watch::channel(Some(start));
        let w = tokio::spawn(async move {
            let links = links;
            watch_detach(&links, &attempt(), conn, turn).await
        });
        tokio::time::sleep(Duration::from_secs(30)).await;
        // Silence revealed the detach 45 s after the last frame (at 30 s).
        tokio::time::sleep(Duration::from_secs(45)).await;
        link.send_replace(LinkState::Detached {
            since: start + Duration::from_secs(30),
        });
        let fired = w.await.unwrap();
        assert_eq!(Instant::now(), start + Duration::from_secs(90));
        assert_eq!(fired.since, start + Duration::from_secs(30));
        assert_eq!(fired.conn, Some(0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_reattach_within_the_limit_resets_it() {
        let links = FakeLinks::default();
        let link = links.open(0, LinkState::Attached);
        let (_c, conn) = watch::channel(Some(0));
        let start = Instant::now();
        let (_t, turn) = watch::channel(Some(start));
        let w = tokio::spawn(async move {
            let links = links;
            watch_detach(&links, &attempt(), conn, turn).await
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        link.send_replace(LinkState::Detached {
            since: Instant::now(),
        });
        tokio::time::sleep(Duration::from_secs(50)).await;
        link.send_replace(LinkState::Attached);
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert!(!w.is_finished());
        link.send_replace(LinkState::Detached {
            since: Instant::now(),
        });
        let t = Instant::now();
        let fired = w.await.unwrap();
        assert_eq!(Instant::now(), t + DETACH_LIMIT);
        assert_eq!(fired.since, t);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dead_connection_and_a_master_down_count_until_the_next_attaches() {
        let links = FakeLinks::default();
        let first = links.open(0, LinkState::Attached);
        let (ctx, conn) = watch::channel(Some(0));
        let start = Instant::now();
        let (_t, turn) = watch::channel(Some(start));
        let links = std::sync::Arc::new(links);
        let l2 = std::sync::Arc::clone(&links);
        let w = tokio::spawn(async move { watch_detach(&*l2, &attempt(), conn, turn).await });
        tokio::time::sleep(Duration::from_secs(5)).await;
        // conn 0 dies (RST); the master restarts as conn 1, which has no
        // link yet for a while, then attaches in time.
        first.send_replace(LinkState::Dead);
        tokio::time::sleep(Duration::from_secs(10)).await;
        ctx.send_replace(Some(1));
        tokio::time::sleep(Duration::from_secs(20)).await;
        let second = links.open(1, LinkState::Attached);
        tokio::time::sleep(Duration::from_secs(120)).await;
        assert!(!w.is_finished(), "conn 1 attached within 60 s");
        // conn 1 dies and nothing replaces it: fires 60 s later.
        second.send_replace(LinkState::Dead);
        let t = Instant::now();
        let fired = w.await.unwrap();
        assert_eq!(Instant::now(), t + DETACH_LIMIT);
        assert_eq!(fired.conn, Some(1));
    }

    #[tokio::test(start_paused = true)]
    async fn an_unseen_attach_between_two_detaches_restarts_the_count() {
        let links = FakeLinks::default();
        let start = Instant::now();
        let link = links.open(0, LinkState::Detached { since: start });
        let (_c, conn) = watch::channel(Some(0));
        let (_t, turn) = watch::channel(Some(start));
        let w = tokio::spawn(async move {
            let links = links;
            watch_detach(&links, &attempt(), conn, turn).await
        });
        tokio::time::sleep(Duration::from_secs(40)).await;
        // Attached and detached again between two looks: only the second
        // detach, with a later `since`, is seen.
        link.send_replace(LinkState::Attached);
        let later = Instant::now();
        link.send_replace(LinkState::Detached { since: later });
        let fired = w.await.unwrap();
        assert_eq!(fired.since, later);
        assert_eq!(Instant::now(), later + DETACH_LIMIT);
    }

    #[tokio::test(start_paused = true)]
    async fn a_turn_starting_while_detached_gets_sixty_seconds() {
        let links = FakeLinks::default();
        let _link = links.open(
            0,
            LinkState::Detached {
                since: Instant::now(),
            },
        );
        let (_c, conn) = watch::channel(Some(0));
        let (ttx, turn) = watch::channel(None);
        let w = tokio::spawn(async move {
            let links = links;
            watch_detach(&links, &attempt(), conn, turn).await
        });
        // Input-required for an hour: nothing happens.
        tokio::time::sleep(Duration::from_secs(3600)).await;
        assert!(!w.is_finished());
        let t = Instant::now();
        ttx.send_replace(Some(t));
        w.await.unwrap();
        assert_eq!(Instant::now(), t + DETACH_LIMIT);
    }
}
