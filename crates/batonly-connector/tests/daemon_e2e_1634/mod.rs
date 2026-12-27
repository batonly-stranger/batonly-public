//! Item 1634 (#1987): the wait for the grant and the card in
//! `a_pinned_connector_refuses_blob_urls_on_another_origin` timed out once
//! at 120 s on a hosted Linux runner (run 51880586475). The wait now names
//! the stage it stopped at, and a hosted runner may set a longer limit.

use super::*;

/// Set by CI on a GitHub-hosted runner only (seconds); unset elsewhere.
const HOSTED_WAIT_ENV: &str = "BATONLY_E2E_WAIT_SECS";

/// How long to wait for the grant and the card: [`T`], or the longer limit
/// the hosted runner sets (never shorter than [`T`]).
fn limit() -> Duration {
    std::env::var(HOSTED_WAIT_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map_or(T, |s| Duration::from_secs(s).max(T))
}

/// Where the wait stood: B's connection, the grant, the cards A has seen.
async fn stage(daemon: &Daemon, a: &A, b: &DeviceId) -> String {
    let ready = daemon.wait_ready(Duration::ZERO).await;
    let connected = daemon.wait_connected(Duration::ZERO).await;
    let grant = a.req.grant(b).map(|g| g.is_some());
    let cards = a.req.cards(b).map(|c| c.len());
    format!(
        "B ready: {ready}, B connected to the relay: {connected}, \
         A has the grant: {grant:?}, cards A has seen: {cards:?}"
    )
}

/// Wait until A has B's grant and a card; on timeout panic with the stage.
pub(super) async fn until_grant_and_card(a: &mut A, daemon: &Daemon, b: &DeviceId) {
    let within = limit();
    let held = a
        .until_within(within, "the grant and the card", |r| {
            r.grant(b).unwrap().is_some() && !r.cards(b).unwrap().is_empty()
        })
        .await;
    assert!(
        held,
        "timed out after {within:?} waiting for the grant and the card; {}",
        stage(daemon, a, b).await
    );
}
