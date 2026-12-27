//! C74 (#1622): `lookup.home_addresses` over the socket, as the lookup
//! tool asks it (`ControlReport` as its `HomeSource`): what the daemon
//! holds, and a refusal when it holds nothing to serve from.

use std::net::{IpAddr, Ipv4Addr};

use super::*;
use crate::daemon::home_addresses::HomeAddresses;
use crate::lookup::home::{self, HomeSource as _, Network};
use crate::lookup::report::ControlReport;

fn link(dir: &tempfile::TempDir) -> DaemonLink {
    DaemonLink::new(
        dir.path(),
        Arc::new(Notify::new()),
        Arc::new(Notify::new()),
        Arc::new(EventLog::with_boot("boot-1")),
        test_board(Fixed::default()),
    )
    .unwrap()
}

#[tokio::test]
async fn control_home_addresses_gives_the_tool_what_the_daemon_holds() {
    let (dir, lock) = data_dir();
    let held = Arc::new(HomeAddresses::default());
    let network = Network {
        gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
        own: vec![Ipv4Addr::new(192, 168, 1, 23)],
    };
    assert!(held.learned_v4(Ipv4Addr::new(81, 2, 69, 160), network.clone(), &[]));
    assert!(held.seen_from("2a02:8070:1:5::9", &[]));
    let running = super::super::start_with(
        &lock,
        Arc::new(link(&dir).with_home(Arc::clone(&held))),
        Limits::default(),
        Arc::new(FixedPeer(own_uid())),
        &no_env,
    )
    .unwrap();
    let tool = ControlReport::new(dir.path().to_path_buf(), "shared".into());
    let readable = home::current_network(&crate::lookup::net::SystemNet)
        .await
        .is_ok();
    match tool.view().await {
        Ok(v) => {
            let l = v.v4.expect("the IPv4 home address");
            assert_eq!(l.address, Ipv4Addr::new(81, 2, 69, 160));
            assert_eq!(l.network, network);
            assert_eq!(v.v6, Some("2a02:8070:1:5::9".parse().unwrap()));
            assert!(
                v.recent
                    .contains(&IpAddr::V4(Ipv4Addr::new(81, 2, 69, 160)))
            );
        }
        // Only where this computer's network cannot be read: then the op
        // refuses, and the tool with it.
        Err(e) => assert!(!readable, "{e}"),
    }
    // Over the socket: no params at all.
    let mut c = Client::connect(running.path()).await;
    c.hello().await;
    let v = c
        .answer(json!({"id": "h", "op": "lookup.home_addresses", "params": {"agent": "x"}}))
        .await;
    assert_refusal(&v, Some("h"), "bad_request");
    drop(running);
    // No connector: the tool cannot ask, so every page refuses.
    assert!(tool.view().await.is_err());
}

#[tokio::test]
async fn control_home_addresses_is_refused_without_the_daemons_addresses() {
    let (dir, lock) = data_dir();
    let running = super::super::start_with(
        &lock,
        Arc::new(link(&dir)),
        Limits::default(),
        Arc::new(FixedPeer(own_uid())),
        &no_env,
    )
    .unwrap();
    let mut c = Client::connect(running.path()).await;
    c.hello().await;
    let v = c
        .answer(json!({"id": "h", "op": "lookup.home_addresses"}))
        .await;
    assert_refusal(&v, Some("h"), "command_failed");
    let tool = ControlReport::new(dir.path().to_path_buf(), "shared".into());
    assert!(tool.view().await.is_err());
}
