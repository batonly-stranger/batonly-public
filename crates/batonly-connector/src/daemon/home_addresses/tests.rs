//! C74: what the connector keeps of the home's addresses.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::*;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn network() -> Network {
    Network {
        gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
        own: vec![Ipv4Addr::new(192, 168, 1, 23)],
    }
}

const OWN: [(IpAddr, u8); 0] = [];

#[test]
fn a_learned_address_is_held_with_its_network_and_kept_a_day() {
    let h = HomeAddresses::default();
    let t0 = Instant::now();
    assert!(h.learned_v4_at(Ipv4Addr::new(81, 2, 69, 160), network(), &OWN, t0));
    let v = h.view_at(t0 + Duration::from_secs(60));
    let l = v.v4.as_ref().unwrap();
    assert_eq!(l.address, Ipv4Addr::new(81, 2, 69, 160));
    assert_eq!(l.age_s, 60);
    assert_eq!(l.network, network());
    assert!(home::known_here(&v, Some(&network())));
    // Stale after half an hour; another network does not count.
    let v = h.view_at(t0 + home::FRESH_FOR + Duration::from_secs(1));
    assert!(!home::known_here(&v, Some(&network())));
    let other = Network {
        gateway: Some(Ipv4Addr::new(10, 0, 0, 1)),
        own: vec![Ipv4Addr::new(10, 0, 0, 7)],
    };
    assert!(!home::known_here(&h.view_at(t0), Some(&other)));
    // A new address: both are refused for a day, then the old one goes.
    let t1 = t0 + Duration::from_secs(3600);
    assert!(h.learned_v4_at(Ipv4Addr::new(81, 2, 69, 161), network(), &OWN, t1));
    assert_eq!(
        h.view_at(t1).recent,
        vec![ip("81.2.69.160"), ip("81.2.69.161")]
    );
    let later = t0 + home::KEEP_FOR + Duration::from_secs(1);
    assert_eq!(h.view_at(later).recent, vec![ip("81.2.69.161")]);
}

#[test]
fn a_private_or_own_address_from_the_relay_is_never_kept() {
    let h = HomeAddresses::default();
    let own = [(ip("192.168.1.23"), 24)];
    for bad in ["10.0.0.1", "192.168.1.1", "127.0.0.1", "100.64.1.1"] {
        let a: Ipv4Addr = bad.parse().unwrap();
        assert!(!h.learned_v4(a, network(), &own), "{bad}");
        assert!(!h.seen_from(bad, &own), "{bad}");
    }
    for bad in [
        "::1",
        "fe80::1",
        "fd00::1",
        "not an address",
        "::ffff:10.0.0.1",
    ] {
        assert!(!h.seen_from(bad, &own), "{bad}");
    }
    let v = h.view_at(Instant::now());
    assert_eq!(v, HomeView::default());
    assert!(!home::known_here(&v, Some(&network())));
}

#[test]
fn seen_from_keeps_ipv6_as_the_home_v6_and_ipv4_among_the_recent() {
    let h = HomeAddresses::default();
    assert!(h.seen_from("2a02:8070:1:5::9", &OWN));
    assert!(h.seen_from("81.2.69.160", &OWN));
    let v = h.view_at(Instant::now());
    assert_eq!(v.v6, Some("2a02:8070:1:5::9".parse().unwrap()));
    assert_eq!(v.recent, vec![ip("2a02:8070:1:5::9"), ip("81.2.69.160")]);
    // An IPv4 address from `auth` is no learned IPv4 home address: it
    // carries no network.
    assert!(v.v4.is_none());
}

#[tokio::test]
async fn a_view_that_does_not_let_pages_open_asks_for_a_refresh() {
    let h = HomeAddresses::default();
    let _ = h.view_on(Some(&network()));
    tokio::time::timeout(Duration::from_secs(1), h.refresh.notified())
        .await
        .expect("a refresh was asked");
    // No IPv4 route: nothing is needed, nothing asked.
    let _ = h.view_on(None);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), h.refresh.notified())
            .await
            .is_err()
    );
}

/// A relay of our own on this computer that answers `/v1/whoami` with
/// `answer` (status line and body), counting the questions.
async fn whoami_relay(answer: &'static str) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v1/ws", l.local_addr().unwrap());
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&asked);
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(answer.as_bytes()).await;
        }
    });
    (url, asked)
}

/// A computer on the home network of [`network`].
struct AtHome;

#[async_trait::async_trait]
impl NetView for AtHome {
    async fn own_networks(&self) -> std::io::Result<Vec<(IpAddr, u8)>> {
        Ok(vec![(ip("192.168.1.23"), 24)])
    }
    async fn route(&self, _ip: IpAddr) -> std::io::Result<crate::lookup::net::Route> {
        Ok(crate::lookup::net::Route {
            via_default: true,
            gateway: Some(ip("192.168.1.1")),
            other_routers: Vec::new(),
        })
    }
}

#[tokio::test]
async fn keep_fresh_learns_when_the_relay_connection_comes_up_and_ends_on_stop() {
    const OK: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 29\r\nConnection: close\r\n\r\n{\"seen_from\":\"81.2.69.160\"}\r\n";
    let (url, asked) = whoami_relay(OK).await;
    let h = Arc::new(HomeAddresses::default());
    let (connected, connected_rx) = tokio::sync::watch::channel(false);
    let (stop, stop_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(Arc::clone(&h).keep_fresh(
        Arc::new(AtHome),
        move || Some(url.clone()),
        None,
        connected_rx,
        stop_rx,
    ));
    // Not connected: nothing asked.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);
    connected.send_replace(true);
    let learned = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let v = h.view_at(Instant::now());
            if let Some(l) = v.v4 {
                return l;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("learned");
    assert_eq!(learned.address, Ipv4Addr::new(81, 2, 69, 160));
    assert_eq!(learned.network, network());
    stop.send_replace(true);
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("ends on stop")
        .unwrap();
}

#[tokio::test]
async fn keep_fresh_learns_nothing_from_an_older_relay_and_asks_it_once() {
    const NOT_FOUND: &str =
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let (url, asked) = whoami_relay(NOT_FOUND).await;
    let h = Arc::new(HomeAddresses::default());
    let (connected, connected_rx) = tokio::sync::watch::channel(false);
    let (stop, stop_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(Arc::clone(&h).keep_fresh(
        Arc::new(AtHome),
        move || Some(url.clone()),
        None,
        connected_rx,
        stop_rx,
    ));
    connected.send_replace(true);
    tokio::time::timeout(Duration::from_secs(10), async {
        while asked.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("asked");
    // A view that finds it stale asks again, but not within the gap.
    for _ in 0..5 {
        let _ = h.view_on(Some(&network()));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(h.view_at(Instant::now()).v4.is_none());
    stop.send_replace(true);
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("ends on stop")
        .unwrap();
}
