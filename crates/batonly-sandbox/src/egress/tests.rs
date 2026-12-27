use std::net::{IpAddr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::*;
use crate::pull::tests::net;

const SBX: &str = "bt-0123abcd";
const TOKEN: &str = "0011223344556677889900112233445566778899aabbccdd";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn auth(user: &str, token: &str) -> String {
    use base64::Engine;
    format!(
        "Proxy-Authorization: Basic {}\r\n",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{token}"))
    )
}

async fn proxy(n: Arc<dyn Net>, local: LocalNets, limits: Limits) -> EgressProxy {
    let p = EgressProxy::start_with(None, n, Some(local), limits)
        .await
        .unwrap();
    p.register(SBX, TOKEN.into());
    p
}

async fn plain(n: Arc<dyn Net>) -> EgressProxy {
    proxy(n, LocalNets::default(), Limits::default()).await
}

/// Sends a request head and returns the connection and the status code.
async fn request(p: &EgressProxy, head: &str) -> (TcpStream, u16) {
    let mut s = TcpStream::connect(p.addr).await.unwrap();
    s.write_all(head.as_bytes()).await.unwrap();
    let mut got = Vec::new();
    let mut b = [0u8; 1];
    while !got.ends_with(b"\r\n\r\n") {
        if s.read(&mut b).await.unwrap() == 0 {
            break;
        }
        got.push(b[0]);
    }
    let text = String::from_utf8(got).unwrap();
    let code = text
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (s, code)
}

/// What msb sends: `CONNECT <address>:443` with a `Host` header and the
/// sandbox's credential.
async fn connect(p: &EgressProxy, target: &str) -> (TcpStream, u16) {
    request(
        p,
        &format!(
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{}\r\n",
            auth(SBX, TOKEN)
        ),
    )
    .await
}

#[tokio::test]
async fn listens_on_loopback() {
    let p = plain(net(&[], 0).await).await;
    assert!(p.addr.ip().is_loopback());
    assert_eq!(p.url(), format!("http://127.0.0.1:{}", p.port()));
    assert_eq!(p.address(), format!("127.0.0.1:{}", p.port()));
}

#[tokio::test]
async fn public_addresses_are_tunnelled_to_exactly_that_address() {
    let n = net(
        &[
            ("93.184.215.14", &["93.184.215.14"]),
            ("2606:4700::6812:1799", &["2606:4700::6812:1799"]),
        ],
        0,
    )
    .await;
    let p = plain(n.clone()).await;
    for target in ["93.184.215.14:443", "[2606:4700::6812:1799]:443"] {
        let (mut s, code) = connect(&p, target).await;
        assert_eq!(code, 200, "{target}");
        s.write_all(b"ping").await.unwrap();
        let mut back = [0u8; 4];
        s.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"ping");
    }
    assert_eq!(
        *n.connected.lock().unwrap(),
        [
            SocketAddr::new(ip("93.184.215.14"), 443),
            SocketAddr::new(ip("2606:4700::6812:1799"), 443)
        ]
    );
    assert_eq!(p.tunnelled(), 2);
    assert!(p.refused().is_empty(), "{:?}", p.refused());
}

#[tokio::test]
async fn only_registered_sandboxes_with_their_credential_get_through() {
    let n = net(&[("8.8.8.8", &["8.8.8.8"])], 0).await;
    let p = plain(n.clone()).await;
    let t = "8.8.8.8:443";
    for head in [
        format!("CONNECT {t} HTTP/1.1\r\n\r\n"),
        format!("CONNECT {t} HTTP/1.1\r\n{}\r\n", auth(SBX, "wrong")),
        format!("CONNECT {t} HTTP/1.1\r\n{}\r\n", auth("bt-other", TOKEN)),
        format!("CONNECT {t} HTTP/1.1\r\nProxy-Authorization: Bearer {TOKEN}\r\n\r\n"),
    ] {
        assert_eq!(request(&p, &head).await.1, 407, "{head}");
    }
    assert!(n.connected.lock().unwrap().is_empty());
    let refused = p.refused();
    assert!(refused[0].starts_with("unknown: "), "{refused:?}");
    assert!(refused[1].starts_with(&format!("{SBX}: ")), "{refused:?}");
    assert!(
        refused[2].starts_with("unknown: "),
        "a name nobody registered isn't a key: {refused:?}"
    );
    // Many made-up names: one entry in the log's rate-limit map.
    for i in 0..20 {
        let head = format!(
            "CONNECT {t} HTTP/1.1\r\n{}\r\n",
            auth(&format!("bt-x{i}\n"), TOKEN)
        );
        assert_eq!(request(&p, &head).await.1, 407);
    }
    assert_eq!(
        lock(&p.shared.logged)
            .keys()
            .filter(|(who, _)| who != SBX)
            .count(),
        2,
        "unknown: no credential, unknown sandbox"
    );
    // Unregistered: refused from then on.
    p.unregister(SBX);
    assert!(!p.is_registered(SBX));
    assert_eq!(connect(&p, t).await.1, 407);
}

#[tokio::test]
async fn each_sandbox_has_its_own_tunnel_cap() {
    let n = net(&[("8.8.8.8", &["8.8.8.8"])], 0).await;
    let p = proxy(
        n.clone(),
        LocalNets::default(),
        Limits {
            per_sandbox: 2,
            ..Limits::default()
        },
    )
    .await;
    p.register("bt-other", "x".repeat(48));
    let (a, ca) = connect(&p, "8.8.8.8:443").await;
    let (_b, cb) = connect(&p, "8.8.8.8:443").await;
    assert_eq!((ca, cb), (200, 200));
    assert_eq!(connect(&p, "8.8.8.8:443").await.1, 503, "third refused");
    let other = format!(
        "CONNECT 8.8.8.8:443 HTTP/1.1\r\n{}\r\n",
        auth("bt-other", &"x".repeat(48))
    );
    assert_eq!(request(&p, &other).await.1, 200, "another sandbox isn't");
    // A closed tunnel frees its slot.
    drop(a);
    let mut ok = false;
    for _ in 0..100 {
        if connect(&p, "8.8.8.8:443").await.1 == 200 {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(ok, "slot freed");
}

#[tokio::test]
async fn idle_tunnels_are_closed() {
    let n = net(&[("8.8.8.8", &["8.8.8.8"])], 0).await;
    let p = proxy(
        n,
        LocalNets::default(),
        Limits {
            idle: Duration::from_millis(300),
            ..Limits::default()
        },
    )
    .await;
    let (mut s, code) = connect(&p, "8.8.8.8:443").await;
    assert_eq!(code, 200);
    // Traffic keeps it open past the idle time.
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        s.write_all(b"ping").await.unwrap();
        let mut back = [0u8; 4];
        s.read_exact(&mut back).await.unwrap();
    }
    // Silence closes it.
    let mut buf = [0u8; 8];
    let r = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
        .await
        .expect("closed within the idle time");
    assert!(matches!(r, Ok(0) | Err(_)), "{r:?}");
}

/// The addresses msb itself lets through, and the ones its resolver drops
/// (should a later version stop dropping them): all refused here.
#[tokio::test]
async fn non_public_addresses_are_refused() {
    let targets = [
        ("64:ff9b::c0a8:101", "private"),
        ("168.63.129.16", "cloud metadata"),
        ("192.168.1.1", "private"),
        ("10.0.0.1", "private"),
        ("127.0.0.1", "loopback"),
        ("169.254.169.254", "link-local (cloud metadata)"),
        ("100.100.100.100", "shared address space (CGNAT)"),
        ("::ffff:192.168.1.1", "private"),
        ("fd00::1", "unique local"),
        ("::1", "loopback"),
    ];
    let owned: Vec<(&str, Vec<&str>)> = targets.iter().map(|(a, _)| (*a, vec![*a])).collect();
    let table: Vec<(&str, &[&str])> = owned.iter().map(|(h, v)| (*h, v.as_slice())).collect();
    let n = net(&table, 0).await;
    let p = plain(n.clone()).await;
    for (a, why) in targets {
        let t = if a.contains(':') {
            format!("[{a}]:443")
        } else {
            format!("{a}:443")
        };
        let (_, code) = connect(&p, &t).await;
        assert_eq!(code, 403, "{a}");
        let last = p.refused().pop().unwrap();
        assert!(last.starts_with(&format!("{SBX}: ")), "{a}: {last}");
        assert!(last.ends_with(&format!("({why})")), "{a}: {last}");
    }
    assert!(n.connected.lock().unwrap().is_empty(), "never connected");
    assert_eq!(p.tunnelled(), 0);
}

#[tokio::test]
async fn a_own_public_networks_are_refused_nat64_included() {
    let n = net(
        &[
            ("2a01:4f8:1:2::99", &["2a01:4f8:1:2::99"]),
            ("203.0.114.9", &["203.0.114.9"]),
            ("64:ff9b::cb00:7209", &["64:ff9b::cb00:7209"]),
        ],
        0,
    )
    .await;
    let mut local = LocalNets::default();
    local.add(ip("2a01:4f8:1:2::5"), 64);
    local.add(ip("203.0.114.7"), 24);
    let p = proxy(n.clone(), local, Limits::default()).await;
    // The last: A's public IPv4 network reached through NAT64.
    for t in [
        "[2a01:4f8:1:2::99]:443",
        "203.0.114.9:443",
        "[64:ff9b::cb00:7209]:443",
    ] {
        let (_, code) = connect(&p, t).await;
        assert_eq!(code, 403, "{t}");
        assert!(
            p.refused().pop().unwrap().ends_with("(A's own network)"),
            "{t}"
        );
    }
    assert!(n.connected.lock().unwrap().is_empty());
}

#[tokio::test]
async fn host_names_are_refused_addresses_only() {
    let n = net(&[("ok.test", &["8.8.8.8"])], 0).await;
    let p = plain(n.clone()).await;
    assert_eq!(connect(&p, "ok.test:443").await.1, 400);
    assert!(n.resolved.lock().unwrap().is_empty(), "never resolved");
    assert!(n.connected.lock().unwrap().is_empty());
    let last = p.refused().pop().unwrap();
    assert!(last.ends_with("(host name)"), "{last}");
}

#[tokio::test]
async fn only_connect_to_443() {
    let n = net(&[("8.8.8.8", &["8.8.8.8"])], 0).await;
    let p = plain(n.clone()).await;
    assert_eq!(connect(&p, "8.8.8.8:80").await.1, 403);
    assert_eq!(connect(&p, "8.8.8.8:4443").await.1, 403);
    assert_eq!(
        request(
            &p,
            &format!(
                "GET http://8.8.8.8/ HTTP/1.1\r\nHost: 8.8.8.8\r\n{}\r\n",
                auth(SBX, TOKEN)
            )
        )
        .await
        .1,
        405
    );
    for bad in [
        "[8.8.8.8]:443",
        "[zz::1]:443",
        "a b:443",
        ":443",
        "8.8.8.8:443 extra",
        "::1:443",
    ] {
        assert_eq!(connect(&p, bad).await.1, 400, "{bad}");
    }
    assert!(n.connected.lock().unwrap().is_empty());
}

#[tokio::test]
async fn data_sent_before_the_answer_is_refused() {
    let n = net(&[("8.8.8.8", &["8.8.8.8"])], 0).await;
    let p = plain(n.clone()).await;
    let (_, code) = request(
        &p,
        &format!(
            "CONNECT 8.8.8.8:443 HTTP/1.1\r\n{}\r\n\x16\x03\x01",
            auth(SBX, TOKEN)
        ),
    )
    .await;
    assert_eq!(code, 400);
    assert!(n.connected.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_system_networks_are_listed_per_connection() {
    // No fixed list: the proxy reads this machine's interfaces itself, so
    // one of this machine's own addresses is refused.
    let own = LocalNets::from_system().unwrap();
    let mine = if_addrs::get_if_addrs()
        .unwrap()
        .into_iter()
        .map(|i| i.ip())
        .find(|a| !a.is_loopback() && crate::pull::is_public(*a));
    let Some(mine) = mine else {
        eprintln!("no public address on this machine: nothing to check");
        return;
    };
    assert!(own.contains(mine));
    let lit = mine.to_string();
    let n = net(&[(lit.as_str(), &[lit.as_str()])], 0).await;
    let p = EgressProxy::start_with(None, n.clone(), None, Limits::default())
        .await
        .unwrap();
    p.register(SBX, TOKEN.into());
    let t = match mine {
        IpAddr::V6(_) => format!("[{mine}]:443"),
        IpAddr::V4(_) => format!("{mine}:443"),
    };
    assert_eq!(connect(&p, &t).await.1, 403);
    assert!(n.connected.lock().unwrap().is_empty());
}

#[test]
fn control_characters_are_escaped_for_logs() {
    assert_eq!(printable("a\nb\x1b[31m"), "a\\nb\\u{1b}[31m");
}

#[test]
fn refusal_warnings_are_rate_limited_per_sandbox_and_reason() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let p = plain(net(&[], 0).await).await;
        for _ in 0..5 {
            p.shared.refuse(SBX, "x resolves to y (private)");
        }
        p.shared.refuse(SBX, "x resolves to z (loopback)");
        p.shared.refuse("bt-other", "x resolves to y (private)");
        let logged = lock(&p.shared.logged);
        assert_eq!(logged[&(SBX.to_owned(), "private".to_owned())].1, 4);
        assert_eq!(logged[&(SBX.to_owned(), "loopback".to_owned())].1, 0);
        assert_eq!(logged[&("bt-other".to_owned(), "private".to_owned())].1, 0);
        drop(logged);
        assert_eq!(p.refused().len(), 7, "every refusal is still recorded");
    });
}

#[tokio::test]
async fn keeps_its_port_when_free_and_takes_another_when_not() {
    let n = net(&[], 0).await;
    let first = plain(n.clone()).await;
    let port = first.port();
    // Taken: another port.
    let second = EgressProxy::start_with(
        Some(port),
        n.clone(),
        Some(LocalNets::default()),
        Limits::default(),
    )
    .await
    .unwrap();
    assert_ne!(second.port(), port);
    drop(first);
    // Free again (once the aborted accept task has dropped its listener):
    // the same port.
    let mut got = None;
    for _ in 0..100 {
        let p = EgressProxy::start_with(
            Some(port),
            n.clone(),
            Some(LocalNets::default()),
            Limits::default(),
        )
        .await
        .unwrap();
        if p.port() == port {
            got = Some(p);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(got.is_some(), "port {port} taken again once free");
}
