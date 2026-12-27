use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn only_numeric_looking_non_addresses_are_ambiguous() {
    for h in [
        "2130706433",
        "0x7f.1",
        "017700000001",
        "127.1",
        "1.2.3",
        "a.0x1F",
        "x.123.",
        "127.0.0.1.",
        "0177.0.0.1",
    ] {
        assert!(super::ambiguous_numeric(h), "{h}");
    }
    for h in [
        "127.0.0.1",
        "[::1]",
        "::1",
        "registry.test",
        "cafe.face",
        "0x7f.example",
        "ghcr.io",
        "123.example",
    ] {
        assert!(!super::ambiguous_numeric(h), "{h}");
    }
}

#[test]
fn private_and_special_v4_addresses_are_not_public() {
    for (a, why) in [
        ("0.0.0.0", "this network"),
        ("0.1.2.3", "this network"),
        ("10.0.0.1", "private"),
        ("100.64.0.1", "shared address space (CGNAT)"),
        ("100.127.255.255", "shared address space (CGNAT)"),
        ("100.100.100.200", "shared address space (CGNAT)"),
        ("127.0.0.1", "loopback"),
        ("127.255.255.254", "loopback"),
        ("169.254.169.254", "link-local (cloud metadata)"),
        ("172.16.0.1", "private"),
        ("172.31.255.255", "private"),
        ("192.0.0.192", "IETF protocol assignments"),
        ("192.168.1.1", "private"),
        ("198.18.0.1", "benchmarking"),
        ("198.19.255.255", "benchmarking"),
        ("203.0.113.9", "documentation"),
        ("224.0.0.1", "multicast"),
        ("239.255.255.250", "multicast"),
        ("240.0.0.1", "reserved or broadcast"),
        ("255.255.255.255", "reserved or broadcast"),
        ("168.63.129.16", "cloud metadata"),
    ] {
        assert_eq!(non_public_reason(ip(a)), Some(why), "{a}");
    }
}

#[test]
fn public_v4_addresses_pass_including_block_neighbours() {
    for a in [
        "1.1.1.1",
        "8.8.8.8",
        "9.255.255.255",
        "11.0.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "126.255.255.255",
        "128.0.0.0",
        "169.253.255.255",
        "169.255.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "192.167.255.255",
        "192.169.0.0",
        "198.17.255.255",
        "198.20.0.0",
        "168.63.129.15",
        "168.63.129.17",
        "223.255.255.255",
    ] {
        assert!(is_public(ip(a)), "{a}");
    }
}

#[test]
fn v6_addresses_are_public_only_in_global_unicast() {
    for (a, why) in [
        ("::", "unspecified"),
        ("::1", "loopback"),
        ("fc00::1", "unique local"),
        ("fd00:ec2::254", "unique local"),
        ("fe80::1", "link-local"),
        ("febf::1", "link-local"),
        ("ff02::1", "multicast"),
        ("fec0::1", "not global unicast"),
        ("::127.0.0.1", "not global unicast"),
        ("100::1", "not global unicast"),
        ("64:ff9b:1::a00:1", "not global unicast"),
        ("2001:db8::1", "documentation"),
        ("3fff::1", "documentation"),
        ("2001::1", "IETF protocol assignments (Teredo and others)"),
        ("2002:7f00:1::1", "6to4"),
    ] {
        assert_eq!(non_public_reason(ip(a)), Some(why), "{a}");
    }
    for a in [
        "2606:4700::1111",
        "2a00:1450:4001::1",
        "2001:4860:4860::8888",
    ] {
        assert!(is_public(ip(a)), "{a}");
    }
}

#[test]
fn v6_forms_of_v4_addresses_are_judged_by_the_v4_inside() {
    assert_eq!(non_public_reason(ip("::ffff:127.0.0.1")), Some("loopback"));
    assert_eq!(
        non_public_reason(ip("::ffff:169.254.169.254")),
        Some("link-local (cloud metadata)")
    );
    assert_eq!(non_public_reason(ip("::ffff:a00:1")), Some("private"));
    assert!(is_public(ip("::ffff:8.8.8.8")));
    assert_eq!(
        non_public_reason(ip("64:ff9b::a9fe:a9fe")),
        Some("link-local (cloud metadata)")
    );
    assert_eq!(non_public_reason(ip("64:ff9b::7f00:1")), Some("loopback"));
    assert!(is_public(ip("64:ff9b::808:808")));
}

#[test]
fn limits_take_the_smaller_size_and_add_slack() {
    let l = PullLimit::new(100, 8192).unwrap();
    assert_eq!(l.bytes(), 100 * MIB);
    assert_eq!(PullLimit::new(9000, 4096).unwrap().bytes(), 4096 * MIB);
    assert!(l.network_budget() > l.bytes() && l.network_budget() < l.bytes() * 2);
    assert!(l.disk_budget() > l.network_budget());
    assert!(PullLimit::new(0, 100).is_err());
    assert!(PullLimit::new(100, 0).is_err());
    let huge = PullLimit::new(u64::MAX, u64::MAX).unwrap();
    assert_eq!(huge.disk_budget(), u64::MAX, "saturates");
}

#[test]
fn proxy_variables_are_recognised_in_any_case() {
    for k in [
        "HTTPS_PROXY",
        "https_proxy",
        "No_Proxy",
        "ALL_PROXY",
        "ftp_proxy",
    ] {
        assert!(is_proxy_var(k), "{k}");
    }
    for k in ["PROXY", "PATH", "MSB_HOME", "HTTPS_PROXYX"] {
        assert!(!is_proxy_var(k), "{k}");
    }
}

/// A resolver from a fixed table, and a connector that sends every
/// connection to a local test server, recording the address asked for.
pub(crate) struct TestNet {
    names: HashMap<String, Vec<IpAddr>>,
    pub(crate) resolved: Mutex<Vec<String>>,
    pub(crate) connected: Mutex<Vec<SocketAddr>>,
    upstream: SocketAddr,
}

#[async_trait]
impl Net for TestNet {
    async fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        self.resolved.lock().unwrap().push(host.to_owned());
        self.names
            .get(host)
            .cloned()
            .ok_or_else(|| std::io::Error::other("no such name"))
    }

    async fn connect(&self, addr: SocketAddr) -> std::io::Result<TcpStream> {
        self.connected.lock().unwrap().push(addr);
        TcpStream::connect(self.upstream).await
    }
}

/// A server that echoes until closed, or, after reading `big\n`, sends `n` bytes.
async fn upstream(n: usize) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4];
                if s.read_exact(&mut buf).await.is_err() {
                    return;
                }
                if &buf == b"big\n" {
                    let chunk = vec![0u8; 64 * 1024];
                    let mut left = n;
                    while left > 0 {
                        let k = left.min(chunk.len());
                        if s.write_all(&chunk[..k]).await.is_err() {
                            return;
                        }
                        left -= k;
                    }
                } else {
                    // Echo until the client closes.
                    let mut buf = buf.to_vec();
                    loop {
                        if s.write_all(&buf).await.is_err() {
                            return;
                        }
                        let mut more = [0u8; 1024];
                        match s.read(&mut more).await {
                            Ok(0) | Err(_) => return,
                            Ok(k) => buf = more[..k].to_vec(),
                        }
                    }
                }
            });
        }
    });
    addr
}

pub(crate) async fn net(names: &[(&str, &[&str])], big: usize) -> Arc<TestNet> {
    Arc::new(TestNet {
        names: names
            .iter()
            .map(|(h, ips)| ((*h).to_owned(), ips.iter().map(|a| ip(a)).collect()))
            .collect(),
        resolved: Mutex::new(Vec::new()),
        connected: Mutex::new(Vec::new()),
        upstream: upstream(big).await,
    })
}

fn auth(p: &PullProxy) -> String {
    use base64::Engine;
    let cred = p.url();
    let cred = cred
        .strip_prefix("http://")
        .unwrap()
        .rsplit_once('@')
        .unwrap()
        .0
        .to_owned();
    format!(
        "Proxy-Authorization: Basic {}\r\n",
        base64::engine::general_purpose::STANDARD.encode(cred)
    )
}

/// Sends a request head and returns the connection and the status code.
async fn request(p: &PullProxy, head: &str) -> (TcpStream, u16) {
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

async fn connect(p: &PullProxy, target: &str) -> (TcpStream, u16) {
    request(
        p,
        &format!(
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{}\r\n",
            auth(p)
        ),
    )
    .await
}

#[tokio::test]
async fn the_proxy_listens_on_loopback_with_a_fresh_credential() {
    let a = PullProxy::start(1).await.unwrap();
    let b = PullProxy::start(1).await.unwrap();
    assert!(a.addr.ip().is_loopback());
    assert_ne!(a.addr.port(), 0);
    assert_ne!(a.url(), b.url(), "a credential per pull");
    let env = a.env();
    for k in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        assert!(env.iter().any(|(n, v)| n == k && *v == a.url()), "{k}");
    }
}

#[tokio::test]
async fn requests_without_the_credential_are_refused() {
    let n = net(&[("registry.test", &["8.8.8.8"])], 0).await;
    let p = PullProxy::start_with(1 << 20, n.clone(), LocalNets::default())
        .await
        .unwrap();
    let (_, code) = request(&p, "CONNECT registry.test:443 HTTP/1.1\r\n\r\n").await;
    assert_eq!(code, 407);
    let (_, code) = request(
        &p,
        "CONNECT registry.test:443 HTTP/1.1\r\nProxy-Authorization: Basic YmF0b25seTp4\r\n\r\n",
    )
    .await;
    assert_eq!(code, 407);
    assert!(n.resolved.lock().unwrap().is_empty(), "nothing resolved");
}

#[tokio::test]
async fn only_connect_to_443_is_allowed() {
    let n = net(&[("registry.test", &["8.8.8.8"])], 0).await;
    let p = PullProxy::start_with(1 << 20, n.clone(), LocalNets::default())
        .await
        .unwrap();
    let (_, code) = request(
        &p,
        &format!("GET http://registry.test/ HTTP/1.1\r\n{}\r\n", auth(&p)),
    )
    .await;
    assert_eq!(code, 405);
    for t in ["registry.test:80", "registry.test:8443", "registry.test"] {
        let (_, code) = connect(&p, t).await;
        assert!(code == 403 || code == 400, "{t}: {code}");
    }
    assert!(n.connected.lock().unwrap().is_empty());
}

#[tokio::test]
async fn names_resolving_to_private_addresses_are_refused() {
    let n = net(
        &[
            ("rebind.test", &["10.0.0.5"]),
            ("meta.test", &["169.254.169.254"]),
            ("mixed.test", &["8.8.8.8", "192.168.1.1"]),
            ("mapped.test", &["::ffff:127.0.0.1"]),
            ("ula.test", &["fd00::1"]),
        ],
        0,
    )
    .await;
    let p = PullProxy::start_with(1 << 20, n.clone(), LocalNets::default())
        .await
        .unwrap();
    for h in [
        "rebind.test",
        "meta.test",
        "mixed.test",
        "mapped.test",
        "ula.test",
    ] {
        let (_, code) = connect(&p, &format!("{h}:443")).await;
        assert_eq!(code, 403, "{h}");
    }
    assert!(n.connected.lock().unwrap().is_empty(), "never connected");
    let refused = p.refused();
    assert_eq!(refused.len(), 5);
    assert!(refused[1].contains("169.254.169.254"), "{refused:?}");
}

#[tokio::test]
async fn public_names_are_tunnelled_to_the_vetted_address() {
    let n = net(&[("registry.test", &["2606:4700::1111", "8.8.8.8"])], 0).await;
    let p = PullProxy::start_with(1 << 20, n.clone(), LocalNets::default())
        .await
        .unwrap();
    let (mut s, code) = connect(&p, "registry.test:443").await;
    assert_eq!(code, 200);
    s.write_all(b"ping").await.unwrap();
    let mut back = [0u8; 4];
    s.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"ping");
    assert_eq!(
        *n.resolved.lock().unwrap(),
        ["registry.test"],
        "resolved once"
    );
    assert_eq!(
        *n.connected.lock().unwrap(),
        [SocketAddr::new(ip("2606:4700::1111"), 443)],
        "connected to the checked address itself"
    );
    assert_eq!(p.received(), 4);
}

#[tokio::test]
async fn data_sent_before_the_answer_is_refused() {
    let n = net(&[("registry.test", &["8.8.8.8"])], 0).await;
    let p = PullProxy::start_with(1 << 20, n.clone(), LocalNets::default())
        .await
        .unwrap();
    let (_, code) = request(
        &p,
        &format!(
            "CONNECT registry.test:443 HTTP/1.1\r\n{}\r\n\x16\x03\x01",
            auth(&p)
        ),
    )
    .await;
    assert_eq!(code, 400);
}

#[tokio::test]
async fn numeric_looking_hosts_are_refused_or_resolved_then_checked() {
    // Forms that only look like addresses (getaddrinfo reads 2130706433,
    // 0x7f.1, 017700000001 and 127.1 as 127.0.0.1 on some systems, not on
    // others) are refused before any lookup; plain addresses and names are
    // resolved, and what comes back is checked and refused.
    for (t, why) in [
        ("2130706433:443", "(not a plain IP address)"),
        ("0x7f.1:443", "(not a plain IP address)"),
        ("017700000001:443", "(not a plain IP address)"),
        ("127.1:443", "(not a plain IP address)"),
        ("localhost:443", "(loopback)"),
        ("[::1]:443", "(loopback)"),
        ("[::ffff:127.0.0.1]:443", "(loopback)"),
        ("169.254.169.254:443", "(link-local (cloud metadata))"),
        ("[fe80::1]:443", "(link-local)"),
        ("10.0.0.1:443", "(private)"),
    ] {
        let p = PullProxy::start(1 << 20).await.unwrap();
        let (_, code) = connect(&p, t).await;
        assert_eq!(code, 403, "{t}");
        let refused = p.refused();
        assert_eq!(refused.len(), 1, "{t}: {refused:?}");
        assert!(refused[0].ends_with(why), "{t}: {refused:?}");
    }
}

#[test]
fn local_networks_cover_subnets_and_whole_v6_64s() {
    let mut l = LocalNets::default();
    l.add(ip("203.0.114.7"), 24);
    l.add(ip("2a01:4f8:1:2:aaaa::5"), 128);
    l.add(ip("8.8.4.4"), 0); // implausible prefix: the address alone
    assert!(l.contains(ip("203.0.114.200")));
    assert!(l.contains(ip("::ffff:203.0.114.1")), "v4-mapped");
    assert!(l.contains(ip("64:ff9b::cb00:7201")), "NAT64");
    assert!(!l.contains(ip("203.0.115.1")));
    assert!(l.contains(ip("2a01:4f8:1:2:ffff::1")), "same /64");
    assert!(!l.contains(ip("2a01:4f8:1:3::1")));
    assert!(l.contains(ip("8.8.4.4")));
    assert!(!l.contains(ip("8.8.4.5")));
    assert!(!LocalNets::default().contains(ip("8.8.8.8")));
}

#[test]
fn this_machines_addresses_are_its_own_networks() {
    let l = LocalNets::from_system().unwrap();
    for iface in if_addrs::get_if_addrs().unwrap() {
        assert!(l.contains(iface.ip()), "{}", iface.ip());
    }
}

#[tokio::test]
async fn names_resolving_into_as_own_networks_are_refused() {
    let n = net(&[("lan.test", &["203.0.114.9"])], 0).await;
    let mut local = LocalNets::default();
    local.add(ip("203.0.114.1"), 24);
    let p = PullProxy::start_with(1 << 20, n.clone(), local)
        .await
        .unwrap();
    let (_, code) = connect(&p, "lan.test:443").await;
    assert_eq!(code, 403);
    assert!(
        p.refused()[0].ends_with("(A's own network)"),
        "{:?}",
        p.refused()
    );
    assert!(n.connected.lock().unwrap().is_empty());
}

#[tokio::test]
async fn unauthenticated_connections_get_few_slots_and_little_time() {
    let n = net(&[("registry.test", &["8.8.8.8"])], 0).await;
    let p = PullProxy::start_with(1 << 20, n, LocalNets::default())
        .await
        .unwrap();
    // Four idle connections hold every unauthenticated slot.
    let mut idle = Vec::new();
    for _ in 0..4 {
        idle.push(TcpStream::connect(p.addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut fifth = TcpStream::connect(p.addr).await.unwrap();
    let mut b = [0u8; 1];
    let r = tokio::time::timeout(Duration::from_secs(1), fifth.read(&mut b))
        .await
        .expect("dropped at once");
    assert!(matches!(r, Ok(0) | Err(_)));
    // The idle ones are cut after the head timeout, and the slots free up.
    let r = tokio::time::timeout(Duration::from_secs(4), idle[0].read(&mut b))
        .await
        .expect("cut after the head timeout");
    assert!(matches!(r, Ok(0) | Err(_)));
    // Every idle one is cut, not only the first: the slots are free once the
    // last of them has ended.
    for c in &mut idle[1..] {
        let r = tokio::time::timeout(Duration::from_secs(4), c.read(&mut b))
            .await
            .expect("cut after the head timeout");
        assert!(matches!(r, Ok(0) | Err(_)));
    }
    let (_, code) = connect(&p, "registry.test:443").await;
    assert_eq!(code, 200);
}

#[tokio::test]
async fn refused_ports_and_methods_are_recorded() {
    let n = net(&[("registry.test", &["8.8.8.8"])], 0).await;
    let p = PullProxy::start_with(1 << 20, n, LocalNets::default())
        .await
        .unwrap();
    let (_, code) = connect(&p, "registry.test:5000").await;
    assert_eq!(code, 403);
    assert_eq!(
        p.refused(),
        ["request not allowed: CONNECT registry.test:5000 HTTP/1.1"]
    );
}

#[tokio::test]
async fn downloads_past_the_budget_are_cut() {
    let n = net(&[("registry.test", &["8.8.8.8"])], 8 << 20).await;
    let p = PullProxy::start_with(1 << 20, n, LocalNets::default())
        .await
        .unwrap();
    let (mut s, code) = connect(&p, "registry.test:443").await;
    assert_eq!(code, 200);
    s.write_all(b"big\n").await.unwrap();
    let mut total = 0usize;
    let mut buf = vec![0u8; 64 * 1024];
    let read = async {
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(k) => total += k,
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .expect("the tunnel is closed, not left hanging");
    assert!(total <= 1 << 20, "at most the budget got through: {total}");
    assert!(p.is_over_budget());
    tokio::time::timeout(Duration::from_secs(1), p.over_budget())
        .await
        .unwrap();
    // A new tunnel is cut at once.
    let (mut s2, code) = connect(&p, "registry.test:443").await;
    assert_eq!(code, 200);
    s2.write_all(b"big\n").await.unwrap();
    let mut one = [0u8; 1];
    let r = tokio::time::timeout(Duration::from_secs(5), s2.read(&mut one))
        .await
        .unwrap();
    assert!(matches!(r, Ok(0) | Err(_)));
}

#[tokio::test]
async fn the_proxy_stops_when_dropped_and_cuts_open_tunnels() {
    let n = net(&[("registry.test", &["8.8.8.8"])], 0).await;
    let p = PullProxy::start_with(1 << 20, n, LocalNets::default())
        .await
        .unwrap();
    // Every task the proxy runs (the accept loop, which owns the listener,
    // and each tunnel) holds a strong reference to `shared`; the proxy
    // holds one too. `alive` therefore reaches zero only once the accept
    // task and all tunnels are gone, listener included.
    let alive = Arc::downgrade(&p.shared);
    let (mut open, code) = connect(&p, "registry.test:443").await;
    assert_eq!(code, 200);
    open.write_all(b"ping").await.unwrap();
    let mut back = [0u8; 4];
    open.read_exact(&mut back).await.unwrap();
    assert!(alive.strong_count() > 1, "the tasks are running");
    drop(p);
    let mut b = [0u8; 1];
    let r = tokio::time::timeout(Duration::from_secs(2), open.read(&mut b))
        .await
        .expect("the open tunnel is cut");
    assert!(matches!(r, Ok(0) | Err(_)));
    // The proxy's own tasks have ended. Not proved by connecting to the old
    // port: once it is free, another test in this binary can bind it and
    // the connect would succeed. The abort takes effect when the runtime
    // next runs the tasks, so wait for the event (bounded), not a guess.
    tokio::time::timeout(Duration::from_secs(5), async {
        while alive.strong_count() > 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the proxy's accept task and tunnels have ended");
}
