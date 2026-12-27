//! C74 (#1622): the home's own public addresses, as the connector holds
//! them, refused after every other check; a home address not known on
//! this network refuses every page and pauses lookups; a connector that
//! cannot be asked refuses too.

use super::super::home::{
    self, FRESH_FOR, HomeSource, HomeView, Learned, Network, believable, current_network,
};
use super::super::paused::{self, Paused};
use super::*;

/// The home's public IPv4 address in these tests.
pub(super) const HOME_V4: &str = "185.143.172.9";

/// What the fake connector holds and how it answers.
#[allow(clippy::struct_excessive_bools)] // one switch per case
#[derive(Debug, Clone)]
pub(super) struct FakeState {
    /// It holds an IPv4 home address.
    pub known: bool,
    /// Learned longer ago than [`FRESH_FOR`].
    pub stale: bool,
    /// Learned on another network (another default router).
    pub other_network: bool,
    /// The connector cannot be asked.
    pub fail: bool,
    /// It never answers.
    pub hang: bool,
    pub v6: Option<Ipv6Addr>,
    pub recent: Vec<IpAddr>,
}

impl Default for FakeState {
    fn default() -> Self {
        Self {
            known: true,
            stale: false,
            other_network: false,
            fail: false,
            hang: false,
            v6: None,
            recent: Vec::new(),
        }
    }
}

/// A connector that learned [`HOME_V4`] on the network `net` is on now.
pub(super) struct HomeFake {
    net: Arc<dyn NetView>,
    pub state: Mutex<FakeState>,
    pub asked: AtomicUsize,
}

impl HomeFake {
    pub fn new(net: Arc<dyn NetView>) -> Self {
        Self {
            net,
            state: Mutex::new(FakeState::default()),
            asked: AtomicUsize::new(0),
        }
    }

    pub fn set(&self, f: impl FnOnce(&mut FakeState)) {
        f(&mut self.state.lock().unwrap());
    }
}

#[async_trait]
impl HomeSource for HomeFake {
    async fn view(&self) -> io::Result<HomeView> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let st = self.state.lock().unwrap().clone();
        if st.hang {
            std::future::pending::<()>().await;
        }
        if st.fail {
            return Err(io::Error::other("no connector"));
        }
        let cur = current_network(self.net.as_ref()).await?;
        let v4 = match cur {
            Some(mut network) if st.known => {
                if st.other_network {
                    network.gateway = Some(Ipv4Addr::new(172, 20, 0, 1));
                }
                Some(Learned {
                    address: HOME_V4.parse().unwrap(),
                    age_s: if st.stale { FRESH_FOR.as_secs() + 1 } else { 5 },
                    network,
                })
            }
            _ => None,
        };
        let mut recent = st.recent.clone();
        if st.known {
            recent.push(ip(HOME_V4));
        }
        Ok(HomeView {
            v4,
            v6: st.v6,
            recent,
        })
    }
}

/// A public server, and a world where `name` answers `answers`.
async fn world_with(answers: &[IpAddr]) -> (World, Server) {
    let w = World::new();
    let s = Server::start(|_| ok("text/plain", "fine")).await;
    w.serve_from(&s);
    w.names.set("site.example", answers);
    (w, s)
}

#[tokio::test]
async fn a_public_page_opens_when_the_home_address_is_known_here() {
    let (w, _s) = world_with(&[ip(PUBLIC)]).await;
    assert_eq!(w.open("http://site.example/").await.unwrap().text, "fine");
    assert!(w.home.asked.load(Ordering::SeqCst) >= 1);
}

#[tokio::test]
async fn the_home_address_is_refused_in_every_form_and_never_dialed() {
    let forms = [
        HOME_V4.to_owned(),
        format!("[::ffff:{HOME_V4}]"),
        format!("[64:ff9b::{HOME_V4}]"),
    ];
    for form in forms {
        let w = World::new();
        let s = trap_server(&w).await;
        assert_eq!(
            w.open(&format!("http://{form}/")).await,
            Err(Refusal::RouterOutside),
            "{form}"
        );
        nothing_reached(&w, &s);
    }
    // By name, and through a redirect hop from a public page.
    let (w, _s) = world_with(&[ip(HOME_V4)]).await;
    assert_eq!(
        w.open("http://site.example/").await,
        Err(Refusal::RouterOutside)
    );
    let w = World::new();
    let s = Server::start(|_| redirect(&format!("http://{HOME_V4}/admin"))).await;
    w.serve_from(&s);
    w.names.set("site.example", &[ip(PUBLIC)]);
    assert_eq!(
        w.open("http://site.example/").await,
        Err(Refusal::RouterOutside)
    );
    assert_eq!(s.requests().len(), 1, "only the public page was asked");
}

#[tokio::test]
async fn every_address_held_in_the_last_day_is_refused() {
    let older = ["93.184.215.200", "2a02:8070:1:5::9"];
    for old in older {
        let (w, s) = world_with(&[ip(old)]).await;
        w.home.set(|st| st.recent = vec![ip(old)]);
        assert_eq!(
            w.open("http://site.example/").await,
            Err(Refusal::RouterOutside),
            "{old}"
        );
        assert!(s.requests().is_empty(), "{old}");
    }
}

#[tokio::test]
async fn ipv6_in_the_homes_56_is_refused_outside_its_own_64() {
    // The computer's own global address is 2a01:4f8:1:2::23/64; another
    // /64 of the same /56 is not one of its networks, and still refused.
    let (w, s) = world_with(&[ip("2a01:4f8:1:7::1")]).await;
    assert_eq!(
        w.open("http://site.example/").await,
        Err(Refusal::RouterOutside)
    );
    assert!(s.requests().is_empty());
    // The IPv6 address the relay saw, and its /56.
    let (w, _s) = world_with(&[ip("2a02:8070:1:5::9")]).await;
    w.home
        .set(|st| st.v6 = Some("2a02:8070:1:22::abcd".parse().unwrap()));
    assert_eq!(
        w.open("http://site.example/").await,
        Err(Refusal::RouterOutside)
    );
    // Outside the /56: opened.
    let (w, _s) = world_with(&[ip("2a01:4f8:1:100::1")]).await;
    assert_eq!(w.open("http://site.example/").await.unwrap().text, "fine");
}

#[tokio::test]
async fn an_address_not_known_here_refuses_every_page_and_pauses() {
    type Set = fn(&mut FakeState);
    let cases: [(&str, Set); 5] = [
        ("never learned (t=0)", |st| st.known = false),
        ("stale", |st| st.stale = true),
        ("another network", |st| st.other_network = true),
        ("connector down", |st| st.fail = true),
        ("connector silent", |st| st.hang = true),
    ];
    for (what, set) in cases {
        let (w, s) = world_with(&[ip(PUBLIC)]).await;
        w.home.set(set);
        assert_eq!(
            w.open("http://site.example/").await,
            Err(Refusal::CannotCheck),
            "{what}"
        );
        assert!(s.requests().is_empty(), "{what}");
        assert_eq!(
            paused::paused_at_home(w.deps.net.as_ref(), w.deps.home.as_ref()).await,
            Some(Paused::CannotCheck),
            "{what}"
        );
        // The tool tells the pause.
        let answer = w.tool().answer("http://site.example/").await;
        assert_eq!(answer, Refusal::CannotCheck.words(), "{what}");
        assert_eq!(
            w.told.paused.lock().unwrap().last(),
            Some(&Paused::CannotCheck),
            "{what}"
        );
    }
}

#[tokio::test]
async fn without_an_ipv4_route_no_ipv4_address_is_needed_and_ipv6_is_still_checked() {
    // SF7: a network with IPv6 only. Nothing IPv4 is required; the
    // computer's own /56 is still refused.
    let v6_only = || Home {
        has_ipv4: false,
        ..Home::default()
    };
    let w = World::with(v6_only(), Router::default(), Told::default());
    w.home.set(|st| st.known = false);
    assert_eq!(current_network(w.deps.net.as_ref()).await.unwrap(), None);
    let s = Server::start(|_| ok("text/plain", "fine")).await;
    w.serve_from(&s);
    w.names.set("site.example", &[ip(PUBLIC6)]);
    assert_eq!(w.open("http://site.example/").await.unwrap().text, "fine");
    w.names.set("home.example", &[ip("2a01:4f8:1:9::1")]);
    assert_eq!(
        w.open("http://home.example/").await,
        Err(Refusal::RouterOutside)
    );
}

#[test]
fn only_a_believable_address_can_be_learned() {
    let own = [(ip("192.168.1.23"), 24), (ip("2a01:4f8:1:2::23"), 64)];
    assert!(believable(ip(HOME_V4), &own));
    assert!(believable(ip("2a02:8070:1:5::9"), &own));
    for bad in [
        "10.0.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "100.64.0.9",
        "::1",
        "fe80::1",
        "2a01:4f8:1:2::99",
        "::ffff:192.168.1.1",
    ] {
        assert!(!believable(ip(bad), &own), "{bad}");
    }
}

#[test]
fn the_check_is_only_ever_stricter() {
    // With nothing held but known here, a public answer passes: the home
    // check adds refusals, never lets anything through that the earlier
    // checks refused (it runs only on what they passed).
    let net = Network {
        gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
        own: vec![Ipv4Addr::new(192, 168, 1, 23)],
    };
    let view = HomeView {
        v4: Some(Learned {
            address: HOME_V4.parse().unwrap(),
            age_s: 0,
            network: net.clone(),
        }),
        v6: None,
        recent: Vec::new(),
    };
    assert_eq!(home::check(&[ip(PUBLIC)], &view, Some(&net), &[]), Ok(()));
    assert_eq!(
        home::check(&[ip(PUBLIC), ip(HOME_V4)], &view, Some(&net), &[]),
        Err(Refusal::RouterOutside)
    );
    let mut aged = view.clone();
    aged.v4.as_mut().unwrap().age_s = FRESH_FOR.as_secs() + 1;
    assert_eq!(
        home::check(&[ip(PUBLIC)], &aged, Some(&net), &[]),
        Err(Refusal::CannotCheck)
    );
}
