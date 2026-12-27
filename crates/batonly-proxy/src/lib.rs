//! Batonly's Mode 2 proxy (#17): a loopback, OpenAI Chat
//! Completions-compatible model endpoint on B's machine. The shared agent
//! profile points at it; it spends A's per-task capped key and enforces A's
//! caps, because OpenRouter's own key limit is soft (spike #6).
//!
//! Contract: [usage.md § Cap enforcement](../../../docs/protocol/usage.md#cap-enforcement).
//!
//! ```text
//! agent ──Bearer <per-task secret>──▶ 127.0.0.1 proxy ──Bearer <A's key>──▶ OpenRouter
//! ```
//!
//! - **Attribution.** One [`Proxy`] serves one or more profiles on one
//!   loopback listener, and runs at most one task's [`Session`] at a time
//!   per profile (O22, per profile token: instances.md § 5.3, § 4.10). The
//!   agent presents its session's per-task secret ([`Session::secret`]),
//!   or a profile's long-lived token, which is charged to that profile's
//!   session only and is served only while the profile is enabled. The
//!   legacy shared agent is the profile [`ProfileId::DEFAULT`]
//!   ([`ProxyConfig::profile_token`]); a per-requester copy or a Mode 3
//!   attempt is one more ([`Proxy::add_profile`]). Any other bearer gets
//!   401 and never reaches upstream.
//! - **Readiness probe.** A request with a profile's token that carries
//!   that profile's own probe secret ([`ProfileSpec::probe_secret`]; the
//!   legacy profile's is [`ProxyConfig::probe_secret`]) is answered by the
//!   proxy itself (zero usage, nothing upstream, no session charged; in
//!   metered Mode 1 sent to B's model at a bounded rate, at most 1 MiB);
//!   another profile's secret is no probe. See [`probe`].
//! - **One request in flight.** Concurrent calls queue behind a per-session
//!   lock that is held until the upstream connection is closed and its cost
//!   charged.
//! - **Admission and clamp.** Each request is refused (403, `batonly_cap`)
//!   once a cap or key reason applies; otherwise `max_tokens` is clamped to
//!   what the remaining budget buys at the model's output price (with a
//!   ×1.1 margin, since providers can bill past `max_tokens`) after a
//!   conservative input estimate, and usage reporting is forced on.
//! - **Provider routing.** The proxy owns `provider`: `max_price` from the
//!   clamped price, `order` (or `only`) naming providers that stop
//!   billing when a stream is cut off ([`CancelRouting`], [`routing`]), and
//!   always `zdr: true` and `data_collection: "deny"` ([`privacy`], #524).
//! - **Metering** from each response's `usage.cost`; tokens × price when it
//!   is missing; the request's maximum when no usage arrives at all, which
//!   the generation's true cost then replaces once OpenRouter has it.
//! - **Kill switch.** [`Session::stop`], a wall-clock timeout, or an
//!   upstream key error aborts the proxy's own upstream connection first,
//!   then reports.
//! - **Usage records**, signed by B's device key: interim at most once per
//!   [`ProxyConfig::interim_interval`] while spending, and one final record.
//!
//! - **Mode 1** (#438, #284): with [`ProxyConfig::passthrough`] the proxy
//!   holds B's own key instead. Metered ([`Passthrough::metered`]), each
//!   Mode 1 task runs in a session ([`Payer::Provider`]) counted and capped
//!   as above, without Mode 2's provider routing or key reasons; between
//!   tasks only the readiness probe reaches B's model, at a bounded rate
//!   ([`ProbeLimits`]).
//!
//! Only the Chat Completions format is served; Responses, Anthropic and
//! Gemini are #41.

pub mod friends;
pub mod friends_key;
pub mod money;
pub mod price;
pub mod privacy;
pub mod probe;
pub mod profile;
pub mod reason;
pub mod record;
pub mod routing;
pub mod secret;
mod server;
mod session;
pub mod upstream;

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, header};
use http_body_util::{BodyExt as _, Full, Limited};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub use price::{ModelPrice, PriceSource};
pub use privacy::{
    ByokSource, PrivacyEvent, PrivacyStage, ZeroRetentionError, ZeroRetentionList,
    ZeroRetentionSource,
};
pub use probe::{PROBE_REPLY, ProbeState, ProbeStore};
pub use profile::{BadProfileId, IdleRefusal, ProfileId, ProfileSpec};
pub use reason::Reason;
pub use record::{ModelTotals, TaskRef, UsageRecord, UsageTotals};
pub use routing::{CANCELLING_PROVIDERS, CancelRouting};
pub use secret::Secret;
pub use session::{
    ADDED_BYTES, Credential, EndCause, OVERBILL_DEN, OVERBILL_NUM, Payer, SessionEvent,
    SessionParams,
};

use profile::{MIN_PROFILE_TOKEN_LEN, ProfileState};
use session::{SessionInner, lock};

/// OpenRouter's API base URL, the default upstream.
pub const OPENROUTER_BASE_URL: &str = "https://openrouter.ai/api/v1";

/// How long fetched model prices are used.
const PRICE_TTL: Duration = Duration::from_secs(3600);
/// How long a stale price table is still used when a refresh fails.
const PRICE_STALE_GRACE: Duration = Duration::from_secs(600);
/// How long the agent has to send its request headers.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Ended sessions' secrets kept per profile, so late requests get 403
/// with the reason the session ended with (`task_ended` or a cap), not 401.
/// A profile's own sessions push out only its own.
const TOMBSTONES_PER_PROFILE: usize = 16;
/// The most ended sessions' secrets kept in all (64 bytes or so each).
const MAX_TOMBSTONES: usize = 4096;

/// Proxy settings.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// Loopback port to listen on; 0 picks a free one. The address is always
    /// 127.0.0.1.
    pub port: u16,
    /// The provider's OpenAI-compatible base URL (`…/v1`). Must be `https`,
    /// or `http` to a loopback host.
    pub upstream_base_url: String,
    /// Where model prices come from.
    pub prices: PriceSource,
    /// Interval of interim usage records while spending (spec: 60 s, O15).
    pub interim_interval: Duration,
    /// Upstream connect timeout.
    pub connect_timeout: Duration,
    /// Timeout of the model-price fetch (whole response); on failure prices
    /// fail closed, after a short grace on a stale table.
    pub price_fetch_timeout: Duration,
    /// Delays between attempts to fetch an aborted stream's true cost from
    /// `GET /generation` (OpenRouter records it about 15 s after the end).
    pub reconcile_delays: Vec<Duration>,
    /// How long `stop()` waits for pending reconciliations before sending
    /// the final record. Upstream connections are already closed by then.
    /// The default covers the whole retry chain (every delay plus one
    /// timed-out lookup per attempt), so a slow last attempt still lands
    /// in the record.
    pub reconcile_wait: Duration,
    /// How long [`Session::complete`] lets a model call already in flight
    /// finish by itself before aborting it. A runtime can report its task
    /// done while a side call (Hermes's title generation) is still running;
    /// aborted, that call would be charged its full reservation, which the
    /// clamp sizes to nearly all the budget left.
    pub completion_grace: Duration,
    /// A long-lived token for the shared profile's model config, for
    /// runtimes that read their model key from a file once (OpenClaw,
    /// Hermes) and so cannot present a fresh per-task secret. A request
    /// with it is charged to the session running at that moment (O22: one
    /// at a time); with no session it gets 403 `task_ended` (unless it is
    /// the readiness probe, see [`Self::probe_secret`]).
    ///
    /// It is the token of the legacy profile [`ProfileId::DEFAULT`], which
    /// every proxy has (enabled, with the proxy's payer and
    /// [`Self::refuse_profile_tools`]) and [`Proxy::start_session`] runs
    /// on. More profiles: [`Proxy::add_profile`].
    pub profile_token: Option<Secret>,
    /// The legacy profile's readiness-probe secret (see [`probe`]): a
    /// request with [`Self::profile_token`] whose `user` message text
    /// contains it is answered by the proxy itself with [`PROBE_REPLY`]
    /// and zero usage, never sent upstream and charged to no session. Only
    /// with the legacy token: every other profile has its own
    /// ([`ProfileSpec::probe_secret`]). Needs `profile_token`.
    pub probe_secret: Option<Secret>,
    /// How strictly calls are routed to providers that stop billing when
    /// a stream is cut off (#226; `[mode2] cancel_routing`).
    pub cancel_routing: CancelRouting,
    /// Where [`Proxy::check_zero_retention`] learns which models have a
    /// zero-retention endpoint (#524).
    pub zero_retention: ZeroRetentionSource,
    /// How long a fetched list of zero-retention endpoints is used before
    /// it is fetched again (a failed fetch is not kept). Zero fetches it
    /// for every check.
    pub zero_retention_ttl: Duration,
    /// How long a friends' route is kept while OpenRouter's lists can't be
    /// read: [`friends::ROUTE_MAX_AGE`] (a test shortens it). Past it no
    /// friend's card starts until a check succeeds.
    pub friends_route_max_age: Duration,
    /// Refuse every request with the legacy profile token that offers the
    /// model tools or anything acting like one (a non-empty `tools`, `functions`
    /// or `plugins` array, `web_search_options`, or an `:online` model): 403
    /// `shared_agent_tools`. For a shared agent whose lockdown allows no
    /// tool at all (Hermes), so a gateway that offers one anyway never gets
    /// a model call with it (#438).
    pub refuse_profile_tools: bool,
    /// With [`Self::refuse_profile_tools`], the function tools the legacy
    /// profile may still offer, by exact name: the lookup tool, when the
    /// shared agent's lookups are on (C62). Empty: none.
    pub profile_tools_allowed: Vec<String>,
    /// Mode 1 (#438, #284): the profile token's requests go to
    /// [`Self::upstream_base_url`] with this key (B's own) as the bearer,
    /// or none. [`Passthrough::metered`] (the connector's setting) runs them
    /// in Mode 1 sessions ([`Payer::Provider`]), counted against each
    /// task's caps; otherwise they go as they are, with no session, cap,
    /// price or meter. With [`Self::refuse_profile_tools`] a request that
    /// offers tools is refused either way. The shared agent's home then
    /// holds only the profile token.
    pub passthrough: Option<Passthrough>,
    /// B's starter key (12q, starter-tasks.md § 4.1): an OpenRouter key the
    /// proxy holds in memory only, used by starter sessions
    /// ([`SessionParams::starter`]) of a Mode 2 proxy and by nothing else:
    /// outside such a session the proxy sends nothing upstream with it.
    /// `None`: no starter session can start. Not for a pass-through proxy.
    pub starter_key: Option<Secret>,
}

/// [`ProxyConfig::passthrough`].
#[derive(Debug, Clone)]
pub struct Passthrough {
    /// The upstream key, if the endpoint takes one.
    pub key: Option<Secret>,
    /// Mode 1 with caps (#284): a profile-token request is served only in
    /// the task session running then ([`Proxy::start_session`] with
    /// [`Payer::Provider`]), which counts and caps it as a Mode 2 session
    /// does; with none it is refused like Mode 2's idle profile token (403
    /// `task_ended`, or the reason the last session ended with). The
    /// readiness probe ([`ProxyConfig::probe_secret`]) is the exception:
    /// it goes to the model at a bounded rate ([`Self::probe`]). Off, every
    /// profile-token request is forwarded unmetered, as #438 shipped (kept
    /// for the runtime contract test, which drives the adapter without the
    /// connector's tasks).
    pub metered: bool,
    /// How often the readiness probe may reach B's model (metered only).
    pub probe: ProbeLimits,
    /// Where the probe budget is kept across connector starts (the
    /// connector's data directory); `None` keeps it in memory only.
    pub probe_store: Option<Arc<dyn ProbeStore>>,
    /// B's configured Mode 1 model (metered only): a readiness probe sent
    /// to B's endpoint asks for this model whatever model the request
    /// named, so a probe can't spend B's key on, or vouch for, a model
    /// the caller chose. `None` sends the request's model (a proxy that
    /// doesn't know B's model).
    pub probe_model: Option<String>,
    /// The calls serve friends' cards on the owner's key (C16, metered
    /// only): each session needs a spend cap and the route the start check
    /// set ([`Proxy::plan_friends`]), and its calls (and the readiness
    /// probe) are sent with that route ([`friends`]): zero retention, the
    /// named endpoints, Batonly's models; a call on the owner's own
    /// provider key (BYOK) ends the session. Until a route is set, no
    /// session starts ([`ProxyError::FriendsRouteUnset`]) and the probe is
    /// answered as refused.
    pub friends: bool,
}

impl Default for Passthrough {
    fn default() -> Self {
        Self {
            key: None,
            metered: true,
            probe: ProbeLimits::default(),
            probe_store: None,
            probe_model: None,
            friends: false,
        }
    }
}

/// What [`Proxy::plan_friends`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriendsPlan {
    /// The route set.
    pub route: friends::FriendsRoute,
    /// The models OpenRouter refused at the test call, dropped.
    pub refused: Vec<String>,
    /// The test call failed for the owner's key: why. The model tried was
    /// kept, and the models after it were not tried.
    pub key_failed: Option<Reason>,
    /// The route's model answered its test call. When none did (no answer
    /// after [`friends::START_CALL_TRIES`] tries, or the key's own failure),
    /// the route is on the first model that was not refused, unconfirmed,
    /// and the hourly refresh runs the whole start check again.
    pub confirmed: bool,
}

/// How often a metered Mode 1 proxy lets the connector's readiness probe
/// reach B's model (#284): a gateway that keeps restarting probes once per
/// process, and each probe that reaches the model spends B's key.
///
/// - After a probe the model answered (HTTP 2xx), probes are answered by
///   the proxy itself ([`PROBE_REPLY`], no cost) for [`Self::proven_for`].
/// - After one it did not answer (an error status, or no answer), the next
///   may reach the model only after a backoff that doubles from
///   [`Self::retry_min`] to [`Self::retry_max`]; probes before then are
///   refused at no cost (403 `probe_deferred`), and the gateway stays not
///   ready.
/// - One probe at a time reaches the model.
///
/// With profiles (per-requester copies, instances.md § 5.3), a proven
/// model vouches for every profile, a failure backs off only its own
/// profile, and an upstream probe from any profile waits the shared
/// interval, which doubles from `retry_min` to
/// 5 minutes with failures in a row from any
/// profile and resets on a success.
///
/// So B's key pays for at most one probe per `proven_for` while the model
/// answers, and about 12 an hour in all while it does not (the legacy
/// profile alone: one per `retry_max`), however often the gateway
/// restarts; with [`Passthrough::probe_store`] also however often the
/// connector restarts. A probe in flight counts as failed until it is
/// answered, so a connector that dies mid-probe backs off too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeLimits {
    /// How long a probe the model answered vouches for it.
    pub proven_for: Duration,
    /// The first backoff after a failed probe.
    pub retry_min: Duration,
    /// The longest backoff.
    pub retry_max: Duration,
    /// The most a probe sent to B's model may take, answer read included;
    /// past it the probe fails (504 `upstream_timeout`). It also bounds
    /// how long [`Proxy::remove_profile`] waits for a probe in flight.
    pub upstream_timeout: Duration,
}

impl Default for ProbeLimits {
    fn default() -> Self {
        Self {
            proven_for: Duration::from_hours(1),
            retry_min: Duration::from_secs(30),
            retry_max: Duration::from_mins(15),
            upstream_timeout: Duration::from_mins(1),
        }
    }
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            port: 0,
            upstream_base_url: OPENROUTER_BASE_URL.to_owned(),
            prices: PriceSource::OpenRouter,
            interim_interval: Duration::from_secs(60),
            connect_timeout: Duration::from_secs(30),
            price_fetch_timeout: Duration::from_secs(10),
            reconcile_delays: vec![
                Duration::from_secs(15),
                Duration::from_secs(15),
                Duration::from_secs(30),
            ],
            // 60 s of delays + 3 lookups of up to 10 s, plus a margin.
            reconcile_wait: Duration::from_secs(100),
            completion_grace: Duration::from_secs(15),
            profile_token: None,
            probe_secret: None,
            cancel_routing: CancelRouting::default(),
            zero_retention: ZeroRetentionSource::default(),
            zero_retention_ttl: Duration::from_secs(600),
            friends_route_max_age: friends::ROUTE_MAX_AGE,
            refuse_profile_tools: false,
            profile_tools_allowed: Vec::new(),
            passthrough: None,
            starter_key: None,
        }
    }
}

/// Why the proxy or a session could not start.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProxyError {
    /// Binding the loopback listener failed.
    #[error("could not listen on 127.0.0.1: {0}")]
    Bind(#[source] std::io::Error),
    /// The TLS client could not be set up (no root certificates).
    #[error("TLS setup failed: {0}")]
    Tls(String),
    /// The upstream URL is not `https` (or `http` to loopback).
    #[error("upstream base URL {0:?} must be https, or http to a loopback host")]
    BadUpstreamUrl(String),
    /// The model key cannot be sent as an HTTP header.
    #[error("the model key is not a valid header value")]
    BadKey,
    /// Another task's session is still running on this proxy (O22).
    #[error("another Mode 2 task is running on this proxy")]
    Busy,
    /// Mode 2 needs a spend cap (`caps_missing`).
    #[error("Mode 2 needs a spend_usd cap")]
    CapsMissing,
    /// The interim interval must be at least 1 ms.
    #[error("interim_interval must be positive")]
    BadInterval,
    /// [`ProbeLimits::upstream_timeout`] must be positive.
    #[error("the probe's upstream_timeout must be positive")]
    BadProbeTimeout,
    /// A profile's drain ([`Proxy::remove_profile`]) ended without
    /// finishing: its task panicked, or the runtime the proxy was bound on
    /// shut down. The profile is gone. Its session's final record, if the
    /// session's end got that far, was only sent as
    /// [`SessionEvent::Usage`]; [`Session::stop`] returns it (or ends the
    /// session itself).
    #[error("the drain of profile {0} ended without finishing")]
    DrainFailed(ProfileId),
    /// A Mode 1 pass-through proxy ([`ProxyConfig::passthrough`]) runs no
    /// Mode 2 sessions (A's key), and an unmetered one runs no sessions at
    /// all: its profile-token requests skip a session's cap, meter and
    /// forced routing.
    #[error("a Mode 1 pass-through proxy runs no Mode 2 sessions, and an unmetered one none")]
    Passthrough,
    /// A Mode 1 session ([`Payer::Provider`]) runs only on a metered Mode 1
    /// proxy, which holds B's key.
    #[error("a Mode 1 session needs a metered Mode 1 proxy")]
    NotMode1,
    /// A proxy serving friends' cards ([`Passthrough::friends`]) has no
    /// route yet: the start check has not run, or kept no model.
    #[error(
        "friends' cards are not served: no model passed the start check ({})",
        friends::FRIENDS_ROUTE_UNSET
    )]
    FriendsRouteUnset,
    /// A starter session ([`SessionParams::starter`]) needs a Mode 2 proxy
    /// with a starter key ([`ProxyConfig::starter_key`]), B's payer, and no
    /// upstream of its own.
    #[error("a starter session needs a Mode 2 proxy with a starter key")]
    StarterUnavailable,
    /// No profile has this ID ([`Proxy::add_profile`]).
    #[error("no profile {0} on this proxy")]
    UnknownProfile(ProfileId),
    /// A profile with this ID is already registered.
    #[error("profile {0} is already registered")]
    DuplicateProfile(ProfileId),
    /// Another profile, a running or recently ended session, or a probe
    /// secret already uses this token; or another profile already has
    /// this probe secret ([`ProfileSpec::probe_secret`]).
    #[error("this token or probe secret is already in use on this proxy")]
    DuplicateToken,
    /// A profile's probe secret ([`ProfileSpec::probe_secret`]) must start
    /// with the probe prefix ([`secret::PROBE_PREFIX`]).
    #[error("the probe secret does not start with the probe prefix")]
    BadProbeSecret,
    /// A profile token must be at least
    /// [`profile::MIN_PROFILE_TOKEN_LEN`] characters, with no whitespace or
    /// control character, not start with the probe prefix
    /// ([`secret::PROBE_PREFIX`]), and be a valid header value.
    #[error("the profile token is too short, has whitespace, or is not a valid header value")]
    BadProfileToken,
    /// The legacy profile ([`ProfileId::DEFAULT`]) is configured by
    /// [`ProxyConfig::profile_token`]; it can't be added or removed.
    #[error("the legacy profile can't be added or removed")]
    DefaultProfile,
}

type PriceTable = HashMap<String, ModelPrice>;

/// A cap or key reason a session ended with, and the refusal text for it.
#[derive(Debug, Clone)]
pub(crate) struct EndedWith {
    pub(crate) reason: Reason,
    pub(crate) message: String,
}

pub(crate) struct ProxyInner {
    addr: SocketAddr,
    pub(crate) upstream_base_url: String,
    pub(crate) chat_url: String,
    pub(crate) client: upstream::HttpClient,
    prices: PriceSource,
    price_cache: tokio::sync::Mutex<Option<(Instant, Arc<PriceTable>)>>,
    /// The profiles, each with its token and session slot (instances.md
    /// § 5.3). Never keyed by token: a bearer is compared with every
    /// profile's token in constant time ([`Self::resolve`]).
    profiles: Mutex<HashMap<ProfileId, ProfileState>>,
    /// Profiles being removed, until no call with their token is left
    /// ([`Proxy::remove_profile`]). Locked after `profiles`, never before.
    draining: Mutex<HashMap<ProfileId, Draining>>,
    /// Ended sessions' secrets, oldest first, each with its profile and
    /// the cap or key reason it ended with ([`Self::tombstone`]).
    ended_secrets: Mutex<std::collections::VecDeque<Tombstone>>,
    interim_interval: Duration,
    price_fetch_timeout: Duration,
    pub(crate) reconcile_delays: Vec<Duration>,
    reconcile_wait: Duration,
    completion_grace: Duration,
    pub(crate) cancel_routing: CancelRouting,
    zero_retention: ZeroRetentionSource,
    zero_retention_ttl: Duration,
    /// [`ProxyConfig::friends_route_max_age`].
    friends_route_max_age: Duration,
    /// The last list of zero-retention endpoints fetched, and when.
    zero_retention_cache: tokio::sync::Mutex<Option<(Instant, Arc<ZeroRetentionList>)>>,
    /// [`ProxyConfig::passthrough`].
    pub(crate) passthrough: Option<Passthrough>,
    /// [`Passthrough::friends`]: the route the start check set
    /// ([`Proxy::plan_friends`]), if any.
    /// Kept with when it was last confirmed against OpenRouter's lists.
    pub(crate) friends_route: Mutex<Option<(Instant, Arc<friends::FriendsRoute>)>>,
    /// Whether the route's model answered the start's test call. A route
    /// on a model that never did (no answer, or the key's own failure) is
    /// unconfirmed, and the hourly refresh runs the whole start check again
    /// ([`Proxy::refresh_friends`]), so no model is kept that was never
    /// served.
    pub(crate) friends_route_confirmed: std::sync::atomic::AtomicBool,
    /// What OpenRouter last said of the owner's key on any friend's card
    /// (C16 part 4): the cause and status of its last refusal, or `None`
    /// once a call on it was answered after that (or none was refused yet).
    /// Set at the response itself, so no event order across cards can
    /// leave it wrong ([`Proxy::friends_key_failed`]).
    pub(crate) friends_key: Mutex<Option<(friends_key::FriendsKeyCause, u16)>>,
    /// The owner's Mode 1 key is an OpenRouter key ([`Proxy::set_owner_key_openrouter`]):
    /// its refusals on friends' cards are read as the key's (C16 part 4)
    /// on a proxy without the friends' route too.
    pub(crate) owner_key_openrouter: std::sync::atomic::AtomicBool,
    /// [`ProxyConfig::starter_key`].
    starter_key: Option<Secret>,
    /// Metered Mode 1: the readiness probe's budget on B's key
    /// ([`ProbeLimits`]).
    pub(crate) probe_budget: Mutex<probe::Budget>,
    /// Probes answered (connector overhead; zero spend).
    probes_answered: std::sync::atomic::AtomicU64,
    /// The runtime the proxy was bound on, where profile drains run.
    runtime: tokio::runtime::Handle,
}

/// What a request's bearer token is ([`ProxyInner::resolve`]).
pub(crate) enum Bearer {
    /// A running session's own per-task secret.
    Secret(Arc<SessionInner>),
    /// A registered profile's token.
    Profile(ProfileHit),
}

/// A registered profile a bearer token named.
pub(crate) struct ProfileHit {
    pub(crate) id: ProfileId,
    /// [`ProfileSpec::refuse_tools`] and [`ProfileSpec::allowed_tools`].
    pub(crate) tools: server::ToolRule,
    /// The profile's own probe secret ([`ProfileSpec::probe_secret`]).
    pub(crate) probe_secret: Option<Secret>,
    /// [`ProfileSpec::idle_refusal`].
    pub(crate) idle_refusal: IdleRefusal,
    /// Whether the token is served now ([`Proxy::set_profile_enabled`]).
    pub(crate) enabled: bool,
    /// The profile's running session, if it runs one and is enabled: the
    /// only session its token may spend on.
    pub(crate) session: Option<Arc<SessionInner>>,
    /// Counts this request as one of the profile's calls until it is
    /// dropped ([`Proxy::remove_profile`] waits for it).
    pub(crate) _call: CallGuard,
}

impl ProfileHit {
    /// Whether `req` is this profile's readiness probe: it carries this
    /// profile's own probe secret, never another profile's.
    pub(crate) fn is_probe(&self, req: &serde_json::Map<String, serde_json::Value>) -> bool {
        self.probe_secret
            .as_ref()
            .is_some_and(|s| probe::carries(req, s))
    }
}

/// Make room for one more ended secret under `cap`: removed profiles'
/// secrets (`live` false) go first, oldest first, so a live profile's late
/// requests keep their 403 (not 401) while any removed profile's secret is
/// left to drop; only then the oldest of all.
fn make_room(
    dead: &mut std::collections::VecDeque<Tombstone>,
    cap: usize,
    live: impl Fn(&ProfileId) -> bool,
) {
    while dead.len() >= cap.max(1) {
        match dead.iter().position(|t| !live(&t.profile)) {
            Some(i) => {
                dead.remove(i);
            }
            None => {
                dead.pop_front();
            }
        }
    }
}

/// An ended session's secret ([`ProxyInner::tombstone`]).
struct Tombstone {
    profile: ProfileId,
    secret: Secret,
    ended: Option<EndedWith>,
    /// The ended session's [`SessionInner::refusal_status`].
    status: http::StatusCode,
}

/// One request with a profile's token, from the moment its token was
/// found until its handler is done.
pub(crate) struct CallGuard {
    _read: tokio::sync::OwnedRwLockReadGuard<()>,
    count: Arc<std::sync::atomic::AtomicUsize>,
}

impl Drop for CallGuard {
    fn drop(&mut self) {
        self.count.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The outcome of a profile's drain: `None` while it runs, then the
/// removed session's final record, if it had a session.
type DrainDone = tokio::sync::watch::Receiver<Option<Drained>>;

/// A finished drain's outcome: the removed session's final record, if the
/// profile had a session.
#[derive(Clone)]
struct Drained(Option<UsageRecord>);

/// A profile [`Proxy::remove_profile`] took out of the map, while its
/// drain (a task of its own) runs: its ID and token stay taken
/// ([`Proxy::add_profile`]) until the drain ends, which removes the entry,
/// and a retried removal waits for the same drain.
struct Draining {
    token: Option<Secret>,
    done: DrainDone,
}

/// Held by a drain task: when the task ends, however it ends, the drain's
/// entry leaves the draining map, and in the same lock the outcome is sent
/// if the drain finished ([`Self::record`] set). Dropped unsent, the
/// sender tells waiters the drain failed.
struct DrainEnd {
    inner: Arc<ProxyInner>,
    id: ProfileId,
    mine: DrainDone,
    tx: Option<tokio::sync::watch::Sender<Option<Drained>>>,
    /// The session's final record (if any), once the drain has finished.
    record: Option<Drained>,
}

impl DrainEnd {
    /// The drain finished: its outcome is sent when this is dropped.
    fn finished(&mut self, record: Option<UsageRecord>) {
        self.record = Some(Drained(record));
    }
}

impl Drop for DrainEnd {
    fn drop(&mut self) {
        // A removed profile's probe failures are kept (one removed and
        // added again, at a create re-run, an adopt or a payer switch,
        // probes no sooner); the budget prunes them once their backoff has
        // run out.
        let mut draining = lock(&self.inner.draining);
        if draining
            .get(&self.id)
            .is_some_and(|d| d.done.same_channel(&self.mine))
        {
            draining.remove(&self.id);
        }
        drop(draining);
        if let (Some(tx), Some(record)) = (self.tx.take(), self.record.take()) {
            let _ = tx.send(Some(record));
        }
    }
}

impl ProxyInner {
    /// Whether refusals of the owner's Mode 1 key are read as the key's on
    /// friends' cards (C16 part 4): on a friends' proxy, or when the key is
    /// an OpenRouter key ([`Proxy::set_owner_key_openrouter`]), so a key
    /// set up without the friends' route still gets the owner's notice and
    /// the friend's slip.
    pub(crate) fn owner_key_watched(&self) -> bool {
        self.passthrough.as_ref().is_some_and(|p| p.friends)
            || self
                .owner_key_openrouter
                .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// What `token` is: a profile's token, a running session's per-task
    /// secret, or neither. Every profile's token and every running
    /// session's secret is compared ([`Secret::matches`], constant time
    /// for equal lengths), with no early exit.
    pub(crate) fn resolve(&self, token: &str) -> Option<Bearer> {
        let profiles = lock(&self.profiles);
        let mut profile = None;
        let mut secret = None;
        for (id, p) in profiles.iter() {
            if p.has_token(token) {
                profile = Some((id, p));
            }
            if let Some(s) = &p.slot
                && s.secret.matches(token)
            {
                secret = Some(s.clone());
            }
        }
        if let Some((id, p)) = profile {
            // Only `remove_profile` writes, after taking the profile out of
            // the map under this lock: a profile found here is never held.
            let read = p.calls.clone().try_read_owned().ok()?;
            p.calls_now
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            return Some(Bearer::Profile(ProfileHit {
                id: id.clone(),
                tools: p.tools.clone(),
                probe_secret: p.probe_secret.clone(),
                idle_refusal: p.idle_refusal,
                enabled: p.enabled,
                session: p.slot.clone().filter(|_| p.enabled),
                _call: CallGuard {
                    _read: read,
                    count: p.calls_now.clone(),
                },
            }));
        }
        secret.map(Bearer::Secret)
    }

    /// Whether `id`'s token may still spend on `session`: the profile is
    /// there, enabled, and `session` holds its slot. Checked again once a
    /// profile-token request holds the session's in-flight lock, so a
    /// request that queued before [`Proxy::set_profile_enabled`] (false)
    /// or [`Proxy::remove_profile`] sends nothing upstream.
    pub(crate) fn profile_serves(&self, id: &ProfileId, session: &Arc<SessionInner>) -> bool {
        lock(&self.profiles)
            .get(id)
            .is_some_and(|p| p.enabled && p.slot.as_ref().is_some_and(|s| Arc::ptr_eq(s, session)))
    }

    /// Whether `id`'s token is served now: the profile is there and
    /// enabled. Read under the profiles lock right before anything with
    /// the token goes upstream outside a session (a readiness probe, an
    /// unmetered forward), since a disable may have come while the
    /// request's body was still arriving.
    pub(crate) fn profile_enabled(&self, id: &ProfileId) -> bool {
        lock(&self.profiles).get(id).is_some_and(|p| p.enabled)
    }

    /// A request with `id`'s token that no session of it can serve (none
    /// runs, or the profile is disabled): the cap or key reason the
    /// profile's last session ended with, if any. Marks the profile as
    /// recently used without a session (see [`Proxy::idle_for`]).
    pub(crate) fn idle_profile_request(&self, id: &ProfileId) -> Option<EndedWith> {
        let mut profiles = lock(&self.profiles);
        let p = profiles.get_mut(id)?;
        p.last_idle_activity = Instant::now();
        p.last_ended.clone()
    }

    /// Count a readiness probe answered here, at no cost.
    pub(crate) fn count_probe_answered(&self) {
        self.probes_answered
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        tracing::debug!("answered the connector's readiness probe locally");
    }

    /// If `token` is the secret of a recently ended session: the cap or
    /// key reason it ended with, if any, and its refusal status.
    pub(crate) fn ended_secret(
        &self,
        token: &str,
    ) -> Option<(Option<EndedWith>, http::StatusCode)> {
        lock(&self.ended_secrets)
            .iter()
            .find(|t| t.secret.matches(token))
            .map(|t| (t.ended.clone(), t.status))
    }

    /// The upstream base URL a session's requests go to.
    pub(crate) fn base_for<'a>(&'a self, s: &'a SessionInner) -> &'a str {
        s.base_url.as_deref().unwrap_or(&self.upstream_base_url)
    }

    pub(crate) async fn price(&self, model: &str) -> Option<ModelPrice> {
        match self.lookup_price(model).await {
            PriceLookup::Listed(p) => Some(p),
            PriceLookup::NotListed | PriceLookup::Unavailable => None,
        }
    }

    /// [`Self::price`], telling a model the table does not list from a
    /// table that could not be had.
    async fn lookup_price(&self, model: &str) -> PriceLookup {
        let listed = |p: Option<&ModelPrice>| {
            p.copied()
                .map_or(PriceLookup::NotListed, PriceLookup::Listed)
        };
        match &self.prices {
            PriceSource::Fixed(t) => listed(t.get(model)),
            PriceSource::OpenRouter => {
                let mut cache = self.price_cache.lock().await;
                let age = cache.as_ref().map(|(at, _)| at.elapsed());
                let table = match (age, cache.as_ref()) {
                    (Some(a), Some((_, t))) if a < PRICE_TTL => t.clone(),
                    _ => {
                        let fetched =
                            tokio::time::timeout(self.price_fetch_timeout, self.fetch_prices())
                                .await
                                .ok()
                                .flatten();
                        match (fetched, cache.as_ref()) {
                            (Some(t), _) => {
                                let t = Arc::new(t);
                                *cache = Some((Instant::now(), t.clone()));
                                t
                            }
                            (None, Some((_, t)))
                                if age.is_some_and(|a| a < PRICE_TTL + PRICE_STALE_GRACE) =>
                            {
                                tracing::warn!("price refresh failed; using the stale table");
                                t.clone()
                            }
                            (None, _) => {
                                tracing::warn!("could not fetch model prices; refusing");
                                return PriceLookup::Unavailable;
                            }
                        }
                    }
                };
                listed(table.get(model))
            }
        }
    }

    /// The route a session of `params` keeps (C16): `None` off a friends'
    /// proxy and for a starter session.
    ///
    /// # Errors
    ///
    /// On a friends' proxy: [`ProxyError::CapsMissing`] for a card with no
    /// spend cap ("each with a limit on what it can cost you"), and
    /// [`ProxyError::FriendsRouteUnset`] with no route.
    fn friends_for(
        &self,
        params: &SessionParams,
    ) -> Result<Option<Arc<friends::FriendsRoute>>, ProxyError> {
        match &self.passthrough {
            Some(pass) if pass.friends && !params.starter => {
                if params.caps.spend_usd.is_none() {
                    return Err(ProxyError::CapsMissing);
                }
                self.friends_route()
                    .map(Some)
                    .ok_or(ProxyError::FriendsRouteUnset)
            }
            _ => Ok(None),
        }
    }

    /// The friends' route the start check set, if any.
    /// None once it is older than [`friends::ROUTE_MAX_AGE`] (the lists
    /// could not be read again meanwhile).
    pub(crate) fn friends_route(&self) -> Option<Arc<friends::FriendsRoute>> {
        lock(&self.friends_route)
            .as_ref()
            .filter(|(at, _)| friends::route_fresh(*at, Instant::now(), self.friends_route_max_age))
            .map(|(_, r)| r.clone())
    }

    /// OpenRouter's list of zero-retention endpoints: the one fetched
    /// within [`ProxyConfig::zero_retention_ttl`], else a fresh one (kept
    /// only if it could be read).
    async fn zero_retention_list(&self) -> Result<Arc<ZeroRetentionList>, String> {
        let mut cache = self.zero_retention_cache.lock().await;
        if let Some((at, list)) = cache.as_ref()
            && at.elapsed() < self.zero_retention_ttl
        {
            return Ok(list.clone());
        }
        let list = Arc::new(self.fetch_zero_retention().await?);
        *cache = Some((Instant::now(), list.clone()));
        Ok(list)
    }

    /// `GET <base>/endpoints/zdr` (public; no key is sent), at most
    /// [`privacy::ZERO_RETENTION_LIST_MAX_BYTES`], within
    /// [`ProxyConfig::price_fetch_timeout`].
    async fn fetch_zero_retention(&self) -> Result<ZeroRetentionList, String> {
        let url = format!("{}/endpoints/zdr", self.upstream_base_url);
        let req = Request::get(&url)
            .header(header::ACCEPT, "application/json")
            .body(Full::new(Bytes::new()))
            .map_err(|e| e.to_string())?;
        let fetch = async {
            let resp = self
                .client
                .request(req)
                .await
                .map_err(|_| "OpenRouter could not be reached".to_owned())?;
            if !resp.status().is_success() {
                return Err(format!(
                    "OpenRouter answered HTTP {}",
                    resp.status().as_u16()
                ));
            }
            let body = match Limited::new(resp.into_body(), privacy::ZERO_RETENTION_LIST_MAX_BYTES)
                .collect()
                .await
            {
                Ok(b) => b.to_bytes(),
                Err(e) if e.is::<http_body_util::LengthLimitError>() => {
                    return Err("the list is larger than 8 MiB".to_owned());
                }
                Err(_) => return Err("the answer was cut off".to_owned()),
            };
            ZeroRetentionList::parse(&body).map_err(str::to_owned)
        };
        tokio::time::timeout(self.price_fetch_timeout, fetch)
            .await
            .map_err(|_| "OpenRouter did not answer in time".to_owned())?
    }

    /// `GET <base>/models` (public; no key is sent). A table with no
    /// priced model (`{}`, an empty `data`, entries that can't be read) is
    /// no table: it would read every model as not listed, so it counts as
    /// unavailable and is not cached.
    async fn fetch_prices(&self) -> Option<PriceTable> {
        let url = format!("{}/models", self.upstream_base_url);
        let req = Request::get(&url)
            .header(header::ACCEPT, "application/json")
            .body(Full::new(Bytes::new()))
            .ok()?;
        let resp = match self.client.request(req).await {
            Ok(r) if r.status().is_success() => r,
            _ => return None,
        };
        let body = Limited::new(resp.into_body(), 32 * 1024 * 1024)
            .collect()
            .await
            .ok()?
            .to_bytes();
        let json = serde_json::from_slice(&body).ok()?;
        // A proxy that serves friends' cards prices every model at its
        // worst case (C16), so a card's spend limit holds whatever the call.
        let table = if self.passthrough.as_ref().is_some_and(|p| p.friends) {
            price::parse_openrouter_models_worst(&json)
        } else {
            price::parse_openrouter_models(&json)
        };
        if table.is_empty() {
            tracing::warn!(
                "OpenRouter's model list has no priced model; treating it as unavailable"
            );
            return None;
        }
        Some(table)
    }

    /// Free `profile`'s slot if `session` still holds it. A profile removed
    /// meanwhile ([`Proxy::remove_profile`]) already did.
    fn release(&self, profile: &ProfileId, session: &Arc<SessionInner>) {
        let mut profiles = lock(&self.profiles);
        let Some(p) = profiles.get_mut(profile) else {
            return;
        };
        if p.slot.as_ref().is_some_and(|s| Arc::ptr_eq(s, session)) {
            p.slot = None;
            let now = Instant::now();
            p.last_idle_activity = now;
            p.freed_at = now;
            let ended = self.tombstone(&profiles, profile, session);
            if let Some(p) = profiles.get_mut(profile) {
                p.last_ended = ended;
            }
        }
    }

    /// Keep an ended session's secret, so its late requests get 403 with
    /// the reason it ended with (returned), not 401. Up to
    /// [`TOMBSTONES_PER_PROFILE`] per profile: a profile's new tombstone
    /// pushes out only that profile's oldest, so a busy copy can't push
    /// out another copy's. At most [`MAX_TOMBSTONES`] in all (removed
    /// profiles' last ones, oldest first, go when that is reached).
    /// Called with the profiles lock held, so no request finds the secret
    /// in neither place.
    fn tombstone(
        &self,
        profiles: &HashMap<ProfileId, ProfileState>,
        profile: &ProfileId,
        session: &SessionInner,
    ) -> Option<EndedWith> {
        let ended = session.end_reason().map(|reason| EndedWith {
            reason,
            message: session.message(reason),
        });
        let mut dead = lock(&self.ended_secrets);
        let mine = dead.iter().filter(|t| t.profile == *profile).count();
        if mine >= TOMBSTONES_PER_PROFILE
            && let Some(oldest) = dead.iter().position(|t| t.profile == *profile)
        {
            dead.remove(oldest);
        }
        make_room(&mut dead, MAX_TOMBSTONES, |p| {
            p == profile || profiles.contains_key(p)
        });
        dead.push_back(Tombstone {
            profile: profile.clone(),
            secret: session.secret.clone(),
            ended: ended.clone(),
            status: session.refusal_status,
        });
        ended
    }

    /// The payer every profile on this proxy has: [`Payer::Provider`] on a
    /// Mode 1 proxy, else [`Payer::Requester`].
    fn payer(&self) -> Payer {
        if self.passthrough.is_some() {
            Payer::Provider
        } else {
            Payer::Requester
        }
    }
}

/// A model's list price, or why there is none.
enum PriceLookup {
    Listed(ModelPrice),
    /// The model list was had and does not list the model.
    NotListed,
    /// The model list could not be had.
    Unavailable,
}

/// The model proxy for one payer's profiles: Mode 2 (A pays) or, with
/// [`ProxyConfig::passthrough`], Mode 1 (B pays).
pub struct Proxy {
    inner: Arc<ProxyInner>,
    shutdown: CancellationToken,
    server: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Proxy")
            .field("addr", &self.inner.addr)
            .finish_non_exhaustive()
    }
}

impl Proxy {
    /// Listen on 127.0.0.1 and start serving.
    ///
    /// The server and profile drains ([`Self::remove_profile`]) run on the
    /// runtime this is called on. A proxy bound on a current-thread runtime
    /// needs that runtime kept driven (by a `block_on` that outlives the
    /// proxy's use) for requests to be served and a removal to finish.
    ///
    /// # Errors
    ///
    /// [`ProxyError::Bind`], [`ProxyError::Tls`],
    /// [`ProxyError::BadUpstreamUrl`], [`ProxyError::BadInterval`] or
    /// [`ProxyError::BadProbeTimeout`].
    pub async fn bind(config: ProxyConfig) -> Result<Self, ProxyError> {
        if config.interim_interval.is_zero() {
            return Err(ProxyError::BadInterval);
        }
        if config
            .passthrough
            .as_ref()
            .is_some_and(|p| p.probe.upstream_timeout.is_zero())
        {
            return Err(ProxyError::BadProbeTimeout);
        }
        // An empty key would send starter calls with no `Authorization`.
        if let Some(k) = &config.starter_key
            && (config.passthrough.is_some()
                || k.expose().is_empty()
                || http::HeaderValue::try_from(format!("Bearer {}", k.expose())).is_err())
        {
            return Err(ProxyError::BadKey);
        }
        // Mode 1's pass-through forwards to the endpoint B already used for
        // the shared agent (B's key went there before): any http(s) host.
        // Mode 2 keeps the stricter rule (A's key: https, or loopback).
        let base = if config.passthrough.is_some() {
            upstream::check_passthrough_base_url(&config.upstream_base_url)?
        } else {
            upstream::check_base_url(&config.upstream_base_url)?
        };
        let client = upstream::client(config.connect_timeout, base.starts_with("https:"))?;
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, config.port))
            .await
            .map_err(ProxyError::Bind)?;
        let addr = listener.local_addr().map_err(ProxyError::Bind)?;
        let inner = Arc::new(ProxyInner {
            addr,
            chat_url: format!("{base}/chat/completions"),
            upstream_base_url: base,
            client,
            prices: config.prices,
            price_cache: tokio::sync::Mutex::new(None),
            profiles: Mutex::new(HashMap::from([(
                ProfileId::default_profile(),
                ProfileState::new(
                    config.profile_token,
                    if config.passthrough.is_some() {
                        Payer::Provider
                    } else {
                        Payer::Requester
                    },
                    server::ToolRule {
                        refuse: config.refuse_profile_tools,
                        allowed: config.profile_tools_allowed.into(),
                    },
                    config.probe_secret,
                ),
            )])),
            draining: Mutex::new(HashMap::new()),
            ended_secrets: Mutex::new(std::collections::VecDeque::new()),
            interim_interval: config.interim_interval,
            price_fetch_timeout: config.price_fetch_timeout,
            reconcile_delays: config.reconcile_delays,
            reconcile_wait: config.reconcile_wait,
            completion_grace: config.completion_grace,
            cancel_routing: config.cancel_routing,
            zero_retention: config.zero_retention,
            zero_retention_ttl: config.zero_retention_ttl,
            friends_route_max_age: config.friends_route_max_age,
            zero_retention_cache: tokio::sync::Mutex::new(None),
            probe_budget: Mutex::new(probe::Budget::new(
                config
                    .passthrough
                    .as_ref()
                    .map(|p| p.probe)
                    .unwrap_or_default(),
                config
                    .passthrough
                    .as_ref()
                    .filter(|p| p.metered)
                    .and_then(|p| p.probe_store.clone()),
            )),
            passthrough: config.passthrough,
            friends_route: Mutex::new(None),
            friends_route_confirmed: std::sync::atomic::AtomicBool::new(false),
            friends_key: Mutex::new(None),
            owner_key_openrouter: std::sync::atomic::AtomicBool::new(false),
            starter_key: config.starter_key,
            probes_answered: std::sync::atomic::AtomicU64::new(0),
            runtime: tokio::runtime::Handle::current(),
        });
        let shutdown = CancellationToken::new();
        let app = server::router(inner.clone());
        let server = tokio::spawn(serve(listener, app, shutdown.clone()));
        tracing::info!(%addr, "Mode 2 proxy listening");
        Ok(Self {
            inner,
            shutdown,
            server,
        })
    }

    /// The address it listens on.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.addr
    }

    /// The OpenAI base URL to give the agent: `http://127.0.0.1:<port>/v1`.
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://{}/v1", self.inner.addr)
    }

    /// How long the proxy has been free: `None` while a session runs, else
    /// the time since the last session ended or the last request with the
    /// profile token was refused for want of one. A turn that outlives its
    /// task (a runtime that cannot be canceled) keeps calling the model
    /// with the profile token; the connector waits for this to reach a
    /// quiet period before it starts the next task's session, so such
    /// calls are refused, not charged to the next task.
    ///
    /// For the legacy profile ([`ProfileId::DEFAULT`]); see
    /// [`Self::profile_idle_for`].
    #[must_use]
    pub fn idle_for(&self) -> Option<Duration> {
        self.profile_idle_for(&ProfileId::default_profile())
    }

    /// [`Self::idle_for`] for one profile: `None` while it runs a session
    /// (or if there is no such profile), else the time since its last
    /// session ended or its token was last refused for want of one.
    #[must_use]
    pub fn profile_idle_for(&self, id: &ProfileId) -> Option<Duration> {
        let profiles = lock(&self.inner.profiles);
        let p = profiles.get(id)?;
        if p.slot.is_some() {
            return None;
        }
        Some(p.last_idle_activity.elapsed())
    }

    /// How many request handlers with `id`'s token are running now (`None`
    /// for no such profile). It counts handlers, not a streamed answer
    /// still coming from upstream after its handler returned: that one
    /// belongs to the profile's session, and [`Self::remove_profile`]
    /// waits for it through the session's end, which waits for the
    /// session's call in flight.
    #[must_use]
    pub fn profile_calls(&self, id: &ProfileId) -> Option<usize> {
        lock(&self.inner.profiles)
            .get(id)
            .map(|p| p.calls_now.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// Register a profile (instances.md § 5.3): a per-requester copy's
    /// token, or a Mode 3 attempt's (added at assign, removed at
    /// teardown). It starts **disabled**: its token gets what an idle one
    /// gets (the probe answered, else 403 `task_ended`) until
    /// [`Self::set_profile_enabled`] turns it on, which the connector does
    /// before it hands a task's turn to the runtime (§ 5.3: a token is
    /// accepted only while its copy may spend).
    ///
    /// One proxy holds one payer (both payers on one listener would share
    /// one upstream, price table and probe budget, and Mode 2's stricter
    /// upstream rule): the connector runs a Mode 2 proxy for A-paid
    /// profiles and a metered Mode 1 proxy for B-paid ones.
    ///
    /// # Errors
    ///
    /// [`ProxyError::NotMode1`] for a [`Payer::Provider`] profile on a
    /// Mode 2 proxy; [`ProxyError::Passthrough`] for a
    /// [`Payer::Requester`] profile on a Mode 1 proxy, or any profile on
    /// an unmetered one; [`ProxyError::BadProfileToken`] for a token
    /// shorter than [`profile::MIN_PROFILE_TOKEN_LEN`], with whitespace,
    /// starting with the probe prefix, or not a header value;
    /// [`ProxyError::DuplicateProfile`] when another profile has the ID
    /// (or one with it is still being removed);
    /// [`ProxyError::DuplicateToken`] when another profile, a running or
    /// recently ended session, or a probe secret has the token, or another
    /// profile has the probe secret; [`ProxyError::BadProbeSecret`] for a
    /// probe secret without the probe prefix;
    /// [`ProxyError::DefaultProfile`] for [`ProfileId::DEFAULT`].
    pub fn add_profile(&self, id: ProfileId, spec: ProfileSpec) -> Result<(), ProxyError> {
        if id.as_str() == ProfileId::DEFAULT {
            return Err(ProxyError::DefaultProfile);
        }
        match (&self.inner.passthrough, spec.payer) {
            (Some(p), Payer::Provider) if p.metered => {}
            (Some(_), _) => return Err(ProxyError::Passthrough),
            (None, Payer::Provider) => return Err(ProxyError::NotMode1),
            (None, Payer::Requester) => {}
        }
        let token = spec.token.expose();
        // `bearer` trims what it reads, so a token with whitespace at
        // either end could never match; none is allowed anywhere.
        if token.len() < MIN_PROFILE_TOKEN_LEN
            || token
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            || token.starts_with(secret::PROBE_PREFIX)
            || http::HeaderValue::try_from(format!("Bearer {token}")).is_err()
        {
            return Err(ProxyError::BadProfileToken);
        }
        if spec
            .probe_secret
            .as_ref()
            .is_some_and(|p| !secret::is_probe_secret(p.expose()))
        {
            return Err(ProxyError::BadProbeSecret);
        }
        let mut profiles = lock(&self.inner.profiles);
        // A profile still draining keeps its ID and token (its drain task
        // removes the entry when it ends).
        let (draining_id, in_draining) = {
            let draining = lock(&self.inner.draining);
            let in_draining = draining.values().fold(false, |taken, d| {
                d.token.as_ref().is_some_and(|t| t.matches(token)) | taken
            });
            (draining.contains_key(&id), in_draining)
        };
        if profiles.contains_key(&id) || draining_id {
            return Err(ProxyError::DuplicateProfile(id));
        }
        // Every profile, session secret, probe secret and tombstone is
        // compared (no early exit): a token must name one thing only, and a
        // probe secret one profile only.
        let probe = spec.probe_secret.as_ref().map(Secret::expose);
        let in_profiles = profiles.values().fold(false, |taken, p| {
            let secret = p.slot.as_ref().is_some_and(|s| s.secret.matches(token));
            let probe_taken = probe.is_some_and(|q| p.has_probe_secret(q));
            p.has_token(token) | secret | p.has_probe_secret(token) | probe_taken | taken
        });
        let in_tombstones = lock(&self.inner.ended_secrets)
            .iter()
            .fold(false, |taken, t| t.secret.matches(token) | taken);
        if in_profiles | in_tombstones | in_draining {
            return Err(ProxyError::DuplicateToken);
        }
        let mut state = ProfileState::new(
            Some(spec.token),
            spec.payer,
            server::ToolRule {
                refuse: spec.refuse_tools,
                allowed: spec.allowed_tools.into(),
            },
            spec.probe_secret,
        );
        state.enabled = false;
        state.idle_refusal = spec.idle_refusal;
        tracing::info!(profile = %id, payer = ?spec.payer, "proxy profile added");
        profiles.insert(id, state);
        Ok(())
    }

    /// Serve `id`'s token (`true`) or not (`false`). Disabled, the token
    /// gets what an idle one gets and nothing goes upstream, even while
    /// the profile's session runs: a request already queued behind the
    /// session's in-flight call is refused when its turn comes, and a
    /// readiness probe is answered here. That session's own per-task
    /// secret still works (instances.md § 5.3).
    ///
    /// Disabling does not cut off an exchange already sent upstream; it
    /// ends and is charged to the session. At `suspended` (and on any
    /// other stop) the connector pairs this with [`Session::stop`], which
    /// does abort it.
    ///
    /// # Errors
    ///
    /// [`ProxyError::UnknownProfile`].
    pub fn set_profile_enabled(&self, id: &ProfileId, enabled: bool) -> Result<(), ProxyError> {
        let mut profiles = lock(&self.inner.profiles);
        let p = profiles
            .get_mut(id)
            .ok_or_else(|| ProxyError::UnknownProfile(id.clone()))?;
        p.enabled = enabled;
        Ok(())
    }

    /// Drop a profile (an instance purged, a Mode 3 attempt torn down, or
    /// the copy's token moving to the other payer's proxy at a payer
    /// switch): its token gets 401 from now on. A session it runs is ended
    /// first, as [`Session::stop`] with no reason would, and its final
    /// record is returned (also sent as [`SessionEvent::Usage`]); a later
    /// [`Session::stop`] returns the same record.
    ///
    /// **Drained on return.** It returns only once no call made with the
    /// profile's token is in flight here: the session's own exchange is
    /// aborted and charged (the end waits for its in-flight lock), and
    /// every other request with the token (a readiness probe sent to B's
    /// model, an idle request still reading its body) has finished. So
    /// after it returns the token may be added to another proxy and is
    /// live in one proxy at a time (instances.md § 5.3). Calls made with
    /// the session's own per-task secret end with the session. The
    /// proxy cannot see other proxies in the process: the caller adds a
    /// token to a second proxy only after this returns.
    ///
    /// **Bounded.** Every such call ends on its own within a fixed time:
    /// a request body is read within 60 s; a probe sent to B's model is
    /// cut off at [`ProbeLimits::upstream_timeout`]; a price fetch at
    /// [`ProxyConfig::price_fetch_timeout`]; the session's end waits at
    /// most [`ProxyConfig::reconcile_wait`] for cost lookups. So this
    /// returns within about the largest of 60 s plus the probe's
    /// `upstream_timeout`, and `reconcile_wait` (the defaults: 2 minutes).
    /// (The unmetered pass-through, which has no such bound, serves only
    /// the legacy profile, which can't be removed.)
    ///
    /// **Runs to the end on its own.** The drain (aborting and ending the
    /// session, then waiting for the token's calls) is a task of its own,
    /// started before the first wait. The profile's ID and token stay
    /// taken ([`Self::add_profile`] refuses them) until the drain ends,
    /// and are free when it does. If this future is dropped, the drain
    /// still finishes and the session's final record is still sent as
    /// [`SessionEvent::Usage`]; calling this again while it runs waits
    /// for the same drain and returns that record. Once it has ended, the
    /// profile is gone ([`ProxyError::UnknownProfile`]).
    ///
    /// # Errors
    ///
    /// [`ProxyError::UnknownProfile`] when no profile has the ID and none
    /// with it is draining; [`ProxyError::DrainFailed`] when the drain
    /// ended without finishing (its entry is removed all the same);
    /// [`ProxyError::DefaultProfile`] for [`ProfileId::DEFAULT`].
    pub async fn remove_profile(&self, id: &ProfileId) -> Result<Option<UsageRecord>, ProxyError> {
        self.remover().remove(id).await
    }

    /// A handle that removes profiles from this proxy
    /// ([`ProfileRemover`]): it can be kept apart from the proxy, so a
    /// guard dropped without an `await` still ends a profile.
    #[must_use]
    pub fn remover(&self) -> ProfileRemover {
        ProfileRemover {
            inner: Arc::clone(&self.inner),
        }
    }

    /// How long the proxy has been free: `None` while a session runs, else
    /// the time since the last session ended (or the proxy started).
    /// Unlike [`Self::idle_for`], requests with the profile token do not
    /// move it, so a caller can bound how long they postpone the next
    /// session (M2-06).
    ///
    /// For the legacy profile ([`ProfileId::DEFAULT`]); see
    /// [`Self::profile_free_for`].
    #[must_use]
    pub fn free_for(&self) -> Option<Duration> {
        self.profile_free_for(&ProfileId::default_profile())
    }

    /// [`Self::free_for`] for one profile (M2-06 per copy): `None` while it
    /// runs a session (or if there is no such profile), else the time since
    /// its last session ended, or since it was added. Its token's requests
    /// don't move it, and other profiles' sessions don't either.
    #[must_use]
    pub fn profile_free_for(&self, id: &ProfileId) -> Option<Duration> {
        let profiles = lock(&self.inner.profiles);
        let p = profiles.get(id)?;
        if p.slot.is_some() {
            return None;
        }
        Some(p.freed_at.elapsed())
    }

    /// Whether `model` has a usable zero-retention endpoint at or under
    /// its list price (#524): every call the proxy sends asks for zero data
    /// retention, so a model without one is refused on every call. Usable:
    /// up (`status` not below 0), not a Safety Retention endpoint, and,
    /// with [`CancelRouting::Require`], a cancelling provider's
    /// ([`ZeroRetentionList::serves`]). With `tools_needed` (the agent's
    /// calls carry tools: a shared OpenClaw agent, or Mode 3), one of them
    /// must also support tool calling. From [`ProxyConfig::zero_retention`];
    /// OpenRouter's list is kept for [`ProxyConfig::zero_retention_ttl`],
    /// and each fetch (of it or of the model prices) is bounded by
    /// [`ProxyConfig::price_fetch_timeout`].
    ///
    /// # Errors
    ///
    /// [`ZeroRetentionError::NoEndpoint`] when it has none;
    /// [`ZeroRetentionError::NoToolEndpoint`] when it has none that
    /// supports tool calling ([`ZeroRetentionList::serves_tools`]) while
    /// `tools_needed`;
    /// [`ZeroRetentionError::ModelNotListed`] when OpenRouter's model list
    /// does not list it (its calls would be refused for want of a list
    /// price); [`ZeroRetentionError::Unknown`] when the zero-retention list
    /// or the model list could not be fetched or read.
    pub async fn check_zero_retention(
        &self,
        model: &str,
        tools_needed: bool,
    ) -> Result<(), ZeroRetentionError> {
        let routing = self.inner.cancel_routing;
        let found = match &self.inner.zero_retention {
            ZeroRetentionSource::Fixed(models) => Ok((models.contains(model), true)),
            ZeroRetentionSource::OpenRouter => match self.inner.lookup_price(model).await {
                PriceLookup::Unavailable => {
                    Err("OpenRouter's model list could not be fetched".to_owned())
                }
                PriceLookup::NotListed => {
                    return Err(ZeroRetentionError::ModelNotListed {
                        model: model.to_owned(),
                    });
                }
                PriceLookup::Listed(price) => {
                    self.inner.zero_retention_list().await.and_then(|list| {
                        let any = list.verdict(model, price, routing)?;
                        if !any || !tools_needed || list.serves_tools(model, price, routing) {
                            return Ok((any, true));
                        }
                        // An entry for the model that could not be read
                        // might have the tools: not a definitive "no".
                        if list.unreadable_models.contains(model) {
                            return Err("an entry for the model in OpenRouter's zero-retention list could not be read".to_owned());
                        }
                        Ok((true, false))
                    })
                }
            },
        };
        match found {
            Ok((true, true)) => Ok(()),
            Ok((true, false)) => Err(ZeroRetentionError::NoToolEndpoint {
                model: model.to_owned(),
                cancelling_only: routing == CancelRouting::Require,
            }),
            Ok((false, _)) => Err(ZeroRetentionError::NoEndpoint {
                model: model.to_owned(),
                cancelling_only: routing == CancelRouting::Require,
            }),
            Err(why) => Err(ZeroRetentionError::Unknown {
                model: model.to_owned(),
                why,
            }),
        }
    }

    /// The start check of a proxy serving friends' cards (C16,
    /// [`friends`]): reads OpenRouter's price list and zero-retention list,
    /// keeps each of `models` that has a price and a strict endpoint (with
    /// tool calling when `tools`), then sends the first kept model one
    /// small test call on the owner's key ([`friends::start_call_body`]),
    /// and the next only if OpenRouter refuses the one before for itself.
    /// The route of the one model chosen is set for every session started
    /// from now on, and returned with the models refused at the test call.
    /// This and [`Self::refresh_friends`] are the only places the model can
    /// change; a session keeps the route it started with.
    ///
    /// A test call with no answer is tried again
    /// ([`friends::START_CALL_TRIES`]), then the next model is tried. A
    /// model that was never served is kept only when no model was, and
    /// then unconfirmed ([`FriendsPlan::confirmed`]): the hourly refresh
    /// checks again. A failure of the owner's key stops the tries (the
    /// next model would fail the same way).
    ///
    /// # Errors
    ///
    /// [`friends::FriendsRouteError`]: no model kept. The route is then
    /// cleared, so no friend's session starts.
    pub async fn plan_friends(
        &self,
        models: &[&str],
        tools: bool,
    ) -> Result<FriendsPlan, friends::FriendsRouteError> {
        let planned = self.plan_friends_inner(models, tools).await;
        let mut route = lock(&self.inner.friends_route);
        *route = planned
            .as_ref()
            .ok()
            .map(|p| (Instant::now(), Arc::new(p.route.clone())));
        self.inner.friends_route_confirmed.store(
            planned.as_ref().is_ok_and(|p| p.confirmed),
            std::sync::atomic::Ordering::SeqCst,
        );
        drop(route);
        planned
    }

    /// Read OpenRouter's lists again for the route set now
    /// ([`friends::REFRESH_EVERY`]), with no test call: its model is
    /// planned again (the same model), so an endpoint that now keeps text,
    /// or is gone, leaves the route, and a model left with none clears it.
    /// With no route set (none passed, or the lists could not be read), one
    /// whose model never answered the start's test call (unconfirmed), or
    /// one whose model `models` no longer names (the owner's region
    /// changed), the whole start check runs again ([`Self::plan_friends`]).
    /// Sessions running keep the route they started with.
    ///
    /// # Errors
    ///
    /// [`friends::FriendsRouteError::NoModel`]: no model is left; the
    /// route is cleared. [`friends::FriendsRouteError::Unknown`]: the lists
    /// could not be read; the route is kept until
    /// [`friends::ROUTE_MAX_AGE`] after it was last confirmed.
    pub async fn refresh_friends(
        &self,
        models: &[&str],
        tools: bool,
    ) -> Result<friends::FriendsRoute, friends::FriendsRouteError> {
        // No route, one whose model never answered the test call, or one
        // whose model `models` no longer names (the owner's region
        // changed): the whole start check again.
        let confirmed = self
            .inner
            .friends_route_confirmed
            .load(std::sync::atomic::Ordering::SeqCst);
        let Some(current) = self
            .inner
            .friends_route()
            .filter(|r| confirmed && r.models.iter().all(|m| models.contains(&m.as_str())))
        else {
            return self.plan_friends(models, tools).await.map(|p| p.route);
        };
        let names: Vec<&str> = current.models.iter().map(String::as_str).collect();
        let planned = self.plan_lists(&names, tools).await;
        match &planned {
            Ok((_, route)) => {
                *lock(&self.inner.friends_route) = Some((Instant::now(), Arc::new(route.clone())));
            }
            Err(friends::FriendsRouteError::Unknown { .. }) => {}
            Err(_) => *lock(&self.inner.friends_route) = None,
        }
        planned.map(|(_, r)| r)
    }

    /// The prices of `models` and the route [`friends::plan`] makes of
    /// them on OpenRouter's lists now.
    async fn plan_lists(
        &self,
        models: &[&str],
        tools: bool,
    ) -> Result<
        (Vec<(String, Option<ModelPrice>)>, friends::FriendsRoute),
        friends::FriendsRouteError,
    > {
        use friends::FriendsRouteError;
        if !matches!(self.inner.zero_retention, ZeroRetentionSource::OpenRouter) {
            return Err(FriendsRouteError::Unknown {
                why: "a fixed zero-retention source names no endpoints".to_owned(),
            });
        }
        let mut priced = Vec::with_capacity(models.len());
        for m in models {
            let price = match self.inner.lookup_price(m).await {
                PriceLookup::Listed(p) => Some(p),
                PriceLookup::NotListed => None,
                PriceLookup::Unavailable => {
                    return Err(FriendsRouteError::Unknown {
                        why: "OpenRouter's model list could not be fetched".to_owned(),
                    });
                }
            };
            priced.push(((*m).to_owned(), price));
        }
        let list = self
            .inner
            .zero_retention_list()
            .await
            .map_err(|why| FriendsRouteError::Unknown { why })?;
        let route = friends::plan(&list, &priced, tools)?;
        Ok((priced, route))
    }

    async fn plan_friends_inner(
        &self,
        models: &[&str],
        tools: bool,
    ) -> Result<FriendsPlan, friends::FriendsRouteError> {
        use friends::{FriendsRouteError, StartCall};
        let (_, candidates) = self.plan_lists(models, tools).await?;
        let mut refused = Vec::new();
        let mut key_failed = None;
        let mut served = None;
        let mut unconfirmed = None;
        // The first candidate, then the next only if OpenRouter refuses the
        // one before for itself, or never answers for it. A model that
        // never answered is kept only when no later one is served, and then
        // unconfirmed: it is never pinned.
        for m in &candidates.models {
            match self.friends_start_call_tries(m, &candidates).await {
                StartCall::Refused(status) => {
                    tracing::warn!(model = %m, status, "friends' start check: OpenRouter refused the model");
                    refused.push(m.clone());
                }
                StartCall::Served => {
                    served = Some(m.clone());
                    break;
                }
                StartCall::KeyFailed(r) => {
                    // The key's own trouble: the next model would fail the
                    // same way.
                    key_failed = Some(r);
                    unconfirmed.get_or_insert_with(|| m.clone());
                    break;
                }
                StartCall::Unknown => {
                    unconfirmed.get_or_insert_with(|| m.clone());
                }
            }
        }
        let confirmed = served.is_some();
        let Some(chosen) = served.or(unconfirmed) else {
            return Err(FriendsRouteError::AllRefused { models: refused });
        };
        // The route holds the chosen model alone: its own endpoints and
        // prices, and no other model to fall back to.
        Ok(FriendsPlan {
            route: self.plan_lists(&[chosen.as_str()], tools).await?.1,
            refused,
            key_failed,
            confirmed,
        })
    }

    /// [`Self::friends_start_call`], tried again while it gets no answer,
    /// at most [`friends::START_CALL_TRIES`] times.
    async fn friends_start_call_tries(
        &self,
        model: &str,
        route: &friends::FriendsRoute,
    ) -> friends::StartCall {
        let mut answer = friends::StartCall::Unknown;
        for n in 1..=friends::START_CALL_TRIES {
            answer = self.friends_start_call(model, route).await;
            if answer != friends::StartCall::Unknown || n == friends::START_CALL_TRIES {
                break;
            }
            tokio::time::sleep(friends::START_CALL_RETRY_AFTER * n).await;
        }
        answer
    }

    /// One test call of the start check for `model` on `route`, on the
    /// owner's key, within [`ProxyConfig::price_fetch_timeout`]. Its answer
    /// is read for its status and structured fields only, and dropped.
    async fn friends_start_call(
        &self,
        model: &str,
        route: &friends::FriendsRoute,
    ) -> friends::StartCall {
        let key = self.inner.passthrough.as_ref().and_then(|p| p.key.as_ref());
        let body = Bytes::from(
            serde_json::to_vec(&friends::start_call_body(model, route)).expect("JSON serialises"),
        );
        let Ok(req) = upstream::post_passthrough(&self.inner.chat_url, key, body, false) else {
            return friends::StartCall::Unknown;
        };
        let call = async {
            let resp = self.inner.client.request(req).await.ok()?;
            let status = resp.status();
            let body = Limited::new(resp.into_body(), 64 * 1024)
                .collect()
                .await
                .map(http_body_util::Collected::to_bytes)
                .unwrap_or_default();
            let answer = friends::StartCall::of(status, &body);
            // The test call is a call on the owner's key too (C16 part 4):
            // a key already refused at the start or the hourly refresh is
            // the owner's notice now, not only once a card fails; an
            // answered call clears it, as on a card.
            if answer == friends::StartCall::Served {
                *session::lock(&self.inner.friends_key) = None;
            } else if let Some(cause) = friends_key::friends_key_cause(status, &body) {
                *session::lock(&self.inner.friends_key) = Some((cause, status.as_u16()));
            }
            Some(answer)
        };
        tokio::time::timeout(self.inner.price_fetch_timeout, call)
            .await
            .ok()
            .flatten()
            .unwrap_or(friends::StartCall::Unknown)
    }

    /// The owner's key on friends' cards (C16 part 4): the cause and HTTP
    /// status of OpenRouter's last refusal of it, while no call on it was
    /// answered since; `None` otherwise. Every refusal sets it again and
    /// every answered call clears it, whichever card it was on.
    #[must_use]
    pub fn friends_key_failed(&self) -> Option<(friends_key::FriendsKeyCause, u16)> {
        *session::lock(&self.inner.friends_key)
    }

    /// Say whether the owner's Mode 1 key is an OpenRouter key: then every
    /// friend's card on it (a non-starter Mode 1 session) reads its
    /// refusals as the key's, for the owner's notice and the friend's slip
    /// (C16 part 4), with or without the friends' route. A proxy whose
    /// passthrough serves friends' cards always reads them so (its key is
    /// OpenRouter's). Off for any other endpoint: its refusals are its own,
    /// and a failed turn.
    pub fn set_owner_key_openrouter(&self, openrouter: bool) {
        self.inner
            .owner_key_openrouter
            .store(openrouter, std::sync::atomic::Ordering::SeqCst);
    }

    /// The friends' route set now ([`Self::plan_friends`]), if any.
    #[must_use]
    pub fn friends_route(&self) -> Option<friends::FriendsRoute> {
        self.inner.friends_route().map(|r| (*r).clone())
    }

    /// Whether `model` has a list price ([`ProxyConfig::prices`]):
    /// `Some(true)` listed, `Some(false)` not listed (its spend can't be
    /// capped: Mode 2 refuses its calls, Mode 1 serves only tasks without
    /// a spend cap), `None` when the price list can't be had now.
    pub async fn model_priced(&self, model: &str) -> Option<bool> {
        match self.inner.lookup_price(model).await {
            PriceLookup::Listed(_) => Some(true),
            PriceLookup::NotListed => Some(false),
            PriceLookup::Unavailable => None,
        }
    }

    /// How many readiness probes the proxy has answered itself (connector
    /// overhead; each spent nothing).
    #[must_use]
    pub fn probes_answered(&self) -> u64 {
        self.inner
            .probes_answered
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Start a task's session on the legacy profile
    /// ([`ProfileId::DEFAULT`]); see [`Self::start_session_for`]. The agent
    /// must then send `Authorization: Bearer <session.secret()>`, or the
    /// profile token.
    ///
    /// Returns the session and its event stream: [`SessionEvent::CapHit`]
    /// when the proxy ends the task, and every [`UsageRecord`].
    ///
    /// A Mode 1 session ([`Payer::Provider`], #284) runs on a metered Mode
    /// 1 proxy only, with B's key ([`Passthrough::key`]) in place of
    /// `params.credential` and the proxy's own upstream; its spend cap is
    /// optional. One session at a time either way (O22): the agent's calls
    /// carry no task, so they are charged to the session running.
    ///
    /// # Errors
    ///
    /// [`ProxyError::Passthrough`] for a Mode 2 session on a Mode 1 proxy,
    /// or any session on an unmetered one; [`ProxyError::NotMode1`] for a
    /// Mode 1 session on a Mode 2 proxy (or with its own upstream);
    /// [`ProxyError::Busy`] while another session runs;
    /// [`ProxyError::CapsMissing`] for a Mode 2 session without
    /// `caps.spend_usd`; [`ProxyError::BadKey`] if the key cannot be a
    /// header value; [`ProxyError::StarterUnavailable`] for a
    /// [`SessionParams::starter`] session without a starter key, without
    /// B as payer or on a passthrough proxy or with its own upstream (it
    /// also needs `caps.spend_usd`, as above).
    pub fn start_session(
        &self,
        params: SessionParams,
    ) -> Result<(Session, mpsc::UnboundedReceiver<SessionEvent>), ProxyError> {
        self.start_session_for(&ProfileId::default_profile(), params)
    }

    /// Start a task's session on profile `id`: its token's requests are
    /// charged to this session, and no other profile's are (instances.md
    /// § 5.3). One session at a time **per profile** (O22 per instance,
    /// § 4.10): other profiles' sessions don't make it busy. A disabled
    /// profile may start one; its token is served once it is enabled.
    ///
    /// # Errors
    ///
    /// As [`Self::start_session`], with [`ProxyError::Busy`] only while
    /// `id`'s own session runs, and [`ProxyError::UnknownProfile`].
    pub fn start_session_for(
        &self,
        id: &ProfileId,
        mut params: SessionParams,
    ) -> Result<(Session, mpsc::UnboundedReceiver<SessionEvent>), ProxyError> {
        if params.starter {
            // A starter task (starter-tasks.md § 4.4): B's starter key on
            // this Mode 2 proxy, B paying, a spend cap always. The caller's
            // own credential and upstream are never used.
            let Some(key) = &self.inner.starter_key else {
                return Err(ProxyError::StarterUnavailable);
            };
            if self.inner.passthrough.is_some()
                || params.payer != Payer::Provider
                || params.upstream_base_url.is_some()
            {
                return Err(ProxyError::StarterUnavailable);
            }
            if params.caps.spend_usd.is_none() {
                return Err(ProxyError::CapsMissing);
            }
            params.credential = Credential {
                api_key: key.clone(),
                expires_at: None,
            };
            // B's own account: BYOK is not reported or ended on (usage.md
            // § Mode 1 caps item 3).
            params.end_on_byok = false;
        } else {
            match (&self.inner.passthrough, params.payer) {
                (Some(p), Payer::Provider) if p.metered => {
                    if params.upstream_base_url.is_some() {
                        return Err(ProxyError::NotMode1);
                    }
                    // B's key, held by the proxy; an endpoint without one gets
                    // no `Authorization` header (`Exchange::run`).
                    params.credential = Credential {
                        api_key: p.key.clone().unwrap_or_else(|| Secret::new("")),
                        expires_at: None,
                    };
                    // BYOK is A's concern (#524); in Mode 1 it is B's own
                    // account, except for a friend's card (C16), whose text
                    // must stay in OpenRouter's zero-retention routing.
                    params.end_on_byok = p.friends;
                }
                (Some(_), _) => return Err(ProxyError::Passthrough),
                (None, Payer::Provider) => return Err(ProxyError::NotMode1),
                (None, Payer::Requester) => {}
            }
        }
        if let Some(u) = &params.upstream_base_url {
            let base = upstream::check_base_url(u)?;
            // A client built for a loopback upstream has no TLS roots.
            if base.starts_with("https:") && !self.inner.chat_url.starts_with("https:") {
                return Err(ProxyError::BadUpstreamUrl(upstream::shown(u)));
            }
            params.upstream_base_url = Some(base);
        }
        let spend_cap = match (&params.caps.spend_usd, params.payer) {
            (Some(s), _) => s.picodollars(),
            // Mode 1 without a spend cap: turns and the wall clock only.
            (None, Payer::Provider) => u128::MAX,
            (None, Payer::Requester) => return Err(ProxyError::CapsMissing),
        };
        let key = params.credential.api_key.expose();
        let keyless = params.payer == Payer::Provider && key.is_empty();
        if !keyless && http::HeaderValue::try_from(format!("Bearer {key}")).is_err() {
            return Err(ProxyError::BadKey);
        }
        let (tx, rx) = mpsc::unbounded_channel();
        let session = {
            let mut profiles = lock(&self.inner.profiles);
            let p = profiles
                .get_mut(id)
                .ok_or_else(|| ProxyError::UnknownProfile(id.clone()))?;
            // Every profile has the proxy's payer (`add_profile`), so the
            // checks above already matched it; kept as a guard.
            // A starter session is B's on a profile of the Mode 2 proxy.
            let profile_payer = if params.starter {
                Payer::Requester
            } else {
                params.payer
            };
            if p.payer != profile_payer || p.payer != self.inner.payer() {
                return Err(match params.payer {
                    Payer::Provider => ProxyError::NotMode1,
                    Payer::Requester => ProxyError::Passthrough,
                });
            }
            if p.slot.is_some() {
                return Err(ProxyError::Busy);
            }
            let friends = self.inner.friends_for(&params)?;
            let mut inner = SessionInner::new(
                params,
                spend_cap,
                self.inner.reconcile_wait,
                self.inner.cancel_routing,
                tx,
            );
            inner.refusal_status = p.idle_refusal.status();
            inner.friends = friends;
            let s = Arc::new(inner);
            p.slot = Some(s.clone());
            p.last_ended = None;
            s
        };
        tokio::spawn(session_timers(session.clone(), self.inner.interim_interval));
        tracing::info!(task_id = %session.task.task_id, payer = ?session.payer, profile = %id, "proxy session started");
        Ok((
            Session {
                inner: session,
                proxy: self.inner.clone(),
                profile: id.clone(),
                base_url: self.base_url(),
            },
            rx,
        ))
    }

    /// Stop serving. Running sessions should be stopped first.
    pub async fn shutdown(self) {
        for p in lock(&self.inner.profiles).values_mut() {
            if let Some(s) = p.slot.take() {
                s.cancel.cancel();
            }
        }
        self.shutdown.cancel();
        let _ = self.server.await;
    }
}

/// Removes profiles from one [`Proxy`] ([`Proxy::remover`]); cheap to
/// clone. [`Self::remove`] is [`Proxy::remove_profile`];
/// [`Self::remove_detached`] starts the same removal without waiting, for a
/// guard's `Drop` (a Mode 3 attempt's token handle dropped without being
/// ended).
#[derive(Clone)]
pub struct ProfileRemover {
    inner: Arc<ProxyInner>,
}

impl std::fmt::Debug for ProfileRemover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileRemover")
            .field("addr", &self.inner.addr)
            .finish_non_exhaustive()
    }
}

impl ProfileRemover {
    /// [`Proxy::remove_profile`].
    ///
    /// # Errors
    ///
    /// As [`Proxy::remove_profile`].
    pub async fn remove(&self, id: &ProfileId) -> Result<Option<UsageRecord>, ProxyError> {
        let mut done = self.begin(id)?;
        // A drain that finished sent its outcome; one that didn't dropped
        // its sender unsent.
        match done.wait_for(Option::is_some).await {
            Ok(r) => Ok(r.as_ref().and_then(|d| d.0.clone())),
            Err(_) => Err(ProxyError::DrainFailed(id.clone())),
        }
    }

    /// Remove `id` now, without waiting for its drain: its token gets 401
    /// once this returns (a session on it is aborted and tombstoned, so its
    /// secret gets 403), and the drain runs on the proxy's own runtime.
    /// For a guard's `Drop`. A profile that does not exist, or the legacy
    /// one, is left alone.
    pub fn remove_detached(&self, id: &ProfileId) {
        let _ = self.begin(id);
    }

    /// The synchronous part of a removal: the profile leaves the map (or
    /// is found draining already) and its drain is spawned. Returns where
    /// the drain's outcome is sent.
    fn begin(&self, id: &ProfileId) -> Result<DrainDone, ProxyError> {
        if id.as_str() == ProfileId::DEFAULT {
            return Err(ProxyError::DefaultProfile);
        }
        let (done, drain) = {
            let mut profiles = lock(&self.inner.profiles);
            if let Some(state) = profiles.remove(id) {
                let ProfileState {
                    token, slot, calls, ..
                } = state;
                // Tombstoned before any wait, under the same lock: a late
                // call with its secret gets 403, never 401.
                if let Some(s) = &slot {
                    self.inner.tombstone(&profiles, id, s);
                    // Cut off at once.
                    s.abort();
                }
                let (tx, rx) = tokio::sync::watch::channel(None);
                lock(&self.inner.draining).insert(
                    id.clone(),
                    Draining {
                        token,
                        done: rx.clone(),
                    },
                );
                tracing::info!(profile = %id, "proxy profile removed; draining");
                // Removes the entry however the drain ends (a panic, or a
                // runtime shutting down, included); sends the record only
                // when the drain finished.
                let mut ending = DrainEnd {
                    inner: self.inner.clone(),
                    id: id.clone(),
                    mine: rx.clone(),
                    tx: Some(tx),
                    record: None,
                };
                let drain = async move {
                    // First the token's calls: every request that found the
                    // token holds a read guard until its handler is done,
                    // none can take a new one now, and the session was
                    // aborted above, so its handlers return. Only then the
                    // session's end (which waits for its exchange to be
                    // charged): if that fails, no handler with the token is
                    // left when the guard frees the ID and token.
                    drop(calls.write().await);
                    let record = match &slot {
                        Some(s) => Some(s.end(None, false, Duration::ZERO).await),
                        None => None,
                    };
                    ending.finished(record);
                };
                (rx, Some(drain))
            } else {
                let rx = lock(&self.inner.draining)
                    .get(id)
                    .map(|d| d.done.clone())
                    .ok_or_else(|| ProxyError::UnknownProfile(id.clone()))?;
                (rx, None)
            }
        };
        if let Some(drain) = drain {
            // On the proxy's own runtime, whatever runtime the caller is on.
            self.inner.runtime.spawn(drain);
        }
        Ok(done)
    }
}

/// HTTP/1.1 accept loop with a header read timeout (axum's `serve` has
/// none). Connections are dropped on shutdown.
async fn serve(listener: tokio::net::TcpListener, app: axum::Router, stop: CancellationToken) {
    let mut conns = tokio::task::JoinSet::new();
    loop {
        let (stream, _) = tokio::select! {
            () = stop.cancelled() => break,
            r = listener.accept() => match r {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        let _ = stream.set_nodelay(true);
        let service = hyper_util::service::TowerToHyperService::new(app.clone());
        conns.spawn(async move {
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .serve_connection(hyper_util::rt::TokioIo::new(stream), service);
            let _ = conn.await;
        });
        while conns.try_join_next().is_some() {}
    }
    conns.abort_all();
}

/// Interim records and the wall-clock cap.
async fn session_timers(session: Arc<SessionInner>, interval: Duration) {
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let wall = session.wall_clock_left();
    let deadline = async {
        match wall {
            Some(d) => tokio::time::sleep(d).await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            () = session.cancel.cancelled() => return,
            () = &mut deadline => {
                session
                    .end(Some(Reason::CapWallClock), true, Duration::ZERO)
                    .await;
                return;
            }
            _ = tick.tick() => session.maybe_interim(),
        }
    }
}

/// A running task's proxy session. Dropping it aborts the session without a
/// final record; call [`Session::stop`] instead.
pub struct Session {
    inner: Arc<SessionInner>,
    proxy: Arc<ProxyInner>,
    /// The profile whose slot it holds.
    profile: ProfileId,
    base_url: String,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("task_id", &self.inner.task.task_id)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// The per-task bearer secret the agent must present.
    #[must_use]
    pub fn secret(&self) -> &Secret {
        &self.inner.secret
    }

    /// The proxy's OpenAI base URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Whether a request of the task was refused because it did not fit
    /// in what is left of the spend cap, with no call admitted after it
    /// charged since (M2-06). Such a refusal does not end the session;
    /// [`Self::complete`] then ends it with `cap_spend`.
    #[must_use]
    pub fn refused_over_cap(&self) -> bool {
        self.inner.refused_over_cap()
    }

    /// The task's totals so far.
    #[must_use]
    pub fn totals(&self) -> UsageTotals {
        self.inner.totals()
    }

    /// The reason the proxy ended the task, if it did.
    #[must_use]
    pub fn cap_hit(&self) -> Option<Reason> {
        self.inner.end_reason()
    }

    /// The last model call of this session that upstream did not answer
    /// with a result (an error status, or no answer at all), and how many
    /// did: the status and a class, never the body. For the operator's
    /// log; a failed call reaches the agent as it came and is otherwise
    /// recorded nowhere.
    #[must_use]
    pub fn last_upstream_failure(&self) -> Option<upstream::UpstreamFailure> {
        self.inner.last_upstream_failure()
    }

    /// The HTTP status (401, 402 or 403) that marked B's starter key failed
    /// in this session, if it did ([`SessionEvent::StarterKeyFailed`]). Set
    /// before the event is sent and kept for the session's life, so a
    /// caller that reads it when the session ends does not depend on which
    /// message it handles first.
    #[must_use]
    pub fn starter_key_status(&self) -> Option<u16> {
        self.inner.starter_key_status()
    }

    /// [`Self::last_upstream_failure`], once: `None` until another call
    /// fails so. For a caller that logs it when the session ends, which
    /// more than one path may do.
    #[must_use]
    pub fn take_upstream_failure(&self) -> Option<upstream::UpstreamFailure> {
        self.inner.take_upstream_failure()
    }

    /// Replace A's key (a `credential.provide` renewal). The next request
    /// uses it; a request in flight keeps the old one.
    pub fn renew_credential(&self, credential: Credential) {
        self.inner.renew(credential);
    }

    /// Whether a key this session had before its latest renewal is still
    /// in use: a call admitted with it is still running, or its true cost
    /// is still being fetched with it (an aborted stream's reconciliation).
    /// Until then the key must stay live, so the connector holds back its
    /// `credential.release` (#195).
    #[must_use]
    pub fn earlier_key_in_use(&self) -> bool {
        self.inner.earlier_key_in_use()
    }

    /// End the session (task end, cancel, grant revocation, or a cap the
    /// connector detected): abort the proxy's upstream connection, wait
    /// until it is closed and charged, then return the final usage record
    /// (also sent as [`SessionEvent::Usage`]). The secret stops working.
    ///
    /// If the proxy already ended the session, its reason and final record
    /// stand and `cap_hit` is ignored.
    pub async fn stop(&self, cap_hit: Option<Reason>) -> UsageRecord {
        self.end(cap_hit, Duration::ZERO).await
    }

    /// End the session because the agent finished the task (or its turn
    /// failed): like
    /// [`Self::stop`] with no reason, but a model call already in flight
    /// gets up to [`ProxyConfig::completion_grace`] to finish by itself, so
    /// it is charged what it cost rather than its maximum. New calls are
    /// refused at once.
    ///
    /// If the proxy already ended the session with a cap or key reason, or
    /// refused a request as over what is left of the spend cap with no
    /// call charged since ([`Self::refused_over_cap`], M2-06: `cap_spend`),
    /// the returned final record carries it in `cap_hit`: the task then
    /// ends `FAILED` with that reason, not `COMPLETED`.
    pub async fn complete(&self) -> UsageRecord {
        // M2-06: a request refused as over what is left of the spend cap,
        // with no call charged since, means the turn ended on the cap,
        // whatever the agent reports.
        let cap_hit = self.inner.refused_over_cap().then_some(Reason::CapSpend);
        self.end(cap_hit, self.proxy.completion_grace).await
    }

    async fn end(&self, cap_hit: Option<Reason>, grace: Duration) -> UsageRecord {
        let record = self.inner.end(cap_hit, false, grace).await;
        self.proxy.release(&self.profile, &self.inner);
        tracing::info!(task_id = %self.inner.task.task_id, "Mode 2 session stopped");
        record
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.inner.abort();
        self.proxy.release(&self.profile, &self.inner);
    }
}

#[cfg(test)]
mod reconcile_default_tests {
    use super::*;

    #[test]
    fn the_default_wait_covers_the_whole_reconcile_chain() {
        let c = ProxyConfig::default();
        let delays: Duration = c.reconcile_delays.iter().sum();
        let lookups = server::GENERATION_TIMEOUT * u32::try_from(c.reconcile_delays.len()).unwrap();
        // A margin for scheduling, so the wait can't be trimmed to the edge.
        assert!(
            c.reconcile_wait >= delays + lookups + Duration::from_secs(5),
            "reconcile_wait {:?} must exceed {:?} by at least 5 s",
            c.reconcile_wait,
            delays + lookups
        );
    }
}

#[cfg(test)]
mod ended_secret_tests {
    use super::*;

    fn stone(profile: &str, secret: &str) -> Tombstone {
        Tombstone {
            profile: ProfileId::new(profile).unwrap(),
            secret: Secret::new(secret),
            ended: None,
            status: http::StatusCode::FORBIDDEN,
        }
    }

    /// At the cap, a removed profile's ended secrets go before a live
    /// profile's (batonly2's review of #697): the live one's late request
    /// keeps its 403.
    #[test]
    fn removed_profiles_secrets_are_evicted_first() {
        let mut dead: std::collections::VecDeque<Tombstone> = [
            stone("live", "l1"),
            stone("live", "l2"),
            stone("gone", "g1"),
            stone("gone", "g2"),
        ]
        .into_iter()
        .collect();
        let live = |p: &ProfileId| p.as_str() == "live";
        make_room(&mut dead, 4, live);
        dead.push_back(stone("live", "l3"));
        make_room(&mut dead, 4, live);
        dead.push_back(stone("live", "l4"));
        let kept: Vec<&str> = dead.iter().map(|t| t.secret.expose()).collect();
        assert_eq!(kept, ["l1", "l2", "l3", "l4"]);
        // With only live ones left, the oldest of all goes.
        make_room(&mut dead, 4, live);
        let kept: Vec<&str> = dead.iter().map(|t| t.secret.expose()).collect();
        assert_eq!(kept, ["l2", "l3", "l4"]);
    }
}
