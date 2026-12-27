//! Which `stream_url` an end accepts ([mode3.md § 3.1]).
//!
//! The spec: a `wss://` URL whose host is the paired relay's host or a
//! subdomain of the same registrable domain. Without a public-suffix list,
//! this implements:
//!
//! - scheme `wss`; `ws` only when the paired relay URL is itself `ws://`
//!   to a loopback host and the stream host is loopback too (tests and
//!   local development, which the relay allows the same way);
//! - no user info, no query, no fragment, and the path `/v1/stream`;
//! - a host equal to the relay's host (any port), or a subdomain of the
//!   relay's host; and, only when the relay's host has exactly three
//!   labels, also its parent domain and the parent's subdomains
//!   (`relay.batonly.ai` and `staging-relay.batonly.ai` allow
//!   `stream.batonly.ai`). A relay host of four or more labels gets no
//!   parent allowance: on shared hosting such as
//!   `x.eastus.cloudapp.azure.com` the parent belongs to other tenants. An
//!   IP address matches only itself.
//!
//! The three-label rule still approximates "registrable domain": a relay
//! at `relay.<two-label public suffix>` such as `relay.co.uk` would allow
//! other sites under `co.uk`. The consequence is bounded as the spec says:
//! stream content is end-to-end encrypted and the relay could deny service
//! anyway.
//!
//! [mode3.md § 3.1]: ../../../../docs/protocol/mode3.md

use crate::frames::STREAM_PATH;

/// Why a `stream_url` was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("refusing stream_url: {0}")]
pub struct UrlError(pub &'static str);

struct Parts {
    scheme: String,
    host: String,
    loopback: bool,
    ip: bool,
}

fn parts(url: &str) -> Result<(Parts, http::Uri), UrlError> {
    if url.contains('#') {
        return Err(UrlError("a fragment"));
    }
    let uri: http::Uri = url.parse().map_err(|_| UrlError("not a URL"))?;
    let scheme = uri
        .scheme_str()
        .ok_or(UrlError("no scheme"))?
        .to_ascii_lowercase();
    let authority = uri.authority().ok_or(UrlError("no host"))?;
    if authority.as_str().contains('@') {
        return Err(UrlError("user info"));
    }
    let raw = authority.host().to_ascii_lowercase();
    let bare = raw.trim_start_matches('[').trim_end_matches(']');
    let bare = bare.strip_suffix('.').unwrap_or(bare).to_owned();
    if bare.is_empty() {
        return Err(UrlError("no host"));
    }
    let ip = bare.parse::<std::net::IpAddr>().ok();
    let loopback = bare == "localhost" || ip.is_some_and(|ip| ip.is_loopback());
    Ok((
        Parts {
            scheme,
            host: bare,
            loopback,
            ip: ip.is_some(),
        },
        uri,
    ))
}

/// Check `stream_url` (from `hello`) against the paired relay's URL.
///
/// # Errors
///
/// [`UrlError`] naming the first rule it breaks.
pub fn check_stream_url(stream_url: &str, relay_url: &str) -> Result<(), UrlError> {
    let (relay, _) = parts(relay_url).map_err(|_| UrlError("the relay URL has no host"))?;
    let (s, uri) = parts(stream_url)?;
    match s.scheme.as_str() {
        "wss" => {}
        "ws" if s.loopback && relay.loopback && relay.scheme == "ws" => {}
        "ws" => return Err(UrlError("ws:// is allowed only to a loopback relay")),
        _ => return Err(UrlError("not wss://")),
    }
    if uri.path() != STREAM_PATH {
        return Err(UrlError("the path is not /v1/stream"));
    }
    if uri.query().is_some() {
        return Err(UrlError("a query"));
    }
    if s.host == relay.host {
        return Ok(());
    }
    if s.ip || relay.ip {
        return Err(UrlError("another host"));
    }
    let under = |domain: &str| {
        s.host
            .strip_suffix(domain)
            .is_some_and(|rest| rest.len() > 1 && rest.ends_with('.'))
    };
    if under(&relay.host) {
        return Ok(());
    }
    let labels = relay.host.split('.').count();
    if labels == 3 {
        let parent = relay
            .host
            .split_once('.')
            .map(|(_, p)| p)
            .unwrap_or_default();
        if s.host == parent || under(parent) {
            return Ok(());
        }
    }
    Err(UrlError("a host outside the relay's domain"))
}

#[cfg(test)]
mod tests {
    use super::check_stream_url;

    const RELAY: &str = "wss://relay.batonly.ai/v1/ws";

    #[test]
    fn accepts_the_relay_host_and_its_domain() {
        for ok in [
            "wss://relay.batonly.ai/v1/stream",
            "wss://relay.batonly.ai:8443/v1/stream",
            "wss://RELAY.batonly.ai/v1/stream",
            "wss://stream.relay.batonly.ai/v1/stream",
            "wss://stream.batonly.ai/v1/stream",
            "wss://batonly.ai/v1/stream",
            "wss://a.b.batonly.ai/v1/stream",
        ] {
            assert_eq!(check_stream_url(ok, RELAY), Ok(()), "{ok}");
        }
        // A two-label relay host: itself and its subdomains.
        assert!(check_stream_url("wss://s.batonly.ai/v1/stream", "wss://batonly.ai/v1/ws").is_ok());
        assert!(check_stream_url("wss://batonly.ai/v1/stream", "wss://batonly.ai/v1/ws").is_ok());
        // Loopback development.
        assert!(
            check_stream_url("ws://127.0.0.1:4000/v1/stream", "ws://127.0.0.1:4000/v1/ws").is_ok()
        );
        assert!(check_stream_url("ws://[::1]:4000/v1/stream", "ws://[::1]:4000/v1/ws").is_ok());
    }

    #[test]
    fn refuses_everything_else() {
        for bad in [
            "ws://relay.batonly.ai/v1/stream",
            "https://relay.batonly.ai/v1/stream",
            "wss://evil.example/v1/stream",
            "wss://batonly.ai.evil.example/v1/stream",
            "wss://evilbatonly.ai/v1/stream",
            "wss://xrelay.batonly.ai.example/v1/stream",
            "wss://ai/v1/stream",
            "wss://relay.batonly.ai/v1/ws",
            "wss://relay.batonly.ai/v1/stream/",
            "wss://relay.batonly.ai/v1/stream?x=1",
            "wss://relay.batonly.ai/v1/stream#x",
            "wss://user@relay.batonly.ai/v1/stream",
            "wss://1.2.3.4/v1/stream",
            "not a url",
            "",
        ] {
            assert!(check_stream_url(bad, RELAY).is_err(), "{bad}");
        }
        // Four or more labels (shared hosting): no parent allowance.
        let azure = "wss://x.eastus.cloudapp.azure.com/v1/ws";
        for bad in [
            "wss://attacker.eastus.cloudapp.azure.com/v1/stream",
            "wss://eastus.cloudapp.azure.com/v1/stream",
            "wss://cloudapp.azure.com/v1/stream",
        ] {
            assert!(check_stream_url(bad, azure).is_err(), "{bad}");
        }
        for ok in [
            "wss://x.eastus.cloudapp.azure.com:8443/v1/stream",
            "wss://s.x.eastus.cloudapp.azure.com/v1/stream",
        ] {
            assert!(check_stream_url(ok, azure).is_ok(), "{ok}");
        }
        // Staging: three labels, port 2096.
        let staging = "wss://staging-relay.batonly.ai:2096/v1/ws";
        assert!(check_stream_url("wss://staging-relay.batonly.ai:2096/v1/stream", staging).is_ok());
        assert!(check_stream_url("wss://stream.batonly.ai/v1/stream", staging).is_ok());
        assert!(check_stream_url("wss://stream.evil.ai/v1/stream", staging).is_err());
        // Two labels: no parent rule, so no siblings.
        assert!(check_stream_url("wss://other.ai/v1/stream", "wss://batonly.ai/v1/ws").is_err());
        // An IP relay matches only itself.
        assert!(check_stream_url("wss://1.2.3.5/v1/stream", "wss://1.2.3.4/v1/ws").is_err());
        // ws:// to loopback only from a ws:// loopback relay.
        assert!(check_stream_url("ws://127.0.0.1/v1/stream", "wss://127.0.0.1/v1/ws").is_err());
        assert!(check_stream_url("ws://127.0.0.1/v1/stream", RELAY).is_err());
    }
}
