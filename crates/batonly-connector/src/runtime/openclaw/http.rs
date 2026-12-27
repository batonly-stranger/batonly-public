//! A small HTTP/1.1 client for OpenClaw's gateway on loopback.
//!
//! Plain HTTP only: the gateway binds to loopback (spike #1), and
//! [`super::OpenClawConfig::validate`] refuses any other host. Replies are
//! read up to a byte limit, so a runaway reply cannot fill memory.

use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;

/// One HTTP exchange's outcome.
#[derive(Debug)]
pub(crate) struct HttpReply {
    pub status: StatusCode,
    pub body: Bytes,
}

/// Why an exchange produced no reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HttpFailure {
    /// Could not connect: nothing was sent (the gateway is down or
    /// restarting).
    ConnectFailed(String),
    /// The connection broke before a reply, after the request may have
    /// been sent.
    Unreachable(String),
    /// The server closed the connection while we were still sending the
    /// body. OpenClaw does this after answering 413 to an over-cap request
    /// (spike #1, "Repeat run").
    ClosedWhileSending,
    /// No reply within the timeout.
    Timeout,
    /// The reply body is over the read limit.
    TooLarge,
}

#[derive(Clone)]
pub(crate) struct HttpClient {
    client: Client<HttpConnector, Full<Bytes>>,
    timeout: Duration,
    max_reply_bytes: usize,
}

impl HttpClient {
    pub(crate) fn new(timeout: Duration, max_reply_bytes: usize) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(timeout));
        // Each call is short; idle connections are not worth keeping across a
        // gateway restart (they would fail the first request after it).
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(5))
            .pool_max_idle_per_host(2)
            .build(connector);
        Self {
            client,
            timeout,
            max_reply_bytes,
        }
    }

    /// `GET url`.
    pub(crate) async fn get(&self, url: &str) -> Result<HttpReply, HttpFailure> {
        self.get_within(url, self.timeout).await
    }

    /// [`Self::get`] within `timeout` (a retry's share of the budget).
    pub(crate) async fn get_within(
        &self,
        url: &str,
        timeout: Duration,
    ) -> Result<HttpReply, HttpFailure> {
        self.send(Method::GET, url, None, Bytes::new(), timeout)
            .await
    }

    /// `POST url` with a JSON body and an optional bearer token, within
    /// `timeout`.
    pub(crate) async fn post_json_within(
        &self,
        url: &str,
        bearer: Option<&str>,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<HttpReply, HttpFailure> {
        self.send(Method::POST, url, bearer, Bytes::from(body), timeout)
            .await
    }

    /// The client's own timeout (`request_timeout`).
    pub(crate) fn timeout(&self) -> Duration {
        self.timeout
    }

    async fn send(
        &self,
        method: Method,
        url: &str,
        bearer: Option<&str>,
        body: Bytes,
        timeout: Duration,
    ) -> Result<HttpReply, HttpFailure> {
        let mut req = Request::builder()
            .method(method)
            .uri(url)
            .header(header::ACCEPT, "application/json");
        if !body.is_empty() {
            req = req.header(header::CONTENT_TYPE, "application/json");
        }
        if let Some(t) = bearer {
            req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let req = req
            .body(Full::new(body))
            .map_err(|e| HttpFailure::Unreachable(format!("bad request: {e}")))?;
        let exchange = async {
            let resp = self.client.request(req).await.map_err(|e| {
                let text = format!("{e:?}");
                if e.is_connect() {
                    HttpFailure::ConnectFailed(e.to_string())
                } else if text.contains("BrokenPipe") || text.contains("ConnectionReset") {
                    HttpFailure::ClosedWhileSending
                } else {
                    HttpFailure::Unreachable(e.to_string())
                }
            })?;
            let status = resp.status();
            let limited = Limited::new(resp.into_body(), self.max_reply_bytes);
            let body = limited
                .collect()
                .await
                .map_err(|e| {
                    if e.is::<http_body_util::LengthLimitError>() {
                        HttpFailure::TooLarge
                    } else {
                        HttpFailure::Unreachable(e.to_string())
                    }
                })?
                .to_bytes();
            Ok(HttpReply { status, body })
        };
        tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| HttpFailure::Timeout)?
    }
}
