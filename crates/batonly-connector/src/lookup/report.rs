//! Telling the connector each page the tool really opened (C26), over the
//! connector's own control channel: the owner-only socket on Unix, the
//! owner-only named pipe on Windows (ui-contract.md § 5.1). The tool
//! connects with every check the app's client makes before a byte is
//! sent (the endpoint by the connector's own rule, its folder, the
//! server's user), says `hello`, and sends [`OP`] with the agent it serves.
//! The connector counts the page for the one card running on that agent
//! (`daemon::lookup_count`). A refused address is never reported; a
//! refusal that found lookups paused for the whole computer is, as
//! [`PAUSED_OP`] with the pause's code and nothing of the address (C27,
//! [`super::paused`]), so the card that came back without its lookup can
//! say so.

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};

use crate::control_client::{self, Stream};

/// The control op that reports one page.
pub const OP: &str = "lookup.opened";

/// The control op that reports a pause for the whole computer (C27).
pub const PAUSED_OP: &str = "lookup.paused";
/// The control op that reports how a search ended (C63).
pub const SEARCHED_OP: &str = "websearch.searched";

/// How long the connector is given to answer each line.
const WITHIN: Duration = Duration::from_secs(3);

/// Where each page opened is told.
#[async_trait]
pub trait Report: Send + Sync {
    /// Page `url` was opened and is about to be given back.
    ///
    /// # Errors
    ///
    /// The connector could not be told: the page is not given back.
    async fn opened(&self, url: &str) -> io::Result<()>;

    /// A lookup was refused because lookups are paused for the whole
    /// computer, for reason `why`. Best effort: the refusal is the
    /// agent's answer either way.
    ///
    /// # Errors
    ///
    /// The connector could not be told.
    async fn paused(&self, why: super::paused::Paused) -> io::Result<()>;
    /// A search ended with `outcome` (C63). Told for the owner's screen
    /// (used up, a key Tavily refuses) and the card's back (a search that
    /// was refused); the search words are never sent.
    ///
    /// # Errors
    ///
    /// The connector could not be told; the answer is given anyway.
    async fn searched(&self, outcome: crate::lookup::search::Outcome) -> io::Result<()> {
        let _ = outcome;
        Ok(())
    }
}

/// The running connector of `data_dir`, for agent `agent`.
#[derive(Debug, Clone)]
pub struct ControlReport {
    data_dir: PathBuf,
    agent: String,
}

impl ControlReport {
    /// Report to the connector of `data_dir`, for `agent`.
    #[must_use]
    pub fn new(data_dir: PathBuf, agent: String) -> Self {
        Self { data_dir, agent }
    }
}

#[async_trait]
impl Report for ControlReport {
    async fn opened(&self, _url: &str) -> io::Result<()> {
        // The address is not sent: the count needs only that a page was
        // opened, and the connector keeps nothing of what was looked up.
        self.tell(OP, json!({"agent": self.agent})).await
    }

    async fn paused(&self, why: super::paused::Paused) -> io::Result<()> {
        self.tell(PAUSED_OP, json!({"agent": self.agent, "why": why.code()}))
            .await
    }

    async fn searched(&self, outcome: crate::lookup::search::Outcome) -> io::Result<()> {
        self.tell(
            SEARCHED_OP,
            json!({"agent": self.agent, "outcome": outcome.word()}),
        )
        .await
    }
}

impl ControlReport {
    /// Connect with every check the app's client makes, say `hello`, and
    /// send `op` with `params`.
    async fn tell(&self, op: &str, params: Value) -> io::Result<()> {
        self.ask(op, params).await.map(drop)
    }

    /// [`Self::tell`], giving back the answer's `result`.
    async fn ask(&self, op: &str, params: Value) -> io::Result<Value> {
        let user = control_client::current_user()?;
        let env = |k: &str| std::env::var_os(k);
        let endpoint = control_client::expected_endpoint(&self.data_dir, &user, &env)
            .map_err(|c| io::Error::other(c.code))?;
        control_client::check_endpoint(&endpoint, &user)
            .map_err(|(_, problem)| io::Error::other(problem))?;
        let mut s = Stream::connect(&endpoint, WITHIN).await?;
        if s.server_user()? != user {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        call(
            &mut s,
            "hello",
            json!({"versions": control_client::API_VERSIONS, "client": "lookup"}),
        )
        .await?;
        let mut line = call(&mut s, op, params).await?;
        Ok(line.get_mut("result").map_or(Value::Null, Value::take))
    }
}

/// C74: the home's addresses, asked of the same connector
/// ([`super::home::OP`], no params).
#[async_trait]
impl super::home::HomeSource for ControlReport {
    async fn view(&self) -> io::Result<super::home::HomeView> {
        let v = self.ask(super::home::OP, json!({})).await?;
        serde_json::from_value(v).map_err(io::Error::other)
    }
}

/// Send one request and wait for its answer (`progress` lines skipped);
/// an error when the answer is a refusal.
async fn call(s: &mut Stream, op: &str, params: Value) -> io::Result<Value> {
    s.send(&json!({"id": "1", "op": op, "params": params}))
        .await?;
    loop {
        let line = s
            .recv(Some(WITHIN))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
        if line.get("id").and_then(Value::as_str) != Some("1") || line.contains_key("progress") {
            continue;
        }
        if line.get("ok") != Some(&Value::Bool(true)) {
            return Err(io::Error::other("refused"));
        }
        return Ok(Value::Object(line));
    }
}
