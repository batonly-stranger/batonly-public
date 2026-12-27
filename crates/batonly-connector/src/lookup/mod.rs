//! The lookup tool (C26, #1427; phase2d-note-part2.md § 7, N21): opens a
//! public web page for an agent and gives back its text, and opens
//! nothing else.
//!
//! It ships inside the connector program Batonly already signs, as the
//! hidden command `batonly-connector lookup --agent <id>`, and speaks MCP
//! on its standard input and output ([`mcp`]) with one tool,
//! [`TOOL_NAME`]. Giving it to the shared agent is C62; the proof, the
//! switch's ops and the pause codes are C27.
//!
//! - [`address`]: the address form and the range list (§ 7.1 steps 1-3).
//! - [`net`]: the computer's own networks and its routing table (step 3,
//!   finding F3); [`netlink`] reads the routing table on Linux.
//! - [`router`]: the home router's own outside address (PD-7, finding
//!   F4).
//! - [`home`]: the home's own public addresses, learned by the connector
//!   from its relay and asked for on every page (C74, #1622).
//! - [`fetch`]: one lookup, the checked address and nothing else, the
//!   redirects, the limits (steps 2-7).
//! - [`text`]: the page as plain text, framed as page text (§ 7.4).
//! - [`search`]: web search on the owner's Tavily key (C63), the tool's
//!   second tool, offered only where [`search::offered`] says so.
//! - [`give`]: how the tool is given to the shared agent (C62): the one
//!   server the lockdown accepts, and the program and arguments it starts.
//! - [`report`]: each page really opened, told to the connector over its
//!   owner-only control channel, which counts it for the card (C26's
//!   last-but-one acceptance line), and a pause for the whole computer
//!   (C27).
//! - [`paused`]: whether lookups are paused for the whole computer (a
//!   full-tunnel VPN, offline, a network where nothing can be checked) and
//!   why, the code a screen shows Dee's words for (C27).
//!
//! A refusal is an ordinary answer in plain words, never an error (§ 7.1
//! step 8: Hermes switched a tool off after three errors in a row).

pub mod address;
pub mod fetch;
pub mod give;
pub mod home;
pub mod mcp;
pub mod net;
pub mod netlink;
pub mod paused;
pub mod report;
pub mod router;
pub mod search;
pub mod text;

use std::sync::Arc;

/// The tool's fixed name, as the agent sees it (the lockdown allows it by
/// this name, C62).
pub const TOOL_NAME: &str = "open_web_page";

/// Why a page was not opened or not given back. Each has its own plain
/// words ([`Refusal::words`]); none counts as a page read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Longer than [`address::MAX_URL_CHARS`].
    TooLong,
    /// Not a web address the strict parser reads.
    NotAnAddress,
    /// Not `http` or `https`.
    NotAWebPage,
    /// A user name or password in the address.
    Login,
    /// A port other than 80 or 443.
    Port,
    /// An address in a range that is never public.
    NotPublic,
    /// An address on one of the computer's own networks.
    OwnNetwork,
    /// An address the system would not reach through its default route.
    PrivateRoute,
    /// The home router's own outside address.
    RouterOutside,
    /// The computer's networks or routes could not be read.
    CannotCheck,
    /// The web name was not found.
    NameNotFound,
    /// No checked address could be reached, or the connection broke.
    Unreachable,
    /// The secure connection could not be made (certificate or TLS).
    NotSecure,
    /// More than [`fetch::MAX_REDIRECTS`] redirects.
    TooManyRedirects,
    /// Not done within [`fetch::PAGE_WITHIN`].
    Timeout,
    /// The website answered with this status.
    Status(u16),
    /// Not text, HTML, JSON or XML.
    NotText,
    /// The page was read but the connector could not be told, so it is
    /// not given back (the count stays true).
    NotNoted,
}

impl Refusal {
    /// The answer the agent gets, in plain words.
    #[must_use]
    pub fn words(self) -> String {
        const NOT: &str = "Batonly did not open this page:";
        const COULD_NOT: &str = "Batonly could not open this page:";
        match self {
            Self::TooLong => format!(
                "{NOT} the address is longer than {} characters.",
                address::MAX_URL_CHARS
            ),
            Self::NotAnAddress => {
                format!("{NOT} it is not a web address. Give the full address, starting with https://.")
            }
            Self::NotAWebPage => format!(
                "{NOT} only web pages can be opened, with an address that starts with https:// or http://."
            ),
            Self::Login => format!(
                "{NOT} the address holds a user name or password, and lookups never send logins."
            ),
            Self::Port => format!(
                "{NOT} only web pages on the usual ports (80 and 443) can be opened."
            ),
            Self::NotPublic => format!(
                "{NOT} the address is not a public web address. Lookups open public web pages only, never this computer, the home network or other private addresses."
            ),
            Self::OwnNetwork => format!(
                "{NOT} the address is on this computer's own network. Lookups open public web pages only."
            ),
            Self::PrivateRoute => format!(
                "{NOT} the address is reached through one of this computer's private networks (such as the home network or a VPN), not through the internet. Lookups open public web pages only."
            ),
            Self::RouterOutside => format!(
                "{NOT} the address is the home router's own internet address. Lookups open public web pages only."
            ),
            Self::CannotCheck => format!(
                "{NOT} Batonly could not check where the address leads on this computer, so it did not open it."
            ),
            Self::NameNotFound => format!("{COULD_NOT} the web name was not found."),
            Self::Unreachable => format!("{COULD_NOT} the website could not be reached."),
            Self::NotSecure => {
                format!("{COULD_NOT} a secure connection to the website could not be made.")
            }
            Self::TooManyRedirects => format!(
                "{COULD_NOT} it sent the request on more than {} times.",
                fetch::MAX_REDIRECTS
            ),
            Self::Timeout => format!(
                "{COULD_NOT} it took longer than {} seconds.",
                fetch::PAGE_WITHIN.as_secs()
            ),
            Self::Status(s) => format!("{COULD_NOT} the website answered with error {s}."),
            Self::NotText => format!(
                "{COULD_NOT} it is not a text page. Only web pages, text, JSON and XML can be read."
            ),
            Self::NotNoted => "Batonly did not give back this page: it could not tell the Batonly connector that the page was opened.".to_owned(),
        }
    }
}

/// Serve the tool on standard input and output until the agent program
/// closes it, for the connector of `data_dir`, counting for `agent`: the
/// hidden command `batonly-connector lookup --agent <id>` and `batonly
/// connector lookup --agent <id>` (C62: the agent program starts whichever
/// the connector runs as, [`give::Launch`]). Nothing is printed elsewhere:
/// standard output belongs to the protocol. Returns the exit code.
#[must_use]
pub fn serve_stdio(data_dir: std::path::PathBuf, agent: String) -> i32 {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return 2;
    };
    rt.block_on(async move {
        let mut deps = match fetch::Deps::system() {
            Ok(d) => d,
            Err(e) => {
                batonly_core::elog!("batonly-connector lookup: {e}");
                return 2;
            }
        };
        let report = Arc::new(report::ControlReport::new(data_dir.clone(), agent));
        // C74: the home's addresses, asked of the same connector.
        deps.home = Arc::clone(&report) as Arc<dyn home::HomeSource>;
        let mut tool = Tool::new(deps, report);
        if search::offered() {
            tool = tool.with_search(search::Searcher {
                key: Arc::new(search::DataDirKey::new(data_dir)),
            });
        }
        match mcp::serve(&tool, tokio::io::stdin(), tokio::io::stdout()).await {
            Ok(()) => 0,
            Err(_) => 1,
        }
    })
}

/// The tool: opens a page through [`fetch`], and gives its text back only
/// once the connector has been told ([`report`]).
pub struct Tool {
    deps: fetch::Deps,
    report: Arc<dyn report::Report>,
    search: Option<search::Searcher>,
}

impl std::fmt::Debug for Tool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Tool")
    }
}

impl Tool {
    /// A tool on `deps`, telling `report` of each page.
    #[must_use]
    pub fn new(deps: fetch::Deps, report: Arc<dyn report::Report>) -> Self {
        Self {
            deps,
            report,
            search: None,
        }
    }

    /// The same tool, offering web search too (C63).
    #[must_use]
    pub fn with_search(mut self, searcher: search::Searcher) -> Self {
        self.search = Some(searcher);
        self
    }

    /// Whether it offers web search.
    #[must_use]
    pub fn searches(&self) -> bool {
        self.search.is_some()
    }

    /// The answer for a search of `query`: the framed results, or the
    /// refusal in plain words. The connector is told whether it searched,
    /// and why not when it had no key, the month's searches were used up
    /// or Tavily refused the key (for the owner's screen and the card's
    /// back); the answer waits on that for at most `report::WITHIN` (3 s).
    pub async fn search(&self, query: &str) -> String {
        use search::{Outcome, SearchRefusal};
        if let Some(r) = search::query_problem(query) {
            return r.words();
        }
        let result = match &self.search {
            None => Err(SearchRefusal::NoKey),
            Some(s) => match s.key.key() {
                Err(search::KeyUnreadable) => Err(SearchRefusal::KeyUnreadable),
                Ok(None) => Err(SearchRefusal::NoKey),
                Ok(Some(key)) => search::search(&self.deps, &key, query).await,
            },
        };
        let outcome = match &result {
            Ok(_) => Some(Outcome::Done),
            Err(e) => e.outcome(),
        };
        if let Some(o) = outcome {
            let _ = self.report.searched(o).await;
        }
        match result {
            Ok(found) => search::framed(query, &found),
            Err(e) => e.words(),
        }
    }

    /// The answer for `address`: the framed page text, or the refusal in
    /// plain words. A refusal that may mean lookups are paused for the
    /// whole computer ([`Refusal::PrivateRoute`], [`Refusal::CannotCheck`],
    /// [`Refusal::Unreachable`]: offline, no answer has a route)
    /// is looked at again ([`paused::paused_at_home`], which counts a home
    /// address not known on this network, C74), and a pause is told to the
    /// connector (C27); one address refused is not.
    pub async fn answer(&self, address: &str) -> String {
        match fetch::open(&self.deps, address).await {
            Ok(page) => match self.report.opened(&page.url).await {
                Ok(()) => text::framed(&page.url, &page.text, page.short_read),
                Err(_) => Refusal::NotNoted.words(),
            },
            Err(r) => {
                if matches!(
                    r,
                    Refusal::PrivateRoute | Refusal::CannotCheck | Refusal::Unreachable
                ) && let Some(why) =
                    paused::paused_at_home(self.deps.net.as_ref(), self.deps.home.as_ref()).await
                {
                    // Best effort: the agent's answer is the refusal either way.
                    let _ = self.report.paused(why).await;
                }
                r.words()
            }
        }
    }
}

#[cfg(test)]
mod tests;
