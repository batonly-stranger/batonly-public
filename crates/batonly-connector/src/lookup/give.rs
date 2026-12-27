//! Giving the lookup tool to the shared agent, and nothing else (C62,
//! #1463; phase2d-note-part2.md § 7.2).
//!
//! With the agent's lookup switch on (`lookups = true` in its
//! `[[agents]]` entry), the connector writes one MCP server into the agent
//! program's settings: [`SERVER`], started as [`Launch`] says (the
//! connector program itself, at the path it runs from, with fixed
//! arguments). The lockdown and its live check accept exactly that one
//! server, by name and by the program it starts; any other is refused as
//! before. With the switch off, no server is written and none is accepted.
//!
//! - **OpenClaw** (`mcp.servers`): the server is known to the whole of
//!   OpenClaw, so every agent of the owner's denies [`OPENCLAW_TOOL`] by
//!   name in its own `tools.deny`. The shared agent and the friends'
//!   copies do not. OpenClaw's tool search stays as the owner has it, so
//!   the shared agent reaches the tool through `tool_search` and
//!   `dispatch_action` (Bob, 14 Dec), which the live check already allows.
//! - **Hermes** (`mcp_servers`): each shared agent and each copy runs in a
//!   Hermes home of its own, so the server is that agent's alone. Hermes
//!   registers it as the toolset [`HERMES_TOOLSET`], the one toolset the
//!   lockdown then leaves enabled; Hermes's tool search is off, so the
//!   agent sees the tool directly. Hermes needs its optional `mcp` package
//!   for this: Batonly's own Hermes install carries it
//!   (`scripts/contract/install-hermes.sh`).
//!
//! The programs' own web, browser and picture tools stay off as before.

use std::path::Path;

use serde_json::{Value, json};

/// The MCP server's name in both programs' settings.
pub const SERVER: &str = "batonly-lookup";

/// The tool's name as OpenClaw offers it: the server's name, two
/// underscores, the tool's own name (`buildSafeToolName`, OpenClaw
/// 2026.11.3).
pub const OPENCLAW_TOOL: &str = "batonly-lookup__open_web_page";

/// The tool's name as Hermes offers it to the model:
/// `mcp__<server>__<tool>`, each part with every character outside
/// `[A-Za-z0-9_]` made `_` (`mcp_prefixed_tool_name`,
/// `tools/mcp_tool_schema.py`). Batonly's model gate lets a Hermes request
/// offer this one tool, and no other, when the agent's lookups are on.
pub const HERMES_TOOL: &str = "mcp__batonly_lookup__open_web_page";

/// The search tool's name as OpenClaw offers it (C63).
pub const OPENCLAW_SEARCH_TOOL: &str = "batonly-lookup__web_search";

/// The search tool's name as Hermes offers it to the model (C63).
pub const HERMES_SEARCH_TOOL: &str = "mcp__batonly_lookup__web_search";

/// Every tool the server may offer, as OpenClaw names them: the page tool,
/// and web search (C63). Every agent of the owner's denies each by name,
/// whether or not this build offers search, so the deny lists do not
/// change when it is released.
pub const OPENCLAW_TOOLS: [&str; 2] = [OPENCLAW_TOOL, OPENCLAW_SEARCH_TOOL];

/// The tools a Hermes request may offer through Batonly's model gate with
/// the agent's lookups on: the page tool, and web search where this build
/// offers it ([`crate::lookup::search::offered`]).
#[must_use]
pub fn hermes_tools() -> Vec<String> {
    let mut t = vec![HERMES_TOOL.to_owned()];
    if crate::lookup::search::offered() {
        t.push(HERMES_SEARCH_TOOL.to_owned());
    }
    t
}

/// Whether OpenClaw tool `t` is one the server offers in this build.
#[must_use]
pub fn openclaw_offers(t: &str) -> bool {
    t == OPENCLAW_TOOL || (crate::lookup::search::offered() && t == OPENCLAW_SEARCH_TOOL)
}

/// The toolset Hermes registers the server's tools in (`mcp-<server>`,
/// `tools/mcp_tool_registration.py`).
pub const HERMES_TOOLSET: &str = "mcp-batonly-lookup";

/// The program the tool is started from, and the arguments before
/// `lookup --agent <id>` that name the connector's data directory: the
/// running program when it is `batonly-connector` or `batonly` (the
/// connector usually runs as `batonly connector run`; the macOS app and the
/// Windows installer carry `batonly` only), with its real path. Windows's
/// windowless `batonly-connectorw` starts the `batonly` beside it, else the
/// `batonly-connector` beside it.
///
/// # Errors
///
/// The running program's path cannot be read, or it is none of these.
pub fn connector_program(data_dir: &str) -> Result<(std::path::PathBuf, Vec<String>), String> {
    let me = std::env::current_exe()
        .and_then(|p| crate::lockdown::canonical_plain(&p))
        .map_err(|e| format!("the connector program's path cannot be read: {e}"))?;
    let exe = |stem: &str| {
        if cfg!(windows) {
            format!("{stem}.exe")
        } else {
            stem.to_owned()
        }
    };
    // Windows names files without regard to case; elsewhere the name is
    // exact.
    let stem = me.file_stem().and_then(|s| s.to_str()).map(|s| {
        if cfg!(windows) {
            s.to_ascii_lowercase()
        } else {
            s.to_owned()
        }
    });
    let as_cli = |p: std::path::PathBuf| {
        (
            p,
            vec![
                "connector".to_owned(),
                "--data-dir".to_owned(),
                data_dir.to_owned(),
            ],
        )
    };
    let as_connector =
        |p: std::path::PathBuf| (p, vec!["--data-dir".to_owned(), data_dir.to_owned()]);
    match stem.as_deref() {
        Some("batonly-connector") => Ok(as_connector(me)),
        Some("batonly") => Ok(as_cli(me)),
        Some("batonly-connectorw") => {
            let dir = me.parent().unwrap_or(&me);
            let cli = dir.join(exe("batonly"));
            let connector = dir.join(exe("batonly-connector"));
            if cli.is_file() {
                Ok(as_cli(cli))
            } else if connector.is_file() {
                Ok(as_connector(connector))
            } else {
                Err(format!(
                    "the lookup tool's program (batonly or batonly-connector) is not installed beside {}",
                    me.display()
                ))
            }
        }
        _ => Err(format!(
            "lookups need the connector to run as batonly or batonly-connector, not {}",
            me.display()
        )),
    }
}

/// How the agent program starts the tool: the connector program, with
/// `--data-dir <dir> lookup --agent <id>` (`batonly-connector`), or
/// `connector --data-dir <dir> lookup --agent <id>` (`batonly`). Both paths
/// are absolute; the lockdown compares the agent program's settings with
/// this exactly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launch {
    /// The connector program, absolute.
    pub command: String,
    /// The fixed arguments.
    pub args: Vec<String>,
}

impl Launch {
    /// The tool started from `program` for the connector of `data_dir`,
    /// counting for `agent` (the shared agent, or a friend's copy).
    ///
    /// # Errors
    ///
    /// A path that is not absolute or not text, or a value with `$` or a
    /// control character, which no settings file here may hold.
    pub fn new(program: &Path, data_dir: &Path, agent: &str) -> Result<Self, String> {
        let text = |what: &str, p: &Path| -> Result<String, String> {
            if !p.is_absolute() {
                return Err(format!(
                    "the {what} {} is not an absolute path",
                    p.display()
                ));
            }
            p.to_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("the {what} {} is not plain text", p.display()))
        };
        let command = text("connector program", program)?;
        let dir = text("data directory", data_dir)?;
        let args = vec![
            "--data-dir".to_owned(),
            dir,
            "lookup".to_owned(),
            "--agent".to_owned(),
            agent.to_owned(),
        ];
        let bad = std::iter::once(&command)
            .chain(args.iter())
            .any(|v| v.is_empty() || v.contains('$') || v.chars().any(char::is_control));
        if bad {
            return Err(
                "the lookup tool's command holds an empty value, a '$' or a control character"
                    .to_owned(),
            );
        }
        Ok(Self { command, args })
    }

    /// The tool started from the running connector program
    /// ([`connector_program`]).
    ///
    /// # Errors
    ///
    /// As [`Launch::new`] and [`connector_program`].
    pub fn for_this_program(data_dir: &Path, agent: &str) -> Result<Self, String> {
        let dir = data_dir.to_str().ok_or_else(|| {
            format!(
                "the data directory {} is not plain text",
                data_dir.display()
            )
        })?;
        let (program, lead) = connector_program(dir)?;
        let mut l = Self::new(&program, data_dir, agent)?;
        l.args.splice(0..2, lead);
        Ok(l)
    }

    /// The tool as an agent program's settings already name it, when that
    /// is Batonly's own: `command` an absolute path to an existing
    /// `batonly` or `batonly-connector` program, with the fixed arguments
    /// for `data_dir` and `agent`. For `connector doctor`, which may run in
    /// another program than the connector (the app runs it in its own
    /// process): it then judges the settings against the program they
    /// name. `None` for anything else.
    #[must_use]
    pub fn written(command: &str, data_dir: &Path, agent: &str) -> Option<Self> {
        let program = Path::new(command);
        if !program.is_absolute() || !program.is_file() {
            return None;
        }
        let stem = program.file_stem()?.to_str()?;
        let stem = if cfg!(windows) {
            stem.to_ascii_lowercase()
        } else {
            stem.to_owned()
        };
        let dir = data_dir.to_str()?.to_owned();
        let lead = match stem.as_str() {
            "batonly-connector" => vec!["--data-dir".to_owned(), dir],
            "batonly" => vec!["connector".to_owned(), "--data-dir".to_owned(), dir],
            _ => return None,
        };
        let mut l = Self::new(program, data_dir, agent).ok()?;
        l.args.splice(0..2, lead);
        Some(l)
    }

    /// The same tool, counting for `agent` instead (a friend's copy).
    #[must_use]
    pub fn for_agent(&self, agent: &str) -> Self {
        let mut l = self.clone();
        if let Some(last) = l.args.last_mut() {
            agent.clone_into(last);
        }
        l
    }

    /// The server's entry in OpenClaw's `mcp.servers`.
    #[must_use]
    pub fn openclaw_server(&self) -> Value {
        json!({ "command": self.command, "args": self.args })
    }

    /// OpenClaw's whole `mcp` section with the server.
    #[must_use]
    pub fn openclaw_mcp(&self) -> Value {
        json!({ "servers": { SERVER: self.openclaw_server() } })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_openclaw_name_is_the_server_and_the_tool() {
        assert_eq!(
            OPENCLAW_TOOL,
            format!("{SERVER}__{}", crate::lookup::TOOL_NAME)
        );
        assert_eq!(HERMES_TOOLSET, format!("mcp-{SERVER}"));
        assert_eq!(
            OPENCLAW_SEARCH_TOOL,
            format!("{SERVER}__{}", crate::lookup::search::TOOL_NAME)
        );
        assert_eq!(
            HERMES_SEARCH_TOOL,
            format!(
                "mcp__{}__{}",
                SERVER.replace('-', "_"),
                crate::lookup::search::TOOL_NAME
            )
        );
        assert_eq!(
            HERMES_TOOL,
            format!(
                "mcp__{}__{}",
                SERVER.replace('-', "_"),
                crate::lookup::TOOL_NAME
            )
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_launch_is_the_program_and_fixed_arguments() {
        let l = Launch::new(
            Path::new("/opt/batonly/batonly-connector"),
            Path::new("/home/a/.config/batonly-provider"),
            "shared",
        )
        .unwrap();
        assert_eq!(l.command, "/opt/batonly/batonly-connector");
        assert_eq!(
            l.args,
            [
                "--data-dir",
                "/home/a/.config/batonly-provider",
                "lookup",
                "--agent",
                "shared"
            ]
        );
        assert_eq!(
            l.for_agent("rh-req-0123456789ab").args[4],
            "rh-req-0123456789ab"
        );
        assert_eq!(
            l.openclaw_mcp(),
            json!({"servers": {"batonly-lookup": {
                "command": "/opt/batonly/batonly-connector",
                "args": ["--data-dir", "/home/a/.config/batonly-provider", "lookup", "--agent", "shared"],
            }}})
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_launch_refuses_what_no_settings_file_may_hold() {
        let p = Path::new("/opt/batonly/batonly-connector");
        assert!(Launch::new(Path::new("batonly-connector"), Path::new("/d"), "a").is_err());
        assert!(Launch::new(p, Path::new("d"), "a").is_err());
        assert!(Launch::new(p, Path::new("/d/$HOME"), "a").is_err());
        assert!(Launch::new(p, Path::new("/d/x\ny"), "a").is_err());
        assert!(Launch::new(p, Path::new("/d"), "").is_err());
    }
}
