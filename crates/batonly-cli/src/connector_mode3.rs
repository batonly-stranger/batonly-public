//! `batonly connector mode3`: B approves, withdraws and checks the Mode 3
//! template of one of its agents (#378), from the CLI `batonly update`
//! keeps current (#397). The same commands as `batonly-connector agent
//! mode3`, which stays.

use std::path::Path;

use batonly_connector::mode3::{Mode3Runtime, template};
use clap::{Subcommand, ValueEnum};

use crate::exit;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Runtime {
    Openclaw,
    Hermes,
}

#[derive(Debug, Subcommand)]
pub enum ConnectorMode3Command {
    /// Show what the agent's Mode 3 template copies into the requester's
    /// sandbox, with the first lines of each file, and enable Mode 3 with
    /// exactly that template.
    Enable {
        /// The agent ID.
        agent: String,
        /// The template's runtime, when the agent has both.
        #[arg(long, value_enum)]
        runtime: Option<Runtime>,
        /// Show every line of each file, not only the first ones.
        #[arg(long)]
        full: bool,
        /// Enable without asking.
        #[arg(long)]
        yes: bool,
    },
    /// Disable Mode 3 for the agent.
    Disable {
        /// The agent ID.
        agent: String,
    },
    /// Whether Mode 3 is available for the agent now, and why not.
    Status {
        /// The agent ID.
        agent: String,
    },
}

pub fn run(dir: &Path, command: &ConnectorMode3Command, json: bool) -> u8 {
    if json {
        eprintln!("error: `batonly connector mode3` has no --json output; run it without --json");
        return exit::USAGE;
    }
    let cdir = batonly_connector::daemon::connector_dir(dir);
    let mut out = std::io::stdout();
    let r = match command {
        ConnectorMode3Command::Enable {
            agent,
            runtime,
            full,
            yes,
        } => {
            let runtime = runtime.map(|r| match r {
                Runtime::Openclaw => Mode3Runtime::OpenClaw,
                Runtime::Hermes => Mode3Runtime::Hermes,
            });
            let shown = if *full {
                template::Shown::Full
            } else {
                template::Shown::Head(template::HEAD_LINES)
            };
            let mut input = std::io::stdin().lock();
            template::cli_enable_with(&cdir, agent, runtime, *yes, shown, &mut input, &mut out)
        }
        ConnectorMode3Command::Disable { agent } => {
            template::cli_disable(&cdir, agent, &mut out).map(|()| true)
        }
        ConnectorMode3Command::Status { agent } => template::cli_status(&cdir, agent, &mut out),
    };
    match r {
        Ok(true) => exit::DONE,
        Ok(false) => exit::NOT_DONE,
        // As `batonly-connector agent mode3`: 2 for an error, so a script
        // can tell it from "not enabled" (1).
        Err(e) => {
            eprintln!("error: {}", crate::commands::clean(&e));
            exit::USAGE
        }
    }
}
