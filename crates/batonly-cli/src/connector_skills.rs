//! `batonly connector skills`: B approves, checks and withdraws the
//! instruction-only skills an agent shares in Modes 1 and 2 (#427), from the
//! program the desktop apps carry (#1324: the macOS app and the Windows MSI
//! hold `batonly`, not `batonly-connector`). The same commands as
//! `batonly-connector agent skills`, which stays.

use std::path::Path;

use batonly_connector::owner_skills::cli;
use batonly_connector::shared_skills;
use clap::Subcommand;

use crate::exit;

#[derive(Debug, Subcommand)]
pub enum ConnectorSkillsCommand {
    /// Show every shared skill in full (all of it reaches the model) and
    /// approve exactly those.
    Approve {
        /// The agent ID.
        agent: String,
        /// Approve without asking.
        #[arg(long)]
        yes: bool,
    },
    /// Which approved skills load now, and which are withdrawn.
    Status {
        /// The agent ID.
        agent: String,
    },
    /// Withdraw every shared skill of the agent.
    Revoke {
        /// The agent ID.
        agent: String,
    },
    /// Your OpenClaw or Hermes skills, each on or off, and the two
    /// switches for the whole agent (C19).
    List {
        /// The agent ID.
        agent: String,
    },
    /// Switch one of your skills on: shows its whole text, asks, then
    /// copies and pins it.
    On {
        /// The agent ID.
        agent: String,
        /// The skill's name.
        skill: String,
        /// Switch it on without asking.
        #[arg(long)]
        yes: bool,
    },
    /// Switch a skill off.
    Off {
        /// The agent ID.
        agent: String,
        /// The skill's name.
        skill: String,
    },
    /// "Something else": let friends ask plain questions, on or off.
    SomethingElse {
        /// The agent ID.
        agent: String,
        /// on or off.
        state: OnOff,
    },
    /// "Friends can add a file" on one card of a skill that is switched on,
    /// on or off.
    Files {
        /// The agent ID.
        agent: String,
        /// The skill's name.
        skill: String,
        /// on or off.
        state: OnOff,
    },
    /// The sentence friends see on the card of a skill that is switched on.
    /// Write a gap your friend fills in between square brackets, with a
    /// hint inside: 'Plan a trip to [where]'.
    Sentence {
        /// The agent ID.
        agent: String,
        /// The skill's name.
        skill: String,
        /// The sentence, in quotes.
        sentence: String,
    },
    /// "Ask me before each task", on or off.
    Ask {
        /// The agent ID.
        agent: String,
        /// on or off.
        state: OnOff,
    },
}

/// A switch's position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum OnOff {
    /// On.
    On,
    /// Off.
    Off,
}

/// The owner's skill folders, from the runtime `connector.toml` names.
fn roots(dir: &Path) -> Result<Vec<batonly_connector::owner_skills::Root>, String> {
    let cfg = batonly_connector::daemon::ConnectorConfig::load(
        &batonly_connector::daemon::config_path(dir),
    )
    .map_err(|e| e.to_string())?;
    Ok(batonly_connector::owner_skills::roots(&cfg.runtime))
}

pub fn run(dir: &Path, command: &ConnectorSkillsCommand, json: bool) -> u8 {
    if json {
        eprintln!("error: `batonly connector skills` has no --json output; run it without --json");
        return exit::USAGE;
    }
    let cdir = batonly_connector::daemon::connector_dir(dir);
    let mut out = std::io::stdout();
    // C102: Dee's words, and the app's for a sentence it refuses.
    if let ConnectorSkillsCommand::Sentence {
        agent,
        skill,
        sentence,
    } = command
    {
        return match cli::set_sentence(&cdir, agent, skill, sentence, &mut out) {
            Ok(()) => exit::DONE,
            Err(e) => {
                eprintln!("{}", e.line);
                if let Some(code) = e.code {
                    eprintln!("{}", crate::owner_line::details(code));
                }
                exit::NOT_DONE
            }
        };
    }
    let r = match command {
        ConnectorSkillsCommand::Approve { agent, yes } => {
            let mut input = std::io::stdin().lock();
            shared_skills::cli_approve(&cdir, agent, *yes, &mut input, &mut out)
        }
        ConnectorSkillsCommand::Status { agent } => {
            shared_skills::cli_status(&cdir, agent, &mut out)
        }
        ConnectorSkillsCommand::Revoke { agent } => {
            shared_skills::cli_revoke(&cdir, agent, &mut out).map(|()| true)
        }
        ConnectorSkillsCommand::List { agent } => {
            roots(dir).and_then(|r| cli::list(&cdir, &r, agent, &mut out).map(|()| true))
        }
        ConnectorSkillsCommand::On { agent, skill, yes } => roots(dir).and_then(|r| {
            let mut input = std::io::stdin().lock();
            cli::on(&cdir, &r, agent, skill, *yes, &mut input, &mut out)
        }),
        ConnectorSkillsCommand::Off { agent, skill } => {
            cli::off(&cdir, agent, skill, &mut out).map(|()| true)
        }
        ConnectorSkillsCommand::SomethingElse { agent, state } => cli::set(
            &cdir,
            agent,
            cli::Switch::SomethingElse,
            *state == OnOff::On,
            &mut out,
        )
        .map(|()| true),
        ConnectorSkillsCommand::Files {
            agent,
            skill,
            state,
        } => cli::set_files(&cdir, agent, skill, *state == OnOff::On, &mut out).map(|()| true),
        ConnectorSkillsCommand::Sentence { .. } => unreachable!("answered above"),
        ConnectorSkillsCommand::Ask { agent, state } => cli::set(
            &cdir,
            agent,
            cli::Switch::AskEachTask,
            *state == OnOff::On,
            &mut out,
        )
        .map(|()| true),
    };
    match r {
        Ok(true) => exit::DONE,
        // Not approved (answered no), or a skill is withdrawn.
        Ok(false) => exit::NOT_DONE,
        // As `batonly-connector agent skills`: 2 for an error, so a script
        // can tell it from "not done" (1).
        Err(e) => {
            eprintln!("error: {}", crate::commands::clean(&e));
            exit::USAGE
        }
    }
}
