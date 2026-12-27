//! `batonly agent mode3 ...`: A's side of Mode 3 for one agent (mode3.md
//! § 4.2, § 4.3; ui-contract.md § 2.6.1): see the sandbox an agent asks
//! to run on this computer, approve it, or withdraw the approval.
//!
//! **Approving needs a person.** It lets B's image run on this computer
//! with the resources and the network hosts shown, so the command prints
//! them and sets the approval only after a yes typed at a terminal, the
//! way marking a device as your own does ([`crate::own_confirm`]): no
//! option, environment variable or setting answers it. The approval holds
//! until the agent's card names another image.

use std::path::PathBuf;

use batonly_client::mode3::view::Mode3Offer;
use batonly_client::requester::Requester;
use batonly_client::requester::ask_for_grant;
use batonly_core::mode3::{EgressEntry, Resources};
use clap::{Args, Subcommand};

use crate::commands::{clean_line, print_json};
use crate::exit;
use crate::own_confirm::{
    discard_typed_ahead, fresh_code, own_confirmed, person_at_terminal, read_answer,
};
use crate::pair::default_data_dir;

#[derive(Debug, Args)]
pub struct AgentArgs {
    /// Where this device's keys, peers and task store are kept
    /// [default: `$BATONLY_DATA_DIR`, else ~/.config/batonly]
    #[arg(long, value_name = "DIR", global = true)]
    pub data_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: AgentCommand,
}

#[derive(Debug, Subcommand)]
pub enum AgentCommand {
    /// Mode 3: an agent's tools run in a sandbox on this computer (only
    /// between your own devices).
    Mode3(Mode3Args),
}

#[derive(Debug, Args)]
pub struct Mode3Args {
    #[command(subcommand)]
    pub command: Mode3Command,
}

#[derive(Debug, Subcommand)]
pub enum Mode3Command {
    /// Show the sandbox an agent asks for and what you approved.
    Show {
        /// The paired device: its name, device ID, or the start of its ID.
        #[arg(allow_hyphen_values = true)]
        peer: String,
        /// The agent. Default: the device's only agent with a Mode 3 offer.
        #[arg(long)]
        agent: Option<String>,
    },
    /// Approve the sandbox an agent asks for, after you read it here and
    /// type yes. Holds until the agent's card names another image.
    Approve {
        /// The paired device: its name, device ID, or the start of its ID.
        #[arg(allow_hyphen_values = true)]
        peer: String,
        /// The agent. Default: the device's only agent with a Mode 3 offer.
        #[arg(long)]
        agent: Option<String>,
        /// Virtual CPUs at most. Default: what the card asks for, within
        /// this computer's settings.
        #[arg(long)]
        vcpus: Option<u64>,
        /// Memory at most, MiB. Default: as for --vcpus.
        #[arg(long, value_name = "MIB")]
        memory_mib: Option<u64>,
        /// Disk at most, MiB. Default: as for --vcpus.
        #[arg(long, value_name = "MIB")]
        disk_mib: Option<u64>,
        /// A host the sandbox may reach, `host:443` (repeat for more); at
        /// most the card's list. Default: the card's whole list.
        #[arg(long = "egress", value_name = "HOST:443")]
        egress: Vec<String>,
        /// Allow no network at all (the sandbox reaches nothing).
        #[arg(long, conflicts_with = "egress")]
        no_egress: bool,
    },
    /// Withdraw the approval: Mode 3 tasks to the agent are refused until
    /// you approve again.
    Revoke {
        /// The paired device: its name, device ID, or the start of its ID.
        #[arg(allow_hyphen_values = true)]
        peer: String,
        /// The agent. Default: the device's only agent with a Mode 3 offer.
        #[arg(long)]
        agent: Option<String>,
    },
}

fn fail(msg: &str) -> u8 {
    eprintln!("error: {}", clean_line(msg));
    exit::USAGE
}

pub fn run(args: AgentArgs, json: bool) -> u8 {
    batonly_relay_client::device_dir::set_key_store_preference(
        batonly_core::crypto::KeyStorePreference::Auto,
    );
    let dir = args.data_dir.unwrap_or_else(default_data_dir);
    let req = match Requester::open(&dir) {
        Ok(r) => r,
        Err(e) => return fail(&e.to_string()),
    };
    let AgentCommand::Mode3(m3) = args.command;
    match m3.command {
        Mode3Command::Show { peer, agent } => {
            let (id, agent, offer) = match find(&req, &peer, agent.as_deref()) {
                Ok(x) => x,
                Err(e) => return fail(&e),
            };
            let _ = id;
            show(&agent, &offer, json);
            exit::DONE
        }
        Mode3Command::Approve {
            peer,
            agent,
            vcpus,
            memory_mib,
            disk_mib,
            egress,
            no_egress,
        } => approve(
            &req,
            &peer,
            agent.as_deref(),
            &Choice {
                vcpus,
                memory_mib,
                disk_mib,
                egress,
                no_egress,
            },
            json,
        ),
        Mode3Command::Revoke { peer, agent } => {
            let (id, agent, _) = match find(&req, &peer, agent.as_deref()) {
                Ok(x) => x,
                Err(e) => return fail(&e),
            };
            match req.revoke_mode3_approval(&id, &agent) {
                Ok(()) => {
                    if !json {
                        println!("Approval withdrawn.");
                    }
                    exit::DONE
                }
                Err(e) => fail(&e.to_string()),
            }
        }
    }
}

struct Choice {
    vcpus: Option<u64>,
    memory_mib: Option<u64>,
    disk_mib: Option<u64>,
    egress: Vec<String>,
    no_egress: bool,
}

/// The device, the agent and its Mode 3 offer.
fn find(
    req: &Requester,
    peer: &str,
    agent: Option<&str>,
) -> Result<(batonly_core::types::DeviceId, String, Mode3Offer), String> {
    let id = req.find_peer(peer).map_err(|e| e.to_string())?.device_id;
    let grant = req
        .grant(&id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| ask_for_grant("this device has no grant from that peer yet", true, true))?;
    let env = batonly_client::mode3::view::Mode3Env::default();
    let mut offers = Vec::new();
    for a in &grant.agents {
        if agent.is_some_and(|w| w != a.agent_id.as_str()) {
            continue;
        }
        if let Some(o) = req
            .mode3_offer(&id, a.agent_id.as_str(), &env)
            .map_err(|e| e.to_string())?
        {
            offers.push((a.agent_id.as_str().to_owned(), o));
        }
    }
    match offers.len() {
        0 => Err(ask_for_grant(
            "that device offers no Mode 3 sandbox for this agent (it must set Mode 3 up for the agent and grant it, if it hasn't yet)",
            true,
            false,
        )),
        1 => {
            let (a, o) = offers.remove(0);
            Ok((id, a, o))
        }
        _ => Err(format!(
            "choose an agent with --agent: {}",
            offers
                .iter()
                .map(|(a, _)| a.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// What to do about an offer's `unavailable_reason` (ui-contract.md
/// § 2.6.1).
fn unavailable_next(why: &str) -> &'static str {
    match why {
        "relay_no_stream" => {
            "the relay can't carry Mode 3 yet; use a relay that can, then try again"
        }
        "platform_unsupported" => {
            "the agent offers no sandbox for this kind of computer; send from one it does offer"
        }
        "resources_unsupported" => {
            "the agent asks for less than a sandbox needs here; the computer that shares it has to ask for more"
        }
        "backend_missing" => {
            "the sandbox runtime isn't installed or can't run here; fix that, then try again"
        }
        "home_path_too_long" => {
            "this user's home folder path is too long for the sandbox runtime; use an account with a shorter one"
        }
        "too_many_sandboxes" => {
            "every sandbox slot is in use; try again once a sandbox is freed (a task ends without keeping one, or a kept sandbox expires)"
        }
        _ => "update Batonly on this computer, then try again",
    }
}

fn approve(req: &Requester, peer: &str, agent: Option<&str>, c: &Choice, json: bool) -> u8 {
    let (id, agent, offer) = match find(req, peer, agent) {
        Ok(x) => x,
        Err(e) => return fail(&e),
    };
    // Nothing is approved for a pair that can't run Mode 3.
    if let Err(e) = req.mode3_send_allowed(&id, &agent) {
        return fail(&e.to_string());
    }
    if let Some(why) = offer
        .unavailable_reason
        .as_deref()
        .filter(|w| *w != "needs_reapproval")
    {
        return fail(&format!(
            "this agent's sandbox can't be used on this computer ({why}): {}",
            unavailable_next(why)
        ));
    }
    let g = offer.resources_granted;
    let resources = Resources {
        vcpus: c.vcpus.unwrap_or(g.vcpus),
        memory_mib: c.memory_mib.unwrap_or(g.memory_mib),
        disk_mib: c.disk_mib.unwrap_or(g.disk_mib),
    };
    let egress: Vec<EgressEntry> = if c.no_egress {
        Vec::new()
    } else if c.egress.is_empty() {
        match offer
            .egress
            .iter()
            .map(|e| e.parse())
            .collect::<Result<Vec<EgressEntry>, _>>()
        {
            Ok(e) => e,
            Err(e) => return fail(&format!("the card's egress list: {e}")),
        }
    } else {
        match c
            .egress
            .iter()
            .map(|e| e.parse())
            .collect::<Result<Vec<EgressEntry>, _>>()
        {
            Ok(e) => e,
            Err(e) => return fail(&format!("--egress: {e}")),
        }
    };
    // Before the question: a sandbox with egress isn't offered on this
    // computer's backend yet (the Windows relaxed profile), so no code is
    // asked for what would be refused (the requester refuses it too).
    if !batonly_client::mode3::approval::egress_allowed_here(&egress) {
        return fail(
            "a sandbox with egress isn't offered on this computer yet; approve it with --no-egress",
        );
    }
    // What would be approved, shown before the question.
    eprintln!("{}", terms_text(&offer, &resources, &egress));
    if !person_at_terminal() {
        return fail(
            "approving a sandbox needs a person at a terminal: run this in a terminal, with standard input and standard error not redirected. No option skips this confirmation",
        );
    }
    let code = (!discard_typed_ahead()).then(fresh_code);
    match &code {
        Some(c) => eprint!("Type {c} to approve this sandbox: "),
        None => eprint!("Approve this sandbox? Type yes to approve: "),
    }
    let confirmed = read_answer().is_some_and(|a| own_confirmed(&a, code.as_deref()));
    if !confirmed {
        eprintln!("Not approved. Nothing changed.");
        return exit::USAGE;
    }
    match req.approve_mode3(
        &id,
        &agent,
        offer.card_revision,
        &offer.image,
        resources,
        egress,
    ) {
        Ok(a) => {
            if json {
                print_json(&a);
            } else {
                println!("Approved. It holds until the agent's card names another image.");
            }
            exit::DONE
        }
        Err(e) => fail(&e.to_string()),
    }
}

/// B's text (image, hosts) is untrusted: cleaned before it is shown.
fn terms_text(o: &Mode3Offer, r: &Resources, egress: &[EgressEntry]) -> String {
    let hosts = if egress.is_empty() {
        "none (the sandbox reaches nothing)".to_owned()
    } else {
        egress
            .iter()
            .map(|e| clean_line(&e.to_string()))
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "This agent asks to run on this computer, in a sandbox:\n  image: {} (from {}, about {} MiB)\n  at most: {} CPUs, {} MiB memory, {} MiB disk\n  may reach: {}\nYou are approving this image; it holds until the agent's card names another one.",
        clean_line(&o.image),
        clean_line(&o.registry_host),
        o.size_mib,
        r.vcpus,
        r.memory_mib,
        r.disk_mib,
        hosts
    )
}

fn show(agent: &str, o: &Mode3Offer, json: bool) {
    if json {
        print_json(o);
        return;
    }
    let g = &o.resources_granted;
    println!("Agent {}", clean_line(agent));
    println!(
        "  image: {} (from {}, about {} MiB)",
        clean_line(&o.image),
        clean_line(&o.registry_host),
        o.size_mib
    );
    println!(
        "  platforms: {}",
        o.platforms
            .iter()
            .map(|p| format!("{p:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!(
        "  you could grant at most: {} CPUs, {} MiB memory, {} MiB disk",
        g.vcpus, g.memory_mib, g.disk_mib
    );
    println!(
        "  hosts it asks to reach: {}",
        if o.egress.is_empty() {
            "none".to_owned()
        } else {
            o.egress
                .iter()
                .map(|e| clean_line(e))
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    match (&o.approved, &o.unavailable_reason) {
        (Some(a), _) => println!(
            "  approved: yes ({} CPUs, {} MiB memory, {} MiB disk; {} hosts)",
            a.resources.vcpus,
            a.resources.memory_mib,
            a.resources.disk_mib,
            a.egress.len()
        ),
        (None, Some(why)) => println!("  approved: no ({why})"),
        (None, None) => println!("  approved: no (`batonly agent mode3 approve`)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_reason_a_sandbox_cant_be_used_has_a_next_step() {
        let other = unavailable_next("something_new");
        for why in [
            "relay_no_stream",
            "platform_unsupported",
            "resources_unsupported",
            "backend_missing",
            "home_path_too_long",
            "too_many_sandboxes",
        ] {
            assert_ne!(unavailable_next(why), other, "{why}");
        }
        // A kept sandbox holds its slot until it expires: an ended task
        // alone may free nothing.
        let full = unavailable_next("too_many_sandboxes");
        assert!(
            full.contains("a task ends without keeping one, or a kept sandbox expires"),
            "{full}"
        );
    }
}
