//! `batonly relay erase`: remove everything the relay holds for this
//! device (#561), A's side. It is not a local uninstall: task history,
//! saved results and the device identity stay.
//!
//! The confirmation can't be skipped: at a terminal it is a prompt that
//! names what is erased and how many pairs and open tasks end; without a
//! terminal the command refuses unless `--yes` is given (for uninstall
//! scripts). There is no environment variable and no setting for it.
//!
//! Exit codes: 0 erased; 1 not erased or not fully (`relay_unreachable`,
//! `relay_refused`, `busy`, `partly_erased`, `preview_changed`); 2 not
//! confirmed, or a usage error (a bad `--relay`, a store that can't be
//! opened); 4 `relay_unknown` (no relay is known: pass `--relay URL`);
//! 5 this is B's computer (a connector is set up here).

use std::io::{self, BufRead, IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

use batonly_client::requester::{
    ERASE_NOT_CONFIRMED, ERASE_RELAY_UNKNOWN, ERASED, EraseOptions, RelayEraseError,
    RelayErasePreview, RelayEraseResult,
};
use clap::{Args, Subcommand};

use crate::commands::{clean_line, error_text, print_json};
use crate::exit;

#[derive(Debug, Args)]
pub struct RelayArgs {
    /// Where this device's keys and paired peers are kept
    /// [default: `$BATONLY_DATA_DIR`, else the connector's folder
    /// (see `connector doctor`) if one is set up here, else ~/.config/batonly]
    #[arg(long, value_name = "DIR")]
    pub data_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: RelayCommand,
}

#[derive(Debug, Subcommand)]
pub enum RelayCommand {
    /// Erase everything the relay holds for this device: its mailbox, its
    /// list of paired devices, open pairing links and uploaded files. Every
    /// paired device is told and forgotten here, and your open tasks end.
    /// Task history, saved results and this device's identity stay. If the
    /// relay can't be reached or refuses, nothing changes; run it again.
    ///
    /// Exit codes: 0 erased; 1 not erased, or only on some relays; 2 not
    /// confirmed, or bad arguments; 4 no relay is known (use --relay); 5
    /// this is B's computer.
    Erase {
        /// Do not ask. Without a terminal (an uninstall script) the
        /// command refuses unless this is given.
        #[arg(long)]
        yes: bool,

        /// The relay to erase on when no paired device names one (a
        /// device with no pair left). Without it, that case is refused
        /// under `--yes`, and at a terminal the prompt names the default
        /// relay and asks for its host name.
        #[arg(long, value_name = "URL")]
        relay: Option<String>,
    },
}

/// What is true after an erase, in the words of the relay's rules.
const AFTER: [&str; 3] = [
    "The relay's connection log (times and addresses of past connections) is not erased by this; it ages out within 7 days.",
    "Files you uploaded are removed by the relay's sweeper in about half an hour.",
    "Paired devices keep what they already received.",
];

pub fn run(args: RelayArgs, json: bool) -> u8 {
    // On a computer with a connector this is its folder, which `erase`
    // then refuses as B's.
    let dir = match crate::data_dir::shared_dir(args.data_dir) {
        Ok(d) => d,
        Err(e) => return fail(&e, json),
    };
    match args.command {
        RelayCommand::Erase { yes, relay } => erase(&dir, yes, relay.as_deref(), json),
    }
}

/// Whether the user can be asked: standard input and standard error are
/// terminals. A pipe is never a person.
pub(crate) fn at_terminal() -> bool {
    at_terminal_from(io::stdin().is_terminal(), io::stderr().is_terminal())
}

fn at_terminal_from(stdin: bool, stderr: bool) -> bool {
    stdin && stderr
}

/// Whether the erase is confirmed: `--yes`, or a person's `y`/`yes` at the
/// prompt. Without either (and with no terminal) it is not, whatever the
/// environment says.
pub(crate) fn confirmed(yes: bool, terminal: bool, ask: impl FnOnce() -> bool) -> bool {
    yes || (terminal && ask())
}

/// The data directory holds connector state (its config or task store):
/// this is B's computer (the one test, [`crate::data_dir::is_b_computer`]).
fn is_connector_dir(dir: &Path) -> bool {
    crate::data_dir::is_b_computer(dir)
}

/// The text `Requester::open` gives when another command holds the lock.
const LOCK_HELD: &str = "is using this data directory";

/// Most times the user is asked again after the pairs changed.
const ASKS: usize = 3;

/// The refusal of `batonly relay erase` on a computer that shares an agent (Dee's words, 16 Dec 2026): it names the
/// sharing side's command and, in brackets, how to reach the side that uses a friend's agent (`hint`, when there is one).
fn connector_computer_refusal(hint: Option<&str>) -> String {
    format!(
        "this computer shares an agent; for the sharing side use `batonly connector relay erase`{}",
        hint.map(|h| format!(" ({h})")).unwrap_or_default()
    )
}

fn erase(dir: &Path, yes: bool, relay_arg: Option<&str>, json: bool) -> u8 {
    if let Some(url) = relay_arg
        && let Err(e) = batonly_core::pairing::check_relay_url(url)
    {
        return fail(&format!("--relay: {e}"), json);
    }
    if is_connector_dir(dir) {
        fail(
            &connector_computer_refusal(
                crate::data_dir::a_side_hint(dir, "relay", "erase").as_deref(),
            ),
            json,
        );
        return exit::B_COMPUTER;
    }
    let terminal = at_terminal();
    // Refused before anything is opened or contacted.
    if !yes && !terminal {
        return not_confirmed(json, true);
    }
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return fail(&format!("could not start: {e}"), json),
    };
    let mut req = match crate::task::open_requester(dir) {
        Ok(r) => r,
        Err(e) if e.contains(LOCK_HELD) => return failed(&RelayEraseError::Busy, json),
        Err(e) => return fail(&e, json),
    };
    // The relay for a device with no pair: the one named, or the default,
    // which is then shown as assumed and must be named by the user.
    let fallback = relay_arg.map_or_else(batonly_client::pairing::default_relay, str::to_owned);
    for attempt in 1..=ASKS {
        let preview = match req.relay_erase_preview(Some(&fallback)) {
            Ok(p) => p,
            Err(e) => return fail(&e.to_string(), json),
        };
        let must_name = preview.relay_assumed && relay_arg.is_none();
        if must_name && yes {
            return no_relay(json);
        }
        let ok = confirmed(yes, terminal, || ask(&preview, must_name));
        if !ok {
            return not_confirmed(json, false);
        }
        let opts = EraseOptions {
            plan_id: Some(&preview.plan_id),
            relay: Some(&fallback),
        };
        match rt.block_on(req.relay_erase(ok, &opts)) {
            Ok(done) => return report(&done, json),
            // The pairs changed after the prompt: ask again (a script that
            // said --yes did not see what changed, so it must run again).
            Err(RelayEraseError::PreviewChanged) if !yes && attempt < ASKS => {
                eprintln!("The paired devices changed while you were asked. Asking again.");
            }
            Err(e) => return failed(&e, json),
        }
    }
    failed(&RelayEraseError::PreviewChanged, json)
}

fn report(done: &RelayEraseResult, json: bool) -> u8 {
    if json {
        print_json(&serde_json::json!({
            "code": ERASED,
            "pairs_removed": done.pairs_removed,
            "tasks_ended": done.tasks_ended,
            "peers_told": done.peers_told,
            "keys_pending": done.keys_pending,
            "relays_erased": done.relays_erased,
            "notes": AFTER,
        }));
    } else {
        println!(
            "Erased this device's data on {}. {} paired {} forgotten ({} told), {} open {} ended.",
            hosts(&done.relays_erased),
            done.pairs_removed,
            plural(done.pairs_removed, "device", "devices"),
            done.peers_told,
            done.tasks_ended,
            plural(done.tasks_ended, "task", "tasks"),
        );
        println!("Task history, saved results and this device's identity are kept.");
        println!("To use Batonly again, pair again.");
        if done.keys_pending {
            eprintln!(
                "warning: some model keys could not be released and may still be live. Disable them at your model provider."
            );
        }
        for line in AFTER {
            println!("{line}");
        }
    }
    exit::DONE
}

fn hosts(v: &[String]) -> String {
    if v.is_empty() {
        "the relay".to_owned()
    } else {
        v.iter()
            .map(|h| clean_line(h))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn plural<'a>(n: usize, one: &'a str, many: &'a str) -> &'a str {
    if n == 1 { one } else { many }
}

/// The prompt: what is erased and where, how many pairs and tasks end.
/// Reads one line from standard input; anything but `y` or `yes` is no.
/// With `name_host` (no pair names a relay, so the default would be
/// used) the answer must be the relay's host.
fn ask(p: &RelayErasePreview, name_host: bool) -> bool {
    let at = hosts(&p.relays);
    eprintln!(
        "This erases everything the relay holds for this device on {at}: its mailbox, its list of paired devices, open pairing links and uploaded files."
    );
    if name_host {
        eprintln!(
            "No paired device names a relay, so this uses the default relay ({at}). If you used another one, stop and run this with --relay URL."
        );
    }
    eprintln!(
        "{} paired {} will be told and forgotten here, and {} open {} will end.",
        p.pairs,
        plural(p.pairs, "device", "devices"),
        p.open_tasks,
        plural(p.open_tasks, "task", "tasks"),
    );
    if p.queued_messages > 0 {
        eprintln!(
            "{} {} waiting to be sent will be dropped.",
            p.queued_messages,
            plural(p.queued_messages, "message", "messages"),
        );
    }
    eprintln!("Task history, saved results and this device's identity stay. This can't be undone.");
    if name_host {
        eprint!("Type the relay's host ({at}) to erase: ");
    } else {
        eprint!("Erase the relay data? [y/N] ");
    }
    let _ = io::stderr().flush();
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    let answer = line.trim();
    if name_host {
        return p.relays.len() == 1 && answer.eq_ignore_ascii_case(&p.relays[0]);
    }
    matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes")
}

fn not_confirmed(json: bool, no_terminal: bool) -> u8 {
    if json {
        print_json(&serde_json::json!({"code": ERASE_NOT_CONFIRMED}));
    } else if no_terminal {
        eprintln!(
            "error: not erased. This asks you first, and there is no terminal to ask at: run it in a terminal, or pass --yes."
        );
    } else {
        eprintln!("Not erased.");
    }
    exit::USAGE
}

fn fail(msg: &str, json: bool) -> u8 {
    if json {
        print_json(&serde_json::json!({"code": "error", "message": clean_line(msg)}));
    } else {
        eprintln!("error: {}", clean_line(msg));
    }
    exit::USAGE
}

/// No pair names a relay and none was named, under `--yes`.
fn no_relay(json: bool) -> u8 {
    let msg = "no paired device names a relay, so there is no way to know which to erase on; pass --relay URL";
    if json {
        print_json(&serde_json::json!({"code": ERASE_RELAY_UNKNOWN, "message": msg}));
    } else {
        eprintln!("error: {msg}");
    }
    exit::RELAY_UNKNOWN
}

/// What is already true after a failed erase, in words (the failure text
/// must not say nothing happened when something did).
fn state_note(e: &RelayEraseError) -> String {
    let told = e.peers_told();
    let mut note = match e {
        RelayEraseError::Unreachable { .. } if e.purge_sent() => {
            "The erase request was sent but not answered, so the relay may have erased your data. Nothing was forgotten here."
                .to_owned()
        }
        RelayEraseError::Refused { code, .. } if code == "relay.internal" => {
            "The relay had a problem and may have erased part of your data. Nothing was forgotten here."
                .to_owned()
        }
        _ if told > 0 => "Nothing was forgotten here.".to_owned(),
        _ => "Nothing was erased or changed here.".to_owned(),
    };
    if told > 0 {
        note = [
            note.as_str(),
            " ",
            &told.to_string(),
            " paired ",
            plural(told, "device was", "devices were"),
            " already told and forgot this device; run this again to finish.",
        ]
        .concat();
    }
    note
}

/// A failed erase: the code, and for a refusal the relay's code and when
/// to try again. The relay's own text is never passed on; a transport's
/// goes through [`error_text`].
#[allow(clippy::too_many_lines)] // the JSON and the text form, side by side
fn failed(e: &RelayEraseError, json: bool) -> u8 {
    let code = e.code().unwrap_or("error");
    if json {
        let message = match e {
            RelayEraseError::Refused { code, .. } => {
                format!("the relay refused ({})", error_text(code))
            }
            e => error_text(e),
        };
        let mut v = serde_json::json!({"code": code, "message": message});
        match e {
            RelayEraseError::Refused {
                code: relay_code,
                retry_after_ms,
                ..
            } => {
                v["relay_code"] = serde_json::json!(relay_code);
                v["retry_after_ms"] = serde_json::json!(retry_after_ms);
            }
            RelayEraseError::Partial { done, failed } => {
                v["pairs_removed"] = serde_json::json!(done.pairs_removed);
                v["tasks_ended"] = serde_json::json!(done.tasks_ended);
                v["peers_told"] = serde_json::json!(done.peers_told);
                v["keys_pending"] = serde_json::json!(done.keys_pending);
                v["relays_erased"] = serde_json::json!(done.relays_erased);
                v["relays_failed"] = serde_json::json!(
                    failed
                        .iter()
                        .map(|f| serde_json::json!({
                            "relay": f.relay,
                            "code": f.code,
                            "purge_sent": f.purge_sent,
                        }))
                        .collect::<Vec<_>>()
                );
            }
            _ => {}
        }
        v["peers_told"] = serde_json::json!(e.peers_told());
        v["purge_sent"] = serde_json::json!(e.purge_sent());
        print_json(&v);
        return if matches!(e, RelayEraseError::NoRelay) {
            exit::RELAY_UNKNOWN
        } else {
            exit::NOT_DONE
        };
    }
    match e {
        RelayEraseError::Busy => eprintln!(
            "error: pairing or another command is using this device's data directory. Nothing was changed; try again when it is done."
        ),
        RelayEraseError::Unreachable { .. } => eprintln!(
            "error: the relay couldn't be reached or didn't answer. {} Run this again when it is reachable. ({})",
            state_note(e),
            error_text(e)
        ),
        RelayEraseError::Refused {
            code: relay_code,
            retry_after_ms,
            ..
        } => {
            let wait = retry_after_ms.map_or_else(String::new, |ms| {
                format!(" Try again in about {} s.", ms.div_ceil(1000))
            });
            eprintln!(
                "error: the relay refused ({}). {}{wait}",
                error_text(relay_code),
                state_note(e)
            );
        }
        RelayEraseError::Partial { done, failed } => {
            let names: Vec<String> = failed
                .iter()
                .map(|f| {
                    let sent = if f.purge_sent {
                        ", the erase request was sent and the relay may have erased"
                    } else {
                        ""
                    };
                    format!("{} ({}{sent})", clean_line(&f.relay), f.code)
                })
                .collect();
            if done.relays_erased.is_empty() {
                eprintln!(
                    "error: not erased on {}. Nothing was forgotten here. Run this again when they are reachable.",
                    names.join(", "),
                );
            } else {
                eprintln!(
                    "error: erased on {} only; not erased on {}. {} paired {} forgotten here; the others are kept. Run this again for the rest.",
                    hosts(&done.relays_erased),
                    names.join(", "),
                    done.pairs_removed,
                    plural(done.pairs_removed, "device", "devices"),
                );
            }
        }
        RelayEraseError::PreviewChanged => eprintln!(
            "error: the paired devices changed after the list shown. Nothing was changed; run it again."
        ),
        RelayEraseError::NoRelay => return no_relay(false),
        RelayEraseError::NotConfirmed => return not_confirmed(false, false),
        RelayEraseError::Other(_) => eprintln!("error: {}", clean_line(&e.to_string())),
    }
    exit::NOT_DONE
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Dee's words (16 Dec 2026), as Tess saw them printed together.
    #[test]
    fn the_refusal_on_a_sharing_computer_has_no_letter_for_a_person() {
        assert_eq!(
            connector_computer_refusal(Some(
                "for the side of this computer that uses a friend's agent: `batonly relay --data-dir \"/x\" erase`"
            )),
            "this computer shares an agent; for the sharing side use `batonly connector relay erase` (for the side of this computer that uses a friend's agent: `batonly relay --data-dir \"/x\" erase`)"
        );
        assert_eq!(
            connector_computer_refusal(None),
            "this computer shares an agent; for the sharing side use `batonly connector relay erase`"
        );
    }

    /// No terminal and no `--yes`: not confirmed, and the prompt is never
    /// reached. Nothing else (an environment variable, a setting) is read.
    #[test]
    fn there_is_no_way_to_skip_the_confirmation() {
        let asked = std::cell::Cell::new(false);
        let ask = || {
            asked.set(true);
            true
        };
        assert!(!confirmed(false, false, ask));
        assert!(!asked.get(), "a pipe is never asked");
        assert!(confirmed(true, false, || false), "--yes, no terminal");
        assert!(confirmed(false, true, || true), "a yes at the prompt");
        assert!(!confirmed(false, true, || false), "a no at the prompt");
        assert!(!at_terminal_from(true, false));
        assert!(!at_terminal_from(false, true));
        assert!(at_terminal_from(true, true));
        // The source reads no environment variable for this.
        let src = include_str!("relay.rs");
        let code = src.split("#[cfg(test)]").next().unwrap();
        assert!(!code.contains("env::var"), "no environment skip");
        assert!(!code.contains("env ="), "no clap env skip");
    }
}
