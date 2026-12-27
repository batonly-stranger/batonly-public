//! `batonly connector relay erase`: remove everything the relay holds for
//! this computer's connector (#561), B's side. Not a local uninstall: task
//! history, saved results, the device identity and the runtime setup stay.
//!
//! The running connector owns the relay connection, so the command goes
//! through it (as `batonly pair remove` does): it unpairs every paired
//! device (grants revoked, open tasks ended, each device told), then asks
//! the relay to erase. The confirmation can't be skipped: at a terminal a
//! prompt names what happens; without one the command refuses unless
//! `--yes` is given. No environment variable or setting skips it.
//!
//! Exit codes: 0 erased; 1 not erased (or the connector is not running);
//! 2 not confirmed, or a usage error; 6 the wait ended before the
//! connector finished, so the erase may still run (it lapses unrun after 5
//! minutes: check `batonly pair list`, then run it again if the pairs are
//! still there).

use std::io::{self, BufRead as _, Write as _};
use std::path::Path;
use std::time::Duration;

use batonly_connector::daemon::{self, CommandOutcome};
use serde_json::{Value, json};

use crate::commands::{clean_line, print_json};
use crate::exit;

/// What is true after an erase, in the words of the relay's rules.
const AFTER: [&str; 3] = [
    "The relay's connection log (times and addresses of past connections) is not erased by this; it ages out within 7 days.",
    "Files uploaded for your tasks are removed by the relay's sweeper in about half an hour.",
    "Paired devices keep what they already received.",
];

fn plural<'a>(n: u64, one: &'a str, many: &'a str) -> &'a str {
    if n == 1 { one } else { many }
}

fn fail(msg: &str, json: bool, code: u8) -> u8 {
    if json {
        print_json(&json!({"code": "error", "message": clean_line(msg)}));
    } else {
        eprintln!("error: {}", clean_line(msg));
    }
    code
}

fn not_confirmed(json: bool, no_terminal: bool) -> u8 {
    if json {
        print_json(&json!({"code": "not_confirmed", "no_terminal": no_terminal}));
    } else if no_terminal {
        eprintln!(
            "error: not erased. This asks you first, and there is no terminal to ask at: run it in a terminal, or pass --yes."
        );
    } else {
        eprintln!("Not erased.");
    }
    exit::USAGE
}

/// Why a command has no answer.
enum NoAnswer {
    /// The wait ended with the command still queued or running.
    Queued,
    Failed(String),
}

/// Run one command on the connector; its answer, `ok` or not.
fn command(dir: &Path, body: &Value, wait: u64) -> Result<Value, NoAnswer> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| NoAnswer::Failed(format!("could not start: {e}")))?;
    match rt.block_on(crate::queue::submit_observed(
        dir,
        body,
        Duration::from_secs(wait),
        crate::connector::progress,
    )) {
        Ok(CommandOutcome::Done(v)) => Ok(v),
        Ok(CommandOutcome::Queued(_)) => Err(NoAnswer::Queued),
        Err(e) => Err(NoAnswer::Failed(e.to_string())),
    }
}

/// The wait ended before the connector answered.
fn still_running(json: bool) -> u8 {
    let msg = "the connector had not finished when the wait ended, and the erase may still run (a command that waits more than 5 minutes lapses unrun). Check `batonly pair list`: if the pairs are gone it is done; if not, run this again once the connector is idle";
    if json {
        print_json(&json!({"code": "still_running", "message": msg}));
    } else {
        eprintln!("The {msg}.");
    }
    exit::STILL_RUNNING
}

/// `batonly connector relay erase [--yes]`.
pub fn erase(dir: &Path, yes: bool, wait: u64, json: bool) -> u8 {
    if !daemon::is_running(dir) {
        return fail(
            "the connector is not running, and erasing needs it: it holds the relay connection (on a computer with no connector, use `batonly relay erase`). Start it (`batonly connector run`, or `batonly connector service install`), then run this again. Nothing was changed",
            json,
            exit::NOT_DONE,
        );
    }
    let terminal = crate::relay::at_terminal();
    let preview = match command(dir, &daemon::erase::preview_body(), wait) {
        Ok(v) if v["ok"] == true => v,
        Ok(_) => {
            return fail(
                "the connector could not preview the erase",
                json,
                exit::NOT_DONE,
            );
        }
        Err(NoAnswer::Queued) => return still_running(json),
        Err(NoAnswer::Failed(e)) => return fail(&e, json, exit::NOT_DONE),
    };
    let Some(plan_id) = preview["plan_id"].as_str() else {
        return fail(
            "the connector's preview did not parse",
            json,
            exit::NOT_DONE,
        );
    };
    // Under `--yes` nobody sees the preview, so the plan only guards the
    // moment between the two commands.
    if !crate::relay::confirmed(yes, terminal, || ask(&preview)) {
        return not_confirmed(json, !terminal);
    }
    match command(dir, &daemon::erase::erase_body(true, plan_id), wait) {
        Ok(v) => report(&v, json),
        Err(NoAnswer::Queued) => still_running(json),
        Err(NoAnswer::Failed(e)) => fail(&e, json, exit::NOT_DONE),
    }
}

fn ask(p: &Value) -> bool {
    let n = |k: &str| p[k].as_u64().unwrap_or(0);
    let host = p["relays"].get(0).and_then(Value::as_str).map_or_else(
        || "the relay".to_owned(),
        |h| format!("\"{}\"", clean_line(h)),
    );
    eprintln!(
        "This erases everything the relay holds for this computer's connector on {host}: its mailbox, its list of paired devices, open pairing links and uploaded files."
    );
    eprintln!(
        "{} paired {} will be told and unpaired (their grants are revoked and forgotten here once the relay has erased), and {} open {} will end.",
        n("pairs"),
        plural(n("pairs"), "device", "devices"),
        n("open_tasks"),
        plural(n("open_tasks"), "task", "tasks"),
    );
    if n("queued_messages") > 0 {
        eprintln!(
            "{} {} waiting to be sent will be dropped.",
            n("queued_messages"),
            plural(n("queued_messages"), "message", "messages"),
        );
    }
    eprintln!(
        "If the relay can't be reached or refuses, the paired devices are kept here (their grants and your open tasks are already ended, and they may already be told); run this again to finish."
    );
    eprintln!(
        "Task history, saved results, this device's identity and the runtime setup stay. This can't be undone."
    );
    eprint!("Erase the relay data? [y/N] ");
    let _ = io::stderr().flush();
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// The line that names the pairs the relay erased whose agent copies are
/// not ended yet (#786): `None` when none. The names are the devices' own
/// words (quoted by the connector), cleaned here.
fn pending_line(names: &[String]) -> Option<String> {
    if names.is_empty() {
        return None;
    }
    let names: Vec<String> = names.iter().map(|n| clean_line(n)).collect();
    Some(format!(
        "{} paired {} still being finished ({}): the agent copies are not all ended yet, so the pair stays listed until the connector finishes that by itself. Running this again is not needed.",
        names.len(),
        plural(
            u64::try_from(names.len()).unwrap_or(u64::MAX),
            "device is",
            "devices are"
        ),
        names.join(", "),
    ))
}

/// Print the connector's answer. The relay's own text never reaches here:
/// the connector sends codes and numbers only.
#[allow(clippy::too_many_lines)] // the JSON and the text form, side by side
fn report(v: &Value, json: bool) -> u8 {
    let code = v["code"].as_str().unwrap_or("error");
    let n = |k: &str| v[k].as_u64().unwrap_or(0);
    if v["ok"] == true && code == "erased" {
        // Pairs the relay erased but whose agent copies are not ended yet
        // (the connector finishes them by itself): named, cleaned (the
        // names are the devices' own words).
        let pending: Vec<String> = v["pairs_pending_names"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).map(clean_line).collect())
            .unwrap_or_default();
        if json {
            print_json(&json!({
                "code": code,
                "pairs_removed": n("pairs_removed"),
                "pairs_pending": n("pairs_pending"),
                "pairs_pending_names": pending,
                "tasks_ended": n("tasks_ended"),
                "peers_told": n("peers_told"),
                "reconnects": v["reconnects"],
                "relays_erased": v["relays_erased"],
                "notes": AFTER,
            }));
        } else {
            println!(
                "Erased this connector's data on the relay. {} paired {} unpaired ({} told), {} open {} ended.",
                n("pairs_removed"),
                plural(n("pairs_removed"), "device", "devices"),
                n("peers_told"),
                n("tasks_ended"),
                plural(n("tasks_ended"), "task", "tasks"),
            );
            if let Some(line) = pending_line(&pending) {
                println!("{line}");
            }
            println!(
                "Task history, saved results, this device's identity and the runtime setup are kept."
            );
            if v["reconnects"] == true {
                println!(
                    "This connector has a relay set, so it will reconnect and register with the relay again; remove the relay setting (and restart the connector) to stop that."
                );
            } else {
                println!("To share again, pair again.");
            }
            for line in AFTER {
                println!("{line}");
            }
        }
        return exit::DONE;
    }
    // What is already true after a failed erase, in counts.
    let kept = n("pairs_kept");
    let state = if v["purge_sent"] == true || kept > 0 || n("tasks_ended") > 0 {
        format!(
            " {} open {} ended and {} of {} paired {} told. No paired device was forgotten here; its grant is revoked, but the pair stays. Run this again to finish.",
            n("tasks_ended"),
            plural(n("tasks_ended"), "task was", "tasks were"),
            n("peers_told"),
            n("peers_total").max(kept),
            plural(n("peers_total").max(kept), "device was", "devices were"),
        )
    } else {
        " Nothing was changed.".to_owned()
    };
    let retry = if v["relay_code"] == "relay.rate_limited" {
        " Try again in a minute."
    } else {
        ""
    };
    let msg = match code {
        "not_confirmed" => return not_confirmed(json, false),
        "busy" => "pairing or another command is using this data directory. Nothing was changed; try again when it is done.".to_owned(),
        "lapsed" => "the erase waited too long in the queue (the connector was busy or restarting) and was not run. Nothing was changed. Run it again.".to_owned(),
        "preview_changed" => "the paired devices changed after the list shown. Nothing was changed; run it again.".to_owned(),
        "relay_unreachable" if v["purge_sent"] != true => "the connector isn't connected to the relay, so nothing was changed. (A connector with no paired device and no relay set doesn't connect, so it can't erase: if an earlier run said erased, there is nothing left; otherwise write to the relay's operator.) Run this again when it is connected.".to_owned(),
        "relay_unreachable" => format!("the relay didn't answer: the connection failed first. The erase request may or may not have reached it.{state}"),
        "relay_refused" => format!(
            "the relay refused ({}).{state}{retry}",
            clean_line(v["relay_code"].as_str().unwrap_or("relay.error"))
        ),
        _ if v["nothing_changed"] == true => format!(
            "{}. No open task was ended and no device was told.",
            clean_line(v["message"].as_str().unwrap_or("the connector could not erase"))
        ),
        _ => format!(
            "the connector could not erase: {}. {} open {} ended; some paired devices may already be told. No paired device was forgotten here. The relay was not asked to erase.",
            clean_line(v["message"].as_str().unwrap_or("an error")),
            n("tasks_ended"),
            plural(n("tasks_ended"), "task was", "tasks were"),
        ),
    };
    if json {
        let mut out = v.clone();
        out["message"] = json!(msg);
        if let Some(o) = out.as_object_mut() {
            o.remove("ok");
        }
        print_json(&out);
    } else {
        eprintln!("error: {msg}");
    }
    exit::NOT_DONE
}

#[cfg(test)]
mod tests {
    use super::pending_line;

    /// #786: nothing pending says nothing; pending pairs are named, and a
    /// name's control characters never reach the terminal.
    #[test]
    fn the_pending_line_names_the_pairs_cleaned() {
        assert_eq!(pending_line(&[]), None);
        let one = pending_line(&["\"Ann\\u{1b}[2J (dev1)\"".to_owned()]).unwrap();
        assert!(
            one.starts_with("1 paired device is still being finished (\"Ann"),
            "{one}"
        );
        let raw = pending_line(&["Bob\u{1b}[2J".to_owned(), "Cy".to_owned()]).unwrap();
        assert!(!raw.contains('\u{1b}'), "{raw:?}");
        assert!(
            raw.starts_with("2 paired devices are still being finished ("),
            "{raw}"
        );
        assert!(raw.contains("Cy"), "{raw}");
    }
}
