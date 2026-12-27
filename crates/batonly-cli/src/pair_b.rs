//! `batonly pair verify` and `batonly pair confirm` on B's computer: a
//! re-verification run by the connector, answered by the person at this
//! terminal ([pairing.md § Re-verifying an existing pair](../../../docs/protocol/pairing.md#re-verifying-an-existing-pair)).
//! And `batonly pair remove` there: B's user unpairs a device through the
//! running connector ([`remove`]).
//!
//! The connector never answers a re-verification on its own. This command
//! is how a person does: it shows the request, asks whether the other user
//! is present, shows the six words and asks whether they match, and sends
//! each answer to the running connector as a command bound to that session
//! (and, for *Match*, to the words shown). It runs only with both its input
//! and its error output on a terminal, so it is never fed from a script or
//! a pipe. Nothing is answered without a typed "y"; the end of input
//! declines.

use std::io::{self, BufRead as _, IsTerminal as _, Write as _};
use std::path::Path;
use std::time::{Duration, Instant};

use batonly_connector::daemon::reverify::{self, ReverifyView, Stage};
use batonly_connector::daemon::{self, CommandOutcome, CommandState};
use batonly_core::grant::Grant;
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay_client::device_dir::DataDir;
use serde_json::{Value, json};

use crate::commands::{clean, clean_name, print_json};
use crate::exit;
use crate::pair::check_words::{self, fill};

/// How the command starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// `pair verify <peer>`: B's user asks.
    Start,
    /// `pair confirm <peer>`: re-check a rotated key (B's user asks).
    Confirm,
    /// `pair verify --respond <peer>`: answer the peer's request.
    Respond,
}

/// The longest a re-verification can run here: the 15-minute windows of
/// both sides, plus margin.
const LIMIT: Duration = Duration::from_mins(32);

/// How long one command may wait for the connector.
const COMMAND_WAIT: Duration = Duration::from_secs(30);

fn fail(msg: &str) -> u8 {
    eprintln!("error: {}", crate::commands::clean_line(msg));
    exit::NOT_DONE
}

/// Ask a yes/no question at the terminal. `false` unless the answer is yes;
/// the end of input is no.
fn ask(question: &str) -> bool {
    eprint!("{question} [y/N] ");
    let _ = io::stderr().flush();
    let mut line = String::new();
    match io::stdin().lock().read_line(&mut line) {
        Ok(0) | Err(_) => false,
        Ok(_) => matches!(line.trim(), "y" | "Y" | "yes" | "Yes"),
    }
}

/// Run one command on the connector and return its result.
fn command(rt: &tokio::runtime::Runtime, dir: &Path, body: &Value) -> Result<Value, String> {
    match rt.block_on(crate::queue::submit(dir, body, COMMAND_WAIT)) {
        Ok(CommandOutcome::Done(v)) if v["ok"] == true => Ok(v),
        Ok(CommandOutcome::Done(v)) => Err(crate::commands::refusal_line(&v)),
        Ok(CommandOutcome::Queued(st)) => Err(crate::connector::still_queued(st).to_owned()),
        Err(e) => Err(e.to_string()),
    }
}

/// `pair verify`, `pair verify --respond` or `pair confirm` on B's side.
#[allow(clippy::too_many_lines)] // one loop over the session's stages
pub fn verify(dir: &Path, query: &str, mode: Mode, wait: u64, json: bool) -> u8 {
    let rec = match DataDir::new(dir).find_peer(query) {
        Ok(p) => p.record,
        Err(e) => return fail(&e.to_string()),
    };
    let peer: DeviceId = rec.device_id.clone();
    let name = rec
        .name
        .as_deref()
        .map_or_else(|| peer.to_string(), clean_name);
    if mode == Mode::Confirm
        && !reverify::pending_rotations(dir)
            .unwrap_or_default()
            .contains(&peer)
    {
        return fail(&format!("{peer} is not waiting for a safety code re-check"));
    }
    // From "sent" on, a device key change of this computer lets no other
    // program answer as its old ID (#279, R2-1): nothing is asked of the
    // connector. (Inert without a key change.)
    if mode == Mode::Respond
        && let Some((_, why)) = batonly_client::pairing::rotation_sent_refusal(
            &DataDir::new(dir),
            "answer the re-verification",
        )
    {
        return fail(&why);
    }
    // A person answers, at a terminal: never a script or a pipe.
    if !(io::stdin().is_terminal() && io::stderr().is_terminal()) {
        return fail(
            "a re-verification is answered by a person at a terminal: run this in a terminal (its input and error output must both be a terminal), not from a script or a pipe",
        );
    }
    if !daemon::is_running(dir) {
        return fail(
            "the connector is not running; a re-verification needs it online (`batonly connector run`), then run this again",
        );
    }
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return fail(&format!("could not start: {e}")),
    };
    let start_op = match mode {
        Mode::Start => Some(reverify::OP_START),
        Mode::Confirm => Some("peer.confirm"),
        Mode::Respond => None,
    };
    let mut ours: Option<String> = None;
    if let Some(op) = start_op {
        match command(&rt, dir, &json!({"op": op, "peer": peer})) {
            // Re-verified earlier, its grant now re-issued: nothing to compare.
            Ok(v) if v["view"].is_null() => {
                if json {
                    print_json(&v);
                } else {
                    println!("{name} was re-verified earlier; its rotation is finished.");
                    if let Ok(g) = Grant::from_value(&v["grant"]) {
                        println!("Its grant was re-issued to the new key:");
                        crate::connector::print_grant(
                            &g,
                            crate::connector::wall_clock_ceiling(dir),
                        );
                    }
                }
                return exit::DONE;
            }
            Ok(v) => ours = v["view"]["session"].as_str().map(str::to_owned),
            Err(e) => return fail(&e),
        }
        if !json {
            eprintln!("{}", fill(check_words::ASKING, &name, ""));
        }
    }
    let started = Instant::now();
    let prompt_until = started + Duration::from_secs(wait);
    let mut asked: Option<String> = None;
    let mut compared: Option<String> = None;
    let mut grant: Option<Grant> = None;
    let mut grant_error: Option<String> = None;
    let view = loop {
        if started.elapsed() > LIMIT {
            return fail("the re-verification did not finish");
        }
        let v = match reverify::view(dir, &peer) {
            Ok(v) => v,
            Err(e) => return fail(&e.to_string()),
        };
        // A view from before this command (an earlier session) says
        // nothing yet, except a pending request when answering one.
        let current = v.filter(|v| match (&ours, mode) {
            (Some(s), _) => &v.session == s || v.stage == Stage::Prompt,
            (None, _) => v.stage == Stage::Prompt || asked.as_deref() == Some(v.session.as_str()),
        });
        match current {
            None if mode == Mode::Respond && asked.is_none() => {
                if Instant::now() >= prompt_until {
                    return fail(&format!(
                        "no re-verification request from {name} is waiting (see `batonly pair list`)"
                    ));
                }
            }
            None => {}
            Some(v) => match &v.stage {
                Stage::Prompt if asked.as_deref() != Some(v.session.as_str()) => {
                    asked = Some(v.session.clone());
                    if mode != Mode::Respond {
                        eprintln!("{}", fill(check_words::BOTH_STARTED, &name, ""));
                    }
                    ours = Some(v.session.clone());
                    eprintln!();
                    eprintln!("{}", fill(check_words::ASKS, &name, ""));
                    if rec.own_device {
                        eprintln!("{}", fill(check_words::OWN_MARKED, &name, ""));
                    }
                    let yes = ask(&fill(check_words::WITH_YOU, &name, ""));
                    let body = json!({
                        "op": reverify::OP_RESPOND, "peer": peer,
                        "session": v.session, "accept": yes,
                    });
                    if let Err(e) = command(&rt, dir, &body) {
                        return fail(&e);
                    }
                }
                Stage::Compare { words, .. } if compared.as_deref() != Some(v.session.as_str()) => {
                    compared = Some(v.session.clone());
                    eprintln!();
                    let id_text = peer.to_string();
                    eprintln!("{}", fill(check_words::HEADING, &name, &id_text));
                    eprintln!("{}", fill(check_words::DEVICE_ID, &name, &id_text));
                    eprintln!("{}{}", check_words::WORDS, words.join(" "));
                    if rec.own_device {
                        eprintln!("{}", fill(check_words::OWN_MARKED, &name, ""));
                    }
                    let matched = ask(check_words::SAME);
                    let body = json!({
                        "op": reverify::OP_DECIDE, "peer": peer, "session": v.session,
                        "matched": matched, "words": words,
                    });
                    match command(&rt, dir, &body) {
                        Ok(r) => {
                            grant = Grant::from_value(&r["grant"]).ok();
                            grant_error = r["grant_error"].as_str().map(str::to_owned);
                        }
                        Err(e) => return fail(&e),
                    }
                }
                Stage::Done { .. } => break v,
                _ => {}
            },
        }
        std::thread::sleep(Duration::from_millis(250));
    };
    finish(
        dir,
        &view,
        &name,
        grant.as_ref(),
        grant_error.as_deref(),
        json,
    )
}

fn finish(
    dir: &Path,
    view: &ReverifyView,
    name: &str,
    grant: Option<&Grant>,
    grant_error: Option<&str>,
    json: bool,
) -> u8 {
    let Stage::Done {
        outcome, message, ..
    } = &view.stage
    else {
        return exit::NOT_DONE;
    };
    if json {
        let mut v = serde_json::to_value(view).unwrap_or(Value::Null);
        if let Some(g) = grant {
            v["grant"] = g.to_value();
        }
        print_json(&v);
    } else {
        println!("{}", clean(message));
        if let Some(w) = &view.peer_warning {
            println!("WARNING: {}", clean(w));
        }
        if let Some(g) = grant {
            println!("Its grant was re-issued to the new key:");
            crate::connector::print_grant(g, crate::connector::wall_clock_ceiling(dir));
        }
        if let Some(e) = grant_error {
            println!(
                "Re-issuing its grant failed ({}); the connector retries on its own.",
                clean(e)
            );
        }
        // B's user said the words don't match: how to end the pair.
        if outcome == "mismatch" && matches!(view.stage, Stage::Done { by_peer: false, .. }) {
            println!(
                "{}",
                fill(check_words::REMOVE_INSTEAD, name, &view.peer.to_string())
            );
        }
    }
    if outcome == "match" && view.peer_warning.is_none() {
        exit::DONE
    } else {
        exit::NOT_DONE
    }
}

/// B's side of `pair list`: rotated keys waiting for a re-check, and the
/// re-verification views (empty off B's computer).
pub fn status(dir: &Path, b_side: bool) -> (Vec<DeviceId>, Vec<ReverifyView>) {
    if !b_side {
        return (Vec::new(), Vec::new());
    }
    (
        reverify::pending_rotations(dir).unwrap_or_default(),
        reverify::views(dir).unwrap_or_default(),
    )
}

/// `pair list`'s line for a request from `peer` waiting for B's user.
pub fn print_pending(views: &[ReverifyView], peer: &DeviceId) {
    if let Some(v) = views
        .iter()
        .find(|v| &v.peer == peer && v.stage == Stage::Prompt)
    {
        println!(
            "  PENDING: asks to re-verify the pair (since {}). If its user is with you: `batonly pair verify --respond {peer}`",
            v.at
        );
    }
}

/// How long `pair remove` waits for the relay to take the `pair.remove`.
const TOLD_WAIT: Duration = Duration::from_secs(10);

/// Said once when a removal starts ending the friend's copy of the agent
/// (Dee, 17 Dec, C100): it can take a minute or two. No name.
const COPY_STEP_LINE: &str = "Removing the friend's copy of your agent and erasing their cards. This can take a minute or two.";

/// `batonly pair remove <peer>` on B's computer: unpair it through the
/// running connector, which revokes its grant, sends it `pair.remove` and
/// forgets it (pin, own-device mark, relay allowlist). A person at a
/// terminal confirms first, unless `yes`. With the connector stopped
/// nothing is changed: it says how to go on.
#[allow(clippy::too_many_lines)] // one flow: confirm, unpair, report
pub fn remove(dir: &Path, query: &str, yes: bool, wait: u64, json: bool) -> u8 {
    // The pin shown here is the one the connector unpairs, or nothing.
    let (peer, name, pinned) = match DataDir::new(dir).find_peer(query) {
        Ok(p) => {
            let name = p
                .record
                .name
                .as_deref()
                .map_or_else(|| p.record.device_id.to_string(), clean_name);
            (p.record.device_id.clone(), name, Some(p))
        }
        // A full device ID with no peer file still goes to the connector:
        // it may hold the pin in memory, or have an unpairing of it to
        // finish. One whose file can't be read is refused (it is never "no
        // pin"): nothing is changed.
        Err(e) => match query.trim().parse::<DeviceId>() {
            Ok(id) => match DataDir::new(dir).load_peer(&id) {
                Ok(None) => {
                    eprintln!(
                        "note: {}\nAsking the connector to unpair {id} anyway.",
                        crate::commands::clean_line(&e.to_string())
                    );
                    let shown = id.to_string();
                    (id, shown, None)
                }
                Ok(Some(_)) => return fail(&e.to_string()),
                Err(read) => {
                    return fail(&format!(
                        "the pairing record of {id} can't be read ({read}); nothing was changed. `batonly grant revoke {id}` stops sharing with it now"
                    ));
                }
            },
            Err(_) => return fail(&e.to_string()),
        },
    };
    if !daemon::is_running(dir) {
        return fail(&format!(
            "the connector is not running, and unpairing needs it: it revokes the grant of {name}, tells it, and takes it off the relay allowlist. \
             Start it (`batonly connector run`, or `batonly connector service install`), then run this again. \
             To stop sharing with {name} now and stay paired, run `batonly grant revoke {peer}` (done as the connector starts)"
        ));
    }
    if !yes {
        if !(io::stdin().is_terminal() && io::stderr().is_terminal()) {
            return fail(
                "unpairing asks first, at a terminal; to unpair without being asked, add --yes",
            );
        }
        eprintln!("Unpair {name} ({peer})?");
        eprintln!("  - Its grant is revoked and its open tasks end.");
        eprintln!("  - It is told, and forgotten on this computer.");
        eprintln!("  - To work with it again, you pair again.");
        eprintln!(
            "To stop sharing for now and stay paired, use `batonly grant revoke {peer}` instead."
        );
        if !ask("Unpair it?") {
            eprintln!("Not unpaired.");
            return exit::NOT_DONE;
        }
    }
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return fail(&format!("could not start: {e}")),
    };
    let body = daemon::unpair_command(&peer, pinned.as_ref());
    let asked_at_ms = Timestamp::now().unix_millis();
    let submitted = rt.block_on(async {
        // C100 (Dee, 17 Dec): once, when the removal starts ending the
        // friend's copy of the agent (a removal without a copy says nothing).
        let copy_step = async {
            loop {
                tokio::time::sleep(Duration::from_millis(300)).await;
                if daemon::unpair_copy_step_started(dir, &peer, asked_at_ms).unwrap_or(false) {
                    eprintln!("{COPY_STEP_LINE}");
                    return std::future::pending::<()>().await;
                }
            }
        };
        tokio::select! {
            r = crate::queue::submit_observed(
                dir,
                &body,
                Duration::from_secs(wait),
                crate::connector::progress,
            ) => r,
            () = copy_step => unreachable!("the copy step never ends"),
        }
    });
    let v = match submitted {
        Ok(CommandOutcome::Done(v)) if v["ok"] == true => v,
        Ok(CommandOutcome::Done(v)) => {
            return fail(&crate::commands::refusal_line(&v));
        }
        Ok(CommandOutcome::Queued(st)) => {
            let mins = daemon::UNPAIR_MAX_AGE_MS / 60_000;
            let now = match st {
                CommandState::NotRunning => "the connector stopped before it got to it",
                CommandState::Starting => "the connector is still starting",
                CommandState::Waiting | CommandState::Running => "the connector is busy with it",
            };
            eprintln!(
                "{name} is not unpaired yet: {now}. If the connector does it within {mins} minutes of now, it is done then; \
                 otherwise the request lapses and nothing is changed (check with `batonly pair list`, and run this again)."
            );
            return exit::NOT_DONE;
        }
        Err(e) => return fail(&e.to_string()),
    };
    let outcome = v["outcome"].as_str().unwrap_or("");
    let queued = v["queued"] == true;
    // How far it got: whether the relay took the `pair.remove`, and
    // whether the device is off the relay allowlist yet.
    // Nothing to wait for when the message was never sealed.
    let progress = v["envelope"]
        .as_str()
        .filter(|_| outcome == "unpaired" && queued)
        .and_then(|id| {
            let until = Instant::now() + TOLD_WAIT;
            loop {
                let p = daemon::unpair_progress(dir, &peer, id).ok();
                let settled =
                    p.is_some_and(|p| p.delivery != daemon::Delivery::Waiting && p.off_allowlist);
                if settled || p.is_none() || Instant::now() >= until {
                    break p;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        });
    let told = progress.is_some_and(|p| p.delivery == daemon::Delivery::Taken);
    let off_allowlist = progress.is_some_and(|p| p.off_allowlist);
    if json {
        print_json(&json!({
            "peer": peer,
            "outcome": outcome,
            "revoked": v["revoked"],
            "queued": queued,
            "retrying": v["retrying"] == true,
            "told": told,
            "off_allowlist": off_allowlist,
            "rotation": v["rotation"] == true,
        }));
        // Paired again after the request: nothing was changed.
        return if outcome == "paired_again" && v["envelope"].is_null() {
            exit::NOT_DONE
        } else {
            exit::DONE
        };
    }
    match outcome {
        "not_paired" => {
            println!("{name} is not paired.");
            return exit::DONE;
        }
        "paired_again" if v["envelope"].is_null() => {
            println!(
                "Not unpaired: {name} was paired again after you asked, so nothing was changed. To unpair the new pair, run this again."
            );
            return exit::NOT_DONE;
        }
        _ => {}
    }
    if v["revoked"].is_string() {
        println!("Unpaired {name}. Its grant was revoked and its open tasks were ended.");
    } else {
        println!("Unpaired {name}. It had no grant to revoke.");
    }
    if v["rotation"] == true {
        println!(
            "Its new device key is forgotten, and nothing of its old key's grant is re-issued."
        );
    }
    if outcome == "paired_again" {
        println!(
            "It was paired again while this ran: that new pair is kept, without a grant (`batonly grant issue` shares with it), and it was told nothing."
        );
        return exit::DONE;
    }
    match progress.map(|p| p.delivery) {
        Some(daemon::Delivery::Taken) => println!("It was told."),
        Some(daemon::Delivery::GivenUp) => println!(
            "It was not told: the message was given up (it may have unpaired this computer too). Ask its user to remove this computer on their side."
        ),
        _ if queued || v["retrying"] == true => println!(
            "It isn't told yet (the relay hasn't taken the message); the connector keeps trying while it runs, for up to 7 days."
        ),
        _ => println!(
            "It could not be told (nothing can be sent to it now); ask its user to remove this computer on their side."
        ),
    }
    if off_allowlist {
        println!("It is off this computer's relay allowlist.");
    } else {
        println!(
            "It comes off this computer's relay allowlist the next time the connector reaches the relay."
        );
    }
    println!("To work with it again, pair again (`batonly pair show`).");
    exit::DONE
}

#[cfg(test)]
#[path = "pair_b_copy_step_tests.rs"]
mod copy_step_tests;
