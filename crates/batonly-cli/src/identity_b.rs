//! `batonly identity` on B's computer: the connector replacing its own
//! device key after a suspected compromise (#279, PR 4a; the plan is
//! `docs/protocol/provider-key-rotation.md`). A's side is [`crate::identity`].
//!
//! The steps are the running connector's ([`batonly_connector::daemon::
//! own_rotation`]); this is its command line, through the connector's
//! command queue ([`batonly_connector::daemon::own_rotation_ctl`]). None of
//! it is sent unless a connector runs, since it holds the keys.
//!
//! - `identity rotate` asks, at a terminal, for a code it shows only after
//!   saying what the change does, begins the key change and follows it for
//!   a while. With one under way it follows that one, with no question.
//!   `--resume` only follows one and never starts one.
//! - `identity rotation` shows where it is, the requesters it waits for and
//!   the record of the last one.
//! - `identity exclude <peer>` stops waiting for a requester (asks at a
//!   terminal). Only before the relay took the notice for it; after that
//!   the way out is `batonly pair remove`.
//! - `identity discard` throws a key change away while nothing was sent.
//! - `identity notices` lists the requesters that may still trust the old
//!   key, and the old IDs the relay did not wipe.
//!
//! Closed by default, as on A's side: starting a key change and not waiting
//! for a requester need a person at a terminal who types back a four-digit
//! code ([`crate::own_confirm`]); no option, variable or setting skips it.
//! The terminal user's name goes into the key change's record. Nothing
//! here prints a key; everything shown from the connector is cleaned of
//! control characters first.
//!
//! Exit codes: 0 done; 1 under way, not finished (it waits for the relay or
//! for a requester, or this run stopped following: run it again); 2
//! refused, not confirmed, or bad arguments.

use std::fmt::Write as _;
use std::path::Path;
use std::time::{Duration, Instant};

use batonly_connector::daemon::{self, CommandOutcome, own_rotation::OLD_ID_NOT_PURGED};
use batonly_core::crypto::DeviceIdentity;
use batonly_core::log::untrusted;
use batonly_core::types::DeviceId;
use batonly_relay_client::device_dir::DataDir;
use serde_json::{Value, json};

use crate::commands::{clean_line, print_json, refusal_line};
use crate::connector::{WAIT_SECS, progress};
use crate::exit;
use crate::identity::{IdentityCommand, NEEDS_PERSON};
use crate::own_confirm;

/// How long one `identity rotate` follows the key change before it stops
/// (the connector goes on by itself).
const FOLLOW_FOR: Duration = Duration::from_secs(120);

/// How often the status is read while following.
const POLL_EVERY: Duration = Duration::from_secs(2);

/// What the user is told before a key change starts.
const ROTATE_FACTS: [&str; 6] = [
    "Use this only when you think this computer's connector key was copied. The connector gets a new device ID.",
    "The connector stops serving from the moment the change is sent: open tasks end with `provider_key_rotated`, and no task or grant change is accepted until the change is finished.",
    "Every paired requester is sent the change. Each one stops trusting this device until its user re-checks the safety code with you (both present or on a call).",
    "Every grant you issued is revoked and issued again under the new device ID, when the connector starts on the new key.",
    "The connector stops once the key is replaced. As a service it starts again in about 30 seconds; otherwise you start it again.",
    "Once the change is sent to any requester, it can't be undone or thrown away; it only goes forward.",
];

/// What the connector says, as a line for standard error.
const NOT_RUNNING: &str = "the connector is not running, and this needs it (it holds the device key): start it (`batonly connector run`, or `batonly connector service install`), then run this again. Nothing was changed";

/// Print a failure: `--json` prints `{"code", "message"}` on standard
/// output, as the A side does; otherwise one line on standard error.
fn refuse(code: &str, message: &str, json: bool) -> u8 {
    if json {
        print_json(&json!({"code": code, "message": clean_line(message)}));
    } else {
        eprintln!("error: {}", clean_line(message));
    }
    exit::USAGE
}

/// A refusal the connector sent, as the same.
fn refused(v: &Value, json: bool) -> u8 {
    if json {
        print_json(v);
    } else {
        eprintln!("error: {}", refusal_line(v));
    }
    exit::USAGE
}

/// B's side of `batonly identity <command>`.
pub fn run(dir: &Path, command: IdentityCommand, json: bool) -> u8 {
    match command {
        IdentityCommand::Rotate { resume, relay } => {
            if relay.is_some() {
                return refuse(
                    "error",
                    "--relay is for the computer you send from: the connector uses its own relay",
                    json,
                );
            }
            with_runtime(json, |rt| rotate(rt, dir, resume, json))
        }
        IdentityCommand::Rotation => with_runtime(json, |rt| rotation(rt, dir, json)),
        IdentityCommand::Exclude { peer } => {
            // A person, before anything is sent or asked.
            if !own_confirm::person_at_terminal() {
                return refuse("needs_terminal", NEEDS_PERSON, json);
            }
            with_runtime(json, |rt| exclude(rt, dir, &peer, json))
        }
        IdentityCommand::Discard => with_runtime(json, |rt| discard(rt, dir, json)),
        IdentityCommand::Notices { dismiss } => {
            if dismiss.is_some() {
                return refuse(
                    "error",
                    "--dismiss is for the computer you send from: a computer that shares has no notices to dismiss; a device that may still trust the old key stays listed until you unpair it (`batonly pair remove`)",
                    json,
                );
            }
            with_runtime(json, |rt| notices(rt, dir, json))
        }
    }
}

fn with_runtime(json: bool, f: impl FnOnce(&tokio::runtime::Runtime) -> u8) -> u8 {
    match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => f(&rt),
        Err(e) => refuse("error", &format!("could not start: {e}"), json),
    }
}

/// Send one op to the running connector and wait for its answer; `Err` is
/// the exit code, with the failure already printed.
fn ask(rt: &tokio::runtime::Runtime, dir: &Path, body: &Value, json: bool) -> Result<Value, u8> {
    if !daemon::is_running(dir) {
        return Err(refuse("connector_not_running", NOT_RUNNING, json));
    }
    match rt.block_on(crate::queue::submit_observed(
        dir,
        body,
        Duration::from_secs(WAIT_SECS),
        progress,
    )) {
        Ok(CommandOutcome::Done(v)) if v["ok"] == true => Ok(v),
        Ok(CommandOutcome::Done(v)) => Err(refused(&v, json)),
        Ok(CommandOutcome::Queued(st)) => {
            eprintln!("{}", crate::connector::still_queued(st));
            Err(exit::NOT_DONE)
        }
        Err(e) => Err(refuse("error", &e.to_string(), json)),
    }
}

/// A paired device as one phrase: its device ID, and the name it chose
/// (quoted and escaped: the other device wrote it) when it has one. Found by
/// device ID only.
fn peer_name(dir: &Path, device: &str) -> String {
    match DataDir::new(dir)
        .load_peers()
        .0
        .into_iter()
        .find(|p| p.record.device_id.as_str() == device)
        .and_then(|p| p.record.name)
    {
        Some(n) => format!("{} ({})", untrusted(&n), clean_line(device)),
        None => format!("the device {}", clean_line(device)),
    }
}

/// Who confirmed, for the record: the terminal's user.
fn terminal_user() -> String {
    let who = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_default();
    let who = clean_line(&who);
    if who.is_empty() {
        "the terminal user".to_owned()
    } else {
        format!("terminal user {who}")
    }
}

/// Whether a key change is under way (not yet promoted) in `v`.
fn under_way(v: &Value) -> bool {
    v["rotation"].is_object() && v["rotation"]["phase"] != "promoted"
}

/// What a phase means, for one line.
fn phase_text(phase: &str) -> &'static str {
    match phase {
        "preparing" => "registering the new device ID and allowing the requesters under it",
        "ready_to_send" => "ready: about to stop serving and send the change",
        "stopping_serving" => "serving is stopped; waiting for open work to end",
        "sending" => "sending the change; the relay has not taken it for every requester",
        "draining" => "the relay took every notice; reading the old mailbox to its end",
        "switching" => "switching to the new key",
        "final_check" => "making the last check before the switch",
        "closing_old_session" => "closing the old device ID's session",
        "wiping_old_id" => "wiping the old device ID on the relay",
        "promoting" => "making the new key the device key",
        "promoted" => "done: the new key is the device key",
        _ => "under way",
    }
}

/// One requester's line.
fn peer_line(dir: &Path, p: &Value) -> String {
    let who = peer_name(dir, p["peer"].as_str().unwrap_or("?"));
    let what = if p["excluded"] == true {
        "rotating without it"
    } else if p["refused_unknown"] == true {
        "the relay did not take the change: it may have taken another key change first (compare words with its user)"
    } else if p["accepted"] == true {
        "the relay took the change"
    } else if p["queued"] == true {
        "waiting for the relay to take the change"
    } else if p["allowed"] == true {
        "to be sent the change"
    } else {
        "not allowed under the new device ID yet"
    };
    format!("  {who}: {what}")
}

/// The text of a key change.
fn rotation_text(dir: &Path, r: &Value) -> String {
    let mut s = format!(
        "Device key change: {}\n  old device ID: {}\n  new device ID: {}\n",
        phase_text(r["phase"].as_str().unwrap_or("")),
        clean_line(r["old"].as_str().unwrap_or("?")),
        clean_line(r["new"].as_str().unwrap_or("?")),
    );
    for p in r["peers"].as_array().map_or(&[][..], Vec::as_slice) {
        s.push_str(&peer_line(dir, p));
        s.push('\n');
    }
    for w in r["waiting_for"].as_array().map_or(&[][..], Vec::as_slice) {
        let who = peer_name(dir, w.as_str().unwrap_or("?"));
        let can = r["peers"]
            .as_array()
            .and_then(|a| a.iter().find(|p| p["peer"] == *w))
            .is_some_and(|p| p["can_exclude"] == true);
        let _ = writeln!(
            s,
            "The connector is serving no one: waiting for {who}. {}",
            if can {
                "To go on without it: `batonly identity exclude <device ID>`, or unpair it with `batonly pair remove`."
            } else {
                "The relay already took the change for it, so only `batonly pair remove` ends the wait."
            }
        );
    }
    if r["old_id_not_purged"] == true {
        let _ = writeln!(s, "{}", clean_line(OLD_ID_NOT_PURGED));
    }
    s
}

/// The record of the last key change.
fn record_text(dir: &Path, rec: &Value) -> String {
    let mut s = format!(
        "Last key change:\n  old device ID: {}\n  new device ID: {}\n  at (unix ms): {}\n  confirmed by: {}\n  old ID wipe: {}\n",
        clean_line(rec["old"].as_str().unwrap_or("?")),
        clean_line(rec["new"].as_str().unwrap_or("?")),
        rec["at"].as_i64().unwrap_or(0),
        clean_line(rec["confirmed_by"].as_str().unwrap_or("not recorded")),
        clean_line(rec["wipe"].as_str().unwrap_or("?")),
    );
    for p in rec["peers"].as_array().map_or(&[][..], Vec::as_slice) {
        if let [id, outcome] = p.as_array().map_or(&[][..], Vec::as_slice) {
            let _ = writeln!(
                s,
                "  {}: {}",
                peer_name(dir, id.as_str().unwrap_or("?")),
                clean_line(outcome.as_str().unwrap_or("?"))
            );
        }
    }
    let n = rec["grants"].as_array().map_or(0, Vec::len);
    if n > 0 {
        let _ = writeln!(s, "  grants replaced: {n}");
    }
    s
}

fn rotation(rt: &tokio::runtime::Runtime, dir: &Path, json: bool) -> u8 {
    let v = match ask(
        rt,
        dir,
        &json!({"op": daemon::own_rotation_ctl::OP_ROTATION}),
        json,
    ) {
        Ok(v) => v,
        Err(code) => return code,
    };
    if json {
        print_json(&v);
        return exit::DONE;
    }
    if v["rotation"].is_object() {
        print!("{}", rotation_text(dir, &v["rotation"]));
    } else {
        println!("No device key change is under way.");
    }
    if v["record"].is_object() {
        print!("{}", record_text(dir, &v["record"]));
    }
    exit::DONE
}

fn notices(rt: &tokio::runtime::Runtime, dir: &Path, json: bool) -> u8 {
    let v = match ask(
        rt,
        dir,
        &json!({"op": daemon::own_rotation_ctl::OP_ROTATION}),
        json,
    ) {
        Ok(v) => v,
        Err(code) => return code,
    };
    // Requesters that may still trust the old key: the relay did not take
    // the change for them, in the last record or in the one under way.
    let mut refused_ids: Vec<String> = Vec::new();
    for p in v["rotation"]["peers"]
        .as_array()
        .map_or(&[][..], Vec::as_slice)
    {
        if p["refused_unknown"] == true || p["excluded"] == true {
            refused_ids.extend(p["peer"].as_str().map(str::to_owned));
        }
    }
    for p in v["record"]["peers"]
        .as_array()
        .map_or(&[][..], Vec::as_slice)
    {
        if let [id, outcome] = p.as_array().map_or(&[][..], Vec::as_slice)
            && matches!(outcome.as_str(), Some("excluded" | "refused_unknown"))
        {
            refused_ids.extend(id.as_str().map(str::to_owned));
        }
    }
    refused_ids.sort();
    refused_ids.dedup();
    let not_purged = v["old_ids_not_purged"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    if json {
        print_json(&json!({
            "may_trust_old_key": refused_ids,
            "old_ids_not_purged": not_purged,
        }));
        return exit::DONE;
    }
    if refused_ids.is_empty() && not_purged.is_empty() {
        println!("No paired requester is known to trust the old device key.");
        return exit::DONE;
    }
    for id in &refused_ids {
        println!(
            "{} may still trust the old device key: ask its user to remove this device, then pair again.",
            peer_name(dir, id)
        );
    }
    for id in not_purged {
        println!(
            "The old device ID {} was not wiped on the relay. {}",
            clean_line(id.as_str().unwrap_or("?")),
            clean_line(OLD_ID_NOT_PURGED)
        );
    }
    exit::DONE
}

fn discard(rt: &tokio::runtime::Runtime, dir: &Path, json: bool) -> u8 {
    let v = match ask(
        rt,
        dir,
        &json!({"op": daemon::own_rotation_ctl::OP_DISCARD}),
        json,
    ) {
        Ok(v) => v,
        Err(code) => return code,
    };
    if json {
        print_json(&v);
    } else {
        println!(
            "The key change was thrown away. Nothing was sent, and the connector serves again."
        );
    }
    exit::DONE
}

/// The peer of the rotation `r` (the connector's `identity.rotation` view)
/// that `query` names: its full device ID, or the start of it (at least 4
/// characters) that only one peer of the rotation has. Never its name: the
/// other device chose it.
fn rotation_peer<'a>(r: &'a Value, query: &str) -> Result<&'a Value, String> {
    let q = query.trim();
    let all = r["peers"].as_array().map_or(&[][..], Vec::as_slice);
    let hits: Vec<&Value> = all
        .iter()
        .filter(|p| {
            p["peer"]
                .as_str()
                .is_some_and(|id| id == q || (q.len() >= 4 && id.starts_with(q)))
        })
        .collect();
    match hits.as_slice() {
        [one] => Ok(one),
        [] => Err(format!(
            "no device of this key change has the device ID {}; name it by its device ID (or the start of it) from `batonly identity rotation`, not by its name",
            untrusted(q)
        )),
        _ => Err(format!(
            "{} is the start of more than one device's ID; use more of it",
            untrusted(q)
        )),
    }
}

fn exclude(rt: &tokio::runtime::Runtime, dir: &Path, query: &str, json: bool) -> u8 {
    let q = json!({"op": daemon::own_rotation_ctl::OP_ROTATION});
    let view = match ask(rt, dir, &q, json) {
        Ok(v) => v,
        Err(code) => return code,
    };
    if !under_way(&view) {
        return refuse(
            "no_rotation",
            "no device key change is under way; there is nothing to stop waiting for",
            json,
        );
    }
    let found = match rotation_peer(&view["rotation"], query) {
        Ok(p) => p,
        Err(e) => return refuse("not_a_rotation_peer", &e, json),
    };
    let Some(peer) = found["peer"]
        .as_str()
        .and_then(|p| p.parse::<DeviceId>().ok())
    else {
        return refuse(
            "error",
            "the connector named a device ID that is not one",
            json,
        );
    };
    let who = peer_name(dir, peer.as_str());
    if found["can_exclude"] != true {
        let why = if found["excluded"] == true {
            "the key change is not waiting for it any more"
        } else {
            "the relay already took the change for it, so only `batonly pair remove` ends the wait"
        };
        return refuse("not_waiting", &format!("{who}: {why}"), json);
    }
    eprintln!();
    eprintln!("Rotate the device key without {who}?");
    eprintln!(
        "  The relay has not taken the change for it, so it may be cut off from this device (the two pair again), and it may still trust the old key: whoever has the old key could still reach it as this device until its user removes this device there."
    );
    eprintln!();
    own_confirm::discard_typed_ahead();
    let code = own_confirm::fresh_code();
    eprint!("Rotate without it? Type {code} to confirm, anything else to cancel: ");
    if !own_confirm::read_answer().is_some_and(|l| own_confirm::own_confirmed(&l, Some(&code))) {
        return not_confirmed(json);
    }
    let body = json!({"op": daemon::own_rotation_ctl::OP_EXCLUDE, "peer": peer});
    match ask(rt, dir, &body, json) {
        Ok(v) => {
            if json {
                print_json(&v);
            } else {
                println!("Not waiting for {who} any more.");
            }
            exit::DONE
        }
        Err(code) => code,
    }
}

fn not_confirmed(json: bool) -> u8 {
    if json {
        print_json(&json!({"code": "not_confirmed", "message": "not confirmed; nothing changed"}));
    } else {
        eprintln!("Not confirmed. Nothing changed.");
    }
    exit::USAGE
}

/// Say what a key change does, list the paired requesters, ask for a code
/// shown only now. Whether the person typed it back.
fn confirm_start(dir: &Path) -> bool {
    let (peers, warnings) = DataDir::new(dir).load_peers();
    eprintln!();
    eprintln!("Replace this connector's device key?");
    eprintln!();
    for (i, fact) in ROTATE_FACTS.iter().enumerate() {
        eprintln!("{}. {fact}", i + 1);
    }
    eprintln!();
    if peers.is_empty() {
        eprintln!("No requester is sent the change (none is paired).");
    } else {
        eprintln!("Sent to:");
        for p in &peers {
            eprintln!("  {}", peer_name(dir, p.record.device_id.as_str()));
        }
    }
    for w in &warnings {
        eprintln!(
            "  A pairing record can't be read ({}): the key change waits for it until it reads, or until you unpair it or rotate without it.",
            clean_line(w)
        );
    }
    eprintln!();
    own_confirm::discard_typed_ahead();
    let code = own_confirm::fresh_code();
    eprint!(
        "Replace this connector's device key? Type {code} to confirm, anything else to cancel: "
    );
    own_confirm::read_answer().is_some_and(|l| own_confirm::own_confirmed(&l, Some(&code)))
}

/// Whether the key store now holds `new` as the device key.
fn key_is(dir: &Path, new: &str) -> bool {
    DataDir::new(dir)
        .key_store()
        .ok()
        .and_then(|ks| DeviceIdentity::stored_device_id(&ks).ok().flatten())
        .is_some_and(|id| id.as_str() == new)
}

/// What a stopped connector means for a key change that was following.
const STOPPED_TEXT: &str = "The connector has stopped; start it again to finish the key change. As a service it starts again in about 30 seconds (`batonly connector run` starts it by hand).";

fn rotate(rt: &tokio::runtime::Runtime, dir: &Path, resume: bool, json: bool) -> u8 {
    let q = json!({"op": daemon::own_rotation_ctl::OP_ROTATION});
    let before = match ask(rt, dir, &q, json) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let mut last = before;
    if !under_way(&last) {
        if resume {
            return refuse(
                "no_rotation",
                "no device key change is under way; nothing to carry on",
                json,
            );
        }
        // A person, before anything is sent.
        if !own_confirm::person_at_terminal() {
            return refuse("needs_terminal", NEEDS_PERSON, json);
        }
        if !confirm_start(dir) {
            return not_confirmed(json);
        }
        let body = json!({
            "op": daemon::own_rotation_ctl::OP_ROTATE,
            "confirmed_by": terminal_user(),
        });
        last = match ask(rt, dir, &body, json) {
            Ok(v) => v,
            Err(code) => return code,
        };
    }
    follow(rt, dir, last, json)
}

/// Follow the key change for [`FOLLOW_FOR`]: print each new phase, and stop
/// when it is made, when the connector stops, or at the time limit.
fn follow(rt: &tokio::runtime::Runtime, dir: &Path, mut last: Value, json: bool) -> u8 {
    let started = Instant::now();
    let new = last["rotation"]["new"].as_str().unwrap_or("").to_owned();
    let mut shown = String::new();
    loop {
        let phase = last["rotation"]["phase"].as_str().unwrap_or("").to_owned();
        if !json && phase != shown {
            eprintln!("{}", phase_text(&phase));
            shown.clone_from(&phase);
        }
        if phase == "promoted" || !daemon::is_running(dir) {
            // The connector exits to start on the new key.
            let wait_until = Instant::now() + Duration::from_secs(15);
            while daemon::is_running(dir) && Instant::now() < wait_until {
                std::thread::sleep(Duration::from_millis(500));
            }
            return finish(dir, &new, &last, json);
        }
        if started.elapsed() >= FOLLOW_FOR {
            break;
        }
        std::thread::sleep(POLL_EVERY);
        match rt.block_on(crate::queue::submit_observed(
            dir,
            &json!({"op": daemon::own_rotation_ctl::OP_ROTATION}),
            Duration::from_secs(WAIT_SECS),
            progress,
        )) {
            Ok(CommandOutcome::Done(v)) if v["ok"] == true => last = v,
            // The connector stopped between two reads: look again.
            _ if !daemon::is_running(dir) => {}
            Ok(CommandOutcome::Done(v)) => return refused(&v, json),
            _ => break,
        }
    }
    if json {
        print_json(&last);
    } else if last["rotation"].is_object() {
        print!("{}", rotation_text(dir, &last["rotation"]));
        eprintln!(
            "Not finished yet: the connector goes on by itself. Run `batonly identity rotation` to see where it is."
        );
    }
    exit::NOT_DONE
}

fn finish(dir: &Path, new: &str, last: &Value, json: bool) -> u8 {
    let made = !new.is_empty() && key_is(dir, new);
    if json {
        print_json(
            &json!({"key_changed": made, "connector_running": daemon::is_running(dir), "rotation": last["rotation"]}),
        );
    } else if made {
        println!(
            "The new device key is in place (device ID {}).",
            clean_line(new)
        );
        if !daemon::is_running(dir) {
            println!("{STOPPED_TEXT}");
        }
    } else {
        eprintln!(
            "{STOPPED_TEXT} The new key was not seen in the key store yet: run `batonly identity rotation` when it runs."
        );
    }
    if made { exit::DONE } else { exit::NOT_DONE }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 42 characters; a device ID is these and a last one of `A`, `E`, `I`
    /// or `Q` (43 in all).
    const A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const Z: &str = "Zq7Zq7Zq7Zq7Zq7Zq7Zq7Zq7Zq7Zq7Zq7Zq7Zq7Zq7";

    fn view() -> Value {
        json!({"peers": [
            {"peer": format!("{A}E"), "can_exclude": true},
            {"peer": format!("{A}I"), "can_exclude": false},
            {"peer": format!("{Z}E"), "can_exclude": true},
        ]})
    }

    /// A device ID or the start of it names a peer of the rotation; a name,
    /// a short start, an ambiguous start or a stranger does not.
    #[test]
    fn a_rotation_peer_is_named_by_device_id_only() {
        let v = view();
        // The fixtures are real device IDs, as `exclude` parses what the
        // view names before it asks for the code.
        for p in v["peers"].as_array().unwrap() {
            assert!(p["peer"].as_str().unwrap().parse::<DeviceId>().is_ok());
        }
        let full = format!("{A}E");
        let found = rotation_peer(&v, &full).unwrap();
        assert_eq!(found["peer"], full.as_str());
        assert!(found["peer"].as_str().unwrap().parse::<DeviceId>().is_ok());
        let by_start = rotation_peer(&v, " Zq7Z ").unwrap();
        assert_eq!(by_start["peer"], format!("{Z}E").as_str());
        assert_eq!(by_start["can_exclude"], true);
        // The start both the first two share: ambiguous.
        assert!(
            rotation_peer(&v, "AAAA")
                .unwrap_err()
                .contains("more than one")
        );
        // Fewer than 4 characters is no start.
        assert!(rotation_peer(&v, "Zq7").is_err());
        // A name another device chose names nothing.
        let e = rotation_peer(&v, "Alice").unwrap_err();
        assert!(e.contains("not by its name"), "{e}");
        assert!(rotation_peer(&json!({}), "AAAA").is_err());
    }
}
