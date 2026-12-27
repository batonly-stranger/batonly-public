//! `batonly connector own <peer>`: on B's computer, mark a paired device
//! as your own device, or withdraw that mark with `--clear` (Mode 3A;
//! [pairing.md § Own devices](../../../docs/protocol/pairing.md#own-devices),
//! [mode3.md § 14](../../../docs/protocol/mode3.md#14-mode-3a-own-devices-and-mode-3b-reserved)).
//!
//! **Marking needs a person.** The command shows what the mark allows
//! ([`confirmation`], the five facts of mode3.md § 14.3) and sets it only
//! after a yes typed at a terminal: both its input and its error output
//! must be one, so a script or a pipe can't answer. What was typed before
//! the question was on screen is discarded; where it can't be, the answer
//! is a four-digit number shown only then. No option, environment
//! variable or setting skips or answers the confirmation. The running
//! connector then sets the mark (`peer.own.set`), and refuses unless it
//! treats the pair as verified with the version 2 safety code and the
//! record is still the one shown here.
//!
//! **Withdrawing** needs no confirmation and no terminal. A running
//! connector does it (`peer.own.clear`: the pair's open Mode 3 tasks end
//! and its cards are sent again); with no connector running, the record is
//! saved without the mark here. Given a full device ID it works also when
//! the pair's record can't be read: the connector's store decides whether
//! the pair is held, and the withdrawal is applied there.
//!
//! All wording of this command is in this file, except the line said when
//! the answer does not confirm ([`NOT_MARKED`]), which `batonly pair own`
//! on A's computer says too. `batonly pair own` on B's computer runs this
//! command. The terminal check, the discarding of typed-ahead input, the
//! code and the answer check are shared with A's ([`crate::own_confirm`]).

use std::path::Path;
use std::time::Duration;

use batonly_connector::daemon::own_device::{self, ClearedBy, Refusal, Shown};
use batonly_connector::daemon::{self, CommandOutcome};
use batonly_core::pairing::PeerRecord;
use batonly_core::types::DeviceId;
use batonly_relay_client::device_dir::DataDir;
use serde_json::{Value, json};

use crate::commands::{clean_line, clean_name, print_json};
use crate::exit;
use crate::own_confirm::{
    NOT_MARKED, discard_typed_ahead, fresh_code, own_confirmed, person_at_terminal, read_answer,
};

/// Why marking refuses to run without a person at a terminal.
pub(crate) const NEEDS_PERSON: &str = "marking a device as your own needs a person at a terminal: run this in a terminal, with standard input and standard error not redirected. No option skips this confirmation";

/// The command, as the messages name it.
const COMMAND: &str = "batonly connector own";

/// What the confirmation says before a pair is marked: who the device is,
/// when its safety words were last compared, and the five facts of
/// mode3.md § 14.3 (whose device, what it allows, why it matters, both
/// devices separately, undoing it). `name` is the peer's name as pinned
/// (untrusted text, cleaned by the caller).
#[must_use]
pub(crate) fn confirmation(name: &str, record: &PeerRecord) -> String {
    let id = &record.device_id;
    format!(
        "Mark this device as your own device?\n\
         \n\
         Device:     {name}\n\
         Device ID:  {id}\n\
         Safety words last compared: {compared}\n\
         \n\
         1. Whose device. Only mark a device that is yours: one you own and control.\n   \
            Never mark a device that belongs to someone else, whoever asks and whatever the reason.\n\
         2. What it allows. Mode 3 between the two devices, once both have marked each other.\n   \
            The other device's agent then gets a sandbox on this computer: it runs its tools there and\n   \
            uses this computer's processor, memory, disk and the network destinations you approve.\n   \
            In the other direction, this computer's agent runs its tools in a sandbox on the other\n   \
            device, and the skill files approved for that agent are copied there.\n\
         3. Why it matters. Between your own devices Batonly leaves out protections it would need\n   \
            against another person's device.\n\
         4. Both devices, separately. The mark is needed on both devices, and each asks for its own\n   \
            confirmation. The other device having marked this one changes nothing here.\n\
         5. Undoing it. Either device can withdraw the mark at any time (here: `{COMMAND} {id} --clear`),\n   \
            which stops running Mode 3 tasks between the two at once. If a marked device is lost,\n   \
            stolen, sold or given away, withdraw the mark or unpair it on the other device.\n",
        compared = record.verified_at(),
    )
}

/// The question asked after [`confirmation`].
const QUESTION: &str = "Is this device yours, and do you want to mark it as your own?";

fn refuse(msg: &str, code: &str, exit_code: u8, json: bool) -> u8 {
    if json {
        print_json(&json!({"ok": false, "code": code, "error": msg, "params": {}, "reason": code}));
    }
    eprintln!("error: {} ({code})", clean_line(msg));
    exit_code
}

fn display_name(record: &PeerRecord) -> String {
    record
        .name
        .as_deref()
        .map_or_else(|| "(no name)".to_owned(), clean_name)
}

/// Run one command on the connector.
fn command(dir: &Path, body: &Value, wait: u64) -> Result<CommandOutcome, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("could not start: {e}"))?;
    rt.block_on(crate::queue::submit_observed(
        dir,
        body,
        Duration::from_secs(wait),
        crate::connector::progress,
    ))
    .map_err(|e| e.to_string())
}

/// `batonly connector own <peer>` and `batonly connector own <peer>
/// --clear`.
pub fn run(dir: &Path, query: &str, clear: bool, wait: u64, json: bool) -> u8 {
    if !crate::data_dir::is_b_computer(dir) {
        return refuse(
            "no connector is set up in this data directory (`batonly connector init`); this command marks a device on the sharing side, through its connector",
            "connector_not_set_up",
            exit::USAGE,
            json,
        );
    }
    // The record is read first: with no record to show, nothing is asked.
    let record = match DataDir::new(dir).find_peer(query) {
        Ok(p) => p.record,
        Err(e) => {
            // Withdrawing needs no record, only which device: a full
            // device ID names it whether or not its record can be read.
            if clear && let Ok(peer) = query.trim().parse::<DeviceId>() {
                return withdraw(dir, &peer, "(its record could not be read)", wait, json);
            }
            return refuse(&e.to_string(), Refusal::NotPaired.code(), exit::USAGE, json);
        }
    };
    if clear {
        withdraw(dir, &record.device_id, &display_name(&record), wait, json)
    } else {
        mark(dir, &record, wait, json)
    }
}

fn mark(dir: &Path, record: &PeerRecord, wait: u64, json: bool) -> u8 {
    let peer: &DeviceId = &record.device_id;
    // A person answers, at a terminal: never a script or a pipe.
    if !person_at_terminal() {
        return refuse(NEEDS_PERSON, "own_device_needs_terminal", exit::USAGE, json);
    }
    // Not offered for a pair that is unverified, verified with the old
    // code, or whose key can't be used. The connector checks again, with
    // what only it knows.
    if let Some(r) = Refusal::of_record(record) {
        return refuse(&r.to_string(), r.code(), exit::USAGE, json);
    }
    if !daemon::is_running(dir) {
        return refuse(
            "the connector is not running, and only it can tell whether this pair is verified; start it (`batonly connector run`), then run this again",
            "connector_not_running",
            exit::NOT_DONE,
            json,
        );
    }
    let name = display_name(record);
    eprintln!();
    eprint!("{}", confirmation(&name, record));
    eprintln!();
    // What was typed before this point answers nothing.
    let code = (!discard_typed_ahead()).then(fresh_code);
    match &code {
        None => eprint!("{QUESTION} [y/N] "),
        Some(code) => eprint!("{QUESTION} Type {code} to confirm, anything else to cancel: "),
    }
    let confirmed = read_answer().is_some_and(|line| own_confirmed(&line, code.as_deref()));
    if !confirmed {
        if json {
            print_json(&json!({"ok": true, "peer": peer, "own_device": false, "confirmed": false}));
        }
        eprintln!("{NOT_MARKED}");
        return exit::USAGE;
    }
    let body = json!({"op": own_device::OP_SET, "peer": peer, "shown": Shown::of(record)});
    match command(dir, &body, wait) {
        Ok(CommandOutcome::Done(v)) if v["ok"] == true => {
            if json {
                print_json(&v);
            } else if v["already"] == true {
                println!("{name} ({peer}) was already marked as your own device.");
            } else {
                println!(
                    "{name} ({peer}) is now marked as your own device. Mode 3 between the two needs the same mark on the other device: there, with the app closed, run `batonly pair own <this computer>`.\nWithdraw it with `{COMMAND} {peer} --clear`."
                );
            }
            exit::DONE
        }
        Ok(CommandOutcome::Done(v)) => refuse(
            v["error"].as_str().unwrap_or("the connector refused it"),
            crate::commands::refusal_code(&v).unwrap_or("refused"),
            exit::NOT_DONE,
            json,
        ),
        // A confirmation does not wait in the queue: the connector drops
        // it if it gets to it too late.
        Ok(CommandOutcome::Queued(st)) => refuse(
            &format!(
                "the connector did not answer in time, so the device may not be marked; check with `batonly pair list` and run this again if it is not. {}",
                crate::connector::still_queued(st)
            ),
            "connector_not_answering",
            exit::NOT_DONE,
            json,
        ),
        Err(e) => refuse(&e, "connector_unreachable", exit::NOT_DONE, json),
    }
}

fn withdraw(dir: &Path, peer: &DeviceId, name: &str, wait: u64, json: bool) -> u8 {
    // With no connector running, the record is saved without the mark
    // here; a connector that starts later loads it that way.
    match own_device::clear_offline(dir, peer) {
        Ok(Some(was_marked)) => {
            if json {
                print_json(&json!({
                    "ok": true, "peer": peer, "own_device": false,
                    "was_marked": was_marked, "canceled": [],
                }));
            } else if was_marked {
                println!("{name} ({peer}) is no longer marked as your own device.");
            } else {
                println!("{name} ({peer}) was not marked as your own device.");
            }
            return exit::DONE;
        }
        // A connector runs: it does it.
        Ok(None) => {}
        Err(e) => return refuse(&e.to_string(), "own_device_not_saved", exit::NOT_DONE, json),
    }
    let body = json!({"op": own_device::OP_CLEAR, "peer": peer});
    match command(dir, &body, wait) {
        Ok(CommandOutcome::Done(v)) if v["ok"] == true => {
            if json {
                print_json(&v);
            } else {
                if v["was_marked"] == true {
                    println!("{name} ({peer}) is no longer marked as your own device.");
                } else {
                    println!("{name} ({peer}) was not marked as your own device.");
                }
                let canceled = v["canceled"].as_array().map_or(0, Vec::len);
                if canceled > 0 {
                    println!("Its {canceled} open Mode 3 task(s) were ended.");
                }
                if let Some(e) = v["save_error"].as_str() {
                    println!(
                        "The mark is withdrawn in the running connector, but its record could not be saved yet ({}); the connector retries.",
                        clean_line(e)
                    );
                }
            }
            exit::DONE
        }
        Ok(CommandOutcome::Done(v)) => refuse(
            v["error"].as_str().unwrap_or("the connector refused it"),
            crate::commands::refusal_code(&v).unwrap_or("refused"),
            exit::NOT_DONE,
            json,
        ),
        Ok(CommandOutcome::Queued(st)) => {
            eprintln!(
                "The mark is not withdrawn yet. {}",
                crate::connector::still_queued(st)
            );
            exit::NOT_DONE
        }
        Err(e) => refuse(&e, "connector_unreachable", exit::NOT_DONE, json),
    }
}

/// `pair list`'s line for a pair that is marked in its record.
#[must_use]
pub(crate) fn listed(record: &PeerRecord) -> String {
    let id = &record.device_id;
    if Refusal::of_record(record).is_some() {
        format!(
            "  OWN DEVICE: marked as your own device, but not in effect while the pair is not verified with the current safety code.\n  Withdraw the mark with `{COMMAND} {id} --clear`"
        )
    } else {
        format!(
            "  OWN DEVICE: marked as your own device (Mode 3 between the two, once the other device has marked this one).\n  Withdraw the mark with `{COMMAND} {id} --clear`"
        )
    }
}

/// `pair list`'s line for a pair whose mark a key change or *Doesn't
/// match* cleared, until it is marked again or dismissed.
#[must_use]
pub(crate) fn listed_cleared(record: &PeerRecord, by: ClearedBy) -> String {
    let id = &record.device_id;
    format!(
        "  NOTE: {}.\n  Mark it: `{COMMAND} {id}`; dismiss this note: `{COMMAND} {id} --clear`",
        by.text()
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use batonly_core::crypto::{DeviceKey, EncKeyStatement, EncryptionSecret};
    use batonly_core::pairing::{Role, SafetyCode};
    use batonly_core::types::Timestamp;

    pub(crate) fn record() -> PeerRecord {
        let key = DeviceKey::from_seed(&[7; 32]);
        let now = Timestamp::from_unix_seconds(1_796_083_200);
        PeerRecord {
            device_id: key.device_id(),
            name: Some("Desk".into()),
            enc_key: EncKeyStatement::sign(
                &key,
                &EncryptionSecret::generate().unwrap().public_key(),
                now,
            ),
            relay: "wss://relay.example".into(),
            versions: vec![1],
            features: Vec::new(),
            paired_at: now,
            safety_code: SafetyCode::from_hash(&[0; 64]),
            safety_code_verified: true,
            safety_code_version: 2,
            safety_code_verified_at: Some(now.plus_seconds(60)),
            role: Role::Inviter,
            own_device: false,
            joined_by_link: false,
        }
    }

    /// The confirmation names the device, says when its safety words were
    /// last compared, and conveys each of the five facts of mode3.md §
    /// 14.3.
    #[test]
    fn the_confirmation_conveys_the_five_facts() {
        let r = record();
        let text = confirmation("Desk", &r);
        assert!(text.contains("Device:     Desk"), "{text}");
        assert!(text.contains(r.device_id.as_str()), "{text}");
        assert!(
            text.contains(&format!(
                "Safety words last compared: {}",
                r.safety_code_verified_at.unwrap()
            )),
            "{text}"
        );
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        for fact in [
            // 1. Whose device.
            "Only mark a device that is yours: one you own and control.",
            "Never mark a device that belongs to someone else, whoever asks and whatever the reason.",
            // 2. What it allows, in both directions.
            "Mode 3 between the two devices, once both have marked each other.",
            "gets a sandbox on this computer",
            "processor, memory, disk and the network destinations you approve",
            "runs its tools in a sandbox on the other device, and the skill files approved for that agent are copied there",
            // 3. Why it matters.
            "Between your own devices Batonly leaves out protections it would need against another person's device.",
            // 4. Both devices, separately.
            "The mark is needed on both devices, and each asks for its own confirmation.",
            "The other device having marked this one changes nothing here.",
            // 5. Undoing it.
            "Either device can withdraw the mark at any time",
            "which stops running Mode 3 tasks between the two at once",
            "If a marked device is lost, stolen, sold or given away, withdraw the mark or unpair it on the other device.",
        ] {
            assert!(flat.contains(fact), "missing {fact:?} in:\n{text}");
        }
    }

    /// The refusal without a terminal says nothing skips it.
    #[test]
    fn the_terminal_refusal_says_nothing_skips_it() {
        assert!(NEEDS_PERSON.contains("No option skips this confirmation"));
    }

    /// `pair list` says when a mark is in the record but not in effect.
    #[test]
    fn the_listing_says_when_a_mark_is_not_in_effect() {
        let mut r = record();
        r.own_device = true;
        assert!(listed(&r).contains("marked as your own device (Mode 3"));
        for change in [
            (|r: &mut PeerRecord| r.safety_code_verified = false) as fn(&mut PeerRecord),
            |r| r.safety_code_version = 1,
        ] {
            let mut r = r.clone();
            change(&mut r);
            let line = listed(&r);
            assert!(line.contains("not in effect"), "{line}");
            assert!(line.contains("--clear"), "{line}");
        }
    }
}
