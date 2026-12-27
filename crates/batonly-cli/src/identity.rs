//! `batonly identity`: this computer replacing its own device key after a
//! suspected compromise (#220; pairing.md § Key rotation), A's side. The
//! flow is the client's ([`batonly_client::requester`]'s own key rotation);
//! this is its command line.
//!
//! - `identity rotate` starts a rotation and carries it as far as it can
//!   go now. With one under way it carries that one on, with no question.
//!   `--resume` only carries one on and never starts one (after the
//!   switch it checks which paired devices took the new key).
//! - `identity rotation` shows where it is; it changes nothing about the
//!   rotation.
//! - `identity exclude <peer>` stops waiting for a paired device ("rotate
//!   without this device"). The other way past a waiting device is to
//!   unpair it, with the usual `batonly pair remove <peer>`.
//! - `identity discard` throws a rotation away while nothing was sent.
//! - `identity notices` lists the paired devices that may still trust the
//!   old key; `--dismiss <device ID>` removes one.
//!
//! Closed by default: starting a rotation and stopping to wait for a
//! device need a person at a terminal (standard input and standard error
//! both terminals), who types back a four-digit code shown only after what
//! the step does, as `batonly pair own` asks ([`crate::own_confirm`]).
//! Nothing skips that: no option, environment variable or setting.
//! Carrying on a rotation the user already confirmed, the status, discard
//! and the notices need no terminal. Nothing here prints a key.
//!
//! The relay is the rotation's own (stored with it) once one is under way,
//! and otherwise the paired devices'; `--relay` only names one when no
//! paired device does, and a `--relay` naming another is refused
//! (`rotation_other_relay`). Like every command that opens A's side, these
//! need the desktop app and any `batonly task` closed (the data
//! directory's requester lock is exclusive; `busy` otherwise).
//!
//! Exit codes: 0 done (for `rotate`: the switch is made); 1 a rotation is
//! under way but not finished (it waits for the relay or for a paired
//! device, or this run could not reach the relay: run it again); 2 refused,
//! not confirmed, or bad arguments (also when the relay can't be reached
//! before a rotation is started: nothing was started).
//!
//! On B's computer (a connector set up) the same commands go through the
//! running connector: see [`crate::identity_b`].

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use batonly_client::requester::{
    OldKeyNotice, OwnRotationPeer, OwnRotationPeerStatus, OwnRotationStep, OwnRotationView,
    Requester, RequesterError, old_key_notices, still_trusts_old_key_text, stop_waiting_text,
};
use batonly_core::log::untrusted;
use batonly_core::pairing::own_rotation::PinState;
use batonly_core::types::DeviceId;
use batonly_relay_client::client::Client;
use batonly_relay_client::device_dir::DataDir;
use clap::{Args, Subcommand};
use serde_json::{Map, Value, json};

use crate::commands::{clean_line, error_text, print_json};
use crate::exit;
use crate::own_confirm;

#[derive(Debug, Args)]
pub struct IdentityArgs {
    /// Where this device's keys and paired peers are kept
    /// [default: `$BATONLY_DATA_DIR`, else the connector's folder
    /// (see `connector doctor`) if one is set up here, else ~/.config/batonly]
    #[arg(long, value_name = "DIR")]
    pub data_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: IdentityCommand,
}

#[derive(Debug, Subcommand)]
pub enum IdentityCommand {
    /// Replace this computer's device key, after you suspect it was copied.
    /// Every paired device is sent the change and stops trusting this
    /// computer until its user re-checks the safety code with it. Asks you,
    /// at a terminal, to type a code it shows (nothing skips it). With a
    /// rotation already under way, it carries that one on instead, without
    /// asking.
    ///
    /// Exit codes: 0 the switch is made; 1 under way, not finished (run it
    /// again); 2 refused or not confirmed (or the relay unreachable before
    /// anything started). On B's computer it replaces the connector's key
    /// through the running connector.
    Rotate {
        /// Only carry on the rotation under way (after the switch: check
        /// which paired devices took the new key). Never starts one.
        #[arg(long)]
        resume: bool,
        /// The relay to use when no paired device names one. Never another
        /// than the paired devices' or the rotation's own (refused).
        #[arg(long, value_name = "URL")]
        relay: Option<String>,
    },
    /// Show this computer's device key rotation, if one is under way or
    /// waiting for paired devices to re-check the new key, and the paired
    /// devices that may still trust the old key. Changes nothing about the
    /// rotation (opening the data directory does its usual upkeep).
    Rotation,
    /// Rotate without a paired device the rotation waits for: it is not
    /// known to have taken the new key, so it may be cut off (the two then
    /// pair again) and it may still trust the old key. Asks you, at a
    /// terminal, to type a code it shows. To unpair the device instead,
    /// use `batonly pair remove <peer>`.
    Exclude {
        /// The device ID (from `batonly identity rotation`) or the start of
        /// it (at least 4 characters). Not its name.
        #[arg(allow_hyphen_values = true)]
        peer: String,
    },
    /// Throw away a rotation that was not sent to any device yet. Once
    /// sent, a rotation only goes forward.
    Discard,
    /// List the paired devices that may still trust this computer's old
    /// device key (remove this computer on each of them), or dismiss one.
    Notices {
        /// Dismiss the notice for this device ID.
        #[arg(long, value_name = "DEVICE_ID", allow_hyphen_values = true)]
        dismiss: Option<String>,
    },
}

/// How long one run carries the rotation on before it stops (it goes on
/// from there the next time).
const RESUME_WAIT: Duration = Duration::from_secs(120);

/// How long connecting to the relay may take.
const CONNECT_WAIT: Duration = Duration::from_secs(15);

/// Why a step that needs a person refuses to run without one.
pub(crate) const NEEDS_PERSON: &str = "this step needs a person at a terminal: run it in a terminal, with standard input and standard error not redirected (nothing skips the confirmation)";

/// What the user is told before a rotation starts. The paired devices are
/// listed after it.
const ROTATE_FACTS: [&str; 5] = [
    "Use this only when you think this computer's device key was copied. The key is replaced with a new one, and this computer gets a new device ID.",
    "Every paired device is sent the change. Each one stops trusting this computer until its user re-checks the safety code with this computer (both of you present or on a call). Until then, nothing is sent between the two.",
    "Tasks waiting to be sent, and open tasks to the paired devices, end at the switch. Send them again after the re-check.",
    "A paired device that does not take the change, or that you choose to rotate without, may still trust the old key: whoever has the old key could still reach it as this computer until its user removes this computer there.",
    "Once the change is sent to any device, it can't be undone or thrown away; it only goes forward.",
];

/// A failure, as `--json` prints it: a code (the client's, or one of this
/// command's), the CLI's text, and the code's parameters.
struct Failure {
    code: String,
    message: String,
    params: Map<String, Value>,
}

impl Failure {
    fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            message: message.into(),
            params: Map::new(),
        }
    }
}

impl From<RequesterError> for Failure {
    fn from(e: RequesterError) -> Self {
        match e {
            RequesterError::Coded {
                code,
                params,
                message,
            } => Self {
                code: code.to_owned(),
                message,
                params,
            },
            e => Self::new("error", e.to_string()),
        }
    }
}

/// Print `f` (as JSON on standard output with `json`, with the rotation's
/// view if there is one), and return `code`.
fn report_failure(f: &Failure, view: Option<&OwnRotationView>, json: bool, code: u8) -> u8 {
    if json {
        let mut v = json!({"code": f.code, "message": clean_line(&f.message)});
        if !f.params.is_empty() {
            v["params"] = Value::Object(f.params.clone());
        }
        if let Some(view) = view {
            v["rotation"] = json!(view);
        }
        print_json(&v);
    } else {
        eprintln!("error: {}", clean_line(&f.message));
    }
    code
}

fn refuse(code: &str, message: &str, json: bool) -> u8 {
    report_failure(&Failure::new(code, message), None, json, exit::USAGE)
}

pub fn run(args: IdentityArgs, json: bool) -> u8 {
    // On a computer with a connector this is its folder, which is then
    // refused below as B's.
    let dir = match crate::data_dir::shared_dir(args.data_dir) {
        Ok(d) => d,
        Err(e) => return refuse("error", &e, json),
    };
    // B's connector rotates its own device key (#279, PR 4): its side is
    // `identity_b`, through the running connector.
    if crate::data_dir::is_b_computer(&dir) {
        return crate::identity_b::run(&dir, args.command, json);
    }
    match args.command {
        IdentityCommand::Rotate { resume, relay } => {
            if let Some(url) = &relay
                && let Err(e) = batonly_core::pairing::check_relay_url(url)
            {
                return refuse("error", &format!("--relay: {e}"), json);
            }
            with_runtime(json, || rotate(&dir, resume, relay, json))
        }
        IdentityCommand::Rotation => status(&dir, json),
        IdentityCommand::Exclude { peer } => {
            // A person, before anything is opened or asked.
            if !own_confirm::person_at_terminal() {
                return refuse("needs_terminal", NEEDS_PERSON, json);
            }
            exclude(&dir, &peer, json)
        }
        IdentityCommand::Discard => discard(&dir, json),
        IdentityCommand::Notices { dismiss } => notices(&dir, dismiss.as_deref(), json),
    }
}

fn with_runtime<F, Fut>(json: bool, f: F) -> u8
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = u8>,
{
    match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => {
            let code = rt.block_on(f());
            rt.shutdown_background();
            code
        }
        Err(e) => refuse("error", &format!("could not start: {e}"), json),
    }
}

/// The text `Requester::open` gives when another program (the desktop
/// app, a `batonly task`) holds this data directory.
const LOCK_HELD: &str = "is using this data directory";

fn open(dir: &Path) -> Result<Requester, Failure> {
    crate::task::open_requester(dir).map_err(|e| {
        // Its text says which program and what to do.
        if e.contains(LOCK_HELD) {
            Failure::new("busy", e)
        } else {
            Failure::new("error", e)
        }
    })
}

/// The notices, and whether they could be read: a store that can't list
/// them is warned about, and never shown as "none".
fn notices_of(req: &Requester) -> (Vec<OldKeyNotice>, bool) {
    match old_key_notices(req.store()) {
        Ok(n) => (n, false),
        Err(e) => {
            eprintln!(
                "warning: the old-key notices can't be read: {}",
                error_text(&e)
            );
            (Vec::new(), true)
        }
    }
}

/// The notices as `--json` gives them: `device_id`, `name`, `why`, `at`.
/// The CLI lists only notices not dismissed, so `OldKeyNotice::dismissed`
/// (always false here; the app's field) is left out.
fn notices_json(notices: &[OldKeyNotice]) -> Value {
    notices
        .iter()
        .map(|n| {
            json!({
                "device_id": n.device_id,
                "name": n.name,
                "why": n.why,
                "at": n.at,
            })
        })
        .collect()
}

/// The relay this run uses. With a rotation under way (or switched and
/// still followed), always the rotation's own relay: a `--relay` naming
/// another is refused. Otherwise the paired devices' relay, and `--relay`
/// only when no paired device names one (a different one is refused).
fn choose_relay(
    req: &Requester,
    current: Option<&OwnRotationView>,
    carry: bool,
    arg: Option<String>,
) -> Result<String, Failure> {
    let other = |want: &str, given: &str| {
        let mut f = Failure::new(
            "rotation_other_relay",
            format!(
                "--relay {} is not the relay {} uses ({}); nothing was changed",
                untrusted(given),
                if carry {
                    "the device key rotation"
                } else {
                    "the paired devices"
                },
                untrusted(want)
            ),
        );
        f.params.insert("relay".into(), json!(want));
        f
    };
    let known = if carry {
        current
            .map(|v| v.relay.clone())
            .filter(|r| !r.is_empty())
            .or_else(|| req.any_relay())
    } else {
        req.any_relay()
    };
    match (known, arg) {
        (Some(known), Some(arg)) if arg != known => Err(other(&known, &arg)),
        (Some(known), _) => Ok(known),
        (None, Some(arg)) => Ok(arg),
        (None, None) => Err(Failure::new(
            "relay_unknown",
            "no paired device names a relay, so there is no way to know which to use; pass --relay URL",
        )),
    }
}

/// Connect to `relay` as this device's current identity.
async fn connect(req: &Requester, relay: &str) -> Result<Client, Failure> {
    match tokio::time::timeout(CONNECT_WAIT, req.connect(relay)).await {
        Ok(Ok(c)) => Ok(c),
        Ok(Err(e)) => Err(Failure::new(
            "relay_unreachable",
            format!("could not connect to the relay: {e}"),
        )),
        Err(_) => Err(Failure::new(
            "relay_unreachable",
            "the relay did not answer; run this again",
        )),
    }
}

/// One `rotation_resume` over `c`, at most [`RESUME_WAIT`].
async fn resume_once(req: &mut Requester, c: &mut Client) -> Result<OwnRotationView, Failure> {
    match tokio::time::timeout(RESUME_WAIT, Box::pin(req.rotation_resume(c))).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(e.into()),
        Err(_) => Err(Failure::new(
            "timeout",
            "the rotation did not get further in time; what was done is kept: run `batonly identity rotate` again",
        )),
    }
}

/// Warn that the switch is made but this run did not finish after it:
/// in words that fit why.
fn warn_after_switch(f: &Failure) {
    if matches!(f.code.as_str(), "relay_unreachable" | "timeout") {
        eprintln!(
            "warning: the switch is made, but checking which paired devices took the new key did not finish ({}); `batonly identity rotate --resume` tries again",
            clean_line(&f.message)
        );
    } else {
        eprintln!(
            "warning: the switch is made, but finishing it here failed ({}); run `batonly identity rotate --resume`",
            clean_line(&f.message)
        );
    }
}

/// Carry the rotation on over a connection to `relay`; after the switch,
/// connect again as the new device ID and carry it on once more (that
/// sends the checks of which devices took the new key). A failure of that
/// last part is returned beside the view, as a warning: the switch is made.
async fn carry_on(
    req: &mut Requester,
    relay: &str,
) -> Result<(OwnRotationView, Option<Failure>), Failure> {
    let mut c = connect(req, relay).await?;
    let first = resume_once(req, &mut c).await;
    c.close().await;
    let v = first?;
    if !v.reconnect {
        return Ok((v, None));
    }
    let after = async {
        let mut c = connect(req, relay).await?;
        let r = resume_once(req, &mut c).await;
        c.close().await;
        r
    }
    .await;
    match after {
        Ok(v) => Ok((v, None)),
        Err(f) => {
            warn_after_switch(&f);
            let v = req
                .rotation_status()
                .ok()
                .flatten()
                .map_or(v, |s| OwnRotationView {
                    reconnect: false,
                    ..s
                });
            Ok((v, Some(f)))
        }
    }
}

/// `identity rotate`.
async fn rotate(dir: &Path, resume: bool, relay_arg: Option<String>, json: bool) -> u8 {
    let mut req = match open(dir) {
        Ok(r) => r,
        Err(f) => return report_failure(&f, None, json, exit::USAGE),
    };
    let current = match req.rotation_status() {
        Ok(v) => v,
        Err(e) => return report_failure(&e.into(), None, json, exit::USAGE),
    };
    // One under way (not switched yet) is carried on, with no question.
    let under_way = current
        .as_ref()
        .is_some_and(|v| v.step != OwnRotationStep::Done);
    if resume && current.is_none() {
        return refuse(
            "no_rotation",
            "no device key rotation is under way (`batonly identity rotate` starts one)",
            json,
        );
    }
    let carry = resume || under_way;
    // A key made by a run stopped before it stored the rotation, with no
    // paired device to name a relay: nothing can carry it on.
    if carry && current.as_ref().is_some_and(|v| v.relay.is_empty()) && req.any_relay().is_none() {
        return refuse(
            "relay_unknown",
            "a device key rotation was begun here but its relay was not recorded, and no paired device names one; `batonly identity discard` clears it, then start again",
            json,
        );
    }
    let relay = match choose_relay(&req, current.as_ref(), carry, relay_arg) {
        Ok(r) => r,
        Err(f) => return report_failure(&f, None, json, exit::USAGE),
    };
    let was_done = current
        .as_ref()
        .is_some_and(|v| v.step == OwnRotationStep::Done);
    let started = if carry {
        if let Some(v) = &current
            && !json
        {
            eprintln!(
                "Carrying on the device key rotation started {} (new device ID {}).",
                v.at, v.new_device_id
            );
        }
        false
    } else {
        match start(dir, &mut req, current.as_ref(), &relay, json).await {
            Ok(started) => started,
            Err(code) => return code,
        }
    };
    let (view, warning) = match carry_on(&mut req, &relay).await {
        Ok(vw) => vw,
        Err(f) => {
            let view = req.rotation_status().ok().flatten();
            match view {
                // Switched already (a later `--resume` whose relay can't be
                // reached): the rotation is done, as in the switching run.
                Some(v) if v.step == OwnRotationStep::Done => {
                    warn_after_switch(&f);
                    (v, Some(f))
                }
                view => return report_failure(&f, view.as_ref(), json, exit::NOT_DONE),
            }
        }
    };
    let (notices, unreadable) = notices_of(&req);
    let code = if view.step == OwnRotationStep::Done {
        exit::DONE
    } else {
        exit::NOT_DONE
    };
    if json {
        let mut v = json!({
            "started": started,
            "rotation": view,
            "notices": notices_json(&notices),
            "notices_unreadable": unreadable,
        });
        if let Some(w) = warning {
            v["warning"] = json!({"code": w.code, "message": clean_line(&w.message)});
        }
        print_json(&v);
        return code;
    }
    print_view(&view);
    // What to do after the switch: said once, by the run that made it.
    if view.step == OwnRotationStep::Done && !was_done {
        print_done(&view);
    }
    print_notices(&notices);
    code
}

/// Say so when the devices the rotation goes to are not those listed at
/// the question (one was paired or unpaired meanwhile).
fn note_other_devices(shown: &BTreeSet<String>, v: &OwnRotationView) {
    let now: BTreeSet<String> = v.peers.iter().map(|p| p.device_id.clone()).collect();
    for added in now.difference(shown) {
        let name = v
            .peers
            .iter()
            .find(|p| &p.device_id == added)
            .and_then(|p| p.name.as_deref());
        eprintln!(
            "Note: {} was not listed above but is part of the rotation (paired meanwhile, or its record reads now).",
            naming(name, added)
        );
    }
    for gone in shown.difference(&now) {
        eprintln!(
            "Note: the device {gone} was listed above but is not part of the rotation (unpaired meanwhile)."
        );
    }
}

/// Start a new rotation: a person, who confirms after reading what it
/// does. Whether a new one was started, or the exit code of a refusal
/// (already reported).
async fn start(
    dir: &Path,
    req: &mut Requester,
    current: Option<&OwnRotationView>,
    relay: &str,
    json: bool,
) -> Result<bool, u8> {
    if !own_confirm::person_at_terminal() {
        return Err(refuse("needs_terminal", NEEDS_PERSON, json));
    }
    let Some(shown) = confirm_start(dir, req, current) else {
        eprintln!("Not rotated. Nothing changed.");
        return Err(refuse_quiet("not_confirmed", json));
    };
    let c = connect(req, relay)
        .await
        .map_err(|f| report_failure(&f, None, json, exit::USAGE))?;
    let r = req.rotate_own_key(&c, relay);
    c.close().await;
    let v = r.map_err(|e| report_failure(&e.into(), None, json, exit::USAGE))?;
    // A switch whose finishing is not recorded yet is returned as it is,
    // not replaced: then nothing new was started.
    let new = current.is_none_or(|c| c.new_device_id != v.new_device_id);
    if new {
        note_other_devices(&shown, &v);
    } else {
        eprintln!("No new rotation was started; the earlier one was finished.");
    }
    Ok(new)
}

/// A refusal already explained on the terminal: JSON only.
fn refuse_quiet(code: &str, json: bool) -> u8 {
    if json {
        print_json(&json!({"code": code, "message": "not confirmed; nothing changed"}));
    }
    exit::USAGE
}

/// Say what a rotation does, list the paired devices, and ask for a code
/// shown only now. The device IDs listed, if the person typed it back.
fn confirm_start(
    dir: &Path,
    req: &Requester,
    previous: Option<&OwnRotationView>,
) -> Option<BTreeSet<String>> {
    let (peers, warnings) = DataDir::new(dir).load_peers();
    eprintln!();
    eprintln!("Replace this computer's device key?");
    eprintln!("  This computer's device ID: {}", req.device_id());
    if let Some(p) = previous {
        eprintln!(
            "  (It replaced {} on {}; this replaces it again.)",
            p.old_device_id, p.at
        );
    }
    eprintln!();
    for (i, fact) in ROTATE_FACTS.iter().enumerate() {
        eprintln!("{}. {fact}", i + 1);
    }
    eprintln!();
    if peers.is_empty() {
        eprintln!("No paired device is sent the change (none is paired).");
    } else {
        eprintln!("Sent to:");
        for p in &peers {
            eprintln!(
                "  {}",
                naming(p.record.name.as_deref(), p.record.device_id.as_str())
            );
        }
    }
    for w in &warnings {
        eprintln!(
            "  A pairing record can't be read ({}): the rotation waits for it until it reads, or until you unpair it or rotate without it.",
            clean_line(w)
        );
    }
    eprintln!();
    // Nothing typed before the question answers it (Unix; the code is new
    // on every platform).
    own_confirm::discard_typed_ahead();
    let code = own_confirm::fresh_code();
    eprint!(
        "Replace this computer's device key? Type {code} to confirm, anything else to cancel: "
    );
    own_confirm::read_answer()
        .is_some_and(|line| own_confirm::own_confirmed(&line, Some(&code)))
        .then(|| {
            peers
                .iter()
                .map(|p| p.record.device_id.as_str().to_owned())
                .collect()
        })
}

/// A paired device for one line: its pinned name (escaped and quoted: the
/// other device chose it) and its device ID.
fn naming(name: Option<&str>, device_id: &str) -> String {
    match name {
        Some(n) => format!("{} ({device_id})", untrusted(n)),
        None => format!("the device {device_id}"),
    }
}

fn step_text(step: OwnRotationStep) -> &'static str {
    match step {
        OwnRotationStep::Register | OwnRotationStep::Allow | OwnRotationStep::Queue => {
            "under way; `batonly identity rotate` carries it on"
        }
        OwnRotationStep::Held => {
            "held: a paired device's pairing record can't be used, so nothing is sent to any device until it can be, or until you unpair that device or rotate without it"
        }
        OwnRotationStep::Waiting => {
            "waiting for the relay to take the change for some devices; `batonly identity rotate` tries again"
        }
        OwnRotationStep::Ready => "ready to switch; `batonly identity rotate` finishes it",
        OwnRotationStep::Done => "done: this computer has its new device key",
    }
}

fn pin_text(pin: Option<PinState>) -> &'static str {
    match pin {
        Some(PinState::Mismatched) => "its pairing record names another device",
        Some(PinState::Missing) => "its pairing record is gone (not by your unpairing)",
        _ => "its pairing record can't be read or its key can't be used",
    }
}

/// One paired device's line in the status.
fn peer_text(p: &OwnRotationPeer, done: bool) -> String {
    use OwnRotationPeerStatus as S;
    let mut s = match p.status {
        S::Excluded => "rotated without it".to_owned(),
        S::Unpaired => "unpaired during the rotation".to_owned(),
        _ if done && p.rechecked => "re-checked the new key".to_owned(),
        _ if done && p.applied => {
            "took the new key; waiting for its user to re-check the safety code".to_owned()
        }
        _ if done => {
            "waiting for it to take the new key and for its user to re-check the safety code"
                .to_owned()
        }
        S::ToAllow | S::ToQueue => "to be sent the change".to_owned(),
        S::Held => format!("holds the rotation: {}", pin_text(p.pin)),
        S::WaitingForRelay => "waiting for the relay to take the change".to_owned(),
        S::Accepted => "the relay took the change".to_owned(),
    };
    if p.old_id_refused_unknown && !done {
        s.push_str(" (the relay didn't take it yet; that is not known to be a failure)");
    }
    if p.expired {
        s.push_str(
            "; the change outlived its lifetime before the relay took it: only rotating without it ends the wait",
        );
    }
    s
}

fn print_view(v: &OwnRotationView) {
    let done = v.step == OwnRotationStep::Done;
    println!("Device key rotation: {}", step_text(v.step));
    println!("  Old device ID: {}", v.old_device_id);
    println!("  New device ID: {}", v.new_device_id);
    println!("  Started:       {}", v.at);
    if v.discardable {
        println!("  Nothing was sent yet: `batonly identity discard` throws it away.");
    }
    if v.peers.is_empty() {
        println!("  No paired device is part of it.");
    }
    for p in &v.peers {
        println!(
            "  {}: {}",
            naming(p.name.as_deref(), &p.device_id),
            peer_text(p, done)
        );
        if p.stop_waiting.is_some() {
            println!(
                "      To go on without it: `batonly identity exclude {}` (rotate without this device)",
                p.device_id
            );
            if p.status == OwnRotationPeerStatus::WaitingForRelay {
                println!("      Or unpair it: `batonly pair remove {}`", p.device_id);
            }
        }
        if p.still_trusts_old_key {
            println!(
                "      {}",
                clean_line(&still_trusts_old_key_text(p.name.as_deref(), &p.device_id))
            );
        }
    }
}

/// What the user must know once the switch is made.
fn print_done(v: &OwnRotationView) {
    println!();
    println!(
        "This computer's device key was replaced: its device ID is now {} (it was {}).",
        v.new_device_id, v.old_device_id
    );
    if v.peers.is_empty() {
        println!(
            "No paired device was part of it: pair again with any device you want to work with."
        );
        return;
    }
    println!(
        "Each paired device must re-check the safety code with this computer before it trusts it again: on that device, run `batonly pair confirm {}` (or re-check it in the app), with both of you present or on a call.",
        v.new_device_id
    );
    println!(
        "Tasks that were waiting to be sent, or open, to those devices ended: send them again after the re-check."
    );
    if v.peers.iter().any(|p| p.still_trusts_old_key) {
        println!("Paired devices that may still trust the old key are listed above.");
    }
    if v.peers.iter().any(|p| {
        !p.rechecked
            && !matches!(
                p.status,
                OwnRotationPeerStatus::Excluded | OwnRotationPeerStatus::Unpaired
            )
    }) {
        println!(
            "`batonly identity rotate --resume` checks again which devices took the new key; `batonly identity rotation` shows it."
        );
    }
}

fn print_notices(notices: &[OldKeyNotice]) {
    if notices.is_empty() {
        return;
    }
    println!();
    println!("Paired devices that may still trust this computer's old device key:");
    for n in notices {
        println!("  {}", clean_line(&n.message()));
        println!(
            "      Once done: `batonly identity notices --dismiss {}`",
            n.device_id
        );
    }
}

/// `identity rotation`: changes nothing about the rotation.
fn status(dir: &Path, json: bool) -> u8 {
    let req = match open(dir) {
        Ok(r) => r,
        Err(f) => return report_failure(&f, None, json, exit::USAGE),
    };
    let view = match req.rotation_status() {
        Ok(v) => v,
        Err(e) => return report_failure(&e.into(), None, json, exit::USAGE),
    };
    let (notices, unreadable) = notices_of(&req);
    if json {
        print_json(&json!({
            "rotation": view,
            "notices": notices_json(&notices),
            "notices_unreadable": unreadable,
        }));
        return exit::DONE;
    }
    match &view {
        Some(v) => print_view(v),
        None => println!("No device key rotation is under way."),
    }
    print_notices(&notices);
    exit::DONE
}

/// The rotation's peer `query` names: its full device ID, or the start of
/// it (at least 4 characters) that only one peer of the rotation has.
/// Never its name: the other device chose it.
fn rotation_peer<'a>(v: &'a OwnRotationView, query: &str) -> Result<&'a OwnRotationPeer, String> {
    let q = query.trim();
    let matches: Vec<&OwnRotationPeer> = v
        .peers
        .iter()
        .filter(|p| p.device_id == q || (q.len() >= 4 && p.device_id.starts_with(q)))
        .collect();
    match matches.as_slice() {
        [one] => Ok(one),
        [] => Err(format!(
            "no device of this rotation has the device ID {}; name it by its device ID (or the start of it) from `batonly identity rotation`, not by its name",
            untrusted(q)
        )),
        _ => Err(format!(
            "{} is the start of more than one device's ID; use more of it",
            untrusted(q)
        )),
    }
}

/// `identity exclude <peer>`: the person at the terminal was checked.
fn exclude(dir: &Path, query: &str, json: bool) -> u8 {
    let mut req = match open(dir) {
        Ok(r) => r,
        Err(f) => return report_failure(&f, None, json, exit::USAGE),
    };
    let view = match req.rotation_status() {
        Ok(Some(v)) => v,
        Ok(None) => {
            return refuse("no_rotation", "no device key rotation is under way", json);
        }
        Err(e) => return report_failure(&e.into(), None, json, exit::USAGE),
    };
    let peer = match rotation_peer(&view, query) {
        Ok(p) => p.clone(),
        Err(e) => return refuse("not_a_rotation_peer", &e, json),
    };
    let Some(how) = peer.stop_waiting else {
        return refuse(
            "not_waiting",
            &format!(
                "the rotation does not wait for {}; there is nothing to stop waiting for",
                naming(peer.name.as_deref(), &peer.device_id)
            ),
            json,
        );
    };
    let Ok(id) = peer.device_id.parse::<DeviceId>() else {
        return refuse("error", "the device ID can't be read", json);
    };
    eprintln!();
    eprintln!(
        "{}",
        clean_line(&stop_waiting_text(
            peer.name.as_deref(),
            &peer.device_id,
            how
        ))
    );
    if peer.status == OwnRotationPeerStatus::WaitingForRelay {
        eprintln!(
            "To unpair it instead (it is told, if it still can be): `batonly pair remove {}`.",
            peer.device_id
        );
    }
    eprintln!();
    own_confirm::discard_typed_ahead();
    let code = own_confirm::fresh_code();
    eprint!("Rotate without this device? Type {code} to confirm, anything else to cancel: ");
    let confirmed = own_confirm::read_answer()
        .is_some_and(|line| own_confirm::own_confirmed(&line, Some(&code)));
    if !confirmed {
        eprintln!("Not changed. The rotation still waits for it.");
        return refuse_quiet("not_confirmed", json);
    }
    let view = match req.rotation_exclude_peer(&id) {
        Ok(v) => v,
        Err(e) => return report_failure(&e.into(), None, json, exit::USAGE),
    };
    if json {
        print_json(&json!({"excluded": peer.device_id, "rotation": view}));
        return exit::DONE;
    }
    println!(
        "The rotation no longer waits for {}.",
        naming(peer.name.as_deref(), &peer.device_id)
    );
    println!(
        "{}",
        clean_line(&still_trusts_old_key_text(
            peer.name.as_deref(),
            &peer.device_id
        ))
    );
    println!("`batonly identity rotate` carries the rotation on.");
    exit::DONE
}

/// `identity discard`: only while nothing was sent.
fn discard(dir: &Path, json: bool) -> u8 {
    let mut req = match open(dir) {
        Ok(r) => r,
        Err(f) => return report_failure(&f, None, json, exit::USAGE),
    };
    let view = match req.rotation_status() {
        Ok(Some(v)) => v,
        Ok(None) => {
            return refuse("no_rotation", "no device key rotation is under way", json);
        }
        Err(e) => return report_failure(&e.into(), None, json, exit::USAGE),
    };
    if !view.discardable {
        let why = if view.step == OwnRotationStep::Done {
            "the device key rotation is finished: this computer already has the new key"
        } else {
            "the device key rotation was already sent to a paired device, so it can't be thrown away; it only goes forward (`batonly identity rotate`)"
        };
        return refuse("not_discardable", why, json);
    }
    if let Err(e) = req.rotation_discard() {
        return report_failure(&e.into(), None, json, exit::USAGE);
    }
    if json {
        print_json(&json!({"discarded": true, "device_id": view.old_device_id}));
    } else {
        println!(
            "Thrown away. This computer keeps its device key ({}); nothing was sent.",
            view.old_device_id
        );
    }
    exit::DONE
}

/// `identity notices [--dismiss <device ID>]`.
fn notices(dir: &Path, dismiss: Option<&str>, json: bool) -> u8 {
    let req = match open(dir) {
        Ok(r) => r,
        Err(f) => return report_failure(&f, None, json, exit::USAGE),
    };
    let list = match old_key_notices(req.store()) {
        Ok(l) => l,
        Err(e) => return report_failure(&e.into(), None, json, exit::USAGE),
    };
    let Some(query) = dismiss else {
        if json {
            print_json(&json!({"notices": notices_json(&list)}));
        } else if list.is_empty() {
            println!("No paired device is noted as possibly still trusting the old key.");
        } else {
            print_notices(&list);
        }
        return exit::DONE;
    };
    // The full device ID: a dismissal is for one device the user named.
    let q = query.trim();
    let Some(notice) = list.iter().find(|n| n.device_id == q) else {
        return refuse(
            "no_notice",
            &format!(
                "there is no notice for the device ID {} (see `batonly identity notices`)",
                untrusted(q)
            ),
            json,
        );
    };
    let Ok(id) = notice.device_id.parse::<DeviceId>() else {
        return refuse("error", "the device ID can't be read", json);
    };
    if let Err(e) = req.dismiss_old_key_notice(&id) {
        return report_failure(&e.into(), None, json, exit::USAGE);
    }
    let (left, unreadable) = notices_of(&req);
    if json {
        print_json(&json!({
            "dismissed": notice.device_id,
            "device_unchanged": true,
            "notices": notices_json(&left),
            "notices_unreadable": unreadable,
        }));
    } else {
        println!("Dismissed the notice for {}.", notice.device_id);
        println!(
            "That changes nothing on that device: it may still trust this computer's old key until this computer is removed there."
        );
    }
    exit::DONE
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(id: &str, status: OwnRotationPeerStatus) -> OwnRotationPeer {
        OwnRotationPeer {
            device_id: id.to_owned(),
            name: Some("Sam\u{202e}".to_owned()),
            status,
            pin: None,
            old_id_refused_unknown: false,
            applied: false,
            rechecked: false,
            expired: false,
            still_trusts_old_key: false,
            stop_waiting: None,
        }
    }

    fn view(peers: Vec<OwnRotationPeer>) -> OwnRotationView {
        OwnRotationView {
            old_device_id: "old".into(),
            new_device_id: "new".into(),
            at: "2026-11-23T00:00:00Z".into(),
            step: OwnRotationStep::Waiting,
            peers,
            discardable: false,
            reconnect: false,
            relay: String::new(),
        }
    }

    /// A peer is named by its device ID or a prefix of at least 4
    /// characters that only it has; never by its name.
    #[test]
    fn a_rotation_peer_is_named_by_its_id() {
        use OwnRotationPeerStatus as S;
        let v = view(vec![
            peer("abcdef", S::WaitingForRelay),
            peer("abcxyz", S::Held),
        ]);
        assert_eq!(rotation_peer(&v, "abcdef").unwrap().device_id, "abcdef");
        assert_eq!(rotation_peer(&v, "abcx").unwrap().device_id, "abcxyz");
        assert!(rotation_peer(&v, "abc").is_err(), "too short");
        assert!(rotation_peer(&v, "abcd").is_ok());
        assert!(rotation_peer(&v, "abc").unwrap_err().contains("no device"));
        assert!(rotation_peer(&v, "Sam").is_err(), "not by name");
        let two = view(vec![peer("abcdef", S::Held), peer("abcdeg", S::Held)]);
        assert!(
            rotation_peer(&two, "abcde")
                .unwrap_err()
                .contains("more than one")
        );
    }

    /// A name is the other device's text: quoted and escaped.
    #[test]
    fn names_are_escaped() {
        let n = naming(Some("Sam\u{202e}\n"), "id");
        assert!(!n.contains('\u{202e}') && !n.contains('\n'), "{n}");
        assert_eq!(naming(None, "id"), "the device id");
    }

    /// After the switch, a peer reads as applied, re-checked or waiting;
    /// a refusal is never shown as a failure.
    #[test]
    fn peer_lines_say_what_is_known() {
        use OwnRotationPeerStatus as S;
        let mut p = peer("a", S::WaitingForRelay);
        p.old_id_refused_unknown = true;
        let t = peer_text(&p, false);
        assert!(t.contains("not known to be a failure"), "{t}");
        let mut p = peer("a", S::Accepted);
        assert!(peer_text(&p, true).starts_with("waiting for it to take"));
        p.applied = true;
        assert!(peer_text(&p, true).starts_with("took the new key"));
        p.rechecked = true;
        assert_eq!(peer_text(&p, true), "re-checked the new key");
        let mut p = peer("a", S::Held);
        p.pin = Some(PinState::Mismatched);
        assert!(peer_text(&p, false).contains("names another device"));
    }
}
