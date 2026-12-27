//! The owner's notices and what the owner's computer keeps of a person
//! (Phase 2D, C49, #1450).
//!
//! **Notices.** Each notice is built from this connector's own state, never
//! from a page: it is written here when its cause happens, kept in the wire
//! store's meta table ([`NOTICE`]), so it waits while the app is closed, and
//! read back by `notices.list` ([`list`]). The app turns it into words.
//!
//! - `joined` and `replaced` (C13, C14): one per invite link, keyed by the
//!   record, so a swap replaces that link's earlier notice (invite.md § A
//!   second device). It names the device now in and when its link was
//!   handed out (copied). It goes when its cause does: once that device has
//!   no pin (removed in any way), `notices.list` leaves it out and the
//!   removal deletes it ([`Shared::notices_forget_peer`]).
//! - `link_used` (C14): someone tried a link already spent; one per link.
//!   It names the device that holds the link (what "Remove" acts on) while
//!   that device is still in; a holder removed meanwhile is left out, with
//!   its kind, and the notice stays for "Copy a new link".
//! - `left` (C32, C49): a device unpaired itself ("Forget this browser"),
//!   with the name the owner typed for it and its kind, kept in the notice
//!   since the device is gone, and `stopped` when that leaving itself
//!   stopped at least one of its cards. It stays until the owner closes it.
//!
//! - `lent` and `disk_low` (C17, [`super::one_friend`]): a device on a link
//!   could not be let in because the agent serves one friend at a time, or
//!   a copy needs more free disk; one per link, naming only the kind of
//!   device. The link's `joined` or `replaced` notice takes its place.
//!
//! `notice.close {notice}` (queued) deletes one notice; every change raises
//! `notices.changed`, which carries nothing: the app reads `notices.list`.
//!
//! **A person** ([`PERSON`]): the kind of device it said it is when an
//! invite link let it in, and the name the owner typed with "Add name"
//! (`peer.name {peer, name}`, queued; an empty `name` takes it away). The
//! typed name stays on this computer: it is never sent, and it is the only
//! name a notice or a person's page shows (N15); a person without one is the
//! kind of device. Deleted with the pin.

use std::path::Path;

use batonly_core::pairing::invite::JoinerKind;
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay_client::device_dir::DataDir;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::{Shared, cmd_code, command_refusal};

/// The meta keys of the notices: `owner_notice/<notice ID>`.
pub(crate) const NOTICE: &str = "owner_notice/";
/// The meta keys of what is kept of a person: `person/<device ID>`.
pub(crate) const PERSON: &str = "person/";

/// Command op: the owner closes a notice.
pub(crate) const OP_CLOSE: &str = "notice.close";
/// Command op: the name the owner typed for a person ("Add name").
pub(crate) const OP_NAME: &str = "peer.name";
/// Command op: "Check again" on a `disk_low` notice (C17).
pub(crate) const OP_CHECK_AGAIN: &str = "notice.check_again";

/// Most notices `notices.list` returns (the newest), with `omitted` for
/// the rest.
pub(crate) const NOTICES_MAX: usize = 64;
/// Most notices kept: a new one past this deletes the oldest.
pub(crate) const NOTICES_KEPT: usize = 256;

/// One writer at a time of the notices and the people kept, so a read,
/// change and write never loses another's change.
static WRITES: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn writes() -> std::sync::MutexGuard<'static, ()> {
    WRITES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// How a device got in on a link, for its notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Joining {
    /// The link's first device (`joined`).
    First,
    /// It took the link from the device that held it (`replaced`), whose
    /// removal stopped `out_passed` of its cards (`None`: not known).
    TookTheLink { out_passed: Option<u64> },
}

/// What a notice is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum What {
    /// A device got in on an invite link (`invite.joined`).
    Joined,
    /// A device took a link from the device that held it
    /// (`invite.replaced`).
    Replaced,
    /// Someone tried a link already spent (`invite.refused {link_used}`).
    LinkUsed,
    /// A device unpaired itself.
    Left,
    /// A person is paused after a six-word check: the other side said the
    /// words were different, or the check failed (part 2,
    /// [`super::check_record`]). The owner's own "no" raises none.
    Paused,
    /// A device said it moved to a new key that this computer could not
    /// take on (its pin or a waiting removal stood in the way), so neither
    /// key is trusted and it is out: it has to be let in again.
    KeyChanged,
    /// A device asked on a link while the agent serves one friend at a time
    /// and someone else holds it (C17, `invite.refused {agent_busy}`).
    Lent,
    /// A device on a link could not be let in because a copy of the agent
    /// needs more free disk (C17).
    DiskLow,
}

impl What {
    fn as_str(self) -> &'static str {
        match self {
            Self::Joined => "joined",
            Self::Replaced => "replaced",
            Self::LinkUsed => "link_used",
            Self::Left => "left",
            Self::Paused => "paused",
            Self::KeyChanged => "key_changed",
            Self::Lent => "lent",
            Self::DiskLow => "disk_low",
        }
    }

    /// Whether the device it names is gone: the notice keeps what was
    /// known of it and stays until closed.
    fn gone(self) -> bool {
        matches!(self, Self::Left | Self::KeyChanged)
    }

    /// Whether it names no device, only the kind of the device that asked
    /// (C17: N3, the device refused is not named).
    fn names_no_device(self) -> bool {
        matches!(self, Self::Lent | Self::DiskLow)
    }

    /// Whether the notice goes when the device it names has no pin.
    fn ends_with_peer(self) -> bool {
        matches!(self, Self::Joined | Self::Replaced | Self::Paused)
    }
}

/// One stored notice. Nothing in it is text a device sent: codes, IDs,
/// times, counts, and the name the owner typed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Stored {
    pub(crate) what: What,
    /// When it was raised (for the order only: the words carry no time).
    pub(crate) at: Timestamp,
    /// The invite record (never the link).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) invite: Option<String>,
    /// The device it names: the one now in, the link's holder, or the one
    /// that left.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) peer: Option<DeviceId>,
    /// The kind of that device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) kind: Option<JoinerKind>,
    /// When the link was handed out (`joined`, `replaced`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) copied_at: Option<Timestamp>,
    /// `replaced`: the cards of the device pushed out its removal stopped
    /// (`invite.replaced`'s `out_passed`); `None` when not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) out_passed: Option<u64>,
    /// `left`: the name the owner had typed for the device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
    /// `left`: the leaving stopped at least one of its cards.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) stopped: bool,
    /// `paused`: who said the words were different, or that the check
    /// failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) said: Option<super::check_record::Said>,
    /// `lent`: why the agent serves one friend at a time (C17).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) because: Option<super::one_friend::Because>,
    /// `lent`: what became of it once the agent is free for that person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) lifted: Option<super::one_friend::Lifted>,
    /// `lent`: the device the agent is lent to (paired; named as that
    /// person is named).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) lent_to: Option<DeviceId>,
    /// `disk_low`: how much more free disk the copy needs, in MB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) need_mb: Option<u64>,
    /// `disk_low`, on Windows: the drive that needs it ("C:").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) drive: Option<String>,
}

impl Stored {
    /// The notice's ID, new for every notice (so closing one the owner
    /// saw never closes a later one that replaced it): its family and
    /// link (or device) and its time.
    pub(crate) fn id(&self) -> String {
        let (family, of) = match self.what {
            What::Joined | What::Replaced => ("link", self.invite.as_deref().unwrap_or_default()),
            What::LinkUsed => ("used", self.invite.as_deref().unwrap_or_default()),
            What::Left => ("left", self.peer.as_ref().map_or("", DeviceId::as_str)),
            What::Paused => ("paused", self.peer.as_ref().map_or("", DeviceId::as_str)),
            What::KeyChanged => ("key", self.peer.as_ref().map_or("", DeviceId::as_str)),
            What::Lent | What::DiskLow => ("wait", self.invite.as_deref().unwrap_or_default()),
        };
        format!("{family}.{of}.{}", self.at.unix_millis())
    }

    /// Whether `self` takes the place of `other`: one notice per link for
    /// `joined` and `replaced` together, one per link for `link_used`, and
    /// one per link for `lent` and `disk_low` together, which a `joined` or
    /// `replaced` on that link takes the place of (C17).
    fn replaces(&self, other: &Self) -> bool {
        let family = |w: What| match w {
            What::Joined | What::Replaced => 1,
            What::LinkUsed => 2,
            What::Left | What::KeyChanged => 3,
            What::Paused => 4,
            What::Lent | What::DiskLow => 5,
        };
        if matches!(self.what, What::Joined | What::Replaced)
            && family(other.what) == 5
            && self.invite.is_some()
            && self.invite == other.invite
        {
            return true;
        }
        // One per person for `paused`.
        if self.what == What::Paused {
            return other.what == What::Paused && self.peer.is_some() && self.peer == other.peer;
        }
        !self.what.gone()
            && family(self.what) == family(other.what)
            && self.invite.is_some()
            && self.invite == other.invite
    }
}

/// What the owner's computer keeps of a person.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Person {
    /// The kind of device it said it is when an invite link let it in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) kind: Option<JoinerKind>,
    /// The name the owner typed ("Add name").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
}

impl Person {
    fn parse(v: &str) -> Option<Self> {
        serde_json::from_str(v).ok()
    }

    fn is_empty(&self) -> bool {
        self.kind.is_none() && self.name.is_none()
    }
}

/// The people kept, by device, read from `data_dir`'s wire store.
pub(crate) fn people(data_dir: &Path) -> Vec<(DeviceId, Person)> {
    match super::reverify::read_meta_prefixed(data_dir, PERSON) {
        Ok(rows) => rows
            .into_iter()
            .filter_map(|(k, v)| Some((k[PERSON.len()..].parse().ok()?, Person::parse(&v)?)))
            .collect(),
        Err(e) => {
            batonly_core::elog!("batonly-connector: reading the people kept: {e}");
            Vec::new()
        }
    }
}

/// `notices.list`'s members: `notices`, oldest first, each `{notice, what,
/// at}` with `invite`, `peer`, `kind`, `name` (the name the owner typed),
/// `copied_at`, `out_passed` and `stopped` where they apply; `unreadable`
/// for stored notices that do not parse.
///
/// # Errors
///
/// The wire store can't be read.
pub(crate) fn list(data_dir: &Path) -> Result<Map<String, Value>, String> {
    let rows = super::reverify::read_meta_prefixed(data_dir, NOTICE).map_err(|e| e.to_string())?;
    let (stored, _) = DataDir::new(data_dir).load_peers();
    let paired_at = |p: &DeviceId| {
        stored
            .iter()
            .find(|s| &s.record.device_id == p)
            .map(|s| s.record.paired_at.unix_millis())
    };
    let paired = |p: &DeviceId| paired_at(p).is_some();
    let people = people(data_dir);
    let typed = |p: &DeviceId| {
        people
            .iter()
            .find(|(d, _)| d == p)
            .and_then(|(_, person)| person.name.clone())
    };
    let mut unreadable = 0_usize;
    let mut notices: Vec<(String, Stored)> = Vec::new();
    for (k, v) in rows {
        match serde_json::from_str::<Stored>(&v) {
            Ok(n) => notices.push((k[NOTICE.len()..].to_owned(), n)),
            Err(_) => unreadable += 1,
        }
    }
    notices
        .retain(|(_, n)| !(n.what.ends_with_peer() && n.peer.as_ref().is_none_or(|p| !paired(p))));
    notices.sort_by_key(|(id, n)| (n.at.unix_millis(), id.clone()));
    let total = notices.len();
    let skip = total.saturating_sub(NOTICES_MAX);
    let out: Vec<Value> = notices
        .into_iter()
        .skip(skip)
        .map(|(id, n)| {
            // A link's holder removed meanwhile is not named, nor its
            // kind: "Remove" has nothing left to act on; nor one paired
            // again since, which holds that link no more.
            let peer = n
                .peer
                .clone()
                .filter(|p| n.what.gone() || paired_at(p).is_some_and(|t| t <= n.at.unix_millis()));
            // `lent` and `disk_low` name no device, only the kind that asked.
            let kind = if n.what.gone() || peer.is_some() || n.what.names_no_device() {
                n.kind
            } else {
                None
            };
            let name = if n.what.gone() {
                n.name.clone()
            } else {
                peer.as_ref().and_then(typed)
            };
            let mut row = Map::new();
            row.insert("notice".into(), json!(id));
            row.insert("what".into(), json!(n.what.as_str()));
            row.insert("at".into(), json!(n.at));
            let mut opt = |k: &str, v: Value| {
                if !v.is_null() {
                    row.insert(k.into(), v);
                }
            };
            opt("invite", json!(n.invite));
            opt("peer", json!(peer));
            opt("kind", json!(kind.map(JoinerKind::as_str)));
            opt("name", json!(name));
            opt("copied_at", json!(n.copied_at));
            if n.what == What::Replaced {
                row.insert("out_passed".into(), json!(n.out_passed));
            }
            if n.what == What::Left {
                row.insert("stopped".into(), json!(n.stopped));
            }
            if let Some(said) = n.said {
                row.insert("said".into(), json!(said.as_str()));
            }
            super::one_friend::list_members(&n, &mut row);
            // `lent`: who the agent is lent to, while still paired, as that
            // person is named (the typed name, else the kind).
            if let Some(to) = n.lent_to.as_ref().filter(|p| paired(p)) {
                row.insert("lent_to".into(), json!(to));
                let person = people.iter().find(|(d, _)| d == to).map(|(_, p)| p);
                if let Some(k) = person.and_then(|p| p.kind) {
                    row.insert("lent_to_kind".into(), json!(k.as_str()));
                }
                if let Some(name) = person.and_then(|p| p.name.clone()) {
                    row.insert("lent_to_name".into(), json!(name));
                }
            }
            Value::Object(row)
        })
        .collect();
    let mut m = Map::new();
    m.insert("notices".into(), Value::Array(out));
    if unreadable > 0 {
        m.insert("unreadable".into(), json!(unreadable));
    }
    if skip > 0 {
        m.insert("omitted".into(), json!({"notices": skip}));
    }
    Ok(m)
}

impl Shared {
    /// Keep `n` in place of the notice it replaces ([`Stored::replaces`]),
    /// the oldest going past [`NOTICES_KEPT`], and tell the app. `skip`:
    /// nothing is done when a notice it would replace holds of it (one
    /// already raised for the same cause).
    pub(super) fn notice_put(&self, n: &Stored, skip: impl Fn(&Stored) -> bool) {
        let v = match serde_json::to_string(n) {
            Ok(v) => v,
            Err(e) => {
                batonly_core::elog!("batonly-connector: a notice for the owner: {e}");
                return;
            }
        };
        let _w = writes();
        let wire = &self.sealer.wire;
        let mut kept: Vec<(String, i64)> = Vec::new();
        for (k, old) in wire.meta_prefixed(NOTICE).unwrap_or_default() {
            match serde_json::from_str::<Stored>(&old) {
                Ok(o) if n.replaces(&o) => {
                    if skip(&o) {
                        return;
                    }
                    let _ = wire.delete_meta(&k);
                }
                Ok(o) => kept.push((k, o.at.unix_millis())),
                Err(_) => kept.push((k, i64::MIN)),
            }
        }
        if kept.len() >= NOTICES_KEPT {
            kept.sort_by_key(|(k, at)| (*at, k.clone()));
            for (k, _) in kept.iter().take(kept.len() + 1 - NOTICES_KEPT) {
                let _ = wire.delete_meta(k);
            }
        }
        match self
            .sealer
            .wire
            .set_meta(&format!("{NOTICE}{}", n.id()), &v)
        {
            Ok(()) => self.events.notices_changed(),
            Err(e) => {
                batonly_core::elog!("batonly-connector: a notice for the owner was not kept: {e}");
            }
        }
    }

    /// A device got in on invite link `invite` (`out_passed` `None`), or
    /// took it from the device that held it (`Some`): the person's kind is
    /// kept, and the link's one notice says so.
    pub(super) fn notice_joined(
        &self,
        invite: &str,
        kind: JoinerKind,
        peer: &DeviceId,
        how: Joining,
    ) {
        // Logged inside on failure: the notice still goes up.
        let _ = self.person_update(peer, |p| p.kind = Some(kind));
        self.person_still_paired(peer);
        let copied_at = self
            .invites
            .store()
            .get(invite)
            .ok()
            .and_then(|r| r.handed_out_at);
        let (what, out_passed) = match how {
            Joining::First => (What::Joined, None),
            Joining::TookTheLink { out_passed } => (What::Replaced, out_passed),
        };
        self.notice_put(
            &Stored {
                what,
                at: self.now(),
                invite: Some(invite.to_owned()),
                peer: Some(peer.clone()),
                kind: Some(kind),
                copied_at,
                out_passed,
                name: None,
                stopped: false,
                said: None,
                because: None,
                lifted: None,
                lent_to: None,
                need_mb: None,
                drive: None,
            },
            // A try that finished an admission a crash cut short raises
            // nothing new for a device the link's notice already names.
            |o| o.peer.as_ref() == Some(peer),
        );
    }

    /// Someone tried invite link `invite`, already spent; `holder` (with
    /// its `kind`) holds it, when it is still in.
    pub(super) fn notice_link_used(
        &self,
        invite: &str,
        holder: Option<&DeviceId>,
        kind: Option<JoinerKind>,
    ) {
        self.notice_put(
            &Stored {
                what: What::LinkUsed,
                at: self.now(),
                invite: Some(invite.to_owned()),
                peer: holder.cloned(),
                kind,
                copied_at: None,
                out_passed: None,
                name: None,
                stopped: false,
                said: None,
                because: None,
                lifted: None,
                lent_to: None,
                need_mb: None,
                drive: None,
            },
            |_| false,
        );
    }

    /// `peer` unpaired itself; `person` is what was kept of it, read before
    /// its pin went. `stopped`: the leaving stopped at least one card.
    pub(super) fn notice_left(&self, peer: &DeviceId, person: Option<Person>, stopped: bool) {
        let person = person.unwrap_or_default();
        self.notice_put(
            &Stored {
                what: What::Left,
                at: self.now(),
                invite: None,
                peer: Some(peer.clone()),
                kind: person.kind,
                copied_at: None,
                out_passed: None,
                name: person.name,
                stopped,
                said: None,
                because: None,
                lifted: None,
                lent_to: None,
                need_mb: None,
                drive: None,
            },
            |_| false,
        );
    }

    /// `peer` is paused because `said` (the other side's "no", or a failed
    /// check): one notice per person, in place of an earlier one.
    pub(super) fn notice_paused(&self, peer: &DeviceId, said: super::check_record::Said) {
        let kind = self.person(peer).and_then(|p| p.kind);
        self.notice_put(
            &Stored {
                what: What::Paused,
                at: self.now(),
                invite: None,
                peer: Some(peer.clone()),
                kind,
                copied_at: None,
                out_passed: None,
                name: None,
                stopped: false,
                said: Some(said),
                because: None,
                lifted: None,
                lent_to: None,
                need_mb: None,
                drive: None,
            },
            |_| false,
        );
    }

    /// Put `new` in place of the notice kept at `key`, only while it is
    /// still `old` (a change or a close made meanwhile is never undone),
    /// under its own ID. Whether it was written.
    pub(super) fn notice_rewrite(&self, key: &str, old: &str, new: &Stored) -> bool {
        let Ok(v) = serde_json::to_string(new) else {
            return false;
        };
        let wire = &self.sealer.wire;
        let _w = writes();
        if !wire.delete_meta_if(key, old).unwrap_or(false) {
            return false;
        }
        wire.set_meta(&format!("{NOTICE}{}", new.id()), &v).is_ok()
    }

    /// A check with `peer` matched: its `paused` notice goes.
    pub(super) fn notices_unpause(&self, peer: &DeviceId) {
        let wire = &self.sealer.wire;
        let _w = writes();
        let mut changed = false;
        for (k, v) in wire.meta_prefixed(NOTICE).unwrap_or_default() {
            let ends = serde_json::from_str::<Stored>(&v)
                .is_ok_and(|n| n.what == What::Paused && n.peer.as_ref() == Some(peer));
            if ends && wire.delete_meta_if(&k, &v).unwrap_or(false) {
                changed = true;
            }
        }
        if changed {
            self.events.notices_changed();
        }
    }

    /// What is kept of `peer`, if anything.
    pub(super) fn person(&self, peer: &DeviceId) -> Option<Person> {
        self.sealer
            .wire
            .meta(&format!("{PERSON}{peer}"))
            .ok()
            .flatten()
            .and_then(|v| Person::parse(&v))
    }

    /// Change what is kept of `peer` with `f`; nothing kept is deleted.
    fn person_update(&self, peer: &DeviceId, f: impl FnOnce(&mut Person)) -> Result<(), String> {
        let key = format!("{PERSON}{peer}");
        let wire = &self.sealer.wire;
        let _w = writes();
        // One this build can't read (a newer build's) is never written over.
        let mut p = match wire.meta(&key).map_err(|e| e.to_string())? {
            None => Person::default(),
            Some(v) => Person::parse(&v).ok_or_else(|| {
                batonly_core::elog!("batonly-connector: what is kept of {peer} can't be read");
                "what is kept of this device can't be read".to_owned()
            })?,
        };
        f(&mut p);
        let r = if p.is_empty() {
            wire.delete_meta(&key)
        } else {
            let v = serde_json::to_string(&p).map_err(|e| e.to_string())?;
            wire.set_meta(&key, &v)
        };
        r.map_err(|e| {
            batonly_core::elog!("batonly-connector: keeping what is known of {peer}: {e}");
            e.to_string()
        })
    }

    /// What was just kept of `peer` goes again if its pin went meanwhile
    /// (a removal that ran between the check and the write).
    fn person_still_paired(&self, peer: &DeviceId) {
        if self.sealer.peer(peer).is_none() {
            let _w = writes();
            let _ = self.sealer.wire.delete_meta(&format!("{PERSON}{peer}"));
        }
    }

    /// `old` moved to the key `new` and this computer took it on: what was
    /// kept of the person, and the notices naming it, follow it to the new
    /// key (a name or kind the new key has already is kept). A moved
    /// notice is dated now, after the new key's pin.
    pub(super) fn notices_move_peer(&self, old: &DeviceId, new: &DeviceId) {
        let wire = &self.sealer.wire;
        let _w = writes();
        let (from, to) = (format!("{PERSON}{old}"), format!("{PERSON}{new}"));
        if let Ok(Some(v)) = wire.meta(&from)
            && matches!(wire.meta(&to), Ok(None))
        {
            let _ = wire.set_meta(&to, &v);
        }
        let now = self.now();
        let mut changed = false;
        for (k, v) in wire.meta_prefixed(NOTICE).unwrap_or_default() {
            let Ok(mut n) = serde_json::from_str::<Stored>(&v) else {
                continue;
            };
            if n.what.gone() || n.peer.as_ref() != Some(old) {
                continue;
            }
            n.peer = Some(new.clone());
            n.at = now;
            if let Ok(nv) = serde_json::to_string(&n)
                && wire.set_meta(&k, &nv).is_ok()
            {
                changed = true;
            }
        }
        if changed {
            self.events.notices_changed();
        }
    }

    /// `old` said it moved to a new key this computer could not take on:
    /// it is out, and the owner is told, with what was kept of it.
    pub(super) fn notice_key_changed(&self, old: &DeviceId) {
        let person = self.person(old).unwrap_or_default();
        self.notice_put(
            &Stored {
                what: What::KeyChanged,
                at: self.now(),
                invite: None,
                peer: Some(old.clone()),
                kind: person.kind,
                copied_at: None,
                out_passed: None,
                name: person.name,
                stopped: false,
                said: None,
                because: None,
                lifted: None,
                lent_to: None,
                need_mb: None,
                drive: None,
            },
            |_| false,
        );
    }

    /// `peer`'s pin is gone: what was kept of it goes, and so do the
    /// notices whose cause it was (`joined`, `replaced`).
    pub(super) fn notices_forget_peer(&self, peer: &DeviceId) {
        let wire = &self.sealer.wire;
        let _w = writes();
        let _ = wire.delete_meta(&format!("{PERSON}{peer}"));
        let Ok(rows) = wire.meta_prefixed(NOTICE) else {
            return;
        };
        let mut changed = false;
        for (k, v) in rows {
            let ends = serde_json::from_str::<Stored>(&v)
                .is_ok_and(|n| n.what.ends_with_peer() && n.peer.as_ref() == Some(peer));
            if ends && wire.delete_meta_if(&k, &v).unwrap_or(false) {
                changed = true;
            }
        }
        if changed {
            self.events.notices_changed();
        }
    }

    /// `notice.close`, `peer.name` and `notice.check_again`; `None` for
    /// another op.
    pub(super) fn owner_notice_command(&self, op: &str, body: &Value) -> Option<Value> {
        Some(match op {
            OP_CLOSE => self.notice_close(body),
            OP_NAME => self.peer_name(body),
            OP_CHECK_AGAIN => self.notice_check_again(body),
            _ => return None,
        })
    }

    fn notice_close(&self, body: &Value) -> Value {
        let Some(id) = body
            .get("notice")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return command_refusal(cmd_code::BAD_REQUEST, "no notice named", json!({}));
        };
        let key = format!("{NOTICE}{id}");
        let wire = &self.sealer.wire;
        // With the other writers (C17's rewrite of a notice in place).
        let _w = writes();
        match wire.meta(&key) {
            Ok(None) => json!({"ok": true, "closed": false}),
            Ok(Some(_)) => match wire.delete_meta(&key) {
                Ok(()) => {
                    self.events.notices_changed();
                    json!({"ok": true, "closed": true})
                }
                Err(e) => command_refusal(cmd_code::STORE_ERROR, e.to_string(), json!({})),
            },
            Err(e) => command_refusal(cmd_code::STORE_ERROR, e.to_string(), json!({})),
        }
    }

    fn peer_name(&self, body: &Value) -> Value {
        let Some(peer) = body
            .get("peer")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<DeviceId>().ok())
        else {
            return command_refusal(cmd_code::NO_PEER_NAMED, "no peer named", json!({}));
        };
        let Some(name) = body.get("name").and_then(Value::as_str) else {
            return command_refusal(cmd_code::BAD_REQUEST, "`peer.name` takes `name`", json!({}));
        };
        let name = name.trim();
        // The owner's own words, shown as plain text: no character that
        // draws nothing or turns the text around.
        if !name.is_empty()
            && (!batonly_core::pairing::name_ok(name)
                || name.chars().any(batonly_core::text::is_hidden))
        {
            return command_refusal(
                cmd_code::BAD_REQUEST,
                "that name can't be used: at most 64 characters, with no hidden or control characters",
                json!({}),
            );
        }
        if self.sealer.peer(&peer).is_none() {
            return command_refusal(
                cmd_code::NO_PEER_NAMED,
                "that device is not paired",
                json!({}),
            );
        }
        let chosen = (!name.is_empty()).then(|| name.to_owned());
        match self.person_update(&peer, |p| p.name.clone_from(&chosen)) {
            Ok(()) if self.sealer.peer(&peer).is_none() => {
                self.person_still_paired(&peer);
                command_refusal(
                    cmd_code::NO_PEER_NAMED,
                    "that device is not paired",
                    json!({}),
                )
            }
            Ok(()) => {
                self.events.peer_changed(peer.as_str(), "named");
                self.events.notices_changed();
                json!({"ok": true, "peer": peer, "name": chosen})
            }
            Err(e) => command_refusal(cmd_code::STORE_ERROR, e, json!({})),
        }
    }
}
