//! Where a copy cannot be made: one friend at a time, said plainly (Phase
//! 2D, C17, #1418). The owner's notices for a person who could not be let
//! in, built on C49's notices ([`super::owner_notices`]).
//!
//! - **`lent`**: a device asked on an invite link while the agent serves one
//!   friend at a time and someone else holds it (`invite.decline
//!   {agent_busy}`, invite.md § The owner's answer, row 6). One notice per
//!   link, with the kind of the device that asked (never the device: N3),
//!   the device the agent is lent to (`lent_to`, paired, so the app names it
//!   as it names that person), and `because`: [`Because::Key`] where an AI
//!   key lets a second friend in (OpenClaw with no key, C16),
//!   [`Because::Windows`] on Windows, where copies are not made in this
//!   phase (#1565). The link is not spent
//!   ([`crate::invites::InviteRecord::answer`], row 6), so that person can
//!   open it again.
//! - **Once the agent is free for that person** ([`Lifted`]): every agent
//!   serves several friends (a key was saved and sharing started again with
//!   copies, C16 part 3), or the person it was lent to holds it no more and
//!   nobody else does (removed; on Windows the only way). Then it says
//!   `can_join` while its link still works and nobody holds it ("Ask them to
//!   open the link again"), or `link_ran_out` once its lifetime is over or
//!   it was ended ("send them a new one"). A `can_join` whose agent is taken
//!   again goes back to `lent`, naming the new holder.
//! - **`disk_low`**: a device is waiting to get in because its copy of the
//!   agent needs more free disk than there is (the copy is made with the
//!   grant at admission, so it is the joining that waits, not a card). The
//!   admission is undone and tried again a minute later for as long as the
//!   link lives (these tries are not counted against
//!   [`super::invite_admit::MAX_TRIES`]), and "Check again"
//!   (`notice.check_again`) tries at once. The notice carries `need_mb`, how
//!   much more space is needed, and on Windows the `drive`.
//!
//! **Told once per link.** Each cause is raised once per link and kind
//! ([`TOLD`]): a notice the owner closed does not come back at the next try
//! or ask. The marks go with their link's record.
//!
//! Each goes when that link lets someone in: the link's `joined` or
//! `replaced` notice takes its place ([`super::owner_notices`]). The owner
//! can close it at any time (`notice.close`).
//!
//! Nothing here is text a device sent: codes, record and device IDs, a kind
//! from a closed list, sizes.

use batonly_core::pairing::invite::JoinerKind;
use batonly_core::types::DeviceId;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::Shared;
use super::owner_notices::{NOTICE, Stored, What};

/// Why a `lent` notice's agent serves one friend at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Because {
    /// An AI key lets a second friend in (each gets a copy, C16): the
    /// notice's one action is "Add an AI key".
    Key,
    /// Windows: copies are not made in this phase (C17; #1565 lifts it).
    /// No key box: the words are the Windows notice's.
    Windows,
}

impl Because {
    /// Where this build runs.
    #[must_use]
    pub(crate) fn here() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else {
            Self::Key
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::Windows => "windows",
        }
    }
}

/// What became of a `lent` notice once the agent serves several friends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Lifted {
    /// The link still works: that person can open it again and get in.
    CanJoin,
    /// The link's lifetime is over, or it was ended: the owner sends a new
    /// one ("Copy invite link").
    LinkRanOut,
}

impl Lifted {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::CanJoin => "can_join",
            Self::LinkRanOut => "link_ran_out",
        }
    }
}

/// The meta keys marking a cause already told for a link:
/// `one_friend_told/<invite>/<what>/<kind>`.
const TOLD: &str = "one_friend_told/";

/// The copies' code for a copy refused for want of free disk
/// (instances.md § 9, `disk_low`).
const DISK_LOW: &str = "disk_low";

/// Whether an admission's grant was refused because a copy of the agent
/// needs more free disk than there is.
pub(super) fn is_disk_low(e: &super::DaemonError) -> bool {
    matches!(e, super::DaemonError::Copy { code, .. } if *code == DISK_LOW)
}

/// How much more free disk a `disk_low` refusal needs, in MB (its
/// `min_free_mb` less its `free_mb`).
pub(super) fn disk_needed_mb(e: &super::DaemonError) -> Option<u64> {
    let p = e.params();
    let free = p.get("free_mb")?.as_u64()?;
    let min = p.get("min_free_mb")?.as_u64()?;
    Some(min.saturating_sub(free).max(1))
}

/// The drive `path` is on, as Windows writes it ("C:"); `None` elsewhere.
#[must_use]
pub(crate) fn drive_of(path: &std::path::Path) -> Option<String> {
    if !cfg!(windows) {
        return None;
    }
    match path.components().next()? {
        std::path::Component::Prefix(p) => {
            // `C:` and `\\?\C:` both name drive C: (the letter before the
            // colon); a share (`\\server\share`) has none.
            let s = p.as_os_str().to_string_lossy().into_owned();
            let letter = s[..s.find(':')?].chars().last()?;
            letter
                .is_ascii_alphabetic()
                .then(|| format!("{}:", letter.to_ascii_uppercase()))
        }
        _ => None,
    }
}

/// Where this connector runs, for the words of `disk_low` ("this Mac", or
/// "this computer" with the drive on Windows).
#[must_use]
pub(crate) fn os_here() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "mac"
    } else {
        "other"
    }
}

/// The members a C17 notice adds to its `notices.list` row.
pub(super) fn list_members(n: &Stored, row: &mut serde_json::Map<String, Value>) {
    if let Some(b) = n.because {
        row.insert("because".into(), json!(b.as_str()));
    }
    if let Some(l) = n.lifted {
        row.insert("lifted".into(), json!(l.as_str()));
    }
    if let Some(mb) = n.need_mb {
        row.insert("need_mb".into(), json!(mb));
        row.insert("os".into(), json!(os_here()));
    }
    if let Some(d) = &n.drive {
        row.insert("drive".into(), json!(d));
    }
}

impl Shared {
    /// Whether every agent shared here serves several friends at once:
    /// `[sharing] multiple_requesters`, or each agent served by copies.
    pub(super) fn serves_several(&self) -> bool {
        self.multiple_requesters
            || (!self.agents.is_empty()
                && self
                    .agents
                    .iter()
                    .all(|a| self.copies.as_ref().is_some_and(|c| c.serves_agent(&a.id))))
    }

    /// The device holding the shared agent that keeps `from` out (on a
    /// link `link_holder` holds), if one can be read.
    pub(super) fn lent_to(
        &self,
        from: &DeviceId,
        link_holder: Option<&DeviceId>,
    ) -> Option<DeviceId> {
        let grants =
            super::peers::sharing_grants(self.orch.store(), &self.sealer.wire, self.now()).ok()?;
        let agents = self.one_at_a_time_agents();
        grants
            .conflicts(from, &agents, link_holder)
            .into_iter()
            .next()
            .map(|h| h.requester)
    }

    /// The agents that serve one friend at a time here.
    fn one_at_a_time_agents(&self) -> Vec<&str> {
        self.agents
            .iter()
            .map(|a| a.id.as_str())
            .filter(|a| self.copies.as_ref().is_none_or(|c| !c.serves_agent(a)))
            .collect()
    }

    /// Whether the agent a `lent` notice named is free for a new person:
    /// every agent serves several, or `lent_to` holds no live grant and
    /// nobody else holds one either. Unknown: not free.
    fn free_after(&self, lent_to: Option<&DeviceId>) -> bool {
        if self.serves_several() {
            return true;
        }
        let Some(held_by) = lent_to else {
            return false;
        };
        let Ok(grants) =
            super::peers::sharing_grants(self.orch.store(), &self.sealer.wire, self.now())
        else {
            return false;
        };
        let agents = self.one_at_a_time_agents();
        // `held_by` asking anew would conflict with nobody, and nothing of
        // its own is live.
        let others = grants.conflicts(held_by, &agents, None);
        let own = self.grant_for(held_by).ok().flatten().is_some_and(|g| {
            g.status == batonly_core::grant::GrantStatus::Active
                && g.agents
                    .iter()
                    .any(|a| agents.contains(&a.agent_id.as_str()))
        });
        others.is_empty() && !own
    }

    /// A device of `kind` asked on invite link `invite` and was refused
    /// `agent_busy` while `lent_to` holds the agent: the link's one `lent`
    /// notice.
    pub(super) fn notice_lent(&self, invite: &str, kind: JoinerKind, lent_to: Option<DeviceId>) {
        self.notice_put_waiting(
            What::Lent,
            invite,
            kind,
            Waiting {
                because: Some(Because::here()),
                lent_to,
                ..Waiting::default()
            },
        );
    }

    /// A device of `kind` on invite link `invite` is waiting to get in
    /// because its copy needs `need_mb` more free disk: the link's one
    /// `disk_low` notice, once (a try a minute later raises nothing new,
    /// also after the owner closed it).
    pub(super) fn notice_disk_low(&self, invite: &str, kind: JoinerKind, need_mb: Option<u64>) {
        self.notice_put_waiting(
            What::DiskLow,
            invite,
            kind,
            Waiting {
                need_mb,
                drive: drive_of(&self.data_dir),
                ..Waiting::default()
            },
        );
    }

    fn notice_put_waiting(&self, what: What, invite: &str, kind: JoinerKind, w: Waiting) {
        let told = format!("{TOLD}{invite}/{}/{}", what_key(what), kind.as_str());
        let wire = &self.sealer.wire;
        if matches!(wire.meta(&told), Ok(Some(_))) {
            return;
        }
        if let Err(e) = wire.set_meta(&told, "1") {
            // Told anyway: a second notice is better than none.
            batonly_core::elog!("batonly-connector: a notice's mark was not kept: {e}");
        }
        self.notice_put(
            &Stored {
                what,
                at: self.now(),
                invite: Some(invite.to_owned()),
                peer: None,
                kind: Some(kind),
                copied_at: None,
                out_passed: None,
                name: None,
                stopped: false,
                said: None,
                because: w.because,
                lifted: None,
                lent_to: w.lent_to,
                need_mb: w.need_mb,
                drive: w.drive,
            },
            // The same cause for the same kind of device: already said.
            |o| o.what == what && o.kind == Some(kind) && o.lifted.is_none(),
        );
    }

    /// Each tick: every `lent` notice says whether its link still lets
    /// that person in once the agent is free for them, and goes back to
    /// `lent` when it is taken again; the marks of links whose record is
    /// gone go too.
    pub(super) fn one_friend_tick(&self) {
        let wire = &self.sealer.wire;
        if let Ok(marks) = wire.meta_prefixed(TOLD) {
            for (k, _) in marks {
                let invite = k[TOLD.len()..].split('/').next().unwrap_or_default();
                if matches!(
                    self.invites.store().get(invite),
                    Err(crate::invites::StoreError::NotFound)
                ) {
                    let _ = wire.delete_meta(&k);
                }
            }
        }
        let Ok(rows) = wire.meta_prefixed(NOTICE) else {
            return;
        };
        let now = self.now();
        let mut changed = false;
        for (k, v) in rows {
            let Ok(mut n) = serde_json::from_str::<Stored>(&v) else {
                continue;
            };
            if n.what != What::Lent || n.lifted == Some(Lifted::LinkRanOut) {
                continue;
            }
            if self.free_after(n.lent_to.as_ref()) {
                // Only a link nobody holds lets that person in as a new
                // holder; one someone took meanwhile is theirs (its own
                // notice says so).
                let works = n
                    .invite
                    .as_deref()
                    .and_then(|id| self.invites.store().get(id).ok())
                    .is_some_and(|r| r.live_at(now) && r.state == crate::invites::State::Open);
                let lifted = if works {
                    Lifted::CanJoin
                } else {
                    Lifted::LinkRanOut
                };
                if n.lifted == Some(lifted) {
                    continue;
                }
                n.lifted = Some(lifted);
            } else {
                // Taken again (by someone new): `lent` again, naming them.
                if n.lifted != Some(Lifted::CanJoin) {
                    continue;
                }
                n.lifted = None;
                n.lent_to = self.agent_holder();
            }
            // A new notice, with an ID of its own: closing the one the owner
            // saw before does not close this one.
            n.at = now;
            if self.notice_rewrite(&k, &v, &n) {
                changed = true;
            }
        }
        if changed {
            self.events.notices_changed();
        }
    }

    /// Someone who holds a live grant on an agent served one at a time.
    fn agent_holder(&self) -> Option<DeviceId> {
        let grants =
            super::peers::sharing_grants(self.orch.store(), &self.sealer.wire, self.now()).ok()?;
        let agents = self.one_at_a_time_agents();
        // A device ID no grant names asks: everyone holding conflicts.
        let nobody: DeviceId = NOBODY.parse().ok()?;
        grants
            .conflicts(&nobody, &agents, None)
            .into_iter()
            .next()
            .map(|h| h.requester)
    }

    /// "Check again" on a `disk_low` notice (`notice.check_again`): the
    /// waiting request on its link is tried at the next tick. `{checked}`:
    /// whether there was one.
    pub(super) fn notice_check_again(&self, body: &Value) -> Value {
        let Some(id) = body
            .get("notice")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return super::command_refusal(
                super::cmd_code::BAD_REQUEST,
                "no notice named",
                json!({}),
            );
        };
        let key = format!("{NOTICE}{id}");
        let stored = match self.sealer.wire.meta(&key) {
            Ok(v) => v.and_then(|v| serde_json::from_str::<Stored>(&v).ok()),
            Err(e) => {
                return super::command_refusal(
                    super::cmd_code::STORE_ERROR,
                    e.to_string(),
                    json!({}),
                );
            }
        };
        let Some(invite) = stored
            .filter(|n| n.what == What::DiskLow)
            .and_then(|n| n.invite)
        else {
            return json!({"ok": true, "checked": false});
        };
        json!({"ok": true, "checked": self.invite_try_now(&invite) > 0})
    }
}

/// What a waiting notice carries beyond its link and kind.
#[derive(Default)]
struct Waiting {
    because: Option<Because>,
    lent_to: Option<DeviceId>,
    need_mb: Option<u64>,
    drive: Option<String>,
}

/// A well-formed device ID no device has (32 zero bytes), for
/// [`Shared::agent_holder`].
const NOBODY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// `what` in a [`TOLD`] key.
fn what_key(what: What) -> &'static str {
    match what {
        What::DiskLow => "disk_low",
        _ => "lent",
    }
}

#[cfg(test)]
mod tests;
