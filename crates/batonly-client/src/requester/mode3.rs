//! A's Mode 3 send (mode3.md § 2.1, § 4.2, § 5; ui-contract.md § 2.6.1):
//! the agent's sandbox offer from its verified card, A's approval of it,
//! the `mode3` sidecar block and the battery question.
//!
//! Mode 3 spends A's model key exactly as Mode 2 (`requester/mode2.rs`
//! mints it, through [`super::own_caps::a_pays`]); this module adds what is
//! particular to the sandbox. The own-device rule is not repeated here:
//! [`Requester::mode3_send_allowed`] runs first, in the callers, before
//! anything below and before a key.

use batonly_core::grant::Grant;
use batonly_core::mode3::{CardSandbox, EgressEntry, Mode3Request, Resources};
use batonly_core::types::{DeviceId, Mode};
use serde_json::{Map, Value, json};

use super::{Requester, RequesterError, Result, SendTask, invalid, now};
use crate::mode3::approval::{self, host_platform};
use crate::mode3::record::SentBlock;
use crate::mode3::view::{DEFAULT_KEEP_S, Mode3Env, Mode3Offer};
use crate::model::TaskView;

/// A coded refusal: the code the app words itself, and the CLI's text.
fn refuse(code: &'static str, params: Map<String, Value>, message: &str) -> RequesterError {
    RequesterError::Coded {
        code,
        params,
        message: message.to_owned(),
    }
}

/// What a Mode 3 send gives the request: the block, and what the
/// orchestrator keeps of it ([`crate::mode3::record::SentBlock`]).
#[derive(Debug, Clone)]
pub(super) struct Mode3Plan {
    pub block: Mode3Request,
    pub size_mib: u64,
}

impl Mode3Plan {
    /// The row kept for the orchestrator, for the task `local_id`.
    pub(super) fn sent_row(&self, req: &SendTask, local_id: &str) -> (String, String) {
        let m3 = req.mode3.as_ref();
        SentBlock {
            request: self.block.clone(),
            size_mib: self.size_mib,
            keep_for_inspection: m3.is_some_and(|m| m.keep_for_inspection),
            battery_ok: m3.is_some_and(|m| m.battery_ok),
        }
        .row(local_id)
    }
}

fn files_refusal() -> RequesterError {
    invalid("a Mode 3 task takes no uploaded files yet; put what the task needs in the text")
}

fn field_param(field: &str) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("field".into(), json!(field));
    p
}

/// An approval asked for an agent this computer holds no Mode 3 offer of.
const NO_OFFER: &str = "no Mode 3 offer from that agent: run `batonly task sync` here; if it still offers none, the computer that shares it has to set Mode 3 up for it and grant it";

/// The offer moved on between reading it and approving it.
const CARD_CHANGED: &str = "the agent's card changed: look at its offer again, then approve (`batonly agent mode3 approve`)";

/// What the sharer needs to know when they name a mode in `grant issue`.
pub const GRANT_MODES_NOTE: &str = "to allow other modes too, they name each with its own `--mode` before `--mode 3`: the first mode named becomes the default, and naming any replaces the grant's list";

/// Why a new grant may be refused on the computer that shares.
pub const ONE_DEVICE_NOTE: &str = "each agent is shared with one device by default, so they may first need to revoke another grant or set `[sharing] multiple_requesters = true`";

/// `what`, then what to ask of the computer that shares: a grant (one that
/// allows Mode 3 if `mode3`), and the sync that brings it here. `new` when
/// this device holds no live grant, so another device's may be in the way.
#[must_use]
pub fn ask_for_grant(what: &str, mode3: bool, new: bool) -> String {
    let (flag, note) = if mode3 {
        (" --mode 3", format!(" ({GRANT_MODES_NOTE})"))
    } else {
        ("", String::new())
    };
    let room = if new {
        format!(" ({ONE_DEVICE_NOTE})")
    } else {
        String::new()
    };
    format!(
        "{what}: ask them to run `batonly grant issue <this computer>{flag}`{note}, then run `batonly task sync` here{room}"
    )
}

/// A send in a mode the live grant doesn't list: what to ask the sharer for.
pub(super) fn mode_not_allowed(mode: u64) -> String {
    format!(
        "the grant does not allow mode {mode}: ask them to run `batonly grant issue <this computer> --mode {mode}` (naming any mode replaces the grant's list, so they name each mode to keep, each with its own `--mode`; the first is the default), then run `batonly task sync` here"
    )
}

impl Requester {
    /// Replaces how A tells it runs on battery (tests; the default is
    /// [`crate::power::on_battery`]).
    #[doc(hidden)]
    pub fn set_battery_probe(&mut self, probe: fn() -> Option<bool>) {
        self.on_battery = probe;
    }

    /// Replaces the egress profile of this computer (tests; the default is
    /// [`batonly_sandbox::msb::EgressProfile::for_platform`]).
    #[doc(hidden)]
    pub fn set_egress_profile(&mut self, profile: batonly_sandbox::msb::EgressProfile) {
        self.egress_profile = profile;
    }

    /// The sandbox of `agent`'s Mode 3 entry and the card's revision, from
    /// the newest verified card of `peer` for that agent, while the grant
    /// lists Mode 3 for it. `None`: no such card, no Mode 3 in the grant,
    /// or an entry that isn't valid (A ignores it).
    fn card_sandbox(
        &self,
        peer: &DeviceId,
        grant: &Grant,
        agent: &str,
    ) -> Result<Option<(CardSandbox, u64)>> {
        if !grant
            .agent(agent)
            .is_some_and(|a| a.modes.contains(&Mode::AHostsExecution))
        {
            return Ok(None);
        }
        Ok(self
            .cards(peer)?
            .into_iter()
            .filter(|c| {
                crate::cards::verified_agent_id(c, grant, peer, now()).is_ok_and(|id| id == agent)
            })
            .filter_map(|c| crate::cards::mode3_sandbox(&c))
            .max_by_key(|(_, rev)| *rev))
    }

    /// The Mode 3 offer for `agent` on `peer` as A's app shows it: the
    /// card's sandbox, A's approval (while it holds for the card's image)
    /// and A's settings. `env` is the machine's state, which the
    /// orchestrator fills in. `None`: no Mode 3 offer for this agent.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn mode3_offer(
        &self,
        peer: &DeviceId,
        agent: &str,
        env: &Mode3Env,
    ) -> Result<Option<Mode3Offer>> {
        let Some(grant) = self.grant(peer)? else {
            return Ok(None);
        };
        let Some((card, rev)) = self.card_sandbox(peer, &grant, agent)? else {
            return Ok(None);
        };
        let stored = approval::load(&self.store, &format!("{peer}/{agent}"))?;
        let settings = approval::Mode3Settings::load(&self.store)?;
        Ok(Some(
            Mode3Offer::new(&card, rev, stored.as_ref(), &settings, env)
                .mark_reapproval(stored.is_some()),
        ))
    }

    /// A's approval of `agent`'s Mode 3 offer, while it holds for the
    /// card's current image.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn mode3_approval(
        &self,
        peer: &DeviceId,
        agent: &str,
    ) -> Result<Option<approval::Approval>> {
        let Some(grant) = self.grant(peer)? else {
            return Ok(None);
        };
        let Some((card, _)) = self.card_sandbox(peer, &grant, agent)? else {
            return Ok(None);
        };
        Ok(approval::load(&self.store, &format!("{peer}/{agent}"))?.filter(|a| a.holds_for(&card)))
    }

    /// Approves `agent`'s Mode 3 offer: the image, and the most a task may
    /// use (resources, egress). Valid until the card's image changes.
    ///
    /// `card_revision` and `image` are what the person was shown. The
    /// approval is for that image: a card that now names another one (even
    /// at the same revision, which restarts with each grant) is refused as
    /// `stale_revision`, so nothing is approved unseen. `resources` and
    /// `egress` are checked against the card as it is now.
    ///
    /// # Errors
    ///
    /// `mode3_needs_own_device` (the pair is not own-device on both
    /// devices), `unknown_agent` (no Mode 3 offer), `stale_revision`,
    /// `over_offer` with `field`; a store failure.
    pub fn approve_mode3(
        &self,
        peer: &DeviceId,
        agent: &str,
        card_revision: u64,
        image: &str,
        resources: Resources,
        egress: Vec<EgressEntry>,
    ) -> Result<approval::Approval> {
        // The same rule as a send: nothing is approved for a pair that
        // can't run Mode 3.
        self.mode3_send_allowed(peer, agent)?;
        let grant = self
            .grant(peer)?
            .ok_or_else(|| refuse("unknown_agent", Map::new(), NO_OFFER))?;
        let (card, rev) = self
            .card_sandbox(peer, &grant, agent)?
            .ok_or_else(|| refuse("unknown_agent", Map::new(), NO_OFFER))?;
        if card.image.as_str() != image {
            return Err(refuse("stale_revision", Map::new(), CARD_CHANGED));
        }
        let settings = approval::Mode3Settings::load(&self.store)?;
        let at = crate::clock::rfc3339(crate::clock::now_ms());
        let a = approval::check(&card, rev, card_revision, &settings, resources, egress, &at)
            .map_err(|e| match e {
                approval::ApproveError::OverOffer { field } => refuse(
                    e.code(),
                    field_param(field),
                    &format!(
                        "{field} is above what the card offers or what this device can run: approve a smaller value, or leave that limit as the card asks"
                    ),
                ),
                approval::ApproveError::StaleRevision => refuse(
                    e.code(),
                    Map::new(),
                    CARD_CHANGED,
                ),
                approval::ApproveError::NoOffer => {
                    refuse(e.code(), Map::new(), NO_OFFER)
                }
            })?;
        // Before anything is saved: on the relaxed profile a sandbox with
        // egress isn't built, so it isn't approved either.
        if !approval::egress_allowed(self.egress_profile, &a.egress) {
            return Err(refuse(
                "egress_unavailable",
                field_param("egress"),
                "a sandbox with egress isn't offered on this computer yet; approve it with no egress",
            ));
        }
        approval::save(&self.store, &format!("{peer}/{agent}"), &a)?;
        Ok(a)
    }

    /// Deletes the stored approvals whose pair is gone: the device was
    /// unpaired or removed, or its key was replaced (the approval is for
    /// the device ID it was given to). Returns how many were deleted.
    ///
    /// Besides this, an approval is deleted with the device's grant and
    /// cards when the pair ends (`forget_documents`) and by A's own
    /// [`Self::revoke_mode3_approval`]. Nothing else deletes one (#763):
    /// it is A's decision about B's image, so it outlives A's own key
    /// rotation, a revoked, expired or narrowed grant and a card that
    /// lists no Mode 3 for now. It is kept, unused, and counts again for a
    /// card that names the same image ([`approval::Approval::holds_for`]).
    /// One whose image changed is kept too: the offer shows it as
    /// `needs_reapproval` until A approves again (which replaces it).
    /// Keeping one allows nothing by itself: every approval and send
    /// checks the own-device marks, the grant's modes and the card again.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn prune_mode3_approvals(&self) -> Result<usize> {
        let mut gone = 0;
        for (key, _) in self.store.meta_prefixed(approval::APPROVAL)? {
            let agent_key = key.strip_prefix(approval::APPROVAL).unwrap_or(&key);
            if !self.approval_pair_held(agent_key) {
                self.store.delete_meta(&key)?;
                gone += 1;
            }
        }
        Ok(gone)
    }

    /// Whether the device of `agent_key` (`<peer>/<agent>`) may still be
    /// paired with this one: it is loaded, or it has a pin file, also one
    /// that can't be read now (not known to be gone: kept, and unused
    /// while the pin doesn't load). Only a device with no pin at all is
    /// gone.
    fn approval_pair_held(&self, agent_key: &str) -> bool {
        agent_key
            .split_once('/')
            .and_then(|(peer, _)| peer.parse::<DeviceId>().ok())
            .is_some_and(|peer| self.knows(&peer) || !matches!(self.dir.load_peer(&peer), Ok(None)))
    }

    /// Forgets `agent`'s Mode 3 approval.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn revoke_mode3_approval(&self, peer: &DeviceId, agent: &str) -> Result<()> {
        approval::revoke(&self.store, &format!("{peer}/{agent}"))?;
        Ok(())
    }

    /// The `mode3` block a send of `agent` on `peer` carries: the card's
    /// image, A's platform, and resources, egress and `keep_s` within A's
    /// approval (which must hold for the card's current image).
    ///
    /// # Errors
    ///
    /// `mode3_not_approved`, `platform_unsupported`, `egress_unavailable`,
    /// `mode3_over_approval` (`field`), `mode3_invalid` (`keep_s` out of range, and the like); a
    /// store failure.
    pub(super) fn plan_mode3(
        &self,
        peer: &DeviceId,
        agent: &str,
        req: &SendTask,
    ) -> Result<Mode3Plan> {
        let grant = self.grant(peer)?.ok_or_else(|| {
            invalid(ask_for_grant(
                "this device has no grant from that peer yet",
                true,
                true,
            ))
        })?;
        let (card, _) = self
            .card_sandbox(peer, &grant, agent)?
            .ok_or_else(|| invalid(ask_for_grant("that agent doesn't offer Mode 3 (its tools running on this computer). The computer that shares it has to set Mode 3 up for it and grant it", true, false)))?;
        let appr = approval::load(&self.store, &format!("{peer}/{agent}"))?
            .filter(|a| a.holds_for(&card))
            .ok_or_else(|| {
                refuse(
                    "mode3_not_approved",
                    Map::new(),
                    "approve this agent's sandbox first (`batonly agent mode3 approve`, with the app closed)",
                )
            })?;
        let host = host_platform().ok_or_else(|| {
            refuse(
                "platform_unsupported",
                Map::new(),
                "this computer can't run a Mode 3 sandbox (an Intel Mac can't): send the task in another mode, or from another computer",
            )
        })?;
        let platform = Some(host)
            .filter(|p| card.platforms.contains(p))
            .ok_or_else(|| {
                refuse(
                    "platform_unsupported",
                    Map::new(),
                    "this agent's sandbox doesn't run on this computer: this computer's platform isn't among those the sharing computer lists for it (`platforms` in its connector.toml)",
                )
            })?;
        // The approval against the card and settings as they are now: B
        // refuses a request above its current card at admission, after a
        // key was minted.
        let settings = approval::Mode3Settings::load(&self.store)?;
        appr.within_offer(&card, &settings).map_err(|f| {
            refuse(
                "mode3_not_approved",
                field_param(f),
                &format!(
                    "{f} is above what the card or your settings allow now; approve this agent's sandbox again"
                ),
            )
        })?;
        let m3 = req.mode3.clone().unwrap_or_default();
        let resources = m3.resources.unwrap_or(appr.resources);
        let mut egress = m3.egress.unwrap_or_else(|| appr.egress.clone());
        egress.sort();
        egress.dedup();
        approval::within(&resources, &egress, &appr.resources, &appr.egress).map_err(|f| {
            refuse(
                "mode3_over_approval",
                field_param(f),
                &format!(
                    "{f} is above what you approved: ask for less, or approve the sandbox again with more (`batonly agent mode3 approve`)"
                ),
            )
        })?;
        // As at approval: before the image is pulled and a key minted.
        if !approval::egress_allowed(self.egress_profile, &egress) {
            return Err(refuse(
                "egress_unavailable",
                field_param("egress"),
                "a sandbox with egress isn't offered on this computer yet; send it with no egress",
            ));
        }
        // The least the sandbox backend builds, for what this send asks
        // (a lowered request can go under it).
        if !approval::backend_can_build(&resources) {
            return Err(refuse(
                "resources_unsupported",
                field_param("resources"),
                "this computer's sandbox can't be built that small; ask for at least 1 vCPU, 256 MiB of memory and 1 GiB of disk",
            ));
        }
        let size_mib = card.size_mib;
        let block = Mode3Request {
            image: card.image,
            platform,
            resources,
            egress,
            keep_s: m3.keep_s.unwrap_or(DEFAULT_KEEP_S),
        };
        block.validate().map_err(|e| {
            let mut p = Map::new();
            p.insert("detail".into(), json!(e.to_string()));
            refuse(
                "mode3_invalid",
                p,
                &format!("the sandbox request is not valid: {e}"),
            )
        })?;
        Ok(Mode3Plan { block, size_mib })
    }

    /// The battery question (mode3.md § 5 step 1): a Mode 3 send on
    /// battery needs A's confirmation.
    ///
    /// # Errors
    ///
    /// `confirm_battery`.
    pub(super) fn check_battery(&self, req: &SendTask) -> Result<()> {
        let confirmed = req.mode3.as_ref().is_some_and(|m| m.battery_ok);
        if !confirmed && (self.on_battery)() == Some(true) {
            return Err(refuse(
                "confirm_battery",
                Map::new(),
                "this computer is on battery and a Mode 3 task keeps it awake; plug it in, or confirm (--battery-ok)",
            ));
        }
        Ok(())
    }

    /// What a Mode 3 send is refused for, checked before its files are
    /// uploaded: every check [`Self::plan_send`] makes, then the files. A
    /// blob is staged and encrypted only for a send that passed. `None`
    /// for a send that isn't Mode 3.
    ///
    /// # Errors
    ///
    /// As [`Self::plan_send`]; `Invalid` for files.
    pub fn precheck_mode3_files(
        &self,
        peer: &DeviceId,
        req: &SendTask,
        files: usize,
    ) -> Result<()> {
        if req.mode != u8::try_from(Mode::AHostsExecution.number()).ok() {
            return Ok(());
        }
        self.plan_send(peer, req)?;
        if files > 0 {
            return Err(files_refusal());
        }
        Ok(())
    }

    /// Everything a Mode 3 send checks beyond Mode 2's, before a key is
    /// minted: no uploaded files (Mode 3 sends input files into the
    /// sandbox, not as blobs), A's approval and the block it gives, then
    /// the battery. Returns the block.
    ///
    /// # Errors
    ///
    /// The refusal's code, as above; or `Invalid` for files.
    pub(super) fn check_mode3_send(
        &self,
        peer: &DeviceId,
        agent: &str,
        req: &SendTask,
    ) -> Result<Mode3Plan> {
        if !req.files.is_empty() {
            return Err(files_refusal());
        }
        let plan = self.plan_mode3(peer, agent, req)?;
        self.check_battery(req)?;
        Ok(plan)
    }

    /// The Mode 3 checks of a resubmission on B's task (B keeps the old
    /// attempt's block, so nothing is sent but A's key): A's approval
    /// still holds for the card's image and within what the card and A's
    /// settings allow now, and the battery question, before a key is
    /// minted (R2). Returns the row to keep for the new attempt, which
    /// carries the old block.
    ///
    /// # Errors
    ///
    /// As [`Self::plan_send`]'s Mode 3 checks (`mode3_not_approved`,
    /// `platform_unsupported`, `mode3_over_approval`, `confirm_battery`);
    /// `Invalid` when A holds no record of what the old attempt asked for.
    pub(super) fn check_mode3_resubmit(
        &self,
        peer: &DeviceId,
        old: &TaskView,
    ) -> Result<SentBlock> {
        let held = crate::mode3::record::sent(&self.store, &old.local_id)?.ok_or_else(|| {
            invalid("this computer holds no record of the sandbox request of that task; send it as a new task")
        })?;
        let req = SendTask {
            mode3: Some(crate::mode3::view::Mode3Send {
                resources: Some(held.request.resources),
                egress: Some(held.request.egress.clone()),
                keep_s: Some(held.request.keep_s),
                keep_for_inspection: held.keep_for_inspection,
                battery_ok: held.battery_ok,
            }),
            ..SendTask::default()
        };
        let plan = self.plan_mode3(peer, &old.agent_name, &req)?;
        // B keeps the old block: the image and platform A holds approval
        // for now must be the ones it will run (H7).
        if plan.block.image != held.request.image {
            return Err(refuse(
                "mode3_not_approved",
                field_param("image"),
                "the agent's image changed since that task; send it again",
            ));
        }
        if plan.block.platform != held.request.platform {
            return Err(refuse(
                "platform_unsupported",
                Map::new(),
                "that task asked for a sandbox for another platform than this computer's; send it as a new task",
            ));
        }
        self.check_battery(&req)?;
        Ok(held)
    }
}
