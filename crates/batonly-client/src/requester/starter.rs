//! The no-key starter send (starter-tasks.md § 4.2, § 5): when the grant
//! gives A free tasks on an agent that A would otherwise pay for, and the
//! latest card shows one left, A sends the task in Mode 1 **without a
//! credential**. B decides whether it is a starter task and pays.
//!
//! What A guarantees, whatever B says or sends:
//!
//! - **No key, ever.** A starter send is Mode 1: it never reaches
//!   [`super::own_caps::a_pays`], so no key is minted for it, none is
//!   attached to it, and B's later `credential.request` for it is
//!   answered like any Mode 1 task's (not at all). The send sits after
//!   every other check of the send (the skill and plain chat, the mode,
//!   the own-device rule, A's own caps) and before anything that could
//!   mint.
//! - **The grant wins.** The policy (`of`, the spend cap of each task) is
//!   the grant's `starter`; the card only says how many are used. A card
//!   status with no usable grant `starter`, for another agent, with a
//!   count above `of`, or older than the card A holds, gives A nothing to
//!   send on ([`Requester::starter_allowance`]).
//! - **A's spend does not move.** The task is Mode 1, so B's usage
//!   records for it are `payer: provider` and a record naming A as payer
//!   is not taken (`payer_fits`); A's own-spend and cap views count only
//!   the modes A pays for.
//! - **Only A's own record labels a task "free".** B's `starter`
//!   metadata is shown only on a task A recorded as sent without a key
//!   ([`STARTER_SENT`]), with the grant's `of` as it was at the send
//!   (#876 N1, N2).
//!
//! Out of free tasks, or an allowance A cannot read, nothing is sent and
//! A says why. Paying instead (A3) is **never a fallback A makes on its
//! own**:
//!
//! - **"Send again, you pay"** ([`Requester::send_again_you_pay`]) is a new
//!   Mode 2 task, sent only when the user asks for it, with the caps the
//!   user gives. Nothing B sends calls it.
//! - **"Use my key automatically"** ([`Requester::set_auto_pay`]) is a
//!   per-provider setting, off by default, that carries the user's own
//!   spend cap. With it on, a task B refused `starter_used_up` (and only
//!   that: never `starter_unavailable`, never `cap_spend`, never any other
//!   end) is sent once more as a Mode 2 task under that cap
//!   ([`Requester::auto_pay_due`]), and a new send that A's own card shows
//!   no free task for goes that way ([`Requester::send_free_task`]). One
//!   claim row per refused task, taken in a single transaction before
//!   anything is minted, makes it at most once: a double click, a second
//!   pass or a restart in between cannot pay twice.
//! - A paid send never has more than the user's own caps: the cap of the
//!   click, or of the setting, within A's key ceiling and the grant's.
//!   B's caps, figures and words are never read for it.

use batonly_core::grant::{AgentGrant, Caps, Grant, Mode2Provider};
use batonly_core::types::{DeviceId, Mode, Usd};
use serde_json::{Map, Value};

use super::{KEY_PASS_LIMIT, Requester, RequesterError, Result, SendTask, invalid, now, now_ms};
use crate::model::{PaidInstead, StarterStatus, TaskStarter, TaskState, TaskView};

/// A's record that it sent task `<local id>` without a key as one of B's
/// free tasks; the value is `<of>@<card revision>@<sent ms>`: the grant's
/// `starter.tasks` at the send, the revision of the card A held, and the
/// time. Written in the same commit that queues the task.
pub(super) const STARTER_SENT: &str = "requester/starter_sent/";
/// A's hint that B has no free task left for `<peer>/<grant>/<agent>`: the
/// `card_revision` A held when B said so. It holds until a card with a
/// higher revision arrives. Keyed by the grant, so a re-issued grant whose
/// cards count again from a low revision is not held by the old one's hint.
const STARTER_NONE: &str = "requester/starter_none/";
/// The claim of "pay instead" for the free task `<local id>`: one row per
/// task, taken in one transaction. `claimed:<auto or user>:<run>` (taken,
/// nothing queued), `sent:<new local id>` (written in the commit that
/// queues the paid task), or `failed` (the send failed before it queued).
pub(super) const STARTER_PAID: &str = "requester/starter_paid/";
/// A's "use my key automatically" setting for provider `<name>`: JSON
/// `{"spend", "daily", "since_ms"}` (the user's cap for one task, their
/// optional cap for a rolling 24 h, and when they turned it on). Absent: off.
const AUTO_PAY: &str = "requester/auto_pay/";
/// What the setting has committed to pay in the last 24 h, per provider:
/// JSON `[[ms, "<picodollars>"], ...]`.
const AUTO_PAY_LOG: &str = "requester/auto_pay_log/";
/// When A saw B refuse the free task `<local id>` `starter_used_up`, ms.
const STARTER_REFUSED: &str = "requester/starter_refused/";
/// How long after B's refusal the setting may still pay for it (10 min).
/// Later, the user's own button is the way.
const REFUSAL_WINDOW_MS: u64 = 600_000;
/// The rolling window of the daily total (24 h).
const DAY_MS: u64 = 86_400_000;
/// The daily total, as a multiple of the per-task cap, when the user set
/// none: three tasks' worth a day.
const DEFAULT_DAILY_TASKS: u128 = 3;
/// A claim not yet sent after this long is taken to be dropped (a send
/// waits [`PAY_TIMEOUT`] at most): the user's button may take it over.
const CLAIM_EXPIRES_MS: u64 = 120_000;
/// The `auto_pay_note` of a refused task the setting did not pay for.
pub const NOTE_DAILY_LIMIT: &str = "daily_limit";
/// The `auto_pay_note` of a refused task whose automatic send failed.
pub const NOTE_NOT_SENT: &str = "not_sent";
/// How long a free send A made counts against the card's `used` while no
/// newer card has arrived (B re-issues a card within seconds of an
/// admission).
const IN_FLIGHT_MS: u64 = 120_000;
/// The least time an automatic send is started with: a send is not begun
/// with less left of the key pass ([`KEY_PASS_LIMIT`]) than the key
/// provider's own bound for a mint, so the pass never cuts a mint short
/// (#957 review K3).
const MIN_AUTO_PAY_START: std::time::Duration = crate::credentials::CALL_TIMEOUT;
/// How long a paid send waits for the key provider.
const PAY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// The 24 h log of automatic payments as stored (`[[ms, picodollars], ...]`);
/// `None` when it, or any amount in it, can't be read.
fn parse_log(stored: &str) -> Option<Vec<(u64, String)>> {
    let log: Vec<(u64, String)> = serde_json::from_str(stored).ok()?;
    log.iter()
        .all(|(_, p)| p.parse::<u128>().is_ok())
        .then_some(log)
}

/// A's own answer for a send with no free task left on the latest card
/// (or after B said `starter_used_up`). The same word as B's reason.
pub const STARTER_USED_UP: &str = "starter_used_up";
/// A's answer when the allowance is unknown: no card, a card that does not
/// show it, or one A cannot trust. The same word as B's reason.
pub const STARTER_UNAVAILABLE: &str = "starter_unavailable";

/// Whether a send in `mode` to `agent` asks for a starter task: Mode 1 on
/// an agent whose grant offers `starter` (which holds Mode 2 and not 1,
/// [`AgentGrant::starter_policy`]). A Mode 1 send to an agent that allows
/// Mode 1 is an ordinary one.
pub(super) fn is_candidate(agent: &AgentGrant, mode: Mode) -> bool {
    mode == Mode::BHosts && agent.starter_policy().is_some()
}

/// What a starter send goes out with.
#[derive(Debug)]
pub(super) struct StarterPlan {
    /// The grant's `starter.tasks`.
    pub of: u32,
    /// The revision of the card A held for the send.
    pub card_rev: u64,
    /// The caps of the request: the spend cap is the request's (at most
    /// the grant's `starter.spend_usd`), or that value when it named none.
    pub caps: Caps,
}

/// A's record of a free send ([`STARTER_SENT`]).
struct SentRow {
    of: u32,
    rev: u64,
    at_ms: u64,
}

fn coded(code: &'static str, message: &str, agent: &str) -> RequesterError {
    let mut params = Map::new();
    params.insert("agent_id".into(), Value::from(agent));
    RequesterError::Coded {
        code,
        params,
        message: message.to_owned(),
    }
}

/// The meta row for a task sent without a key, under card revision `rev`.
pub(super) fn sent_row(local_id: &str, of: u32, rev: u64) -> (String, String) {
    (
        format!("{STARTER_SENT}{local_id}"),
        format!("{of}@{rev}@{}", now_ms()),
    )
}

/// The meta row that marks the free task `old` as paid for instead, by the
/// paid task `new`: written in the commit that queues `new`.
pub(super) fn paid_row(old: &str, new: &str) -> (String, String) {
    (format!("{STARTER_PAID}{old}"), format!("sent:{new}"))
}

/// The condition of the paid send's queue commit: the claim row still holds
/// `claim` ([`claim`]).
pub(super) fn require_claim(old: &str, claim: &str) -> (String, String) {
    (
        format!("{}{STARTER_PAID}{old}", super::REQUIRE),
        claim.to_owned(),
    )
}

fn provider_name(p: Mode2Provider) -> &'static str {
    match p {
        Mode2Provider::OpenRouter => "openrouter",
    }
}

/// A's "use my key automatically" setting for one provider.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AutoPay {
    /// The most one task it sends may spend (the user's own cap).
    pub spend: Usd,
    /// The most it may commit to in a rolling 24 h; `None`: three times
    /// `spend`.
    pub daily: Option<Usd>,
    /// When the user turned it on, ms. A refusal from before it is never
    /// paid for.
    pub since_ms: u64,
}

impl AutoPay {
    fn daily_limit_pico(&self) -> u128 {
        self.daily.as_ref().map_or_else(
            || self.spend.picodollars().saturating_mul(DEFAULT_DAILY_TASKS),
            Usd::picodollars,
        )
    }
}

/// A's "use my key automatically" setting for `provider`, or `None` for off
/// (the default). A stored value that is not a positive cap is off.
///
/// # Errors
///
/// The store fails.
pub fn auto_pay_setting(
    store: &crate::store::Store,
    provider: Mode2Provider,
) -> Result<Option<AutoPay>> {
    let Some(raw) = store.meta(&format!("{AUTO_PAY}{}", provider_name(provider)))? else {
        return Ok(None);
    };
    let Ok(v) = serde_json::from_str::<Value>(&raw) else {
        return Ok(None);
    };
    let spend = v
        .get("spend")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<Usd>().ok())
        .filter(|u| u.picodollars() > 0);
    let daily = v
        .get("daily")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<Usd>().ok());
    Ok(spend.map(|spend| AutoPay {
        spend,
        daily,
        since_ms: v
            .get("since_ms")
            .and_then(Value::as_u64)
            .unwrap_or(u64::MAX),
    }))
}

/// What taking the claim of paying instead for a free task came to.
#[derive(Debug, PartialEq, Eq)]
enum Claim {
    /// This call holds it: the row's whole value, which the send must
    /// find still in place when it queues.
    Won(String),
    /// A paid task for it was queued.
    Sent,
    /// Taken, not yet sent, and not yet old enough to be taken over.
    InFlight,
    /// Not the caller's to take.
    No,
}

/// The claim row of paying instead for the free task `old`, taken in one
/// `Immediate` transaction (read and write together, so two callers, two
/// processes included, never both win).
///
/// The row says who took it, a token unique to this claim and when
/// (`claimed:<who>:<token>:<ms>`). The queue commit of the paid send
/// requires the row to still hold exactly that
/// ([`crate::store::Outgoing::require`]), so a claim taken over by
/// another run (the user's button after a send was dropped, or a second
/// process on the same store) leaves the first send queueing nothing. The
/// user's own action may take over a `failed` claim, or one more than
/// [`CLAIM_EXPIRES_MS`] old that never sent; the automatic path only a
/// row that is not there.
fn claim(store: &crate::store::Store, old: &str, auto: bool) -> Result<Claim> {
    let at = now_ms();
    let want = format!(
        "claimed:{}:{}:{at}",
        if auto { "auto" } else { "user" },
        super::new_uuid().unwrap_or_else(|_| format!("{}-{at}", std::process::id()))
    );
    let mut seen = Claim::No;
    let won = store.update_meta(&format!("{STARTER_PAID}{old}"), |cur| {
        let take = match (cur, auto) {
            (None, _) | (Some("failed"), false) => true,
            (Some(c), _) if c.starts_with("sent:") => {
                seen = Claim::Sent;
                false
            }
            (Some(_), true) => false,
            (Some(c), false) => {
                let born = c.rsplit(':').next().and_then(|m| m.parse::<u64>().ok());
                let old_enough = born.is_none_or(|m| at.saturating_sub(m) > CLAIM_EXPIRES_MS);
                if !old_enough {
                    seen = Claim::InFlight;
                }
                old_enough
            }
        };
        take.then(|| want.clone())
    })?;
    Ok(match won {
        Some(v) => Claim::Won(v),
        None => seen,
    })
}

/// The caps of a send A pays for on its own account: the user's spend cap
/// and nothing else of B's or the free task's.
fn paid_caps(spend: Usd) -> Caps {
    Caps {
        spend_usd: Some(spend),
        ..Caps::default()
    }
}

impl Requester {
    /// B's free tasks for A on `agent_id` of `peer`, as A may act on them:
    /// the grant's `starter` for `of` and the spend cap, the latest card's
    /// count for `used` (cards of a lower `card_revision` than the one A
    /// holds are never kept, `card.update`), A's own hint after B said
    /// `starter_used_up` ([`Self::note_starter_used_up`]), which holds
    /// until a card with a higher revision arrives, and A's own free sends
    /// that no newer card counts yet ([`Self::adjust_starter`]). `None`: no
    /// grant `starter` for the agent, no card for the current grant that
    /// verifies, or one that shows no usable count.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn starter_allowance(
        &self,
        peer: &DeviceId,
        agent_id: &str,
    ) -> Result<Option<StarterStatus>> {
        let Some(grant) = self.grant(peer)? else {
            return Ok(None);
        };
        let Some(agent) = grant.agent(agent_id) else {
            return Ok(None);
        };
        if agent.starter_policy().is_none() {
            return Ok(None);
        }
        let Some(card) = self.agent_card(peer, &grant, agent_id)? else {
            return Ok(None);
        };
        let Ok(summary) = crate::cards::summarize(&card, &grant, peer, "", now()) else {
            return Ok(None);
        };
        if summary.agent_id != agent_id {
            return Ok(None);
        }
        let Some(mut status) = summary.starter else {
            return Ok(None);
        };
        self.adjust_starter(
            peer,
            grant.grant_id.as_str(),
            agent_id,
            crate::cards::card_revision(&card),
            &mut status,
        )?;
        Ok(Some(status))
    }

    /// `status` (the card's) as A may act on it: none left when A's hint
    /// says so ([`Self::starter_none_holds`]), else with A's own free
    /// sends that no newer card counts yet added to `used` (a second send
    /// right after the first would only be refused by B). Never above
    /// `of`.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn adjust_starter(
        &self,
        peer: &DeviceId,
        grant_id: &str,
        agent_id: &str,
        card_revision: Option<u64>,
        status: &mut StarterStatus,
    ) -> Result<()> {
        if self.starter_none_holds(peer, grant_id, agent_id, card_revision)? {
            status.used = status.of;
            return Ok(());
        }
        let n = self.starter_in_flight(peer, grant_id, agent_id, card_revision.unwrap_or(0))?;
        status.used = status.used.saturating_add(n).min(status.of);
        Ok(())
    }

    /// How many free sends A made to `agent_id` under `grant_id` that the
    /// card A holds (revision `card_rev`) may not count yet: sent when A
    /// held a card of at least this revision, within [`IN_FLIGHT_MS`], and
    /// not refused or undelivered.
    fn starter_in_flight(
        &self,
        peer: &DeviceId,
        grant_id: &str,
        agent_id: &str,
        card_rev: u64,
    ) -> Result<u32> {
        let key = format!("{peer}/{agent_id}");
        let at = now_ms();
        let mut n = 0u32;
        for t in self.store.tasks()? {
            if t.agent_key != key
                || t.grant_id.as_deref() != Some(grant_id)
                || super::resubmit::rejected(&t)
                || super::resubmit::undelivered(&t)
            {
                continue;
            }
            let Some(sent) = self.starter_sent_row(&t.local_id) else {
                continue;
            };
            if sent.rev >= card_rev && at.saturating_sub(sent.at_ms) <= IN_FLIGHT_MS {
                n = n.saturating_add(1);
            }
        }
        Ok(n)
    }

    /// The stored card for `agent_id` under `grant`, if any.
    fn agent_card(&self, peer: &DeviceId, grant: &Grant, agent_id: &str) -> Result<Option<Value>> {
        let key = format!(
            "{}{agent_id}",
            super::card_prefix(peer, grant.grant_id.as_str())
        );
        Ok(self
            .store
            .meta(&key)?
            .and_then(|c| serde_json::from_str::<Value>(&c).ok())
            .filter(Value::is_object))
    }

    /// Whether A's "none left" hint for the agent still holds against the
    /// card A holds now (revision `card_revision`): it does until a card
    /// with a higher revision than the hint's arrives. The hint is for one
    /// grant: another grant's cards start their own count.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn starter_none_holds(
        &self,
        peer: &DeviceId,
        grant_id: &str,
        agent_id: &str,
        card_revision: Option<u64>,
    ) -> Result<bool> {
        let hint = self
            .store
            .meta(&format!("{STARTER_NONE}{peer}/{grant_id}/{agent_id}"))?
            .and_then(|v| v.parse::<u64>().ok());
        Ok(hint.is_some_and(|h| card_revision.unwrap_or(0) <= h))
    }

    /// B refused a starter task `starter_used_up`: nothing is left, until
    /// a newer card says otherwise. Only for a task A sent without a key
    /// (B can say it of any task; a task A paid for says nothing about
    /// the free ones).
    pub(super) fn note_starter_used_up(
        &self,
        peer: &DeviceId,
        agent_id: &str,
        local_id: &str,
    ) -> Result<()> {
        // When A saw it, once: the automatic resend has a short window.
        self.store
            .update_meta(&format!("{STARTER_REFUSED}{local_id}"), |cur| {
                cur.is_none().then(|| now_ms().to_string())
            })?;
        let Some(grant) = self.grant(peer)? else {
            return Ok(());
        };
        let rev = self
            .agent_card(peer, &grant, agent_id)?
            .as_ref()
            .and_then(crate::cards::card_revision)
            .unwrap_or(0);
        self.store.set_meta(
            &format!("{STARTER_NONE}{peer}/{}/{agent_id}", grant.grant_id),
            &rev.to_string(),
        )?;
        Ok(())
    }

    /// A's record of the free send `local_id`, if it is one.
    fn starter_sent_row(&self, local_id: &str) -> Option<SentRow> {
        let v = self
            .store
            .meta(&format!("{STARTER_SENT}{local_id}"))
            .ok()
            .flatten()?;
        let mut parts = v.split('@');
        let of = parts.next()?.parse().ok()?;
        Some(SentRow {
            of,
            rev: parts.next().and_then(|p| p.parse().ok()).unwrap_or(0),
            at_ms: parts.next().and_then(|p| p.parse().ok()).unwrap_or(0),
        })
    }

    /// The grant's `starter.tasks` as it was when A sent task `local_id`
    /// without a key; `None` for any task A did not send that way.
    pub(super) fn starter_sent_of(&self, local_id: &str) -> Option<u32> {
        self.starter_sent_row(local_id).map(|r| r.of)
    }

    /// The `of` and card revision a free send to `agent_id` of `peer` goes
    /// out with, for a record of it (`None`: the grant has no usable
    /// `starter`).
    pub(super) fn starter_facts(
        &self,
        peer: &DeviceId,
        agent_id: &str,
    ) -> Result<Option<(u32, u64)>> {
        let Some(grant) = self.grant(peer)? else {
            return Ok(None);
        };
        let Some(policy) = grant.agent(agent_id).and_then(AgentGrant::starter_policy) else {
            return Ok(None);
        };
        let rev = self
            .agent_card(peer, &grant, agent_id)?
            .as_ref()
            .and_then(crate::cards::card_revision)
            .unwrap_or(0);
        Ok(Some((u32::try_from(policy.tasks).unwrap_or(u32::MAX), rev)))
    }

    /// A manual "Try again" of a free task needs a free unit, as a new free
    /// task does (starter-tasks.md § 4.6). Nothing is changed when it says
    /// no, so the old task stays as it was.
    ///
    /// # Errors
    ///
    /// `starter_used_up`, or `starter_unavailable` when A can't read the
    /// allowance.
    pub(super) fn starter_unit_left(&self, peer: &DeviceId, agent_id: &str) -> Result<()> {
        match self.starter_allowance(peer, agent_id)? {
            None => Err(coded(
                STARTER_UNAVAILABLE,
                "A can't tell whether this agent has a free task left for you; try again after its next update, or pay with your own key",
                agent_id,
            )),
            Some(s) if s.remaining() == 0 => Err(coded(
                STARTER_USED_UP,
                "you have used all of this agent's free tasks; pay with your own key to go on",
                agent_id,
            )),
            Some(_) => Ok(()),
        }
    }

    /// Everything a starter send needs, after the skill and mode checks
    /// (the caller's): a free task left on the latest card, and the caps
    /// the task goes out with. Nothing here mints, and nothing is queued.
    ///
    /// # Errors
    ///
    /// `starter_used_up`: the card, or B's last answer, shows none left.
    /// `starter_unavailable`: A cannot read the allowance. Or a spend cap
    /// of the request above the grant's `starter.spend_usd`, or zero.
    pub(super) fn plan_starter(
        &self,
        peer: &DeviceId,
        agent: &AgentGrant,
        req: &SendTask,
    ) -> Result<StarterPlan> {
        let id = agent.agent_id.as_str();
        let policy = agent
            .starter_policy()
            .ok_or_else(|| invalid("this agent has no free tasks for you"))?;
        self.starter_unit_left(peer, id)?;
        let status = self
            .starter_allowance(peer, id)?
            .ok_or_else(|| coded(STARTER_UNAVAILABLE, "no allowance", id))?;
        let mut caps = req.caps.clone();
        match &caps.spend_usd {
            Some(s) if s.picodollars() == 0 => {
                return Err(invalid("spend cap must be above $0"));
            }
            Some(s) if *s > policy.spend_usd => {
                return Err(invalid(format!(
                    "spend cap ${s} is above the ${} limit of this agent's free tasks",
                    policy.spend_usd
                )));
            }
            Some(_) => {}
            None => caps.spend_usd = Some(policy.spend_usd.clone()),
        }
        let card_rev = self.starter_facts(peer, id)?.map_or(0, |(_, rev)| rev);
        Ok(StarterPlan {
            of: status.of,
            card_rev,
            caps,
        })
    }

    /// The "N of M" label of a task, from B's metadata and A's own record
    /// (#876 N1, N2): only a task A sent without a key carries it, with
    /// the grant's `of` as it was at the send, and a `used` outside 1 to
    /// `of` is dropped.
    pub(super) fn gate_starter_label(view: &mut crate::model::TaskView, sent_of: Option<u32>) {
        view.starter = match (view.starter, sent_of) {
            (Some(s), Some(of)) if (1..=of).contains(&s.used) => {
                Some(TaskStarter { used: s.used, of })
            }
            _ => None,
        };
    }

    // ---- paying instead (A3) ------------------------------------------

    /// A's "use my key automatically" setting for `provider`, or `None`
    /// when it is off (the default).
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn auto_pay(&self, provider: Mode2Provider) -> Result<Option<AutoPay>> {
        auto_pay_setting(&self.store, provider)
    }

    /// Turn "use my key automatically" on for `provider` with the spend
    /// cap of each task it sends (`Some`), or off (`None`). The cap is
    /// the user's own and must be above $0 and within A's key ceiling.
    /// `daily` is the most it may commit to in a rolling 24 h (not below
    /// the cap); without it, three times the cap. Turning it on stamps the
    /// time: a refusal from before is never paid for, and a refusal is
    /// paid for only in the few minutes after it ([`REFUSAL_WINDOW_MS`]).
    ///
    /// # Errors
    ///
    /// A cap of zero or above the ceiling, a daily total below the cap,
    /// or the store fails.
    pub fn set_auto_pay(
        &self,
        provider: Mode2Provider,
        spend: Option<&Usd>,
        daily: Option<&Usd>,
    ) -> Result<()> {
        let key = format!("{AUTO_PAY}{}", provider_name(provider));
        let Some(spend) = spend else {
            self.store.delete_meta(&key)?;
            return Ok(());
        };
        if spend.picodollars() == 0 {
            return Err(invalid(
                "the spend cap of automatic payments must be above $0",
            ));
        }
        let ceiling = self.key_ceiling()?;
        if *spend > ceiling.spend_usd {
            return Err(invalid(super::own_caps::over_ceiling_message(
                spend,
                &ceiling.spend_usd,
            )));
        }
        if daily.is_some_and(|d| d < spend) {
            return Err(invalid(
                "the daily total of automatic payments can't be below the cap of one",
            ));
        }
        let value = serde_json::json!({
            "spend": spend.to_string(),
            "daily": daily.map(ToString::to_string),
            "since_ms": now_ms(),
        });
        self.store.set_meta(&key, &value.to_string())?;
        // The user saving the setting is the way out of a damaged 24 h log
        // ([`Self::reserve_daily`] refuses on one): it starts over, empty.
        self.store.update_meta(
            &format!("{AUTO_PAY_LOG}{}", provider_name(provider)),
            |cur| {
                cur.filter(|c| parse_log(c).is_none())
                    .map(|_| "[]".to_owned())
            },
        )?;
        Ok(())
    }

    /// The paid send failed before it queued: the claim is `failed`, which
    /// the user's own action may take again and nothing automatic does. Only
    /// the claim this send took: one another run took over stays.
    fn release_paid(&self, old: &str, claim: &str) {
        let r = self
            .store
            .update_meta(&format!("{STARTER_PAID}{old}"), |cur| {
                (cur == Some(claim)).then(|| "failed".to_owned())
            });
        if let Err(e) = r {
            batonly_core::elog!("batonly: could not release the claim on {old}: {e}");
        }
    }

    /// "Send again, you pay" (starter-tasks.md § 5, § 4.6): the free task
    /// `local_id` as a **new** Mode 2 task in the same conversation, with
    /// A's key and the `caps` the user gives (their own spend cap, within
    /// A's key ceiling and the grant's). The old task stays as it was.
    ///
    /// Only the user's action calls this; nothing B sends does. It is
    /// the same send as any Mode 2 one ([`Self::send_task_minting`]), so
    /// A's caps, the skill and plain-chat checks and the own-device rule
    /// apply, and nothing is minted for a send they refuse. One paid
    /// send per free task: a second click, or a task already sent again by
    /// the automatic setting, is refused; a send that was dropped can be
    /// made again once its claim is old enough ([`CLAIM_EXPIRES_MS`]).
    ///
    /// # Errors
    ///
    /// No such task; a task that is not one A sent free, that has not
    /// ended, or that has files; no model key provider; already sent again;
    /// or any refusal of a Mode 2 send.
    pub async fn send_again_you_pay(&mut self, local_id: &str, caps: Caps) -> Result<TaskView> {
        let old = self
            .store
            .task(local_id)?
            .ok_or_else(|| invalid("no such task"))?;
        // A's own record, not B's claim.
        if self.starter_sent_of(local_id).is_none() {
            return Err(invalid("only a free task can be sent again at your cost"));
        }
        if !old.state.is_some_and(TaskState::is_terminal) && !super::resubmit::undelivered(&old) {
            return Err(invalid(
                "that task hasn't ended yet; send it again at your cost once it has",
            ));
        }
        if !old.attachments.is_empty() {
            return Err(invalid(
                "that task has files; send it again at your cost from the send screen",
            ));
        }
        if self.credentials.is_none() {
            return Err(invalid(
                "paying needs a model key provider (an OpenRouter management key)",
            ));
        }
        let peer = Self::task_peer(&old)?;
        self.pay_instead(&peer, &old, caps, false, PAY_TIMEOUT)
            .await
    }

    /// The opted-in resend: a free task B refused `starter_used_up`, seen
    /// by A after the user turned the setting on and within
    /// [`REFUSAL_WINDOW_MS`] of the refusal, with no newer attempt or
    /// later task in its conversation and nothing paid for it yet, is
    /// sent once as a Mode 2 task under the setting's cap, if the rolling
    /// 24 h total allows. Nothing when the setting is off or no provider
    /// is set. A task refused for any other reason (`starter_unavailable`,
    /// `cap_spend`, an interruption), one that has files, and one A did not
    /// send free are never resent. A failed send is not tried again by
    /// this, and a task left over the daily total says so on the task
    /// (`auto_pay_note`); the user's own "Send again, you pay" is still
    /// there.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub async fn auto_pay_due(&mut self) -> Result<Vec<TaskView>> {
        let Some(provider) = self.credentials.clone() else {
            return Ok(Vec::new());
        };
        let Some(auto) = self.auto_pay(provider.provider())? else {
            return Ok(Vec::new());
        };
        let tasks = self.store.tasks()?;
        let mut sent = Vec::new();
        // The caller holds the key pass meanwhile, and a key save waits for
        // it at most [`KEY_PASS_LIMIT`] and a few seconds: the sends end by
        // then. What is left is looked at on the next tick.
        let end = tokio::time::Instant::now() + KEY_PASS_LIMIT;
        for t in &tasks {
            if !self.auto_pay_candidate(t, &tasks, &auto)? {
                continue;
            }
            let Ok(peer) = Self::task_peer(t) else {
                continue;
            };
            let left = end.saturating_duration_since(tokio::time::Instant::now());
            // Too little time left for a mint to finish: next tick. Before
            // anything is reserved, so a skipped task is not counted in the
            // 24 h total.
            if left < MIN_AUTO_PAY_START {
                break;
            }
            if !self.reserve_daily(provider.provider(), &auto)? {
                self.note_auto_pay(&t.local_id, NOTE_DAILY_LIMIT);
                continue;
            }
            let caps = paid_caps(auto.spend.clone());
            match self
                .pay_instead(&peer, t, caps, true, left.min(PAY_TIMEOUT))
                .await
            {
                Ok(v) => sent.push(v),
                Err(e) => {
                    batonly_core::elog!("batonly: could not send {} at your cost: {e}", t.local_id);
                    self.note_auto_pay(&t.local_id, NOTE_NOT_SENT);
                }
            }
        }
        Ok(sent)
    }

    /// Whether `t` is a free task B refused `starter_used_up` that the
    /// setting may pay for now ([`Self::auto_pay_due`]).
    fn auto_pay_candidate(&self, t: &TaskView, all: &[TaskView], auto: &AutoPay) -> Result<bool> {
        if !(t.mode == 1
            && t.state == Some(TaskState::Rejected)
            && t.reason.as_deref() == Some(STARTER_USED_UP)
            && t.attachments.is_empty()
            && self.starter_sent_of(&t.local_id).is_some())
        {
            return Ok(false);
        }
        if self
            .store
            .meta(&format!("{STARTER_PAID}{}", t.local_id))?
            .is_some()
        {
            return Ok(false);
        }
        // Seen refused by this device, after the user turned the setting
        // on, and not long ago.
        let Some(refused_at) = self
            .store
            .meta(&format!("{STARTER_REFUSED}{}", t.local_id))?
            .and_then(|v| v.parse::<u64>().ok())
        else {
            return Ok(false);
        };
        if refused_at < auto.since_ms || now_ms().saturating_sub(refused_at) > REFUSAL_WINDOW_MS {
            return Ok(false);
        }
        // The user went on without it: a newer attempt of it, or a later
        // task in its conversation.
        let moved_on = all.iter().any(|o| {
            o.local_id != t.local_id
                && (o.resubmit_of.as_deref() == Some(t.local_id.as_str())
                    || (o.context_id == t.context_id
                        && o.agent_key == t.agent_key
                        && o.local_id > t.local_id))
        });
        Ok(!moved_on)
    }

    /// Commit the setting's cap to the rolling 24 h total of `provider`,
    /// in one transaction: `false`, with nothing committed, when it would
    /// pass the total or when the stored log can't be read (a damaged log
    /// is never taken as an empty one; the user's own button still works).
    /// The commitment stays when the send then fails (the safe direction).
    /// A log that is gone altogether can't be told from a first use.
    fn reserve_daily(&self, provider: Mode2Provider, auto: &AutoPay) -> Result<bool> {
        let key = format!("{AUTO_PAY_LOG}{}", provider_name(provider));
        let at = now_ms();
        let cap = auto.spend.picodollars();
        let limit = auto.daily_limit_pico();
        let won = self.store.update_meta(&key, |cur| {
            // A log that is there but can't be read is not "nothing spent":
            // refuse, never reset the tally to zero. Saving the setting again
            // starts a damaged log over ([`Self::set_auto_pay`]).
            let mut log = match cur {
                None => Vec::new(),
                Some(c) => parse_log(c)?,
            };
            log.retain(|(ms, _)| at.saturating_sub(*ms) <= DAY_MS);
            let total: u128 = log
                .iter()
                .fold(0, |t, (_, p)| t.saturating_add(p.parse().unwrap_or(0)));
            if total.saturating_add(cap) > limit {
                return None;
            }
            log.push((at, cap.to_string()));
            serde_json::to_string(&log).ok()
        })?;
        Ok(won.is_some())
    }

    /// Say on the refused task `local_id` why the setting did not pay for
    /// it (`auto_pay_note`), so the user sees it.
    fn note_auto_pay(&self, local_id: &str, code: &str) {
        let Ok(Some(mut t)) = self.store.task(local_id) else {
            return;
        };
        if t.auto_pay_note.as_deref() == Some(code) {
            return;
        }
        t.auto_pay_note = Some(code.to_owned());
        t.touch();
        if let Err(e) = self.store.put_task(&t) {
            batonly_core::elog!("batonly: could not note on {local_id}: {e}");
        }
    }

    /// Send the free task `old` again as a Mode 2 task with `caps`, under
    /// the claim for it ([`claim`]).
    async fn pay_instead(
        &mut self,
        peer: &DeviceId,
        old: &TaskView,
        caps: Caps,
        auto: bool,
        limit: std::time::Duration,
    ) -> Result<TaskView> {
        let claimed = match claim(&self.store, &old.local_id, auto)? {
            Claim::Won(v) => v,
            Claim::Sent => return Err(invalid("that task was already sent again at your cost")),
            Claim::InFlight => {
                return Err(invalid(
                    "a send of that task is under way; try again in a minute",
                ));
            }
            Claim::No => {
                return Err(invalid("that task can't be sent again at your cost now"));
            }
        };
        let agent = old
            .agent_key
            .split_once('/')
            .map_or("", |(_, a)| a)
            .to_owned();
        let req = SendTask {
            text: old.prompt.clone(),
            agent_id: Some(agent),
            skill_id: old.skill_id.clone(),
            mode: Some(2),
            caps,
            // The same conversation, once the old task has ended.
            follow_up_of: old
                .state
                .is_some_and(TaskState::is_terminal)
                .then(|| old.local_id.clone()),
            paid_instead: Some(PaidInstead {
                of_task: Some(old.local_id.clone()),
                auto,
            }),
            paid_claim: Some(claimed.clone()),
            ..SendTask::default()
        };
        // A provider that never answers must not hold the claim for long.
        let sent = match tokio::time::timeout(limit, self.send_task_minting(peer, &req)).await {
            Ok(r) => r,
            Err(_) => Err(invalid(
                "The model key provider didn't answer; nothing was sent.",
            )),
        };
        match sent {
            Ok(v) => Ok(v),
            Err(e) => {
                self.release_paid(&old.local_id, &claimed);
                Err(e)
            }
        }
    }

    /// [`Self::send_task_minting`] for a send that may be a free one: when
    /// A's own allowance shows none left (`starter_used_up`, not
    /// `starter_unavailable`) and "use my key automatically" is on for A's
    /// provider, the task goes as a Mode 2 task under that setting's cap.
    /// With it off, or for any other refusal, the refusal is returned and
    /// nothing is sent or minted: A asks first.
    ///
    /// # Errors
    ///
    /// As [`Self::send_task_minting`].
    pub async fn send_free_task(&mut self, peer: &DeviceId, req: &SendTask) -> Result<TaskView> {
        let e = match self.send_task_minting(peer, req).await {
            Ok(v) => return Ok(v),
            Err(e) => e,
        };
        // Never with files: the paid send is the text-only one.
        let used_up = req.files.is_empty()
            && matches!(&e, RequesterError::Coded { code, .. } if *code == STARTER_USED_UP);
        let Some(provider) = self.credentials.clone().filter(|_| used_up) else {
            return Err(e);
        };
        let Some(auto) = self.auto_pay(provider.provider())? else {
            return Err(e);
        };
        // The same daily total as the resend of a refused task.
        if !self.reserve_daily(provider.provider(), &auto)? {
            return Err(e);
        }
        // The user's own cap on this send, if lower, still holds: the
        // opt-in's cap is a ceiling, never a raise.
        let spend = match req.caps.spend_usd.clone() {
            Some(s) if s < auto.spend => s,
            _ => auto.spend.clone(),
        };
        let paid = SendTask {
            mode: Some(2),
            caps: paid_caps(spend),
            paid_instead: Some(PaidInstead {
                of_task: None,
                auto: true,
            }),
            paid_claim: None,
            ..req.clone()
        };
        self.send_task_minting(peer, &paid).await
    }
}

#[cfg(test)]
#[path = "starter_tests.rs"]
mod tests;
