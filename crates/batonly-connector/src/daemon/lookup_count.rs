//! The pages the lookup tool opened for each card (C26, #1427). The tool
//! tells the connector each page it really opened, for the agent (or the
//! friend's copy) it serves (`lookup.opened` on the control channel,
//! [`crate::lookup::report`]); refused addresses are never told. The
//! connector counts the page for the one card running on that agent, so a
//! finished piece can say "Sam's agent read 2 web pages."
//!
//! A page opened while more than one card runs on the same agent cannot be
//! told apart: each of those cards' counts becomes [`PageCount::Unknown`],
//! and the piece says nothing of web pages (Dee, ninth design handover; Sam,
//! 15 Dec). A page opened while no card runs counts for none.
//!
//! A lookup refused because lookups are paused for the whole computer (a
//! full-tunnel VPN, offline, nothing can be checked; C27,
//! [`crate::lookup::paused`]) is told too (`lookup.paused`), and marks every
//! card running on that agent: the card came back without its lookup, and
//! its back says so in place of the web-pages line (Dee, 15 Dec). One
//! address refused is never told and marks nothing.
//!
//! A search the tool was refused (C63: no key, the month's searches used
//! up, a key Tavily no longer accepts) marks the one card running on that
//! agent, so its back can say Dee's sentence ([`SEARCH_REFUSED`]). With
//! more than one card running there, it marks none: the sentence is said
//! only of a card that surely tried.
//!
//! A card waiting for an answer has no turn running: it is idle
//! ([`LookupCounts::set_idle`]) and a page opened meanwhile is not its own.
//! On Hermes each copy of an agent for one friend reports under the copy's
//! own ID (`rh-req-…`); those reports count for the agent it is a copy of
//! ([`LookupCounts::set_copies_of`]).
//!
//! The counts live in memory only and hold no address and no search
//! words. Every task's count starts when it starts working and finishes
//! when it ends (`orchestrator/card_lookups.rs`, C73); a finished card
//! carries only the number, as `web_pages` in its task metadata.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::lookup::paused::Paused;

/// What a card's count says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageCount {
    /// Exactly this many pages were opened for the card.
    Exact(u32),
    /// Pages were opened while another card ran on the same agent, so the
    /// number is not known (it is at least one).
    Unknown,
}

/// What a finished card's lookups say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CardLookups {
    /// The pages opened.
    pub pages: PageCount,
    /// The last pause a lookup of the card met, if any.
    pub paused: Option<Paused>,
    /// Its agent tried to search and was refused ([`SEARCH_REFUSED`], C63).
    pub search_refused: bool,
}

/// The back of a card whose agent tried to search and was refused (Dee,
/// C63), with the owner's name for `{owner}`. It goes where "Sam's agent
/// read 2 web pages." goes, before that line when pages were opened too;
/// a card that never tried to search gets nothing. The same sentence when
/// the owner has no key and when the month's searches are used up.
pub const SEARCH_REFUSED: &str = "{owner}'s agent can't search the web right now, so it could open only pages it had the address of.";

/// [`SEARCH_REFUSED`] where there is no owner's name (Dee, C63).
pub const SEARCH_REFUSED_UNNAMED: &str = "Your friend's agent can't search the web right now, so it could open only pages it had the address of.";

/// When such a card comes back not done, its slip's cause is the same
/// sentence, followed by this (Dee, C63).
pub const SEARCH_REFUSED_NOT_DONE: &str = "Add the page's address to your card and pass it again.";

/// One running card's count.
#[derive(Debug, Clone, Copy)]
struct Running {
    card: u64,
    pages: u32,
    unknown: bool,
    paused: Option<Paused>,
    search_refused: bool,
    /// Waiting for an answer (the friend's or the owner's): its turn is
    /// over until then, so a page opened meanwhile is not its own and does
    /// not make the card running beside it unknown ([`LookupCounts::set_idle`]).
    idle: bool,
}

/// A card whose count has begun.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "finish the count with `LookupCounts::finish`"]
pub struct Ticket {
    agent: String,
    card: u64,
}

/// Every agent's running cards and their counts.
#[derive(Debug, Default)]
pub struct LookupCounts {
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    next: u64,
    running: HashMap<String, Vec<Running>>,
    /// The agent served with a copy per requester whose copies report
    /// under their own IDs ([`LookupCounts::set_copies_of`]).
    copies_of: Option<String>,
}

impl Inner {
    /// The agent a report from `agent` counts for: a copy's own ID
    /// (`rh-req-…`, Hermes) counts for the agent it is a copy of, so a
    /// page a copy opened while another copy of the same agent ran makes
    /// both unknown, as on OpenClaw, whose copies report under the agent's
    /// ID.
    fn key(&self, agent: &str) -> String {
        match &self.copies_of {
            Some(of) if agent.starts_with(crate::instances::InstanceId::PREFIX) => of.clone(),
            _ => agent.to_owned(),
        }
    }

    /// The running entry of `t`, if it is still running.
    fn find(&mut self, t: &Ticket) -> Option<&mut Running> {
        self.running
            .get_mut(&t.agent)?
            .iter_mut()
            .find(|c| c.card == t.card)
    }

    /// The cards of `agent` whose turn runs (not waiting for an answer).
    fn active(&mut self, agent: &str) -> Vec<&mut Running> {
        let key = self.key(agent);
        self.running
            .get_mut(&key)
            .map(|cards| cards.iter_mut().filter(|c| !c.idle).collect())
            .unwrap_or_default()
    }
}

impl LookupCounts {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Copies of agent `of` (`None`: of none) report under their own
    /// copy IDs; their reports count for `of` (C73: Hermes gives each copy
    /// its own lookup tool, `--agent rh-req-…`).
    pub fn set_copies_of(&self, of: Option<String>) {
        self.lock().copies_of = of;
    }

    /// A card starts on `agent`.
    pub fn begin(&self, agent: &str) -> Ticket {
        let mut g = self.lock();
        let agent = &g.key(agent);
        g.next += 1;
        let card = g.next;
        g.running
            .entry(agent.to_owned())
            .or_default()
            .push(Running {
                card,
                pages: 0,
                unknown: false,
                paused: None,
                search_refused: false,
                idle: false,
            });
        Ticket {
            agent: agent.to_owned(),
            card,
        }
    }

    /// A task already running on `agent` whose start this process did not
    /// see (it was running when the connector restarted): its count is
    /// [`PageCount::Unknown`] from the start, so its pages make every card
    /// running beside it unknown too, never a wrong number.
    pub fn begin_unknown(&self, agent: &str) -> Ticket {
        let t = self.begin(agent);
        if let Some(c) = self.lock().find(&t) {
            c.unknown = true;
        }
        t
    }

    /// The card of `ticket` waits for an answer (`true`) or runs again
    /// (`false`). While it waits, pages opened on its agent are not its
    /// own: they count for the card running beside it, if one alone runs.
    pub fn set_idle(&self, ticket: &Ticket, idle: bool) {
        if let Some(c) = self.lock().find(ticket) {
            c.idle = idle;
        }
    }

    /// The tool opened a page for `agent`. Whether it counted for exactly
    /// one card.
    pub fn opened(&self, agent: &str) -> bool {
        let mut g = self.lock();
        match g.active(agent).as_mut_slice() {
            [] => false,
            [one] => {
                one.pages = one.pages.saturating_add(1);
                true
            }
            many => {
                for c in many {
                    c.unknown = true;
                }
                false
            }
        }
    }

    /// A lookup for `agent` was refused because lookups are paused for the
    /// whole computer (`why`): every card running on it is marked. Whether
    /// any was.
    pub fn paused(&self, agent: &str, why: Paused) -> bool {
        let mut g = self.lock();
        let mut cards = g.active(agent);
        for c in &mut cards {
            c.paused = Some(why);
        }
        !cards.is_empty()
    }

    /// The tool was refused a search for `agent` (C63). Whether it marked
    /// exactly one card.
    pub fn search_refused(&self, agent: &str) -> bool {
        let mut g = self.lock();
        match g.active(agent).as_mut_slice() {
            [one] => {
                one.search_refused = true;
                true
            }
            _ => false,
        }
    }

    /// The card of `ticket` finished: its count, the pause its lookups
    /// met, and whether a search was refused.
    #[allow(clippy::needless_pass_by_value)] // the ticket is used up: a card is finished once
    pub fn finish(&self, ticket: Ticket) -> CardLookups {
        const NONE: CardLookups = CardLookups {
            pages: PageCount::Exact(0),
            paused: None,
            search_refused: false,
        };
        let mut g = self.lock();
        let Some(cards) = g.running.get_mut(&ticket.agent) else {
            return NONE;
        };
        let Some(i) = cards.iter().position(|c| c.card == ticket.card) else {
            return NONE;
        };
        let c = cards.remove(i);
        if cards.is_empty() {
            g.running.remove(&ticket.agent);
        }
        CardLookups {
            pages: if c.unknown {
                PageCount::Unknown
            } else {
                PageCount::Exact(c.pages)
            },
            paused: c.paused,
            search_refused: c.search_refused,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_card_counts_each_page() {
        let counts = LookupCounts::default();
        let t = counts.begin("shared");
        assert!(counts.opened("shared"));
        assert!(counts.opened("shared"));
        assert_eq!(counts.finish(t).pages, PageCount::Exact(2));
    }

    #[test]
    fn a_page_with_no_card_running_counts_for_none() {
        let counts = LookupCounts::default();
        assert!(!counts.opened("shared"));
        let t = counts.begin("shared");
        assert_eq!(counts.finish(t).pages, PageCount::Exact(0));
    }

    #[test]
    fn a_page_on_another_agent_does_not_count() {
        let counts = LookupCounts::default();
        let t = counts.begin("rh-req-a");
        assert!(!counts.opened("rh-req-b"));
        assert_eq!(counts.finish(t).pages, PageCount::Exact(0));
    }

    #[test]
    fn a_page_while_two_cards_run_makes_both_unknown() {
        let counts = LookupCounts::default();
        let a = counts.begin("shared");
        assert!(counts.opened("shared"));
        let b = counts.begin("shared");
        assert!(!counts.opened("shared"));
        assert_eq!(counts.finish(a).pages, PageCount::Unknown);
        // b alone again: still unknown, its first page could have been a's.
        assert!(counts.opened("shared"));
        assert_eq!(counts.finish(b).pages, PageCount::Unknown);
    }

    #[test]
    fn a_task_begun_unknown_makes_the_card_beside_it_unknown() {
        let counts = LookupCounts::default();
        let lost = counts.begin_unknown("shared");
        assert_eq!(counts.finish(lost).pages, PageCount::Unknown);
        let lost = counts.begin_unknown("shared");
        let card = counts.begin("shared");
        assert!(!counts.opened("shared"));
        assert_eq!(counts.finish(card).pages, PageCount::Unknown);
        assert_eq!(counts.finish(lost).pages, PageCount::Unknown);
    }

    #[test]
    fn a_card_waiting_for_an_answer_is_not_running() {
        let counts = LookupCounts::default();
        let waits = counts.begin("shared");
        let runs = counts.begin("shared");
        counts.set_idle(&waits, true);
        assert!(counts.opened("shared"));
        assert!(counts.search_refused("shared"));
        assert!(counts.paused("shared", Paused::Offline));
        let w = counts.finish(waits);
        assert_eq!(
            w,
            CardLookups {
                pages: PageCount::Exact(0),
                paused: None,
                search_refused: false,
            }
        );
        let r = counts.finish(runs);
        assert_eq!(r.pages, PageCount::Exact(1));
        assert!(r.search_refused);
        assert_eq!(r.paused, Some(Paused::Offline));
        // Working again, it counts again.
        let a = counts.begin("shared");
        counts.set_idle(&a, true);
        assert!(!counts.opened("shared"));
        counts.set_idle(&a, false);
        assert!(counts.opened("shared"));
        assert_eq!(counts.finish(a).pages, PageCount::Exact(1));
    }

    #[test]
    fn a_copy_reports_for_the_agent_it_is_a_copy_of() {
        let counts = LookupCounts::default();
        // Without the setting a copy's report is its own agent's.
        let card = counts.begin("research");
        assert!(!counts.opened("rh-req-0123456789ab"));
        assert_eq!(counts.finish(card).pages, PageCount::Exact(0));
        counts.set_copies_of(Some("research".into()));
        let card = counts.begin("research");
        assert!(counts.opened("rh-req-0123456789ab"));
        // Two friends' copies at once: not known.
        let other = counts.begin("research");
        assert!(!counts.opened("rh-req-ba9876543210"));
        assert_eq!(counts.finish(card).pages, PageCount::Unknown);
        assert_eq!(counts.finish(other).pages, PageCount::Unknown);
        // Another agent's report is not a copy's.
        let card = counts.begin("research");
        assert!(!counts.opened("other"));
        assert_eq!(counts.finish(card).pages, PageCount::Exact(0));
    }

    #[test]
    fn a_pause_marks_every_card_running_on_the_agent() {
        let counts = LookupCounts::default();
        assert!(!counts.paused("shared", Paused::Vpn));
        let a = counts.begin("shared");
        let b = counts.begin("shared");
        let other = counts.begin("other");
        assert!(counts.paused("shared", Paused::Offline));
        assert_eq!(
            counts.finish(a),
            CardLookups {
                pages: PageCount::Exact(0),
                paused: Some(Paused::Offline),
                search_refused: false,
            }
        );
        assert_eq!(counts.finish(b).paused, Some(Paused::Offline));
        assert_eq!(counts.finish(other).paused, None);
        // A card begun after the pause is not marked by it.
        let c = counts.begin("shared");
        assert_eq!(counts.finish(c).paused, None);
    }

    #[test]
    fn two_cards_that_overlap_without_a_page_stay_exact() {
        let counts = LookupCounts::default();
        let a = counts.begin("shared");
        assert!(counts.opened("shared"));
        let b = counts.begin("shared");
        assert_eq!(counts.finish(a).pages, PageCount::Exact(1));
        assert!(counts.opened("shared"));
        assert_eq!(counts.finish(b).pages, PageCount::Exact(1));
    }

    #[test]
    fn a_refused_search_marks_the_one_card_running() {
        let counts = LookupCounts::default();
        assert!(!counts.search_refused("shared"));
        let a = counts.begin("shared");
        assert!(counts.search_refused("shared"));
        assert!(counts.opened("shared"));
        let f = counts.finish(a);
        assert!(f.search_refused);
        assert_eq!(f.pages, PageCount::Exact(1));
        // A card that never tried gets nothing; with two running, none is
        // marked.
        let b = counts.begin("shared");
        let c = counts.begin("shared");
        assert!(!counts.search_refused("shared"));
        assert!(!counts.finish(b).search_refused);
        assert!(!counts.finish(c).search_refused);
    }
}
