//! The grant `batonly pair show` offers once B has paired with A (#9).
//!
//! pairing.md says B's connector issues A's first grant after pairing. It
//! is never issued silently: B sees exactly what it allows (agents, skills,
//! modes, caps, expiry) and says yes at the terminal, or passes `--grant`
//! to issue it without asking. Without either, or without a terminal,
//! nothing is granted and the command to grant later is printed. A grant
//! offered here always has a wall-clock cap per task.

use std::collections::BTreeSet;
use std::io::{self, BufRead as _, IsTerminal as _, Write as _};
use std::path::Path;

use batonly_connector::daemon::{self, ConnectorConfig, GrantSpec, config::GrantDraft};
use batonly_connector::sharing;
use batonly_core::grant::Grant;
use batonly_core::pairing::PeerRecord;
use batonly_core::types::{DeviceId, Timestamp};
use serde_json::json;

use crate::commands::{clean, clean_name};
use crate::connector::{
    GrantSent, IssueOpts, Out, SKILLS_NOTE, WAIT_SECS, grant_lines, submit_grant_command,
};
use crate::exit;

/// What to do about a grant after pairing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantOffer {
    /// `--grant`: issue the grant shown.
    Issue,
    /// Neither flag: ask at a terminal, else grant nothing.
    Ask,
    /// `--no-grant`.
    Skip,
}

/// A stand-in device ID for checking a grant before the peer is known.
const PLACEHOLDER: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// The modes the connector serves with this config. A grant gets mode 3
/// only when B names it, and the running connector decides whether each
/// agent is ready for it (its enabled template).
pub(crate) use batonly_connector::daemon::pair_invite::offered_modes;

/// The grant `opts` would make for `requester` under `cfg` as a new grant,
/// `approved` the skills B approved for its agents
/// ([`crate::connector::approved_skills`], `auto` by default; #444)
/// (unsigned; the connector builds and signs its own from the same spec).
///
/// # Errors
///
/// No wall-clock cap, or the connector would refuse the spec.
pub fn preview(
    cfg: &ConnectorConfig,
    opts: &IssueOpts,
    approved: &BTreeSet<String>,
    provider: &DeviceId,
    requester: &DeviceId,
) -> Result<Grant, String> {
    if opts.wall_clock == Some(0) || opts.no_wall_clock {
        return Err(
            "a grant offered at pairing needs a wall-clock cap per task (--wall-clock SECS); to grant one without, use `batonly grant issue --no-wall-clock` afterwards"
                .into(),
        );
    }
    let modes = offered_modes(cfg);
    opts.check_starter()?;
    opts.new_spec(approved)
        .to_grant(&GrantDraft {
            agents: &cfg.agents,
            offered_modes: &modes,
            provider: provider.clone(),
            requester: requester.clone(),
            grant_id: batonly_connector::ids::new_id()
                .parse()
                .map_err(|e| format!("{e}"))?,
            revision: 1,
            now: Timestamp::now(),
            starter_key_bound: cfg.starter.is_some(),
        })
        .map_err(|e| format!("the grant would be refused: {e}"))
}

/// [`preview`] for a new grant to `requester` as `batonly grant issue`
/// makes it, for the notes B reads before it is queued; `None` when the
/// grant would be refused (the connector says why when it runs it).
pub(crate) fn new_grant_preview(
    cfg: &ConnectorConfig,
    opts: &IssueOpts,
    approved: &BTreeSet<String>,
    requester: &DeviceId,
) -> Option<Grant> {
    let provider: DeviceId = PLACEHOLDER.parse().ok()?;
    preview(cfg, opts, approved, &provider, requester).ok()
}

/// `opts` with everything the connector would otherwise fill in from its
/// config written out from `shown`: the agents, every skill's policy (per
/// agent too), the modes and the expiry shown, marked pinned. A new grant (`expect_new`):
/// the connector refuses it if the device has a live grant by then, so a
/// grant offered at pairing never replaces one with defaults (#392).
#[must_use]
pub fn pinned_spec(opts: &IssueOpts, shown: &Grant) -> GrantSpec {
    let mut spec = opts.spec();
    spec.agents = shown
        .agents
        .iter()
        .map(|a| a.agent_id.to_string())
        .collect();
    spec.skills = shown
        .agents
        .iter()
        .flat_map(|a| a.skills.iter().map(|(k, p)| (k.clone(), *p)))
        .collect();
    spec.modes = shown
        .agents
        .first()
        .map(|a| a.modes.iter().map(|m| m.number()).collect())
        .unwrap_or_default();
    spec.pinned = true;
    crate::connector::pin_to_shown(&mut spec, shown);
    spec.expect_new = true;
    spec
}

fn load_config(dir: &Path) -> Result<Option<ConnectorConfig>, String> {
    let path = daemon::config_path(dir);
    if !path.exists() {
        return Ok(None);
    }
    ConnectorConfig::load(&path)
        .map(Some)
        .map_err(|e| e.to_string())
}

/// Before pairing: refuse options that could not make a grant, so a
/// mistake does not cost a pairing.
///
/// # Errors
///
/// `--grant` without a connector, or a grant the connector would refuse.
pub fn precheck(dir: &Path, offer: GrantOffer, opts: &IssueOpts) -> Result<(), String> {
    if offer == GrantOffer::Skip {
        return Ok(());
    }
    let placeholder: DeviceId = PLACEHOLDER.parse().map_err(|e| format!("{e}"))?;
    match load_config(dir) {
        Ok(Some(cfg)) => {
            let approved = crate::connector::approved_skills(dir, &cfg, &opts.agents);
            preview(&cfg, opts, &approved, &placeholder, &placeholder).map(|_| ())
        }
        Ok(None) if offer == GrantOffer::Issue => Err(format!(
            "--grant needs the connector set up on this device ({} is missing; `batonly connector init`)",
            daemon::config_path(dir).display()
        )),
        Err(e) if offer == GrantOffer::Issue => Err(e),
        // Nothing to offer, or asked later and the problem is shown then.
        Ok(None) | Err(_) => Ok(()),
    }
}

/// Why the connector would refuse `grant` as a second requester on a
/// shared agent ([`batonly_connector::sharing`]), by `connector.toml` in
/// `dir` and the stores on disk; `None` if it would not, or the stores
/// cannot be read. Advisory: the running connector's config (it may have
/// been started with `--config`, or not restarted since an edit) and its
/// own check decide.
fn second_requester(dir: &Path, cfg: &ConnectorConfig, grant: &Grant) -> Option<String> {
    if cfg.sharing.multiple_requesters {
        return None;
    }
    let grants = daemon::sharing_grants(dir).ok()?;
    let agents: Vec<&str> = grant.agents.iter().map(|a| a.agent_id.as_str()).collect();
    let holders = grants.conflicts(&grant.requester, &agents, None);
    (!holders.is_empty()).then(|| sharing::refusal(&grant.requester, &holders))
}

/// What `peer` already holds, if anything, that an offer at pairing must
/// not replace: a live grant, or one stored but unreadable (a `grant
/// issue` decides about that one, with B told nothing carries over).
fn live_grant(dir: &Path, peer: &DeviceId) -> Result<Option<(String, String)>, String> {
    if let Some(g) = crate::connector::current_grant(dir, peer)? {
        let what = format!(
            "this device already has a grant (revision {}), kept as it is. The other device may no longer hold it (for example, it unpaired while this computer was offline)",
            g.revision
        );
        let next = if g.is_expired_at(Timestamp::now()) {
            "It has expired: to send it again, run `{later} --expires-days <days>`, which shows what changes before anything is issued."
        } else {
            "To send it again unchanged, run `{later}`; with options it changes the grant, showing what changes before anything is issued."
        };
        return Ok(Some((what, next.to_owned())));
    }
    Ok(daemon::unreadable_grant(dir, peer)
        .map_err(|e| e.to_string())?
        .map(|id| {
            (
                format!("this device has a stored grant ({id}) that can't be read, kept as it is"),
                "To replace it with a new grant, run `{later}`; it says nothing carries over and asks first.".to_owned(),
            )
        }))
}

/// After pairing with `peer`: show the grant and issue it if B agrees.
/// Returns the exit code: pairing succeeded, so `DONE` unless the grant
/// B asked for was refused.
#[allow(clippy::too_many_lines)] // one dialogue, step by step
pub fn offer(dir: &Path, peer: &PeerRecord, offer: GrantOffer, opts: &IssueOpts, json: bool) -> u8 {
    if offer == GrantOffer::Skip {
        return exit::DONE;
    }
    let id = &peer.device_id;
    let later = format!("batonly grant issue {id}");
    let say = |l: &str| {
        // Standard output carries the pairing JSON with --json.
        if json {
            eprintln!("{l}");
        } else {
            println!("{l}");
        }
    };
    let cfg = match load_config(dir) {
        Ok(Some(c)) => c,
        Ok(None) => {
            say("");
            say(&format!(
                "Nothing is shared with it yet. To share an agent, set up the connector (`batonly connector init`), then run `{later}`."
            ));
            return exit::DONE;
        }
        Err(e) => {
            eprintln!("Not granted: {}", clean(&e));
            say(&format!("Fix connector.toml, then run `{later}`."));
            return if offer == GrantOffer::Issue {
                exit::NOT_DONE
            } else {
                exit::DONE
            };
        }
    };
    // A device that already has a grant (pairing again) keeps it: the
    // offer is a new grant from defaults, which must not replace it. The
    // other device may have dropped its copy, though (it unpaired while
    // this computer was offline, or paired again to repair its key): `grant
    // issue` with no options sends it again unchanged, as a new revision,
    // and changes it with the changes shown first (#392).
    let not_done = if offer == GrantOffer::Issue {
        exit::NOT_DONE
    } else {
        exit::DONE
    };
    match live_grant(dir, id) {
        Ok(None) => {}
        Ok(Some((what, next))) => {
            eprintln!("Not granted: {what}.");
            say(&next.replace("{later}", &later));
            return not_done;
        }
        Err(e) => {
            eprintln!("Not granted: {}", clean(&e));
            say(&format!("Run `{later}` once that is fixed."));
            return not_done;
        }
    }
    // The grant names this computer's ID as its provider: never one a
    // device key change past "sent" is about to replace (#279, R2-1).
    if let Some((_, why)) = batonly_client::pairing::rotation_sent_refusal(
        &batonly_relay_client::device_dir::DataDir::new(dir),
        "offer a grant",
    ) {
        eprintln!("Not granted: {}", clean(&why));
        say(&format!("Run `{later}` once the key change has finished."));
        return not_done;
    }
    let provider = match crate::pair::identity(dir) {
        Ok(i) => i.device.device_id(),
        Err(e) => {
            eprintln!("Not granted: {}", clean(&e));
            return exit::NOT_DONE;
        }
    };
    let approved = crate::connector::approved_skills(dir, &cfg, &opts.agents);
    // Free tasks pre-ticked only while the running connector's starter key
    // is ok.
    let (opts, tick_note) = crate::connector::pre_tick(dir, &cfg, opts);
    if let Some(n) = tick_note {
        eprintln!("{}", clean(&n));
    }
    let opts = &opts;
    let grant = match preview(&cfg, opts, &approved, &provider, id) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("Not granted: {}", clean(&e));
            say(&format!("Run `{later}` with other options."));
            return exit::NOT_DONE;
        }
    };
    // One requester per shared agent (#283): the connector would refuse it,
    // so it is not offered. The pairing stands; only `--grant` (B asked for
    // the grant) makes this a failure. The connector checks again when it
    // runs a `grant issue`.
    if let Some(why) = second_requester(dir, &cfg, &grant) {
        eprintln!(
            "Not granted: the connector will refuse a grant to {id} by connector.toml here \
             (the running connector's config decides): {}.",
            clean(&why)
        );
        say(&format!("Once that is settled, run `{later}`."));
        return if offer == GrantOffer::Issue {
            exit::NOT_DONE
        } else {
            exit::DONE
        };
    }
    let name = peer
        .name
        .as_deref()
        .map_or_else(|| "the other device".to_owned(), clean_name);
    let interactive = offer == GrantOffer::Ask && io::stdin().is_terminal();
    if offer == GrantOffer::Ask && !interactive {
        say("");
        say(&format!(
            "Nothing is shared with {name} yet (no terminal to ask). Run `{later}`, or pair with --grant next time."
        ));
        return exit::DONE;
    }
    eprintln!();
    eprintln!("Grant for {name}: what it may use on this computer");
    for l in grant_lines(&grant, None).iter().skip(1) {
        eprintln!("{l}");
    }
    if grant.expires_at.is_none() {
        eprintln!("  no expiry");
    }
    for l in crate::connector::starter_notes(dir, &cfg, &grant) {
        eprintln!("{l}");
    }
    eprintln!("{SKILLS_NOTE}");
    if interactive {
        eprint!("Issue this grant now? (`batonly grant revoke` takes it back) [y/N] ");
        let _ = io::stderr().flush();
        let mut line = String::new();
        let yes = matches!(io::stdin().lock().read_line(&mut line), Ok(n) if n > 0)
            && matches!(line.trim(), "y" | "Y" | "yes" | "Yes");
        if !yes {
            say(&format!(
                "Not granted. To grant later: `{later}` (see `batonly grant issue --help`)."
            ));
            return exit::DONE;
        }
    }
    // Exactly what B was shown: the connector refuses it if its config has
    // changed since, instead of filling in agents, skills or modes.
    let body = json!({"op": "grant.issue", "peer": id, "spec": pinned_spec(opts, &grant)});
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Not granted: could not start: {e}");
            return exit::NOT_DONE;
        }
    };
    let out = if json { Out::Stderr } else { Out::Text };
    match rt.block_on(submit_grant_command(dir, &body, WAIT_SECS, out)) {
        // Queued: the connector issues it when it starts; it said so.
        GrantSent::Done | GrantSent::Queued => exit::DONE,
        GrantSent::Failed => exit::NOT_DONE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use batonly_core::grant::SkillPolicy;
    use batonly_core::types::Mode;

    fn opts() -> IssueOpts {
        IssueOpts {
            agents: Vec::new(),
            skills: Vec::new(),
            default_policy: None,
            wall_clock: None,
            no_wall_clock: false,
            concurrent: None,
            expires_days: None,
            modes: Vec::new(),
            spend: None,
            turns: None,
            auto_resubmit: None,
            plain_chat: None,
            max_keep_s: None,
            starter: None,
            starter_spend: None,
            no_starter: false,
            starter_default: false,
        }
    }

    const CONFIG: &str = "[runtime]\nkind = \"fake\"\n[[agents]]\nid = \"research\"\nskills = [{ id = \"summarise\" }, { id = \"send-email\" }]\n";

    fn ids() -> (DeviceId, DeviceId) {
        (
            PLACEHOLDER.parse().unwrap(),
            "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                .parse()
                .unwrap(),
        )
    }

    #[test]
    fn the_default_grant_is_conservative_and_capped() {
        let cfg = ConnectorConfig::parse(CONFIG).unwrap();
        let (b, a) = ids();
        let g = preview(&cfg, &opts(), &BTreeSet::new(), &b, &a).unwrap();
        assert_eq!(g.requester, a);
        assert_eq!(g.caps.wall_clock_s, Some(3600));
        assert_eq!(g.concurrent_tasks, 2);
        assert!(g.expires_at.is_some());
        let ag = &g.agents[0];
        assert_eq!(ag.modes, [Mode::BHosts]);
        // #444: unlisted skills `ask`, plain chat `auto`.
        assert_eq!(ag.default_skill_policy, SkillPolicy::Ask);
        assert_eq!(ag.plain_chat, Some(SkillPolicy::Auto));
        // #391: listed skills B did not approve are `ask` unless B names
        // them `auto`.
        assert_eq!(ag.skills["summarise"], SkillPolicy::Ask);
        assert_eq!(ag.skills["send-email"], SkillPolicy::Ask);
        let lines = grant_lines(&g, None).join("\n");
        assert!(
            lines.contains("agent research: modes [1], plain chat auto,"),
            "{lines}"
        );
        // An approved skill is `auto` (#444), and the pinned spec keeps
        // plain chat and every policy as shown.
        let approved = BTreeSet::from(["summarise".to_owned()]);
        let mut o = opts();
        o.plain_chat = Some(crate::connector::Policy::Ask);
        let g = preview(&cfg, &o, &approved, &b, &a).unwrap();
        assert_eq!(g.agents[0].skills["summarise"], SkillPolicy::Auto);
        assert_eq!(g.agents[0].plain_chat, Some(SkillPolicy::Ask));
        let spec = pinned_spec(&o, &g);
        assert_eq!(spec.agent_plain_chat["research"], SkillPolicy::Ask);
        assert_eq!(
            spec.agent_skills["research"]["summarise"],
            SkillPolicy::Auto
        );
        let again = spec
            .to_grant(&GrantDraft {
                agents: &cfg.agents,
                offered_modes: &offered_modes(&cfg),
                provider: b.clone(),
                requester: a.clone(),
                grant_id: g.grant_id.clone(),
                revision: 1,
                now: Timestamp::now(),
                starter_key_bound: false,
            })
            .unwrap();
        assert_eq!(again.agents, g.agents);
        assert!(
            lines.contains("caps per task (grant default): 3600 s wall clock, no spend cap, no model-request cap"),
            "{lines}"
        );
        assert!(lines.contains("at most 2 task(s) at once"), "{lines}");
    }

    #[test]
    fn the_pinned_spec_rebuilds_the_grant_shown_or_is_refused() {
        let cfg = ConnectorConfig::parse(CONFIG).unwrap();
        let (b, a) = ids();
        let mut o = opts();
        o.skills = vec![("summarise".into(), SkillPolicy::Auto)];
        let shown = preview(&cfg, &o, &BTreeSet::new(), &b, &a).unwrap();
        let spec = pinned_spec(&o, &shown);
        assert!(spec.pinned);
        assert_eq!(spec.agents, ["research"]);
        assert_eq!(spec.modes, [1]);
        assert_eq!(spec.skills["summarise"], SkillPolicy::Auto);
        assert_eq!(spec.skills["send-email"], SkillPolicy::Ask);
        // A new grant, never a replacement for a live one (#430 review),
        // with each agent's skills and the expiry as shown.
        assert!(spec.expect_new);
        assert!(spec.base_grant_id.is_none() && spec.base_revision.is_none());
        assert_eq!(spec.agent_skills["research"], shown.agents[0].skills);
        assert_eq!(spec.expires_at, shown.expires_at);
        assert!(spec.expires_in_days.is_none());
        let draft = |cfg: &ConnectorConfig| {
            let modes = offered_modes(cfg);
            spec.to_grant(&GrantDraft {
                agents: &cfg.agents,
                offered_modes: &modes,
                provider: b.clone(),
                requester: a.clone(),
                grant_id: batonly_connector::ids::new_id().parse().unwrap(),
                revision: 1,
                now: Timestamp::now(),
                starter_key_bound: false,
            })
        };
        let issued = draft(&cfg).unwrap();
        assert_eq!(issued.agents, shown.agents);
        assert_eq!(issued.caps, shown.caps);
        assert_eq!(issued.expires_at, shown.expires_at);
        // connector.toml changed before the queued grant ran: refused, not wider.
        let more = ConnectorConfig::parse(&CONFIG.replace(
            "{ id = \"send-email\" }",
            "{ id = \"send-email\" }, { id = \"shell\" }",
        ))
        .unwrap();
        assert!(draft(&more).unwrap_err().0.contains("shell"));
        let m2 = ConnectorConfig::parse(&format!("{CONFIG}[mode2]\n")).unwrap();
        assert!(draft(&m2).is_err());
    }

    #[test]
    fn mode2_config_offers_mode_2_only() {
        let cfg = ConnectorConfig::parse(&format!("{CONFIG}[mode2]\n")).unwrap();
        let (b, a) = ids();
        let mut o = opts();
        o.spend = Some("0.50".into());
        o.turns = Some(40);
        let g = preview(&cfg, &o, &BTreeSet::new(), &b, &a).unwrap();
        assert_eq!(g.agents[0].modes, [Mode::APaysTokens]);
        let lines = grant_lines(&g, None).join("\n");
        assert!(
            lines.contains(
                "caps per task (grant default): 3600 s wall clock, $0.50 model spend (mode 2), 40 model requests (mode 2)"
            ),
            "{lines}"
        );
    }

    #[test]
    fn a_mode_2_spend_cap_too_small_to_mint_is_refused_at_pairing() {
        let (b, a) = ids();
        let mut opt = opts();
        opt.spend = Some("0".into());
        let m2 = format!("{CONFIG}[mode2]\n");
        let cfg = ConnectorConfig::parse(&m2).unwrap();
        let err = preview(&cfg, &opt, &BTreeSet::new(), &b, &a).unwrap_err();
        assert!(err.contains("too small for any mode 2 task"), "{err}");
        // Checked before the link is shown, too.
        let dir = tempfile::tempdir().unwrap();
        let path = daemon::config_path(dir.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &m2).unwrap();
        let err = precheck(dir.path(), GrantOffer::Ask, &opt).unwrap_err();
        assert!(err.contains("too small for any mode 2 task"), "{err}");
        opt.spend = Some("0.000001".into());
        assert!(precheck(dir.path(), GrantOffer::Ask, &opt).is_ok());
    }

    #[test]
    fn no_wall_clock_cap_or_bad_names_are_refused() {
        let cfg = ConnectorConfig::parse(CONFIG).unwrap();
        let (b, a) = ids();
        let mut o = opts();
        o.wall_clock = Some(0);
        assert!(
            preview(&cfg, &o, &BTreeSet::new(), &b, &a)
                .unwrap_err()
                .contains("wall-clock cap")
        );
        // Nor with --no-wall-clock: that is for `grant issue`, with its warning.
        let mut o = opts();
        o.no_wall_clock = true;
        let e = preview(&cfg, &o, &BTreeSet::new(), &b, &a).unwrap_err();
        assert!(e.contains("grant issue --no-wall-clock"), "{e}");
        let mut o = opts();
        o.agents = vec!["nope".into()];
        assert!(
            preview(&cfg, &o, &BTreeSet::new(), &b, &a)
                .unwrap_err()
                .contains("no configured agent")
        );
        let mut o = opts();
        o.skills = vec![("shell".into(), SkillPolicy::Auto)];
        assert!(preview(&cfg, &o, &BTreeSet::new(), &b, &a).is_err());
    }

    /// What the app is offered after pairing is what `pair show` offers.
    #[test]
    fn the_connector_offers_the_grant_this_command_does() {
        use batonly_connector::daemon::pair_invite;
        let approved = BTreeSet::from(["summarise".to_owned()]);
        for starter_default in [false, true] {
            let mut o = opts();
            o.starter_default = starter_default;
            let mut cli = o.new_spec(&approved);
            cli.expect_new = true;
            assert_eq!(cli, pair_invite::offer_spec(&approved, starter_default));
        }
        assert_eq!(pair_invite::DEFAULT_RELAY, crate::pair::DEFAULT_RELAY);
    }

    #[test]
    fn precheck_needs_a_connector_only_for_grant() {
        let dir = tempfile::tempdir().unwrap();
        assert!(precheck(dir.path(), GrantOffer::Skip, &opts()).is_ok());
        assert!(precheck(dir.path(), GrantOffer::Ask, &opts()).is_ok());
        let e = precheck(dir.path(), GrantOffer::Issue, &opts()).unwrap_err();
        assert!(e.contains("connector init"), "{e}");
        let c = daemon::config_path(dir.path());
        std::fs::create_dir_all(c.parent().unwrap()).unwrap();
        std::fs::write(&c, CONFIG).unwrap();
        assert!(precheck(dir.path(), GrantOffer::Issue, &opts()).is_ok());
        let mut o = opts();
        o.wall_clock = Some(0);
        assert!(precheck(dir.path(), GrantOffer::Ask, &o).is_err());
        assert!(precheck(dir.path(), GrantOffer::Skip, &o).is_ok());
    }

    /// A connector that can serve Mode 3: Hermes with `[mode2]` and a
    /// sandbox for its agent.
    const MODE3_CONFIG: &str = "[runtime]\nkind = \"hermes\"\n[[agents]]\nid = \"research\"\nskills = [{ id = \"summarise\" }]\n[agents.mode3.sandbox]\nimage = \"ghcr.io/batonly/mode3-base@sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945\"\nsize_mib = 1200\nplatforms = [\"linux/arm64\"]\n[mode2]\nport = 18791\nmodel = \"openai/gpt-4o-mini\"\n";

    /// 12e PR 3c: `--mode 3` is accepted where the config sets Mode 3 up
    /// (Hermes, `[mode2]`, a sandbox), never offered by default, and
    /// refused with the reason everywhere else; `--max-keep-s` reaches
    /// the grant and its summary.
    #[cfg(unix)]
    #[test]
    fn mode_3_is_granted_only_when_named_and_set_up() {
        let (b, a) = ids();
        let cfg = ConnectorConfig::parse(MODE3_CONFIG).unwrap();
        assert_eq!(
            offered_modes(&cfg),
            [Mode::APaysTokens, Mode::AHostsExecution]
        );
        // No --mode: what was offered before, without mode 3.
        let grant = preview(&cfg, &opts(), &BTreeSet::new(), &b, &a).unwrap();
        assert_eq!(grant.agents[0].modes, [Mode::APaysTokens]);
        assert!(grant.mode3.is_none());

        let mut opt = opts();
        opt.modes = vec![3];
        opt.spend = Some("0.10".into());
        opt.wall_clock = Some(1800);
        let grant = preview(&cfg, &opt, &BTreeSet::new(), &b, &a).unwrap();
        assert_eq!(grant.agents[0].modes, [Mode::AHostsExecution]);
        assert_eq!(grant.caps.wall_clock_s, Some(1800));
        assert!(grant.mode3.is_none(), "no limit of B's unless asked");
        // The pinned spec rebuilds the grant shown, mode 3 included.
        let spec = pinned_spec(&opt, &grant);
        assert_eq!(spec.modes, [3]);

        opt.modes = vec![2, 3];
        opt.max_keep_s = Some(900);
        let grant = preview(&cfg, &opt, &BTreeSet::new(), &b, &a).unwrap();
        assert_eq!(
            grant.agents[0].modes,
            [Mode::APaysTokens, Mode::AHostsExecution]
        );
        assert_eq!(grant.mode3.map(|m| m.max_keep_s), Some(900));
        let lines = grant_lines(&grant, None).join("\n");
        assert!(
            lines.contains("mode 3: a stopped sandbox is kept for a retry for at most 900 s"),
            "{lines}"
        );
        assert_eq!(pinned_spec(&opt, &grant).mode3_max_keep_s, Some(900));

        // Mode 1 is not served by a connector whose agent runs on the
        // Mode 2 proxy, with or without mode 3.
        opt.modes = vec![1, 3];
        opt.max_keep_s = None;
        let err = preview(&cfg, &opt, &BTreeSet::new(), &b, &a).unwrap_err();
        assert!(err.contains("serves mode 2 only"), "{err}");
        // The limit without mode 3.
        opt.modes = vec![2];
        opt.max_keep_s = Some(900);
        let err = preview(&cfg, &opt, &BTreeSet::new(), &b, &a).unwrap_err();
        assert!(err.contains("--max-keep-s"), "{err}");
    }

    #[test]
    fn mode_3_is_refused_where_the_connector_is_not_set_up_for_it() {
        let (b, a) = ids();
        let no_sandbox = MODE3_CONFIG
            .lines()
            .filter(|l| {
                !(l.starts_with("[agents.mode3")
                    || l.starts_with("image")
                    || l.starts_with("size_mib")
                    || l.starts_with("platforms"))
            })
            .collect::<Vec<_>>()
            .join("\n");
        let no_proxy = MODE3_CONFIG.split("[mode2]").next().unwrap().to_owned();
        // OpenClaw serves Mode 3 like Hermes (12e PR 4), but never with the
        // opt-in for an unreviewed release: Mode 3 has none.
        let openclaw = MODE3_CONFIG.replace(
            "kind = \"hermes\"",
            "kind = \"openclaw\"\ngateway_url = \"http://127.0.0.1:18789\"\nconfig_path = \"/tmp/oc.json\"",
        );
        let served = ConnectorConfig::parse(&openclaw).unwrap();
        assert_eq!(
            offered_modes(&served).contains(&Mode::AHostsExecution),
            cfg!(unix),
            "openclaw, set up"
        );
        let openclaw_opted_in = openclaw.replace(
            "config_path = \"/tmp/oc.json\"",
            "config_path = \"/tmp/oc.json\"\nallow_unreviewed_runtime_version = true",
        );
        assert_ne!(openclaw_opted_in, openclaw);
        for (name, text) in [
            ("fake", CONFIG.to_owned()),
            ("no sandbox", no_sandbox),
            ("no [mode2]", no_proxy),
            (
                "openclaw with the opt-in for an unreviewed release",
                openclaw_opted_in,
            ),
        ] {
            let cfg = ConnectorConfig::parse(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(
                !offered_modes(&cfg).contains(&Mode::AHostsExecution),
                "{name}"
            );
            let mut o = opts();
            o.modes = vec![3];
            let e = preview(&cfg, &o, &BTreeSet::new(), &b, &a).unwrap_err();
            assert!(e.contains("does not serve mode 3"), "{name}: {e}");
        }
    }
    /// 12q: the grant offered at pairing pre-ticks free tasks for a mode 2
    /// connector with `[starter]`, never without it; `--no-starter` and
    /// numbers are honoured; what is shown is what is issued (pinned), the
    /// free tasks as an ask for the agent shown.
    #[test]
    fn the_offer_pre_ticks_free_tasks_and_pins_what_was_shown() {
        let with = ConnectorConfig::parse(&format!(
            "{CONFIG}[mode2]\n[starter]\napi_key_env = \"K\"\n"
        ))
        .unwrap();
        let (b, a) = ids();
        let ticked = opts().with_starter_default(&with);
        let g = preview(&with, &ticked, &BTreeSet::new(), &b, &a).unwrap();
        let st = g.agents[0].starter_policy().unwrap();
        assert_eq!((st.tasks, st.spend_usd.to_string()), (3, "0.25".to_owned()));
        assert_eq!(g.agents[0].modes, [Mode::APaysTokens]);
        // The pinned spec asks for exactly that, for that agent.
        let spec = pinned_spec(&ticked, &g);
        assert!(spec.starter.is_none() && spec.kept_starter.is_empty());
        assert_eq!(spec.agent_starter.len(), 1);
        let modes = offered_modes(&with);
        let draft = |bound| GrantDraft {
            agents: &with.agents,
            offered_modes: &modes,
            provider: b.clone(),
            requester: a.clone(),
            grant_id: g.grant_id.clone(),
            revision: 1,
            now: Timestamp::now(),
            starter_key_bound: bound,
        };
        assert_eq!(
            spec.to_grant(&draft(true)).unwrap().agents,
            g.agents,
            "rebuilds what was shown"
        );
        // Without a bound key the connector refuses it, with its code.
        let (e, code) = spec.to_grant_coded(&draft(false)).unwrap_err();
        assert_eq!(code, Some("starter_key_missing"), "{e}");
        // Opted out, or no `[starter]`: no free tasks.
        let mut no = opts();
        no.no_starter = true;
        let no = no.with_starter_default(&with);
        let g = preview(&with, &no, &BTreeSet::new(), &b, &a).unwrap();
        assert!(g.agents[0].starter_policy().is_none());
        let plain = ConnectorConfig::parse(&format!("{CONFIG}[mode2]\n")).unwrap();
        let g = preview(
            &plain,
            &opts().with_starter_default(&plain),
            &BTreeSet::new(),
            &b,
            &a,
        )
        .unwrap();
        assert!(g.agents[0].starter_policy().is_none());
        // Explicit numbers on a connector with no `[starter]` are refused
        // before pairing is wasted on them.
        let mut five = opts();
        five.starter = Some(5);
        let e = preview(&plain, &five, &BTreeSet::new(), &b, &a).unwrap_err();
        assert!(e.contains("no starter key"), "{e}");
        // Mode 1: free tasks are refused, not silently dropped.
        let mut m1 = opts();
        m1.modes = vec![1];
        m1.starter = Some(3);
        let m1_cfg = ConnectorConfig::parse(CONFIG).unwrap();
        let e = preview(&m1_cfg, &m1, &BTreeSet::new(), &b, &a).unwrap_err();
        assert!(e.contains("mode 2"), "{e}");
    }

    /// #279 R2-1: the offer names this computer's ID as the grant's
    /// provider, so from "sent" of a device key change on it refuses (and
    /// never loads the identity). Without a key change it goes on as ever.
    #[test]
    fn the_offer_refuses_while_a_key_change_is_sent_and_only_then() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("connector")).unwrap();
        std::fs::write(daemon::config_path(dir.path()), CONFIG).unwrap();
        let dd = batonly_relay_client::device_dir::DataDir::new(dir.path());
        let ks = dd.key_store().unwrap();
        let now = Timestamp::now();
        let _ = batonly_core::crypto::DeviceIdentity::load_or_create(&ks, now).unwrap();
        let peer = {
            use batonly_core::crypto::{DeviceKey, EncKeyStatement, EncryptionSecret};
            use batonly_core::pairing::{Role, SafetyCode};
            let key = DeviceKey::from_seed(&[9; 32]);
            PeerRecord {
                device_id: key.device_id(),
                name: Some("Ann".to_owned()),
                enc_key: EncKeyStatement::sign(
                    &key,
                    &EncryptionSecret::from_bytes([5; 32]).public_key(),
                    now,
                ),
                relay: "wss://relay.example/v1/ws".into(),
                versions: vec![1],
                features: Vec::new(),
                paired_at: now,
                safety_code: SafetyCode::from_hash(&[0; 64]),
                safety_code_verified: true,
                safety_code_version: 2,
                safety_code_verified_at: None,
                role: Role::Inviter,
                own_device: false,
                joined_by_link: false,
            }
        };
        // No key change: the offer goes on (the connector is not running,
        // so the grant is queued and the code is DONE).
        assert_eq!(
            offer(dir.path(), &peer, GrantOffer::Issue, &opts(), false),
            exit::DONE
        );
        let later = now.plus_seconds(5);
        let p = batonly_core::crypto::DeviceIdentity::begin_rotation(&ks, later, later).unwrap();
        // Begun, not sent: the offer still goes on.
        assert_eq!(
            offer(dir.path(), &peer, GrantOffer::Issue, &opts(), false),
            exit::DONE
        );
        batonly_core::crypto::DeviceIdentity::mark_rotation_sent(&ks, &p.new_id()).unwrap();
        assert_eq!(
            offer(dir.path(), &peer, GrantOffer::Issue, &opts(), false),
            exit::NOT_DONE
        );
    }
}
