//! The owner's lookup switch (C27, #1428): `sharing.lookups_on` (Dialog:
//! it widens what the agent can reach) and `sharing.lookups_off` (Never),
//! and the `lookups` member of `skill.list`.
//!
//! The switch is `[[agents]] lookups` in `connector.toml` (C62), written by
//! [`super::config_ops::write::set_lookups`]. The agent program's settings
//! (the lockdown's one exception, the OpenClaw patch, the Hermes home) are
//! written when the connector starts, so a change applies at the next
//! start, which the skills watch makes at a quiet moment, as for a skill
//! switched on ([`super::owner_skills_ops`]); until then `skill.list` says
//! `waiting`. The Agent Card's `cards.lookups` says what this run gave the
//! agent ([`super::owner_skills_ops::OwnerSkillsSetup::lookups`]), so a
//! friend's card shows lookups only once the agent has the tool.
//!
//! `paused` is worked out afresh at every `skill.list`
//! ([`crate::lookup::paused`]): the code of a pause for the whole computer
//! (`vpn`, `offline`, `cannot_check`), shown in Dee's words under the
//! switch, or `null`. Only while the switch is on: with it off nothing is
//! shown.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{Value, json};

use super::config_ops::write::{LookupsError, LookupsWrite, set_lookups};
use super::{Shared, cmd_code, command_refusal};
use crate::lookup::net::NetView;

/// Lookups for friends are held until the lookup tool also refuses the
/// home's own public address (C74, #1622: the router hairpin gap of PD-7);
/// C74 sets this to `false`. While held, `sharing.lookups_on` is refused
/// before anything else is checked or written, and no agent is given the
/// tool, not even with `lookups = true` written into `connector.toml` by
/// hand ([`ConnectorConfig::lookups_given`](super::config::ConnectorConfig::lookups_given)).
/// `sharing.lookups_off` is never held back.
pub(super) const LOOKUPS_ON_HELD_FOR_C74: bool = true;

/// The `problem` of the refusal while [`LOOKUPS_ON_HELD_FOR_C74`].
pub(super) const HELD_PROBLEM: &str = "not_yet";

/// The refusal of `sharing.lookups_on` while it is held, or `None`.
fn held(on: bool) -> Option<Value> {
    (on && LOOKUPS_ON_HELD_FOR_C74).then(|| {
        command_refusal(
            cmd_code::COMMAND_FAILED,
            "lookups can't be turned on yet: the check for the home's public address (C74) is not in",
            json!({"problem": HELD_PROBLEM}),
        )
    })
}

/// The agents whose lookups are on in `connector.toml` now; `None` when it
/// can't be read (the caller keeps what this run loaded).
pub(super) fn lookups_in_file(data_dir: &Path) -> Option<BTreeSet<String>> {
    let text = std::fs::read_to_string(super::config_path(data_dir)).ok()?;
    let cfg = super::config::ConnectorConfig::parse(&text).ok()?;
    Some(
        cfg.agents
            .iter()
            // As this run gives it: the watch compares the two, so a held
            // `lookups = true` never asks for a restart.
            .filter(|a| cfg.lookups_given(&a.id))
            .map(|a| a.id.clone())
            .collect(),
    )
}

/// `skill.list`'s `lookups`: `on` (the switch as the file has it, or as
/// this run loaded it when the file is not the app's), `waiting` (not yet
/// applied by this run) and `paused` (only while on).
pub(super) async fn view(
    in_file: Option<&BTreeSet<String>>,
    loaded: &BTreeSet<String>,
    agent: &str,
    net: &dyn NetView,
    home: &dyn crate::lookup::home::HomeSource,
) -> Value {
    let given = loaded.contains(agent);
    let on = in_file.map_or(given, |f| f.contains(agent));
    let paused = if on {
        crate::lookup::paused::paused_at_home(net, home)
            .await
            .map(crate::lookup::paused::Paused::code)
    } else {
        None
    };
    json!({"on": on, "waiting": on != given, "paused": paused})
}

impl Shared {
    /// `sharing.lookups_on` and `sharing.lookups_off`: `None` for any
    /// other op. `confirmed` was checked by the executor for `_on`.
    pub(super) async fn lookups_command(&self, op: &str, body: &Value) -> Option<Value> {
        let on = match op {
            "sharing.lookups_on" => true,
            "sharing.lookups_off" => false,
            _ => return None,
        };
        if let Some(v) = held(on) {
            return Some(v);
        }
        if self.owner_skills.is_none() {
            return Some(command_refusal(
                cmd_code::COMMAND_FAILED,
                "this connector's runtime has no lookup tool to give",
                json!({}),
            ));
        }
        if self.other_config_file
            && let super::config_ops::OpError::Refused(v) = super::config_ops::other_file()
        {
            return Some(v);
        }
        let Some(agent) = body
            .get("agent")
            .and_then(Value::as_str)
            .filter(|a| self.agents.iter().any(|x| x.id == *a))
        else {
            return Some(command_refusal(
                cmd_code::BAD_REQUEST,
                "this connector shares no such agent",
                json!({"member": "agent"}),
            ));
        };
        // Before anything is written: the tool can be put in the agent
        // program's settings, else the next start would fail on it.
        if on && let Some(problem) = launch_problem(&self.data_dir, agent, &self.runtime_kind) {
            return Some(command_refusal(
                super::config_ops::code::CONFIG_INVALID,
                format!("lookups can't be given to this agent: {problem}"),
                json!({"problem": "lookup_path"}),
            ));
        }
        let (dir, id) = (self.data_dir.clone(), agent.to_owned());
        let r = tokio::task::spawn_blocking(move || set_lookups(&dir, &id, on))
            .await
            .unwrap_or(Err(LookupsError::Failed));
        let v = match r {
            Ok(w) => json!({
                "ok": true,
                "agent": agent,
                "lookups": on,
                "changed": w == LookupsWrite::Written,
            }),
            Err(e) => refusal(e),
        };
        // The watch looks at its next pass, not in 30 s.
        self.look_again_soon();
        Some(v)
    }
}

/// Why the lookup tool could not be put in agent `agent`'s settings when
/// the connector starts (C62's rules: `Launch::for_this_program`, and for
/// Hermes printable ASCII only); `None` when it can.
fn launch_problem(data_dir: &Path, agent: &str, runtime_kind: &str) -> Option<String> {
    launch_check(
        crate::lookup::give::Launch::for_this_program(data_dir, agent),
        runtime_kind,
    )
}

/// [`launch_problem`] of a launch already worked out.
fn launch_check(
    launch: Result<crate::lookup::give::Launch, String>,
    runtime_kind: &str,
) -> Option<String> {
    match launch {
        Err(e) => Some(e),
        Ok(l)
            if runtime_kind == "hermes"
                && std::iter::once(&l.command)
                    .chain(&l.args)
                    .any(|v| v.chars().any(|c| !c.is_ascii() || c.is_ascii_control())) =>
        {
            Some(
                "a path holds a character outside printable ASCII, which Hermes's settings may not"
                    .into(),
            )
        }
        Ok(_) => None,
    }
}

fn refusal(e: LookupsError) -> Value {
    let invalid = super::config_ops::code::CONFIG_INVALID;
    let (code, error, params) = match e {
        LookupsError::Unreadable => (
            invalid,
            "connector.toml does not load; `batonly connector doctor` says why",
            json!({"problem": "file_rejected"}),
        ),
        LookupsError::NoSuchAgent => (
            cmd_code::BAD_REQUEST,
            "connector.toml lists no such agent (or lists it twice)",
            json!({"member": "agent"}),
        ),
        LookupsError::NotEditable => (
            invalid,
            "connector.toml is laid out so that the switch can't be written; edit it by hand",
            json!({"problem": "not_editable"}),
        ),
        LookupsError::LinkNotPrivate => (
            invalid,
            "connector.toml is a link into a folder others can open, so the app does not write it; edit it by hand",
            json!({"problem": "link_not_private"}),
        ),
        LookupsError::Changed => (
            "preview_changed",
            "connector.toml changed meanwhile (edited by hand?), so nothing was written; try again",
            json!({}),
        ),
        LookupsError::Failed => (
            super::config_ops::code::CONFIG_WRITE_FAILED,
            "the settings could not be written, so nothing was changed; the connector's log says why",
            json!({"path": "connector/connector.toml"}),
        ),
    };
    command_refusal(code, error, params)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lookup::net::Route;
    use std::io;
    use std::net::IpAddr;

    /// A computer whose public routes are all through the default route
    /// (`default`), or all through a VPN's own route.
    struct Net {
        default: bool,
    }

    #[async_trait::async_trait]
    impl NetView for Net {
        async fn own_networks(&self) -> io::Result<Vec<(IpAddr, u8)>> {
            Ok(Vec::new())
        }
        async fn route(&self, _ip: IpAddr) -> io::Result<Route> {
            Ok(Route {
                via_default: self.default,
                gateway: None,
                other_routers: Vec::new(),
            })
        }
    }

    /// The connector's home address (C74): learned on [`Net`]'s network,
    /// or not at all.
    struct Known(bool);

    #[async_trait::async_trait]
    impl crate::lookup::home::HomeSource for Known {
        async fn view(&self) -> io::Result<crate::lookup::home::HomeView> {
            use crate::lookup::home::{HomeView, Learned, Network};
            Ok(HomeView {
                v4: self.0.then(|| Learned {
                    address: std::net::Ipv4Addr::new(203, 0, 113, 9),
                    age_s: 0,
                    network: Network {
                        gateway: None,
                        own: Vec::new(),
                    },
                }),
                ..HomeView::default()
            })
        }
    }

    #[tokio::test]
    async fn the_view_says_on_waiting_and_paused_only_while_on() {
        let set = |ids: &[&str]| ids.iter().map(|s| (*s).to_owned()).collect::<BTreeSet<_>>();
        let (home, vpn) = (Net { default: true }, Net { default: false });
        let none = set(&[]);
        let research = set(&["research"]);
        // Off, and off in the file: nothing, not even under a VPN.
        let v = view(Some(&none), &none, "research", &vpn, &Known(true)).await;
        assert_eq!(v, json!({"on": false, "waiting": false, "paused": null}));
        // Switched on, not applied yet; at home: not paused.
        let v = view(Some(&research), &none, "research", &home, &Known(true)).await;
        assert_eq!(v, json!({"on": true, "waiting": true, "paused": null}));
        // On and applied, under a full-tunnel VPN.
        let v = view(Some(&research), &research, "research", &vpn, &Known(true)).await;
        assert_eq!(v, json!({"on": true, "waiting": false, "paused": "vpn"}));
        // Switched off, still given until the start.
        let v = view(Some(&none), &research, "research", &vpn, &Known(true)).await;
        assert_eq!(v, json!({"on": false, "waiting": true, "paused": null}));
        // The file is not the app's: what this run loaded.
        let v = view(None, &research, "research", &home, &Known(true)).await;
        assert_eq!(v, json!({"on": true, "waiting": false, "paused": null}));
        // C74: at home with the home address not known here: paused.
        let v = view(None, &research, "research", &home, &Known(false)).await;
        assert_eq!(
            v,
            json!({"on": true, "waiting": false, "paused": "cannot_check"})
        );
    }

    /// A path the agent program's settings may not hold is refused before
    /// anything is written (else the next start would fail on it).
    #[test]
    fn switching_on_is_held_until_c74_and_off_never_is() {
        let v = held(true).expect("on is refused");
        assert_eq!(v["code"], cmd_code::COMMAND_FAILED, "{v}");
        assert_eq!(v["params"]["problem"], HELD_PROBLEM, "{v}");
        assert!(held(false).is_none());
    }

    #[test]
    fn a_path_the_settings_cannot_hold_is_refused_first() {
        let p = |unix: &str| {
            if cfg!(windows) {
                std::path::PathBuf::from(format!("C:{unix}"))
            } else {
                std::path::PathBuf::from(unix)
            }
        };
        let check = |data: &str, kind: &str| {
            let program = p("/opt/batonly/batonly-connector");
            launch_check(
                crate::lookup::give::Launch::new(&program, &p(data), "research"),
                kind,
            )
        };
        assert_eq!(check("/Users/b/batonly", "openclaw"), None);
        assert_eq!(check("/Users/b/batonly", "hermes"), None);
        assert!(check("/Users/b$/batonly", "openclaw").is_some());
        assert_eq!(check("/Users/Jos\u{e9}/batonly", "openclaw"), None);
        assert!(check("/Users/Jos\u{e9}/batonly", "hermes").is_some());
        // The running program is not a connector program here (a test
        // binary): refused, never written.
        assert!(launch_problem(&p("/Users/b/batonly"), "research", "openclaw").is_some());
    }

    #[test]
    fn the_switch_is_written_and_read_back() {
        let t = tempfile::tempdir().unwrap();
        let cdir = t.path().join("connector");
        std::fs::create_dir_all(&cdir).unwrap();
        let path = super::super::config_path(t.path());
        let text = "relay = \"ws://127.0.0.1:9/v1/ws\"\n\n[runtime]\nkind = \"fake\"\nreply = \"hello\"\n\n# The shared agent.\n[[agents]]\nid = \"research\" # kept\n\n[[agents]]\nid = \"other\"\n";
        std::fs::write(&path, text).unwrap();
        // The fixture loads as the connector loads it.
        super::super::config::ConnectorConfig::parse(text).unwrap();
        assert_eq!(
            set_lookups(t.path(), "research", true),
            Ok(LookupsWrite::Written)
        );
        let now = std::fs::read_to_string(&path).unwrap();
        assert!(now.contains("# The shared agent."), "{now}");
        assert!(now.contains("id = \"research\" # kept"), "{now}");
        assert!(
            super::super::config::ConnectorConfig::parse(&now)
                .unwrap()
                .lookups_on("research"),
            "{now}"
        );
        // Held until C74: the file says on, but no agent is given the tool,
        // so the watch asks for no restart (C74 flips this back to
        // `Some({"research"})`).
        assert_eq!(lookups_in_file(t.path()), Some(BTreeSet::new()));
        assert_eq!(
            set_lookups(t.path(), "research", true),
            Ok(LookupsWrite::Unchanged)
        );
        assert_eq!(
            set_lookups(t.path(), "nope", true),
            Err(LookupsError::NoSuchAgent)
        );
        assert_eq!(
            set_lookups(t.path(), "research", false),
            Ok(LookupsWrite::Written)
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        assert_eq!(lookups_in_file(t.path()), Some(BTreeSet::new()));
    }
}
