//! C103 (#1848): with no `agents.defaults.model`, the shared agent's entry
//! gets an exact copy of B's default agent's model, so the first friend
//! runs on B's own model and login (C16), not on OpenClaw's built-in
//! `openai/gpt-6-astra`; the read-back accepts exactly that copy.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{Value, json};

use super::{HeartbeatEra, ensure_workspace, inherited_model, patch, verify};

/// B's `openclaw.json` (the shape of `shared_config::tests::base`), with
/// `defaults_model` in `agents.defaults.model` and `main_model` on main's
/// own entry.
fn config(dir: &Path, defaults_model: Option<Value>, main_model: Option<Value>) -> Value {
    let mut c = json!({
        "gateway": {"mode":"local","port":18841,"bind":"loopback",
                    "auth":{"mode":"token","token":"gw-token"},"tailscale":{"mode":"off"}},
        "discovery": {"mdns":{"mode":"off"}},
        "agents": {"ownership":"explicit",
                   "defaults":{"systemAgent":{"agentId":"main"},"heartbeat":{"agentId":"main"}},
                   "entries":{"main":{"workspace": dir.join("ws-main").to_str().unwrap()}}},
        "bindings": [{"agentId":"main","match":{"channel":"telegram"}}],
        "meta": {"migrations":{"modelPolicyAllowlist":true},"lastTouchedVersion":"2026.11.3"},
    });
    if let Some(m) = defaults_model {
        c["agents"]["defaults"]["model"] = m;
    }
    if let Some(m) = main_model {
        c["agents"]["entries"]["main"]["model"] = m;
    }
    c
}

/// Apply a merge patch the way `openclaw config patch` does.
fn merge(target: &mut Value, patch: &Value, at: &str, replace: &[String]) {
    match (target, patch) {
        (Value::Object(t), Value::Object(p)) if !replace.iter().any(|r| r == at) => {
            for (k, v) in p {
                let sub = if at.is_empty() {
                    k.clone()
                } else {
                    format!("{at}.{k}")
                };
                if v.is_null() {
                    t.remove(k);
                } else {
                    merge(t.entry(k.clone()).or_insert(Value::Null), v, &sub, replace);
                }
            }
        }
        (t, p) => *t = p.clone(),
    }
}

/// A shared workspace under `dir`, the peers, and the config after the
/// connector's write.
struct Written {
    dir: tempfile::TempDir,
    ws: String,
    peers: BTreeMap<String, String>,
    cfg: Value,
}

impl Written {
    fn new(defaults_model: Option<Value>, main_model: Option<Value>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("ws-main")).unwrap();
        let ws = ensure_workspace(dir.path(), "shared-agent").unwrap();
        let ws = ws.to_str().unwrap().to_owned();
        let peers = BTreeMap::from([("bt-0123".to_owned(), "tok".to_owned())]);
        let mut cfg = config(dir.path(), defaults_model, main_model);
        let (p, replace) = patch(&cfg, "shared-agent", &ws, &peers, None).unwrap();
        merge(&mut cfg, &p, "", &replace);
        Self {
            dir,
            ws,
            peers,
            cfg,
        }
    }

    fn entry_model(&self) -> Option<&Value> {
        self.cfg["agents"]["entries"]["shared-agent"].get("model")
    }

    fn verify(&self, cfg: &Value) -> Result<(), super::TemplateError> {
        verify(
            &cfg.to_string(),
            Some(self.dir.path()),
            "shared-agent",
            &self.ws,
            &self.peers,
            None,
            HeartbeatEra::Runner,
        )
    }

    /// The written config with `edit` applied to it.
    fn edited(&self, edit: impl Fn(&mut Value)) -> Value {
        let mut c = self.cfg.clone();
        edit(&mut c);
        c
    }
}

// ------------------------------------------------------------ the copy

#[test]
fn the_model_only_on_main_is_copied_exactly() {
    let dir = Path::new("/b");
    for m in [
        json!("openrouter/auto"),
        json!({"primary": "openrouter/auto"}),
        json!({"primary": "anthropic/claude-sonnet-5", "fallbacks": ["openai/gpt-5.5", "openrouter/auto"]}),
        json!({"primary": "openrouter/auto@openrouter:default", "fallbacks": []}),
    ] {
        let c = config(dir, None, Some(m.clone()));
        assert_eq!(inherited_model(&c, "shared-agent"), Some(m));
    }
}

#[test]
fn a_default_model_means_no_copy() {
    let dir = Path::new("/b");
    for d in [json!("openrouter/auto"), json!({"primary": "fake/m"})] {
        let c = config(dir, Some(d), Some(json!("anthropic/claude-sonnet-5")));
        assert_eq!(inherited_model(&c, "shared-agent"), None);
    }
    // A primary OpenClaw would not read is still a primary here: no copy.
    for d in [
        json!({"primary": 3}),
        json!({"primary": ""}),
        json!(""),
        json!(7),
    ] {
        let c = config(dir, Some(d.clone()), Some(json!("openrouter/auto")));
        assert_eq!(inherited_model(&c, "shared-agent"), None, "{d}");
    }
    // Defaults with fallbacks only name no primary: the copy is made.
    let c = config(
        dir,
        Some(json!({"fallbacks": ["openai/gpt-5.5"]})),
        Some(json!("openrouter/auto")),
    );
    assert_eq!(
        inherited_model(&c, "shared-agent"),
        Some(json!("openrouter/auto"))
    );
}

#[test]
fn no_model_anywhere_means_no_copy() {
    assert_eq!(
        inherited_model(&config(Path::new("/b"), None, None), "shared-agent"),
        None
    );
    assert_eq!(inherited_model(&json!({}), "shared-agent"), None);
}

#[test]
fn the_default_agent_is_the_marked_one_else_main_else_the_only_one() {
    let two = |main_default: bool| {
        json!({"agents": {"entries": {
            "main": {"model": "openai/gpt-5.5", "default": main_default},
            "work": {"model": "openrouter/auto", "default": !main_default},
            "shared-agent": {"workspace": "/w"},
        }}})
    };
    assert_eq!(
        inherited_model(&two(false), "shared-agent"),
        Some(json!("openrouter/auto"))
    );
    assert_eq!(
        inherited_model(&two(true), "shared-agent"),
        Some(json!("openai/gpt-5.5"))
    );
    let unmarked = json!({"agents": {"entries": {
        "main": {"model": "openai/gpt-5.5"}, "work": {"model": "openrouter/auto"}}}});
    assert_eq!(
        inherited_model(&unmarked, "shared-agent"),
        Some(json!("openai/gpt-5.5"))
    );
    let sole = json!({"agents": {"entries": {"work": {"model": "openrouter/auto"},
        "shared-agent": {}, "rh-slot-0": {"model": "x/y"}}}});
    assert_eq!(
        inherited_model(&sole, "shared-agent"),
        Some(json!("openrouter/auto"))
    );
    // Several marked: none is taken, not even main.
    let marked = json!({"agents": {"entries": {"main": {"model": "openai/gpt-5.5"},
        "a": {"model": "x/a", "default": true}, "b": {"model": "x/b", "default": true}}}});
    assert_eq!(inherited_model(&marked, "shared-agent"), None);
    // A key OpenClaw would read as main is not taken for main here.
    let odd = json!({"agents": {"entries": {"***": {"model": "x/a"}, "b": {"model": "x/b"}}}});
    assert_eq!(inherited_model(&odd, "shared-agent"), None);
    // Two agents, neither marked nor main: none is the default.
    let none = json!({"agents": {"entries": {"a": {"model": "openai/gpt-5.5"},
        "b": {"model": "openrouter/auto"}}}});
    assert_eq!(inherited_model(&none, "shared-agent"), None);
    // The shared agent's own model is never its own source.
    let own = json!({"agents": {"entries": {"shared-agent": {"model": "openai/gpt-5.5"}}}});
    assert_eq!(inherited_model(&own, "shared-agent"), None);
}

#[test]
fn only_a_plain_model_is_copied() {
    let dir = Path::new("/b");
    for m in [
        json!(""),
        json!("  "),
        json!(7),
        json!(["openrouter/auto"]),
        json!("batonly-mode2/openai/gpt-4o-mini"),
        json!(" Batonly-proxy-x/m"),
        json!("openrouter/${MODEL}"),
        json!({"primary": "openrouter/auto", "utilityModel": "openai/gpt-5.5"}),
        json!({"primary": "openrouter/auto", "fallbacks": ["batonly-none/x"]}),
        json!({"primary": "openrouter/auto", "fallbacks": "openai/gpt-5.5"}),
        json!({"primary": "openrouter/auto", "fallbacks": [3]}),
        json!({"fallbacks": ["openai/gpt-5.5"]}),
        json!({"primary": ""}),
    ] {
        let c = config(dir, None, Some(m.clone()));
        assert_eq!(inherited_model(&c, "shared-agent"), None, "{m}");
    }
}

// ------------------------------------------- the write and the read-back

#[test]
fn the_write_copies_main_s_model_and_the_read_back_accepts_it() {
    let m = json!({"primary": "openrouter/auto", "fallbacks": ["openai/gpt-5.5"]});
    let w = Written::new(None, Some(m.clone()));
    assert_eq!(w.entry_model(), Some(&m));
    assert_eq!(w.cfg["agents"]["entries"]["main"]["model"], m, "main kept");
    w.verify(&w.cfg).unwrap();
    // A string model is copied as a string.
    let w = Written::new(None, Some(json!("openrouter/auto")));
    assert_eq!(w.entry_model(), Some(&json!("openrouter/auto")));
    w.verify(&w.cfg).unwrap();
}

#[test]
fn with_a_default_model_nothing_is_copied() {
    let w = Written::new(
        Some(json!({"primary": "openrouter/auto"})),
        Some(json!("anthropic/claude-sonnet-5")),
    );
    assert_eq!(w.entry_model(), None);
    w.verify(&w.cfg).unwrap();
    // A copy there anyway is refused.
    let c = w.edited(|c| {
        c["agents"]["entries"]["shared-agent"]["model"] = json!("anthropic/claude-sonnet-5");
    });
    assert!(w.verify(&c).is_err());
}

#[test]
fn with_no_model_anywhere_the_entry_is_as_before() {
    let w = Written::new(None, None);
    assert_eq!(w.entry_model(), None);
    w.verify(&w.cfg).unwrap();
    let c = w.edited(|c| {
        c["agents"]["entries"]["shared-agent"]["model"] = json!("openrouter/auto");
    });
    assert!(w.verify(&c).is_err());
}

#[test]
fn any_other_model_on_the_shared_entry_is_refused() {
    let m = json!({"primary": "openrouter/auto", "fallbacks": ["openai/gpt-5.5"]});
    let w = Written::new(None, Some(m));
    for other in [
        json!("openrouter/auto"),
        json!({"primary": "openrouter/auto"}),
        json!({"primary": "openrouter/auto", "fallbacks": []}),
        json!({"primary": "openrouter/auto", "fallbacks": ["openai/gpt-5.5", "x/y"]}),
        json!({"primary": "openai/gpt-5.5", "fallbacks": ["openai/gpt-5.5"]}),
        json!({"primary": "openrouter/auto", "fallbacks": ["openai/gpt-5.5"], "x": 1}),
        json!({"primary": "batonly-mode2/openai/gpt-4o-mini", "fallbacks": []}),
    ] {
        let c = w.edited(|c| c["agents"]["entries"]["shared-agent"]["model"] = other.clone());
        assert!(w.verify(&c).is_err(), "{other}");
    }
    // The copy removed is refused too.
    let c = w.edited(|c| {
        c["agents"]["entries"]["shared-agent"]
            .as_object_mut()
            .unwrap()
            .remove("model");
    });
    assert!(w.verify(&c).is_err());
    // Main's model changed after the write: the old copy no longer matches,
    // and the next write copies the new one.
    let c =
        w.edited(|c| c["agents"]["entries"]["main"]["model"] = json!("anthropic/claude-sonnet-5"));
    assert!(w.verify(&c).is_err());
    let mut again = c.clone();
    let (p, replace) = patch(&c, "shared-agent", &w.ws, &w.peers, None).unwrap();
    merge(&mut again, &p, "", &replace);
    assert_eq!(
        again["agents"]["entries"]["shared-agent"]["model"],
        json!("anthropic/claude-sonnet-5")
    );
    w.verify(&again).unwrap();
}

/// An owner who turned sharing on before C103: the entry was written with
/// no model. The read-back now refuses it, and the next start's write adds
/// the copy (the whole entry is replaced, as at every start).
#[test]
fn an_entry_written_before_gets_the_copy_at_the_next_write() {
    let w = Written::new(None, Some(json!("openrouter/auto")));
    let before = w.edited(|c| {
        c["agents"]["entries"]["shared-agent"]
            .as_object_mut()
            .unwrap()
            .remove("model");
    });
    assert!(w.verify(&before).is_err());
    let mut after = before.clone();
    let (p, replace) = patch(&before, "shared-agent", &w.ws, &w.peers, None).unwrap();
    assert!(replace.contains(&"agents.entries.shared-agent".to_owned()));
    merge(&mut after, &p, "", &replace);
    assert_eq!(after, w.cfg);
    w.verify(&after).unwrap();
}

/// Mode 2 is unchanged: the entry names the proxy, never B's model.
#[test]
fn mode2_never_copies() {
    let dir = tempfile::tempdir().unwrap();
    let c = config(dir.path(), None, Some(json!("openrouter/auto")));
    let e = crate::mode2::ProxyEndpoint {
        port: 18_791,
        profile_token: batonly_proxy::Secret::new("btyp_profile-token-test"),
        model: "openai/gpt-4o-mini".into(),
        probe_secret: batonly_proxy::Secret::generate_probe(),
    };
    let (p, _) = patch(
        &c,
        "shared-agent",
        "/w/shared-agent",
        &BTreeMap::new(),
        Some(&e),
    )
    .unwrap();
    assert_eq!(
        p["agents"]["entries"]["shared-agent"]["model"],
        json!({"primary": "batonly-mode2/openai/gpt-4o-mini", "fallbacks": []})
    );
}

// ------------------------------------- C44: the subscription check reads it

/// The subscription check (C44, `subscription::detect_openclaw`) resolves
/// the shared agent's model from its entry: with the copy it sees main's
/// model and its login; without it, OpenClaw's built-in default.
#[test]
fn the_subscription_check_reads_the_copied_model() {
    use crate::runtime::subscription::{OpenClawScope, SubscriptionProvider, detect_openclaw};
    let w = Written::new(None, Some(json!("anthropic/claude-sonnet-5")));
    let state = w.dir.path().join("state");
    let main_dir = state.join("agents").join("main").join("agent");
    std::fs::create_dir_all(&main_dir).unwrap();
    std::fs::write(
        main_dir.join("auth-profiles.json"),
        r#"{"version":1,"profiles":{"anthropic:me":{"type":"oauth","provider":"anthropic","access":"a-SECRETVALUE","refresh":"r-SECRETVALUE"}}}"#,
    )
    .unwrap();
    let detect = |cfg: &Value| {
        let path = w.dir.path().join("openclaw.json");
        std::fs::write(&path, cfg.to_string()).unwrap();
        detect_openclaw(&OpenClawScope {
            config_path: path,
            state_dir: state.clone(),
            agent_id: "shared-agent".to_owned(),
            home: Some(w.dir.path().join("home")),
            agent_dir_env: None,
            state_dir_env_set: false,
        })
    };
    let d = detect(&w.cfg);
    assert_eq!(
        d.providers(),
        [SubscriptionProvider::AnthropicClaude],
        "{d:?}"
    );
    let without = w.edited(|c| {
        c["agents"]["entries"]["shared-agent"]
            .as_object_mut()
            .unwrap()
            .remove("model");
    });
    assert_eq!(detect(&without).providers(), []);
}
