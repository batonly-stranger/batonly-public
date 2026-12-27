//! C62 (#1463): the lockdown and the template give the lookup tool to the
//! shared agent, and nothing else. One server, by name and by the program
//! it starts; on OpenClaw every agent of B's own denies its tool; on Hermes
//! its toolset is the one left enabled; anything else stays refused.

mod common;

use batonly_connector::lockdown::{
    GlobalToolsProfile, HeartbeatEra, SharedAgentTools, openclaw_kept_settings_problems,
};
use batonly_connector::lookup::give::{
    HERMES_TOOLSET, Launch, OPENCLAW_SEARCH_TOOL, OPENCLAW_TOOL, OPENCLAW_TOOLS, SERVER,
};
use batonly_connector::runtime::hermes::profile::{ModelEndpoint, SharedProfile};
use batonly_connector::runtime::openclaw::shared_config::lookup_patch;
use serde_json::{Value, json};

use common::fixture;

/// The tool as the connector starts it in these tests (paths in this
/// platform's form).
fn launch(agent: &str) -> Launch {
    let (program, data) = if cfg!(windows) {
        (r"C:\Batonly\batonly-connector.exe", r"C:\Users\b\batonly")
    } else {
        ("/opt/batonly/batonly-connector", "/Users/b/batonly")
    };
    Launch::new(
        std::path::Path::new(program),
        std::path::Path::new(data),
        agent,
    )
    .unwrap()
}

/// The same tool started from another program (same data folder and
/// agent), in this platform's form.
fn other_program() -> Launch {
    let (program, data) = if cfg!(windows) {
        (r"C:\x\batonly-connector.exe", r"C:\Users\b\batonly")
    } else {
        ("/tmp/batonly-connector", "/Users/b/batonly")
    };
    let other = Launch::new(
        std::path::Path::new(program),
        std::path::Path::new(data),
        "shared",
    )
    .unwrap();
    assert_ne!(other, launch("shared"), "the other program is the same");
    other
}

/// The hardened OpenClaw fixture (shared agent `shared`, B's own `main`),
/// with its shared workspace in this platform's form.
fn openclaw_base() -> Value {
    let text = fixture("openclaw-hardened.json5");
    let text = if cfg!(windows) {
        text.replace(
            "\"/state/batonly-shared/",
            r#""C:\\state\\batonly-shared\\"#,
        )
    } else {
        text
    };
    json5::from_str(&text).unwrap()
}

/// B's own agent IDs in the fixture (not the shared one).
fn own_agents(root: &Value) -> Vec<String> {
    root["agents"]["entries"]
        .as_object()
        .unwrap()
        .keys()
        .filter(|k| k.as_str() != "shared")
        .cloned()
        .collect()
}

/// `root` as the connector writes it with lookups on: the server and a
/// deny entry on each of B's agents.
fn openclaw_on(l: &Launch) -> Value {
    let mut root = openclaw_base();
    root["mcp"] = l.openclaw_mcp();
    for a in own_agents(&root) {
        let deny = root["agents"]["entries"][&a]["tools"]["deny"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let mut deny = deny;
        deny.extend(OPENCLAW_TOOLS.iter().map(|t| json!(t)));
        root["agents"]["entries"][&a]["tools"]["deny"] = Value::Array(deny);
    }
    root
}

fn openclaw_judged(root: &Value, lookup: Option<&Launch>) -> Vec<String> {
    let t = SharedAgentTools::from_openclaw_config_with_lookup(
        &root.to_string(),
        "shared",
        None,
        HeartbeatEra::Runner,
        GlobalToolsProfile::Refused,
        lookup,
    )
    .unwrap();
    match t.check() {
        Ok(()) => Vec::new(),
        Err(e) => e.problems,
    }
}

#[test]
fn openclaw_fixture_has_an_agent_of_b_s_own() {
    assert_ne!(own_agents(&openclaw_base()), Vec::<String>::new());
    assert_eq!(
        openclaw_judged(&openclaw_base(), None),
        Vec::<String>::new()
    );
}

#[test]
fn openclaw_accepts_the_one_server_with_lookups_on() {
    let l = launch("shared");
    let root = openclaw_on(&l);
    assert_eq!(openclaw_judged(&root, Some(&l)), Vec::<String>::new());
    // With lookups off, the same config is refused: no MCP server at all.
    let p = openclaw_judged(&root, None).join("; ");
    assert!(p.contains("mcp (MCP servers"), "{p}");
}

#[test]
fn openclaw_refuses_any_other_server_shape() {
    let l = launch("shared");
    let mut cases: Vec<(&str, Value)> = Vec::new();
    cases.push(("another program", other_program().openclaw_mcp()));
    cases.push(("another agent", l.for_agent("main").openclaw_mcp()));
    let mut two = l.openclaw_mcp();
    two["servers"]["files"] = json!({"command": "npx", "args": ["fs"]});
    cases.push(("a second server", two));
    let mut extra = l.openclaw_mcp();
    extra["servers"][SERVER]["env"] = json!({"HTTPS_PROXY": "http://10.0.0.1:3128"});
    cases.push(("an added setting", extra));
    let mut url = l.openclaw_mcp();
    url["servers"][SERVER] = json!({"url": "http://127.0.0.1:9/mcp"});
    cases.push(("a server over HTTP", url));
    let mut top = l.openclaw_mcp();
    top["sessionIdleTtlMs"] = json!(1);
    cases.push(("another key beside servers", top));
    for (what, mcp) in cases {
        assert_ne!(mcp, l.openclaw_mcp(), "{what}: the case changed nothing");
        let mut root = openclaw_on(&l);
        root["mcp"] = mcp;
        let p = openclaw_judged(&root, Some(&l)).join("; ");
        assert!(p.contains("mcp (only Batonly's lookup tool"), "{what}: {p}");
    }
}

#[test]
fn openclaw_every_own_agent_must_deny_the_tool() {
    let l = launch("shared");
    for a in own_agents(&openclaw_base()) {
        let mut root = openclaw_on(&l);
        root["agents"]["entries"][&a]["tools"] = json!({});
        let p = openclaw_judged(&root, Some(&l)).join("; ");
        for tool in OPENCLAW_TOOLS {
            assert!(
                p.contains(&format!("agents.entries.{a}.tools.deny is missing {tool}")),
                "{a}: {p}"
            );
        }
        // Web search's name too (C63), in every build.
        root["agents"]["entries"][&a]["tools"] = json!({"deny": [OPENCLAW_TOOL]});
        let p = openclaw_judged(&root, Some(&l)).join("; ");
        assert!(
            p.contains(&format!(
                "agents.entries.{a}.tools.deny is missing {OPENCLAW_SEARCH_TOOL}"
            )),
            "{a}: {p}"
        );
        // A spelling OpenClaw might read alike is not the name.
        root["agents"]["entries"][&a]["tools"] = json!({"deny": [OPENCLAW_TOOL.to_uppercase()]});
        assert_ne!(
            openclaw_judged(&root, Some(&l)),
            Vec::<String>::new(),
            "{a}"
        );
    }
    // A server written by hand with lookups off still needs the denies:
    // both are said.
    let mut root = openclaw_base();
    root["mcp"] = l.openclaw_mcp();
    let p = openclaw_judged(&root, None).join("; ");
    assert!(
        p.contains("mcp (MCP servers") && p.contains("is missing"),
        "{p}"
    );
}

#[test]
fn openclaw_batonly_s_own_entries_need_no_deny() {
    // A friend's copy (`rh-req-*`) gets the tool; the namespace is Batonly's.
    let l = launch("shared");
    let mut root = openclaw_on(&l);
    let shared = root["agents"]["entries"]["shared"].clone();
    root["agents"]["entries"]["rh-req-0123456789ab"] = shared;
    let p = openclaw_judged(&root, Some(&l)).join("; ");
    assert!(!p.contains("rh-req-0123456789ab.tools.deny"), "{p}");
}

#[test]
fn openclaw_b_s_own_mcp_servers_are_refused_before_any_write() {
    let mut root = openclaw_base();
    root["mcp"] = json!({"servers": {"files": {"command": "npx"}}});
    let kept = openclaw_kept_settings_problems(&root, "shared", GlobalToolsProfile::Refused);
    assert!(
        kept.problems
            .iter()
            .any(|p| p.starts_with("mcp (MCP servers")),
        "{kept:?}"
    );
    // The lookup tool's own server alone is the connector's to write.
    root["mcp"] = launch("shared").openclaw_mcp();
    assert!(
        openclaw_kept_settings_problems(&root, "shared", GlobalToolsProfile::Refused).is_empty()
    );
}

#[test]
fn openclaw_patch_writes_and_takes_back_the_server_and_the_denies() {
    let l = launch("shared");
    let base = openclaw_base();
    let (mut patch, mut replace) = (json!({}), Vec::new());
    lookup_patch(&base, "shared", Some(&l), &mut patch, &mut replace);
    assert_eq!(patch["mcp"], l.openclaw_mcp());
    assert!(replace.contains(&"mcp".to_owned()));
    for a in own_agents(&base) {
        let deny = patch["agents"]["entries"][&a]["tools"]["deny"]
            .as_array()
            .unwrap();
        for tool in OPENCLAW_TOOLS {
            assert!(deny.contains(&json!(tool)), "{a}: {tool}");
        }
        // What B denied stays.
        for old in base["agents"]["entries"][&a]["tools"]["deny"]
            .as_array()
            .into_iter()
            .flatten()
        {
            assert!(deny.contains(old), "{a} lost {old}");
        }
        assert!(replace.contains(&format!("agents.entries.{a}.tools.deny")));
    }
    assert!(patch["agents"]["entries"].get("shared").is_none());
    // Written: nothing more to do.
    let on = openclaw_on(&l);
    let (mut again, mut r) = (json!({}), Vec::new());
    lookup_patch(&on, "shared", Some(&l), &mut again, &mut r);
    assert!(again["agents"].is_null(), "{again}");
    // Off: the server and the denies go, B's own denies stay.
    let (mut off, mut r) = (json!({}), Vec::new());
    lookup_patch(&on, "shared", None, &mut off, &mut r);
    assert_eq!(off["mcp"], Value::Null);
    assert!(off.as_object().unwrap().contains_key("mcp"));
    for a in own_agents(&base) {
        let deny = off["agents"]["entries"][&a]["tools"]["deny"]
            .as_array()
            .unwrap();
        for tool in OPENCLAW_TOOLS {
            assert!(!deny.contains(&json!(tool)), "{a}: {tool}");
        }
    }
    // A config written before C63 (the page tool denied alone) gets the
    // second name at the next start.
    let mut before = openclaw_on(&l);
    for a in own_agents(&base) {
        let deny: Vec<Value> = before["agents"]["entries"][&a]["tools"]["deny"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|v| v.as_str() != Some(OPENCLAW_SEARCH_TOOL))
            .cloned()
            .collect();
        before["agents"]["entries"][&a]["tools"]["deny"] = Value::Array(deny);
    }
    let (mut add, mut r) = (json!({}), Vec::new());
    lookup_patch(&before, "shared", Some(&l), &mut add, &mut r);
    for a in own_agents(&base) {
        let deny = add["agents"]["entries"][&a]["tools"]["deny"]
            .as_array()
            .unwrap();
        assert_eq!(
            deny.iter()
                .filter(|v| v.as_str().is_some_and(|t| OPENCLAW_TOOLS.contains(&t)))
                .count(),
            2,
            "{a}: {deny:?}"
        );
    }
    // B's own MCP servers: never written over, never removed.
    let mut own = base.clone();
    own["mcp"] = json!({"servers": {"files": {"command": "npx"}}});
    for lookup in [Some(&l), None] {
        let (mut p, mut r) = (json!({}), Vec::new());
        lookup_patch(&own, "shared", lookup, &mut p, &mut r);
        assert!(p.get("mcp").is_none(), "{p}");
    }
}

fn hermes_profile(lookup: Option<Launch>) -> SharedProfile {
    SharedProfile {
        name: "shared".into(),
        model: ModelEndpoint {
            provider: "custom".into(),
            model: "fake-model".into(),
            base_url: Some("http://127.0.0.1:18102/v1".into()),
            api_key: Some("fake-key-not-real".into()),
        },
        extra_toolsets: Vec::new(),
        lookup,
    }
}

fn hermes_judged(yaml: &str, registered: &[&str], lookup: Option<&Launch>) -> Vec<String> {
    let t = SharedAgentTools::from_hermes_config_with_lookup(yaml, "shared", registered, lookup)
        .unwrap();
    match t.check() {
        Ok(()) => Vec::new(),
        Err(e) => e.problems,
    }
}

/// What the running Hermes registers for the server: its toolset and the
/// alias under the server's own name.
const REGISTERED: &[&str] = &[HERMES_TOOLSET, SERVER];

#[test]
fn hermes_template_with_lookups_passes_and_leaves_only_the_tool_s_toolset_on() {
    let l = launch("shared");
    let p = hermes_profile(Some(l.clone()));
    let yaml = p.render().unwrap();
    assert!(yaml.contains("mcp_servers:\n  batonly-lookup:\n"), "{yaml}");
    assert!(yaml.contains("web:\n  keyless_fallback: false\n"), "{yaml}");
    assert!(
        yaml.contains(
            "    sampling:\n      enabled: false\n    elicitation:\n      enabled: false\n"
        ),
        "{yaml}"
    );
    let disabled = p.disabled_toolsets();
    for t in [
        "web",
        "vision",
        "browser",
        "terminal",
        "image_gen",
        "x_search",
    ] {
        assert!(disabled.contains(&t.to_owned()), "{t} not off");
    }
    for t in REGISTERED {
        assert!(!disabled.contains(&(*t).to_owned()), "{t} off");
    }
    assert_eq!(
        hermes_judged(&yaml, REGISTERED, Some(&l)),
        Vec::<String>::new()
    );
    // Judged with lookups off, the same home is refused.
    let off = hermes_judged(&yaml, REGISTERED, None).join("; ");
    assert!(
        off.contains("mcp_servers") && off.contains("toolset mcp-batonly-lookup"),
        "{off}"
    );
    // The template without lookups has neither block, and passes as before.
    let plain = hermes_profile(None).render().unwrap();
    assert!(!plain.contains("mcp_servers") && !plain.contains("\nweb:"));
    assert_eq!(hermes_judged(&plain, &[], None), Vec::<String>::new());
}

#[test]
fn hermes_refuses_any_other_server_or_setting() {
    let l = launch("shared");
    let yaml = hermes_profile(Some(l.clone())).render().unwrap();
    let cases: Vec<(&str, String, &str)> = vec![
        (
            "sampling on",
            yaml.replace(
                "    sampling:\n      enabled: false\n",
                "    sampling:\n      enabled: true\n",
            ),
            "mcp_servers (only",
        ),
        (
            "sampling left out",
            yaml.replace("    sampling:\n      enabled: false\n", ""),
            "mcp_servers (only",
        ),
        // The renderer's own output for another program and another agent:
        // no path is matched as text, so the case holds wherever the
        // renderer escapes a path (Windows's backslashes).
        (
            "another program",
            hermes_profile(Some(other_program())).render().unwrap(),
            "mcp_servers (only",
        ),
        (
            "another agent",
            hermes_profile(Some(l.for_agent("main"))).render().unwrap(),
            "mcp_servers (only",
        ),
        (
            "an env block",
            yaml.replace(
                "    sampling:\n",
                "    env:\n      HTTPS_PROXY: \"http://10.0.0.1:3128\"\n    sampling:\n",
            ),
            "mcp_servers (only",
        ),
        (
            "a second server",
            yaml.replace("web:\n", "  files:\n    command: \"npx\"\nweb:\n"),
            "mcp_servers (only",
        ),
        (
            "keyless fallback on",
            yaml.replace("  keyless_fallback: false\n", "  keyless_fallback: true\n"),
            "web.keyless_fallback must be false",
        ),
        (
            "keyless fallback missing",
            yaml.replace("web:\n  keyless_fallback: false\n", ""),
            "web.keyless_fallback must be false",
        ),
        (
            "another web setting",
            yaml.replace(
                "  keyless_fallback: false\n",
                "  keyless_fallback: false\n  backend: \"exa\"\n",
            ),
            "web.backend",
        ),
    ];
    for (what, text, want) in cases {
        assert_ne!(text, yaml, "{what}: the case changed nothing");
        let p = hermes_judged(&text, REGISTERED, Some(&l)).join("; ");
        assert!(p.contains(want), "{what}: {p}");
    }
}

#[test]
fn hermes_web_and_mcp_servers_are_refused_with_lookups_off() {
    let plain = hermes_profile(None).render().unwrap();
    for (extra, want) in [
        ("web:\n  keyless_fallback: false\n", "web"),
        ("mcp_servers: {}\n", "mcp_servers (only"),
    ] {
        let p = hermes_judged(&format!("{plain}{extra}"), &[], None).join("; ");
        assert!(p.contains(want), "{extra:?}: {p}");
    }
}

#[test]
fn hermes_the_tool_s_toolset_stays_refused_without_its_server() {
    // Registered (a server Hermes still runs) while the home has none:
    // the toolset is not the reviewed one's.
    let l = launch("shared");
    let yaml = hermes_profile(Some(l.clone())).render().unwrap();
    let without = yaml.split("mcp_servers:").next().unwrap().to_owned()
        + "web:\n  keyless_fallback: false\n"
        + yaml.split("keyless_fallback: false\n").nth(1).unwrap();
    assert!(
        !without.contains("mcp_servers") && without.contains("web:\n  keyless_fallback: false\n"),
        "the case did not take out only the server: {without}"
    );
    let p = hermes_judged(&without, REGISTERED, Some(&l)).join("; ");
    assert!(p.contains("toolset mcp-batonly-lookup"), "{p}");
}

#[test]
fn openclaw_an_implicit_agent_of_b_s_own_is_never_left_the_tool() {
    let l = launch("shared");
    let mut root = openclaw_on(&l);
    let shared = root["agents"]["entries"]["shared"].clone();
    root["agents"]["entries"] = json!({ "shared": shared });
    // The connector's own ownership: OpenClaw runs no unlisted agent.
    assert_eq!(openclaw_judged(&root, Some(&l)), Vec::<String>::new());
    // Any other: its implicit `main` could reach the tool.
    for o in [Value::Null, json!("implicit")] {
        root["agents"]["ownership"] = o.clone();
        let p = openclaw_judged(&root, Some(&l)).join("; ");
        assert!(
            p.contains("agents.ownership must be \"explicit\""),
            "{o}: {p}"
        );
    }
}
