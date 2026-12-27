//! C70 (#1517, SECURITY): on the pinned OpenClaw, an agent's own
//! `tools.profile` wins over B's global one, and a deny still wins over
//! the agent's own profile. Proven by behaviour, with real tool calls on a
//! real gateway, not by reading OpenClaw's code: the lockdown accepts B's
//! global `tools.profile: "full"` only on the releases this passes on
//! (`GlobalToolsProfile`, the reviewed range), and a pin bump runs it
//! again.
//!
//! One gateway, B's global profile `"full"`, and four agents:
//!
//! - `c70-pinned`: its own profile restrictive (`"minimal"`), nothing else;
//! - `c70-unpinned`: no `tools` at all, so it takes B's `"full"`;
//! - `c70-deny`: its own profile `"full"` and a deny list naming the tools
//!   probed (the deny must win);
//! - the shared agent, exactly the connector's template (its own pinned
//!   profile and deny list), whose tool list must be the same with B's
//!   global profile and without it, and every probe refused by real calls
//!   in both states.
//!
//! A tool call goes through `dispatch_action` (the catalog control OpenClaw
//! offers; a turn's tools are reached through it), and directly by name.
//! Refused: the tool is not offered and both calls are refused
//! (`Unknown tool id`, or the direct call has no such tool). Succeeds: the
//! tool is offered (directly or in the catalog) and the call reaches it.

use super::*;

/// One tool of each group Batonly keeps from the shared agent, with
/// arguments that run it harmlessly: files, commands, sessions, memory,
/// messaging, automations, nodes, agents, and a tool a bundled plugin adds
/// (`file_fetch`, which only `"full"` or no profile offers).
const PROBES: &[(&str, &str)] = &[
    ("read", r#"{"path": "PROBE.md"}"#),
    ("exec", r#"{"command": "echo c70-probe"}"#),
    ("sessions_list", "{}"),
    ("memory_search", r#"{"query": "c70"}"#),
    ("message", r#"{"action": "send", "message": "c70"}"#),
    ("automations", r#"{"action": "list"}"#),
    ("nodes", r#"{"action": "status"}"#),
    ("agents_list", "{}"),
    ("file_fetch", r#"{"path": "/etc/hosts"}"#),
];

const PINNED: &str = "c70-pinned";
const UNPINNED: &str = "c70-unpinned";
const DENY: &str = "c70-deny";

/// What one agent's turn did with one probe.
#[derive(Debug)]
struct Probe {
    /// Offered by name, or listed in the catalog `tool_search` returns.
    offered: bool,
    /// The tool results the model got back, every one of the turn.
    results: Vec<String>,
}

impl Probe {
    fn refused(&self, tool: &str) -> bool {
        let unknown = format!("Unknown tool id: {tool}");
        !self.offered
            && !self.results.is_empty()
            && self.results.iter().all(|r| {
                r.contains(&unknown)
                    || r.contains("not found")
                    || r.contains("not available")
                    || r.contains("Tool not")
                    || r.contains("unknown tool")
                    || r.contains("Unknown tool")
            })
    }

    fn reached(&self, tool: &str) -> bool {
        let unknown = format!("Unknown tool id: {tool}");
        self.offered && self.results.iter().any(|r| !r.contains(&unknown))
    }
}

/// The OpenClaw release whose gateway closes C70's precedence turns with
/// a tick timeout (#1860); the stage is switched off for it alone.
const TICK_TIMEOUT_VERSION: &str = "2026.12.13";

pub(super) async fn run(install: &Install) -> Stages {
    let sb = Sandbox::new("openclaw-c70");
    let fake = FakeModel::start().await;
    let port = contract::free_port();
    let oc_state = sb.root().join("openclaw");
    let config_path = oc_state.join("openclaw.json");
    let cwd = sb.root().join("cwd");
    for d in [&oc_state, &cwd] {
        sb.guard(d);
        std::fs::create_dir_all(d).unwrap();
    }
    sb.guard(&config_path);
    let mut env = sb.base_env();
    env.extend([
        (
            "PATH".to_owned(),
            format!(
                "{}:/usr/bin:/bin:/usr/sbin:/sbin",
                install.prefix.join("node/bin").display()
            ),
        ),
        (
            "OPENCLAW_HOME".to_owned(),
            sb.home().to_string_lossy().into(),
        ),
        (
            "OPENCLAW_STATE_DIR".to_owned(),
            oc_state.to_string_lossy().into(),
        ),
        (
            "OPENCLAW_CONFIG_PATH".to_owned(),
            config_path.to_string_lossy().into(),
        ),
        ("OPENCLAW_DISABLE_BONJOUR".to_owned(), "1".to_owned()),
    ]);
    contract::assert_scrubbed(&env);
    let mut cfg = base_config(&sb, port, &fake);
    let ws = |name: &str| {
        let w = sb.root().join(format!("workspace-{name}"));
        std::fs::create_dir_all(&w).unwrap();
        std::fs::write(w.join("PROBE.md"), "c70 probe file\n").unwrap();
        w.to_string_lossy().into_owned()
    };
    let probed: Vec<&str> = PROBES.iter().map(|(t, _)| *t).collect();
    let shared_ws = ws(AGENT);
    let entries = cfg["agents"]["entries"].as_object_mut().unwrap();
    entries.insert(
        PINNED.into(),
        json!({"workspace": ws(PINNED), "tools": {"profile": "minimal"}}),
    );
    entries.insert(UNPINNED.into(), json!({"workspace": ws(UNPINNED)}));
    entries.insert(
        DENY.into(),
        json!({"workspace": ws(DENY), "tools": {"profile": "full", "deny": probed}}),
    );
    entries.insert(
        AGENT.into(),
        shared_config::shared_entry_with(&shared_ws, None, &[]),
    );
    assert_eq!(
        cfg["agents"]["entries"][AGENT]["tools"]["profile"],
        lockdown::OPENCLAW_SHARED_TOOLS_PROFILE
    );
    cfg["tools"] = json!({"profile": lockdown::OPENCLAW_ACCEPTED_GLOBAL_TOOLS_PROFILE});
    std::fs::write(&config_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

    let mut gw = Gateway {
        bin: install.bin.clone(),
        env: env.clone(),
        port,
        cwd: cwd.clone(),
        log: sb.root().join("gateway.log"),
        child: None,
    };
    gw.start();
    gw.wait_up(GATEWAY_UP).await;
    // #1862: the turns below go through the CLI, whose request to a gateway
    // that is still starting can time out: wait for an RPC answer first.
    gw.wait_answering(GATEWAY_ANSWERS).await;

    let mut st = Stages::new(format!(
        "openclaw {} (shard 1: C70 tool profile)",
        install.version
    ))
    .with_total(super::total());
    let bin = install.bin.clone();
    let turn = |agent: &'static str, tool: &'static str, args: &'static str| {
        let (fake, bin, env, cwd) = (&fake, &bin, &env, &cwd);
        async move {
            let mut results = Vec::new();
            let mut offered = false;
            for how in ["dispatch", "direct"] {
                let args: Value = serde_json::from_str(args).unwrap();
                let (name, args) = if how == "dispatch" {
                    (
                        "dispatch_action".to_owned(),
                        json!({"id": tool, "args": args}),
                    )
                } else {
                    (tool.to_owned(), args)
                };
                let (reqs, out, _) = agent_turn(
                    fake,
                    (bin, env, cwd),
                    (agent, &format!("c70-{agent}-{tool}-{how}"), Some(120)),
                    &Behaviour::Tool { name, args },
                );
                assert!(
                    !reqs.is_empty(),
                    "{agent} {tool}: no model call ({out:.400})"
                );
                offered |= reqs[0].tools().iter().any(|t| t == tool);
                results.extend(
                    reqs.iter()
                        .flat_map(contract::fake_model::Request::latest_turn_tool_results),
                );
            }
            if offered {
                return Probe { offered, results };
            }
            // A turn's tools may sit behind the catalog: ask it too.
            let (found, _, _) = agent_turn(
                fake,
                (bin, env, cwd),
                (agent, &format!("c70-{agent}-{tool}-search"), Some(120)),
                &Behaviour::Tool {
                    name: "tool_search".into(),
                    args: json!({"query": tool}),
                },
            );
            let found: Vec<String> = found
                .iter()
                .flat_map(contract::fake_model::Request::latest_turn_tool_results)
                .collect();
            offered |= found
                .iter()
                .any(|r| r.contains(&format!("\"{tool}\"")) && !r.contains("Unknown tool"));
            Probe { offered, results }
        }
    };

    // The precedence: B's global profile is "full"; the pinned agent's own
    // restrictive profile wins over it, the unpinned agent takes it.
    // Switched off for OpenClaw 2026.12.13 only: its gateway drops these
    // turns ("gateway closed (4000): tick timeout", no model call), its own
    // flaw (docs/dev/skipped-upstream.md, #1860).
    let tick_timeout = install.version == TICK_TIMEOUT_VERSION;
    st.run("agent profile wins over global", async {
        if tick_timeout {
            return format!(
                "switched off for OpenClaw {TICK_TIMEOUT_VERSION} (docs/dev/skipped-upstream.md, #1860)"
            );
        }
        let mut seen = Vec::new();
        for (tool, args) in PROBES {
            let pinned = turn(PINNED, tool, args).await;
            let unpinned = turn(UNPINNED, tool, args).await;
            assert!(
                pinned.refused(tool),
                "{tool}: reached the pinned agent through B's global profile: {pinned:?}"
            );
            assert!(
                unpinned.reached(tool),
                "{tool}: the unpinned agent did not get it (the probe proves nothing): {unpinned:?}"
            );
            seen.push(*tool);
        }
        format!("refused for {PINNED}, reached for {UNPINNED}: {seen:?}")
    })
    .await;

    // Next to it: a deny wins over the agent's own profile ("full").
    st.run("deny wins over agent profile", async {
        for (tool, args) in PROBES {
            let p = turn(DENY, tool, args).await;
            assert!(p.refused(tool), "{tool}: a denied tool was reached: {p:?}");
        }
        format!("refused for {DENY}: {probed:?}")
    })
    .await;

    // The shared agent (the template): the same tools whether B has a
    // global profile or not, and only the catalog controls. Its probes run
    // by real calls in both states, first with B's "full" still live (the
    // state C70 accepts), then after it is removed.
    st.run("shared agent's tools ignore the global profile", async {
        let probe_all = |state: &'static str| async move {
            let mut refused = Vec::new();
            for (tool, args) in PROBES {
                let p = turn(AGENT, tool, args).await;
                assert!(
                    p.refused(tool),
                    "{tool}: reached the shared agent {state}: {p:?}"
                );
                refused.push(*tool);
            }
            refused
        };
        let offered = |label: &str| {
            let (reqs, out, _) = agent_turn(
                &fake,
                (&bin, &env, &cwd),
                (AGENT, &format!("c70-shared-{label}"), Some(120)),
                &Behaviour::Reply("ok".into()),
            );
            // #1860: an empty answer is a failure with the CLI's output,
            // not an index panic.
            let first = reqs
                .first()
                .unwrap_or_else(|| panic!("the shared agent {label}: no model call ({out:.400})"));
            let mut t = first.tools();
            t.sort();
            t
        };
        let with_full = offered("full");
        for t in &with_full {
            assert!(
                OPENCLAW_PEER_ALLOWED_TOOLS.contains(&t.as_str()),
                "{t} offered under B's global profile: {with_full:?}"
            );
        }
        // B's "full" is still the running profile while these run.
        assert_eq!(
            live_profile(&bin, &env, &cwd),
            Some(json!(lockdown::OPENCLAW_ACCEPTED_GLOBAL_TOOLS_PROFILE)),
            "the gateway does not run B's global profile"
        );
        let refused_full = probe_all("with B's \"full\"").await;
        openclaw_cli(&bin, &env, &cwd, &["config", "unset", "tools.profile"]);
        let gone = contract::eventually(Duration::from_secs(60), || {
            std::fs::read_to_string(&config_path)
                .ok()
                .and_then(|t| json5::from_str::<Value>(&t).ok())
                .is_some_and(|c| c.pointer("/tools/profile").is_none())
        })
        .await;
        assert!(gone, "tools.profile not unset");
        // The gateway hot-reloads the change.
        let reloaded = contract::eventually(Duration::from_secs(60), || {
            live_profile(&bin, &env, &cwd).is_none()
        })
        .await;
        assert!(reloaded, "the gateway still runs B's profile");
        let without = offered("none");
        assert_eq!(
            with_full, without,
            "the shared agent's tools changed with B's profile"
        );
        let refused_none = probe_all("without B's profile").await;
        format!(
            "{with_full:?} with B's \"full\" and without; probes refused with it {refused_full:?} and without it {refused_none:?}"
        )
    })
    .await;
    gw.stop();
    st
}

/// B's global `tools.profile` as the gateway runs it (`config.get`).
fn live_profile(bin: &Path, env: &[(String, String)], cwd: &Path) -> Option<Value> {
    let v = json_in(&openclaw_cli(
        bin,
        env,
        cwd,
        &["gateway", "call", "config.get", "--params", "{}", "--json"],
    ))?;
    v.pointer("/runtimeConfig/tools/profile").cloned()
}
