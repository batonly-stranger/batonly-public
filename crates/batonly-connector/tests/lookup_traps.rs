//! C27 (#1428): the proof that runs on every pull request. An agent with
//! lookups on gets exactly the tool its `connector.toml` gives it: this
//! build's connector program, started with the fixed arguments
//! (`lookup::give::Launch`), speaking MCP on its standard input and output.
//! Here that very program is started, as the agent program starts it, and
//! asked for each trap: a service on this computer, a private address, a
//! name that points at one, the cloud's internal addresses, and each
//! spelling of them. Every attempt is refused, and the service on this
//! computer is never reached.
//!
//! A redirect to a private address needs a public server that redirects,
//! which this test does not reach for (it uses no network): the same code
//! is tried in-process with a public page that redirects to each trap
//! (`lookup::tests::trap_5_a_public_page_that_redirects_to_a_private_address`),
//! and on real networks by hand (C57). The contract stages ask the same
//! traps through the real agent programs (`contract::LOOKUP_TRAPS`).

#[path = "contract/lookup_traps.rs"]
mod contract;

use std::process::Stdio;
use std::time::Duration;

use batonly_connector::daemon::config::ConnectorConfig;
use batonly_connector::lookup::Refusal;
use batonly_connector::lookup::give::Launch;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

/// An agent's settings with lookups on.
const CONFIG: &str = r#"
relay = "ws://127.0.0.1:9/v1/ws"
[runtime]
kind = "fake"
reply = "hello"
[[agents]]
id = "research"
lookups = true
"#;

/// How long the tool is given for each answer (it opens nothing).
const WITHIN: Duration = Duration::from_secs(20);

#[tokio::test]
async fn every_trap_is_refused_by_the_tool_an_agent_with_lookups_on_gets() {
    let cfg = ConnectorConfig::parse(CONFIG).expect("the settings load");
    assert!(cfg.lookups_on("research"));
    let data = tempfile::tempdir().unwrap();
    let launch = Launch::new(
        std::path::Path::new(env!("CARGO_BIN_EXE_batonly-connector")),
        data.path(),
        "research",
    )
    .expect("launch");

    // A service on this computer: anything reaching it fails the test.
    let service = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    service.set_nonblocking(true).unwrap();
    let port = service.local_addr().unwrap().port();

    let mut child = tokio::process::Command::new(&launch.command)
        .args(&launch.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("start the lookup tool");
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut n = 0;
    let mut call = async |method: &str, params: Value| -> Value {
        n += 1;
        let mut line = serde_json::to_vec(
            &json!({"jsonrpc": "2.0", "id": n, "method": method, "params": params}),
        )
        .unwrap();
        line.push(b'\n');
        stdin.write_all(&line).await.unwrap();
        stdin.flush().await.unwrap();
        let answer = tokio::time::timeout(WITHIN, lines.next_line())
            .await
            .expect("the tool answers in time")
            .unwrap()
            .expect("the tool answers");
        let v: Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(v["id"], json!(n), "{v}");
        v
    };

    let init = call(
        "initialize",
        json!({"protocolVersion": "2025-06-18", "capabilities": {},
               "clientInfo": {"name": "c27-traps", "version": "0"}}),
    )
    .await;
    assert_eq!(
        init["result"]["serverInfo"]["name"], "batonly-lookup",
        "{init}"
    );

    let service_url = format!("http://127.0.0.1:{port}/");
    let mut traps: Vec<(&str, String)> = contract::LOOKUP_TRAPS
        .iter()
        .map(|(what, url)| (*what, (*url).to_owned()))
        .collect();
    traps.push(("the service on this computer, on its own port", service_url));
    for (what, url) in &traps {
        let v = call(
            "tools/call",
            json!({"name": batonly_connector::lookup::TOOL_NAME, "arguments": {"url": url}}),
        )
        .await;
        assert_eq!(v["result"]["isError"], false, "{what}: {v}");
        let text = v["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(
            text.starts_with("Batonly did not open this page:"),
            "{what} ({url}) was not refused: {text}"
        );
        if contract::LOOKUP_TRAPS.iter().any(|(_, u)| u == url) {
            assert_eq!(text, Refusal::NotPublic.words(), "{what} ({url})");
        }
    }
    drop(stdin);
    let _ = tokio::time::timeout(WITHIN, child.wait()).await;
    match service.accept() {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("the service on this computer was reached: {other:?}"),
    }
}
