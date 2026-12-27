use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::{OpError, code};

/// The starter key file's path, absolute on this OS.
fn key_file() -> &'static str {
    if cfg!(windows) {
        r"C:\keys\DISTINCTIVE-starter-file"
    } else {
        "/keys/DISTINCTIVE-starter-file"
    }
}

/// Every secret member a connector.toml can carry, with a distinctive
/// value, and the shown member it must become: the starter key's file and
/// variable, B's model key's variable, and a value shaped like a key under
/// a key that is otherwise shown.
fn with_secrets() -> Vec<(String, Vec<&'static [&'static str]>)> {
    let starter = format!(
        "relay = \"wss://relay.example\"\n[runtime]\nkind = \"fake\"\nreply = \"hi\"\n[[agents]]\nid = \"research\"\nname = \"Research\"\n[mode2]\nmodel = \"sk-or-v1-DISTINCTIVEMODELKEY0123456789\"\n[starter]\napi_key_file = '{}'\napi_key_env = \"DISTINCTIVE_STARTER_VAR\"\ndaily_budget_usd = \"3.00\"\n[mode3]\nmax_concurrent = 3\n",
        key_file()
    );
    let hermes = "[runtime]\nkind = \"hermes\"\n[runtime.model]\nprovider = \"openrouter\"\nmodel = \"m\"\napi_key_env = \"DISTINCTIVE_MODEL_VAR\"\n[[agents]]\nid = \"research\"\n".to_owned();
    vec![
        (
            starter,
            vec![
                &["starter", "api_key_file"],
                &["starter", "api_key_env"],
                &["mode2", "model"],
            ],
        ),
        (hermes, vec![&["runtime", "model", "api_key_env"]]),
    ]
}

/// A data directory with `connector/connector.toml` holding `text`.
fn data(text: &str) -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let c = crate::daemon::connector_dir(d.path());
    std::fs::create_dir_all(&c).unwrap();
    let p = c.join("connector.toml");
    std::fs::write(&p, text).unwrap();
    (d, p)
}

const PLAIN: &str =
    "[runtime]\nkind = \"fake\"\n[[agents]]\nid = \"research\"\n[mode3]\nmax_concurrent = 3\n";

fn refusal(e: OpError) -> Value {
    match e {
        OpError::Refused(v) => v,
        OpError::Store(s) => panic!("a store error: {s}"),
    }
}

fn get(dir: &Path) -> Value {
    super::get(dir).map_err(refusal).unwrap()
}

fn diff(dir: &Path, patch: &Value) -> Result<Value, Value> {
    super::diff(dir, patch).map_err(refusal)
}

/// `config.get` shows no secret: each secret member of a config that
/// loads is `{"set": true}`, no distinctive value appears anywhere in the
/// answer, and the shown keys keep their values.
/// A key-shaped word is found in any case and inside a URL's path or query
/// (kimi3's H1 nits); ordinary text and short words are not.
#[test]
fn secret_shaped_finds_a_key_in_any_case_and_in_a_url() {
    for s in [
        "SK-or-v1-abcdef0123456789",
        "Sk-Ant-api03-abcdef",
        "https://gateway.example/v1/sk-or-v1-abcdef0123456789/chat",
        "https://gateway.example/v1/chat?key=sk-proj-abcdef0123",
        "https://gateway.example/v1?token=SK-abc123xyz",
    ] {
        assert!(super::secret_shaped(s), "{s}");
    }
    for s in [
        "https://gateway.example/v1/chat",
        "http://127.0.0.1:18789",
        "sk-",
        "a plain sentence about skills",
        "task-or-two",
    ] {
        assert!(!super::secret_shaped(s), "{s}");
    }
}

#[test]
fn config_get_echoes_no_secret() {
    for (text, hidden) in with_secrets() {
        super::super::config::ConnectorConfig::parse(&text).unwrap();
        let (d, _) = data(&text);
        let v = get(d.path());
        let all = v.to_string();
        assert!(!all.contains("DISTINCTIVE"), "{all}");
        assert!(!all.contains("sk-or-"), "{all}");
        for path in hidden {
            let at = path.iter().fold(&v["config"], |v, k| &v[*k]);
            assert_eq!(*at, json!({"set": true}), "{path:?} in {all}");
        }
        assert_eq!(v["backups"], json!([]));
    }
    let (text, _) = &with_secrets()[0];
    let (d, _) = data(text);
    let c = &get(d.path())["config"];
    assert_eq!(c["relay"], "wss://relay.example");
    assert_eq!(c["runtime"]["kind"], "fake");
    assert_eq!(c["agents"][0]["id"], "research");
    assert_eq!(c["agents"][0]["name"], "Research");
    assert_eq!(c["starter"]["daily_budget_usd"], "3.00");
    assert_eq!(c["mode3"]["max_concurrent"], 3);
}

/// A key not on the allow-list is never shown, whatever its value; a key
/// that names a secret is not shown under a table that is.
#[test]
fn config_get_shows_only_the_allow_list() {
    let shown = |path: &str| super::echoed(path);
    for p in [
        "starter.api_key_file",
        "starter.api_key_env",
        "runtime.model.api_key_env",
        "runtime.model.api_key_file",
        "agents[].unknown",
        "nope",
    ] {
        assert!(!shown(p), "{p}");
    }
    let v = super::mask(
        &json!({"mode3": {"max_concurrent": 2, "api_token": "x"}, "other": "y", "list": ["a"]}),
        "",
    );
    assert_eq!(
        v,
        json!({"mode3": {"max_concurrent": 2, "api_token": {"set": true}},
            "other": {"set": true}, "list": {"set": true}})
    );
    // Every writable key is shown (the diff's `from` reads it).
    for (k, _) in super::WRITABLE {
        assert!(shown(k), "{k}");
        assert!(!crate::config_backup::secret_key(k), "{k}");
    }
}

/// `file_hash` is the SHA-256 of the file's bytes and follows the file.
#[test]
fn config_get_file_hash_changes_when_the_file_does() {
    let (d, p) = data(PLAIN);
    let one = get(d.path())["file_hash"].as_str().unwrap().to_owned();
    assert_eq!(one, super::file_hash(PLAIN.as_bytes()));
    assert_eq!(one.len(), 64);
    assert_eq!(get(d.path())["file_hash"], one.as_str());
    std::fs::write(&p, format!("# B's note\n{PLAIN}")).unwrap();
    assert_ne!(get(d.path())["file_hash"], one.as_str());
}

/// A missing file or one that does not load is `config_invalid`, and the
/// refusal repeats nothing of the file.
#[test]
fn config_get_refuses_a_missing_or_invalid_file() {
    let d = tempfile::tempdir().unwrap();
    let e = refusal(super::get(d.path()).unwrap_err());
    assert_eq!(e["code"], code::CONFIG_INVALID);
    assert_eq!(e["params"], json!({"problem": "missing"}));
    for bad in [
        "relay = sk-or-v1-DISTINCTIVE\n".to_owned(),
        format!("{PLAIN}[starter]\nkey = \"sk-or-v1-DISTINCTIVE\"\n"),
    ] {
        let (d, _) = data(&bad);
        let e = refusal(super::get(d.path()).unwrap_err());
        assert_eq!(e["code"], code::CONFIG_INVALID, "{e}");
        assert_eq!(e["params"], json!({"problem": "file_rejected"}));
        assert!(!e.to_string().contains("DISTINCTIVE"), "{e}");
    }
}

/// An allowed key: its change with `from` and `to`, a restart (no key of
/// the file applies live); the same value is no change; `null` takes it
/// out; a key the file does not have yet gets its table.
#[test]
fn config_diff_accepts_an_allowed_key() {
    let (d, _) = data(PLAIN);
    let v = diff(d.path(), &json!({"mode3": {"max_concurrent": 4}})).unwrap();
    assert_eq!(
        v["changes"],
        json!([{"key": "mode3.max_concurrent", "from": 3, "to": 4}])
    );
    assert_eq!(v["restart_needed"], true);
    assert_eq!(v["live"], json!([]));
    assert_eq!(v["preview_id"].as_str().unwrap().len(), 64);
    let v = diff(d.path(), &json!({"mode3": {"max_concurrent": 3}})).unwrap();
    assert_eq!(v["changes"], json!([]));
    assert_eq!(v["restart_needed"], false);
    let v = diff(d.path(), &json!({"mode3": {"max_concurrent": null}})).unwrap();
    assert_eq!(
        v["changes"],
        json!([{"key": "mode3.max_concurrent", "from": 3, "to": null}])
    );
    let v = diff(
        d.path(),
        &json!({"caps": {"default_wall_clock_s": 600}, "sharing": {"multiple_requesters": true}}),
    )
    .unwrap();
    assert_eq!(
        v["changes"],
        json!([
            {"key": "caps.default_wall_clock_s", "from": null, "to": 600},
            {"key": "sharing.multiple_requesters", "from": null, "to": true},
        ])
    );
    assert_eq!(diff(d.path(), &json!({})).unwrap()["changes"], json!([]));
}

/// Each class of refused key with its code, and each invalid patch.
#[test]
#[allow(clippy::too_many_lines)] // one row per class
fn config_diff_refuses_each_refused_key_class() {
    let (d, _) = data(PLAIN);
    let many: serde_json::Map<String, Value> =
        (0..70).map(|i| (format!("k{i}"), json!(1))).collect();
    let big = "x".repeat(super::PATCH_MAX_BYTES);
    let cases: Vec<(Value, &str, Value)> = vec![
        // The relay; the runtime's kind, programs and paths; the opt-in
        // with its own dialog; a secret's file or variable; a key naming a
        // secret; the agents.
        (
            json!({"relay": "wss://x"}),
            code::CONFIG_KEY_REFUSED,
            json!({"key": "relay"}),
        ),
        (
            json!({"runtime": {"kind": "hermes"}}),
            code::CONFIG_KEY_REFUSED,
            json!({"key": "runtime.kind"}),
        ),
        (
            json!({"runtime": {"hermes_bin": "/x"}}),
            code::CONFIG_KEY_REFUSED,
            json!({"key": "runtime.hermes_bin"}),
        ),
        (
            json!({"runtime": {"openclaw_bin": "/x"}}),
            code::CONFIG_KEY_REFUSED,
            json!({"key": "runtime.openclaw_bin"}),
        ),
        (
            json!({"runtime": {"config_path": "/x"}}),
            code::CONFIG_KEY_REFUSED,
            json!({"key": "runtime.config_path"}),
        ),
        (
            json!({"runtime": {"state_dir": "/x"}}),
            code::CONFIG_KEY_REFUSED,
            json!({"key": "runtime.state_dir"}),
        ),
        (
            json!({"runtime": {"allow_unreviewed_runtime_version": true}}),
            code::CONFIG_KEY_REFUSED,
            json!({"key": "runtime.allow_unreviewed_runtime_version"}),
        ),
        (
            json!({"starter": {"api_key_file": "/k"}}),
            code::CONFIG_KEY_REFUSED,
            json!({"key": "starter.api_key_file"}),
        ),
        (
            json!({"starter": {"api_key_env": "K"}}),
            code::CONFIG_KEY_REFUSED,
            json!({"key": "starter.api_key_env"}),
        ),
        (
            json!({"runtime": {"model": {"api_key_env": "K"}}}),
            code::CONFIG_KEY_REFUSED,
            json!({"key": "runtime.model.api_key_env"}),
        ),
        (
            json!({"mode2": {"api_token": "t"}}),
            code::CONFIG_KEY_REFUSED,
            json!({"key": "mode2.api_token"}),
        ),
        (
            json!({"agents": []}),
            code::CONFIG_KEY_REFUSED,
            json!({"key": "agents"}),
        ),
        // A value shaped like a secret, under an allowed key.
        (
            json!({"mode2": {"model": "sk-or-v1-0123456789abcdef"}}),
            code::CONFIG_SECRET_REFUSED,
            json!({"key": "mode2.model"}),
        ),
        (
            json!({"runtime": {"model": {"model": "Bearer abcdef0123"}}}),
            code::CONFIG_SECRET_REFUSED,
            json!({"key": "runtime.model.model"}),
        ),
        (
            json!({"starter": {"daily_budget_usd": "token=abc"}}),
            code::CONFIG_SECRET_REFUSED,
            json!({"key": "starter.daily_budget_usd"}),
        ),
        // Invalid: the type, an unknown key, a table given a value, a
        // value the connector refuses, the bounds.
        (
            json!({"mode3": {"max_concurrent": "3"}}),
            code::CONFIG_INVALID,
            json!({"key": "mode3.max_concurrent", "problem": "wrong_type"}),
        ),
        (
            json!({"mode3": {"max_concurrent": -1}}),
            code::CONFIG_INVALID,
            json!({"key": "mode3.max_concurrent", "problem": "wrong_type"}),
        ),
        (
            json!({"mode3": {"bogus": 1}}),
            code::CONFIG_INVALID,
            json!({"key": "mode3.bogus", "problem": "unknown_key"}),
        ),
        (
            json!({"mode3.max_concurrent": 1}),
            code::CONFIG_INVALID,
            json!({"key": "mode3.max_concurrent", "problem": "unknown_key"}),
        ),
        (
            json!({"sk-or-v1-0123456789abcdef": 1}),
            code::CONFIG_INVALID,
            json!({"key": "<hidden>", "problem": "unknown_key"}),
        ),
        (
            json!({"mode3": 5}),
            code::CONFIG_INVALID,
            json!({"key": "mode3", "problem": "wrong_type"}),
        ),
        (
            json!({"mode3": {"max_concurrent": 99}}),
            code::CONFIG_INVALID,
            json!({"key": "mode3.max_concurrent", "problem": "rejected"}),
        ),
        (
            json!({"starter": {"daily_budget_usd": "1.00"}}),
            code::CONFIG_INVALID,
            json!({"key": "starter.daily_budget_usd", "problem": "rejected"}),
        ),
        (
            json!({"mode2": {"model": big}}),
            code::CONFIG_INVALID,
            json!({"key": "(patch)", "problem": "too_large"}),
        ),
        (
            Value::Object(many),
            code::CONFIG_INVALID,
            json!({"key": "(patch)", "problem": "too_many_keys"}),
        ),
    ];
    for (patch, want, params) in cases {
        let e = diff(d.path(), &patch).unwrap_err();
        assert_eq!(e["code"], want, "{patch}: {e}");
        assert_eq!(e["params"], params, "{patch}: {e}");
        assert!(!e.to_string().contains("sk-or-"), "{e}");
    }
}

/// `preview_id` is the same for the same file and patch (whatever the
/// order of its members), and differs when either does.
#[test]
fn config_diff_preview_id_is_stable_for_the_same_file_and_patch() {
    let (d, p) = data(PLAIN);
    let id = |patch: &Value| diff(d.path(), patch).unwrap()["preview_id"].clone();
    let a: Value = serde_json::from_str(
        r#"{"mode3": {"max_concurrent": 4, "max_per_peer": 2}, "caps": {"default_wall_clock_s": 60}}"#,
    )
    .unwrap();
    let b: Value = serde_json::from_str(
        r#"{"caps": {"default_wall_clock_s": 60}, "mode3": {"max_per_peer": 2, "max_concurrent": 4}}"#,
    )
    .unwrap();
    let one = id(&a);
    assert_eq!(id(&a), one);
    assert_eq!(id(&b), one);
    assert_ne!(id(&json!({"mode3": {"max_concurrent": 5}})), one);
    // The canonical form sorts members whatever the map keeps.
    assert_eq!(super::canonical(&a), super::canonical(&b));
    std::fs::write(&p, format!("# edited\n{PLAIN}")).unwrap();
    assert_ne!(id(&a), one);
}

/// The reads take only their own members over the socket: an unknown
/// member, a `confirmed`, or a `patch` that is not an object is refused
/// naming it; `config.get` takes none.
#[test]
fn config_reads_params_are_strict() {
    use crate::control::server::bad_param;
    let obj = |v: Value| v.as_object().unwrap().clone();
    assert_eq!(bad_param("config.get", &obj(json!({}))), None);
    assert_eq!(bad_param("config.get", &obj(json!({"x": 1}))), Some("x"));
    assert_eq!(
        bad_param("config.get", &obj(json!({"confirmed": true}))),
        Some("confirmed")
    );
    assert_eq!(bad_param("config.diff", &obj(json!({"patch": {}}))), None);
    assert_eq!(
        bad_param("config.diff", &obj(json!({"patch": {}, "x": 1}))),
        Some("x")
    );
    assert_eq!(
        bad_param("config.diff", &obj(json!({"patch": 5}))),
        Some("patch")
    );
    assert_eq!(
        bad_param("config.diff", &obj(json!({"patch": {}, "confirmed": true}))),
        Some("confirmed")
    );
}

/// Every file and folder under `dir`, with its bytes for a file. Not the
/// modification times: Windows (the filesystem, an indexer, a scanner) can
/// move them with nothing written (#1100).
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let e = e.unwrap();
            let p = e.path();
            if e.metadata().unwrap().is_dir() {
                todo.push(p.clone());
                out.insert(p, None);
            } else {
                let bytes = std::fs::read(&p).unwrap();
                out.insert(p, Some(bytes));
            }
        }
    }
    out
}

/// The entries that are new, gone or different, by name.
fn changed(
    before: &BTreeMap<PathBuf, Option<Vec<u8>>>,
    after: &BTreeMap<PathBuf, Option<Vec<u8>>>,
) -> Vec<String> {
    before
        .keys()
        .chain(after.keys())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .filter(|p| before.get(*p) != after.get(*p))
        .map(|p| {
            let what = match (before.contains_key(p), after.contains_key(p)) {
                (false, _) => "added",
                (_, false) => "removed",
                _ => "changed",
            };
            format!("{what}: {}", p.display())
        })
        .collect()
}

/// The reads change nothing: the file's bytes, the backups folder and
/// everything else under the data directory are as they were, after
/// answers and after refusals, with or without a backups folder.
#[test]
fn config_reads_are_read_only() {
    for with_backups in [false, true] {
        let (d, _) = data(PLAIN);
        if with_backups {
            let files = crate::daemon::connector_dir(d.path())
                .join("config-backups")
                .join("files");
            std::fs::create_dir_all(&files).unwrap();
            std::fs::write(files.join("1-abcd.meta.json"), "{}").unwrap();
        }
        let before = snapshot(d.path());
        get(d.path());
        diff(d.path(), &json!({"mode3": {"max_concurrent": 4}})).unwrap();
        diff(d.path(), &json!({"mode3": {"max_concurrent": null}})).unwrap();
        diff(d.path(), &json!({"relay": "wss://x"})).unwrap_err();
        diff(d.path(), &json!({"mode3": {"max_concurrent": 99}})).unwrap_err();
        assert_eq!(
            changed(&before, &snapshot(d.path())),
            Vec::<String>::new(),
            "with backups: {with_backups}"
        );
        assert!(
            with_backups
                || !crate::daemon::connector_dir(d.path())
                    .join("config-backups")
                    .exists()
        );
    }
}

/// The documented codes (errors.md § Config read codes) are the module's.
#[test]
fn config_read_codes_are_documented() {
    const DOC: &str = include_str!("../../../../../docs/protocol/errors.md");
    let section = DOC
        .split("\n## Config read codes (B only)")
        .nth(1)
        .expect("errors.md has the config read codes section");
    let section = section.split("\n## ").next().unwrap_or(section);
    let mut documented: Vec<&str> = section
        .lines()
        .filter_map(|l| l.strip_prefix("| `"))
        .filter_map(|l| l.split_once("` |").map(|(c, _)| c))
        .collect();
    documented.sort_unstable();
    let mut ours = code::ALL.to_vec();
    ours.sort_unstable();
    assert_eq!(documented, ours);
}

/// B-03: a token with no known prefix and no secret name is refused by the
/// redactor's word test; real model ids are not.
#[test]
fn secret_shaped_takes_tokens_and_leaves_model_ids() {
    // Obviously fake shapes.
    for s in [
        "ghp_FAKEfake0000FAKEfake0000FAKEfake0000",
        "eyJGQUtFRkFLRUZBS0UwMDAwIn0.eyJGQUtFRkFLRUZBS0UwMDAwMDAwMCJ9.FAKEsignature0000FAKEsignature0000",
        "AKIAFAKEFAKEFAKE0000",
        "vendor/FAKE0000fake1111FAKE2222",
        "xoxb-000000000000-FAKEfakeFAKEfakeFAKE0000",
        // Short groups, and a last part of lower-case letters only.
        "fake0000-fake1111-fake2222-fake3333",
        "xoxb-000000000000-000000000000-fakefakefakefakefakefake",
        "fake00-fake11-fake22-fake33-fake",
        "00000000-11111111-22222222-33333333",
    ] {
        assert!(super::secret_shaped(s), "{s}");
    }
    for s in [
        "anthropic/claude-sonnet-4.5",
        "anthropic/claude-sonnet-4.5-20250929",
        "llama-3.1-405b-instruct",
        "openai/gpt-4o-mini-2024-07-18",
        "deepseek/deepseek-r1-0528",
        "mistralai/mistral-small-3.2-24b-instruct",
        "anthropic/claude-haiku-5.5",
        "claude-3-5-sonnet-20241022",
        "anthropic.claude-3-5-sonnet-20241022-v2:0",
        "meta-llama/llama-3.1-405b-instruct",
        "meta-llama/Llama-3.3-70B-Instruct-Turbo",
        "accounts/fireworks/models/llama-v3p1-405b-instruct",
        "deepseek-ai/DeepSeek-R1-Distill-Llama-70B",
        "Qwen/Qwen2.5-Coder-32B-Instruct",
        "cognitivecomputations/dolphin-mixtral-8x22b:free",
        "google/gemini-2.0-flash-thinking-exp-01-21",
        "ft:gpt-4o-mini-2024-07-18:org::AbCd1234",
        "mistralai/mistral-small-24b-instruct-2501",
        "runtime.allow_unreviewed_runtime_version",
        "instances.hermes_min_free_memory_mb",
    ] {
        assert!(!super::secret_shaped(s), "{s}");
    }
}

/// B-03: a token of short groups, or one ending in lower-case letters only,
/// is refused by `config.diff` under a model key and hidden by `config.get`.
#[test]
fn config_ops_refuse_and_hide_grouped_tokens() {
    for token in [
        "fake0000-fake1111-fake2222-fake3333",
        "xoxb-000000000000-000000000000-fakefakefakefakefakefake",
    ] {
        let text = format!(
            "[runtime]\nkind = \"fake\"\n[[agents]]\nid = \"research\"\n[mode2]\nmodel = \"{token}\"\n"
        );
        let (d, _) = data(&text);
        assert_eq!(
            get(d.path())["config"]["mode2"]["model"],
            json!({"set": true})
        );
        let (d, _) = data("[runtime]\nkind = \"fake\"\n[[agents]]\nid = \"research\"\n");
        let v = diff(d.path(), &json!({"mode2": {"model": token}})).unwrap_err();
        assert_eq!(v["code"], "config_secret_refused", "{v}");
    }
}

/// B-03: such a token under a writable text key is `config_secret_refused`,
/// and one already in the file is not shown by `config.get` or as a `from`.
#[test]
fn config_ops_refuse_and_hide_a_token_with_no_known_prefix() {
    const TOKEN: &str = "ghp_FAKEfake0000FAKEfake0000FAKEfake0000";
    let text = format!(
        "[runtime]\nkind = \"fake\"\n[[agents]]\nid = \"research\"\n[mode2]\nmodel = \"{TOKEN}\"\n"
    );
    let (d, _) = data(&text);
    let v = diff(d.path(), &json!({"mode2": {"cancel_routing": TOKEN}})).unwrap_err();
    assert_eq!(v["code"], "config_secret_refused", "{v}");
    let v = get(d.path());
    assert_eq!(v["config"]["mode2"]["model"], json!({"set": true}), "{v}");
    let v = diff(d.path(), &json!({"mode2": {"model": "openai/gpt-4o"}})).unwrap();
    assert_eq!(v["changes"][0]["from"], json!({"set": true}), "{v}");
    assert!(!v.to_string().contains("FAKEfake"), "{v}");
}
