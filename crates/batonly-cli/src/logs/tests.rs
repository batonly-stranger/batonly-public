use super::redact::ORDER;
use super::*;

const LOGIN: &str = "samtester";
const KEYFILE_VALUE: &str = "zebrawolfmonkeytigerx";
/// A key that holds the login: found only if `key_value` runs first.
const KEY_WITH_LOGIN: &str = "AAAA+samtester/BBBBCCCCDDDD";
const PEER: &str = "Alicia Laptop";

fn env() -> Env {
    Env {
        homes: vec![
            "/Users/samtester".to_owned(),
            r"C:\Users\Sam Tester".to_owned(),
            "/srv/people/s.tester".to_owned(),
        ],
        logins: vec![LOGIN.to_owned(), "qz".to_owned()],
        hosts: vec!["Sams-MacBook-Pro.local".to_owned()],
    }
}

/// Every form the code can log a secret in: `(rule, line, secret)`. With
/// all rules on, no secret may be in the output. With the named rule off,
/// at least one of its secrets must come back (`"any"`: more than one rule
/// removes it, so no single rule is load-bearing for it).
const CANARY: &[(&str, &str, &str)] = &[
    // Exact values from this computer.
    (
        "key_value",
        "loaded key zebrawolfmonkeytigerx from disk",
        KEYFILE_VALUE,
    ),
    (
        "key_value",
        "blob AAAA+samtester/BBBBCCCCDDDD end",
        "BBBBCCCCDDDD",
    ),
    (
        "home_exact",
        r"cannot open C:\Users\Sam Tester\AppData\x",
        "Tester",
    ),
    (
        "home_exact",
        r#"{"path":"C:\\Users\\Sam Tester\\AppData"}"#,
        "Tester",
    ),
    (
        "any",
        "opened /srv/people/s.tester/batonly/x.db",
        "s.tester",
    ),
    ("any", "GET /x?p=%2FUsers%2Fsamtester%2Fx", "samtester"),
    (
        "peer_name",
        "grant for Alicia Laptop issued",
        "Alicia Laptop",
    ),
    ("peer_name", "ALICIA LAPTOP went away", "LAPTOP"),
    // Links and pairing.
    (
        "pairing_link",
        "2026-11-30T09:00:00.000Z batonly: pairing link batonly://pair#Zq7Pl shown",
        "Zq7Pl",
    ),
    (
        "pairing_link",
        "opened https://batonly.ai/pair#Yw8Qm by deep link",
        "Yw8Qm",
    ),
    (
        "pairing_link",
        "url batonly%3A%2F%2Fpair%23Qx9Lm end",
        "Qx9Lm",
    ),
    ("pairing_words", "batonly: safety code applepie", "applepie"),
    (
        "safety_words",
        "the code is abandon ability able about above absent",
        "abandon ability",
    ),
    // URLs and schemes.
    (
        "url_credentials",
        "relay dial failed: wss://relayuser:p@ss/w0rd@relay.example.com/v1",
        "w0rd",
    ),
    (
        "url_credentials",
        "proxy http://u:pa/ssw0rd@proxy.example.com used",
        "ssw0rd",
    ),
    (
        "url_query_secret",
        "GET https://relay.example.com/v1/blob?id=7&key=xy12&code=Ab3x HTTP/1.1",
        "xy12",
    ),
    (
        "url_query_secret",
        "redirect https://x.example.com/cb?code=Ab3x9&state=1",
        "Ab3x9",
    ),
    ("auth_scheme", "sent Bearer ab12cd to relay", "ab12cd"),
    (
        "auth_scheme",
        "with Basic dXNlcjpwYXNz here",
        "dXNlcjpwYXNz",
    ),
    // Fields.
    (
        "json_secret",
        r#"{"event":"hello","relay_token":"tk9","note":"ok"}"#,
        "tk9",
    ),
    ("json_secret", r#"{"key":"k9a"}"#, "k9a"),
    ("json_secret", r#"{"auth":"a9b"}"#, "a9b"),
    ("json_secret", r#"{"pwd":"p9c"}"#, "p9c"),
    ("json_secret", r#"{"code":"Xy9d"}"#, "Xy9d"),
    (
        "json_secret",
        r#"{"relay_token":"abc def ghi...(+900 bytes)"#,
        "def ghi",
    ),
    (
        "json_secret_escaped",
        r#"{"err":"body {\"access_token\":\"zz9\"}"}"#,
        "zz9",
    ),
    (
        "task_field",
        r#"{"event":"task","prompt":"summarise my tax returns"}"#,
        "summarise my tax returns",
    ),
    (
        "task_field",
        r#"2026-11-30T09:00:00.000Z x {"prompt":"summarise my tax returns for 2025...(+900 bytes)"#,
        "tax returns",
    ),
    (
        "task_field_escaped",
        r#"runtime said "{\"prompt\":\"summarise my mail\"}""#,
        "summarise my mail",
    ),
    (
        "task_field_escaped",
        r#"runtime said "{\"text\":\"half a letter...(+77 bytes)"#,
        "half a letter",
    ),
    (
        "name_value_secret",
        "child env: DB_PASSWORD=pw1x and more",
        "pw1x",
    ),
    (
        "name_value_secret",
        r#"cfg password = "pw1xyzq""#,
        "pw1xyzq",
    ),
    (
        "name_value_secret",
        r#"read token: Some("abc12345")"#,
        "abc12345",
    ),
    (
        "name_value_secret",
        "set passphrase=horse battery staple",
        "battery",
    ),
    // Other users' folders, the computer and the login.
    (
        "home_folder",
        "cannot open /home/otherperson/.config/batonly/peers",
        "otherperson",
    ),
    (
        "home_folder",
        r"cannot open C:\Users\WinPerson\AppData\Roaming\batonly",
        "WinPerson",
    ),
    (
        "home_folder",
        r#"{"path":"C:\\Users\\JsonWin\\AppData"}"#,
        "JsonWin",
    ),
    (
        "home_folder",
        r"opened \\?\C:\Users\VerbatimUser\x.db",
        "VerbatimUser",
    ),
    ("home_folder", r#"{"p":"\/Users\/escslash\/x"}"#, "escslash"),
    (
        "home_folder",
        r"share \\fileserver\Users\uncperson\x",
        "uncperson",
    ),
    (
        "home_folder",
        "GET /f?p=%2FUsers%2Fencperson%2Fx",
        "encperson",
    ),
    (
        "home_folder",
        "from /Users/macother/Library/Application Support/x",
        "macother",
    ),
    (
        "host_name",
        "listening on Sams-MacBook-Pro.local:9000",
        "Sams-MacBook",
    ),
    ("login_name", "owner SAMTESTER logged in", "SAMTESTER"),
    ("login_name", "socket /tmp/samtester1.sock", "samtester1"),
    ("login_name", "owner qz logged in", "qz"),
    // The connector's patterns.
    (
        "key_or_token",
        "api call with sk-ant-api03-QQQQrrrrSSSS failed",
        "QQQQrrrr",
    ),
    // From the second review (comment 7290051333).
    (
        "flag_secret",
        "spawned: hermes --password hunterflag --api-key shortflag1",
        "hunterflag",
    ),
    (
        "json_secret",
        r#"{"tokens":["abc12","def34"],"z":1}"#,
        "def34",
    ),
    (
        "json_secret",
        r#"{"credentials":{"user":"u","pw":"hunterobj"}}"#,
        "hunterobj",
    ),
    (
        "json_secret",
        r#"{"words":["abandon","ability","able","about","above","absent"]}"#,
        "ability",
    ),
    ("json_secret", r#"{"passcode":"letmein9"}"#, "letmein9"),
    (
        "json_secret_escaped",
        r#"said "{\"secrets\":[\"hunteresc\",\"letmeinesc\"]}""#,
        "letmeinesc",
    ),
    (
        "name_value_secret",
        r#"cfg password: "hunter\"2tail" x"#,
        "2tail",
    ),
    (
        "name_value_secret",
        r#"error: "token=abc12q expired" and 'password=hunterq'"#,
        "abc12q",
    ),
    ("name_value_secret", "env:TOKEN=abc13q", "abc13q"),
    ("name_value_secret", "a|secret=abc14q", "abc14q"),
    ("name_value_secret", "x/token=abc15q", "abc15q"),
    ("name_value_secret", "set passcode=hunterpc", "hunterpc"),
    ("name_value_secret", "pin_code=5678", "5678"),
    ("name_value_secret", "access_code=opensesame", "opensesame"),
    (
        "name_value_secret",
        r#"Task { prompt: "summarise rust debug", id: 3 }"#,
        "rust debug",
    ),
    ("name_value_secret", "prompt=summarise eq form", "eq form"),
    (
        "url_credentials",
        "proxy user:hunt3rpw@10.0.0.1:8080",
        "hunt3rpw",
    ),
    (
        "url_query_secret",
        "callback https://x.example.com/cb?code=abcdefgh",
        "abcdefgh",
    ),
    (
        "home_exact",
        "open file:///C:/Users/Sam%20Tester/AppData/x",
        "Tester",
    ),
    (
        "task_field",
        "{'prompt': 'summarise my python taxes', 'api_key': 'abc16'}",
        "python taxes",
    ),
    (
        "json_secret",
        "{'prompt': 'x', 'api_key': 'abc16'}",
        "abc16",
    ),
    (
        "task_field",
        r#"{"query":"find my query text","system_prompt":"be secret"}"#,
        "find my query",
    ),
    (
        "safety_words",
        "code abandon/ability/able/about here",
        "abandon/ability",
    ),
    // From the third review (comment 7291256964): a name right after an
    // escaped line break or tab, as the log writes multi-line text.
    (
        "name_value_secret",
        r#"hermes stderr: "Traceback\ntoken=abcn1x1""#,
        "abcn1x1",
    ),
    (
        "name_value_secret",
        r#"hermes stderr: "Traceback\npassword=hunN2xx""#,
        "hunN2xx",
    ),
    (
        "name_value_secret",
        r#"hermes stderr: "Traceback\r\nsecret=abcr3x1""#,
        "abcr3x1",
    ),
    (
        "name_value_secret",
        r#"out: "a\tpassword=hunT4xx""#,
        "hunT4xx",
    ),
    (
        "name_value_secret",
        r#"{"stderr":"Traceback\npassword=hunJ5xx"}"#,
        "hunJ5xx",
    ),
    (
        "name_value_secret",
        r#"hermes stderr: "Traceback\nprompt=summarise my nl taxes""#,
        "my nl taxes",
    ),
    ("name_value_secret", "x <token=abc6q> y", "abc6q"),
    ("name_value_secret", "x `token=abc7q` y", "abc7q"),
    ("name_value_secret", "x @token=abc8q y", "abc8q"),
    ("name_value_secret", "a.b>password=hunt9q", "hunt9q"),
    ("name_value_secret", "x+secret=abc0q", "abc0q"),
    (
        "flag_secret",
        r#"run --password "correct horse battery" --x"#,
        "horse battery",
    ),
    (
        "json_secret",
        "{'tokens': ('abc12t', 'def34t'), 'z': 1}",
        "def34t",
    ),
    (
        "json_secret",
        "{'password': b'hunt by more', 'z': 1}",
        "by more",
    ),
];

/// A value cut at a line's end, then a raw line that continues it.
const CONTINUED: &str = "2026-11-30T09:00:00.000Z x {\"text\":\"first part\nSECONDLINESECRET more\n2026-11-30T09:00:01.000Z next line\n";

fn redactor(off: Option<&'static str>) -> Redactor {
    let mut r = Redactor::new(
        &env(),
        vec![PEER.to_owned(), "Alicia".to_owned()],
        vec![
            Zeroizing::new(KEYFILE_VALUE.to_owned()),
            Zeroizing::new(KEY_WITH_LOGIN.to_owned()),
        ],
    );
    r.off = off;
    r
}

fn all_lines() -> String {
    // Each canary as a log line (time stamp first), so a value cut at the
    // end of one does not take the next ones with it.
    let mut text = String::new();
    for (_, l, _) in CANARY {
        if !l.starts_with("2026-") {
            text.push_str("2026-11-30T09:00:00.000Z ");
        }
        text.push_str(l);
        text.push('\n');
    }
    text.push_str(CONTINUED);
    text.push_str("-----BEGIN PRIVATE KEY-----\nPEMBODYSECRET1\n-----END PRIVATE KEY-----\n");
    text
}

#[test]
fn a_canary_of_every_logged_form_is_gone_from_the_output() {
    let out = redactor(None).text(&all_lines());
    for (rule, _, secret) in CANARY {
        assert!(!out.contains(secret), "{rule}: {secret:?} left in\n{out}");
    }
    for s in ["SECONDLINESECRET", "PEMBODYSECRET1", "BEGIN PRIVATE KEY"] {
        assert!(!out.contains(s), "{s} left in\n{out}");
    }
    // The text around a secret stays readable.
    for keep in [
        "relay dial failed",
        "owner <user> logged in",
        "grant for [peer 1] issued",
        "listening on <host>:9000",
        "next line",
        r"cannot open ~\AppData\x",
    ] {
        assert!(out.contains(keep), "{keep:?} missing\n{out}");
    }
}

#[test]
fn the_rules_run_in_the_pinned_order() {
    // Written out here, not taken from the code: moving a rule fails this.
    let expected = [
        "key_value",
        "home_exact",
        "pairing_link",
        "pairing_words",
        "url_credentials",
        "url_query_secret",
        "auth_scheme",
        "flag_secret",
        "json_secret_escaped",
        "json_secret",
        "task_field_escaped",
        "task_field",
        "name_value_secret",
        "key_or_token",
        "home_folder",
        "peer_name",
        "host_name",
        "login_name",
        "safety_words",
        "continuation",
    ];
    assert_eq!(redactor(None).order(), expected);
    assert_eq!(ORDER, expected);
}

#[test]
fn dropping_any_one_rule_lets_its_canary_through() {
    for id in ORDER {
        let out = redactor(Some(id)).text(&all_lines());
        let leaked = CANARY.iter().any(|(r, _, s)| r == id && out.contains(s));
        let special = match *id {
            "key_or_token" => out.contains("PEMBODYSECRET1") || out.contains("QQQQrrrr"),
            "continuation" => out.contains("SECONDLINESECRET"),
            _ => false,
        };
        assert!(
            leaked || special,
            "rule {id} is not load-bearing: its canary stayed hidden without it\n{out}"
        );
    }
}

#[test]
fn every_rule_has_a_canary_and_a_count() {
    let mut r = redactor(None);
    let _ = r.text(&all_lines());
    for id in ORDER {
        let planted = CANARY.iter().any(|(r, _, _)| r == id) || *id == "continuation";
        assert!(planted, "{id} has no canary");
        assert!(
            r.counts.get(id).copied().unwrap_or(0) > 0,
            "{id}: {:?}",
            r.counts
        );
    }
}

#[test]
fn names_are_replaced_longest_first() {
    let mut r = redactor(None);
    let out = r.text("grant for Alicia Laptop and Alicia");
    assert!(!out.contains("Laptop"), "{out}");
    assert!(!out.contains("Alicia"), "{out}");
}

#[test]
fn ordinary_log_lines_are_kept() {
    let mut r = redactor(None);
    for l in [
        "2026-11-30T09:00:00.000Z batonly-connector: relay connected (3 peers)",
        "task 3f2b8a5e-0c0e-4b8e-9a52-1c2d3e4f5a6b finished in 12 s",
        "update check failed: timed out",
        "relay closed: cause=ws-close code=1000 reason=\"idle\"",
        r#"{"ok":false,"code":"peer_unverified"}"#,
        "basic support for the relay is on",
    ] {
        assert_eq!(r.text(l), format!("{l}\n"));
    }
    assert!(r.counts.is_empty(), "{:?}", r.counts);
}

#[test]
fn a_stray_pem_begin_does_not_blank_the_rest() {
    let mut r = redactor(None);
    let out = r.text("peer sent \"-----BEGIN junk\"\nplain line after\n");
    assert!(out.contains("plain line after"), "{out}");
}

fn write(p: &Path, text: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

/// A data directory with a connector log, a rotated one, an app log, a
/// peer, key files, audit files and a task result.
fn data_dir() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let r = d.path();
    write(
        &r.join("connector/logs/connector.log"),
        "t batonly-connector: grant for Alicia Laptop\nt token=short1\nt mgmt sk_mgmtsecretvalue000 used\nt profile ProfileTokenValue0000 seen\nt env HermesEnvValue9 set\n",
    );
    write(&r.join("connector/logs/connector.log.1"), "t older line\n");
    write(&r.join("logs/app.log"), "t batonly: update check failed\n");
    write(
        &r.join("peers/a.json"),
        &format!(r#"{{"device_id":"x","name":"{PEER}"}}"#),
    );
    write(&r.join("keys/device.key"), KEYFILE_VALUE);
    std::fs::write(r.join("keys/enc.bin"), [0xffu8, 0xfe, 0x00, 0x80]).unwrap();
    write(&r.join("openrouter-mgmt"), "sk_mgmtsecretvalue000\n");
    write(
        &r.join("connector/mode2-profile-token"),
        "ProfileTokenValue0000",
    );
    write(
        &r.join("connector/batonly-shared/hermes/main/.env"),
        "API_SERVER_KEY=HermesEnvValue9\n",
    );
    write(
        &r.join("connector/audit/g1.jsonl"),
        "{\"AUDITSECRET\":\"chain\"}\n",
    );
    write(&r.join("connector/connector-audit.jsonl"), "AUDITSECRET2\n");
    write(&r.join("results/task1/request.md"), "TASKTEXTSECRET\n");
    d
}

#[test]
fn the_bundle_holds_the_logs_only_and_leaves_the_audit_chain_alone() {
    let d = data_dir();
    let audit = d.path().join("connector/audit/g1.jsonl");
    let before = (
        std::fs::read(&audit).unwrap(),
        std::fs::metadata(&audit).unwrap().modified().unwrap(),
    );
    let b = build(&[d.path().to_path_buf()], false, &env()).unwrap();
    for s in [
        "AUDITSECRET",
        "AUDITSECRET2",
        "TASKTEXTSECRET",
        KEYFILE_VALUE,
        "Alicia",
        "short1",
        "sk_mgmtsecretvalue000",
        "ProfileTokenValue0000",
        "HermesEnvValue9",
    ] {
        assert!(!b.text.contains(s), "{s} in\n{}", b.text);
    }
    assert!(b.text.contains("=== connector/connector.log ==="));
    assert!(b.text.contains("=== connector/connector.log.1 ==="));
    assert!(b.text.contains("=== app/app.log ==="));
    assert!(b.text.contains("older line"));
    assert!(b.text.contains("[peer 1]"));
    assert_eq!(b.files.len(), 3);
    assert!(b.counts["peer_name"] >= 1 && b.counts["name_value_secret"] >= 1);
    let after = (
        std::fs::read(&audit).unwrap(),
        std::fs::metadata(&audit).unwrap().modified().unwrap(),
    );
    assert_eq!(before, after, "the audit file was touched");
}

/// #1342: the record of the Hermes program the last start used names a
/// folder of the person's: the export never reads it into the bundle.
#[test]
fn the_record_of_the_last_hermes_start_is_not_in_the_bundle() {
    let d = data_dir();
    let record = d
        .path()
        .join("connector")
        .join(batonly_connector::daemon::detect::LAST_HERMES_PROGRAM);
    write(&record, "/Users/HERMESRECORDFOLDER/hermes/bin/hermes\n");
    let b = build(&[d.path().to_path_buf()], false, &env()).unwrap();
    assert!(!b.text.contains("HERMESRECORDFOLDER"), "{}", b.text);
    assert!(!b.text.contains("hermes-last-program"), "{}", b.text);
    assert_eq!(b.files.len(), 3);
}

#[test]
fn the_bundle_says_what_is_not_removed_and_to_read_it() {
    let d = data_dir();
    let b = build(&[d.path().to_path_buf()], false, &env()).unwrap();
    assert!(b.text.contains("READ IT BEFORE YOU SEND IT"));
    assert!(b.text.contains("# NOT removed:"));
    for n in NOT_REMOVED {
        assert!(b.text.contains(n), "{n}");
    }
    assert!(b.text.contains("IP addresses") && b.text.contains("email addresses"));
}

/// G4B-S3 (#1207): the export of the connector's and the app's logs, with a
/// pairing link, its secret in the forms it can be printed, a home folder
/// path and the login name in them. What it does not cover: a secret written
/// on its own with no name before it (`NOT_REMOVED`), and whether the app or
/// the connector would ever log these.
#[test]
fn an_export_of_both_logs_holds_no_pairing_link_secret_path_or_login() {
    // Made up: shaped like the real thing, no key of anything.
    const FRAGMENT: &str = "FRAGMENTnotARealPairingPayload000000000001";
    const B64U: &str = "bm90LWEtcmVhbC1wYWlyaW5nLXNlY3JldC10ZXN0czA";
    const HEX: &str = "6e6f742d612d7265616c2d70616972696e672d7365637265742d746573747330";
    const PADDED: &str = "bm90LWEtcmVhbC1wYWlyaW5nLXNlY3JldC10ZXN0czA=";
    const HOME: &str = "/Users/samtester";
    let lines = |who: &str| {
        [
            format!("{who} kept line"),
            format!("{who} opening batonly://pair#{FRAGMENT}"),
            format!("{who} web link https://batonly.ai/pair#{FRAGMENT}"),
            format!("{who} encoded batonly%3A%2F%2Fpair%23{FRAGMENT}"),
            format!("{who} pairing secret: {B64U}"),
            format!("{who} secret={HEX}"),
            format!("{who} secret={}", HEX.to_uppercase()),
            format!("{who} got {{\"url\":\"batonly://pair#{FRAGMENT}\"}}"),
            format!("{who} sent {{\"secret\":\"{PADDED}\"}}"),
            format!("{who} cannot open {HOME}/Library/x"),
            format!("{who} owner {LOGIN} logged in"),
        ]
        .map(|l| format!("2026-12-08T09:00:00.000Z {l}\n"))
        .concat()
    };
    let connector = tempfile::tempdir().unwrap();
    let app = tempfile::tempdir().unwrap();
    write(
        &connector.path().join("connector/logs/connector.log"),
        &lines("connector"),
    );
    write(&app.path().join("logs/app.log"), &lines("app"));
    let roots = [connector.path().to_path_buf(), app.path().to_path_buf()];
    let b = build(&roots, false, &env()).unwrap();
    // Both were read: an export of nothing would hold none of these too.
    assert_eq!(
        b.files,
        ["connector/connector.log", "app/app.log"],
        "the files read: {:?}",
        b.files
    );
    assert!(b.text.contains("connector kept line") && b.text.contains("app kept line"));
    let upper = HEX.to_uppercase();
    for (what, needle) in [
        ("the secret, upper-case hex", upper.as_str()),
        ("the link's fragment", FRAGMENT),
        ("the secret, base64url", B64U),
        ("the secret, hex", HEX),
        ("the secret, base64", PADDED),
        ("the home folder", HOME),
        ("the login name", LOGIN),
    ] {
        assert!(
            !b.text.contains(needle),
            "{what} is in the export of {:?}",
            b.files
        );
    }
}

#[test]
fn peer_names_stay_only_when_asked_for() {
    let d = data_dir();
    let b = build(&[d.path().to_path_buf()], true, &env()).unwrap();
    assert!(b.text.contains("Alicia Laptop"));
    assert!(b.text.contains("# peer names: included"));
}

#[test]
fn it_refuses_when_a_file_cannot_be_read_or_no_log_exists() {
    let empty = tempfile::tempdir().unwrap();
    let e = build(&[empty.path().to_path_buf()], false, &env()).unwrap_err();
    assert!(e.contains("no log file found"), "{e}");
    // A rotated "file" that is a folder is not a plain file.
    let d = data_dir();
    std::fs::create_dir(d.path().join("connector/logs/connector.log.2")).unwrap();
    let e = build(&[d.path().to_path_buf()], false, &env()).unwrap_err();
    assert!(e.contains("not a plain file"), "{e}");
    // An unreadable peers folder, with names to be hidden.
    let d = data_dir();
    std::fs::remove_dir_all(d.path().join("peers")).unwrap();
    std::fs::write(d.path().join("peers"), "x").unwrap();
    let e = build(&[d.path().to_path_buf()], false, &env()).unwrap_err();
    assert!(e.contains("peers"), "{e}");
    // A peer's file that does not parse: its name can't be removed.
    let d = data_dir();
    write(&d.path().join("peers/b.json"), "{\"name\":\"Bob's Ph");
    let e = build(&[d.path().to_path_buf()], false, &env()).unwrap_err();
    assert!(e.contains("b.json"), "{e}");
    // With names kept, the peers are not read.
    assert!(build(&[d.path().to_path_buf()], true, &env()).is_ok());
}

#[cfg(unix)]
#[test]
fn a_linked_log_or_log_folder_is_refused_not_followed() {
    let d = data_dir();
    let log = d.path().join("connector/logs/connector.log");
    let secret = d.path().join("results/task1/request.md");
    std::fs::remove_file(&log).unwrap();
    std::os::unix::fs::symlink(&secret, &log).unwrap();
    let e = build(&[d.path().to_path_buf()], false, &env()).unwrap_err();
    assert!(e.contains("not a plain file"), "{e}");
    let d = data_dir();
    std::fs::remove_dir_all(d.path().join("logs")).unwrap();
    std::os::unix::fs::symlink(d.path().join("results/task1"), d.path().join("logs")).unwrap();
    let e = build(&[d.path().to_path_buf()], false, &env()).unwrap_err();
    assert!(e.contains("not a folder"), "{e}");
}

#[test]
fn the_command_writes_one_new_file_and_never_over_one() {
    let d = data_dir();
    let out = tempfile::tempdir().unwrap();
    let file = out.path().join("bundle.txt");
    let run = || {
        export_cmd(
            Some(file.clone()),
            Some(d.path().to_path_buf()),
            Some(d.path().to_path_buf()),
            false,
            true,
        )
    };
    assert_eq!(run(), exit::DONE);
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.starts_with("# Batonly log bundle"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    // The second run finds the file and stops.
    assert_eq!(run(), exit::USAGE);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
}

#[test]
fn a_long_log_is_read_from_its_end_without_its_partial_first_line() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("connector/logs/connector.log");
    // One long task line that the 8 MiB cut lands inside.
    let mut big = String::from("2026-11-30T09:00:00.000Z x {\"prompt\":\"");
    big.push_str(&"secret words ".repeat(usize::try_from(READ_MAX).unwrap() / 13 + 100));
    big.push_str("\"}\n2026-11-30T09:00:01.000Z newest line\n");
    write(&p, &big);
    let b = build(&[d.path().to_path_buf()], true, &env()).unwrap();
    assert!(b.text.contains("newest line"));
    assert!(b.text.contains("partial line after them"));
    assert!(
        !b.text.contains("secret words"),
        "the cut line's value shows"
    );
}

/// A paired device picks its name: one equal to a word a rule looks for
/// must not take that word away before the rule runs.
#[test]
fn a_peer_named_like_a_rule_word_switches_no_rule_off() {
    let names = [
        "prompt", "token", "https", "Bearer", "batonly", "password", "sk", "Users",
    ];
    let mut r = Redactor::new(
        &env(),
        names.iter().map(|s| (*s).to_owned()).collect(),
        Vec::new(),
    );
    let out = r.text(
        "{\"prompt\":\"summarise my tax returns\"}\n\
         relay token=abc17 ok\n\
         {\"password\":\"hunter7\"}\n\
         GET https://user:hunt4r@proxy.example/x\n\
         sent Bearer ab18cd\n\
         link batonly://pair#Zq7PlSecret shown\n\
         key sk-abcdefgh12345678 used\n\
         open /Users/otherone/x\n",
    );
    for s in [
        "tax returns",
        "abc17",
        "hunter7",
        "hunt4r",
        "ab18cd",
        "Zq7PlSecret",
        "abcdefgh12345678",
        "otherone",
    ] {
        assert!(!out.contains(s), "{s} left in\n{out}");
    }
}

#[test]
fn a_name_next_to_itself_is_removed_each_time() {
    let mut r = Redactor::new(&env(), vec!["Bob".to_owned()], Vec::new());
    let out = r.text("peers Bob Bob paired; Bob/Bob; from=Bob,Bob; Bob-Bob; owner qz qz");
    assert!(!out.contains("Bob"), "{out}");
    assert!(!out.contains("qz"), "{out}");
    // Inside another word it is not a name.
    assert!(r.text("Bobcat").contains("Bobcat"));
}

#[test]
fn host_and_login_do_not_cut_a_key_before_it_is_found() {
    let e = Env {
        homes: Vec::new(),
        logins: vec!["dead".to_owned()],
        hosts: vec!["ada".to_owned()],
    };
    let mut r = Redactor::new(&e, Vec::new(), Vec::new());
    let out = r.text(
        "key 0123456789abcdef01234ada56789abcdef0123456ada789abcdef012345678 sk-or-v1-00dead11223344556677dead8899aabbccdd",
    );
    assert!(!out.contains("56789abcdef0123456"), "{out}");
    assert!(!out.contains("11223344556677"), "{out}");
    // A short host name is a name only as a word of its own.
    assert!(r.text("device /dev/null").contains("device"));
}

#[test]
fn a_huge_peer_name_refuses_instead_of_panicking() {
    let d = data_dir();
    let huge = "x".repeat(100_000);
    write(
        &d.path().join("peers/huge.json"),
        &format!(r#"{{"name":"{huge}"}}"#),
    );
    let e = build(&[d.path().to_path_buf()], false, &env()).unwrap_err();
    assert!(e.contains("huge.json") && e.contains("over"), "{e}");
}

#[test]
fn only_secret_named_env_values_are_taken() {
    let d = data_dir();
    write(
        &d.path().join("connector/batonly-shared/hermes/main/.env"),
        "API_SERVER_KEY=HermesEnvValue9\nMODEL=anthropic/claude-sonnet-4.5\n",
    );
    write(
        &d.path().join("logs/app.log"),
        "t model anthropic/claude-sonnet-4.5 used\n",
    );
    let b = build(&[d.path().to_path_buf()], false, &env()).unwrap();
    assert!(b.text.contains("anthropic/claude-sonnet-4.5"), "{}", b.text);
    assert!(!b.text.contains("HermesEnvValue9"));
}
