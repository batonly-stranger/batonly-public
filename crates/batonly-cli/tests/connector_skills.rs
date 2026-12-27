//! `batonly connector skills approve|status|revoke` (#1324): the shared-skill
//! approval (#427) from the `batonly` program the desktop apps carry, so a
//! fresh install can approve a skill without `batonly-connector`.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use batonly_connector::shared_skills;

const AGENT: &str = "research";
const TONE: &str =
    "---\nname: tone\ndescription: Write in a calm tone\n---\nAlways answer calmly.\n";

fn batonly(dir: &Path, args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_batonly"))
        // Never the login keychain or another OS key store (#285).
        .env("BATONLY_KEY_STORE", "file")
        .arg("connector")
        .arg("--data-dir")
        .arg(dir)
        .arg("skills")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// Write the agent's skill `tone` with `text`; returns the connector dir.
fn put_skill(data: &Path, text: &str) -> std::path::PathBuf {
    let cdir = batonly_connector::daemon::connector_dir(data);
    let d = shared_skills::source_dir(&cdir, AGENT)
        .unwrap()
        .join("tone");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join(shared_skills::SKILL_FILE), text).unwrap();
    cdir
}

#[test]
fn approve_status_and_revoke_work_from_the_shipped_program() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let cdir = put_skill(&data, TONE);

    // Nothing approved yet.
    let o = batonly(&data, &["status", AGENT], "");
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert!(
        stdout(&o).contains("research shares no skills."),
        "{}",
        stdout(&o)
    );

    // Asked, and "no" records nothing: exit 1, as `batonly-connector`.
    let o = batonly(&data, &["approve", AGENT], "n\n");
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(
        stdout(&o).contains("Always answer calmly."),
        "the full text is shown: {}",
        stdout(&o)
    );
    assert!(stdout(&o).contains("Not approved."), "{}", stdout(&o));
    assert_eq!(
        shared_skills::approved(&cdir, AGENT).unwrap().names(),
        [] as [&str; 0]
    );

    // Closed or empty input at the prompt is a "no" too: exit 1, nothing
    // recorded.
    for stdin in ["", "\n"] {
        let o = batonly(&data, &["approve", AGENT], stdin);
        assert_eq!(o.status.code(), Some(1), "{stdin:?}: {o:?}");
        assert!(stdout(&o).contains("[y/N]"), "asked: {}", stdout(&o));
        assert!(stdout(&o).contains("Not approved."), "{}", stdout(&o));
        assert_eq!(
            shared_skills::approved(&cdir, AGENT).unwrap().names(),
            [] as [&str; 0]
        );
    }

    // "y" records exactly that skill with its hash.
    let o = batonly(&data, &["approve", AGENT], "y\n");
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert!(
        stdout(&o).contains("Approved 1 skill(s) for research."),
        "{}",
        stdout(&o)
    );
    assert_eq!(
        shared_skills::approved(&cdir, AGENT).unwrap().names(),
        ["tone"]
    );

    let o = batonly(&data, &["status", AGENT], "");
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert!(stdout(&o).starts_with("loaded: tone ("), "{}", stdout(&o));

    // A changed file is withdrawn: status says so and exits 1.
    put_skill(&data, &TONE.replace("calmly", "loudly"));
    let o = batonly(&data, &["status", AGENT], "");
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(stdout(&o).contains("withdrawn: "), "{}", stdout(&o));
    assert!(
        stdout(&o).contains("batonly connector skills approve research"),
        "the fix names the shipped command: {}",
        stdout(&o)
    );

    // --yes approves the new text without asking.
    let o = batonly(&data, &["approve", AGENT, "--yes"], "");
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert!(!stdout(&o).contains("[y/N]"), "{}", stdout(&o));
    let o = batonly(&data, &["status", AGENT], "");
    assert_eq!(o.status.code(), Some(0), "{o:?}");

    // Revoke withdraws them all.
    let o = batonly(&data, &["revoke", AGENT], "");
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert!(
        stdout(&o).contains("Shared skills of research withdrawn"),
        "{}",
        stdout(&o)
    );
    assert_eq!(
        shared_skills::approved(&cdir, AGENT).unwrap().names(),
        [] as [&str; 0]
    );
    let o = batonly(&data, &["revoke", AGENT], "");
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert!(
        stdout(&o).contains("research had no approved shared skills."),
        "{}",
        stdout(&o)
    );
}

#[test]
fn an_error_exits_2_and_json_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    put_skill(&data, TONE);

    // An agent ID that could leave the folder is an error, not "not done".
    let o = batonly(&data, &["approve", "../x", "--yes"], "");
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    assert!(stderr(&o).starts_with("error: "), "{}", stderr(&o));

    let o = Command::new(env!("CARGO_BIN_EXE_batonly"))
        .env("BATONLY_KEY_STORE", "file")
        .args(["--json", "connector", "--data-dir"])
        .arg(&data)
        .args(["skills", "status", AGENT])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    assert!(
        stderr(&o).contains("has no --json output"),
        "{}",
        stderr(&o)
    );
}

#[test]
fn connector_help_lists_skills() {
    let o = Command::new(env!("CARGO_BIN_EXE_batonly"))
        .args(["connector", "--help"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{o:?}");
    let help = stdout(&o);
    assert!(
        help.lines().any(|l| l.trim_start().starts_with("skills ")),
        "{help}"
    );
}

/// C102 (#1822): `batonly connector skills files <agent> <skill> on|off` from
/// the shipped program: refused for a skill that is not switched on or a name
/// that is not a skill (exit 2, nothing written), then it changes the card's
/// switch in both directions (`skills list` reading it is a unit test of the
/// connector crate).
#[test]
fn files_switches_one_cards_file_and_the_list_reads_it() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let cdir = put_skill(&data, TONE);

    // Not switched on, and the agent is not offered as cards yet.
    let o = batonly(&data, &["files", AGENT, "tone", "on"], "");
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    assert!(
        stderr(&o).contains(
            "tone is not switched on for research, so there is nothing to add a file to. \
             Switch it on first: batonly connector skills on research tone"
        ),
        "{}",
        stderr(&o)
    );
    let o = batonly(&data, &["files", AGENT, "../x", "on"], "");
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    assert!(
        stderr(&o).contains(
            "is not one of this agent's skills. To see them: batonly connector skills list research"
        ),
        "{}",
        stderr(&o)
    );
    assert!(
        !cdir
            .join(batonly_connector::owner_skills::SWITCHES_DIR)
            .join("research.json")
            .exists(),
        "nothing was written"
    );

    // Approved and offered as cards: the switch works, in both directions.
    assert_eq!(
        batonly(&data, &["approve", AGENT, "--yes"], "")
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        batonly(&data, &["something-else", AGENT, "on"], "")
            .status
            .code(),
        Some(0)
    );
    let o = batonly(&data, &["files", AGENT, "tone", "on"], "");
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert_eq!(
        stdout(&o),
        "\u{201c}Friends can add a file\u{201d} is on for tone. It applies from each friend's next card.\n"
    );
    let rec = batonly_connector::owner_skills::load(&cdir, AGENT)
        .unwrap()
        .unwrap();
    assert!(rec.cards["tone"].files);
    let o = batonly(&data, &["files", AGENT, "tone", "off"], "");
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert!(
        stdout(&o).ends_with(
            "A card that is already waiting with a file on it is refused when it starts.\n"
        ),
        "{}",
        stdout(&o)
    );
    let rec = batonly_connector::owner_skills::load(&cdir, AGENT)
        .unwrap()
        .unwrap();
    assert!(!rec.cards["tone"].files);
}
