//! C102 (#1822): the owner switches that were only in the app, from the
//! shipped `batonly` program, in Dee's words: the card's sentence, the AI
//! key for friends' cards, six words, removing everyone's access, the name
//! for a person, and web search (debug builds). That the command and the
//! app change one setting is tested where the setting is (the connector's
//! `sentence_c102`, `friends_key`); here, what the program prints and what
//! it refuses without a connector to answer.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use batonly_connector::shared_skills;

#[cfg(unix)]
mod tty;

const AGENT: &str = "research";
const TONE: &str =
    "---\nname: tone\ndescription: Write in a calm tone\n---\nAlways answer calmly.\n";

/// A home with the data folder inside it (the key's place rule).
struct Home {
    _t: tempfile::TempDir,
    profile: PathBuf,
    data: PathBuf,
}

impl Home {
    fn new() -> Self {
        let t = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(t.path()).unwrap().join("home");
        let data = home.join(".config").join("batonly-provider");
        std::fs::create_dir_all(&data).unwrap();
        Self {
            _t: t,
            profile: home,
            data,
        }
    }

    fn run(&self, args: &[&str], stdin: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_batonly"))
            .env("BATONLY_KEY_STORE", "file")
            .env("HOME", &self.profile)
            .env("USERPROFILE", &self.profile)
            .env("BATONLY_DATA_DIR", &self.data)
            .env_remove("XDG_CONFIG_HOME")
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

    fn connector(&self, args: &[&str], stdin: &str) -> Output {
        let d = self.data.to_string_lossy().into_owned();
        let mut all = vec!["connector", "--data-dir", d.as_str()];
        all.extend_from_slice(args);
        self.run(&all, stdin)
    }

    /// A Hermes setup that pays for friends' cards with OpenRouter.
    fn hermes(&self) {
        let c = batonly_connector::daemon::config_path(&self.data);
        std::fs::create_dir_all(c.parent().unwrap()).unwrap();
        std::fs::write(
            &c,
            "[runtime]\nkind = \"hermes\"\n[runtime.model]\nprovider = \"openrouter\"\nmodel = \"openai/gpt-4o-mini\"\n[[agents]]\nid = \"research\"\n",
        )
        .unwrap();
    }

    fn agree(&self) {
        batonly_connector::terms::save_in(&self.data, batonly_connector::terms::now_s()).unwrap();
    }
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn private_file(dir: &Path, name: &str, text: &str, mode: u32) -> PathBuf {
    let f = dir.join(name);
    std::fs::write(&f, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = mode;
    f
}

#[test]
fn the_cards_sentence_is_saved_and_listed() {
    let h = Home::new();
    let cdir = batonly_connector::daemon::connector_dir(&h.data);
    let d = shared_skills::source_dir(&cdir, AGENT)
        .unwrap()
        .join("tone");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join(shared_skills::SKILL_FILE), TONE).unwrap();

    let o = h.connector(
        &[
            "skills",
            "sentence",
            AGENT,
            "tone",
            "Plan a trip to [where]",
        ],
        "",
    );
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert_eq!(
        err(&o),
        "The sentence wasn't saved. Friends still see it as it was.\nBatonly stopped at: skill_not_found\n"
    );

    assert_eq!(
        h.connector(&["skills", "approve", AGENT, "--yes"], "")
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        h.connector(&["skills", "something-else", AGENT, "on"], "")
            .status
            .code(),
        Some(0)
    );
    let o = h.connector(&["skills", "sentence", AGENT, "tone", "Plan [ ]"], "");
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert_eq!(
        err(&o),
        "Every gap needs a few words that say what goes there, such as \"what you need\".\n"
    );
    let o = h.connector(
        &[
            "skills",
            "sentence",
            AGENT,
            "tone",
            "Plan a trip to [where]",
        ],
        "",
    );
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert_eq!(
        out(&o),
        "Saved. Friends see: \u{201c}Plan a trip to [where]\u{201d}\n"
    );
}

#[test]
fn the_ai_key_is_shown_never_taken_as_an_argument_and_read_only_from_a_private_file() {
    let h = Home::new();
    let o = h.connector(&["key"], "");
    assert_eq!(
        out(&o),
        "AI key for friends' cards: No key saved.\n",
        "{o:?}"
    );

    // The key itself, or more words, in place of a file: refused, and
    // never repeated (Dee).
    let o = h.connector(&["key", "add", "sk-or-v1-secret"], "");
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(
        err(&o).starts_with("That looks like the key itself, so nothing was saved."),
        "{}",
        err(&o)
    );
    let o = h.connector(&["key", "add", "a", "sk-or-v1-secret"], "");
    assert_eq!(
        err(&o),
        "Type only the file's path after add. Nothing was saved.\n",
        "{o:?}"
    );
    let o = h.connector(&["key", "add", "a", "--", "-sk-or-v1-secret"], "");
    assert!(!err(&o).contains("secret"), "{}", err(&o));
    for words in [
        &["key", "sk-or-v1-secret"][..],
        &["key", "remove", "sk-or-v1-secret"],
    ] {
        let o = h.connector(words, "");
        assert_eq!(o.status.code(), Some(1), "{o:?}");
        assert!(!err(&o).contains("secret"), "{}", err(&o));
        assert!(err(&o).contains("delete it on OpenRouter"), "{}", err(&o));
    }
    // Another word is clap's own error.
    let o = h.connector(&["key", "lists"], "");
    assert_eq!(o.status.code(), Some(2), "{o:?}");

    // The beta terms first, as the app's key box.
    h.hermes();
    let f = private_file(&h.profile, "key", "sk-or-v1-secret\n", 0o600);
    let fs = f.to_string_lossy().into_owned();
    let o = h.connector(&["key", "add", &fs], "");
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert_eq!(
        err(&o),
        "Accept the beta terms first, then try again.\nBatonly stopped at: terms_not_accepted\n"
    );
    h.agree();

    // A missing file, and (Unix) a file others can read: Dee's lines.
    let none = h.profile.join("none");
    let o = h.connector(&["key", "add", &none.to_string_lossy()], "");
    assert_eq!(
        err(&o),
        format!("There is no file at {}.\n", none.display())
    );
    #[cfg(unix)]
    {
        let open = private_file(&h.profile, "open", "sk-or-v1-secret\n", 0o644);
        let o = h.connector(&["key", "add", &open.to_string_lossy()], "");
        assert_eq!(o.status.code(), Some(1), "{o:?}");
        assert_eq!(
            err(&o),
            format!(
                "Batonly can't use {}. Put only the key in a file that only you can read, then try again.\n",
                open.display()
            )
        );
    }

    // Not an OpenRouter key: the app's line, before anything is sent.
    let other = private_file(&h.profile, "other", "sk-ant-secret\n", 0o600);
    let o = h.connector(&["key", "add", &other.to_string_lossy()], "");
    assert_eq!(
        err(&o),
        "OpenRouter doesn't accept this key. Copy it again from OpenRouter, all of it.\nBatonly stopped at: share_ai_key_refused\n"
    );
    assert!(!out(&o).contains("secret") && !err(&o).contains("secret"));
    assert!(!batonly_connector::friends_key::saved(&h.data));

    // Typed from a pipe: nothing typed is the app's "Paste the key first."
    let o = h.connector(&["key", "add"], "\n");
    assert_eq!(
        err(&o),
        "Paste the key first.\nBatonly stopped at: share_key_empty\n"
    );
}

#[test]
fn removing_the_ai_key_asks_first() {
    let h = Home::new();
    h.hermes();
    // No terminal and no --yes: nothing asked, nothing changed.
    let key = batonly_connector::daemon::connector_dir(&h.data).join("model-key");
    std::fs::write(&key, "sk-or-v1-x\n").unwrap();
    let o = h.connector(&["key", "remove"], "y\n");
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert_eq!(out(&o), "Nothing was changed.\n");
    assert!(key.exists());
    let o = h.connector(&["key"], "");
    assert_eq!(
        out(&o),
        "AI key for friends' cards: A key from OpenRouter is saved.\n"
    );
    // --yes: removed; nobody is paired, so no line about friends.
    let o = h.connector(&["key", "remove", "--yes"], "");
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert_eq!(out(&o), "Removed.\n");
    assert!(!key.exists());
    // None saved: the app offers no "Remove key"; the terminal says so.
    let o = h.connector(&["key", "remove", "--yes"], "");
    assert_eq!(
        out(&o),
        "AI key for friends' cards: No key saved.\n",
        "{o:?}"
    );
}

#[test]
fn six_words_and_removing_everyone_ask_before_they_widen_or_remove() {
    let h = Home::new();
    h.hermes();
    let d = h.data.to_string_lossy().into_owned();
    let o = h.run(&["invite", "--data-dir", &d, "six-words", "off"], "y\n");
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert_eq!(out(&o), "Nothing was changed.\n");
    let o = h.run(&["grant", "--data-dir", &d, "revoke", "--all"], "y\n");
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert_eq!(out(&o), "Nothing was changed.\n");
    // --all names nobody.
    let o = h.run(&["grant", "--data-dir", &d, "revoke", "--all", "abcd"], "");
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    // No connector runs: the terminal's line for a command that waits.
    let o = h.run(
        &[
            "grant",
            "--data-dir",
            &d,
            "revoke",
            "--all",
            "--yes",
            "--wait",
            "0",
        ],
        "",
    );
    assert_eq!(o.status.code(), Some(6), "{o:?}");
    assert!(err(&o).starts_with("Removing\u{2026}\n"), "{}", err(&o));
    assert!(
        err(&o).contains("The connector is not running"),
        "{}",
        err(&o)
    );
}

#[test]
fn a_name_for_a_person_names_only_someone_let_in() {
    let h = Home::new();
    h.hermes();
    let d = h.data.to_string_lossy().into_owned();
    let o = h.run(&["pair", "--data-dir", &d, "name", "abcd", "Maya"], "");
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert_eq!(
        err(&o),
        "Nobody with that device ID is let in on this computer. To see who is: batonly pair list\n"
    );
}

#[test]
fn the_help_lists_the_new_commands() {
    let h = Home::new();
    let help = out(&h.run(&["connector", "--help"], ""));
    assert!(help.contains("  key "), "{help}");
    assert_eq!(
        help.contains("  web-search "),
        cfg!(debug_assertions),
        "{help}"
    );
    let help = out(&h.run(&["invite", "--help"], ""));
    assert!(help.contains("six-words"), "{help}");
    let help = out(&h.run(&["pair", "--help"], ""));
    assert!(help.contains("  name "), "{help}");
}

/// #1899 (Randy): a Ctrl-C while the key is typed at a terminal wipes what
/// was typed, puts the terminal's echo back, and ends the command (130)
/// with nothing saved and no word printed.
#[cfg(unix)]
#[test]
fn ctrl_c_while_typing_the_key_puts_the_echo_back() {
    use std::time::{Duration, Instant};
    let h = Home::new();
    h.hermes();
    h.agree();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_batonly"));
    cmd.env("BATONLY_KEY_STORE", "file")
        .env("HOME", &h.profile)
        .env("BATONLY_DATA_DIR", &h.data)
        .env_remove("XDG_CONFIG_HOME")
        .args(["connector", "--data-dir"])
        .arg(&h.data)
        .args(["key", "add"]);
    let mut t = tty::spawn(cmd);
    assert!(
        t.wait_for("It isn't shown as you type:", Duration::from_secs(30)),
        "{}",
        t.screen()
    );
    assert!(!t.echo_on(), "the echo is off while the key is typed");
    t.send(b"sk-or-v1-secret\x03");
    let start = Instant::now();
    let status = loop {
        if let Some(s) = t.child.try_wait().unwrap() {
            break s;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "still waiting: {}",
            t.screen()
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(130), "{}", t.screen());
    assert!(t.echo_on(), "the echo is back");
    let screen = t.screen();
    assert!(!screen.contains("secret"), "{screen}");
    assert!(!batonly_connector::friends_key::saved(&h.data));
}
