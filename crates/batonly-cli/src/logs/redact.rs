//! The redaction rules of `batonly logs export`.
//!
//! The rules run in a fixed order ([`ORDER`]), each over the whole line as
//! the earlier ones left it:
//!
//! 1. exact values only this computer knows and nobody else chose (secret
//!    files' values, the home folder), so no later rule breaks one up;
//! 2. the shapes (links, URL credentials, flags, fields and names that say
//!    they hold a secret or a task's text) and the connector's own key and
//!    token patterns ([`batonly_connector::redact`]);
//! 3. then the names: any user folder, the paired devices' names, the
//!    computer's name and the login name. A paired device chooses its
//!    name, so names come after the shapes: a peer called `token` or
//!    `prompt` can't take away the word a shape rule looks for.
//!
//! It fails closed where it can: a string, list or object value it starts
//! to remove and that does not end on the line (the logger's 1 KiB cut, or
//! a raw line break) is removed to the end of the line, and the lines after
//! it are removed too until one starts with a log time stamp. A secret's
//! name-value pair without quotes is removed to the end of the line.

use std::collections::BTreeMap;

use batonly_connector::redact::{REDACTED, redact_line};
use regex::{Captures, NoExpand, Regex};
use zeroize::Zeroizing;

/// The rule ids in the order they run. A test pins this order and drops
/// each rule in turn to see its planted secret come back.
pub(crate) const ORDER: &[&str] = &[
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

/// The longest peer name the export takes (pairing caps a name at 64; a
/// longer one is a hand-edited file, and the export refuses it).
pub(crate) const PEER_NAME_MAX: usize = 256;

/// Parts of a name that say its value is a secret.
const SECRET_PARTS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "apikey",
    "api_key",
    "api-key",
    "private",
    "seed",
    "mnemonic",
    "credential",
    "authorization",
    "cookie",
    "signature",
    "session",
    "bearer",
    "words",
    "_key",
    "-key",
    ".key",
    "auth_",
    "_auth",
    "-auth",
    "_pwd",
    "_pass",
    "code",
];

/// Whole names whose value is a secret.
const SECRET_NAMES: &[&str] = &[
    "key", "auth", "pwd", "pass", "pin", "otp", "sig", "word", "words", "x-auth",
];

/// Names of fields that would hold what a person asked or was answered.
const TASK_NAMES: &[&str] = &[
    "prompt",
    "system_prompt",
    "user_message",
    "task",
    "task_text",
    "query",
    "text",
    "body",
    "content",
    "input",
    "instruction",
    "instructions",
    "question",
    "answer",
    "output",
    "result",
    "request",
    "reply",
    "response",
    "message",
    "description",
    "title",
    "summary",
];

pub(crate) fn secret_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    SECRET_NAMES.contains(&n.as_str()) || SECRET_PARTS.iter().any(|p| n.contains(p))
}

fn task_name(name: &str) -> bool {
    TASK_NAMES.contains(&name.to_ascii_lowercase().as_str())
}

/// Whether `name` is a secret's name only because it has `code` in it
/// (`code`, `exit_code`), and not an access code's (`passcode`,
/// `pin_code`, `access_code`, `auth_code`, `otp_code`, `verification_code`,
/// `safety_code`, `pairing_code`).
fn code_only(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("code")
        && !SECRET_NAMES.contains(&n.as_str())
        && !SECRET_PARTS
            .iter()
            .filter(|p| **p != "code")
            .any(|p| n.contains(p))
        && ![
            "pass", "pin", "access", "auth", "otp", "verif", "safety", "pair", "secret",
        ]
        .iter()
        .any(|p| n.contains(p))
}

/// A value kept under a name that has `code` in it: an error code
/// (`peer_unverified`) or a short number (`1000`), not an access code.
fn plain_code(name: &str, value: &str) -> bool {
    if !code_only(name) {
        return false;
    }
    let digits = !value.is_empty() && value.len() <= 4 && value.bytes().all(|b| b.is_ascii_digit());
    let ident = value
        .split('_')
        .all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase()));
    digits || ident
}

/// What the machine says about the person: where text is replaced.
#[derive(Debug, Default, Clone)]
pub(crate) struct Env {
    pub homes: Vec<String>,
    pub logins: Vec<String>,
    pub hosts: Vec<String>,
}

/// This computer's names: the host name, and on macOS the computer and
/// local host names.
fn host_names() -> Vec<String> {
    let from_env = ["HOSTNAME", "COMPUTERNAME"]
        .iter()
        .filter_map(|k| std::env::var(k).ok());
    #[cfg(unix)]
    let from_os = std::iter::once(
        rustix::system::uname()
            .nodename()
            .to_string_lossy()
            .into_owned(),
    );
    #[cfg(not(unix))]
    let from_os = std::iter::empty::<String>();
    #[cfg(target_os = "macos")]
    let from_mac = ["ComputerName", "LocalHostName"]
        .into_iter()
        .filter_map(|what| {
            std::process::Command::new("/usr/sbin/scutil")
                .args(["--get", what])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        });
    #[cfg(not(target_os = "macos"))]
    let from_mac = std::iter::empty::<String>();
    from_env.chain(from_os).chain(from_mac).collect()
}

impl Env {
    pub(crate) fn current() -> Self {
        let mut homes = Vec::new();
        let mut add_home = |p: String| {
            if p.len() > 1 && !homes.contains(&p) {
                homes.push(p);
            }
        };
        if let Some(h) = batonly_relay_client::device_dir::home_dir() {
            add_home(h.to_string_lossy().into_owned());
        }
        for k in ["HOME", "USERPROFILE"] {
            if let Ok(v) = std::env::var(k) {
                add_home(v);
            }
        }
        let mut logins: Vec<String> = ["USER", "USERNAME", "LOGNAME"]
            .iter()
            .filter_map(|k| std::env::var(k).ok())
            .collect();
        for h in &homes {
            if let Some(last) = h.rsplit(['/', '\\']).find(|s| !s.is_empty()) {
                logins.push(last.to_owned());
            }
        }
        Self {
            homes,
            logins,
            hosts: host_names(),
        }
    }
}

/// Where a string value that starts at `from` ends: `Some((at, len))` of
/// its closing `quote`, or `None` when it does not end on the line. A
/// quote after an odd run of `\` is inside it. `escaped`: the value sits
/// inside another JSON string, so it is closed by `\"`.
fn string_end(s: &str, from: usize, escaped: bool, quote: u8) -> Option<(usize, usize)> {
    let b = s.as_bytes();
    let mut i = from;
    let mut slashes = 0usize;
    while i < b.len() {
        match b[i] {
            b'\\' => slashes += 1,
            c if c == quote || (escaped && c == b'"') => {
                if escaped {
                    // `\"` closes it; `\\\"` is a quote inside it; an even
                    // run (none, or `\\`) is the outer string's end.
                    if slashes == 1 {
                        return Some((i - 1, 2));
                    }
                    if slashes.is_multiple_of(2) {
                        return Some((i, 1));
                    }
                } else if slashes.is_multiple_of(2) {
                    return Some((i, 1));
                }
                slashes = 0;
            }
            _ => slashes = 0,
        }
        i += 1;
    }
    None
}

/// Where a list or an object that starts at `from` (`[` or `{`) ends, past
/// its closing bracket, with the strings inside skipped; `None` when it
/// does not end on the line.
fn bracket_end(s: &str, from: usize, escaped: bool) -> Option<usize> {
    let b = s.as_bytes();
    let mut i = from;
    let mut depth = 0usize;
    while i < b.len() {
        let string = if escaped {
            (b[i] == b'\\' && b.get(i + 1) == Some(&b'"')).then_some((i + 2, b'"'))
        } else {
            matches!(b[i], b'"' | b'\'').then_some((i + 1, b[i]))
        };
        if let Some((start, q)) = string {
            let (end, len) = string_end(s, start, escaped, q)?;
            i = end + len;
            continue;
        }
        match b[i] {
            b'[' | b'{' | b'(' => depth += 1,
            b']' | b'}' | b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// The end of an unquoted value at `from`: the next delimiter.
fn bare_end(s: &str, from: usize, stops: &[u8]) -> usize {
    s.as_bytes()[from..]
        .iter()
        .position(|c| c.is_ascii_whitespace() || stops.contains(c))
        .map_or(s.len(), |i| from + i)
}

/// Each match of `re` that stands between characters that are not letters
/// or digits, replaced by `with`. The characters around a match are looked
/// at, not taken, so `Bob Bob` gives two matches.
fn replace_bounded(s: &str, re: &Regex, with: &str) -> (String, usize) {
    let word = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
    let mut out = String::with_capacity(s.len());
    let mut last = 0;
    let mut n = 0;
    for m in re.find_iter(s) {
        if word(s[..m.start()].chars().next_back()) || word(s[m.end()..].chars().next()) {
            continue;
        }
        out.push_str(&s[last..m.start()]);
        out.push_str(with);
        last = m.end();
        n += 1;
    }
    out.push_str(&s[last..]);
    (out, n)
}

/// A field rule: the names it removes.
#[derive(Clone, Copy)]
enum Field {
    Secret,
    Task,
}

/// One exact value: its pattern, what replaces it, and whether it must
/// stand as a word of its own.
struct Exact {
    re: Regex,
    with: String,
    bounded: bool,
}

/// One step of the redaction.
enum Step {
    /// A pattern; the closure gives the replacement, or `None` to keep.
    Regex(Regex, fn(&Captures<'_>) -> Option<String>),
    /// `"name": value` or `'name': value` (`escaped`: `\"name\": \"value\"`).
    Field {
        open: Regex,
        kind: Field,
        escaped: bool,
    },
    /// `name=value` / `name: value` in text.
    NameValue(Regex),
    /// The secret files' values.
    KeyValues,
    /// Exact values, each with its replacement.
    Exact(Vec<Exact>),
    /// Runs of words from the safety-code wordlist.
    SafetyWords,
    /// Lines that continue a value cut at a line's end.
    Continuation,
    /// The connector's key and token patterns.
    Connector,
}

pub(crate) struct Redactor {
    steps: Vec<(&'static str, Step)>,
    keys: Vec<Zeroizing<String>>,
    stamp: Regex,
    /// A value was cut at the end of the last line: its next lines go too.
    cont: bool,
    pub counts: BTreeMap<&'static str, usize>,
    /// A rule turned off: only the mutation tests set it; `None` otherwise.
    pub off: Option<&'static str>,
}

fn re(id: &str, pattern: &str) -> Regex {
    Regex::new(pattern).unwrap_or_else(|e| panic!("redaction rule {id}: {e}"))
}

/// `value` as written, any case.
fn literal(value: &str) -> Regex {
    re("literal", &format!("(?i){}", regex::escape(value)))
}

/// Distinct values, longest first.
fn longest_first(mut v: Vec<String>) -> Vec<String> {
    v.sort_by(|a, b| b.chars().count().cmp(&a.chars().count()).then(a.cmp(b)));
    v.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    v
}

/// The home folder in every way it is written: as is, with `\` doubled
/// (JSON), with `/` escaped (JSON), with `/` for `\`, URL-encoded, and each
/// with a space as `%20`.
fn home_forms(homes: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for h in homes.iter().filter(|h| h.len() > 1) {
        let h = h.trim_end_matches(['/', '\\']);
        for form in [
            h.to_owned(),
            h.replace('\\', r"\\"),
            h.replace('\\', "/"),
            h.replace('/', r"\/"),
            h.replace(['/', '\\'], "%2F"),
            h.replace('\\', "%5C"),
        ] {
            if form.contains(' ') {
                out.push(form.replace(' ', "%20"));
            }
            out.push(form);
        }
    }
    longest_first(out)
}

/// This computer's names, and the forms they take: the first label of a
/// dotted name, and `Sam's MacBook Pro` as `Sams-MacBook-Pro`.
fn host_forms(hosts: &[String]) -> Vec<String> {
    let mut h = Vec::new();
    for x in hosts
        .iter()
        .map(|s| s.trim())
        .filter(|s| s.chars().count() >= 3)
    {
        h.push(x.to_owned());
        if let Some((first, _)) = x.split_once('.')
            && first.chars().count() >= 3
        {
            h.push(first.to_owned());
        }
        h.push(x.replace(' ', "-").replace(['\'', '\u{2019}'], ""));
    }
    longest_first(h)
}

impl Redactor {
    #[allow(clippy::too_many_lines)]
    pub(crate) fn new(env: &Env, names: Vec<String>, keys: Vec<Zeroizing<String>>) -> Self {
        let exact = |values: Vec<String>, with: &str, bounded: bool| -> Vec<Exact> {
            values
                .iter()
                .map(|v| Exact {
                    re: literal(v),
                    with: with.to_owned(),
                    bounded,
                })
                .collect()
        };
        let home_exact = exact(home_forms(&env.homes), "~", false);
        // Each name as a word of its own, longest first. A name longer
        // than [`PEER_NAME_MAX`] never gets here (`build` refuses it).
        let peer_name: Vec<Exact> = longest_first(
            names
                .into_iter()
                .filter(|n| (2..=PEER_NAME_MAX).contains(&n.chars().count()))
                .collect(),
        )
        .iter()
        .enumerate()
        .map(|(i, n)| Exact {
            re: literal(n),
            with: format!("[peer {}]", i + 1),
            bounded: true,
        })
        .collect();
        let host_name = exact(host_forms(&env.hosts), "<host>", true);
        // A login of 4 or more characters wherever it stands (`SAMTESTER-PC`,
        // `/tmp/samtester1.sock`); a shorter one only as a word of its own.
        let logins = longest_first(
            env.logins
                .iter()
                .map(|l| l.trim().to_owned())
                .filter(|l| l.chars().count() >= 2)
                .collect(),
        );
        let login_name = logins
            .iter()
            .map(|l| Exact {
                re: literal(l),
                with: "<user>".to_owned(),
                bounded: l.chars().count() < 4,
            })
            .collect();

        // `"name":` or `'name':` (a Python dict); escaped: `\"name\":`.
        let open = |escaped: bool| {
            if escaped {
                re("field", r#"\\"([A-Za-z0-9_.-]+)\\"\s*:\s*"#)
            } else {
                re(
                    "field",
                    r#"(?:"([A-Za-z0-9_.-]+)"|'([A-Za-z0-9_.-]+)')\s*:\s*"#,
                )
            }
        };

        let steps: Vec<(&'static str, Step)> = vec![
            ("key_value", Step::KeyValues),
            ("home_exact", Step::Exact(home_exact)),
            (
                "pairing_link",
                Step::Regex(
                    re(
                        "pairing_link",
                        r#"(?i)(batonly(?:://|%3A%2F%2F)pair(?:#|%23)|https?(?:://|%3A%2F%2F)[^\s"'#]*?(?:/|%2F)pair(?:#|%23))[^\s"'\\]*"#,
                    ),
                    |c| Some(format!("{}{REDACTED}", &c[1])),
                ),
            ),
            (
                "pairing_words",
                Step::Regex(
                    re(
                        "pairing_words",
                        r#"(?i)\b((?:safety|pairing|pair)[ _-]?(?:code|words?)|pairing[ _-]?secret)\b(["']?\s*[:=]?\s*)(\S.*)$"#,
                    ),
                    |c| Some(format!("{}{}{REDACTED}", &c[1], &c[2])),
                ),
            ),
            (
                // With a scheme, greedy to the last `@` of the address (a
                // password may hold `@` or `/`); without one, `user:pw@host`
                // after a space, a quote, `(` or `=`.
                "url_credentials",
                Step::Regex(
                    re(
                        "url_credentials",
                        r#"(?i)\b([a-z][a-z0-9+.-]*://)[^\s"'<>]*@|(^|[\s"'(=])([a-z0-9._%+-]+:)[^\s"'<>]*@"#,
                    ),
                    |c| {
                        Some(match c.get(1) {
                            Some(scheme) => format!("{}{REDACTED}@", scheme.as_str()),
                            None => format!("{}{}{REDACTED}@", &c[2], &c[3]),
                        })
                    },
                ),
            ),
            (
                // URLs carry access codes, not error codes: `?code=` is
                // always removed.
                "url_query_secret",
                Step::Regex(
                    re(
                        "url_query_secret",
                        r#"([?&;#])([A-Za-z0-9_.-]+)=([^&\s"'#]*)"#,
                    ),
                    |c| {
                        (secret_name(&c[2]) && &c[3] != REDACTED)
                            .then(|| format!("{}{}={REDACTED}", &c[1], &c[2]))
                    },
                ),
            ),
            (
                // `Bearer x` and `Basic x` with no header name before them.
                "auth_scheme",
                Step::Regex(
                    re("auth_scheme", r#"(?i)\b(bearer|basic)(\s+)([^\s"',;)]+)"#),
                    |c| {
                        let v = &c[3];
                        if v == REDACTED {
                            return None;
                        }
                        let basic = c[1].eq_ignore_ascii_case("basic");
                        // "basic support" is English; `dXNlcjpwYXNz` is not.
                        let encoded = v.len() >= 6
                            && v.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
                            && (v.bytes().any(|b| b.is_ascii_digit() || b == b'=')
                                || (v.bytes().any(|b| b.is_ascii_uppercase())
                                    && v.bytes().any(|b| b.is_ascii_lowercase())));
                        (!basic || encoded).then(|| format!("{}{}{REDACTED}", &c[1], &c[2]))
                    },
                ),
            ),
            (
                // A command line: `--password hunter2`, `-token abc`.
                "flag_secret",
                Step::Regex(
                    re(
                        "flag_secret",
                        // The value: a quoted one whole (spaces and all),
                        // else one word.
                        r#"(?i)(^|\s)(--?)([a-z0-9][a-z0-9_.-]*)(\s+)("[^"]*"?|'[^']*'?|[^\s"'-]\S*)"#,
                    ),
                    |c| {
                        (secret_name(&c[3]) && &c[5] != REDACTED && !plain_code(&c[3], &c[5]))
                            .then(|| format!("{}{}{}{}{REDACTED}", &c[1], &c[2], &c[3], &c[4]))
                    },
                ),
            ),
            (
                "json_secret_escaped",
                Step::Field {
                    open: open(true),
                    kind: Field::Secret,
                    escaped: true,
                },
            ),
            (
                "json_secret",
                Step::Field {
                    open: open(false),
                    kind: Field::Secret,
                    escaped: false,
                },
            ),
            (
                "task_field_escaped",
                Step::Field {
                    open: open(true),
                    kind: Field::Task,
                    escaped: true,
                },
            ),
            (
                "task_field",
                Step::Field {
                    open: open(false),
                    kind: Field::Task,
                    escaped: false,
                },
            ),
            (
                // A name at the start of a word, or right after a quote,
                // `|`, `/`, `:`, `=`, `<`, `>`, `` ` ``, `@` or `+`, or an
                // escaped line break or tab (`\n`, `\r`, `\t`: how the log
                // writes the next line of a multi-line text). Not `?x=` or
                // `"x":`, which the rules above read.
                "name_value_secret",
                Step::NameValue(re(
                    "name_value_secret",
                    r#"(?i)(^|[\s,;(\[{"'|/:=<>`@+]|\\[nrt])([a-z0-9_.-]+)(\s*[=:]\s*)"#,
                )),
            ),
            ("key_or_token", Step::Connector),
            (
                // Any user's folder: macOS, Linux, Windows (drive, `\\?\`,
                // a share), with `\` doubled or `/` escaped as JSON writes
                // them, and URL-encoded.
                "home_folder",
                Step::Regex(
                    re(
                        "home_folder",
                        r#"(?i)(/Users/|/home/|\\/Users\\/|\\/home\\/|%2FUsers%2F|%2Fhome%2F|[a-z]:(?:[\\/]|%5C)+Users(?:[\\/]|%5C)+|\\\\\?\\[a-z]:\\Users\\|\\{2,}[a-z0-9.-]+\\+Users\\+)([^/\\\s"':%<>]+)"#,
                    ),
                    |c| Some(format!("{}<user>", &c[1])),
                ),
            ),
            ("peer_name", Step::Exact(peer_name)),
            ("host_name", Step::Exact(host_name)),
            ("login_name", Step::Exact(login_name)),
            ("safety_words", Step::SafetyWords),
            ("continuation", Step::Continuation),
        ];
        debug_assert_eq!(steps.iter().map(|s| s.0).collect::<Vec<_>>(), ORDER);
        let mut keys = keys;
        keys.sort_by_key(|k| std::cmp::Reverse(k.len()));
        Self {
            steps,
            keys,
            stamp: re("stamp", r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}"),
            cont: false,
            counts: BTreeMap::new(),
            off: None,
        }
    }

    /// The rules in the order they run.
    #[cfg(test)]
    pub(crate) fn order(&self) -> Vec<&'static str> {
        self.steps.iter().map(|s| s.0).collect()
    }

    fn on(&self, id: &'static str) -> bool {
        self.off != Some(id)
    }

    fn bump(&mut self, id: &'static str, n: usize) {
        if n > 0 {
            *self.counts.entry(id).or_insert(0) += n;
        }
    }

    /// `"name": value` fields of `kind`: the value removed. A string, list
    /// or object that does not end on the line is removed to its end (and
    /// `cut` set); a task's list or object always to the line's end.
    fn fields(open: &Regex, kind: Field, escaped: bool, s: &str) -> (String, usize, bool) {
        let mut out = String::with_capacity(s.len());
        let mut pos = 0;
        let mut n = 0;
        let mut cut = false;
        while let Some(c) = open.captures_at(s, pos) {
            let whole = c.get(0).expect("match");
            // The name, and the quote its value takes (a Python dict's
            // `'`).
            let (name, q) = match (c.get(1), c.get(2)) {
                (Some(m), _) => (m.as_str(), b'"'),
                (None, Some(m)) => (m.as_str(), b'\''),
                (None, None) => unreachable!("one name group matches"),
            };
            let mut at = whole.end();
            let wanted = match kind {
                Field::Secret => secret_name(name),
                Field::Task => task_name(name),
            };
            out.push_str(&s[pos..at]);
            pos = at;
            if !wanted {
                continue;
            }
            // A Python bytes value, `b'...'`: the string after the `b`.
            if !escaped && (s[at..].starts_with("b'") || s[at..].starts_with("b\"")) {
                out.push('b');
                at += 1;
                pos = at;
            }
            let quote: &str = if escaped {
                "\\\""
            } else if q == b'"' {
                "\""
            } else {
                "'"
            };
            let rest = &s[at..];
            // A Python value may take either quote.
            let quote = if !escaped && rest.starts_with(['"', '\'']) {
                &rest[..1]
            } else {
                quote
            };
            if rest.starts_with(quote) {
                let from = at + quote.len();
                let qb = quote.as_bytes()[quote.len() - 1];
                if let Some((end, len)) = string_end(s, from, escaped, qb) {
                    let value = &s[from..end];
                    if value == REDACTED
                        || (matches!(kind, Field::Secret) && plain_code(name, value))
                    {
                        out.push_str(&s[at..end + len]);
                    } else {
                        out.push_str(quote);
                        out.push_str(REDACTED);
                        out.push_str(&s[end..end + len]);
                        n += 1;
                    }
                    pos = end + len;
                } else {
                    // It does not end on the line: removed to the end.
                    out.push_str(quote);
                    out.push_str(REDACTED);
                    n += 1;
                    cut = true;
                    pos = s.len();
                }
            } else if rest.starts_with(['{', '[', '(']) {
                let end = match kind {
                    Field::Secret => bracket_end(s, at, escaped),
                    // A task's list or object: to the line's end.
                    Field::Task => None,
                };
                out.push_str(REDACTED);
                n += 1;
                if let Some(end) = end {
                    pos = end;
                } else {
                    cut = true;
                    pos = s.len();
                }
            } else {
                let end = bare_end(s, at, b",}]\\");
                let value = &s[at..end];
                if value.is_empty() || value == REDACTED || plain_code(name, value) {
                    continue;
                }
                out.push_str(REDACTED);
                n += 1;
                pos = end;
            }
        }
        out.push_str(&s[pos..]);
        (out, n, cut)
    }

    /// `name=value` / `name: value` where the name says secret, or says
    /// task text and the value is quoted or follows `=`: a quoted value to
    /// its closing quote (`Some("x")` too; `\"` inside it does not close
    /// it), anything else to the end of the line (a value may hold spaces).
    fn name_values(open: &Regex, s: &str) -> (String, usize, bool) {
        let mut out = String::with_capacity(s.len());
        let mut pos = 0;
        let mut n = 0;
        let mut cut = false;
        while let Some(c) = open.captures_at(s, pos) {
            let at = c.get(0).expect("match").end();
            let name = &c[2];
            let sep = &c[3];
            let mut v = at;
            if s[v..].starts_with("Some(") {
                v += "Some(".len();
            }
            let rest = &s[v..];
            let quoted = rest.starts_with(['"', '\'']);
            let wanted = secret_name(name) || (task_name(name) && (quoted || sep.contains('=')));
            if !wanted {
                // Go on from the separator: in `a: token=x` the space
                // after `a:` starts the next name.
                let resume = c.get(3).expect("sep").start();
                out.push_str(&s[pos..resume]);
                pos = resume;
                continue;
            }
            out.push_str(&s[pos..at]);
            pos = at;
            if rest.starts_with(REDACTED) {
                continue;
            }
            if quoted {
                let q = rest.as_bytes()[0];
                let from = v + 1;
                out.push_str(&s[at..from]);
                out.push_str(REDACTED);
                n += 1;
                if let Some((end, _)) = string_end(s, from, false, q) {
                    pos = end;
                } else {
                    cut = true;
                    pos = s.len();
                }
            } else {
                let first_end = bare_end(s, at, b",;)]}&\"'");
                let first = &s[at..first_end];
                if first.is_empty() || plain_code(name, first) {
                    continue;
                }
                out.push_str(REDACTED);
                n += 1;
                // A code is one word (`code=1000 reason=...`); any other
                // secret may hold spaces: to the end of the line.
                pos = if code_only(name) { first_end } else { s.len() };
            }
        }
        out.push_str(&s[pos..]);
        (out, n, cut)
    }

    /// Runs of four or more safety-code words (a code printed bare).
    fn safety_words(s: &str) -> (String, usize) {
        let list = batonly_core::pairing::wordlist();
        let is_word = |w: &str| {
            let l = w.to_ascii_lowercase();
            list.binary_search(&l.as_str()).is_ok()
        };
        // Words and where they are.
        let mut words: Vec<(usize, usize)> = Vec::new();
        let mut start = None;
        for (i, ch) in s.char_indices().chain(std::iter::once((s.len(), ' '))) {
            if ch.is_ascii_alphabetic() {
                start.get_or_insert(i);
            } else if let Some(st) = start.take() {
                words.push((st, i));
            }
        }
        let mut cuts: Vec<(usize, usize)> = Vec::new();
        let mut i = 0;
        while i < words.len() {
            let mut j = i;
            while j < words.len()
                && is_word(&s[words[j].0..words[j].1])
                && (j == i
                    || s[words[j - 1].1..words[j].0]
                        .chars()
                        .all(|c| matches!(c, ' ' | '-' | ',' | '/' | '.' | '_')))
            {
                j += 1;
            }
            if j - i >= 4 {
                cuts.push((words[i].0, words[j - 1].1));
                i = j;
            } else {
                i += 1;
            }
        }
        if cuts.is_empty() {
            return (s.to_owned(), 0);
        }
        let mut out = String::with_capacity(s.len());
        let mut pos = 0;
        for (a, b) in &cuts {
            out.push_str(&s[pos..*a]);
            out.push_str(REDACTED);
            pos = *b;
        }
        out.push_str(&s[pos..]);
        (out, cuts.len())
    }

    /// One line, redacted.
    pub(crate) fn line(&mut self, line: &str) -> String {
        let mut s = line.to_owned();
        let mut cut = false;
        let mut cont = false;
        for i in 0..self.steps.len() {
            let id = self.steps[i].0;
            if !self.on(id) {
                continue;
            }
            let (t, n) = match &self.steps[i].1 {
                Step::Regex(r, with) => {
                    let mut n = 0;
                    let t = r
                        .replace_all(&s, |c: &Captures<'_>| {
                            if let Some(x) = with(c) {
                                n += 1;
                                x
                            } else {
                                c[0].to_owned()
                            }
                        })
                        .into_owned();
                    (t, n)
                }
                Step::Field {
                    open,
                    kind,
                    escaped,
                } => {
                    let (t, n, c) = Self::fields(open, *kind, *escaped, &s);
                    cut |= c;
                    (t, n)
                }
                Step::NameValue(open) => {
                    let (t, n, c) = Self::name_values(open, &s);
                    cut |= c;
                    (t, n)
                }
                Step::KeyValues => {
                    let mut t = s.clone();
                    let mut n = 0;
                    for k in &self.keys {
                        n += t.matches(k.as_str()).count();
                        t = t.replace(k.as_str(), REDACTED);
                    }
                    (t, n)
                }
                Step::Exact(list) => {
                    let mut t = s.clone();
                    let mut n = 0;
                    for e in list {
                        let (next, k) = if e.bounded {
                            replace_bounded(&t, &e.re, &e.with)
                        } else {
                            let k = e.re.find_iter(&t).count();
                            (e.re.replace_all(&t, NoExpand(&e.with)).into_owned(), k)
                        };
                        t = next;
                        n += k;
                    }
                    (t, n)
                }
                Step::SafetyWords => Self::safety_words(&s),
                Step::Continuation => {
                    cont = cut;
                    (s.clone(), 0)
                }
                Step::Connector => {
                    let before = s.matches(REDACTED).count();
                    let t = redact_line(&s, &[]).into_owned();
                    let after = t.matches(REDACTED).count();
                    let n = after.saturating_sub(before).max(usize::from(t != s));
                    (t, n)
                }
            };
            s = t;
            self.bump(id, n);
        }
        if cont {
            self.cont = true;
        }
        s
    }

    /// Whether `line` is base64 text, as in a PEM block's body.
    fn encoded(line: &str) -> bool {
        let t = line.trim();
        !t.is_empty()
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    }

    /// Every line of `text`, with control characters and PEM blocks taken
    /// out, and the lines that continue a value cut at a line's end.
    pub(crate) fn text(&mut self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut in_pem = false;
        self.cont = false;
        for line in text.lines() {
            // A PEM block: its BEGIN line, its base64 body and its END
            // line. Anything else ends it (a BEGIN with no END in a peer's
            // string does not blank the rest of the file).
            if in_pem && !line.contains("-----END ") && !Self::encoded(line) {
                in_pem = false;
            }
            let begin = line.contains("-----BEGIN ");
            if in_pem || begin {
                in_pem = !line.contains("-----END ");
                out.push_str(REDACTED);
                out.push('\n');
                if self.on("key_or_token") {
                    self.bump("key_or_token", 1);
                }
                continue;
            }
            if self.cont {
                if self.stamp.is_match(line) {
                    self.cont = false;
                } else if self.on("continuation") {
                    out.push_str(REDACTED);
                    out.push('\n');
                    self.bump("continuation", 1);
                    continue;
                } else {
                    self.cont = false;
                }
            }
            let clean: String = line
                .chars()
                .map(|c| {
                    if c != '\t' && (c.is_control() || batonly_core::text::is_hidden(c)) {
                        '\u{fffd}'
                    } else {
                        c
                    }
                })
                .collect();
            out.push_str(&self.line(&clean));
            out.push('\n');
        }
        out
    }
}
