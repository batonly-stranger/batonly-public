//! Taking what looks like a key or a token out of diagnostic text.
//!
//! For text a runtime wrote that the connector keeps or logs for B to read
//! (a failed turn's notice, a failed Mode 3 attempt's gateway log,
//! [`crate::mode3::diagnostics`]). It is a second line, not the first: the
//! connector never hands a runtime A's key, and the secrets it does hand an
//! attempt's gateway are passed here by value ([`redact_line`]'s `known`)
//! and removed exactly. The patterns below then remove what merely looks
//! like a secret:
//!
//! - a known value, wherever it stands;
//! - a word that starts with a model-key prefix ([`KEY_PREFIXES`], the
//!   ones [`crate::runtime::hermes::instances`] and the live test's secret
//!   scanner look for);
//! - the value after a name that says it is a secret (`api_key`, `token`,
//!   `secret`, `password`, `authorization`, `cookie`, ...) and after
//!   `Bearer` / `Basic`;
//! - any word of [`MIN_TOKEN_LEN`] or more characters from
//!   `[A-Za-z0-9_+=-]` that mixes letters and digits, or is
//!   [`MIN_BARE_LEN`] or more long, unless it is a UUID (the task and
//!   attempt IDs the lines are read by);
//! - a line of a PEM block, and any line that is nothing but
//!   [`MIN_ENCODED_LINE`] or more base64 characters.
//!
//! What it cannot promise: a secret shorter than [`MIN_TOKEN_LEN`] with no
//! name before it, or one in standard base64 whose `/` cut it into short
//! pieces, passes. Nothing here is a reason to copy a file that is not a
//! log.

use std::borrow::Cow;

/// What a removed value is replaced with.
pub const REDACTED: &str = "[redacted]";

/// Model-key prefixes: a word that starts with one is removed whole.
pub const KEY_PREFIXES: &[&str] = &["sk-or-", "sk-ant-", "sk-proj-", "sk-"];

/// The shortest word of mixed letters and digits that is removed.
pub const MIN_TOKEN_LEN: usize = 20;

/// The shortest word that is removed whatever it is made of.
pub const MIN_BARE_LEN: usize = 32;

/// The shortest known value that is searched for (a shorter one would
/// match ordinary text).
const MIN_KNOWN_LEN: usize = 8;

/// The shortest value removed after a secret's name (a count or a flag
/// stays readable).
const MIN_NAMED_LEN: usize = 8;

/// Names whose value is removed: matched without regard to case, at the
/// end of a word (`OPENROUTER_API_KEY=`, `"access_token": "..."`).
const SECRET_NAMES: &[&str] = &[
    "api_key",
    "api-key",
    "apikey",
    "_key",
    "token",
    "secret",
    "password",
    "passwd",
    "cookie",
    "credential",
    "authorization",
];

/// Words after which the next word is a credential.
const SCHEMES: &[&str] = &["bearer", "basic"];

pub(crate) fn token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '=')
}

fn is_uuid(w: &str) -> bool {
    let b = w.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// Whether the word `w` (of [`token_char`]s) looks like a secret.
pub(crate) fn secret_word(w: &str) -> bool {
    let lower = w.to_ascii_lowercase();
    if KEY_PREFIXES
        .iter()
        .any(|p| lower.starts_with(p) && w.len() >= p.len() + 8)
    {
        return true;
    }
    if is_uuid(w) {
        return false;
    }
    // A run of one character (a rule, a separator) is no secret.
    let first = w.chars().next();
    if w.chars().all(|c| Some(c) == first) {
        return false;
    }
    let digit = w.bytes().any(|b| b.is_ascii_digit());
    let letter = w.bytes().any(|b| b.is_ascii_alphabetic());
    w.len() >= MIN_BARE_LEN || (w.len() >= MIN_TOKEN_LEN && digit && letter)
}

/// Replace every word that [`secret_word`] names.
fn redact_words(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut word = String::new();
    let flush = |word: &mut String, out: &mut String| {
        if word.is_empty() {
            return;
        }
        if secret_word(word) {
            out.push_str(REDACTED);
        } else {
            out.push_str(word);
        }
        word.clear();
    };
    for c in line.chars() {
        if token_char(c) {
            word.push(c);
        } else {
            flush(&mut word, &mut out);
            out.push(c);
        }
    }
    flush(&mut word, &mut out);
    out
}

/// Where a value starts after a name ending at `at`: past an optional
/// closing quote, then `:` or `=`, then spaces and an opening quote.
/// `None` when no `:` or `=` follows.
fn value_after_name(line: &str, at: usize) -> Option<usize> {
    let rest = &line[at..];
    let bytes = rest.as_bytes();
    // A quote, or one escaped inside a JSON string (`\"`).
    let quote = |i: usize| {
        let j = i + usize::from(bytes.get(i) == Some(&b'\\'));
        match bytes.get(j) {
            Some(b'"' | b'\'') => j + 1,
            _ => i,
        }
    };
    let mut i = quote(0);
    while i < bytes.len() && bytes[i] == b' ' {
        i += 1;
    }
    if i >= bytes.len() || !matches!(bytes[i], b':' | b'=') {
        return None;
    }
    i += 1;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    Some(at + quote(i))
}

/// The end of the value that starts at `from`: the next space, quote
/// (plain, or escaped as `\"`) or separator. A backslash that escapes no
/// quote is part of the value.
fn value_end(line: &str, from: usize) -> usize {
    let rest = &line[from..];
    rest.char_indices()
        .find(|&(i, c)| {
            c.is_whitespace()
                || matches!(c, '"' | '\'' | ',' | ';' | '&' | ')' | '}')
                || (c == '\\' && matches!(rest.as_bytes().get(i + 1), Some(b'"' | b'\'')))
        })
        .map_or(line.len(), |(i, _)| from + i)
}

/// Replace the value after each secret's name and each scheme word.
fn redact_named(line: &str) -> String {
    // ASCII lower-casing keeps every byte offset.
    let lower = line.to_ascii_lowercase();
    let mut cuts: Vec<(usize, usize)> = Vec::new();
    for name in SECRET_NAMES {
        let mut from = 0;
        while let Some(i) = lower[from..].find(name) {
            let end = from + i + name.len();
            from = end;
            let Some(start) = value_after_name(line, end) else {
                continue;
            };
            // `Authorization: Bearer x`: the scheme word, then the value.
            let (start, min) = {
                let v = &lower[start..];
                SCHEMES
                    .iter()
                    .find_map(|s| {
                        v.strip_prefix(s)
                            .filter(|r| r.starts_with(' '))
                            .map(|_| (start + s.len() + 1, 1))
                    })
                    .unwrap_or((start, MIN_NAMED_LEN))
            };
            let stop = value_end(line, start);
            if stop - start >= min {
                cuts.push((start, stop));
            }
            // On from the value's end: a name inside a value already read
            // is not read again (linear in the line, whatever it repeats).
            from = from.max(stop);
        }
    }
    // Alone, only `Bearer`: "basic" is also an ordinary word.
    for scheme in &SCHEMES[..1] {
        let mut from = 0;
        while let Some(i) = lower[from..].find(scheme) {
            let at = from + i;
            let end = at + scheme.len();
            from = end;
            let boundary = at == 0 || !lower.as_bytes()[at - 1].is_ascii_alphanumeric();
            if !boundary || !lower[end..].starts_with(' ') {
                continue;
            }
            let start = end + 1;
            let stop = value_end(line, start);
            if stop - start >= MIN_NAMED_LEN {
                cuts.push((start, stop));
            }
            from = from.max(stop);
        }
    }
    if cuts.is_empty() {
        return line.to_owned();
    }
    cuts.sort_unstable();
    let mut out = String::with_capacity(line.len());
    let mut pos = 0;
    for (start, stop) in cuts {
        if start < pos {
            // Inside a value already cut.
            if stop > pos {
                pos = stop;
            }
            continue;
        }
        out.push_str(&line[pos..start]);
        out.push_str(REDACTED);
        pos = stop;
    }
    out.push_str(&line[pos..]);
    out
}

/// The shortest line of nothing but base64 characters that is removed
/// whole ([`encoded_line`]).
pub const MIN_ENCODED_LINE: usize = 40;

/// Whether `line` is one run of standard base64 characters,
/// [`MIN_ENCODED_LINE`] or more long: a line of an encoded block (a PEM
/// body whose `BEGIN` line is not in the text, say), whose `/` would
/// otherwise cut it into words too short to remove.
fn encoded_line(line: &str) -> bool {
    let t = line.trim();
    t.len() >= MIN_ENCODED_LINE
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

/// `line` with everything that looks like a key or a token replaced by
/// [`REDACTED`] (see the module docs), and each of `known` (values the
/// caller knows are secret) removed first. One line in, one line out: the
/// caller splits the text.
#[must_use]
pub fn redact_line<'a>(line: &'a str, known: &[&str]) -> Cow<'a, str> {
    if line.contains("PRIVATE KEY") || encoded_line(line) {
        return Cow::Borrowed(REDACTED);
    }
    let mut text = Cow::Borrowed(line);
    // The longest first: a value that holds another is removed whole.
    let mut known: Vec<&str> = known
        .iter()
        .copied()
        .filter(|k| k.len() >= MIN_KNOWN_LEN)
        .collect();
    known.sort_by_key(|k| std::cmp::Reverse(k.len()));
    for k in known {
        if text.contains(k) {
            text = Cow::Owned(text.replace(k, REDACTED));
        }
    }
    let named = redact_named(&text);
    let words = redact_words(&named);
    if words == line {
        Cow::Borrowed(line)
    } else {
        Cow::Owned(words)
    }
}

/// [`redact_line`] over every line of `text`, with control characters
/// other than a tab replaced (a log is read in a terminal), and the lines
/// between a PEM block's `BEGIN` and `END` removed. Line ends become `\n`.
#[must_use]
pub fn redact_text(text: &str, known: &[&str]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_pem = false;
    for line in text.lines() {
        let begin = line.contains("-----BEGIN ");
        let end = line.contains("-----END ");
        if in_pem || begin {
            in_pem = !end;
            out.push_str(REDACTED);
            out.push('\n');
            continue;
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
        out.push_str(&redact_line(&clean, known));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(s: &str) -> String {
        redact_line(s, &[]).into_owned()
    }

    #[test]
    fn plain_log_text_is_kept() {
        for s in [
            "2026-11-26 09:57:17,104 INFO gateway.run: turn started for a2a",
            "HTTP 404 from https://openrouter.ai/api/v1/chat/completions",
            "task 01a21749-8a4e-7594-b7b0-632bceb4e6a6 attempt 01a21749-8a5a-776e-ac6d-2d915b043cfd",
            "input_tokens: 1200 output_tokens=17 max_tokens=4096",
            "/Users/someone/data/connector/mode3/attempts/x/hermes/logs/agent.log",
            "====================================",
            "No endpoints found that support tool use.",
        ] {
            assert_eq!(r(s), s);
            assert!(matches!(redact_line(s, &[]), Cow::Borrowed(_)));
        }
    }

    #[test]
    fn key_prefixes_are_removed() {
        let key = format!("sk-or-v1-{}", "a1".repeat(32));
        assert_eq!(
            r(&format!("using key {key} now")),
            "using key [redacted] now"
        );
        assert_eq!(r("sk-ant-api03-abcdefgh"), REDACTED);
        assert_eq!(r("sk-proj-abcdefgh"), REDACTED);
        assert_eq!(r("SK-abcdefgh12"), REDACTED);
        // Too short to be a key: a word that only starts alike.
        assert_eq!(r("sk-learn"), "sk-learn");
    }

    #[test]
    fn named_values_are_removed() {
        assert_eq!(
            r("OPENROUTER_API_KEY=abcdefgh"),
            "OPENROUTER_API_KEY=[redacted]"
        );
        assert_eq!(
            r(r#"{"access_token": "abcd.efgh.ijkl", "n": 1}"#),
            r#"{"access_token": "[redacted]", "n": 1}"#
        );
        assert_eq!(r("password: hunter2hunter2"), "password: [redacted]");
        assert_eq!(
            r("client_secret = 'abcdefgh'"),
            "client_secret = '[redacted]'"
        );
        assert_eq!(
            r("Authorization: Bearer abc"),
            "Authorization: Bearer [redacted]"
        );
        assert_eq!(r("auth Bearer abcdefgh.ijk"), "auth Bearer [redacted]");
        assert_eq!(r("Cookie: session=abcdefgh"), "Cookie: [redacted]");
        // A count or a flag after such a name stays.
        assert_eq!(r("token: 5"), "token: 5");
        assert_eq!(r("api_key: null"), "api_key: null");
    }

    #[test]
    fn long_tokens_are_removed_and_uuids_kept() {
        let hex = "0123456789abcdef0123456789abcdef";
        assert_eq!(r(&format!("x {hex} y")), "x [redacted] y");
        assert_eq!(r("tok Zm9vYmFyYmF6cXV4MTIzNDU2 end"), "tok [redacted] end");
        let letters = "a".repeat(10) + &"b".repeat(22);
        assert_eq!(r(&letters), REDACTED);
        // 19 mixed characters: under the length.
        assert_eq!(r("abcdefghij123456789"), "abcdefghij123456789");
        let uuid = "01a21749-8a5a-776e-ac6d-2d915b043cfd";
        assert_eq!(r(uuid), uuid);
        // A UUID with more after it is not one.
        assert_eq!(r(&format!("{uuid}-abcd")), REDACTED);
    }

    #[test]
    fn known_values_are_removed_wherever_they_stand() {
        let known = ["s3cr3t-val", "short"];
        assert_eq!(
            redact_line("a/s3cr3t-val/b short", &known),
            "a/[redacted]/b short",
            "a known value under 8 characters is not searched for"
        );
    }

    #[test]
    fn json_escaped_names_and_encoded_lines_are_removed() {
        assert_eq!(
            r(r#"body={\"token\": \"abcd-efgh\", \"n\": 1}"#),
            r#"body={\"token\": \"[redacted]\", \"n\": 1}"#
        );
        assert_eq!(
            r(r#"{\"api_key\":\"abcdefgh\"}"#),
            r#"{\"api_key\":\"[redacted]\"}"#
        );
        // A PEM body line with no BEGIN before it: `/` cuts it into short
        // words, so the whole line goes.
        let body = "b3BlbnNzaC1rZXk/djEAAAAA/BG5vbmUAAAAE/bm9uZQAA/AAAA";
        assert!(body.split('/').all(|w| w.len() < MIN_TOKEN_LEN));
        assert_eq!(r(body), REDACTED);
        assert_eq!(r(&format!("  {body}  ")), REDACTED);
        // "basic" in prose is a word, not a scheme.
        assert_eq!(r("a basic understanding"), "a basic understanding");
        assert_eq!(
            r("Authorization: Basic dXNlcjpwYXNz"),
            "Authorization: Basic [redacted]"
        );
    }

    /// A backslash ends a value only when it escapes a quote; otherwise
    /// it is part of the value, which goes whole.
    #[test]
    fn a_backslash_in_a_value_does_not_cut_it_short() {
        assert_eq!(r(r"password=ab\cdEFGH123"), "password=[redacted]");
        assert_eq!(r(r"password=abcdefgh\rest"), "password=[redacted]");
        assert_eq!(r(r"password=abcdefgh\"), "password=[redacted]");
        assert_eq!(
            r(r#"{\"password\": \"ab\cdEFGH123\"}"#),
            r#"{\"password\": \"[redacted]\"}"#
        );
    }

    /// A line that repeats a secret's name without end is read once: the
    /// work is linear in the line (256 KiB of `token=` took minutes when
    /// every name re-read the rest of the line).
    #[test]
    fn a_line_of_repeated_names_is_redacted_in_linear_time() {
        // (After a first word: a line of nothing but such characters
        // goes whole before the names are looked at.)
        let line = "x ".to_owned() + &"token=".repeat(256 * 1024 / 6);
        let started = std::time::Instant::now();
        let out = redact_line(&line, &[]);
        let took = started.elapsed();
        assert_eq!(out, "x token=[redacted]");
        assert!(took < std::time::Duration::from_secs(2), "{took:?}");
        let line = "Bearer ".to_owned() + &"bearer=".repeat(256 * 1024 / 7);
        let started = std::time::Instant::now();
        let out = redact_line(&line, &[]);
        assert_eq!(out, "Bearer [redacted]");
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn empty_short_and_overlapping_known_values() {
        // Empty and short values are not searched for (an empty one would
        // match everywhere).
        assert_eq!(redact_line("plain text", &["", "plain"]), "plain text");
        // One value inside another: the longer goes whole, in either order.
        for known in [["secretAB", "secretAB-tail"], ["secretAB-tail", "secretAB"]] {
            assert_eq!(redact_line("x secretAB-tail y", &known), "x [redacted] y");
            assert_eq!(redact_line("x secretAB y", &known), "x [redacted] y");
        }
    }

    #[test]
    fn text_is_redacted_line_by_line() {
        let key = format!("sk-or-v1-{}", "f0".repeat(32));
        let text = format!(
            "ok line\r\nkey {key}\n-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\nBBBB\n-----END OPENSSH PRIVATE KEY-----\nbell\u{7}\u{1b}[2J\ttab\n"
        );
        let out = redact_text(&text, &[]);
        assert_eq!(
            out,
            "ok line\nkey [redacted]\n[redacted]\n[redacted]\n[redacted]\n[redacted]\nbell\u{fffd}\u{fffd}[2J\ttab\n"
        );
        assert!(!out.contains(&key));
    }
}
