//! The CLI's commands.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use batonly_client::model::{Caps, TaskView};

use crate::exit;

/// Shared by every command.
pub struct Context {
    pub results_dir: PathBuf,
    pub json: bool,
    /// A's data directory: `show --json` adds a Mode 3 task's live state
    /// from its store when there is one. `None`: the saved file only.
    pub data_dir: Option<PathBuf>,
}

/// Text that came from B's side (names, questions, results) with terminal
/// control characters removed, so it can't move the cursor, rewrite earlier
/// output, retitle the window or set the clipboard (ANSI / OSC sequences),
/// and with the characters that draw nothing removed
/// ([`batonly_core::text::is_hidden`]): the bidirectional controls, which
/// reorder what a line shows, zero-width and tag characters and the like.
/// Newlines and tabs are kept, and so are the joiners and variation
/// selectors that emoji and several scripts are written with.
/// For a name printed on one line, use [`clean_name`]; for `--json`
/// output, [`print_json`].
pub(crate) fn clean(text: &str) -> String {
    text.chars()
        .filter(|&c| written_with(c) || !batonly_core::text::is_hidden(c))
        .collect()
}

/// Invisible characters that are part of how text is written, not a way
/// to hide or reorder it: the zero-width joiner and non-joiner (emoji
/// sequences, Persian, Indic scripts) and the variation selectors
/// U+FE00 to U+FE0F (emoji or text presentation).
fn written_with(c: char) -> bool {
    matches!(c, '\u{200C}' | '\u{200D}' | '\u{FE00}'..='\u{FE0F}')
}

/// [`clean`] on one line: line breaks and tabs as spaces. For `error:`
/// lines, whose message can quote text from the relay, B or a file, so
/// that none of it starts a line of its own.
pub(crate) fn clean_line(text: &str) -> String {
    clean(text).replace(['\r', '\n', '\t'], " ")
}

/// The stable code of a refused connector command (errors.md § B command
/// results and errors): `code`, else the `reason` an older connector sends.
/// A script keys on it; `None` when the result has neither.
pub(crate) fn refusal_code(v: &serde_json::Value) -> Option<&str> {
    v["code"].as_str().or_else(|| v["reason"].as_str())
}

/// A refused command's text for one line, as `error: <text> [code]`'s
/// body: the connector's English, then the code in brackets when it sent
/// one. Both come from the connector, so both go through [`clean_line`].
pub(crate) fn refusal_line(v: &serde_json::Value) -> String {
    let text = v["error"].as_str().unwrap_or("the connector refused it");
    match refusal_code(v) {
        Some(c) => format!("{} [{}]", clean_line(text), clean_line(c)),
        None => clean_line(text),
    }
}

/// A saved task's folder for one line: its name comes from the task's
/// title, which B's side can influence, so it goes through [`clean_line`].
fn folder_text(folder: &std::path::Path) -> String {
    clean_line(&folder.display().to_string())
}

/// An error's text for a one-line `warning:`: relay and client errors can
/// carry the relay's or a paired device's words, so the text goes through
/// [`batonly_core::log::untrusted`] (one line, quoted, no control
/// characters) rather than [`clean`], which keeps line breaks.
pub(crate) fn error_text(e: &impl std::fmt::Display) -> String {
    batonly_core::log::untrusted(&e.to_string())
}

/// A name from B's side (a peer, agent, skill or artifact name) for one
/// line: [`clean`], with newlines and tabs as spaces, and the joiners and
/// variation selectors kept only where the text needs them, so that an
/// invisible character cannot make a name look like another one
/// (`Ali\u{200D}ce` is `Alice`):
/// - the zero-width joiner between two emoji, or straight after a virama;
/// - the zero-width non-joiner between two Arabic-script or Indic letters;
/// - a variation selector straight after an emoji.
pub(crate) fn clean_name(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    for (i, &c) in chars.iter().enumerate() {
        let prev = out.chars().next_back();
        let next = chars.get(i + 1).copied();
        let keep = match c {
            '\n' | '\t' => {
                out.push(' ');
                continue;
            }
            '\u{200D}' => {
                prev.is_some_and(is_virama)
                    || (prev.is_some_and(|p| is_emoji(p) || is_selector(p))
                        && next.is_some_and(is_emoji))
            }
            '\u{200C}' => {
                prev.is_some_and(|p| joins_in_script(p) || is_virama(p))
                    && next.is_some_and(joins_in_script)
            }
            c if is_selector(c) => prev.is_some_and(is_emoji),
            c => !batonly_core::text::is_hidden(c),
        };
        if keep {
            out.push(c);
        }
    }
    out
}

fn is_selector(c: char) -> bool {
    matches!(c, '\u{FE00}'..='\u{FE0F}')
}

/// Emoji, roughly: the pictographic blocks, and the skin tone modifiers
/// and regional indicators within them, plus the arrows that take an emoji
/// form (U+2194, U+2195).
fn is_emoji(c: char) -> bool {
    matches!(c,
        '\u{2194}'..='\u{2195}'
        | '\u{2300}'..='\u{23FF}'
        | '\u{2600}'..='\u{27BF}'
        | '\u{2B00}'..='\u{2BFF}'
        | '\u{1F000}'..='\u{1FAFF}')
}

/// The viramas of the Indic scripts (Devanagari to Malayalam, Sinhala).
fn is_virama(c: char) -> bool {
    matches!(
        c,
        '\u{094D}'
            | '\u{09CD}'
            | '\u{0A4D}'
            | '\u{0ACD}'
            | '\u{0B4D}'
            | '\u{0BCD}'
            | '\u{0C4D}'
            | '\u{0CCD}'
            | '\u{0D4D}'
            | '\u{0DCA}'
    )
}

/// A letter of the Arabic script or an Indic script, where the non-joiner
/// is part of the spelling (Persian, Urdu, Hindi and others).
fn joins_in_script(c: char) -> bool {
    !batonly_core::text::is_hidden(c)
        && matches!(c,
            '\u{0620}'..='\u{06FF}'
            | '\u{0750}'..='\u{077F}'
            | '\u{08A0}'..='\u{08FF}'
            | '\u{0900}'..='\u{0DFF}'
            | '\u{FB50}'..='\u{FDFF}'
            | '\u{FE70}'..='\u{FEFC}')
}

/// JSON for scripts, in ASCII only. serde escapes only U+0000 to U+001F;
/// DEL and every character outside ASCII (the C1 controls, the one-byte
/// CSI U+009B, the characters that draw nothing or reorder a line, and
/// every other one too) are written as `\uXXXX` escapes, so B's text can
/// neither drive a terminal nor reorder or hide what a terminal shows of
/// `--json` output. The value a JSON parser reads back is unchanged.
pub(crate) fn print_json<T: serde::Serialize>(value: &T) {
    println!("{}", safe_json(value));
}

/// [`print_json`]'s JSON on one line, without the line end: for output
/// that is one JSON value per line (`batonly task host`).
pub(crate) fn json_line<T: serde::Serialize>(value: &T) -> String {
    ascii_json(&serde_json::to_string(value).unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}")))
}

fn safe_json<T: serde::Serialize>(value: &T) -> String {
    ascii_json(
        &serde_json::to_string_pretty(value).unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}")),
    )
}

/// JSON `text` with everything outside ASCII, and DEL, as `\uXXXX` escapes.
fn ascii_json(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        // Outside strings, JSON is ASCII and these never occur; inside one,
        // an escape is the same character.
        if !c.is_ascii() || c == '\u{7f}' {
            let mut units = [0u16; 2];
            for u in c.encode_utf16(&mut units) {
                let _ = write!(out, "\\u{u:04x}");
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn fail(msg: &str) -> u8 {
    // Messages can quote the user's input and file paths, so they're cleaned too.
    eprintln!("error: {}", clean_line(msg));
    exit::USAGE
}

pub(crate) fn caps_text(c: &Caps) -> String {
    let mut parts = Vec::new();
    if let Some(s) = &c.spend_usd {
        parts.push(format!("${s}"));
    }
    if let Some(w) = c.wall_clock_s {
        parts.push(format!("{} min", w / 60));
    }
    if let Some(t) = c.turns {
        parts.push(format!("{t} turns"));
    }
    if parts.is_empty() {
        "no caps".into()
    } else {
        parts.join(", ")
    }
}

/// Saved tasks: every `task.json` under the results folder, newest first.
fn saved_tasks(dir: &Path) -> Vec<(PathBuf, TaskView)> {
    let mut out: Vec<(PathBuf, TaskView)> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let folder = e.path();
            let text = fs::read_to_string(folder.join("task.json")).ok()?;
            Some((folder, serde_json::from_str(&text).ok()?))
        })
        .collect();
    out.sort_by(|a, b| {
        b.1.created_at
            .cmp(&a.1.created_at)
            .then_with(|| b.0.cmp(&a.0))
    });
    out
}

pub fn tasks(ctx: &Context, limit: usize) -> u8 {
    let saved: Vec<_> = saved_tasks(&ctx.results_dir)
        .into_iter()
        .take(limit)
        .collect();
    if ctx.json {
        print_json(&saved.iter().map(|(_, t)| t).collect::<Vec<_>>());
        return exit::DONE;
    }
    if saved.is_empty() {
        eprintln!("No saved tasks in {}", ctx.results_dir.display());
        return exit::DONE;
    }
    for (folder, t) in &saved {
        let name = folder
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        println!(
            "{:<10} {}  {}  ({})",
            clean_line(&t.status_label),
            clean_line(&t.created_at)
                .chars()
                .take(16)
                .collect::<String>()
                .replace('T', " "),
            clean_line(&t.title),
            clean_line(&name)
        );
    }
    exit::DONE
}

/// A Mode 3 task's state now (sandbox, wake offer, outputs), read from A's
/// store: the saved `task.json` is from when its results were saved.
fn with_live_mode3(ctx: &Context, t: &mut batonly_client::model::TaskView) {
    let Some(dir) = ctx.data_dir.as_deref().filter(|d| d.is_dir()) else {
        return;
    };
    if t.mode != 3 {
        return;
    }
    if let Ok(store) = batonly_client::requester::open_store(dir)
        && let Some(m) = batonly_client::mode3::view::TaskMode3::of(&store, t)
    {
        t.mode3 = Some(m);
    }
}

pub fn show(ctx: &Context, query: &str) -> u8 {
    let matches: Vec<_> = saved_tasks(&ctx.results_dir)
        .into_iter()
        .filter(|(folder, t)| {
            t.local_id == query
                || t.local_id.ends_with(query)
                || t.task_id.as_deref() == Some(query)
                || folder
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy().contains(query))
        })
        .collect();
    match matches.as_slice() {
        [] => fail(&format!(
            "no saved task matches \"{query}\"; see `batonly tasks`"
        )),
        [(folder, t)] => {
            if ctx.json {
                let mut t = t.clone();
                with_live_mode3(ctx, &mut t);
                print_json(&t);
            } else {
                match fs::read_to_string(folder.join("result.md")) {
                    Ok(md) => print!("{}", clean(&md)),
                    Err(e) => return fail(&format!("{}: {e}", folder_text(folder))),
                }
            }
            exit::DONE
        }
        many => {
            eprintln!(
                "\"{query}\" matches {} tasks; be more specific:",
                many.len()
            );
            for (folder, _) in many {
                eprintln!("  {}", folder_text(folder));
            }
            exit::USAGE
        }
    }
}

#[cfg(test)]
mod tests {
    /// A refused command's line reads `code`, else the `reason` an older
    /// connector sends, and shows it in brackets after the English.
    #[test]
    fn a_refusal_line_shows_the_code_read_from_code_then_reason() {
        use serde_json::json;
        let both = json!({"ok": false, "code": "new_code", "reason": "old_code", "error": "no"});
        assert_eq!(refusal_code(&both), Some("new_code"));
        assert_eq!(refusal_line(&both), "no [new_code]");
        let old = json!({"ok": false, "reason": "old_code", "error": "no"});
        assert_eq!(refusal_code(&old), Some("old_code"));
        assert_eq!(refusal_line(&old), "no [old_code]");
        let none = json!({"ok": false, "error": "no"});
        assert_eq!(refusal_code(&none), None);
        assert_eq!(refusal_line(&none), "no");
        // The connector's words are cleaned: nothing starts a line.
        let rude = json!({"code": "a\nb", "error": "x\ny"});
        assert_eq!(refusal_line(&rude), "x y [a b]");
        assert_eq!(
            refusal_line(&json!({"ok": false})),
            "the connector refused it"
        );
    }

    use super::*;
    use batonly_client::backend::AppBackend;
    use batonly_client::mock::MockBackend;
    use batonly_client::results;

    fn ctx(dir: &Path) -> Context {
        Context {
            results_dir: dir.to_path_buf(),
            json: true,
            data_dir: None,
        }
    }

    /// Two finished tasks, saved the way `batonly task` and the app save
    /// them (the mock only supplies the task views).
    fn saved_folder() -> (tempfile::TempDir, Vec<TaskView>) {
        let dir = tempfile::tempdir().unwrap();
        let tasks = MockBackend::with_demo_tasks(None).tasks().unwrap();
        assert_eq!(tasks.len(), 2);
        for (i, t) in (0u64..).zip(&tasks) {
            results::save(t, dir.path(), 1_700_000_000_000 + i).unwrap();
        }
        (dir, tasks)
    }

    #[test]
    fn tasks_and_show_read_saved_results() {
        let (dir, tasks) = saved_folder();
        assert_eq!(saved_tasks(dir.path()).len(), 2);
        assert_eq!(super::tasks(&ctx(dir.path()), 20), exit::DONE);
        let id = &tasks[0].local_id;
        assert_eq!(show(&ctx(dir.path()), &id[id.len() - 6..]), exit::DONE);
        assert_eq!(show(&ctx(dir.path()), id), exit::DONE);
        assert_eq!(show(&ctx(dir.path()), "nothing-like-this"), exit::USAGE);
    }

    #[test]
    fn a_missing_results_folder_lists_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        assert_eq!(saved_tasks(dir.path()).len(), 0);
        assert_eq!(saved_tasks(&missing).len(), 0);
        assert_eq!(super::tasks(&ctx(&missing), 20), exit::DONE);
    }

    #[test]
    fn control_sequences_from_b_are_removed() {
        let evil = "Done\u{1b}]52;c;cm0gLXJmIH4=\u{7}\u{1b}[2J\u{9b}31m ok\nline two\ttab";
        assert_eq!(
            clean(evil),
            "Done]52;c;cm0gLXJmIH4=[2J31m ok\nline two\ttab"
        );
    }

    /// Characters that draw nothing or reorder a line are removed too;
    /// what emoji and some scripts are written with stays.
    #[test]
    fn invisible_and_reordering_characters_from_b_are_removed() {
        // A right-to-left override would show `txt.exe` as `exe.txt`.
        assert_eq!(clean("report\u{202e}txt.exe"), "reporttxt.exe");
        for hidden in [
            "\u{200e}",
            "\u{200f}",
            "\u{061c}",
            "\u{202a}",
            "\u{202d}",
            "\u{2066}",
            "\u{2069}",
            "\u{200b}",
            "\u{2060}",
            "\u{feff}",
            "\u{ad}",
            "\u{e0041}",
            "\u{2028}",
            "\u{2029}",
            "\u{7f}",
            "\u{85}",
        ] {
            assert_eq!(clean(&format!("a{hidden}b")), "ab", "{hidden:?}");
        }
        for kept in [
            "\u{1f469}\u{200d}\u{1f4bb}",
            "\u{2764}\u{fe0f}",
            "\u{645}\u{6cc}\u{200c}\u{62e}\u{648}\u{627}\u{647}\u{645}",
            "caf\u{e9} \u{4f60}\u{597d}\n\tdone",
        ] {
            assert_eq!(clean(kept), kept, "{kept:?}");
        }
    }

    /// In a name, the joiners and selectors are kept only where the
    /// spelling needs them, so a look-alike name is printed as what it is.
    #[test]
    fn names_keep_joiners_only_where_the_text_needs_them() {
        assert_eq!(clean_name("Ali\u{200d}ce"), "Alice");
        assert_eq!(clean_name("Ali\u{200c}ce"), "Alice");
        assert_eq!(clean_name("Alice\u{fe0f}"), "Alice");
        assert_eq!(clean_name("A\u{202e}B\nC\tD"), "AB C D");
        for kept in [
            // Woman technologist; family; red heart; heart on fire.
            "\u{1f469}\u{200d}\u{1f4bb}",
            "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}",
            "\u{2764}\u{fe0f}",
            "\u{2764}\u{fe0f}\u{200d}\u{1f525}",
            // Persian "mikhaham", with a non-joiner after the prefix.
            "\u{645}\u{6cc}\u{200c}\u{62e}\u{648}\u{627}\u{647}\u{645}",
            // Hindi: a half form (virama + joiner) and a non-joiner after a virama.
            "\u{915}\u{94d}\u{200d}\u{937}",
            "\u{915}\u{94d}\u{200c}\u{937}",
        ] {
            assert_eq!(clean_name(kept), kept, "{kept:?}");
        }
        // Out of place: an emoji joined to a Latin letter, a non-joiner
        // between Latin and Arabic, doubled joiners, a selector after ASCII.
        assert_eq!(clean_name("\u{1f469}\u{200d}x"), "\u{1f469}x");
        assert_eq!(clean_name("a\u{200c}\u{645}"), "a\u{645}");
        assert_eq!(
            clean_name("\u{1f469}\u{200d}\u{200d}\u{1f4bb}"),
            "\u{1f469}\u{200d}\u{1f4bb}"
        );
        assert_eq!(clean_name("1\u{fe0f}\u{20e3}"), "1\u{20e3}");
        // A selector after a letter outside ASCII is dropped too; the
        // arrows with an emoji form keep theirs.
        assert_eq!(clean_name("\u{e9}\u{fe0f}"), "\u{e9}");
        assert_eq!(clean_name("\u{2194}\u{fe0f}"), "\u{2194}\u{fe0f}");
        // Free text keeps them, as before.
        assert_eq!(clean("Ali\u{200d}ce"), "Ali\u{200d}ce");
    }

    #[test]
    fn a_folder_is_shown_without_escape_codes_or_line_breaks() {
        let p = std::path::Path::new("/r/\u{1b}]0;x\u{7}t\u{202e}ask\nnext");
        let out = folder_text(p);
        assert!(
            !out.contains(['\u{1b}', '\u{7}', '\u{202e}', '\n']),
            "{out:?}"
        );
        assert!(out.starts_with("/r/") && out.ends_with("task next"));
    }

    /// `--json` output carries no raw character that draws nothing or
    /// reorders a line; a parser still reads the same text.
    #[test]
    fn json_output_escapes_invisible_and_reordering_characters() {
        let text =
            "a\u{202e}b\u{2066}c\u{200b}d\u{200d}e\u{feff}f\u{e0041}g\u{2028}h\u{ad}i\u{85}j";
        let out = safe_json(&text);
        assert_eq!(
            out,
            r#""a\u202eb\u2066c\u200bd\u200de\ufefff\udb40\udc41g\u2028h\u00adi\u0085j""#
        );
        assert!(out.is_ascii());
        assert_eq!(serde_json::from_str::<String>(&out).unwrap(), text);
        // Every other character outside ASCII is escaped as well, and reads
        // back the same.
        let plain = "caf\u{e9} \u{4f60}\u{597d} \u{1f469}";
        let out = safe_json(&plain);
        assert_eq!(out, r#""caf\u00e9 \u4f60\u597d \ud83d\udc69""#);
        assert_eq!(serde_json::from_str::<String>(&out).unwrap(), plain);
    }

    #[test]
    fn json_output_escapes_c1_controls() {
        let out = safe_json(&"a\u{9b}2J\u{7f}b\u{1b}c");
        assert_eq!(out, r#""a\u009b2J\u007fb\u001bc""#);
        assert_eq!(
            serde_json::from_str::<String>(&out).unwrap(),
            "a\u{9b}2J\u{7f}b\u{1b}c",
            "still valid JSON"
        );
    }
}
