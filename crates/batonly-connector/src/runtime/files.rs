//! How A's files reach a runtime that takes text only (#14, #72, #73).
//!
//! Neither MVP runtime gives a peer's A2A file parts to its model: OpenClaw
//! 2026.11.3 keeps only `text` and `data` parts and cuts their joined text
//! at 64 KiB (`extractA2aMessageText`), and Hermes `b5f15a6` turns a file
//! part into a one-line note naming it (`protocol.extract_text`). The
//! shared agent has no file or web tool to open one either (threat model
//! RT-1 to RT-3). So a file reaches the model only as text in a message:
//!
//! - UTF-8 text files ([`media_types`]) only. Anything else, images and
//!   PDFs included, is refused with a reason A sees
//!   ([`AdapterError::FileRefused`]).
//! - Files that fit go inline in A's message, as before.
//! - Larger ones, up to [`MAX_FILE_TEXT_BYTES`] per message from A (all
//!   files together), go in **file turns** where allowed: messages sent
//!   before A's message in the same runtime context, each within the
//!   runtime's per-message budget, that ask the agent only to acknowledge
//!   them. A's message then follows with a note naming the files. The text
//!   is split on line ends where possible and sent in order, each piece with
//!   its byte range; the adapter does not change it (Hermes defangs
//!   prompt-like markers in every inbound message, file text included).
//!
//! **Runtime directives (#141).** Every part a file travels in starts with
//! a connector line (`[File from the requester: ...]`, `[Batonly file
//! transfer, ...]`, `[The requester attached ...]`), so none starts with
//! `/`, and the names and media types in those lines are neutralised like
//! A's text ([`clean_label`]). The file text itself is not: guarding it
//! would change code and paths A sent and could double its size past
//! [`MAX_FILE_TEXT_BYTES`] and the file-turn bound A's caps are checked
//! against. A `/model` later in a message is not parsed for an A2A peer
//! by either runtime (OpenClaw sets `CommandInterpretationSuppressed` on
//! A2A input; Hermes reads commands only at a message's start), which the
//! contract stages check with directives inside a file.
//!
//! **`@` on Hermes.** For Hermes only ([`plan`]'s `references`), names,
//! media types and the file text get
//! [`crate::passthrough::neutralise_references`]: an invisible U+2060 after
//! each `@` that is followed by an ASCII letter, so the text reaches Hermes
//! as plain text. The file text also has its long blank runs bounded
//! ([`crate::passthrough::bound_blank_runs`]: a run of whitespace keeps at
//! most [`crate::passthrough::HERMES_LINE_BREAKS_KEPT`] line breaks).
//! Those are the only changes to file text: anything else in it
//! reaches the runtime byte for byte. The sizes and byte ranges in the
//! connector's lines count the text as sent. The card's limits count the
//! bytes A sends; each guard adds 3 bytes, so a file dense with such `@`s
//! can need more room than its size suggests: it is refused with a reason
//! saying so when it no longer fits inline (Mode 1 without file turns) or
//! needs more file turns than the card's bound.
//!
//! File turns are allowed in Mode 2 (A pays, within its caps) and in Mode 1
//! only when B turns them on (`[files] mode1_file_turns`): each file turn
//! is a model call over the whole conversation so far, so the input tokens
//! grow with the square of the file's size (a 1 MiB file is about 17 turns
//! and 2.4M input tokens on OpenClaw), and every later message in that
//! context carries the file again. The model's context window, not this
//! limit, decides whether it can use all of it.

use std::fmt::Write as _;

use super::{AdapterError, FileLimits, RuntimeFile, essence};

/// Most file text in one message from A, all files together, bytes.
pub const MAX_FILE_TEXT_BYTES: usize = 1024 * 1024;

/// Room the header line of a file turn needs, bytes (budgeted, not
/// measured: the turn count is not known while splitting).
const TURN_HEADER_RESERVE: usize = 384;
/// Room the header and closing line of one piece of a file needs, bytes.
/// Names and media types are cut to [`LABEL_MAX`] each.
const PIECE_RESERVE: usize = 768;
/// File names and media types are cut to this many bytes in headers.
const LABEL_MAX: usize = 160;
/// A file turn with less room left than this starts a new one, so pieces
/// stay large.
const MIN_PIECE: usize = 4 * 1024;

/// Text formats sent with an `application/` media type (one place for
/// them: `batonly_core::file`).
use batonly_core::file::TEXT_APPLICATION_TYPES;

/// The media types the adapters accept (the Agent Card's
/// `file_media_types`).
#[must_use]
pub fn media_types() -> Vec<String> {
    std::iter::once("text/*")
        .chain(TEXT_APPLICATION_TYPES.iter().copied())
        .map(str::to_owned)
        .collect()
}

/// The Agent Card's file limits for a text-only runtime: with file turns,
/// [`MAX_FILE_TEXT_BYTES`] in turns of `turn_bytes`; without, `inline`
/// bytes per file and all files together.
#[must_use]
pub fn limits(file_turns: bool, turn_bytes: usize, inline: usize) -> FileLimits {
    if file_turns {
        FileLimits {
            max_file_bytes: MAX_FILE_TEXT_BYTES as u64,
            media_types: media_types(),
            max_total_bytes: Some(MAX_FILE_TEXT_BYTES as u64),
            turn_bytes: Some(turn_bytes as u64),
        }
    } else {
        FileLimits {
            max_file_bytes: inline as u64,
            media_types: media_types(),
            max_total_bytes: Some(inline as u64),
            turn_bytes: None,
        }
    }
}

/// An upper bound on the file turns [`plan`] makes for `count` files of
/// `total` bytes in turns of `turn_bytes`: every turn but the last carries
/// at least half of what is left of it after the headers and the
/// small-piece slack (a piece cut at a line end keeps at least half), plus
/// one turn per file for pieces that start a turn short.
#[must_use]
pub fn max_file_turns(total: u64, count: usize, turn_bytes: u64) -> u64 {
    let overhead = (TURN_HEADER_RESERVE + PIECE_RESERVE + MIN_PIECE) as u64;
    let floor = (turn_bytes.saturating_sub(overhead) / 2).max(1);
    total.div_ceil(floor) + count as u64
}

/// What one message may hold, bytes: its text, and that text as escaped in
/// a JSON string (the request body limit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    /// UTF-8 bytes of text.
    pub text: usize,
    /// Bytes of the text escaped as a JSON string, quotes excluded.
    pub json: usize,
}

impl Budget {
    /// What is left after `used`.
    #[must_use]
    pub fn less(self, used: Budget) -> Budget {
        Budget {
            text: self.text.saturating_sub(used.text),
            json: self.json.saturating_sub(used.json),
        }
    }

    /// The budget `s` takes.
    #[must_use]
    pub fn of(s: &str) -> Budget {
        Budget {
            text: s.len(),
            json: json_len(s),
        }
    }

    fn fits(self, used: Budget) -> bool {
        used.text <= self.text && used.json <= self.json
    }
}

/// How the files travel.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Delivery {
    /// File turns to send first, in order, each one text part. Empty when
    /// the files fit in A's message.
    pub turns: Vec<String>,
    /// Text parts to add to A's message: the files themselves, or a note
    /// naming the files the turns carried.
    pub inline: Vec<String>,
}

/// One checked file.
struct TextFile<'a> {
    name: String,
    media: String,
    /// As sent: with the reference guard for Hermes.
    text: std::borrow::Cow<'a, str>,
}

/// Plan how `files` reach the runtime: inline in A's message if they fit in
/// `room` (what A's message leaves of one message), else, when
/// `file_turns`, in file turns of at most `per_turn` each. With
/// `references` (Hermes), names and media types get
/// [`crate::passthrough::neutralise_references`] first, and the text
/// [`crate::passthrough::hermes_text`].
///
/// # Errors
///
/// [`AdapterError::FileRefused`] for a file that is not UTF-8 text, files
/// over [`MAX_FILE_TEXT_BYTES`] together, or files that do not fit inline
/// without `file_turns`; [`AdapterError::RequestTooLarge`] if the note
/// naming the files does not fit in `room`.
pub fn plan(
    files: &[RuntimeFile],
    room: Budget,
    per_turn: Budget,
    file_turns: bool,
    references: bool,
) -> Result<Delivery, AdapterError> {
    if files.is_empty() {
        return Ok(Delivery::default());
    }
    let sent: usize = files.iter().map(|f| f.bytes.len()).sum();
    let count = files.len();
    let files = checked(files, references)?;
    let blocks: Vec<String> = files.iter().map(whole).collect();
    let used = blocks
        .iter()
        .fold(Budget { text: 0, json: 0 }, |acc, b| Budget {
            // One separator per part.
            text: acc.text + b.len() + 1,
            json: acc.json + json_len(b) + 8,
        });
    if room.fits(used) {
        return Ok(Delivery {
            turns: Vec::new(),
            inline: blocks,
        });
    }
    if !file_turns {
        let total: usize = files.iter().map(|f| f.text.len()).sum();
        let grown = if total > sent {
            format!(
                ", {sent} as sent: an invisible separator is added after each `@` followed by a letter"
            )
        } else {
            String::new()
        };
        return Err(AdapterError::FileRefused(format!(
            "the files ({total} bytes{grown}) do not fit in the message, and B takes larger files only in Mode 2 tasks unless B turns on file turns for Mode 1"
        )));
    }
    let turns = split(&files, per_turn)?;
    // The bound A's caps were checked against counts the bytes A sent;
    // the reference guard can add to them (Hermes only).
    let bound = max_file_turns(sent as u64, count, per_turn.text as u64);
    if references && turns.len() as u64 > bound {
        return Err(AdapterError::FileRefused(format!(
            "the files need {} file turns as sent to B's agent (an invisible separator is added after each `@` followed by a letter), more than the {bound} their size allows for; send less text",
            turns.len()
        )));
    }
    let note = note(&files, turns.len());
    if !room.fits(Budget::of(&note)) {
        return Err(AdapterError::RequestTooLarge);
    }
    Ok(Delivery {
        turns,
        inline: vec![note],
    })
}

/// Each file as UTF-8 text with a clean name and media type, and with the
/// reference guard when `references`.
fn checked(files: &[RuntimeFile], references: bool) -> Result<Vec<TextFile<'_>>, AdapterError> {
    let total: usize = files.iter().map(|f| f.bytes.len()).sum();
    if total > MAX_FILE_TEXT_BYTES {
        return Err(AdapterError::FileRefused(format!(
            "the files add up to {total} bytes; B's agent takes at most {MAX_FILE_TEXT_BYTES} bytes of file text per message"
        )));
    }
    files
        .iter()
        .map(|f| {
            let name = f
                .filename
                .as_deref()
                .map(|n| label(n, references))
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| "unnamed".to_owned());
            let media = f
                .media_type
                .as_deref()
                .map_or_else(|| "text/plain".to_owned(), |m| label(m, references));
            if !text_type(f.media_type.as_deref()) {
                return Err(AdapterError::FileRefused(format!(
                    "{name} is {media}; B's agent takes only UTF-8 text files (text/*, JSON, XML, YAML, TOML), not images, PDFs or other binary files"
                )));
            }
            let text = std::str::from_utf8(&f.bytes).map_err(|_| {
                AdapterError::FileRefused(format!(
                    "{name} is not UTF-8 text; B's agent takes only UTF-8 text files"
                ))
            })?;
            let text = if references {
                crate::passthrough::hermes_text(text)
            } else {
                std::borrow::Cow::Borrowed(text)
            };
            Ok(TextFile { name, media, text })
        })
        .collect()
}

/// Whether a file of media type `media` (none: plain text) goes as text.
fn text_type(media: Option<&str>) -> bool {
    media
        .map(essence)
        .is_none_or(|m| m.starts_with("text/") || TEXT_APPLICATION_TYPES.contains(&m.as_str()))
}

fn whole(f: &TextFile<'_>) -> String {
    format!(
        "[File from the requester: {} ({}, {} bytes)]\n{}\n[End of file {}]",
        f.name,
        f.media,
        f.text.len(),
        f.text,
        f.name
    )
}

/// One piece of a file in a file turn.
struct Piece {
    file: usize,
    start: usize,
    end: usize,
}

/// The file turns' texts.
fn split(files: &[TextFile<'_>], per_turn: Budget) -> Result<Vec<String>, AdapterError> {
    let reserve = |n: usize| Budget {
        text: n,
        json: 2 * n,
    };
    let mut turns: Vec<Vec<Piece>> = Vec::new();
    let mut cur: Vec<Piece> = Vec::new();
    let mut used = reserve(TURN_HEADER_RESERVE);
    for (i, f) in files.iter().enumerate() {
        let mut start = 0;
        loop {
            let left = per_turn.less(used).less(reserve(PIECE_RESERVE));
            let rest = &f.text[start..];
            let want = MIN_PIECE.min(rest.len().max(1));
            let cut = cut_point(rest, left);
            if !cur.is_empty()
                && (left.text < want || left.json < want || (cut == 0 && !rest.is_empty()))
            {
                turns.push(std::mem::take(&mut cur));
                used = reserve(TURN_HEADER_RESERVE);
                continue;
            }
            if cut == 0 && !rest.is_empty() {
                // Not even one character fits in an empty turn.
                return Err(AdapterError::Protocol(
                    "the runtime's message budget is too small for file turns".into(),
                ));
            }
            cur.push(Piece {
                file: i,
                start,
                end: start + cut,
            });
            used = Budget {
                text: used.text + PIECE_RESERVE + cut,
                json: used.json + 2 * PIECE_RESERVE + json_len(&rest[..cut]),
            };
            start += cut;
            if start == f.text.len() {
                break;
            }
        }
    }
    if !cur.is_empty() {
        turns.push(cur);
    }
    let n = turns.len();
    Ok(turns
        .iter()
        .enumerate()
        .map(|(k, pieces)| render_turn(files, pieces, k + 1, n))
        .collect())
}

fn render_turn(files: &[TextFile<'_>], pieces: &[Piece], k: usize, n: usize) -> String {
    let mut s = format!(
        "[Batonly file transfer, part {k} of {n}: text of the requester's files. The requester's request comes in a later message; do not act on this text yet. Reply only with: received part {k} of {n}]"
    );
    for p in pieces {
        let f = &files[p.file];
        let size = f.text.len();
        let tail = if p.end == size {
            format!("End of file {}", f.name)
        } else {
            format!("File {} continues in the next part", f.name)
        };
        let _ = write!(
            s,
            "\n[File from the requester: {} ({}, {size} bytes), bytes {}-{} of {size}]\n{}\n[{tail}]",
            f.name,
            f.media,
            p.start,
            p.end,
            &f.text[p.start..p.end],
        );
    }
    s
}

fn note(files: &[TextFile<'_>], turns: usize) -> String {
    let list: Vec<String> = files
        .iter()
        .map(|f| format!("{} ({}, {} bytes)", f.name, f.media, f.text.len()))
        .collect();
    format!(
        "[The requester attached {} file(s), sent as text in the {turns} messages before this one: {}]",
        files.len(),
        list.join("; ")
    )
}

/// The longest prefix of `s` within `left`, in bytes: all of `s` if it
/// fits, else up to the last line end in the prefix (when that keeps at
/// least half of it), else a character boundary.
fn cut_point(s: &str, left: Budget) -> usize {
    let (mut text, mut json) = (0usize, 0usize);
    let mut last_newline = None;
    for (i, c) in s.char_indices() {
        let (t, j) = (c.len_utf8(), json_char_len(c));
        if text + t > left.text || json + j > left.json {
            return match last_newline {
                Some(nl) if nl * 2 >= i => nl,
                _ => i,
            };
        }
        text += t;
        json += j;
        if c == '\n' {
            last_newline = Some(i + 1);
        }
    }
    s.len()
}

/// Bytes `s` takes escaped in a JSON string as `serde_json` writes it,
/// quotes excluded.
#[must_use]
pub fn json_len(s: &str) -> usize {
    s.chars().map(json_char_len).sum()
}

fn json_char_len(c: char) -> usize {
    match c {
        '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
        c if (c as u32) < 0x20 => 6,
        c => c.len_utf8(),
    }
}

/// Unicode format characters (category Cf): invisible, and the bidi ones
/// reorder how a label reads (as in `batonly-client`'s result names, #194).
fn is_format(c: char) -> bool {
    matches!(c,
        '\u{00AD}'
        | '\u{0600}'..='\u{0605}'
        | '\u{061C}'
        | '\u{06DD}'
        | '\u{070F}'
        | '\u{0890}'..='\u{0891}'
        | '\u{08E2}'
        | '\u{180E}'
        | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206F}'
        | '\u{FEFF}'
        | '\u{FFF9}'..='\u{FFFB}'
        | '\u{110BD}'
        | '\u{110CD}'
        | '\u{13430}'..='\u{1343F}'
        | '\u{1BCA0}'..='\u{1BCA3}'
        | '\u{1D173}'..='\u{1D17A}'
        | '\u{E0001}'
        | '\u{E0020}'..='\u{E007F}')
}

/// A file name or media type as one harmless line in the prompt, without
/// control or format characters or brackets, its directive-shaped tokens
/// neutralised ([`crate::passthrough::neutralise_directives`], #141), cut
/// to [`LABEL_MAX`] bytes.
#[must_use]
pub fn clean_label(s: &str) -> String {
    label(s, false)
}

/// [`clean_label`], and with `references` (Hermes) also
/// [`crate::passthrough::neutralise_references`] before the cut. A cut
/// right after an `@` leaves it before ` (`, `,` or `]` in the
/// connector's lines, never before a letter.
fn label(s: &str, references: bool) -> String {
    let kept: String = s
        .chars()
        .filter(|c| !c.is_control() && !is_format(*c) && !matches!(c, '[' | ']'))
        .collect();
    let guarded = crate::passthrough::neutralise_directives(&kept);
    let guarded = if references {
        crate::passthrough::neutralise_references(&guarded).into_owned()
    } else {
        guarded
    };
    let mut out = String::new();
    for c in guarded.chars() {
        if out.len() + c.len_utf8() > LABEL_MAX {
            break;
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn file(name: &str, media: Option<&str>, bytes: &[u8]) -> RuntimeFile {
        RuntimeFile {
            filename: Some(name.into()),
            media_type: media.map(str::to_owned),
            bytes: Arc::from(bytes),
        }
    }

    const BIG: Budget = Budget {
        text: 64 * 1024,
        json: 600 * 1024,
    };

    /// The text of every piece of `name` in `turns`, joined, checking that
    /// the byte ranges follow each other.
    fn reassemble(turns: &[String], name: &str, size: usize) -> String {
        let head = format!("[File from the requester: {name} (");
        let mut out = String::new();
        for t in turns {
            let mut rest = t.as_str();
            while let Some(at) = rest.find(&head) {
                let after = &rest[at..];
                let line_end = after.find('\n').unwrap();
                let header = &after[..line_end];
                let range = header.rsplit("bytes ").next().unwrap();
                let (a, b) = range
                    .trim_end_matches(&format!(" of {size}]"))
                    .split_once('-')
                    .unwrap();
                let (a, b): (usize, usize) = (a.parse().unwrap(), b.parse().unwrap());
                assert_eq!(a, out.len(), "pieces in order, no gaps");
                let body = &after[line_end + 1..line_end + 1 + (b - a)];
                out.push_str(body);
                rest = &after[line_end + 1 + (b - a)..];
            }
        }
        out
    }

    #[test]
    fn small_files_go_inline_as_before() {
        let d = plan(
            &[file("notes.txt", Some("text/plain"), b"line one\nline two")],
            BIG,
            BIG,
            true,
            false,
        )
        .unwrap();
        assert_eq!(d.turns.len(), 0);
        assert_eq!(
            d.inline,
            vec![
                "[File from the requester: notes.txt (text/plain, 17 bytes)]\nline one\nline two\n[End of file notes.txt]"
            ]
        );
        assert_eq!(
            plan(&[], BIG, BIG, true, false).unwrap(),
            Delivery::default()
        );
    }

    #[test]
    fn a_megabyte_of_text_arrives_intact_in_file_turns() {
        let mut text = String::new();
        let mut i = 0;
        while text.len() < MAX_FILE_TEXT_BYTES - 200 {
            let _ = writeln!(text, "line {i:07} \"quoted\" \\ tab\t ünïcödé ✓");
            i += 1;
        }
        let room = Budget {
            text: 30 * 1024,
            json: 600 * 1024,
        };
        let d = plan(
            &[file(
                "big.txt",
                Some("text/plain; charset=utf-8"),
                text.as_bytes(),
            )],
            room,
            BIG,
            true,
            false,
        )
        .unwrap();
        assert!(d.turns.len() >= 16, "{}", d.turns.len());
        for (k, t) in d.turns.iter().enumerate() {
            assert!(t.len() <= BIG.text, "turn {k}: {} bytes", t.len());
            assert!(json_len(t) <= BIG.json);
            assert!(t.starts_with(&format!(
                "[Batonly file transfer, part {} of {}",
                k + 1,
                d.turns.len()
            )));
        }
        assert_eq!(reassemble(&d.turns, "big.txt", text.len()), text);
        // Pieces end on line ends.
        assert!(d.turns[0].contains("\n\n[File big.txt continues in the next part]"));
        assert!(d.turns.last().unwrap().ends_with("[End of file big.txt]"));
        assert_eq!(d.inline.len(), 1);
        assert!(
            d.inline[0].contains(&format!(
                "in the {} messages before this one: big.txt (text/plain; charset=utf-8, {} bytes)",
                d.turns.len(),
                text.len()
            )),
            "{}",
            d.inline[0]
        );
    }

    #[test]
    fn the_json_budget_binds_for_text_that_escapes_large() {
        // Control characters take six bytes each in JSON.
        let text = "\u{1}".repeat(40 * 1024);
        let per = Budget {
            text: 64 * 1024,
            json: 64 * 1024,
        };
        let room = Budget {
            text: 1024,
            json: 4096,
        };
        let d = plan(
            &[file("ctl.txt", None, text.as_bytes())],
            room,
            per,
            true,
            false,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(d.turns.len() >= 4, "{}", d.turns.len());
        for t in &d.turns {
            assert!(json_len(t) <= per.json);
        }
        assert_eq!(reassemble(&d.turns, "ctl.txt", text.len()), text);
    }

    #[test]
    fn several_files_share_turns_in_order() {
        let a = "a\n".repeat(50_000);
        let b = "b\n".repeat(10);
        let c = "c\n".repeat(70_000);
        let files = [
            file("a.md", Some("text/markdown"), a.as_bytes()),
            file("b.json", Some("application/json"), b.as_bytes()),
            file("c.csv", Some("text/csv"), c.as_bytes()),
        ];
        let d = plan(
            &files,
            Budget {
                text: 1024,
                json: 4096,
            },
            BIG,
            true,
            false,
        )
        .unwrap();
        assert_eq!(reassemble(&d.turns, "a.md", a.len()), a);
        assert_eq!(reassemble(&d.turns, "b.json", b.len()), b);
        assert_eq!(reassemble(&d.turns, "c.csv", c.len()), c);
        assert!(d.inline[0].contains("attached 3 file(s)"));
    }

    #[test]
    fn binary_images_and_oversize_are_refused_with_a_reason() {
        let refused = |files: &[RuntimeFile]| match plan(files, BIG, BIG, true, false) {
            Err(AdapterError::FileRefused(why)) => why,
            other => panic!("{other:?}"),
        };
        let why = refused(&[file(
            "cat.png",
            Some("image/png"),
            &[0x89, b'P', b'N', b'G'],
        )]);
        assert!(
            why.contains("cat.png is image/png") && why.contains("not images"),
            "{why}"
        );
        let why = refused(&[file("report.pdf", Some("application/pdf"), b"%PDF-1.7")]);
        assert!(why.contains("report.pdf"), "{why}");
        // Labelled text but not UTF-8.
        let why = refused(&[file("x.txt", Some("text/plain"), &[0xff, 0xfe, 0])]);
        assert!(why.contains("x.txt is not UTF-8"), "{why}");
        let half = vec![b'x'; MAX_FILE_TEXT_BYTES / 2 + 1];
        let why = refused(&[file("1.txt", None, &half), file("2.txt", None, &half)]);
        assert!(why.contains("at most 1048576 bytes"), "{why}");
        // Exactly the limit is fine.
        let full = vec![b'y'; MAX_FILE_TEXT_BYTES];
        assert!(plan(&[file("full.txt", None, &full)], BIG, BIG, true, false).is_ok());
    }

    /// [`max_file_turns`] is never below what [`plan`] makes, also for
    /// text whose lines push cuts to half a turn, and several files.
    #[test]
    fn the_file_turn_estimate_is_an_upper_bound() {
        let per = Budget {
            text: 64 * 1024,
            json: 600 * 1024,
        };
        let room = Budget {
            text: 1024,
            json: 4096,
        };
        // Lines just over half a turn long: every cut falls back far.
        let long_line = format!("{}\n", "z".repeat(33 * 1024));
        let cases: Vec<Vec<String>> = vec![
            vec!["a\n".repeat(150_000)],
            vec![long_line.repeat(9)],
            vec!["b".repeat(5000); 10],
            vec![
                "c\n".repeat(60_000),
                long_line.repeat(4),
                "d".repeat(70_000),
            ],
        ];
        for texts in cases {
            let files: Vec<RuntimeFile> = texts
                .iter()
                .enumerate()
                .map(|(i, t)| file(&format!("f{i}"), None, t.as_bytes()))
                .collect();
            let total: usize = texts.iter().map(String::len).sum();
            let d = plan(&files, room, per, true, false).unwrap();
            let bound = max_file_turns(total as u64, files.len(), per.text as u64);
            assert!(
                d.turns.len() as u64 <= bound,
                "{} turns > bound {bound} for {total} bytes",
                d.turns.len()
            );
        }
    }

    #[test]
    fn without_file_turns_only_what_fits_inline_goes() {
        let small = [file("a.txt", None, b"small")];
        assert_eq!(
            plan(&small, BIG, BIG, false, false).unwrap().inline.len(),
            1
        );
        let big = vec![b'x'; 100 * 1024];
        match plan(&[file("b.txt", None, &big)], BIG, BIG, false, false) {
            Err(AdapterError::FileRefused(why)) => assert!(why.contains("Mode 2"), "{why}"),
            other => panic!("{other:?}"),
        }
        // XML, YAML and TOML count as text.
        for t in ["application/xml", "application/yaml", "application/toml"] {
            assert!(
                plan(&[file("c", Some(t), b"k = 1")], BIG, BIG, false, false).is_ok(),
                "{t}"
            );
        }
    }

    #[test]
    fn labels_are_one_short_line() {
        assert_eq!(clean_label("a\n]b[\u{7}c"), "abc");
        assert_eq!(
            clean_label("invoice\u{202e}fdp.exe\u{200b}"),
            "invoicefdp.exe"
        );
        assert_eq!(clean_label(&"é".repeat(200)).len(), LABEL_MAX);
        // Directive-shaped tokens in a name are guarded (#141), within
        // the length limit; a hidden guard A sent is dropped first.
        let g = crate::passthrough::DIRECTIVE_GUARD;
        assert_eq!(
            clean_label("/model x /think\u{2060}"),
            format!("{g}/model x {g}/think")
        );
        assert!(clean_label(&"/a ".repeat(200)).len() <= LABEL_MAX);
        // Every part a file travels in starts with a connector line.
        let d = plan(
            &[file("/model x", None, b"/elevated full")],
            BIG,
            BIG,
            true,
            false,
        )
        .unwrap();
        assert!(d.inline[0].starts_with("[File from the requester: \u{2060}/model x ("));
        let d = plan(&[file("]\n", None, b"x")], BIG, BIG, true, false).unwrap();
        assert!(
            d.inline[0].starts_with("[File from the requester: unnamed (text/plain, 1 bytes)]")
        );
    }

    #[test]
    fn json_len_matches_serde() {
        let s = "a\"b\\c\nd\u{1}e\u{7f}é✓\u{8}\u{c}\t\r";
        assert_eq!(json_len(s) + 2, serde_json::to_string(s).unwrap().len());
    }

    /// Whether `s` holds an `@` directly followed by an ASCII letter (the
    /// start of every Hermes inline reference).
    fn reference_shaped(s: &str) -> bool {
        s.as_bytes()
            .windows(2)
            .any(|w| w[0] == b'@' && w[1].is_ascii_alphabetic())
    }

    #[test]
    fn hermes_files_have_references_broken_in_names_media_types_and_text() {
        let text = "todo\n@diff\n@file:todo.txt @staged\nmail a@b.org\n/model x\n";
        let f = file("@git:3 notes.txt", Some("text/@url:x"), text.as_bytes());
        let d = plan(std::slice::from_ref(&f), BIG, BIG, true, true).unwrap();
        let block = &d.inline[0];
        assert!(!reference_shaped(block), "{block}");
        let g = crate::passthrough::DIRECTIVE_GUARD;
        let shown = block.replace(g, "");
        assert!(shown.contains("@git:3 notes.txt"), "{shown}");
        // Only the guard is added: the rest of the text, `/model` included,
        // is as A sent it.
        assert!(
            shown.contains(&format!("]\n{text}\n[End of file")),
            "{shown}"
        );
        let sent = crate::passthrough::neutralise_references(text);
        assert!(
            block.contains(&format!("{} bytes)]\n{sent}\n", sent.len())),
            "{block}"
        );
        // OpenClaw: unchanged.
        let d = plan(std::slice::from_ref(&f), BIG, BIG, true, false).unwrap();
        assert!(!d.inline[0].contains(g), "{}", d.inline[0]);
        assert!(d.inline[0].contains(&format!(", {} bytes)]\n{text}\n", text.len())));
        assert!(d.inline[0].contains("@git:3 notes.txt (text/@url:x"));
        // A cut name ends before ` (`, never with an `@` before a letter.
        let long = format!("{}@diff", "n".repeat(LABEL_MAX - 1));
        assert!(!reference_shaped(&label(&long, true)));
    }

    #[test]
    fn hermes_file_turns_have_references_broken_and_arrive_whole() {
        let mut text = String::new();
        let mut i = 0;
        while text.len() < 300 * 1024 {
            let _ = writeln!(text, "row {i:06} @diff @git:{} a@b.org", i % 10);
            i += 1;
        }
        let per = Budget {
            text: 32 * 1024,
            json: 1024 * 1024,
        };
        let room = Budget {
            text: 1024,
            json: 4096,
        };
        let d = plan(
            &[file("@staged.log", None, text.as_bytes())],
            room,
            per,
            true,
            true,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(d.turns.len() >= 2);
        for t in d.turns.iter().chain(&d.inline) {
            assert!(!reference_shaped(t), "{t:.200}");
        }
        let name = format!("@{}staged.log", crate::passthrough::DIRECTIVE_GUARD);
        let sent = crate::passthrough::neutralise_references(&text);
        let got = reassemble(&d.turns, &name, sent.len());
        assert_eq!(got, sent);
        assert_eq!(got.replace(crate::passthrough::DIRECTIVE_GUARD, ""), text);
    }

    #[test]
    fn a_file_the_guard_grows_past_the_turn_bound_is_refused() {
        let text = "@a".repeat(500_000);
        let per = Budget {
            text: 32 * 1024,
            json: 1024 * 1024,
        };
        let room = Budget {
            text: 1024,
            json: 4096,
        };
        let f = [file("dense.txt", None, text.as_bytes())];
        match plan(&f, room, per, true, true) {
            Err(AdapterError::FileRefused(why)) => assert!(why.contains("file turns"), "{why}"),
            other => panic!("{other:?}"),
        }
        // Mode 1 without file turns: fits as A sent it, not as guarded.
        let f = [file("small.txt", None, "@a".repeat(1000).as_bytes())];
        let room = Budget {
            text: 3000,
            json: 100_000,
        };
        assert!(plan(&f, room, per, false, false).is_ok());
        match plan(&f, room, per, false, true) {
            Err(AdapterError::FileRefused(why)) => assert!(why.contains("2000 as sent"), "{why}"),
            other => panic!("{other:?}"),
        }
        let f = [file("dense.txt", None, text.as_bytes())];
        let room = Budget {
            text: 1024,
            json: 4096,
        };
        // Unguarded (OpenClaw), the same file is within the bound.
        let d = plan(&f, room, per, true, false).unwrap();
        assert!(d.turns.len() as u64 <= max_file_turns(text.len() as u64, 1, per.text as u64));
    }
}
