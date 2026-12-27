//! A2A pass-through, both ways, by allowlist.
//!
//! - **A → runtime** ([`rebuild_for_runtime`]): the message the runtime sees
//!   is rebuilt field by field: `ROLE_USER`, a connector-minted `messageId`,
//!   the connector-minted runtime context, and only the `text` and `data`
//!   of A's parts, each text part framed and its directive-shaped tokens
//!   neutralised ([`frame_peer_text`], [`neutralise_data`]; threat model
//!   RT-13, #141). A's `metadata`, `extensions`, `taskId`,
//!   `referenceTaskIds` and part metadata (blob keys) never reach the
//!   runtime, and neither does anything in `configuration` except
//!   `acceptedOutputModes` (threat model RT-10, CN-5). Blob parts become
//!   [`Attachment`]s for the adapter to hand over its own way.
//! - **Runtime → A** ([`sanitize_artifacts`], [`sanitize_message`]): only
//!   parts, role, artifact IDs and names, file names and media types are
//!   copied; runtime `metadata`, `extensions` and descriptions are dropped
//!   (CN-6). [`limit_inline`] then moves raw bytes and oversized text to
//!   blobs.

use base64::Engine;
use batonly_core::a2a::{Artifact, Message, Part, Role};

use crate::blob::{BlobError, BlobRef, BlobStore};
use crate::store::Attachment;

/// Inline result text per event from B, summed over a task's artifacts in
/// one event ([envelope.md § Size
/// limits](../../../docs/protocol/envelope.md#size-limits)), 128 KiB,
/// measured as the text is sealed (JSON-escaped), not as raw text.
pub const MAX_INLINE_RESULT_BYTES: usize = 128 * 1024;

/// The longest artifact ID copied from a runtime, bytes; a longer one is
/// replaced by `result-<n>` (connector-NEW-2).
pub const MAX_RESULT_ID_BYTES: usize = 128;
/// The longest artifact or file name copied from a runtime, bytes; a
/// longer one is cut, ending in `…`.
pub const MAX_RESULT_LABEL_BYTES: usize = 256;
/// The longest media type copied from a runtime, bytes (RFC 6838's limit);
/// a longer one is dropped.
pub const MAX_RESULT_MEDIA_TYPE_BYTES: usize = 127;
/// The most artifacts copied from one runtime result.
pub const MAX_RESULT_ARTIFACTS: usize = 32;
/// The most parts copied from one runtime result (all artifacts together)
/// or one runtime message.
pub const MAX_RESULT_PARTS: usize = 64;
/// The largest a task's artifacts may be as JSON, so that the whole task
/// (its final event, and the answer to A's `GetTask`) fits one envelope
/// ([`batonly_core::envelope::MAX_PLAINTEXT_BYTES`]) with its status,
/// metadata and framing.
pub const MAX_RESULT_JSON_BYTES: usize = 200 * 1024;
/// The ID of the artifact that says parts of a result were left out
/// ([`left_out_note`]).
pub const LEFT_OUT_ARTIFACT_ID: &str = "batonly-left-out";
/// Room kept under [`MAX_RESULT_JSON_BYTES`] for [`left_out_note`].
const LEFT_OUT_NOTE_BYTES: usize = 512;

/// Why A's message cannot be passed on.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InputError {
    /// A part has no content, or more than one content field.
    #[error("part {0} must have exactly one of text, raw, url or data")]
    BadPart(usize),
    /// A `url` part that is not a valid `batonly-blob:` reference. Arbitrary
    /// URLs are refused: the runtime would fetch them from B's machine.
    #[error("part {0}: only batonly-blob: references are accepted as files")]
    ForeignUrl(usize),
    /// A `raw` part (files go as blobs).
    #[error("part {0}: raw parts are not accepted; send files as blobs")]
    Raw(usize),
    /// The message has no text or data for the runtime.
    #[error("the message has no text")]
    NoText,
}

/// Rebuild A's `message` for the runtime. Returns the runtime message and
/// A's files by reference. Every path A's text takes to a runtime (a new
/// task, a follow-up in the same context, an answer to a question, a
/// resubmission) goes through here, so every text part arrives framed
/// ([`frame_peer_text`]) and every data part neutralised
/// ([`neutralise_data`]). A's files are framed by the adapters
/// ([`crate::runtime::files`]).
///
/// # Errors
///
/// [`InputError`] for parts the connector does not pass on.
pub fn rebuild_for_runtime(
    message: &Message,
    runtime_context_id: &str,
    runtime_message_id: String,
) -> Result<(Message, Vec<Attachment>), InputError> {
    let mut parts = Vec::new();
    let mut files = Vec::new();
    for (i, p) in message.parts.iter().enumerate() {
        if p.content_fields() != 1 {
            return Err(InputError::BadPart(i));
        }
        if let Some(t) = &p.text {
            parts.push(Part::text(frame_peer_text(t)));
        } else if let Some(d) = &p.data {
            parts.push(Part {
                data: Some(neutralise_data(d)),
                ..Part::default()
            });
        } else if p.raw.is_some() {
            return Err(InputError::Raw(i));
        } else {
            let blob = BlobRef::from_part(p).ok_or(InputError::ForeignUrl(i))?;
            files.push(Attachment {
                blob,
                filename: p.filename.clone(),
                media_type: p.media_type.clone(),
            });
        }
    }
    if parts.is_empty() && files.is_empty() {
        return Err(InputError::NoText);
    }
    Ok((
        Message {
            message_id: runtime_message_id,
            context_id: Some(runtime_context_id.to_owned()),
            task_id: None,
            role: Role::User,
            parts,
            metadata: None,
            extensions: Vec::new(),
            reference_task_ids: Vec::new(),
        },
        files,
    ))
}

/// Inline bytes of `message` as the runtime gets it, framed and guarded
/// ([`rebuild_for_runtime`]): what the runtime's message limit
/// ([`crate::runtime::AdapterCapabilities::max_inline_text_bytes`]) is
/// checked against. The guard adds up to 3 bytes per `/`, so a message
/// within A's 32 KiB can come out larger than OpenClaw takes. 0 for a
/// message the connector would not pass on.
#[must_use]
pub fn runtime_inline_bytes(message: &Message) -> usize {
    rebuild_for_runtime(message, "", String::new()).map_or(0, |(m, _)| m.inline_bytes())
}

/// The line the connector puts before A's text when A's task names a
/// skill (#427): `[Batonly] The requester chose skill <id>.`, so the shared
/// agent can pick that skill's instructions. Only for an ID of ASCII
/// letters, digits, `.`, `_` and `-` (at most 64): nothing A writes there can
/// start a command or a directive. `None` otherwise.
#[must_use]
pub fn chosen_skill_line(skill_id: &str) -> Option<String> {
    let ok = !skill_id.is_empty()
        && skill_id.len() <= 64
        && skill_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    ok.then(|| format!("{CHOSEN_SKILL_PREFIX}{skill_id}."))
}

/// The start of [`chosen_skill_line`].
pub const CHOSEN_SKILL_PREFIX: &str = "[Batonly] The requester chose skill ";

/// The line the connector puts before each of A's text parts. It tells
/// B's agent who wrote what follows (OpenClaw adds no untrusted-input
/// framing of its own, #72), and it means no part starts with `/`, which
/// both runtimes read as a command at the start of a message. A fixed
/// text, not A's name: names are chosen by A. A hint to the model, not a
/// boundary: A can write the same line in its own text (prompt injection,
/// threat model R13).
pub const PEER_TEXT_HEADER: &str = "[Message from the requester]";

/// U+2060 WORD JOINER: invisible, and not whitespace to JavaScript or to
/// Rust, so a `/` right after it does not start a directive token.
pub const DIRECTIVE_GUARD: char = '\u{2060}';

/// One of A's text parts as the runtime gets it: [`PEER_TEXT_HEADER`], a
/// newline, then the text with [`neutralise_directives`] applied.
#[must_use]
pub fn frame_peer_text(text: &str) -> String {
    format!("{PEER_TEXT_HEADER}\n{}", neutralise_directives(text))
}

/// Put [`DIRECTIVE_GUARD`] before every `/` that could start an OpenClaw
/// directive or command token.
///
/// OpenClaw's parsers (2026.11.3, `dist/get-reply-*.mjs`:
/// `MODEL_DIRECTIVE_PATTERN`, the model-alias pattern, the level, exec,
/// queue and status extractors) all match `(?<!\S)\/<name>(?=$|\s|:)`,
/// case-insensitively, anywhere in the text: at the start, on any line, or
/// mid-line after whitespace. A model alias is any string B configured, so
/// the names cannot be listed. The guard therefore goes before every `/`
/// that is at the start of the text or after whitespace and is followed by
/// a character that is not whitespace (`/tmp` and `/etc/hosts` included).
/// A `/` inside a word (`and/or`, `https://`, `1/2`) is left as it is: it
/// cannot match.
///
/// "Whitespace" is the union of JavaScript's `\s` and Rust's
/// [`char::is_whitespace`] (only JavaScript counts U+FEFF, only Rust
/// U+0085), so the guard is never missing where OpenClaw sees a token
/// boundary.
#[must_use]
pub fn neutralise_directives(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev: Option<char> = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '/'
            && prev.is_none_or(token_space)
            && chars.peek().is_some_and(|&n| !token_space(n))
        {
            out.push(DIRECTIVE_GUARD);
        }
        out.push(c);
        prev = Some(c);
    }
    out
}

/// Whitespace to JavaScript's `\s` or to Rust.
fn token_space(c: char) -> bool {
    c.is_whitespace() || c == '\u{feff}'
}

/// A data part as the runtime gets it: every string in it, keys included,
/// with [`neutralise_directives`] applied. OpenClaw gives a data part to
/// the model as its JSON text, joined to the text parts.
#[must_use]
pub fn neutralise_data(v: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match v {
        Value::String(s) => Value::String(neutralise_directives(s)),
        Value::Array(a) => Value::Array(a.iter().map(neutralise_data).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, v)| (neutralise_directives(k), neutralise_data(v)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Put [`DIRECTIVE_GUARD`] after every `@` that is directly followed by an
/// ASCII letter, in text that goes to Hermes.
///
/// Hermes gives `@` followed by a name a meaning of its own in inbound
/// text (`b5f15a6`, `agent/context_references.py`); requester text must
/// reach it inert, as plain text. Every such token is an ASCII `@` and an
/// ASCII letter (Hermes's patterns are ASCII and case-sensitive), so the
/// guard goes between them, whatever comes before the `@` (Hermes's rule
/// for that character uses Python's `\w`, which differs from Rust's). A
/// look-alike `@` (U+FF20) or a non-ASCII letter after it is left as it
/// is.
///
/// The guard is the same invisible U+2060 WORD JOINER as for directives:
/// Hermes keeps it, the model reads `@\u{2060}name` as `@name`, and B's
/// approval view shows it as a hidden character. It is added only on the
/// way to Hermes; [`restore_references`] takes it out of what Hermes sends
/// back. An e-mail address gets it too.
///
/// The Hermes adapter applies this to A's text and data parts, file names
/// and media types, and file text; the OpenClaw adapter does not.
#[must_use]
pub fn neutralise_references(text: &str) -> std::borrow::Cow<'_, str> {
    if !could_start_reference(text) {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 6);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(c);
        if c == '@' && chars.peek().is_some_and(char::is_ascii_alphabetic) {
            out.push(DIRECTIVE_GUARD);
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Whether `text` holds an `@` directly followed by an ASCII letter.
fn could_start_reference(text: &str) -> bool {
    text.as_bytes()
        .windows(2)
        .any(|w| w[0] == b'@' && w[1].is_ascii_alphabetic())
}

/// Text from Hermes as A gets it: every [`DIRECTIVE_GUARD`] that directly
/// follows an `@` removed. The model may copy the guard
/// [`neutralise_references`] added (`@\u{2060}decorator`,
/// `a@\u{2060}example.org`) into its reply; A should get `@decorator`.
#[must_use]
pub fn restore_references(text: &str) -> std::borrow::Cow<'_, str> {
    let pair = format!("@{DIRECTIVE_GUARD}");
    if !text.contains(&pair) {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = text.to_owned();
    while out.contains(&pair) {
        out = out.replace(&pair, "@");
    }
    std::borrow::Cow::Owned(out)
}

/// The most line breaks one run of whitespace keeps in text that goes to
/// Hermes ([`bound_blank_runs`]): at most seven blank lines in a row.
pub const HERMES_LINE_BREAKS_KEPT: usize = 8;

/// Whitespace for [`bound_blank_runs`]: every Unicode white space
/// character, and the four separators U+001C to U+001F.
fn hermes_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

/// `text` with no run of whitespace holding more than
/// [`HERMES_LINE_BREAKS_KEPT`] line breaks (audit HM-09), for text that goes to
/// Hermes.
///
/// A run over the bound keeps its first [`HERMES_LINE_BREAKS_KEPT`] line
/// breaks, with the spaces before and between them, and the spaces after
/// its last line break (the next line's indentation); the line breaks in
/// between, and the blank or whitespace-only lines they end, are dropped.
/// So a long gap between two paragraphs becomes a gap of seven blank
/// lines: nothing that draws is removed, no two lines are joined, and
/// runs of spaces or tabs within a line are never touched. Text without
/// such a run comes back as it is.
#[must_use]
pub fn bound_blank_runs(text: &str) -> std::borrow::Cow<'_, str> {
    let over = {
        let mut breaks = 0usize;
        text.chars().any(|c| {
            if c == '\n' {
                breaks += 1;
            } else if !hermes_space(c) {
                breaks = 0;
            }
            breaks > HERMES_LINE_BREAKS_KEPT
        })
    };
    if !over {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    // Line breaks kept in the current run, and the spaces seen since the
    // bound was reached: dropped if another line break follows, kept if
    // the run ends there.
    let mut breaks = 0usize;
    let mut held = String::new();
    for c in text.chars() {
        if !hermes_space(c) {
            out.push_str(&held);
            held.clear();
            breaks = 0;
            out.push(c);
        } else if c == '\n' {
            if breaks < HERMES_LINE_BREAKS_KEPT {
                breaks += 1;
                out.push(c);
            } else {
                held.clear();
            }
        } else if breaks < HERMES_LINE_BREAKS_KEPT {
            out.push(c);
        } else {
            held.push(c);
        }
    }
    out.push_str(&held);
    std::borrow::Cow::Owned(out)
}

/// One of A's strings as Hermes gets it: its long blank runs bounded
/// ([`bound_blank_runs`]), then the `@` guard
/// ([`neutralise_references`]). The Hermes adapter applies it to A's text
/// and data parts and to file text.
#[must_use]
pub fn hermes_text(text: &str) -> std::borrow::Cow<'_, str> {
    match bound_blank_runs(text) {
        std::borrow::Cow::Borrowed(t) => neutralise_references(t),
        std::borrow::Cow::Owned(t) => {
            std::borrow::Cow::Owned(neutralise_references(&t).into_owned())
        }
    }
}

/// Why a data part cannot be passed to Hermes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a data part has two keys that are the same once guarded: {0:?}")]
pub struct KeyCollision(pub String);

/// A data part as Hermes gets it: every string in it, keys included, with
/// [`neutralise_references`] applied (Hermes gives a data part to the
/// model as its JSON text, joined to the text parts).
///
/// # Errors
///
/// [`KeyCollision`] when two keys of one object are equal after the guard
/// (`"@a"` and `"@\u{2060}a"`): one would be dropped otherwise.
pub fn neutralise_references_data(
    v: &serde_json::Value,
) -> Result<serde_json::Value, KeyCollision> {
    map_strings(v, &neutralise_references)
}

/// A data part as Hermes gets it: every string in it, keys included, as
/// [`hermes_text`] gives it.
///
/// # Errors
///
/// [`KeyCollision`] when two keys of one object are equal afterwards: one
/// would be dropped otherwise.
pub fn hermes_data(v: &serde_json::Value) -> Result<serde_json::Value, KeyCollision> {
    map_strings(v, &hermes_text)
}

/// `v` with `f` applied to every string in it, keys included.
fn map_strings(
    v: &serde_json::Value,
    f: &dyn Fn(&str) -> std::borrow::Cow<'_, str>,
) -> Result<serde_json::Value, KeyCollision> {
    use serde_json::Value;
    Ok(match v {
        Value::String(s) => Value::String(f(s).into_owned()),
        Value::Array(a) => Value::Array(
            a.iter()
                .map(|v| map_strings(v, f))
                .collect::<Result<_, _>>()?,
        ),
        Value::Object(o) => {
            let mut out = serde_json::Map::new();
            for (k, v) in o {
                let k = f(k).into_owned();
                if out.contains_key(&k) {
                    return Err(KeyCollision(k));
                }
                out.insert(k, map_strings(v, f)?);
            }
            Value::Object(out)
        }
        other => other.clone(),
    })
}

/// `s` with every control character replaced by U+FFFD: one escapes to six
/// bytes in JSON, so a name of them would count six times its length.
fn without_controls(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

/// `s` without control characters ([`without_controls`]), at most `max`
/// bytes: cut at a character boundary and ended with `…` when it is
/// longer.
fn bounded_label(s: &str, max: usize) -> String {
    let s = without_controls(s);
    if s.len() <= max {
        return s;
    }
    let mut end = max.saturating_sub('…'.len_utf8());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

fn sanitize_part(p: &Part) -> Option<Part> {
    let base = Part {
        filename: p
            .filename
            .as_deref()
            .map(|f| bounded_label(f, MAX_RESULT_LABEL_BYTES)),
        media_type: p
            .media_type
            .as_deref()
            .map(without_controls)
            .filter(|m| m.len() <= MAX_RESULT_MEDIA_TYPE_BYTES),
        ..Part::default()
    };
    if let Some(t) = &p.text {
        Some(Part {
            text: Some(t.clone()),
            ..base
        })
    } else if let Some(d) = &p.data {
        Some(Part {
            data: Some(d.clone()),
            ..base
        })
    } else {
        // Runtime URLs point at B's machine or carry its details, so they
        // are dropped (spec question in the PR). Raw bytes are kept here and
        // moved to a blob by `limit_inline`.
        p.raw.as_ref().map(|r| Part {
            raw: Some(r.clone()),
            ..base
        })
    }
}

/// Copy only what A may see from runtime artifacts, bounded
/// (connector-NEW-2): at most [`MAX_RESULT_ARTIFACTS`] artifacts and
/// [`MAX_RESULT_PARTS`] parts in all, IDs, names, file names and media
/// types at most [`MAX_RESULT_ID_BYTES`], [`MAX_RESULT_LABEL_BYTES`] and
/// [`MAX_RESULT_MEDIA_TYPE_BYTES`]. Returns them and how many parts were
/// left out (an artifact left out counts its parts, at least one).
#[must_use]
pub fn bound_artifacts(artifacts: &[Artifact]) -> (Vec<Artifact>, usize) {
    let mut out = Vec::new();
    let mut parts_left = MAX_RESULT_PARTS;
    let mut left_out = 0;
    for (i, a) in artifacts.iter().enumerate() {
        let parts: Vec<Part> = a.parts.iter().filter_map(sanitize_part).collect();
        if out.len() == MAX_RESULT_ARTIFACTS || parts_left == 0 {
            left_out += parts.len().max(1);
            continue;
        }
        let keep = parts.len().min(parts_left);
        left_out += parts.len() - keep;
        parts_left -= keep;
        out.push(Artifact {
            artifact_id: if a.artifact_id.len() <= MAX_RESULT_ID_BYTES
                && !a.artifact_id.chars().any(char::is_control)
                && !connector_artifact_id(&a.artifact_id)
            {
                a.artifact_id.clone()
            } else {
                format!("result-{i}")
            },
            name: a
                .name
                .as_deref()
                .map(|n| bounded_label(n, MAX_RESULT_LABEL_BYTES)),
            description: None,
            parts: parts.into_iter().take(keep).collect(),
            metadata: None,
            extensions: Vec::new(),
        });
    }
    (out, left_out)
}

/// Whether `id` is one the connector gives artifacts itself
/// ([`LEFT_OUT_ARTIFACT_ID`], `result-<n>`): a runtime artifact with one is
/// renamed `result-<its index>`, so every such ID in a result is the
/// connector's and none repeats.
fn connector_artifact_id(id: &str) -> bool {
    id == LEFT_OUT_ARTIFACT_ID
        || id
            .strip_prefix("result-")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The text part that says `n` parts of a result or a message (`what`)
/// were left out, with `n` under [`batonly_core::a2a::TASK_EXTENSION`]
/// `left_out`, which [`left_out_count`] reads back (a runtime's parts never
/// carry metadata: it is dropped when they are copied).
fn left_out_part(n: usize, what: &str) -> Part {
    let mut ext = serde_json::Map::new();
    ext.insert("left_out".into(), serde_json::Value::from(n));
    let mut meta = serde_json::Map::new();
    meta.insert(
        batonly_core::a2a::TASK_EXTENSION.into(),
        serde_json::Value::Object(ext),
    );
    Part {
        metadata: Some(meta),
        ..Part::text(format!(
            "{n} part(s) of this {what} were left out: the {what} was larger than B's connector sends in one message."
        ))
    }
}

/// The count of a [`left_out_part`], if `p` is one.
fn left_out_count(p: &Part) -> Option<usize> {
    p.batonly_metadata()?
        .get("left_out")?
        .as_u64()
        .and_then(|n| usize::try_from(n).ok())
}

/// Whether `a` is a [`left_out_note`]: it has the note's ID and every part
/// of it (at least one) carries the count. The ID alone does not make one:
/// an artifact stored under it before runtime IDs were renamed
/// ([`connector_artifact_id`]) is a result like any other, measured and cut
/// with the rest.
fn is_left_out_note(a: &Artifact) -> bool {
    a.artifact_id == LEFT_OUT_ARTIFACT_ID
        && !a.parts.is_empty()
        && a.parts.iter().all(|p| left_out_count(p).is_some())
}

/// [`bound_artifacts`], with [`left_out_note`] at the end when something
/// was left out.
#[must_use]
pub fn sanitize_artifacts(artifacts: &[Artifact]) -> Vec<Artifact> {
    let (mut out, left_out) = bound_artifacts(artifacts);
    if left_out > 0 {
        out.push(left_out_note(left_out));
    }
    out
}

/// The artifact that tells A `n` parts of the result were left out.
#[must_use]
pub fn left_out_note(n: usize) -> Artifact {
    Artifact {
        artifact_id: LEFT_OUT_ARTIFACT_ID.to_owned(),
        name: Some("left out".to_owned()),
        description: None,
        parts: vec![left_out_part(n, "result")],
        metadata: None,
        extensions: Vec::new(),
    }
}

/// The JSON size of `artifacts` as they are sealed.
fn json_len<T: serde::Serialize + ?Sized>(v: &T) -> usize {
    serde_json::to_vec(v).map_or(usize::MAX, |b| b.len())
}

/// Make `artifacts` fit [`MAX_RESULT_JSON_BYTES`] (connector-NEW-2), with
/// `left_out` parts already left out before ([`bound_artifacts`]): parts
/// are dropped from the end, an artifact left without parts with them,
/// and [`left_out_note`] at the end says how many in all. An existing note
/// ([`is_left_out_note`]: the ID and the count, not the ID alone) is set
/// aside before measuring and put back unchanged when nothing more is left
/// out, so cutting a result again (`GetTask`) gives the same result. Returns how many parts were dropped now and the blobs those
/// parts referenced (the caller deletes the ones it uploaded). Call it
/// after [`limit_inline`].
pub fn fit_result(artifacts: &mut Vec<Artifact>, left_out: usize) -> (usize, Vec<BlobRef>) {
    let (notes, rest): (Vec<Artifact>, Vec<Artifact>) = std::mem::take(artifacts)
        .into_iter()
        .partition(is_left_out_note);
    *artifacts = rest;
    let before: usize = notes
        .iter()
        .flat_map(|a| a.parts.iter())
        .filter_map(left_out_count)
        .sum();
    let (dropped, blobs) = cut_artifacts(artifacts);
    if dropped == 0 && left_out == 0 {
        artifacts.extend(notes);
    } else {
        artifacts.push(left_out_note(before + left_out + dropped));
    }
    (dropped, blobs)
}

/// [`fit_result`]'s cut, notes aside: under [`MAX_RESULT_JSON_BYTES`] less
/// room for one note.
fn cut_artifacts(artifacts: &mut Vec<Artifact>) -> (usize, Vec<BlobRef>) {
    let budget = MAX_RESULT_JSON_BYTES - LEFT_OUT_NOTE_BYTES;
    let mut dropped = 0;
    let mut blobs = Vec::new();
    loop {
        let mut total = json_len(&*artifacts);
        if total <= budget {
            return (dropped, blobs);
        }
        // Drop by estimate (each part's JSON and its comma), then measure
        // again: the estimate never undercounts by more than a few bytes.
        while total > budget {
            let Some(a) = artifacts.last_mut() else {
                return (dropped, blobs);
            };
            if let Some(p) = a.parts.pop() {
                total = total.saturating_sub(json_len(&p) + 1);
                dropped += 1;
                blobs.extend(BlobRef::from_part(&p));
            } else {
                let a = artifacts.pop();
                total = total.saturating_sub(a.map_or(0, |a| json_len(&a) + 1));
            }
        }
        artifacts.retain(|a| !a.parts.is_empty());
    }
}

/// Make the status message `m` at most `budget` bytes of JSON (with room
/// for a note) (connector-NEW-2): parts are dropped from its end and a last
/// text part says how many. Returns how many were dropped and the blobs
/// those parts referenced. Call it after [`limit_message`].
pub fn fit_message(m: &mut Message, budget: usize) -> (usize, Vec<BlobRef>) {
    // An earlier note is set aside and put back unchanged when nothing more
    // is left out, as for results.
    let (notes, rest): (Vec<Part>, Vec<Part>) = std::mem::take(&mut m.parts)
        .into_iter()
        .partition(|p| left_out_count(p).is_some());
    m.parts = rest;
    let before: usize = notes.iter().filter_map(left_out_count).sum();
    let budget = budget.saturating_sub(LEFT_OUT_NOTE_BYTES);
    let mut dropped = 0;
    let mut blobs = Vec::new();
    let mut total = json_len(&*m);
    while total > budget {
        let Some(p) = m.parts.pop() else {
            break;
        };
        total = total.saturating_sub(json_len(&p) + 1);
        dropped += 1;
        blobs.extend(BlobRef::from_part(&p));
        if total <= budget {
            total = json_len(&*m);
        }
    }
    if dropped == 0 {
        m.parts.extend(notes);
    } else {
        m.parts.push(left_out_part(before + dropped, "message"));
    }
    (dropped, blobs)
}

/// Make `task` fit one envelope as A reads it (`GetTask`, `ListTasks`),
/// whatever an earlier version stored (connector-NEW-2): its artifacts to
/// [`MAX_RESULT_JSON_BYTES`] ([`fit_result`]), its status message to what
/// is left of that. A task without artifacts leaves its message all of
/// it, nothing taken off for the empty list: that is the budget the
/// message's own event was cut to ([`fit_message`] with
/// [`MAX_RESULT_JSON_BYTES`]), so `GetTask` gives the message exactly as
/// the event did.
pub fn fit_task(task: &mut batonly_core::a2a::Task) {
    fit_result(&mut task.artifacts, 0);
    if let Some(m) = task.status.message.as_mut() {
        let used = if task.artifacts.is_empty() {
            0
        } else {
            json_len(&task.artifacts)
        };
        fit_message(m, MAX_RESULT_JSON_BYTES.saturating_sub(used));
    }
}

/// Copy only what A may see from a runtime status message, as an agent
/// message with a connector-minted ID: at most [`MAX_RESULT_PARTS`] parts
/// (a last text part says how many were left out), names and media types
/// bounded as [`bound_artifacts`] bounds them.
#[must_use]
pub fn sanitize_message(m: &Message, message_id: String) -> Message {
    let mut parts: Vec<Part> = m.parts.iter().filter_map(sanitize_part).collect();
    if parts.len() > MAX_RESULT_PARTS {
        let n = parts.len() - (MAX_RESULT_PARTS - 1);
        parts.truncate(MAX_RESULT_PARTS - 1);
        parts.push(left_out_part(n, "message"));
    }
    Message {
        message_id,
        context_id: None,
        task_id: None,
        role: Role::Agent,
        parts,
        metadata: None,
        extensions: Vec::new(),
        reference_task_ids: Vec::new(),
    }
}

/// The bytes `s` takes inside a JSON string (quotes not counted): what an
/// envelope carries, not the raw text. `"`, `\\` and the short-escaped
/// controls take two bytes, other controls six (`\u00XX`), as both
/// `serde_json` and JCS write them.
fn escaped_len(s: &str) -> usize {
    s.bytes()
        .map(|b| match b {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => 2,
            0..=0x1f => 6,
            _ => 1,
        })
        .sum()
}

/// A part's inline size as it will be sealed: escaped text, or the data's
/// JSON.
fn inline_size(p: &Part) -> usize {
    if let Some(t) = &p.text {
        escaped_len(t)
    } else if let Some(d) = &p.data {
        serde_json::to_vec(d).map_or(0, |v| v.len())
    } else {
        0
    }
}

/// Inline bytes in a set of parts: text, plus serialised data.
fn total_inline<'a>(parts: impl Iterator<Item = &'a Part>) -> usize {
    parts.map(inline_size).sum()
}

/// Make artifacts fit one event: every `raw` part becomes a blob, then the
/// largest inline text or data parts become blobs until the inline total is
/// at most `limit`. Returns the uploaded blobs.
///
/// # Errors
///
/// A blob upload failed.
pub async fn limit_inline(
    artifacts: &mut [Artifact],
    limit: usize,
    blobs: &dyn BlobStore,
) -> Result<Vec<BlobRef>, BlobError> {
    let mut uploaded = Vec::new();
    for a in artifacts.iter_mut() {
        for p in &mut a.parts {
            if let Some(raw) = p.raw.take() {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(raw.as_bytes())
                    .map_err(|_| BlobError::Integrity)?;
                let r = blobs.put(bytes).await?;
                *p = r.to_part(p.filename.take(), p.media_type.take());
                uploaded.push(r);
            }
        }
    }
    loop {
        let total = total_inline(artifacts.iter().flat_map(|a| a.parts.iter()));
        if total <= limit {
            return Ok(uploaded);
        }
        // The largest inline part goes first.
        let Some((ai, pi)) = artifacts
            .iter()
            .enumerate()
            .flat_map(|(ai, a)| a.parts.iter().enumerate().map(move |(pi, p)| (ai, pi, p)))
            .filter(|(_, _, p)| inline_size(p) > 0)
            .max_by_key(|(_, _, p)| inline_size(p))
            .map(|(ai, pi, _)| (ai, pi))
        else {
            return Ok(uploaded);
        };
        let name = artifacts[ai].name.clone();
        let p = &mut artifacts[ai].parts[pi];
        let (bytes, default_type, ext) = match (&p.text, &p.data) {
            (Some(t), _) => (t.clone().into_bytes(), "text/plain", "txt"),
            (_, Some(d)) => (
                serde_json::to_vec(d).unwrap_or_default(),
                "application/json",
                "json",
            ),
            _ => unreachable!("filtered to inline parts"),
        };
        let r = blobs.put(bytes).await?;
        let filename = p
            .filename
            .take()
            .or_else(|| Some(format!("{}.{ext}", name.as_deref().unwrap_or("result"))));
        let media = p
            .media_type
            .take()
            .or_else(|| Some(default_type.to_owned()));
        *p = r.to_part(filename, media);
        uploaded.push(r);
    }
}

/// [`limit_inline`] for a status message's parts.
///
/// # Errors
///
/// A blob upload failed.
pub async fn limit_message(
    m: &mut Message,
    limit: usize,
    blobs: &dyn BlobStore,
) -> Result<Vec<BlobRef>, BlobError> {
    let mut a = [Artifact {
        artifact_id: String::new(),
        name: Some("message".into()),
        description: None,
        parts: std::mem::take(&mut m.parts),
        metadata: None,
        extensions: Vec::new(),
    }];
    let r = limit_inline(&mut a, limit, blobs).await;
    let [a] = a;
    m.parts = a.parts;
    r
}

#[cfg(test)]
#[allow(clippy::assert_is_empty)]
mod tests {
    use super::*;
    use crate::blob::MemoryBlobStore;
    use crate::runtime::fake::text_artifact;
    use serde_json::json;

    fn msg(parts: Vec<Part>) -> Message {
        let mut meta = serde_json::Map::new();
        meta.insert("a".into(), json!("secret-ish"));
        Message {
            message_id: "a-msg".into(),
            context_id: Some("a-ctx".into()),
            task_id: Some("t".into()),
            role: Role::User,
            parts,
            metadata: Some(meta),
            extensions: vec!["https://example/ext".into()],
            reference_task_ids: vec!["old".into()],
        }
    }

    #[test]
    fn rebuild_keeps_only_allowlisted_fields() {
        let blobs = MemoryBlobStore::new();
        let r = blobs.insert(b"pdf");
        let mut text = Part::text("summarise");
        text.metadata = Some(serde_json::Map::from_iter([("x".into(), json!(1))]));
        let m = msg(vec![
            text,
            Part {
                data: Some(json!({"k": 1})),
                ..Part::default()
            },
            r.to_part(Some("r.pdf".into()), Some("application/pdf".into())),
        ]);
        let (out, files) = rebuild_for_runtime(&m, "rt-ctx", "rt-msg".into()).unwrap();
        assert_eq!(out.message_id, "rt-msg");
        assert_eq!(out.context_id.as_deref(), Some("rt-ctx"));
        assert!(out.task_id.is_none() && out.metadata.is_none());
        assert!(out.extensions.is_empty() && out.reference_task_ids.is_empty());
        assert_eq!(out.parts.len(), 2);
        assert!(out.parts.iter().all(|p| p.metadata.is_none()));
        let s = serde_json::to_string(&out).unwrap();
        assert!(!s.contains(&r.key) && !s.contains("a-ctx") && !s.contains("secret-ish"));
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].blob, r);
    }

    #[test]
    fn rebuild_refuses_foreign_urls_raw_and_empty() {
        let url = Part {
            url: Some("http://169.254.169.254/".into()),
            ..Part::default()
        };
        assert_eq!(
            rebuild_for_runtime(&msg(vec![url]), "c", "m".into()),
            Err(InputError::ForeignUrl(0))
        );
        let raw = Part {
            raw: Some("AAAA".into()),
            ..Part::default()
        };
        assert_eq!(
            rebuild_for_runtime(&msg(vec![raw]), "c", "m".into()),
            Err(InputError::Raw(0))
        );
        assert_eq!(
            rebuild_for_runtime(&msg(vec![Part::default()]), "c", "m".into()),
            Err(InputError::BadPart(0))
        );
        assert_eq!(
            rebuild_for_runtime(&msg(vec![]), "c", "m".into()),
            Err(InputError::NoText)
        );
    }

    /// Whether OpenClaw 2026.11.3 would find a directive or command token
    /// for some configured name: `(?<!\S)\/<name>(?=$|\s|:)` anywhere, with
    /// JavaScript's `\s`, where a model alias may be any non-empty string.
    fn openclaw_could_parse(text: &str) -> bool {
        let js_ws = |c: char| {
            matches!(
                c,
                '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
                    ..='\u{200a}'
                        | '\u{2028}'
                        | '\u{2029}'
                        | '\u{202f}'
                        | '\u{205f}'
                        | '\u{3000}'
                        | '\u{feff}'
            )
        };
        let chars: Vec<char> = text.chars().collect();
        (0..chars.len()).any(|i| {
            chars[i] == '/'
                && (i == 0 || js_ws(chars[i - 1]))
                && chars.get(i + 1).is_some_and(|&c| !js_ws(c))
        })
    }

    /// What the model reads: the text without the guard.
    fn shown(text: &str) -> String {
        text.replace(DIRECTIVE_GUARD, "")
    }

    #[test]
    fn the_chosen_skill_line_takes_plain_ids_only() {
        assert_eq!(
            chosen_skill_line("web-research").as_deref(),
            Some("[Batonly] The requester chose skill web-research.")
        );
        for bad in ["", "/model x", "a b", "a\nb", "x/y", &"a".repeat(65)] {
            assert_eq!(chosen_skill_line(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn every_text_part_is_framed_and_neutralised() {
        let m = msg(vec![
            Part::text("/model openrouter/anthropic/claude-opus\nhi"),
            Part {
                data: Some(json!({" /think": [" /elevated full", 1, {"k": "\t/queue steer"}]})),
                ..Part::default()
            },
            Part::text("ok\n/think high"),
        ]);
        let (out, _) = rebuild_for_runtime(&m, "c", "m".into()).unwrap();
        let h = format!("{PEER_TEXT_HEADER}\n");
        let t0 = out.parts[0].text.as_deref().unwrap();
        assert_eq!(
            t0,
            format!("{h}{DIRECTIVE_GUARD}/model openrouter/anthropic/claude-opus\nhi")
        );
        assert_eq!(
            out.parts[2].text.as_deref().unwrap(),
            format!("{h}ok\n{DIRECTIVE_GUARD}/think high")
        );
        // OpenClaw joins the parts with "\n", data parts as their JSON.
        let joined: Vec<String> = out
            .parts
            .iter()
            .map(|p| {
                p.text
                    .clone()
                    .unwrap_or_else(|| serde_json::to_string(p.data.as_ref().unwrap()).unwrap())
            })
            .collect();
        let joined = joined.join("\n");
        assert!(!joined.trim_start().starts_with('/'));
        assert!(!openclaw_could_parse(&joined), "{joined:?}");
        let d = serde_json::to_string(out.parts[1].data.as_ref().unwrap()).unwrap();
        assert_eq!(
            shown(&d),
            serde_json::to_string(m.parts[1].data.as_ref().unwrap()).unwrap()
        );
    }

    #[test]
    fn leading_whitespace_does_not_help() {
        // OpenClaw trims the start before its "slash command" check.
        let out = frame_peer_text("   \t/status");
        assert!(out.starts_with(PEER_TEXT_HEADER));
        assert!(!openclaw_could_parse(&out), "{out:?}");
    }

    #[test]
    fn directives_on_later_lines_and_mid_line() {
        for text in [
            "summarise this\n/model fake/fake-model --session\nthanks",
            "summarise this\r\n/think high",
            "please /elevated full then /queue steer",
            "x /verbose:on y /reasoning stream /exec host=gateway",
            "a\n  /fast on\n\t/trace on /status",
            "then /t high and /elev on and /v full",
            "MIXED /MoDeL fake/x /Think:high",
            "/opus-alias please",
            "an alias with a slash: /my/alias now",
            "/:odd",
        ] {
            assert!(openclaw_could_parse(text), "test oracle: {text:?}");
            let out = neutralise_directives(text);
            assert!(!openclaw_could_parse(&out), "{text:?} -> {out:?}");
            assert_eq!(shown(&out), text);
        }
    }

    #[test]
    fn slashes_inside_words_are_untouched() {
        for text in [
            "https://example.com/a/b and 1/2 and a / b",
            "and/or, w/o, km/h, ./src/main.rs",
            "end with /",
            "C:/Users/x",
            "",
        ] {
            assert_eq!(neutralise_directives(text), text);
        }
        // A path at the start of a token is guarded: it matches the
        // pattern of an alias B may have configured.
        assert_eq!(
            neutralise_directives("read /etc/hosts"),
            format!("read {DIRECTIVE_GUARD}/etc/hosts")
        );
    }

    #[test]
    fn unicode_whitespace_and_look_alikes() {
        // Whitespace OpenClaw honours as a boundary is guarded.
        for ws in [
            '\u{a0}', '\u{2003}', '\u{3000}', '\u{feff}', '\u{2028}', '\u{b}', '\u{85}',
        ] {
            let text = format!("x{ws}/model fake/y");
            let out = neutralise_directives(&text);
            assert!(!openclaw_could_parse(&out), "{ws:?}: {out:?}");
            assert_eq!(shown(&out), text);
        }
        // Not whitespace to JavaScript, and a full-width slash is not `/`:
        // OpenClaw does not parse these, so they pass as they are.
        for text in [
            "x\u{200b}/model fake/y",
            "\u{2060}/model fake/y",
            "／model fake/y",
        ] {
            assert!(!openclaw_could_parse(text), "test oracle: {text:?}");
            assert_eq!(neutralise_directives(text), text);
        }
        let text = "résumé — 東京 /think high ✓";
        let out = neutralise_directives(text);
        assert!(!openclaw_could_parse(&out));
        assert_eq!(shown(&out), text);
    }

    #[test]
    fn sanitize_drops_runtime_metadata_and_urls() {
        let mut a = text_artifact("r", "hello");
        a.description = Some("host=b-macbook".into());
        a.parts.push(Part {
            url: Some("http://127.0.0.1:18801/file".into()),
            ..Part::default()
        });
        let out = sanitize_artifacts(&[a]);
        let s = serde_json::to_string(&out).unwrap();
        assert!(!s.contains("b-macbook") && !s.contains("127.0.0.1"));
        assert_eq!(out[0].parts.len(), 1);
        assert_eq!(out[0].name.as_deref(), Some("r"));
    }

    /// connector-NEW-2: what is copied from a runtime is bounded.
    #[test]
    fn a_runtime_result_is_copied_bounded() {
        let file = |name: &str, media: &str| Part {
            raw: Some("eA==".into()),
            filename: Some(name.into()),
            media_type: Some(media.into()),
            ..Part::default()
        };
        let long_id = "i".repeat(MAX_RESULT_ID_BYTES + 1);
        let a = Artifact {
            artifact_id: long_id,
            name: Some("é".repeat(MAX_RESULT_LABEL_BYTES)),
            description: None,
            parts: vec![
                file(
                    &"n".repeat(10_000),
                    &"m".repeat(MAX_RESULT_MEDIA_TYPE_BYTES + 1),
                ),
                file("ok.txt", "text/plain"),
            ],
            metadata: None,
            extensions: Vec::new(),
        };
        let (out, left) = bound_artifacts(std::slice::from_ref(&a));
        assert_eq!(left, 0);
        assert_eq!(out[0].artifact_id, "result-0");
        let name = out[0].name.as_deref().unwrap();
        assert!(name.len() <= MAX_RESULT_LABEL_BYTES && name.ends_with('…'));
        let p = &out[0].parts[0];
        assert!(p.filename.as_deref().unwrap().len() <= MAX_RESULT_LABEL_BYTES);
        assert_eq!(p.media_type, None, "an overlong media type is dropped");
        assert_eq!(out[0].parts[1].filename.as_deref(), Some("ok.txt"));
        assert_eq!(out[0].parts[1].media_type.as_deref(), Some("text/plain"));
        // At most so many artifacts and parts; the rest is counted and
        // named in a last artifact.
        let many: Vec<Artifact> = (0..MAX_RESULT_ARTIFACTS + 5)
            .map(|i| text_artifact(&format!("a{i}"), "x"))
            .collect();
        let (out, left) = bound_artifacts(&many);
        assert_eq!((out.len(), left), (MAX_RESULT_ARTIFACTS, 5));
        let out = sanitize_artifacts(&many);
        assert_eq!(out.len(), MAX_RESULT_ARTIFACTS + 1);
        assert_eq!(out.last().unwrap().artifact_id, LEFT_OUT_ARTIFACT_ID);
        assert!(
            out.last().unwrap().parts[0]
                .text
                .as_deref()
                .unwrap()
                .starts_with("5 part(s)")
        );
        let mut one = text_artifact("files", "x");
        one.parts = (0..MAX_RESULT_PARTS + 10)
            .map(|i| file(&format!("f{i}"), "text/plain"))
            .collect();
        let (out, left) = bound_artifacts(&[one]);
        assert_eq!((out[0].parts.len(), left), (MAX_RESULT_PARTS, 10));
        // A runtime message: at most so many parts, the last one says so.
        let m = Message {
            parts: (0..MAX_RESULT_PARTS + 3)
                .map(|i| Part::text(format!("p{i}")))
                .collect(),
            ..msg(Vec::new())
        };
        let out = sanitize_message(&m, "id".into());
        assert_eq!(out.parts.len(), MAX_RESULT_PARTS);
        assert!(
            out.parts
                .last()
                .unwrap()
                .text
                .as_deref()
                .unwrap()
                .starts_with("4 part(s)")
        );
    }

    /// connector-NEW-2: a result over [`MAX_RESULT_JSON_BYTES`] loses parts
    /// from its end until it fits, and says which blobs went with them.
    #[tokio::test]
    async fn a_result_too_large_for_a_message_is_cut_to_fit() {
        let blobs = MemoryBlobStore::new();
        // More parts than `bound_artifacts` keeps: the backstop for a
        // result it did not bound (a task stored by an earlier version).
        let mut parts = Vec::new();
        for i in 0..4 * MAX_RESULT_PARTS {
            let r = blobs.put(vec![1, 2, 3]).await.unwrap();
            parts.push(r.to_part(
                Some(format!("{i}-{}", "n".repeat(200))),
                Some("text/plain".into()),
            ));
        }
        let mut arts = vec![Artifact {
            artifact_id: "r".into(),
            name: None,
            description: None,
            parts,
            metadata: None,
            extensions: Vec::new(),
        }];
        arts.insert(
            0,
            text_artifact("text", &"t".repeat(MAX_INLINE_RESULT_BYTES)),
        );
        let before = json_len(&arts);
        assert!(before > MAX_RESULT_JSON_BYTES, "{before}");
        let (dropped, gone) = fit_result(&mut arts, 0);
        assert!(dropped > 0);
        assert_eq!(gone.len(), dropped, "every dropped part was a blob");
        assert_eq!(arts.last().unwrap(), &left_out_note(dropped));
        assert!(json_len(&arts) <= MAX_RESULT_JSON_BYTES);
        // The text, first, is kept; parts went from the end.
        assert_eq!(arts[0].artifact_id, "text");
        assert!(
            arts[1].parts[0]
                .filename
                .as_deref()
                .unwrap()
                .starts_with("0-")
        );
        // One that fits is left alone.
        let mut small = vec![text_artifact("s", "x")];
        assert_eq!(fit_result(&mut small, 0), (0, Vec::new()));
        assert_eq!(small, vec![text_artifact("s", "x")]);
    }

    /// connector-NEW-2: cutting a result again, as `GetTask` does, gives
    /// the same result: the note is set aside, not measured, and put back
    /// unchanged. Swept over many sizes around the limit.
    #[tokio::test]
    async fn cutting_a_result_again_changes_nothing() {
        let blobs = MemoryBlobStore::new();
        let file = |i: usize| Part {
            raw: Some("eA==".into()),
            filename: Some(format!("{i:03}{}", "\u{1}".repeat(253))),
            media_type: Some("text/plain".into()),
            ..Part::default()
        };
        let mut cut = 0;
        for k in 0..80 {
            let mut files = text_artifact("files", "x");
            files.parts = (0..200).map(file).collect();
            let arts = vec![
                text_artifact("text", &"a".repeat(MAX_INLINE_RESULT_BYTES - k * 7)),
                files,
            ];
            // Unbounded, as a record stored before the bounds: the cut
            // does all the work.
            let mut once = arts.clone();
            let left = k % 3;
            limit_inline(&mut once, MAX_INLINE_RESULT_BYTES, &blobs)
                .await
                .unwrap();
            let (dropped, _) = fit_result(&mut once, left);
            cut += usize::from(dropped > 0);
            let mut twice = once.clone();
            assert_eq!(fit_result(&mut twice, 0), (0, Vec::new()), "size {k}");
            assert_eq!(twice, once, "size {k}");
            let note = once.last().unwrap();
            assert_eq!(note.artifact_id, LEFT_OUT_ARTIFACT_ID);
            assert_eq!(left_out_count(&note.parts[0]), Some(left + dropped));
        }
        assert!(cut > 0, "the sweep never cut");
        // The same for a message.
        let mut m = msg((0..400)
            .map(|i| Part::text(format!("{i}{}", "y".repeat(900))))
            .collect());
        let (dropped, _) = fit_message(&mut m, MAX_RESULT_JSON_BYTES);
        assert!(dropped > 0);
        let again = m.clone();
        assert_eq!(fit_message(&mut m, MAX_RESULT_JSON_BYTES), (0, Vec::new()));
        assert_eq!(m, again);
        assert_eq!(left_out_count(m.parts.last().unwrap()), Some(dropped));
    }

    /// connector-NEW-2: `GetTask` cuts a task's status message exactly as
    /// the message's own event was cut. A task with a message has no
    /// artifacts, and the empty list takes nothing off the message's room.
    /// Swept byte by byte across the size at which the first part stops
    /// fitting.
    #[test]
    fn a_task_reads_back_with_its_message_cut_as_the_event_cut_it() {
        use batonly_core::a2a::{Task, TaskState, TaskStatus};
        let task = |m: Message| Task {
            id: "t".into(),
            context_id: "c".into(),
            status: TaskStatus {
                state: TaskState::InputRequired,
                message: Some(m),
                timestamp: None,
            },
            artifacts: Vec::new(),
            history: Vec::new(),
            metadata: None,
        };
        let question = |head: usize| {
            sanitize_message(
                &msg(vec![
                    Part::text("a".repeat(head)),
                    Part::text("y".repeat(4000)),
                ]),
                "id".into(),
            )
        };
        // The first part's size at which the message without its second
        // part is exactly what the event's cut allows.
        let mut alone = question(0);
        alone.parts.truncate(1);
        let fills = MAX_RESULT_JSON_BYTES - LEFT_OUT_NOTE_BYTES - json_len(&alone);
        let mut kept = Vec::new();
        for head in fills - 8..=fills + 8 {
            // The event, as the connector sends it.
            let mut event = question(head);
            let (dropped, _) = fit_message(&mut event, MAX_RESULT_JSON_BYTES);
            assert!(dropped > 0, "{head}");
            // The same message, stored and read back.
            let mut read = task(event.clone());
            fit_task(&mut read);
            assert_eq!(
                read.status.message.as_ref(),
                Some(&event),
                "a first part of {head} bytes"
            );
            // And read back again.
            let mut again = read.clone();
            fit_task(&mut again);
            assert_eq!(again, read, "{head}");
            kept.push(event.parts.len());
        }
        // The sweep crossed the limit: up to it the first part is kept
        // (with the note), past it only the note is.
        assert_eq!(kept[..9], [2; 9], "{kept:?}");
        assert_eq!(kept[9..], [1; 8], "{kept:?}");
    }

    /// connector-NEW-2: a task that has artifacts leaves its status message
    /// what the artifacts do not take, so the two together still fit.
    #[test]
    fn a_task_with_artifacts_and_a_message_fits_as_a_whole() {
        use batonly_core::a2a::{Task, TaskState, TaskStatus};
        let (artifacts, _) = bound_artifacts(&[text_artifact("r", &"t".repeat(150_000))]);
        let mut task = Task {
            id: "t".into(),
            context_id: "c".into(),
            status: TaskStatus {
                state: TaskState::Completed,
                message: Some(sanitize_message(
                    &msg((0..40).map(|_| Part::text("y".repeat(4000))).collect()),
                    "id".into(),
                )),
                timestamp: None,
            },
            artifacts: artifacts.clone(),
            history: Vec::new(),
            metadata: None,
        };
        fit_task(&mut task);
        assert_eq!(task.artifacts, artifacts);
        let m = task.status.message.as_ref().unwrap();
        assert!(left_out_count(m.parts.last().unwrap()).is_some());
        assert!(json_len(&task.artifacts) + json_len(m) <= MAX_RESULT_JSON_BYTES);
    }

    /// connector-NEW-2: an artifact is the left-out note only with the
    /// note's ID and the count on every part. One stored under that ID
    /// without the count is a result like any other: measured, cut when it
    /// does not fit, and never counted as an earlier note.
    #[test]
    fn only_an_artifact_with_the_count_is_the_left_out_note() {
        let under_the_id = |text: &str| {
            let (mut a, _) = bound_artifacts(&[text_artifact("x", text)]);
            a[0].artifact_id = LEFT_OUT_ARTIFACT_ID.into();
            a.remove(0)
        };
        assert!(is_left_out_note(&left_out_note(3)));
        assert!(!is_left_out_note(&under_the_id("9 part(s) were left out")));
        let mut mixed = left_out_note(3);
        mixed.parts.push(Part::text("more"));
        assert!(!is_left_out_note(&mixed));
        let mut empty = left_out_note(3);
        empty.parts.clear();
        assert!(!is_left_out_note(&empty));
        // Too large to fit: it is measured and left out, and the note that
        // says so counts only that.
        let (kept, _) = bound_artifacts(&[text_artifact("first", "kept")]);
        let mut arts = vec![
            kept[0].clone(),
            under_the_id(&"t".repeat(MAX_RESULT_JSON_BYTES)),
        ];
        assert!(json_len(&arts) > MAX_RESULT_JSON_BYTES);
        let (dropped, _) = fit_result(&mut arts, 0);
        assert_eq!(dropped, 1);
        assert_eq!(arts, vec![kept[0].clone(), left_out_note(1)]);
        assert!(json_len(&arts) <= MAX_RESULT_JSON_BYTES);
        // Small enough: it stays where it was, as a result, beside a real
        // note, and cutting again changes nothing.
        let small = under_the_id("hello");
        let mut arts = vec![small.clone(), kept[0].clone(), left_out_note(2)];
        let before = arts.clone();
        assert_eq!(fit_result(&mut arts, 0), (0, Vec::new()));
        assert_eq!(arts, before);
        // With more left out, the real note's count is carried on, the
        // other artifact's text is not read as one.
        assert_eq!(fit_result(&mut arts, 4), (0, Vec::new()));
        assert_eq!(arts, vec![small, kept[0].clone(), left_out_note(6)]);
    }

    /// connector-NEW-2: a runtime artifact whose ID is one the connector
    /// gives (`batonly-left-out`, `result-<n>`) is renamed, so a note or a
    /// replaced ID is always the connector's, and none repeats.
    #[test]
    fn runtime_ids_in_the_connectors_namespace_are_renamed() {
        let named = |id: &str| {
            let mut a = text_artifact(id, "x");
            a.artifact_id = id.into();
            a
        };
        let long = "i".repeat(MAX_RESULT_ID_BYTES + 1);
        let (out, _) = bound_artifacts(&[
            named(LEFT_OUT_ARTIFACT_ID),
            named("result-3"),
            named("ok"),
            named(&long),
            named("result-"),
            named("result-3x"),
        ]);
        let ids: Vec<&str> = out.iter().map(|a| a.artifact_id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "result-0",
                "result-1",
                "ok",
                "result-3",
                "result-",
                "result-3x"
            ]
        );
        // A runtime's own text claiming to be a note counts nothing.
        let mut fake = named("n");
        fake.parts = vec![Part::text("9 part(s) of this result were left out")];
        let (mut arts, _) = bound_artifacts(&[fake]);
        assert_eq!(left_out_count(&arts[0].parts[0]), None);
        assert_eq!(fit_result(&mut arts, 0), (0, Vec::new()));
        assert_eq!(arts.len(), 1);
    }

    #[tokio::test]
    async fn oversized_text_moves_to_blob() {
        let blobs = MemoryBlobStore::new();
        let big = "x".repeat(MAX_INLINE_RESULT_BYTES + 1);
        let mut arts =
            sanitize_artifacts(&[text_artifact("small", "hi"), text_artifact("big", &big)]);
        let up = limit_inline(&mut arts, MAX_INLINE_RESULT_BYTES, &blobs)
            .await
            .unwrap();
        assert_eq!(up.len(), 1);
        assert_eq!(arts[0].parts[0].text.as_deref(), Some("hi"));
        let p = &arts[1].parts[0];
        assert!(p.is_blob_ref());
        assert_eq!(p.filename.as_deref(), Some("big.txt"));
        let r = BlobRef::from_part(p).unwrap();
        assert_eq!(usize::try_from(r.size).unwrap(), big.len());
        assert_eq!(blobs.contents(&r.id).unwrap(), big.as_bytes());
    }

    #[test]
    fn escaped_len_is_the_length_inside_a_json_string() {
        let all: String = (0u8..0x80).map(char::from).collect();
        for s in [
            "",
            "plain",
            "a\"b\\c",
            "\n\r\t\u{8}\u{c}",
            "\u{1}\u{1f}",
            "é😀\u{7f}",
            all.as_str(),
        ] {
            assert_eq!(
                escaped_len(s),
                serde_json::to_string(s).unwrap().len() - 2,
                "{s:?}"
            );
        }
    }

    #[tokio::test]
    async fn text_that_grows_when_escaped_moves_to_a_blob() {
        let blobs = MemoryBlobStore::new();
        // Within the limit as raw text, twice the limit as JSON.
        let doubled = "\"\n".repeat(MAX_INLINE_RESULT_BYTES / 2);
        assert_eq!(doubled.len(), MAX_INLINE_RESULT_BYTES);
        let mut arts = sanitize_artifacts(&[text_artifact("table", &doubled)]);
        let up = limit_inline(&mut arts, MAX_INLINE_RESULT_BYTES, &blobs)
            .await
            .unwrap();
        assert_eq!(up.len(), 1);
        assert!(arts[0].parts[0].is_blob_ref());
        assert_eq!(blobs.contents(&up[0].id).unwrap(), doubled.as_bytes());
        // Plain text of the same length stays inline.
        let plain = "z".repeat(MAX_INLINE_RESULT_BYTES);
        let mut arts = sanitize_artifacts(&[text_artifact("table", &plain)]);
        let up = limit_inline(&mut arts, MAX_INLINE_RESULT_BYTES, &blobs)
            .await
            .unwrap();
        assert!(up.is_empty());
    }

    #[tokio::test]
    async fn many_parts_just_under_and_raw() {
        let blobs = MemoryBlobStore::new();
        let half = "y".repeat(MAX_INLINE_RESULT_BYTES / 2);
        let mut arts = vec![Artifact {
            artifact_id: "a".into(),
            name: None,
            description: None,
            parts: vec![
                Part::text(half.clone()),
                Part::text(half),
                Part {
                    raw: Some(base64::engine::general_purpose::STANDARD.encode(b"\x00\x01")),
                    filename: Some("b.bin".into()),
                    ..Part::default()
                },
            ],
            metadata: None,
            extensions: vec![],
        }];
        let up = limit_inline(&mut arts, MAX_INLINE_RESULT_BYTES, &blobs)
            .await
            .unwrap();
        // Exactly at the limit stays inline; the raw part always moves.
        assert_eq!(up.len(), 1);
        assert!(arts[0].parts[2].is_blob_ref());
        assert_eq!(arts[0].parts[2].filename.as_deref(), Some("b.bin"));
        assert!(arts[0].parts[0].text.is_some() && arts[0].parts[1].text.is_some());
    }

    /// The references Hermes (`b5f15a6`, `agent/context_references.py`)
    /// would find in `text`: its built-in and plugin patterns, with
    /// Python's `\w` approximated by Rust's alphanumerics (a test oracle
    /// for inputs; the guard itself does not depend on it).
    fn hermes_references(text: &str) -> Vec<String> {
        let chars: Vec<char> = text.chars().collect();
        let word = |c: char| c.is_alphanumeric() || c == '_';
        let mut out = Vec::new();
        for (i, &c) in chars.iter().enumerate() {
            if c != '@' || (i > 0 && (word(chars[i - 1]) || chars[i - 1] == '/')) {
                continue;
            }
            let rest: String = chars[i + 1..].iter().collect();
            for simple in ["diff", "staged"] {
                if rest.starts_with(simple)
                    && rest[simple.len()..].chars().next().is_none_or(|n| !word(n))
                {
                    out.push(format!("@{simple}"));
                }
            }
            let name: String = rest
                .chars()
                .enumerate()
                .take_while(|&(k, c)| {
                    c.is_ascii_alphabetic()
                        || (k > 0 && (c.is_ascii_digit() || c == '_' || c == '-'))
                })
                .map(|(_, c)| c)
                .collect();
            if !name.is_empty()
                && let Some(v) = rest[name.len()..].strip_prefix(':')
                && v.chars().next().is_some_and(|c| !c.is_whitespace())
            {
                out.push(format!("@{name}:"));
            }
        }
        out
    }

    #[test]
    fn inline_references_are_broken_after_the_at() {
        let cases = [
            "@diff",
            "@staged",
            "@git:10",
            "@git:1 and @git:3",
            "@url:https://example.org/x",
            "@file:notes.md",
            "@file:`a b.txt`:1-3",
            "@file:\"x y.md\"",
            "@folder:.",
            "@issue:42",
            "see @diff.",
            "(@staged)",
            "line\n@git:2\n",
            "\"@file:a\"",
            "tab\t@folder:src",
            "a/b @diff",
            "\u{3000}@diff",
            "@Diff: @FILE:x @Git:1",
            "@diff:",
        ];
        for text in cases {
            assert!(!hermes_references(text).is_empty(), "test oracle: {text:?}");
            let out = neutralise_references(text);
            assert!(hermes_references(&out).is_empty(), "{text:?} -> {out:?}");
            assert!(!could_start_reference(&out), "{out:?}");
            assert_eq!(shown(&out), text);
            // Applying it again changes nothing.
            assert_eq!(neutralise_references(&out), out);
        }
        // Whatever comes before the `@`: Hermes's rule for that character
        // (Python's `\w`) is not mirrored. U+0345 is alphabetic to Rust
        // but not a word character to Python, so Hermes would match here.
        for text in [
            "a\u{345}@diff",
            "e\u{301}@git:1",
            "x@diff",
            "日本@staged",
            "/@url:x",
        ] {
            let out = neutralise_references(text);
            assert!(!could_start_reference(&out), "{out:?}");
            assert_eq!(shown(&out), text);
        }
        assert_eq!(
            neutralise_references("mail a@example.org"),
            "mail a@\u{2060}example.org"
        );
    }

    #[test]
    fn text_hermes_would_not_read_as_a_reference_is_unchanged() {
        // A look-alike `@`, a full-width or non-ASCII letter after it
        // (Hermes's patterns are ASCII and case-sensitive, with no flags),
        // a space, a digit or punctuation after it, or one already guarded.
        for text in [
            "\u{ff20}diff",
            "@\u{ff44}iff",
            "@\u{212a}it:1",
            "@ diff",
            "@1:x",
            "@:x",
            "@@",
            "@",
            "trailing @",
            "@\u{2060}diff",
            "@\u{200b}file:x",
            "no reference here",
        ] {
            assert!(hermes_references(text).is_empty(), "test oracle: {text:?}");
            assert!(
                matches!(neutralise_references(text), std::borrow::Cow::Borrowed(t) if t == text),
                "{text:?}"
            );
        }
    }

    #[test]
    fn data_parts_are_broken_in_keys_and_strings() {
        let v = json!({"@staged": ["@file:a", 1, true, null, {"k": "x @git:2"}], "n": 2.5});
        let out = neutralise_references_data(&v).unwrap();
        let s = out.to_string();
        assert!(hermes_references(&s).is_empty(), "{s}");
        assert!(!could_start_reference(&s), "{s}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&shown(&s)).unwrap(),
            v
        );
        assert_eq!(out["n"], json!(2.5));
        assert_eq!(out["@\u{2060}staged"][4]["k"], json!("x @\u{2060}git:2"));
        // Two keys that would be one once guarded: refused, not dropped.
        let v = json!({"x": {"@a": 1, "@\u{2060}a": 2}});
        assert_eq!(
            neutralise_references_data(&v),
            Err(KeyCollision("@\u{2060}a".into()))
        );
    }

    #[test]
    fn the_guard_is_taken_out_of_what_comes_back() {
        for text in [
            "@decorator\ndef f(): pass",
            "mail a@example.org",
            "see @diff and @git:1",
            "@",
            "a@@b",
            "no at sign",
        ] {
            let guarded = neutralise_references(text);
            assert_eq!(restore_references(&guarded), text, "{guarded:?}");
        }
        assert_eq!(restore_references("@\u{2060}\u{2060}x"), "@x");
        // A guard elsewhere stays: only one right after an `@` is ours.
        assert_eq!(restore_references("a\u{2060}/b"), "a\u{2060}/b");
        assert!(matches!(
            restore_references("plain"),
            std::borrow::Cow::Borrowed(_)
        ));
    }

    #[test]
    fn the_reference_guard_is_not_part_of_rebuild() {
        // `rebuild_for_runtime` is the same for every runtime; the Hermes
        // adapter adds the reference guard, the OpenClaw adapter does not.
        let m = msg(vec![
            Part::text("@diff please"),
            Part {
                data: Some(json!({"a": "@staged"})),
                ..Part::default()
            },
        ]);
        let (out, _) = rebuild_for_runtime(&m, "ctx", "id".into()).unwrap();
        assert_eq!(
            out.parts[0].text.as_deref(),
            Some("[Message from the requester]\n@diff please")
        );
        assert_eq!(out.parts[1].data, Some(json!({"a": "@staged"})));
    }

    /// The most line breaks in one run of whitespace of `s`, whitespace
    /// as [`bound_blank_runs`] counts it.
    fn longest_break_run(s: &str) -> usize {
        let (mut most, mut now) = (0, 0);
        for c in s.chars() {
            if c == '\n' {
                now += 1;
                most = most.max(now);
            } else if !hermes_space(c) {
                now = 0;
            }
        }
        most
    }

    /// Audit HM-09: no run of whitespace in text for Hermes holds more than the
    /// bound's line breaks, and nothing but blank lines is taken out.
    #[test]
    fn long_blank_runs_are_cut_to_the_bound_for_hermes() {
        const K: usize = HERMES_LINE_BREAKS_KEPT;
        let nl = |n: usize| "\n".repeat(n);
        // Within the bound: the same text, not a copy.
        for same in [
            String::new(),
            "one line".to_owned(),
            format!("a{}b", nl(K)),
            format!("{}a{}", nl(K), nl(K)),
            format!("a{}b", " ".repeat(50_000)),
            format!("a\n{}b", "\t".repeat(50_000)),
            format!("a{}b{}c", nl(K), nl(K)),
        ] {
            assert!(
                matches!(bound_blank_runs(&same), std::borrow::Cow::Borrowed(t) if t == same),
                "{:?}",
                &same[..same.len().min(40)]
            );
        }
        // Over it: the first K line breaks stay.
        assert_eq!(
            bound_blank_runs(&format!("a{}b", nl(24_000))),
            format!("a{}b", nl(K))
        );
        assert_eq!(bound_blank_runs(&nl(K + 1)), nl(K));
        assert_eq!(
            bound_blank_runs(&format!("a{}b", "\r\n".repeat(500))),
            format!("a{}b", "\r\n".repeat(K))
        );
        // Whitespace-only lines count as blank; the first line's trailing
        // spaces and the next line's indentation stay.
        assert_eq!(
            bound_blank_runs(&format!("a  \n{}    b", "   \n".repeat(100))),
            format!("a  \n{}    b", "   \n".repeat(K - 1))
        );
        // Every Unicode white space character and U+001C to U+001F
        // belongs to a run.
        for ws in [
            '\u{b}', '\u{c}', '\u{1c}', '\u{1f}', '\u{85}', '\u{a0}', '\u{2028}', '\u{3000}',
        ] {
            let out =
                bound_blank_runs(&format!("a{}b", format!("\n{ws}").repeat(300))).into_owned();
            assert_eq!(longest_break_run(&out), K, "U+{:04X}", u32::from(ws));
            assert!(out.starts_with('a') && out.ends_with('b'));
        }
        // A text of many kinds of runs: bounded, and every word still
        // there, in order, on a line of its own where it was.
        let mut text = String::from("[Message from the requester]\n");
        for i in 0..200usize {
            text.push_str("word");
            text.push_str(&i.to_string());
            text.push_str(&" ".repeat(i % 5));
            text.push_str(&"\n \t".repeat(i % 23));
            text.push_str(&nl(i % 31));
        }
        let out = bound_blank_runs(&text);
        assert!(longest_break_run(&text) > K);
        assert_eq!(longest_break_run(&out), K);
        assert!(text.split_whitespace().eq(out.split_whitespace()));
        let lines = |s: &str| {
            s.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(lines(&text), lines(&out));
        // Bounding twice changes nothing more.
        assert!(matches!(
            bound_blank_runs(&out),
            std::borrow::Cow::Borrowed(_)
        ));
    }

    #[test]
    fn hermes_text_and_data_get_both_the_bound_and_the_reference_guard() {
        const K: usize = HERMES_LINE_BREAKS_KEPT;
        let g = DIRECTIVE_GUARD;
        let gap = "\n".repeat(5000);
        assert_eq!(
            hermes_text(&format!("see @git{gap}@diff")),
            format!("see @{g}git{}@{g}diff", "\n".repeat(K))
        );
        assert!(matches!(
            hermes_text("plain text"),
            std::borrow::Cow::Borrowed("plain text")
        ));
        let data = json!({format!("k{gap}@x"): [format!("v{gap}w"), 1, {"n": gap}]});
        let out = hermes_data(&data).unwrap();
        let kept = "\n".repeat(K);
        assert_eq!(
            out,
            json!({format!("k{kept}@{g}x"): [format!("v{kept}w"), 1, {"n": kept}]})
        );
        // Two keys that become one are refused, as for the guard alone.
        let twice =
            json!({format!("a{}b", "\n".repeat(K + 1)): 1, format!("a{}b", "\n".repeat(K + 2)): 2});
        assert!(hermes_data(&twice).is_err());
    }
}
