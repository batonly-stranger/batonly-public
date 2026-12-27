//! How much one task may make A store (ui-contract.md § 2.7).
//!
//! Everything B sends about a task lands in that task's one stored view,
//! which is read and written again for every event. So each part of it B
//! can grow has a limit, and what goes past it is cut or dropped, never
//! refused as a whole: the task stays readable, its state and newest
//! timeline lines are always kept, and [`Trimmed`] says what was cut.
//!
//! The limits sit well above what B's connector sends: one text of B's is
//! at most 128 KiB (the inline result limit per event, envelope.md § Size
//! limits; larger text goes as a file), and a task's inline results all
//! fit in one event.

use serde::{Deserialize, Serialize};

use crate::model::TaskView;

/// Longest text of B's A stores: a timeline line, the status message, one
/// artifact's text (envelope.md § Size limits: 128 KiB inline per event).
pub const MAX_TEXT_BYTES: usize = 128 * 1024;

/// Most timeline lines one task keeps; past it the earliest go.
pub const MAX_TIMELINE_ENTRIES: usize = 1000;

/// Most timeline text one task keeps, all lines together; past it the
/// earliest lines go. Sixteen of the longest questions B can ask.
pub const MAX_TIMELINE_BYTES: usize = 2 * 1024 * 1024;

/// Most artifacts one task keeps: every result file it may take
/// ([`crate::blobs::MAX_RESULT_FILES`]) and 64 texts. Later new ones are
/// dropped (a changed artifact still replaces the one it changes).
pub const MAX_ARTIFACTS: usize = crate::blobs::MAX_RESULT_FILES + 64;

/// Most inline artifact text one task keeps, all artifacts together:
/// eight times what B's connector sends inline for a whole task. Text past
/// it is cut.
pub const MAX_ARTIFACT_TEXT_BYTES: usize = 1024 * 1024;

/// Longest name or label of B's A stores (an artifact's or file's name, a
/// media type, `waiting_on`).
pub const MAX_NAME_BYTES: usize = 512;

/// Longest code or figure of B's A stores (a usage record's `cost_usd`,
/// `cost_source`, `cap_hit`).
pub const MAX_CODE_BYTES: usize = 64;

/// Longest task ID of B's A takes: the limit B's connector puts on the
/// IDs A sends (task-lifecycle.md § Admission; its own are UUIDs). An
/// event or answer that names a longer one is ignored.
pub const MAX_TASK_ID_BYTES: usize = 256;

/// Most characters of an ID of B's that a log line shows ([`shown_id`]).
pub const MAX_SHOWN_ID_CHARS: usize = 64;

/// What ends a text that was cut short.
pub const CUT_MARK: &str = " […]";

/// An ID B sent, for a log line: its first [`MAX_SHOWN_ID_CHARS`]
/// characters (`…` after them when there are more), with everything but
/// printable ASCII escaped. B's IDs are never printed as they came.
#[must_use]
pub fn shown_id(id: &str) -> String {
    let mut out: String = id
        .chars()
        .take(MAX_SHOWN_ID_CHARS)
        .flat_map(char::escape_default)
        .collect();
    if id.chars().nth(MAX_SHOWN_ID_CHARS).is_some() {
        out.push('…');
    }
    out
}

/// What A dropped or cut from a task to keep it within these limits.
/// Counts only rise; all zero (and left out of the JSON) for nearly every
/// task.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trimmed {
    /// Earliest timeline lines dropped.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub timeline_entries: u64,
    /// New artifacts not kept.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub artifacts: u64,
    /// Texts cut short (they end with [`CUT_MARK`]).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub texts: u64,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's signature
fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl Trimmed {
    /// Nothing was dropped or cut.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Cut `s` to at most `max` bytes (at least [`CUT_MARK`]'s), ending it
/// with [`CUT_MARK`]; true if it was cut. A text cut once is never cut
/// again by the same limit.
pub fn clip(s: &mut String, max: usize) -> bool {
    let room = max.max(CUT_MARK.len());
    if s.len() <= room {
        return false;
    }
    let mut keep = room - CUT_MARK.len();
    while !s.is_char_boundary(keep) {
        keep -= 1;
    }
    s.truncate(keep);
    s.push_str(CUT_MARK);
    true
}

/// Whether `held` is `whole` as [`clip`] cut it (at any limit).
#[must_use]
pub fn is_cut_from(held: &str, whole: &str) -> bool {
    held.strip_suffix(CUT_MARK)
        .is_some_and(|kept| held.len() < whole.len() + CUT_MARK.len() && whole.starts_with(kept))
        && held != whole
}

/// `s` cut to `max` bytes ([`clip`]).
#[must_use]
pub fn clipped(mut s: String, max: usize) -> String {
    clip(&mut s, max);
    s
}

/// Bring `view` within the limits above, counting what was cut in
/// `view.trimmed`. Changes nothing in a view already within them.
pub fn bound_view(view: &mut TaskView) {
    let mut texts = 0u64;
    let mut cut = |s: &mut String, max: usize| texts += u64::from(clip(s, max));
    if let Some(m) = view.status_message.as_mut() {
        cut(m, MAX_TEXT_BYTES);
    }
    if let Some(w) = view.waiting_on.as_mut() {
        cut(w, MAX_NAME_BYTES);
    }
    for e in &mut view.timeline {
        cut(&mut e.text, MAX_TEXT_BYTES);
    }
    // The earliest lines go first: the newest say where the task is.
    let mut bytes: usize = view.timeline.iter().map(|e| e.text.len()).sum();
    let mut drop = 0usize;
    while view.timeline.len() - drop > MAX_TIMELINE_ENTRIES || bytes > MAX_TIMELINE_BYTES {
        bytes -= view.timeline[drop].text.len();
        drop += 1;
    }
    if drop > 0 {
        view.timeline.drain(..drop);
        view.trimmed.timeline_entries += drop as u64;
    }
    // New artifacts come last: those past the limit are the newest.
    if view.artifacts.len() > MAX_ARTIFACTS {
        let over = view.artifacts.len() - MAX_ARTIFACTS;
        view.artifacts.truncate(MAX_ARTIFACTS);
        view.trimmed.artifacts += over as u64;
    }
    let mut left = MAX_ARTIFACT_TEXT_BYTES;
    for a in &mut view.artifacts {
        cut(&mut a.name, MAX_NAME_BYTES);
        cut(&mut a.media_type, MAX_NAME_BYTES);
        if let Some(t) = a.text.as_mut() {
            cut(t, left.min(MAX_TEXT_BYTES));
            left = left.saturating_sub(t.len());
        }
    }
    view.trimmed.texts += texts;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Artifact, Speaker, TimelineEntry};

    fn line(text: String) -> TimelineEntry {
        TimelineEntry {
            at: "2026-11-19T00:00:00Z".into(),
            speaker: Speaker::Agent,
            text,
        }
    }

    fn text(name: &str, t: String) -> Artifact {
        Artifact {
            name: name.into(),
            media_type: "text/plain".into(),
            size: t.len() as u64,
            renamed: false,
            unavailable: false,
            text: Some(t),
            local_path: None,
        }
    }

    #[test]
    fn clip_cuts_at_a_char_boundary_once() {
        let mut s = "é".repeat(100);
        assert!(clip(&mut s, 51));
        assert!(s.len() <= 51 && s.ends_with(CUT_MARK), "{s}");
        let again = s.clone();
        assert!(!clip(&mut s, 51), "a cut text stays as it is");
        assert_eq!(s, again);
        let mut short = "ok".to_owned();
        assert!(!clip(&mut short, 2));
        // A limit below the mark's length still leaves the mark.
        let mut s = "abcdefgh".to_owned();
        assert!(clip(&mut s, 0));
        assert_eq!(s, CUT_MARK);
        assert!(!clip(&mut s, 0));
    }

    #[test]
    fn a_cut_text_is_known_as_cut_from_the_whole() {
        let whole = "abcdefghij".repeat(10);
        let held = clipped(whole.clone(), 20);
        assert!(is_cut_from(&held, &whole));
        assert!(!is_cut_from(&whole, &whole));
        assert!(!is_cut_from(&held, "other text entirely, long enough"));
        assert!(!is_cut_from("short", &whole));
    }

    #[test]
    fn a_view_within_the_limits_is_untouched() {
        let mut v = crate::requester::tests::view();
        v.timeline = (0..10).map(|i| line(format!("line {i}"))).collect();
        v.artifacts = vec![text("answer", "42".into())];
        v.status_message = Some("working".into());
        let before = v.clone();
        bound_view(&mut v);
        assert_eq!(v, before);
        assert!(v.trimmed.is_empty());
    }

    #[test]
    fn the_timeline_keeps_its_newest_lines_within_count_and_bytes() {
        let mut v = crate::requester::tests::view();
        v.timeline = (0..MAX_TIMELINE_ENTRIES + 7)
            .map(|i| line(format!("{i}")))
            .collect();
        bound_view(&mut v);
        assert_eq!(v.timeline.len(), MAX_TIMELINE_ENTRIES);
        assert_eq!(v.trimmed.timeline_entries, 7);
        assert_eq!(v.timeline[0].text, "7");
        // Bytes: 40 lines of 100 KiB are over 2 MiB.
        v.timeline = (0..40)
            .map(|i| line(format!("{i:02}{}", "x".repeat(100 * 1024))))
            .collect();
        bound_view(&mut v);
        let bytes: usize = v.timeline.iter().map(|e| e.text.len()).sum();
        assert!(bytes <= MAX_TIMELINE_BYTES);
        assert!(v.timeline.last().unwrap().text.starts_with("39"));
        assert_eq!(
            v.trimmed.timeline_entries,
            7 + (40 - v.timeline.len() as u64)
        );
        // Over-long lines and status are cut, with the mark.
        v.timeline = vec![line("y".repeat(MAX_TEXT_BYTES + 1))];
        v.status_message = Some("z".repeat(MAX_TEXT_BYTES * 3));
        v.waiting_on = Some("w".repeat(10_000));
        bound_view(&mut v);
        assert!(v.timeline[0].text.len() <= MAX_TEXT_BYTES);
        assert!(v.timeline[0].text.ends_with(CUT_MARK));
        assert!(v.status_message.as_ref().unwrap().len() <= MAX_TEXT_BYTES);
        assert!(v.waiting_on.as_ref().unwrap().len() <= MAX_NAME_BYTES);
        assert_eq!(v.trimmed.texts, 3);
        // Applied again: nothing more to cut.
        let before = v.clone();
        bound_view(&mut v);
        assert_eq!(v, before);
    }

    #[test]
    fn artifacts_are_capped_in_number_and_inline_text() {
        let mut v = crate::requester::tests::view();
        v.artifacts = (0..MAX_ARTIFACTS + 3)
            .map(|i| text(&format!("a{i}"), "t".repeat(64 * 1024)))
            .collect();
        v.artifacts[0].name = "n".repeat(4096);
        bound_view(&mut v);
        assert_eq!(v.artifacts.len(), MAX_ARTIFACTS);
        assert_eq!(v.trimmed.artifacts, 3);
        assert!(v.artifacts[0].name.len() <= MAX_NAME_BYTES);
        let inline: usize = v
            .artifacts
            .iter()
            .filter_map(|a| a.text.as_ref())
            .map(String::len)
            .sum();
        // Each text past the budget keeps only the mark.
        assert!(inline <= MAX_ARTIFACT_TEXT_BYTES + MAX_ARTIFACTS * CUT_MARK.len());
        // The first ones are whole; `size` still says what B sent.
        assert_eq!(v.artifacts[0].text.as_ref().unwrap().len(), 64 * 1024);
        assert_eq!(v.artifacts[MAX_ARTIFACTS - 1].size, 64 * 1024);
        let before = v.clone();
        bound_view(&mut v);
        assert_eq!(v, before, "bounding twice changes nothing");
    }

    /// An ID of B's is shown cut to 64 characters, with anything but
    /// printable ASCII escaped; a short plain one is shown as it is.
    #[test]
    fn an_id_of_bs_is_shown_short_and_escaped() {
        assert_eq!(shown_id("t-1"), "t-1");
        assert_eq!(
            shown_id("a\nb\u{1b}[31m\u{202e}"),
            "a\\nb\\u{1b}[31m\\u{202e}"
        );
        let long = shown_id(&"x".repeat(10_000));
        assert_eq!(long, format!("{}…", "x".repeat(MAX_SHOWN_ID_CHARS)));
        assert_eq!(
            shown_id(&"é".repeat(MAX_SHOWN_ID_CHARS)),
            "\\u{e9}".repeat(MAX_SHOWN_ID_CHARS)
        );
    }
}
