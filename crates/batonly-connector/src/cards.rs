//! Cards in the engine (Phase 2D, C18, #1419;
//! [card.md](../../../docs/protocol/card.md)): the sentence with gaps, the
//! card's file switch, what a friend may send for a card, the words the
//! connector builds from it, and the record that tells a pass typed against
//! an older sentence.
//!
//! A card is a label, not a wall (card.md, PD-1): these rules fix the
//! sentence's words on the owner's computer and keep hidden characters out
//! of what a friend sends; they do not limit what a friend can ask for.
//!
//! Everything here is pure: the orchestrator reads the owner's record
//! ([`crate::owner_skills`]), the store and the sentence record, and asks
//! these functions. [`check`] gives card.md § What the connector refuses
//! in its order.

use std::collections::BTreeMap;

use batonly_core::a2a::{CardPass, CardPassShape, Message};
use batonly_core::protocol::TaskReason;
use serde::{Deserialize, Serialize};

/// `card_gap_chars`: each gap's words, as sent (card.md § Values).
pub const CARD_GAP_CHARS: usize = 500;
/// `card_chars`: the built words of a first pass.
pub const CARD_CHARS: usize = 4_000;
/// `card_change_note_chars`: the note of "Ask for a change".
pub const CARD_CHANGE_NOTE_CHARS: usize = 2_000;
/// `something_else_chars`: the friend's words on "Something else".
pub const SOMETHING_ELSE_CHARS: usize = 4_000;
/// `card_answer_chars`: an answer to the agent's question.
pub const CARD_ANSWER_CHARS: usize = 2_000;
/// `card_gaps_max`: gaps in one sentence.
pub const CARD_GAPS_MAX: usize = 4;
/// `card_fixed_chars`: the sentence's fixed words, all text parts together.
pub const CARD_FIXED_CHARS: usize = 500;
/// `card_hint_chars`: a gap's hint.
pub const CARD_HINT_CHARS: usize = 60;
/// `card_file_bytes`: the one file a first pass may carry ("about 5
/// pages"), the Agent Card's `max_file_bytes` and `max_total_file_bytes`
/// on an agent offered as cards.
pub const CARD_FILE_BYTES: u64 = 16_384;
/// `card_approval_wait`: how long a card waits in the owner's hand while
/// "Ask me before each task" is on, in seconds (N24: a day, today's
/// approval wait, O11). The grant at admission carries it as
/// `timeouts.approval_s`; no press by then ends the card
/// `approval_timeout`.
pub const CARD_APPROVAL_WAIT_S: u64 = 86_400;
/// `card_files_per_pass`.
pub const CARD_FILES_PER_PASS: usize = 1;

/// The files an agent offered as cards takes (C25, N22): the runtime's
/// kinds (text only), at most [`CARD_FILE_BYTES`] per file and all files
/// together, and never in file turns, as the Agent Card advertises them
/// (`daemon::card::add_cards`). Admission refuses a pass whose file is
/// over [`CARD_FILE_BYTES`] (C18); the start checks the file against these
/// again before it is fetched and the agent sees it. With
/// `[files] mode1_file_turns` off, as the app leaves it, a card's file goes
/// inline: OpenClaw takes 63 KiB in one message, and Hermes 16 KiB of
/// file text counted as the friend sent it, before the `@` guard, so a
/// card's file of at most [`CARD_FILE_BYTES`] always fits. That setting, set
/// by hand, still applies to a card's file in the adapters (they read
/// their own config, not the task), but only to these 16,384 bytes.
#[must_use]
pub fn card_file_limits(f: crate::runtime::FileLimits) -> crate::runtime::FileLimits {
    crate::runtime::FileLimits {
        max_file_bytes: f.max_file_bytes.min(CARD_FILE_BYTES),
        max_total_bytes: Some(
            f.max_total_bytes
                .map_or(CARD_FILE_BYTES, |t| t.min(CARD_FILE_BYTES)),
        ),
        turn_bytes: None,
        media_types: f.media_types,
    }
}
/// The most parts a sentence has: each gap with text on both sides (the
/// schema's `maxItems`, 2 × [`CARD_GAPS_MAX`] + 1).
pub const CARD_PARTS_MAX: usize = 2 * CARD_GAPS_MAX + 1;
/// The hint of the drafted sentence's one gap (N20, card.md).
pub const DRAFT_HINT: &str = "what you need";
/// The drafted sentence's fixed words after the card's name, "<Name>:
/// [what you need]" (N20; Dee, 16 Dec 2026: one form for every card).
const DRAFT_AFTER_NAME: &str = ": ";

/// What a card's sentence is drafted from (N20): the skill's card name
/// (its `AgentSkill` name) and nothing else of the skill. Its description
/// is never shown in the sentence, so it plays no part (Dee, 16 Dec 2026).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Label {
    /// The card's name.
    pub name: String,
}

/// The name a person reads for a skill whose only name is its ID (a
/// `SKILL.md` name: letters, digits, `.`, `_` and `-`), by Dee's rule (16
/// Dec 2026): hyphens and underscores become spaces, and so does a dot
/// except one between two digits ("v1.2"); runs of spaces become one and
/// the ends are trimmed; a lower-case first letter becomes a capital, and
/// nothing else changes case. "loan-calculator" reads "Loan calculator",
/// "GitHub-helper" "GitHub helper". A name of only marks reads as it is.
/// The card, the owner's row and the friend's list title show it; a
/// terminal keeps the ID.
#[must_use]
pub fn readable_name(id: &str) -> String {
    let chars: Vec<char> = id.chars().collect();
    let mut spaced = String::with_capacity(id.len());
    for (i, &c) in chars.iter().enumerate() {
        let between_digits = i > 0
            && chars[i - 1].is_ascii_digit()
            && chars.get(i + 1).is_some_and(char::is_ascii_digit);
        match c {
            '-' | '_' => spaced.push(' '),
            '.' if !between_digits => spaced.push(' '),
            c => spaced.push(c),
        }
    }
    let words: Vec<&str> = spaced.split(' ').filter(|w| !w.is_empty()).collect();
    let joined = words.join(" ");
    let mut it = joined.chars();
    match it.next() {
        None => id.to_owned(),
        Some(first) if first.is_lowercase() => first.to_uppercase().chain(it).collect(),
        Some(_) => joined,
    }
}

/// One part of a sentence: exactly one of `{"text"}` or `{"gap", "word"?}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SentencePart {
    /// Fixed words.
    Text(TextPart),
    /// A gap the friend fills.
    Gap(GapPart),
}

/// Fixed words of a sentence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TextPart {
    /// The words, as the owner wrote them.
    pub text: String,
}

/// A gap of a sentence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GapPart {
    /// What an empty gap shows ("what you need").
    pub gap: String,
    /// The word the gap starts with, when the owner gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub word: Option<String>,
}

/// A card's sentence with gaps (`skills.<id>.card.sentence`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Sentence(pub Vec<SentencePart>);

impl Sentence {
    /// The sentence N20's rule drafts for a card, from its name only
    /// (never from the skill's description or body, never by a model): the
    /// card's name and one gap, "<Name>: [what you need]", one form for
    /// every card (Dee, 16 Dec 2026). `name` is the card's name (its
    /// `AgentSkill` name); when it breaks the rule for fixed words, `id` (a
    /// skill ID, of letters, digits, `.`, `_` and `-`) is used instead.
    #[must_use]
    pub fn draft(name: &str, id: &str) -> Self {
        let make = |n: &str| {
            Self(vec![
                SentencePart::Text(TextPart {
                    text: format!("{n}{DRAFT_AFTER_NAME}"),
                }),
                SentencePart::Gap(GapPart {
                    gap: DRAFT_HINT.to_owned(),
                    word: None,
                }),
            ])
        };
        let s = make(name);
        if s.check().is_ok() { s } else { make(id) }
    }

    /// The number of gaps.
    #[must_use]
    pub fn gaps(&self) -> usize {
        self.0
            .iter()
            .filter(|p| matches!(p, SentencePart::Gap(_)))
            .count()
    }

    /// Whether the sentence is one the connector keeps and offers: 1 to
    /// [`CARD_PARTS_MAX`] parts, 1 to [`CARD_GAPS_MAX`] gaps, no empty text
    /// part, at most [`CARD_FIXED_CHARS`] of fixed words in all, hints of 1
    /// to [`CARD_HINT_CHARS`] and words of 1 to [`CARD_GAP_CHARS`], and
    /// every one of them within the rule for a gap ([`text_ok`], no line
    /// break), so the only line breaks in the built words are the two
    /// before the note and those in the note (card.md).
    ///
    /// # Errors
    ///
    /// What is wrong, in words for the owner's log.
    pub fn check(&self) -> Result<(), String> {
        if self.0.is_empty() || self.0.len() > CARD_PARTS_MAX {
            return Err(format!(
                "a sentence has 1 to {CARD_PARTS_MAX} parts, not {}",
                self.0.len()
            ));
        }
        let gaps = self.gaps();
        if !(1..=CARD_GAPS_MAX).contains(&gaps) {
            return Err(format!(
                "a sentence has 1 to {CARD_GAPS_MAX} gaps, not {gaps}"
            ));
        }
        let mut fixed = 0usize;
        for p in &self.0 {
            match p {
                SentencePart::Text(t) => {
                    if t.text.is_empty() {
                        return Err("a sentence has an empty text part".into());
                    }
                    fixed += t.text.chars().count();
                    if !text_ok(&t.text, false) {
                        return Err(
                            "the sentence's words have a line break or a character a person can't see"
                                .into(),
                        );
                    }
                }
                SentencePart::Gap(g) => {
                    let n = g.gap.chars().count();
                    if n == 0 || n > CARD_HINT_CHARS || !text_ok(&g.gap, false) {
                        return Err(format!(
                            "a gap's hint has 1 to {CARD_HINT_CHARS} characters, with no line break or character a person can't see"
                        ));
                    }
                    if let Some(w) = &g.word {
                        let n = w.chars().count();
                        if n == 0 || n > CARD_GAP_CHARS || !text_ok(w, false) {
                            return Err(format!(
                                "a gap's word has 1 to {CARD_GAP_CHARS} characters, with no line break or character a person can't see"
                            ));
                        }
                    }
                }
            }
        }
        if fixed > CARD_FIXED_CHARS {
            return Err(format!(
                "the sentence's fixed words are {fixed} characters, over {CARD_FIXED_CHARS}"
            ));
        }
        Ok(())
    }

    /// What tells two sentences apart for the sentence record: the
    /// SHA-256 of the sentence's JSON, as it goes into the Agent Card.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};
        use std::fmt::Write as _;
        let json = serde_json::to_string(self).unwrap_or_default();
        Sha256::digest(json.as_bytes())
            .iter()
            .fold(String::with_capacity(64), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            })
    }
}

/// One card as the Agent Card carries it (`skills.<id>.card`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Card {
    /// The sentence with gaps.
    pub sentence: Sentence,
    /// "Friends can add a file".
    pub files: bool,
}

/// A card's own settings in the owner's record
/// ([`crate::owner_skills::OwnerSwitches::cards`]): its sentence, when the
/// owner changed it (`card.sentence_set`, C20), and "Friends can add a
/// file". A skill with no settings has the drafted sentence
/// ([`Sentence::draft`]) and its file switch off, not yet set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardSetting {
    /// The owner's sentence; `None`: the drafted one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sentence: Option<Sentence>,
    /// "Friends can add a file".
    #[serde(default)]
    pub files: bool,
    /// The file switch was set (`card.files_on` or `_off`): the app's "on
    /// to start" (C45, `card.files_on` with `start`) never changes it again.
    /// Stored only when `false` (a card the owner gave a sentence before its
    /// file switch was set); a stored card without it counts as set, so a
    /// record written before C45, whose `files` may be the owner's own off,
    /// is never turned on by the start (Randy, PR 1699). `Default` (a card
    /// new in memory) is `false`.
    #[serde(default = "stored_is_set", skip_serializing_if = "is_set")]
    pub files_set: bool,
}

/// A stored card without `files_set` (C45): set ([`CardSetting::files_set`]).
const fn stored_is_set() -> bool {
    true
}

// serde's `skip_serializing_if` takes a reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_set(set: &bool) -> bool {
    *set
}

/// The sentence a card has now, and whether it is the drafted one: the
/// owner's sentence when they set one that passes [`Sentence::check`],
/// else the draft from `label` ([`Sentence::draft`]).
#[must_use]
pub fn sentence_of(setting: Option<&CardSetting>, id: &str, label: &Label) -> (Sentence, bool) {
    match setting
        .and_then(|s| s.sentence.clone())
        .filter(|x| x.check().is_ok())
    {
        Some(s) => (s, false),
        None => (Sentence::draft(&label.name, id), true),
    }
}

/// The cards an agent offered as cards has: one per skill in `skills`
/// (skill ID → its [`Label`]), from the owner's settings. The Agent Card,
/// admission and `skill.list` all take them from here, so the sentence a
/// friend is sent is the one a pass is checked against and the one the
/// owner sees.
#[must_use]
pub fn cards_of<'a>(
    settings: &BTreeMap<String, CardSetting>,
    skills: impl IntoIterator<Item = (&'a str, &'a Label)>,
) -> BTreeMap<String, Card> {
    skills
        .into_iter()
        .map(|(id, label)| {
            let s = settings.get(id);
            (
                id.to_owned(),
                Card {
                    sentence: sentence_of(s, id, label).0,
                    files: s.is_some_and(|s| s.files),
                },
            )
        })
        .collect()
}

/// Whether `text` keeps card.md's rule for what a friend may send: no
/// character [`batonly_core::text::is_hidden`] covers and no tab, except
/// that a line feed is allowed where `line_feeds` (a note, a change note,
/// "Something else", an answer; never a gap), and that three characters are
/// allowed next to emoji (an emoji code point is one with
/// `Extended_Pictographic`, [`batonly_core::text::is_pictographic`]):
///
/// - U+FE0F directly after an emoji code point;
/// - a skin-tone modifier (U+1F3FB–U+1F3FF) directly after an emoji code
///   point;
/// - U+200D between two emoji: the next character is an emoji code point,
///   and the one before is an emoji code point, or a U+FE0F or skin-tone
///   modifier allowed above.
///
/// It refuses; it never removes. `is_hidden` itself is unchanged, so every
/// other caller keeps refusing or escaping these characters.
#[must_use]
pub fn text_ok(text: &str, line_feeds: bool) -> bool {
    use batonly_core::text::{is_hidden, is_pictographic};
    let skin = |c: char| matches!(c, '\u{1F3FB}'..='\u{1F3FF}');
    let chars: Vec<char> = text.chars().collect();
    // Whether the character at `i` is an emoji code point, or a selector
    // or a skin tone allowed after one (what a joiner may follow).
    let mut allowed_after_emoji = vec![false; chars.len()];
    for (i, &c) in chars.iter().enumerate() {
        let prev = i.checked_sub(1).map(|j| chars[j]);
        let ok = match c {
            '\n' => line_feeds,
            '\t' => false,
            '\u{FE0F}' => prev.is_some_and(is_pictographic),
            c if skin(c) => prev.is_some_and(is_pictographic),
            '\u{200D}' => {
                i.checked_sub(1).is_some_and(|j| allowed_after_emoji[j])
                    && chars.get(i + 1).copied().is_some_and(is_pictographic)
            }
            c => !is_hidden(c),
        };
        if !ok {
            return false;
        }
        allowed_after_emoji[i] = is_pictographic(c) || c == '\u{FE0F}' || skin(c);
    }
    true
}

/// Empty, or Unicode white space only (`White_Space`).
fn blank(text: &str) -> bool {
    text.chars().all(char::is_whitespace)
}

/// Why a card task is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Malformed: JSON-RPC `-32602` with this reason in `error.data` when
    /// there is one, no task.
    InvalidParams {
        /// `error.data.reason`.
        reason: Option<TaskReason>,
        /// For the log and the error's message.
        detail: &'static str,
    },
    /// The task ends `REJECTED` with this reason.
    Reject {
        /// The reason.
        reason: TaskReason,
        /// The status text.
        detail: &'static str,
        /// Rule 4: the friend's current Agent Card goes first
        /// (`card.update`).
        send_cards: bool,
    },
}

const fn invalid(detail: &'static str) -> Refusal {
    Refusal::InvalidParams {
        reason: None,
        detail,
    }
}

const fn reject(reason: TaskReason, detail: &'static str) -> Refusal {
    Refusal::Reject {
        reason,
        detail,
        send_cards: false,
    }
}

/// The status text of a rule 4 refusal.
pub const STALE_DETAIL: &str =
    "the card changed while you were filling it in; here it is as it is now";
const STALE: Refusal = Refusal::Reject {
    reason: TaskReason::CardGaps,
    detail: STALE_DETAIL,
    send_cards: true,
};
const HIDDEN: &str =
    "the words have a character a person can't see, a tab or, in a gap, a line break";

/// Which free text a friend sent, for its limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreeText {
    /// "Ask for a change": [`CARD_CHANGE_NOTE_CHARS`].
    ChangeNote,
    /// "Something else": [`SOMETHING_ELSE_CHARS`].
    SomethingElse,
    /// An answer to the agent's question: [`CARD_ANSWER_CHARS`].
    Answer,
}

impl FreeText {
    const fn limit(self) -> usize {
        match self {
            Self::ChangeNote => CARD_CHANGE_NOTE_CHARS,
            Self::SomethingElse => SOMETHING_ELSE_CHARS,
            Self::Answer => CARD_ANSWER_CHARS,
        }
    }
}

/// Check a change note, "Something else" or an answer: empty or white
/// space only is malformed, then rule 5 (the character rule, line feeds
/// allowed), then rule 7 (its limit). An answer's refusals are malformed
/// with the reason (`-32602`, card.md); the caller turns them so.
///
/// # Errors
///
/// The refusal.
pub fn check_free_text(kind: FreeText, text: &str) -> Result<(), Refusal> {
    if blank(text) {
        return Err(invalid("the text is empty"));
    }
    if !text_ok(text, true) {
        return Err(reject(TaskReason::InputHiddenText, HIDDEN));
    }
    if text.chars().count() > kind.limit() {
        return Err(reject(TaskReason::InputTooLarge, "the text is too long"));
    }
    Ok(())
}

/// The words the agent gets for a first pass (card.md § Building the
/// words), or the refusal, in card.md's order: an empty note (malformed),
/// then rule 4 (`fresh` is the sentence record's answer,
/// [`SentenceRecord::fresh`]; then the gap count), 5, 6 and 7.
///
/// The words are the sentence's parts in order, each gap replaced by the
/// friend's words for it, then, with a note, two line feeds and the note.
/// Nothing else is added.
///
/// # Errors
///
/// The refusal.
pub fn build_words(
    sentence: &Sentence,
    gaps: &[String],
    note: Option<&str>,
    fresh: bool,
) -> Result<String, Refusal> {
    if note.is_some_and(blank) {
        return Err(invalid("the note is empty"));
    }
    if !fresh || gaps.len() != sentence.gaps() {
        return Err(STALE);
    }
    if gaps.iter().any(|g| !text_ok(g, false)) || note.is_some_and(|n| !text_ok(n, true)) {
        return Err(reject(TaskReason::InputHiddenText, HIDDEN));
    }
    if gaps.iter().any(|g| blank(g)) {
        return Err(reject(TaskReason::CardGaps, "a gap is empty"));
    }
    if gaps.iter().any(|g| g.chars().count() > CARD_GAP_CHARS) {
        return Err(reject(
            TaskReason::InputTooLarge,
            "a gap's words are too long",
        ));
    }
    let mut words = String::new();
    let mut next = gaps.iter();
    for p in &sentence.0 {
        match p {
            SentencePart::Text(t) => words.push_str(&t.text),
            SentencePart::Gap(_) => words.push_str(next.next().map_or("", String::as_str)),
        }
    }
    if let Some(n) = note {
        words.push_str("\n\n");
        words.push_str(n);
    }
    if words.chars().count() > CARD_CHARS {
        return Err(reject(
            TaskReason::InputTooLarge,
            "the card's words are too long",
        ));
    }
    Ok(words)
}

/// The sentence record for one grant and card (card.md, rule 4): the
/// `card_revision` of the last `card.update` sent to that grant whose
/// sentence differs from the one sent to it before (or of the first), and
/// that sentence's [`Sentence::fingerprint`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SentenceRecord {
    /// The `card_revision` the sentence was first sent with.
    pub card_revision: u64,
    /// The sentence sent.
    pub sentence: String,
}

impl SentenceRecord {
    /// The record once a `card.update` with `card_revision` carrying the
    /// sentence `fingerprint` is sent to the grant whose record was `prev`.
    #[must_use]
    pub fn after_sent(prev: Option<&Self>, card_revision: u64, fingerprint: &str) -> Self {
        match prev {
            Some(p) if p.sentence == fingerprint => p.clone(),
            _ => Self {
                card_revision,
                sentence: fingerprint.to_owned(),
            },
        }
    }

    /// Whether a pass naming `card_revision` was typed against the
    /// sentence the connector holds now (`current`): that grant has been
    /// sent the current sentence, and not after the pass's revision. No
    /// record: the grant was never sent this card, so no pass of it is.
    #[must_use]
    pub fn fresh(rec: Option<&Self>, current: &str, card_revision: u64) -> bool {
        rec.is_some_and(|r| r.sentence == current && card_revision >= r.card_revision)
    }
}

/// Where the card a change names stands, in this friend's conversation
/// (rule 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeOf {
    /// Kept, and none of its versions is open.
    Kept,
    /// A version of it is still open.
    Open,
}

/// What a card task is, from its sidecar and message (card.md § Passing a
/// card), once its shape is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind<'a> {
    /// A first pass: the gap words, the `card_revision` and the note.
    First {
        /// The card's skill.
        skill: &'a str,
        /// The friend's words for each gap.
        gaps: &'a [String],
        /// The Agent Card's `card_revision` the friend typed against.
        card_revision: u64,
        /// "+ Add a note", when there is one.
        note: Option<&'a str>,
    },
    /// "Something else": the friend's words.
    SomethingElse {
        /// The words.
        text: &'a str,
    },
    /// "Ask for a change" of the card `change_of`.
    Change {
        /// The card ID.
        change_of: &'a str,
        /// The note.
        note: &'a str,
    },
    /// A first pass under a card's skill with no `card` (rule 2).
    Bare,
}

/// The shape of a new task to an agent offered as cards: malformed
/// (`-32602`) when its sidecar and parts are not one of card.md's rows. A
/// file part beyond [`CARD_FILES_PER_PASS`], or where none may go, is not
/// malformed: rule 8 refuses it later ([`check`]). Returns the kind and the
/// number of file parts.
///
/// # Errors
///
/// The `-32602` refusal.
pub fn classify<'a>(
    skill_id: Option<&'a str>,
    card: Option<&'a CardPass>,
    msg: &'a Message,
) -> Result<(Kind<'a>, usize), Refusal> {
    if msg.parts.iter().any(|p| p.data.is_some()) {
        return Err(invalid("a card task holds no data part"));
    }
    let texts: Vec<&str> = msg.parts.iter().filter_map(|p| p.text.as_deref()).collect();
    let files = msg
        .parts
        .iter()
        .filter(|p| p.text.is_none() && p.raw.is_none())
        .count();
    let shape = match card {
        None => None,
        Some(c) => Some(c.shape().ok_or(invalid("the card is malformed"))?),
    };
    let kind = match (skill_id, shape) {
        (
            Some(skill),
            Some(CardPassShape::First {
                gaps,
                card_revision,
            }),
        ) => {
            if texts.len() > 1 {
                return Err(invalid("a pass has at most one note"));
            }
            Kind::First {
                skill,
                gaps,
                card_revision,
                note: texts.first().copied(),
            }
        }
        (None, Some(CardPassShape::First { .. })) => {
            return Err(invalid("a card names its skill"));
        }
        (_, Some(CardPassShape::Change { change_of })) => {
            let [note] = texts[..] else {
                return Err(invalid("a change has exactly one note"));
            };
            if msg.reference_task_ids != [change_of] {
                return Err(invalid("a change names its card in referenceTaskIds"));
            }
            Kind::Change { change_of, note }
        }
        (None, None) => {
            let [text] = texts[..] else {
                return Err(invalid("\"Something else\" has exactly one text part"));
            };
            Kind::SomethingElse { text }
        }
        (Some(_), None) => Kind::Bare,
    };
    if !matches!(kind, Kind::Change { .. }) && !msg.reference_task_ids.is_empty() {
        return Err(invalid("only a change names another task"));
    }
    Ok((kind, files))
}

/// Rules 2 to 8 of card.md § What the connector refuses, in order, for a
/// new task of `kind` with `files` file parts, against the cards the
/// connector holds now (`cards`, skill → card). Rule 1 (the skill) is
/// admission's own and comes first. `change` is where the card a change
/// names stands (`None`: not this friend's in this conversation, or no
/// longer kept); `fresh` is the sentence record's answer for a first pass.
/// Returns the built words of a first pass.
///
/// # Errors
///
/// The refusal.
pub fn check(
    kind: &Kind<'_>,
    files: usize,
    cards: &BTreeMap<String, Card>,
    change: Option<ChangeOf>,
    fresh: bool,
) -> Result<Option<String>, Refusal> {
    let mut built = None;
    let file_ok = match kind {
        // Rule 2: every skill on an agent offered as cards has a card.
        Kind::Bare => {
            return Err(reject(
                TaskReason::CardNeeded,
                "this skill is a card: fill in its gaps",
            ));
        }
        Kind::First {
            skill, gaps, note, ..
        } => {
            let Some(card) = cards.get(*skill) else {
                // A skill the switches let through with no card: the
                // sentence it was typed against is not one held now.
                return Err(STALE);
            };
            built = Some(build_words(&card.sentence, gaps, *note, fresh)?);
            card.files
        }
        Kind::Change { note, .. } => {
            // Rule 3.
            match change {
                None => {
                    return Err(reject(
                        TaskReason::CardGone,
                        "that card is no longer kept; pass it again",
                    ));
                }
                Some(ChangeOf::Open) => {
                    return Err(invalid("a version of this card is still open"));
                }
                Some(ChangeOf::Kept) => {}
            }
            check_free_text(FreeText::ChangeNote, note)?;
            false
        }
        Kind::SomethingElse { text } => {
            check_free_text(FreeText::SomethingElse, text)?;
            false
        }
    };
    // Rule 8.
    if files > 0 && (!file_ok || files > CARD_FILES_PER_PASS) {
        return Err(reject(
            TaskReason::CardFileNotAllowed,
            "this card takes no file here",
        ));
    }
    Ok(built)
}

pub mod owner_sentence;

#[cfg(test)]
mod tests;
