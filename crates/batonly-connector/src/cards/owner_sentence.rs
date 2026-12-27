//! The owner's own sentence for a card (C20, C45; C102 #1822): the one
//! check that tells its causes apart, for the app's card screen
//! (`offer_card_sentence`) and the terminal's `batonly connector skills
//! sentence` alike, and the terminal's way of typing it, where a gap is
//! written in square brackets with its hint inside: `Plan a trip to
//! [where]`.

use super::{
    CARD_FIXED_CHARS, CARD_HINT_CHARS, GapPart, Sentence, SentencePart, TextPart, text_ok,
};

/// A gap whose hint is only spaces.
pub const GAP_EMPTY: &str = "sentence_gap_empty";
/// A line break or a character a person can't see.
pub const HIDDEN: &str = "sentence_hidden";
/// Fixed words over [`CARD_FIXED_CHARS`].
pub const TOO_LONG: &str = "sentence_too_long";
/// A gap's hint over [`CARD_HINT_CHARS`].
pub const HINT_TOO_LONG: &str = "sentence_hint_too_long";
/// Anything else card.md's rule refuses (no gap, too many parts or gaps, a
/// bracket left open or closed twice).
pub const REFUSED: &str = "sentence_refused";

/// The sentence to keep, from the owner's `parts`, or the code of the first
/// cause it can't be kept for: [`GAP_EMPTY`], [`HIDDEN`], [`TOO_LONG`],
/// [`HINT_TOO_LONG`], else [`REFUSED`] for anything
/// [`Sentence::check`] refuses. Text parts left empty are dropped first,
/// so emptying a box of fixed words takes those words out.
///
/// # Errors
///
/// The code.
pub fn to_save(parts: Vec<SentencePart>) -> Result<Sentence, &'static str> {
    let s = Sentence(
        parts
            .into_iter()
            .filter(|p| !matches!(p, SentencePart::Text(t) if t.text.is_empty()))
            .collect(),
    );
    let mut fixed = 0usize;
    let (mut empty, mut hidden, mut long_hint) = (false, false, false);
    for p in &s.0 {
        match p {
            SentencePart::Text(t) => {
                fixed += t.text.chars().count();
                hidden |= !text_ok(&t.text, false);
            }
            SentencePart::Gap(g) => {
                empty |= g.gap.trim().is_empty();
                hidden |= !text_ok(&g.gap, false);
                long_hint |= g.gap.chars().count() > CARD_HINT_CHARS;
            }
        }
    }
    let code = if empty {
        Some(GAP_EMPTY)
    } else if hidden {
        Some(HIDDEN)
    } else if fixed > CARD_FIXED_CHARS {
        Some(TOO_LONG)
    } else if long_hint {
        Some(HINT_TOO_LONG)
    } else if s.check().is_err() {
        Some(REFUSED)
    } else {
        None
    };
    match code {
        Some(c) => Err(c),
        None => Ok(s),
    }
}

/// The parts of a sentence typed with its gaps in square brackets:
/// `Plan a trip to [where]` is the words "Plan a trip to " and a gap whose
/// hint is "where". Everything is kept as typed (spaces included); a gap
/// has no first word.
///
/// # Errors
///
/// [`REFUSED`]: a `[` inside a gap, a `]` outside one, or a gap not closed.
pub fn parse(typed: &str) -> Result<Vec<SentencePart>, &'static str> {
    let mut parts = Vec::new();
    let mut now = String::new();
    let mut in_gap = false;
    for c in typed.chars() {
        match (c, in_gap) {
            ('[', false) => {
                parts.push(SentencePart::Text(TextPart {
                    text: std::mem::take(&mut now),
                }));
                in_gap = true;
            }
            (']', true) => {
                parts.push(SentencePart::Gap(GapPart {
                    gap: std::mem::take(&mut now),
                    word: None,
                }));
                in_gap = false;
            }
            ('[' | ']', _) => return Err(REFUSED),
            (c, _) => now.push(c),
        }
    }
    if in_gap {
        return Err(REFUSED);
    }
    parts.push(SentencePart::Text(TextPart { text: now }));
    Ok(parts)
}

/// `s` written as the terminal takes it: its words, and each gap's hint in
/// square brackets (a gap's first word, which only the app can give, before
/// the brackets).
#[must_use]
pub fn shown(s: &Sentence) -> String {
    s.0.iter()
        .map(|p| match p {
            SentencePart::Text(t) => t.text.clone(),
            SentencePart::Gap(g) => match &g.word {
                Some(w) => format!("{w} [{}]", g.gap),
                None => format!("[{}]", g.gap),
            },
        })
        .collect()
}

#[cfg(test)]
mod tests;
