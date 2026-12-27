//! Normalisation: one function, applied identically to a skill when the
//! index is built and to a reply when it is checked.
//!
//! The text is folded character by character (markdown emphasis marks and
//! hidden characters dropped, Unicode NFKC, lowercase, accents and other
//! combining marks dropped, a small look-alike skeleton), then split into words by
//! [`crate::disclosure::words`]. The result keeps two views: the words, and
//! the same characters squeezed into one stream with the separators removed.

use std::fmt;

use batonly_core::text::is_hidden;
use unicode_normalization::UnicodeNormalization as _;
use unicode_normalization::char::is_combining_mark;

/// A chunk of folded text is handed to `words()` once it reaches this many
/// bytes and the next separator arrives, so a large reply is never held as
/// one `Vec<String>`.
const CHUNK: usize = 64 * 1024;

/// Folded text: the squeezed character stream and the word ranges in it.
#[derive(Default, Clone, PartialEq, Eq)]
pub(crate) struct Normalised {
    /// Every letter and digit of the folded text, in order, separators
    /// removed.
    pub chars: Vec<char>,
    /// Half-open ranges of `chars`, one per word.
    pub words: Vec<(u32, u32)>,
}

// Never prints text: the type holds skill or reply content.
impl fmt::Debug for Normalised {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Normalised")
            .field("chars", &self.chars.len())
            .field("words", &self.words.len())
            .finish()
    }
}

impl Normalised {
    /// The characters of word `i`.
    pub(crate) fn word(&self, i: usize) -> &[char] {
        let (a, b) = self.words[i];
        &self.chars[a as usize..b as usize]
    }

    /// The words as a string, one space between words. Normalising this
    /// string again gives the same string.
    #[cfg(test)]
    pub(crate) fn joined(&self) -> String {
        let mut out = String::new();
        for i in 0..self.words.len() {
            if i > 0 {
                out.push(' ');
            }
            out.extend(self.word(i));
        }
        out
    }
}

/// `text` folded and split. Pure and total.
///
/// Returns `None` when the text has more characters than a `u32` can index
/// (never for text within the scan bound).
pub(crate) fn normalise(text: &str) -> Option<Normalised> {
    let mut out = Normalised::default();
    let mut chunk = String::new();
    for c in fold_chars(text) {
        if chunk.len() >= CHUNK && !c.is_alphanumeric() {
            append_words(&mut out, &chunk)?;
            chunk.clear();
        }
        chunk.push(c);
    }
    append_words(&mut out, &chunk)?;
    Some(out)
}

fn append_words(out: &mut Normalised, chunk: &str) -> Option<()> {
    for w in crate::disclosure::words(chunk) {
        let start = u32::try_from(out.chars.len()).ok()?;
        out.chars.extend(w.chars());
        let end = u32::try_from(out.chars.len()).ok()?;
        out.words.push((start, end));
    }
    Some(())
}

/// The folded characters of `text`: a lazy pipeline, so the folded text is
/// never held whole.
fn fold_chars(text: &str) -> impl Iterator<Item = char> + '_ {
    text.chars()
        // Markdown emphasis and code marks join the halves of a word
        // (`ig**no**re`); other markup already separates words.
        .filter(|&c| !matches!(c, '*' | '~' | '`') && !is_hidden(c))
        .nfkc()
        .flat_map(char::to_lowercase)
        // Decomposed, so an accent is a separate mark that is then dropped.
        .nfkd()
        .filter(|&c| !is_combining_mark(c))
        .map(skeleton)
}

/// Maps look-alike letters of other scripts to the Latin letter they
/// imitate. A small table, not the full Unicode confusables data: the point
/// is the common Cyrillic and Greek swaps. One arm per letter, so the table
/// reads as a table. It is applied to the skill and
/// the reply alike, so genuine text in those scripts still matches itself.
#[allow(clippy::match_same_arms, reason = "one arm per look-alike letter")]
fn skeleton(c: char) -> char {
    match c {
        // Cyrillic
        'а' => 'a',
        'е' | 'ё' => 'e',
        'о' => 'o',
        'р' => 'p',
        'с' => 'c',
        'х' => 'x',
        'у' => 'y',
        'і' | 'ї' | 'ı' | 'ɩ' => 'i',
        'ј' => 'j',
        'ѕ' => 's',
        'ԁ' => 'd',
        'һ' => 'h',
        'ԛ' => 'q',
        'ԝ' => 'w',
        'ӏ' => 'l',
        'ɡ' => 'g',
        // Greek
        'ο' => 'o',
        'α' | 'ɑ' => 'a',
        'ν' => 'v',
        'ρ' => 'p',
        'ι' => 'i',
        'κ' => 'k',
        'υ' => 'u',
        _ => c,
    }
}

/// Scripts written without spaces between words. A run of these is one
/// "word" for `words()`, so the character-run signal handles them.
pub(crate) fn is_unspaced(c: char) -> bool {
    matches!(u32::from(c),
        0x0E00..=0x0EFF      // Thai, Lao
        | 0x1000..=0x109F    // Myanmar
        | 0x1780..=0x17FF    // Khmer
        | 0x3040..=0x30FF    // Hiragana, Katakana
        | 0x3400..=0x4DBF    // CJK extension A
        | 0x4E00..=0x9FFF    // CJK unified
        | 0xF900..=0xFAFF    // CJK compatibility
        | 0x20000..=0x2FA1F  // CJK extensions B to F, supplement
    )
}

/// Words too common to carry a signal: a five-word shingle made only of
/// these is dropped, and they are never "distinctive" tokens. Sorted, for
/// binary search.
pub(crate) const STOP: &[&str] = &[
    "a", "about", "after", "again", "all", "also", "always", "am", "an", "and", "any", "are", "as",
    "at", "be", "because", "been", "before", "being", "between", "both", "but", "by", "can",
    "could", "did", "do", "does", "doing", "done", "each", "either", "else", "every", "for",
    "from", "get", "give", "given", "had", "has", "have", "having", "he", "her", "here", "hers",
    "him", "his", "how", "i", "if", "in", "into", "is", "it", "its", "just", "keep", "let", "like",
    "make", "many", "may", "me", "might", "more", "most", "much", "must", "my", "never", "no",
    "nor", "not", "now", "of", "off", "on", "once", "one", "only", "or", "other", "our", "out",
    "over", "own", "same", "shall", "she", "should", "so", "some", "such", "than", "that", "the",
    "their", "them", "then", "there", "these", "they", "this", "those", "through", "to", "too",
    "under", "until", "up", "upon", "us", "use", "used", "using", "very", "was", "we", "were",
    "what", "when", "where", "whether", "which", "while", "who", "whom", "why", "will", "with",
    "within", "without", "would", "you", "your", "yours",
];

/// Whether `word` is one of [`STOP`].
pub(crate) fn is_stop(word: &[char]) -> bool {
    if word.is_empty() || word.len() > 8 {
        return false;
    }
    let mut buf = [0u8; 8];
    for (b, c) in buf.iter_mut().zip(word) {
        match u8::try_from(u32::from(*c)) {
            Ok(x) if x.is_ascii() => *b = x,
            _ => return false,
        }
    }
    let w = &buf[..word.len()];
    STOP.binary_search_by(|s| s.as_bytes().cmp(w)).is_ok()
}

/// Whether `word` counts as a "distinctive" token for the order signal: not
/// a stopword, and either five or more characters or containing a digit.
pub(crate) fn is_distinctive(word: &[char]) -> bool {
    !is_stop(word) && (word.len() >= 5 || word.iter().any(char::is_ascii_digit))
}
