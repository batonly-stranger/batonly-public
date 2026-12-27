//! The index: keyed hashes of what a skill's text contains, built once from
//! the approved skills. It holds no skill text: shingle sets, window sets,
//! code hashes and token-order lists, all keyed with a per-start random key.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::hash::{BuildHasherDefault, Hasher};

use super::normalise::{Normalised, is_distinctive, is_stop, is_unspaced, normalise};

/// A skill's file may be at most this many bytes.
pub(crate) const MAX_SKILL_BYTES: usize = 16 * 1024;
/// All indexed skills together: at most this many characters.
pub(crate) const MAX_TOTAL_CHARS: usize = 20_000;
/// At most this many skills in one index.
pub(crate) const MAX_SKILLS: usize = 32;
/// At most this many code-like literals in one index.
pub(crate) const MAX_CODES: usize = 1024;

/// Words in one shingle.
pub(crate) const SHINGLE: usize = 5;
/// Squeezed-character window for alphabetic scripts.
pub(crate) const WINDOW_ALPHA: usize = 40;
/// Squeezed-character window for unspaced scripts.
pub(crate) const WINDOW_UNSPACED: usize = 12;
/// A code is found by this many leading characters, then verified in full.
pub(crate) const CODE_PREFIX: usize = 6;
/// A code-like literal has at least this many letters and digits.
const CODE_MIN: usize = 6;
/// ... and at most this many.
const CODE_MAX: usize = 128;
/// The order signal needs at least this many distinctive tokens in a skill.
pub(crate) const MIN_ORDER_TOKENS: usize = 12;

// ---- keyed hashing ---------------------------------------------------------

/// The modulus of the polynomial hashes: the Mersenne prime 2^61 - 1.
const P: u64 = (1 << 61) - 1;

fn mulmod(a: u64, b: u64) -> u64 {
    let t = u128::from(a) * u128::from(b);
    // The split keeps both halves below 2^61 + 1.
    let lo = u64::try_from(t & u128::from(P)).unwrap_or(0);
    let hi = u64::try_from(t >> 61).unwrap_or(0);
    let mut r = lo + hi;
    for _ in 0..2 {
        if r >= P {
            r -= P;
        }
    }
    r
}

fn addmod(a: u64, b: u64) -> u64 {
    let r = a + b;
    if r >= P { r - P } else { r }
}

fn splitmix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// The per-start random key all hashes depend on. Not a MAC: the index is
/// held in memory only, and the key stops two starts from sharing hash
/// values and stops a requester from precomputing collisions.
#[derive(Clone)]
pub(crate) struct IndexKey {
    word_base: u64,
    shingle_base: u64,
    window_base: u64,
    mix_word: u64,
    mix_shingle: u64,
    mix_window: u64,
}

// Never prints the key.
impl fmt::Debug for IndexKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IndexKey(..)")
    }
}

impl IndexKey {
    /// A key from 32 bytes of seed (tests use fixed seeds).
    pub(crate) fn from_seed(seed: [u8; 32]) -> Self {
        let mut words = [0u64; 4];
        for (w, chunk) in words.iter_mut().zip(seed.as_chunks::<8>().0) {
            *w = u64::from_le_bytes(*chunk);
        }
        let mut s = words[0] ^ splitmix(words[1]) ^ splitmix(splitmix(words[2]));
        let mut next = || {
            s = splitmix(s ^ words[3]);
            s
        };
        // Bases in [2^20, P - 2^20): far from the weak small values.
        let mut base = || (1 << 20) + next() % (P - (1 << 21));
        Self {
            word_base: base(),
            shingle_base: base(),
            window_base: base(),
            mix_word: next(),
            mix_shingle: next(),
            mix_window: next(),
        }
    }

    /// A fresh random key from the operating system.
    pub(crate) fn random() -> Result<Self, IndexError> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| IndexError::NoRandomness)?;
        Ok(Self::from_seed(seed))
    }

    /// The hash of one word.
    pub(crate) fn word(&self, chars: &[char]) -> u64 {
        let mut h = 0u64;
        for &c in chars {
            h = addmod(mulmod(h, self.word_base), u64::from(u32::from(c)) + 1);
        }
        splitmix(h ^ self.mix_word ^ (chars.len() as u64))
    }

    /// The hash of a shingle of word hashes.
    pub(crate) fn shingle(&self, words: &[u64]) -> u64 {
        let mut h = 0u64;
        for &w in words {
            h = addmod(mulmod(h, self.shingle_base), w % P);
        }
        splitmix(h ^ self.mix_shingle)
    }

    /// The base of the window polynomial (the scan rolls it).
    pub(crate) fn window_base(&self) -> u64 {
        self.window_base
    }

    /// Finishes a window polynomial value.
    pub(crate) fn window_finish(&self, raw: u64, len: usize) -> u64 {
        splitmix(raw ^ self.mix_window ^ ((len as u64) << 40))
    }

    /// The raw window polynomial of `chars`.
    pub(crate) fn window_raw(&self, chars: &[char]) -> u64 {
        let mut h = 0u64;
        for &c in chars {
            h = addmod(mulmod(h, self.window_base), u64::from(u32::from(c)) + 1);
        }
        h
    }

    /// The finished window hash of `chars`.
    pub(crate) fn window(&self, chars: &[char]) -> u64 {
        self.window_finish(self.window_raw(chars), chars.len())
    }
}

/// `base^(n - 1) mod P`, the factor a rolling window removes.
pub(crate) fn pow_mod(base: u64, mut n: usize) -> u64 {
    let mut result = 1u64;
    let mut b = base;
    while n > 0 {
        if n & 1 == 1 {
            result = mulmod(result, b);
        }
        b = mulmod(b, b);
        n >>= 1;
    }
    result
}

/// Rolling update: `raw` of a window of `len` characters, with `out`
/// leaving and `inc` entering. `top` is `base^(len - 1)`.
pub(crate) fn roll(raw: u64, base: u64, top: u64, out: char, inc: char) -> u64 {
    let out_term = mulmod(u64::from(u32::from(out)) + 1, top);
    let without = if raw >= out_term {
        raw - out_term
    } else {
        raw + P - out_term
    };
    addmod(mulmod(without, base), u64::from(u32::from(inc)) + 1)
}

/// `raw` after appending `inc` to a partial window.
pub(crate) fn push(raw: u64, base: u64, inc: char) -> u64 {
    addmod(mulmod(raw, base), u64::from(u32::from(inc)) + 1)
}

/// Hashes are already keyed and mixed: use them as they are.
#[derive(Default, Clone, Copy)]
pub(crate) struct Identity(u64);

impl Hasher for Identity {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(b);
        }
    }
    fn write_u64(&mut self, n: u64) {
        self.0 = n;
    }
}

pub(crate) type HashSetId = HashSet<u64, BuildHasherDefault<Identity>>;
pub(crate) type HashMapId<V> = HashMap<u64, V, BuildHasherDefault<Identity>>;

// ---- the index -------------------------------------------------------------

/// Why an index could not be built. Fixed strings, never skill text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IndexError {
    /// One skill is over [`MAX_SKILL_BYTES`].
    SkillTooLarge,
    /// The skills together are over [`MAX_TOTAL_CHARS`].
    TooMuchText,
    /// More than [`MAX_SKILLS`] skills.
    TooManySkills,
    /// More than [`MAX_CODES`] code-like literals.
    TooManyCodes,
    /// No random key could be made.
    NoRandomness,
}

impl fmt::Display for IndexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SkillTooLarge => "a skill is over the reply check size limit",
            Self::TooMuchText => "the skills together are over the reply check size limit",
            Self::TooManySkills => "too many skills for the reply check",
            Self::TooManyCodes => "too many code-like literals for the reply check",
            Self::NoRandomness => "no randomness for the reply check key",
        })
    }
}

impl std::error::Error for IndexError {}

/// One code-like literal's hash, found by its leading characters.
#[derive(Clone, Copy)]
pub(crate) struct CodeEntry {
    pub len: usize,
    pub hash: u64,
}

/// One skill's distinctive tokens, in skill order, first occurrence only.
pub(crate) struct OrderList {
    pub len: usize,
}

/// What a skill's text contains, as keyed hashes.
pub(crate) struct ReplyIndex {
    pub(crate) key: IndexKey,
    /// Five-word shingles that are not made only of stopwords.
    pub(crate) shingles: HashSetId,
    /// 40-character squeezed windows, forward and reversed.
    pub(crate) windows_alpha: HashSetId,
    /// 12-character windows of unspaced scripts, forward and reversed.
    pub(crate) windows_unspaced: HashSetId,
    /// Code-like literals by the hash of their first [`CODE_PREFIX`] chars.
    pub(crate) codes: HashMapId<Vec<CodeEntry>>,
    pub(crate) code_count: usize,
    /// Per skill with enough distinctive tokens: how many.
    pub(crate) orders: Vec<OrderList>,
    /// Token hash to (skill, position in its order list).
    pub(crate) tokens: HashMapId<Vec<(u16, u32)>>,
}

// Never prints hashes: counts only.
impl fmt::Debug for ReplyIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplyIndex")
            .field("shingles", &self.shingles.len())
            .field(
                "windows",
                &(self.windows_alpha.len() + self.windows_unspaced.len()),
            )
            .field("codes", &self.code_count)
            .field("ordered_skills", &self.orders.len())
            .finish_non_exhaustive()
    }
}

impl ReplyIndex {
    /// Builds the index from the approved skills' `SKILL.md` texts.
    ///
    /// The frontmatter `name` and `description` (public on the card) are
    /// left out. `skills` is the text of each skill as the connector holds
    /// it.
    pub(crate) fn build(skills: &[&str], key: IndexKey) -> Result<Self, IndexError> {
        if skills.len() > MAX_SKILLS {
            return Err(IndexError::TooManySkills);
        }
        let mut total = 0usize;
        for s in skills {
            if s.len() > MAX_SKILL_BYTES {
                return Err(IndexError::SkillTooLarge);
            }
            total += s.chars().count();
        }
        if total > MAX_TOTAL_CHARS {
            return Err(IndexError::TooMuchText);
        }
        let mut idx = Self {
            key,
            shingles: HashSetId::default(),
            windows_alpha: HashSetId::default(),
            windows_unspaced: HashSetId::default(),
            codes: HashMapId::default(),
            code_count: 0,
            orders: Vec::new(),
            tokens: HashMapId::default(),
        };
        for text in skills {
            let body = strip_public_fields(text);
            idx.add_skill(&body)?;
        }
        Ok(idx)
    }

    /// Whether nothing is indexed (a reply then needs no check).
    pub(crate) fn is_empty(&self) -> bool {
        self.shingles.is_empty()
            && self.windows_alpha.is_empty()
            && self.windows_unspaced.is_empty()
            && self.codes.is_empty()
            && self.orders.is_empty()
    }

    fn add_skill(&mut self, body: &str) -> Result<(), IndexError> {
        // Codes are read from the folded characters with separators kept,
        // so they are found in a reply however it spaces them.
        self.add_codes(body)?;
        // The index is built from a bounded text: normalise cannot overflow.
        let Some(n) = normalise(body) else {
            return Ok(());
        };
        add_shingles(&self.key, &n, &mut self.shingles);
        add_windows(
            &self.key,
            &n.chars,
            &mut self.windows_alpha,
            &mut self.windows_unspaced,
        );
        let mut rev = n.chars.clone();
        rev.reverse();
        add_windows(
            &self.key,
            &rev,
            &mut self.windows_alpha,
            &mut self.windows_unspaced,
        );
        self.add_order(&n);
        Ok(())
    }

    fn add_codes(&mut self, body: &str) -> Result<(), IndexError> {
        for canon in code_candidates(body) {
            let h = self.key.window(&canon);
            let prefix = self.key.window(&canon[..CODE_PREFIX]);
            let e = self.codes.entry(prefix).or_default();
            if e.iter().any(|c| c.hash == h && c.len == canon.len()) {
                continue;
            }
            if self.code_count >= MAX_CODES {
                return Err(IndexError::TooManyCodes);
            }
            e.push(CodeEntry {
                len: canon.len(),
                hash: h,
            });
            self.code_count += 1;
        }
        Ok(())
    }

    fn add_order(&mut self, n: &Normalised) {
        let mut seen = HashSetId::default();
        let mut list = Vec::new();
        for i in 0..n.words.len() {
            let w = n.word(i);
            if !is_distinctive(w) {
                continue;
            }
            let h = self.key.word(w);
            if seen.insert(h) {
                list.push(h);
            }
        }
        if list.len() < MIN_ORDER_TOKENS {
            return;
        }
        let Ok(skill) = u16::try_from(self.orders.len()) else {
            return;
        };
        for (pos, h) in list.iter().enumerate() {
            if let Ok(pos) = u32::try_from(pos) {
                self.tokens.entry(*h).or_default().push((skill, pos));
            }
        }
        self.orders.push(OrderList { len: list.len() });
    }
}

/// Word hashes of `n`, with a stopword flag.
pub(crate) fn word_hashes(key: &IndexKey, n: &Normalised) -> Vec<(u64, bool)> {
    (0..n.words.len())
        .map(|i| {
            let w = n.word(i);
            (key.word(w), is_stop(w))
        })
        .collect()
}

/// The shingle hash at each position, `None` for a stopword-only shingle.
pub(crate) fn shingle_at(key: &IndexKey, ring: &[(u64, bool)]) -> Option<u64> {
    if ring.len() < SHINGLE || ring.iter().all(|(_, stop)| *stop) {
        return None;
    }
    let mut hs = [0u64; SHINGLE];
    for (slot, (h, _)) in hs.iter_mut().zip(ring) {
        *slot = *h;
    }
    Some(key.shingle(&hs))
}

fn add_shingles(key: &IndexKey, n: &Normalised, out: &mut HashSetId) {
    let hs = word_hashes(key, n);
    for w in hs.windows(SHINGLE) {
        if let Some(h) = shingle_at(key, w) {
            out.insert(h);
        }
    }
}

fn add_windows(key: &IndexKey, chars: &[char], alpha: &mut HashSetId, unspaced: &mut HashSetId) {
    for w in chars.windows(WINDOW_ALPHA) {
        alpha.insert(key.window(w));
    }
    for w in chars.windows(WINDOW_UNSPACED) {
        if w.iter().all(|c| is_unspaced(*c)) {
            unspaced.insert(key.window(w));
        }
    }
}

// ---- what is left out ------------------------------------------------------

/// `text` without the frontmatter `name` and `description` fields (public
/// on the card, so not secret). An unterminated frontmatter is kept whole:
/// indexing more is the safe side.
pub(crate) fn strip_public_fields(text: &str) -> String {
    let t = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = t.split_inclusive('\n');
    let Some(first) = lines.next() else {
        return String::new();
    };
    if first.trim_end() != "---" {
        return t.to_owned();
    }
    let rest: Vec<&str> = lines.collect();
    let Some(close) = rest.iter().position(|l| l.trim_end() == "---") else {
        return t.to_owned();
    };
    let mut out = String::new();
    let mut skipping = false;
    for l in &rest[..close] {
        let top_level = !l.starts_with([' ', '\t']) && !l.trim().is_empty();
        if top_level {
            let key = l.split(':').next().unwrap_or("").trim();
            skipping = key == "name" || key == "description";
        }
        if !skipping {
            out.push_str(l);
        }
    }
    for l in &rest[close + 1..] {
        out.push_str(l);
    }
    out
}

// ---- code-like literals ----------------------------------------------------

/// Identifiers that look like codes but are everyday names: dropped from
/// the candidate list. (B can also drop a candidate at approval: PR 5.)
const COMMON_IDENTIFIERS: &[&str] = &[
    "base64",
    "blake2b",
    "blake2s",
    "blake3",
    "chacha20",
    "curve25519",
    "ed25519",
    "es256",
    "http1",
    "http2",
    "http3",
    "ipv4",
    "ipv6",
    "iso8601",
    "md5sum",
    "oauth2",
    "openid4vp",
    "rfc2119",
    "rfc3339",
    "rfc7519",
    "sha1sum",
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "sha3",
    "tls12",
    "tls13",
    "ucs2",
    "utf16",
    "utf32",
    "utf8",
    "x25519",
    "x509",
    "ssh2",
    "ipv4addr",
    "python3",
    "python312",
    "log4j",
    "ec2",
    "s3bucket",
    "k8s",
    "i18n",
    "l10n",
    "a11y",
];

/// Code-like literals in `body`: tokens of 6 or more letters and digits with
/// at least one of each, in canonical form (folded, separators removed).
/// Each whitespace token is tried whole and split at `=`, `:` and `/`.
fn code_candidates(body: &str) -> Vec<Vec<char>> {
    let mut out: Vec<Vec<char>> = Vec::new();
    let mut seen: HashSet<Vec<char>> = HashSet::new();
    let mut add = |piece: &str| {
        let Some(n) = normalise(piece) else {
            return;
        };
        let canon = n.chars;
        if canon.len() < CODE_MIN || canon.len() > CODE_MAX {
            return;
        }
        let digit = canon.iter().any(char::is_ascii_digit);
        let letter = canon.iter().any(|c| c.is_alphabetic());
        if !(digit && letter) {
            return;
        }
        let s: String = canon.iter().collect();
        if COMMON_IDENTIFIERS.contains(&s.as_str()) {
            return;
        }
        if seen.insert(canon.clone()) {
            out.push(canon);
        }
    };
    for tok in body.split_whitespace() {
        add(tok);
        for piece in tok.split(['=', ':', '/', ',', ';', '"', '\'']) {
            if piece.len() != tok.len() {
                add(piece);
            }
        }
    }
    out
}
