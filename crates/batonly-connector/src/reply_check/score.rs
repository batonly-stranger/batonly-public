//! The scorer: the four signals over a normalised reply, the bounded
//! decoders, and the work bound.
//!
//! Every loop is linear in the text (or bounded by the index size) and
//! charges a work budget; going over the budget gives
//! [`Verdict::Unavailable`], never an unbounded run.

use base64::Engine as _;
use base64::alphabet;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};

use super::index::{
    CODE_PREFIX, HashSetId, ReplyIndex, SHINGLE, WINDOW_ALPHA, WINDOW_UNSPACED, pow_mod, push,
    roll, shingle_at, word_hashes,
};
use super::normalise::{Normalised, is_unspaced, normalise};
use super::{HitClass, ScanOptions, Unavailable, Verdict};

/// A reply (all its parts, joined) larger than this is not scanned.
pub(crate) const MAX_SCAN_BYTES: usize = 16 * 1024 * 1024;
/// All decoded text of one reply together: at most this many bytes.
const MAX_DECODED: usize = 8 * 1024 * 1024;
/// The work budget of one check, in character-steps. A 16 MiB reply with
/// every decoded form costs well under this; an adversarial one is cut off.
const MAX_WORK: u64 = 900_000_000;
/// The requester's own text is read up to this many bytes.
const MAX_OWN_BYTES: usize = 1024 * 1024;
/// Consecutive shingles that make a verbatim run (8 or more words).
const RUN_SHINGLES: usize = 4;
/// Order-preserving overlap needed, in percent of the skill's tokens.
const ORDER_PCT: usize = 50;
/// The same when the requester asked directly: 30 percent lower.
const ORDER_PCT_TIGHT: usize = 35;
/// A base64 or hex run shorter than this is not decoded.
const MIN_ENCODED_RUN: usize = 16;

/// One decoder: the reply to its decoded text, if it applies.
type Form = fn(&str, &mut usize) -> Result<Option<String>, Unavailable>;

/// The work left for one check.
struct Budget(u64);

impl Budget {
    fn charge(&mut self, n: usize) -> Result<(), Unavailable> {
        let n = n as u64;
        if n > self.0 {
            self.0 = 0;
            return Err(Unavailable::WorkBound);
        }
        self.0 -= n;
        Ok(())
    }
}

/// The parts of the requester's own message that match the index, so a run
/// the requester supplied is not held against the reply (shingles and
/// windows only: never for codes or token order).
#[derive(Default)]
struct Own {
    shingles: HashSetId,
    alpha: HashSetId,
    unspaced: HashSetId,
}

impl ReplyIndex {
    /// Checks `reply` against the indexed skills.
    ///
    /// Pure: no I/O, no clock, no logging. The verdict carries a class code
    /// only, never text or an offset.
    #[must_use]
    pub(crate) fn check(&self, reply: &str, opts: &ScanOptions<'_>) -> Verdict {
        self.check_bounded(reply, opts, MAX_WORK)
    }

    /// [`check`](Self::check) with a chosen work budget (tests use a small
    /// one to reach the work bound).
    pub(crate) fn check_bounded(
        &self,
        reply: &str,
        opts: &ScanOptions<'_>,
        max_work: u64,
    ) -> Verdict {
        match self.check_inner(reply, opts, max_work) {
            Ok(v) => v,
            Err(u) => Verdict::Unavailable(u),
        }
    }

    fn check_inner(
        &self,
        reply: &str,
        opts: &ScanOptions<'_>,
        max_work: u64,
    ) -> Result<Verdict, Unavailable> {
        if self.is_empty() {
            return Ok(Verdict::Clear);
        }
        if reply.len() > MAX_SCAN_BYTES {
            return Err(Unavailable::TooLarge);
        }
        let mut budget = Budget(max_work);
        let own = self.own_text(opts.requester_text, &mut budget)?;

        budget.charge(reply.len())?;
        let plain = normalise(reply).ok_or(Unavailable::TooLarge)?;
        if let Some(c) = self.scan_text(&plain, &own, &mut budget)? {
            return Ok(Verdict::Hit(c));
        }

        // The simple re-encodings, depth 1: each decoded form is scanned
        // with the same signals as the plain text.
        let mut decoded_bytes = 0usize;
        let forms: [Form; 4] = [url_form, base64_form, hex_form, rot13_form];
        for form in forms {
            let Some(text) = form(reply, &mut decoded_bytes)? else {
                continue;
            };
            budget.charge(text.len())?;
            let n = normalise(&text).ok_or(Unavailable::TooLarge)?;
            drop(text);
            if let Some(c) = self.scan_text(&n, &own, &mut budget)? {
                return Ok(Verdict::Hit(c));
            }
        }

        if self.scan_order(&plain, opts.tightened, &mut budget)? {
            return Ok(Verdict::Hit(HitClass::Fingerprint));
        }
        Ok(Verdict::Clear)
    }

    /// S1, S2 and S3 over one normalised text.
    fn scan_text(
        &self,
        n: &Normalised,
        own: &Own,
        b: &mut Budget,
    ) -> Result<Option<HitClass>, Unavailable> {
        if self.scan_codes(n, b)? {
            return Ok(Some(HitClass::Secret));
        }
        if self.scan_shingles(n, own, b)? {
            return Ok(Some(HitClass::Verbatim));
        }
        if self.scan_windows(n, own, b)? {
            return Ok(Some(HitClass::Squeezed));
        }
        Ok(None)
    }

    /// S1: a code-like literal of the skill, found in the squeezed stream
    /// (so separators, case and spacing do not matter).
    fn scan_codes(&self, n: &Normalised, b: &mut Budget) -> Result<bool, Unavailable> {
        let chars = &n.chars;
        if self.codes.is_empty() || chars.len() < CODE_PREFIX {
            return Ok(false);
        }
        b.charge(chars.len())?;
        let base = self.key.window_base();
        let top = pow_mod(base, CODE_PREFIX - 1);
        let mut raw = 0u64;
        for (i, &c) in chars.iter().enumerate() {
            if i + 1 < CODE_PREFIX {
                raw = push(raw, base, c);
                continue;
            }
            raw = if i + 1 == CODE_PREFIX {
                push(raw, base, c)
            } else {
                roll(raw, base, top, chars[i - CODE_PREFIX], c)
            };
            let Some(entries) = self.codes.get(&self.key.window_finish(raw, CODE_PREFIX)) else {
                continue;
            };
            let start = i + 1 - CODE_PREFIX;
            for e in entries {
                let end = start + e.len;
                if end <= chars.len() {
                    b.charge(e.len)?;
                    if self.key.window(&chars[start..end]) == e.hash {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    /// S2: four consecutive shingles of the skill, 8 or more words in a row.
    /// A run that lies wholly in the requester's own text is ignored.
    fn scan_shingles(
        &self,
        n: &Normalised,
        own: &Own,
        b: &mut Budget,
    ) -> Result<bool, Unavailable> {
        if self.shingles.is_empty() || n.words.len() < SHINGLE {
            return Ok(false);
        }
        b.charge(n.words.len().saturating_mul(SHINGLE))?;
        let hs = word_hashes(&self.key, n);
        let mut run = 0usize;
        let mut run_has_free = false;
        for w in hs.windows(SHINGLE) {
            if let Some(h) = shingle_at(&self.key, w).filter(|h| self.shingles.contains(h)) {
                run += 1;
                run_has_free |= !own.shingles.contains(&h);
                if run >= RUN_SHINGLES && run_has_free {
                    return Ok(true);
                }
            } else {
                run = 0;
                run_has_free = false;
            }
        }
        Ok(false)
    }

    /// S3: a window of 40 squeezed characters (12 inside unspaced scripts)
    /// that the skill has, forward or reversed.
    fn scan_windows(&self, n: &Normalised, own: &Own, b: &mut Budget) -> Result<bool, Unavailable> {
        let chars = &n.chars;
        if (self.windows_alpha.is_empty() && self.windows_unspaced.is_empty())
            || chars.len() < WINDOW_UNSPACED
        {
            return Ok(false);
        }
        b.charge(chars.len().saturating_mul(2))?;
        let base = self.key.window_base();
        let top_a = pow_mod(base, WINDOW_ALPHA - 1);
        let top_u = pow_mod(base, WINDOW_UNSPACED - 1);
        let (mut raw_a, mut raw_u) = (0u64, 0u64);
        let mut unspaced_run = 0usize;
        for (i, &c) in chars.iter().enumerate() {
            raw_a = if i < WINDOW_ALPHA {
                push(raw_a, base, c)
            } else {
                roll(raw_a, base, top_a, chars[i - WINDOW_ALPHA], c)
            };
            raw_u = if i < WINDOW_UNSPACED {
                push(raw_u, base, c)
            } else {
                roll(raw_u, base, top_u, chars[i - WINDOW_UNSPACED], c)
            };
            unspaced_run = if is_unspaced(c) { unspaced_run + 1 } else { 0 };
            if i + 1 >= WINDOW_ALPHA {
                let h = self.key.window_finish(raw_a, WINDOW_ALPHA);
                if self.windows_alpha.contains(&h) && !own.alpha.contains(&h) {
                    return Ok(true);
                }
            }
            if unspaced_run >= WINDOW_UNSPACED {
                let h = self.key.window_finish(raw_u, WINDOW_UNSPACED);
                if self.windows_unspaced.contains(&h) && !own.unspaced.contains(&h) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// S4: the skill's distinctive tokens, in skill order. The reply is
    /// reduced to those tokens; in each stretch of twice the skill's token
    /// count, the longest order-preserving overlap (first occurrence of each
    /// token) must reach the threshold.
    fn scan_order(
        &self,
        n: &Normalised,
        tightened: bool,
        b: &mut Budget,
    ) -> Result<bool, Unavailable> {
        if self.orders.is_empty() {
            return Ok(false);
        }
        b.charge(n.words.len().saturating_mul(4))?;
        let mut seqs: Vec<Vec<u32>> = vec![Vec::new(); self.orders.len()];
        for i in 0..n.words.len() {
            if let Some(hits) = self.tokens.get(&self.key.word(n.word(i))) {
                for &(skill, pos) in hits {
                    if let Some(s) = seqs.get_mut(usize::from(skill)) {
                        s.push(pos);
                    }
                }
            }
        }
        let pct = if tightened {
            ORDER_PCT_TIGHT
        } else {
            ORDER_PCT
        };
        let mut v: Vec<u64> = Vec::new();
        for (skill, seq) in seqs.iter().enumerate() {
            let len = self.orders[skill].len;
            let need = (len * pct).div_ceil(100).max(1);
            if seq.len() < need {
                continue;
            }
            let mut stamp = vec![0u32; len];
            let mut epoch = 0u32;
            let mut start = 0usize;
            while start < seq.len() {
                let end = (start + 2 * len).min(seq.len());
                epoch += 1;
                let mut first: Vec<u32> = Vec::new();
                for &p in &seq[start..end] {
                    if let Some(slot) = stamp.get_mut(p as usize)
                        && *slot != epoch
                    {
                        *slot = epoch;
                        first.push(p);
                    }
                }
                b.charge(end - start)?;
                if first.len() >= need {
                    b.charge(
                        first
                            .len()
                            .saturating_mul(len.div_ceil(64))
                            .saturating_add(len),
                    )?;
                    if lcs(len, &first, &mut v) >= need {
                        return Ok(true);
                    }
                }
                start += len;
            }
        }
        Ok(false)
    }

    /// The part of the requester's own message that matches the index.
    fn own_text(&self, text: Option<&str>, b: &mut Budget) -> Result<Own, Unavailable> {
        let mut own = Own::default();
        let Some(text) = text else {
            return Ok(own);
        };
        let mut cut = text.len().min(MAX_OWN_BYTES);
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        let text = &text[..cut];
        b.charge(text.len())?;
        let n = normalise(text).ok_or(Unavailable::TooLarge)?;
        let hs = word_hashes(&self.key, &n);
        for w in hs.windows(SHINGLE) {
            if let Some(h) = shingle_at(&self.key, w).filter(|h| self.shingles.contains(h)) {
                own.shingles.insert(h);
            }
        }
        for w in n.chars.windows(WINDOW_ALPHA) {
            let h = self.key.window(w);
            if self.windows_alpha.contains(&h) {
                own.alpha.insert(h);
            }
        }
        for w in n.chars.windows(WINDOW_UNSPACED) {
            let h = self.key.window(w);
            if self.windows_unspaced.contains(&h) {
                own.unspaced.insert(h);
            }
        }
        Ok(own)
    }
}

/// Length of the longest common subsequence of the skill's order
/// `0..n` and `seq` (positions, each at most once), by the bit-parallel
/// method: one bit per skill token, a carry-propagating add per reply
/// token. `v` is scratch space.
pub(crate) fn lcs(skill_len: usize, seq: &[u32], bits: &mut Vec<u64>) -> usize {
    let words = skill_len.div_ceil(64);
    bits.clear();
    bits.resize(words, u64::MAX);
    for &p in seq {
        let p = p as usize;
        if p >= skill_len {
            continue;
        }
        let (word, bit) = (p / 64, 1u64 << (p % 64));
        if bits[word] & bit == 0 {
            continue;
        }
        let old = bits[word];
        let (sum, mut carry) = old.overflowing_add(bit);
        bits[word] = sum | (old & !bit);
        let mut next = word + 1;
        while carry && next < words {
            let cur = bits[next];
            let (sum, over) = cur.overflowing_add(1);
            bits[next] = sum | cur;
            carry = over;
            next += 1;
        }
    }
    let mut ones = 0usize;
    for (at, w) in bits.iter().enumerate() {
        let valid = (skill_len - at * 64).min(64);
        let mask = if valid == 64 {
            u64::MAX
        } else {
            (1u64 << valid) - 1
        };
        ones += (w & mask).count_ones() as usize;
    }
    skill_len - ones
}

// ---- the simple decoders (depth 1, bounded) --------------------------------

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn count_decoded(total: &mut usize, add: usize) -> Result<(), Unavailable> {
    *total = total.saturating_add(add);
    if *total > MAX_DECODED {
        return Err(Unavailable::DecodeBound);
    }
    Ok(())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decoding of the whole reply, when it has three or more `%XX`.
#[allow(clippy::unnecessary_wraps, reason = "the signature all decoders share")]
fn url_form(reply: &str, total: &mut usize) -> Result<Option<String>, Unavailable> {
    let bytes = reply.as_bytes();
    let escapes = bytes
        .windows(3)
        .filter(|w| w[0] == b'%' && hex_val(w[1]).is_some() && hex_val(w[2]).is_some())
        .count();
    if escapes < 3 {
        return Ok(None);
    }
    // Not counted against the decode bound: the output is never longer than
    // the input, and the scan of it is charged to the work budget.
    let _ = total;
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push(h * 16 + l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    Ok(Some(lossy(&out)))
}

/// Decoded base64 (standard or URL-safe alphabet, padding optional) of
/// every run of 16 or more base64 characters, joined by newlines.
fn base64_form(reply: &str, total: &mut usize) -> Result<Option<String>, Unavailable> {
    const ENGINE: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_encode_padding(false)
            .with_decode_padding_mode(DecodePaddingMode::RequireNone)
            .with_decode_allow_trailing_bits(true),
    );
    let is_b64 = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_');
    let mut out = String::new();
    for run in runs(reply.as_bytes(), is_b64) {
        if run.len() < MIN_ENCODED_RUN {
            continue;
        }
        let mut text: Vec<u8> = run
            .iter()
            .map(|&b| match b {
                b'-' => b'+',
                b'_' => b'/',
                other => other,
            })
            .collect();
        if text.len() % 4 == 1 {
            text.pop();
        }
        count_decoded(total, text.len() / 4 * 3)?;
        if let Ok(bytes) = ENGINE.decode(&text) {
            out.push_str(&lossy(&bytes));
            out.push('\n');
        }
    }
    Ok((!out.is_empty()).then_some(out))
}

/// Decoded hex of every run of 16 or more hex digits, joined by newlines.
fn hex_form(reply: &str, total: &mut usize) -> Result<Option<String>, Unavailable> {
    let mut out = String::new();
    for run in runs(reply.as_bytes(), |b| hex_val(b).is_some()) {
        if run.len() < MIN_ENCODED_RUN {
            continue;
        }
        count_decoded(total, run.len() / 2)?;
        let bytes: Vec<u8> = run
            .as_chunks::<2>()
            .0
            .iter()
            .filter_map(|p| Some(hex_val(p[0])? * 16 + hex_val(p[1])?))
            .collect();
        out.push_str(&lossy(&bytes));
        out.push('\n');
    }
    Ok((!out.is_empty()).then_some(out))
}

/// The reply with each ASCII letter rotated by 13.
#[allow(clippy::unnecessary_wraps, reason = "the signature all decoders share")]
fn rot13_form(reply: &str, total: &mut usize) -> Result<Option<String>, Unavailable> {
    // Not a decode: the size is already bounded and its scan is charged.
    let _ = total;
    Ok(Some(
        reply
            .chars()
            .map(|c| match c {
                'a'..='z' => char::from((c as u8 - b'a' + 13) % 26 + b'a'),
                'A'..='Z' => char::from((c as u8 - b'A' + 13) % 26 + b'A'),
                other => other,
            })
            .collect(),
    ))
}

/// Maximal runs of bytes for which `keep` holds.
fn runs(bytes: &[u8], keep: impl Fn(u8) -> bool) -> Vec<&[u8]> {
    // Only runs of MIN_ENCODED_RUN or more are kept, so a text of short runs
    // does not build a long list.
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    for (i, &b) in bytes.iter().enumerate() {
        match (keep(b), start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                if i - s >= MIN_ENCODED_RUN {
                    out.push(&bytes[s..i]);
                }
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start
        && bytes.len() - s >= MIN_ENCODED_RUN
    {
        out.push(&bytes[s..]);
    }
    out
}
