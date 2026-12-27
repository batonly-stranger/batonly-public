//! The reply check: an offline detector that says whether a reply carries
//! the text of a shared skill (#846, plan revision 2).
//!
//! This is PR 1 of the plan: the detector library only. It is pure (no I/O,
//! no async, no clock, no logging) and is called from nowhere yet. PR 3a
//! wires it into the delivery path.
//!
//! What it looks for, on text normalised the same way for the skill and the
//! reply ([`normalise`]):
//!
//! - **S1, code-like literals** of the skill (letters and digits mixed),
//!   matched with separators removed and in four simple re-encodings;
//! - **S2, verbatim word runs**: eight or more words in a row;
//! - **S3, squeezed-character runs**: a long run of letters once spaces and
//!   punctuation are removed (shorter for scripts written without spaces);
//! - **S4, rare-token order**: the skill's distinctive words appearing in
//!   the skill's order (catches rewording that keeps the words).
//!
//! It does not catch a reply that rewords, translates or summarises a skill
//! and keeps none of its codes, numbers or names. The tests pin that limit
//! so no claim can overstate what the check does.
//!
//! A hit is a [`HitClass`] code and nothing else: never the text, a span or
//! an offset. Types that hold content print lengths only in `Debug`.

#![allow(
    dead_code,
    reason = "PR 3a (#846) wires the detector; this PR is the library and its tests only"
)]

mod index;
mod normalise;
mod score;

#[cfg(test)]
mod tests;

#[allow(unused_imports, reason = "the surface PR 3a calls")]
pub(crate) use index::{IndexError, IndexKey, ReplyIndex};
#[allow(unused_imports, reason = "the surface PR 3a calls")]
pub(crate) use score::MAX_SCAN_BYTES;

use std::fmt;

/// Which kind of signal fired. The only thing a hit tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HitClass {
    /// A code-like literal of the skill (S1).
    Secret,
    /// A verbatim run of words (S2).
    Verbatim,
    /// A squeezed-character run (S3).
    Squeezed,
    /// The skill's rare tokens in the skill's order (S4).
    Fingerprint,
}

impl HitClass {
    /// The stable code written to audit records and shown to B's CLI.
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Verbatim => "verbatim",
            Self::Squeezed => "squeezed",
            Self::Fingerprint => "fingerprint",
        }
    }
}

/// Why a reply could not be checked. Fail closed: the caller treats this
/// like a hit that may be retried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unavailable {
    /// The reply is over [`MAX_SCAN_BYTES`].
    TooLarge,
    /// The work bound was reached.
    WorkBound,
    /// The decoded forms of the reply were over the decode bound.
    DecodeBound,
}

/// The answer of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Nothing found.
    Clear,
    /// A signal fired: withhold the reply.
    Hit(HitClass),
    /// The check could not run to the end.
    Unavailable(Unavailable),
}

/// How to read one reply.
#[derive(Clone, Copy, Default)]
pub(crate) struct ScanOptions<'a> {
    /// The requester's message matched the request rule: the order signal's
    /// threshold drops 30 percent.
    pub tightened: bool,
    /// The text of the requester's own message (text parts only). A verbatim
    /// run that lies wholly in it is ignored. Never used for S1 or S4.
    pub requester_text: Option<&'a str>,
}

// Never prints the requester's text.
impl fmt::Debug for ScanOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanOptions")
            .field("tightened", &self.tightened)
            .field("requester_text_len", &self.requester_text.map(str::len))
            .finish()
    }
}
