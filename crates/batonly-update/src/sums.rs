//! `SHA256SUMS`, as `scripts/release/package.py` writes it and
//! `scripts/release/verify-release.py` reads it.

use std::collections::BTreeMap;

use crate::UpdateError;

/// Parse `SHA256SUMS`: lines of `<64 lowercase hex>  <name>`, each ending
/// in `\n` (split on `\n` only), names plain (no paths, not hidden), none
/// twice, at least one.
///
/// # Errors
///
/// [`UpdateError::BadSums`].
pub fn parse(data: &[u8]) -> Result<BTreeMap<String, String>, UpdateError> {
    let bad = |why: String| UpdateError::BadSums(why);
    let text = std::str::from_utf8(data).map_err(|_| bad("not UTF-8".into()))?;
    let Some(body) = text.strip_suffix('\n') else {
        return Err(bad("doesn't end with a newline".into()));
    };
    let mut sums = BTreeMap::new();
    for (n, line) in body.split('\n').enumerate() {
        let n = n + 1;
        let Some((digest, name)) = line.split_once("  ") else {
            return Err(bad(format!("line {n} isn't `<sha256>  <name>`")));
        };
        let hex = digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !hex {
            return Err(bad(format!("line {n}: not a SHA-256")));
        }
        if !plain_name(name) {
            return Err(bad(format!("line {n}: {name:?} isn't a plain file name")));
        }
        if sums.insert(name.to_owned(), digest.to_owned()).is_some() {
            return Err(bad(format!("lists {name} twice")));
        }
    }
    Ok(sums)
}

/// `[A-Za-z0-9][A-Za-z0-9._+-]*`, the names `verify-release.py` accepts.
pub(crate) fn plain_name(name: &str) -> bool {
    let mut b = name.bytes();
    b.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && b.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-'))
}
