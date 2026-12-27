//! The key-file rules of `build.rs`, kept apart so `src/tests.rs` can test
//! them (#263): the embedded files (`minisign.pub`, `minisign-next.pub`)
//! hold one key each, and no key of `minisign-retired.pub` is embedded.
//! `scripts/release/keyset.py check` makes the full check of the files.

/// The key lines of a `minisign.pub`-style text (every line that isn't
/// empty or a comment), trimmed.
fn key_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("untrusted comment:"))
}

/// The text to embed, from the embedded files that exist (`(name, text)`),
/// checked against the retired keys' text, if that file exists.
///
/// # Errors
///
/// An embedded file without exactly one key, or a retired key that is also
/// an embedded one.
pub fn embedded_keys(embedded: &[(&str, &str)], retired: Option<&str>) -> Result<String, String> {
    let mut keys = String::new();
    let mut lines = Vec::new();
    for (name, text) in embedded {
        let mine: Vec<&str> = key_lines(text).collect();
        if mine.len() != 1 {
            return Err(format!(
                "scripts/release/{name} must hold exactly one key, it holds {}",
                mine.len()
            ));
        }
        lines.extend(mine);
        keys.push_str(text);
        if !text.ends_with('\n') {
            keys.push('\n');
        }
    }
    if let Some(text) = retired
        && let Some(k) = key_lines(text).find(|k| lines.contains(k))
    {
        return Err(format!(
            "scripts/release/minisign-retired.pub holds {k}, which is also an embedded key: a retired key is never embedded"
        ));
    }
    Ok(keys)
}
