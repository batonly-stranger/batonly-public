//! Which files travel with a task, and a friend's file (Phase 2D, N22 of
//! `docs/dev/phase2d-note-part2.md`): the one place for their kinds and
//! size.
//!
//! - [`media_type_for`]: a file's media type from its name, as the app has
//!   always given it (`batonly-client` uses it from here).
//! - [`TEXT_APPLICATION_TYPES`]: the text formats sent with an
//!   `application/` media type, which the connector's text-only runtimes
//!   take beside `text/*`.
//! - [`FRIEND_FILE_MAX_BYTES`] and [`check_friend_file`]: a file a friend
//!   adds on the friend's page. Text documents only, 16 KiB ("about 5
//!   pages"), checked in the browser before it is sealed (C68) and at the
//!   relay's upload limit (C10), which both take the figure from here, and
//!   by the connector before the agent sees it (today through its own
//!   inline limit, `DEFAULT_INLINE_FILE_BYTES`, also 16 KiB).

use std::path::Path;

/// A friend's file, at most: 16 KiB of text, said as "about 5 pages" (N22).
pub const FRIEND_FILE_MAX_BYTES: u64 = 16 * 1024;

/// A friend's file name, at most, in UTF-8 bytes (the usual file-system
/// limit for one name).
pub const FRIEND_FILE_NAME_MAX_BYTES: usize = 255;

/// Text formats sent with an `application/` media type.
pub const TEXT_APPLICATION_TYPES: &[&str] = &[
    "application/json",
    "application/xml",
    "application/yaml",
    "application/x-yaml",
    "application/toml",
];

/// The media type for a file name, by extension; `application/octet-stream`
/// for anything unknown.
#[must_use]
pub fn media_type_for(name: &str) -> &'static str {
    let ext = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match ext.as_str() {
        "txt" | "log" | "text" | "rs" | "py" | "js" | "ts" | "sh" | "toml" | "c" | "h" | "go"
        | "java" => "text/plain",
        "md" | "markdown" => "text/markdown",
        "csv" => "text/csv",
        "html" | "htm" => "text/html",
        "json" => "application/json",
        "xml" => "text/xml",
        "yaml" | "yml" => "text/yaml",
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        _ => "application/octet-stream",
    }
}

/// Whether `media` (parameters and case ignored) is a text kind: `text/*`
/// or one of [`TEXT_APPLICATION_TYPES`].
#[must_use]
pub fn is_text_type(media: &str) -> bool {
    let media = media
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    media
        .strip_prefix("text/")
        .is_some_and(|sub| !sub.is_empty())
        || TEXT_APPLICATION_TYPES.contains(&media.as_str())
}

/// Why a friend's file is refused before it is sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FriendFileRefusal {
    /// Over [`FRIEND_FILE_MAX_BYTES`].
    TooLarge,
    /// Its name is empty, over [`FRIEND_FILE_NAME_MAX_BYTES`], or holds a
    /// control character.
    Name,
    /// Its name does not say a text document ([`media_type_for`] is not a
    /// text kind).
    Kind,
    /// Its bytes are not UTF-8 text.
    NotText,
}

impl FriendFileRefusal {
    /// A stable code: `file.too_large`, `file.name`, `file.kind`,
    /// `file.not_text`.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::TooLarge => "file.too_large",
            Self::Name => "file.name",
            Self::Kind => "file.kind",
            Self::NotText => "file.not_text",
        }
    }

    /// A fixed reason (never the file's name or content).
    #[must_use]
    pub fn detail(self) -> &'static str {
        match self {
            Self::TooLarge => "the file is over 16 KiB",
            Self::Name => "the file name is empty, too long or holds a control character",
            Self::Kind => "the file is not a text document",
            Self::NotText => "the file is not UTF-8 text",
        }
    }
}

/// Check a friend's file before it is sealed: its size first (so nothing
/// more is read of a file that is too large), then its name, its kind by
/// name, and that its bytes are UTF-8. Returns its media type.
///
/// # Errors
///
/// The first [`FriendFileRefusal`] that applies, in that order.
pub fn check_friend_file(name: &str, bytes: &[u8]) -> Result<&'static str, FriendFileRefusal> {
    if bytes.len() as u64 > FRIEND_FILE_MAX_BYTES {
        return Err(FriendFileRefusal::TooLarge);
    }
    if name.is_empty()
        || name.len() > FRIEND_FILE_NAME_MAX_BYTES
        || name.chars().any(char::is_control)
    {
        return Err(FriendFileRefusal::Name);
    }
    let media = media_type_for(name);
    if !is_text_type(media) {
        return Err(FriendFileRefusal::Kind);
    }
    if std::str::from_utf8(bytes).is_err() {
        return Err(FriendFileRefusal::NotText);
    }
    Ok(media)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limit_and_one_byte_over() {
        let at = vec![b'a'; 16 * 1024];
        assert_eq!(check_friend_file("notes.txt", &at), Ok("text/plain"));
        let over = vec![b'a'; 16 * 1024 + 1];
        assert_eq!(
            check_friend_file("notes.txt", &over),
            Err(FriendFileRefusal::TooLarge)
        );
        // Size is checked first: an over-size picture is "too large".
        assert_eq!(
            check_friend_file("a.png", &over),
            Err(FriendFileRefusal::TooLarge)
        );
    }

    #[test]
    fn kinds() {
        for (name, media) in [
            ("a.txt", "text/plain"),
            ("a.MD", "text/markdown"),
            ("a.csv", "text/csv"),
            ("a.json", "application/json"),
            ("a.yml", "text/yaml"),
            ("a.toml", "text/plain"),
            ("a.xml", "text/xml"),
            ("a.html", "text/html"),
        ] {
            assert_eq!(check_friend_file(name, b"x"), Ok(media), "{name}");
        }
        for name in ["a.pdf", "a.png", "a.jpg", "a.docx", "README", "a.", ".txt"] {
            assert_eq!(
                check_friend_file(name, b"x"),
                Err(FriendFileRefusal::Kind),
                "{name}"
            );
        }
        assert_eq!(
            check_friend_file("a.txt", &[0xff, 0xfe, 0x00]),
            Err(FriendFileRefusal::NotText)
        );
        assert_eq!(check_friend_file("a.txt", b""), Ok("text/plain"));
    }

    #[test]
    fn names() {
        for name in ["", "a\n.txt", "a\u{7f}.txt"] {
            assert_eq!(check_friend_file(name, b"x"), Err(FriendFileRefusal::Name));
        }
        let long = format!("{}.txt", "a".repeat(252));
        assert_eq!(long.len(), 256);
        assert_eq!(check_friend_file(&long, b"x"), Err(FriendFileRefusal::Name));
        assert!(check_friend_file(&long[1..], b"x").is_ok());
    }

    #[test]
    fn text_types() {
        assert!(is_text_type("text/plain; charset=utf-8"));
        assert!(is_text_type("Application/JSON"));
        assert!(!is_text_type("text/"));
        assert!(!is_text_type("application/pdf"));
        assert!(!is_text_type("application/octet-stream"));
    }
}
