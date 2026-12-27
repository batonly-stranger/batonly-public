//! Error type shared across Batonly crates.

/// Errors returned by `batonly-core`.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A feature that is specified but not built yet.
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
}

/// Convenience alias for results that use [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn displays_message() {
        let err = Error::NotImplemented("mailbox");
        assert_eq!(err.to_string(), "not implemented: mailbox");
    }
}
