//! Shared core for Batonly: types and errors used by the relay, the connector,
//! A's desktop app and the `batonly` CLI.
//!
//! The protocol is specified in `docs/protocol/` (start at its README.md);
//! [`grant`], [`jcs`], [`jws`] and [`types`] implement the grant document
//! and its signing (#13); [`crypto`] (device identity and keys) and
//! [`envelope`] (signed sealed envelopes) implement end-to-end encryption
//! (#11); [`a2a`] holds the A2A v1.0 types and `a2a.*` payload bodies
//! (#14); [`pairing`] implements the QR / link pairing protocol (#9);
//! [`blob`] encrypts and checks blobs (#12); [`text`] shows untrusted text
//! with its invisible characters escaped (#152); [`mode3`] holds the Mode 3
//! sidecar block and `tunnel.*` payload bodies (#22); the
//! other modules are stubs until the issues that implement each
//! part of the spec fill them in.

pub mod a2a;
pub mod blob;
pub mod crypto;
pub mod envelope;
pub mod error;
pub mod file;
pub mod friends;
pub mod fsretry;
pub mod grant;
pub mod invite;
pub mod jcs;
pub mod jws;
pub mod log;
pub mod mailbox;
pub mod mode3;
pub mod pairing;
pub mod panic_hook;
pub mod protocol;
pub mod signal_guard;
#[cfg(feature = "sqlite")]
pub mod sqlite_open;
pub mod text;
pub mod types;

pub use error::{Error, Result};

/// The version of this crate, shared by every Batonly binary.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_set() {
        assert_ne!(VERSION, "");
    }
}
