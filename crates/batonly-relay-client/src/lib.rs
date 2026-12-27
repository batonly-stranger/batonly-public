//! Batonly relay client: everything a device needs to talk to a relay
//! ([docs/protocol/relay.md](../../../docs/protocol/relay.md), #10). The
//! relay server is the separate `batonly-relay` crate; apps depend on this
//! crate only (#327).
//!
//! - [`client::Client`] is a minimal client for the connector, A's app and tests.
//! - [`pairing`] runs a pairing session (#9) over [`client::Client`], for
//!   the inviter and the joiner.
//! - [`blob`] is the device side of the blob store (#12):
//!   [`blob::RelayBlobs`] over [`blob::BlobHttp`].
//! - [`frames`] holds the wire frames; [`limits::Limits`] are the limits a
//!   relay advertises in `hello`.
//! - [`stream`] is the Mode 3 stream (#22): an end-to-end encrypted,
//!   resumable byte stream through the relay's `/v1/stream`.
//! - [`clock`] is the time source, shared with the relay.
//! - [`device_dir`] is a device's data directory (identity and pinned
//!   peers), shared by the CLI, A's requester side and B's connector.

pub mod blob;
pub mod client;
pub mod clock;
pub mod device_dir;
pub mod frames;
pub mod limits;
pub mod pairing;
pub mod stream;
pub mod whoami;
