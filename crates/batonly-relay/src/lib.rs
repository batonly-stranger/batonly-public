//! Batonly relay: a WebSocket server with a durable mailbox per device
//! ([docs/protocol/relay.md](../../../docs/protocol/relay.md), #10).
//!
//! Devices authenticate with their Ed25519 key (the device ID is the public
//! key; there are no accounts), push signed sealed envelopes to paired
//! devices, and receive them in push or pull mode with at-least-once
//! delivery. The relay reads only the envelope header and never decrypts.
//!
//! - [`server::start`] runs the relay; [`config::Config`] configures it.
//! - [`mailbox::Mailbox`] is the storage seam, with [`mailbox::SqliteMailbox`]
//!   (MVP) and [`mailbox::MemoryMailbox`] (tests).
//! - [`blob`] is the blob store (#12): upload slots and storage backends.
//! - [`proxy`] finds the client's IP address behind Cloudflare (#38).
//! - [`vitals`] is the opt-in usage-vitals collector (G22a): off by default.
//! - [`metrics`] serves Prometheus metrics on a loopback-only listener (#38).
//!
//! The device side (client, pairing, blob transfers, wire frames, the data
//! directory) is the `batonly-relay-client` crate, which apps depend on
//! instead of this one (#327).

pub mod app_cleanup;
pub mod blob;
pub mod browser_cleanup;
pub mod config;
mod conn;
pub mod envelope;
mod http_conn;
pub mod ip_limits;
pub mod listener;
pub mod mailbox;
pub mod metrics;
pub mod proxy;
pub mod rate;
pub mod server;
mod stream;
pub mod vitals;

#[doc(hidden)]
pub use server::start_with_store;
pub use server::{Running, start};
