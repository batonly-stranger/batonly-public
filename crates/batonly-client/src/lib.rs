//! A's side of Batonly, shared by the desktop app (`apps/desktop`) and the
//! `batonly` CLI (#15).
//!
//! - [`model`]: what A sees, in the protocol's terms (`docs/protocol/`).
//! - [`backend`]: the [`backend::AppBackend`] seam between A's UIs and the
//!   network. [`relay_backend::RelayBackend`] is the real one;
//!   [`mock::MockBackend`] is a dev and test backend with simulated peers
//!   (`BATONLY_BACKEND=mock` in the app).
//! - [`cards`]: verified Agent Card plus grant to what A is offered.
//! - [`validate`]: checks before sending, mirroring B's admission order.
//! - [`estimate`]: what a task is likely to cost, from earlier ones (#46).
//! - [`results`]: a finished task's local results folder.
//! - [`files`]: files A attaches; [`blobs`]: sending them and fetching
//!   result files through the relay blob store.
//! - [`bounds`]: how much one task may make A store.
//! - [`store`]: A's durable local state (tasks, sequence numbers, outbox, relay cursor).
//! - [`pairing`]: pairing from the app (show or join a link, safety code).
//! - [`mode3`]: Mode 3 on A: the tunnel end that serves B's tool calls
//!   from A's sandbox (#22).
//! - [`power`]: keep A's computer awake while a Mode 3 turn runs (#20).
//! - [`requester`]: A's side over the real relay: send tasks to a paired B
//!   under its grant, receive and apply its events (`batonly task`).

// Unit tests open SQLite files of their own directly; the product code opens
// a file by its path only through `batonly_core::sqlite_open` or with a
// reasoned allow (the crate's `clippy.toml`, #1340).
#![cfg_attr(test, allow(clippy::disallowed_methods))]

// `test-support` holds hooks for this crate's own integration tests. It is
// never on in an app build (`scripts/ci/check-test-features.sh` checks the
// feature graph); a release build with it does not compile.
#[cfg(all(feature = "test-support", not(debug_assertions)))]
compile_error!(
    "the `test-support` feature of batonly-client is for its own tests: never in a release build"
);

pub mod backend;
pub mod blobs;
pub mod bounds;
pub mod cards;
pub mod clock;
pub mod credentials;
pub mod estimate;
pub mod files;
mod localfs;
pub mod mock;
pub mod mode3;
pub mod model;
pub mod pairing;
pub mod power;
pub mod relay_backend;
pub mod requester;
pub mod results;
pub mod settle;
pub mod store;
pub mod validate;
