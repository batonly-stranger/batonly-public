//! Shared test support for A's Mode 3 tests (#22): a fake sandbox backend
//! and a scripted B. Include it with `mod support;`.
//!
//! Nothing here needs the Mode 3 host (`Mode3Host`), which is not merged: the
//! fakes are written against the public surfaces that exist today
//! (`batonly_sandbox::SandboxProvider`, the tunnel end's `SshServer`, the
//! `power` backend, the Requester's receive and outbox). The host-side seams
//! are marked `SEAM` in each file.
#![allow(dead_code, unreachable_pub)]

pub mod fake_sandbox;
pub mod scripted_b;
