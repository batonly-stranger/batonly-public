//! The sharing icon (#1316): while the Batonly app is closed and this
//! computer shares, a tray icon says so. Design: `design-1316-icon.md`
//! revision 2 (Randy: READY, SECURITY READY).
//!
//! What this program is and is not:
//!
//! * It **holds no key and changes no trust.** It contains no other Batonly
//!   crate: `scripts/ci/check-sharing-icon-deps.py` checks every crate in its
//!   tree against `ALLOWED_CRATES`, and `scripts/ci/scan-sharing-icon.py`
//!   looks for key strings in the built program.
//! * It **turns nothing off itself.** Its menu is the state line, the one
//!   item the app's own menu has under it ([`switch`], C52), and "Open
//!   Batonly". Each item only starts the app with one fixed argument
//!   ([`launch::args`]): "Turn sharing off" asks the app to do what its own
//!   menu item does (`--open=sharing-off`; the app acts only while sharing
//!   is on and its menu is there), "See why…" opens Settings, Sharing.
//! * It **knows only what its parent writes** to its standard input: one
//!   line per state ([`state`]). It writes nothing back (its output is null).
//! * It **shows only while the app is not running** ([`menu::visible`]).
//!
//! Everything here but [`windows`] is plain code that runs and is tested on
//! every system. The tray itself is Windows only for now; macOS and Linux
//! follow in #1348.

pub mod args;
pub mod hint;
pub mod launch;
pub mod lock;
pub mod log;
pub mod menu;
pub mod restart;
pub mod state;
pub mod switch;
/// The Windows version resource (`build.rs` includes this file too).
#[cfg(test)]
mod version_res;

#[cfg(all(windows, feature = "ui"))]
pub mod windows;
