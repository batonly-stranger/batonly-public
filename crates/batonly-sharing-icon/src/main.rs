//! `batonly-sharing --data-dir <folder>`: the sharing icon (#1316). The
//! sharing part starts it (#1316 PR 3); nothing starts it yet.
//!
//! Windows only for now. On macOS and Linux (#1348) this program builds, so
//! the workspace builds and tests the same everywhere, and says it is not
//! available there: simpler than leaving it out of those builds, which would
//! need a target rule in the workspace and in every check that names it.

#![cfg_attr(windows, windows_subsystem = "windows")]

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(windows)]
    {
        batonly_sharing_icon::windows::run()
    }
    #[cfg(not(windows))]
    {
        eprintln!("batonly-sharing: the sharing icon is not available on this system yet");
        ExitCode::SUCCESS
    }
}
