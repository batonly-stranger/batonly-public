//! The connector with no console window, which the Windows sign-in task
//! runs (Phase 2B, G7 #1177): `batonly-connectorw --data-dir <dir>`.
//! Elsewhere, run `batonly-connector`.

#![windows_subsystem = "windows"]

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(windows)]
    {
        ExitCode::from(batonly_connector::service::run_windowless())
    }
    #[cfg(not(windows))]
    {
        eprintln!("batonly-connectorw is for Windows; run batonly-connector");
        ExitCode::from(2)
    }
}
