//! `batonly-ssh`: Mode 3's SSH wrapper (mode3.md § 7.3).
//!
//! OpenClaw runs it as `sandbox.ssh.command`; Hermes finds it as the first
//! `ssh` on its per-attempt gateway's `PATH`, and as `scp` (a link named
//! `scp`, which adds `-S <this program>`). It finds the attempt through the
//! data directory (`$BATONLY_DATA_DIR`, else the connector's default under
//! the passwd home: `.config/batonly-provider`, or `.config/batonly` for a
//! connector set up there earlier; never `$HOME`).

use std::process::ExitCode;

#[cfg(unix)]
fn main() -> ExitCode {
    let Ok(all) = std::env::args_os()
        .map(std::ffi::OsString::into_string)
        .collect::<Result<Vec<String>, _>>()
    else {
        eprintln!("batonly-ssh: refused: an argument is not UTF-8");
        return ExitCode::from(255);
    };
    let (argv0, args) = all
        .split_first()
        .map_or(("", &[][..]), |(a, r)| (a.as_str(), r));
    let code = batonly_connector::mode3::wrapper::main_from_process(argv0, args);
    ExitCode::from(u8::try_from(code).unwrap_or(255))
}

#[cfg(not(unix))]
fn main() -> ExitCode {
    eprintln!("batonly-ssh: Mode 3 with B on Windows is not supported");
    ExitCode::from(255)
}
