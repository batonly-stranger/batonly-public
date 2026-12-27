//! The command line: exactly `--data-dir <folder>`, the sharing part's data
//! folder (where the icon's lock is). Anything else is refused.

use std::ffi::OsString;
use std::path::PathBuf;

/// The exit code for a command line that is not exactly the one above.
pub const EXIT_USAGE: u8 = 2;

/// The data folder from `args` (without the program's own name).
///
/// # Errors
/// A plain sentence for the log, when the arguments are not exactly
/// `--data-dir <folder>` with a non-empty folder.
pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<PathBuf, &'static str> {
    let mut it = args.into_iter();
    let (Some(flag), Some(dir), None) = (it.next(), it.next(), it.next()) else {
        return Err("expected exactly: --data-dir <folder>");
    };
    if flag != "--data-dir" {
        return Err("expected exactly: --data-dir <folder>");
    }
    if dir.is_empty() {
        return Err("the data folder is empty");
    }
    Ok(PathBuf::from(dir))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    #[test]
    fn only_data_dir_and_a_folder() {
        assert_eq!(parse(os(&["--data-dir", "d"])).unwrap(), PathBuf::from("d"));
        for bad in [
            &[][..],
            &["--data-dir"][..],
            &["--data-dir", ""][..],
            &["--data-dir", "d", "x"][..],
            &["--data-dir=d"][..],
            &["--dir", "d"][..],
        ] {
            assert!(parse(os(bad)).is_err(), "{bad:?}");
        }
    }
}
