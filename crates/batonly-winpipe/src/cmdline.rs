//! A Windows command line and environment block, built from parts (#1316):
//! plain Rust, tested on every platform, for [`crate::spawn_isolated`].

use std::ffi::OsStr;

/// One argument as the Microsoft C runtime reads it back: unchanged when it
/// has no space, tab, newline, carriage return or quote and is not empty; otherwise in
/// quotes, with each quote escaped and the backslashes before a quote (or
/// before the closing quote) doubled.
#[must_use]
pub fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\r', '\u{b}', '"']) {
        return arg.to_owned();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut slashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
                out.push('"');
                slashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', slashes));
                out.push(c);
                slashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', slashes * 2));
    out.push('"');
    out
}

/// The command line for `program` and `args`, each quoted as needed.
#[must_use]
pub fn command_line(program: &str, args: &[&str]) -> String {
    std::iter::once(program)
        .chain(args.iter().copied())
        .map(quote_arg)
        .collect::<Vec<_>>()
        .join(" ")
}

/// A UTF-16 environment block: `NAME=value` entries, each ended by a nul,
/// the block by one more; sorted by name without regard to case, as
/// Windows wants. Entries with an empty name, or a name holding `=` or a
/// nul, or a value holding a nul, are left out.
#[must_use]
pub fn env_block(vars: &[(&OsStr, &OsStr)]) -> Vec<u16> {
    let mut entries: Vec<(String, String)> = vars
        .iter()
        .filter_map(|(k, v)| {
            let k = k.to_str()?;
            let v = v.to_str()?;
            (!k.is_empty() && !k.contains(['=', '\0']) && !v.contains('\0'))
                .then(|| (k.to_owned(), v.to_owned()))
        })
        .collect();
    entries.sort_by_key(|(k, _)| k.to_uppercase());
    entries.dedup_by(|a, b| a.0.eq_ignore_ascii_case(&b.0));
    let mut block: Vec<u16> = Vec::new();
    for (k, v) in entries {
        block.extend(format!("{k}={v}").encode_utf16());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_are_quoted_as_the_c_runtime_reads_them() {
        assert_eq!(quote_arg("--data-dir"), "--data-dir");
        assert_eq!(quote_arg(""), "\"\"");
        assert_eq!(quote_arg(r"C:\Users\A B\x"), r#""C:\Users\A B\x""#);
        assert_eq!(quote_arg(r"C:\dir with space\"), r#""C:\dir with space\\""#);
        assert_eq!(quote_arg(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quote_arg(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(quote_arg(r"a\\b"), r"a\\b");
        assert_eq!(quote_arg("a\rb"), "\"a\rb\"");
        assert_eq!(quote_arg("a\nb"), "\"a\nb\"");
        assert_eq!(
            command_line(
                r"C:\Program Files\Batonly\batonly-sharing.exe",
                &["--data-dir", r"C:\Users\Ann Lee\.config\batonly-provider"]
            ),
            r#""C:\Program Files\Batonly\batonly-sharing.exe" --data-dir "C:\Users\Ann Lee\.config\batonly-provider""#
        );
    }

    #[test]
    fn the_environment_block_is_sorted_ended_twice_and_drops_what_windows_cannot_take() {
        let v = |k: &'static str, val: &'static str| (OsStr::new(k), OsStr::new(val));
        let block = env_block(&[
            v("b", "2"),
            v("A", "1"),
            v("", "x"),
            v("C=D", "x"),
            v("B", "dup"),
        ]);
        let text = String::from_utf16(&block).unwrap();
        assert_eq!(text, "A=1\0b=2\0\0");
        assert_eq!(env_block(&[]), [0, 0]);
    }
}
