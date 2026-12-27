//! A key the owner gives the terminal (C102, #1822: the AI key for friends'
//! cards, the web search key): never a command-line argument, so it lands
//! in no shell history and no process list. It is read from a file only
//! the owner can read, or typed at a prompt that does not show it. It is
//! never printed back, logged or shown, and the buffers that held it are
//! wiped when dropped.
//!
//! **The file** is read under the starter key file's rules
//! (`batonly_connector::starter_key::read_private`): a regular file, not a
//! link, the owner's own, readable by nobody else, one name, at most 4 KB.
//! Any other file is refused with Dee's one line (17 Dec 2026, F3); a
//! missing file with her other. On Windows no owner or permission check is
//! made, as for the starter key.
//!
//! **Typed:** at a terminal the echo is turned off while the key is typed
//! (Unix: the terminal's `ECHO`; Windows: the console's echo), and a Ctrl-C
//! puts it back before the command ends ([`typed`]). Standard input that is
//! not a terminal (a pipe) is read as it comes.

use std::io::{self, BufRead as _, IsTerminal as _, Write as _};
use std::path::Path;

use batonly_connector::starter_key::{Problem, read_private};
use clap::error::{ContextKind, ContextValue, ErrorKind};
use zeroize::Zeroizing;

/// The line for a file that can't be used (Dee, F3).
#[must_use]
pub(crate) fn cant_use(file: &Path) -> String {
    format!(
        "Batonly can't use {}. Put only the key in a file that only you can read, then try again.",
        shown(file)
    )
}

/// The line for a path where there is no file (Dee, F3).
#[must_use]
pub(crate) fn no_file(file: &Path) -> String {
    format!("There is no file at {}.", shown(file))
}

/// After a key saved from `file`: Batonly keeps its own copy, so the file
/// may go (Dee).
#[must_use]
pub(crate) fn may_delete(file: &Path) -> String {
    format!(
        "You can now delete {}; Batonly keeps its own copy.",
        shown(file)
    )
}

/// `file` as the terminal may show it: the owner's own path, with any
/// control character escaped.
fn shown(file: &Path) -> String {
    crate::commands::clean_line(&file.to_string_lossy())
}

/// After words typed past the file's path (Dee, 17 Dec): never repeated.
pub(crate) const EXTRA_WORDS: &str = "Type only the file's path after add. Nothing was saved.";

/// Which key a command takes, for Dee's line when the key itself was typed
/// in place of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Service {
    /// The AI key for friends' cards (`sk-or-`).
    OpenRouter,
    /// The web search key (`tvly-`): its command is in debug builds only
    /// until web search is released.
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    Tavily,
}

impl Service {
    fn start(self) -> &'static str {
        match self {
            Self::OpenRouter => "sk-or-",
            Self::Tavily => "tvly-",
        }
    }

    /// The key itself was typed where the file goes (Dee, 17 Dec): the
    /// line never repeats it.
    pub(crate) fn typed_on_command_line(self) -> &'static str {
        match self {
            Self::OpenRouter => {
                "That looks like the key itself, so nothing was saved. Your terminal keeps what you type, so treat this key as seen: delete it on OpenRouter and make a new one. Then run batonly connector key add with nothing after it, and paste the new key when asked."
            }
            Self::Tavily => {
                "That looks like the key itself, so nothing was saved. Your terminal keeps what you type, so treat this key as seen: delete it on Tavily and make a new one. Then run batonly connector web-search add with nothing after it, and paste the new key when asked."
            }
        }
    }
}

/// Whether what was typed in place of the file is the key itself: no such
/// path, and it starts as `service`'s keys do.
pub(crate) fn looks_like_key(file: &Path, service: Service) -> bool {
    std::fs::symlink_metadata(file).is_err()
        && file
            .to_str()
            .is_some_and(|s| s.trim().starts_with(service.start()))
}

/// The arguments of `add`, checked before anything is read: `Err` is the
/// line to print (none of them repeated).
///
/// # Errors
///
/// Words past the path, or the key itself in place of the file.
pub(crate) fn check_args(
    file: Option<&Path>,
    extra: &[std::ffi::OsString],
    service: Service,
) -> Result<(), &'static str> {
    if file.is_some_and(|f| looks_like_key(f, service)) {
        return Err(service.typed_on_command_line());
    }
    if !extra.is_empty() {
        return Err(EXTRA_WORDS);
    }
    Ok(())
}

/// Words typed after `key` or `web-search` (or after `remove`) that are not
/// one of its commands: refused without repeating them when one looks like
/// a key (Dee's line), else as an unknown command (clap's own words, which
/// repeat the word).
pub(crate) fn refuse_words(words: &[std::ffi::OsString], service: Service) -> u8 {
    if words
        .iter()
        .any(|w| looks_like_key(Path::new(w), service) || w.to_str().is_none())
    {
        eprintln!("{}", service.typed_on_command_line());
        return crate::exit::NOT_DONE;
    }
    // clap's own error for an unexpected argument, as it prints it.
    let mut e =
        clap::Error::new(ErrorKind::UnknownArgument).with_cmd(&clap::Command::new("batonly"));
    let first = words
        .first()
        .map(|w| crate::commands::clean_line(&w.to_string_lossy()))
        .unwrap_or_default();
    e.insert(ContextKind::InvalidArg, ContextValue::String(first));
    let _ = e.print();
    crate::exit::USAGE
}

/// The key in `file`, trimmed. An empty file is refused like any other
/// file that holds no key.
///
/// # Errors
///
/// Dee's line for the file.
pub(crate) fn from_file(file: &Path) -> Result<Zeroizing<String>, String> {
    match read_private(file) {
        Ok(k) if k.is_empty() => Err(cant_use(file)),
        Ok(k) => Ok(k),
        Err(Problem::Missing) => Err(no_file(file)),
        Err(_) => Err(cant_use(file)),
    }
}

/// The key, typed after `prompt` (Dee's words), not shown as it is typed.
/// `None` when nothing was typed or it could not be read.
///
/// **Ctrl-C** (#1899, Randy): at a terminal the key is read a key press at
/// a time with the terminal's own Ctrl-C handling off (Unix: `ISIG` and
/// `ICANON` off with `ECHO`), so a Ctrl-C reaches this read as a byte: what
/// was typed is wiped, the terminal's settings are put back, and only then
/// does the command end ([`crate::exit::INTERRUPTED`], no word printed).
/// On Windows the console's own Ctrl-C ends the process, after a handler
/// has put the console's echo back (`batonly_winpipe::console`).
pub(crate) fn typed(prompt: &str) -> Option<Zeroizing<String>> {
    if !io::stdin().is_terminal() {
        let mut line = Zeroizing::new(String::with_capacity(4096));
        return match io::stdin().lock().read_line(&mut line) {
            Ok(n) if n > 0 => {
                let k = Zeroizing::new(line.trim().to_owned());
                (!k.is_empty()).then_some(k)
            }
            _ => None,
        };
    }
    // Turned off before the prompt shows: a key is never asked for where
    // it would be shown.
    let guard = quiet()?;
    eprint!("{prompt} ");
    let _ = io::stderr().flush();
    // Larger than any key (4 KB, as a key file), so the buffer is never
    // regrown, leaving a copy behind unwiped.
    let mut typed = Zeroizing::new(Vec::with_capacity(KEY_MAX + 1));
    let got = read_keys(&mut io::stdin().lock(), &mut typed);
    drop(guard);
    // The Enter typed was not shown either.
    eprintln!();
    if got == Got::Interrupted {
        // Wiped and the terminal put back (both dropped) before the end.
        drop(typed);
        std::process::exit(i32::from(crate::exit::INTERRUPTED));
    }
    let k = Zeroizing::new(std::str::from_utf8(&typed).ok()?.trim().to_owned());
    (!k.is_empty()).then_some(k)
}

/// The most bytes kept of what is typed (a key file's limit).
const KEY_MAX: usize = 4096;

/// How a typed key ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Got {
    /// Enter.
    Line,
    /// The end of input (Ctrl-D on an empty line, or the terminal gone).
    End,
    /// Ctrl-C (or Ctrl-\): what was typed is cancelled.
    Interrupted,
}

/// Read a key press at a time from `input` into `typed` until Enter,
/// Ctrl-C or the end: Backspace takes the last character out, Ctrl-U all
/// of it, other control characters are left out, and nothing past
/// [`KEY_MAX`] is kept. Each byte read is wiped from the read buffer.
fn read_keys(input: &mut impl io::Read, typed: &mut Zeroizing<Vec<u8>>) -> Got {
    let mut b = Zeroizing::new([0u8; 1]);
    loop {
        match input.read(&mut b[..]) {
            Ok(0) => return Got::End,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Got::End,
        }
        let c = b[0];
        b[0] = 0;
        match c {
            b'\n' | b'\r' => return Got::Line,
            0x03 | 0x1c => {
                zeroize::Zeroize::zeroize(&mut **typed);
                return Got::Interrupted;
            }
            0x04 if typed.is_empty() => return Got::End,
            0x7f | 0x08 => {
                // One character: its continuation bytes, then its first.
                while typed.last().is_some_and(|l| l & 0xc0 == 0x80) {
                    typed.pop();
                }
                typed.pop();
            }
            0x15 => zeroize::Zeroize::zeroize(&mut **typed),
            c if c < 0x20 => {}
            c if typed.len() < KEY_MAX => typed.push(c),
            _ => {}
        }
    }
}

/// The terminal's echo, line editing and Ctrl-C signal off until dropped,
/// when its settings are put back. `None` when they can't be changed: then
/// nothing is asked, so a key is never shown.
#[cfg(unix)]
fn quiet() -> Option<impl Drop> {
    use rustix::termios::{LocalModes, OptionalActions, SpecialCodeIndex, tcgetattr, tcsetattr};
    struct Restore(rustix::termios::Termios);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = tcsetattr(io::stdin(), OptionalActions::Now, &self.0);
        }
    }
    let before = tcgetattr(io::stdin()).ok()?;
    let mut quiet = before.clone();
    quiet
        .local_modes
        .remove(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG | LocalModes::IEXTEN);
    quiet.special_codes[SpecialCodeIndex::VMIN] = 1;
    quiet.special_codes[SpecialCodeIndex::VTIME] = 0;
    tcsetattr(io::stdin(), OptionalActions::Now, &quiet).ok()?;
    Some(Restore(before))
}

/// The console's echo, off until dropped, and put back by a Ctrl-C handler
/// before the console ends the process (`batonly_winpipe::console`).
#[cfg(windows)]
fn quiet() -> Option<batonly_winpipe::console::EchoOff> {
    batonly_winpipe::console::echo_off().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_others_can_read_is_refused_with_the_one_line() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("key");
        std::fs::write(&f, "sk-or-v1-abc\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
            let e = from_file(&f).unwrap_err();
            assert_eq!(e, cant_use(&f));
            assert!(e.starts_with("Batonly can't use "), "{e}");
            assert!(!e.contains("sk-or"), "the key is never in a line");
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(from_file(&f).unwrap().as_str(), "sk-or-v1-abc");
        let none = d.path().join("none");
        assert_eq!(
            from_file(&none).unwrap_err(),
            format!("There is no file at {}.", none.display())
        );
        let empty = d.path().join("empty");
        std::fs::write(&empty, "\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&empty, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(from_file(&empty).unwrap_err(), cant_use(&empty));
    }

    fn keys(bytes: &[u8]) -> (Got, Vec<u8>) {
        let mut t = Zeroizing::new(Vec::new());
        let got = read_keys(&mut &bytes[..], &mut t);
        (got, t.to_vec())
    }

    #[test]
    fn a_typed_key_ends_at_enter_and_ctrl_c_cancels_it() {
        assert_eq!(keys(b"sk-or-v1\n"), (Got::Line, b"sk-or-v1".to_vec()));
        assert_eq!(keys(b"sk-or-v1\r"), (Got::Line, b"sk-or-v1".to_vec()));
        assert_eq!(keys(b"sk-or\x03-v1\n"), (Got::Interrupted, Vec::new()));
        assert_eq!(keys(b"sk\x1c"), (Got::Interrupted, Vec::new()));
        assert_eq!(keys(b"\x04"), (Got::End, Vec::new()));
        assert_eq!(keys(b"sk"), (Got::End, b"sk".to_vec()));
        assert_eq!(keys(b"skx\x7f-or\n"), (Got::Line, b"sk-or".to_vec()));
        assert_eq!(
            keys("sk\u{e9}\x7f\n".as_bytes()),
            (Got::Line, b"sk".to_vec())
        );
        assert_eq!(keys(b"old\x15new\x1b\n"), (Got::Line, b"new".to_vec()));
        let long = vec![b'a'; KEY_MAX + 10];
        assert_eq!(keys(&long).1.len(), KEY_MAX);
    }

    #[test]
    fn the_key_itself_or_more_words_are_refused_and_never_repeated() {
        let k = Path::new("sk-or-v1-secret");
        let e = check_args(Some(k), &[], Service::OpenRouter).unwrap_err();
        assert!(
            e.starts_with("That looks like the key itself") && e.contains("on OpenRouter"),
            "{e}"
        );
        assert!(!e.contains("secret"));
        let e = check_args(Some(Path::new("tvly-secret")), &[], Service::Tavily).unwrap_err();
        assert!(
            e.contains("on Tavily") && e.contains("batonly connector web-search add"),
            "{e}"
        );
        // Another service's key is just a missing file.
        assert_eq!(
            check_args(Some(Path::new("tvly-x")), &[], Service::OpenRouter),
            Ok(())
        );
        let e = check_args(
            Some(Path::new("/k")),
            &["sk-or-v1-secret".into()],
            Service::OpenRouter,
        );
        assert_eq!(e, Err(EXTRA_WORDS));
        assert_eq!(check_args(None, &[], Service::Tavily), Ok(()));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_refused_and_a_path_is_shown_escaped() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("key");
        std::fs::write(&f, "sk-or-v1-abc\n").unwrap();
        let l = d.path().join("link");
        std::os::unix::fs::symlink(&f, &l).unwrap();
        assert_eq!(from_file(&l).unwrap_err(), cant_use(&l));
        let odd = Path::new("/tmp/a\u{1b}[31mb");
        assert!(!no_file(odd).contains('\u{1b}'), "{}", no_file(odd));
    }
}
