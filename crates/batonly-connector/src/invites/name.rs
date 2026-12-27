//! The owner's name as friends see it (N15; C12, #1413). Sam, 12 Dec:
//! "From my computer, and I can change it". It is the first name of the
//! computer's user, never the computer's own name (which is never read
//! here), and the owner can put another in its place.
//!
//! When the computer holds no full name for its user, there is no name:
//! the link carries none and the friend's page says "your friend" (C33).
//! No fallback is picked here (not the login name, not the computer's
//! name, not a device code). A full name that is only the login name
//! again (a cloud image's `ec2-user` with GECOS `ec2-user`, a Windows
//! account whose full name was set to its login) is no name either: it
//! is not a name the person gave (Dee, 16 Dec, from Sam's N15; Tess saw
//! "ec2-user's agent"), nor is a stock full name a system or a cloud image
//! gave ([`STOCK_FULL_NAMES`], C88).
//!
//! Where a computer has no name to give, from the code of each:
//! - **macOS:** the account's full name (`id -F`), which the Mac's setup
//!   asks for. Seldom missing.
//! - **Linux:** the account's full name (the first field of GECOS, from
//!   `getent passwd`). Missing for an account made without one (`useradd`
//!   without `-c`, some cloud and container images, some WSL users).
//! - **Windows:** the local account's full name, or a domain account's
//!   display name. A Microsoft account has one; a local account made
//!   without a Microsoft account ("Add someone else", then "I don't have
//!   this person's sign-in information") usually has none.

use std::path::Path;

use batonly_core::pairing::name_ok;
use serde::{Deserialize, Serialize};

/// The first name in `full`: its first word, if that is a name a link may
/// carry ([`name_ok`]). `None` for a blank full name.
#[must_use]
pub fn first_name(full: &str) -> Option<String> {
    // GECOS: the full name is the first comma-separated field.
    let full = full.split(',').next().unwrap_or("");
    let first = full.split_whitespace().next()?;
    // A name is at most 64 characters on the wire; a longer first word is
    // not cut (a cut name is not the person's name): no name instead.
    name_ok(first).then(|| first.to_owned())
}

/// This computer's user's full name, as the computer holds it, or `None`
/// ([`full_name_given`]).
#[must_use]
pub fn system_full_name() -> Option<String> {
    let (full, login) = platform_full_name()?;
    full_name_given(&full, login.as_deref())
}

/// Full names a system or a cloud image gave an account, where no person
/// typed anything (Dee, 16 Dec, C88): such a full name is no name. A short
/// fixed list, compared whole without regard to capitals, and not a guess
/// at real names: any other full name gives its first word, however odd.
/// Dee's ten, then the ones the systems we test on set:
/// - "System Administrator": macOS's `root`.
pub const STOCK_FULL_NAMES: [&str; 11] = [
    "EC2 Default User",
    "Ubuntu",
    "Debian",
    "Cloud User",
    "Administrator",
    "root",
    "user",
    "admin",
    "owner",
    "guest",
    "System Administrator",
];

/// `full`, trimmed, unless it is no name: blank, or (its first
/// comma-separated field, as GECOS keeps it) the account's login name
/// again or one of [`STOCK_FULL_NAMES`], in any letter case. Then `None`:
/// never the login name.
#[must_use]
pub fn full_name_given(full: &str, login: Option<&str>) -> Option<String> {
    let full = full.trim();
    let field = full.split(',').next().unwrap_or("").trim();
    if field.is_empty() {
        return None;
    }
    let lower = field.to_lowercase();
    if STOCK_FULL_NAMES.iter().any(|s| s.to_lowercase() == lower) {
        return None;
    }
    if let Some(login) = login.map(str::trim).filter(|l| !l.is_empty())
        && lower == login.to_lowercase()
    {
        return None;
    }
    Some(full.to_owned())
}

/// The first name of this computer's user ([`first_name`] of
/// [`system_full_name`]).
#[must_use]
pub fn system_first_name() -> Option<String> {
    first_name(&system_full_name()?)
}

/// The full name and the login name of the user this process runs as.
#[cfg(target_os = "macos")]
fn platform_full_name() -> Option<(String, Option<String>)> {
    // `id -F`: the full name; `id -un`: the login name. They need nothing
    // of the connector's environment, which may hold the owner's secrets:
    // they get none.
    let id = |arg: &str| {
        let out = std::process::Command::new("/usr/bin/id")
            .env_clear()
            .arg(arg)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8(out.stdout).ok()
    };
    // Without the login name to compare with, no name: never one that
    // may be the login name.
    let login = id("-un")?.trim().to_owned();
    Some((id("-F")?, Some(login)))
}

/// The full name (GECOS) and the login name of the user this process
/// runs as, from the same passwd line.
#[cfg(all(unix, not(target_os = "macos")))]
fn platform_full_name() -> Option<(String, Option<String>)> {
    let uid = rustix::process::geteuid().as_raw();
    // `getent` asks every account source the system uses (files, LDAP,
    // systemd-homed); without it, the passwd file.
    // By its full path: never a `getent` found first on PATH.
    let entry = ["/usr/bin/getent", "/bin/getent"]
        .iter()
        .find_map(|getent| {
            // No environment: the connector's may hold the owner's secrets.
            std::process::Command::new(getent)
                .env_clear()
                .args(["passwd", &uid.to_string()])
                .stdin(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| String::from_utf8(o.stdout).ok())
        })
        .or_else(|| {
            std::fs::read_to_string("/etc/passwd").ok().and_then(|all| {
                all.lines()
                    .find(|l| l.split(':').nth(2) == Some(&uid.to_string()))
                    .map(str::to_owned)
            })
        })?;
    gecos_of(entry.lines().next()?, uid)
}

/// The GECOS field and the login name of a passwd line, when the line is
/// `uid`'s.
#[cfg(any(test, all(unix, not(target_os = "macos"))))]
pub(super) fn gecos_of(line: &str, uid: u32) -> Option<(String, Option<String>)> {
    let f: Vec<&str> = line.split(':').collect();
    if f.len() < 7 || f[2] != uid.to_string() {
        return None;
    }
    Some((f[4].to_owned(), Some(f[0].to_owned())))
}

/// A Windows display name written "Surname, Given" (Active Directory's
/// usual form) as "Given Surname", so the first word is the given name,
/// never the surname. Any other name is returned as it is.
#[cfg(any(test, windows))]
pub(super) fn given_first(full: &str) -> String {
    match full.split_once(',') {
        Some((sur, given)) if !sur.trim().is_empty() && !given.trim().is_empty() => {
            format!("{} {}", given.trim(), sur.trim())
        }
        _ => full.to_owned(),
    }
}

#[cfg(windows)]
fn platform_full_name() -> Option<(String, Option<String>)> {
    // Without the login name to compare with, no name.
    let login = batonly_winpipe::user::login()?;
    Some((
        given_first(&batonly_winpipe::user::full_name()?),
        Some(login),
    ))
}

#[cfg(not(any(unix, windows)))]
fn platform_full_name() -> Option<(String, Option<String>)> {
    None
}

/// The file that holds a name the owner chose, in the invites folder.
pub(super) const CHOSEN_FILE: &str = "owner-name.json";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Chosen {
    name: String,
}

/// The name the owner chose in place of the computer's, if any.
///
/// # Errors
///
/// The file is there and cannot be read or is not a name.
pub(super) fn chosen(dir: &Path) -> Result<Option<String>, String> {
    let p = dir.join(CHOSEN_FILE);
    let text = match std::fs::read_to_string(&p) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("the owner's name could not be read: {e}")),
    };
    let c: Chosen =
        serde_json::from_str(&text).map_err(|_| "the owner's name file is damaged".to_owned())?;
    if !name_ok(&c.name) {
        return Err("the owner's name file is damaged".to_owned());
    }
    Ok(Some(c.name))
}

/// The text of the chosen-name file.
pub(super) fn chosen_text(name: &str) -> String {
    serde_json::to_string(&Chosen {
        name: name.to_owned(),
    })
    .expect("a name serialises")
}

/// Why a name was refused.
pub const NAME_REFUSED: &str = "a name is 1 to 64 characters, with something visible and no control or direction characters; nothing was changed";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_word_of_the_full_name() {
        assert_eq!(first_name("Sam Huang").as_deref(), Some("Sam"));
        assert_eq!(first_name("  Maya  ").as_deref(), Some("Maya"));
        assert_eq!(first_name("Sam Huang,Room 4,,").as_deref(), Some("Sam"));
        assert_eq!(first_name("黄山").as_deref(), Some("黄山"));
        assert_eq!(first_name(""), None);
        assert_eq!(first_name("   "), None);
        assert_eq!(first_name(",office"), None);
        // A first word a link may not carry: no name, never a cut one.
        assert_eq!(first_name(&"a".repeat(65)), None);
        assert_eq!(first_name("\u{202E}maS Huang"), None);
    }

    #[test]
    fn gecos_is_read_only_from_this_users_line() {
        assert_eq!(
            gecos_of("sam:x:1000:1000:Sam Huang,,,:/home/sam:/bin/bash", 1000),
            Some(("Sam Huang,,,".to_owned(), Some("sam".to_owned())))
        );
        assert_eq!(
            gecos_of("sam:x:1000:1000:Sam Huang,,,:/home/sam:/bin/bash", 1001),
            None
        );
        assert_eq!(
            gecos_of("svc:x:998:998::/var/lib/svc:/usr/sbin/nologin", 998),
            Some((String::new(), Some("svc".to_owned())))
        );
        assert_eq!(gecos_of("broken", 0), None);
    }

    /// The first name friends see, from a passwd line as Linux holds it.
    fn linux_first_name(line: &str, uid: u32) -> Option<String> {
        let (full, login) = gecos_of(line, uid)?;
        first_name(&full_name_given(&full, login.as_deref())?)
    }

    /// Dee, 16 Dec: the first word of the full name, never the login name
    /// and never the surname; a full name that is the login name again is
    /// no name. The shapes are the ones real systems hold.
    #[test]
    fn never_the_login_name() {
        // Linux: GECOS with the commas `adduser` leaves.
        assert_eq!(
            linux_first_name("sam:x:1000:1000:Sam Huang,,,:/home/sam:/bin/bash", 1000).as_deref(),
            Some("Sam")
        );
        // An empty GECOS (`useradd` without `-c`).
        assert_eq!(
            linux_first_name("sam:x:1000:1000::/home/sam:/bin/bash", 1000),
            None
        );
        assert_eq!(
            linux_first_name("sam:x:1000:1000:,,,:/home/sam:/bin/bash", 1000),
            None
        );
        // A GECOS that is the login name (Tess's ec2-user), with or without
        // commas, in another letter case.
        for gecos in ["ec2-user", "ec2-user,,,", " EC2-User ", "ec2-user,Room 4,,"] {
            let line = format!("ec2-user:x:1000:1000:{gecos}:/home/ec2-user:/bin/bash");
            assert_eq!(linux_first_name(&line, 1000), None, "{gecos:?}");
        }
        // The login name inside a longer full name is a name the person
        // gave: its first word.
        assert_eq!(
            linux_first_name("maya:x:1000:1000:Maya Lin:/home/maya:/bin/bash", 1000).as_deref(),
            Some("Maya")
        );
        // macOS: `id -F` and `id -un`.
        assert_eq!(
            full_name_given("Sam Huang\n", Some("sam")).as_deref(),
            Some("Sam Huang")
        );
        assert_eq!(full_name_given("sam\n", Some("sam")), None);
        assert_eq!(full_name_given("\n", Some("sam")), None);
        // Windows: a full name of one word, and one that is the login name.
        assert_eq!(
            first_name(&full_name_given("Maya", Some("mlin")).unwrap()).as_deref(),
            Some("Maya")
        );
        assert_eq!(full_name_given("MLin", Some("mlin")), None);
        assert_eq!(full_name_given("", Some("mlin")), None);
        // Stock names a system or a cloud image gave (C88), whole, in any
        // letter case, with GECOS commas: no name.
        for stock in STOCK_FULL_NAMES {
            for full in [
                stock.to_owned(),
                stock.to_uppercase(),
                stock.to_lowercase(),
                format!(" {stock},,, "),
            ] {
                assert_eq!(full_name_given(&full, Some("someone")), None, "{full:?}");
            }
        }
        // Stock Amazon Linux and Ubuntu, from their passwd lines.
        assert_eq!(
            linux_first_name(
                "ec2-user:x:1000:1000:EC2 Default User:/home/ec2-user:/bin/bash",
                1000
            ),
            None
        );
        assert_eq!(
            linux_first_name("ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash", 1000),
            None
        );
        // A name that only starts with, or holds, a stock one is a name.
        for (full, first) in [
            ("Userland Sam", "Userland"),
            ("Owner Lee", "Owner"),
            ("Debianna", "Debianna"),
            ("Root Beer", "Root"),
            ("Admin Team", "Admin"),
            ("EC2 Default User 2", "EC2"),
        ] {
            assert_eq!(
                first_name(&full_name_given(full, Some("someone")).unwrap()).as_deref(),
                Some(first),
                "{full:?}"
            );
        }
        // No login name to compare with: the full name as it is.
        assert_eq!(
            full_name_given("Sam Huang", None).as_deref(),
            Some("Sam Huang")
        );
    }

    /// The computer's name is never the answer, whatever this machine
    /// holds: a full name, or none.
    #[test]
    fn this_computers_answer_is_a_name_or_none() {
        if let Some(n) = system_first_name() {
            assert!(name_ok(&n), "{n:?}");
            assert!(!n.contains(char::is_whitespace));
        }
    }

    #[test]
    fn a_chosen_name_round_trips_and_a_damaged_file_is_said() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(chosen(d.path()).unwrap(), None);
        std::fs::write(d.path().join(CHOSEN_FILE), chosen_text("Sammy")).unwrap();
        assert_eq!(chosen(d.path()).unwrap().as_deref(), Some("Sammy"));
        std::fs::write(d.path().join(CHOSEN_FILE), r#"{"name":""}"#).unwrap();
        assert!(chosen(d.path()).is_err());
        std::fs::write(d.path().join(CHOSEN_FILE), "nope").unwrap();
        assert!(chosen(d.path()).is_err());
    }
}
