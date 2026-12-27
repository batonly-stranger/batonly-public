//! G10w: the parts of the app's Windows side that are text work, run on every
//! system (the Windows service itself is G7's, tested there with a fake
//! `schtasks`).

use std::path::Path;

use super::{AppPlace, app_place_for, real_windows_program, usual_program_dirs};

fn at(p: &str) -> AppPlace {
    app_place_for(Path::new(p), Some(Path::new(r"C:\Users\b")), true)
}

/// A program that is gone at the next sign-in is refused, whatever the case
/// or the slash; places that stay are fine.
#[test]
fn the_windows_places_that_go_away_are_told_from_those_that_stay() {
    assert_eq!(
        at(r"C:\Users\b\AppData\Local\Programs\Batonly\batonly.exe"),
        AppPlace::Fine
    );
    assert_eq!(at(r"C:\Program Files\Batonly\batonly.exe"), AppPlace::Fine);
    assert_eq!(at(r"D:\Apps\Batonly\batonly.exe"), AppPlace::Fine);
    // Downloads, in any case, either slash, and the verbatim form a real
    // path comes back in.
    for p in [
        r"C:\Users\b\Downloads\Batonly\batonly.exe",
        r"c:\users\B\DOWNLOADS\batonly.exe",
        "C:/Users/b/Downloads/batonly.exe",
        r"\\?\C:\Users\b\Downloads\batonly.exe",
    ] {
        assert_eq!(at(p), AppPlace::Downloads, "{p}");
    }
    // A folder that only starts with the same letters is not Downloads.
    assert_eq!(at(r"C:\Users\b\Downloads2\batonly.exe"), AppPlace::Fine);
    assert_eq!(at(r"C:\Users\b\DownloadsX\batonly.exe"), AppPlace::Fine);
    // A network share, plain or verbatim.
    for p in [
        r"\\server\share\Batonly\batonly.exe",
        r"\\?\UNC\server\share\batonly.exe",
        "//server/share/batonly.exe",
    ] {
        assert_eq!(at(p), AppPlace::Network, "{p}");
    }
    // The temporary folder, where an installer unpacks.
    for p in [
        r"C:\Users\b\AppData\Local\Temp\batonly-setup\batonly.exe",
        r"c:\users\b\appdata\local\temp\x\batonly.exe",
        r"C:\Windows\Temp\x\batonly.exe",
        r"D:\Users\other\AppData\Local\Temp\x\batonly.exe",
    ] {
        assert_eq!(at(p), AppPlace::Temporary, "{p}");
    }
    // No home known: only the places that are plain from the path.
    assert_eq!(
        app_place_for(Path::new(r"C:\Users\b\Downloads\batonly.exe"), None, true),
        AppPlace::Fine
    );
    assert_eq!(
        app_place_for(Path::new(r"\\s\x\batonly.exe"), None, true),
        AppPlace::Network
    );
}

/// The kind words the window sees.
#[test]
fn the_new_kinds_have_their_words() {
    assert_eq!(AppPlace::Network.as_str(), "network");
    assert_eq!(AppPlace::Temporary.as_str(), "temporary");
}

/// A Unix path is not judged by the Windows rules, and a Windows path is not
/// Unix's.
#[test]
fn each_system_judges_its_own_paths() {
    let home = Some(Path::new("/Users/b"));
    assert_eq!(
        app_place_for(Path::new("/Volumes/Batonly/batonly"), home, false),
        AppPlace::DiskImage
    );
    assert_eq!(
        app_place_for(Path::new("/Volumes/Batonly/batonly"), home, true),
        AppPlace::Fine
    );
}

/// Windows has no Homebrew or `/usr/local`: only the cargo folder; the other
/// systems keep their list.
#[test]
fn the_usual_program_folders_per_system() {
    let home = Path::new(r"C:\Users\b");
    let win = usual_program_dirs(Some(home), true);
    assert_eq!(win, vec![home.join(".cargo").join("bin")]);
    assert_eq!(usual_program_dirs(None, true).len(), 0);
    let unix = usual_program_dirs(Some(Path::new("/Users/b")), false);
    assert!(unix.iter().any(|d| d == Path::new("/opt/homebrew/bin")));
    assert!(unix.iter().any(|d| d == Path::new("/Users/b/.local/bin")));
    assert!(unix.iter().any(|d| d == Path::new("/Users/b/.cargo/bin")));
}

/// The program is judged and written by where it really is; when that cannot
/// be told, or has no ordinary form, it is refused.
#[test]
fn the_real_place_of_the_program() {
    let asked = Path::new(r"Z:\Batonly\batonly.exe");
    let real = |p: &str| real_windows_program(asked, Ok(p.into()));
    assert_eq!(
        real(r"\\?\C:\Program Files\Batonly\batonly.exe").unwrap(),
        Path::new(r"C:\Program Files\Batonly\batonly.exe")
    );
    let share = real(r"\\?\UNC\server\share\batonly.exe").unwrap();
    assert_eq!(app_place_for(&share, None, true), AppPlace::Network);
    for refused in [
        real(r"\\?\Volume{1234}\batonly.exe"),
        real_windows_program(asked, Err(std::io::ErrorKind::NotFound.into())),
    ] {
        assert_eq!(refused.unwrap_err().code, "service_bad_path");
    }
    // A profile written with a trailing separator is still the profile.
    assert_eq!(
        app_place_for(
            Path::new(r"C:\Users\b\Downloads\batonly.exe"),
            Some(Path::new("C:\\Users\\b\\")),
            true
        ),
        AppPlace::Downloads
    );
}
