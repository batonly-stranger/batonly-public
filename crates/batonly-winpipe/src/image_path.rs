//! Whether one full image path (the executable a process runs) names the
//! other (this install's app exe), for the installer's close step (C109
//! #1943): Windows path comparison, letter case, the `\\?\` prefix, a `/`
//! for `\` and a trailing separator aside. Pure string work, so it is built
//! and tested on every platform; only the process enumeration beside it
//! ([`super::close`]) is Windows-only.

/// The app exe's full path in `folder` (the installer's own registry value
/// `Folder`, `HKLM\Software\Batonly\Installer`, written by
/// connector-task.wxs), whether `folder` ends in a separator or not.
#[must_use]
pub fn app_exe_path(folder: &str, name: &str) -> String {
    format!("{}\\{}", folder.trim_end_matches(['\\', '/']), name)
}

/// Whether `resolved` (the full path Windows reported for a process) names
/// the same executable as `expected` ([`app_exe_path`]): letter case, the
/// `\\?\` prefix, a `/` for `\` and a trailing separator aside. Only ASCII
/// letters are folded: NTFS's case folding is not Unicode's (the Kelvin sign
/// is a `k` to one and not the other), so a name that differs in any other
/// letter is not taken for the same.
#[cfg_attr(not(windows), allow(dead_code))]
#[must_use]
pub(crate) fn same_image_path(resolved: &str, expected: &str) -> bool {
    fn normal(p: &str) -> String {
        p.strip_prefix(r"\\?\")
            .unwrap_or(p)
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    }
    normal(resolved) == normal(expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_app_exe_path_joins_a_folder_with_or_without_a_trailing_separator() {
        assert_eq!(
            app_exe_path(r"C:\Program Files\Batonly", "batonly.exe"),
            r"C:\Program Files\Batonly\batonly.exe"
        );
        assert_eq!(
            app_exe_path(r"C:\Program Files\Batonly\", "batonly.exe"),
            r"C:\Program Files\Batonly\batonly.exe"
        );
        // A drive root keeps its separator.
        assert_eq!(app_exe_path(r"C:\", "batonly.exe"), r"C:\batonly.exe");
    }

    #[test]
    fn the_same_path_matches_case_and_separator_style_aside() {
        let expected = r"C:\Program Files\Batonly\batonly.exe";
        // The same file, another letter case and a `\\?\` prefix.
        assert!(same_image_path(
            r"\\?\c:\program files\batonly\BATONLY.EXE",
            expected
        ));
        // A `/` for `\`, and a trailing separator, are not another file.
        assert!(same_image_path(
            r"C:/Program Files/Batonly/batonly.exe",
            expected
        ));
        assert!(same_image_path(
            r"C:\Program Files\Batonly\batonly.exe\",
            expected
        ));
        assert!(same_image_path(
            r"\\?\C:\Program Files\Batonly\batonly.exe",
            expected
        ));
    }

    #[test]
    fn the_same_image_name_at_another_path_is_not_this_install() {
        let expected = r"C:\Program Files\Batonly\batonly.exe";
        for other in [
            r"C:\Windows\batonly.exe",
            r"C:\Program Files\Batonly\sub\batonly.exe",
            r"D:\Program Files\Batonly\batonly.exe",
            r"C:\Program Files\Other\batonly.exe",
            r"\\?\C:\Windows\System32\batonly.exe",
        ] {
            assert!(!same_image_path(other, expected), "{other}");
        }
    }

    #[test]
    fn a_name_that_differs_only_in_unicode_case_is_not_the_same() {
        // NTFS folds ASCII letters only; the Kelvin sign (U+212A) is no `k`.
        assert!(!same_image_path(
            "C:\\\u{212A}\\batonly.exe",
            r"C:\k\batonly.exe"
        ));
    }
}
