//! The owner's region, read from this computer's own settings (C16, the
//! Steerer's decision of 15 Dec 2026), for Batonly's models for friends'
//! cards ([`batonly_core::friends::models_for`]). Read at every start and at
//! every hourly refresh, never stored, so it never goes stale. Anything that
//! can't be read is `None`: unknown, and both models are candidates.
//!
//! A compliance default, not a security boundary: the owner can change the
//! setting, and OpenRouter's own refusal at the start's test call still
//! decides where a model is not offered.
//!
//! - **macOS:** `AppleLocale` in the user's global preferences
//!   (`~/Library/Preferences/.GlobalPreferences.plist`), with a region the
//!   owner set apart from the language (`@rg=cnzzzz`) first.
//! - **Windows:** `HKCU\Control Panel\International\Geo\Name` (the "Country
//!   or region" setting, a code such as `US`). Not run on Windows by the
//!   builder; its parsing is tested on every system.
//! - **Linux and the rest:** the locale variables `LC_ALL`, then `LANG`
//!   (`en_US.UTF-8`). Not run on Linux by the builder beyond the parsing.
//!
//! No network, no other program run.

/// The region code (ISO 3166-1 alpha-2, capitals) this computer's settings
/// name, or `None`.
#[must_use]
pub fn owner_region_from_os() -> Option<String> {
    imp::read()
}

/// A bare region code (`"US"`, as Windows keeps it): two ASCII letters.
#[must_use]
pub fn region_code(s: &str) -> Option<String> {
    let s = s.trim();
    (s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic())).then(|| s.to_ascii_uppercase())
}

/// The region of a locale name (`en_US`, `en-US`, `zh_Hant_TW`,
/// `en_US.UTF-8`, `en_GB@rg=cnzzzz`): a region set apart (`@rg=`) first,
/// else the first two-letter part after the language. A language alone
/// (`ru`, `C`, `POSIX`) names no region.
#[must_use]
pub fn region_of_locale(s: &str) -> Option<String> {
    let s = s.trim();
    if let Some(rg) = s.split_once("@rg=").map(|(_, r)| r)
        && let Some(code) = rg.get(..2).and_then(region_code)
    {
        return Some(code);
    }
    let name = s.split(['.', '@']).next().unwrap_or_default();
    name.split(['_', '-']).skip(1).find_map(region_code)
}

#[cfg(target_os = "macos")]
mod imp {
    pub(super) fn read() -> Option<String> {
        let home = std::env::home_dir()?;
        let path = home.join("Library/Preferences/.GlobalPreferences.plist");
        // A plain read of a small file the owner's own account keeps.
        let meta = std::fs::metadata(&path).ok()?;
        if !meta.is_file() || meta.len() > 4 * 1024 * 1024 {
            return None;
        }
        let value = plist::Value::from_file(&path).ok()?;
        let locale = value.as_dictionary()?.get("AppleLocale")?.as_string()?;
        super::region_of_locale(locale)
    }
}

#[cfg(windows)]
mod imp {
    pub(super) fn read() -> Option<String> {
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(geo) = hkcu.open_subkey("Control Panel\\International\\Geo")
            && let Ok(name) = geo.get_value::<String, _>("Name")
            && let Some(code) = super::region_code(&name)
        {
            return Some(code);
        }
        let intl = hkcu.open_subkey("Control Panel\\International").ok()?;
        let locale: String = intl.get_value("LocaleName").ok()?;
        super::region_of_locale(&locale)
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
mod imp {
    pub(super) fn read() -> Option<String> {
        ["LC_ALL", "LANG"]
            .into_iter()
            .filter_map(std::env::var_os)
            .find_map(|v| super::region_of_locale(&v.to_string_lossy()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_names_give_their_region() {
        for (s, want) in [
            ("en_US", Some("US")),
            ("en-US", Some("US")),
            ("en_US.UTF-8", Some("US")),
            ("zh_TW", Some("TW")),
            ("zh_Hant_TW", Some("TW")),
            ("zh-Hans-CN", Some("CN")),
            ("zh_HK", Some("HK")),
            ("pt_MO", Some("MO")),
            ("ru_RU.UTF-8", Some("RU")),
            ("en_GB@rg=cnzzzz", Some("CN")),
            ("en_US@rg=twzzzz", Some("TW")),
            ("ru", None),
            ("C", None),
            ("POSIX", None),
            ("C.UTF-8", None),
            ("", None),
        ] {
            assert_eq!(region_of_locale(s).as_deref(), want, "{s:?}");
        }
    }

    #[test]
    fn a_bare_code_is_two_letters() {
        assert_eq!(region_code("us").as_deref(), Some("US"));
        assert_eq!(region_code(" CN ").as_deref(), Some("CN"));
        for bad in ["", "USA", "001", "U1"] {
            assert_eq!(region_code(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_read_never_panics() {
        let _ = owner_region_from_os();
    }
}
