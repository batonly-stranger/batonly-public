//! The data directory a command uses when `--data-dir` is not given
//! (#395, #396).
//!
//! - Provider side (the connector, grants, `starter`): its own default,
//!   [`DataDir::default_provider_root`] (`~/.config/batonly-provider`, or the
//!   old shared root when a connector was set up there; never moved).
//! - Requester side (`task`, `agent`, `tasks`, `show`): unchanged,
//!   [`crate::pair::default_data_dir`].
//! - Shared commands that serve both roles (`pair`, `identity`, `relay
//!   erase`, `update`): the provider root when it holds a connector, else
//!   the requester's, so a B computer pairs where its connector reads.
//!
//! One resolver ([`batonly_relay_client::device_dir::resolve_provider_root`])
//! decides; nothing here picks a folder on its own.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Once;

use batonly_relay_client::device_dir::{
    DataDir, DataDirError, ProviderRoot, ProviderRootSource, has_connector_state, home_dir,
    resolve_provider_root,
};

/// Where a provider-side data directory came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Why {
    /// `--data-dir`.
    Flag,
    /// `$BATONLY_DATA_DIR`.
    Override,
    /// `batonly-provider` (fresh install, or it holds the connector).
    Provider,
    /// The old shared root, kept because it holds the connector.
    Legacy,
    /// Found the way the app finds it (`batonly_connector::discovery`): the
    /// folder the installed service records, or where a connector started
    /// with no `--data-dir` looks (the service verbs, #971).
    Found,
}

impl Why {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Flag => "--data-dir",
            Self::Override => "BATONLY_DATA_DIR",
            Self::Provider => "default for a connector (batonly-provider)",
            Self::Legacy => "kept from before connectors had their own folder",
            Self::Found => "found from the installed service or the connector's default folder",
        }
    }

    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Flag => "flag",
            Self::Override => "override",
            Self::Provider => "provider",
            Self::Legacy => "legacy",
            Self::Found => "found",
        }
    }
}

/// A provider-side data directory and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Chosen {
    pub root: PathBuf,
    pub why: Why,
    /// The one line for the old root being kept.
    pub notice: Option<String>,
}

fn err(e: &DataDirError) -> String {
    e.0.clone()
}

/// [`provider_dir`] with its inputs given (tests).
pub(crate) fn provider_dir_in(
    flag: Option<PathBuf>,
    env: Option<OsString>,
    home: &Path,
    has_state: impl Fn(&Path) -> Result<bool, DataDirError>,
) -> Result<Chosen, String> {
    if let Some(root) = flag {
        // Shown and kept as an absolute path, like the other sources.
        let root = std::path::absolute(&root).unwrap_or(root);
        return Ok(Chosen {
            root,
            why: Why::Flag,
            notice: None,
        });
    }
    let r: ProviderRoot = resolve_provider_root(env, home, has_state).map_err(|e| err(&e))?;
    let why = match r.source {
        ProviderRootSource::Override => Why::Override,
        ProviderRootSource::Provider => Why::Provider,
        ProviderRootSource::Legacy => Why::Legacy,
    };
    let notice = r.notice();
    Ok(Chosen {
        root: r.root,
        why,
        notice,
    })
}

/// The data directory for the service verbs other than `install` (`start`,
/// `stop`, `restart`, `status`, `log`, `uninstall`), #971: `--data-dir`, else
/// `$BATONLY_DATA_DIR`, else what the app finds
/// ([`batonly_connector::discovery::find_connector`]: the folder the installed
/// unit records first), so a service installed with `--data-dir X` needs no
/// flag afterwards. `env` is the discovery's environment (tests give a stub
/// unit folder); the lookup's notes become the notice (codes only).
pub(crate) fn service_dir_in(
    flag: Option<PathBuf>,
    data_dir_env: Option<OsString>,
    env: &batonly_connector::discovery::DiscoveryEnv,
) -> Result<Chosen, String> {
    if let Some(root) = flag {
        let root = std::path::absolute(&root).unwrap_or(root);
        return Ok(Chosen {
            root,
            why: Why::Flag,
            notice: None,
        });
    }
    if let Some(v) = data_dir_env.filter(|v| !v.is_empty()) {
        // Shown and kept as an absolute path, like the flag and the provider
        // resolver's variable.
        let root = PathBuf::from(v);
        let root = std::path::absolute(&root).unwrap_or(root);
        return Ok(Chosen {
            root,
            why: Why::Override,
            notice: None,
        });
    }
    let found = batonly_connector::discovery::find_connector(env).map_err(|e| {
        let param = |k: &str| e.params.get(k).and_then(|v| v.as_str()).unwrap_or("?");
        if e.code == batonly_connector::discovery::DATA_DIR_AMBIGUOUS {
            format!(
                "{}: both {} and {} hold a connector and none runs; say which with --data-dir (or $BATONLY_DATA_DIR)",
                e.code,
                param("legacy_dir"),
                param("provider_dir")
            )
        } else {
            format!("{}: cannot find the connector's folder; use --data-dir", e.code)
        }
    })?;
    let notice = (!found.notes.is_empty()).then(|| {
        let codes: Vec<&str> = found.notes.iter().map(|n| n.code).collect();
        format!("connector lookup: {}", codes.join(", "))
    });
    Ok(Chosen {
        root: found.dir,
        why: Why::Found,
        notice,
    })
}

/// [`service_dir_in`] on the real environment.
pub(crate) fn service_dir(flag: Option<PathBuf>) -> Result<Chosen, String> {
    service_dir_in(
        flag,
        std::env::var_os("BATONLY_DATA_DIR"),
        &batonly_connector::discovery::DiscoveryEnv::from_process(),
    )
}

/// The provider-side data directory: `--data-dir`, else the shared
/// resolver on the real environment.
pub(crate) fn provider_dir(flag: Option<PathBuf>) -> Result<Chosen, String> {
    provider_dir_in(
        flag,
        std::env::var_os("BATONLY_DATA_DIR"),
        &home_dir().unwrap_or_else(std::env::temp_dir),
        has_connector_state,
    )
}

/// [`provider_dir`], with the old-root notice printed, as the folder only.
pub(crate) fn provider_dir_noticed(flag: Option<PathBuf>) -> Result<PathBuf, String> {
    let c = provider_dir(flag)?;
    print_notice(&c);
    Ok(c.root)
}

/// Print the old-root notice, once per process.
pub(crate) fn print_notice(c: &Chosen) {
    static ONCE: Once = Once::new();
    if let Some(n) = &c.notice {
        ONCE.call_once(|| eprintln!("{}", crate::commands::clean_line(n)));
    }
}

/// Whether `dir` holds a connector (config or task store): this is B's
/// computer. The one test behind [`shared_dir`]'s choice and every
/// "this is B's computer" refusal. A folder that can't be looked at counts
/// as B's: refusing is the safe side.
pub(crate) fn is_b_computer(dir: &Path) -> bool {
    has_connector_state(dir).unwrap_or(true)
}

/// What to add to a refusal that sends the user to A's side: the command
/// with A's real root (`before` is the words up to the flag, `after` the
/// rest, as the flag goes before the subcommand). `None` when the refused
/// folder is A's root itself (a connector set up there): the hint would
/// lead nowhere.
pub(crate) fn a_side_hint(refused: &Path, before: &str, after: &str) -> Option<String> {
    a_side_hint_for(&DataDir::default_root(), refused, before, after)
}

fn a_side_hint_for(a: &Path, refused: &Path, before: &str, after: &str) -> Option<String> {
    let abs = |p: &Path| std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    let a = abs(a);
    if abs(refused) == a {
        return None;
    }
    let command = format!(
        "batonly {before} --data-dir \"{}\" {after}",
        crate::commands::clean_line(&a.display().to_string())
    );
    Some(format!(
        "for the side of this computer that uses a friend's agent: `{}`",
        command.trim_end()
    ))
}

/// The one line printed when a command went to the connector's folder while the sending side has keys too (Dee's
/// words, 16 Dec 2026): neutral about what the command does, because it is printed before the command is known.
fn sharing_side_line(dir: &Path, hint: &str) -> String {
    format!(
        "batonly: this command is for the sharing side of this computer, in {}; {hint}.",
        crate::commands::clean_line(&dir.display().to_string())
    )
}

/// [`shared_dir`] with its inputs given (tests). `requester` is the
/// requester's default root.
pub(crate) fn shared_dir_in(
    requester: PathBuf,
    env_set: bool,
    home: &Path,
    has_state: impl Fn(&Path) -> Result<bool, DataDirError>,
) -> Result<PathBuf, String> {
    if env_set {
        // One folder for both roles, as before.
        return Ok(requester);
    }
    let r = resolve_provider_root(None, home, &has_state).map_err(|e| err(&e))?;
    if has_state(&r.root).map_err(|e| err(&e))? {
        Ok(r.root)
    } else {
        Ok(requester)
    }
}

/// The default for a command both roles use: the connector's root when this
/// computer has one set up, else the requester's.
pub(crate) fn shared_dir(flag: Option<PathBuf>) -> Result<PathBuf, String> {
    shared_dir_with(flag, true)
}

/// [`shared_dir`]; `say`: print the one line when the default went to the
/// connector's folder while A's root has keys too.
pub(crate) fn shared_dir_with(flag: Option<PathBuf>, say: bool) -> Result<PathBuf, String> {
    if let Some(d) = flag {
        return Ok(d);
    }
    let a = DataDir::default_root();
    let dir = shared_dir_in(
        a.clone(),
        std::env::var_os("BATONLY_DATA_DIR").is_some(),
        &home_dir().unwrap_or_else(std::env::temp_dir),
        has_connector_state,
    )?;
    // A's root has keys too: say once that this went to the connector's.
    if say && dir != a && a.join("keys").exists() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            let hint = a_side_hint(&dir, "<command>", "").unwrap_or_default();
            eprintln!("{}", sharing_side_line(&dir, &hint));
        });
    }
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn the_a_side_hint_shows_the_flag_before_the_subcommand_and_a_s_real_root() {
        let home = tempfile::tempdir().unwrap();
        let a = &home.path().join(".config").join("batonly");
        let provider = home.path().join(".config").join("batonly-provider");
        let h = a_side_hint_for(a, &provider, "identity", "rotation").unwrap();
        // The path as the code shows it (absolute, the platform's own form).
        let shown = std::path::absolute(a).unwrap();
        let want = format!(
            "batonly identity --data-dir \"{}\" rotation",
            shown.display()
        );
        assert!(h.contains(&want), "{h} / {want}");
        // Dee's words (16 Dec 2026): no letter for a person.
        assert!(
            h.starts_with("for the side of this computer that uses a friend's agent: `batonly "),
            "{h}"
        );
        assert!(!h.contains("A's account"), "{h}");
        // The hint ends with the flag and the path, with nothing after it when no `after` is given.
        let bare = a_side_hint_for(a, &provider, "<command>", "").unwrap();
        assert_eq!(
            bare,
            format!(
                "for the side of this computer that uses a friend's agent: `batonly <command> --data-dir \"{}\"`",
                shown.display()
            )
        );
        assert_eq!(
            sharing_side_line(
                Path::new("/p1"),
                "for the side X: `batonly <command> --data-dir \"/p2\"`"
            ),
            "batonly: this command is for the sharing side of this computer, in /p1; for the side X: `batonly <command> --data-dir \"/p2\"`."
        );
        // No home-tilde shorthand (a Windows temp dir has `~` in its 8.3 name).
        assert!(
            !h.contains("--data-dir ~") && !h.contains("\"~/") && !h.contains("\"~\\"),
            "{h}"
        );
        // The refused folder is A's own: nothing to point to.
        assert!(a_side_hint_for(a, a, "identity", "rotation").is_none());
    }

    #[test]
    fn an_unreadable_folder_counts_as_b_s() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let h = tempfile::tempdir().unwrap();
            let c = h.path().join("connector");
            fs::create_dir_all(&c).unwrap();
            fs::set_permissions(&c, fs::Permissions::from_mode(0o000)).unwrap();
            let readable = fs::read_dir(&c).is_ok();
            let b = is_b_computer(h.path());
            fs::set_permissions(&c, fs::Permissions::from_mode(0o700)).unwrap();
            // (As root the folder stays readable and holds nothing.)
            assert!(b || readable);
        }
    }

    fn state_in(root: &Path) {
        let c = batonly_relay_client::device_dir::connector_config_path(root);
        fs::create_dir_all(c.parent().unwrap()).unwrap();
        fs::write(c, b"x = 1\n").unwrap();
    }

    fn real(home: &Path, flag: Option<&Path>, env: Option<&Path>) -> Result<Chosen, String> {
        provider_dir_in(
            flag.map(Path::to_path_buf),
            env.map(|p| p.as_os_str().to_owned()),
            home,
            has_connector_state,
        )
    }

    #[test]
    fn a_fresh_home_gets_the_sibling_and_no_notice() {
        let h = tempfile::tempdir().unwrap();
        let c = real(h.path(), None, None).unwrap();
        assert_eq!(c.why, Why::Provider);
        assert_eq!(c.root, h.path().join(".config").join("batonly-provider"));
        assert!(c.notice.is_none());
        // Nothing was created or moved.
        assert!(!h.path().join(".config").exists());
    }

    #[test]
    fn an_old_connector_keeps_its_root_even_with_an_empty_new_folder() {
        let h = tempfile::tempdir().unwrap();
        let old = h.path().join(".config").join("batonly");
        state_in(&old);
        let before = fs::read(batonly_relay_client::device_dir::connector_config_path(
            &old,
        ))
        .unwrap();
        fs::create_dir_all(h.path().join(".config/batonly-provider/connector")).unwrap();
        let c = real(h.path(), None, None).unwrap();
        assert_eq!((c.why, &c.root), (Why::Legacy, &old));
        let n = c.notice.unwrap();
        assert!(n.contains("Nothing was moved"), "{n}");
        // The old connector config is untouched and nothing appeared in the new folder.
        assert_eq!(
            fs::read(batonly_relay_client::device_dir::connector_config_path(
                &old
            ))
            .unwrap(),
            before
        );
        assert!(
            !batonly_relay_client::device_dir::connector_config_path(
                &h.path().join(".config/batonly-provider")
            )
            .exists()
        );
    }

    #[test]
    fn both_holding_a_connector_is_an_error() {
        let h = tempfile::tempdir().unwrap();
        state_in(&h.path().join(".config/batonly"));
        state_in(&h.path().join(".config/batonly-provider"));
        let e = real(h.path(), None, None).unwrap_err();
        assert!(e.contains("won't pick one"), "{e}");
        // The shared default refuses too, and a flag still works.
        let e = shared_dir_in(
            h.path().join(".config/batonly"),
            false,
            h.path(),
            has_connector_state,
        )
        .unwrap_err();
        assert!(e.contains("won't pick one"), "{e}");
        let flag = h.path().join("mine");
        assert_eq!(real(h.path(), Some(&flag), None).unwrap().why, Why::Flag);
    }

    #[test]
    fn the_env_override_wins_and_the_flag_beats_it() {
        let h = tempfile::tempdir().unwrap();
        state_in(&h.path().join(".config/batonly"));
        let env = h.path().join("env-dir");
        let c = real(h.path(), None, Some(&env)).unwrap();
        assert_eq!((c.why, c.root.as_path()), (Why::Override, env.as_path()));
        let flag = h.path().join("flag-dir");
        let c = real(h.path(), Some(&flag), Some(&env)).unwrap();
        assert_eq!((c.why, c.root.as_path()), (Why::Flag, flag.as_path()));
    }

    #[test]
    fn the_shared_default_follows_the_connector() {
        let h = tempfile::tempdir().unwrap();
        let a = h.path().join(".config/batonly");
        let go = |env: bool| shared_dir_in(a.clone(), env, h.path(), has_connector_state).unwrap();
        // No connector anywhere: the requester's root.
        assert_eq!(go(false), a);
        // A connector in the provider folder: that one.
        let p = h.path().join(".config/batonly-provider");
        state_in(&p);
        assert_eq!(go(false), p);
        // An environment override is one folder for both, as before.
        // (the requester's root is then the variable's value itself).
        let x = h.path().join("x");
        let got = shared_dir_in(x.clone(), true, h.path(), has_connector_state).unwrap();
        assert_eq!(got, x);
    }

    /// A discovery environment on a stub home: the unit (if any) records
    /// `unit_dir`; nothing runs.
    fn stub_env(
        home: &Path,
        unit_dir: Option<PathBuf>,
    ) -> batonly_connector::discovery::DiscoveryEnv {
        batonly_connector::discovery::DiscoveryEnv {
            home: Some(home.to_path_buf()),
            connector_dir_env: None,
            xdg_config_home: None,
            unit_data_dir: Box::new(move |_, _| unit_dir.as_ref().map(|d| d.display().to_string())),
            has_state: Box::new(has_connector_state),
            is_running: Box::new(|_| false),
        }
    }

    #[test]
    fn a_service_verb_finds_the_folder_the_installed_unit_records() {
        let h = tempfile::tempdir().unwrap();
        let x = h.path().join("elsewhere");
        state_in(&x);
        let env = stub_env(h.path(), Some(x.clone()));
        let c = service_dir_in(None, None, &env).unwrap();
        assert_eq!((c.why, c.root.as_path()), (Why::Found, x.as_path()));
        // The flag and then the variable still win.
        let flag = h.path().join("flag");
        let c = service_dir_in(Some(flag.clone()), None, &env).unwrap();
        assert_eq!((c.why, c.root.as_path()), (Why::Flag, flag.as_path()));
        let var = h.path().join("var");
        let c = service_dir_in(None, Some(var.as_os_str().to_owned()), &env).unwrap();
        assert_eq!((c.why, c.root.as_path()), (Why::Override, var.as_path()));
        // A relative variable becomes absolute, as the provider resolver's does.
        let c = service_dir_in(None, Some("rel/dir".into()), &env).unwrap();
        assert!(
            c.root.is_absolute() && c.root.ends_with("rel/dir"),
            "{:?}",
            c.root
        );
    }

    #[test]
    fn a_service_verb_without_a_unit_uses_the_connector_default_and_notes_a_dead_unit_folder() {
        let h = tempfile::tempdir().unwrap();
        let p = h.path().join(".config/batonly-provider");
        state_in(&p);
        // No unit: where a connector started with no flag looks.
        let c = service_dir_in(None, None, &stub_env(h.path(), None)).unwrap();
        assert_eq!(c.root, p);
        // A unit naming a folder with no connector: skipped, with a note.
        let gone = h.path().join("gone");
        let c = service_dir_in(None, None, &stub_env(h.path(), Some(gone))).unwrap();
        assert_eq!(c.root, p);
        let n = c.notice.unwrap();
        assert!(n.contains("unit_dir_not_set_up"), "{n}");
    }

    #[test]
    fn a_service_verb_with_two_connectors_and_none_running_says_which_codes_and_folders() {
        let h = tempfile::tempdir().unwrap();
        state_in(&h.path().join(".config/batonly"));
        state_in(&h.path().join(".config/batonly-provider"));
        let e = service_dir_in(None, None, &stub_env(h.path(), None)).unwrap_err();
        assert!(e.starts_with("data_dir_ambiguous"), "{e}");
        assert!(
            e.contains("batonly-provider") && e.contains("--data-dir"),
            "{e}"
        );
    }

    #[test]
    fn an_unreadable_state_check_is_an_error_not_a_guess() {
        let h = tempfile::tempdir().unwrap();
        let e = provider_dir_in(None, None, h.path(), |_| {
            Err(DataDirError("cannot look".into()))
        })
        .unwrap_err();
        assert!(e.contains("cannot look"), "{e}");
    }
}
