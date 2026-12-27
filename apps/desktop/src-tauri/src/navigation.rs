//! The main web view stays on the app's own pages (AD-09): a navigation
//! to any other address is refused. Links to the outside open in the
//! browser through the app's own commands (`site.rs`, `billing.rs`), never
//! in the web view.

use tauri::plugin::{Builder, TauriPlugin};
use tauri::{Runtime, Url};

/// The address `pnpm dev` serves the pages from (`tauri.conf.json`,
/// `build.devUrl`): allowed only in a development build.
const DEV_ORIGIN: (&str, &str, u16) = ("http", "localhost", 1420);

/// Where the bundled pages are served from on this platform: on Windows
/// `http://tauri.localhost` (`https` only with the window's
/// `useHttpsScheme`, which `tauri.conf.json` doesn't set), elsewhere
/// `tauri://localhost`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Served {
    /// `tauri://localhost` (macOS, Linux).
    Tauri,
    /// `http://tauri.localhost` or, with `https`, `https://tauri.localhost` (Windows).
    Windows { https: bool },
}

/// How this build's pages are served.
pub const SERVED: Served = if cfg!(windows) {
    Served::Windows { https: false }
} else {
    Served::Tauri
};

/// Whether `url` is one of the app's own pages: the bundled pages as this
/// platform serves them (`served`), `about:blank`, and in a development
/// build the dev server.
#[must_use]
pub fn is_app_page(url: &Url, served: Served, dev: bool) -> bool {
    let bundled = match served {
        Served::Tauri => {
            url.scheme() == "tauri" && url.host_str() == Some("localhost") && url.port().is_none()
        }
        Served::Windows { https } => {
            url.scheme() == if https { "https" } else { "http" }
                && url.host_str() == Some("tauri.localhost")
                && url.port().is_none()
        }
    };
    bundled
        || (url.scheme() == "about" && url.path() == "blank")
        || (dev
            && url.scheme() == DEV_ORIGIN.0
            && url.host_str() == Some(DEV_ORIGIN.1)
            && url.port() == Some(DEV_ORIGIN.2))
}

/// The plugin that refuses every other navigation.
pub fn guard<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("navigation-guard")
        .on_navigation(|_, url| {
            let ok = is_app_page(url, SERVED, tauri::is_dev());
            if !ok {
                batonly_core::elog!("batonly: the window was kept from leaving the app");
            }
            ok
        })
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    const WIN: Served = Served::Windows { https: false };

    fn page(s: &str, served: Served, dev: bool) -> bool {
        is_app_page(&s.parse().unwrap(), served, dev)
    }

    #[test]
    fn only_the_apps_own_pages_are_allowed() {
        for (own, served) in [
            ("tauri://localhost/", Served::Tauri),
            ("tauri://localhost/index.html#/task/1", Served::Tauri),
            ("http://tauri.localhost/", WIN),
            (
                "https://tauri.localhost/index.html",
                Served::Windows { https: true },
            ),
            ("about:blank", Served::Tauri),
            ("about:blank", WIN),
        ] {
            assert!(page(own, served, false), "{own}");
        }
        // S3: each platform allows only the way it serves its own pages.
        for (other, served) in [
            ("http://tauri.localhost/", Served::Tauri),
            ("https://tauri.localhost/", Served::Tauri),
            ("https://tauri.localhost/", WIN),
            ("http://tauri.localhost/", Served::Windows { https: true }),
            ("tauri://localhost/", WIN),
        ] {
            assert!(!page(other, served, false), "{other} on {served:?}");
        }
        for served in [Served::Tauri, WIN] {
            for other in [
                "https://example.com/",
                "https://tauri.localhost.example.com/",
                "http://tauri.localhost:8080/",
                "tauri://example.com/",
                "tauri://localhost:8080/",
                "http://localhost:1420/",
                "http://localhost/",
                "data:text/html,hi",
                "file:///etc/passwd",
                "javascript:alert(1)",
                "batonly://pair",
                "about:srcdoc",
            ] {
                assert!(!page(other, served, false), "{other} on {served:?}");
            }
        }
    }

    #[test]
    fn the_dev_server_only_in_a_dev_build() {
        assert!(page("http://localhost:1420/", Served::Tauri, true));
        assert!(!page("http://localhost:1421/", Served::Tauri, true));
        assert!(!page("https://localhost:1420/", Served::Tauri, true));
        assert!(!page("http://localhost:1420/", Served::Tauri, false));
    }

    /// The Windows scheme assumed here is the one the config asks for.
    #[test]
    fn the_served_scheme_is_the_configured_one() {
        let conf: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        for w in conf["app"]["windows"].as_array().unwrap() {
            assert_ne!(w["useHttpsScheme"], serde_json::json!(true));
        }
        assert_eq!(SERVED, if cfg!(windows) { WIN } else { Served::Tauri });
    }
}
