//! Batonly's own web pages the app opens in the system browser (W5).
//!
//! Each page is a fixed address here, opened by a command with no
//! arguments: the web view can't name a page to open, and its capability
//! grants no opener API (#452).

use tauri::AppHandle;
use tauri_plugin_opener::OpenerExt;

use crate::billing::IpcError;

/// The beta terms, linked from the first-run terms screen and Settings > About.
const BETA_TERMS_PAGE: &str = "https://batonly.ai/beta-terms";

/// The privacy notice, linked from the first-run terms screen.
const PRIVACY_PAGE: &str = "https://batonly.ai/privacy";

/// The Teams page, linked from the "Sharing at work?" card (#630). A plain
/// address: nothing of the app's data is in it.
const TEAMS_PAGE: &str = "https://batonly.ai/teams";

/// Opens `page` (one of the fixed addresses above) with `open`. A failure
/// names the address, to visit by hand.
fn open_page_with<E>(
    page: &'static str,
    open: impl FnOnce(&str) -> Result<(), E>,
) -> Result<(), IpcError> {
    open(page).map_err(|_| IpcError::new("open_failed").with("url", page))
}

/// Opens `BETA_TERMS_PAGE` with `open`, and nothing else.
fn open_beta_terms_with<E>(open: impl FnOnce(&str) -> Result<(), E>) -> Result<(), IpcError> {
    open_page_with(BETA_TERMS_PAGE, open)
}

/// Opens `PRIVACY_PAGE` with `open`, and nothing else.
fn open_privacy_notice_with<E>(open: impl FnOnce(&str) -> Result<(), E>) -> Result<(), IpcError> {
    open_page_with(PRIVACY_PAGE, open)
}

/// Opens `TEAMS_PAGE` with `open`, and nothing else.
fn open_teams_page_with<E>(open: impl FnOnce(&str) -> Result<(), E>) -> Result<(), IpcError> {
    open_page_with(TEAMS_PAGE, open)
}

/// Open Batonly's beta terms in the system browser.
#[tauri::command]
pub async fn open_beta_terms(app: AppHandle) -> Result<(), IpcError> {
    open_beta_terms_with(|url| app.opener().open_url(url, None::<&str>))
}

/// Open Batonly's privacy notice in the system browser.
#[tauri::command]
pub async fn open_privacy_notice(app: AppHandle) -> Result<(), IpcError> {
    open_privacy_notice_with(|url| app.opener().open_url(url, None::<&str>))
}

/// Open Batonly's Teams page in the system browser.
#[tauri::command]
pub async fn open_teams_page(app: AppHandle) -> Result<(), IpcError> {
    open_teams_page_with(|url| app.opener().open_url(url, None::<&str>))
}

#[cfg(test)]
mod tests {
    /// C79: the terminal's prompt names the same two pages.
    #[test]
    fn the_terminal_names_the_same_pages() {
        assert_eq!(
            super::BETA_TERMS_PAGE,
            batonly_connector::terms::BETA_TERMS_ADDRESS
        );
        assert_eq!(
            super::PRIVACY_PAGE,
            batonly_connector::terms::PRIVACY_ADDRESS
        );
    }

    use super::*;

    #[test]
    fn opens_only_the_teams_page_and_a_failure_names_it() {
        let mut opened = Vec::new();
        assert!(
            open_teams_page_with(|url| {
                opened.push(url.to_owned());
                Ok::<(), ()>(())
            })
            .is_ok()
        );
        assert_eq!(opened, ["https://batonly.ai/teams"]);
        let e = open_teams_page_with(|_| Err(())).unwrap_err();
        let v = serde_json::to_value(&e).unwrap();
        assert_eq!(v["code"], "open_failed");
        assert_eq!(v["params"]["url"], "https://batonly.ai/teams");
    }

    #[test]
    fn opens_only_the_beta_terms_page() {
        let mut opened = Vec::new();
        let r = open_beta_terms_with(|url| {
            opened.push(url.to_owned());
            Ok::<(), ()>(())
        });
        assert!(r.is_ok());
        assert_eq!(opened, ["https://batonly.ai/beta-terms"]);
    }

    #[test]
    fn a_failure_names_the_page_and_nothing_else() {
        let e = open_beta_terms_with(|_| Err(())).unwrap_err();
        let v = serde_json::to_value(&e).unwrap();
        assert_eq!(v["code"], "open_failed");
        assert_eq!(v["params"]["url"], "https://batonly.ai/beta-terms");
    }

    #[test]
    fn opens_only_the_privacy_page_and_a_failure_names_it() {
        let mut opened = Vec::new();
        assert!(
            open_privacy_notice_with(|url| {
                opened.push(url.to_owned());
                Ok::<(), ()>(())
            })
            .is_ok()
        );
        assert_eq!(opened, ["https://batonly.ai/privacy"]);
        let e = open_privacy_notice_with(|_| Err(())).unwrap_err();
        let v = serde_json::to_value(&e).unwrap();
        assert_eq!(v["code"], "open_failed");
        assert_eq!(v["params"]["url"], "https://batonly.ai/privacy");
    }
}
