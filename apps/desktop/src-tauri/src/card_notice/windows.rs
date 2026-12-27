//! Windows: a card notice is a toast of the app's own, tagged with its key
//! in the group [`GROUP`], so that `ToastNotificationManager.History` can
//! take it out of Windows' list. A click activates `batonly://card/<key>`
//! (protocol activation): Windows starts the app with the link, or the
//! running copy gets it through the single-instance and deep-link plugins,
//! also when the toast is clicked in the Action Center long after it left
//! the screen.
//!
//! The friend's words go into the toast as text nodes of the XML document,
//! never into the XML source, so they cannot add elements or attributes.

use tauri::{AppHandle, Runtime};
use windows::Data::Xml::Dom::XmlDocument;
use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};
use windows::core::HSTRING;

/// The group every card notice is in.
const GROUP: &str = "batonly-cards";

/// The toast, without any text: the title and body are added as text nodes.
const TEMPLATE: &str = "<toast activationType=\"protocol\"><visual><binding template=\"ToastGeneric\"><text></text><text></text></binding></visual></toast>";

/// The app ID toasts are shown under: the installed app's (the installers
/// put it on the Start menu shortcut), as the notification plugin does.
/// A build run from `target\debug` or `target\release` has none and shows
/// its toasts as PowerShell, like the plugin's.
fn app_id<R: Runtime>(app: &AppHandle<R>) -> String {
    const POWERSHELL_APP_ID: &str =
        "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe";
    let dev = tauri::utils::platform::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|d| d.display().to_string()))
        .is_some_and(|dir| dir.ends_with("\\target\\debug") || dir.ends_with("\\target\\release"));
    if dev {
        POWERSHELL_APP_ID.to_owned()
    } else {
        app.config().identifier.clone()
    }
}

fn toast(key: &str, title: &str, body: &str) -> windows::core::Result<ToastNotification> {
    let doc = XmlDocument::new()?;
    doc.LoadXml(&HSTRING::from(TEMPLATE))?;
    doc.DocumentElement()?.SetAttribute(
        &HSTRING::from("launch"),
        &HSTRING::from(super::link_for(key)),
    )?;
    let texts = doc.GetElementsByTagName(&HSTRING::from("text"))?;
    for (i, text) in [title, body].into_iter().enumerate() {
        let node = texts.Item(u32::try_from(i).unwrap_or(0))?;
        node.AppendChild(&doc.CreateTextNode(&HSTRING::from(text))?)?;
    }
    let toast = ToastNotification::CreateToastNotification(&doc)?;
    toast.SetTag(&HSTRING::from(key))?;
    toast.SetGroup(&HSTRING::from(GROUP))?;
    Ok(toast)
}

/// Show the card notice with `key`. `false` when the toast could not be
/// made or shown (the plugin then shows it, without removal).
#[must_use]
pub fn show<R: Runtime>(app: &AppHandle<R>, key: &str, title: &str, body: &str) -> bool {
    let toast = match toast(key, title, body) {
        Ok(t) => t,
        Err(e) => {
            batonly_core::elog!("batonly: a card notice could not be made ({})", e.code().0);
            return false;
        }
    };
    let shown = ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(app_id(app)))
        .and_then(|n| n.Show(&toast));
    if let Err(e) = shown {
        batonly_core::elog!("batonly: a card notice could not be shown ({})", e.code().0);
        return false;
    }
    true
}

/// Take the card notice with `key` out of Windows' list.
pub fn remove<R: Runtime>(app: &AppHandle<R>, key: &str) {
    let removed = ToastNotificationManager::History().and_then(|h| {
        h.RemoveGroupedTagWithId(
            &HSTRING::from(key),
            &HSTRING::from(GROUP),
            &HSTRING::from(app_id(app)),
        )
    });
    if let Err(e) = removed {
        batonly_core::elog!(
            "batonly: a card notice could not be removed ({})",
            e.code().0
        );
    }
}

/// Take every card notice of an earlier run out of Windows' list.
pub fn clear<R: Runtime>(app: &AppHandle<R>) {
    let _ = ToastNotificationManager::History()
        .and_then(|h| h.RemoveGroupWithId(&HSTRING::from(GROUP), &HSTRING::from(app_id(app))));
}
