//! macOS: the desktop app's notice for a waiting card (C71, #1534) through
//! the system's newer notification centre, `UNUserNotificationCenter`. It
//! can remove a delivered notice by its identifier, and its delegate hears
//! a click on one, also much later from Notification Center and also the
//! click that starts the app. The notification plugin the app uses for its
//! other notices (the older `NSUserNotification` API) can do neither.
//!
//! This crate holds no Batonly code and decides nothing: a click hands the
//! notice's key to the app's callback, which checks it like any input from
//! outside the app. On other systems it is empty.
//!
//! Its own lints deny `unsafe`, allowed only on three items in `macos.rs`.

#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "macos")]
pub use macos::{OnClick, remove, show, start};
