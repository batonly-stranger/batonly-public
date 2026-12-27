//! The notification centre, its delegate and the card notices.
//!
//! A notice's identifier is `card-<key>`; the key is the app's and is
//! handed back unread to the app's callback on a click.
//!
//! The centre works only in an app bundle with a bundle identifier (outside
//! one it raises an Objective-C exception), so outside a bundle nothing here
//! touches it and [`show`] returns `false`.
//!
//! The title and body are set as `NSString`s, which the system shows as
//! plain text.
//!
//! `unsafe` is allowed on three items only, each with its SAFETY note: the
//! delegate class ([`Delegate`]), the read of
//! `UNNotificationDefaultActionIdentifier`, and the delegate's `init`.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, Ordering};

use block2::RcBlock;
use objc2::rc::Retained;
use objc2::runtime::{Bool, NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{AnyThread, define_class, msg_send};
use objc2_foundation::{NSArray, NSBundle, NSError, NSString};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNMutableNotificationContent, UNNotification,
    UNNotificationDefaultActionIdentifier, UNNotificationPresentationOptions,
    UNNotificationRequest, UNNotificationResponse, UNUserNotificationCenter,
    UNUserNotificationCenterDelegate,
};

/// The prefix of a card notice's identifier.
const ID_PREFIX: &str = "card-";

/// What a click on a card notice calls, with the notice's key (the
/// identifier without [`ID_PREFIX`], not checked here).
pub type OnClick = Box<dyn Fn(&str) + Send + Sync>;

static ON_CLICK: OnceLock<OnClick> = OnceLock::new();
/// The delegate, kept for the life of the app: the centre holds it weakly.
static DELEGATE: OnceLock<Retained<Delegate>> = OnceLock::new();

/// Whether the centre is used: not yet known, yes, no.
static USE: AtomicU8 = AtomicU8::new(UNKNOWN);
const UNKNOWN: u8 = 0;
const YES: u8 = 1;
const NO: u8 = 2;

/// The key of a click on the notice `identifier`, for the response's
/// `action`: only a click on the notice itself, of a card notice.
fn clicked_key<'a>(action: &str, default_action: &str, identifier: &'a str) -> Option<&'a str> {
    (action == default_action)
        .then(|| identifier.strip_prefix(ID_PREFIX))
        .flatten()
}

fn default_action() -> String {
    // SAFETY: an immutable `NSString` constant the UserNotifications
    // framework exports; the app links the framework (this crate's
    // dependency does), so the static is initialised before any code runs,
    // and it is only read.
    #[allow(unsafe_code)]
    let id: &NSString = unsafe { UNNotificationDefaultActionIdentifier };
    id.to_string()
}

#[allow(unsafe_code)]
mod class {
    use super::{
        NSObject, NSObjectProtocol, UNNotification, UNNotificationPresentationOptions,
        UNNotificationResponse, UNUserNotificationCenter, UNUserNotificationCenterDelegate,
        define_class,
    };

    define_class!(
        // SAFETY: NSObject has no subclassing requirements; `Delegate` has no
        // instance variables and does not implement `Drop`. The two methods
        // below have the exact selectors and Objective-C types of
        // `UNUserNotificationCenterDelegate` (as the bindings declare them),
        // and each calls its completion handler exactly once, as the
        // protocol requires. The class name is unique to this crate.
        #[unsafe(super(NSObject))]
        #[name = "BatonlyCardNoticeDelegate"]
        pub(super) struct Delegate;

        unsafe impl NSObjectProtocol for Delegate {}

        unsafe impl UNUserNotificationCenterDelegate for Delegate {
            /// A notice that arrives while the app is in front is shown too.
            #[unsafe(method(userNotificationCenter:willPresentNotification:withCompletionHandler:))]
            fn will_present(
                &self,
                _center: &UNUserNotificationCenter,
                _notification: &UNNotification,
                completion_handler: &block2::DynBlock<dyn Fn(UNNotificationPresentationOptions)>,
            ) {
                completion_handler.call((UNNotificationPresentationOptions::Banner
                    | UNNotificationPresentationOptions::List
                    | UNNotificationPresentationOptions::Sound,));
            }

            /// What the owner did with a notice: a click on it opens its card.
            #[unsafe(method(userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:))]
            fn did_receive(
                &self,
                _center: &UNUserNotificationCenter,
                response: &UNNotificationResponse,
                completion_handler: &block2::DynBlock<dyn Fn()>,
            ) {
                super::responded(response);
                completion_handler.call(());
            }
        }
    );
}

use class::Delegate;

fn responded(response: &UNNotificationResponse) {
    let action = response.actionIdentifier().to_string();
    let identifier = response.notification().request().identifier().to_string();
    if let (Some(key), Some(on_click)) = (
        clicked_key(&action, &default_action(), &identifier),
        ON_CLICK.get(),
    ) {
        on_click(key);
    }
}

fn new_delegate() -> Retained<Delegate> {
    let this = Delegate::alloc().set_ivars(());
    // SAFETY: `init` of the superclass NSObject, on an object just
    // allocated, whose (empty) instance variables are set; it returns the
    // initialised object.
    #[allow(unsafe_code)]
    unsafe {
        msg_send![super(this), init]
    }
}

/// Whether the app runs from a bundle with an identifier, where the centre
/// can be used.
fn bundled() -> bool {
    let bundle = NSBundle::mainBundle();
    let path = bundle.bundlePath().to_string();
    bundle.bundleIdentifier().is_some()
        && std::path::Path::new(&path)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("app"))
}

fn center() -> Option<Retained<UNUserNotificationCenter>> {
    (USE.load(Ordering::Acquire) != NO).then(UNUserNotificationCenter::currentNotificationCenter)
}

/// Set up the centre: its delegate, the permission to show notices (the
/// system asks the owner once), and no card notice of an earlier run.
/// Call it while the app starts, so the click that launched the app
/// reaches the delegate. Outside a bundle it does nothing.
pub fn start(on_click: OnClick) {
    if !bundled() {
        USE.store(NO, Ordering::Release);
        return;
    }
    let _ = ON_CLICK.set(on_click);
    let center = UNUserNotificationCenter::currentNotificationCenter();
    let delegate = DELEGATE.get_or_init(new_delegate);
    center.setDelegate(Some(ProtocolObject::from_ref(&**delegate)));
    let answered = RcBlock::new(|granted: Bool, _error: *mut NSError| {
        // Refused: the app's plugin shows the notices from then on (and the
        // system, as the owner chose, shows none).
        USE.store(if granted.as_bool() { YES } else { NO }, Ordering::Release);
    });
    center.requestAuthorizationWithOptions_completionHandler(
        UNAuthorizationOptions::Alert | UNAuthorizationOptions::Sound,
        &answered,
    );
    // Only card notices go through the centre: these are an earlier run's.
    center.removeAllDeliveredNotifications();
}

/// Show the card notice with `key`. `false` outside a bundle or once the
/// owner refused notices: the caller then shows it another way.
#[must_use]
pub fn show(key: &str, title: &str, body: &str) -> bool {
    let Some(center) = center() else {
        return false;
    };
    let content = UNMutableNotificationContent::new();
    content.setTitle(&NSString::from_str(title));
    content.setBody(&NSString::from_str(body));
    let id = NSString::from_str(&format!("{ID_PREFIX}{key}"));
    let request = UNNotificationRequest::requestWithIdentifier_content_trigger(&id, &content, None);
    center.addNotificationRequest_withCompletionHandler(&request, None);
    true
}

/// Take the card notice with `key` out of Notification Center (and off the
/// screen).
pub fn remove(key: &str) {
    let Some(center) = center() else {
        return;
    };
    let ids = NSArray::from_retained_slice(&[NSString::from_str(&format!("{ID_PREFIX}{key}"))]);
    center.removeDeliveredNotificationsWithIdentifiers(&ids);
    center.removePendingNotificationRequestsWithIdentifiers(&ids);
}

#[cfg(test)]
mod tests {
    use super::clicked_key;

    #[test]
    fn only_a_click_on_a_card_notice_gives_its_key() {
        let d = "com.apple.UNNotificationDefaultActionIdentifier";
        assert_eq!(clicked_key(d, d, "card-abc"), Some("abc"));
        assert_eq!(
            clicked_key(
                "com.apple.UNNotificationDismissActionIdentifier",
                d,
                "card-abc"
            ),
            None
        );
        assert_eq!(clicked_key(d, d, "other-abc"), None);
        assert_eq!(clicked_key(d, d, "card-"), Some(""));
    }
}
