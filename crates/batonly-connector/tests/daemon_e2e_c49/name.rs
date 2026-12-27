//! C49 (#1450), part 3 (Steerer's ruling on "Add name"): `peer.name` is sent
//! from the main window with no question, so a name typed for a person must
//! change only the name shown to the owner, never what the friend may do.

use super::super::*;
use batonly_core::pairing::invite::JoinerKind;

/// A rename changes the person's row in `peers.list` only in `typed_name`:
/// the pin (what is served), the grant and every other member stay as they
/// were, and so does what the friend's device can do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rename_changes_only_the_name_shown() {
    watchdog();
    let relay = Relay::start().await;
    let b_dir = scratch("c49-rename-b");
    let daemon = start_sharer(&b_dir, &relay, None).await;
    let mut s = Socket::open(&b_dir).await;
    let dd = DataDir::new(&*b_dir);
    let (_, _, phone) = super::let_in(&mut s, &relay, &b_dir, JoinerKind::Iphone).await;
    let dev = phone.device();
    let row = |v: Value| {
        let mut v = v;
        v.as_object_mut().unwrap().remove("typed_name");
        v
    };
    let before = super::peer_row(&mut s, &dev).await.unwrap();
    let pin_before = dd.load_peer(&dev).unwrap().unwrap().record;
    let grants_before = s.ok("grants.list", json!({})).await;

    for name in ["Maya", "Sam's iPhone", ""] {
        s.ok("peer.name", json!({"peer": dev, "name": name})).await;
        let after = super::peer_row(&mut s, &dev).await.unwrap();
        if name.is_empty() {
            assert!(after.get("typed_name").is_none(), "{after}");
        } else {
            assert_eq!(after["typed_name"], name, "{after}");
        }
        assert_eq!(row(after), row(before.clone()));
        let pin = dd.load_peer(&dev).unwrap().unwrap().record;
        assert_eq!(pin, pin_before, "the pin is not touched");
        assert_eq!(pin.may_be_served(), pin_before.may_be_served());
        let mut grants = s.ok("grants.list", json!({})).await;
        let mut was = grants_before.clone();
        grants.as_object_mut().unwrap().remove("seq");
        was.as_object_mut().unwrap().remove("seq");
        assert_eq!(grants, was, "the grant is not touched");
    }
    daemon.shutdown().await;
}
