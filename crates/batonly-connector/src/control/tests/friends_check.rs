//! `friends.check` over the socket (C16 part 4, "Check again"): no
//! parameters, in the `friends` group, and refused `friends_not_served`
//! where the connector serves no friends' cards on the owner's key. The
//! check itself runs against a mock OpenRouter in `tests/friends_check.rs`.

use super::*;

#[tokio::test]
async fn control_friends_check_takes_no_params_and_is_refused_where_not_served() {
    use crate::daemon::friends_check::{CHECK_NOT_SERVED, OP_FRIENDS_CHECK};
    assert_eq!(
        super::super::server::feature_of(OP_FRIENDS_CHECK),
        Some("friends")
    );
    let s = setup(Limits::default());
    let mut c = s.client().await;
    let hello = c.hello().await;
    assert!(
        hello["result"]["features"]
            .as_array()
            .unwrap()
            .contains(&json!("friends"))
    );
    for (params, member) in [
        (json!({"x": 1}), "x"),
        (json!({"confirmed": true}), "confirmed"),
    ] {
        let v = c
            .answer(json!({"id": "b", "op": OP_FRIENDS_CHECK, "params": params}))
            .await;
        assert_refusal(&v, Some("b"), "bad_request");
        assert_eq!(v["params"], json!({"member": member}));
    }
    let v = c.answer(json!({"id": "a", "op": OP_FRIENDS_CHECK})).await;
    assert_refusal(&v, Some("a"), CHECK_NOT_SERVED);
}

/// A real `DaemonLink` given no check (the connector does not serve
/// friends' cards on the owner's key) refuses it the same way.
#[tokio::test]
async fn control_friends_check_on_a_link_without_a_check_is_not_served() {
    let (dir, lock) = data_dir();
    let running = link_socket(dir.path(), &lock, Arc::new(EventLog::with_boot("boot-1")));
    let mut c = Client::connect(running.path()).await;
    c.hello().await;
    let v = c
        .answer(json!({"id": "a", "op": crate::daemon::friends_check::OP_FRIENDS_CHECK}))
        .await;
    assert_refusal(
        &v,
        Some("a"),
        crate::daemon::friends_check::CHECK_NOT_SERVED,
    );
}
