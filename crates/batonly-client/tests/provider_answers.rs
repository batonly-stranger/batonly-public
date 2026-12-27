//! What A's OpenRouter provider makes of the answers it gets, against the
//! mock (no network, no real keys): a minted key that is not the key asked
//! for, a key read without a figure, a lowered limit read back, and a key
//! list in pages of any size.

#![allow(clippy::missing_panics_doc)]

use batonly_client::credentials::mock::{MGMT_KEY, MockOpenRouter};
use batonly_client::credentials::{
    CredentialError, CredentialProvider, MintRequest, OpenRouterProvider,
};
use batonly_proxy::Secret;
use serde_json::{Value, json};

fn provider_at(base: &str) -> OpenRouterProvider {
    OpenRouterProvider::new(base, Secret::new(MGMT_KEY)).unwrap()
}

fn mint_request(id: &str) -> MintRequest {
    MintRequest {
        name: format!("batonly-test-{id}"),
        limit_usd: "0.5".parse().unwrap(),
        expires_at: batonly_core::types::Timestamp::now().plus_seconds(3600),
    }
}

/// A mint answered as asked gives the key, with the limit and expiry asked
/// for. The mock answers the expiry with milliseconds, the form OpenRouter
/// uses (confirmed live 2026-11-20); other RFC 3339 forms of the same
/// instant are taken as asked too, as robustness.
#[tokio::test]
async fn a_key_minted_as_asked_is_handed_out() {
    let mock = MockOpenRouter::start().await;
    let p = provider_at(&mock.base_url);
    let k = p.mint(&mint_request("asked")).await.unwrap();
    let live = mock.state.live();
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].hash, k.handle);
    assert!((live[0].limit - 0.5).abs() < f64::EPSILON);
    // A smaller limit than asked spends no more than asked: kept.
    *mock.state.mint_answer.lock().unwrap() = Some(|d| d["limit"] = json!(0.25));
    p.mint(&mint_request("lower")).await.unwrap();
    // An answer that says nothing of the expiry or the state is taken as
    // asked; the limit must be there.
    *mock.state.mint_answer.lock().unwrap() = Some(|d| {
        let d = d.as_object_mut().unwrap();
        d.remove("expires_at");
        d.remove("disabled");
    });
    p.mint(&mint_request("brief")).await.unwrap();
    assert_eq!(mock.state.live().len(), 3);
}

/// The expiry is read as any RFC 3339 date-time and compared in UTC: an
/// offset, microseconds or a lower-case `z` are the expiry asked for when
/// they name the same instant, and a later one written with an offset is
/// still later.
#[tokio::test]
async fn an_expiry_in_any_rfc_3339_form_is_compared_as_an_instant() {
    type Change = fn(&mut Value);
    let mock = MockOpenRouter::start().await;
    let p = provider_at(&mock.base_url);
    let mut asked = mint_request("forms");
    asked.expires_at = "2030-06-01T12:00:00Z".parse().unwrap();
    let same: [Change; 5] = [
        |d| d["expires_at"] = json!("2030-06-01T12:00:00Z"),
        |d| d["expires_at"] = json!("2030-06-01T12:00:00.000000Z"),
        |d| d["expires_at"] = json!("2030-06-01T14:00:00+02:00"),
        |d| d["expires_at"] = json!("2030-06-01T07:30:00.123456-04:30"),
        |d| d["expires_at"] = json!("2030-06-01t12:00:00z"),
    ];
    for (i, change) in same.into_iter().enumerate() {
        *mock.state.mint_answer.lock().unwrap() = Some(change);
        asked.name = format!("batonly-test-form-{i}");
        p.mint(&asked)
            .await
            .unwrap_or_else(|e| panic!("form {i}: {e}"));
    }
    let later: [Change; 3] = [
        |d| d["expires_at"] = json!("2030-06-01T12:00:01Z"),
        |d| d["expires_at"] = json!("2030-06-01T12:00:00-00:01"),
        |d| d["expires_at"] = json!("2030-06-01T12:00:01.5+00:00"),
    ];
    for (i, change) in later.into_iter().enumerate() {
        *mock.state.mint_answer.lock().unwrap() = Some(change);
        asked.name = format!("batonly-test-later-{i}");
        let e = p.mint(&asked).await.unwrap_err();
        assert!(e.to_string().contains("expiry"), "form {i}: {e}");
    }
}

/// A limit within a micro-dollar of the one asked is the limit asked; one
/// more than that above it is not.
#[tokio::test]
async fn the_limit_is_compared_within_a_micro_dollar() {
    let mock = MockOpenRouter::start().await;
    let p = provider_at(&mock.base_url);
    *mock.state.mint_answer.lock().unwrap() = Some(|d| d["limit"] = json!(0.500_000_5));
    p.mint(&mint_request("close")).await.unwrap();
    *mock.state.mint_answer.lock().unwrap() = Some(|d| d["limit"] = json!(0.500_002));
    let e = p.mint(&mint_request("above")).await.unwrap_err();
    assert!(e.to_string().contains("limit"), "{e}");
}

/// A key whose answer is not what was asked (no limit, a higher one, no
/// expiry, a later one, disabled) is deleted at once and never handed out.
#[tokio::test]
async fn a_key_not_minted_as_asked_is_deleted_not_used() {
    // The key's name, a change to the mint answer's `data`, and the word
    // the error must have.
    type Change = fn(&mut Value);
    let cases: [(&str, Change, &str); 9] = [
        ("null-limit", |d| d["limit"] = Value::Null, "limit"),
        (
            "no-limit",
            |d| {
                d.as_object_mut().unwrap().remove("limit");
            },
            "limit",
        ),
        ("higher", |d| d["limit"] = json!(5.0), "limit"),
        ("zero", |d| d["limit"] = json!(0), "limit"),
        ("text-limit", |d| d["limit"] = json!("0.5"), "limit"),
        ("no-expiry", |d| d["expires_at"] = Value::Null, "expiry"),
        (
            "later",
            |d| d["expires_at"] = json!("2099-01-01T00:00:00.000Z"),
            "expiry",
        ),
        ("odd-expiry", |d| d["expires_at"] = json!("never"), "expiry"),
        ("disabled", |d| d["disabled"] = json!(true), "disabled"),
    ];
    for (id, change, what) in cases {
        let mock = MockOpenRouter::start().await;
        *mock.state.mint_answer.lock().unwrap() = Some(change);
        let p = provider_at(&mock.base_url);
        let e = p.mint(&mint_request(id)).await.unwrap_err();
        assert!(matches!(e, CredentialError::Provider(_)), "{id}: {e:?}");
        let text = e.to_string();
        assert!(text.contains(what) && text.contains("deleted"), "{id}: {e}");
        let all = mock.state.all();
        assert_eq!(all.len(), 1, "{id}");
        assert!(all[0].deleted, "{id}: the key was left live");
        // A renewal is held to the same.
        let e = p.renew(&mint_request(id)).await.unwrap_err();
        assert!(e.to_string().contains(what), "{id}: {e}");
        assert!(mock.state.live().is_empty(), "{id}");
    }
}

/// A key read tells "no such key" (404: `None`) from an answer without a
/// figure, which is an error: the key is not taken for gone.
#[tokio::test]
async fn a_key_read_without_a_figure_is_an_error_not_a_missing_key() {
    let mock = MockOpenRouter::start().await;
    let p = provider_at(&mock.base_url);
    let h = mock.state.insert("batonly-test-read");
    mock.state.keys.lock().unwrap().get_mut(&h).unwrap().usage = 0.25;
    assert_eq!(
        p.usage(&h).await.unwrap().map(|u| u.to_string()),
        Some("0.25".to_owned())
    );
    for body in [
        json!({"data": {"hash": h, "name": "batonly-test-read"}}),
        json!({"data": {"hash": h, "name": "batonly-test-read", "usage": null}}),
        json!({"data": {"hash": h, "name": "batonly-test-read", "usage": "0.25"}}),
        json!({"data": {"hash": h, "name": "batonly-test-read", "usage": -1.0}}),
    ] {
        *mock.state.read_answer.lock().unwrap() = Some((200, body.clone()));
        let e = p.usage(&h).await.unwrap_err();
        assert!(matches!(e, CredentialError::Provider(_)), "{body}: {e:?}");
    }
    *mock.state.read_answer.lock().unwrap() = None;
    assert_eq!(p.usage("h99999999").await.unwrap(), None, "a 404");
}

/// #347: a key whose name lacks the prefix, or has none, is refused with a
/// coded error that carries no key material; its figures are not returned.
#[tokio::test]
async fn usage_refuses_a_key_the_connector_did_not_create() {
    let mock = MockOpenRouter::start().await;
    let p = provider_at(&mock.base_url);
    let h = mock.state.insert("someone-elses-key");
    mock.state.keys.lock().unwrap().get_mut(&h).unwrap().usage = 0.25;
    let e = p.usage(&h).await.unwrap_err();
    assert!(matches!(e, CredentialError::Refused(_)), "{e:?}");
    let text = format!("{e} {e:?}");
    assert!(
        !text.contains(&h)
            && !text.contains(MGMT_KEY)
            && !text.contains("0.25")
            && !text.contains("someone-elses-key")
    );
    for body in [
        json!({"data": {"hash": h, "usage": 0.25}}),
        json!({"data": {"hash": h, "name": "Batonly-x", "usage": 0.25}}),
        json!({"data": {"hash": h, "name": "batonly", "usage": 0.25}}),
        json!({"data": {"hash": h, "name": " batonly-x", "usage": 0.25}}),
        json!({"data": {"hash": h, "name": 7, "usage": 0.25}}),
        json!({"data": {"hash": h, "name": null, "usage": 0.25}}),
        json!({"data": {}}),
    ] {
        *mock.state.read_answer.lock().unwrap() = Some((200, body.clone()));
        let e = p.usage(&h).await.unwrap_err();
        assert!(matches!(e, CredentialError::Refused(_)), "{body}: {e:?}");
    }
    // No record at all: unreadable, not a name refusal.
    for body in [json!({}), json!({"data": null}), json!("x"), json!([1])] {
        *mock.state.read_answer.lock().unwrap() = Some((200, body.clone()));
        let e = p.usage(&h).await.unwrap_err();
        assert!(matches!(e, CredentialError::Provider(_)), "{body}: {e:?}");
    }
}

/// A key whose name lacks the prefix is refused by `revoke`,
/// `disable_if_exists` and `set_limit` too, and left live (#347 review).
#[tokio::test]
async fn revoke_and_disable_leave_a_foreign_key_live() {
    let mock = MockOpenRouter::start().await;
    let p = provider_at(&mock.base_url);
    let h = mock.state.insert("someone-elses-key");
    let e = p.revoke(&h).await.unwrap_err();
    assert!(matches!(e, CredentialError::Refused(_)), "{e:?}");
    let e = p.disable_if_exists(&h).await.unwrap_err();
    assert!(matches!(e, CredentialError::Refused(_)), "{e:?}");
    let lower = "0.2".parse().unwrap();
    let e = p.set_limit(&h, &lower).await.unwrap_err();
    assert!(matches!(e, CredentialError::Refused(_)), "{e:?}");
    let keys = mock.state.keys.lock().unwrap();
    let k = &keys[&h];
    assert!(!k.deleted && !k.disabled, "left live");
    assert!((k.limit - 1.0).abs() < 1e-9, "limit not lowered");
}

/// The list is read to its end whatever the page size: every key with the
/// prefix is found, each once.
#[tokio::test]
async fn the_key_list_is_read_to_its_end_at_any_page_size() {
    let mock = MockOpenRouter::start().await;
    let p = provider_at(&mock.base_url);
    for i in 0..23 {
        mock.state.insert(&format!("batonly-test-{i}"));
    }
    mock.state.insert("another-app");
    for size in [0, 1, 7, 23, 24, 50] {
        *mock.state.page_size.lock().unwrap() = size;
        let mut names: Vec<_> = p
            .list("batonly-test-")
            .await
            .unwrap()
            .into_iter()
            .map(|k| k.name)
            .collect();
        assert_eq!(names.len(), 23, "page size {size}");
        names.sort();
        names.dedup();
        assert_eq!(names.len(), 23, "page size {size}");
    }
}

/// A list answered 200 without a `data` array is an error, not the end of
/// the list: the sweep must not take keys it could not see for gone. An
/// empty array is the end; another status is an error, as before.
#[tokio::test]
async fn a_key_list_without_a_data_array_is_an_error() {
    let mock = MockOpenRouter::start().await;
    let p = provider_at(&mock.base_url);
    mock.state.insert("batonly-test-0");
    for body in [
        json!({}),
        json!({"data": null}),
        json!({"data": {}}),
        json!({"keys": []}),
    ] {
        *mock.state.list_answer.lock().unwrap() = Some((200, body.clone()));
        let e = p.list("batonly-test-").await.unwrap_err();
        assert!(matches!(e, CredentialError::Provider(_)), "{body}: {e:?}");
    }
    *mock.state.list_answer.lock().unwrap() = Some((200, json!({"data": []})));
    assert_eq!(p.list("batonly-test-").await.unwrap().len(), 0);
    *mock.state.list_answer.lock().unwrap() = Some((404, json!({"error": "not found"})));
    assert!(p.list("batonly-test-").await.is_err());
    *mock.state.list_answer.lock().unwrap() = None;
    assert_eq!(p.list("batonly-test-").await.unwrap().len(), 1);
}

/// A key's limit counts as lowered only when the key, read back, shows a
/// limit no higher than the one sent, checked as a mint's answer is: a
/// record with a higher limit, with `null` (no limit at all) or with none
/// is an error, so nothing is sized from a limit that isn't there.
#[tokio::test]
async fn a_lowered_limit_counts_only_as_the_key_shows_it() {
    let mock = MockOpenRouter::start().await;
    let p = provider_at(&mock.base_url);
    let k = p.mint(&mint_request("lower")).await.unwrap();
    // The answer is the limit the key shows.
    let lower = "0.2".parse().unwrap();
    let shown = p.set_limit(&k.handle, &lower).await.unwrap().unwrap();
    assert_eq!(shown.as_str(), "0.2");
    assert!((mock.state.live()[0].limit - 0.2).abs() < f64::EPSILON);
    // Sent rounded down to the micro-dollar, and read back as that.
    let fine = "0.1000004".parse().unwrap();
    let shown = p.set_limit(&k.handle, &fine).await.unwrap().unwrap();
    assert_eq!(shown.as_str(), "0.1");
    assert!((mock.state.live()[0].limit - 0.1).abs() < f64::EPSILON);
    // Read back with something else: not lowered.
    let name = mock.state.live()[0].name.clone();
    let lowest = "0.05".parse().unwrap();
    for shown in [json!(0.1), Value::Null, json!("0.05"), json!(0), json!(-1)] {
        let mut data =
            json!({"hash": k.handle, "name": name, "usage": 0, "disabled": false, "limit": shown});
        for without in [false, true] {
            if without {
                data.as_object_mut().unwrap().remove("limit");
            }
            *mock.state.read_answer.lock().unwrap() = Some((200, json!({ "data": data })));
            let e = p.set_limit(&k.handle, &lowest).await.unwrap_err();
            assert!(
                matches!(&e, CredentialError::Provider(m) if m.contains("does not show the lower limit")),
                "{shown}: {e}"
            );
        }
    }
    // Shown within a micro-dollar above the limit sent (how a number is
    // written): lowered, and the answer is what the key shows, so the
    // caller can count it at that.
    *mock.state.read_answer.lock().unwrap() = Some((
        200,
        json!({"data": {"hash": k.handle, "name": name, "usage": 0, "disabled": false, "limit": 0.050_000_5}}),
    ));
    let shown = p.set_limit(&k.handle, &lowest).await.unwrap().unwrap();
    assert_eq!(shown.as_str(), "0.0500005");
    assert!(shown > lowest);
    // A key the provider no longer knows, and one that is not Batonly's.
    *mock.state.read_answer.lock().unwrap() =
        Some((404, json!({"error": {"message": "API key not found"}})));
    assert!(p.set_limit(&k.handle, &lowest).await.is_err());
    *mock.state.read_answer.lock().unwrap() = Some((
        200,
        json!({"data": {"hash": k.handle, "name": "someone-elses", "limit": 0.05}}),
    ));
    let e = p.set_limit(&k.handle, &lowest).await.unwrap_err();
    assert!(matches!(e, CredentialError::Refused(_)), "{e}");
}

/// A `byok_usage` that is there but not a figure is a failed read, as a
/// `usage` without one is: never "nothing spent under BYOK". One that is
/// not there at all counts as nothing.
#[tokio::test]
async fn an_unreadable_byok_figure_is_a_failed_read() {
    let mock = MockOpenRouter::start().await;
    let p = provider_at(&mock.base_url);
    let h = mock.state.insert("batonly-test-byok");
    let name = "batonly-test-byok";
    for byok in [
        Value::Null,
        json!("0.1"),
        json!(-1.0),
        json!({}),
        json!(true),
    ] {
        *mock.state.read_answer.lock().unwrap() = Some((
            200,
            json!({"data": {"hash": h, "name": name, "usage": 0.25, "byok_usage": byok}}),
        ));
        let e = p.usage(&h).await.unwrap_err();
        assert!(
            matches!(&e, CredentialError::Provider(m) if m.contains("byok_usage")),
            "{byok}: {e:?}"
        );
    }
    *mock.state.read_answer.lock().unwrap() = Some((
        200,
        json!({"data": {"hash": h, "name": name, "usage": 0.25}}),
    ));
    assert_eq!(p.usage(&h).await.unwrap().unwrap().to_string(), "0.25");
    *mock.state.read_answer.lock().unwrap() = Some((
        200,
        json!({"data": {"hash": h, "name": name, "usage": 0.25, "byok_usage": 0.1}}),
    ));
    assert_eq!(p.usage(&h).await.unwrap().unwrap().to_string(), "0.35");
}

/// An HTTP 408, 429 or 5xx, and an answer cut off, may pass: the error
/// says so, with the status. Any other failure status is a refusal.
#[tokio::test]
async fn a_failure_that_may_pass_is_told_from_a_refusal() {
    let mock = MockOpenRouter::start().await;
    let p = provider_at(&mock.base_url);
    let k = p.mint(&mint_request("passing")).await.unwrap();
    let lower = "0.2".parse().unwrap();
    for (status, passing) in [
        (408, true),
        (429, true),
        (500, true),
        (503, true),
        (400, false),
        (401, false),
        (403, false),
    ] {
        let body = json!({"error": {"code": status, "message": "busy"}});
        // On a read.
        *mock.state.read_answer.lock().unwrap() = Some((status, body.clone()));
        let e = p.usage(&k.handle).await.unwrap_err();
        assert_eq!(e.passing(), passing, "read {status}: {e:?}");
        if passing {
            assert!(
                matches!(&e, CredentialError::Passing { status: s, .. } if *s == status),
                "{e:?}"
            );
        } else {
            assert!(matches!(e, CredentialError::Provider(_)), "{e:?}");
        }
        *mock.state.read_answer.lock().unwrap() = None;
        // On an update.
        *mock.state.update_answer.lock().unwrap() = Some((status, body));
        let e = p.set_limit(&k.handle, &lower).await.unwrap_err();
        assert_eq!(e.passing(), passing, "update {status}: {e:?}");
        *mock.state.update_answer.lock().unwrap() = None;
    }
    assert!((mock.state.live()[0].limit - 0.5).abs() < f64::EPSILON);
}

/// A limit is never raised: a key that already shows a lower limit than
/// the one to set (an earlier update landed, though its read-back failed)
/// is not updated, and the limit it shows is the answer.
#[tokio::test]
async fn a_limit_is_never_raised() {
    let mock = MockOpenRouter::start().await;
    let p = provider_at(&mock.base_url);
    let k = p.mint(&mint_request("raise")).await.unwrap();
    mock.state
        .keys
        .lock()
        .unwrap()
        .get_mut(&k.handle)
        .unwrap()
        .limit = 0.2;
    let higher = "0.3".parse().unwrap();
    let shown = p.set_limit(&k.handle, &higher).await.unwrap().unwrap();
    assert_eq!(shown.as_str(), "0.2");
    assert_eq!(*mock.state.limit_updates.lock().unwrap(), 0);
    assert!((mock.state.live()[0].limit - 0.2).abs() < f64::EPSILON);
    // The same limit, or a lower one, is set as before.
    let same = "0.2".parse().unwrap();
    assert_eq!(
        p.set_limit(&k.handle, &same)
            .await
            .unwrap()
            .unwrap()
            .as_str(),
        "0.2"
    );
    let lower = "0.1".parse().unwrap();
    assert_eq!(
        p.set_limit(&k.handle, &lower)
            .await
            .unwrap()
            .unwrap()
            .as_str(),
        "0.1"
    );
    assert_eq!(*mock.state.limit_updates.lock().unwrap(), 2);
}

/// One HTTP/1.1 call to the mock over a plain socket: the status and the
/// JSON body.
async fn call(base: &str, method: &str, path: &str, key: &str, body: &str) -> (u16, Value) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let rest = base.strip_prefix("http://").unwrap();
    let (host, prefix) = rest.split_once('/').unwrap();
    let mut s = tokio::net::TcpStream::connect(host).await.unwrap();
    let req = format!(
        "{method} /{prefix}{path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {key}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    let status = out[9..12].parse().unwrap();
    let (_, rest) = out.split_once("\r\n\r\n").unwrap();
    (status, serde_json::from_str(rest).unwrap())
}

/// Completions answered at the same time each get their own generation ID
/// and record: none overwrites another, and each lookup gives that call's
/// own cost (the bodies differ in length, so the costs differ).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_completions_get_their_own_generation_records() {
    const CALLS: usize = 64;
    let mock = MockOpenRouter::start().await;
    mock.state.insert("concurrent");
    let key = mock.state.live()[0].key.clone();
    let mut tasks = Vec::new();
    for i in 0..CALLS {
        let (base, key) = (mock.base_url.clone(), key.clone());
        tasks.push(tokio::spawn(async move {
            let body = json!({"model": "m", "messages": [], "pad": "p".repeat(4 * i)}).to_string();
            let (status, answer) = call(&base, "POST", "/chat/completions", &key, &body).await;
            assert_eq!(status, 200, "{answer}");
            (
                answer["id"].as_str().unwrap().to_owned(),
                answer["usage"]["cost"].as_f64().unwrap(),
            )
        }));
    }
    let mut answers = Vec::new();
    for t in tasks {
        answers.push(t.await.unwrap());
    }
    let ids: std::collections::BTreeSet<_> = answers.iter().map(|(id, _)| id.clone()).collect();
    assert_eq!(
        ids.len(),
        CALLS,
        "two completions shared an ID: {answers:?}"
    );
    assert_eq!(mock.state.generations.lock().unwrap().len(), CALLS);
    for (id, cost) in &answers {
        let (status, got) = call(
            &mock.base_url,
            "GET",
            &format!("/generation?id={id}"),
            &key,
            "",
        )
        .await;
        assert_eq!(status, 200, "{got}");
        assert_eq!(got["data"]["id"].as_str(), Some(id.as_str()));
        assert!(
            (got["data"]["total_cost"].as_f64().unwrap() - cost).abs() < 1e-12,
            "{id}: {got}"
        );
    }
}
