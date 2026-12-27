//! C16 part 4: on a card of friends, a refusal of the owner's key is
//! reported with the cause OpenRouter names, and a call answered after it
//! is reported, each once per change on the card; a 402 naming the
//! in-flight budget reports nothing.

use batonly_proxy::friends_key::FriendsKeyCause;

use super::*;

fn key_events(events: &mut tokio::sync::mpsc::UnboundedReceiver<SessionEvent>) -> Vec<String> {
    let mut out = Vec::new();
    while let Ok(e) = events.try_recv() {
        match e {
            SessionEvent::FriendsKeyFailed(c, s) => out.push(format!("failed {} {s}", c.code())),
            SessionEvent::FriendsServed => out.push("served".to_owned()),
            _ => {}
        }
    }
    out
}

#[tokio::test]
async fn a_refused_owner_key_is_reported_with_its_cause_and_a_served_call_once() {
    let credits = json!({"error": {"code": 402, "message": "Insufficient credits",
        "metadata": {"limit_source": "openrouter_credits"}}});
    let in_flight = json!({"error": {"code": 402, "message": "x",
        "metadata": {"limit_source": "openrouter_in_flight_budget"}}});
    let revoked = json!({"error": {"code": 401, "message": "User not found."}});
    for (status, body, want) in [
        (402, credits, Some(FriendsKeyCause::NoCredit)),
        (401, revoked, Some(FriendsKeyCause::Revoked)),
        (402, in_flight, None),
    ] {
        let fake = fake_upstream(behaviour()).await;
        let proxy = friends_proxy(&fake, prices()).await;
        proxy.plan_friends(&MODELS, true).await.unwrap();
        fake.state.behaviour.lock().unwrap().error = Some((status, body.to_string()));
        let (session, mut events) = proxy.start_session(card(spend("0.50"))).unwrap();
        for _ in 0..2 {
            let (s, _) = call(&client(), &proxy.base_url(), Some(TOKEN), &chat_body(false)).await;
            assert_eq!(s.as_u16(), status, "passed through as it came");
        }
        let got = key_events(&mut events);
        match want {
            Some(c) => assert_eq!(got, [format!("failed {} {status}", c.code())]),
            None => assert_eq!(got, Vec::<String>::new()),
        }
        // The key answers again: served, once.
        fake.state.behaviour.lock().unwrap().error = None;
        for _ in 0..2 {
            let (s, _) = call(&client(), &proxy.base_url(), Some(TOKEN), &chat_body(false)).await;
            assert_eq!(s, StatusCode::OK);
        }
        assert_eq!(key_events(&mut events), ["served"]);
        // Refused again on the same card: said again (the notice comes back).
        fake.state.behaviour.lock().unwrap().error = Some((status, body.to_string()));
        let (s, _) = call(&client(), &proxy.base_url(), Some(TOKEN), &chat_body(false)).await;
        assert_eq!(s.as_u16(), status);
        match want {
            Some(c) => assert_eq!(
                key_events(&mut events),
                [format!("failed {} {status}", c.code())]
            ),
            None => assert_eq!(key_events(&mut events), Vec::<String>::new()),
        }
        session.stop(None).await;
        proxy.shutdown().await;
    }
}

/// A session not of friends (no friends' proxy) reports neither.
#[tokio::test]
async fn a_session_not_of_friends_reports_neither() {
    let fake = fake_upstream(Behaviour {
        error: Some((
            402,
            json!({"error": {"code": 402, "message": "x",
            "metadata": {"limit_source": "openrouter_credits"}}})
            .to_string(),
        )),
        ..Behaviour::default()
    })
    .await;
    let proxy = Proxy::bind(ProxyConfig {
        profile_token: Some(Secret::new(TOKEN)),
        refuse_profile_tools: false,
        prices: price_table(),
        passthrough: Some(Passthrough {
            key: Some(Secret::new(OWNER_KEY)),
            metered: true,
            ..Passthrough::default()
        }),
        ..test_config(&fake, SLOW)
    })
    .await
    .unwrap();
    let (session, mut events) = proxy.start_session(card(spend("0.50"))).unwrap();
    let (s, b) = call(&client(), &proxy.base_url(), Some(TOKEN), &chat_body(false)).await;
    assert_eq!(s.as_u16(), 402, "{}", String::from_utf8_lossy(&b));
    assert_eq!(key_events(&mut events), Vec::<String>::new());
    session.stop(None).await;
    proxy.shutdown().await;
}

/// Randy (1658): card A refused, card B answered, A refused again: the
/// owner's key state is back. The proxy keeps it at the response itself,
/// whichever card the call was on, so no card's own report decides it.
#[tokio::test]
async fn a_refusal_after_another_cards_answer_brings_the_warning_back() {
    const B_TOKEN: &str = "btyp_profile-token-for-the-second-friend";
    let credits = json!({"error": {"code": 402, "message": "Insufficient credits",
        "metadata": {"limit_source": "openrouter_credits"}}})
    .to_string();
    let fake = fake_upstream(behaviour()).await;
    let proxy = friends_proxy(&fake, prices()).await;
    proxy.plan_friends(&MODELS, true).await.unwrap();
    let b_profile = batonly_proxy::ProfileId::new("rh-req-0123456789ab").unwrap();
    proxy
        .add_profile(
            b_profile.clone(),
            batonly_proxy::ProfileSpec {
                token: Secret::new(B_TOKEN),
                payer: Payer::Provider,
                refuse_tools: false,
                allowed_tools: Vec::new(),
                probe_secret: None,
                idle_refusal: batonly_proxy::IdleRefusal::default(),
            },
        )
        .unwrap();
    proxy.set_profile_enabled(&b_profile, true).unwrap();
    assert_eq!(proxy.friends_key_failed(), None);
    let (a, mut a_events) = proxy.start_session(card(spend("0.50"))).unwrap();
    let mut b_params = card(spend("0.50"));
    b_params.task.task_id = "tsk_b".into();
    let (b, mut b_events) = proxy.start_session_for(&b_profile, b_params).unwrap();
    let on = |token: &'static str, refused: bool| {
        let fake = &fake;
        let proxy = &proxy;
        let credits = credits.clone();
        async move {
            fake.state.behaviour.lock().unwrap().error = refused.then(|| (402, credits.clone()));
            let (s, _) = call(&client(), &proxy.base_url(), Some(token), &chat_body(false)).await;
            assert_eq!(s.as_u16(), if refused { 402 } else { 200 });
        }
    };
    on(TOKEN, true).await;
    let refused_now = Some((FriendsKeyCause::NoCredit, 402));
    assert_eq!(proxy.friends_key_failed(), refused_now);
    on(B_TOKEN, false).await;
    assert_eq!(
        proxy.friends_key_failed(),
        None,
        "B answered: the key works"
    );
    on(TOKEN, true).await;
    assert_eq!(
        proxy.friends_key_failed(),
        refused_now,
        "A refused again: back"
    );
    // Each card's own reports (its mark): A was refused once as far as it
    // knows; B was answered once.
    assert_eq!(key_events(&mut a_events), ["failed no_credit 402"]);
    assert_eq!(key_events(&mut b_events), ["served"]);
    a.stop(None).await;
    b.stop(None).await;
    proxy.shutdown().await;
}
