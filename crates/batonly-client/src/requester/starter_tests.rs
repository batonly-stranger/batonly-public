//! The no-key starter send (starter-tasks.md § 4.2, § 5; 12q A2): what goes
//! on the wire, that no key is ever minted for it, the order of the send's
//! checks, B's replies, usage and the "free task" label.

#![allow(clippy::assert_is_empty, clippy::many_single_char_names)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};

use super::super::peers::tests::{B, a_paired_with};
use super::super::{Received, Requester, RequesterError, SendTask};
use super::Claim;
use crate::credentials::{CredentialError, CredentialProvider, KeyInfo, MintRequest, MintedKey};
use crate::model::{Caps, PaidInstead, TaskStarter, TaskState};
use batonly_core::grant::{Mode2Format, Mode2Provider};

const GRANT_ID: &str = "019a7a3e-4000-7000-8000-000000000001";

/// A provider that counts mints: a starter send must never reach it. With
/// `fail` set, a mint is counted and then refused.
struct Counting(AtomicUsize, std::sync::atomic::AtomicBool);

#[async_trait::async_trait]
impl CredentialProvider for Counting {
    fn provider(&self) -> Mode2Provider {
        Mode2Provider::OpenRouter
    }
    fn format(&self) -> Mode2Format {
        Mode2Format::OpenAiChatCompletions
    }
    fn base_url(&self) -> String {
        "http://127.0.0.1:9/api/v1".into()
    }
    async fn mint(&self, _: &MintRequest) -> Result<MintedKey, CredentialError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        if self.1.load(Ordering::SeqCst) {
            return Err(CredentialError::Refused("provider down".into()));
        }
        Ok(MintedKey {
            key: batonly_proxy::Secret::new("sk-or-v1-own"),
            handle: "hown".into(),
        })
    }
    async fn revoke(&self, _: &str) -> Result<(), CredentialError> {
        Ok(())
    }
    async fn list(&self, _: &str) -> Result<Vec<KeyInfo>, CredentialError> {
        Ok(Vec::new())
    }
}

/// A provider that never answers a mint.
struct Hanging;

#[async_trait::async_trait]
impl CredentialProvider for Hanging {
    fn provider(&self) -> Mode2Provider {
        Mode2Provider::OpenRouter
    }
    fn format(&self) -> Mode2Format {
        Mode2Format::OpenAiChatCompletions
    }
    fn base_url(&self) -> String {
        "http://127.0.0.1:9/api/v1".into()
    }
    async fn mint(&self, _: &MintRequest) -> Result<MintedKey, CredentialError> {
        std::future::pending().await
    }
    async fn revoke(&self, _: &str) -> Result<(), CredentialError> {
        Ok(())
    }
    async fn list(&self, _: &str) -> Result<Vec<KeyInfo>, CredentialError> {
        Ok(Vec::new())
    }
}

struct World {
    a: Requester,
    b: B,
    mints: Arc<Counting>,
    dir: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let b = B::new();
        let mut a = a_paired_with(dir.path(), &b);
        let mints = Arc::new(Counting(
            AtomicUsize::new(0),
            std::sync::atomic::AtomicBool::new(false),
        ));
        let provider: Arc<dyn CredentialProvider> = mints.clone();
        a.set_credential_provider(provider);
        Self { a, b, mints, dir }
    }

    fn minted(&self) -> usize {
        self.mints.0.load(Ordering::SeqCst)
    }

    fn deliver(&mut self, kind: &str, body: Value) {
        let env = self.b.envelope(&self.a, kind, body);
        let got = self.a.receive(&env).unwrap();
        assert!(matches!(got, Received::Accepted { .. }), "{got:?}");
    }

    /// B issues revision `revision` with `agents`.
    fn grant(&mut self, revision: u64, agents: &Value) {
        let mut g = json!({
            "v": 1,
            "grant_id": GRANT_ID,
            "revision": revision,
            "status": "active",
            "provider": self.b.id().as_str(),
            "requester": self.a.device_id().as_str(),
            "issued_at": "2026-11-12T14:05:00Z",
            "expires_at": null,
            "agents": agents,
            "caps": {"spend_usd": "2.00"},
            "concurrent_tasks": 2,
            "timeouts": {"approval_s": 86400, "input_s": 86400},
            "restart": {},
            "mode2": {"providers": ["openrouter"], "formats": ["openai-chat-completions"]},
            "signatures": [],
        });
        let sig = batonly_core::jws::sign(
            &g,
            self.b.key.signing_key(),
            batonly_core::jws::DocumentType::Grant,
        )
        .unwrap();
        g["signatures"] = json!([sig]);
        self.deliver("grant.issue", json!({ "grant": g }));
    }

    /// B's card for `agent` at `card_revision` (for grant revision
    /// `grant_revision`), with `starter` in its compute extension.
    fn card(&mut self, agent: &str, grant_revision: u64, card_revision: u64, starter: &Value) {
        let b = self.b.id();
        let mut params = json!({
            "v": 1,
            "agent_id": agent,
            "provider": b.as_str(),
            "grant_id": GRANT_ID,
            "grant_revision": grant_revision,
            "card_revision": card_revision,
            "issued_at": "2026-11-12T14:05:00Z",
            "modes": [{"mode": 2}],
            "default_mode": 2,
            "caps": {"spend_usd": "2.00"},
        });
        if !starter.is_null() {
            // A test may ask for a card that takes files: `limits` rides in
            // the starter value and moves to the extension's own `limits`.
            let mut starter = starter.clone();
            if let Some(l) = starter.as_object_mut().and_then(|o| o.remove("limits")) {
                params["limits"] = l;
            }
            params["starter"] = starter;
        }
        let mut card = json!({
            "name": "Research assistant",
            "description": "Reads and summarises.",
            "version": "1",
            "supportedInterfaces": [{
                "url": format!("batonly:{b}/agents/{agent}"),
                "protocolBinding": "JSONRPC",
                "protocolVersion": "1.0",
            }],
            "capabilities": {"extensions": [{
                "uri": "https://batonly.ai/ext/compute/v1",
                "params": params,
            }]},
            "skills": [{"id": "summarise", "name": "Summarise", "description": "Summaries"}],
        });
        let sig = batonly_core::jws::sign(
            &card,
            self.b.key.signing_key(),
            batonly_core::jws::DocumentType::AgentCard,
        )
        .unwrap();
        card["signatures"] = json!([sig]);
        self.deliver("card.update", json!({ "cards": [card] }));
    }

    /// The usual card: `used` of 3, revision `rev`.
    fn used(&mut self, rev: u64, used: u64) {
        self.card(
            "research",
            1,
            rev,
            &json!({"used": used, "of": 3, "spend_usd": "0.25"}),
        );
    }

    /// The `SendMessage` requests A has queued, as B opens them.
    fn sent(&self) -> Vec<Value> {
        self.b
            .queued(&self.a, "a2a.request")
            .into_iter()
            .map(|(_, o)| Value::Object(o.payload.body))
            .filter(|b| b["rpc"]["method"] == "SendMessage")
            .collect()
    }

    async fn send(&mut self, req: &SendTask) -> Result<crate::model::TaskView, RequesterError> {
        let b = self.b.id();
        self.a.send_task_minting(&b, req).await
    }

    /// B's event for its task `b-task-1`, which A's task `view` is.
    fn adopt(&mut self, local_id: &str) {
        let mut t = self.a.store.task(local_id).unwrap().unwrap();
        t.task_id = Some("b-task-1".into());
        t.touch();
        self.a.store.put_task(&t).unwrap();
    }

    fn status(&mut self, local_id: &str, state: &str, meta: &Value) {
        let ctx = self.a.store.task(local_id).unwrap().unwrap().context_id;
        self.deliver(
            "a2a.event",
            json!({"a2a_version": "1.0", "event": {"statusUpdate": {
                "taskId": "b-task-1", "contextId": ctx,
                "status": {"state": state},
                "metadata": {"https://batonly.ai/ext/task/v1": meta},
            }}}),
        );
    }

    fn task(&self, local_id: &str) -> crate::model::TaskView {
        self.a.store.task(local_id).unwrap().unwrap()
    }

    /// B's signed usage record for `b-task-1`.
    fn usage(&mut self, seq: u64, payer: &str, cost: &str) {
        use batonly_core::jws::{DocumentType, sign};
        let mut rec = json!({
            "v": 1, "task_id": "b-task-1",
            "provider": self.b.id().as_str(),
            "requester": self.a.device_id().as_str(),
            "seq": seq, "final": false, "wall_clock_s": 1, "turns": 0,
            "payer": payer,
            "model": {"cost_usd": cost, "cost_source": "provider_reported"},
            "signatures": [],
        });
        let s = sign(&rec, self.b.key.signing_key(), DocumentType::UsageRecord).unwrap();
        rec["signatures"] = json!([s]);
        self.deliver("usage.record", json!({ "record": rec }));
    }
}

/// `research`: Mode 2 only, 3 free tasks of $0.25, `summarise` auto and
/// `shell` never, no plain chat.
fn agent(skills: &Value, modes: &Value, starter: bool) -> Value {
    let mut a = json!({
        "agent_id": "research",
        "skills": skills,
        "default_skill_policy": "never",
        "modes": modes,
        "default_mode": modes[0],
    });
    if starter {
        a["starter"] = json!({"tasks": 3, "spend_usd": "0.25"});
    }
    a
}

fn usual() -> Value {
    agent(
        &json!({"summarise": "auto", "shell": "never"}),
        &json!([2]),
        true,
    )
}

fn free() -> SendTask {
    SendTask {
        text: "Summarise this".into(),
        agent_id: Some("research".into()),
        mode: Some(1),
        ..SendTask::default()
    }
}

fn spend(s: &str) -> Caps {
    Caps {
        spend_usd: Some(s.parse().unwrap()),
        ..Caps::default()
    }
}

fn code(e: &RequesterError) -> Option<&'static str> {
    match e {
        RequesterError::Coded { code, .. } => Some(code),
        _ => None,
    }
}

/// A world with the usual grant and a card showing `used` of 3.
fn ready(used: u64) -> World {
    let mut w = World::new();
    w.grant(1, &json!([usual()]));
    w.used(2, used);
    w
}

#[tokio::test]
async fn a_free_send_goes_in_mode_1_with_no_key_and_the_free_spend_cap() {
    let mut w = ready(1);
    let r = w.send(&free()).await;
    // Looked at before the result is unwrapped: a refusal that came after a
    // mint must fail on the mint, not on the unwrap (#881 item 3).
    assert_eq!(w.minted(), 0, "no key minted");
    let v = r.unwrap();
    assert_eq!(v.mode, 1);
    let sent = w.sent();
    assert_eq!(sent.len(), 1);
    // The exact admission shape: Mode 1, caps with the free limit, no key
    // anywhere in the request.
    let task = &sent[0]["task"];
    assert_eq!(task["mode"], 1);
    assert_eq!(task["caps"], json!({"spend_usd": "0.25"}));
    assert_eq!(task["agent_id"], "research");
    assert!(task.get("credential").is_none(), "{task}");
    assert!(task.get("mode3").is_none());
    let text = sent[0].to_string();
    assert!(
        !text.contains("api_key") && !text.contains("credential"),
        "{text}"
    );
    // Recorded: sent without a key, under the grant's `of`.
    assert_eq!(w.a.starter_sent_of(&v.local_id), Some(3));
    assert_eq!(
        v.caps
            .spend_usd
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("0.25")
    );
}

#[tokio::test]
async fn a_free_send_works_without_any_credential_provider() {
    let dir = tempfile::tempdir().unwrap();
    let b = B::new();
    let a = a_paired_with(dir.path(), &b);
    let mut w = World {
        a,
        b,
        mints: Arc::new(Counting(
            AtomicUsize::new(0),
            std::sync::atomic::AtomicBool::new(false),
        )),
        dir,
    };
    w.grant(1, &json!([usual()]));
    w.used(2, 0);
    let b = w.b.id();
    let v = w.a.send_task(&b, &free()).unwrap();
    assert_eq!(v.mode, 1);
    assert_eq!(w.sent()[0]["task"]["mode"], 1);
}

#[tokio::test]
async fn a_lower_spend_cap_goes_as_asked_and_a_higher_or_zero_one_is_refused() {
    let mut w = ready(0);
    let lower = SendTask {
        caps: spend("0.10"),
        ..free()
    };
    w.send(&lower).await.unwrap();
    assert_eq!(w.sent()[0]["task"]["caps"]["spend_usd"], "0.10");
    for bad in ["0.26", "5", "0"] {
        let before = w.sent().len();
        let e = w
            .send(&SendTask {
                caps: spend(bad),
                ..free()
            })
            .await
            .unwrap_err();
        assert!(matches!(e, RequesterError::Invalid(_)), "{bad}: {e}");
        assert_eq!(w.sent().len(), before, "{bad}: nothing queued");
    }
    assert_eq!(w.minted(), 0);
}

/// A card that says another `of` or spend cap does not change what A
/// sends: the grant's `starter` is the policy.
#[tokio::test]
async fn the_grants_policy_wins_over_the_cards_numbers() {
    let mut w = World::new();
    w.grant(1, &json!([usual()]));
    w.card(
        "research",
        1,
        2,
        &json!({"used": 0, "of": 99, "spend_usd": "9.00"}),
    );
    let v = w.send(&free()).await.unwrap();
    assert_eq!(w.sent()[0]["task"]["caps"]["spend_usd"], "0.25");
    assert_eq!(w.a.starter_sent_of(&v.local_id), Some(3));
    let e = w
        .send(&SendTask {
            caps: spend("1"),
            ..free()
        })
        .await
        .unwrap_err();
    assert!(matches!(e, RequesterError::Invalid(_)), "{e}");
}

#[tokio::test]
async fn the_order_of_checks_skills_and_plain_chat_first_then_mode_then_the_allowance() {
    // Used up on the card, and a skill the grant refuses: the skill says
    // no, never a starter reason, and nothing reserves a free task.
    let mut w = ready(3);
    let e = w
        .send(&SendTask {
            skill_id: Some("shell".into()),
            ..free()
        })
        .await
        .unwrap_err();
    assert_eq!(code(&e), None, "{e}");
    assert!(e.to_string().contains("skill shell"), "{e}");
    // Plain chat the agent does not allow (no skill to pick): refused as
    // such, even though the allowance is also out.
    let mut w2 = World::new();
    w2.grant(
        1,
        &json!([agent(&json!({"shell": "never"}), &json!([2]), true)]),
    );
    w2.used(2, 3);
    let e = w2.send(&free()).await.unwrap_err();
    assert!(e.to_string().contains("plain") || code(&e).is_none(), "{e}");
    assert_ne!(code(&e), Some(super::STARTER_USED_UP));
    assert!(w2.sent().is_empty());
    // The skills pass: now the allowance speaks.
    let e = w.send(&free()).await.unwrap_err();
    assert_eq!(code(&e), Some(super::STARTER_USED_UP), "{e}");
    assert!(w.sent().is_empty());
    assert_eq!(w.minted(), 0);
}

#[tokio::test]
async fn mode_3_is_refused_for_the_own_device_rule_before_any_starter_check() {
    let mut w = World::new();
    w.grant(
        1,
        &json!([agent(&json!({"summarise": "auto"}), &json!([2, 3]), true)]),
    );
    w.used(2, 0);
    let e = w
        .send(&SendTask {
            mode: Some(3),
            caps: spend("1"),
            ..free()
        })
        .await
        .unwrap_err();
    assert_eq!(code(&e), Some("mode3_needs_own_device"), "{e}");
    assert_eq!(w.minted(), 0);
    assert!(w.sent().is_empty());
}

#[tokio::test]
async fn without_a_grant_starter_a_no_key_send_is_refused_as_before() {
    let mut w = World::new();
    w.grant(
        1,
        &json!([agent(&json!({"summarise": "auto"}), &json!([2]), false)]),
    );
    // A card carrying a status does not make it a starter agent.
    w.used(2, 0);
    let e = w.send(&free()).await.unwrap_err();
    assert!(e.to_string().contains("does not allow mode 1"), "{e}");
    assert!(w.sent().is_empty());
    assert_eq!(w.minted(), 0);
}

#[tokio::test]
async fn an_agent_that_allows_mode_1_sends_an_ordinary_mode_1_task() {
    let mut w = World::new();
    w.grant(
        1,
        &json!([agent(&json!({"summarise": "auto"}), &json!([1, 2]), true)]),
    );
    let v = w.send(&free()).await.unwrap();
    assert_eq!(v.mode, 1);
    assert_eq!(w.a.starter_sent_of(&v.local_id), None, "not a free task");
    assert_eq!(w.sent()[0]["task"].get("credential"), None);
}

#[tokio::test]
async fn an_unknown_allowance_sends_nothing_and_says_unavailable() {
    // No card yet.
    let mut w = World::new();
    w.grant(1, &json!([usual()]));
    let e = w.send(&free()).await.unwrap_err();
    assert_eq!(code(&e), Some(super::STARTER_UNAVAILABLE), "{e}");
    // A card with no status.
    w.card("research", 1, 2, &Value::Null);
    let e = w.send(&free()).await.unwrap_err();
    assert_eq!(code(&e), Some(super::STARTER_UNAVAILABLE), "{e}");
    assert!(w.sent().is_empty());
    assert_eq!(w.minted(), 0);
}

#[tokio::test]
async fn hostile_cards_give_no_free_task() {
    // A count above `of`.
    let mut w = ready(7);
    let e = w.send(&free()).await.unwrap_err();
    assert_eq!(code(&e), Some(super::STARTER_USED_UP), "{e}");
    // A stale card (lower revision) with a lower count does not lift it.
    w.used(5, 3);
    w.used(4, 0);
    let e = w.send(&free()).await.unwrap_err();
    assert_eq!(code(&e), Some(super::STARTER_USED_UP), "{e}");
    // A count that is no number: no allowance.
    let mut w2 = World::new();
    w2.grant(1, &json!([usual()]));
    w2.card(
        "research",
        1,
        2,
        &json!({"used": "0", "of": 3, "spend_usd": "0.25"}),
    );
    let e = w2.send(&free()).await.unwrap_err();
    assert_eq!(code(&e), Some(super::STARTER_UNAVAILABLE), "{e}");
    // A card for another agent says nothing about this one.
    let mut w3 = World::new();
    let mut other = usual();
    other["agent_id"] = json!("other");
    w3.grant(1, &json!([usual(), other]));
    w3.card(
        "other",
        1,
        2,
        &json!({"used": 0, "of": 3, "spend_usd": "0.25"}),
    );
    let e = w3.send(&free()).await.unwrap_err();
    assert_eq!(code(&e), Some(super::STARTER_UNAVAILABLE), "{e}");
    for x in [&w, &w2, &w3] {
        assert!(x.sent().is_empty());
        assert_eq!(x.minted(), 0);
    }
}

#[tokio::test]
async fn a_used_up_answer_sets_the_hint_until_a_newer_card() {
    let mut w = ready(1);
    let v = w.send(&free()).await.unwrap();
    w.adopt(&v.local_id);
    w.status(
        &v.local_id,
        "TASK_STATE_REJECTED",
        &json!({"reason": "starter_used_up"}),
    );
    let t = w.task(&v.local_id);
    assert_eq!(t.state, Some(TaskState::Rejected));
    assert_eq!(t.reason.as_deref(), Some("starter_used_up"));
    let b = w.b.id();
    let st = w.a.starter_allowance(&b, "research").unwrap().unwrap();
    assert_eq!((st.used, st.of, st.remaining()), (3, 3, 0));
    let e = w.send(&free()).await.unwrap_err();
    assert_eq!(code(&e), Some(super::STARTER_USED_UP), "{e}");
    // The same or an older card does not clear it.
    w.used(2, 0);
    w.used(1, 0);
    assert_eq!(
        w.a.starter_allowance(&b, "research")
            .unwrap()
            .unwrap()
            .remaining(),
        0
    );
    // A card with a higher revision does (B's reset).
    w.used(3, 0);
    assert_eq!(
        w.a.starter_allowance(&b, "research")
            .unwrap()
            .unwrap()
            .remaining(),
        3
    );
    w.send(&free()).await.unwrap();
    assert_eq!(w.minted(), 0);
}

#[tokio::test]
async fn a_used_up_answer_for_a_task_a_did_not_send_free_sets_nothing() {
    let mut w = ready(0);
    // A task A paid for (Mode 2, A's key), refused `starter_used_up` by a
    // hostile B.
    let mut t = crate::requester::tests::view();
    t.local_id = "paid".into();
    t.agent_key = format!("{}/research", w.b.id());
    t.agent_name = "research".into();
    t.task_id = Some("b-task-1".into());
    t.mode = 2;
    t.state = Some(TaskState::Working);
    t.touch();
    w.a.store.put_task(&t).unwrap();
    w.status(
        "paid",
        "TASK_STATE_REJECTED",
        &json!({"reason": "starter_used_up", "starter": {"used": 1, "of": 3}}),
    );
    let b = w.b.id();
    assert_eq!(
        w.a.starter_allowance(&b, "research")
            .unwrap()
            .unwrap()
            .remaining(),
        3
    );
    assert_eq!(w.task("paid").starter, None, "not labelled free either");
}

#[tokio::test]
async fn the_free_label_shows_only_on_a_task_sent_without_a_key_with_the_grants_of() {
    let mut w = ready(0);
    let v = w.send(&free()).await.unwrap();
    w.adopt(&v.local_id);
    // B's own `of` is not the label's: the grant's is.
    w.status(
        &v.local_id,
        "TASK_STATE_WORKING",
        &json!({"starter": {"used": 1, "of": 99}}),
    );
    assert_eq!(
        w.task(&v.local_id).starter,
        Some(TaskStarter { used: 1, of: 3 })
    );
    // A `used` above the grant's `of` is no label.
    let v2 = w.send(&free()).await.unwrap();
    let mut t = w.a.store.task(&v2.local_id).unwrap().unwrap();
    t.task_id = Some("b-task-1".into());
    t.touch();
    w.a.store.put_task(&t).unwrap();
    w.status(
        &v2.local_id,
        "TASK_STATE_WORKING",
        &json!({"starter": {"used": 4, "of": 5}}),
    );
    assert_eq!(w.task(&v2.local_id).starter, None);
    // A task A sent with a key, or one it never sent that way, shows none.
    let mut paid = crate::requester::tests::view();
    paid.local_id = "paid".into();
    paid.agent_key = format!("{}/research", w.b.id());
    paid.agent_name = "research".into();
    paid.task_id = Some("b-task-1".into());
    paid.mode = 2;
    paid.state = Some(TaskState::Working);
    paid.touch();
    w.a.store.put_task(&paid).unwrap();
    w.status(
        "paid",
        "TASK_STATE_WORKING",
        &json!({"starter": {"used": 1, "of": 3}}),
    );
    assert_eq!(w.task("paid").starter, None);
}

#[tokio::test]
async fn a_free_tasks_usage_is_the_providers_and_a_record_naming_a_as_payer_is_not_taken() {
    let mut w = ready(0);
    let v = w.send(&free()).await.unwrap();
    w.adopt(&v.local_id);
    w.status(&v.local_id, "TASK_STATE_WORKING", &json!({}));
    w.usage(1, "provider", "0.05");
    let u = w.task(&v.local_id).usage.unwrap();
    assert_eq!(u.payer, crate::model::Payer::Provider);
    assert_eq!(u.requester_spend(), None, "never A's spend");
    // A hostile B books A as the payer: not taken, the figure stays.
    w.usage(2, "requester", "9.00");
    let u = w.task(&v.local_id).usage.unwrap();
    assert_eq!((u.seq, u.payer), (1, crate::model::Payer::Provider));
    assert_eq!(w.minted(), 0);
}

/// B cannot make A mint or send a key for a free task by asking for one.
#[tokio::test]
async fn b_asking_for_a_key_for_a_free_task_gets_none() {
    let mut w = ready(0);
    let v = w.send(&free()).await.unwrap();
    w.adopt(&v.local_id);
    w.status(&v.local_id, "TASK_STATE_WORKING", &json!({}));
    w.deliver(
        "credential.request",
        json!({"task_id": "b-task-1", "reason": "missing"}),
    );
    for _ in 0..3 {
        w.a.service_credentials().await.unwrap();
    }
    assert_eq!(w.minted(), 0);
    assert!(
        w.b.queued(&w.a, "credential.deliver").is_empty()
            && w.b.queued(&w.a, "credential.response").is_empty()
    );
}

// ---- A3: paying instead, the opt-in, Try again, #881 --------------------

impl World {
    /// A free task B refused `starter_used_up` (so it is `REJECTED`).
    async fn refused(&mut self) -> String {
        let v = self.send(&free()).await.unwrap();
        self.adopt(&v.local_id);
        self.status(
            &v.local_id,
            "TASK_STATE_REJECTED",
            &json!({"reason": "starter_used_up"}),
        );
        v.local_id
    }

    /// The `SendMessage` requests that carry a key (A's own Mode 2 tasks).
    fn paid_sends(&self) -> Vec<Value> {
        self.sent()
            .into_iter()
            .filter(|s| s["task"]["mode"] == 2)
            .collect()
    }

    fn auto_on(&self, cap: &str) {
        self.a
            .set_auto_pay(Mode2Provider::OpenRouter, Some(&cap.parse().unwrap()), None)
            .unwrap();
    }

    /// A free task, refused `starter_used_up` by B's task `b-task-<n>`; a
    /// newer card (revision `10 + n`) first, so that a free unit shows.
    async fn refused_as(&mut self, n: u64) -> String {
        self.used(10 + n, 0);
        let v = self.send(&free()).await.unwrap();
        let mut t = self.a.store.task(&v.local_id).unwrap().unwrap();
        t.task_id = Some(format!("b-task-{n}"));
        t.touch();
        self.a.store.put_task(&t).unwrap();
        let ctx = t.context_id;
        self.deliver(
            "a2a.event",
            json!({"a2a_version": "1.0", "event": {"statusUpdate": {
                "taskId": format!("b-task-{n}"), "contextId": ctx,
                "status": {"state": "TASK_STATE_REJECTED"},
                "metadata": {"https://batonly.ai/ext/task/v1": {"reason": "starter_used_up"}},
            }}}),
        );
        v.local_id
    }

    /// Mark the task as seen refused just now (as a `starter_used_up` would).
    fn set_refused(&self, local_id: &str) {
        self.a
            .store
            .set_meta(
                &format!("{}{local_id}", super::STARTER_REFUSED),
                &super::now_ms().to_string(),
            )
            .unwrap();
    }

    /// The stored claim row of the free task `old`, written as it would be.
    fn set_claim(&self, old: &str, value: &str) {
        self.a
            .store
            .set_meta(&format!("{}{old}", super::STARTER_PAID), value)
            .unwrap();
    }

    fn paid_row(&self, old: &str) -> Option<String> {
        self.a
            .store
            .meta(&format!("{}{old}", super::STARTER_PAID))
            .unwrap()
    }
}

#[tokio::test]
async fn send_again_you_pay_is_a_new_mode_2_task_in_the_same_context_under_the_users_caps() {
    let mut w = ready(0);
    let old = w.refused().await;
    let before = w.task(&old);
    let b = w.b.id();
    let v = w.a.send_again_you_pay(&old, spend("0.50")).await.unwrap();
    // A new Mode 2 task with A's key, capped by the user's own cap and not
    // by B's free limit.
    assert_eq!(v.mode, 2);
    assert_ne!(v.local_id, old);
    assert_eq!(w.minted(), 1);
    let paid = w.paid_sends();
    assert_eq!(paid.len(), 1);
    assert_eq!(paid[0]["task"]["caps"]["spend_usd"], "0.50");
    assert_eq!(paid[0]["task"]["credential"]["limit_usd"], "0.50");
    // The same conversation; the old task is as it was.
    assert_eq!(v.context_id, before.context_id);
    assert_eq!(w.task(&old), before);
    assert_eq!(
        v.paid_instead,
        Some(PaidInstead {
            of_task: Some(old.clone()),
            auto: false
        })
    );
    // The claim says which task paid, written with it.
    assert_eq!(w.paid_row(&old), Some(format!("sent:{}", v.local_id)));
    // The free task's own record is untouched.
    assert_eq!(w.a.starter_sent_of(&old), Some(3));
    // B said none is left, and a paid task changes that for nobody.
    let st = w.a.starter_allowance(&b, "research").unwrap().unwrap();
    assert_eq!(st.remaining(), 0);
}

#[tokio::test]
async fn a_double_click_on_send_again_you_pay_pays_once() {
    let mut w = ready(0);
    let old = w.refused().await;
    w.a.send_again_you_pay(&old, spend("0.50")).await.unwrap();
    let e =
        w.a.send_again_you_pay(&old, spend("0.50"))
            .await
            .unwrap_err();
    assert!(e.to_string().contains("already sent again"), "{e}");
    assert_eq!(w.minted(), 1, "one key");
    assert_eq!(w.paid_sends().len(), 1, "one paid task");
}

#[tokio::test]
async fn send_again_you_pay_refuses_what_is_not_a_free_task_that_ended() {
    let mut w = ready(0);
    // A free task still running.
    let v = w.send(&free()).await.unwrap();
    w.adopt(&v.local_id);
    w.status(&v.local_id, "TASK_STATE_WORKING", &json!({}));
    let e =
        w.a.send_again_you_pay(&v.local_id, spend("0.50"))
            .await
            .unwrap_err();
    assert!(e.to_string().contains("hasn't ended"), "{e}");
    // A task A paid for.
    let mut t = crate::requester::tests::view();
    t.local_id = "paid".into();
    t.agent_key = format!("{}/research", w.b.id());
    t.mode = 2;
    t.state = Some(TaskState::Failed);
    t.touch();
    w.a.store.put_task(&t).unwrap();
    let e =
        w.a.send_again_you_pay("paid", spend("0.50"))
            .await
            .unwrap_err();
    assert!(e.to_string().contains("only a free task"), "{e}");
    // One that is not there.
    assert!(w.a.send_again_you_pay("nope", spend("0.50")).await.is_err());
    assert_eq!(w.minted(), 0);
    assert!(w.paid_sends().is_empty());
}

#[tokio::test]
async fn send_again_you_pay_needs_the_users_own_spend_cap_and_a_failed_try_can_be_made_again() {
    let mut w = ready(0);
    let old = w.refused().await;
    // No spend cap of the user's own: nothing minted, nothing sent.
    let e =
        w.a.send_again_you_pay(&old, Caps::default())
            .await
            .unwrap_err();
    assert!(e.to_string().contains("spend"), "{e}");
    // Above A's own ceiling.
    assert!(w.a.send_again_you_pay(&old, spend("50")).await.is_err());
    assert_eq!(w.minted(), 0);
    assert!(w.paid_sends().is_empty());
    assert_eq!(w.paid_row(&old).as_deref(), Some("failed"));
    // The user may try again.
    w.a.send_again_you_pay(&old, spend("0.50")).await.unwrap();
    assert_eq!(w.paid_sends().len(), 1);
}

#[tokio::test]
async fn nothing_pays_without_the_users_action_or_an_opted_in_provider() {
    let mut w = ready(0);
    // The opt-in is off by default.
    assert_eq!(w.a.auto_pay(Mode2Provider::OpenRouter).unwrap(), None);
    let old = w.refused().await;
    // B's refusal, however often it comes, and every pass: no key, no send.
    w.status(
        &old,
        "TASK_STATE_REJECTED",
        &json!({"reason": "starter_used_up"}),
    );
    for _ in 0..3 {
        assert!(w.a.auto_pay_due().await.unwrap().is_empty());
        w.a.service_credentials().await.unwrap();
    }
    // A new send with none left asks first: an error, nothing sent.
    let e = w.send(&free()).await.unwrap_err();
    assert_eq!(code(&e), Some(super::STARTER_USED_UP), "{e}");
    let b = w.b.id();
    let e = w.a.send_free_task(&b, &free()).await.unwrap_err();
    assert_eq!(code(&e), Some(super::STARTER_USED_UP), "{e}");
    assert_eq!(w.minted(), 0);
    assert!(w.paid_sends().is_empty());
    assert_eq!(w.paid_row(&old), None, "no claim without the opt-in");
}

#[tokio::test]
async fn the_opt_in_sends_a_refused_task_once_under_its_own_cap() {
    let mut w = ready(0);
    w.auto_on("0.40");
    let old = w.refused().await;
    let sent = w.a.auto_pay_due().await.unwrap();
    assert_eq!(sent.len(), 1);
    let v = &sent[0];
    assert_eq!(v.mode, 2);
    assert_eq!(
        v.paid_instead,
        Some(PaidInstead {
            of_task: Some(old.clone()),
            auto: true
        })
    );
    let paid = w.paid_sends();
    assert_eq!(paid.len(), 1);
    assert_eq!(paid[0]["task"]["credential"]["limit_usd"], "0.40");
    assert_eq!(w.minted(), 1);
    // At most once: more passes, the same refusal again.
    w.status(
        &old,
        "TASK_STATE_REJECTED",
        &json!({"reason": "starter_used_up"}),
    );
    for _ in 0..3 {
        assert!(w.a.auto_pay_due().await.unwrap().is_empty());
    }
    assert_eq!(w.paid_sends().len(), 1);
    assert_eq!(w.minted(), 1);
    // And the user's own button is refused for it: it was paid for.
    let e =
        w.a.send_again_you_pay(&old, spend("0.40"))
            .await
            .unwrap_err();
    assert!(e.to_string().contains("already sent again"), "{e}");
}

/// B's refusal carries numbers of its own: none of them reaches the paid task.
#[tokio::test]
async fn b_cannot_raise_what_the_opt_in_spends() {
    let mut w = ready(0);
    w.auto_on("0.40");
    let v = w.send(&free()).await.unwrap();
    w.adopt(&v.local_id);
    w.status(
        &v.local_id,
        "TASK_STATE_REJECTED",
        &json!({"reason": "starter_used_up", "caps": {"spend_usd": "99"},
                "cost_usd": "50", "limit_usd": "99"}),
    );
    w.a.auto_pay_due().await.unwrap();
    let paid = w.paid_sends();
    assert_eq!(paid.len(), 1);
    assert_eq!(paid[0]["task"]["credential"]["limit_usd"], "0.40");
    assert_eq!(paid[0]["task"]["caps"]["spend_usd"], "0.40");
}

#[tokio::test]
async fn the_opt_in_cap_is_the_users_and_within_the_key_ceiling() {
    let w = ready(0);
    let p = Mode2Provider::OpenRouter;
    let amount = |s: &str| Some(s.parse().unwrap());
    for bad in ["0", "10.01"] {
        assert!(
            w.a.set_auto_pay(p, amount(bad).as_ref(), None).is_err(),
            "{bad}"
        );
    }
    // A daily total below the cap of one task.
    assert!(
        w.a.set_auto_pay(p, amount("0.40").as_ref(), amount("0.10").as_ref())
            .is_err()
    );
    assert_eq!(w.a.auto_pay(p).unwrap(), None);
    w.auto_on("0.40");
    let on = w.a.auto_pay(p).unwrap().unwrap();
    assert_eq!(on.spend, "0.40".parse().unwrap());
    assert_eq!(on.daily, None, "three times the cap by default");
    w.a.set_auto_pay(p, None, None).unwrap();
    assert_eq!(w.a.auto_pay(p).unwrap(), None);
}

#[tokio::test]
async fn an_opt_in_cap_above_a_later_lowered_ceiling_sends_nothing_and_says_so() {
    let mut w = ready(0);
    // Within the grant's $2.00, above the ceiling lowered afterwards.
    w.auto_on("1.50");
    let old = w.refused().await;
    let mut c = w.a.key_ceiling().unwrap();
    c.spend_usd = "1.00".parse().unwrap();
    w.a.set_key_ceiling(&c).unwrap();
    assert!(w.a.auto_pay_due().await.unwrap().is_empty());
    assert_eq!(w.minted(), 0);
    assert!(w.paid_sends().is_empty());
    assert_eq!(w.paid_row(&old).as_deref(), Some("failed"));
    // The user sees it on the task, and nothing tries again by itself.
    assert_eq!(
        w.task(&old).auto_pay_note.as_deref(),
        Some(super::NOTE_NOT_SENT)
    );
    assert!(w.a.auto_pay_due().await.unwrap().is_empty());
    assert_eq!(w.minted(), 0);
}

/// The key ceiling holds on the user's own paid send as well.
#[tokio::test]
async fn send_again_you_pay_is_held_to_the_key_ceiling() {
    let mut w = ready(0);
    let old = w.refused().await;
    let mut c = w.a.key_ceiling().unwrap();
    c.spend_usd = "1.00".parse().unwrap();
    w.a.set_key_ceiling(&c).unwrap();
    // Within the grant's $2.00 and above A's own ceiling.
    let e =
        w.a.send_again_you_pay(&old, spend("1.50"))
            .await
            .unwrap_err();
    assert_eq!(code(&e), Some(crate::requester::SPEND_OVER_CEILING), "{e}");
    assert_eq!(w.minted(), 0);
    assert!(w.paid_sends().is_empty());
}

#[tokio::test]
async fn the_opt_in_never_pays_after_starter_unavailable() {
    let mut w = ready(0);
    w.auto_on("0.40");
    // B refuses `starter_unavailable`.
    let v = w.send(&free()).await.unwrap();
    w.adopt(&v.local_id);
    w.status(
        &v.local_id,
        "TASK_STATE_REJECTED",
        &json!({"reason": "starter_unavailable"}),
    );
    // Even seen as refused just now, it is not the reason the setting pays for.
    w.set_refused(&v.local_id);
    assert!(w.a.auto_pay_due().await.unwrap().is_empty());
    // A new send A itself cannot read the allowance for (no card).
    let mut w2 = World::new();
    w2.grant(1, &json!([usual()]));
    w2.auto_on("0.40");
    let b = w2.b.id();
    let e = w2.a.send_free_task(&b, &free()).await.unwrap_err();
    assert_eq!(code(&e), Some(super::STARTER_UNAVAILABLE), "{e}");
    for x in [&w, &w2] {
        assert_eq!(x.minted(), 0);
        assert!(x.paid_sends().is_empty());
    }
}

#[tokio::test]
async fn the_opt_in_never_pays_after_cap_spend_or_any_other_end() {
    for (state, reason) in [
        ("TASK_STATE_FAILED", "cap_spend"),
        ("TASK_STATE_REJECTED", "cap_spend"),
        ("TASK_STATE_REJECTED", "mode_not_allowed"),
        ("TASK_STATE_FAILED", "interrupted"),
        ("TASK_STATE_COMPLETED", "starter_used_up"),
    ] {
        let mut w = ready(0);
        w.auto_on("0.40");
        let v = w.send(&free()).await.unwrap();
        w.adopt(&v.local_id);
        w.status(&v.local_id, state, &json!({"reason": reason}));
        w.set_refused(&v.local_id);
        assert!(
            w.a.auto_pay_due().await.unwrap().is_empty(),
            "{state} {reason}"
        );
        assert_eq!(w.minted(), 0, "{state} {reason}");
    }
}

/// Stored tasks that are not a free task refused `starter_used_up`, though
/// everything else about them looks like one (the refusal seen, a recent
/// time, the opt-in on): none is paid for, no claim is taken, nothing minted.
#[tokio::test]
async fn a_hostile_refusal_of_a_task_a_paid_for_pays_nothing() {
    let mut w = ready(0);
    w.auto_on("0.40");
    let mk = |id: &str, mode: u8, w: &World| {
        let mut t = crate::requester::tests::view();
        t.local_id = id.into();
        // Its own conversation: nothing else makes it "gone on from".
        t.context_id = format!("ctx-{id}");
        t.agent_key = format!("{}/research", w.b.id());
        t.agent_name = "research".into();
        t.task_id = Some(format!("b-{id}"));
        t.mode = mode;
        t.state = Some(TaskState::Rejected);
        t.reason = Some(super::STARTER_USED_UP.into());
        t.touch();
        t
    };
    // A task A paid for (Mode 2), even with a free record on it.
    let paid = mk("paid", 2, &w);
    w.a.store.put_task(&paid).unwrap();
    w.a.store
        .set_meta(&format!("{}paid", super::STARTER_SENT), "3@2@1")
        .unwrap();
    // A Mode 1 task with no record of a free send.
    let plain = mk("plain", 1, &w);
    w.a.store.put_task(&plain).unwrap();
    for id in ["paid", "plain"] {
        w.a.store
            .set_meta(
                &format!("{}{id}", super::STARTER_REFUSED),
                &super::now_ms().to_string(),
            )
            .unwrap();
    }
    assert!(w.a.auto_pay_due().await.unwrap().is_empty());
    assert_eq!(w.minted(), 0, "nothing was reached");
    assert!(w.paid_sends().is_empty());
    for id in ["paid", "plain"] {
        assert_eq!(w.paid_row(id), None, "{id}");
    }
    // And B's refusal event for the task A paid for sets nothing.
    let mut t = mk("p2", 2, &w);
    t.state = Some(TaskState::Working);
    t.reason = None;
    t.task_id = Some("b-task-1".into());
    w.a.store.put_task(&t).unwrap();
    w.status(
        "p2",
        "TASK_STATE_REJECTED",
        &json!({"reason": "starter_used_up"}),
    );
    assert!(w.a.auto_pay_due().await.unwrap().is_empty());
    assert_eq!(w.minted(), 0);
}

#[tokio::test]
async fn a_new_send_with_none_left_goes_paid_only_with_the_opt_in_and_under_its_cap() {
    let mut w = ready(3);
    w.auto_on("0.40");
    let b = w.b.id();
    let v = w.a.send_free_task(&b, &free()).await.unwrap();
    assert_eq!(v.mode, 2);
    assert_eq!(
        v.paid_instead,
        Some(PaidInstead {
            of_task: None,
            auto: true
        })
    );
    assert_eq!(w.paid_sends()[0]["task"]["credential"]["limit_usd"], "0.40");
    assert_eq!(w.minted(), 1);
    // Only for `starter_used_up`: any other refusal stays one.
    let e =
        w.a.send_free_task(
            &b,
            &SendTask {
                text: " ".into(),
                ..free()
            },
        )
        .await
        .unwrap_err();
    assert_ne!(code(&e), Some(super::STARTER_USED_UP));
    assert_eq!(w.minted(), 1);
}

#[tokio::test]
async fn a_crash_between_the_claim_and_the_send_does_not_pay_twice() {
    let mut w = ready(0);
    w.auto_on("0.40");
    let old = w.refused().await;
    // The claim was taken and the process died before anything queued.
    let long_ago = super::now_ms() - 200_000;
    w.set_claim(&old, &format!("claimed:auto:an-earlier-run:{long_ago}"));
    // After the restart: the automatic path does not take it again.
    assert!(w.a.auto_pay_due().await.unwrap().is_empty());
    assert_eq!(w.minted(), 0);
    // The user's own action does, once.
    w.a.send_again_you_pay(&old, spend("0.40")).await.unwrap();
    assert_eq!(w.paid_sends().len(), 1);
    assert_eq!(w.minted(), 1);
    // And once it queued, nothing takes the claim.
    assert_eq!(super::claim(&w.a.store, &old, false).unwrap(), Claim::Sent);
    assert_eq!(super::claim(&w.a.store, &old, true).unwrap(), Claim::Sent);
}

#[tokio::test]
async fn a_failed_mint_is_not_retried_by_the_opt_in() {
    let mut w = ready(0);
    w.auto_on("0.40");
    let old = w.refused().await;
    w.mints.1.store(true, Ordering::SeqCst);
    assert!(w.a.auto_pay_due().await.unwrap().is_empty());
    assert_eq!(w.minted(), 1, "tried once");
    assert_eq!(w.paid_row(&old).as_deref(), Some("failed"));
    for _ in 0..3 {
        assert!(w.a.auto_pay_due().await.unwrap().is_empty());
    }
    assert_eq!(w.minted(), 1, "not again by itself");
    assert!(w.paid_sends().is_empty());
    // The provider is back: the user's button works.
    w.mints.1.store(false, Ordering::SeqCst);
    w.a.send_again_you_pay(&old, spend("0.40")).await.unwrap();
    assert_eq!(w.paid_sends().len(), 1);
}

/// The claim is one transaction: of two callers racing for the same free
/// task, on separate connections to the same database, exactly one wins.
/// The claim is one transaction: of two callers racing for the same free
/// task, on separate connections to the same database, exactly one wins.
#[test]
fn the_claim_row_is_taken_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("claim.db");
    let a = Arc::new(crate::store::Store::open(&path).unwrap());
    let b = Arc::new(crate::store::Store::open(&path).unwrap());
    for round in 0..150 {
        let old = format!("old-{round}");
        let gate = Arc::new(std::sync::Barrier::new(2));
        let run = |s: Arc<crate::store::Store>, auto: bool| {
            let (gate, old) = (gate.clone(), old.clone());
            std::thread::spawn(move || {
                gate.wait();
                super::claim(&s, &old, auto).unwrap()
            })
        };
        let (x, y) = (run(a.clone(), true), run(b.clone(), false));
        let wins = [x.join().unwrap(), y.join().unwrap()]
            .iter()
            .filter(|c| matches!(c, Claim::Won(_)))
            .count();
        assert_eq!(wins, 1, "round {round}");
    }
}

#[tokio::test]
async fn try_again_of_a_free_task_needs_a_free_unit_and_the_old_task_stays() {
    let mut w = ready(0);
    let v = w.send(&free()).await.unwrap();
    w.adopt(&v.local_id);
    w.status(
        &v.local_id,
        "TASK_STATE_FAILED",
        &json!({"reason": "interrupted", "resubmittable": true}),
    );
    // None left on a newer card: the try says so, nothing is sent or minted,
    // and the old task is untouched and still resubmittable.
    w.used(5, 3);
    let before = w.sent().len();
    let old_view = w.task(&v.local_id);
    let e =
        w.a.resubmit_task_minting(&v.local_id, Vec::new())
            .await
            .map(|_| ())
            .unwrap_err();
    assert_eq!(code(&e), Some(super::STARTER_USED_UP), "{e}");
    assert_eq!(w.sent().len(), before);
    assert_eq!(w.minted(), 0);
    assert_eq!(w.task(&v.local_id), old_view);
    assert_eq!(w.task(&v.local_id).resubmittable, Some(true));
    // A card with a unit again (B's reset): the try goes, without a key, and
    // the new attempt is a free task of A's own record.
    w.used(6, 1);
    let r =
        w.a.resubmit_task_minting(&v.local_id, Vec::new())
            .await
            .unwrap();
    assert_eq!(w.minted(), 0);
    assert_eq!(r.old.local_id, v.local_id);
    let sent = w.sent();
    assert_eq!(sent.len(), before + 1);
    assert!(!sent.last().unwrap().to_string().contains("credential"));
    assert_eq!(w.a.starter_sent_of(&r.task.local_id), Some(3));
}

#[tokio::test]
async fn a_new_attempt_of_a_free_task_that_b_refuses_used_up_sets_the_hint_and_may_be_paid() {
    let mut w = ready(0);
    w.auto_on("0.40");
    let v = w.send(&free()).await.unwrap();
    w.adopt(&v.local_id);
    w.status(
        &v.local_id,
        "TASK_STATE_FAILED",
        &json!({"reason": "interrupted", "resubmittable": true}),
    );
    let r =
        w.a.resubmit_task_minting(&v.local_id, Vec::new())
            .await
            .unwrap();
    // B refuses the new attempt: the hint is set and the attempt is the
    // refused free task that the opt-in resends, once.
    w.adopt(&r.task.local_id);
    w.status(
        &r.task.local_id,
        "TASK_STATE_REJECTED",
        &json!({"reason": "starter_used_up"}),
    );
    let b = w.b.id();
    assert_eq!(
        w.a.starter_allowance(&b, "research")
            .unwrap()
            .unwrap()
            .remaining(),
        0
    );
    let paid = w.a.auto_pay_due().await.unwrap();
    assert_eq!(paid.len(), 1);
    assert_eq!(w.minted(), 1);
}

/// #881 item 2: A's own free sends that no newer card counts yet.
#[tokio::test]
async fn a_second_free_send_before_the_card_catches_up_counts_the_first() {
    let mut w = ready(2);
    let b = w.b.id();
    w.send(&free()).await.unwrap();
    // The card still says 2 of 3, but A has one in flight: none is left.
    assert_eq!(
        w.a.starter_allowance(&b, "research")
            .unwrap()
            .unwrap()
            .remaining(),
        0
    );
    let e = w.send(&free()).await.unwrap_err();
    assert_eq!(code(&e), Some(super::STARTER_USED_UP), "{e}");
    assert_eq!(w.sent().len(), 1, "the second never went");
    // B's card for it arrives (a higher revision): its count is the card's.
    w.used(3, 3);
    assert_eq!(
        w.a.starter_allowance(&b, "research")
            .unwrap()
            .unwrap()
            .remaining(),
        0
    );
    // B refunded one: the in-flight send is counted by the card now.
    w.used(4, 2);
    assert_eq!(
        w.a.starter_allowance(&b, "research")
            .unwrap()
            .unwrap()
            .remaining(),
        1
    );
    w.send(&free()).await.unwrap();
}

#[tokio::test]
async fn an_undelivered_free_send_is_not_in_flight_and_not_resent() {
    let mut w = ready(0);
    let b = w.b.id();
    let v = w.send(&free()).await.unwrap();
    assert_eq!(
        w.a.starter_allowance(&b, "research")
            .unwrap()
            .unwrap()
            .remaining(),
        2
    );
    // The relay gave up on it (it never reached B).
    let mut t = w.task(&v.local_id);
    t.reason = Some(crate::model::reason::UNDELIVERED.into());
    t.touch();
    w.a.store.put_task(&t).unwrap();
    assert_eq!(
        w.a.starter_allowance(&b, "research")
            .unwrap()
            .unwrap()
            .remaining(),
        3
    );
    // It is not an automatic resend either: only B's `starter_used_up` is.
    w.auto_on("0.40");
    assert!(w.a.auto_pay_due().await.unwrap().is_empty());
    assert_eq!(w.minted(), 0);
    assert_eq!(w.paid_row(&v.local_id), None);
}

/// #881 item 1: the hint is for one grant.
#[tokio::test]
async fn the_none_left_hint_belongs_to_its_grant() {
    let mut w = ready(0);
    let b = w.b.id();
    let _ = w.refused().await;
    assert!(
        w.a.starter_none_holds(&b, GRANT_ID, "research", Some(2))
            .unwrap()
    );
    // A re-issued grant has its own cards, which may count revisions from
    // the start again: the old grant's hint does not hold them.
    let other = "019a7a3e-4000-7000-8000-0000000000ff";
    assert!(
        !w.a.starter_none_holds(&b, other, "research", Some(1))
            .unwrap()
    );
    assert!(!w.a.starter_none_holds(&b, other, "research", None).unwrap());
}

// ---- review of #887: age window, daily total, claim token, expiry -------

/// Turning the setting on later does not pay for refusals from before.
#[tokio::test]
async fn rv_opt_in_turned_on_later_does_not_pay_an_old_refusal() {
    let mut w = ready(0);
    let old = w.refused().await;
    // The user turns it on after the refusal.
    std::thread::sleep(std::time::Duration::from_millis(5));
    w.auto_on("0.40");
    for _ in 0..3 {
        assert!(w.a.auto_pay_due().await.unwrap().is_empty());
    }
    assert_eq!(w.minted(), 0);
    assert!(w.paid_sends().is_empty());
    assert_eq!(w.paid_row(&old), None);
}

#[tokio::test]
async fn the_opt_in_pays_only_in_the_minutes_after_the_refusal() {
    let mut w = ready(0);
    w.auto_on("0.40");
    let old = w.refused().await;
    // Seen 11 minutes ago, with the setting on: too late. The user's button
    // is the way.
    let eleven_min_ago = super::now_ms() - 660_000;
    w.a.store
        .set_meta(
            &format!("{}{old}", super::STARTER_REFUSED),
            &eleven_min_ago.to_string(),
        )
        .unwrap();
    assert!(w.a.auto_pay_due().await.unwrap().is_empty());
    assert_eq!(w.minted(), 0);
    w.a.send_again_you_pay(&old, spend("0.40")).await.unwrap();
    assert_eq!(w.paid_sends().len(), 1);
}

#[tokio::test]
async fn the_opt_in_skips_a_task_the_user_went_on_from() {
    let mut w = ready(0);
    w.auto_on("0.40");
    let old = w.refused().await;
    // A later task in its conversation (a follow-up the user sent by hand).
    w.used(30, 0);
    let follow = SendTask {
        follow_up_of: Some(old.clone()),
        ..free()
    };
    w.send(&follow).await.unwrap();
    assert!(w.a.auto_pay_due().await.unwrap().is_empty());
    assert_eq!(w.minted(), 0);
    assert_eq!(w.paid_row(&old), None);
}

/// The rolling 24 h total: three tasks' worth by default, else the user's.
#[tokio::test]
async fn the_opt_in_stops_at_its_daily_total_and_says_so() {
    let mut w = ready(0);
    w.auto_on("0.40");
    let mut olds = Vec::new();
    for n in 1..=4 {
        olds.push(w.refused_as(n).await);
    }
    let sent = w.a.auto_pay_due().await.unwrap();
    assert_eq!(sent.len(), 3, "3 x $0.40 is the default day");
    assert_eq!(w.minted(), 3);
    // Whichever was left: no claim, and a note on it.
    let left: Vec<&String> = olds.iter().filter(|o| w.paid_row(o).is_none()).collect();
    assert_eq!(left.len(), 1);
    let left = left[0].clone();
    assert_eq!(
        w.task(&left).auto_pay_note.as_deref(),
        Some(super::NOTE_DAILY_LIMIT)
    );
    // Not again, however often it looks.
    assert!(w.a.auto_pay_due().await.unwrap().is_empty());
    assert_eq!(w.minted(), 3);
    // The user's own button still works for it.
    w.a.send_again_you_pay(&left, spend("0.40")).await.unwrap();
    assert_eq!(w.minted(), 4);
}

#[tokio::test]
async fn the_users_own_daily_total_is_the_limit_and_a_day_old_log_is_forgotten() {
    let mut w = ready(0);
    let p = Mode2Provider::OpenRouter;
    w.a.set_auto_pay(
        p,
        Some(&"0.40".parse().unwrap()),
        Some(&"0.40".parse().unwrap()),
    )
    .unwrap();
    let (one, two) = (w.refused_as(1).await, w.refused_as(2).await);
    assert_eq!(w.a.auto_pay_due().await.unwrap().len(), 1);
    let sent = |w: &World, id: &str| w.paid_row(id).is_some_and(|r| r.starts_with("sent:"));
    assert_eq!(
        [sent(&w, &one), sent(&w, &two)]
            .iter()
            .filter(|b| **b)
            .count(),
        1
    );
    // A log entry older than 24 h no longer counts.
    let long = super::now_ms() - 90_000_000;
    w.a.store
        .set_meta(
            &format!("{}openrouter", super::AUTO_PAY_LOG),
            &json!([[long, "400000000000"]]).to_string(),
        )
        .unwrap();
    assert_eq!(w.a.auto_pay_due().await.unwrap().len(), 1);
}

/// A damaged 24 h log is not an empty one (#957 nit 8): nothing is paid for
/// automatically until the user saves the setting again, which starts the
/// log over. The user's own button is not held by it.
#[tokio::test]
async fn a_log_that_cannot_be_read_stops_the_opt_in_until_the_setting_is_saved_again() {
    let log = format!("{}openrouter", super::AUTO_PAY_LOG);
    for damaged in [
        "not json",
        r#"[[1, "400000000000"]"#,
        r#"[[1700000000000, "lots"]]"#,
    ] {
        let mut w = ready(0);
        w.auto_on("0.40");
        let one = w.refused_as(1).await;
        w.a.store.set_meta(&log, damaged).unwrap();
        assert!(w.a.auto_pay_due().await.unwrap().is_empty(), "{damaged}");
        assert_eq!(w.minted(), 0, "{damaged}");
        assert_eq!(w.paid_row(&one), None);
        assert_eq!(
            w.task(&one).auto_pay_note.as_deref(),
            Some(super::NOTE_DAILY_LIMIT)
        );
        // The log is left as it was: nothing took it for empty.
        assert_eq!(w.a.store.meta(&log).unwrap().as_deref(), Some(damaged));
        // The user's own button works.
        w.a.send_again_you_pay(&one, spend("0.40")).await.unwrap();
        assert_eq!(w.minted(), 1);
        // Saving the setting again starts the log over.
        w.auto_on("0.40");
        assert_eq!(w.a.store.meta(&log).unwrap().as_deref(), Some("[]"));
    }
}

/// A log that reads is left alone when the setting is saved again.
#[tokio::test]
async fn saving_the_setting_again_keeps_a_log_that_reads() {
    let mut w = ready(0);
    w.auto_on("0.40");
    let one = w.refused_as(1).await;
    assert_eq!(w.a.auto_pay_due().await.unwrap().len(), 1);
    assert!(w.paid_row(&one).is_some());
    let log = format!("{}openrouter", super::AUTO_PAY_LOG);
    let before = w.a.store.meta(&log).unwrap();
    assert!(before.as_deref().is_some_and(|b| b != "[]"));
    w.auto_on("0.40");
    assert_eq!(w.a.store.meta(&log).unwrap(), before);
}

/// The key pass is held while the setting pays (#957 N4): a key save waits
/// for a pass for [`crate::requester::KEY_PASS_LIMIT`] and ten seconds, so
/// the sends of one call end within the limit, however many are due and
/// however slowly the provider answers.
#[tokio::test(start_paused = true)]
async fn automatic_sends_end_within_the_key_pass_limit() {
    let mut w = ready(0);
    w.auto_on("0.40");
    let olds = [
        w.refused_as(1).await,
        w.refused_as(2).await,
        w.refused_as(3).await,
    ];
    let provider: Arc<dyn CredentialProvider> = Arc::new(Hanging);
    w.a.set_credential_provider(provider);
    let t0 = tokio::time::Instant::now();
    let sent = w.a.auto_pay_due().await.unwrap();
    let took = t0.elapsed();
    assert!(sent.is_empty());
    assert!(
        took <= crate::requester::KEY_PASS_LIMIT,
        "took {took:?}, the pass limit is {:?}",
        crate::requester::KEY_PASS_LIMIT
    );
    // The one that was started failed and says so; the others were not
    // begun: no claim, no note, looked at on the next tick.
    let started: Vec<_> = olds.iter().filter(|o| w.paid_row(o).is_some()).collect();
    assert_eq!(started.len(), 1, "{started:?}");
    assert_eq!(
        w.task(started[0]).auto_pay_note.as_deref(),
        Some(super::NOTE_NOT_SENT)
    );
    for o in olds.iter().filter(|o| w.paid_row(o).is_none()) {
        assert_eq!(w.task(o).auto_pay_note, None);
    }
    // A task left for the next tick is not in the 24 h total yet (#957
    // review K1): only the one that was begun is.
    let stored =
        w.a.store
            .meta(&format!("{}openrouter", super::AUTO_PAY_LOG))
            .unwrap()
            .unwrap();
    assert_eq!(super::parse_log(&stored).unwrap().len(), 1, "{stored}");
}

/// The queue commit requires this send's own claim: a claim another run
/// took over leaves the first send queueing nothing, and its key undone.
#[tokio::test]
async fn a_send_whose_claim_was_taken_over_queues_nothing() {
    let mut w = ready(0);
    let old = w.refused().await;
    let b = w.b.id();
    let Claim::Won(mine) = super::claim(&w.a.store, &old, false).unwrap() else {
        panic!("not won");
    };
    // Another process on the same store takes it over (a second connection).
    let other = crate::store::Store::open(&crate::requester::store_path(w.dir.path())).unwrap();
    let theirs = format!("claimed:user:their-token:{}", super::now_ms());
    other
        .set_meta(&format!("{}{old}", super::STARTER_PAID), &theirs)
        .unwrap();
    let req = SendTask {
        text: "Summarise this".into(),
        agent_id: Some("research".into()),
        mode: Some(2),
        caps: spend("0.40"),
        paid_instead: Some(PaidInstead {
            of_task: Some(old.clone()),
            auto: false,
        }),
        paid_claim: Some(mine),
        ..SendTask::default()
    };
    let before = w.sent().len();
    let e = w.a.send_task_minting(&b, &req).await.unwrap_err();
    assert!(e.to_string().contains("no longer holds"), "{e}");
    assert_eq!(w.sent().len(), before, "nothing queued");
    assert_eq!(w.paid_row(&old).as_deref(), Some(theirs.as_str()));
    // A paid send for a free task with no claim at all is refused too.
    let none = SendTask {
        paid_claim: None,
        ..req
    };
    assert!(w.a.send_task_minting(&b, &none).await.is_err());
    assert_eq!(w.sent().len(), before);
}

/// A dropped send leaves a claim that the user's button can take once it is
/// old enough, and not before.
#[tokio::test]
async fn a_claim_a_dropped_send_left_is_taken_over_after_it_expires() {
    let mut w = ready(0);
    let old = w.refused().await;
    w.set_claim(&old, &format!("claimed:user:t:{}", super::now_ms()));
    let e =
        w.a.send_again_you_pay(&old, spend("0.40"))
            .await
            .unwrap_err();
    assert!(e.to_string().contains("under way"), "{e}");
    assert_eq!(w.minted(), 0);
    w.set_claim(
        &old,
        &format!("claimed:user:t:{}", super::now_ms() - 200_000),
    );
    w.a.send_again_you_pay(&old, spend("0.40")).await.unwrap();
    assert_eq!(w.paid_sends().len(), 1);
}

// ---- #901: a new free send with none left -------------------------------

/// With the opt-in off, a new free send with none left is refused
/// `starter_used_up`: nothing is minted, nothing is sent.
#[tokio::test]
async fn a_new_send_with_none_left_and_the_opt_in_off_is_refused_and_sends_nothing() {
    let mut w = ready(3);
    let b = w.b.id();
    let e = w.a.send_free_task(&b, &free()).await.unwrap_err();
    assert_eq!(code(&e), Some(super::STARTER_USED_UP), "{e}");
    assert_eq!(w.minted(), 0);
    assert!(w.sent().is_empty());
}

/// The paid send of a new free send counts against the same 24 h total as
/// the resend of a refused task: with the day's total used, it is refused.
#[tokio::test]
async fn a_new_paid_send_stops_at_the_daily_total() {
    let mut w = ready(3);
    let p = Mode2Provider::OpenRouter;
    w.a.set_auto_pay(
        p,
        Some(&"0.40".parse().unwrap()),
        Some(&"0.40".parse().unwrap()),
    )
    .unwrap();
    let b = w.b.id();
    w.a.send_free_task(&b, &free()).await.unwrap();
    assert_eq!(w.minted(), 1);
    let e = w.a.send_free_task(&b, &free()).await.unwrap_err();
    assert_eq!(code(&e), Some(super::STARTER_USED_UP), "{e}");
    assert_eq!(w.minted(), 1);
    assert_eq!(w.paid_sends().len(), 1);
}

/// Never with files, even with the opt-in on.
#[tokio::test]
async fn a_new_send_with_files_and_none_left_never_pays() {
    let mut w = ready(3);
    w.auto_on("0.40");
    let b = w.b.id();
    let file = crate::blobs::SentFile {
        blob: batonly_core::blob::BlobRef {
            id: "blob".into(),
            size: 1,
            sha256: "x".into(),
            key: "k".into(),
            alg: "a".into(),
            chunk: 1,
            expires_at: batonly_core::types::Timestamp::now(),
        },
        filename: "a.txt".into(),
        media_type: "text/plain".into(),
    };
    let req = SendTask {
        files: vec![file],
        ..free()
    };
    // The card here takes no files, so the send is refused before the
    // allowance is looked at; either way nothing is paid.
    w.a.send_free_task(&b, &req).await.unwrap_err();
    assert_eq!(w.minted(), 0);
    assert!(w.paid_sends().is_empty());
}

/// #901 review: the guard against paying a send with files is reached with a
/// card that DOES take files (the allowance check comes before the file
/// check), and with the opt-in on nothing is minted or sent.
#[tokio::test]
async fn review_a_new_send_with_files_to_a_card_that_takes_files_never_pays() {
    let mut w = World::new();
    w.grant(1, &json!([usual()]));
    w.card(
        "research",
        1,
        2,
        &json!({"used": 3, "of": 3, "spend_usd": "0.25",
                "limits": {"accepts_files": true, "max_file_bytes": 1_000_000,
                           "file_media_types": ["text/plain"]}}),
    );
    w.auto_on("0.40");
    let file = crate::blobs::SentFile {
        blob: batonly_core::blob::BlobRef {
            id: "blob".into(),
            size: 1,
            sha256: "x".into(),
            key: "k".into(),
            alg: "a".into(),
            chunk: 1,
            expires_at: batonly_core::types::Timestamp::now(),
        },
        filename: "a.txt".into(),
        media_type: "text/plain".into(),
    };
    let req = SendTask {
        files: vec![file],
        ..free()
    };
    let b = w.b.id();
    let e = w.a.send_free_task(&b, &req).await.unwrap_err();
    assert_eq!(code(&e), Some(super::STARTER_USED_UP), "{e}");
    assert_eq!(w.minted(), 0);
    assert!(w.sent().is_empty());
}

/// #901 review: no grant `starter`, opt-in on, a card that claims none left:
/// nothing is paid.
#[tokio::test]
async fn review_no_grant_starter_with_the_opt_in_on_never_pays() {
    let mut w = World::new();
    w.grant(
        1,
        &json!([agent(&json!({"summarise": "auto"}), &json!([2]), false)]),
    );
    w.used(2, 3);
    w.auto_on("0.40");
    let b = w.b.id();
    let e = w.a.send_free_task(&b, &free()).await.unwrap_err();
    assert_ne!(code(&e), Some(super::STARTER_USED_UP), "{e}");
    assert_eq!(w.minted(), 0);
    assert!(w.sent().is_empty());
}

/// #901 review: a card whose count is not a number is
/// `starter_unavailable`, never paid, opt-in on.
#[tokio::test]
async fn review_an_unreadable_count_with_the_opt_in_on_never_pays() {
    let mut w = World::new();
    w.grant(1, &json!([usual()]));
    w.card(
        "research",
        1,
        2,
        &json!({"used": "0", "of": 3, "spend_usd": "0.25"}),
    );
    w.auto_on("0.40");
    let b = w.b.id();
    let e = w.a.send_free_task(&b, &free()).await.unwrap_err();
    assert_eq!(code(&e), Some(super::STARTER_UNAVAILABLE), "{e}");
    assert_eq!(w.minted(), 0);
    assert!(w.sent().is_empty());
}

/// #901 review: the paid send carries the lower of the request's own cap
/// and the opt-in cap, never the free limit and never more than either.
#[tokio::test]
async fn review_the_new_paid_send_carries_the_lower_of_the_request_and_opt_in_caps() {
    let mut w = ready(3);
    w.auto_on("0.40");
    let b = w.b.id();
    let req = SendTask {
        caps: spend("0.10"),
        ..free()
    };
    w.a.send_free_task(&b, &req).await.unwrap();
    let paid = w.paid_sends();
    assert_eq!(paid.len(), 1);
    assert_eq!(
        paid[0]["task"]["credential"]["limit_usd"], "0.10",
        "{paid:?}"
    );
    // A request cap above the opt-in's is held to the opt-in's.
    let mut w = ready(3);
    w.auto_on("0.05");
    let b = w.b.id();
    let req = SendTask {
        caps: spend("0.20"),
        ..free()
    };
    w.a.send_free_task(&b, &req).await.unwrap();
    let paid = w.paid_sends();
    assert_eq!(
        paid[0]["task"]["credential"]["limit_usd"], "0.05",
        "{paid:?}"
    );
}
