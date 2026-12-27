//! Grant types and signing against the spec's examples in `docs/protocol/examples/`.

use std::path::PathBuf;

use batonly_core::grant::{Grant, GrantError, GrantMessage, GrantStatus, SkillPolicy};
use batonly_core::jws::{self, DocumentType};
use batonly_core::types::{DeviceId, b64u_decode};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};

fn examples() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/protocol/examples")
}

fn load(name: &str) -> Value {
    let text = std::fs::read_to_string(examples().join(name)).expect("example exists");
    serde_json::from_str(&text).expect("example is JSON")
}

/// B's fixed test key, from the envelope test vector (TEST KEYS ONLY).
fn key_b() -> SigningKey {
    let vector = load("envelope.vector.json");
    let seed = b64u_decode(vector["sender"]["ed25519_seed"].as_str().unwrap()).unwrap();
    SigningKey::from_bytes(&seed.try_into().unwrap())
}

fn provider(v: &Value) -> DeviceId {
    v["provider"].as_str().unwrap().parse().unwrap()
}

#[test]
fn valid_example_round_trips() {
    let raw = load("grant.valid.json");
    let grant = Grant::from_value(&raw).unwrap();
    assert_eq!(grant.to_value(), raw);
    assert_eq!(grant.revision, 3);
    assert_eq!(grant.status, GrantStatus::Active);
    let agent = grant.agent("research").unwrap();
    assert_eq!(agent.skill_policy(Some("send-email")), SkillPolicy::Ask);
    assert_eq!(agent.skill_policy(Some("unlisted")), SkillPolicy::Never);
    assert_eq!(agent.max_caps(&grant.caps).wall_clock_s, Some(3600));
    assert_eq!(
        agent.max_caps(&grant.caps).spend_usd.unwrap().as_str(),
        "2.00"
    );
}

/// #444: the example with `plain_chat` round-trips byte for byte, its
/// signature verifies, and the field governs only a task with no skill;
/// the example without it keeps `default_skill_policy` for plain chat.
#[test]
fn plain_chat_example_round_trips_and_verifies() {
    let raw = load("grant.plain-chat.valid.json");
    let grant = Grant::verify(&raw, &provider(&raw)).unwrap();
    assert_eq!(grant.to_value(), raw);
    let agent = grant.agent("research").unwrap();
    assert_eq!(agent.plain_chat, Some(SkillPolicy::Auto));
    assert_eq!(agent.skill_policy(None), SkillPolicy::Auto);
    assert_eq!(agent.skill_policy(Some("unlisted")), SkillPolicy::Ask);
    let mut draft = grant.clone();
    draft.signatures.clear();
    assert_eq!(draft.sign(&key_b()).unwrap().to_value(), raw);

    let old = Grant::from_value(&load("grant.valid.json")).unwrap();
    let agent = old.agent("research").unwrap();
    assert_eq!(agent.plain_chat, None);
    assert_eq!(agent.skill_policy(None), SkillPolicy::Never);
    assert!(old.to_value()["agents"][0].get("plain_chat").is_none());

    // The field is signed: changing or dropping it breaks the signature.
    let mut v = raw.clone();
    v["agents"][0]["plain_chat"] = json!("never");
    assert_eq!(
        Grant::verify(&v, &provider(&raw)).unwrap_err().code(),
        "grant.bad_signature"
    );
    let mut v = raw.clone();
    v["agents"][0].as_object_mut().unwrap().remove("plain_chat");
    assert_eq!(
        Grant::verify(&v, &provider(&raw)).unwrap_err().code(),
        "grant.bad_signature"
    );
}

#[test]
fn valid_example_signature_verifies() {
    let raw = load("grant.valid.json");
    let grant = Grant::verify(&raw, &provider(&raw)).unwrap();
    assert_eq!(
        grant.grant_id.as_str(),
        "019a7a3e-4000-7000-8000-000000000001"
    );
}

#[test]
fn signing_reproduces_the_example_byte_for_byte() {
    let raw = load("grant.valid.json");
    let key = key_b();
    assert_eq!(
        DeviceId::from_verifying_key(&key.verifying_key()),
        provider(&raw)
    );
    let mut draft = Grant::from_value(&raw).unwrap();
    draft.signatures.clear();
    let signed = draft.sign(&key).unwrap();
    // Ed25519 is deterministic, so the canonical payload and the protected
    // header match validate.py exactly iff the signature does.
    assert_eq!(signed.to_value(), raw);
}

#[test]
fn other_signed_examples_verify_with_the_shared_scheme() {
    let card = load("agent-card.valid.json");
    let kid = DeviceId::from_verifying_key(&key_b().verifying_key());
    jws::verify(&card, &kid, DocumentType::AgentCard).unwrap();
    let usage = load("usage-record.valid.json");
    jws::verify(&usage, &provider(&usage), DocumentType::UsageRecord).unwrap();
    // The bty is bound: a grant signature is not a usage-record signature.
    let grant = load("grant.valid.json");
    assert!(jws::verify(&grant, &provider(&grant), DocumentType::UsageRecord).is_err());
}

type Mutation = Box<dyn Fn(&mut Value)>;

#[test]
fn tampering_breaks_the_signature() {
    let raw = load("grant.valid.json");
    let p = provider(&raw);
    let cases: Vec<(&str, Mutation)> = vec![
        ("revision", Box::new(|v| v["revision"] = json!(4))),
        (
            "skill",
            Box::new(|v| v["agents"][0]["skills"]["shell"] = json!("auto")),
        ),
        (
            "caps",
            Box::new(|v| v["caps"]["spend_usd"] = json!("20.00")),
        ),
        // An unknown member is covered by the signature over the raw document.
        ("unknown member", Box::new(|v| v["extra"] = json!("x"))),
        // A default value the signer omitted is still a different document.
        (
            "explicit default",
            Box::new(|v| v["restart"]["auto_resubmit_max"] = json!(0)),
        ),
    ];
    for (name, mutate) in cases {
        let mut v = raw.clone();
        mutate(&mut v);
        let err = Grant::verify(&v, &p).unwrap_err();
        assert_eq!(err.code(), "grant.bad_signature", "{name}: {err}");
    }
}

#[test]
fn wrong_pinned_provider_is_bad_signature() {
    let raw = load("grant.valid.json");
    let a: DeviceId = raw["requester"].as_str().unwrap().parse().unwrap();
    let err = Grant::verify(&raw, &a).unwrap_err();
    assert!(matches!(err, GrantError::WrongProvider { .. }));
    assert_eq!(err.code(), "grant.bad_signature");
}

#[test]
fn accept_checks_requester_and_revision() {
    let raw = load("grant.valid.json");
    let p = provider(&raw);
    let a: DeviceId = raw["requester"].as_str().unwrap().parse().unwrap();
    let issue = GrantMessage::Issue;
    assert!(Grant::accept(&raw, &p, &a, None, issue).is_ok());
    let mut older = Grant::from_value(&raw).unwrap();
    older.revision = 2;
    assert!(Grant::accept(&raw, &p, &a, Some(&older), issue).is_ok());
    let same = Grant::from_value(&raw).unwrap();
    let err = Grant::accept(&raw, &p, &a, Some(&same), issue).unwrap_err();
    assert_eq!(err, GrantError::NotNewer { held: 3, found: 3 });
    assert_eq!(err.code(), "grant.invalid");
    let err = Grant::accept(&raw, &p, &p, None, issue).unwrap_err();
    assert!(matches!(err, GrantError::WrongRequester { .. }));
}

/// Sign `g` as B and return the wire form.
fn signed(g: Grant) -> Value {
    g.sign(&key_b()).unwrap().to_value()
}

/// Review of #85, M2: a revoked grant never becomes active again, the
/// grant ID never changes under a live grant, and each message carries the
/// status it is for.
#[test]
fn accept_keeps_revoked_grants_revoked() {
    let raw = load("grant.valid.json");
    let p = provider(&raw);
    let a: DeviceId = raw["requester"].as_str().unwrap().parse().unwrap();
    let held = Grant::from_value(&raw).unwrap();

    let mut revoked = held.clone();
    revoked.revision = 4;
    revoked.status = GrantStatus::Revoked;
    let revoked_raw = signed(revoked.clone());
    // grant.revoke must carry status revoked, grant.issue status active.
    let held_revoked =
        Grant::accept(&revoked_raw, &p, &a, Some(&held), GrantMessage::Revoke).unwrap();
    assert!(matches!(
        Grant::accept(&revoked_raw, &p, &a, Some(&held), GrantMessage::Issue),
        Err(GrantError::WrongStatus { .. })
    ));
    let mut active5 = held.clone();
    active5.revision = 5;
    let active5_raw = signed(active5);
    assert!(matches!(
        Grant::accept(&active5_raw, &p, &a, Some(&held), GrantMessage::Revoke),
        Err(GrantError::WrongStatus { .. })
    ));

    // The same grant.revoke delivered again is accepted (idempotent).
    assert_eq!(
        Grant::accept(
            &revoked_raw,
            &p,
            &a,
            Some(&held_revoked),
            GrantMessage::Revoke
        ),
        Ok(held_revoked.clone())
    );
    // Revoked, then a higher active revision of the same grant: refused.
    let err = Grant::accept(
        &active5_raw,
        &p,
        &a,
        Some(&held_revoked),
        GrantMessage::Issue,
    )
    .unwrap_err();
    assert!(matches!(err, GrantError::HeldRevoked(_)), "{err}");
    assert_eq!(err.code(), "grant.invalid");
    // Nor a second revocation.
    let mut revoked6 = revoked.clone();
    revoked6.revision = 6;
    assert!(matches!(
        Grant::accept(
            &signed(revoked6),
            &p,
            &a,
            Some(&held_revoked),
            GrantMessage::Revoke
        ),
        Err(GrantError::HeldRevoked(_))
    ));

    // A new grant ID while the held one is live: refused.
    let mut other = held.clone();
    other.grant_id = "019a7a3e-4000-7000-8000-000000000002".parse().unwrap();
    other.revision = 1;
    let other_raw = signed(other);
    assert!(matches!(
        Grant::accept(&other_raw, &p, &a, Some(&held), GrantMessage::Issue),
        Err(GrantError::OtherGrant { .. })
    ));
    // After a revocation B issues a new grant ID, which is accepted.
    assert!(Grant::accept(&other_raw, &p, &a, Some(&held_revoked), GrantMessage::Issue).is_ok());
}

/// Review of #85, H1: a revision beyond 2^53 - 1 has no canonical form, so a
/// grant carrying one is invalid rather than unsignable.
#[test]
fn revision_beyond_safe_integers_is_invalid() {
    let mut v = load("grant.valid.json");
    v["revision"] = json!(1_u64 << 60);
    assert!(matches!(Grant::from_value(&v), Err(GrantError::Invalid(_))));
}

#[test]
fn invalid_example_is_rejected() {
    let raw = load("grant.invalid.json");
    let err = Grant::from_value(&raw).unwrap_err();
    assert_eq!(err.code(), "grant.invalid");
}

/// Every error `grant.invalid.expect.json` lists, applied alone to the valid
/// example, must make the grant fail. Errors that serde catches while parsing
/// (types and closed enums) come back as `Malformed`; the others as `Invalid`
/// with the same JSON Pointer as the expect file.
#[test]
fn each_expected_error_is_rejected_alone() {
    let expect = load("grant.invalid.expect.json");
    let valid = load("grant.valid.json");
    for e in expect["errors"].as_array().unwrap() {
        let path = e["path"].as_str().unwrap();
        let keyword = e["keyword"].as_str().unwrap();
        let mut v = valid.clone();
        let parse_time = match (path, keyword) {
            ("", "required") => {
                assert_eq!(e["property"], "mode2");
                v.as_object_mut().unwrap().remove("mode2");
                false
            }
            ("/agents/0/modes/1", "enum") => {
                v["agents"][0]["modes"] = json!([2, 4]);
                true
            }
            // #444: plain_chat is the closed policy enum, so an unknown
            // value fails to parse rather than being ignored.
            ("/agents/0/plain_chat", "enum") => {
                v["agents"][0]["plain_chat"] = json!("allow");
                true
            }
            ("/agents/0/skills/summarise", "enum") => {
                v["agents"][0]["skills"]["summarise"] = json!("sometimes");
                true
            }
            ("/caps/spend_usd", "type") => {
                v["caps"]["spend_usd"] = serde_json::from_str("2.0").unwrap();
                true
            }
            ("/revision", "minimum") => {
                v["revision"] = json!(0);
                false
            }
            ("/signatures", "minItems") => {
                v["signatures"] = json!([]);
                false
            }
            ("/status", "enum") => {
                v["status"] = json!("paused");
                true
            }
            other => panic!("expect file lists an error this test does not cover: {other:?}"),
        };
        match Grant::from_value(&v) {
            Err(GrantError::Malformed(msg)) => {
                assert!(parse_time, "{path}: unexpected parse error {msg}");
            }
            Err(GrantError::Invalid(errs)) => {
                assert!(!parse_time, "{path}: expected a parse error");
                let paths: Vec<_> = errs.iter().map(|x| x.path.as_str()).collect();
                assert_eq!(paths, [path], "{path}");
            }
            other => panic!("{path} ({keyword}) was not rejected: {other:?}"),
        }
    }
}

#[test]
fn signing_refuses_a_foreign_key_and_invalid_drafts() {
    let raw = load("grant.valid.json");
    let mut draft = Grant::from_value(&raw).unwrap();
    draft.signatures.clear();
    let other = SigningKey::from_bytes(&[9; 32]);
    assert_eq!(
        draft.clone().sign(&other).unwrap_err(),
        GrantError::WrongSigner
    );
    draft.mode2 = None;
    assert!(matches!(draft.sign(&key_b()), Err(GrantError::Invalid(_))));
}

/// 12q: the starter example round-trips byte for byte and verifies; the
/// field is signed, and is in force only on an A-paid agent with Mode 2.
#[test]
fn starter_example_round_trips_and_verifies() {
    let raw = load("grant.starter.valid.json");
    let grant = Grant::verify(&raw, &provider(&raw)).unwrap();
    assert_eq!(grant.to_value(), raw);
    let agent = grant.agent("research").unwrap();
    let s = agent.starter_policy().unwrap();
    assert_eq!((s.tasks, s.spend_usd.as_str()), (3, "0.25"));
    let mut draft = grant.clone();
    draft.signatures.clear();
    assert_eq!(draft.sign(&key_b()).unwrap().to_value(), raw);

    // Signed: dropping or changing it breaks the signature.
    let mut v = raw.clone();
    v["agents"][0].as_object_mut().unwrap().remove("starter");
    assert_eq!(
        Grant::verify(&v, &provider(&raw)).unwrap_err().code(),
        "grant.bad_signature"
    );
    let mut v = raw.clone();
    v["agents"][0]["starter"]["tasks"] = json!(4);
    assert_eq!(
        Grant::verify(&v, &provider(&raw)).unwrap_err().code(),
        "grant.bad_signature"
    );

    // An older grant has none.
    let old = Grant::from_value(&load("grant.valid.json")).unwrap();
    assert!(old.agent("research").unwrap().starter_raw().is_none());
    assert!(old.to_value()["agents"][0].get("starter").is_none());
}

/// 12q (starter-tasks.md § 2.2): `starter` is ignored on an agent that
/// allows Mode 1 or lacks Mode 2, and `tasks: 0` is the same as absent.
#[test]
fn starter_applies_only_to_an_a_paid_agent_with_mode_2() {
    let raw = load("grant.starter.valid.json");
    let with = |modes: Value, tasks: u64| {
        let mut v = raw.clone();
        v["agents"][0]["default_mode"] = modes[0].clone();
        v["agents"][0]["modes"] = modes;
        v["agents"][0]["starter"]["tasks"] = json!(tasks);
        Grant::from_value(&v).unwrap()
    };
    let policy = |g: &Grant| g.agent("research").unwrap().starter_policy().is_some();
    assert!(policy(&with(json!([2]), 3)));
    assert!(policy(&with(json!([2, 3]), 3)));
    assert!(!policy(&with(json!([1, 2]), 3)));
    assert!(!policy(&with(json!([1]), 3)));
    assert!(!policy(&with(json!([3]), 3)));
    assert!(!policy(&with(json!([2]), 0)));
}

/// 12q: `tasks` is 0 to 100 and `spend_usd` is above zero.
#[test]
fn starter_ranges_are_checked() {
    let raw = load("grant.starter.valid.json");
    let paths = |starter: Value| {
        let mut v = raw.clone();
        v["agents"][0]["starter"] = starter;
        let g: Grant = serde_json::from_value(v).unwrap();
        g.validate_unsigned()
            .err()
            .unwrap_or_default()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    };
    assert_eq!(paths(json!({"tasks": 100, "spend_usd": "0.01"})).len(), 0);
    assert_eq!(paths(json!({"tasks": 0, "spend_usd": "0.25"})).len(), 0);
    assert!(
        paths(json!({"tasks": 101, "spend_usd": "0.25"}))[0].contains("/agents/0/starter/tasks")
    );
    assert!(
        paths(json!({"tasks": 3, "spend_usd": "0.00"}))[0].contains("/agents/0/starter/spend_usd")
    );
}

/// 12e PR 3c: the optional `mode3` block (`max_keep_s`). A grant without it
/// reads and writes as before (no member appears); one with it round-trips
/// under the signature, `0` included; and the block is refused where it
/// means nothing or is out of range.
#[test]
fn the_mode3_block_round_trips_and_old_grants_are_unchanged() {
    use batonly_core::grant::Mode3;
    use batonly_core::types::Mode;

    // Old grants: no block, and none written.
    for name in ["grant.valid.json", "grant.plain-chat.valid.json"] {
        let raw = load(name);
        let g = Grant::verify(&raw, &provider(&raw)).unwrap();
        assert_eq!(g.mode3, None, "{name}");
        assert_eq!(g.to_value(), raw, "{name}");
        assert!(g.to_value().get("mode3").is_none(), "{name}");
    }

    let raw = load("grant.valid.json");
    let p = provider(&raw);
    for keep in [0, 600, 86_400] {
        let mut g = Grant::from_value(&raw).unwrap();
        g.signatures.clear();
        g.agents[0].modes.push(Mode::AHostsExecution);
        g.mode3 = Some(Mode3 { max_keep_s: keep });
        let signed = g.sign(&key_b()).unwrap();
        let v = signed.to_value();
        assert_eq!(v["mode3"], json!({"max_keep_s": keep}));
        let back = Grant::verify(&v, &p).unwrap();
        assert_eq!(back, signed);
        assert_eq!(back.mode3, Some(Mode3 { max_keep_s: keep }));
        // Signed: changing or dropping it breaks the signature.
        let mut forged = v.clone();
        forged["mode3"]["max_keep_s"] = json!(keep + 1);
        assert!(Grant::verify(&forged, &p).is_err());
        let mut dropped = v.clone();
        dropped.as_object_mut().unwrap().remove("mode3");
        assert!(Grant::verify(&dropped, &p).is_err());
        // A member this version does not know is ignored, not refused.
        let mut wider = v;
        wider["mode3"]["max_vcpus"] = json!(2);
        assert_eq!(Grant::from_value(&wider).unwrap().mode3, back.mode3);
    }

    // Refused: out of range, without mode 3, `null`, or without the limit.
    let mut g = Grant::from_value(&raw).unwrap();
    g.signatures.clear();
    g.mode3 = Some(Mode3 { max_keep_s: 60 });
    assert!(g.validate_unsigned().is_err(), "no agent allows mode 3");
    g.agents[0].modes.push(Mode::AHostsExecution);
    assert!(g.validate_unsigned().is_ok());
    g.mode3 = Some(Mode3 { max_keep_s: 86_401 });
    assert!(g.validate_unsigned().is_err());
    for bad in [json!(null), json!({}), json!({"max_keep_s": "60"})] {
        let mut v = raw.clone();
        v["mode3"] = bad.clone();
        assert!(Grant::from_value(&v).is_err(), "{bad}");
    }
}
