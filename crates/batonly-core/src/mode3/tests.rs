use serde_json::{Value, json};

use super::*;
use crate::a2a::A2aRequest;
use crate::types::Mode;

const CLIENT_KEY: &str = "U1TDw55SP0x13ArCbIsZAvRHsG878VBGHDp-nHErxX4";
const HOST_KEY: &str = "CkuFyogrUVPphMJ3fmHW5Kd39qoM4BBGbbAGgXkt0-o";
const SECRET: &str = "nN2D9tAW8h5kml-PQqNTh8y3AR7kEbzPSlqFwTm6H_g";
const IMAGE: &str = "ghcr.io/batonly/mode3-base@sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945";

macro_rules! example {
    ($name:literal) => {
        serde_json::from_str::<Value>(include_str!(concat!(
            "../../../../docs/protocol/examples/",
            $name
        )))
        .unwrap()
    };
}

/// Parses `v`, checks `validate`, and that it serialises back unchanged.
fn round_trip<T>(v: &Value) -> T
where
    T: serde::de::DeserializeOwned + Serialize,
{
    let t: T = serde_json::from_value(v.clone()).unwrap();
    assert_eq!(&serde_json::to_value(&t).unwrap(), v);
    t
}

fn mode3_block() -> Value {
    json!({
        "image": IMAGE,
        "platform": "linux/arm64",
        "resources": {"vcpus": 2, "memory_mib": 2048, "disk_mib": 8192},
        "egress": ["api.github.com:443"],
        "keep_s": 3600
    })
}

fn offer() -> Value {
    json!({
        "task_id": "t1",
        "tunnel_id": "019a7a3e-7400-7000-8000-0000000000f1",
        "stream_secret": SECRET,
        "host_key": HOST_KEY,
        "expires_at": "2026-11-19T16:10:00Z"
    })
}

fn with(mut v: Value, key: &str, value: Value) -> Value {
    v[key] = value;
    v
}

fn without(mut v: Value, key: &str) -> Value {
    v.as_object_mut().unwrap().remove(key);
    v
}

// ---------- spec examples ----------

#[test]
fn tunnel_examples_round_trip_and_validate() {
    let req = example!("payload-tunnel.valid.json");
    assert_eq!(req["type"], TUNNEL_REQUEST);
    let r: TunnelRequest = round_trip(&req["body"]);
    r.validate().unwrap();
    assert_eq!(r.client_key.to_b64u(), CLIENT_KEY);

    for v in [
        example!("payload-tunnel.offer.valid.json"),
        example!("payload-tunnel.offer-kept.valid.json"),
    ] {
        assert_eq!(v["type"], TUNNEL_OFFER);
        let o: TunnelOffer = round_trip(&v["body"]);
        o.validate().unwrap();
        assert_eq!(o.host_key.to_b64u(), HOST_KEY);
    }

    for v in [
        example!("payload-tunnel.close.valid.json"),
        example!("payload-tunnel.close-error.valid.json"),
        example!("payload-tunnel.close-start-timeout.valid.json"),
    ] {
        assert_eq!(v["type"], TUNNEL_CLOSE);
        let c: TunnelClose = round_trip(&v["body"]);
        c.validate().unwrap();
    }
}

#[test]
fn invalid_tunnel_example_is_refused() {
    let v = example!("payload-tunnel.invalid.json");
    assert!(serde_json::from_value::<TunnelOffer>(v["body"].clone()).is_err());
}

#[test]
fn mode3_sidecar_example_parses() {
    let v = example!("payload-mode3.valid.json");
    let req: A2aRequest = serde_json::from_value(v["body"].clone()).unwrap();
    let task = req.task.unwrap();
    assert_eq!(task.mode, Some(Mode::AHostsExecution));
    let raw = task.mode3.unwrap();
    let m = Mode3Request::from_sidecar(&raw).unwrap();
    assert_eq!(m.platform, Platform::LinuxArm64);
    assert_eq!(m.image.name(), "ghcr.io/batonly/mode3-base");
    assert_eq!(m.image.digest_hex().len(), 64);
    assert_eq!(m.egress[0].host(), "api.github.com");
    assert_eq!(serde_json::to_value(&m).unwrap(), raw);

    // A badly shaped block still parses as a request (admission rejects
    // the task with mode3_mismatch), but not as a Mode3Request.
    let bad = example!("payload-mode3.invalid.json");
    let req: A2aRequest = serde_json::from_value(bad["body"].clone()).unwrap();
    let raw = req.task.unwrap().mode3.unwrap();
    assert!(matches!(
        Mode3Request::from_sidecar(&raw),
        Err(Mode3Error::Shape(_))
    ));
}

#[test]
fn from_sidecar_maps_every_problem_to_an_error() {
    Mode3Request::from_sidecar(&mode3_block()).unwrap();
    for bad in [
        Value::Null,
        json!([]),
        json!("x"),
        with(mode3_block(), "mounts", json!([])),
        without(mode3_block(), "keep_s"),
        with(mode3_block(), "keep_s", json!(null)),
        with(mode3_block(), "image", json!("alpine:latest")),
    ] {
        assert!(
            matches!(Mode3Request::from_sidecar(&bad), Err(Mode3Error::Shape(_))),
            "{bad}"
        );
    }
    let over = with(mode3_block(), "keep_s", json!(MAX_KEEP_S + 1));
    assert_eq!(
        Mode3Request::from_sidecar(&over),
        Err(Mode3Error::KeepS(MAX_KEEP_S + 1))
    );
}

#[test]
fn sidecar_mode3_is_untyped_but_bounded() {
    let body = |mode3: Value| {
        let mut v = example!("payload-mode3.valid.json")["body"].clone();
        v["task"]["mode3"] = mode3;
        serde_json::from_value::<A2aRequest>(v)
    };
    // Anything up to the bound parses; null is kept, and is a mismatch.
    let req = body(json!(null)).unwrap();
    assert_eq!(req.task.unwrap().mode3, Some(Value::Null));
    assert!(body(json!({"x": "y".repeat(MAX_SIDECAR_BYTES - 20)})).is_ok());
    assert!(body(json!({"x": "y".repeat(MAX_SIDECAR_BYTES)})).is_err());
}

#[test]
fn schema_patterns_match_rust() {
    let card: Value = serde_json::from_str(include_str!(
        "../../../../docs/protocol/schemas/agent-card-extension.schema.json"
    ))
    .unwrap();
    assert_eq!(card["$defs"]["image"]["pattern"], IMAGE_PATTERN);
    assert_eq!(card["$defs"]["image"]["maxLength"], MAX_IMAGE_LEN);
    assert_eq!(card["$defs"]["egress_entry"]["pattern"], EGRESS_PATTERN);
    assert_eq!(card["$defs"]["egress"]["maxItems"], MAX_EGRESS);
    let payload: Value = serde_json::from_str(include_str!(
        "../../../../docs/protocol/schemas/payload.schema.json"
    ))
    .unwrap();
    let detail = &payload["$defs"]["tunnel_close"]["properties"]["detail"];
    assert_eq!(detail["pattern"], "^[a-z][a-z0-9_]{0,63}$");
    let res = &payload["$defs"]["mode3"]["properties"]["resources"]["properties"];
    assert_eq!(res["memory_mib"]["minimum"], MIN_SIZE_MIB);
    assert_eq!(res["disk_mib"]["minimum"], MIN_SIZE_MIB);
    assert_eq!(res["vcpus"]["maximum"], MAX_SAFE_INTEGER);
    assert_eq!(
        payload["$defs"]["mode3"]["properties"]["keep_s"]["maximum"],
        MAX_KEEP_S
    );
}

#[test]
fn sidecar_without_mode3_serialises_without_it() {
    let v = example!("payload.valid.json");
    let req: A2aRequest = serde_json::from_value(v["body"].clone()).unwrap();
    let out = serde_json::to_value(req.task.unwrap()).unwrap();
    assert!(out.get("mode3").is_none());
}

// ---------- closed field sets ----------

#[test]
fn unknown_fields_are_refused() {
    let req = json!({"task_id": "t1", "client_key": CLIENT_KEY});
    assert!(serde_json::from_value::<TunnelRequest>(req.clone()).is_ok());
    assert!(serde_json::from_value::<TunnelRequest>(with(req, "user", json!("root"))).is_err());
    assert!(serde_json::from_value::<TunnelOffer>(with(offer(), "path", json!("/"))).is_err());
    let close = json!({"task_id": "t1", "reason": "task_ended"});
    assert!(serde_json::from_value::<TunnelClose>(with(close, "x", json!(1))).is_err());
    assert!(
        serde_json::from_value::<Mode3Request>(with(mode3_block(), "mounts", json!([]))).is_err()
    );
    let mut m = mode3_block();
    m["resources"]["gpus"] = json!(1);
    assert!(serde_json::from_value::<Mode3Request>(m).is_err());
}

#[test]
fn required_fields_are_required() {
    for key in [
        "task_id",
        "tunnel_id",
        "stream_secret",
        "host_key",
        "expires_at",
    ] {
        assert!(
            serde_json::from_value::<TunnelOffer>(without(offer(), key)).is_err(),
            "{key}"
        );
    }
    for key in ["image", "platform", "resources", "egress", "keep_s"] {
        assert!(
            serde_json::from_value::<Mode3Request>(without(mode3_block(), key)).is_err(),
            "{key}"
        );
    }
}

// ---------- keys and the secret ----------

#[test]
fn keys_must_be_32_byte_points() {
    let k: Ed25519PublicKey = CLIENT_KEY.parse().unwrap();
    assert_eq!(k.as_bytes().len(), 32);
    assert_eq!(k.to_string(), CLIENT_KEY);
    assert_eq!(Ed25519PublicKey::from_bytes(*k.as_bytes()).unwrap(), k);
    let short = b64u_encode([7u8; 31]);
    let long = b64u_encode([7u8; 33]);
    // Small-order point (the identity), and a y with no curve point.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let mut off_curve = [0u8; 32];
    off_curve[0] = 2;
    for bad in [
        short,
        long,
        b64u_encode(identity),
        b64u_encode(off_curve),
        format!("{CLIENT_KEY}="),
        CLIENT_KEY.replace('-', "+"),
        String::new(),
    ] {
        assert!(bad.parse::<Ed25519PublicKey>().is_err(), "{bad:?}");
        let v = json!({"task_id": "t1", "client_key": bad});
        assert!(serde_json::from_value::<TunnelRequest>(v).is_err());
        assert!(
            serde_json::from_value::<TunnelOffer>(with(offer(), "host_key", json!(bad))).is_err()
        );
    }
}

#[test]
fn stream_secret_must_be_32_bytes() {
    for bad in [
        b64u_encode([1u8; 31]),
        b64u_encode([1u8; 33]),
        "!".repeat(43),
    ] {
        let err = serde_json::from_value::<TunnelOffer>(with(offer(), "stream_secret", json!(bad)))
            .unwrap_err();
        // The rejected value is not echoed.
        assert!(!err.to_string().contains(&bad), "{err}");
    }
}

#[test]
fn stream_secret_is_redacted() {
    let o: TunnelOffer = serde_json::from_value(offer()).unwrap();
    let dbg = format!("{o:?} {:?} {:#?}", o.stream_secret, o);
    assert!(!dbg.contains(SECRET), "{dbg}");
    assert!(dbg.contains("<redacted>"));
    // The host key is public and stays visible.
    assert!(dbg.contains(HOST_KEY));
    assert_eq!(o.stream_secret.to_b64u().as_str(), SECRET);
    assert_eq!(
        StreamSecret::from_bytes(*o.stream_secret.as_bytes()),
        o.stream_secret
    );
    let fresh = StreamSecret::generate().unwrap();
    assert_ne!(fresh, o.stream_secret);
}

// ---------- the image, egress, platform, resources ----------

#[test]
fn image_must_be_pinned_by_digest() {
    let ok: ImageRef = IMAGE.parse().unwrap();
    assert_eq!(ok.as_str(), IMAGE);
    let digest = &IMAGE[IMAGE.len() - 64..];
    for bad in [
        "ghcr.io/batonly/mode3-base:latest".to_owned(),
        "ghcr.io/batonly/mode3-base".to_owned(),
        format!("@sha256:{digest}"),
        format!("ghcr.io/x@sha256:{}", &digest[1..]),
        format!("ghcr.io/x@sha256:{digest}0"),
        format!("ghcr.io/x@sha256:{}", digest.to_uppercase()),
        format!("ghcr.io/x@sha512:{digest}"),
        format!("ghcr.io/x y@sha256:{digest}"),
        format!("ghcr.io/x\n@sha256:{digest}"),
        format!("ghcr.io/x@sha256:{digest}\n"),
        format!("ghcr.io/x@y@sha256:{digest}"),
        format!("ghcr.io/\u{e9}@sha256:{digest}"),
        format!("-oProxyCommand=$(id)@sha256:{digest}"),
        format!("-x@sha256:{digest}"),
        format!("Ghcr.io/x@sha256:{digest}"),
        format!("ghcr.io/X@sha256:{digest}"),
        format!("ghcr.io//x@sha256:{digest}"),
        format!("ghcr.io/x/@sha256:{digest}"),
        format!("/x@sha256:{digest}"),
        format!("ghcr.io/x-@sha256:{digest}"),
        format!("ghcr.io/x..y@sha256:{digest}"),
        format!("ghcr.io:port/x@sha256:{digest}"),
        format!("ghcr.io:123456/x@sha256:{digest}"),
        format!("ghcr.io/x:-tag@sha256:{digest}"),
        format!("ghcr.io/x:{}@sha256:{digest}", "t".repeat(129)),
        format!("ghcr.io/x:a:b@sha256:{digest}"),
        format!("ghcr.io/x;id@sha256:{digest}"),
        format!("ghcr.io/x$y@sha256:{digest}"),
        format!("{}@sha256:{digest}", "a".repeat(MAX_IMAGE_LEN - 71)),
    ] {
        assert!(bad.parse::<ImageRef>().is_err(), "{bad:?}");
        let m = with(mode3_block(), "image", json!(bad));
        assert!(
            serde_json::from_value::<Mode3Request>(m).is_err(),
            "{bad:?}"
        );
    }
    for ok in [
        format!("ghcr.io/x:1.0@sha256:{digest}"),
        format!("registry.example.com:5000/a/b__c/d-e.f@sha256:{digest}"),
        format!("registry.example.com/team/tool_name:v1.2-rc_3@sha256:{digest}"),
        format!("alpine@sha256:{digest}"),
        format!("x--y@sha256:{digest}"),
        format!("{}@sha256:{digest}", "a".repeat(MAX_IMAGE_LEN - 72)),
    ] {
        assert!(ok.parse::<ImageRef>().is_ok(), "{ok:?}");
    }
}

#[test]
fn egress_entries_are_dns_names_on_443() {
    for ok in [
        "api.github.com:443",
        "a.io:443",
        "x-1.y2.example.com:443",
        "1.2.example.com:443",
        "xn--bcher-kva.example.com:443",
    ] {
        assert!(ok.parse::<EgressEntry>().is_ok(), "{ok}");
    }
    let long_label = format!("{}.com:443", "a".repeat(64));
    let long_host = format!("{}a:443", "a.".repeat(127));
    for bad in [
        "api.github.com:80",
        "api.github.com",
        "api.github.com:4430",
        "*.github.com:443",
        "API.github.com:443",
        "-a.com:443",
        "a-.com:443",
        "a..com:443",
        ".a.com:443",
        "a.com.:443",
        ":443",
        "a.com :443",
        "a_b.com:443",
        "a:443",
        "1.2.3.4:443",
        "127.1:443",
        "0x7f000001:443",
        "[::1]:443",
        "::1:443",
        "[2001:db8::1]:443",
        "localhost:443",
        "foo.localhost:443",
        "a.b.localhost:443",
        "api.github.com:443\n",
        &long_label,
        &long_host,
    ] {
        assert!(bad.parse::<EgressEntry>().is_err(), "{bad:?}");
    }
    let dup = with(
        mode3_block(),
        "egress",
        json!(["api.github.com:443", "api.github.com:443"]),
    );
    let m: Mode3Request = serde_json::from_value(dup).unwrap();
    assert_eq!(
        m.validate(),
        Err(Mode3Error::DuplicateEgress("api.github.com:443".into()))
    );
    let egress = |n: usize| {
        let list: Vec<String> = (0..n).map(|i| format!("h{i}.example.com:443")).collect();
        serde_json::from_value::<Mode3Request>(with(mode3_block(), "egress", json!(list))).unwrap()
    };
    egress(0).validate().unwrap();
    egress(MAX_EGRESS).validate().unwrap();
    assert_eq!(
        egress(MAX_EGRESS + 1).validate(),
        Err(Mode3Error::TooManyEgress)
    );
}

#[test]
fn platform_is_closed() {
    for (s, p) in [
        ("linux/arm64", Platform::LinuxArm64),
        ("linux/amd64", Platform::LinuxAmd64),
    ] {
        assert_eq!(serde_json::from_value::<Platform>(json!(s)).unwrap(), p);
        assert_eq!(p.as_str(), s);
    }
    for bad in ["linux/riscv64", "linux/arm64/v8", "darwin/arm64", ""] {
        assert!(serde_json::from_value::<Platform>(json!(bad)).is_err());
    }
}

fn card_sandbox() -> Value {
    json!({
        "image": IMAGE,
        "size_mib": 1200,
        "platforms": ["linux/arm64", "linux/amd64"],
        "resources": {"vcpus": 2, "memory_mib": 2048, "disk_mib": 8192},
        "egress": ["api.github.com:443"],
        "tool_tunnel": "ssh"
    })
}

#[test]
fn card_sandbox_examples_parse() {
    for text in [
        include_str!("../../../../docs/protocol/examples/agent-card-extension.valid.json"),
        include_str!("../../../../docs/protocol/examples/agent-card-extension.unmarked.valid.json"),
        include_str!(
            "../../../../docs/protocol/examples/agent-card-extension.mode3-only.valid.json"
        ),
    ] {
        let card: Value = serde_json::from_str(text).unwrap();
        let entry = card["modes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["mode"] == 3)
            .unwrap();
        CardSandbox::from_card(&entry["sandbox"]).unwrap();
    }
    // Only what the card says: the optional parts default.
    let s = CardSandbox::from_card(
        &json!({"image": IMAGE, "size_mib": 1, "platforms": ["linux/amd64"]}),
    )
    .unwrap();
    assert_eq!(s.resources, CardResources::default());
    assert_eq!(s.egress.len(), 0);
    assert_eq!(s.tool_tunnel, ToolTunnel::Ssh);
    // It serialises back to the same value.
    let v = card_sandbox();
    assert_eq!(
        serde_json::to_value(CardSandbox::from_card(&v).unwrap()).unwrap(),
        v
    );
}

#[test]
fn card_sandbox_rules() {
    let ok = |v: Value| CardSandbox::from_card(&v).is_ok();
    assert!(ok(card_sandbox()));
    // Not an object; unknown members (also inside resources); a missing
    // required field; a tool tunnel that is not `ssh`.
    assert!(!ok(json!("sandbox")));
    assert!(!ok(with(card_sandbox(), "privileged", json!(true))));
    assert!(!ok(with(card_sandbox(), "resources", json!({"gpus": 1}))));
    for key in ["image", "size_mib", "platforms"] {
        assert!(!ok(without(card_sandbox(), key)), "{key}");
    }
    assert!(!ok(with(card_sandbox(), "tool_tunnel", json!("mcp"))));
    // Platforms: at least one, none twice, none unknown.
    assert!(!ok(with(card_sandbox(), "platforms", json!([]))));
    assert!(!ok(with(
        card_sandbox(),
        "platforms",
        json!(["linux/arm64", "linux/arm64"])
    )));
    assert!(!ok(with(
        card_sandbox(),
        "platforms",
        json!(["darwin/arm64"])
    )));
    // Size and resources in range.
    assert!(!ok(with(card_sandbox(), "size_mib", json!(0))));
    assert!(!ok(with(
        card_sandbox(),
        "size_mib",
        json!(MAX_SAFE_INTEGER + 1)
    )));
    assert!(ok(with(
        card_sandbox(),
        "size_mib",
        json!(MAX_SAFE_INTEGER)
    )));
    for (key, bad) in [("vcpus", 0), ("memory_mib", 127), ("disk_mib", 127)] {
        assert!(
            !ok(with(card_sandbox(), "resources", json!({key: bad}))),
            "{key}"
        );
    }
    assert!(ok(with(
        card_sandbox(),
        "resources",
        json!({"memory_mib": 128})
    )));
    // The image must be pinned by digest and not on a local network.
    assert!(!ok(with(
        card_sandbox(),
        "image",
        json!("ghcr.io/x/tools:latest")
    )));
    // Egress: no repeats, no more than the cap.
    let twice = json!(["a.example.org:443", "a.example.org:443"]);
    assert!(!ok(with(card_sandbox(), "egress", twice)));
    let many: Vec<String> = (0..=MAX_EGRESS)
        .map(|i| format!("h{i}.example.org:443"))
        .collect();
    assert!(!ok(with(card_sandbox(), "egress", json!(many))));
}

#[test]
fn resources_and_keep_s_ranges() {
    for (key, min) in [
        ("vcpus", 1),
        ("memory_mib", MIN_SIZE_MIB),
        ("disk_mib", MIN_SIZE_MIB),
    ] {
        let set = |n: Value| {
            let mut v = mode3_block();
            v["resources"][key] = n;
            v
        };
        let m: Mode3Request = serde_json::from_value(set(json!(min - 1))).unwrap();
        assert_eq!(m.validate(), Err(Mode3Error::Resource(key)));
        for ok in [min, MAX_SAFE_INTEGER] {
            let m: Mode3Request = serde_json::from_value(set(json!(ok))).unwrap();
            m.validate().unwrap();
        }
        for bad in [
            json!(-1),
            json!(MAX_SAFE_INTEGER + 1),
            json!(u64::MAX),
            json!(null),
        ] {
            assert!(
                serde_json::from_value::<Mode3Request>(set(bad)).is_err(),
                "{key}"
            );
        }
    }
    for (keep, ok) in [(0, true), (MAX_KEEP_S, true), (MAX_KEEP_S + 1, false)] {
        let m: Mode3Request =
            serde_json::from_value(with(mode3_block(), "keep_s", json!(keep))).unwrap();
        assert_eq!(m.validate().is_ok(), ok, "{keep}");
    }
    for bad in [json!(MAX_SAFE_INTEGER + 1), json!(null), json!(-1)] {
        assert!(
            serde_json::from_value::<Mode3Request>(with(mode3_block(), "keep_s", bad)).is_err()
        );
    }
}

// ---------- offer and close rules ----------

#[test]
fn offer_rules() {
    let o: TunnelOffer = serde_json::from_value(offer()).unwrap();
    o.validate().unwrap();
    let same = with(
        offer(),
        "prev_tunnel_id",
        json!("019a7a3e-7400-7000-8000-0000000000f1"),
    );
    let o: TunnelOffer = serde_json::from_value(same).unwrap();
    assert_eq!(o.validate(), Err(Mode3Error::PrevTunnelId));
    let o: TunnelOffer = serde_json::from_value(with(offer(), "task_id", json!(""))).unwrap();
    assert_eq!(o.validate(), Err(Mode3Error::TaskId));
    for (key, bad) in [
        ("tunnel_id", json!("019a7a3e-7400-4000-8000-0000000000f1")),
        ("tunnel_id", json!("x")),
        // Absent, never null.
        ("prev_tunnel_id", json!(null)),
        // Not a calendar date.
        ("expires_at", json!("2026-02-30T00:00:00Z")),
    ] {
        assert!(
            serde_json::from_value::<TunnelOffer>(with(offer(), key, bad)).is_err(),
            "{key}"
        );
    }
}

#[test]
fn close_rules() {
    let tid = json!("019a7a3e-7400-7000-8000-0000000000f1");
    let close = |reason: &str, tunnel: bool, detail: Option<&str>| {
        let mut v = json!({"task_id": "t1", "reason": reason});
        if tunnel {
            v["tunnel_id"] = tid.clone();
        }
        if let Some(d) = detail {
            v["detail"] = json!(d);
        }
        serde_json::from_value::<TunnelClose>(v).unwrap().validate()
    };
    for reason in ["task_ended", "start_timeout", "unreachable", "sandbox_lost"] {
        close(reason, true, None).unwrap();
        assert!(close(reason, true, Some("x")).is_err(), "{reason}");
    }
    close("task_ended", false, None).unwrap();
    close("start_timeout", false, None).unwrap();
    assert!(close("unreachable", false, None).is_err());
    assert!(close("sandbox_lost", false, None).is_err());
    close("error", true, Some("sshd_refused")).unwrap();
    close("error", false, Some("bad_offer")).unwrap();
    assert!(close("error", true, None).is_err());
    assert!(close("error", true, Some("")).is_err());
    close("error", true, Some(&"a".repeat(MAX_DETAIL_CHARS))).unwrap();
    for code in detail::A.iter().chain(detail::B.iter()) {
        assert!(is_detail_code(code), "{code}");
        close("error", true, Some(code)).unwrap();
    }
    for bad in ["Bad", "1x", "a b", "pull failed: 503", "\u{e9}", "d-e"] {
        assert_eq!(
            close("error", true, Some(bad)),
            Err(Mode3Error::DetailNotCode),
            "{bad}"
        );
    }
    assert_eq!(
        close("error", true, Some(&"x".repeat(MAX_DETAIL_CHARS + 1))),
        Err(Mode3Error::DetailNotCode)
    );
    for key in ["tunnel_id", "detail"] {
        let mut v = json!({"task_id": "t", "reason": "error", "detail": "d"});
        v[key] = Value::Null;
        assert!(serde_json::from_value::<TunnelClose>(v).is_err(), "{key}");
    }
    assert!(
        serde_json::from_value::<TunnelClose>(json!({"task_id": "t", "reason": "gone"})).is_err()
    );
    for r in [
        CloseReason::TaskEnded,
        CloseReason::StartTimeout,
        CloseReason::Unreachable,
        CloseReason::SandboxLost,
        CloseReason::Error,
    ] {
        assert_eq!(serde_json::to_value(r).unwrap(), r.as_str());
    }
}

#[test]
fn ttls() {
    assert_eq!(tunnel_request_ttl(DEFAULT_START_WINDOW_S), 3300);
    assert_eq!(tunnel_request_ttl(2 * 3600), 2 * 3600 - 300);
    // At least the envelope minimum, but never more than the window.
    assert_eq!(tunnel_request_ttl(6 * 60), 60);
    assert_eq!(tunnel_request_ttl(60), 60);
    assert_eq!(tunnel_request_ttl(30), 30);
    assert_eq!(tunnel_request_ttl(u64::MAX), crate::envelope::TTL_MAX);
    for w in [0, 1, 59, 60, 61, 299, 300, 301, 359, 360, 361, 3600] {
        let t = tunnel_request_ttl(w);
        assert!(t <= w, "{w}: {t}");
        assert!(
            w < crate::envelope::TTL_MIN || t >= crate::envelope::TTL_MIN,
            "{w}: {t}"
        );
    }
    // Accepted: the #22 handler strips stream_secret before storing.
    for t in [TUNNEL_REQUEST, TUNNEL_OFFER, TUNNEL_CLOSE] {
        assert!(crate::envelope::KNOWN_TYPES.contains(&t));
        assert!(crate::envelope::default_ttl(t, false).is_some());
    }
}

#[test]
fn image_registry_must_not_be_local() {
    let d = "1829893486be257df5049ab3b7fc95afbd0fc09d89803cbc580bda1ba5386b29";
    for ok in [
        "alpine",
        "library/alpine",
        "ghcr.io/batonly/mode3-base:1",
        "registry.example.com:5000/x",
        "docker.io/library/alpine",
        "ghcr.io/org.local/x",
    ] {
        let s = format!("{ok}@sha256:{d}");
        assert!(s.parse::<ImageRef>().is_ok(), "{s}");
    }
    for bad in [
        "localhost/x",
        "localhost:5000/x",
        "127.0.0.1/x",
        "127.0.0.1:5000/x",
        "10.1/x",
        "registry:5000/x",
        "reg.local/x",
        "reg.internal:443/x",
        "nas.lan/x",
        "box.home.arpa/x",
        "a.localhost/x",
        "host.1/x",
    ] {
        let s = format!("{bad}@sha256:{d}");
        assert!(s.parse::<ImageRef>().is_err(), "{s}");
    }
}

#[test]
fn local_registry_pattern_matches_the_schema() {
    let card: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../docs/protocol/schemas/agent-card-extension.schema.json"
    ))
    .expect("schema");
    assert_eq!(
        card["$defs"]["image"]["not"]["pattern"],
        LOCAL_REGISTRY_PATTERN
    );
}

#[test]
fn egress_refuses_local_network_hosts() {
    for ok in [
        "api.github.com:443",
        "internal.example.com:443",
        "lan.example.org:443",
        "local-news.com:443",
    ] {
        assert!(ok.parse::<EgressEntry>().is_ok(), "{ok}");
    }
    for bad in [
        "host.microsandbox.internal:443",
        "metadata.google.internal:443",
        "printer.local:443",
        "nas.lan:443",
        "router.home.arpa:443",
        "app.localhost:443",
        "x.home:443",
        "x.corp:443",
        "localhost.localdomain:443",
        "x.test:443",
        "1.0.0.127.in-addr.arpa:443",
        "kubernetes.default.svc:443",
        "x.onion:443",
    ] {
        assert!(bad.parse::<EgressEntry>().is_err(), "{bad}");
    }
}

#[test]
fn local_egress_pattern_matches_the_schema() {
    let card: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../docs/protocol/schemas/agent-card-extension.schema.json"
    ))
    .expect("schema");
    assert_eq!(
        card["$defs"]["egress_entry"]["not"]["pattern"],
        LOCAL_EGRESS_PATTERN
    );
}

#[test]
fn local_patterns_share_the_suffix_list() {
    assert!(LOCAL_EGRESS_PATTERN.contains(&format!("(?:{LOCAL_SUFFIXES})")));
    assert!(LOCAL_REGISTRY_PATTERN.contains(&format!("(?:{LOCAL_SUFFIXES})")));
    let d = "1829893486be257df5049ab3b7fc95afbd0fc09d89803cbc580bda1ba5386b29";
    for bad in ["reg.corp/x", "reg.test:5000/x", "r.home/x"] {
        assert!(
            format!("{bad}@sha256:{d}").parse::<ImageRef>().is_err(),
            "{bad}"
        );
    }
}

#[test]
fn card_sandbox_null_resources_are_refused() {
    for key in ["vcpus", "memory_mib", "disk_mib"] {
        let v = with(card_sandbox(), "resources", json!({ key: null }));
        assert!(CardSandbox::from_card(&v).is_err(), "{key}");
    }
}

#[test]
fn card_sandbox_errors_hold_no_unbounded_or_raw_text() {
    // An unknown member name, a platform string, an image and an egress
    // entry from a peer: control characters are escaped and the text is cut.
    let long = format!("x\u{1b}[31m{}", "y".repeat(5000));
    let errs = [
        CardSandbox::from_card(&with(card_sandbox(), &long, json!(1))),
        CardSandbox::from_card(&with(card_sandbox(), "platforms", json!([long.clone()]))),
        CardSandbox::from_card(&with(card_sandbox(), "image", json!(long.clone()))),
        CardSandbox::from_card(&with(card_sandbox(), "egress", json!([long.clone()]))),
    ];
    for e in errs {
        let text = e.unwrap_err().to_string();
        assert!(!text.contains('\u{1b}'), "{text}");
        assert!(text.len() < 512, "{} bytes", text.len());
    }
    // A key string from a peer is bounded and escaped too.
    let long_key = format!("k\u{1b}[31m{}", "z".repeat(5000));
    let text = long_key
        .parse::<Ed25519PublicKey>()
        .unwrap_err()
        .to_string();
    assert!(!text.contains('\u{1b}'), "{text}");
    assert!(text.len() < 512, "{} bytes", text.len());
}

#[test]
fn a_card_lists_mode_3_once() {
    let entry = |sandbox: Value| json!({"mode": 3, "sandbox": sandbox});
    let one = json!([{"mode": 1}, entry(card_sandbox())]);
    assert!(CardSandbox::from_modes(&one).unwrap().is_some());
    let none = json!([{"mode": 1}, {"mode": 2}]);
    assert!(CardSandbox::from_modes(&none).unwrap().is_none());
    let twice = json!([entry(card_sandbox()), entry(card_sandbox())]);
    assert!(CardSandbox::from_modes(&twice).is_err());
    assert!(CardSandbox::from_modes(&json!([{"mode": 3}])).is_err());
    assert!(CardSandbox::from_modes(&json!({"mode": 3})).is_err());
}

#[test]
fn a_detail_type_matches_the_list_and_builds_valid_closes() {
    use detail::ADetail;
    let names: Vec<&str> = ADetail::ALL.iter().map(|d| d.as_str()).collect();
    assert_eq!(names, detail::A.to_vec());
    for d in ADetail::ALL {
        assert_eq!(ADetail::parse(d.as_str()), Some(d));
        let c = TunnelClose::from_a("t", None, ACloseReason::Error(d)).unwrap();
        assert_eq!(c.detail.as_deref(), Some(d.as_str()));
    }
    assert_eq!(ADetail::parse("gateway_failed"), None);
    assert_eq!(ADetail::parse("pull failed: 503"), None);
    let id: Uuid7 = "019a7a3e-7400-7000-8000-0000000000f1".parse().unwrap();
    assert!(TunnelClose::from_a("t", None, ACloseReason::SandboxLost).is_err());
    let c = TunnelClose::from_a("t", Some(&id), ACloseReason::SandboxLost).unwrap();
    assert_eq!(c.reason, CloseReason::SandboxLost);
    assert!(c.detail.is_none());
    let c = TunnelClose::from_a("t", None, ACloseReason::TaskEnded).unwrap();
    assert_eq!(c.reason, CloseReason::TaskEnded);
}
