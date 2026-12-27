//! B's own device key change as the CLI drives it (#279, PR 4a): the ops
//! `identity.rotate`, `identity.rotation`, `identity.exclude` and
//! `identity.discard` (`batonly identity ...` on B's computer).
//!
//! The steps themselves are [`super::own_rotation`]'s; the key change task
//! carries them on by itself once begun. These ops only begin one, read it,
//! stop waiting for a requester and throw one away before anything was sent.
//!
//! * `identity.rotate {confirmed_by}` is a dialog op: the CLI sends it after
//!   a person at a terminal typed the code it showed (nothing else may
//!   start a key change). `confirmed_by` is the CLI's words for who that
//!   was; it goes into the device-level record.
//! * `identity.exclude {peer}` is a dialog op too: the requester may be
//!   cut off, and may go on trusting the old key.
//! * `identity.discard {}` and `identity.rotation {}` need no yes: one
//!   undoes what was only prepared, the other reads.

use batonly_core::types::DeviceId;
use serde_json::{Value, json};

use super::own_rotation::{PeerStatus, RotationStatus, Wrapper};
use super::{Shared, cmd_code, command_refusal, command_refusal_of, rotation_marks};

/// `identity.rotate {confirmed_by?}`.
pub const OP_ROTATE: &str = "identity.rotate";
/// `identity.rotation {}`.
pub const OP_ROTATION: &str = "identity.rotation";
/// `identity.exclude {peer}`.
pub const OP_EXCLUDE: &str = "identity.exclude";
/// `identity.discard {}`.
pub const OP_DISCARD: &str = "identity.discard";

/// The longest `confirmed_by` kept, in characters.
const CONFIRMED_BY_MAX: usize = 80;

/// What the CLI said about who confirmed, as one clean line: control and
/// hidden (bidirectional, zero-width) characters dropped, at most [`CONFIRMED_BY_MAX`] characters; `None` for
/// nothing usable.
fn confirmed_by_of(body: &Value) -> Option<String> {
    let s: String = body
        .get("confirmed_by")?
        .as_str()?
        .chars()
        .filter(|c| !c.is_control() && !batonly_core::text::is_hidden(*c))
        .take(CONFIRMED_BY_MAX)
        .collect();
    let s = s.trim().to_owned();
    (!s.is_empty()).then_some(s)
}

/// Where the key change stands in words the CLI maps to its texts: read
/// from the markers, latest step first.
#[must_use]
pub fn phase_of(markers: &Wrapper, peers: &[PeerStatus]) -> &'static str {
    let open = || peers.iter().filter(|p| !p.excluded);
    if markers.promoted {
        "promoted"
    } else if markers.wipe_done || markers.wipe_failed {
        "promoting"
    } else if markers.old_session_closed {
        "wiping_old_id"
    } else if markers.final_check_passed {
        "closing_old_session"
    } else if markers.supersede_done {
        "final_check"
    } else if markers.drained {
        "switching"
    } else if peers.iter().any(|p| p.queued) && open().all(|p| p.accepted) {
        "draining"
    } else if peers.iter().any(|p| p.queued) {
        "sending"
    } else if markers.serving_stopped {
        "stopping_serving"
    } else if open().all(|p| p.allowed) {
        "ready_to_send"
    } else {
        "preparing"
    }
}

/// A rotation as `identity.rotation` and `identity.rotate` answer it. No
/// key is in it.
fn view(st: &RotationStatus) -> Value {
    let peers: Vec<Value> = st
        .peers
        .iter()
        .map(|p| {
            json!({
                "peer": p.peer,
                "allowed": p.allowed,
                "queued": p.queued,
                "accepted": p.accepted,
                "refused_unknown": p.refused_unknown,
                "excluded": p.excluded,
                // The core allows it only while the relay has not taken
                // the push to this peer; after that only `pair remove`.
                "can_exclude": !p.accepted && !p.excluded,
            })
        })
        .collect();
    let waiting_for: Vec<&DeviceId> = st
        .peers
        .iter()
        .filter(|p| !p.allowed && !p.excluded)
        .map(|p| &p.peer)
        .collect();
    json!({
        "old": st.old,
        "new": st.new,
        "phase": phase_of(&st.markers, &st.peers),
        "serving_stopped": st.markers.serving_stopped,
        "peers": peers,
        "waiting_for": waiting_for,
        "old_id_not_purged": st.old_id_not_purged,
    })
}

impl Shared {
    /// The ops of this module; `None` for another op.
    pub(super) async fn rotation_command(&self, op: &str, body: &Value) -> Option<Value> {
        Some(match op {
            OP_ROTATE => self.op_rotate(body).await,
            OP_ROTATION => self.op_rotation(),
            OP_EXCLUDE => self.op_exclude(body),
            OP_DISCARD => self.op_discard().await,
            _ => return None,
        })
    }

    async fn op_rotate(&self, body: &Value) -> Value {
        match self.rotation_begin_by(confirmed_by_of(body)).await {
            Ok(st) => json!({"ok": true, "rotation": view(&st)}),
            Err(e) => command_refusal_of(&e),
        }
    }

    /// The key change, the record of the last one, and the old IDs whose
    /// wipe failed (they stay for good).
    fn op_rotation(&self) -> Value {
        let rotation = match self.rotation_status() {
            Ok(r) => r,
            Err(e) => return command_refusal_of(&e),
        };
        let wrapper = match self.sealer.wire.meta(rotation_marks::META_KEY) {
            Ok(Some(t)) => match serde_json::from_str::<Wrapper>(&t) {
                Ok(w) => Some(w),
                Err(_) => {
                    return command_refusal(
                        "rotation_unreadable",
                        "the key change markers are not readable",
                        json!({}),
                    );
                }
            },
            Ok(None) => None,
            Err(e) => {
                return command_refusal("rotation_unreadable", e.to_string(), json!({}));
            }
        };
        let not_purged: Vec<&DeviceId> = wrapper
            .as_ref()
            .map(|w| w.not_purged.iter().collect())
            .unwrap_or_default();
        json!({
            "ok": true,
            "rotation": rotation.as_ref().map(view),
            "record": wrapper.as_ref().and_then(|w| w.device_record.as_ref()),
            "old_ids_not_purged": not_purged,
        })
    }

    fn op_exclude(&self, body: &Value) -> Value {
        let Some(peer) = body
            .get("peer")
            .and_then(Value::as_str)
            .and_then(|p| p.parse::<DeviceId>().ok())
        else {
            return command_refusal(cmd_code::NO_PEER_NAMED, "no peer named", json!({}));
        };
        match self.rotation_exclude(&peer) {
            Ok(()) => json!({"ok": true, "peer": peer}),
            Err(e) => command_refusal_of(&e),
        }
    }

    async fn op_discard(&self) -> Value {
        match self.rotation_discard().await {
            Ok(()) => json!({"ok": true}),
            Err(e) => command_refusal_of(&e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A valid device ID: 42 `A`s and `last` (one of `A`, `E`, `I`, `Q`).
    fn id(last: char) -> DeviceId {
        format!("{}{last}", "A".repeat(42)).parse().unwrap()
    }

    /// A requester with the named flags set (`allowed`, `queued`,
    /// `accepted`, `excluded`).
    fn peer(flags: &[&str]) -> PeerStatus {
        let on = |f: &str| flags.contains(&f);
        PeerStatus {
            peer: id('I'),
            allowed: on("allowed"),
            queued: on("queued"),
            accepted: on("accepted"),
            refused_unknown: false,
            excluded: on("excluded"),
        }
    }

    #[test]
    fn who_confirmed_is_one_clean_line() {
        assert_eq!(
            confirmed_by_of(&json!({"confirmed_by": "terminal user sam"})).as_deref(),
            Some("terminal user sam")
        );
        assert_eq!(
            confirmed_by_of(&json!({"confirmed_by": "a\u{1b}[31mb\nc"})).as_deref(),
            Some("a[31mbc")
        );
        // Text that reorders or hides what follows is dropped too.
        assert_eq!(
            confirmed_by_of(&json!({"confirmed_by": "sam\u{202E}evil\u{200B}x"})).as_deref(),
            Some("samevilx")
        );
        assert_eq!(confirmed_by_of(&json!({"confirmed_by": "  "})), None);
        assert_eq!(confirmed_by_of(&json!({"confirmed_by": 5})), None);
        assert_eq!(confirmed_by_of(&json!({})), None);
        let long = "x".repeat(500);
        assert_eq!(
            confirmed_by_of(&json!({"confirmed_by": long}))
                .unwrap()
                .chars()
                .count(),
            CONFIRMED_BY_MAX
        );
    }

    /// The phase is the latest step the markers and peers show.
    #[test]
    fn the_phase_is_the_latest_step_shown() {
        let w = Wrapper::default();
        assert_eq!(phase_of(&w, &[peer(&[])]), "preparing");
        assert_eq!(phase_of(&w, &[peer(&["allowed"])]), "ready_to_send");
        // A requester the person stopped waiting for does not hold it.
        assert_eq!(
            phase_of(&w, &[peer(&["allowed"]), peer(&["excluded"])]),
            "ready_to_send"
        );
        let stopped = Wrapper {
            serving_stopped: true,
            ..Wrapper::default()
        };
        assert_eq!(
            phase_of(&stopped, &[peer(&["allowed"])]),
            "stopping_serving"
        );
        assert_eq!(
            phase_of(&stopped, &[peer(&["allowed", "queued"])]),
            "sending"
        );
        assert_eq!(
            phase_of(&stopped, &[peer(&["allowed", "queued", "accepted"])]),
            "draining"
        );
        let mut w = stopped;
        let all = [peer(&["allowed", "queued", "accepted"])];
        let want = [
            "draining",
            "switching",
            "final_check",
            "closing_old_session",
            "wiping_old_id",
            "promoting",
            "promoted",
        ];
        assert_eq!(phase_of(&w, &all), want[0]);
        w.drained = true;
        assert_eq!(phase_of(&w, &all), want[1]);
        w.supersede_done = true;
        assert_eq!(phase_of(&w, &all), want[2]);
        w.final_check_passed = true;
        assert_eq!(phase_of(&w, &all), want[3]);
        w.old_session_closed = true;
        assert_eq!(phase_of(&w, &all), want[4]);
        w.wipe_done = true;
        assert_eq!(phase_of(&w, &all), want[5]);
        w.promoted = true;
        assert_eq!(phase_of(&w, &all), want[6]);
        // A failed wipe still promotes.
        let failed = Wrapper {
            wipe_failed: true,
            ..Wrapper::default()
        };
        assert_eq!(phase_of(&failed, &[]), "promoting");
    }

    #[test]
    fn a_peer_can_be_excluded_only_until_the_relay_took_the_push() {
        let mk = |flags: &[&str]| RotationStatus {
            old: id('A'),
            new: id('E'),
            peers: vec![peer(flags)],
            markers: Wrapper::default(),
            old_id_not_purged: false,
        };
        assert_eq!(
            view(&mk(&["allowed", "queued"]))["peers"][0]["can_exclude"],
            true
        );
        assert_eq!(
            view(&mk(&["allowed", "queued", "accepted"]))["peers"][0]["can_exclude"],
            false
        );
        assert_eq!(
            view(&mk(&["allowed", "queued", "excluded"]))["peers"][0]["can_exclude"],
            false
        );
    }
}
