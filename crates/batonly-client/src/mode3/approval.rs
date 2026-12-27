//! A's Mode 3 offer per agent and A's approval of it (mode3.md § 4.2–4.3,
//! ui-contract.md § 2.6.1).
//!
//! The card's Mode 3 entry says what B's template runs in
//! ([`CardSandbox`]). A approves it once per agent: the approval names the
//! image, and holds while the card's image stays the same (a new card
//! revision that keeps the image needs nothing). It also fixes the most A
//! lets a task use: resources within the card's request and A's own
//! settings, and egress within the card's list. A send may lower them, never
//! raise them.
//!
//! Stored in the store's `meta`: approvals under [`APPROVAL`]`<agent key>`,
//! A's settings under [`SETTINGS`].

use batonly_core::mode3::{CardSandbox, EgressEntry, ImageRef, Platform, Resources};
use serde::{Deserialize, Serialize};

use crate::store::{Store, StoreResult};

/// Approvals: `<prefix><agent key>`.
pub const APPROVAL: &str = "mode3/approval/";
/// A's Mode 3 settings.
pub const SETTINGS: &str = "mode3/settings";

/// A's Mode 3 settings (ui-contract.md § 2.10; spec § 4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mode3Settings {
    /// The most any sandbox gets, whatever a card asks.
    pub max_resources: Resources,
    /// Sandboxes at once across all peers. A paused sandbox that is kept
    /// (for a resubmission or for inspection) counts: it holds disk and
    /// memory ([`super::record::AttemptRecord::counts_as_sandbox`]).
    pub max_sandboxes: u32,
    /// Resubmit an interrupted Mode 3 attempt once without asking (spec § 5).
    pub resubmit_on_wake: bool,
}

impl Default for Mode3Settings {
    fn default() -> Self {
        Self {
            max_resources: Resources {
                vcpus: 2,
                memory_mib: 2048,
                disk_mib: 8192,
            },
            max_sandboxes: 2,
            resubmit_on_wake: false,
        }
    }
}

impl Mode3Settings {
    /// The stored settings, or the defaults.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn load(store: &Store) -> StoreResult<Self> {
        Ok(store
            .meta(SETTINGS)?
            .and_then(|v| serde_json::from_str(&v).ok())
            .unwrap_or_default())
    }

    /// Stores the settings.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn save(&self, store: &Store) -> StoreResult<()> {
        store.set_meta(SETTINGS, &serde_json::to_string(self).unwrap_or_default())
    }
}

/// The resources A grants for a card: the card's request, field by field,
/// capped by A's settings (an absent field takes A's setting).
#[must_use]
pub fn granted(card: &CardSandbox, settings: &Mode3Settings) -> Resources {
    let m = settings.max_resources;
    let r = card.resources;
    Resources {
        vcpus: r.vcpus.unwrap_or(m.vcpus).min(m.vcpus),
        memory_mib: r.memory_mib.unwrap_or(m.memory_mib).min(m.memory_mib),
        disk_mib: r.disk_mib.unwrap_or(m.disk_mib).min(m.disk_mib),
    }
}

/// The platform A's sandboxes run natively here (spec § 4.2), if any:
/// `linux/arm64` on ARM, `linux/amd64` on `x86_64` except an Intel Mac,
/// which needs the E2B backend (#21).
#[must_use]
pub fn host_platform() -> Option<Platform> {
    if cfg!(target_arch = "aarch64") {
        Some(Platform::LinuxArm64)
    } else if cfg!(all(target_arch = "x86_64", not(target_os = "macos"))) {
        Some(Platform::LinuxAmd64)
    } else {
        None
    }
}

/// Whether a sandbox with `egress` can be made under `profile`: the
/// relaxed (Windows) profile matches by address, so a sandbox with egress is
/// refused there until Microsandbox upstream #1983 is fixed (spec § 4.3,
/// docs/dev/sandbox-windows.md). Empty
/// egress works everywhere. The backend refuses it too, at create, after
/// the image pull; this is asked at approval and at send, before anything
/// is pulled or any key is minted.
#[must_use]
pub fn egress_allowed(
    profile: batonly_sandbox::msb::EgressProfile,
    egress: &[EgressEntry],
) -> bool {
    egress.is_empty() || profile != batonly_sandbox::msb::EgressProfile::Relaxed
}

/// [`egress_allowed`] for this computer.
#[must_use]
pub fn egress_allowed_here(egress: &[EgressEntry]) -> bool {
    egress_allowed(batonly_sandbox::msb::EgressProfile::for_platform(), egress)
}

/// Whether `resources` are within what the sandbox backend can build
/// (`batonly-sandbox`: 1 to 8 vCPUs, 256 to 16384 MiB of memory, 1 GiB to
/// 1 TiB of disk). The protocol allows less (128 MiB); A grants no more
/// than the card asked for, so a card asking for less than the backend can
/// give is not offered rather than raised past what B checks.
#[must_use]
pub fn backend_can_build(resources: &Resources) -> bool {
    (1..=8).contains(&resources.vcpus)
        && (256..=16_384).contains(&resources.memory_mib)
        && (batonly_sandbox::SandboxSpec::MIN_DISK_MIB..=batonly_sandbox::SandboxSpec::MAX_DISK_MIB)
            .contains(&resources.disk_mib)
}

/// What A approved for one agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    /// The card revision A approved.
    pub card_revision: u64,
    /// The image A approved; the approval holds while the card keeps it.
    pub image: ImageRef,
    /// The most a task may use.
    pub resources: Resources,
    /// The most a task may reach.
    pub egress: Vec<EgressEntry>,
    /// When (RFC 3339).
    pub approved_at: String,
}

impl Approval {
    /// Whether the approval still holds for the card's sandbox: the image
    /// is the same (spec § 4.2).
    #[must_use]
    pub fn holds_for(&self, card: &CardSandbox) -> bool {
        self.image == card.image
    }

    /// Whether the stored terms are still within what the card offers now
    /// and A's settings now ([`granted`], the card's egress list): a card
    /// that narrowed its egress under the same image, or settings that
    /// were lowered, leave an approval above what a send may use.
    ///
    /// # Errors
    ///
    /// The field above the offer (as [`within`]).
    pub fn within_offer(
        &self,
        card: &CardSandbox,
        settings: &Mode3Settings,
    ) -> Result<(), &'static str> {
        within(
            &self.resources,
            &self.egress,
            &granted(card, settings),
            &card.egress,
        )
    }
}

/// Why an approval was refused (ui-contract.md § 2.6.1).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApproveError {
    /// The agent offers no Mode 3.
    #[error("unknown_agent")]
    NoOffer,
    /// `card_revision` isn't the current card's.
    #[error("stale_revision")]
    StaleRevision,
    /// A value above the offer; `field` names it.
    #[error("over_offer: {field}")]
    OverOffer {
        /// `resources.vcpus`, `resources.memory_mib`, `resources.disk_mib`
        /// or `egress`.
        field: &'static str,
    },
}

impl ApproveError {
    /// The code (ui-contract.md § 2.6.1).
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoOffer => "unknown_agent",
            Self::StaleRevision => "stale_revision",
            Self::OverOffer { .. } => "over_offer",
        }
    }
}

/// Checks `resources` and `egress` against an upper bound: resources field
/// by field, egress as a subset.
///
/// # Errors
///
/// The field above the bound.
pub fn within(
    resources: &Resources,
    egress: &[EgressEntry],
    max: &Resources,
    allowed: &[EgressEntry],
) -> Result<(), &'static str> {
    for (field, v, m) in [
        ("resources.vcpus", resources.vcpus, max.vcpus),
        ("resources.memory_mib", resources.memory_mib, max.memory_mib),
        ("resources.disk_mib", resources.disk_mib, max.disk_mib),
    ] {
        if v > m {
            return Err(field);
        }
    }
    if egress.iter().any(|e| !allowed.contains(e)) {
        return Err("egress");
    }
    Ok(())
}

/// Builds the approval A asks for, checked against the current card.
///
/// # Errors
///
/// [`ApproveError`].
pub fn check(
    card: &CardSandbox,
    current_revision: u64,
    asked_revision: u64,
    settings: &Mode3Settings,
    resources: Resources,
    egress: Vec<EgressEntry>,
    now: &str,
) -> Result<Approval, ApproveError> {
    if asked_revision != current_revision {
        return Err(ApproveError::StaleRevision);
    }
    resources
        .validate()
        .map_err(|_| ApproveError::OverOffer { field: "resources" })?;
    within(&resources, &egress, &granted(card, settings), &card.egress)
        .map_err(|field| ApproveError::OverOffer { field })?;
    if !backend_can_build(&resources) {
        return Err(ApproveError::OverOffer { field: "resources" });
    }
    let mut egress = egress;
    egress.sort();
    egress.dedup();
    Ok(Approval {
        card_revision: current_revision,
        image: card.image.clone(),
        resources,
        egress,
        approved_at: now.to_owned(),
    })
}

/// The approval stored for `agent_key`, if any.
///
/// # Errors
///
/// The store fails.
pub fn load(store: &Store, agent_key: &str) -> StoreResult<Option<Approval>> {
    Ok(store
        .meta(&format!("{APPROVAL}{agent_key}"))?
        .and_then(|v| serde_json::from_str(&v).ok()))
}

/// Stores `approval` for `agent_key`.
///
/// # Errors
///
/// The store fails.
pub fn save(store: &Store, agent_key: &str, approval: &Approval) -> StoreResult<()> {
    store.set_meta(
        &format!("{APPROVAL}{agent_key}"),
        &serde_json::to_string(approval).unwrap_or_default(),
    )
}

/// Forgets `agent_key`'s approval.
///
/// # Errors
///
/// The store fails.
pub fn revoke(store: &Store, agent_key: &str) -> StoreResult<()> {
    store.delete_meta(&format!("{APPROVAL}{agent_key}"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_relaxed_profile_refuses_egress_and_only_egress() {
        use super::egress_allowed;
        use batonly_sandbox::msb::EgressProfile::{Relaxed, Strict};
        let e: Vec<super::EgressEntry> = vec!["pypi.org:443".parse().unwrap()];
        assert!(egress_allowed(Strict, &e));
        assert!(!egress_allowed(Relaxed, &e));
        assert!(egress_allowed(Relaxed, &[]), "empty egress works");
        assert!(egress_allowed(Strict, &[]));
    }

    use super::*;

    const IMG: &str =
        "ghcr.io/x/tools@sha256:1829893486be257df5049ab3b7fc95afbd0fc09d89803cbc580bda1ba5386b29";
    const IMG2: &str =
        "ghcr.io/x/tools@sha256:2829893486be257df5049ab3b7fc95afbd0fc09d89803cbc580bda1ba5386b29";

    fn card(image: &str) -> CardSandbox {
        CardSandbox::from_card(&serde_json::json!({
            "image": image, "size_mib": 100, "platforms": ["linux/arm64"],
            "resources": {"vcpus": 4, "memory_mib": 1024},
            "egress": ["api.github.com:443", "pypi.org:443"]
        }))
        .unwrap()
    }

    fn e(s: &str) -> EgressEntry {
        s.parse().unwrap()
    }

    #[test]
    fn granted_takes_the_smaller_and_fills_absent_fields_from_settings() {
        let g = granted(&card(IMG), &Mode3Settings::default());
        assert_eq!(
            g,
            Resources {
                vcpus: 2,
                memory_mib: 1024,
                disk_mib: 8192
            }
        );
    }

    #[test]
    fn approval_within_the_offer_and_held_while_the_image_stays() {
        let c = card(IMG);
        let s = Mode3Settings::default();
        let r = Resources {
            vcpus: 1,
            memory_mib: 512,
            disk_mib: 1024,
        };
        let a = check(&c, 7, 7, &s, r, vec![e("pypi.org:443")], "t").unwrap();
        assert!(a.holds_for(&c));
        assert!(
            !a.holds_for(&card(IMG2)),
            "a new image needs a new approval"
        );
        assert_eq!(
            check(&c, 8, 7, &s, r, vec![], "t"),
            Err(ApproveError::StaleRevision)
        );
        let big = Resources { vcpus: 3, ..r };
        assert_eq!(
            check(&c, 7, 7, &s, big, vec![], "t").unwrap_err(),
            ApproveError::OverOffer {
                field: "resources.vcpus"
            }
        );
        assert_eq!(
            check(&c, 7, 7, &s, r, vec![e("evil.com:443")], "t").unwrap_err(),
            ApproveError::OverOffer { field: "egress" }
        );
    }

    #[test]
    fn what_the_backend_cannot_build_is_not_approved() {
        let c = card(IMG);
        let s = Mode3Settings::default();
        let ok = Resources {
            vcpus: 1,
            memory_mib: 256,
            disk_mib: 1024,
        };
        check(&c, 1, 1, &s, ok, vec![], "t").unwrap();
        for bad in [
            Resources {
                memory_mib: 255,
                ..ok
            },
            Resources {
                disk_mib: 1023,
                ..ok
            },
            Resources { vcpus: 0, ..ok },
        ] {
            assert!(!backend_can_build(&bad));
            assert!(check(&c, 1, 1, &s, bad, vec![], "t").is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_stored_approval_is_checked_against_the_card_and_settings_now() {
        let c = card(IMG);
        let s = Mode3Settings::default();
        let r = Resources {
            vcpus: 2,
            memory_mib: 1024,
            disk_mib: 1024,
        };
        let a = check(
            &c,
            1,
            1,
            &s,
            r,
            vec![e("api.github.com:443"), e("pypi.org:443")],
            "t",
        )
        .unwrap();
        assert_eq!(a.within_offer(&c, &s), Ok(()));
        // The same image with a narrower egress list.
        let narrower = CardSandbox::from_card(&serde_json::json!({
            "image": IMG, "size_mib": 100, "platforms": ["linux/arm64"],
            "resources": {"vcpus": 4, "memory_mib": 1024},
            "egress": ["pypi.org:443"]
        }))
        .unwrap();
        assert!(a.holds_for(&narrower));
        assert_eq!(a.within_offer(&narrower, &s), Err("egress"));
        // Settings lowered after the approval.
        let lowered = Mode3Settings {
            max_resources: Resources {
                vcpus: 1,
                ..s.max_resources
            },
            ..s
        };
        assert_eq!(a.within_offer(&c, &lowered), Err("resources.vcpus"));
    }

    #[test]
    fn less_than_the_backend_builds_is_refused_and_never_clamped_up() {
        // #597: a card asking for 128 MiB is not raised to the backend's
        // 256 MiB minimum (A would grant more than the card asked for and
        // B checks): the offer says `resources_unsupported`, and no
        // approval is made.
        let small = CardSandbox::from_card(&serde_json::json!({
            "image": IMG, "size_mib": 100, "platforms": ["linux/arm64"],
            "resources": {"memory_mib": 128},
            "egress": []
        }))
        .unwrap();
        let s = Mode3Settings::default();
        let g = granted(&small, &s);
        assert_eq!(g.memory_mib, 128, "granted is the card's, not raised");
        assert!(!backend_can_build(&g));
        assert!(check(&small, 1, 1, &s, g, vec![], "t").is_err());
        let raised = Resources {
            memory_mib: 256,
            ..g
        };
        assert_eq!(
            check(&small, 1, 1, &s, raised, vec![], "t").unwrap_err(),
            ApproveError::OverOffer {
                field: "resources.memory_mib"
            },
            "nor can it be approved above the card's request"
        );
    }

    #[test]
    fn approvals_and_settings_are_stored() {
        let store = Store::open_in_memory().unwrap();
        assert_eq!(
            Mode3Settings::load(&store).unwrap(),
            Mode3Settings::default()
        );
        let s = Mode3Settings {
            resubmit_on_wake: true,
            ..Mode3Settings::default()
        };
        s.save(&store).unwrap();
        assert_eq!(Mode3Settings::load(&store).unwrap(), s);
        let a = check(
            &card(IMG),
            1,
            1,
            &s,
            granted(&card(IMG), &s),
            vec![],
            "2026-11-19T00:00:00Z",
        )
        .unwrap();
        save(&store, "p/agent", &a).unwrap();
        assert_eq!(load(&store, "p/agent").unwrap(), Some(a));
        revoke(&store, "p/agent").unwrap();
        assert_eq!(load(&store, "p/agent").unwrap(), None);
    }
}
