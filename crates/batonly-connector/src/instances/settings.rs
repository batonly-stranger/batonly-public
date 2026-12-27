//! B's `[instances]` settings (instances.md § 7.2): machine-resource guards
//! and retention, with the decided defaults (§ 13 item 13). Not parsed from
//! the connector's config yet; the wiring PR reads it.
//!
//! There is no count of requesters or instances (owner, #327): every guard
//! here measures the machine.

use serde::{Deserialize, Serialize};

/// The largest retention B may set, in days (§ 4.4: 0 to 365).
pub const MAX_RETAIN_DAYS: u32 = 365;

/// `[instances]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InstanceSettings {
    /// Free space on the data directory's volume below which a new copy is
    /// refused `disk_low` (a warning at twice this). Default 2048.
    pub min_free_disk_mb: u64,
    /// Per instance; `instance_disk_high` at 80% and 100%. Default 1024.
    pub max_instance_mb: u64,
    /// Running Hermes instance gateways. Default 4.
    pub hermes_max_running: u32,
    /// Available memory needed before a Hermes gateway start. Default 1024.
    pub hermes_min_free_memory_mb: u64,
    /// A Hermes gateway with no open task this long is stopped. Default 900.
    pub hermes_idle_stop_s: u64,
    /// A Hermes gateway over this is restarted at its next idle point.
    /// Default 1536.
    pub hermes_max_rss_mb: u64,
    /// How long a task waits for a free gateway (`runtime_busy`). Default
    /// 600.
    pub hermes_start_wait_s: u64,
    /// Days a copy is kept after a revoke, once its tasks drained. Default
    /// 0 (purged at once). 0 to 365.
    pub retain_after_revoke_days: u32,
    /// Days a copy is kept after an expiry; also the rotation hold and the
    /// orphan quarantine. Default 30. 0 to 365.
    pub retain_after_expiry_days: u32,
}

impl Default for InstanceSettings {
    fn default() -> Self {
        Self {
            min_free_disk_mb: 2048,
            max_instance_mb: 1024,
            hermes_max_running: 4,
            hermes_min_free_memory_mb: 1024,
            hermes_idle_stop_s: 900,
            hermes_max_rss_mb: 1536,
            hermes_start_wait_s: 600,
            retain_after_revoke_days: 0,
            retain_after_expiry_days: 30,
        }
    }
}

/// A setting out of its bounds.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("[instances] {field} = {value} is out of range ({min} to {max})")]
pub struct SettingsError {
    /// The setting.
    pub field: &'static str,
    /// Its value.
    pub value: u64,
    /// Lowest allowed.
    pub min: u64,
    /// Highest allowed.
    pub max: u64,
}

impl InstanceSettings {
    /// Check every bound.
    ///
    /// # Errors
    ///
    /// The first setting out of range.
    pub fn validate(&self) -> Result<(), SettingsError> {
        let check = |field, value: u64, min, max| {
            if (min..=max).contains(&value) {
                Ok(())
            } else {
                Err(SettingsError {
                    field,
                    value,
                    min,
                    max,
                })
            }
        };
        let days = u64::from(MAX_RETAIN_DAYS);
        check(
            "retain_after_revoke_days",
            u64::from(self.retain_after_revoke_days),
            0,
            days,
        )?;
        check(
            "retain_after_expiry_days",
            u64::from(self.retain_after_expiry_days),
            0,
            days,
        )?;
        check("max_instance_mb", self.max_instance_mb, 1, u64::MAX)?;
        check(
            "hermes_max_running",
            u64::from(self.hermes_max_running),
            1,
            1024,
        )?;
        check("hermes_idle_stop_s", self.hermes_idle_stop_s, 1, u64::MAX)?;
        check("hermes_max_rss_mb", self.hermes_max_rss_mb, 1, u64::MAX)?;
        Ok(())
    }

    /// `retain_after_revoke_days` in seconds.
    #[must_use]
    pub fn after_revoke_s(&self) -> i64 {
        i64::from(self.retain_after_revoke_days) * 86_400
    }

    /// `retain_after_expiry_days` in seconds.
    #[must_use]
    pub fn after_expiry_s(&self) -> i64 {
        i64::from(self.retain_after_expiry_days) * 86_400
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_the_decided_ones_and_valid() {
        let s = InstanceSettings::default();
        s.validate().unwrap();
        assert_eq!(
            (s.retain_after_revoke_days, s.retain_after_expiry_days),
            (0, 30)
        );
        assert_eq!((s.min_free_disk_mb, s.max_instance_mb), (2048, 1024));
        let parsed: InstanceSettings = toml::from_str("retain_after_expiry_days = 7").unwrap();
        assert_eq!(parsed.retain_after_expiry_days, 7);
        assert_eq!(parsed.min_free_disk_mb, 2048);
        assert!(toml::from_str::<InstanceSettings>("max_instances = 3").is_err());
    }

    #[test]
    fn retention_bounds() {
        for (revoke, expiry, ok) in [
            (0, 0, true),
            (365, 365, true),
            (366, 0, false),
            (0, 366, false),
        ] {
            let s = InstanceSettings {
                retain_after_revoke_days: revoke,
                retain_after_expiry_days: expiry,
                ..InstanceSettings::default()
            };
            assert_eq!(s.validate().is_ok(), ok, "{revoke} {expiry}");
        }
        let zero = InstanceSettings {
            hermes_max_running: 0,
            ..InstanceSettings::default()
        };
        assert_eq!(zero.validate().unwrap_err().field, "hermes_max_running");
    }
}
