//! The one guard every signal this workspace sends to a process or a process
//! group goes through (#720, #726): code, tests and CLI alike. The shell
//! counterpart is `scripts/contract/stop-leftovers.sh` (`safe_pid`, `target`, `send`), with
//! the same rules.
//!
//! A signal sent to the wrong number can end a CI runner or a login session:
//! to `kill`, 0 is "the caller's own group", 1 is init, and a value above
//! `i32::MAX` wraps to a negative one (`4294967295` is `-1`, "every
//! process"). So a target is refused unless it is a real, foreign pid.
//! Callers pass the result after `--`: `kill -KILL -- <target>`.

/// The target for process `id` (or process group `id`, as `-<id>`), or
/// `None` when it must never be signalled: 0 or 1, above `i32::MAX`, the
/// caller's own pid, the caller's own process group (as a group or as its
/// leader's pid), or any target while the caller's own group is unknown.
/// Pure: it sends nothing, so the rules are unit-tested with made-up numbers.
#[must_use]
pub fn kill_target_for(
    id: u32,
    group: bool,
    own_group: Option<u32>,
    own_pid: u32,
) -> Option<String> {
    if id <= 1 || i32::try_from(id).is_err() || id == own_pid || own_group.is_none_or(|g| g == id) {
        return None;
    }
    Some(if group {
        format!("-{id}")
    } else {
        id.to_string()
    })
}

/// The caller's own process group, if the OS gives it.
#[cfg(unix)]
fn own_group() -> Option<u32> {
    u32::try_from(rustix::process::getpgrp().as_raw_nonzero().get()).ok()
}

/// [`kill_target_for`] for the calling process: its real pid and group.
#[cfg(unix)]
#[must_use]
pub fn kill_target(id: u32, group: bool) -> Option<String> {
    kill_target_for(id, group, own_group(), std::process::id())
}

/// The pid or group number `id` as a `rustix` pid, for callers that signal
/// through `rustix` instead of `/bin/kill`: the same refusals as
/// [`kill_target`].
#[cfg(unix)]
#[must_use]
pub fn signalable(id: u32, group: bool) -> Option<rustix::process::Pid> {
    kill_target(id, group)?;
    rustix::process::Pid::from_raw(i32::try_from(id).ok()?)
}

#[cfg(test)]
mod tests {
    use super::kill_target_for;

    /// Made-up numbers only: nothing is ever sent here.
    #[test]
    fn refuses_what_is_not_a_foreign_process() {
        let (own_group, own_pid) = (Some(4000), 4001);
        for id in [0, 1, 4000, 4001, 2_147_483_648, u32::MAX] {
            for group in [false, true] {
                assert_eq!(kill_target_for(id, group, own_group, own_pid), None, "{id}");
            }
        }
    }

    #[test]
    fn refuses_everything_while_the_own_group_is_unknown() {
        assert_eq!(kill_target_for(5000, true, None, 4001), None);
        assert_eq!(kill_target_for(5000, false, None, 4001), None);
    }

    #[test]
    fn allows_a_foreign_pid_or_group() {
        let (g, me) = (Some(4000), 4001);
        assert_eq!(kill_target_for(5000, false, g, me).as_deref(), Some("5000"));
        assert_eq!(kill_target_for(5000, true, g, me).as_deref(), Some("-5000"));
        assert_eq!(
            kill_target_for(2_147_483_647, false, g, me).as_deref(),
            Some("2147483647")
        );
    }
}
