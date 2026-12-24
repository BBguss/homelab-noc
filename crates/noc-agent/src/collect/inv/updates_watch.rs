//! Cheap change trigger for the Linux `updates` source: a fingerprint of the package
//! databases and the reboot-required flags, stat'ed every minute. When it changes
//! (`apt upgrade` finished, the box rebooted) the updates collector runs at once instead
//! of waiting for its slow timer, but never more often than [`MIN_GAP`].
#![cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Files whose mtime+size (or existence) tell that packages or the reboot flag changed.
pub const WATCHED: &[&str] = &[
    "/var/lib/dpkg/status",
    "/var/lib/rpm/rpmdb.sqlite",
    "/var/lib/rpm/Packages",
    "/var/lib/pacman/local",
    "/var/run/reboot-required",
    "/run/reboot-required",
];

/// How often the fingerprint is taken.
pub const POLL: Duration = Duration::from_secs(60);
/// Minimum time between two triggered refreshes (apt touches files while it runs).
pub const MIN_GAP: Duration = Duration::from_secs(300);

/// One entry per watched path: `None` when missing, else (mtime seconds, size).
pub type Fingerprint = Vec<Option<(i64, u64)>>;

fn stat_one(p: &str) -> Option<(i64, u64)> {
    let md = std::fs::metadata(Path::new(p)).ok()?;
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs() as i64);
    Some((mtime, md.len()))
}

/// Stat every watched path.
pub fn fingerprint() -> Fingerprint {
    WATCHED.iter().map(|p| stat_one(p)).collect()
}

/// Decides when a changed fingerprint should trigger a refresh.
#[derive(Debug, Default)]
pub struct Gate {
    seen: Option<Fingerprint>,
    last_trigger: Option<SystemTime>,
}

impl Gate {
    /// Feed the current fingerprint; true when the collector should run now. The first
    /// call only records a baseline. A change inside [`MIN_GAP`] of the previous trigger
    /// is remembered as pending (the baseline is not advanced) and fires once the gap is over.
    pub fn check(&mut self, now: SystemTime, fp: Fingerprint) -> bool {
        let Some(seen) = &self.seen else {
            self.seen = Some(fp);
            return false;
        };
        if *seen == fp {
            return false;
        }
        let ready = self
            .last_trigger
            .is_none_or(|t| now.duration_since(t).is_ok_and(|d| d >= MIN_GAP));
        if ready {
            self.seen = Some(fp);
            self.last_trigger = Some(now);
        }
        ready
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_800_000_000 + s)
    }

    #[test]
    fn first_call_is_baseline_and_unchanged_is_quiet() {
        let mut g = Gate::default();
        assert!(!g.check(at(0), vec![Some((1, 10)), None]));
        assert!(!g.check(at(60), vec![Some((1, 10)), None]));
    }

    #[test]
    fn change_triggers_once() {
        let mut g = Gate::default();
        g.check(at(0), vec![Some((1, 10)), None]);
        assert!(g.check(at(60), vec![Some((2, 10)), None]));
        assert!(!g.check(at(120), vec![Some((2, 10)), None]));
    }

    #[test]
    fn reboot_flag_appearing_and_vanishing_trigger() {
        let mut g = Gate::default();
        g.check(at(0), vec![Some((1, 10)), None]);
        assert!(g.check(at(60), vec![Some((1, 10)), Some((5, 0))]));
        assert!(g.check(at(400), vec![Some((1, 10)), None]));
    }

    #[test]
    fn changes_within_five_minutes_are_deferred_not_lost() {
        let mut g = Gate::default();
        g.check(at(0), vec![Some((1, 10))]);
        assert!(g.check(at(60), vec![Some((2, 10))]));
        // apt keeps touching the file
        assert!(!g.check(at(120), vec![Some((3, 10))]));
        assert!(!g.check(at(300), vec![Some((4, 10))]));
        // gap over: the pending change fires
        assert!(g.check(at(360), vec![Some((4, 11))]));
        assert!(!g.check(at(420), vec![Some((4, 11))]));
    }

    #[test]
    fn clock_going_backwards_does_not_trigger() {
        let mut g = Gate::default();
        g.check(at(1000), vec![Some((1, 1))]);
        assert!(g.check(at(1060), vec![Some((2, 1))]));
        assert!(!g.check(at(10), vec![Some((3, 1))]));
    }
}
