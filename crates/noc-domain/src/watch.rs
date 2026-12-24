//! Watching a hub from outside: when is it down, when is it back.

/// Failed checks in a row needed before a hub counts as down ...
pub const DOWN_AFTER_FAILS: u32 = 3;
/// ... and the failures must span at least this long.
pub const DOWN_AFTER_MS: i64 = 120_000;
/// A hub whose alert evaluation has not run for this long is stuck (it runs every second).
pub const STALL_MS: i64 = 15_000;

/// Whether an evaluation that last ran at `last` (0 = never) is still alive at `now`.
pub fn eval_alive(last: i64, now: i64) -> bool {
    last > 0 && now - last < STALL_MS
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Obs {
    Up,
    Down,
    /// The watcher itself is offline: says nothing about the hub.
    Offline,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// Failing since `since`.
    Down { since: i64 },
    /// Answering again after `ms` of failures.
    Recovered { ms: i64 },
}

#[derive(Debug, Default)]
pub struct Watch {
    fails: u32,
    since: i64,
    down: bool,
}

impl Watch {
    pub fn is_down(&self) -> bool {
        self.down
    }

    /// Each outage yields exactly one `Down` and one `Recovered`.
    pub fn observe(&mut self, obs: Obs, now: i64) -> Option<Change> {
        match obs {
            Obs::Up => {
                let was = std::mem::take(&mut self.down);
                self.fails = 0;
                was.then(|| Change::Recovered {
                    ms: now - self.since,
                })
            }
            Obs::Down => {
                if self.fails == 0 && !self.down {
                    self.since = now;
                }
                self.fails = self.fails.saturating_add(1);
                if self.down || self.fails < DOWN_AFTER_FAILS || now - self.since < DOWN_AFTER_MS {
                    return None;
                }
                self.down = true;
                Some(Change::Down { since: self.since })
            }
            Obs::Offline => {
                self.fails = 0;
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needs_three_failures_and_two_minutes() {
        let mut w = Watch::default();
        for t in [0, 30_000, 60_000, 90_000] {
            assert_eq!(w.observe(Obs::Down, t), None, "{t}");
        }
        assert_eq!(
            w.observe(Obs::Down, 120_000),
            Some(Change::Down { since: 0 })
        );
        assert_eq!(w.observe(Obs::Down, 150_000), None, "told once");
        assert_eq!(
            w.observe(Obs::Up, 300_000),
            Some(Change::Recovered { ms: 300_000 })
        );
        assert_eq!(w.observe(Obs::Up, 330_000), None);
        // Two failures far apart are not enough, and a success starts over.
        assert_eq!(w.observe(Obs::Down, 400_000), None);
        assert_eq!(w.observe(Obs::Down, 900_000), None);
        assert_eq!(w.observe(Obs::Up, 930_000), None);
        assert_eq!(w.observe(Obs::Down, 960_000), None);
    }

    #[test]
    fn own_outage_is_not_the_hubs() {
        let mut w = Watch::default();
        w.observe(Obs::Down, 0);
        w.observe(Obs::Down, 60_000);
        assert_eq!(w.observe(Obs::Offline, 120_000), None);
        assert_eq!(w.observe(Obs::Down, 180_000), None);
        assert!(!w.is_down());
    }

    #[test]
    fn going_offline_while_down_keeps_the_outage() {
        let mut w = Watch::default();
        for t in [0, 60_000, 120_000] {
            w.observe(Obs::Down, t);
        }
        w.observe(Obs::Offline, 180_000);
        w.observe(Obs::Down, 240_000);
        assert_eq!(
            w.observe(Obs::Up, 300_000),
            Some(Change::Recovered { ms: 300_000 })
        );
    }

    #[test]
    fn stuck_evaluation() {
        assert!(!eval_alive(0, 1_000));
        assert!(eval_alive(1_000, 1_000 + STALL_MS - 1));
        assert!(!eval_alive(1_000, 1_000 + STALL_MS));
    }
}
