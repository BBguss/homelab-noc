//! Restart-rate tracking ("flapping" services). The agent only reports counters and start
//! times; the hub feeds each inventory/state update into a [`FlapTracker`], which detects
//! restarts (counter increases, or a later start time) and keeps a rolling one-hour count per
//! service. Pure: the caller passes `now_ms`.
use crate::severity::Severity;
use std::collections::{BTreeMap, VecDeque};

pub const WINDOW_MS: i64 = 3_600_000;
/// Restarts per hour at which a `warn` alert is raised.
pub const WARN_AT: usize = 3;
/// Restarts per hour at which the alert becomes `crit`.
pub const CRIT_AT: usize = 10;
/// An active flap alert clears after this long without a restart.
pub const QUIET_MS: i64 = 15 * 60_000;
/// Most restarts attributed to one counter jump (a counter can leap after a missed poll).
const MAX_JUMP: i64 = 20;

/// Kind prefixes used in keys: systemd unit, container, pm2 app, hypervisor guest.
pub const UNIT: &str = "u";
pub const CONTAINER: &str = "c";
pub const PM2: &str = "pm";
pub const GUEST: &str = "vm";

/// What one observation says about one service.
#[derive(Clone, Debug, PartialEq)]
pub struct Sample {
    pub kind: &'static str,
    pub name: String,
    /// Restart counter (systemd NRestarts, docker RestartCount, pm2 restart_time).
    pub restarts: i64,
    /// Start / last-change time (unix ms), 0 unknown.
    pub since: i64,
    /// A later `since` counts as a restart only while this holds (unit active, container
    /// running, pm2 online), so a stop followed by a start is one restart, not two.
    pub up: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FlapAlert {
    pub host: String,
    pub name: String,
    pub count: usize,
    pub sev: Severity,
}

impl FlapAlert {
    /// Alert key (without the `host/` prefix).
    pub fn key(&self) -> String {
        flap_key(&self.host, &self.name)
    }
}

pub fn flap_key(host: &str, name: &str) -> String {
    format!("flap-{host}-{name}")
}

/// Alert keys owned by the tracker, so callers can carry them while a host is unknown.
pub fn flap_alert_key(k: &str) -> bool {
    k.starts_with("flap-")
}

#[derive(Debug, Default)]
struct Item {
    restarts: i64,
    since: i64,
    /// Restart timestamps within the window (ascending).
    events: VecDeque<i64>,
    active: bool,
}

impl Item {
    fn prune(&mut self, now: i64) {
        while self.events.front().is_some_and(|&t| now - t >= WINDOW_MS) {
            self.events.pop_front();
        }
    }
}

#[derive(Debug, Default)]
pub struct FlapTracker {
    /// host -> "kind|name" -> item
    hosts: BTreeMap<String, BTreeMap<String, Item>>,
}

fn id(kind: &str, name: &str) -> String {
    format!("{kind}|{name}")
}

impl FlapTracker {
    /// Feed one host's current services of the given `kinds` (authoritative: services of
    /// those kinds missing from `samples` are forgotten; other kinds are untouched).
    pub fn observe(&mut self, host: &str, kinds: &[&str], samples: &[Sample], now: i64) {
        let items = self.hosts.entry(host.to_string()).or_default();
        items.retain(|k, _| {
            let kind = k.split('|').next().unwrap_or("");
            !kinds.contains(&kind) || samples.iter().any(|s| id(s.kind, &s.name) == *k)
        });
        for s in samples {
            let it = items.entry(id(s.kind, &s.name)).or_insert_with(|| Item {
                restarts: s.restarts,
                since: s.since,
                ..Default::default()
            });
            let mut n = 0;
            if s.restarts > it.restarts {
                n = (s.restarts - it.restarts).min(MAX_JUMP);
            } else if s.restarts == it.restarts && s.up && it.since > 0 && s.since > it.since {
                n = 1;
            }
            for _ in 0..n {
                it.events.push_back(now);
            }
            it.restarts = s.restarts;
            if s.since > 0 {
                it.since = s.since;
            }
            it.prune(now);
        }
    }

    /// Restarts in the last hour per `"kind|name"` for one host (zero counts omitted).
    pub fn rates(&self, host: &str, now: i64) -> BTreeMap<String, u32> {
        let mut out = BTreeMap::new();
        for (k, it) in self.hosts.get(host).into_iter().flatten() {
            let n = it.events.iter().filter(|&&t| now - t < WINDOW_MS).count();
            if n > 0 {
                out.insert(k.clone(), n as u32);
            }
        }
        out
    }

    /// Current flap alerts. Raises at [`WARN_AT`], escalates at [`CRIT_AT`], and keeps an
    /// active alert until [`QUIET_MS`] passes without a restart.
    pub fn alerts(&mut self, now: i64) -> Vec<FlapAlert> {
        let mut out: BTreeMap<(String, String), FlapAlert> = BTreeMap::new();
        for (host, items) in &mut self.hosts {
            for (k, it) in items.iter_mut() {
                it.prune(now);
                let count = it.events.len();
                let quiet = it.events.back().is_none_or(|&t| now - t >= QUIET_MS);
                it.active = !quiet && (it.active || count >= WARN_AT);
                if !it.active {
                    continue;
                }
                let sev = if count >= CRIT_AT {
                    Severity::Crit
                } else {
                    Severity::Warn
                };
                let name = k.split_once('|').map_or(k.as_str(), |(_, n)| n).to_string();
                let slot = out
                    .entry((host.clone(), name.clone()))
                    .or_insert(FlapAlert {
                        host: host.clone(),
                        name,
                        count: 0,
                        sev,
                    });
                slot.count = slot.count.max(count);
                slot.sev = slot.sev.max(sev);
            }
        }
        out.into_values().collect()
    }

    pub fn forget(&mut self, host: &str) {
        self.hosts.remove(host);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: i64 = 60_000;

    fn s(restarts: i64, since: i64) -> Sample {
        Sample {
            kind: PM2,
            name: "api".into(),
            restarts,
            since,
            up: true,
        }
    }

    fn feed(t: &mut FlapTracker, r: i64, since: i64, now: i64) {
        t.observe("h", &[PM2], &[s(r, since)], now);
    }

    #[test]
    fn first_sight_is_a_baseline() {
        let mut t = FlapTracker::default();
        feed(&mut t, 50, 1000, 0);
        assert!(t.rates("h", 0).is_empty());
        assert!(t.alerts(0).is_empty());
    }

    #[test]
    fn counter_increase_counts_and_since_alone_counts_once() {
        let mut t = FlapTracker::default();
        feed(&mut t, 5, 1000, 0);
        // counter and since both change: one restart, not two
        feed(&mut t, 6, 2000, MIN);
        assert_eq!(t.rates("h", MIN)["pm|api"], 1);
        // since alone moves (counter unchanged): one more
        feed(&mut t, 6, 3000, 2 * MIN);
        assert_eq!(t.rates("h", 2 * MIN)["pm|api"], 2);
        // a jump of 2 counts 2
        feed(&mut t, 8, 3000, 3 * MIN);
        assert_eq!(t.rates("h", 3 * MIN)["pm|api"], 4);
    }

    #[test]
    fn counter_reset_rebaselines_without_counting() {
        let mut t = FlapTracker::default();
        feed(&mut t, 9, 1000, 0);
        feed(&mut t, 0, 1000, MIN);
        assert!(t.rates("h", MIN).is_empty());
        feed(&mut t, 1, 1000, 2 * MIN);
        assert_eq!(t.rates("h", 2 * MIN)["pm|api"], 1);
    }

    #[test]
    fn down_service_with_new_since_is_not_a_restart() {
        let mut t = FlapTracker::default();
        feed(&mut t, 0, 1000, 0);
        let mut x = s(0, 2000);
        x.up = false;
        t.observe("h", &[PM2], &[x], MIN);
        assert!(t.rates("h", MIN).is_empty());
    }

    #[test]
    fn warn_at_three_crit_at_ten_and_hour_window() {
        let mut t = FlapTracker::default();
        feed(&mut t, 0, 1, 0);
        feed(&mut t, 2, 1, MIN);
        assert!(t.alerts(MIN).is_empty());
        feed(&mut t, 3, 1, 2 * MIN);
        let a = t.alerts(2 * MIN);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].sev, Severity::Warn);
        assert_eq!(a[0].count, 3);
        assert_eq!(a[0].key(), "flap-h-api");
        feed(&mut t, 12, 1, 3 * MIN);
        assert_eq!(t.alerts(3 * MIN)[0].sev, Severity::Crit);
        // events leave the window after one hour
        assert!(t.rates("h", 3 * MIN + WINDOW_MS).is_empty());
    }

    #[test]
    fn recovers_after_quiet_period_not_before() {
        let mut t = FlapTracker::default();
        feed(&mut t, 0, 1, 0);
        feed(&mut t, 3, 1, MIN);
        assert_eq!(t.alerts(MIN).len(), 1);
        // still within 15 min of the last restart
        assert_eq!(t.alerts(MIN + QUIET_MS - 1).len(), 1);
        // quiet for 15 min: cleared even though 3 events remain in the hour
        assert!(t.alerts(MIN + QUIET_MS).is_empty());
        // and does not re-raise on its own
        assert!(t.alerts(MIN + QUIET_MS + MIN).is_empty());
    }

    #[test]
    fn dropped_services_forgotten_and_kept_kinds_survive() {
        let mut t = FlapTracker::default();
        feed(&mut t, 0, 1, 0);
        feed(&mut t, 1, 1, MIN);
        // a call about units only leaves pm2 history alone
        let u = Sample {
            kind: UNIT,
            name: "x.service".into(),
            restarts: 0,
            since: 0,
            up: true,
        };
        t.observe("h", &[UNIT], std::slice::from_ref(&u), 2 * MIN);
        assert_eq!(t.rates("h", 2 * MIN)["pm|api"], 1);
        // observing pm2 with no apps forgets them
        t.observe("h", &[PM2], &[], 3 * MIN);
        assert!(t.rates("h", 3 * MIN).is_empty());
    }

    #[test]
    fn forget_host() {
        let mut t = FlapTracker::default();
        feed(&mut t, 0, 1, 0);
        feed(&mut t, 5, 1, MIN);
        t.forget("h");
        assert!(t.alerts(MIN).is_empty());
    }
}
