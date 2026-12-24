//! SMART trends: the hub keeps one snapshot per disk per day (at most a year) and derives
//! "what changed over 7 and 30 days" plus the `smart-trend-<disk>` alerts from them. Pure:
//! days are UTC day numbers (unix ms / 86 400 000), the caller passes the clock.
use crate::inv::SmartDisk;
use crate::severity::Severity;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MS_PER_DAY: i64 = 86_400_000;
/// Snapshots older than this many days are dropped.
pub const KEEP_DAYS: i64 = 365;
/// Increase over 7 days that makes the alert critical.
pub const CRIT_DELTA: u64 = 10;
/// Consecutive days of increase that make the alert critical.
pub const CRIT_STREAK: usize = 3;

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SmartPoint {
    /// UTC day number.
    pub day: i64,
    pub realloc: u64,
    pub pending: u64,
    pub uncorrect: u64,
    pub media_errors: u64,
    /// NVMe percentage used, negative when not reported.
    pub wear: f64,
    pub hours_on: u64,
}

impl SmartPoint {
    fn of(d: &SmartDisk, day: i64) -> SmartPoint {
        SmartPoint {
            day,
            realloc: d.realloc,
            pending: d.pending,
            uncorrect: d.uncorrect,
            media_errors: d.media_errors,
            wear: if d.wear.is_finite() { d.wear } else { -1.0 },
            hours_on: d.hours,
        }
    }
    fn same_values(&self, o: &SmartPoint) -> bool {
        self.realloc == o.realloc
            && self.pending == o.pending
            && self.uncorrect == o.uncorrect
            && self.media_errors == o.media_errors
            && self.hours_on == o.hours_on
            && self.wear == o.wear
    }
    /// The three counters that raise alerts.
    fn counters(&self) -> [u64; 3] {
        [self.realloc, self.pending, self.uncorrect]
    }
}

/// Change of each value between two snapshots (`now - base`).
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SmartDelta {
    /// Days between the two snapshots (shorter than asked when history is short).
    pub days: i64,
    pub realloc: i64,
    pub pending: i64,
    pub uncorrect: i64,
    pub media_errors: i64,
    pub wear: f64,
    pub hours_on: i64,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DiskTrend {
    pub dev: String,
    pub now: SmartPoint,
    /// Absent when the disk has a single snapshot.
    pub d7: Option<SmartDelta>,
    pub d30: Option<SmartDelta>,
    /// Daily snapshots, oldest first.
    pub points: Vec<SmartPoint>,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SmartHistory {
    pub host: String,
    pub disks: Vec<DiskTrend>,
}

/// An alert derived from trends; the hub feeds these to the alert engine.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct TrendAlert {
    pub host: String,
    /// `smart-trend-<disk>`; the alert id is `<host>/<key>`.
    pub key: String,
    pub sev: Severity,
    pub title: String,
    pub detail: String,
    pub sig: String,
    /// Alert code and params; see `alert::Alert`.
    pub code: String,
    pub params: crate::event::Fields,
}

/// All snapshots: host → disk (`sda`, `nvme0`) → daily points, oldest first.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SmartTrends {
    pub hosts: BTreeMap<String, BTreeMap<String, Vec<SmartPoint>>>,
}

pub fn day_of(ms: i64) -> i64 {
    ms.div_euclid(MS_PER_DAY)
}

fn disk_key(dev: &str) -> String {
    dev.trim_start_matches("/dev/").to_string()
}

/// Latest point at or before `day` (and older than the newest), else the oldest point.
fn base_for(points: &[SmartPoint], day: i64) -> Option<&SmartPoint> {
    let last = points.last()?;
    points
        .iter()
        .rev()
        .find(|p| p.day <= day && p.day < last.day)
        .or_else(|| points.first().filter(|p| p.day < last.day))
}

fn delta(now: &SmartPoint, base: &SmartPoint) -> SmartDelta {
    let d = |a: u64, b: u64| a as i64 - b as i64;
    SmartDelta {
        days: now.day - base.day,
        realloc: d(now.realloc, base.realloc),
        pending: d(now.pending, base.pending),
        uncorrect: d(now.uncorrect, base.uncorrect),
        media_errors: d(now.media_errors, base.media_errors),
        wear: if now.wear >= 0.0 && base.wear >= 0.0 {
            now.wear - base.wear
        } else {
            0.0
        },
        hours_on: d(now.hours_on, base.hours_on),
    }
}

/// Consecutive days, ending at the newest snapshot, on which counter `idx` grew.
fn streak(points: &[SmartPoint], idx: usize) -> usize {
    let mut n = 0;
    for w in points.windows(2).rev() {
        if w[1].day - w[0].day == 1 && w[1].counters()[idx] > w[0].counters()[idx] {
            n += 1;
        } else {
            break;
        }
    }
    n
}

const NAMES: [&str; 3] = ["realloc", "pending", "uncorrect"];

impl SmartTrends {
    /// Record today's values for every disk. Returns whether anything changed.
    pub fn record(&mut self, host: &str, disks: &[SmartDisk], now_ms: i64) -> bool {
        if disks.is_empty() {
            return false;
        }
        let day = day_of(now_ms);
        let mut changed = false;
        let per = self.hosts.entry(host.to_string()).or_default();
        for d in disks {
            let p = SmartPoint::of(d, day);
            let pts = per.entry(disk_key(&d.dev)).or_default();
            match pts.last_mut() {
                Some(l) if l.day == day => {
                    if !l.same_values(&p) {
                        *l = p;
                        changed = true;
                    }
                }
                Some(l) if l.day > day => {} // clock went back: keep history
                _ => {
                    pts.push(p);
                    changed = true;
                }
            }
        }
        changed | self.prune(now_ms)
    }

    /// Drop snapshots older than `KEEP_DAYS` and empty disks/hosts. True if anything went.
    pub fn prune(&mut self, now_ms: i64) -> bool {
        let cut = day_of(now_ms) - KEEP_DAYS;
        let mut changed = false;
        for per in self.hosts.values_mut() {
            for pts in per.values_mut() {
                let n = pts.len();
                pts.retain(|p| p.day > cut);
                changed |= pts.len() != n;
            }
            per.retain(|_, p| !p.is_empty());
        }
        self.hosts.retain(|_, p| !p.is_empty());
        changed
    }

    pub fn forget(&mut self, host: &str) -> bool {
        self.hosts.remove(host).is_some()
    }

    pub fn history(&self, host: &str) -> SmartHistory {
        let mut disks = Vec::new();
        for (dev, pts) in self.hosts.get(host).into_iter().flatten() {
            let Some(now) = pts.last() else { continue };
            disks.push(DiskTrend {
                dev: dev.clone(),
                now: now.clone(),
                d7: base_for(pts, now.day - 7).map(|b| delta(now, b)),
                d30: base_for(pts, now.day - 30).map(|b| delta(now, b)),
                points: pts.clone(),
            });
        }
        SmartHistory {
            host: host.to_string(),
            disks,
        }
    }

    /// Trend alerts for `host`: warn when realloc/pending/uncorrect grew versus 7 days ago;
    /// crit when one grew by `CRIT_DELTA` or more, or on `CRIT_STREAK` days in a row.
    pub fn alerts(&self, host: &str) -> Vec<TrendAlert> {
        let mut out = Vec::new();
        for (dev, pts) in self.hosts.get(host).into_iter().flatten() {
            let Some(now) = pts.last() else { continue };
            let Some(base) = base_for(pts, now.day - 7) else {
                continue;
            };
            let (n, b) = (now.counters(), base.counters());
            let mut grew = Vec::new();
            let mut crit = false;
            let mut total = 0;
            for i in 0..3 {
                let inc = n[i].saturating_sub(b[i]);
                total += inc;
                let st = streak(pts, i);
                if inc > 0 || st >= CRIT_STREAK {
                    grew.push(format!("{} +{} ({} → {})", NAMES[i], inc, b[i], n[i]));
                    crit |= inc >= CRIT_DELTA || st >= CRIT_STREAK;
                }
            }
            if grew.is_empty() {
                continue;
            }
            let days = now.day - base.day;
            let detail = format!("{} in {days} days", grew.join(" · "));
            out.push(TrendAlert {
                host: host.to_string(),
                key: format!("smart-trend-{dev}"),
                sev: if crit { Severity::Crit } else { Severity::Warn },
                title: format!("Disk {dev}: bad sectors increasing"),
                sig: format!("{}-{}-{}", n[0], n[1], n[2]),
                code: "smart.trend".into(),
                params: [
                    ("dev", dev.clone()),
                    ("n", total.to_string()),
                    ("days", days.to_string()),
                    ("detail", detail.clone()),
                    ("what", detail.clone()),
                ]
                .map(|(k, v)| (k.to_string(), v))
                .into(),
                detail,
            });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disk(dev: &str, realloc: u64, pending: u64) -> SmartDisk {
        SmartDisk {
            dev: dev.into(),
            realloc,
            pending,
            hours: 1000,
            wear: -1.0,
            ..Default::default()
        }
    }
    const D0: i64 = 20_000 * MS_PER_DAY;
    fn at(d: i64) -> i64 {
        D0 + d * MS_PER_DAY + 3_600_000
    }

    #[test]
    fn one_point_per_day_and_updates_in_place() {
        let mut s = SmartTrends::default();
        assert!(s.record("h", &[disk("/dev/sda", 0, 0)], at(0)));
        assert!(!s.record("h", &[disk("/dev/sda", 0, 0)], at(0) + 5000));
        assert!(s.record("h", &[disk("/dev/sda", 1, 0)], at(0) + 9000));
        assert_eq!(s.hosts["h"]["sda"].len(), 1);
        assert_eq!(s.hosts["h"]["sda"][0].realloc, 1);
        assert!(s.record("h", &[disk("/dev/sda", 1, 0)], at(1)));
        assert_eq!(s.hosts["h"]["sda"].len(), 2);
    }

    #[test]
    fn keeps_at_most_a_year() {
        let mut s = SmartTrends::default();
        for d in 0..400 {
            s.record("h", &[disk("sda", 0, 0)], at(d));
        }
        let pts = &s.hosts["h"]["sda"];
        assert_eq!(pts.len() as i64, KEEP_DAYS);
        assert_eq!(pts.last().unwrap().day, D0 / MS_PER_DAY + 399);
    }

    #[test]
    fn no_alert_when_flat_or_single_snapshot() {
        let mut s = SmartTrends::default();
        s.record("h", &[disk("sda", 5, 0)], at(0));
        assert!(s.alerts("h").is_empty());
        for d in 1..10 {
            s.record("h", &[disk("sda", 5, 0)], at(d));
        }
        assert!(s.alerts("h").is_empty());
    }

    #[test]
    fn warn_on_increase_vs_7_days_ago() {
        let mut s = SmartTrends::default();
        for d in 0..8 {
            s.record("h", &[disk("sda", 5, 0)], at(d));
        }
        s.record("h", &[disk("sda", 7, 0)], at(8));
        let a = s.alerts("h");
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].key, "smart-trend-sda");
        assert_eq!(a[0].sev, Severity::Warn);
        assert!(
            a[0].detail.contains("realloc +2 (5 → 7)"),
            "{}",
            a[0].detail
        );
        // the increase ages out of the 7 day window
        for d in 9..17 {
            s.record("h", &[disk("sda", 7, 0)], at(d));
        }
        assert!(s.alerts("h").is_empty());
    }

    #[test]
    fn crit_on_ten_or_more() {
        let mut s = SmartTrends::default();
        for d in 0..7 {
            s.record("h", &[disk("sda", 0, 3)], at(d));
        }
        s.record("h", &[disk("sda", 0, 13)], at(7));
        let a = s.alerts("h");
        assert_eq!(a[0].sev, Severity::Crit);
        assert!(a[0].detail.contains("pending +10"));
    }

    #[test]
    fn crit_on_three_days_in_a_row_but_gaps_break_it() {
        let mut s = SmartTrends::default();
        for (d, v) in [(0, 0), (1, 1), (2, 2), (3, 3)] {
            s.record("h", &[disk("sda", v, 0)], at(d));
        }
        assert_eq!(s.alerts("h")[0].sev, Severity::Crit);
        let mut g = SmartTrends::default();
        for (d, v) in [(0, 0), (1, 1), (3, 2), (4, 3)] {
            g.record("h", &[disk("sda", v, 0)], at(d));
        }
        assert_eq!(g.alerts("h")[0].sev, Severity::Warn);
    }

    #[test]
    fn history_deltas_7_and_30() {
        let mut s = SmartTrends::default();
        for d in 0..40 {
            let mut x = disk("sda", d as u64 / 10, 0);
            x.hours = 1000 + 24 * d as u64;
            s.record("h", &[x], at(d));
        }
        let h = s.history("h");
        let t = &h.disks[0];
        assert_eq!(t.now.realloc, 3);
        let d7 = t.d7.as_ref().unwrap();
        assert_eq!((d7.days, d7.realloc, d7.hours_on), (7, 0, 168));
        let d30 = t.d30.as_ref().unwrap();
        assert_eq!((d30.days, d30.realloc), (30, 3));
        assert_eq!(t.points.len(), 40);
        assert!(s.history("nope").disks.is_empty());
    }

    #[test]
    fn short_history_uses_oldest_and_json_defaults() {
        let mut s = SmartTrends::default();
        s.record("h", &[disk("sda", 0, 0)], at(0));
        assert!(s.history("h").disks[0].d7.is_none());
        s.record("h", &[disk("sda", 0, 0)], at(2));
        assert_eq!(s.history("h").disks[0].d7.as_ref().unwrap().days, 2);
        let back: SmartTrends = serde_json::from_str("{}").unwrap();
        assert!(back.hosts.is_empty());
        let j = serde_json::to_string(&s).unwrap();
        assert_eq!(serde_json::from_str::<SmartTrends>(&j).unwrap(), s);
    }
}
