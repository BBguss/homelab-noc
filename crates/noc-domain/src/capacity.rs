//! Capacity forecast: a tiny per-host per-mount usage history and a linear projection of
//! when a volume fills up. Pure: timestamps are passed in; persistence lives in an adapter.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const HOUR_MS: i64 = 3_600_000;
pub const DAY_MS: i64 = 24 * HOUR_MS;
/// One sample per mount at most this often.
pub const SAMPLE_EVERY_MS: i64 = 2 * HOUR_MS;
/// History kept per mount.
pub const KEEP_MS: i64 = 14 * DAY_MS;
/// Fit window.
pub const WINDOW_MS: i64 = 14 * DAY_MS;
/// Less history than this (span) or fewer samples: the forecast is `Unknown`.
pub const MIN_SPAN_MS: i64 = DAY_MS;
pub const MIN_SAMPLES: usize = 6;
/// Slope below this fraction of the volume per day counts as stable.
pub const STABLE_FRAC_PER_DAY: f64 = 0.001;
/// Projected full in fewer days than this raises a warning / critical alert.
pub const WARN_DAYS: f64 = 14.0;
pub const CRIT_DAYS: f64 = 3.0;

/// `[ts_ms, used, total]`.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Sample(pub i64, pub u64, pub u64);

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Forecast {
    /// Not enough history (or no size).
    Unknown,
    Stable,
    #[serde(rename_all = "camelCase")]
    Shrinking {
        bytes_per_day: f64,
    },
    #[serde(rename_all = "camelCase")]
    Growing {
        bytes_per_day: f64,
        days_to_full: f64,
    },
}

impl Forecast {
    pub fn days_to_full(&self) -> Option<f64> {
        match self {
            Forecast::Growing { days_to_full, .. } => Some(*days_to_full),
            _ => None,
        }
    }
}

/// Least-squares line over the samples of the last [`WINDOW_MS`], extrapolated to `total`.
pub fn forecast(samples: &[Sample], now_ms: i64) -> Forecast {
    let pts: Vec<&Sample> = samples
        .iter()
        .filter(|s| now_ms - s.0 <= WINDOW_MS && s.2 > 0)
        .collect();
    let (Some(first), Some(last)) = (pts.first(), pts.last()) else {
        return Forecast::Unknown;
    };
    if pts.len() < MIN_SAMPLES || last.0 - first.0 < MIN_SPAN_MS {
        return Forecast::Unknown;
    }
    let total = last.2 as f64;
    let n = pts.len() as f64;
    let x0 = first.0;
    let xs: Vec<f64> = pts
        .iter()
        .map(|s| (s.0 - x0) as f64 / DAY_MS as f64)
        .collect();
    let ys: Vec<f64> = pts.iter().map(|s| s.1 as f64).collect();
    let (mx, my) = (xs.iter().sum::<f64>() / n, ys.iter().sum::<f64>() / n);
    let sxx: f64 = xs.iter().map(|x| (x - mx).powi(2)).sum();
    if sxx <= 0.0 {
        return Forecast::Unknown;
    }
    let slope = xs
        .iter()
        .zip(&ys)
        .map(|(x, y)| (x - mx) * (y - my))
        .sum::<f64>()
        / sxx;
    if slope.abs() < STABLE_FRAC_PER_DAY * total {
        return Forecast::Stable;
    }
    if slope < 0.0 {
        return Forecast::Shrinking {
            bytes_per_day: -slope,
        };
    }
    let free = total - last.1 as f64;
    Forecast::Growing {
        bytes_per_day: slope,
        days_to_full: (free.max(0.0) / slope).max(0.0),
    }
}

/// The macOS volume with the user's files; it shares its container with `/`.
const MACOS_DATA: &str = "/System/Volumes/Data";

/// What a local mount's space comes from: its device, or for APFS the container
/// (`/dev/disk3` of `/dev/disk3s1` or `/dev/disk3s3s1`), whose free space all its volumes share.
fn space(m: &crate::inv::Mount) -> &str {
    let base = m.dev.strip_prefix("/dev/disk").map(|r| {
        let digits = r.bytes().take_while(u8::is_ascii_digit).count();
        (digits, &m.dev[..m.dev.len() - r.len() + digits])
    });
    match base {
        Some((n, base)) if n > 0 && m.fs == "apfs" => base,
        _ => &m.dev,
    }
}

/// Whether `m` is the root filesystem, which the `disk` alert covers. On macOS that is every
/// volume in the container of the system and data volumes.
pub fn is_root(m: &crate::inv::Mount, all: &[crate::inv::Mount]) -> bool {
    let root = |m: &crate::inv::Mount| m.path == "/" || m.path == MACOS_DATA;
    root(m)
        || m.fs == "apfs"
            && !m.dev.is_empty()
            && all
                .iter()
                .any(|r| root(r) && r.fs == "apfs" && space(r) == space(m))
}

/// The mounts worth tracking: local (non-`net`) mounts that share a source device are one
/// filesystem (bind mounts, sandbox `ProtectSystem` views, btrfs subvolumes), and so are the
/// volumes of one APFS container; only the shortest path of each group is kept (macOS: the
/// data volume). Network mounts and mounts without a device pass.
/// Old agents do not dedupe such binds themselves.
pub fn distinct_mounts(mounts: &[crate::inv::Mount]) -> Vec<&crate::inv::Mount> {
    let mut best: BTreeMap<&str, &crate::inv::Mount> = BTreeMap::new();
    for m in mounts.iter().filter(|m| !m.net && !m.dev.is_empty()) {
        let e = best.entry(space(m)).or_insert(m);
        let rank = |m: &crate::inv::Mount| (m.path != MACOS_DATA, m.path.len());
        if (rank(m), &m.path) < (rank(e), &e.path) {
            *e = m;
        }
    }
    mounts
        .iter()
        .filter(|m| {
            m.net || m.dev.is_empty() || best.get(space(m)).is_some_and(|b| std::ptr::eq(*b, *m))
        })
        .collect()
}

/// Alert severity for a forecast: `Some(true)` critical, `Some(false)` warning.
pub fn alert_level(f: &Forecast) -> Option<bool> {
    let d = f.days_to_full()?;
    if d < CRIT_DAYS {
        Some(true)
    } else if d < WARN_DAYS {
        Some(false)
    } else {
        None
    }
}

/// host -> mount path -> samples (oldest first). Serializes as the on-disk file.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct History(pub BTreeMap<String, BTreeMap<String, Vec<Sample>>>);

impl History {
    /// Add a sample if the last one is old enough; prune old ones. True when added.
    pub fn record(&mut self, host: &str, mount: &str, now_ms: i64, used: u64, total: u64) -> bool {
        if total == 0 {
            return false;
        }
        let v = self
            .0
            .entry(host.to_string())
            .or_default()
            .entry(mount.to_string())
            .or_default();
        if v.last()
            .is_some_and(|l| now_ms >= l.0 && now_ms - l.0 < SAMPLE_EVERY_MS)
        {
            return false;
        }
        v.push(Sample(now_ms, used, total));
        v.retain(|s| now_ms - s.0 <= KEEP_MS);
        true
    }

    /// Drop series for mounts a host no longer reports (`keep` lists current mounts).
    pub fn retain_mounts(&mut self, host: &str, keep: &[&str]) {
        if let Some(m) = self.0.get_mut(host) {
            m.retain(|k, _| keep.contains(&k.as_str()));
        }
    }

    pub fn forget_host(&mut self, host: &str) {
        self.0.remove(host);
    }

    pub fn series(&self, host: &str, mount: &str) -> &[Sample] {
        self.0
            .get(host)
            .and_then(|m| m.get(mount))
            .map_or(&[], Vec::as_slice)
    }

    pub fn forecast(&self, host: &str, mount: &str, now_ms: i64) -> Forecast {
        forecast(self.series(host, mount), now_ms)
    }

    /// Every forecast that should raise an alert.
    pub fn alerting(&self, now_ms: i64) -> Vec<CapacityAlert> {
        let mut out = Vec::new();
        for (h, ms) in &self.0 {
            for (m, s) in ms {
                let f = forecast(s, now_ms);
                if let Some(crit) = alert_level(&f) {
                    out.push(CapacityAlert {
                        host: h.clone(),
                        mount: m.clone(),
                        days: f.days_to_full().unwrap_or(0.0),
                        crit,
                    });
                }
            }
        }
        out
    }
}

/// Input of the `capacity-<mount>` alert rule.
#[derive(Clone, Debug, PartialEq)]
pub struct CapacityAlert {
    pub host: String,
    pub mount: String,
    pub days: f64,
    pub crit: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_800_000_000_000;
    const TOT: u64 = 1_000_000;

    /// A sample every 2 h over `days`, used = start + per_day * t.
    fn series(days: f64, start: f64, per_day: f64) -> (Vec<Sample>, i64) {
        let n = (days * 12.0) as i64;
        let v = (0..=n)
            .map(|i| {
                let t = i as f64 / 12.0;
                Sample(
                    T0 + (t * DAY_MS as f64) as i64,
                    (start + per_day * t) as u64,
                    TOT,
                )
            })
            .collect::<Vec<_>>();
        let now = v.last().unwrap().0;
        (v, now)
    }

    fn mount(path: &str, dev: &str, net: bool) -> crate::inv::Mount {
        crate::inv::Mount {
            path: path.into(),
            dev: dev.into(),
            net,
            ..Default::default()
        }
    }

    #[test]
    fn distinct_mounts_collapse_same_device() {
        let v = vec![
            mount("/etc/ufw", "/dev/nvme0n1p2", false),
            mount("/", "/dev/nvme0n1p2", false),
            mount("/etc/default", "/dev/nvme0n1p2", false),
            mount("/boot/efi", "/dev/nvme0n1p1", false),
            mount("/mnt/a", "nas:/x", true),
            mount("/mnt/b", "nas:/x", true),
            mount("/p", "", false),
            mount("/q", "", false),
        ];
        let paths: Vec<&str> = distinct_mounts(&v)
            .iter()
            .map(|m| m.path.as_str())
            .collect();
        assert_eq!(paths, ["/", "/boot/efi", "/mnt/a", "/mnt/b", "/p", "/q"]);
    }

    #[test]
    fn volumes_of_one_apfs_container_are_one() {
        let apfs = |path: &str, dev: &str| crate::inv::Mount {
            fs: "apfs".into(),
            ..mount(path, dev, false)
        };
        let v = vec![
            apfs("/System/Volumes/Data", "/dev/disk3s1"),
            apfs("/Volumes/Work", "/dev/disk3s7"),
            apfs("/Volumes/Ext", "/dev/disk30s1"),
            apfs("/Volumes/Ext 2", "/dev/disk30s2"),
            mount("/Volumes/Stick", "/dev/disk6s1", false),
            mount("/Volumes/Stick 2", "/dev/disk6s2", false),
        ];
        let paths: Vec<&str> = distinct_mounts(&v)
            .iter()
            .map(|m| m.path.as_str())
            .collect();
        assert_eq!(
            paths,
            [
                "/System/Volumes/Data",
                "/Volumes/Ext",
                "/Volumes/Stick",
                "/Volumes/Stick 2"
            ]
        );
        let root: Vec<bool> = v.iter().map(|m| is_root(m, &v)).collect();
        assert_eq!(root, [true, true, false, false, false, false]);
        assert!(is_root(&apfs("/", "/dev/disk3s3s1"), &[]));
    }

    #[test]
    fn retain_mounts_prunes_collapsed_series() {
        let mut h = History::default();
        h.record("k", "/", T0, 1, TOT);
        h.record("k", "/etc/ufw", T0, 1, TOT);
        let v = vec![mount("/", "d", false), mount("/etc/ufw", "d", false)];
        let keep: Vec<&str> = distinct_mounts(&v)
            .iter()
            .map(|m| m.path.as_str())
            .collect();
        h.retain_mounts("k", &keep);
        assert_eq!(h.0["k"].keys().collect::<Vec<_>>(), ["/"]);
    }

    #[test]
    fn insufficient_data_is_unknown() {
        assert_eq!(forecast(&[], T0), Forecast::Unknown);
        let (v, now) = series(0.5, 100_000.0, 50_000.0);
        assert_eq!(forecast(&v, now), Forecast::Unknown);
        let few = vec![Sample(T0, 1, TOT), Sample(T0 + 3 * DAY_MS, 2, TOT)];
        assert_eq!(forecast(&few, T0 + 3 * DAY_MS), Forecast::Unknown);
    }

    #[test]
    fn stable_growing_shrinking() {
        let (v, now) = series(7.0, 500_000.0, 10.0);
        assert_eq!(forecast(&v, now), Forecast::Stable);
        let (v, now) = series(7.0, 500_000.0, 10_000.0);
        match forecast(&v, now) {
            Forecast::Growing {
                bytes_per_day,
                days_to_full,
            } => {
                assert!((bytes_per_day - 10_000.0).abs() < 50.0);
                // used now 570k, free 430k, 10k/day
                assert!((days_to_full - 43.0).abs() < 0.5, "{days_to_full}");
            }
            f => panic!("{f:?}"),
        }
        let (v, now) = series(7.0, 500_000.0, -10_000.0);
        assert!(matches!(forecast(&v, now), Forecast::Shrinking { .. }));
    }

    #[test]
    fn alert_levels() {
        let (v, now) = series(7.0, 500_000.0, 50_000.0); // 850k now, ~3 days left
        assert!(alert_level(&forecast(&v, now)).is_some());
        let (v, now) = series(7.0, 400_000.0, 200_000.0); // over capacity
        let f = forecast(&v, now);
        assert_eq!(f.days_to_full(), Some(0.0));
        assert_eq!(alert_level(&f), Some(true));
        let (v, now) = series(7.0, 400_000.0, 40_000.0); // 680k, 8 days left
        assert_eq!(alert_level(&forecast(&v, now)), Some(false));
        let (v, now) = series(7.0, 500_000.0, 1_000.0);
        assert_eq!(alert_level(&forecast(&v, now)), None);
    }

    #[test]
    fn history_samples_prunes_and_round_trips() {
        let mut h = History::default();
        assert!(h.record("a", "/data", T0, 1, TOT));
        assert!(!h.record("a", "/data", T0 + HOUR_MS, 2, TOT), "too soon");
        assert!(h.record("a", "/data", T0 + 3 * HOUR_MS, 3, TOT));
        assert!(!h.record("a", "/x", T0, 1, 0), "no size");
        assert!(h.record("a", "/data", T0 + 20 * DAY_MS, 4, TOT));
        assert_eq!(h.series("a", "/data").len(), 1, "old samples pruned");
        let j = serde_json::to_string(&h).unwrap();
        assert_eq!(
            j,
            format!("{{\"a\":{{\"/data\":[[{},4,{TOT}]]}}}}", T0 + 20 * DAY_MS)
        );
        assert_eq!(serde_json::from_str::<History>(&j).unwrap(), h);
        h.retain_mounts("a", &[]);
        assert!(h.series("a", "/data").is_empty());
    }
}
