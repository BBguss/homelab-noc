//! Memory-exhaustion alerts that need history: `oom` (the OOM killer fired) and `mempressure`
//! (PSI stall / swap exhaustion that has to last before it alerts). The hub feeds every metrics
//! sample and every `kernel.oom` event, then asks for the alerts at each evaluation.
use crate::classify::{codes, oom_victim};
use crate::event::Event;
use crate::model::Metrics;
use crate::severity::Severity;
use crate::smarttrend::TrendAlert;
use std::collections::BTreeMap;

/// An `oom` alert stays this long after the last kill.
pub const OOM_HOLD_MS: i64 = 30 * 60_000;
/// PSI memory `full avg10` (%) that warns once it has lasted [`PRESSURE_SUSTAIN_MS`].
pub const PSI_FULL_WARN: f64 = 10.0;
/// PSI memory `full avg10` (%) that is critical at once.
pub const PSI_FULL_CRIT: f64 = 30.0;
pub const PRESSURE_SUSTAIN_MS: i64 = 60_000;
/// Swap used (%) with available memory (%) under the paired limit.
pub const SWAP_WARN: (f64, f64) = (80.0, 10.0);
pub const SWAP_CRIT: (f64, f64) = (95.0, 5.0);
/// An active `mempressure` alert clears only once no raise condition held for this long and
/// PSI full is below [`PSI_FULL_CLEAR`] (hysteresis: it cannot flap every sample).
pub const PRESSURE_HOLD_MS: i64 = 2 * 60_000;
pub const PSI_FULL_CLEAR: f64 = 5.0;

/// The latest kill, from an event (has the victim) or the counter (does not).
#[derive(Clone, Debug, Default, PartialEq)]
struct Kill {
    at: i64,
    victim: Option<(String, u64, bool)>,
}

#[derive(Clone, Debug, Default)]
struct HostMem {
    /// Last `oom_kill` counter seen (None before the first sample that has one).
    oom_counter: Option<u64>,
    /// Kills counted since the alert was raised (counter deltas or victim lines).
    kills: u64,
    last_kill: Option<Kill>,
    /// pid+time of victims already counted (an event may be folded/resent).
    seen_pids: Vec<(i32, i64)>,
    /// Counter kills not named by an event yet, and named kills the counter has not
    /// reported yet (hub time): one kill is usually seen both ways, a few seconds apart.
    unnamed: Vec<i64>,
    unmatched: Vec<i64>,
    /// Since when PSI full has been at or above [`PSI_FULL_WARN`] without a break.
    psi_since: Option<i64>,
    /// Last time a mempressure raise condition held, and at which severity.
    hot: Option<(i64, Severity)>,
    detail: String,
}

/// A counter kill and its kernel line are taken as the same kill within this window.
const MATCH_MS: i64 = 15_000;

impl HostMem {
    fn expire_matches(&mut self, now_ms: i64) {
        self.unnamed.retain(|t| now_ms - t < MATCH_MS);
        self.unmatched.retain(|t| now_ms - t < MATCH_MS);
    }
}

/// Per-host memory history for the `oom` and `mempressure` alerts.
#[derive(Clone, Debug, Default)]
pub struct MemWatch {
    hosts: BTreeMap<String, HostMem>,
}

fn pct(a: u64, b: u64) -> f64 {
    if b == 0 {
        0.0
    } else {
        100.0 * a as f64 / b as f64
    }
}

/// `12.3 GB` (decimal, like the dashboard).
pub fn gb(b: u64) -> String {
    let g = b as f64 / 1e9;
    if g >= 10.0 {
        format!("{g:.0} GB")
    } else if g >= 1.0 {
        format!("{g:.1} GB")
    } else {
        format!("{:.0} MB", b as f64 / 1e6)
    }
}

impl MemWatch {
    /// Note one metrics sample of `host` (at hub time `now_ms`).
    pub fn observe(&mut self, host: &str, m: &Metrics, now_ms: i64) {
        let h = self.hosts.entry(host.to_string()).or_default();
        if let Some(c) = m.oom_kills {
            match h.oom_counter {
                // A lower value means the host rebooted: take it as the new baseline.
                Some(prev) if c > prev => {
                    h.expire_matches(now_ms);
                    for _ in 0..(c - prev).min(1000) {
                        if h.unmatched.is_empty() {
                            h.kills += 1;
                            h.unnamed.push(now_ms);
                            h.last_kill = Some(Kill {
                                at: now_ms,
                                victim: None,
                            });
                        } else {
                            h.unmatched.remove(0);
                        }
                    }
                }
                _ => {}
            }
            h.oom_counter = Some(c);
        }
        let full = m.psi.as_ref().map_or(0.0, |p| p.mem_full);
        if full >= PSI_FULL_WARN {
            h.psi_since.get_or_insert(now_ms);
        } else {
            h.psi_since = None;
        }
        let swap = pct(m.swap_used, m.swap_total);
        let avail = if m.mem_total > 0 {
            100.0 - pct(m.mem_used, m.mem_total)
        } else {
            100.0
        };
        let has_swap = m.swap_total > 0;
        let sev =
            if full >= PSI_FULL_CRIT || (has_swap && swap >= SWAP_CRIT.0 && avail < SWAP_CRIT.1) {
                Some(Severity::Crit)
            } else if h
                .psi_since
                .is_some_and(|s| now_ms - s >= PRESSURE_SUSTAIN_MS)
                || (has_swap && swap >= SWAP_WARN.0 && avail < SWAP_WARN.1)
            {
                Some(Severity::Warn)
            } else {
                None
            };
        // While an alert is pending clear, the hold is only extended by PSI above the clear level.
        let relaxed = full >= PSI_FULL_CLEAR;
        match (sev, h.hot) {
            (Some(s), _) => h.hot = Some((now_ms, s)),
            (None, Some((_, s))) if relaxed => h.hot = Some((now_ms, s.min(Severity::Warn))),
            _ => {}
        }
        if sev.is_some() || h.hot.is_some() {
            let mut parts = vec![format!("PSI full {full:.0}% (limit {PSI_FULL_WARN:.0}%)")];
            if has_swap {
                parts.push(format!("swap {swap:.0}%"));
            }
            parts.push(format!(
                "{} available",
                gb(m.mem_total.saturating_sub(m.mem_used))
            ));
            let top = crate::alert::top_procs_text(&m.top_procs, None, 3);
            if !top.is_empty() {
                parts.push(top);
            }
            h.detail = parts.join(" · ");
        }
    }

    /// Note an event of `host`; `kernel.oom` lines that name a victim count as a kill.
    pub fn note_event(&mut self, host: &str, ev: &Event, now_ms: i64) {
        if ev.code.as_deref() != Some(codes::KERNEL_OOM) {
            return;
        }
        let Some(v) = oom_victim(&ev.msg) else {
            return;
        };
        let h = self.hosts.entry(host.to_string()).or_default();
        let key = (v.pid, ev.ts);
        if h.seen_pids.contains(&key) {
            return;
        }
        h.seen_pids.push(key);
        if h.seen_pids.len() > 64 {
            h.seen_pids.remove(0);
        }
        // The counter may have reported this kill already: then this only names it.
        h.expire_matches(now_ms);
        if h.unnamed.is_empty() {
            h.kills += 1;
            if h.oom_counter.is_some() {
                h.unmatched.push(now_ms);
            }
        } else {
            h.unnamed.remove(0);
        }
        h.last_kill = Some(Kill {
            at: now_ms,
            victim: Some((v.name, v.rss, v.cgroup)),
        });
    }

    pub fn forget(&mut self, host: &str) {
        self.hosts.remove(host);
    }

    /// Alerts to add to the evaluation (`oom`, `mempressure`); expires old state.
    pub fn alerts(&mut self, now_ms: i64) -> Vec<TrendAlert> {
        let mut out = Vec::new();
        for (host, h) in &mut self.hosts {
            if let Some(k) = &h.last_kill {
                if now_ms - k.at < OOM_HOLD_MS {
                    let what = match &k.victim {
                        Some((name, rss, cg)) => format!(
                            "killed {name}{}{}",
                            if *rss > 0 {
                                format!(" ({})", gb(*rss))
                            } else {
                                String::new()
                            },
                            if *cg { " · cgroup limit" } else { "" }
                        ),
                        None => "a process was killed".to_string(),
                    };
                    let n = if h.kills > 1 {
                        format!(" · {} kills", h.kills)
                    } else {
                        String::new()
                    };
                    let detail = format!("{what}{n}");
                    out.push(TrendAlert {
                        code: "mem.oom".into(),
                        params: [
                            ("detail", detail.clone()),
                            ("what", detail.clone()),
                            ("n", h.kills.to_string()),
                        ]
                        .map(|(k, v)| (k.to_string(), v))
                        .into(),
                        host: host.clone(),
                        key: "oom".into(),
                        sev: Severity::Crit,
                        title: "OOM killer fired".into(),
                        detail,
                        // Every new kill is logged (UPDATED) and can notify.
                        sig: h.kills.to_string(),
                    });
                } else {
                    h.last_kill = None;
                    h.kills = 0;
                }
            }
            if let Some((at, sev)) = h.hot {
                if now_ms - at < PRESSURE_HOLD_MS {
                    out.push(TrendAlert {
                        code: "mem.pressure".into(),
                        params: ["detail", "what"]
                            .map(|k| (k.to_string(), h.detail.clone()))
                            .into(),
                        host: host.clone(),
                        key: "mempressure".into(),
                        sev,
                        title: "Memory pressure".into(),
                        detail: h.detail.clone(),
                        sig: String::new(),
                    });
                } else {
                    h.hot = None;
                }
            }
        }
        out
    }
}
