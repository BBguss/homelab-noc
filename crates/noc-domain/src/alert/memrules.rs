//! Threshold alerts from one metrics sample (disk, memory, load, locked memory), each with
//! hysteresis and a minimum hold so a value hovering at a threshold cannot raise and clear the
//! alert every sample ("High memory" once flapped every ~10 s for an hour).
use super::rules::{Want, num};
use crate::inv::Inventory;
use crate::memwatch::gb;
use crate::model::{Metrics, TopProc};
use crate::severity::Severity;

/// Memory used (%): raise at [`MEM_WARN`], clear only below [`MEM_CLEAR`].
pub const MEM_WARN: f64 = 90.0;
pub const MEM_CLEAR: f64 = 85.0;
/// Root disk used (%): warn / crit; an active level holds until [`DISK_HYST`] points below.
pub const DISK_WARN: f64 = 90.0;
pub const DISK_CRIT: f64 = 95.0;
pub const DISK_HYST: f64 = 2.0;
/// load1 per core: raise above [`LOAD_WARN`], clear at or below [`LOAD_CLEAR`].
pub const LOAD_WARN: f64 = 2.0;
pub const LOAD_CLEAR: f64 = 1.5;
/// Mlocked share of RAM (%): warn from [`MLOCK_WARN`], clear below [`MLOCK_CLEAR`].
pub const MLOCK_WARN: f64 = 25.0;
pub const MLOCK_CLEAR: f64 = 20.0;
/// A threshold alert stays at least this long after it was raised.
pub const MIN_HOLD_MS: i64 = 3 * 60_000;

/// Level for `v` against warn/crit limits; an active level holds down to `hyst` below its limit.
fn level(
    v: f64,
    warn: f64,
    crit: Option<f64>,
    hyst: f64,
    active: Option<Severity>,
) -> Option<Severity> {
    let h = |sev: Severity| {
        if active.is_some_and(|a| a >= sev) {
            hyst
        } else {
            0.0
        }
    };
    if let Some(c) = crit
        && v >= c - h(Severity::Crit)
    {
        return Some(Severity::Crit);
    }
    (v >= warn - h(Severity::Warn)).then_some(Severity::Warn)
}

/// Put the alert at `sev`, or, when there is no level now but the alert was raised less than
/// [`MIN_HOLD_MS`] ago, keep it at its severity with the current detail.
#[allow(clippy::too_many_arguments)]
fn put_held<const N: usize>(
    w: &mut Want,
    host: &str,
    key: &str,
    sev: Option<Severity>,
    title: &str,
    detail: String,
    now: i64,
    code: &str,
    params: [(&str, String); N],
) {
    let held = || {
        w.active(host, key)
            .filter(|a| now - a.since < MIN_HOLD_MS)
            .map(|a| a.sev)
    };
    if let Some(s) = sev.or_else(held) {
        w.put(host, key, s, title.into(), detail, "")
            .code(code, params);
    }
}

/// `llama-server 12 GB (llm), python 8.9 GB (speech)`: the first `n` processes, each with
/// its unit or container (resolved to the container name through `inv` when possible).
pub fn top_procs_text(procs: &[TopProc], inv: Option<&Inventory>, n: usize) -> String {
    procs
        .iter()
        .take(n)
        .map(|p| {
            let unit = unit_name(&p.unit, inv);
            if unit.is_empty() || unit == p.name {
                format!("{} {}", p.name, gb(p.rss))
            } else {
                format!("{} {} ({unit})", p.name, gb(p.rss))
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// `docker:<id12>` → the container's name from the inventory; anything else as it is.
pub fn unit_name(unit: &str, inv: Option<&Inventory>) -> String {
    if let Some((_, id)) = unit.split_once(':')
        && !id.is_empty()
        && let Some(c) = inv
            .and_then(|v| v.containers.as_ref())
            .and_then(|cs| cs.iter().find(|c| c.id.starts_with(id)))
    {
        return c.name.trim_start_matches('/').to_string();
    }
    unit.to_string()
}

pub(super) fn check(w: &mut Want, host: &str, m: &Metrics, inv: Option<&Inventory>, now: i64) {
    if m.disk_total > 0 {
        let p = 100.0 * m.disk_used as f64 / m.disk_total as f64;
        let sev = level(
            p,
            DISK_WARN,
            Some(DISK_CRIT),
            DISK_HYST,
            w.active_sev(host, "disk"),
        );
        put_held(
            w,
            host,
            "disk",
            sev,
            "Disk / almost full",
            format!("{p:.1}% used (limits {DISK_WARN:.0} / {DISK_CRIT:.0}%)"),
            now,
            "disk.full",
            [
                ("pct", num(p)),
                (
                    "limit",
                    num(if sev == Some(Severity::Crit) {
                        DISK_CRIT
                    } else {
                        DISK_WARN
                    }),
                ),
            ],
        );
    }
    if m.mem_total > 0 {
        let p = 100.0 * m.mem_used as f64 / m.mem_total as f64;
        let sev = level(
            p,
            MEM_WARN,
            None,
            MEM_WARN - MEM_CLEAR,
            w.active_sev(host, "mem"),
        );
        let mut detail = format!("{p:.1}% (limit {MEM_WARN:.0}%)");
        let top = top_procs_text(&m.top_procs, inv, 5);
        if !top.is_empty() {
            detail = format!("{detail} · {top}");
        }
        put_held(
            w,
            host,
            "mem",
            sev,
            "High memory",
            detail,
            now,
            "mem.high",
            [("pct", num(p)), ("limit", num(MEM_WARN)), ("top", top)],
        );
        let lp = 100.0 * m.mlocked as f64 / m.mem_total as f64;
        let sev = level(
            lp,
            MLOCK_WARN,
            None,
            MLOCK_WARN - MLOCK_CLEAR,
            w.active_sev(host, "mlock"),
        );
        put_held(
            w,
            host,
            "mlock",
            sev,
            "Memory locked in RAM",
            format!(
                "{} locked in RAM (unevictable) · {lp:.0}% of RAM (limit {MLOCK_WARN:.0}%)",
                gb(m.mlocked)
            ),
            now,
            "mem.locked",
            [
                ("bytes", m.mlocked.to_string()),
                ("pct", num(lp)),
                ("limit", num(MLOCK_WARN)),
            ],
        );
    }
    if m.cores > 0 {
        let per = m.load1 / f64::from(m.cores);
        let limit = LOAD_WARN * f64::from(m.cores);
        let active = w.active_sev(host, "load").is_some();
        let sev = (per > LOAD_WARN || (active && per > LOAD_CLEAR)).then_some(Severity::Warn);
        put_held(
            w,
            host,
            "load",
            sev,
            "High load",
            format!("{:.2} on {} cores (limit {})", m.load1, m.cores, num(limit)),
            now,
            "load.high",
            [
                ("load", format!("{:.2}", m.load1)),
                ("cores", m.cores.to_string()),
                ("limit", num(limit)),
            ],
        );
    }
}
