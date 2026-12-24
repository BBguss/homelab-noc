//! systemd service units and timers, from `systemctl --output=json` plus one batched
//! `systemctl show` for restart counts and state-change times.
use super::{Outcome, exec};
use jiff::tz::TimeZone;
use noc_domain::classify::parse_systemd_time;
use noc_domain::inv::{Timer, Unit};
use serde_json::Value;
use std::collections::HashMap;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(10);
/// Unit names per `systemctl show` call.
const CHUNK: usize = 100;

/// `systemctl list-units --type=service --all --output=json`. Units whose file is gone
/// (`load == "not-found"`) are dropped unless they are still active or failed.
pub fn parse_list_units(json: &str) -> Option<Vec<Unit>> {
    let v: Vec<Value> = serde_json::from_str(json).ok()?;
    let s = |o: &Value, k: &str| o.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    Some(
        v.iter()
            .filter(|o| !(s(o, "load") == "not-found" && s(o, "active") == "inactive"))
            .map(|o| Unit {
                name: s(o, "unit"),
                desc: s(o, "description"),
                active: s(o, "active"),
                sub: s(o, "sub"),
                since: 0,
                restarts: 0,
            })
            .filter(|u| !u.name.is_empty())
            .collect(),
    )
}

/// `systemctl list-units --all --no-legend` text, for systemd before 246, which ignores
/// `--output=json` (Synology DSM has 219): `[●] unit load active sub description`.
pub fn parse_list_units_text(text: &str) -> Vec<Unit> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim_start_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
            let mut f = l.split_whitespace();
            let (name, load, active, sub) = (f.next()?, f.next()?, f.next()?, f.next()?);
            if !name.ends_with(".service") || (load == "not-found" && active == "inactive") {
                return None;
            }
            Some(Unit {
                name: name.into(),
                desc: f.collect::<Vec<_>>().join(" "),
                active: active.into(),
                sub: sub.into(),
                since: 0,
                restarts: 0,
            })
        })
        .collect()
}

/// Parse a systemd timestamp property value: `@<unix secs>` (`--timestamp=unix`) or the default
/// `Tue 2026-11-03 11:12:29 UTC` format. Empty or unparsable → 0.
pub fn parse_timestamp(v: &str, tz: &TimeZone) -> i64 {
    let v = v.trim();
    if v.is_empty() || v == "n/a" {
        return 0;
    }
    if let Some(n) = v.strip_prefix('@') {
        return n.parse::<f64>().map_or(0, |s| (s * 1000.0) as i64);
    }
    parse_systemd_time(v, tz).unwrap_or(0)
}

/// `systemctl show --property=Id,NRestarts,StateChangeTimestamp,ActiveEnterTimestamp ...`:
/// blocks separated by blank lines, properties in any order.
/// Returns `Id → (restarts, state change ms, active enter ms)`.
pub fn parse_show(text: &str, tz: &TimeZone) -> HashMap<String, (u32, i64, i64)> {
    let mut out = HashMap::new();
    for block in text.split("\n\n") {
        let (mut id, mut restarts, mut changed, mut entered) = (String::new(), 0u32, 0i64, 0i64);
        for l in block.lines() {
            match l.split_once('=') {
                Some(("Id", v)) => id = v.trim().to_string(),
                Some(("NRestarts", v)) => restarts = v.trim().parse().unwrap_or(0),
                Some(("StateChangeTimestamp", v)) => changed = parse_timestamp(v, tz),
                Some(("ActiveEnterTimestamp", v)) => entered = parse_timestamp(v, tz),
                _ => {}
            }
        }
        if !id.is_empty() {
            out.insert(id, (restarts, changed, entered));
        }
    }
    out
}

/// `systemctl list-timers --all --output=json`: `next`/`last` are µs since the epoch
/// (null or 0 when none).
pub fn parse_timers(json: &str) -> Option<Vec<Timer>> {
    let v: Vec<Value> = serde_json::from_str(json).ok()?;
    let s = |o: &Value, k: &str| o.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let us = |o: &Value, k: &str| {
        o.get(k)
            .and_then(|x| x.as_i64().or_else(|| x.as_f64().map(|f| f as i64)))
            .filter(|&n| n > 0)
            .map_or(0, |n| n / 1000)
    };
    let mut t: Vec<Timer> = v
        .iter()
        .map(|o| Timer {
            name: s(o, "unit"),
            unit: s(o, "activates"),
            next: us(o, "next"),
            last: us(o, "last"),
        })
        .filter(|t| !t.name.is_empty())
        .collect();
    t.sort_by(|a, b| a.name.cmp(&b.name));
    Some(t)
}

/// Failed units first, then by name.
pub fn sort_units(u: &mut [Unit]) {
    u.sort_by(|a, b| {
        (a.active != "failed")
            .cmp(&(b.active != "failed"))
            .then_with(|| a.name.cmp(&b.name))
    });
}

/// Fill `restarts`/`since` from a parsed `systemctl show` map. A running unit's `since` is
/// when it last became active: `systemctl daemon-reload` bumps `StateChangeTimestamp` of
/// running (e.g. D-Bus activated) services without restarting them, which the flap
/// tracker would otherwise count as a restart. Other units keep the state-change time
/// (when they failed or stopped).
pub fn merge_show(units: &mut [Unit], show: &HashMap<String, (u32, i64, i64)>) {
    for u in units {
        if let Some(&(r, changed, entered)) = show.get(&u.name) {
            u.restarts = r;
            u.since = if u.sub == "running" && entered > 0 {
                entered
            } else {
                changed
            };
        }
    }
}

async fn show_batch(names: &[&str], tz: &TimeZone) -> HashMap<String, (u32, i64, i64)> {
    let mut args = vec![
        "show",
        "--property=Id,NRestarts,StateChangeTimestamp,ActiveEnterTimestamp",
        "--timestamp=unix",
    ];
    args.extend_from_slice(names);
    if let Outcome::Ok(out) = exec(TIMEOUT, "systemctl", &args, &[]).await {
        return parse_show(&out, tz);
    }
    // Older systemd without `--timestamp=`: default human format.
    args.remove(2);
    match exec(TIMEOUT, "systemctl", &args, &[]).await {
        Outcome::Ok(out) => parse_show(&out, tz),
        _ => HashMap::new(),
    }
}

pub async fn sample() -> Outcome<(Vec<Unit>, Vec<Timer>)> {
    let list = match exec(
        TIMEOUT,
        "systemctl",
        &[
            "list-units",
            "--type=service",
            "--all",
            "--output=json",
            "--no-pager",
        ],
        &[],
    )
    .await
    {
        Outcome::Ok(s) => s,
        o => return o.map(|_| unreachable!()),
    };
    let mut units = match parse_list_units(&list) {
        Some(u) => u,
        None => {
            let args = [
                "list-units",
                "--type=service",
                "--all",
                "--no-legend",
                "--no-pager",
                "--full",
            ];
            match exec(TIMEOUT, "systemctl", &args, &[]).await {
                Outcome::Ok(s) => parse_list_units_text(&s),
                o => return o.map(|_| unreachable!()),
            }
        }
    };
    if units.is_empty() {
        return Outcome::Error("systemctl: no units listed".into());
    }
    let tz = TimeZone::system();
    let names: Vec<&str> = units.iter().map(|u| u.name.as_str()).collect();
    let mut show = HashMap::new();
    for c in names.chunks(CHUNK) {
        show.extend(show_batch(c, &tz).await);
    }
    merge_show(&mut units, &show);
    sort_units(&mut units);
    let timers = match exec(
        TIMEOUT,
        "systemctl",
        &["list-timers", "--all", "--output=json", "--no-pager"],
        &[],
    )
    .await
    {
        Outcome::Ok(s) => parse_timers(&s).unwrap_or_default(),
        _ => Vec::new(),
    };
    Outcome::Ok((units, timers))
}
