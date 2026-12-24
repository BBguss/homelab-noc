//! Estimate how many alerts of a past log would still be raised under the current rules.
//!
//!     cargo run -p noc-domain --example replay_alerts -- /var/lib/noc/events-*.jsonl
//!
//! Reads (never writes) the hub's day files and replays every old `alert.raised` ..
//! `alert.cleared` episode against today's timing rules.
//!
//! What it cannot know, because the log holds alerts and not the readings behind them:
//! - how long a value was really above its limit: an old episode also contains the time the
//!   value hovered just below it, so the count for temperature and load is an upper bound;
//! - conditions the old rules never raised;
//! - what the multi-target internet and DNS probes would have said: only the third failed run
//!   is modelled, so the count for `reach-*` is an upper bound too;
//! - planned maintenance, and rules that did not exist yet.
use noc_domain::alert::{
    DOWN_AFTER_MS, LATE_AFTER_MS, RECUR_QUIET_MS, RECUR_RETURNS, RECUR_WINDOW_MS, SHARED_SETTLE_MS,
    SHARED_WINDOW_MS, SILENCE_MIN_MS, START_GRACE_MS, TEMP_CLEAR_MS, often, share_window_ms,
    sustain_ms,
};
use noc_domain::event::Event;
use noc_domain::severity::Severity;
use std::collections::{BTreeMap, BTreeSet};

const MIN: i64 = 60_000;
/// Probes run every 30 s and now need one more failed run.
const REACH_EXTRA_MS: i64 = 30_000;

#[derive(Clone, Debug)]
struct Episode {
    from: i64,
    to: i64,
    /// When it was (or became) critical.
    crit: Option<i64>,
}

/// `temp-*`, `flap-*`, ... so names of services and people stay out of the table.
fn family(id: &str) -> String {
    let key = id.split_once('/').map_or(id, |(_, k)| k);
    for p in [
        "reach-tcp",
        "reach-",
        "temp-",
        "flap-",
        "pm2-",
        "ctr-",
        "sshfail-",
        "webaccess-",
        "smart-",
        "mount-",
        "capacity-",
        "raid-",
        "backup-",
        "cert-",
        "ups-",
        "zpool-",
    ] {
        if key.starts_with(p)
            && !matches!(
                key,
                "reach-internet" | "reach-gateway" | "reach-dns" | "temp-cpu"
            )
        {
            return format!("{p}*");
        }
    }
    key.to_string()
}

/// Alerts that keep coming back stay up; returns the episodes that are left.
fn recur(list: &[Episode]) -> Vec<Episode> {
    let mut out: Vec<Episode> = Vec::new();
    let mut raises: Vec<i64> = Vec::new();
    let mut held = false;
    for e in list {
        if held
            && let Some(last) = out.last_mut()
            && e.from - last.to < RECUR_QUIET_MS
        {
            last.to = last.to.max(e.to);
            continue;
        }
        raises.push(e.from);
        let recent = raises
            .iter()
            .filter(|t| e.from - **t < RECUR_WINDOW_MS)
            .count();
        held = recent > RECUR_RETURNS;
        out.push(e.clone());
    }
    out
}

/// When spells that are too short by themselves add up to an alert, from `after` on.
fn adds_up(key: &str, spells: &[(i64, i64)], after: i64) -> Option<Episode> {
    let n = spells.partition_point(|s| s.1 <= after);
    for (i, (from, to)) in spells.iter().enumerate().skip(n) {
        let mut near = spells[..=i].to_vec();
        near.retain(|s| from - s.1 < share_window_ms(key));
        let mut t = (*from).max(after);
        while t <= *to {
            if often(key, &near, t) {
                return Some(Episode {
                    from: t,
                    to: *to,
                    crit: None,
                });
            }
            t += 1000;
        }
    }
    None
}

/// Raise what `kept` misses because every spell was cut short; it stays up until the share
/// of the window falls under a half (modelled as half a window after the last spell).
fn add_shares(key: &str, spells: &[(i64, i64)], kept: &mut Vec<Episode>) -> usize {
    let (mut after, mut n) = (0, 0);
    while let Some(mut e) = adds_up(key, spells, after) {
        let hold = share_window_ms(key) / 2;
        for s in spells.iter().filter(|s| s.0 >= e.from) {
            if s.0 - e.to < hold {
                e.to = e.to.max(s.1);
            }
        }
        e.to += hold;
        after = e.to;
        // Already up, or it takes over what would have been raised meanwhile.
        if kept.iter().any(|k| k.from <= e.from && k.to >= e.from) {
            continue;
        }
        kept.retain(|k| k.from < e.from || k.from > e.to);
        kept.push(e);
        n += 1;
    }
    kept.sort_by_key(|e| e.from);
    n
}

fn main() {
    let mut events: BTreeMap<String, Event> = BTreeMap::new();
    let mut bad = 0;
    for path in std::env::args().skip(1) {
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("{path}: {e}");
                continue;
            }
        };
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            match serde_json::from_str::<Event>(line) {
                Ok(e) => drop(events.insert(e.id.clone(), e)),
                Err(_) => bad += 1,
            }
        }
    }
    let mut events: Vec<Event> = events.into_values().collect();
    events.sort_by_key(|e| e.ts);
    let Some(end) = events.iter().map(|e| e.ts).max() else {
        eprintln!("usage: replay_alerts <events-YYYY-MM-DD.jsonl>...");
        return;
    };

    // Old episodes per alert id.
    let mut old: BTreeMap<String, Vec<Episode>> = BTreeMap::new();
    let mut open: BTreeMap<String, Episode> = BTreeMap::new();
    let mut first_seen: BTreeMap<String, i64> = BTreeMap::new();
    let mut starts: Vec<i64> = Vec::new();
    let mut hub = String::new();
    let mut raised_before_log = 0;
    for e in &events {
        first_seen.entry(e.host.clone()).or_insert(e.ts);
        let code = e.code.as_deref().unwrap_or("");
        if code == "hub.started" {
            starts.push(e.ts);
            hub = e.host.clone();
        }
        let Some(id) = e.fields.get("alert").cloned() else {
            continue;
        };
        match code {
            "alert.raised" => {
                let crit = (e.sev == Severity::Crit).then_some(e.ts);
                open.insert(
                    id,
                    Episode {
                        from: e.ts,
                        to: end,
                        crit,
                    },
                );
            }
            "alert.escalated" => {
                if let Some(o) = open.get_mut(&id)
                    && e.sev == Severity::Crit
                {
                    o.crit.get_or_insert(e.ts);
                }
            }
            "alert.cleared" => match open.remove(&id) {
                Some(mut o) => {
                    o.to = e.ts;
                    old.entry(id).or_default().push(o);
                }
                None => raised_before_log += 1,
            },
            _ => {}
        }
    }
    for (id, o) in open {
        old.entry(id).or_default().push(o);
    }

    let mut new: BTreeMap<String, Vec<Episode>> = BTreeMap::new();
    let mut by_share = 0;
    // Everything but silent hosts: only the time an episode lasted matters.
    for (id, list) in old.iter().filter(|(id, _)| !id.ends_with("/stale")) {
        let key = id.split_once('/').map_or(id.as_str(), |(_, k)| k);
        let temp = key.starts_with("temp-") || key.ends_with("-temp");
        let mut kept: Vec<Episode> = Vec::new();
        for e in list {
            let need = if key.starts_with("reach-") {
                REACH_EXTRA_MS
            } else {
                sustain_ms(key, Severity::Warn)
            };
            let mut at = e.from + need;
            // Critical temperatures and the like never wait; a probe always does.
            if !key.starts_with("reach-")
                && let Some(c) = e.crit
            {
                at = at.min(c);
            }
            if at > e.to {
                continue;
            }
            match kept.last_mut() {
                Some(l) if temp && e.from - l.to < TEMP_CLEAR_MS => l.to = e.to,
                _ => kept.push(Episode {
                    from: at,
                    ..e.clone()
                }),
            }
        }
        if sustain_ms(key, Severity::Warn) > 0 || key.starts_with("reach-") {
            let spells: Vec<_> = list.iter().map(|e| (e.from, e.to)).collect();
            by_share += add_shares(key, &spells, &mut kept);
        }
        new.insert(id.clone(), kept);
    }

    // Silent hosts: (last seen, back again, host). The old rule raised after LATE_AFTER_MS.
    let mut silent: Vec<(i64, i64, String)> = old
        .iter()
        .filter_map(|(id, l)| Some((id.strip_suffix("/stale")?, l)))
        .flat_map(|(h, l)| {
            l.iter()
                .map(|e| (e.from - LATE_AFTER_MS, e.to, h.to_string()))
        })
        .filter(|(seen, back, _)| back - seen >= DOWN_AFTER_MS)
        .filter(|(seen, back, _)| {
            let due = seen + DOWN_AFTER_MS;
            !starts
                .iter()
                .any(|s| (*s..s + START_GRACE_MS).contains(&due) && *back < s + START_GRACE_MS)
        })
        .collect();
    silent.sort();
    let mut done = BTreeSet::new();
    let mut outages = Vec::new();
    // Which outage told about a host, for the "missed" list.
    let mut covered: BTreeMap<String, Vec<Episode>> = BTreeMap::new();
    for i in 0..silent.len() {
        if done.contains(&i) {
            continue;
        }
        let from = silent[i].0;
        let mut group: Vec<usize> = (i..silent.len())
            .filter(|j| {
                let s = &silent[*j];
                !done.contains(j) && s.2 != hub && s.0 - from <= SHARED_WINDOW_MS
            })
            .collect();
        let total = first_seen
            .iter()
            .filter(|(h, t)| **h != hub && !h.is_empty() && **t <= from)
            .count();
        if silent[i].2 == hub || group.len() < 2 || 2 * group.len() < total {
            let (seen, back, h) = silent[i].clone();
            done.insert(i);
            let at = seen + DOWN_AFTER_MS;
            new.entry(format!("{h}/stale")).or_default().push(Episode {
                from: at,
                to: back,
                crit: Some(at),
            });
            continue;
        }
        done.extend(&group);
        group.sort_by_key(|j| silent[*j].1);
        let at = group.iter().map(|j| silent[*j].0).max().unwrap_or(from) + DOWN_AFTER_MS;
        let mut to = at;
        for (n, j) in group.iter().enumerate() {
            let (_, back, h) = &silent[*j];
            if n > 0 && back - to >= SHARED_SETTLE_MS {
                // The others are back; this one is on its own now.
                let own = to + SHARED_SETTLE_MS;
                new.entry(format!("{h}/stale")).or_default().push(Episode {
                    from: own,
                    to: *back,
                    crit: Some(own),
                });
            } else {
                to = to.max(*back);
            }
            covered.entry(h.clone()).or_default().push(Episode {
                from: at,
                to: to.max(at),
                crit: None,
            });
        }
        outages.push(Episode {
            from: at,
            to,
            crit: Some(at),
        });
    }
    // Agents that went silent again and again, each time too briefly. Shared outages and the
    // time after a hub start do not count.
    for (id, list) in &old {
        let Some(h) = id.strip_suffix("/stale") else {
            continue;
        };
        let spells: Vec<_> = list
            .iter()
            .map(|e| (e.from - LATE_AFTER_MS, e.to))
            .filter(|s| s.1 - s.0 >= SILENCE_MIN_MS)
            .filter(|s| {
                !outages.iter().any(|o| s.0 <= o.to && s.1 >= o.from)
                    && !starts
                        .iter()
                        .any(|t| (*t..t + START_GRACE_MS).contains(&s.1))
            })
            .collect();
        by_share += add_shares(
            "stale",
            &spells,
            new.entry(format!("{h}/stale")).or_default(),
        );
    }
    new.insert(format!("{hub}/outage"), outages);
    for l in new.values_mut() {
        l.sort_by_key(|e| e.from);
        *l = recur(l);
    }

    let mut table: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for (id, l) in &old {
        table.entry(family(id)).or_default().0 += l.len();
    }
    for (id, l) in &new {
        table.entry(family(id)).or_default().1 += l.len();
    }
    let mut rows: Vec<_> = table.into_iter().collect();
    rows.sort_by_key(|(_, (o, n))| std::cmp::Reverse((*o, *n)));
    println!("{:<18} {:>6} {:>6}", "alert", "old", "new");
    for (k, (o, n)) in &rows {
        println!("{k:<18} {o:>6} {n:>6}");
    }
    let sum = |f: fn(&(usize, usize)) -> usize| rows.iter().map(|(_, v)| f(v)).sum::<usize>();
    println!("{:<18} {:>6} {:>6}", "total", sum(|v| v.0), sum(|v| v.1));

    println!("raised for their share of the time: {by_share}");

    println!("\nold alerts longer than 5 minutes that would not be raised:");
    let mut missed = 0;
    for (id, l) in &old {
        let host = id.split_once('/').map_or("", |(h, _)| h);
        for e in l.iter().filter(|e| e.to - e.from > 5 * MIN) {
            let hit = |x: &Episode| x.from <= e.to && x.to >= e.from;
            let told = new.get(id).is_some_and(|n| n.iter().any(hit))
                || (id.ends_with("/stale") && covered.get(host).is_some_and(|n| n.iter().any(hit)));
            if !told {
                missed += 1;
                println!("  {id}: {} min from {}", (e.to - e.from) / MIN, e.from);
            }
        }
    }
    if missed == 0 {
        println!("  none");
    }
    println!(
        "\n{} hub starts; {raised_before_log} alerts were raised before the log begins; {bad} unreadable lines",
        starts.len()
    );
    println!(
        "Estimate from alert times only: the log has no readings, so temperature, load and \
         reach counts are upper bounds."
    );
}
