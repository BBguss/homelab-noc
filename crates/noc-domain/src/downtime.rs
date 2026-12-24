//! When hosts were down, according to one alert: their own `host.down`, or the shared
//! outage (`hub.link`) in which hosts leave and come back one by one.
use crate::alert::Alert;
use crate::alertlog::{AlertRec, Episode};
use crate::event::Fields;

/// An alert is raised at most this long after the host was last heard; an older `last_seen`
/// says more about the hub having been off than about the host.
const MAX_LEAD_MS: i64 = 3_600_000;

/// What the log says about an episode between its raise and its clear.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Trail {
    /// Params of a shared outage from a moment on (raise and updates), oldest first.
    steps: Vec<(i64, Fields)>,
    /// Rounds of a recurring alert, oldest first. Between them the alert was quiet.
    rounds: Vec<Round>,
}

#[derive(Clone, Debug, PartialEq)]
struct Round {
    start: i64,
    /// `None`: not known to be over.
    end: Option<i64>,
    params: Fields,
}

impl Trail {
    pub(crate) fn step(&mut self, r: &AlertRec) {
        if r.code == "hub.link" {
            self.steps.push((r.ts, r.alert_params.clone()));
        }
    }

    /// `alert.suppressed` of a recurring alert: logged when a round starts and when it ends.
    pub(crate) fn round(&mut self, r: &AlertRec) {
        if is_down(&r.code, &r.id) {
            self.add(r.ts, r.active_ms.map(|ms| r.ts + ms), &r.alert_params);
        }
    }

    /// The round an active alert is in, or was last in.
    pub(crate) fn current(&mut self, a: &Alert) {
        let ms = |k: &str| a.params.get(k)?.parse::<i64>().ok();
        if let (true, Some(start)) = (is_down(&a.code, &a.id), ms("round")) {
            self.add(start, ms("quiet_since"), &a.params);
        }
    }

    fn add(&mut self, start: i64, end: Option<i64>, params: &Fields) {
        match self.rounds.iter_mut().find(|x| x.start == start) {
            Some(x) => x.end = x.end.or(end),
            None => self.rounds.push(Round {
                start,
                end,
                params: params.clone(),
            }),
        }
    }
}

/// Whether the alert is about hosts being down. Older logs have no code.
pub fn is_down(code: &str, id: &str) -> bool {
    matches!(code, "host.down" | "hub.link") || (code.is_empty() && id.ends_with("/stale"))
}

fn list<'a>(p: &'a Fields, key: &str) -> impl Iterator<Item = &'a str> {
    p.get(key)
        .into_iter()
        .flat_map(|s| s.split(','))
        .map(str::trim)
}

/// When the silence reported at `ts` began: the host's own `last_seen` (a list in the order
/// of `hosts` for a shared outage), else `ts`.
fn silent_since(p: &Fields, host: &str, ts: i64) -> i64 {
    let at = if p.contains_key("hosts") {
        list(p, "hosts").position(|h| h == host)
    } else {
        Some(0)
    };
    at.and_then(|i| list(p, "last_seen").nth(i)?.parse::<i64>().ok())
        .filter(|&t| t > 0)
        .map_or(ts, |t| t.max(ts - MAX_LEAD_MS))
}

/// Hosts down in this state of a shared outage. Without `missing`: all of them.
fn missing(p: &Fields) -> Vec<&str> {
    let key = if p.contains_key("missing") {
        "missing"
    } else {
        "hosts"
    };
    list(p, key).filter(|h| !h.is_empty()).collect()
}

/// `(host, from, to)` for every stretch a host was down in `e`; they may overlap.
pub fn spans(e: &Episode, now: i64) -> Vec<(&str, i64, i64)> {
    if !is_down(&e.code, &e.id) {
        return Vec::new();
    }
    let end = e.end_or(now);
    let mut out: Vec<(&str, i64, i64)> = Vec::new();
    if e.code == "hub.link" {
        let mut steps: Vec<(i64, &Fields)> = e.trail.steps.iter().map(|(t, p)| (*t, p)).collect();
        match steps.first_mut() {
            // The raise is not in the log: the first known state stands for what came before.
            Some(first) => first.0 = e.start,
            None => steps.push((e.start, &e.params)),
        }
        // Index in `out` of the hosts that are down.
        let mut open: Vec<usize> = Vec::new();
        for (ts, p) in steps {
            let down = missing(p);
            open.retain(|&i| {
                let still = down.contains(&out[i].0);
                if !still {
                    out[i].2 = ts;
                }
                still
            });
            for h in down {
                if open.iter().any(|&i| out[i].0 == h) {
                    continue;
                }
                let since = silent_since(p, h, ts);
                // Down again: the list still has when it was last seen the first time.
                let again = out.iter().any(|s| s.0 == h && since <= s.2);
                open.push(out.len());
                out.push((h, if again { ts } else { since }, end));
            }
        }
    } else {
        let since = if e.trail.rounds.is_empty() {
            // The params of a recurring alert are those of its newest round.
            silent_since(&e.params, &e.host, e.start).min(e.start)
        } else {
            e.start - MAX_LEAD_MS // each round has its own
        };
        out.push((&e.host, since, end));
    }
    if !e.trail.rounds.is_empty() {
        out = in_rounds(&out, &e.trail.rounds, end);
    } else if let Some(ms) = e.true_ms {
        // Recurring, but its rounds are not in the log: only the total is known.
        for s in &mut out {
            s.2 = s.2.min(e.start + ms);
        }
    }
    out.retain(|s| s.2 > s.1);
    out
}

/// Cut `spans` to the rounds of a recurring alert.
fn in_rounds<'a>(
    spans: &[(&'a str, i64, i64)],
    rounds: &[Round],
    end: i64,
) -> Vec<(&'a str, i64, i64)> {
    let mut out = Vec::new();
    for (i, r) in rounds.iter().enumerate() {
        let next = rounds.get(i + 1).map_or(end, |n| n.start);
        let to = r.end.unwrap_or(next).min(end);
        out.extend(spans.iter().map(|&(h, a, b)| {
            let from = silent_since(&r.params, h, r.start);
            (h, a.max(from), b.min(to))
        }));
    }
    out
}
