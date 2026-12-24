//! What happened in a period (a calendar day, or the last 24 h): what broke, what recovered,
//! what still needs action, which hosts were quiet.
use crate::alert::AlertOut;
use crate::alertlog::{AlertRec, Episode, episodes};
use crate::downtime::spans;
use crate::event::Fields;
use crate::severity::Severity;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostRow {
    pub host: String,
    /// How long the hub got nothing from the host (maintenance excluded).
    pub down_ms: i64,
    pub raised: u32,
    pub cleared: u32,
}

/// One alert id; its repeats in the period are folded into `times`.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Item {
    pub id: String,
    pub host: String,
    pub code: String,
    pub params: Fields,
    pub title: String,
    pub detail: String,
    pub sev: Severity,
    /// `broke`: first raise in the period; `recovered`: last clear; `action`: active since.
    pub ts: i64,
    pub times: u32,
    /// `action` only: same as `ts`, named as on an alert in the snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<i64>,
    /// `recovered` only: how long it lasted, all its episodes together, without the quiet times
    /// of a recurring alert.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_ms: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
pub struct Report {
    /// `YYYY-MM-DD`; empty for a rolling period.
    pub day: String,
    pub hosts: Vec<HostRow>,
    pub broke: Vec<Item>,
    pub recovered: Vec<Item>,
    /// Active now, started before the end of the period, warn or worse, not acknowledged and
    /// not in maintenance. Worst first.
    pub action: Vec<Item>,
    /// Known hosts with nothing raised, cleared or active (warn or worse).
    pub quiet: Vec<String>,
}

pub struct Input<'a> {
    pub day: &'a str,
    /// The period, `[from, to)`.
    pub from: i64,
    pub to: i64,
    pub now: i64,
    /// Records from `from` until now (also past `to`: a later clear tells when an alert that
    /// was active through the period had started). Older ones of alerts about hosts being down
    /// make their down time exact; they do not count as raised or cleared.
    pub recs: &'a [AlertRec],
    /// Alerts active now.
    pub active: &'a [AlertOut],
    pub hosts: &'a BTreeSet<String>,
    pub maintenance: &'a BTreeSet<String>,
}

fn item(e: &Episode, ts: i64) -> Item {
    Item {
        id: e.id.clone(),
        host: e.host.clone(),
        code: e.code.clone(),
        params: e.params.clone(),
        title: e.title.clone(),
        detail: e.detail.clone(),
        sev: e.sev,
        ts,
        times: 1,
        since: None,
        active_ms: None,
    }
}

/// Total length of the union of `spans`.
fn union_ms(mut spans: Vec<(i64, i64)>) -> i64 {
    spans.sort_unstable();
    let (mut sum, mut end) = (0, i64::MIN);
    for (a, b) in spans {
        if b > end {
            sum += b - a.max(end);
            end = b;
        }
    }
    sum
}

fn worst_first(v: &mut [Item]) {
    v.sort_by(|a, b| {
        b.sev
            .cmp(&a.sev)
            .then(a.ts.cmp(&b.ts))
            .then_with(|| a.id.cmp(&b.id))
    });
}

pub fn build(i: &Input) -> Report {
    let to = i.to.min(i.now.saturating_add(1));
    let eps = episodes(i.recs, i.active.iter().map(|a| &a.alert));
    let inside = |t: i64| t >= i.from && t < to;

    let mut rows: BTreeMap<&str, HostRow> = i
        .hosts
        .iter()
        .map(|h| (h.as_str(), HostRow::default()))
        .collect();
    let mut down: BTreeMap<&str, Vec<(i64, i64)>> = BTreeMap::new();
    let mut busy: BTreeSet<&str> = BTreeSet::new();
    let mut broke: BTreeMap<&str, Item> = BTreeMap::new();
    let mut recovered: BTreeMap<&str, Item> = BTreeMap::new();
    // Still active when the period ended.
    let mut open: BTreeSet<&str> = BTreeSet::new();

    for e in eps.iter().filter(|e| e.overlaps(i.from, to, i.now)) {
        if e.maintenance {
            busy.insert(&e.host);
            continue;
        }
        if e.sev >= Severity::Warn {
            busy.insert(&e.host);
        }
        for (h, from, end) in spans(e, i.now) {
            let span = (from.max(i.from), end.min(to));
            if span.1 > span.0 {
                busy.insert(h);
                down.entry(h).or_default().push(span);
            }
        }
        if inside(e.start) {
            rows.entry(&e.host).or_default().raised += 1;
            busy.insert(&e.host);
            broke
                .entry(&e.id)
                .and_modify(|b| {
                    // Newest wording, worst severity, first time.
                    let (ts, times, sev) = (b.ts, b.times + 1, b.sev.max(e.sev));
                    *b = item(e, ts);
                    b.times = times;
                    b.sev = sev;
                })
                .or_insert_with(|| item(e, e.start));
        }
        match e.cleared_at().filter(|&t| inside(t)) {
            Some(end) => {
                rows.entry(&e.host).or_default().cleared += 1;
                busy.insert(&e.host);
                let ms = e.lasted().unwrap_or(0);
                recovered
                    .entry(&e.id)
                    .and_modify(|r| {
                        let (times, sev) = (r.times + 1, r.sev.max(e.sev));
                        let total = r.active_ms.unwrap_or(0) + ms;
                        *r = item(e, end);
                        r.times = times;
                        r.sev = sev;
                        r.active_ms = Some(total);
                    })
                    .or_insert_with(|| Item {
                        active_ms: Some(ms),
                        ..item(e, end)
                    });
            }
            None if e.end_or(i.now) > e.start => {
                open.insert(&e.id);
            }
            None => {}
        }
    }
    for (h, spans) in down {
        rows.entry(h).or_default().down_ms = union_ms(spans);
    }
    let mut action: Vec<Item> = i
        .active
        .iter()
        .filter(|a| {
            a.ack.is_none()
                && a.sev >= Severity::Warn
                && a.since < to
                && !i.maintenance.contains(&a.host)
        })
        .map(|a| Item {
            since: Some(a.since),
            ..item(&Episode::from_active(a), a.since)
        })
        .collect();
    let mut broke: Vec<Item> = broke.into_values().collect();
    let mut recovered: Vec<Item> = recovered
        .into_iter()
        .filter(|(id, _)| !open.contains(id))
        .map(|(_, r)| r)
        .collect();
    worst_first(&mut broke);
    worst_first(&mut recovered);
    worst_first(&mut action);
    Report {
        day: i.day.to_string(),
        quiet: i
            .hosts
            .iter()
            .filter(|h| !busy.contains(h.as_str()) && !i.maintenance.contains(*h))
            .cloned()
            .collect(),
        hosts: rows
            .into_iter()
            .map(|(h, r)| HostRow {
                host: h.to_string(),
                ..r
            })
            .collect(),
        broke,
        recovered,
        action,
    }
}
