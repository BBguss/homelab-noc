//! Incident timeline: what else happened around one alert.
use crate::alert::AckView;
use crate::alertlog::{AlertRec, End, Episode};
use crate::event::{Event, Fields};
use crate::severity::Severity;
use serde::Serialize;
use std::collections::HashMap;

pub const BEFORE_MS: i64 = 10 * 60_000;
pub const AFTER_MS: i64 = 5 * 60_000;
pub const MAX_ITEMS: usize = 300;
/// How far `ts` may be from the episode it names.
const MATCH_MS: i64 = 60_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ItemKind {
    Alert,
    Event,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Item {
    pub ts: i64,
    pub kind: ItemKind,
    /// Alert id for `alert`, event id for `event`.
    pub id: String,
    pub host: String,
    pub sev: Severity,
    /// The event code (`alert.raised`, `ssh.login_ok`); the client translates it with `params`.
    pub code: String,
    pub params: Fields,
    pub msg: String,
    /// `alert` only: the alert's own code and params.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub alert_code: String,
    #[serde(skip_serializing_if = "Fields::is_empty")]
    pub alert_params: Fields,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub maintenance: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Subject {
    pub id: String,
    pub host: String,
    pub code: String,
    pub params: Fields,
    pub title: String,
    pub detail: String,
    pub sev: Severity,
    pub since: i64,
    /// When it cleared; absent while active, or when that is unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cleared: Option<i64>,
    pub active: bool,
    /// The acknowledgement that holds now, if the alert is active.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ack: Option<AckView>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Incident {
    pub alert: Subject,
    pub from: i64,
    pub to: i64,
    pub items: Vec<Item>,
    /// More than `MAX_ITEMS` happened: the least severe, farthest from the raise were left out.
    pub truncated: bool,
}

/// The episode of alert `id` that `ts` points into (its raise, its clear or in between).
pub fn find<'a>(eps: &'a [Episode], id: &str, ts: i64, now: i64) -> Option<&'a Episode> {
    let far = |e: &Episode| (e.start - ts).max(ts - e.end_or(now)).max(0);
    eps.iter()
        .filter(|e| e.id == id && far(e) <= MATCH_MS)
        .min_by_key(|e| (far(e), (e.start - ts).abs()))
}

/// The period shown for `e`.
pub fn window(e: &Episode, now: i64) -> (i64, i64) {
    let to = match e.end {
        End::Active => now,
        _ => (e.end_or(now) + AFTER_MS).min(now),
    };
    (e.start - BEFORE_MS, to.max(e.start))
}

/// Collects the timeline with bounded memory, however many events are offered.
pub struct Timeline {
    alert: Subject,
    from: i64,
    to: i64,
    /// By event id: the newest version of a repeated event wins.
    events: HashMap<String, Item>,
    alerts: Vec<Item>,
    truncated: bool,
}

/// Smaller = kept first.
fn rank(i: &Item, host: &str, raise: i64) -> (u8, u8, i64) {
    let kind = match (i.kind, i.host == host) {
        (ItemKind::Alert, true) => 0,
        (ItemKind::Alert, false) => 1,
        (ItemKind::Event, _) => 2,
    };
    (kind, 3 - i.sev as u8, (i.ts - raise).abs())
}

fn keep_best(v: &mut Vec<Item>, n: usize, host: &str, raise: i64) -> bool {
    if v.len() <= n {
        return false;
    }
    v.sort_by_cached_key(|i| rank(i, host, raise));
    v.truncate(n);
    true
}

impl Timeline {
    pub fn new(e: &Episode, now: i64) -> Timeline {
        let (from, to) = window(e, now);
        Timeline {
            alert: Subject {
                id: e.id.clone(),
                host: e.host.clone(),
                code: e.code.clone(),
                params: e.params.clone(),
                title: e.title.clone(),
                detail: e.detail.clone(),
                sev: e.sev,
                since: e.start,
                cleared: e.cleared_at(),
                active: e.end == End::Active,
                ack: None,
            },
            from,
            to,
            events: HashMap::new(),
            alerts: Vec::new(),
            truncated: false,
        }
    }

    pub fn set_ack(&mut self, ack: Option<AckView>) {
        self.alert.ack = ack;
    }

    pub fn window(&self) -> (i64, i64) {
        (self.from, self.to)
    }

    pub fn alert(&mut self, r: &AlertRec) {
        if r.ts < self.from || r.ts > self.to {
            return;
        }
        let mut params = r.params.clone();
        if let Some(ms) = r.active_ms {
            params.insert("active_ms".into(), ms.to_string());
        }
        self.alerts.push(Item {
            ts: r.ts,
            kind: ItemKind::Alert,
            id: r.id.clone(),
            host: r.host.clone(),
            sev: r.sev,
            code: r.step.code().into(),
            params,
            msg: r.msg.clone(),
            alert_code: r.code.clone(),
            alert_params: r.alert_params.clone(),
            maintenance: r.maintenance,
        });
    }

    /// Offer an event of the alert's host (`alert.*` events and other hosts are ignored).
    pub fn event(&mut self, ev: Event) {
        let code = ev.code.unwrap_or_default();
        if ev.host != self.alert.host
            || ev.ts < self.from
            || ev.ts > self.to
            || code.starts_with("alert.")
        {
            return;
        }
        let mut params = ev.fields;
        params.extend(ev.params);
        let item = Item {
            ts: ev.ts,
            kind: ItemKind::Event,
            id: ev.id.clone(),
            host: ev.host,
            sev: ev.sev,
            code,
            params,
            msg: ev.msg,
            alert_code: String::new(),
            alert_params: Fields::new(),
            maintenance: false,
        };
        self.events.insert(ev.id, item);
        if self.events.len() > 4 * MAX_ITEMS {
            let mut v: Vec<Item> = std::mem::take(&mut self.events).into_values().collect();
            keep_best(&mut v, 2 * MAX_ITEMS, &self.alert.host, self.alert.since);
            self.truncated = true;
            self.events = v.into_iter().map(|i| (i.id.clone(), i)).collect();
        }
    }

    /// The alert's host first, each part oldest first.
    pub fn finish(self) -> Incident {
        let mut items = self.alerts;
        items.extend(self.events.into_values());
        let cut = keep_best(&mut items, MAX_ITEMS, &self.alert.host, self.alert.since);
        let host = &self.alert.host;
        items.sort_by(|a, b| (a.host != *host, a.ts, &a.id).cmp(&(b.host != *host, b.ts, &b.id)));
        Incident {
            from: self.from,
            to: self.to,
            items,
            truncated: self.truncated || cut,
            alert: self.alert,
        }
    }
}
