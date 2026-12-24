//! Alert history read back from the event log: transitions as compact records, and the
//! episodes (raise to clear) they form. Shared by the noise score, the daily report and the
//! incident timeline.
use crate::alert::Alert;
use crate::classify::codes;
use crate::downtime::Trail;
use crate::event::{Event, Fields};
use crate::severity::Severity;
use jiff::ToSpan;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use std::collections::BTreeMap;

/// Prefix of the flat event fields that carry the alert's own params (`p.pct`).
const PARAM_PREFIX: &str = "p.";
/// Params a transition adds to the alert's own when both are in the event params.
const EVENT_PARAMS: [&str; 5] = ["title", "detail", "from_sev", "to_sev", "prev_detail"];
/// A condition the hub saw but did not raise.
const SUPPRESSED: &str = "alert.suppressed";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Raised,
    Escalated,
    Deescalated,
    Updated,
    Cleared,
    Acked,
    Unacked,
    /// Seen but not raised; not part of any episode.
    Suppressed,
}

impl Step {
    fn from_code(c: &str) -> Option<Step> {
        Some(match c {
            codes::ALERT_RAISED => Step::Raised,
            codes::ALERT_ESCALATED => Step::Escalated,
            codes::ALERT_DEESCALATED => Step::Deescalated,
            codes::ALERT_UPDATED => Step::Updated,
            codes::ALERT_CLEARED => Step::Cleared,
            codes::ALERT_ACKED => Step::Acked,
            codes::ALERT_UNACKED => Step::Unacked,
            SUPPRESSED => Step::Suppressed,
            _ => return None,
        })
    }

    /// The event code of the step (`alert.raised`).
    pub fn code(self) -> &'static str {
        match self {
            Step::Raised => codes::ALERT_RAISED,
            Step::Escalated => codes::ALERT_ESCALATED,
            Step::Deescalated => codes::ALERT_DEESCALATED,
            Step::Updated => codes::ALERT_UPDATED,
            Step::Cleared => codes::ALERT_CLEARED,
            Step::Acked => codes::ALERT_ACKED,
            Step::Unacked => codes::ALERT_UNACKED,
            Step::Suppressed => SUPPRESSED,
        }
    }
}

/// One `alert.*` event.
#[derive(Clone, Debug, PartialEq)]
pub struct AlertRec {
    pub step: Step,
    /// Id of the alert (`nas/disk`), not of the event.
    pub id: String,
    pub host: String,
    pub ts: i64,
    /// Severity of the event (a clear is a notice).
    pub sev: Severity,
    /// Severity of the alert: for a clear, the last one it had.
    pub alert_sev: Severity,
    /// The alert's own code and params; empty in logs of an older hub.
    pub code: String,
    pub alert_params: Fields,
    /// Params of the event itself (title, detail, mode, by, ...).
    pub params: Fields,
    pub msg: String,
    /// From raise to clear; for a round of a recurring alert, how long the round lasted.
    pub active_ms: Option<i64>,
    /// Clear of a recurring alert: how long the condition really held, quiet times left out.
    pub true_ms: Option<i64>,
    /// Logged but not raised, because the host was in maintenance.
    pub maintenance: bool,
}

impl AlertRec {
    pub fn from_event(ev: &Event) -> Option<AlertRec> {
        let step = Step::from_code(ev.code.as_deref()?)?;
        // Ack events carry the alert id in params, transitions in fields.
        let id = ev.fields.get("alert").or_else(|| ev.params.get("alert"))?;
        let code = ev.fields.get("acode").or_else(|| ev.fields.get("code"));
        let mut alert_params: Fields = ev
            .fields
            .iter()
            .filter_map(|(k, v)| Some((k.strip_prefix(PARAM_PREFIX)?.to_string(), v.clone())))
            .collect();
        if alert_params.is_empty() && code.is_some() {
            alert_params = ev.params.clone();
            alert_params.retain(|k, _| !EVENT_PARAMS.contains(&k.as_str()));
        }
        let ms = |k: &str| ev.fields.get(k)?.parse::<i64>().ok().filter(|&ms| ms >= 0);
        Some(AlertRec {
            step,
            id: id.clone(),
            host: ev.host.clone(),
            ts: ev.ts,
            sev: ev.sev,
            alert_sev: match ev.fields.get("last_sev").map(String::as_str) {
                Some("crit") => Severity::Crit,
                Some("warn") => Severity::Warn,
                Some("notice") => Severity::Notice,
                Some("info") => Severity::Info,
                _ => ev.sev,
            },
            code: code.cloned().unwrap_or_default(),
            alert_params,
            params: ev.params.clone(),
            msg: ev.msg.clone(),
            active_ms: ms("active_ms"),
            true_ms: ms("true_ms"),
            maintenance: ev.fields.get("maintenance").is_some_and(|m| m == "1"),
        })
    }

    pub fn title(&self) -> &str {
        self.params.get("title").map_or("", String::as_str)
    }

    pub fn detail(&self) -> &str {
        self.params.get("detail").map_or("", String::as_str)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Cleared(i64),
    Active,
    /// Neither cleared nor active any more (its host was removed): the end is unknown.
    Lost,
}

/// One alert from its raise to its clear.
#[derive(Clone, Debug, PartialEq)]
pub struct Episode {
    pub id: String,
    pub host: String,
    pub code: String,
    pub params: Fields,
    pub title: String,
    pub detail: String,
    /// Worst severity seen.
    pub sev: Severity,
    pub start: i64,
    pub end: End,
    pub maintenance: bool,
    /// See `AlertRec::true_ms`.
    pub true_ms: Option<i64>,
    pub trail: Trail,
}

impl Episode {
    fn open(r: &AlertRec, start: i64) -> Episode {
        Episode {
            id: r.id.clone(),
            host: r.host.clone(),
            code: r.code.clone(),
            params: r.alert_params.clone(),
            title: r.title().to_string(),
            detail: r.detail().to_string(),
            sev: r.alert_sev,
            start,
            end: End::Lost,
            maintenance: r.maintenance,
            true_ms: None,
            trail: Trail::default(),
        }
    }

    pub fn from_active(a: &Alert) -> Episode {
        Episode {
            id: a.id.clone(),
            host: a.host.clone(),
            code: a.code.clone(),
            params: a.params.clone(),
            title: a.title.clone(),
            detail: a.detail.clone(),
            sev: a.sev,
            start: a.since,
            end: End::Active,
            maintenance: false,
            true_ms: None,
            trail: Trail::default(),
        }
    }

    pub fn cleared_at(&self) -> Option<i64> {
        match self.end {
            End::Cleared(t) => Some(t),
            _ => None,
        }
    }

    /// How long the condition held, once it is over: the quiet times in which a recurring
    /// alert stayed raised do not count.
    pub fn lasted(&self) -> Option<i64> {
        let ms = self.cleared_at()? - self.start;
        Some(self.true_ms.map_or(ms, |t| t.min(ms)))
    }

    /// Last moment the alert is known to have been active, `now` while it still is.
    pub fn end_or(&self, now: i64) -> i64 {
        match self.end {
            End::Cleared(t) => t,
            End::Active => now.max(self.start),
            End::Lost => self.start,
        }
    }

    /// Whether any part of it lies in `[from, to)`.
    pub fn overlaps(&self, from: i64, to: i64, now: i64) -> bool {
        self.start < to && self.end_or(now) >= from
    }
}

/// Fold transitions (oldest first) into episodes, by start time. `active` = the alerts active
/// now. A clear without its raise (logged before the first record) opens at its own start.
pub fn episodes<'a>(
    recs: impl IntoIterator<Item = &'a AlertRec>,
    active: impl IntoIterator<Item = &'a Alert>,
) -> Vec<Episode> {
    let mut open: BTreeMap<&str, Episode> = BTreeMap::new();
    // Apart from `open`: the raise may be older than the log.
    let mut trails: BTreeMap<&str, Trail> = BTreeMap::new();
    let mut done = Vec::new();
    for r in recs {
        match r.step {
            Step::Raised => {
                let mut trail = Trail::default();
                trail.step(r);
                let old = trails.insert(&r.id, trail);
                if let Some(mut e) = open.insert(&r.id, Episode::open(r, r.ts)) {
                    e.trail = old.unwrap_or_default();
                    done.push(e); // never cleared: lost
                }
            }
            Step::Escalated | Step::Deescalated | Step::Updated => {
                trails.entry(&r.id).or_default().step(r);
                if let Some(e) = open.get_mut(r.id.as_str()) {
                    e.sev = e.sev.max(r.alert_sev);
                    e.title = r.title().to_string();
                    e.detail = r.detail().to_string();
                    if !r.code.is_empty() {
                        e.code = r.code.clone();
                        e.params = r.alert_params.clone();
                    }
                }
            }
            Step::Cleared => {
                let mut e = open.remove(r.id.as_str()).unwrap_or_else(|| {
                    Episode::open(r, r.ts.saturating_sub(r.active_ms.unwrap_or(0).max(0)))
                });
                e.end = End::Cleared(r.ts);
                e.true_ms = r.true_ms;
                e.trail = trails.remove(r.id.as_str()).unwrap_or_default();
                e.sev = e.sev.max(r.alert_sev);
                done.push(e);
            }
            Step::Suppressed => {
                if r.params.get("reason").is_some_and(|x| x == "recurring") {
                    trails.entry(&r.id).or_default().round(r);
                }
            }
            Step::Acked | Step::Unacked => {}
        }
    }
    for a in active {
        let mut e = Episode::from_active(a);
        e.trail = trails.remove(a.id.as_str()).unwrap_or_default();
        e.trail.current(a);
        if let Some(o) = open.remove(a.id.as_str()) {
            e.sev = e.sev.max(o.sev);
            e.start = e.start.min(o.start);
        }
        done.push(e);
    }
    done.extend(open.into_iter().map(|(id, mut e)| {
        e.trail = trails.remove(id).unwrap_or_default();
        e
    }));
    done.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.cmp(&b.id)));
    done
}

/// `[start, end)` of the calendar day `day` (`YYYY-MM-DD`) in `tz`, unix ms.
pub fn day_bounds(day: &str, tz: &TimeZone) -> Option<(i64, i64)> {
    if day.len() != 10 {
        return None;
    }
    let d: Date = day.parse().ok()?;
    let ms = |d: Date| Some(d.to_zoned(tz.clone()).ok()?.timestamp().as_millisecond());
    Some((ms(d)?, ms(d.checked_add(1.day()).ok()?)?))
}

/// Every calendar day touched by `[from, to]`, oldest first, at most `max` (the newest win).
pub fn days_between(from: i64, to: i64, max: usize, tz: &TimeZone) -> Vec<String> {
    let date = |ms: i64| {
        jiff::Timestamp::from_millisecond(ms)
            .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
            .to_zoned(tz.clone())
            .date()
    };
    let (first, mut d) = (date(from.min(to)), date(to));
    let mut out = Vec::new();
    while d >= first && out.len() < max {
        out.push(d.strftime("%Y-%m-%d").to_string());
        match d.yesterday() {
            Ok(y) => d = y,
            Err(_) => break,
        }
    }
    out.reverse();
    out
}
