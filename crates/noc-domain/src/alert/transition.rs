use super::Alert;
use crate::classify::codes;
use crate::event::{Event, Fields};
use crate::severity::{Category, Severity};
use crate::timefmt::{clock, fmt_dur, rfc3339};
use jiff::tz::TimeZone;
use std::cmp::Ordering;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransitionKind {
    Raised,
    Escalated,
    Deescalated,
    Updated,
    Cleared,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Transition {
    pub kind: TransitionKind,
    /// The new alert, or the cleared one.
    pub alert: Alert,
    /// The previous alert (Escalated, Deescalated, Updated).
    pub prev: Option<Alert>,
}

/// Severity descending, then `since` ascending.
pub fn alert_order(a: &Alert, b: &Alert) -> Ordering {
    b.sev.cmp(&a.sev).then(a.since.cmp(&b.since))
}

/// Port of Go `alertEvent` plus the message formats in `evalAlerts`.
pub fn transition_event(t: &Transition, now_ms: i64, tz: &TimeZone) -> Event {
    let a = &t.alert;
    let mut fields = Fields::new();
    fields.insert("alert".into(), a.id.clone());
    if !a.code.is_empty() {
        fields.insert("acode".into(), a.code.clone());
    }
    // Worth telling although nothing was raised: a recurring alert that lasts (`1`) or is back
    // (`again`), a shared outage that took more hosts (`grew`).
    let mut params = a.params.clone();
    if let Some(why) = params.remove("persist") {
        fields.insert("persist".into(), why);
    }
    // Bookkeeping of a recurring alert (see `Tracker`).
    let true_ms = params.remove("true_ms");
    for own in super::suppress::BOOKKEEPING {
        params.remove(own);
    }
    for own in ["from_sev", "to_sev", "prev_detail"] {
        params.remove(own);
    }
    params.insert("title".into(), a.title.clone());
    params.insert("detail".into(), a.detail.clone());
    let prev_sev = t.prev.as_ref().map(|p| p.sev).unwrap_or(a.sev);
    let (sev, state, code, msg) = match t.kind {
        TransitionKind::Raised => (
            a.sev,
            "raised",
            codes::ALERT_RAISED,
            format!("RAISED {} — {}", a.title, a.detail),
        ),
        TransitionKind::Escalated | TransitionKind::Deescalated => {
            let (verb, state, code) = if t.kind == TransitionKind::Escalated {
                ("ESCALATED", "escalated", codes::ALERT_ESCALATED)
            } else {
                ("DEESCALATED", "deescalated", codes::ALERT_DEESCALATED)
            };
            params.insert("from_sev".into(), prev_sev.as_str().into());
            params.insert("to_sev".into(), a.sev.as_str().into());
            (
                a.sev,
                state,
                code,
                format!(
                    "{verb} {} — {} ({} → {})",
                    a.title,
                    a.detail,
                    prev_sev.as_str(),
                    a.sev.as_str()
                ),
            )
        }
        TransitionKind::Updated => {
            let prev_detail = t.prev.as_ref().map(|p| p.detail.as_str()).unwrap_or("");
            params.insert("prev_detail".into(), prev_detail.into());
            (
                a.sev,
                "updated",
                codes::ALERT_UPDATED,
                format!(
                    "UPDATED {} — {} (previously: {prev_detail})",
                    a.title, a.detail
                ),
            )
        }
        TransitionKind::Cleared => {
            let active = now_ms - a.since;
            fields.insert("active_ms".into(), active.to_string());
            // A recurring alert was held through quiet times; this is how long it was real.
            if let Some(ms) = true_ms {
                fields.insert("true_ms".into(), ms);
            }
            fields.insert("since".into(), rfc3339(a.since, tz));
            fields.insert("last_sev".into(), a.sev.as_str().into());
            (
                Severity::Notice,
                "recovered",
                codes::ALERT_CLEARED,
                format!(
                    "CLEARED {} — {} · active {} (since {})",
                    a.title,
                    a.detail,
                    fmt_dur(active),
                    clock(a.since, tz)
                ),
            )
        }
    };
    fields.insert("state".into(), state.into());
    Event {
        id: format!("alert-{}-{now_ms}000000", a.id),
        ts: now_ms,
        last: now_ms,
        count: 1,
        host: a.host.clone(),
        cat: Category::Alert,
        sev,
        msg,
        fields,
        code: Some(code.into()),
        params,
    }
}
