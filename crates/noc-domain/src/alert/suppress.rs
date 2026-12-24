//! History of conditions that were seen but not raised: one low-severity `alert.suppressed`
//! event per alert id and reason, folded while the condition keeps coming back. Rounds of a
//! recurring alert are not folded.
use super::Alert;
use crate::classify::codes;
use crate::event::{Event, Fields};
use crate::severity::{Category, Severity};
use crate::timefmt::go_dur;
use std::collections::BTreeMap;

/// Episodes closer together than this share one event, up to [`FOLD_MAX_MS`].
const FOLD_GAP_MS: i64 = 60 * 60_000;
const FOLD_MAX_MS: i64 = 6 * 60 * 60_000;
/// What the tracker keeps in an alert's params only to survive a hub restart.
pub(super) const BOOKKEEPING: [&str; 5] = ["true_ms", "round", "again", "told", "grown"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Reason {
    /// Over before it lasted long enough.
    Short,
    /// The host was down as part of a shared outage.
    Outage,
    /// The hub had just started.
    Grace,
    /// Another round of an alert that is already raised as recurring.
    Recurring,
    /// The host is in planned maintenance.
    Maintenance,
}

impl Reason {
    fn as_str(self) -> &'static str {
        match self {
            Reason::Short => "short",
            Reason::Outage => "outage",
            Reason::Grace => "grace",
            Reason::Recurring => "recurring",
            Reason::Maintenance => "maintenance",
        }
    }
    fn text(self) -> &'static str {
        match self {
            Reason::Short => "too short to alert",
            Reason::Outage => "part of a shared outage",
            Reason::Grace => "hub had just started",
            Reason::Recurring => "already raised as recurring",
            Reason::Maintenance => "host in maintenance",
        }
    }
}

#[derive(Clone, Debug)]
struct Fold {
    first: i64,
    last: i64,
    n: u32,
    last_ms: i64,
    total_ms: i64,
    max_ms: i64,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Notes {
    folds: BTreeMap<(String, Reason), Fold>,
}

impl Notes {
    /// One episode of `a` that lasted `ms`. `open` = it is still going on (its end is
    /// reported by a later call with `open` false, which does not count again).
    pub(super) fn episode(
        &mut self,
        a: &Alert,
        reason: Reason,
        ms: i64,
        phase: Phase,
        maintenance: bool,
        now: i64,
    ) -> Event {
        let key = (a.id.clone(), reason);
        let ms = ms.max(0);
        self.folds
            .retain(|k, f| *k == key || now - f.last <= FOLD_GAP_MS);
        if self.folds.get(&key).is_some_and(|f| {
            phase != Phase::End && (now - f.last > FOLD_GAP_MS || now - f.first > FOLD_MAX_MS)
        }) {
            self.folds.remove(&key);
        }
        let f = self.folds.entry(key).or_insert(Fold {
            first: now,
            last: now,
            n: 0,
            last_ms: 0,
            total_ms: 0,
            max_ms: 0,
        });
        f.last = now;
        if phase != Phase::End || f.n == 0 {
            f.n += 1;
        }
        f.last_ms = ms;
        f.total_ms += ms;
        f.max_ms = f.max_ms.max(ms);
        event(a, reason, phase, f, maintenance)
    }

    /// One round of an alert that is already raised as recurring, from its start (`end` None)
    /// or when it is over. Never folded: every round keeps its own start and length.
    pub(super) fn round(a: &Alert, start: i64, end: Option<i64>, now: i64) -> Event {
        let ms = end.map_or(0, |t| (t - start).max(0));
        let f = Fold {
            first: start,
            last: end.unwrap_or(now),
            n: 1,
            last_ms: ms,
            total_ms: ms,
            max_ms: ms,
        };
        let phase = if end.is_some() {
            Phase::Whole
        } else {
            Phase::Start
        };
        let mut ev = event(a, Reason::Recurring, phase, &f, false);
        if end.is_some() {
            ev.fields.insert("active_ms".into(), ms.to_string());
        }
        ev
    }

    pub(super) fn forget(&mut self, host: &str) {
        self.folds
            .retain(|(id, _), _| id.split_once('/').is_none_or(|(h, _)| h != host));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Phase {
    /// The condition started and is still going on.
    Start,
    /// The end of an episode reported before with `Start`.
    End,
    /// Start and end in one.
    Whole,
}

fn event(a: &Alert, reason: Reason, phase: Phase, f: &Fold, maintenance: bool) -> Event {
    let mut fields = Fields::new();
    fields.insert("alert".into(), a.id.clone());
    if !a.code.is_empty() {
        fields.insert("acode".into(), a.code.clone());
    }
    fields.insert("reason".into(), reason.as_str().into());
    if maintenance {
        fields.insert("maintenance".into(), "1".into());
    }
    let mut params = a.params.clone();
    for own in BOOKKEEPING {
        params.remove(own);
    }
    for (k, v) in [
        ("title", a.title.clone()),
        ("detail", a.detail.clone()),
        ("reason", reason.as_str().to_string()),
        ("asev", a.sev.as_str().to_string()),
        ("times", f.n.to_string()),
        ("last_ms", f.last_ms.to_string()),
        ("total_ms", f.total_ms.to_string()),
        ("max_ms", f.max_ms.to_string()),
    ] {
        params.insert(k.into(), v);
    }
    let dur = |ms: i64| go_dur(ms / 1000 * 1000);
    let how_long = match (phase, f.n) {
        (Phase::Start, _) => "still going on".to_string(),
        (_, 1) => format!("lasted {}", dur(f.last_ms)),
        (_, n) => format!(
            "{n} times, last {}, longest {}",
            dur(f.last_ms),
            dur(f.max_ms)
        ),
    };
    Event {
        id: format!("suppressed-{}-{}-{}000000", reason.as_str(), a.id, f.first),
        ts: f.first,
        last: f.last,
        count: f.n,
        host: a.host.clone(),
        cat: Category::Alert,
        sev: Severity::Info,
        msg: format!(
            "NOT RAISED {} — {} · {how_long} ({})",
            a.title,
            a.detail,
            reason.text()
        ),
        fields,
        code: Some(codes::ALERT_SUPPRESSED.into()),
        params,
    }
}
