//! Send policy: which alert transitions become messages, on which channel, and when. Pure: the
//! clock, zone and settings are passed in; the state is plain data persisted by the caller
//! (`notify-state.json`), so a hub restart neither re-notifies nor forgets a pending warn.
//!
//! Rules:
//! - crit RAISED/ESCALATED: sent at once to channels whose `min_sev` allows crit;
//! - below crit RAISED: held for `warn_delay_min`; sent only if the alert is still active then,
//!   nothing at all if it clears before;
//! - ESCALATED of an alert already sent: sent at once to channels whose `min_sev` allows it;
//! - CLEARED (with duration): only to channels that got the alert's RAISED/ESCALATED;
//! - UPDATED/DEESCALATED: never sent (they only refresh a pending warn), except a `persist`
//!   update: a recurring alert that lasts or a shared outage that grew is told like a raise.
//!   All other rounds of a recurring alert make no transition;
//! - a held warn of a snoozed alert, or of a host in maintenance, waits until that is over;
//! - quiet hours: non-crit sends are dropped and counted for the daily summary;
//! - dedupe by (channel, alert id, transition, ts); per channel at most `RATE_MAX` messages per
//!   `RATE_WINDOW_MS`, the rest dropped and reported once as "N suppressed".
use crate::config::{Settings, parse_hhmm};
use jiff::Timestamp;
use jiff::tz::TimeZone;
use noc_domain::classify::codes;
use noc_domain::event::{Event, Fields};
use noc_domain::report::Report;
use noc_domain::severity::Severity;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const RATE_MAX: usize = 20;
pub const RATE_WINDOW_MS: i64 = 10 * 60 * 1000;
const DAY_MS: i64 = 24 * 3600 * 1000;
const DEDUPE_KEEP: usize = 1000;
/// A daily summary missed by more than this (hub down) is skipped, not sent late.
const SUMMARY_GRACE_MIN: u32 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Raised,
    Escalated,
    Deescalated,
    Updated,
    Cleared,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Raised => "raised",
            Kind::Escalated => "escalated",
            Kind::Deescalated => "deescalated",
            Kind::Updated => "updated",
            Kind::Cleared => "cleared",
        }
    }
}

/// One alert transition as the hub logged it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AlertEv {
    pub kind: Kind,
    pub id: String,
    pub host: String,
    /// Alert severity (for CLEARED: the last severity before it cleared).
    pub sev: Severity,
    pub title: String,
    #[serde(default)]
    pub detail: String,
    pub ts: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_ms: Option<i64>,
    /// Alert code (`disk.full`) and its values, for translated texts; empty from older hubs.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub code: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: Fields,
    /// Why an update is sent although nothing was raised: a recurring alert whose current
    /// round does not go away (`1`) or that is back (`again`), a shared outage that took more
    /// hosts (`grew`). Empty: an ordinary update, not sent.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub persist: String,
}

impl AlertEv {
    /// Parse a transition event made by `noc_domain::alert::transition_event`.
    pub fn from_event(ev: &Event) -> Option<AlertEv> {
        let kind = match ev.code.as_deref()? {
            codes::ALERT_RAISED => Kind::Raised,
            codes::ALERT_ESCALATED => Kind::Escalated,
            codes::ALERT_DEESCALATED => Kind::Deescalated,
            codes::ALERT_UPDATED => Kind::Updated,
            codes::ALERT_CLEARED => Kind::Cleared,
            _ => return None,
        };
        let id = ev.fields.get("alert")?.clone();
        let sev = match kind {
            Kind::Cleared => ev
                .fields
                .get("last_sev")
                .and_then(|s| serde_json::from_value(serde_json::Value::String(s.clone())).ok())
                .unwrap_or(ev.sev),
            _ => ev.sev,
        };
        // The values of the alert; title and detail have fields of their own.
        let mut params = ev.params.clone();
        params.retain(|k, _| {
            !matches!(
                k.as_str(),
                "title" | "detail" | "prev_detail" | "from_sev" | "to_sev"
            )
        });
        Some(AlertEv {
            kind,
            id,
            host: ev.host.clone(),
            sev,
            title: ev.params.get("title").cloned().unwrap_or_default(),
            detail: ev.params.get("detail").cloned().unwrap_or_default(),
            ts: ev.ts,
            // For a recurring alert the time it really held, without the quiet times.
            active_ms: ["true_ms", "active_ms"]
                .iter()
                .find_map(|k| ev.fields.get(*k)?.parse().ok()),
            code: ev.fields.get("acode").cloned().unwrap_or_default(),
            params,
            persist: ev.fields.get("persist").cloned().unwrap_or_default(),
        })
    }
}

/// An alert active now (for the delayed-warn check and the summary).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActiveRef {
    pub id: String,
    pub host: String,
    pub sev: Severity,
    pub title: String,
    /// Snoozed, or its host is in maintenance: messages about it wait.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub held: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    pub raised: u32,
    pub cleared: u32,
    /// Messages held back by quiet hours since the last summary.
    pub quiet: u32,
    pub active: Vec<ActiveRef>,
    /// What happened in the last 24 h, when the event log could be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<Report>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Msg {
    /// RAISED, ESCALATED or CLEARED (`kind` inside).
    Alert(AlertEv),
    Suppressed(u32),
    Summary(Summary),
    Test,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Outgoing {
    pub channel: String,
    pub msg: Msg,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Pending {
    ev: AlertEv,
    due: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct SentRec {
    channels: BTreeSet<String>,
    /// Not active at the last tick; dropped if still missing at the next one.
    #[serde(default)]
    missing: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct Rate {
    times: VecDeque<i64>,
    dropped: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default)]
    pending: BTreeMap<String, Pending>,
    #[serde(default)]
    sent: BTreeMap<String, SentRec>,
    #[serde(default)]
    dedupe: VecDeque<String>,
    #[serde(default)]
    raised: VecDeque<i64>,
    #[serde(default)]
    cleared: VecDeque<i64>,
    #[serde(default)]
    quiet_held: u32,
    #[serde(default)]
    last_summary_day: Option<String>,
    #[serde(default)]
    rate: BTreeMap<String, Rate>,
}

fn local(now_ms: i64, tz: &TimeZone) -> (String, u32) {
    let z = Timestamp::from_millisecond(now_ms)
        .unwrap_or(Timestamp::UNIX_EPOCH)
        .to_zoned(tz.clone());
    (
        z.strftime("%Y-%m-%d").to_string(),
        z.hour() as u32 * 60 + z.minute() as u32,
    )
}

/// Whether `min` (minutes after local midnight) is inside `[start, end)`; wraps midnight when
/// start > end; start == end means never.
pub fn in_window(min: u32, start: u32, end: u32) -> bool {
    match start.cmp(&end) {
        std::cmp::Ordering::Less => min >= start && min < end,
        std::cmp::Ordering::Greater => min >= start || min < end,
        std::cmp::Ordering::Equal => false,
    }
}

fn quiet_now(s: &Settings, now_ms: i64, tz: &TimeZone) -> bool {
    if !s.quiet.enabled {
        return false;
    }
    match (parse_hhmm(&s.quiet.start), parse_hhmm(&s.quiet.end)) {
        (Some(a), Some(b)) => in_window(local(now_ms, tz).1, a, b),
        _ => false,
    }
}

/// Bring a held warn up to date with a later transition of the same alert.
fn refresh(held: &mut AlertEv, ev: &AlertEv) {
    held.sev = ev.sev;
    held.title = ev.title.clone();
    held.detail = ev.detail.clone();
    held.code = ev.code.clone();
    held.params = ev.params.clone();
}

impl Policy {
    /// Alerts with a held (not yet sent) warn.
    pub fn pending_ids(&self) -> Vec<String> {
        self.pending.keys().cloned().collect()
    }

    /// Alerts whose RAISED went out, with the channels that got it.
    pub fn sent_to(&self, id: &str) -> Vec<String> {
        self.sent
            .get(id)
            .map(|r| r.channels.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Dedupe + rate limit for one channel; true when the message may go out.
    fn admit(&mut self, chan: &str, key: Option<String>, now: i64) -> bool {
        if key.as_ref().is_some_and(|k| self.dedupe.contains(k)) {
            return false;
        }
        let r = self.rate.entry(chan.to_string()).or_default();
        while r.times.front().is_some_and(|&t| t <= now - RATE_WINDOW_MS) {
            r.times.pop_front();
        }
        if r.times.len() >= RATE_MAX {
            r.dropped += 1;
            return false;
        }
        r.times.push_back(now);
        if let Some(k) = key {
            self.remember(k);
        }
        true
    }

    fn remember(&mut self, key: String) {
        self.dedupe.push_back(key);
        while self.dedupe.len() > DEDUPE_KEEP {
            self.dedupe.pop_front();
        }
    }

    /// Send `ev` (a raise or escalation) to every enabled channel whose `min_sev` allows it.
    fn send_alert(
        &mut self,
        ev: &AlertEv,
        s: &Settings,
        now: i64,
        tz: &TimeZone,
        out: &mut Vec<Outgoing>,
    ) {
        let targets: Vec<String> = s
            .channels
            .iter()
            .filter(|c| c.enabled && ev.sev >= c.min_sev)
            .map(|c| c.id.clone())
            .collect();
        if targets.is_empty() {
            return;
        }
        if ev.sev < Severity::Crit && quiet_now(s, now, tz) {
            self.quiet_held += 1;
            return;
        }
        for ch in targets {
            let key = format!("{ch}|{}|{}|{}", ev.id, ev.kind.as_str(), ev.ts);
            if self.admit(&ch, Some(key), now) {
                self.sent
                    .entry(ev.id.clone())
                    .or_default()
                    .channels
                    .insert(ch.clone());
                out.push(Outgoing {
                    channel: ch,
                    msg: Msg::Alert(ev.clone()),
                });
            }
        }
    }

    /// Handle one transition at `now`.
    pub fn on_event(
        &mut self,
        ev: &AlertEv,
        s: &Settings,
        now: i64,
        tz: &TimeZone,
    ) -> Vec<Outgoing> {
        let mut out = Vec::new();
        // The same transition delivered twice is handled once.
        let seen = format!("*|{}|{}|{}", ev.id, ev.kind.as_str(), ev.ts);
        if self.dedupe.contains(&seen) {
            return out;
        }
        self.remember(seen);
        match ev.kind {
            Kind::Raised | Kind::Escalated => {
                if ev.kind == Kind::Raised {
                    self.raised.push_back(now);
                    // A fresh raise of an id starts over.
                    self.sent.remove(&ev.id);
                }
                let notified = self.sent.contains_key(&ev.id);
                if ev.sev >= Severity::Crit || notified {
                    self.pending.remove(&ev.id);
                    self.send_alert(ev, s, now, tz, &mut out);
                } else if let Some(p) = self.pending.get_mut(&ev.id) {
                    refresh(&mut p.ev, ev);
                } else {
                    let due = now + i64::from(s.warn_delay_min) * 60_000;
                    self.pending.insert(
                        ev.id.clone(),
                        Pending {
                            ev: ev.clone(),
                            due,
                        },
                    );
                    if s.warn_delay_min == 0 {
                        self.flush_due(s, now, tz, None, &mut out);
                    }
                }
            }
            Kind::Updated | Kind::Deescalated => {
                if let Some(Pending { ev: pe, .. }) = self.pending.get_mut(&ev.id) {
                    refresh(pe, ev);
                } else if !ev.persist.is_empty() {
                    self.send_alert(ev, s, now, tz, &mut out);
                }
            }
            Kind::Cleared => {
                self.cleared.push_back(now);
                self.pending.remove(&ev.id);
                if let Some(rec) = self.sent.remove(&ev.id) {
                    let crit = ev.sev >= Severity::Crit;
                    if !crit && quiet_now(s, now, tz) {
                        self.quiet_held += 1;
                    } else {
                        for ch in rec.channels {
                            if !s.channel(&ch).is_some_and(|c| c.enabled) {
                                continue;
                            }
                            let key = format!("{ch}|{}|cleared|{}", ev.id, ev.ts);
                            if self.admit(&ch, Some(key), now) {
                                out.push(Outgoing {
                                    channel: ch,
                                    msg: Msg::Alert(ev.clone()),
                                });
                            }
                        }
                    }
                }
            }
        }
        out
    }

    /// Send held warns that are due; with `active` given (id, may be told now), only those
    /// still active, and one that may not be told yet keeps waiting.
    fn flush_due(
        &mut self,
        s: &Settings,
        now: i64,
        tz: &TimeZone,
        active: Option<&BTreeMap<&str, bool>>,
        out: &mut Vec<Outgoing>,
    ) {
        let due: Vec<String> = self
            .pending
            .iter()
            .filter(|(_, p)| p.due <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for id in due {
            let tell = active.map_or(Some(true), |a| a.get(id.as_str()).copied());
            if tell == Some(false) {
                continue;
            }
            let Some(p) = self.pending.remove(&id).filter(|_| tell.is_some()) else {
                continue;
            };
            self.send_alert(&p.ev, s, now, tz, out);
        }
    }

    /// Whether today's summary has to go out now.
    pub fn summary_due(&self, s: &Settings, now: i64, tz: &TimeZone) -> bool {
        let Some(at) = parse_hhmm(&s.summary.at).filter(|_| s.summary.enabled) else {
            return false;
        };
        let (day, min) = local(now, tz);
        min >= at
            && min < at + SUMMARY_GRACE_MIN
            && self.last_summary_day.as_deref() != Some(day.as_str())
    }

    /// Periodic work (every 30 s): due warns, rate-limit reports, daily summary, housekeeping.
    pub fn tick(
        &mut self,
        s: &Settings,
        now: i64,
        tz: &TimeZone,
        active: &[ActiveRef],
    ) -> Vec<Outgoing> {
        let mut out = Vec::new();
        let ids: BTreeMap<&str, bool> = active.iter().map(|a| (a.id.as_str(), !a.held)).collect();
        self.flush_due(s, now, tz, Some(&ids), &mut out);

        // Alerts that vanished without a CLEARED (host removed): forget after two ticks, so a
        // CLEARED still on its way is not lost.
        self.sent.retain(|id, r| {
            if ids.contains_key(id.as_str()) {
                r.missing = false;
                true
            } else if r.missing {
                false
            } else {
                r.missing = true;
                true
            }
        });

        // Rate windows: report what was dropped once there is room again.
        let chans: Vec<String> = self.rate.keys().cloned().collect();
        for ch in chans {
            let exists = s.channel(&ch).is_some_and(|c| c.enabled);
            let Some(r) = self.rate.get_mut(&ch) else {
                continue;
            };
            while r.times.front().is_some_and(|&t| t <= now - RATE_WINDOW_MS) {
                r.times.pop_front();
            }
            if !exists {
                self.rate.remove(&ch);
                continue;
            }
            if r.dropped > 0 && r.times.len() < RATE_MAX {
                let n = std::mem::take(&mut r.dropped);
                r.times.push_back(now);
                out.push(Outgoing {
                    channel: ch,
                    msg: Msg::Suppressed(n),
                });
            } else if r.times.is_empty() && r.dropped == 0 {
                self.rate.remove(&ch);
            }
        }

        while self.raised.front().is_some_and(|&t| t <= now - DAY_MS) {
            self.raised.pop_front();
        }
        while self.cleared.front().is_some_and(|&t| t <= now - DAY_MS) {
            self.cleared.pop_front();
        }

        if self.summary_due(s, now, tz) {
            self.last_summary_day = Some(local(now, tz).0);
            let mut act: Vec<_> = active.iter().filter(|a| !a.held).cloned().collect();
            act.sort_by(|a, b| b.sev.cmp(&a.sev).then(a.host.cmp(&b.host)));
            let sum = Summary {
                raised: self.raised.len() as u32,
                cleared: self.cleared.len() as u32,
                quiet: std::mem::take(&mut self.quiet_held),
                active: act,
                report: None,
            };
            let targets: Vec<String> = s
                .channels
                .iter()
                .filter(|c| c.enabled)
                .map(|c| c.id.clone())
                .collect();
            for ch in targets {
                if self.admit(&ch, None, now) {
                    out.push(Outgoing {
                        channel: ch,
                        msg: Msg::Summary(sum.clone()),
                    });
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Channel, ChannelKind};

    const MIN: i64 = 60_000;
    // 2026-11-17 12:00:00 UTC.
    const T0: i64 = 1_794_916_800_000;

    fn tz() -> TimeZone {
        TimeZone::UTC
    }

    fn chan(id: &str, min: Severity) -> Channel {
        Channel {
            id: id.into(),
            name: id.into(),
            enabled: true,
            min_sev: min,
            kind: ChannelKind::Discord {
                webhook_url: "https://discord.example.com/x".into(),
            },
        }
    }

    fn settings() -> Settings {
        Settings {
            channels: vec![chan("a", Severity::Warn)],
            ..Default::default()
        }
    }

    fn ev(kind: Kind, id: &str, sev: Severity, ts: i64) -> AlertEv {
        AlertEv {
            kind,
            id: id.into(),
            host: "host1".into(),
            sev,
            title: format!("title {id}"),
            detail: "detail".into(),
            ts,
            active_ms: (kind == Kind::Cleared).then_some(90_000),
            code: String::new(),
            params: Default::default(),
            persist: String::new(),
        }
    }

    fn active(ids: &[&str]) -> Vec<ActiveRef> {
        ids.iter()
            .map(|i| ActiveRef {
                id: (*i).into(),
                host: "host1".into(),
                sev: Severity::Warn,
                title: format!("title {i}"),
                held: false,
            })
            .collect()
    }

    fn kinds(out: &[Outgoing]) -> Vec<(String, String)> {
        out.iter()
            .map(|o| {
                let k = match &o.msg {
                    Msg::Alert(e) => format!("{}:{}", e.kind.as_str(), e.id),
                    Msg::Suppressed(n) => format!("suppressed:{n}"),
                    Msg::Summary(_) => "summary".into(),
                    Msg::Test => "test".into(),
                };
                (o.channel.clone(), k)
            })
            .collect()
    }

    #[test]
    fn a_recurring_alert_is_told_once_and_again_only_when_it_lasts() {
        let set = settings();
        let mut p = Policy::default();
        let n = |v: Vec<Outgoing>| v.len();
        let on = |p: &mut Policy, e: &AlertEv, t| p.on_event(e, &set, t, &TimeZone::UTC);
        let first = n(on(&mut p, &ev(Kind::Raised, "a", Severity::Crit, 1), 1));
        assert!(first > 0);
        // Rounds inside the episode make at most plain updates.
        assert_eq!(
            n(on(&mut p, &ev(Kind::Updated, "a", Severity::Crit, 2), 2)),
            0
        );
        let lasting = AlertEv {
            persist: "1".into(),
            ..ev(Kind::Updated, "a", Severity::Crit, 3)
        };
        assert_eq!(n(on(&mut p, &lasting, 3)), first);
        assert_eq!(
            n(on(&mut p, &ev(Kind::Cleared, "a", Severity::Crit, 4), 4)),
            first
        );
    }

    #[test]
    fn crit_raised_is_sent_immediately() {
        let (s, mut p) = (settings(), Policy::default());
        let out = p.on_event(&ev(Kind::Raised, "x", Severity::Crit, T0), &s, T0, &tz());
        assert_eq!(kinds(&out), [("a".into(), "raised:x".into())]);
        assert_eq!(p.sent_to("x"), ["a"]);
    }

    #[test]
    fn warn_cleared_before_delay_sends_nothing() {
        let (s, mut p) = (settings(), Policy::default());
        let r = ev(Kind::Raised, "w", Severity::Warn, T0);
        assert!(p.on_event(&r, &s, T0, &tz()).is_empty());
        assert!(p.tick(&s, T0 + 2 * MIN, &tz(), &active(&["w"])).is_empty());
        let c = ev(Kind::Cleared, "w", Severity::Warn, T0 + 3 * MIN);
        assert!(p.on_event(&c, &s, T0 + 3 * MIN, &tz()).is_empty());
        assert!(p.tick(&s, T0 + 10 * MIN, &tz(), &active(&[])).is_empty());
        assert!(p.pending_ids().is_empty());
    }

    #[test]
    fn warn_still_active_after_delay_is_sent_then_cleared() {
        let (s, mut p) = (settings(), Policy::default());
        p.on_event(&ev(Kind::Raised, "w", Severity::Warn, T0), &s, T0, &tz());
        assert!(p.tick(&s, T0 + 4 * MIN, &tz(), &active(&["w"])).is_empty());
        let out = p.tick(&s, T0 + 5 * MIN, &tz(), &active(&["w"]));
        assert_eq!(kinds(&out), [("a".into(), "raised:w".into())]);
        let c = ev(Kind::Cleared, "w", Severity::Warn, T0 + 9 * MIN);
        let out = p.on_event(&c, &s, T0 + 9 * MIN, &tz());
        assert_eq!(kinds(&out), [("a".into(), "cleared:w".into())]);
        match &out[0].msg {
            Msg::Alert(e) => assert_eq!(e.active_ms, Some(90_000)),
            m => panic!("{m:?}"),
        }
    }

    #[test]
    fn a_due_warn_waits_for_the_end_of_a_snooze_or_maintenance() {
        let (s, z) = (settings(), tz());
        let mut p = Policy::default();
        p.on_event(&ev(Kind::Raised, "x", Severity::Warn, T0), &s, T0, &z);
        let mut act = active(&["x"]);
        act[0].held = true;
        for m in [10, 60, 600] {
            assert!(p.tick(&s, T0 + m * MIN, &z, &act).is_empty());
            assert_eq!(p.pending_ids(), ["x"]);
        }
        act[0].held = false;
        assert_eq!(p.tick(&s, T0 + 601 * MIN, &z, &act).len(), 1);
        assert_eq!(p.sent_to("x"), ["a"]);
        // Acked or cleared meanwhile: not in the list at all.
        p.on_event(&ev(Kind::Raised, "y", Severity::Warn, T0), &s, T0, &z);
        assert!(p.tick(&s, T0 + 602 * MIN, &z, &act).is_empty());
        assert!(p.pending_ids().is_empty());
    }

    #[test]
    fn a_shared_outage_that_grew_is_sent() {
        let (s, z) = (settings(), tz());
        let mut p = Policy::default();
        p.on_event(&ev(Kind::Raised, "o", Severity::Crit, T0), &s, T0, &z);
        let mut e = ev(Kind::Updated, "o", Severity::Crit, T0 + 1);
        assert!(p.on_event(&e, &s, T0 + 1, &z).is_empty());
        (e.persist, e.ts) = ("grew".into(), T0 + 2);
        assert_eq!(p.on_event(&e, &s, T0 + 2, &z).len(), 1);
    }

    #[test]
    fn due_warn_no_longer_active_is_dropped() {
        let (s, mut p) = (settings(), Policy::default());
        p.on_event(&ev(Kind::Raised, "w", Severity::Warn, T0), &s, T0, &tz());
        assert!(p.tick(&s, T0 + 6 * MIN, &tz(), &active(&[])).is_empty());
        assert!(p.pending_ids().is_empty());
    }

    #[test]
    fn cleared_without_sent_raise_is_silent() {
        let (s, mut p) = (settings(), Policy::default());
        // notice is below the channel's min_sev: never sent, so its clear is not either.
        p.on_event(&ev(Kind::Raised, "n", Severity::Notice, T0), &s, T0, &tz());
        assert!(p.tick(&s, T0 + 6 * MIN, &tz(), &active(&["n"])).is_empty());
        let c = ev(Kind::Cleared, "n", Severity::Notice, T0 + 7 * MIN);
        assert!(p.on_event(&c, &s, T0 + 7 * MIN, &tz()).is_empty());
        // An unknown alert clearing (raised before notifications existed) is silent too.
        let c = ev(Kind::Cleared, "old", Severity::Crit, T0);
        assert!(p.on_event(&c, &s, T0, &tz()).is_empty());
    }

    #[test]
    fn min_sev_notice_channel_gets_notice() {
        let mut s = settings();
        s.channels.push(chan("n", Severity::Notice));
        let mut p = Policy::default();
        p.on_event(&ev(Kind::Raised, "x", Severity::Notice, T0), &s, T0, &tz());
        let out = p.tick(&s, T0 + 5 * MIN, &tz(), &active(&["x"]));
        assert_eq!(kinds(&out), [("n".into(), "raised:x".into())]);
        // Escalation of an already-sent alert goes out at once, to channels that allow it.
        let e = ev(Kind::Escalated, "x", Severity::Warn, T0 + 6 * MIN);
        let out = p.on_event(&e, &s, T0 + 6 * MIN, &tz());
        assert_eq!(
            kinds(&out),
            [
                ("a".into(), "escalated:x".into()),
                ("n".into(), "escalated:x".into())
            ]
        );
        let c = ev(Kind::Cleared, "x", Severity::Warn, T0 + 8 * MIN);
        assert_eq!(p.on_event(&c, &s, T0 + 8 * MIN, &tz()).len(), 2);
    }

    #[test]
    fn pending_warn_escalated_to_crit_goes_now() {
        let (s, mut p) = (settings(), Policy::default());
        p.on_event(&ev(Kind::Raised, "w", Severity::Warn, T0), &s, T0, &tz());
        let e = ev(Kind::Escalated, "w", Severity::Crit, T0 + MIN);
        let out = p.on_event(&e, &s, T0 + MIN, &tz());
        assert_eq!(kinds(&out), [("a".into(), "escalated:w".into())]);
        assert!(p.pending_ids().is_empty());
        assert!(p.tick(&s, T0 + 6 * MIN, &tz(), &active(&["w"])).is_empty());
    }

    #[test]
    fn updated_and_deescalated_are_not_sent() {
        let (s, mut p) = (settings(), Policy::default());
        p.on_event(&ev(Kind::Raised, "x", Severity::Crit, T0), &s, T0, &tz());
        for k in [Kind::Updated, Kind::Deescalated] {
            let e = ev(k, "x", Severity::Warn, T0 + MIN);
            assert!(p.on_event(&e, &s, T0 + MIN, &tz()).is_empty());
        }
    }

    #[test]
    fn disabled_channel_gets_nothing() {
        let mut s = settings();
        s.channels[0].enabled = false;
        let mut p = Policy::default();
        let out = p.on_event(&ev(Kind::Raised, "x", Severity::Crit, T0), &s, T0, &tz());
        assert!(out.is_empty());
    }

    #[test]
    fn quiet_hours_wrap_midnight_and_crit_passes() {
        let mut s = settings();
        s.quiet.enabled = true;
        s.quiet.start = "22:00".into();
        s.quiet.end = "07:00".into();
        // 2026-11-17 23:30 UTC and 03:00 next day: quiet; 12:00: not.
        let late = T0 + 11 * 60 * MIN + 30 * MIN;
        let early = T0 + 15 * 60 * MIN;
        assert!(in_window(23 * 60 + 30, 22 * 60, 7 * 60));
        assert!(in_window(3 * 60, 22 * 60, 7 * 60));
        assert!(!in_window(12 * 60, 22 * 60, 7 * 60));
        assert!(!in_window(7 * 60, 22 * 60, 7 * 60));
        assert!(in_window(9 * 60, 8 * 60, 17 * 60));

        let mut p = Policy::default();
        p.on_event(
            &ev(Kind::Raised, "w", Severity::Warn, late),
            &s,
            late,
            &tz(),
        );
        assert!(
            p.tick(&s, late + 5 * MIN, &tz(), &active(&["w"]))
                .is_empty()
        );
        let out = p.on_event(
            &ev(Kind::Raised, "c", Severity::Crit, early),
            &s,
            early,
            &tz(),
        );
        assert_eq!(kinds(&out), [("a".into(), "raised:c".into())]);
        // Clear of the crit passes; the held warn's clear is silent (never sent).
        let out = p.on_event(
            &ev(Kind::Cleared, "c", Severity::Crit, early + MIN),
            &s,
            early + MIN,
            &tz(),
        );
        assert_eq!(kinds(&out), [("a".into(), "cleared:c".into())]);
        let out = p.on_event(
            &ev(Kind::Cleared, "w", Severity::Warn, early + MIN),
            &s,
            early + MIN,
            &tz(),
        );
        assert!(out.is_empty());
        assert_eq!(p.quiet_held, 1);
        // Daytime: warn flows again.
        p.on_event(&ev(Kind::Raised, "d", Severity::Warn, T0), &s, T0, &tz());
        assert_eq!(p.tick(&s, T0 + 5 * MIN, &tz(), &active(&["d"])).len(), 1);
    }

    #[test]
    fn dedupe_same_transition_twice() {
        let (s, mut p) = (settings(), Policy::default());
        let r = ev(Kind::Raised, "x", Severity::Crit, T0);
        assert_eq!(p.on_event(&r, &s, T0, &tz()).len(), 1);
        // The same RAISED delivered again (e.g. replayed) is not resent and keeps the sent state.
        assert!(p.on_event(&r, &s, T0 + 1, &tz()).is_empty());
        assert_eq!(p.raised.len(), 1);
        let c = ev(Kind::Cleared, "x", Severity::Crit, T0 + MIN);
        assert_eq!(p.on_event(&c, &s, T0 + MIN, &tz()).len(), 1);
        assert!(p.on_event(&c, &s, T0 + MIN, &tz()).is_empty());
    }

    #[test]
    fn rate_limit_then_one_suppressed_message() {
        let (s, mut p) = (settings(), Policy::default());
        let mut sent = 0;
        for i in 0..25 {
            let e = ev(Kind::Raised, &format!("x{i}"), Severity::Crit, T0 + i);
            sent += p.on_event(&e, &s, T0 + i, &tz()).len();
        }
        assert_eq!(sent, RATE_MAX);
        let all: Vec<String> = (0..25).map(|i| format!("x{i}")).collect();
        let ids: Vec<&str> = all.iter().map(String::as_str).collect();
        // Window still full: nothing yet.
        assert!(p.tick(&s, T0 + 5 * MIN, &tz(), &active(&ids)).is_empty());
        let out = p.tick(&s, T0 + 10 * MIN + 30_000, &tz(), &active(&ids));
        assert_eq!(kinds(&out), [("a".into(), "suppressed:5".into())]);
        assert!(p.tick(&s, T0 + 11 * MIN, &tz(), &active(&ids)).is_empty());
    }

    #[test]
    fn daily_summary_once_with_counts_and_active() {
        let mut s = settings();
        s.summary.enabled = true;
        s.summary.at = "08:00".into();
        let mut p = Policy::default();
        // Yesterday 20:00 UTC .. today.
        let y = T0 - 16 * 60 * MIN;
        p.on_event(&ev(Kind::Raised, "a1", Severity::Crit, y), &s, y, &tz());
        p.on_event(
            &ev(Kind::Cleared, "a1", Severity::Crit, y + MIN),
            &s,
            y + MIN,
            &tz(),
        );
        p.on_event(
            &ev(Kind::Raised, "a2", Severity::Warn, y + 2 * MIN),
            &s,
            y + 2 * MIN,
            &tz(),
        );
        // Before 08:00: no summary.
        let at8 = T0 - 4 * 60 * MIN; // 08:00 UTC
        assert!(
            p.tick(&s, at8 - MIN, &tz(), &active(&["a2"]))
                .iter()
                .all(|o| !matches!(o.msg, Msg::Summary(_)))
        );
        let out = p.tick(&s, at8 + 30_000, &tz(), &active(&["a2"]));
        let sum: Vec<&Summary> = out
            .iter()
            .filter_map(|o| match &o.msg {
                Msg::Summary(x) => Some(x),
                _ => None,
            })
            .collect();
        assert_eq!(sum.len(), 1);
        assert_eq!((sum[0].raised, sum[0].cleared), (2, 1));
        assert_eq!(sum[0].active.len(), 1);
        assert_eq!(sum[0].active[0].id, "a2");
        // Not again the same day.
        assert!(
            p.tick(&s, at8 + 10 * MIN, &tz(), &active(&["a2"]))
                .iter()
                .all(|o| !matches!(o.msg, Msg::Summary(_)))
        );
    }

    #[test]
    fn summary_missed_by_downtime_is_skipped() {
        let mut s = settings();
        s.summary.enabled = true;
        let mut p = Policy::default();
        // 12:00 UTC is well past 08:00 + grace.
        assert!(p.tick(&s, T0, &tz(), &[]).is_empty());
    }

    #[test]
    fn state_roundtrips_through_json() {
        let (s, mut p) = (settings(), Policy::default());
        p.on_event(&ev(Kind::Raised, "w", Severity::Warn, T0), &s, T0, &tz());
        p.on_event(&ev(Kind::Raised, "c", Severity::Crit, T0), &s, T0, &tz());
        let mut q: Policy = serde_json::from_str(&serde_json::to_string(&p).unwrap()).unwrap();
        assert_eq!(p, q);
        // After a "restart" the held warn still fires, and the crit's clear still goes out.
        assert_eq!(
            q.tick(&s, T0 + 5 * MIN, &tz(), &active(&["w", "c"])).len(),
            1
        );
        let c = ev(Kind::Cleared, "c", Severity::Crit, T0 + 6 * MIN);
        assert_eq!(q.on_event(&c, &s, T0 + 6 * MIN, &tz()).len(), 1);
    }

    #[test]
    fn vanished_alert_is_forgotten_after_two_ticks() {
        let (s, mut p) = (settings(), Policy::default());
        p.on_event(&ev(Kind::Raised, "x", Severity::Crit, T0), &s, T0, &tz());
        p.tick(&s, T0 + MIN, &tz(), &[]);
        assert_eq!(p.sent_to("x"), ["a"]);
        p.tick(&s, T0 + 2 * MIN, &tz(), &[]);
        assert!(p.sent_to("x").is_empty());
    }

    #[test]
    fn from_event_parses_transition_events() {
        use noc_domain::alert::{Alert, Transition, TransitionKind, transition_event};
        let a = Alert {
            id: "disk:host1:/".into(),
            sev: Severity::Crit,
            host: "host1".into(),
            title: "Disk / 97%".into(),
            detail: "97% used".into(),
            since: T0 - 3_600_000,
            sig: String::new(),
            ..Default::default()
        };
        let t = Transition {
            kind: TransitionKind::Cleared,
            alert: a.clone(),
            prev: None,
        };
        let e = AlertEv::from_event(&transition_event(&t, T0, &tz())).unwrap();
        assert_eq!(e.kind, Kind::Cleared);
        assert_eq!(e.sev, Severity::Crit);
        assert_eq!(e.active_ms, Some(3_600_000));
        assert_eq!(e.id, "disk:host1:/");
        let t = Transition {
            kind: TransitionKind::Raised,
            alert: a,
            prev: None,
        };
        let e = AlertEv::from_event(&transition_event(&t, T0, &tz())).unwrap();
        assert_eq!(
            (e.kind, e.title.as_str(), e.detail.as_str()),
            (Kind::Raised, "Disk / 97%", "97% used")
        );
        assert!(AlertEv::from_event(&Event::default()).is_none());
    }

    #[test]
    fn disk_temperature_alerts_notify_and_recover_per_disk() {
        let (s, mut p) = (settings(), Policy::default());
        let disk = |kind, name: &str, sev, temp: u32, ts| AlertEv {
            kind,
            id: format!("nas/temp-{name}"),
            host: "nas".into(),
            sev,
            title: format!("Disk {name} panas ({temp} °C)"),
            detail: format!("M · {temp} °C (limits 50 / 60 °C)"),
            ts,
            active_ms: (kind == Kind::Cleared).then_some(MIN),
            code: String::new(),
            params: Default::default(),
            persist: String::new(),
        };
        // sata3 crit goes out at once, sata2 warn is held for the delay.
        let out = p.on_event(
            &disk(Kind::Raised, "sata3", Severity::Crit, 61, T0),
            &s,
            T0,
            &tz(),
        );
        assert_eq!(kinds(&out), [("a".into(), "raised:nas/temp-sata3".into())]);
        let r = crate::message::render(&out[0].msg, crate::Lang::En);
        assert!(
            r.text.contains("nas") && r.text.contains("sata3") && r.text.contains("61 °C"),
            "{}",
            r.text
        );
        assert!(
            p.on_event(
                &disk(Kind::Raised, "sata2", Severity::Warn, 52, T0),
                &s,
                T0,
                &tz()
            )
            .is_empty()
        );
        assert_eq!(p.pending_ids(), ["nas/temp-sata2"]);
        // sata2 recovers before the delay: nothing sent for it; sata3 recovery is sent alone.
        let out = p.on_event(
            &disk(Kind::Cleared, "sata2", Severity::Warn, 46, T0 + MIN),
            &s,
            T0 + MIN,
            &tz(),
        );
        assert!(out.is_empty() && p.pending_ids().is_empty());
        let out = p.on_event(
            &disk(Kind::Cleared, "sata3", Severity::Crit, 45, T0 + 2 * MIN),
            &s,
            T0 + 2 * MIN,
            &tz(),
        );
        assert_eq!(kinds(&out), [("a".into(), "cleared:nas/temp-sata3".into())]);
    }
}
