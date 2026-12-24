//! Decides which conditions become alerts. The rules say what holds *now*; the tracker adds
//! memory: how long a condition has held, hosts that vanish together, alerts that keep coming
//! back, planned maintenance. Everything it holds back is still reported as an event.
//!
//! Pure: the hub owns one tracker and passes the clock in. After a restart `start` restores
//! what matters from the saved alerts; conditions that had not been raised start counting anew.
use super::rules::{
    Conditions, DOWN_AFTER_MS, LATE_AFTER_MS, apply, conditions, inv_alert_key, state_alert_key,
    sustain_ms, temp_key,
};
use super::sources::{Blind, blind, is_blind};
use super::suppress::{Notes, Phase, Reason};
use super::{Alert, AlertInput, HostView, Transition, TransitionKind};
use crate::event::Event;
use crate::severity::Severity;
use crate::smarttrend::TrendAlert;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// A temperature alert clears after this long below its limit (minus the hysteresis).
pub const TEMP_CLEAR_MS: i64 = 60_000;
/// Hosts that go silent within this window went down together.
pub const SHARED_WINDOW_MS: i64 = 45_000;
/// A host still down this long after the others are back gets its own alert.
pub const SHARED_SETTLE_MS: i64 = 3 * 60_000;
/// No "agent not reporting" this soon after the hub started.
pub const START_GRACE_MS: i64 = 90_000;
/// An alert that comes back this many times within [`RECUR_WINDOW_MS`] stays raised.
pub const RECUR_RETURNS: usize = 3;
pub const RECUR_WINDOW_MS: i64 = 60 * 60_000;
/// ... until it has been quiet for this long.
pub const RECUR_QUIET_MS: i64 = 30 * 60_000;
/// Inside a recurring warning, one round lasting this long is told once more ...
pub const PERSIST_MS: i64 = 5 * 60_000;
/// ... and not again within this time.
pub const RETELL_MS: i64 = 60 * 60_000;
/// A critical round is told as soon as it is back, but not more often than this.
pub const RETELL_CRIT_MS: i64 = 30 * 60_000;
/// A condition that keeps breaking off is raised once it held for [`SHARE_PCT`] of the last
/// 10 minutes (twice its own waiting time, if that is longer) ...
const SHARE_WINDOW_MS: i64 = 10 * 60_000;
const SHARE_PCT: i64 = 65;
/// ... and stays raised until it held for less than this share.
const SHARE_CLEAR_PCT: i64 = 50;
const SHARE_KEEP_MS: i64 = 20 * 60_000;
/// Only silences of an agent at least this long count: a slow agent is not a dying one.
pub const SILENCE_MIN_MS: i64 = 30_000;
const DAY_MS: i64 = 24 * 60 * 60_000;
/// Hosts silent for longer than this did not "just" go down (e.g. their maintenance ended).
const FRESH_MS: i64 = DOWN_AFTER_MS + SHARED_WINDOW_MS + START_GRACE_MS;
const RECUR_MARK: &str = " · recurring: ";
const SHARE_MARK: &str = " · on and off: ";

/// What one evaluation did.
#[derive(Debug, Default)]
pub struct Outcome {
    pub transitions: Vec<Transition>,
    /// `alert.suppressed` events: conditions seen but not raised.
    pub notes: Vec<Event>,
    /// The active alerts changed in a way worth saving, even without a transition.
    pub changed: bool,
}

/// A condition that holds but is not raised.
#[derive(Clone, Debug)]
struct Pending {
    /// The worst reading so far.
    alert: Alert,
    first: i64,
    /// Time it was seen holding; time in which its input was unknown does not count.
    held: i64,
    /// Whether `held` was running at the last evaluation.
    seen: bool,
    reason: Reason,
}

#[derive(Clone, Debug, Default)]
struct Recur {
    /// The condition is gone since (None: it holds).
    quiet: Option<i64>,
    /// Start of the current round, or of the last one when quiet (None: not known).
    round: Option<i64>,
    /// How long the condition held in the rounds that are over.
    held: i64,
    /// This round came after the one that was raised and notified.
    again: bool,
    /// When a round was last told about (see `persisting`).
    told: Option<i64>,
}

#[derive(Clone, Debug, Default)]
struct Outage {
    /// Hosts still down, with when each was last seen.
    members: BTreeMap<String, i64>,
    /// Every host that was part of it, also those that are back.
    affected: BTreeMap<String, i64>,
    /// When a member last came back.
    returned: Option<i64>,
    /// When it last took another host, until that is told.
    grown: Option<i64>,
}

#[derive(Clone, Debug, Default)]
pub struct Tracker {
    started: Option<i64>,
    last: i64,
    /// When the hub was last alive before this start, going by the hosts' last reports.
    stopped: Option<i64>,
    pending: BTreeMap<String, Pending>,
    /// When each condition held lately, raised or not.
    spells: BTreeMap<String, VecDeque<(i64, i64)>>,
    /// Alerts raised for their share of the time, not for one long spell.
    on_off: BTreeSet<String>,
    unsaid: BTreeMap<(String, &'static str), i64>,
    /// Temperature alerts whose value is back to normal, since.
    clearing: BTreeMap<String, i64>,
    /// Raise times per id, last 24 h.
    raises: BTreeMap<String, VecDeque<i64>>,
    recurring: BTreeMap<String, Recur>,
    outage: Option<Outage>,
    /// Conditions held back by maintenance, since.
    maintenance: BTreeMap<String, (Alert, i64)>,
    notes: Notes,
}

fn key_of(a: &Alert) -> &str {
    a.id.strip_prefix(a.host.as_str())
        .and_then(|k| k.strip_prefix('/'))
        .unwrap_or(&a.id)
}

/// Whether the input behind this alert can be read right now. When it cannot, a missing
/// condition means "unknown", never "over".
fn known(hosts: &BTreeMap<&str, &HostView>, blind: &Blind, a: &Alert, now: i64) -> bool {
    let key = key_of(a);
    if key == "outage" {
        return true;
    }
    let Some(h) = hosts.get(a.host.as_str()) else {
        return false;
    };
    if key == "stale" {
        true
    } else if now - h.last_seen_ms >= LATE_AFTER_MS || is_blind(blind, h.name, key) {
        false
    } else if state_alert_key(key) {
        h.state.is_some()
    } else if inv_alert_key(key) {
        h.inv.is_some()
    } else {
        h.metrics.is_some()
    }
}

/// The reading an alert is about, to keep the worst one of a suppressed spike.
fn reading(a: &Alert) -> f64 {
    ["temp", "load", "runs"]
        .iter()
        .find_map(|k| a.params.get(*k)?.parse().ok())
        .unwrap_or(0.0)
}

fn number(a: &Alert, param: &str) -> Option<i64> {
    a.params.get(param)?.parse().ok()
}

/// The time over which the share of `key` is taken.
pub fn share_window_ms(key: &str) -> i64 {
    SHARE_WINDOW_MS.max(2 * sustain_ms(key, Severity::Warn))
}

/// Time within the window before `now` that the (sorted, separate) spells cover.
fn covered(spells: &[(i64, i64)], window: i64, now: i64) -> i64 {
    spells
        .iter()
        .map(|(from, to)| (to.min(&now) - from.max(&(now - window))).max(0))
        .sum()
}

/// Whether these spells of `key`, none long enough by itself, make an alert together.
pub fn often(key: &str, spells: &[(i64, i64)], now: i64) -> bool {
    let w = share_window_ms(key);
    covered(spells, w, now) * 100 >= SHARE_PCT * w
}

impl Tracker {
    /// When each alert was raised in the last 24 hours, for `restore_raises`.
    pub fn raises(&self) -> BTreeMap<String, Vec<i64>> {
        let list = self.raises.iter();
        list.map(|(id, t)| (id.clone(), t.iter().copied().collect()))
            .collect()
    }

    /// Take over the raise times of an earlier process. Call it before `start`.
    pub fn restore_raises(&mut self, raises: BTreeMap<String, Vec<i64>>) {
        for (id, mut t) in raises {
            t.sort_unstable();
            self.raises.insert(id, t.into());
        }
    }

    /// The hub started at `now` with these saved alerts.
    pub fn start(&mut self, active: &BTreeMap<String, Alert>, now: i64) {
        self.started = Some(now);
        for (id, a) in active {
            let recur = a.params.get("recur").and_then(|n| n.parse::<usize>().ok());
            if let Some(n) = recur {
                // Without the single times (`restore_raises`), the last one known stands for all.
                let last = number(a, "round").unwrap_or(0).max(a.since);
                self.raises
                    .entry(id.clone())
                    .or_insert_with(|| VecDeque::from(vec![last; n.min(1000)]));
                self.recurring.insert(
                    id.clone(),
                    Recur {
                        quiet: number(a, "quiet_since"),
                        round: number(a, "round"),
                        held: number(a, "true_ms").unwrap_or(0),
                        again: a.params.contains_key("again"),
                        told: number(a, "told"),
                    },
                );
            }
            if key_of(a) == "outage" && number(a, "quiet_since").is_none() {
                let list = |k: &str| {
                    a.params
                        .get(k)
                        .map(|s| s.split(',').map(str::to_string).collect::<Vec<_>>())
                        .unwrap_or_default()
                };
                let seen = list("last_seen");
                let affected: BTreeMap<String, i64> = list("hosts")
                    .into_iter()
                    .filter(|h| !h.is_empty())
                    .enumerate()
                    .map(|(i, h)| (h, seen.get(i).and_then(|s| s.parse().ok()).unwrap_or(0)))
                    .collect();
                let missing = list("missing");
                let mut members = affected.clone();
                members.retain(|h, _| missing.contains(h));
                if !members.is_empty() {
                    self.outage = Some(Outage {
                        // Some were back already: the wait for the others starts over.
                        returned: (members.len() < affected.len()).then_some(now),
                        grown: number(a, "grown"),
                        members,
                        affected,
                    });
                }
            }
        }
    }

    /// Drop what is remembered about a removed host.
    pub fn forget(&mut self, host: &str) {
        let other = |id: &String| id.split_once('/').is_none_or(|(h, _)| h != host);
        self.pending.retain(|_, p| p.alert.host != host);
        self.maintenance.retain(|_, (a, _)| a.host != host);
        self.clearing.retain(|id, _| other(id));
        self.raises.retain(|id, _| other(id));
        self.recurring.retain(|id, _| other(id));
        self.spells.retain(|id, _| other(id));
        self.on_off.retain(other);
        self.unsaid.retain(|(h, _), _| h != host);
        self.notes.forget(host);
        if let Some(o) = &mut self.outage {
            o.members.remove(host);
            o.affected.remove(host);
        }
    }

    /// Recompute the alerts, update `active`, and say what changed and what was held back.
    pub fn evaluate(
        &mut self,
        active: &mut BTreeMap<String, Alert>,
        input: &AlertInput,
        extra: &[TrendAlert],
    ) -> Outcome {
        let now = input.now_ms;
        let dt = if self.last > 0 {
            (now - self.last).max(0)
        } else {
            0
        };
        if self.last == 0
            && let Some(start) = self.started
        {
            self.stopped = input
                .hosts
                .iter()
                .map(|h| h.last_seen_ms)
                .filter(|t| *t < start)
                .max();
        }
        let prev = std::mem::replace(&mut self.last, now);
        let mut out = Outcome::default();
        let hosts: BTreeMap<&str, &HostView> = input.hosts.iter().map(|h| (h.name, h)).collect();
        self.recurring.retain(|id, _| active.contains_key(id));

        // Alerts kept only because they recur are off as far as the rules are concerned.
        let is_quiet =
            |r: &BTreeMap<String, Recur>, id: &str| r.get(id).is_some_and(|r| r.quiet.is_some());
        let shown: BTreeMap<String, Alert> = active
            .iter()
            .filter(|(id, _)| !is_quiet(&self.recurring, id))
            .map(|(id, a)| (id.clone(), a.clone()))
            .collect();
        let blind = blind(input, Some(&mut self.unsaid));
        let Conditions {
            mut want,
            carried,
            soft,
        } = conditions(&shown, input, extra, &blind);
        let blocked = self.shared_outage(&mut want, &shown, input, &mut out);

        // 1. Conditions that are not raised yet: how long, and may they be raised now?
        let in_maintenance =
            |a: &Alert| key_of(a) != "outage" && input.maintenance.contains(&a.host);
        let mut waiting: BTreeSet<String> = BTreeSet::new();
        let mut rising: BTreeSet<String> = BTreeSet::new();
        let mut held_back: BTreeSet<String> = BTreeSet::new();
        let mut fresh: Vec<String> = Vec::new();
        self.note_spells(&want, &carried, &blocked, input, prev);
        for (id, a) in &mut want {
            if carried.contains(id) {
                continue;
            }
            if let Some(old) = shown.get(id) {
                if let Some(from) = old.params.get("from") {
                    a.params.insert("from".into(), from.clone());
                }
                if in_maintenance(a) {
                    // It may calm down, not get worse, until the maintenance is over.
                    if a.sev > old.sev || a.sig != old.sig {
                        held_back.insert(id.clone());
                    }
                    a.sev = a.sev.min(old.sev);
                    a.sig = old.sig.clone();
                } else if a.sev > old.sev {
                    // Getting worse, short of critical, must last as long as a new alert.
                    let need = sustain_ms(key_of(a), a.sev);
                    let p = self.pending.entry(id.clone()).or_insert_with(|| Pending {
                        alert: a.clone(),
                        first: now,
                        held: -dt,
                        seen: true,
                        reason: Reason::Short,
                    });
                    if p.seen {
                        p.held += dt;
                    }
                    p.seen = true;
                    if p.held < need {
                        *a = old.clone();
                        rising.insert(id.clone());
                    } else {
                        self.pending.remove(id);
                    }
                }
                continue;
            }
            let block = blocked.get(id).copied();
            let often = block.is_none() && self.often(id, key_of(a), now);
            let not_yet = soft.contains(id) || block.is_some();
            let need = sustain_ms(key_of(a), a.sev);
            let held = match self.pending.get_mut(id) {
                Some(p) => {
                    if p.seen {
                        p.held += dt;
                    }
                    p.seen = true;
                    if a.sev > p.alert.sev || reading(a) >= reading(&p.alert) {
                        p.alert = a.clone();
                    }
                    p.reason = block.unwrap_or(p.reason);
                    p.held
                }
                None => {
                    if not_yet || need > 0 {
                        // A silent host has been silent since it was last seen.
                        let first = (a.code == "host.down")
                            .then(|| a.params.get("last_seen")?.parse().ok())
                            .flatten()
                            .unwrap_or(now);
                        self.pending.insert(
                            id.clone(),
                            Pending {
                                alert: a.clone(),
                                first,
                                held: 0,
                                seen: true,
                                reason: block.unwrap_or(Reason::Short),
                            },
                        );
                    }
                    0
                }
            };
            let early = not_yet || held < need;
            if early && !often {
                waiting.insert(id.clone());
            } else if in_maintenance(a) {
                held_back.insert(id.clone());
                waiting.insert(id.clone());
            } else {
                if let Some(p) = self.pending.remove(id)
                    && p.first < now
                {
                    let first = self.spells.get(id).filter(|_| early);
                    let first = first.and_then(|s| s.front()).map_or(p.first, |s| s.0);
                    a.params.insert("from".into(), first.to_string());
                }
                if early {
                    self.on_off.insert(id.clone());
                }
                fresh.push(id.clone());
            }
        }

        // 2. Maintenance: log when a held-back condition starts and when it is over.
        for id in &held_back {
            if !self.maintenance.contains_key(id) {
                let a = want[id].clone();
                self.pending.remove(id);
                out.notes.push(self.notes.episode(
                    &a,
                    Reason::Maintenance,
                    0,
                    Phase::Start,
                    true,
                    now,
                ));
                self.maintenance.insert(id.clone(), (a, now));
            }
            // Its waiting time is served: it is raised as soon as the maintenance ends.
            if let (true, Some((a, since))) = (waiting.contains(id), self.maintenance.get(id)) {
                self.pending.insert(
                    id.clone(),
                    Pending {
                        alert: a.clone(),
                        first: *since,
                        held: DAY_MS,
                        seen: true,
                        reason: Reason::Maintenance,
                    },
                );
            }
        }
        let over: Vec<String> = self
            .maintenance
            .iter()
            .filter(|(id, (a, _))| !held_back.contains(*id) && known(&hosts, &blind, a, now))
            .map(|(id, _)| id.clone())
            .collect();
        for id in over {
            if let Some((a, since)) = self.maintenance.remove(&id) {
                out.notes.push(self.notes.episode(
                    &a,
                    Reason::Maintenance,
                    now - since,
                    Phase::End,
                    true,
                    now,
                ));
            }
        }
        want.retain(|id, _| !waiting.contains(id));

        // 3. Conditions that ended before they were raised.
        let mut ended = Vec::new();
        for (id, p) in &mut self.pending {
            if waiting.contains(id) || rising.contains(id) {
                continue;
            }
            if known(&hosts, &blind, &p.alert, now) {
                ended.push(id.clone());
            } else {
                p.seen = false;
            }
        }
        for id in ended {
            if let Some(p) = self.pending.remove(&id)
                && p.reason != Reason::Maintenance
            {
                let m = in_maintenance(&p.alert);
                let ms = now - p.first;
                out.notes.push(
                    self.notes
                        .episode(&p.alert, p.reason, ms, Phase::Whole, m, now),
                );
            }
        }

        // 4. A temperature must stay normal for a moment before its alert clears.
        for (id, a) in &shown {
            if want.contains_key(id) || !temp_key(key_of(a)) {
                self.clearing.remove(id);
            } else if now - *self.clearing.entry(id.clone()).or_insert(now) < TEMP_CLEAR_MS {
                want.insert(id.clone(), a.clone());
            } else {
                self.clearing.remove(id);
            }
        }
        self.clearing.retain(|id, _| shown.contains_key(id));
        self.keep_on_off(&mut want, &shown, now);

        let known = |a: &Alert| known(&hosts, &blind, a, now);
        self.recur(active, &mut want, &fresh, &known, dt, now, &mut out);

        out.transitions = apply(active, want, now);
        self.persisting(active, &in_maintenance, input.snoozed, now, &mut out);
        self.growing(active, input.snoozed, now, &mut out);
        out.changed |= !out.transitions.is_empty();
        out
    }

    /// Remember when each condition held. Conditions carried over from before are not a reading.
    fn note_spells(
        &mut self,
        want: &BTreeMap<String, Alert>,
        carried: &BTreeSet<String>,
        blocked: &BTreeMap<String, Reason>,
        input: &AlertInput,
        prev: i64,
    ) {
        let now = input.now_ms;
        let mut held: Vec<(String, i64)> = want
            .iter()
            .filter(|(id, a)| !carried.contains(*id) && key_of(a) != "stale")
            .map(|(id, _)| (id.clone(), now))
            .collect();
        // A silence counts from its start. One shared with others, or planned, says nothing
        // about this host.
        for h in &input.hosts {
            let id = format!("{}/stale", h.name);
            if now - h.last_seen_ms >= SILENCE_MIN_MS
                && !blocked.contains_key(&id)
                && !input.maintenance.contains(h.name)
            {
                held.push((id, h.last_seen_ms));
            }
        }
        for (id, from) in held {
            let s = self.spells.entry(id).or_default();
            match s.back_mut() {
                Some(l) if l.1 >= prev => l.1 = now,
                Some(l) => {
                    let from = from.max(l.1);
                    s.push_back((from, now));
                }
                None => s.push_back((from, now)),
            }
        }
        self.spells.retain(|_, s| {
            while s.front().is_some_and(|(_, to)| now - to >= SHARE_KEEP_MS) {
                s.pop_front();
            }
            !s.is_empty()
        });
    }

    fn often(&mut self, id: &str, key: &str, now: i64) -> bool {
        self.spells
            .get_mut(id)
            .is_some_and(|s| often(key, s.make_contiguous(), now))
    }

    /// An alert raised for its share of the time does not clear in every short pause.
    fn keep_on_off(
        &mut self,
        want: &mut BTreeMap<String, Alert>,
        shown: &BTreeMap<String, Alert>,
        now: i64,
    ) {
        let spells = &mut self.spells;
        self.on_off.retain(|id| {
            let Some(a) = want.get(id).or_else(|| shown.get(id)) else {
                return false;
            };
            let w = share_window_ms(key_of(a));
            let ms = spells
                .get_mut(id)
                .map_or(0, |s| covered(s.make_contiguous(), w, now));
            if !want.contains_key(id) {
                if ms * 100 < SHARE_CLEAR_PCT * w {
                    return false;
                }
                want.insert(id.clone(), a.clone());
            }
            if let Some(a) = want.get_mut(id) {
                let base = a.detail.split(SHARE_MARK).next().unwrap_or("");
                a.detail = format!(
                    "{base}{SHARE_MARK}{}% of the last {} min",
                    ms * 100 / w,
                    w / 60_000
                );
            }
            true
        });
    }

    /// Step 5: count raises; keep an alert that keeps coming back instead of clearing it.
    #[allow(clippy::too_many_arguments)]
    fn recur(
        &mut self,
        active: &BTreeMap<String, Alert>,
        want: &mut BTreeMap<String, Alert>,
        fresh: &[String],
        known: &dyn Fn(&Alert) -> bool,
        dt: i64,
        now: i64,
        out: &mut Outcome,
    ) {
        self.raises.retain(|_, t| {
            while t.front().is_some_and(|x| now - x >= DAY_MS) {
                t.pop_front();
            }
            !t.is_empty()
        });
        for id in fresh {
            let times = self.raises.entry(id.clone()).or_default();
            times.push_back(now);
            let recent = times.iter().filter(|t| now - **t < RECUR_WINDOW_MS).count();
            if let Some(r) = self.recurring.get_mut(id) {
                if let Some(a) = want.get(id) {
                    out.notes.push(Notes::round(a, now, None, now));
                }
                r.quiet = None;
                r.round = Some(now);
                r.again = true;
                out.changed = true;
            } else if recent > RECUR_RETURNS {
                self.recurring.insert(
                    id.clone(),
                    Recur {
                        round: Some(now),
                        ..Default::default()
                    },
                );
            }
        }
        // One round that has lasted for a day is not "coming back" any more: a plain alert.
        let raises = &self.raises;
        self.recurring.retain(|id, r| {
            let plain = r.quiet.is_none() && raises.get(id).map_or(0, VecDeque::len) <= 1;
            if plain && let Some(a) = want.get_mut(id) {
                if let Some(i) = a.detail.find(RECUR_MARK) {
                    a.detail.truncate(i);
                }
                for k in ["recur", "true_ms", "round", "again", "told"] {
                    a.params.remove(k);
                }
            }
            !(plain && want.contains_key(id))
        });
        let mut done = Vec::new();
        for (id, r) in &mut self.recurring {
            if !want.contains_key(id) {
                let Some(a) = active.get(id) else { continue };
                match &mut r.quiet {
                    None => {
                        r.quiet = Some(now);
                        out.changed = true;
                        if let Some(start) = r.round {
                            r.held += now - start;
                            out.notes.push(Notes::round(a, start, Some(now), now));
                        }
                    }
                    // Not being able to look is not quiet.
                    Some(q) if !known(a) => *q += dt,
                    Some(q) if now - *q >= RECUR_QUIET_MS => {
                        done.push(id.clone());
                        continue;
                    }
                    Some(_) => {}
                }
                want.insert(id.clone(), a.clone());
            }
            let Some(a) = want.get_mut(id) else { continue };
            let n = self.raises.get(id).map_or(1, VecDeque::len);
            let base = a.detail.split(RECUR_MARK).next().unwrap_or("").to_string();
            a.detail = format!(
                "{base}{RECUR_MARK}{n} times in 24 h{}",
                if r.quiet.is_some() { ", ok now" } else { "" }
            );
            a.params.insert("recur".into(), n.to_string());
            a.params.insert("true_ms".into(), r.held.to_string());
            if let Some(t) = r.round {
                a.params.insert("round".into(), t.to_string());
            }
            if r.again {
                a.params.insert("again".into(), "1".into());
            }
            if let Some(t) = r.told {
                a.params.insert("told".into(), t.to_string());
            }
            match r.quiet {
                Some(q) => a.params.insert("quiet_since".into(), q.to_string()),
                None => a.params.remove("quiet_since"),
            };
        }
        for id in done {
            self.recurring.remove(&id);
        }
    }

    /// Step 6: a round of a recurring alert that does not go away is a real fault: say so, at
    /// most once an hour. A critical one is told as soon as it is back, at most once in 30
    /// minutes: if the last word is younger, when those are over and it still holds.
    fn persisting(
        &mut self,
        active: &mut BTreeMap<String, Alert>,
        in_maintenance: &dyn Fn(&Alert) -> bool,
        snoozed: &BTreeSet<String>,
        now: i64,
        out: &mut Outcome,
    ) {
        for (id, r) in &mut self.recurring {
            let (Some(a), Some(round)) = (active.get_mut(id), r.round) else {
                continue;
            };
            if let Some(t) = out.transitions.iter().find(|t| t.alert.id == *id) {
                if t.kind == TransitionKind::Escalated && !snoozed.contains(id) {
                    r.told = Some(now);
                    a.params.insert("told".into(), now.to_string());
                }
                continue;
            }
            let long = now - round >= PERSIST_MS;
            let due = if a.sev >= Severity::Crit {
                now - r.told.unwrap_or(0).max(a.since) >= RETELL_CRIT_MS
            } else {
                long && r.told.is_none_or(|t| now - t >= RETELL_MS)
            };
            if !r.again
                || r.quiet.is_some()
                || r.told.is_some_and(|t| t >= round)
                || !due
                || in_maintenance(a)
                || snoozed.contains(id)
            {
                continue;
            }
            r.told = Some(now);
            a.params.insert("told".into(), now.to_string());
            out.transitions
                .push(tell(a, if long { "1" } else { "again" }));
        }
    }

    /// A shared outage that took more hosts, once no further one has followed for a while.
    fn growing(
        &mut self,
        active: &mut BTreeMap<String, Alert>,
        snoozed: &BTreeSet<String>,
        now: i64,
        out: &mut Outcome,
    ) {
        let Some(o) = &mut self.outage else { return };
        let Some(a) = active.values_mut().find(|a| key_of(a) == "outage") else {
            return;
        };
        if o.grown.is_some_and(|t| now - t >= SHARED_WINDOW_MS) && !snoozed.contains(&a.id) {
            o.grown = None;
            a.params.remove("grown");
            out.transitions.push(tell(a, "grew"));
        }
    }

    /// Hosts that vanish together are one problem (the hub's link, a switch, the power).
    /// Puts the `outage` alert into `want` and returns the `stale` ids that must wait.
    fn shared_outage(
        &mut self,
        want: &mut BTreeMap<String, Alert>,
        shown: &BTreeMap<String, Alert>,
        input: &AlertInput,
        out: &mut Outcome,
    ) -> BTreeMap<String, Reason> {
        let now = input.now_ms;
        let grace = self.started.is_some_and(|t| now - t < START_GRACE_MS);
        let stale_id = |h: &str| format!("{h}/stale");
        let remote: BTreeMap<&str, i64> = input
            .hosts
            .iter()
            .filter(|h| h.name != input.hub_host && !input.maintenance.contains(h.name))
            .map(|h| (h.name, h.last_seen_ms))
            .collect();
        let down = |seen: i64| now - seen >= DOWN_AFTER_MS;
        // Hosts still silent since the hub stopped went down together, however long it was off.
        let stopped = self.stopped;
        let recent = |seen: i64| {
            now - seen <= FRESH_MS
                || stopped
                    .is_some_and(|t| (t - DOWN_AFTER_MS - SHARED_WINDOW_MS..=t).contains(&seen))
        };
        // Silent hosts without an alert of their own, by when they were last seen.
        let mut silent: Vec<(i64, &str)> = remote
            .iter()
            .filter(|(h, seen)| {
                now - **seen >= LATE_AFTER_MS && recent(**seen) && !shown.contains_key(&stale_id(h))
            })
            .map(|(h, seen)| (*seen, *h))
            .collect();
        silent.sort_unstable();

        if let Some(o) = &mut self.outage {
            let before = o.members.len();
            o.members.retain(|h, _| !input.maintenance.contains(h));
            let gone = o.members.len();
            o.members
                .retain(|h, _| remote.get(h.as_str()).is_none_or(|t| down(*t)));
            if o.members.len() < gone {
                o.returned = Some(now);
            }
            for (seen, h) in &silent {
                let near = o
                    .members
                    .values()
                    .any(|m| (m - seen).abs() <= SHARED_WINDOW_MS);
                if down(*seen) && near && !o.members.contains_key(*h) {
                    o.members.insert(h.to_string(), *seen);
                    if o.affected.insert(h.to_string(), *seen).is_none() {
                        o.grown = Some(now);
                    }
                    out.changed = true;
                }
            }
            out.changed |= o.members.len() != before;
            let settled = o.returned.is_some_and(|t| now - t >= SHARED_SETTLE_MS);
            if o.members.is_empty() {
                self.outage = None;
                self.stopped = None;
            } else if settled && !grace {
                // The hub may have restarted since and never heard of a host that is still
                // down: there is no reading to raise it from, so raise it here.
                for (h, seen) in o.members.iter().filter(|(h, _)| {
                    !input.hosts.iter().any(|x| x.name == h.as_str())
                        && !shown.contains_key(&stale_id(h))
                }) {
                    let id = stale_id(h);
                    want.insert(
                        id.clone(),
                        Alert {
                            id,
                            sev: Severity::Crit,
                            host: h.clone(),
                            title: "Agent not reporting".into(),
                            detail: "not heard from since before the hub restarted".into(),
                            code: "host.down".into(),
                            params: [("last_seen".to_string(), seen.to_string())].into(),
                            ..Default::default()
                        },
                    );
                }
                self.outage = None;
                self.stopped = None;
            }
        } else if !grace {
            // Largest group of down hosts last seen within one window.
            let group = silent
                .iter()
                .map(|(from, _)| {
                    silent
                        .iter()
                        .filter(|(t, _)| t >= from && t - from <= SHARED_WINDOW_MS && down(*t))
                        .map(|(t, h)| (h.to_string(), *t))
                        .collect::<BTreeMap<_, _>>()
                })
                .max_by_key(BTreeMap::len)
                .unwrap_or_default();
            if shared(group.len(), remote.len()) {
                self.outage = Some(Outage {
                    affected: group.clone(),
                    members: group,
                    ..Default::default()
                });
            }
        }

        let mut blocked = BTreeMap::new();
        for (seen, h) in &silent {
            let id = stale_id(h);
            if self
                .outage
                .as_ref()
                .is_some_and(|o| o.members.contains_key(*h))
            {
                blocked.insert(id, Reason::Outage);
            } else if grace {
                blocked.insert(id, Reason::Grace);
            } else if self.outage.is_none() && down(*seen) {
                // Others are silent too but not down yet: wait (at most the window) to see
                // whether this is one outage or one host.
                let together = silent.iter().any(|(from, _)| {
                    let n = silent
                        .iter()
                        .filter(|(t, _)| t >= from && t - from <= SHARED_WINDOW_MS)
                        .count();
                    (0..=SHARED_WINDOW_MS).contains(&(seen - from)) && shared(n, remote.len())
                });
                if together {
                    blocked.insert(id, Reason::Outage);
                }
            }
        }
        // A long outage outlives the "just went silent" list above.
        for h in self.outage.iter().flat_map(|o| o.members.keys()) {
            if !shown.contains_key(&stale_id(h)) {
                blocked.insert(stale_id(h), Reason::Outage);
            }
        }
        if grace {
            for h in &input.hosts {
                blocked.entry(stale_id(h.name)).or_insert(Reason::Grace);
            }
        }

        if let Some(o) = &self.outage {
            let host = if input.hub_host.is_empty() {
                "hub"
            } else {
                input.hub_host
            };
            let names: Vec<&str> = o.affected.keys().map(String::as_str).collect();
            let seen: Vec<String> = o.affected.values().map(i64::to_string).collect();
            let missing: Vec<&str> = o.members.keys().map(String::as_str).collect();
            let unheard = o
                .affected
                .keys()
                .filter(|h| !remote.contains_key(h.as_str()))
                .count();
            let (n, total) = (names.len(), remote.len() + unheard);
            let id = format!("{host}/outage");
            let grown = o.grown.map(|t| ("grown".to_string(), t.to_string()));
            want.insert(
                id.clone(),
                Alert {
                    id,
                    sev: Severity::Crit,
                    host: host.to_string(),
                    title: format!("{n} of {total} hosts stopped reporting together"),
                    detail: if missing.len() < names.len() {
                        format!(
                            "{}; still missing: {}",
                            names.join(", "),
                            missing.join(", ")
                        )
                    } else {
                        format!("{}; check the hub's network link first", names.join(", "))
                    },
                    code: "hub.link".into(),
                    params: [
                        ("hosts", names.join(",")),
                        ("n", n.to_string()),
                        ("total", total.to_string()),
                        ("last_seen", seen.join(",")),
                        ("missing", missing.join(",")),
                    ]
                    .map(|(k, v)| (k.to_string(), v))
                    .into_iter()
                    .chain(grown)
                    .collect(),
                    sig: missing.join(","),
                    ..Default::default()
                },
            );
        }
        blocked
    }
}

/// An update that is sent although nothing was raised; `why` as in `transition_event`.
fn tell(a: &Alert, why: &str) -> Transition {
    let mut alert = a.clone();
    alert.params.insert("persist".into(), why.into());
    Transition {
        kind: TransitionKind::Updated,
        alert,
        prev: Some(a.clone()),
    }
}

/// 2 or more hosts, and at least half of the known remote ones.
fn shared(n: usize, total: usize) -> bool {
    n >= 2 && 2 * n >= total
}
