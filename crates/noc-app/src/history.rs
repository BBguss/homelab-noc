//! Alert history read back from the day files, for the noise score, the report and the
//! incident timeline. Blocking file reads: call it on a blocking thread, never while holding
//! the hub lock.
//!
//! Only `alert.*` records are kept (a few hundred a day). A finished day never changes, so it
//! is read once; today is re-read when older than `TODAY_TTL_MS`.
use crate::ports::{DayReader, LineFilter};
use jiff::tz::TimeZone;
use noc_domain::alert::{Alert, AlertOut};
use noc_domain::alertlog::{AlertRec, End, Step, day_bounds, days_between, episodes};
use noc_domain::downtime::is_down;
use noc_domain::event::Event;
use noc_domain::incident::{Incident, Timeline, find};
use noc_domain::noise::{self, NoiseRow};
use noc_domain::report::{self, Report};
use noc_domain::timefmt::day;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, PoisonError};

/// Day files are kept this long, so nothing older can be asked for.
pub const MAX_DAYS: usize = 14;
const TODAY_TTL_MS: i64 = 15_000;
const NOISE_TTL_MS: i64 = 5 * 60_000;

/// What the hub knows right now; copy it out under the lock, then release the lock.
#[derive(Clone, Debug, Default)]
pub struct Live {
    pub active: Vec<AlertOut>,
    pub hosts: BTreeSet<String>,
    pub maintenance: BTreeSet<String>,
}

struct Day {
    read_at: i64,
    /// Read after the day was over: final.
    done: bool,
    /// False: there is no file for that day.
    exists: bool,
    recs: Arc<Vec<AlertRec>>,
}

type NoiseCache = HashMap<u32, (i64, Arc<Vec<NoiseRow>>)>;

pub struct History {
    days: Arc<dyn DayReader>,
    tz: TimeZone,
    /// Locked while reading, so parallel requests share one read.
    cache: Mutex<BTreeMap<String, Day>>,
    noise: Mutex<NoiseCache>,
    /// One timeline scan at a time.
    scan: Mutex<()>,
}

/// Start of an alert whose down time cannot be told from its raise and clear alone.
fn down_since(a: &Alert) -> Option<i64> {
    let recurring = a.code == "host.down" && a.params.contains_key("recur");
    (a.code == "hub.link" || recurring).then_some(a.since)
}

/// The same for one that has cleared.
fn down_cleared(r: &AlertRec) -> Option<i64> {
    let recurring = r.code == "host.down" && r.true_ms.is_some();
    (r.step == Step::Cleared && (r.code == "hub.link" || recurring))
        .then(|| r.ts - r.active_ms.unwrap_or(0))
}

impl History {
    pub fn new(days: Arc<dyn DayReader>, tz: TimeZone) -> History {
        History {
            days,
            tz,
            cache: Mutex::default(),
            noise: Mutex::default(),
            scan: Mutex::default(),
        }
    }

    pub fn today(&self, now: i64) -> String {
        day(now, &self.tz)
    }

    /// Alert records of `days`, oldest first, and how many of the days have a file.
    fn records(&self, days: &[String], now: i64) -> anyhow::Result<(Vec<AlertRec>, usize)> {
        let mut c = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        let today = self.today(now);
        let (mut out, mut found) = (Vec::new(), 0);
        for d in days {
            let fresh = c
                .get(d)
                .is_some_and(|e| e.done || (0..TODAY_TTL_MS).contains(&(now - e.read_at)));
            if !fresh {
                let e = self.read(d, *d < today, now)?;
                c.insert(d.clone(), e);
            }
            if let Some(e) = c.get(d) {
                found += usize::from(e.exists);
                out.extend(e.recs.iter().cloned());
            }
        }
        while c.len() > MAX_DAYS + 1 {
            c.pop_first();
        }
        drop(c);
        out.sort_by_key(|r| r.ts);
        Ok((out, found))
    }

    fn read(&self, d: &str, done: bool, now: i64) -> anyhow::Result<Day> {
        // Last line per id wins.
        let (mut recs, mut at) = (Vec::new(), HashMap::<String, usize>::new());
        let filter = LineFilter {
            contains: "\"alert.",
            ts: None,
        };
        let exists = self.days.scan_day(d, &filter, &mut |ev: Event| {
            let Some(r) = AlertRec::from_event(&ev) else {
                return;
            };
            match at.get(&ev.id) {
                Some(&i) => recs[i] = r,
                None => {
                    at.insert(ev.id, recs.len());
                    recs.push(r);
                }
            }
        })?;
        Ok(Day {
            read_at: now,
            done,
            exists,
            recs: Arc::new(recs),
        })
    }

    /// Noise score over the last `days` calendar days, today included. Cached for 5 minutes.
    pub fn noise(&self, days: u32, live: &Live, now: i64) -> anyhow::Result<Arc<Vec<NoiseRow>>> {
        let days = days.clamp(1, MAX_DAYS as u32);
        let mut c = self.noise.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((at, rows)) = c.get(&days)
            && (0..NOISE_TTL_MS).contains(&(now - at))
        {
            return Ok(rows.clone());
        }
        let span = i64::from(days - 1) * 24 * 3_600_000;
        let list = days_between(now - span, now, days as usize, &self.tz);
        let from = list
            .first()
            .and_then(|d| day_bounds(d, &self.tz))
            .map_or(now, |b| b.0);
        let (recs, _) = self.records(&list, now)?;
        let eps = episodes(&recs, live.active.iter().map(|a| &a.alert));
        let rows = Arc::new(noise::rows(&eps, &recs, from, days));
        c.insert(days, (now, rows.clone()));
        Ok(rows)
    }

    /// Report of calendar day `d`; `None` when the hub has no events of that day.
    pub fn report(&self, d: &str, live: &Live, now: i64) -> anyhow::Result<Option<Report>> {
        let Some((from, to)) = day_bounds(d, &self.tz) else {
            return Ok(None);
        };
        if from > now {
            return Ok(None);
        }
        let list = days_between(from, now, MAX_DAYS + 1, &self.tz);
        if list.first().map(String::as_str) != Some(d) || self.records(&list[..1], now)?.1 == 0 {
            return Ok(None);
        }
        self.build(d, from, to, &list, live, now).map(Some)
    }

    /// Report of the 24 hours before `now` (for the daily message).
    pub fn last_day(&self, live: &Live, now: i64) -> anyhow::Result<Report> {
        let from = now - 24 * 3_600_000;
        let list = days_between(from, now, 3, &self.tz);
        self.build("", from, now + 1, &list, live, now)
    }

    fn build(
        &self,
        d: &str,
        from: i64,
        to: i64,
        list: &[String],
        live: &Live,
        now: i64,
    ) -> anyhow::Result<Report> {
        let (mut recs, _) = self.records(list, now)?;
        // Which hosts of a shared outage are back, and when a recurring alert was quiet, is told
        // by records between its raise and its clear: read back to the raise if it is older.
        let active = live.active.iter().filter_map(|a| down_since(&a.alert));
        let since = recs.iter().filter_map(down_cleared).chain(active).min();
        let first = day_bounds(&list[0], &self.tz).map_or(from, |b| b.0);
        if let Some(t) = since.filter(|&t| t < first) {
            let room = (MAX_DAYS + 1).saturating_sub(list.len());
            let mut all = self
                .records(&days_between(t, first - 1, room, &self.tz), now)?
                .0;
            all.append(&mut recs);
            recs = all;
        }
        recs.retain(|r| r.ts >= from || is_down(&r.code, &r.id));
        Ok(report::build(&report::Input {
            day: d,
            from,
            to,
            now,
            recs: &recs,
            active: &live.active,
            hosts: &live.hosts,
            maintenance: &live.maintenance,
        }))
    }

    /// Timeline around the episode of alert `id` that `ts` points into; `None` when the log
    /// has no such episode. Without `ts`: its newest episode.
    pub fn incident(
        &self,
        id: &str,
        ts: Option<i64>,
        live: &Live,
        now: i64,
    ) -> anyhow::Result<Option<Incident>> {
        const NEAR: i64 = 60_000;
        let oldest = now - (MAX_DAYS as i64 + 1) * 24 * 3_600_000;
        if ts.is_some_and(|t| t > now + NEAR || t < oldest) {
            return Ok(None);
        }
        let all = days_between(ts.unwrap_or(oldest) - NEAR, now, MAX_DAYS + 1, &self.tz);
        let (recs, _) = self.records(&all, now)?;
        let eps = episodes(&recs, live.active.iter().map(|a| &a.alert));
        let found = match ts {
            Some(ts) => find(&eps, id, ts, now),
            None => eps.iter().rfind(|e| e.id == id),
        };
        let Some(e) = found else {
            return Ok(None);
        };
        let mut t = Timeline::new(e, now);
        if e.end == End::Active {
            let a = live.active.iter().find(|a| a.id == e.id);
            t.set_ack(a.and_then(|a| a.ack.clone()));
        }
        let (from, to) = t.window();
        let days = days_between(from, to, MAX_DAYS + 1, &self.tz);
        for r in self.records(&days, now)?.0 {
            t.alert(&r);
        }
        let contains = format!("\"host\":{}", serde_json::to_string(&e.host)?);
        let filter = LineFilter {
            contains: &contains,
            ts: Some((from, to)),
        };
        let _one = self.scan.lock().unwrap_or_else(PoisonError::into_inner);
        for d in &days {
            self.days.scan_day(d, &filter, &mut |ev| t.event(ev))?;
        }
        Ok(Some(t.finish()))
    }
}
