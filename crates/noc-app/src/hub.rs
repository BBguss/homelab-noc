use crate::events::{EventRing, Upsert};
use crate::hostrec::{HostRec, Point};
use crate::ports::{AckStore, AlertStore, Bus, CapacityStore, DayReader, EventLog};
use crate::smartstore::{SAVE_EVERY_MS, SmartStore};
use jiff::tz::TimeZone;
use jiff::{Timestamp, ToSpan};
use noc_domain::alert::ack::AckError;
use noc_domain::alert::{
    AckMode, AckRec, AckView, Acks, Alert, AlertInput, AlertOut, HostView, Lift, MuteView,
    SavedAlert, SshFailTracker, Tracker, WebAccessTracker, alert_order, transition_event,
};
use noc_domain::autofold::{self, AutoFold, When};
use noc_domain::classify::codes;
use noc_domain::event::{Event, Fields};
use noc_domain::severity::{Category, Severity};
use noc_domain::smarttrend::{SmartHistory, SmartTrends};
use noc_domain::timefmt::{day, hour};
use noc_proto::{HostOut, HostSnap, Ingest, Snapshot};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

const SNAPSHOT_EVENTS: usize = 500;
const KEEP_DAYS: i32 = 14;
/// A folded event that keeps repeating is journaled at most this often; the latest version
/// in between waits in `Journal::pending` (the live view and SSE still get every update).
pub const JOURNAL_COALESCE_MS: i64 = 30_000;
/// Rolling `auto-…` events (folded repetitive logins) are journaled this often, as is any
/// other event that has kept repeating for `BUSY_AFTER` writes.
const AUTO_JOURNAL_COALESCE_MS: i64 = 5 * 60_000;
const BUSY_AFTER: u32 = 10;
/// Rolling `fold-…` events are journaled this often, and on entering a new hour: what an
/// unclean stop can lose of their counts.
const FOLD_JOURNAL_COALESCE_MS: i64 = 10 * 60_000;
const JOURNAL_FORGET_MS: i64 = 10 * 60_000;
const JOURNAL_PRUNE_AT: usize = 4096;

/// Write coalescing for the event journal: without it a message repeating every second
/// appends a line per repeat (hundreds of MB a day, and a slow hub start replaying them).
#[derive(Default)]
struct Journal {
    /// id -> when it was last appended, and how often.
    written: HashMap<String, (i64, u32)>,
    /// id -> newest version not appended yet.
    pending: HashMap<String, Event>,
}

/// Build it with `..Default::default()`: fields get added.
pub struct HubConfig {
    pub ignore_units: BTreeSet<String>,
    pub tz: TimeZone,
    pub hostname: String,
    pub version: String,
    /// Git commit of this hub (`State::agent_build` form); empty when unknown.
    pub build: String,
    /// Commit time of `build` (unix ms); 0 unknown.
    pub built: i64,
}

impl Default for HubConfig {
    fn default() -> Self {
        HubConfig {
            ignore_units: BTreeSet::new(),
            tz: TimeZone::UTC,
            hostname: String::new(),
            version: String::new(),
            build: String::new(),
            built: 0,
        }
    }
}

/// Hub use cases. Not internally synchronized: wrap in `Arc<Mutex<Hub>>`.
pub struct Hub {
    cfg: HubConfig,
    log: Box<dyn EventLog>,
    store: Box<dyn AlertStore>,
    bus: Arc<dyn Bus>,
    pub(crate) hosts: BTreeMap<String, HostRec>,
    ring: EventRing,
    alerts: BTreeMap<String, Alert>,
    /// How long conditions have held, shared outages, recurring alerts.
    tracker: Tracker,
    ssh: SshFailTracker,
    autologin: noc_domain::autologin::AutoLogin,
    /// Routine sudo, firewall and log lines, folded into rolling events.
    autofold: AutoFold,
    web: WebAccessTracker,
    flap: noc_domain::flap::FlapTracker,
    /// OOM kills and memory pressure per host (`oom`, `mempressure` alerts).
    mem: noc_domain::memwatch::MemWatch,
    journal: Journal,
    capacity: noc_domain::capacity::History,
    capacity_store: Option<Box<dyn CapacityStore>>,
    /// Daily SMART snapshots per disk, with the optional file behind them.
    smart: SmartTrends,
    smart_store: Option<Box<dyn SmartStore>>,
    smart_dirty: bool,
    smart_saved: i64,
    /// Disambiguates ids of events recorded in the same millisecond.
    seq: u64,
    /// Operator acknowledgements by alert id, with the optional file behind them.
    acks: Acks,
    ack_store: Option<Box<dyn AckStore>>,
    pub(crate) maint: crate::maint::Maint,
    /// Which hosts there are, so that one that died before a restart is not forgotten.
    host_store: Option<Box<dyn crate::HostStore>>,
    /// When the hosts were last saved, and how many.
    hosts_saved: (i64, usize),
    /// Clock of the last `eval` (for publishes outside it).
    last_now: i64,
    /// The same, readable without the hub lock: how health checks see a stuck hub.
    beat: Arc<AtomicI64>,
}

/// How often the hosts' last-seen times are written.
const HOSTS_SAVE_MS: i64 = 60_000;

/// How long to wait before appending `ev`'s next version, after `writes` earlier ones.
fn journal_coalesce_ms(ev: &Event, writes: u32) -> i64 {
    if ev.id.starts_with(autofold::ID_PREFIX) {
        FOLD_JOURNAL_COALESCE_MS
    } else if ev.id.starts_with("auto-") || (writes >= BUSY_AFTER && ev.sev != Severity::Crit) {
        AUTO_JOURNAL_COALESCE_MS
    } else {
        JOURNAL_COALESCE_MS
    }
}

/// Hosts that these alerts say are down, with when each was last seen.
fn down_hosts<'a>(alerts: impl Iterator<Item = &'a Alert>) -> BTreeMap<String, i64> {
    let mut out = BTreeMap::new();
    for a in alerts {
        let list = |k: &str| a.params.get(k).map_or("", String::as_str).split(',');
        let missing: Vec<&str> = match a.code.as_str() {
            "host.down" => vec![&a.host],
            "hub.link" => list("missing").collect(),
            _ => continue,
        };
        let names: Vec<&str> = match a.code.as_str() {
            "host.down" => vec![&a.host],
            _ => list("hosts").collect(),
        };
        for (h, seen) in names.into_iter().zip(list("last_seen")) {
            if let (true, Ok(t)) = (!h.is_empty() && missing.contains(&h), seen.parse()) {
                out.insert(h.to_string(), t);
            }
        }
    }
    out
}

pub(crate) fn warn(what: &str, e: &anyhow::Error) {
    tracing::warn!("{what}: {e:#}");
}

impl Hub {
    pub fn new(
        cfg: HubConfig,
        log: Box<dyn EventLog>,
        alerts: Box<dyn AlertStore>,
        bus: Arc<dyn Bus>,
    ) -> Hub {
        Hub {
            cfg,
            log,
            store: alerts,
            bus,
            hosts: BTreeMap::new(),
            ring: EventRing::default(),
            alerts: BTreeMap::new(),
            tracker: Tracker::default(),
            ssh: SshFailTracker::default(),
            autologin: Default::default(),
            autofold: Default::default(),
            web: WebAccessTracker::default(),
            flap: Default::default(),
            mem: Default::default(),
            journal: Journal::default(),
            capacity: Default::default(),
            capacity_store: None,
            smart: SmartTrends::default(),
            smart_store: None,
            smart_dirty: false,
            smart_saved: 0,
            seq: 0,
            acks: Acks::default(),
            ack_store: None,
            maint: Default::default(),
            host_store: None,
            hosts_saved: (0, 0),
            last_now: 0,
            beat: Arc::default(),
        }
    }

    /// Keep the usage history in `store`: loads it now and saves after every new sample.
    pub fn set_capacity_store(&mut self, store: Box<dyn CapacityStore>) {
        match store.load() {
            Ok(h) => self.capacity = h,
            Err(e) => warn("load capacity", &e),
        }
        self.capacity_store = Some(store);
    }

    /// Keep alert acknowledgements in `store`; loads what it holds.
    pub fn set_ack_store(&mut self, store: Box<dyn AckStore>) {
        match store.load() {
            Ok(a) => self.acks = a,
            Err(e) => warn("load alert acks", &e),
        }
        self.ack_store = Some(store);
    }

    /// Remember in `store` which hosts there are, when each was last heard, and when alerts were
    /// raised. Loads what it holds: until such a host reports again it is known, but offline
    /// and without data. Call it before [`Hub::start`].
    pub fn set_host_store(&mut self, store: Box<dyn crate::HostStore>) {
        match store.load() {
            Ok(known) => {
                self.tracker.restore_raises(known.raises);
                for (name, seen) in known.hosts {
                    let mut rec = HostRec::new(&name);
                    rec.last_seen_ms = seen;
                    self.hosts.entry(name).or_insert(rec);
                }
            }
            Err(e) => warn("load hosts", &e),
        }
        self.host_store = Some(store);
    }

    fn save_hosts(&mut self, now_ms: i64, force: bool) {
        let n = self.hosts.len();
        let (at, saved) = self.hosts_saved;
        if !force && n == saved && now_ms - at < HOSTS_SAVE_MS {
            return;
        }
        self.hosts_saved = (now_ms, n);
        let Some(store) = &self.host_store else {
            return;
        };
        let hosts = self.hosts.iter();
        let known = crate::Known {
            hosts: hosts.map(|(h, r)| (h.clone(), r.last_seen_ms)).collect(),
            raises: self.tracker.raises(),
        };
        if let Err(e) = store.save(&known) {
            warn("save hosts", &e);
        }
    }

    fn save_acks(&self) {
        if let Some(Err(e)) = self.ack_store.as_ref().map(|s| s.save(&self.acks)) {
            warn("save alert acks", &e);
        }
    }

    /// Ack, snooze or mute the active alert `id` on behalf of `by`; logs `alert.acked`.
    pub fn ack(
        &mut self,
        id: &str,
        mode: AckMode,
        until: Option<i64>,
        by: &str,
        now_ms: i64,
    ) -> Result<AckView, AckError> {
        let a = self.alerts.get(id).ok_or(AckError::NotFound)?.clone();
        let view = AckView::from(self.acks.set(&a, mode, until, by, now_ms)?);
        self.save_acks();
        let mut p = Fields::new();
        p.insert("alert".into(), a.id.clone());
        p.insert("title".into(), a.title.clone());
        p.insert("mode".into(), mode.as_str().into());
        if let Some(u) = until {
            p.insert("until".into(), u.to_string());
        }
        p.insert("by".into(), by.to_string());
        let msg = format!(
            "{} {} — {} ({by})",
            mode.as_str().to_uppercase(),
            a.title,
            a.id
        );
        self.record_on(
            &a.host,
            Category::Alert,
            Severity::Notice,
            codes::ALERT_ACKED,
            msg,
            p,
            now_ms,
        );
        self.publish("alerts", &self.alert_list(now_ms));
        Ok(view)
    }

    /// Lift the ack/snooze/mute of `id` (`by` = the operator); false when there was none.
    pub fn unack(&mut self, id: &str, by: &str, now_ms: i64) -> bool {
        let Some(r) = self.acks.remove(id) else {
            return false;
        };
        self.save_acks();
        self.log_unack(id, &r, "manual", Some(by), now_ms);
        self.publish("alerts", &self.alert_list(now_ms));
        true
    }

    fn log_unack(&mut self, id: &str, r: &AckRec, reason: &str, by: Option<&str>, now_ms: i64) {
        let (host, title) = match self.alerts.get(id) {
            Some(a) => (a.host.clone(), a.title.clone()),
            None => (r.host.clone(), r.title.clone()),
        };
        let host = if host.is_empty() {
            self.cfg.hostname.clone()
        } else {
            host
        };
        let mut p = Fields::new();
        p.insert("alert".into(), id.to_string());
        p.insert("title".into(), title.clone());
        p.insert("mode".into(), r.mode.as_str().into());
        p.insert("reason".into(), reason.into());
        if let Some(b) = by {
            p.insert("by".into(), b.to_string());
        }
        let msg = format!("UNACK {title} — {id} ({reason})");
        self.record_on(
            &host,
            Category::Alert,
            Severity::Notice,
            codes::ALERT_UNACKED,
            msg,
            p,
            now_ms,
        );
    }

    /// Every muted alert id (also those not active now), newest first.
    pub fn mutes(&self) -> Vec<MuteView> {
        self.acks.mutes()
    }

    /// Whether `id` is acked, snoozed or muted right now.
    pub fn is_acked(&self, id: &str, now_ms: i64) -> bool {
        self.alerts
            .get(id)
            .is_some_and(|a| self.acks.active(a, now_ms).is_some())
    }

    /// Active alerts that are not acked, snoozed or muted (what notifications consider).
    pub fn unacked_alerts(&self, now_ms: i64) -> impl Iterator<Item = &Alert> {
        self.alerts
            .values()
            .filter(move |a| self.acks.active(a, now_ms).is_none())
    }

    /// Active alerts a message may be about, and whether it has to wait (snoozed, or the host
    /// is in maintenance). Acked and muted ones are left out.
    pub fn alerts_to_tell(&self, now_ms: i64) -> Vec<(&Alert, bool)> {
        let maint = self.maintenance_hosts(now_ms);
        self.alerts
            .values()
            .filter_map(|a| match self.acks.active(a, now_ms).map(|r| r.mode) {
                Some(AckMode::Ack | AckMode::Mute) => None,
                Some(AckMode::Snooze) => Some((a, true)),
                None => Some((a, a.code != "hub.link" && maint.contains(&a.host))),
            })
            .collect()
    }

    /// Sample every mount of a fresh inventory; persist when something was added.
    fn note_capacity(&mut self, host: &str, now_ms: i64) {
        let Some(inv) = self.hosts.get(host).and_then(|h| h.inv.as_ref()) else {
            return;
        };
        let mut added = false;
        let mounts = noc_domain::capacity::distinct_mounts(&inv.mounts);
        for m in &mounts {
            added |= self.capacity.record(host, &m.path, now_ms, m.used, m.total);
        }
        let keep: Vec<&str> = mounts.iter().map(|m| m.path.as_str()).collect();
        let before: usize = self.capacity.0.get(host).map_or(0, |m| m.len());
        self.capacity.retain_mounts(host, &keep);
        let pruned = self.capacity.0.get(host).map_or(0, |m| m.len()) != before;
        if (added || pruned)
            && let Some(s) = &self.capacity_store
            && let Err(e) = s.save(&self.capacity)
        {
            warn("save capacity", &e);
        }
    }

    /// Per host, per mount: forecast plus the usage series (for the Storage page).
    pub fn capacity_report(&self, now_ms: i64) -> serde_json::Value {
        let mut out = serde_json::Map::new();
        for (host, mounts) in &self.capacity.0 {
            let mut m = serde_json::Map::new();
            for (path, series) in mounts {
                m.insert(
                    path.clone(),
                    serde_json::json!({
                        "forecast": noc_domain::capacity::forecast(series, now_ms),
                        "series": series,
                    }),
                );
            }
            out.insert(host.clone(), m.into());
        }
        out.into()
    }

    /// Keep the SMART trend history in `store`; loads what it holds.
    pub fn set_smart_store(&mut self, store: Box<dyn SmartStore>) {
        match store.load() {
            Ok(t) => self.smart = t,
            Err(e) => warn("load smart trends", &e),
        }
        self.smart_store = Some(store);
    }

    /// SMART snapshots of `host` with 7 and 30 day changes.
    pub fn smart_history(&self, host: &str) -> SmartHistory {
        self.smart.history(host)
    }

    fn smart_flush(&mut self, now_ms: i64, force: bool) {
        if !self.smart_dirty || (!force && now_ms - self.smart_saved < SAVE_EVERY_MS) {
            return;
        }
        self.smart_dirty = false;
        self.smart_saved = now_ms;
        if let Some(Err(e)) = self.smart_store.as_ref().map(|st| st.save(&self.smart)) {
            warn("save smart trends", &e);
        }
    }

    /// `n` calendar days before `now_ms` as `YYYY-MM-DD` in the configured zone.
    fn day_back(&self, now_ms: i64, n: i32) -> String {
        let z = Timestamp::from_millisecond(now_ms)
            .unwrap_or(Timestamp::UNIX_EPOCH)
            .to_zoned(self.cfg.tz.clone());
        match z.checked_sub(n.days()) {
            Ok(z) => z.strftime("%Y-%m-%d").to_string(),
            Err(_) => day(now_ms, &self.cfg.tz),
        }
    }

    /// Load yesterday/today events and saved alerts, prune old days, log the start event.
    /// Returns the number of alerts loaded.
    pub fn start(&mut self, now_ms: i64) -> usize {
        let days = [self.day_back(now_ms, 1), self.day_back(now_ms, 0)];
        match self.log.load_days(&days) {
            Ok(evs) => {
                let today = format!("-{}", days[1]);
                for e in evs.iter().filter(|e| e.id.ends_with(&today)) {
                    self.autofold.restore(e);
                }
                self.ring.load(evs);
            }
            Err(e) => warn("load events", &e),
        }
        self.prune(now_ms);
        let n = match self.store.load() {
            Ok(list) => {
                for s in &list {
                    let mut a = s.alert.clone();
                    a.sig = s.sig.clone();
                    self.alerts.insert(a.id.clone(), a);
                }
                list.len()
            }
            Err(e) => {
                warn("load alerts", &e);
                0
            }
        };
        // No list of hosts yet (a hub from before it was kept): those that are down are known
        // from their alerts.
        if self.hosts.is_empty() {
            for (name, seen) in down_hosts(self.alerts.values()) {
                let mut rec = HostRec::new(&name);
                rec.last_seen_ms = seen;
                self.hosts.insert(name, rec);
            }
        }
        for h in self.hosts.values_mut() {
            h.last_seen_ms = h.last_seen_ms.min(now_ms);
        }
        self.tracker.start(&self.alerts, now_ms);
        let mut params = Fields::new();
        params.insert("version".into(), self.cfg.version.clone());
        params.insert("alerts".into(), n.to_string());
        let ev = Event {
            id: format!("hub-start-{now_ms}000000"),
            ts: now_ms,
            last: now_ms,
            count: 1,
            host: self.cfg.hostname.clone(),
            cat: Category::Sys,
            sev: Severity::Notice,
            msg: format!(
                "NOC hub {} started; {n} active alerts loaded from disk",
                self.cfg.version
            ),
            code: Some(codes::HUB_STARTED.into()),
            params,
            ..Default::default()
        };
        self.add_event(ev, now_ms);
        n
    }

    /// Record an event raised by the hub itself (e.g. a dashboard sign-in), attributed to the
    /// hub's host: it is journaled and published like an agent's event. `params` feed the
    /// client-side message for `code`; `msg` is the English fallback.
    pub fn record(
        &mut self,
        cat: Category,
        sev: Severity,
        code: &str,
        msg: String,
        params: Fields,
        now_ms: i64,
    ) {
        let host = self.cfg.hostname.clone();
        self.record_on(&host, cat, sev, code, msg, params, now_ms);
    }

    /// Like [`Hub::record`], but attributed to `host` (e.g. the target of a host action).
    #[allow(clippy::too_many_arguments)]
    pub fn record_on(
        &mut self,
        host: &str,
        cat: Category,
        sev: Severity,
        code: &str,
        msg: String,
        params: Fields,
        now_ms: i64,
    ) {
        self.seq += 1;
        let ev = Event {
            id: format!("{}-{now_ms}-{}", code.replace('.', "-"), self.seq),
            ts: now_ms,
            last: now_ms,
            count: 1,
            host: host.to_string(),
            cat,
            sev,
            msg,
            code: Some(code.to_string()),
            params,
            ..Default::default()
        };
        self.add_event(ev, now_ms);
    }

    pub fn prune(&self, now_ms: i64) {
        let cut = self.day_back(now_ms, KEEP_DAYS);
        if let Err(e) = self.log.prune_before(&cut) {
            warn("prune logs", &e);
        }
    }

    /// Port of Go `handleIngest` (after authentication).
    pub fn ingest(&mut self, inp: Ingest, now_ms: i64) -> HostOut {
        let rec = self
            .hosts
            .entry(inp.host.clone())
            .or_insert_with(|| HostRec::new(&inp.host));
        rec.last_seen_ms = now_ms;
        if inp.state.is_some() {
            rec.state = inp.state;
        }
        let new_inv = inp.inv.is_some();
        if inp.inv.is_some() {
            rec.inv = inp.inv;
            if let Some(v) = &rec.inv {
                self.smart_dirty |= self.smart.record(&inp.host, &v.smart, now_ms);
            }
        }
        if let Some(m) = inp.metrics {
            self.mem.observe(&inp.host, &m, now_ms);
            rec.add(Point::from_metrics(&m));
            rec.metrics = Some(m);
        }
        for mut ev in inp.events {
            ev.host = inp.host.clone();
            self.add_event(ev, now_ms);
        }
        if let Some(rec) = self.hosts.get_mut(&inp.host) {
            crate::flapobs::observe(
                &mut self.flap,
                &inp.host,
                rec.state.as_ref(),
                if new_inv { rec.inv.as_ref() } else { None },
                now_ms,
            );
            rec.flaps = self.flap.rates(&inp.host, now_ms);
        }
        if new_inv {
            self.note_capacity(&inp.host, now_ms);
        }
        self.eval(now_ms);
        let out = self.host_out(&self.hosts[&inp.host], now_ms);
        if new_inv {
            self.publish("host", &out);
        } else {
            self.publish(
                "host",
                &HostOut {
                    inv: None,
                    ..out.clone()
                },
            );
        }
        out
    }

    /// Take one event as if an agent had just sent it (journal replay tools and tests).
    pub fn feed_event(&mut self, ev: Event, now_ms: i64) {
        self.add_event(ev, now_ms);
    }

    /// Port of Go `addEvent`: upsert by id, note SSH failures, persist, publish.
    fn add_event(&mut self, ev: Event, now_ms: i64) {
        if ev.id.is_empty() {
            return;
        }
        // Repetitive successful SSH logins (probes) fold into one rolling event per day.
        let today = day(now_ms, &self.cfg.tz);
        let ring = &self.ring;
        let ev = match self.autologin.filter(&ev, &today, now_ms, |id| {
            ring.get(id).map(|e| {
                let closed = e.fields.get("closed").and_then(|c| c.parse().ok());
                (e.count, closed.unwrap_or(0), e.ts)
            })
        }) {
            noc_domain::autologin::Verdict::Pass => ev,
            noc_domain::autologin::Verdict::Replace(r) => r,
            noc_domain::autologin::Verdict::Drop => return,
        };
        // Routine automation (sudo, firewall, log lines) folds the same way. Failures and
        // anything the trackers below count are never folded.
        let when = When {
            day: &today,
            hour: hour(now_ms, &self.cfg.tz),
            now_ms,
        };
        let ev = match self.autofold.filter(&ev, when) {
            autofold::Verdict::Pass => ev,
            autofold::Verdict::Replace(r) => *r,
            autofold::Verdict::Drop => return,
        };
        let fail = ev.fields.get("result").is_some_and(|r| r == "fail");
        let ip = ev.fields.get("ip").cloned().unwrap_or_default();
        let (host, count) = (ev.host.clone(), ev.count);
        let (times, updated) = match self.ring.upsert(ev.clone()) {
            Upsert::New => (count, false),
            Upsert::Updated { prev_count } => (count.saturating_sub(prev_count), true),
        };
        if fail && !ip.is_empty() {
            for _ in 0..times {
                self.ssh.note(&host, &ip, now_ms);
            }
        }
        if !updated {
            self.mem.note_event(&host, &ev, now_ms);
        }
        if ev.code.as_deref() == Some(codes::WEB_ACCESS) && times > 0 {
            let user = ev.fields.get("user").map_or("", String::as_str);
            self.web.note(&host, user, &ip, times, now_ms);
        }
        self.journal_write(&ev, now_ms);
        self.publish("event", &ev);
    }

    /// Whether `ev`'s next version waits, having been appended a short while ago.
    fn journal_recent(&self, ev: &Event, now_ms: i64) -> bool {
        self.journal.written.get(&ev.id).is_some_and(|&(t, n)| {
            now_ms - t < journal_coalesce_ms(ev, n)
                && (!ev.id.starts_with(autofold::ID_PREFIX)
                    || hour(t, &self.cfg.tz) == hour(now_ms, &self.cfg.tz))
        })
    }

    fn append(&mut self, ev: &Event, now_ms: i64) {
        // A rolling event's last counts belong in its own day's file, also after midnight.
        let at = if ev.id.starts_with(autofold::ID_PREFIX) {
            ev.last
        } else {
            now_ms
        };
        if let Err(e) = self.log.append(ev, &day(at, &self.cfg.tz)) {
            warn("event log", &e);
        }
        let w = self.journal.written.entry(ev.id.clone()).or_default();
        *w = (now_ms, w.1.saturating_add(1));
    }

    /// Journal `ev` now, or (a repeat of an event journaled a short while ago) hold it for
    /// `journal_flush`.
    fn journal_write(&mut self, ev: &Event, now_ms: i64) {
        if self.journal_recent(ev, now_ms) {
            self.journal.pending.insert(ev.id.clone(), ev.clone());
            return;
        }
        self.journal.pending.remove(&ev.id);
        self.append(ev, now_ms);
    }

    /// Append held repeats whose coalescing window has passed; forget old write times.
    fn journal_flush(&mut self, now_ms: i64) {
        let due: Vec<String> = self
            .journal
            .pending
            .iter()
            .filter(|(_, ev)| !self.journal_recent(ev, now_ms))
            .map(|(id, _)| id.clone())
            .collect();
        for id in due {
            if let Some(ev) = self.journal.pending.remove(&id) {
                self.append(&ev, now_ms);
            }
        }
        if self.journal.written.len() > JOURNAL_PRUNE_AT {
            let pending = &self.journal.pending;
            self.journal
                .written
                .retain(|id, (t, _)| pending.contains_key(id) || now_ms - *t < JOURNAL_FORGET_MS);
        }
    }

    /// Append every held repeat now (e.g. before shutdown).
    pub fn flush_journal(&mut self, now_ms: i64) {
        self.smart_flush(now_ms, true);
        self.save_hosts(now_ms, true);
        let held: Vec<Event> = self.journal.pending.drain().map(|(_, e)| e).collect();
        for ev in held {
            self.append(&ev, now_ms);
        }
    }

    /// Recompute alerts, log transitions, persist and publish (Go `evalAlerts`).
    pub fn eval(&mut self, now_ms: i64) {
        self.maintenance_tick(now_ms);
        self.journal_flush(now_ms);
        self.smart_flush(now_ms, false);
        self.save_hosts(now_ms, false);
        let mut trend: Vec<_> = self
            .hosts
            .keys()
            .flat_map(|h| self.smart.alerts(h))
            .collect();
        trend.extend(self.mem.alerts(now_ms));
        let ssh_brute = self.ssh.counts(now_ms);
        let web_access = self.web.counts(now_ms);
        let flaps = self.flap.alerts(now_ms);
        let maintenance = self.maintenance_hosts(now_ms);
        let snoozed = self
            .alerts
            .values()
            .filter(|a| {
                self.acks
                    .active(a, now_ms)
                    .is_some_and(|r| r.mode == AckMode::Snooze)
            })
            .map(|a| a.id.clone())
            .collect();
        let outcome = {
            let input = AlertInput {
                hosts: self
                    .hosts
                    .values()
                    .map(|h| HostView {
                        name: &h.name,
                        last_seen_ms: h.last_seen_ms,
                        metrics: h.metrics.as_ref(),
                        state: h.state.as_ref(),
                        inv: h.inv.as_ref(),
                    })
                    .collect(),
                ignore_units: &self.cfg.ignore_units,
                ssh_brute,
                web_access,
                flaps,
                capacity: self.capacity.alerting(now_ms),
                maintenance: &maintenance,
                snoozed: &snoozed,
                hub_host: &self.cfg.hostname,
                hub_build: &self.cfg.build,
                hub_built: self.cfg.built,
                now_ms,
            };
            self.tracker.evaluate(&mut self.alerts, &input, &trend)
        };
        self.last_now = now_ms;
        let changed = outcome.changed;
        for ev in outcome.notes {
            self.add_event(ev, now_ms);
        }
        for t in &outcome.transitions {
            let mut ev = transition_event(t, now_ms, &self.cfg.tz);
            // Notifications skip transitions of an alert acked at that moment (an escalation
            // or sig change has already lifted a plain ack, so those still go out).
            if let Some(r) = self.acks.active(&t.alert, now_ms) {
                ev.fields.insert("acked".into(), r.mode.as_str().into());
            }
            // Logged, but not sent. A shared outage is about other hosts than the hub's.
            if t.alert.code != "hub.link" && maintenance.contains(&t.alert.host) {
                ev.fields.insert("maintenance".into(), "1".into());
            }
            self.add_event(ev, now_ms);
        }
        let lifted = self.acks.reconcile(&self.alerts, now_ms);
        for (id, r, why) in &lifted {
            if *why != Lift::Cleared {
                self.log_unack(id, r, why.as_str(), None, now_ms);
            }
        }
        if !lifted.is_empty() {
            self.save_acks();
        }
        if changed {
            let saved: Vec<SavedAlert> = self
                .alerts
                .values()
                .map(|a| SavedAlert {
                    alert: a.clone(),
                    sig: a.sig.clone(),
                })
                .collect();
            if let Err(e) = self.store.save(&saved) {
                warn("save alerts", &e);
            }
            self.publish("alerts", &self.alert_list(now_ms));
        } else if !lifted.is_empty() || (!self.alerts.is_empty() && (now_ms / 1000) % 60 % 5 == 0) {
            self.publish("alerts", &self.alert_list(now_ms));
        }
        self.beat.store(now_ms, Ordering::Relaxed);
    }

    /// Time of the last finished evaluation (0 = none yet), updated in place.
    pub fn eval_beat(&self) -> Arc<AtomicI64> {
        self.beat.clone()
    }

    /// Active alerts, worst first, each with the ack that holds on it.
    pub fn alert_list(&self, now_ms: i64) -> Vec<AlertOut> {
        let mut v: Vec<&Alert> = self.alerts.values().collect();
        v.sort_by(|a, b| alert_order(a, b));
        self.acks.decorate(v, now_ms)
    }

    pub(crate) fn publish<T: serde::Serialize>(&self, kind: &'static str, v: &T) {
        match serde_json::to_string(v) {
            Ok(j) => self.bus.publish(kind, j),
            Err(e) => tracing::warn!("serialize {kind}: {e}"),
        }
    }

    pub fn snapshot(&self, now_ms: i64) -> Snapshot {
        let evs = self.ring.as_slice();
        let from = evs.len().saturating_sub(SNAPSHOT_EVENTS);
        Snapshot {
            version: self.cfg.version.clone(),
            build: self.cfg.build.clone(),
            built: self.cfg.built,
            now: now_ms,
            hosts: self
                .hosts
                .values()
                .map(|h| HostSnap {
                    host: self.host_out(h, now_ms),
                    hist: h.history(),
                })
                .collect(),
            events: evs[from..].to_vec(),
            alerts: self.alert_list(now_ms),
        }
    }

    pub fn events_for_day(&self, day: &str) -> anyhow::Result<Vec<Event>> {
        self.log.read_day(day)
    }

    /// The zone day files and reports are cut in.
    pub fn tz(&self) -> TimeZone {
        self.cfg.tz.clone()
    }

    /// Copy of what `history::History` needs from the live state.
    pub fn live(&self, now_ms: i64) -> crate::history::Live {
        crate::history::Live {
            active: self.alert_list(now_ms),
            hosts: self.host_names(),
            maintenance: self.maintenance_hosts(now_ms),
        }
    }

    /// Handle for reading day files without holding the hub lock.
    pub fn day_reader(&self) -> Arc<dyn DayReader> {
        self.log.day_reader()
    }

    /// Drop a host from the dashboard (after its agent token was revoked): its live state and
    /// active alerts go; its past events stay in the log. Returns whether the host was known.
    pub fn forget(&mut self, host: &str) -> bool {
        let known = self.hosts.remove(host).is_some();
        self.flap.forget(host);
        self.maintenance_forget(host);
        self.tracker.forget(host);
        self.save_hosts(self.last_now, true);
        self.mem.forget(host);
        self.capacity.forget_host(host);
        if self.smart.forget(host) {
            self.smart_dirty = true;
            self.smart_flush(0, true);
        }
        let n = self.alerts.len();
        self.alerts.retain(|_, a| a.host != host);
        if self.alerts.len() != n {
            let saved: Vec<SavedAlert> = self
                .alerts
                .values()
                .map(|a| SavedAlert {
                    alert: a.clone(),
                    sig: a.sig.clone(),
                })
                .collect();
            if let Err(e) = self.store.save(&saved) {
                warn("save alerts", &e);
            }
            self.publish("alerts", &self.alert_list(self.last_now));
        }
        known
    }

    pub fn active_alerts(&self) -> &BTreeMap<String, Alert> {
        &self.alerts
    }

    pub fn events(&self) -> &[Event] {
        self.ring.as_slice()
    }

    /// This hub's build and commit time (see `HubConfig`).
    pub fn build(&self) -> (&str, i64) {
        (&self.cfg.build, self.cfg.built)
    }

    /// Every known host with the last state its agent sent.
    pub fn host_states(&self) -> impl Iterator<Item = (&str, Option<&noc_domain::model::State>)> {
        self.hosts
            .iter()
            .map(|(n, h)| (n.as_str(), h.state.as_ref()))
    }
}
