//! The running notifier: owns settings + policy state, turns hub events and 30 s ticks into
//! sends (each in its own task, so a slow channel never blocks the hub), and logs results.
use crate::channels::{self, Endpoints};
use crate::config::{Channel, Settings};
use crate::message::render;
use crate::policy::{ActiveRef, AlertEv, Msg, Outgoing, Policy};
use crate::store::{ConfigStore, LogEntry, NotifyLog, random_bytes, write_private};
use jiff::tz::TimeZone;
use noc_domain::event::Event;
use noc_domain::report::Report;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;
/// Alerts active right now (read from the hub).
pub type ActiveFn = Arc<dyn Fn() -> Vec<ActiveRef> + Send + Sync>;
/// Builds the report of the last 24 h (reads files, so it runs on the blocking pool).
pub type ReportFn = Arc<dyn Fn() -> Option<Report> + Send + Sync>;

pub const TICK: Duration = Duration::from_secs(30);

#[derive(Clone, Debug)]
pub struct Options {
    pub endpoints: Endpoints,
    /// Extra attempts after a failed send.
    pub retries: u32,
    /// Wait before retry n is `n * backoff`.
    pub backoff: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            endpoints: Endpoints::default(),
            retries: 2,
            backoff: Duration::from_secs(3),
        }
    }
}

struct Inner {
    settings: Settings,
    policy: Policy,
    saved_state: String,
}

pub struct Notifier {
    store: ConfigStore,
    log: Arc<NotifyLog>,
    state_path: PathBuf,
    inner: Mutex<Inner>,
    tz: TimeZone,
    clock: Clock,
    client: reqwest::Client,
    opts: Options,
    tx: mpsc::UnboundedSender<AlertEv>,
    rx: Mutex<Option<mpsc::UnboundedReceiver<AlertEv>>>,
}

fn new_id() -> String {
    random_bytes(4)
        .map(hex::encode)
        .unwrap_or_else(|_| format!("{:08x}", jiff::Timestamp::now().subsec_nanosecond()))
}

impl Notifier {
    /// Load settings and state from `dir`. A broken file is logged and replaced by defaults in
    /// memory (the file stays until the next save), so the hub always starts.
    pub fn open(dir: &Path, tz: TimeZone, clock: Clock, opts: Options) -> Arc<Notifier> {
        let store = ConfigStore::new(dir);
        let settings = store.load().unwrap_or_else(|e| {
            tracing::warn!("notify settings: {e:#}");
            Settings::default()
        });
        let state_path = dir.join("notify-state.json");
        let (policy, saved_state) = match std::fs::read_to_string(&state_path) {
            Ok(s) => match serde_json::from_str::<Policy>(&s) {
                Ok(p) => (p, s),
                Err(e) => {
                    tracing::warn!("notify state: {e}");
                    (Policy::default(), String::new())
                }
            },
            Err(_) => (Policy::default(), String::new()),
        };
        let (tx, rx) = mpsc::unbounded_channel();
        Arc::new(Notifier {
            log: Arc::new(NotifyLog::new(dir)),
            store,
            state_path,
            inner: Mutex::new(Inner {
                settings,
                policy,
                saved_state,
            }),
            tz,
            clock,
            client: channels::http_client(),
            opts,
            tx,
            rx: Mutex::new(Some(rx)),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Queue an alert transition (cheap, non-blocking; other events are ignored). A transition
    /// the hub marked `acked` (the alert was acked, snoozed or muted at that moment) is
    /// dropped: no raise, reminder or clear goes out for it. One marked `maintenance` is dropped
    /// too, unless it is over: whoever was told about it hears that (the policy knows who).
    pub fn feed(&self, ev: &Event) {
        if ev.fields.contains_key("acked") {
            return;
        }
        if let Some(a) = AlertEv::from_event(ev)
            && (a.kind == crate::Kind::Cleared || !ev.fields.contains_key("maintenance"))
        {
            let _ = self.tx.send(a);
        }
    }

    /// `feed` for an already-serialized event (what the hub publishes on its bus).
    pub fn feed_json(&self, json: &str) {
        if !json.contains("\"alert.") {
            return;
        }
        if let Ok(ev) = serde_json::from_str::<Event>(json) {
            self.feed(&ev);
        }
    }

    /// Process queued events and tick every `TICK` until the process ends. `report` is called
    /// only when a daily summary goes out; without it (or when it fails) the summary has the
    /// counts and active alerts only.
    pub async fn run(self: Arc<Self>, active: ActiveFn, report: Option<ReportFn>) {
        let Some(mut rx) = self.rx.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            return;
        };
        let mut t = tokio::time::interval_at(tokio::time::Instant::now() + TICK, TICK);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                ev = rx.recv() => match ev {
                    Some(ev) => { self.on_event(&ev); }
                    None => return,
                },
                _ = t.tick() => {
                    let act = active();
                    let rep = match &report {
                        Some(f) if self.summary_due() => {
                            let f = f.clone();
                            tokio::task::spawn_blocking(move || f()).await.ok().flatten()
                        }
                        _ => None,
                    };
                    self.on_tick_with(&act, rep);
                }
            }
        }
    }

    /// Apply one transition now; returns the spawned sends.
    pub fn on_event(&self, ev: &AlertEv) -> Vec<JoinHandle<()>> {
        let now = (self.clock)();
        let mut g = self.lock();
        let out = {
            let Inner {
                settings, policy, ..
            } = &mut *g;
            policy.on_event(ev, settings, now, &self.tz)
        };
        self.after(g, out)
    }

    /// Whether the next tick sends the daily summary.
    pub fn summary_due(&self) -> bool {
        let g = self.lock();
        g.policy.summary_due(&g.settings, (self.clock)(), &self.tz)
    }

    /// Periodic work; returns the spawned sends.
    pub fn on_tick(&self, active: &[ActiveRef]) -> Vec<JoinHandle<()>> {
        self.on_tick_with(active, None)
    }

    /// `on_tick` with the report for a daily summary that is due.
    pub fn on_tick_with(
        &self,
        active: &[ActiveRef],
        report: Option<Report>,
    ) -> Vec<JoinHandle<()>> {
        let now = (self.clock)();
        let mut g = self.lock();
        let out = {
            let Inner {
                settings, policy, ..
            } = &mut *g;
            policy.tick(settings, now, &self.tz, active)
        };
        let mut out = out;
        for o in &mut out {
            if let Msg::Summary(s) = &mut o.msg {
                s.report = report.clone();
            }
        }
        self.after(g, out)
    }

    fn after(&self, mut g: MutexGuard<'_, Inner>, out: Vec<Outgoing>) -> Vec<JoinHandle<()>> {
        match serde_json::to_string(&g.policy) {
            Ok(s) if s != g.saved_state => {
                if let Err(e) = write_private(&self.state_path, s.as_bytes()) {
                    tracing::warn!("notify state: {e:#}");
                }
                g.saved_state = s;
            }
            Ok(_) => {}
            Err(e) => tracing::warn!("notify state: {e}"),
        }
        let lang = g.settings.lang;
        let jobs: Vec<(Channel, Msg)> = out
            .into_iter()
            .filter_map(|o| g.settings.channel(&o.channel).cloned().map(|c| (c, o.msg)))
            .collect();
        drop(g);
        jobs.into_iter()
            .map(|(ch, msg)| {
                let (client, log, ep, clock) = (
                    self.client.clone(),
                    self.log.clone(),
                    self.opts.endpoints.clone(),
                    self.clock.clone(),
                );
                let (retries, backoff) = (self.opts.retries, self.opts.backoff);
                tokio::spawn(async move {
                    let r = render(&msg, lang);
                    let res = channels::send(&client, &ch.kind, &r, &ep, retries, backoff).await;
                    record(&log, clock(), &ch, &msg, &res);
                })
            })
            .collect()
    }

    /// Settings for the API (secrets masked).
    pub fn view(&self) -> serde_json::Value {
        self.lock().settings.masked()
    }

    /// Replace the settings (blank secrets keep their stored values). Returns the masked view.
    pub fn update(&self, mut new: Settings) -> Result<serde_json::Value, String> {
        let mut g = self.lock();
        new.merge_secrets(&g.settings);
        new.validate(new_id)?;
        if let Err(e) = self.store.save(&new) {
            tracing::warn!("notify settings save: {e:#}");
            return Err("could not save settings".into());
        }
        g.settings = new;
        Ok(g.settings.masked())
    }

    /// Send a test message on channel `id` now (one attempt). Ok or the error text.
    pub async fn test(&self, id: &str) -> Result<(), String> {
        let (ch, lang) = {
            let g = self.lock();
            (g.settings.channel(id).cloned(), g.settings.lang)
        };
        let ch = ch.ok_or_else(|| "unknown channel".to_string())?;
        let r = render(&Msg::Test, lang);
        let res = channels::send(
            &self.client,
            &ch.kind,
            &r,
            &self.opts.endpoints,
            0,
            Duration::ZERO,
        )
        .await;
        record(&self.log, (self.clock)(), &ch, &Msg::Test, &res);
        res
    }

    pub fn log(&self, limit: usize) -> Vec<LogEntry> {
        self.log.recent(limit)
    }
}

fn record(log: &NotifyLog, now: i64, ch: &Channel, msg: &Msg, res: &Result<(), String>) {
    let (kind, alert, title) = match msg {
        Msg::Alert(e) => (e.kind.as_str(), e.id.clone(), e.title.clone()),
        Msg::Suppressed(n) => ("suppressed", String::new(), n.to_string()),
        Msg::Summary(_) => ("summary", String::new(), String::new()),
        Msg::Test => ("test", String::new(), String::new()),
    };
    if let Err(e) = res {
        tracing::warn!("notify {} ({}): {e}", ch.name, ch.kind.type_name());
    }
    let entry = LogEntry {
        ts: now,
        channel: ch.id.clone(),
        channel_name: ch.name.clone(),
        channel_type: ch.kind.type_name().into(),
        kind: kind.into(),
        alert,
        title,
        ok: res.is_ok(),
        error: res.as_ref().err().cloned(),
    };
    if let Err(e) = log.append(&entry) {
        tracing::warn!("notify log: {e:#}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use noc_domain::alert::{Alert, Transition, TransitionKind, transition_event};
    use noc_domain::severity::Severity;

    #[test]
    fn feed_json_queues_only_alert_transitions() {
        let d = tempfile::tempdir().unwrap();
        let n = Notifier::open(d.path(), TimeZone::UTC, Arc::new(|| 0), Options::default());
        let a = Alert {
            id: "x".into(),
            sev: Severity::Crit,
            host: "host1".into(),
            title: "t".into(),
            detail: "d".into(),
            since: 0,
            sig: String::new(),
            ..Default::default()
        };
        let t = Transition {
            kind: TransitionKind::Raised,
            alert: a,
            prev: None,
        };
        let ev = transition_event(&t, 1000, &TimeZone::UTC);
        n.feed_json(&serde_json::to_string(&ev).unwrap());
        n.feed_json(r#"{"ts":1,"cat":"SYS","sev":"info","msg":"hello"}"#);
        n.feed_json("not json \"alert.raised\"");
        let mut rx = n.rx.lock().unwrap().take().unwrap();
        let got = rx.try_recv().unwrap();
        assert_eq!((got.kind, got.id.as_str()), (crate::Kind::Raised, "x"));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn during_maintenance_only_clears_are_queued() {
        let d = tempfile::tempdir().unwrap();
        let n = Notifier::open(d.path(), TimeZone::UTC, Arc::new(|| 0), Options::default());
        for kind in [
            TransitionKind::Raised,
            TransitionKind::Updated,
            TransitionKind::Cleared,
        ] {
            let t = Transition {
                kind,
                alert: Alert {
                    id: "x".into(),
                    sev: Severity::Crit,
                    ..Default::default()
                },
                prev: None,
            };
            let mut ev = transition_event(&t, 1000, &TimeZone::UTC);
            ev.fields.insert("maintenance".into(), "1".into());
            n.feed(&ev);
        }
        let mut rx = n.rx.lock().unwrap().take().unwrap();
        assert_eq!(rx.try_recv().unwrap().kind, crate::Kind::Cleared);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn acked_transitions_are_not_queued() {
        let d = tempfile::tempdir().unwrap();
        let n = Notifier::open(d.path(), TimeZone::UTC, Arc::new(|| 0), Options::default());
        let t = Transition {
            kind: TransitionKind::Raised,
            alert: Alert {
                id: "x".into(),
                sev: Severity::Crit,
                ..Default::default()
            },
            prev: None,
        };
        let mut ev = transition_event(&t, 1000, &TimeZone::UTC);
        ev.fields.insert("acked".into(), "mute".into());
        n.feed_json(&serde_json::to_string(&ev).unwrap());
        let mut rx = n.rx.lock().unwrap().take().unwrap();
        assert!(rx.try_recv().is_err());
    }
}
