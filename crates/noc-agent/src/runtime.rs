//! Agent runtime: collector loops, journal pipeline and the push loop.
use crate::collect::inv;
use crate::collect::{MetricsSampler, cmd, coverage, gpu};
use crate::journal;
use crate::outbox::{Gate, Outbox, StateGate};
use crate::sender::Sender;
use jiff::tz::TimeZone;
use noc_domain::classify::Classifier;
use noc_domain::fold::Folder;
use noc_domain::inv::{CollectorStatus, Inventory, Unit};
use noc_domain::model::{Gpu, LostGpu, Metrics, State};
use noc_proto::Ingest;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const SAMPLE_EVERY: Duration = Duration::from_secs(2);
pub const GPU_EVERY: Duration = Duration::from_secs(4);
pub const STATE_EVERY: Duration = Duration::from_secs(15);

pub struct AgentConfig {
    pub hub: String,
    pub token: String,
    pub host: String,
    pub extra_idents: Vec<String>,
    /// `journalctl` on Linux, `log` on macOS; unused on Windows.
    pub journalctl: PathBuf,
    /// Extra `host:port` TCP reachability targets.
    pub reach: Vec<String>,
    /// `--backup name=/glob[,max-age=26h]` specs (also `/etc/noc/backups.conf`).
    pub backups: Vec<String>,
    /// `--cert host:port` TLS expiry targets.
    pub certs: Vec<String>,
    /// `--cert-file` PEM paths.
    pub cert_files: Vec<String>,
    pub docker_socket: PathBuf,
    /// Host actions (opt-in groups, state dir); the poll runs even with none enabled so the
    /// dashboard can show how to enable them.
    pub actions: crate::actions::Settings,
}

/// A periodic data source. A failing `collect` is logged and the last value is kept.
pub trait Collector {
    type Output;
    fn name(&self) -> &'static str;
    fn interval(&self) -> Duration;
    fn collect(&mut self) -> impl Future<Output = anyhow::Result<Self::Output>> + Send;
}

pub struct MetricsCollector {
    sampler: MetricsSampler,
}

impl MetricsCollector {
    pub fn new() -> Self {
        Self {
            sampler: MetricsSampler::new(),
        }
    }
}

impl Default for MetricsCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for MetricsCollector {
    type Output = Metrics;
    fn name(&self) -> &'static str {
        "metrics"
    }
    fn interval(&self) -> Duration {
        SAMPLE_EVERY
    }
    async fn collect(&mut self) -> anyhow::Result<Metrics> {
        Ok(self.sampler.sample(now_ms()))
    }
}

pub struct GpuCollector;

impl Collector for GpuCollector {
    type Output = gpu::Reading;
    fn name(&self) -> &'static str {
        "gpu"
    }
    fn interval(&self) -> Duration {
        GPU_EVERY
    }
    async fn collect(&mut self) -> anyhow::Result<Self::Output> {
        Ok(gpu::read().await)
    }
}

pub struct StateCollector;

impl Collector for StateCollector {
    type Output = (State, cmd::Statuses);
    fn name(&self) -> &'static str {
        "state"
    }
    fn interval(&self) -> Duration {
        STATE_EVERY
    }
    async fn collect(&mut self) -> anyhow::Result<Self::Output> {
        Ok(cmd::StateSampler.sample().await)
    }
}

/// Everything the journal follower and the push loop share.
pub struct AgentState {
    classifier: Classifier,
    folder: Folder,
    outbox: Outbox,
    gate: StateGate,
    host: String,
    gpus: Vec<Gpu>,
    gpus_lost: Option<Vec<LostGpu>>,
    state: Option<State>,
    inv: Inventory,
    inv_seen: bool,
    inv_gate: Gate<Inventory>,
    /// Polled services (macOS, Windows): name → failed, from the last poll; `None` before
    /// the first one.
    svc_prev: Option<HashMap<String, bool>>,
    /// Collector → last run with data (unix ms). Kept out of `inv` so that a run that
    /// changed nothing else does not count as a changed inventory.
    ok_at: BTreeMap<String, i64>,
    /// This agent's own build, sent with the state.
    build: crate::update::BuildInfo,
}

impl AgentState {
    pub fn new(host: String, classifier: Classifier) -> Self {
        Self {
            classifier,
            folder: Folder::new(host.clone()),
            outbox: Outbox::new(),
            gate: StateGate::new(),
            host,
            gpus: Vec::new(),
            gpus_lost: None,
            state: None,
            inv: Inventory::default(),
            inv_seen: false,
            inv_gate: Gate::new(),
            svc_prev: None,
            ok_at: BTreeMap::new(),
            build: Default::default(),
        }
    }

    pub fn set_build(&mut self, b: crate::update::BuildInfo) {
        self.build = b;
    }

    /// Records how a collector fared at `now_ms`.
    pub fn set_status<T>(&mut self, name: &str, o: &inv::Outcome<T>, now_ms: i64) {
        let (state, msg) = o.state();
        let (reason, tool) = coverage::why(&state, &msg);
        if matches!(o, inv::Outcome::Ok(_)) {
            self.ok_at.insert(name.to_string(), now_ms);
        }
        let list = &mut self.inv.collectors;
        let i = list.iter().position(|c| c.name == name).unwrap_or_else(|| {
            let i = list.partition_point(|c| c.name.as_str() < name);
            list.insert(i, CollectorStatus::default());
            i
        });
        list[i] = CollectorStatus {
            name: name.to_string(),
            state,
            msg,
            reason: reason.into(),
            tool,
            ok_at: 0,
        };
        self.inv_seen = true;
    }

    /// The inventory as sent: with the time of each collector's last good run.
    pub fn stamped_inv(&self) -> Inventory {
        let mut v = self.inv.clone();
        for c in &mut v.collectors {
            // A collector that builds its own status may have set `ok_at` itself.
            c.ok_at = c.ok_at.max(self.ok_at.get(&c.name).copied().unwrap_or(0));
        }
        v
    }

    pub fn unit_failed(&mut self, unit: &str, since_ms: i64) {
        self.classifier.unit_failed(unit, since_ms);
    }

    pub fn set_gpus(&mut self, g: Vec<Gpu>, lost: Option<Vec<LostGpu>>) {
        self.gpus = g;
        self.gpus_lost = lost;
    }

    pub fn set_state(&mut self, mut s: State) {
        if cfg!(any(target_os = "macos", windows)) {
            s.failed_units = self.failed_services();
        }
        s.agent_build = self.build.build.clone();
        s.agent_built = self.build.built;
        self.state = Some(s);
    }

    fn failed_services(&self) -> Vec<String> {
        self.inv
            .units
            .iter()
            .filter(|u| u.active == "failed")
            .map(|u| u.name.clone())
            .collect()
    }

    /// One poll of a service manager without a log of state changes (launchd, the
    /// Windows SCM): emits `unit.failed` / `unit.recovered` for services whose failed
    /// state changed since the last poll. Services already failed at the first poll
    /// open an outage silently, like failed systemd units at start-up. A failed service
    /// that disappears (unloaded, uninstalled) counts as recovered.
    pub fn service_poll(&mut self, units: &[Unit], now_ms: i64) {
        let prev = self.svc_prev.take();
        let mut next = HashMap::with_capacity(units.len());
        for u in units {
            let failed = u.active == "failed";
            next.insert(u.name.clone(), failed);
            match &prev {
                None if failed => self.classifier.unit_failed(&u.name, now_ms),
                None => {}
                Some(p) => {
                    if p.get(&u.name).copied().unwrap_or(false) != failed
                        && let Some(ev) = self
                            .classifier
                            .service_change(now_ms, &u.name, failed, &u.sub)
                    {
                        self.emit(ev);
                    }
                }
            }
        }
        if let Some(p) = &prev {
            let gone: Vec<String> = p
                .iter()
                .filter(|(n, f)| **f && !next.contains_key(*n))
                .map(|(n, _)| n.clone())
                .collect();
            for n in gone {
                if let Some(ev) = self.classifier.service_change(now_ms, &n, false, "removed") {
                    self.emit(ev);
                }
            }
        }
        if let Some(st) = self.state.as_mut()
            && cfg!(any(target_os = "macos", windows))
        {
            st.failed_units = next
                .iter()
                .filter(|(_, f)| **f)
                .map(|(n, _)| n.clone())
                .collect();
            st.failed_units.sort();
        }
        self.svc_prev = Some(next);
    }

    /// Apply one inventory source's outcome: record its status, and on success let `put`
    /// store the data. On failure the last good data is kept (an Absent source is cleared).
    pub fn set_inv<T>(
        &mut self,
        name: &str,
        o: inv::Outcome<T>,
        put: impl FnOnce(&mut Inventory, Option<T>),
    ) {
        self.set_status(name, &o, now_ms());
        match o {
            inv::Outcome::Ok(v) => put(&mut self.inv, Some(v)),
            inv::Outcome::Absent(_) => put(&mut self.inv, None),
            _ => {}
        }
    }

    /// Apply a collector that builds its own status (partial results keep the good sections).
    pub fn set_reading<T>(
        &mut self,
        r: inv::sect::Reading<T>,
        put: impl FnOnce(&mut Inventory, Option<T>),
    ) {
        let name = r.status.name.clone();
        self.inv.set_status(&name, r.status.state.clone(), "");
        if let Some(c) = self.inv.collectors.iter_mut().find(|c| c.name == name) {
            *c = r.status;
        }
        put(&mut self.inv, r.value);
        self.inv_seen = true;
    }

    pub fn inventory(&self) -> &Inventory {
        &self.inv
    }

    /// Folds an already classified event (now = its timestamp) and queues it.
    pub fn emit(&mut self, ev: noc_domain::event::Event) {
        let now = ev.ts;
        let ev = self.folder.emit(ev, now);
        self.outbox.enqueue(ev);
    }

    pub fn on_journal(&mut self, entry: &noc_domain::classify::JournalEntry) {
        self.ok_at.insert("log".into(), now_ms());
        if let Some(ev) = self.classifier.classify(entry) {
            self.emit(ev);
        }
    }

    pub fn queue_len(&self) -> usize {
        self.outbox.queue().len()
    }

    /// One push cycle (`agent.go` push). The lock is not held across the HTTP call.
    /// Returns whether the hub accepted the batch.
    #[doc(hidden)]
    pub async fn tick(
        shared: &Mutex<AgentState>,
        sender: &Sender,
        now_ms: i64,
        metrics: Option<Metrics>,
    ) -> bool {
        let (ingest, sent_state) = {
            let s = lock(shared);
            let mut metrics = metrics;
            if let Some(m) = metrics.as_mut() {
                m.gpus = s.gpus.clone();
                m.gpus_lost = s.gpus_lost.clone();
                m.disk_temp = s
                    .inv
                    .hardware
                    .as_ref()
                    .and_then(|h| h.hottest_disk())
                    .map_or(0.0, |(_, t)| t);
            }
            let state = s.state.clone().filter(|st| s.gate.should_send(st, now_ms));
            let inv =
                Some(s.inv.clone()).filter(|v| s.inv_seen && s.inv_gate.should_send(v, now_ms));
            let ingest = Ingest {
                host: s.host.clone(),
                metrics,
                state: state.clone(),
                events: s.outbox.pending(now_ms),
                inv: inv.as_ref().map(|_| s.stamped_inv()),
            };
            (ingest, (state, inv))
        };
        match sender.push(&ingest).await {
            Err(e) => {
                tracing::warn!("push: {e:#} ({} events queued)", ingest.events.len());
                false
            }
            Ok(()) => {
                let mut s = lock(shared);
                s.outbox.ack(&ingest.events, now_ms);
                let (st, iv) = sent_state;
                if let Some(st) = st {
                    s.gate.mark_sent(st, now_ms);
                }
                if let Some(iv) = iv {
                    s.inv_gate.mark_sent(iv, now_ms);
                }
                true
            }
        }
    }
}

/// A poisoned lock means a task panicked mid-update: the state may be half
/// mutated, so die and let the service manager restart the agent.
fn lock(m: &Mutex<AgentState>) -> MutexGuard<'_, AgentState> {
    m.lock().unwrap_or_else(|_| {
        tracing::error!("agent state lock poisoned, exiting");
        std::process::exit(1)
    })
}

/// Named background tasks; if any ends, the agent is unhealthy.
#[derive(Default)]
pub struct Tasks {
    set: tokio::task::JoinSet<()>,
    names: std::collections::HashMap<tokio::task::Id, &'static str>,
}

impl Tasks {
    pub fn spawn(&mut self, name: &'static str, fut: impl Future<Output = ()> + Send + 'static) {
        let h = self.set.spawn(fut);
        self.names.insert(h.id(), name);
    }

    /// Stop every task (and the programs they run).
    pub async fn stop(&mut self) {
        self.set.shutdown().await;
    }

    /// Waits until a task ends or panics and returns its name and how it ended.
    pub async fn first_exit(&mut self) -> (&'static str, String) {
        match self.set.join_next_with_id().await {
            None => ("none", "no tasks".into()),
            Some(Ok((id, ()))) => (self.names[&id], "returned".into()),
            Some(Err(e)) => (
                self.names.get(&e.id()).copied().unwrap_or("unknown"),
                if e.is_panic() {
                    "panicked".into()
                } else {
                    e.to_string()
                },
            ),
        }
    }
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

fn spawn_loop<C>(tasks: &mut Tasks, mut c: C, apply: impl Fn(C::Output) + Send + 'static)
where
    C: Collector + Send + 'static,
{
    tasks.spawn(c.name(), async move {
        loop {
            match c.collect().await {
                Ok(v) => apply(v),
                Err(e) => tracing::warn!("{}: {e:#}", c.name()),
            }
            tokio::time::sleep(c.interval()).await;
        }
    });
}

/// Run `f` every `every` (first run after `delay`, to spread start-up work) and apply it.
fn inv_loop<T, F, Fut>(
    tasks: &mut Tasks,
    shared: &Arc<Mutex<AgentState>>,
    name: &'static str,
    delay: Duration,
    every: Duration,
    f: F,
    put: fn(&mut Inventory, Option<T>),
) where
    T: Send + 'static,
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = inv::Outcome<T>> + Send,
{
    inv_loop_wake(tasks, shared, name, delay, every, None, f, put);
}

/// After a wake-up the source is re-run this much later, so a burst of triggers
/// (a container's die + start) costs one run.
const WAKE_DEBOUNCE: Duration = Duration::from_millis(500);

/// [`inv_loop`] that also re-runs early when `wake` is notified.
#[allow(clippy::too_many_arguments)]
fn inv_loop_wake<T, F, Fut>(
    tasks: &mut Tasks,
    shared: &Arc<Mutex<AgentState>>,
    name: &'static str,
    delay: Duration,
    every: Duration,
    wake: Option<Arc<tokio::sync::Notify>>,
    mut f: F,
    put: fn(&mut Inventory, Option<T>),
) where
    T: Send + 'static,
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = inv::Outcome<T>> + Send,
{
    let s = shared.clone();
    tasks.spawn(name, async move {
        tokio::time::sleep(delay).await;
        loop {
            let o = f().await;
            if let (_, m) = o.state()
                && !m.is_empty()
            {
                tracing::debug!("{name}: {m}");
            }
            lock(&s).set_inv(name, o, put);
            match &wake {
                None => tokio::time::sleep(every).await,
                Some(w) => {
                    tokio::select! {
                        _ = tokio::time::sleep(every) => {}
                        _ = w.notified() => tokio::time::sleep(WAKE_DEBOUNCE).await,
                    }
                }
            }
        }
    });
}

/// Phase 3 sources; each one reports its own status (see `collect::inv`).
fn spawn_inventory(tasks: &mut Tasks, shared: &Arc<Mutex<AgentState>>, cfg: &AgentConfig) {
    let secs = Duration::from_secs;
    let put_units = |v: &mut Inventory, o: Option<(Vec<Unit>, Vec<noc_domain::inv::Timer>)>| {
        let (u, t) = o.unwrap_or_default();
        v.units = u;
        v.timers = t;
    };
    #[cfg(not(any(target_os = "macos", windows)))]
    inv_loop(
        tasks,
        shared,
        "units",
        secs(1),
        secs(60),
        inv::units::sample,
        put_units,
    );
    #[cfg(any(target_os = "macos", windows))]
    {
        let s = shared.clone();
        #[cfg(target_os = "macos")]
        let jobs = Arc::new(tokio::sync::Mutex::new(inv::launchd::Tracker::default()));
        inv_loop(
            tasks,
            shared,
            "units",
            secs(1),
            secs(60),
            move || {
                let s = s.clone();
                #[cfg(target_os = "macos")]
                let jobs = jobs.clone();
                async move {
                    #[cfg(target_os = "macos")]
                    let o = inv::launchd::sample(&mut *jobs.lock().await).await;
                    #[cfg(windows)]
                    let o = inv::winsvc::sample().await;
                    if let inv::Outcome::Ok(u) = &o {
                        lock(&s).service_poll(u, now_ms());
                    }
                    o.map(|u| (u, Vec::new()))
                }
            },
            put_units,
        );
    }
    let docker = Arc::new(tokio::sync::Mutex::new(inv::docker::Docker::new(
        cfg.docker_socket.clone(),
    )));
    // Container events become agent events and refresh the container list right away.
    let docker_wake = Arc::new(tokio::sync::Notify::new());
    let (s, wake, sock) = (
        shared.clone(),
        docker_wake.clone(),
        cfg.docker_socket.clone(),
    );
    tasks.spawn("docker-events", async move {
        let mut tracker = inv::docker_events::Tracker::default();
        inv::docker_events::follow(sock, move |e| {
            if let Some(ev) = tracker.on_event(&e) {
                lock(&s).emit(ev);
            }
            wake.notify_one();
        })
        .await
    });
    inv_loop_wake(
        tasks,
        shared,
        "docker",
        secs(2),
        secs(30),
        Some(docker_wake),
        move || {
            let d = docker.clone();
            async move { d.lock().await.sample().await }
        },
        |v, o| v.containers = o,
    );
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let fw = Arc::new(tokio::sync::Mutex::new(
            inv::firewall::FirewallSampler::default(),
        ));
        inv_loop(
            tasks,
            shared,
            "firewall",
            secs(3),
            secs(60),
            move || {
                let f = fw.clone();
                async move { f.lock().await.sample().await }
            },
            |v, o| v.firewall = o,
        );
    }
    #[cfg(target_os = "macos")]
    let (fw_src, ports_src, mounts_src) = (
        inv::alf::sample,
        inv::lsof::sample,
        inv::mounts::sample_darwin,
    );
    #[cfg(windows)]
    let (fw_src, ports_src, mounts_src) = (
        inv::winfw::sample,
        windows_ports,
        inv::mounts::sample_windows,
    );
    #[cfg(not(any(target_os = "macos", windows)))]
    let (ports_src, mounts_src) = (inv::ports::sample, inv::mounts::sample);
    #[cfg(any(target_os = "macos", windows))]
    inv_loop(
        tasks,
        shared,
        "firewall",
        secs(3),
        secs(60),
        fw_src,
        |v, o| v.firewall = o,
    );
    inv_loop(
        tasks,
        shared,
        "ports",
        secs(4),
        secs(30),
        ports_src,
        |v, o| v.ports = o.unwrap_or_default(),
    );
    inv_loop(
        tasks,
        shared,
        "mounts",
        secs(1),
        secs(30),
        mounts_src,
        |v, o| v.mounts = o.unwrap_or_default(),
    );
    // Hardware + SMART: full scan every 5 min, temperatures every minute.
    let hw = Arc::new(tokio::sync::Mutex::new(inv::hardware::HwSampler::new()));
    let s = shared.clone();
    inv_loop(
        tasks,
        shared,
        "hardware",
        secs(10),
        inv::hardware::TEMP_EVERY,
        move || {
            let (h, s) = (hw.clone(), s.clone());
            async move {
                let o = h.lock().await.sample().await;
                let smart = inv::hardware::smart_outcome(&o);
                lock(&s).set_status("smart", &smart, now_ms());
                o
            }
        },
        |v, o| {
            v.smart = o
                .as_ref()
                .map(inv::hardware::smart_view)
                .unwrap_or_default();
            v.hardware = o;
        },
    );
    // macOS and Windows ask Apple/Microsoft, which is slow: every 6 h.
    #[cfg(target_os = "macos")]
    inv_loop(
        tasks,
        shared,
        "updates",
        secs(60),
        secs(6 * 3600),
        || {
            inv::softwareupdate::sample(
                crate::collect::darwin::sysctl_string("kern.osproductversion").unwrap_or_default(),
            )
        },
        |v, o| v.updates = o,
    );
    #[cfg(windows)]
    inv_loop(
        tasks,
        shared,
        "updates",
        secs(60),
        secs(6 * 3600),
        inv::winupdate::sample,
        |v, o| v.updates = o,
    );
    // Linux: the timer is the full refresh; a changed package database or reboot flag
    // (see `updates_watch`) re-runs it right away.
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let wake = Arc::new(tokio::sync::Notify::new());
        let w = wake.clone();
        tasks.spawn("updates-watch", async move {
            let mut gate = inv::updates_watch::Gate::default();
            loop {
                let fp = tokio::task::spawn_blocking(inv::updates_watch::fingerprint)
                    .await
                    .unwrap_or_default();
                if gate.check(std::time::SystemTime::now(), fp) {
                    w.notify_one();
                }
                tokio::time::sleep(inv::updates_watch::POLL).await;
            }
        });
        inv_loop_wake(
            tasks,
            shared,
            "updates",
            secs(15),
            secs(600),
            Some(wake),
            inv::updates::sample,
            |v, o| v.updates = o,
        );
    }
    inv_loop(
        tasks,
        shared,
        "zfs",
        secs(5),
        secs(300),
        inv::zfs::sample,
        |v, o| v.pools = o.unwrap_or_default(),
    );
    // UPS (NUT / apcupsd): absent on hosts without upsc/apcaccess.
    inv_loop(
        tasks,
        shared,
        "ups",
        secs(8),
        secs(30),
        inv::ups::sample,
        |v, o| v.ups = o.unwrap_or_default(),
    );
    let reach = Arc::new(tokio::sync::Mutex::new(inv::reach::Reach::new(
        cfg.reach.clone(),
    )));
    inv_loop(
        tasks,
        shared,
        "reach",
        secs(2),
        secs(30),
        move || {
            let r = reach.clone();
            async move { r.lock().await.sample().await }
        },
        |v, o| {
            let (n, p) = o.unwrap_or_default();
            v.gateway = n.gateway;
            v.addrs = n.addrs;
            v.reach = p;
        },
    );
    let backups = Arc::new(inv::backups::Backups::new(cfg.backups.clone()));
    inv_loop(
        tasks,
        shared,
        "backups",
        secs(8),
        secs(60),
        move || {
            let b = backups.clone();
            async move { b.sample().await }
        },
        |v, o| v.backups = o.unwrap_or_default(),
    );
    let certs = Arc::new(inv::certs::Certs::new(
        cfg.certs.clone(),
        cfg.cert_files.clone(),
    ));
    inv_loop(
        tasks,
        shared,
        "certs",
        secs(9),
        secs(300),
        move || {
            let c = certs.clone();
            async move { c.sample().await }
        },
        |v, o| v.certs = o.unwrap_or_default(),
    );
}

/// Synology and Proxmox VE facts (Linux only); on other Linux hosts each run is one file check.
fn spawn_appliances(tasks: &mut Tasks, shared: &Arc<Mutex<AgentState>>) {
    let s = shared.clone();
    tasks.spawn("syno", async move {
        let mut c = inv::syno::Sampler::default();
        tokio::time::sleep(Duration::from_secs(6)).await;
        loop {
            let r = c.sample().await;
            lock(&s).set_reading(r, |v, o| v.syno = o);
            tokio::time::sleep(inv::syno::EVERY).await;
        }
    });
    let s = shared.clone();
    tasks.spawn("virt", async move {
        let mut c = inv::virt::Sampler::default();
        tokio::time::sleep(Duration::from_secs(7)).await;
        loop {
            let r = c.sample().await;
            lock(&s).set_reading(r, |v, o| v.virt = o);
            tokio::time::sleep(inv::virt::EVERY).await;
        }
    });
}

#[cfg(windows)]
async fn windows_ports() -> inv::Outcome<Vec<noc_domain::inv::Listen>> {
    match tokio::task::spawn_blocking(crate::collect::windows::listeners).await {
        Ok(v) => inv::Outcome::Ok(v),
        Err(e) => inv::Outcome::Error(format!("ports: {e}")),
    }
}

/// Whether the system log can be followed here. "Ok" says the reader is there; `ok_at`
/// is the last entry it delivered.
fn log_source(prog: &std::path::Path) -> inv::Outcome<()> {
    let name = prog.to_string_lossy();
    if cfg!(windows) || prog.is_file() || inv::on_path(&name) {
        inv::Outcome::Ok(())
    } else {
        inv::Outcome::Absent(format!("{name} not installed"))
    }
}

/// The system log follower for this OS: journald, the macOS unified log, or the Windows
/// event log.
fn spawn_log(tasks: &mut Tasks, shared: &Arc<Mutex<AgentState>>, cfg: &AgentConfig) {
    let s = shared.clone();
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let args = journal::journal_args(&cfg.extra_idents);
        // After an update: first what was logged during the trial.
        let first = std::env::var(crate::update::ENV_LOG_SINCE)
            .ok()
            .and_then(|t| t.parse::<i64>().ok())
            .map(|t| journal::since(&args, t));
        let journalctl = cfg.journalctl.clone();
        tasks.spawn("journal", async move {
            journal::follow_from(
                journalctl,
                first,
                args,
                move |e| lock(&s).on_journal(&e),
                Duration::from_secs(10),
            )
            .await
        });
    }
    #[cfg(target_os = "macos")]
    {
        let args = journal::oslog::log_args(&cfg.extra_idents);
        let log = cfg.journalctl.clone();
        tasks.spawn("journal", async move {
            journal::follow_with(
                log,
                args,
                journal::oslog::parse_line,
                move |e| lock(&s).on_journal(&e),
                Duration::from_secs(10),
            )
            .await
        });
    }
    #[cfg(windows)]
    {
        let _ = cfg;
        tasks.spawn("journal", async move {
            journal::eventlog::follow(move |e| lock(&s).on_journal(&e), Duration::from_secs(10))
                .await
        });
    }
}

pub async fn run_agent(cfg: AgentConfig) -> ! {
    tracing::info!("noc agent host={} hub={}", cfg.host, cfg.hub);
    let tz = TimeZone::system();
    #[allow(unused_mut)]
    let mut classifier = Classifier::new(tz.clone(), cfg.extra_idents.clone());
    #[cfg(not(any(target_os = "macos", windows)))]
    for (unit, since) in cmd::failed_since(&tz).await {
        classifier.unit_failed(&unit, since);
    }
    let shared = Arc::new(Mutex::new(AgentState::new(cfg.host.clone(), classifier)));
    lock(&shared).set_build(cfg.actions.update.build.clone());

    {
        let mut s = lock(&shared);
        for (name, msg) in coverage::unsupported(crate::platform::OS) {
            s.set_status(name, &inv::Outcome::<()>::Absent((*msg).into()), now_ms());
        }
        s.set_status("log", &log_source(&cfg.journalctl), 0);
    }
    let mut tasks = Tasks::default();
    // A build on trial leaves the log alone: whichever build takes over reads all of it.
    if crate::update::trial::Trial::from_env().is_none() {
        spawn_log(&mut tasks, &shared, &cfg);
    }
    let s = shared.clone();
    spawn_loop(&mut tasks, GpuCollector, move |g| {
        let mut s = lock(&s);
        if !cfg!(target_os = "macos") {
            s.set_status("gpu", &g.status, now_ms());
        }
        s.set_gpus(g.gpus, g.lost);
    });
    let s = shared.clone();
    spawn_loop(&mut tasks, StateCollector, move |(st, statuses)| {
        let mut s = lock(&s);
        for (name, o) in &statuses {
            s.set_status(name, o, now_ms());
        }
        s.set_state(st);
    });
    spawn_inventory(&mut tasks, &shared, &cfg);
    if cfg!(target_os = "linux") {
        spawn_appliances(&mut tasks, &shared);
    }
    // A build on trial only reports; the agent that started it owns the action channel.
    let mut trial = crate::update::trial::Trial::from_env();
    let (switch_tx, mut switch_rx) = tokio::sync::mpsc::channel(1);
    let mut settings = cfg.actions.clone();
    settings.update.switch = Some(switch_tx);
    let mut unconfirmed = None;
    match &trial {
        Some(t) => tasks.spawn("trial", t.clone().watch_parent()),
        None => {
            unconfirmed = crate::update::resume(&settings.update);
            tasks.spawn("actions", crate::actions::run(settings.clone()));
        }
    }

    let sender = loop {
        match Sender::new(&cfg.hub, &cfg.token) {
            Ok(s) => break s,
            Err(e) => {
                tracing::error!("sender: {e:#}");
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        }
    };
    let mut mc = MetricsCollector::new();
    let mut last: Option<Metrics> = None;
    let mut tick = tokio::time::interval(mc.interval());
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let mut switch = None;
        tokio::select! {
            _ = tick.tick() => {}
            Some(s) = switch_rx.recv() => switch = Some(s),
            (name, how) = tasks.first_exit() => {
                tracing::error!("task {name} {how}, exiting");
                std::process::exit(1)
            }
        }
        match mc.collect().await {
            Ok(m) => {
                let mut s = lock(&shared);
                for (name, o) in coverage::from_metrics(crate::platform::OS, &m) {
                    s.set_status(name, &o, now_ms());
                }
                drop(s);
                last = Some(m);
            }
            Err(e) => tracing::warn!("{}: {e:#}", mc.name()),
        }
        let ok = AgentState::tick(&shared, &sender, now_ms(), last.clone()).await;
        if ok {
            if let Some(t) = trial.take() {
                t.succeeded(&settings.update.build.build);
            }
            if let Some(u) = unconfirmed.take() {
                tokio::spawn(u.confirm(settings.clone()));
            }
        } else if let Some(u) = unconfirmed.as_mut().filter(|u| u.overdue(&settings.update))
            && u.restore(&settings.update)
        {
            tasks.stop().await;
            crate::update::become_installed(&settings.update, None);
        }
        if let Some(s) = switch {
            // Only go quiet when the hub has everything collected so far.
            if ok {
                let quiet_since = now_ms() / 1000;
                tasks.stop().await;
                // What came in during the last report. A line from this very second may be
                // reported twice; none is lost.
                AgentState::tick(&shared, &sender, now_ms(), last.clone()).await;
                crate::update::switch(&settings, &s.job, &s.manifest, quiet_since).await;
            }
            let _ = s.resume.send(noc_domain::action::Msg::new(
                "not_accepted",
                "The hub did not accept a report just now; try the update again",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamping_keeps_a_later_ok_at_set_by_the_collector() {
        let mut a = AgentState::new("web1".into(), Classifier::new(TimeZone::UTC, Vec::new()));
        let status = |name: &str, ok_at| CollectorStatus {
            name: name.into(),
            ok_at,
            ..Default::default()
        };
        a.inv.collectors = vec![status("syno", 70), status("units", 5), status("virt", 0)];
        a.ok_at.insert("units".into(), 90);
        let got: Vec<i64> = a.stamped_inv().collectors.iter().map(|c| c.ok_at).collect();
        assert_eq!(got, [70, 90, 0]);
    }

    /// Every name in `coverage::ALL` is reported by a loop, by a sample or as unsupported.
    #[tokio::test]
    async fn every_collector_reports_a_status() {
        let cfg = AgentConfig {
            hub: String::new(),
            token: String::new(),
            host: "web1".into(),
            extra_idents: Vec::new(),
            journalctl: "journalctl".into(),
            reach: Vec::new(),
            backups: Vec::new(),
            certs: Vec::new(),
            cert_files: Vec::new(),
            docker_socket: "/nonexistent".into(),
            actions: crate::actions::Settings::new("", "", "web1"),
        };
        let shared = Arc::new(Mutex::new(AgentState::new(
            cfg.host.clone(),
            Classifier::new(TimeZone::UTC, Vec::new()),
        )));
        let mut tasks = Tasks::default();
        // The loops start after a delay and are dropped with `tasks` before that.
        spawn_inventory(&mut tasks, &shared, &cfg);
        let os = crate::platform::OS;
        let mut have: Vec<&str> = tasks.names.values().copied().collect();
        have.extend(coverage::unsupported(os).iter().map(|x| x.0));
        have.extend(
            coverage::from_metrics(os, &Metrics::default())
                .iter()
                .map(|x| x.0),
        );
        // Set beside a loop: `hardware` (smart), GPU and state collectors, the log follower.
        have.extend(["smart", "gpu", "pm2", "tailscale", "sessions", "log"]);
        let missing: Vec<_> = coverage::ALL.iter().filter(|n| !have.contains(n)).collect();
        assert!(
            missing.iter().all(|n| ["syno", "virt"].contains(n)),
            "{missing:?}"
        );
        for n in &have {
            let helper = ["docker-events", "updates-watch"].contains(n);
            assert!(helper || coverage::ALL.contains(n), "{n} is not in ALL");
        }
    }
}
