use super::{Alert, AlertInput, Transition, TransitionKind};
use crate::hw::GPU_TEMP;
use crate::severity::Severity;
use crate::timefmt::go_dur;
use std::collections::{BTreeMap, BTreeSet};

/// Nothing from an agent for this long: its data is old ("late"), shown but not alarming.
pub const LATE_AFTER_MS: i64 = 15_000;
/// Nothing for this long: the host counts as down and alerts.
pub const DOWN_AFTER_MS: i64 = 75_000;
/// A warning temperature must last this long before it is raised.
pub const SUSTAIN_TEMP_MS: i64 = 2 * 60_000;
pub const SUSTAIN_LOAD_MS: i64 = 3 * 60_000;
/// A stopped guest (it may just be restarting).
pub const SUSTAIN_GUEST_MS: i64 = 2 * 60_000;
/// A stopped DSM package: packages are down for minutes while they update.
pub const SUSTAIN_PACKAGE_MS: i64 = 10 * 60_000;

/// GPU memory: warn below this many MiB free.
const VRAM_MIN_FREE_MIB: f64 = 400.0;
/// Failed SSH logins from one address within 5 minutes.
const SSH_FAILS: usize = 5;
/// Wi-Fi signal (dBm): warn below this.
const WIFI_WARN_DBM: f64 = -75.0;

pub(super) fn temp_key(k: &str) -> bool {
    k.starts_with("temp-") || (k.starts_with("gpu") && k.ends_with("-temp"))
}

/// How long the condition behind `key` must hold before it is raised at `sev`; 0 = at once.
/// Critical alerts never wait.
pub fn sustain_ms(key: &str, sev: Severity) -> i64 {
    if sev >= Severity::Crit {
        0
    } else if temp_key(key) {
        SUSTAIN_TEMP_MS
    } else if key == "load" {
        SUSTAIN_LOAD_MS
    } else if key.starts_with("vm-") {
        SUSTAIN_GUEST_MS
    } else if key.starts_with("syno-package-") {
        SUSTAIN_PACKAGE_MS
    } else if super::gpurules::key(key) {
        super::gpurules::SUSTAIN_GPU_LOST_MS
    } else {
        0
    }
}

/// A plain number for `params`: at most one decimal, `86` rather than `86.0`.
pub(super) fn num(v: f64) -> String {
    let s = format!("{v:.1}");
    s.strip_suffix(".0").map_or(s.clone(), String::from)
}

/// Alert keys computed from the agent's State (not Metrics).
pub fn state_alert_key(k: &str) -> bool {
    matches!(k, "units" | "agentold") || k.starts_with("pm2-")
}

/// Alert keys computed from the agent's Inventory (phase 3).
pub fn inv_alert_key(k: &str) -> bool {
    matches!(k, "fw" | "updates" | "reboot" | "exposed" | "vmnobackup")
        || super::storagerules::key(k)
        || [
            "ctr-",
            "smart-",
            "reach-",
            "zpool-",
            "mount-",
            "exposed-",
            "open-",
            "temp-",
            "ups-",
            "backup-",
            "cert-",
            "vm-",
            "vmbackup-",
            "syno-",
        ]
        .iter()
        .any(|p| k.starts_with(p))
}

pub(super) struct Want<'a> {
    active: &'a BTreeMap<String, Alert>,
    want: BTreeMap<String, Alert>,
    /// Ids in `want` copied from `active` because their input is unknown right now.
    carried: BTreeSet<String>,
    /// Ids in `want` that are on their way to an alert but not there yet (a host silent for
    /// 20 s, a probe that failed once): never raised, only written to the history.
    soft: BTreeSet<String>,
}

/// What holds now, before the tracker decides what to raise.
pub(super) struct Conditions {
    pub want: BTreeMap<String, Alert>,
    pub carried: BTreeSet<String>,
    pub soft: BTreeSet<String>,
}

/// The alert just put (None when a worse one under the same id was kept).
pub(super) struct Put<'b>(Option<&'b mut Alert>);

impl Put<'_> {
    pub(super) fn code<const N: usize>(self, code: &str, params: [(&str, String); N]) {
        if let Some(a) = self.0 {
            a.code = code.to_string();
            a.params = params
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect();
        }
    }
}

impl Want<'_> {
    pub(super) fn put(
        &mut self,
        host: &str,
        key: &str,
        sev: Severity,
        title: String,
        detail: String,
        sig: &str,
    ) -> Put<'_> {
        let id = format!("{host}/{key}");
        // A carried copy gives way to a real reading.
        if !self.carried.remove(&id) && self.want.get(&id).is_some_and(|a| a.sev >= sev) {
            return Put(None);
        }
        let a = Alert {
            id: id.clone(),
            sev,
            host: host.to_string(),
            title,
            detail,
            sig: sig.to_string(),
            ..Default::default()
        };
        let slot = self.want.entry(id).or_default();
        *slot = a;
        Put(Some(slot))
    }

    /// The condition just put under `key` is below its alert limit (see `soft`).
    pub(super) fn below_limit(&mut self, host: &str, key: &str) {
        self.soft.insert(format!("{host}/{key}"));
    }

    /// Severity of an alert that is active right now, if any.
    pub(super) fn active_sev(&self, host: &str, key: &str) -> Option<Severity> {
        self.active.get(&format!("{host}/{key}")).map(|a| a.sev)
    }

    /// The alert active right now under `key`, if any.
    pub(super) fn active(&self, host: &str, key: &str) -> Option<&Alert> {
        self.active.get(&format!("{host}/{key}"))
    }

    /// Keep one active alert as it is (its input is temporarily unreadable).
    pub(super) fn keep_active(&mut self, host: &str, key: &str) {
        let id = format!("{host}/{key}");
        if let Some(a) = self.active.get(&id)
            && !self.want.contains_key(&id)
        {
            self.want.insert(id.clone(), a.clone());
            self.carried.insert(id);
        }
    }

    /// Keep a host's active alerts as they are while their inputs are unknown.
    pub(super) fn carry(&mut self, host: &str, keep: impl Fn(&str) -> bool) {
        let prefix = format!("{host}/");
        for (id, a) in self.active {
            let key = id.strip_prefix(&prefix).unwrap_or(id);
            // The shared-outage alert belongs to the tracker, not to its host's data.
            if key != "outage" && !self.want.contains_key(id) && a.host == host && keep(key) {
                self.want.insert(id.clone(), a.clone());
                self.carried.insert(id.clone());
            }
        }
    }
}

/// Recompute the alert set, update `active` and return the transitions
/// (raised/changed in id order, then cleared in id order). Every condition counts at once;
/// the hub uses [`super::Tracker::evaluate`], which filters out short and shared ones.
pub fn evaluate(active: &mut BTreeMap<String, Alert>, input: &AlertInput) -> Vec<Transition> {
    evaluate_with(active, input, &[])
}

/// [`evaluate`] plus alerts the hub derived from its own history (SMART trends).
pub fn evaluate_with(
    active: &mut BTreeMap<String, Alert>,
    input: &AlertInput,
    extra: &[crate::smarttrend::TrendAlert],
) -> Vec<Transition> {
    let blind = super::sources::blind(input, None);
    let Conditions { mut want, soft, .. } = conditions(active, input, extra, &blind);
    want.retain(|id, _| !soft.contains(id));
    apply(active, want, input.now_ms)
}

/// Every condition that holds now, plus the active alerts whose input is unknown.
pub(super) fn conditions(
    active: &BTreeMap<String, Alert>,
    input: &AlertInput,
    extra: &[crate::smarttrend::TrendAlert],
    blind: &super::sources::Blind,
) -> Conditions {
    let now = input.now_ms;
    let mut w = Want {
        active,
        want: BTreeMap::new(),
        carried: BTreeSet::new(),
        soft: BTreeSet::new(),
    };
    let unknown: Vec<String> = w
        .active
        .values()
        .filter(|a| !input.hosts.iter().any(|h| h.name == a.host))
        .map(|a| a.host.clone())
        .collect();
    for host in unknown {
        w.carry(&host, |_| true);
    }
    for h in &input.hosts {
        let name = h.name;
        let age = now - h.last_seen_ms;
        if age >= LATE_AFTER_MS {
            let down = age >= DOWN_AFTER_MS;
            if down || w.active(name, "stale").is_none() {
                w.put(
                    name,
                    "stale",
                    Severity::Crit,
                    "Agent not reporting".into(),
                    format!(
                        "last seen {} ago (limit {})",
                        go_dur(age),
                        go_dur(DOWN_AFTER_MS)
                    ),
                    "",
                )
                .code("host.down", [("last_seen", h.last_seen_ms.to_string())]);
                if !down {
                    w.below_limit(name, "stale");
                }
            }
            // What it last sent is old: judge nothing by it, keep what was active.
            w.carry(name, |k| !crate::flap::flap_alert_key(k));
            continue;
        }
        if h.state.is_none() {
            w.carry(name, state_alert_key);
        }
        if h.metrics.is_none() {
            w.carry(name, |k| {
                !state_alert_key(k)
                    && !inv_alert_key(k)
                    && k != "stale"
                    && !k.starts_with("sshfail-")
                    && !k.starts_with("webaccess-")
                    && !crate::flap::flap_alert_key(k)
            });
        }
        super::storagerules::capacity(&mut w, name, &input.capacity);
        match h.inv {
            None => w.carry(name, inv_alert_key),
            Some(v) => super::invrules::check(&mut w, name, v, now),
        }
        w.carry(name, |k| super::sources::is_blind(blind, name, k));
        if let Some(m) = h.metrics {
            for g in &m.gpus {
                let gpu = g.index.to_string();
                let key = format!("gpu{gpu}-temp");
                let active = w.active_sev(name, &key);
                if let Some(sev) = super::invrules::temp_level(g.temp, GPU_TEMP, active) {
                    let limit = if sev == Severity::Crit {
                        GPU_TEMP.crit
                    } else {
                        GPU_TEMP.warn
                    };
                    w.put(
                        name,
                        &key,
                        sev,
                        format!("GPU{gpu} hot"),
                        format!(
                            "{:.0} °C (limits {:.0} / {:.0} °C)",
                            g.temp, GPU_TEMP.warn, GPU_TEMP.crit
                        ),
                        "",
                    )
                    .code(
                        "gpu.temp",
                        [
                            ("gpu", gpu.clone()),
                            ("temp", num(g.temp)),
                            ("limit", num(limit)),
                        ],
                    );
                }
                let free = g.mem_total - g.mem_used;
                if g.mem_total > 0.0 && free < VRAM_MIN_FREE_MIB {
                    const MIB: f64 = 1_048_576.0;
                    w.put(
                        name,
                        &format!("gpu{gpu}-vram"),
                        Severity::Warn,
                        format!("GPU{gpu} VRAM almost full"),
                        format!(
                            "{free:.0} MiB free of {:.0} (limit {VRAM_MIN_FREE_MIB:.0})",
                            g.mem_total
                        ),
                        "",
                    )
                    .code(
                        "gpu.vram",
                        [
                            ("gpu", gpu),
                            ("free", format!("{:.0}", free * MIB)),
                            ("total", format!("{:.0}", g.mem_total * MIB)),
                            ("limit", format!("{:.0}", VRAM_MIN_FREE_MIB * MIB)),
                        ],
                    );
                }
            }
            super::gpurules::check(&mut w, name, m);
            super::memrules::check(&mut w, name, m, h.inv, now);
            if let Some(wf) = &m.wifi
                && wf.signal != 0.0
                && wf.signal < WIFI_WARN_DBM
            {
                w.put(
                    name,
                    "wifi",
                    Severity::Warn,
                    "Weak Wi-Fi signal".into(),
                    format!(
                        "{} {:.0} dBm (limit {WIFI_WARN_DBM:.0} dBm)",
                        wf.iface, wf.signal
                    ),
                    "",
                )
                .code(
                    "wifi.weak",
                    [
                        ("iface", wf.iface.clone()),
                        ("dbm", num(wf.signal)),
                        ("limit", num(WIFI_WARN_DBM)),
                    ],
                );
            }
            if m.def_iface.is_empty() {
                w.put(
                    name,
                    "route",
                    Severity::Crit,
                    "No default route".into(),
                    "host has lost its uplink".into(),
                    "",
                )
                .code("route.none", []);
            }
        }
        if let Some(st) = h.state {
            let mut failed: Vec<&str> = st
                .failed_units
                .iter()
                .map(String::as_str)
                .filter(|u| !input.ignore_units.contains(*u))
                // Transient session scopes (`user-1000.scope`, `kbx-*.scope`) fail whenever a
                // job is killed; they are not services anyone can restart.
                .filter(|u| !u.ends_with(".scope"))
                .collect();
            if !failed.is_empty() {
                failed.sort_unstable();
                let list = failed.join(", ");
                // macOS and Windows have services, not systemd units.
                let other = matches!(st.platform.as_str(), "darwin" | "windows");
                w.put(
                    name,
                    "units",
                    Severity::Warn,
                    format!(
                        "{} {}{} failed",
                        failed.len(),
                        if other { "service" } else { "systemd unit" },
                        if failed.len() == 1 { "" } else { "s" }
                    ),
                    list.clone(),
                    &list,
                )
                .code(
                    "units.failed",
                    [
                        ("n", failed.len().to_string()),
                        ("units", list.clone()),
                        ("platform", st.platform.clone()),
                    ],
                );
            }
            // PM2 statuses: `online` is fine (but needs a PID); `stopped` was an explicit
            // `pm2 stop` (Notice); `errored` and unknown values are Crit; `waiting restart`
            // is a crash loop in back-off (Warn); `launching`, `stopping` and
            // `one-launch-status` (a finished one-shot job) are transient/expected: no alert.
            for p in &st.pm2 {
                let restarts = format!("restarts: {}", p.restarts);
                let (sev, code, title, detail, sig) = match p.status.as_str() {
                    "online" if p.pid == 0 => (
                        Severity::Crit,
                        "pm2.nopid",
                        format!("PM2 {} has no PID", p.name),
                        "status online but no process".to_string(),
                        "nopid",
                    ),
                    "online" | "launching" | "stopping" | "one-launch-status" => continue,
                    "stopped" => (
                        Severity::Notice,
                        "pm2.stopped",
                        format!("PM2 {} stopped manually", p.name),
                        restarts,
                        "stopped",
                    ),
                    "waiting restart" => (
                        Severity::Warn,
                        "pm2.waiting",
                        format!("PM2 {} waiting to restart", p.name),
                        restarts,
                        "waiting restart",
                    ),
                    other => (
                        Severity::Crit,
                        "pm2.down",
                        format!("PM2 {} {}", p.name, other),
                        restarts,
                        other,
                    ),
                };
                w.put(name, &format!("pm2-{}", p.name), sev, title, detail, sig)
                    .code(
                        code,
                        [
                            ("name", p.name.clone()),
                            ("status", p.status.clone()),
                            ("restarts", p.restarts.to_string()),
                        ],
                    );
            }
            // Both build times must be known: an agent that does not say is "unknown", not old.
            if st.agent_built > 0
                && st.agent_built < input.hub_built
                && st.agent_build != input.hub_build
            {
                w.put(
                    name,
                    "agentold",
                    Severity::Notice,
                    "Agent older than the hub".into(),
                    format!(
                        "agent build {}, hub build {}; update the agent",
                        st.agent_build, input.hub_build
                    ),
                    "",
                )
                .code(
                    "agent.old",
                    [
                        ("build", st.agent_build.clone()),
                        ("hub_build", input.hub_build.to_string()),
                    ],
                );
            }
        }
    }
    for (host, ip, n) in &input.ssh_brute {
        if *n >= SSH_FAILS {
            w.put(
                host,
                &format!("sshfail-{ip}"),
                Severity::Warn,
                format!("SSH brute force from {ip}"),
                format!("{n} failures in 5 minutes (limit {SSH_FAILS})"),
                "",
            )
            .code("ssh.brute", [("ip", ip.clone()), ("n", n.to_string())]);
        }
    }
    for (host, user, ip, n) in &input.web_access {
        if *n >= super::WEB_ACCESS_ALERT {
            w.put(
                host,
                &format!("webaccess-{user}-{ip}"),
                Severity::Warn,
                format!("Repeated web logins: {user} from {ip}"),
                format!(
                    "{n}× in 1 hour (limit {}); use a dedicated account or a reused session",
                    super::WEB_ACCESS_ALERT
                ),
                "",
            )
            .code(
                "web.repeat",
                [
                    ("user", user.clone()),
                    ("ip", ip.clone()),
                    ("n", n.to_string()),
                ],
            );
        }
    }
    for f in &input.flaps {
        w.put(
            &f.host,
            &f.key(),
            f.sev,
            format!("{} restarting repeatedly", f.name),
            format!(
                "{} restarts in 1 hour (limit {})",
                f.count,
                crate::flap::WARN_AT
            ),
            "",
        )
        .code(
            "service.flap",
            [
                ("name", f.name.clone()),
                ("n", f.count.to_string()),
                ("limit", crate::flap::WARN_AT.to_string()),
            ],
        );
    }
    for e in extra {
        w.put(
            &e.host,
            &e.key,
            e.sev,
            e.title.clone(),
            e.detail.clone(),
            &e.sig,
        );
        if let Some(a) = w.want.get_mut(&format!("{}/{}", e.host, e.key))
            && a.sig == e.sig
        {
            a.code = e.code.clone();
            a.params = e.params.clone();
        }
    }
    Conditions {
        want: w.want,
        carried: w.carried,
        soft: w.soft,
    }
}

/// Make `active` equal to `want`; returns what changed (see [`evaluate`]).
pub(super) fn apply(
    active: &mut BTreeMap<String, Alert>,
    want: BTreeMap<String, Alert>,
    now: i64,
) -> Vec<Transition> {
    let wanted: BTreeSet<String> = want.keys().cloned().collect();

    let mut out = Vec::new();
    for (id, mut a) in want {
        let old = active.get(&id);
        let (kind, prev) = match old {
            None => {
                a.since = now;
                (TransitionKind::Raised, None)
            }
            Some(o) if o.sev != a.sev => {
                a.since = o.since;
                let k = if a.sev < o.sev {
                    TransitionKind::Deescalated
                } else {
                    TransitionKind::Escalated
                };
                (k, Some(o.clone()))
            }
            Some(o) if o.sig != a.sig => {
                a.since = o.since;
                (TransitionKind::Updated, Some(o.clone()))
            }
            Some(_) => {
                if let Some(o) = active.get_mut(&id) {
                    o.title = a.title;
                    o.detail = a.detail;
                    o.code = a.code;
                    o.params = a.params;
                }
                continue;
            }
        };
        active.insert(id, a.clone());
        out.push(Transition {
            kind,
            alert: a,
            prev,
        });
    }
    let gone: Vec<String> = active
        .keys()
        .filter(|id| !wanted.contains(*id))
        .cloned()
        .collect();
    for id in gone {
        if let Some(a) = active.remove(&id) {
            out.push(Transition {
                kind: TransitionKind::Cleared,
                alert: a,
                prev: None,
            });
        }
    }
    out
}
