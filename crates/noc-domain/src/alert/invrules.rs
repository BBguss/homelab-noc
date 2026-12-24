//! Alert rules over the phase 3 inventory: containers, firewall, exposed ports, SMART,
//! updates, reachability, ZFS pools, non-root mounts and hardware temperatures. Keys are listed in
//! [`super::inv_alert_key`] so they are carried while a host's inventory is unknown.
use super::rules::{Want, num};
use crate::hw::{CPU_TEMP, DISK_TEMP, NVME_TEMP, TEMP_HYSTERESIS, TempLimits};
use crate::inv::{CollectorState, Firewall, Inventory};
use crate::severity::Severity;
use core::net::IpAddr;

const DAY_MS: i64 = 86_400_000;
/// A probe must fail this many runs in a row (30 s apart) before it alerts.
pub const REACH_FAILS: u32 = 3;
/// Non-root mounts (percent used).
const MOUNT_WARN: f64 = 90.0;
const MOUNT_CRIT: f64 = 95.0;

/// Address that can be reached from the internet if nothing filters it: not private,
/// CGNAT/Tailscale, loopback, link-local or ULA.
pub fn public_ip(addr: &str) -> bool {
    let ip = addr.split('/').next().unwrap_or("");
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v)) => {
            let o = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || (o[0] == 100 && (64..128).contains(&o[1])))
        }
        Ok(IpAddr::V6(v)) => {
            let s = v.segments()[0];
            !(v.is_loopback()
                || v.is_unspecified()
                || (s & 0xfe00) == 0xfc00
                || (s & 0xffc0) == 0xfe80
                || s == 0xfd7a)
        }
        Err(_) => false,
    }
}

/// The firewall drops unsolicited inbound traffic by default.
fn filters(fw: Option<&Firewall>) -> bool {
    fw.is_some_and(|f| f.active && matches!(f.default_in.as_str(), "deny" | "drop" | "reject"))
}

/// Port of a ufw rule's `To` (`22`, `22/tcp`, `80,443/tcp`), None for `Anywhere`/ranges.
fn rule_port(to: &str) -> Option<(u16, &str)> {
    let (p, proto) = to.split_once('/').unwrap_or((to, ""));
    p.trim().parse::<u16>().ok().map(|n| (n, proto.trim()))
}

pub(super) fn check(w: &mut Want, host: &str, v: &Inventory, now: i64) {
    containers(w, host, v, now);
    firewall(w, host, v);
    smart(w, host, v);
    super::upsrules::check(w, host, v);
    temps(w, host, v);
    super::storagerules::raid(w, host, v);
    super::storagerules::risk(w, host, v);
    super::backups::check(w, host, v, now);
    super::virtrules::check(w, host, v, now);
    super::synorules::check(w, host, v, now);
    if let Some(u) = &v.updates {
        if u.security > 0 {
            w.put(
                host,
                "updates",
                Severity::Notice,
                format!("{} security updates available", u.security),
                format!("{} packages upgradable", u.pending),
                "",
            )
            .code(
                "updates.security",
                [
                    ("security", u.security.to_string()),
                    ("pending", u.pending.to_string()),
                ],
            );
        }
        if u.reboot {
            w.put(
                host,
                "reboot",
                Severity::Notice,
                "Reboot required".into(),
                if u.reboot_pkgs.is_empty() {
                    "after update".into()
                } else {
                    u.reboot_pkgs.join(", ")
                },
                "",
            )
            .code("reboot.required", [("pkgs", u.reboot_pkgs.join(", "))]);
        }
    }
    for p in &v.reach {
        if p.fails == 0 {
            continue;
        }
        let key = format!("reach-{}", p.id);
        let soft = p.fails < REACH_FAILS && w.active(host, &key).is_none();
        let (sev, code, title) = match p.id.as_str() {
            "gateway" => (
                Severity::Crit,
                "reach.gateway",
                format!("Gateway {} unreachable", p.target),
            ),
            "internet" => (
                Severity::Crit,
                "reach.internet",
                format!("Internet down ({} unreachable)", p.target),
            ),
            "dns" => (Severity::Warn, "reach.dns", "DNS failing".to_string()),
            _ => (
                Severity::Warn,
                "reach.host",
                format!("{} unreachable", p.target),
            ),
        };
        // How many of the probe's targets fail; a single-target probe (or an older agent) is one.
        let tried = p.paths.len().max(1);
        let failed = if p.paths.is_empty() {
            1
        } else {
            p.paths.iter().filter(|x| !x.ok).count()
        };
        let mut detail = format!("failed {}× in a row (limit {REACH_FAILS})", p.fails);
        if tried > 1 {
            detail = format!("{failed} of {tried} targets fail · {detail}");
        }
        if !p.err.is_empty() {
            detail = format!("{} · {detail}", p.err);
        }
        w.put(host, &key, sev, title, detail, "").code(
            code,
            [
                ("target", p.target.clone()),
                ("failed", failed.to_string()),
                ("tried", tried.to_string()),
                ("runs", p.fails.to_string()),
                ("err", p.err.clone()),
            ],
        );
        if soft {
            w.below_limit(host, &key);
        }
    }
    for z in &v.pools {
        let sev = match z.state.as_str() {
            "ONLINE" => continue,
            "DEGRADED" => Severity::Warn,
            _ => Severity::Crit,
        };
        w.put(
            host,
            &format!("zpool-{}", z.name),
            sev,
            format!("ZFS pool {} {}", z.name, z.state),
            z.msg
                .lines()
                .find(|l| l.trim_start().starts_with("status:"))
                .unwrap_or("")
                .trim()
                .to_string(),
            &z.state,
        )
        .code(
            "zpool.bad",
            [("name", z.name.clone()), ("state", z.state.clone())],
        );
    }
    // One full filesystem is one alert: binds and APFS volumes that share their space count once.
    for m in crate::capacity::distinct_mounts(&v.mounts) {
        if m.total == 0 || crate::capacity::is_root(m, &v.mounts) {
            continue;
        }
        let p = 100.0 * m.used as f64 / m.total as f64;
        let (sev, limit) = if p >= MOUNT_CRIT {
            (Severity::Crit, MOUNT_CRIT)
        } else if p >= MOUNT_WARN {
            (Severity::Warn, MOUNT_WARN)
        } else {
            continue;
        };
        w.put(
            host,
            &format!("mount-{}", m.path),
            sev,
            format!("Disk {} almost full", m.path),
            format!("{p:.1}% used (limits {MOUNT_WARN:.0} / {MOUNT_CRIT:.0}%)"),
            "",
        )
        .code(
            "mount.full",
            [
                ("path", m.path.clone()),
                ("pct", num(p)),
                ("limit", num(limit)),
            ],
        );
    }
}

/// A failed swarm slot is only reported once nothing replaced the task for this long
/// (swarm needs a moment after a reboot to schedule the new one).
const SLOT_GRACE_MS: i64 = 120_000;

/// Swarm keeps exited task containers as history; they are never restarted, so an exited one
/// is not a fault by itself. The service is faulty only when its slot has no live task left.
fn swarm_slots(w: &mut Want, host: &str, v: &Inventory, now: i64) {
    use std::collections::BTreeMap;
    // (service, slot) -> (alive, latest failed exit: (finished, exit code, oom))
    type Failed = (i64, i64, bool);
    let mut slots: BTreeMap<(&str, &str), (bool, Option<Failed>)> = BTreeMap::new();
    for c in v.containers.iter().flatten() {
        let Some(k) = c.swarm_slot() else { continue };
        let e = slots.entry(k).or_default();
        match c.state.as_str() {
            "running" | "restarting" | "paused" | "created" => e.0 = true,
            "exited" | "dead"
                if (c.exit_code != 0 || c.oom_killed)
                    && c.finished > 0
                    && e.1.is_none_or(|(f, _, _)| c.finished > f) =>
            {
                e.1 = Some((c.finished, c.exit_code, c.oom_killed));
            }
            _ => {}
        }
    }
    for ((svc, slot), (alive, failed)) in slots {
        let Some((fin, code, oom)) = failed else {
            continue;
        };
        if alive || now - fin < SLOT_GRACE_MS || now - fin >= DAY_MS {
            continue;
        }
        w.put(
            host,
            &format!("ctr-svc-{svc}.{slot}"),
            if oom { Severity::Crit } else { Severity::Warn },
            format!("Swarm service {svc} (slot {slot}) has no running task"),
            if oom {
                format!("last task OOM killed (exit {code})")
            } else {
                format!("last task exited with {code}")
            },
            &format!("noslot-{code}"),
        )
        .code(
            if oom { "ctr.oom" } else { "ctr.stopped" },
            [
                ("name", format!("{svc}.{slot}")),
                ("status", "no running task".into()),
                ("exit", code.to_string()),
            ],
        );
    }
}

fn containers(w: &mut Want, host: &str, v: &Inventory, now: i64) {
    swarm_slots(w, host, v, now);
    for c in v.containers.iter().flatten() {
        let swarm = c.swarm_slot().is_some();
        let key = format!("ctr-{}", c.name);
        let params = || {
            [
                ("name", c.name.clone()),
                ("status", c.status.clone()),
                ("exit", c.exit_code.to_string()),
            ]
        };
        match c.state.as_str() {
            "restarting" => w
                .put(
                    host,
                    &key,
                    Severity::Crit,
                    format!("Container {} restarting repeatedly", c.name),
                    format!("{} restarts · {}", c.restarts, c.status),
                    "restarting",
                )
                .code("ctr.restarting", params()),
            "exited" | "dead"
                if !swarm
                    && (c.exit_code != 0 || c.oom_killed)
                    && c.finished > 0
                    && now - c.finished < DAY_MS =>
            {
                w.put(
                    host,
                    &key,
                    if c.oom_killed {
                        Severity::Crit
                    } else {
                        Severity::Warn
                    },
                    format!("Container {} stopped", c.name),
                    if c.oom_killed {
                        format!("OOM killed (exit {})", c.exit_code)
                    } else {
                        format!("exit {}", c.exit_code)
                    },
                    &format!("exited-{}", c.exit_code),
                )
                .code(
                    if c.oom_killed {
                        "ctr.oom"
                    } else {
                        "ctr.stopped"
                    },
                    params(),
                );
            }
            "running" if c.health == "unhealthy" => w
                .put(
                    host,
                    &key,
                    Severity::Warn,
                    format!("Container {} unhealthy", c.name),
                    c.status.clone(),
                    "unhealthy",
                )
                .code("ctr.unhealthy", params()),
            "running" if c.mem_limit > 0 && c.mem as f64 >= 0.95 * c.mem_limit as f64 => {
                let pct = 100.0 * c.mem as f64 / c.mem_limit as f64;
                w.put(
                    host,
                    &key,
                    Severity::Warn,
                    format!("Container {} memory near limit", c.name),
                    format!("{pct:.0}% of its memory limit (alert at 95%)"),
                    "memlimit",
                )
                .code(
                    "ctr.mem",
                    [
                        ("name", c.name.clone()),
                        ("pct", num(pct)),
                        ("limit", "95".into()),
                    ],
                );
            }
            _ => {}
        }
    }
}

fn firewall(w: &mut Want, host: &str, v: &Inventory) {
    let fw = v.firewall.as_ref();
    if let Some(f) = fw
        && f.kind == "ufw"
        && !f.active
    {
        w.put(
            host,
            "fw",
            Severity::Warn,
            "Firewall (ufw) off".into(),
            "all listening ports reachable from the network".into(),
            "",
        )
        .code("fw.off", []);
    }
    // Internet evidence: a public IPv4 on an interface. Global IPv6 is left out on purpose:
    // tunnels (WARP) and home routers usually hold inbound v6, and we cannot tell which.
    let public: Vec<&str> = v
        .addrs
        .iter()
        .map(|a| a.addr.split('/').next().unwrap_or(""))
        .filter(|a| !a.contains(':') && public_ip(a))
        .collect();
    // Unknown firewall (collector denied/failed) is not "no firewall": say nothing.
    let fw_known = fw.is_some()
        || v.collectors
            .iter()
            .any(|c| c.name == "firewall" && c.state == CollectorState::Absent);
    if public.is_empty() || !fw_known {
        return;
    }
    let open = !filters(fw);
    let mut exposed: Vec<String> = Vec::new();
    for l in &v.ports {
        let wild = matches!(l.addr.as_str(), "0.0.0.0" | "::" | "*");
        if !(wild || public.contains(&l.addr.as_str())) {
            continue;
        }
        let allowed_anywhere = fw.is_some_and(|f| {
            f.rules.iter().any(|r| {
                r.action.starts_with("ALLOW IN")
                    && r.from == "Anywhere"
                    && rule_port(&r.to).is_some_and(|(p, proto)| {
                        p == l.port && (proto.is_empty() || proto == l.proto)
                    })
            })
        });
        if open || allowed_anywhere {
            let name = if l.prog.is_empty() {
                format!("{}/{}", l.port, l.proto)
            } else {
                format!("{}/{} ({})", l.port, l.proto, l.prog)
            };
            if !exposed.contains(&name) {
                exposed.push(name);
            }
        }
    }
    if exposed.is_empty() {
        return;
    }
    exposed.sort();
    let sig = exposed.join(",");
    let shown: Vec<&str> = exposed.iter().take(8).map(String::as_str).collect();
    let more = exposed.len().saturating_sub(shown.len());
    w.put(
        host,
        "exposed",
        Severity::Crit,
        format!("{} ports open to the internet", exposed.len()),
        format!(
            "{}{} · public address {}",
            shown.join(", "),
            if more > 0 {
                format!(" +{more}")
            } else {
                String::new()
            },
            public.join(", ")
        ),
        &sig,
    )
    .code(
        "port.exposed",
        [
            ("n", exposed.len().to_string()),
            ("ports", shown.join(", ")),
        ],
    );
}

fn smart(w: &mut Want, host: &str, v: &Inventory) {
    for d in &v.smart {
        let key = format!("smart-{}", d.dev.trim_start_matches("/dev/"));
        let bad = d.realloc + d.pending + d.uncorrect + d.media_errors;
        let params = |n: String, detail: &str| {
            [
                ("dev", d.dev.clone()),
                ("model", d.model.clone()),
                ("n", n),
                ("detail", detail.to_string()),
                // Events overwrite `detail` with the whole text.
                ("what", detail.to_string()),
            ]
        };
        if !d.passed {
            w.put(
                host,
                &key,
                Severity::Crit,
                format!("Disk {} failed SMART test", d.dev),
                format!("{} — back up its data now", d.model),
                "failed",
            )
            .code("smart.failed", params("1".into(), "self-test failed"));
        } else if d.crit_warning != 0 {
            let detail = format!(
                "critical_warning 0x{:02x}{}",
                d.crit_warning,
                nvme_warning_text(d.crit_warning)
            );
            w.put(
                host,
                &key,
                Severity::Crit,
                format!("NVMe {} reports critical warning", d.dev),
                detail.clone(),
                &format!("critwarn-{}", d.crit_warning),
            )
            .code("smart.failed", params(d.crit_warning.to_string(), &detail));
        } else if bad > 0 {
            let detail = format!(
                "reallocated {} · pending {} · uncorrectable {} · media errors {}",
                d.realloc, d.pending, d.uncorrect, d.media_errors
            );
            w.put(
                host,
                &key,
                Severity::Warn,
                format!("Disk {} has bad sectors", d.dev),
                detail.clone(),
                &format!(
                    "bad-{}-{}-{}-{}",
                    d.realloc, d.pending, d.uncorrect, d.media_errors
                ),
            )
            .code("smart.sectors", params(bad.to_string(), &detail));
        } else if d.wear >= 90.0 {
            w.put(
                host,
                &key,
                if d.wear >= 100.0 {
                    Severity::Crit
                } else {
                    Severity::Warn
                },
                format!("SSD {} nearly worn out", d.dev),
                format!("{:.0}% of its rated life used (limits 90 / 100%)", d.wear),
                "wear",
            )
            .code("smart.wear", params(num(d.wear), ""));
        }
    }
}

/// Plain words for the NVMe critical warning bits.
fn nvme_warning_text(bits: u32) -> String {
    let names = [
        "spare capacity low",
        "temperature out of range",
        "reliability degraded",
        "read-only",
        "volatile memory backup failed",
    ];
    let set: Vec<&str> = names
        .iter()
        .enumerate()
        .filter(|(i, _)| bits & (1 << i) != 0)
        .map(|(_, n)| *n)
        .collect();
    if set.is_empty() {
        String::new()
    } else {
        format!(" ({})", set.join(", "))
    }
}

/// Level for a temperature against its limits. An alert that is already active stays until
/// the value drops [`TEMP_HYSTERESIS`] below the threshold it crossed.
pub(super) fn temp_level(t: f64, l: TempLimits, active: Option<Severity>) -> Option<Severity> {
    let h = |sev: Severity| {
        if active.is_some_and(|a| a >= sev) {
            TEMP_HYSTERESIS
        } else {
            0.0
        }
    };
    if t >= l.crit - h(Severity::Crit) {
        Some(Severity::Crit)
    } else if t >= l.warn - h(Severity::Warn) {
        Some(Severity::Warn)
    } else {
        None
    }
}

fn temp_params(name: &str, t: f64, l: TempLimits) -> [(&'static str, String); 4] {
    [
        ("name", name.to_string()),
        ("temp", num(t)),
        ("warn", num(l.warn)),
        ("crit", num(l.crit)),
    ]
}

/// Disk and CPU temperatures from the hardware inventory.
fn temps(w: &mut Want, host: &str, v: &Inventory) {
    let Some(hw) = &v.hardware else { return };
    for d in &hw.disks {
        let key = format!("temp-{}", d.name);
        let Some(t) = d.temp.filter(|t| *t > 0.0) else {
            // A disk in standby is not woken up to read it: its alert stays until a real reading.
            if d.standby {
                w.keep_active(host, &key);
            }
            continue;
        };
        let lim = if d.is_nvme() { NVME_TEMP } else { DISK_TEMP };
        if let Some(sev) = temp_level(t, lim, w.active_sev(host, &key)) {
            let what = if d.model.is_empty() {
                String::new()
            } else {
                format!("{} · ", d.model)
            };
            w.put(
                host,
                &key,
                sev,
                format!("Disk {} hot ({t:.0} °C)", d.name),
                format!(
                    "{what}{t:.0} °C (limits {:.0} / {:.0} °C)",
                    lim.warn, lim.crit
                ),
                "",
            )
            .code("temp.disk", temp_params(&d.name, t, lim));
        }
    }
    if let Some(t) = hw.cpu.temp.filter(|t| *t > 0.0)
        && let Some(sev) = temp_level(t, CPU_TEMP, w.active_sev(host, "temp-cpu"))
    {
        w.put(
            host,
            "temp-cpu",
            sev,
            "CPU hot".into(),
            format!(
                "{t:.0} °C (limits {:.0} / {:.0} °C)",
                CPU_TEMP.warn, CPU_TEMP.crit
            ),
            "",
        )
        .code("temp.cpu", temp_params("cpu", t, CPU_TEMP));
    }
}
