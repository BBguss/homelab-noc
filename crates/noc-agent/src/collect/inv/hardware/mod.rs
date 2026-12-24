//! Hardware inventory: system, CPU, memory, GPUs, NICs, physical disks with SMART and
//! temperature, md / ZFS membership and all hwmon sensors.
//!
//! [`HwSampler::sample`] runs every minute: a full scan every [`FULL_EVERY`] (smartctl,
//! nvme-cli, dmidecode, lspci, nvidia-smi), and in between only the temperatures (hwmon,
//! `smartctl -n standby -A` for disks without a hwmon sensor, nvidia-smi). Every tool is
//! optional; what needs root or is missing is listed in `Hardware.notes`. Spun-down disks
//! are never woken (`-n standby`).
//!
//! macOS (`darwin`) and Windows (`windows`) have their own, smaller scans, run every
//! [`FULL_EVERY`]. Parsers live in [`parse`], [`super::smart`] and `collect::macutil`.
#[cfg(target_os = "macos")]
mod darwin;
pub mod parse;
#[cfg(target_os = "linux")]
pub mod sysfs;
#[cfg(windows)]
mod windows;

#[cfg(not(target_os = "macos"))]
use super::on_path;
use super::{Outcome, exec, smart};
use noc_domain::hw::Hardware;
use noc_domain::inv::SmartDisk;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Full scan cadence; temperatures refresh on every call (the loop runs once a minute).
pub const FULL_EVERY: Duration = Duration::from_secs(300);
pub const TEMP_EVERY: Duration = Duration::from_secs(60);
const TIMEOUT: Duration = Duration::from_secs(20);

/// smartctl `-d` types to try for a disk, in order (empty = let smartctl guess).
pub fn smart_types(name: &str) -> &'static [&'static str] {
    if name.starts_with("sata") {
        // Synology `/dev/sataN`: smartctl cannot guess the type.
        &["ata", "sat", ""]
    } else if name.starts_with("sd") {
        &["", "sat"]
    } else {
        &[""]
    }
}

/// Device node smartctl / nvme-cli should open (`nvme0n1` → `/dev/nvme0`).
pub fn smart_path(name: &str, ctrl: &str) -> String {
    if !ctrl.is_empty() {
        format!("/dev/{ctrl}")
    } else {
        format!("/dev/{name}")
    }
}

/// Merge one SMART reading into a disk. sysfs facts win only where SMART is silent.
pub fn apply_smart(d: &mut noc_domain::hw::HwDisk, i: &smart::SmartInfo, source: &str) {
    // SMART names are complete (sysfs SCSI models are cut at 16 characters).
    for (dst, src) in [
        (&mut d.model, &i.model),
        (&mut d.serial, &i.serial),
        (&mut d.firmware, &i.firmware),
    ] {
        if !src.is_empty() {
            *dst = src.clone();
        }
    }
    if d.size == 0 {
        d.size = i.size;
    }
    match i.rpm {
        Some(0) if d.kind == "hdd" => d.kind = "ssd".into(),
        Some(r) if r > 0 => {
            d.rpm = r;
            if d.kind.is_empty() || d.kind == "ssd" {
                d.kind = "hdd".into();
            }
        }
        _ => {}
    }
    d.standby = i.standby;
    if i.standby {
        // Nothing else was read; keep the previous values.
        return;
    }
    d.health = match (i.passed, i.crit_warning) {
        (Some(true), _) => "passed".into(),
        (Some(false), _) => "failed".into(),
        (None, Some(0)) => "passed".into(),
        (None, Some(_)) => "failed".into(),
        _ => d.health.clone(),
    };
    if i.temp.is_some_and(|t| t > 0.0) {
        d.temp = i.temp;
    }
    d.hours = i.hours.or(d.hours);
    d.realloc = i.realloc.or(d.realloc);
    d.pending = i.pending.or(d.pending);
    d.uncorrect = i.uncorrect.or(d.uncorrect);
    d.media_errors = i.media_errors.or(d.media_errors);
    d.wear = i.wear.or(d.wear);
    d.spare = i.spare.or(d.spare);
    d.crit_warning = i.crit_warning.or(d.crit_warning);
    d.source = source.into();
    d.note.clear();
}

/// `Inventory.smart` view of the disks that have SMART data (the existing alert rules and
/// older dashboards read it).
pub fn smart_view(hw: &Hardware) -> Vec<SmartDisk> {
    hw.disks
        .iter()
        .filter(|d| !d.health.is_empty())
        .map(|d| SmartDisk {
            dev: format!("/dev/{}", d.name),
            model: d.model.clone(),
            serial: d.serial.clone(),
            kind: if d.is_nvme() {
                "nvme".into()
            } else {
                d.bus.clone()
            },
            passed: d.health != "failed",
            temp: d.temp.unwrap_or(0.0),
            hours: d.hours.unwrap_or(0),
            realloc: d.realloc.unwrap_or(0),
            pending: d.pending.unwrap_or(0),
            media_errors: d.media_errors.unwrap_or(0),
            wear: d.wear.unwrap_or(-1.0),
            uncorrect: d.uncorrect.unwrap_or(0),
            crit_warning: d.crit_warning.unwrap_or(0),
        })
        .collect()
}

/// A disk known only from its SMART reading.
pub fn disk_from_smart(name: &str, i: &smart::SmartInfo) -> noc_domain::hw::HwDisk {
    let (kind, bus) = match (i.kind.as_str(), i.rpm) {
        ("nvme", _) => ("nvme", "nvme"),
        (_, Some(0)) => ("ssd", "sata"),
        (_, Some(_)) => ("hdd", "sata"),
        _ => ("", ""),
    };
    let mut d = noc_domain::hw::HwDisk {
        name: name.into(),
        kind: kind.into(),
        bus: bus.into(),
        ..Default::default()
    };
    apply_smart(&mut d, i, "smartctl");
    d
}

/// Status of the `smart` collector: whether any disk's health could be read, else why not.
pub fn smart_outcome(o: &Outcome<Hardware>) -> Outcome<()> {
    let Outcome::Ok(hw) = o else {
        return o.status();
    };
    if hw.disks.iter().any(|d| !d.health.is_empty()) {
        return Outcome::Ok(());
    }
    const MISSING: &str = "smartctl not installed";
    // Virtual disks and eMMC / SD cards have no SMART.
    let disks: Vec<_> = hw
        .disks
        .iter()
        .filter(|d| d.kind != "virtual" && d.kind != "mmc")
        .collect();
    let note = |f: &dyn Fn(&str) -> bool| disks.iter().map(|d| d.note.as_str()).find(|n| f(n));
    if disks.is_empty() {
        // Windows learns about disks from smartctl itself.
        if hw.notes.iter().any(|n| n.starts_with(MISSING)) && hw.disks.is_empty() {
            return Outcome::Absent(MISSING.into());
        }
        return Outcome::Absent("no disk with SMART".into());
    }
    if note(&|n| n.contains("root")).is_some() {
        return Outcome::Denied("SMART needs root".into());
    }
    if note(&|n| n == MISSING).is_some() {
        return Outcome::Absent(MISSING.into());
    }
    if disks.iter().all(|d| d.standby) {
        return Outcome::Absent("disks are spun down and were not woken".into());
    }
    Outcome::Error(format!(
        "smartctl: {}",
        note(&|n| !n.is_empty()).unwrap_or("no health data")
    ))
}

/// Mount points worth naming for a disk: no nested ones (`/volume1/@docker` under
/// `/volume1`), shortest first, at most 6.
pub fn top_mounts(mut mps: Vec<String>) -> Vec<String> {
    mps.sort_by(|a, b| a.len().cmp(&b.len()).then(a.cmp(b)));
    mps.dedup();
    let mut out: Vec<String> = Vec::new();
    for p in mps {
        let nested = out.iter().any(|q| {
            q != "/"
                && p.strip_prefix(q.as_str())
                    .is_some_and(|r| r.starts_with('/'))
        });
        if !nested {
            out.push(p);
        }
    }
    out.truncate(6);
    out
}

/// Whether the agent runs as root (SMART, dmidecode and NVMe logs need it).
#[cfg(target_os = "linux")]
fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

/// Collector state across runs: the last full inventory and what worked per disk.
#[derive(Default)]
pub struct HwSampler {
    last: Option<Hardware>,
    last_full: Option<Instant>,
    /// Disk → the smartctl `-d` type and JSON flag that produced data.
    smart_how: BTreeMap<String, (&'static str, bool)>,
    /// Disk → controller node (`nvme0`), from the last full scan.
    #[cfg(target_os = "linux")]
    ctrl: BTreeMap<String, String>,
}

impl HwSampler {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn sample(&mut self) -> Outcome<Hardware> {
        #[cfg(target_os = "linux")]
        {
            let full = self.last_full.is_none_or(|t| t.elapsed() >= FULL_EVERY);
            let hw = if full || self.last.is_none() {
                let hw = self.full(std::path::Path::new("/")).await;
                self.last_full = Some(Instant::now());
                hw
            } else {
                let mut hw = self.last.clone().unwrap_or_default();
                self.temps(std::path::Path::new("/"), &mut hw).await;
                hw
            };
            self.last = Some(hw.clone());
            Outcome::Ok(hw)
        }
        #[cfg(any(target_os = "macos", windows))]
        {
            #[cfg(target_os = "macos")]
            use darwin::full;
            #[cfg(windows)]
            use windows::full;
            let hw = match self.last.take() {
                Some(hw) if self.last_full.is_some_and(|t| t.elapsed() < FULL_EVERY) => hw,
                _ => {
                    self.last_full = Some(Instant::now());
                    full(self).await
                }
            };
            self.last = Some(hw.clone());
            Outcome::Ok(hw)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = (&self.last, &self.last_full);
            Outcome::Absent("hardware: not supported on this OS".into())
        }
    }

    /// One full scan, printed by `noc hw-dump`.
    pub async fn sample_full(&mut self) -> Outcome<Hardware> {
        self.last_full = None;
        self.sample().await
    }

    /// `noc hw-dump`: one full scan as pretty JSON (read-only; nothing is sent).
    pub async fn dump() -> String {
        let o = Self::new().sample_full().await;
        let (state, msg) = o.state();
        match o.ok() {
            Some(hw) => serde_json::to_string_pretty(&hw).unwrap_or_default(),
            None => format!(
                "{{\"state\": {:?}, \"msg\": {:?}}}",
                format!("{state:?}"),
                msg
            ),
        }
    }

    /// smartctl run for one disk: tries the known-good way first, then each `-d` type.
    async fn smartctl(
        &mut self,
        name: &str,
        path: &str,
        json_ok: bool,
        temp_only: bool,
    ) -> Result<smart::SmartInfo, String> {
        let codes: Vec<i32> = (1..256).collect();
        let tries: Vec<(&'static str, bool)> = match self.smart_how.get(name) {
            Some(h) => vec![*h],
            None => smart_types(name).iter().map(|t| (*t, json_ok)).collect(),
        };
        let mut why = String::from("no SMART data");
        for (ty, json) in tries {
            let mut args: Vec<&str> = Vec::new();
            if json {
                args.push("-j");
            }
            args.extend(["-n", "standby"]);
            if temp_only {
                args.push("-A");
            } else {
                args.extend(["-H", "-A", "-i"]);
            }
            if !ty.is_empty() {
                args.extend(["-d", ty]);
            }
            args.push(path);
            match exec(TIMEOUT, "smartctl", &args, &codes).await {
                Outcome::Ok(out) => {
                    let low = out.to_ascii_lowercase();
                    if low.contains("permission denied") || low.contains("operation not permitted")
                    {
                        return Err("SMART needs root".into());
                    }
                    let info = if json {
                        smart::parse_json(path, &out)
                    } else {
                        smart::parse_text(path, &out)
                    };
                    match info {
                        Some(i) if i.has_health() || i.standby => {
                            self.smart_how.insert(name.to_string(), (ty, json));
                            return Ok(i);
                        }
                        _ => {
                            if let Some(l) = out.lines().rev().find(|l| {
                                let l = l.to_ascii_lowercase();
                                l.contains("failed")
                                    || l.contains("unable")
                                    || l.contains("please specify")
                            }) {
                                why = l.trim().chars().take(120).collect();
                            }
                        }
                    }
                }
                o => why = o.state().1,
            }
        }
        Err(why)
    }

    #[cfg(target_os = "linux")]
    async fn full(&mut self, root: &std::path::Path) -> Hardware {
        use noc_domain::hw::HwArray;
        let mut notes: Vec<String> = Vec::new();
        let root_user = is_root();
        let mut hw = Hardware {
            system: sysfs::system(root),
            cpu: sysfs::cpu(root),
            ..Default::default()
        };
        hw.mem.total = sysfs::mem_total(root);
        // Memory slots.
        if on_path("dmidecode") {
            match exec(TIMEOUT, "dmidecode", &["-t", "17"], &[]).await {
                Outcome::Ok(s) => {
                    let (slots, dimms) = parse::parse_dmidecode_mem(&s);
                    hw.mem.slots = slots;
                    hw.mem.dimms = dimms;
                }
                Outcome::Denied(_) => notes.push("dmidecode: needs root (memory slots)".into()),
                _ if !root_user => notes.push("dmidecode: needs root (memory slots)".into()),
                o => notes.push(o.state().1),
            }
        }
        // GPUs: lspci (or PCI sysfs), details from sysfs and nvidia-smi.
        let mut gpus = match exec(TIMEOUT, "lspci", &["-Dmm", "-nn"], &[]).await {
            Outcome::Ok(s) => parse::parse_lspci_gpus(&s),
            _ => sysfs::pci_gpus(root),
        };
        for g in &mut gpus {
            sysfs::gpu_details(root, g);
        }
        hw.gpus = gpus;
        self.nvidia(&mut hw).await;
        hw.nics = sysfs::nics(root);

        // Disks and what is stacked on them.
        let blocks = sysfs::disks(root);
        self.ctrl = blocks
            .iter()
            .filter(|b| !b.ctrl.is_empty())
            .map(|b| (b.disk.name.clone(), b.ctrl.clone()))
            .collect();
        let mounts = parse::parse_mountinfo_dev(
            &std::fs::read_to_string(root.join("proc/self/mountinfo")).unwrap_or_default(),
        );
        let shown: std::collections::BTreeSet<String> = super::mounts::parse_mountinfo(
            &std::fs::read_to_string(root.join("proc/self/mountinfo")).unwrap_or_default(),
        )
        .into_iter()
        .map(|m| m.path)
        .collect();
        let mut arrays: Vec<HwArray> = parse::parse_mdstat(
            &std::fs::read_to_string(root.join("proc/mdstat")).unwrap_or_default(),
        );
        for a in &mut arrays {
            let mut ds: Vec<String> = a
                .disks
                .iter()
                .filter_map(|p| {
                    let (p, failed) = match p.strip_suffix(" (F)") {
                        Some(p) => (p, true),
                        None => (p.as_str(), false),
                    };
                    sysfs::part_to_disk(&blocks, root, p)
                        .map(|d| if failed { format!("{d} (F)") } else { d })
                })
                .collect();
            ds.sort();
            ds.dedup();
            a.disks = ds;
        }
        // ZFS pools: member paths → disks.
        if on_path("zpool")
            && let Outcome::Ok(s) = exec(TIMEOUT, "zpool", &["status", "-LP"], &[]).await
        {
            let scans = parse::parse_zpool_scan(&s);
            for (pool, state, devs) in parse::parse_zpool_members(&s) {
                let last_scrub = scans
                    .iter()
                    .find(|(p, _)| *p == pool)
                    .map(|(_, l)| l.clone())
                    .unwrap_or_default();
                let mut ds: Vec<String> = devs
                    .iter()
                    .filter_map(|p| {
                        sysfs::part_to_disk(&blocks, root, p.trim_start_matches("/dev/"))
                    })
                    .collect();
                ds.sort();
                ds.dedup();
                arrays.push(HwArray {
                    name: pool,
                    kind: "zfs".into(),
                    state,
                    disks: ds,
                    last_scrub,
                    ..Default::default()
                });
            }
        }

        let smart_ver = if on_path("smartctl") {
            match exec(TIMEOUT, "smartctl", &["--version"], &[]).await {
                Outcome::Ok(s) => smart::parse_version(&s),
                _ => None,
            }
        } else {
            notes.push("smartctl not installed (disk health)".into());
            None
        };
        let json_ok = smart_ver.is_some_and(|(maj, _)| maj >= 7);
        let mut need_root = false;
        let mut disks = Vec::new();
        for b in &blocks {
            let mut d = b.disk.clone();
            let path = smart_path(&d.name, &b.ctrl);
            if smart_ver.is_some() {
                match self.smartctl(&d.name, &path, json_ok, false).await {
                    Ok(i) => apply_smart(&mut d, &i, "smartctl"),
                    Err(e) => {
                        if e.contains("root") || e.to_ascii_lowercase().contains("permission") {
                            need_root = true;
                        }
                        d.note = e;
                    }
                }
            }
            if d.health.is_empty() && d.is_nvme() && on_path("nvme") {
                let mut log = exec(TIMEOUT, "nvme", &["smart-log", &path, "-o", "json"], &[]).await;
                if !matches!(&log, Outcome::Ok(s) if smart::parse_nvme_json(&path, s).is_some()) {
                    log = exec(TIMEOUT, "nvme", &["smart-log", &path], &[]).await;
                }
                match log {
                    Outcome::Ok(s) => match smart::parse_nvme_json(&path, &s)
                        .or_else(|| smart::parse_nvme_log(&path, &s))
                    {
                        Some(i) => apply_smart(&mut d, &i, "nvme"),
                        None => d.note = "nvme smart-log: unreadable output".into(),
                    },
                    Outcome::Denied(_) => {
                        need_root = true;
                        d.note = "SMART needs root".into();
                    }
                    o => {
                        let m = o.state().1;
                        if m.to_ascii_lowercase().contains("permission") {
                            need_root = true;
                            d.note = "SMART needs root".into();
                        } else if d.note.is_empty() {
                            d.note = m;
                        }
                    }
                }
            }
            if d.health.is_empty() && d.note.is_empty() && smart_ver.is_none() {
                d.note = "smartctl not installed".into();
            }
            if d.health.is_empty() && !root_user && d.note.is_empty() {
                d.note = "SMART needs root".into();
                need_root = true;
            }
            d.arrays = arrays
                .iter()
                .filter(|a| a.disks.iter().any(|x| x.trim_end_matches(" (F)") == d.name))
                .map(|a| a.name.clone())
                .collect();
            let pools: Vec<&str> = arrays
                .iter()
                .filter(|a| a.kind == "zfs" && d.arrays.contains(&a.name))
                .map(|a| a.name.as_str())
                .collect();
            let mps: Vec<String> = mounts
                .iter()
                .filter(|(mm, path, fs, src)| {
                    shown.contains(path)
                        && (b.backs(mm, src)
                            || (fs == "zfs"
                                && pools.contains(&src.split('/').next().unwrap_or(""))))
                })
                .map(|(_, p, _, _)| p.clone())
                .collect();
            d.mounts = top_mounts(mps);
            disks.push(d);
        }
        if need_root {
            notes.push("SMART / NVMe health needs root".into());
        }
        hw.disks = disks;
        hw.arrays = arrays;
        // Sensors and disk temps without SMART.
        self.read_sensors(root, &blocks, &mut hw);
        hw.notes = notes;
        hw
    }

    #[cfg(target_os = "linux")]
    fn read_sensors(&self, root: &std::path::Path, blocks: &[sysfs::BlockDisk], hw: &mut Hardware) {
        let mut sensors = sysfs::hwmon(root, blocks);
        if !sensors.iter().any(|s| s.kind == "temp") {
            sensors.extend(sysfs::thermal_zones(root));
        }
        hw.cpu.temp = parse::cpu_temp(&sensors);
        for s in sensors.iter().filter(|s| s.kind == "temp") {
            if let Some(name) = s.role.strip_prefix("disk:")
                && let Some(d) = hw.disks.iter_mut().find(|d| d.name == name)
            {
                // A disk's hwmon `Composite` / first sensor is its temperature.
                if d.temp.is_none() || s.label == "Composite" || s.label == "temp1" {
                    d.temp = Some(s.value);
                }
            }
        }
        hw.sensors = sensors;
    }

    /// Temperature refresh between full scans.
    #[cfg(target_os = "linux")]
    async fn temps(&mut self, root: &std::path::Path, hw: &mut Hardware) {
        let blocks: Vec<sysfs::BlockDisk> = hw
            .disks
            .iter()
            .map(|d| sysfs::BlockDisk {
                disk: noc_domain::hw::HwDisk {
                    name: d.name.clone(),
                    ..Default::default()
                },
                ctrl: self.ctrl.get(&d.name).cloned().unwrap_or_default(),
                ..Default::default()
            })
            .collect();
        let hwmon_disks: Vec<String> = sysfs::hwmon(root, &blocks)
            .iter()
            .filter_map(|s| s.role.strip_prefix("disk:").map(String::from))
            .collect();
        // Disks read through smartctl and without a hwmon sensor: a quick `-A` read.
        let names: Vec<(String, String)> = hw
            .disks
            .iter()
            .filter(|d| d.source == "smartctl" && !hwmon_disks.contains(&d.name))
            .map(|d| {
                (
                    d.name.clone(),
                    smart_path(&d.name, self.ctrl.get(&d.name).map_or("", String::as_str)),
                )
            })
            .collect();
        for (name, path) in names {
            if let Ok(i) = self.smartctl(&name, &path, false, true).await
                && let Some(d) = hw.disks.iter_mut().find(|d| d.name == name)
            {
                d.standby = i.standby;
                if let Some(t) = i.temp.filter(|t| *t > 0.0) {
                    d.temp = Some(t);
                }
            }
        }
        self.read_sensors(root, &blocks, hw);
        self.nvidia(hw).await;
    }

    #[cfg(not(target_os = "macos"))]
    async fn nvidia(&self, hw: &mut Hardware) {
        if !on_path("nvidia-smi") {
            return;
        }
        let q = format!("--query-gpu={}", parse::NVIDIA_QUERY);
        // It may exit with an error because of one GPU and still list the others.
        let codes: Vec<i32> = (1..256).collect();
        let Outcome::Ok(csv) = exec(
            Duration::from_secs(10),
            "nvidia-smi",
            &[&q, "--format=csv,noheader,nounits"],
            &codes,
        )
        .await
        else {
            return;
        };
        for n in parse::parse_nvidia_hw(&csv) {
            match hw.gpus.iter_mut().find(|g| g.bus == n.bus) {
                Some(g) => {
                    let link = if g.link.is_empty() {
                        n.link.clone()
                    } else {
                        g.link.clone()
                    };
                    let driver = if g.driver.is_empty() {
                        n.driver.clone()
                    } else {
                        g.driver.clone()
                    };
                    *g = noc_domain::hw::HwGpu { link, driver, ..n };
                }
                None => hw.gpus.push(n),
            }
        }
    }
}
