//! Synology DSM facts (DSM 7): version, model, volumes, packages, Hyper Backup tasks.
//!
//! Volumes come from files only: `/run/synostorage/volumetab` (DSM's own status),
//! `/run/space/space_table` (volume → md arrays), `/proc/mdstat` (live members) and
//! `statvfs`. The DSM system arrays md0/md1 span all bays and carry no volume, so their
//! empty slots are never looked at. Packages and Hyper Backup tasks need DSM's local
//! `synowebapi` (about 1 s and 0.3 s), asked every 5 minutes, `list` methods only.
use super::hardware::parse::parse_mdstat;
use super::sect::{Fault, Reading, clip, run, status};
use super::{mounts, now_ms};
use jiff::tz::TimeZone;
use noc_domain::hw::HwArray;
use noc_domain::inv::{Syno, SynoBackup, SynoPackage, SynoVolume};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const EVERY: Duration = Duration::from_secs(60);
const API_EVERY: Duration = Duration::from_secs(300);
const API_TIMEOUT: Duration = Duration::from_secs(45);
const STAT_TIMEOUT: Duration = Duration::from_secs(5);
const OUT_CAP: usize = 8 << 20;
const MAX_ITEMS: usize = 500;
const TEXT_MAX: usize = 200;
const WEBAPI: &str = "/usr/syno/bin/synowebapi";

/// `key="value"` / `key=value` from a DSM config file.
pub fn conf_get<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    s.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        (k.trim() == key).then(|| v.trim().trim_matches('"'))
    })
}

/// `/etc.defaults/VERSION` → `7.2.2-72806 Update 11`. DSM 6 has the same keys without
/// `nano`; early releases lack `productversion`. Empty when the file is not a DSM one.
pub fn dsm_version(s: &str) -> String {
    let get = |k| conf_get(s, k).filter(|v| !v.is_empty());
    let mut v = match (
        get("productversion"),
        get("majorversion"),
        get("minorversion"),
    ) {
        (Some(p), ..) => p.to_string(),
        (None, Some(a), Some(b)) => format!("{a}.{b}"),
        _ => return String::new(),
    };
    if let Some(b) = get("buildnumber") {
        v.push('-');
        v.push_str(b);
    }
    if let Some(u) = get("smallfixnumber").filter(|u| *u != "0") {
        v.push_str(" Update ");
        v.push_str(u);
    }
    clip(&v, 80)
}

/// `/run/synostorage/volumetab`: `<device> <path> <status> <build> ...` → path → status.
pub fn parse_volumetab(s: &str) -> BTreeMap<String, String> {
    s.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 3 && is_volume(f[1])).then(|| (f[1].to_string(), f[2].to_string()))
        })
        .take(MAX_ITEMS)
        .collect()
}

/// `/volume1`, not `/volume1/@docker` or `/volumeUSB1`.
fn is_volume(p: &str) -> bool {
    p.strip_prefix("/volume")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// One md array under a storage pool, as DSM configured it.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct PoolRaid {
    /// `md2`.
    pub md: String,
    /// `raid0`, `raid1`, ...
    pub level: String,
    /// Disks the array is made for.
    pub disks: usize,
}

/// `/run/space/space_table` (JSON): volume path → the md arrays below it.
pub fn parse_space_table(s: &str) -> Option<BTreeMap<String, Vec<PoolRaid>>> {
    let v: Value = serde_json::from_str(s).ok()?;
    let mut out = BTreeMap::new();
    for space in v.as_array()?.iter().take(MAX_ITEMS) {
        let raids: Vec<PoolRaid> = items(&space["raids"])
            .map(|r| PoolRaid {
                md: text(&r["md_path"]).trim_start_matches("/dev/").to_string(),
                level: text(&r["level_str"]).replace('_', "").to_ascii_lowercase(),
                disks: r["designed_disk_cnt"].as_u64().unwrap_or(0) as usize,
            })
            .collect();
        for vol in items(&space["volumes"]) {
            let p = text(&vol["mnt_path"]);
            if is_volume(&p) {
                out.insert(p, raids.clone());
            }
        }
    }
    Some(out)
}

fn items(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten().take(MAX_ITEMS)
}

fn text(v: &Value) -> String {
    clip(v.as_str().unwrap_or_default(), TEXT_MAX)
}

/// Level and member count of one array: the live one when mdstat lists it.
fn facts(r: &PoolRaid, md: &[HwArray]) -> (String, usize) {
    match md.iter().find(|a| a.name == r.md) {
        Some(a) => (
            if a.level.is_empty() {
                r.level.clone()
            } else {
                a.level.clone()
            },
            a.slots().max(a.disks.len()).max(r.disks),
        ),
        None => (r.level.clone(), r.disks),
    }
}

/// The volume's protection, worst array first: `raid0`, `linear` (JBOD), `single` (one disk,
/// also when DSM made it a one-member raid1 or `basic`), else the level; `shr` when the pool
/// joins redundant arrays of different shape. Empty when unknown.
pub fn raid_label(raids: &[PoolRaid], md: &[HwArray]) -> String {
    let f: Vec<(String, usize)> = raids.iter().map(|r| facts(r, md)).collect();
    if f.is_empty() || f.iter().any(|(l, _)| l.is_empty()) {
        return String::new();
    }
    let one = |l: &str, n: usize| n == 1 && matches!(l, "raid0" | "raid1" | "linear" | "basic");
    if f.iter().any(|(l, n)| l == "raid0" && *n != 1) {
        return "raid0".into();
    }
    if f.iter().any(|(l, n)| l == "linear" && *n != 1) {
        return "linear".into();
    }
    if f.iter().any(|(l, n)| one(l, *n) || l == "basic") {
        return "single".into();
    }
    if f.iter().any(|x| *x != f[0]) {
        return "shr".into();
    }
    f[0].0.clone()
}

/// DSM's status, corrected by the live array state (volumetab is only rewritten when DSM
/// notices a change): a missing member is `degraded`, `repairing` while it is rebuilt, or
/// `crashed` when the level has no redundancy.
pub fn volume_status(
    dsm: Option<&str>,
    raids: &[PoolRaid],
    md: &[HwArray],
    mounted: bool,
) -> String {
    let dsm = dsm.unwrap_or("");
    if !matches!(dsm, "" | "normal") {
        return dsm.to_string();
    }
    let mut out = if mounted { dsm } else { "unmounted" };
    for a in raids
        .iter()
        .filter_map(|r| md.iter().find(|a| a.name == r.md))
    {
        if a.up() >= a.slots() {
            continue;
        }
        if !a.redundant() {
            return "crashed".into();
        }
        if a.sync == "recovery" {
            out = if out == "degraded" { out } else { "repairing" };
        } else {
            out = "degraded";
        }
    }
    out.to_string()
}

/// The JSON object in `synowebapi` output, when the call succeeded.
fn api_data(s: &str) -> Result<Value, String> {
    let body = s.find('{').map_or("", |i| &s[i..]);
    let v: Value = serde_json::from_str(body).map_err(|_| "unreadable answer".to_string())?;
    if v["success"].as_bool() != Some(true) {
        return Err(format!(
            "DSM error {}",
            v["error"]["code"].as_i64().unwrap_or(0)
        ));
    }
    Ok(v["data"].clone())
}

/// `SYNO.Core.Package list` with `additional=["status"]`. `enabled` tells whether DSM is set
/// to start a package (`/var/packages/<id>/enabled`).
pub fn parse_packages(s: &str, enabled: impl Fn(&str) -> bool) -> Result<Vec<SynoPackage>, String> {
    let d = api_data(s)?;
    if !d["packages"].is_array() {
        return Err("no package list in the answer".into());
    }
    let mut out: Vec<SynoPackage> = items(&d["packages"])
        .filter_map(|p| {
            let id = text(&p["id"]);
            if id.is_empty() || id.contains('/') || id.starts_with('.') {
                return None;
            }
            let a = &p["additional"];
            let name = text(&p["name"]);
            Some(SynoPackage {
                name: if name.is_empty() { id.clone() } else { name },
                version: text(&p["version"]),
                status: package_status(&text(&a["status"]), a["status_code"].as_i64()),
                enabled: enabled(&id),
                id,
            })
        })
        .collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

/// DSM's package status as `running`, `stopped`, `broken` (anything else as DSM says it).
/// `stop` with code 1 means the service unit is up but the package's own check fails.
fn package_status(s: &str, code: Option<i64>) -> String {
    match s {
        "running" | "start" => "running",
        "stop" if code == Some(1) => "broken",
        "stop" | "stopped" | "stopped_by_dep_limit" => "stopped",
        s if s.contains("broken") || s.contains("corrupt") => "broken",
        "" => "unknown",
        s => s,
    }
    .to_string()
}

/// Whether a `synobackup.conf` lists any task (it holds only `[global]` without one).
pub fn has_backup_tasks(conf: &str) -> bool {
    conf.lines().any(|l| {
        let l = l.trim();
        l.starts_with('[') && l != "[global]"
    })
}

/// Unix ms of a DSM time: `2026/12/05 03:00[:12]` in local time, or unix seconds.
pub fn api_time(v: &Value, tz: &TimeZone) -> i64 {
    let s = match v {
        Value::Number(n) => {
            return n
                .as_i64()
                .filter(|n| *n > 0)
                .map_or(0, |n| n.saturating_mul(1000));
        }
        Value::String(s) => s.trim(),
        _ => return 0,
    };
    if let Ok(n) = s.parse::<i64>() {
        return n.max(0).saturating_mul(1000);
    }
    let s = s.replace('-', "/");
    ["%Y/%m/%d %H:%M:%S", "%Y/%m/%d %H:%M"]
        .iter()
        .find_map(|f| jiff::civil::DateTime::strptime(f, &s).ok())
        .and_then(|d| d.to_zoned(tz.clone()).ok())
        .map_or(0, |z| z.timestamp().as_millisecond().max(0))
}

/// `SYNO.Backup.Task list` with the `last_bkp_*` fields.
pub fn parse_backups(s: &str, tz: &TimeZone) -> Result<Vec<SynoBackup>, String> {
    let d = api_data(s)?;
    if !d["task_list"].is_array() {
        return Err("no task list in the answer".into());
    }
    Ok(items(&d["task_list"]).map(|t| backup(t, tz)).collect())
}

fn backup(t: &Value, tz: &TimeZone) -> SynoBackup {
    let last_ok = api_time(&t["last_bkp_success_time"], tz);
    let last_run = ["last_bkp_end_time", "last_bkp_time"]
        .iter()
        .map(|k| api_time(&t[*k], tz))
        .max()
        .unwrap_or(0)
        .max(last_ok);
    let (state, now, last) = (
        text(&t["state"]),
        text(&t["status"]),
        text(&t["last_bkp_result"]),
    );
    let busy = |s: &str| {
        matches!(
            s,
            "backup" | "backingup" | "waiting" | "resuming" | "canceling" | "suspending"
        )
    };
    let detail = || {
        // Either plain text or a text key such as `SYNO...:error:status_no_space`.
        let e = text(&t["last_bkp_error"]);
        let e = e.rsplit(':').next().unwrap_or("").trim().to_string();
        match (e.is_empty(), t["last_bkp_error_code"].as_i64().unwrap_or(0)) {
            (false, _) => e,
            (true, 0) => String::new(),
            (true, c) => format!("error {c}"),
        }
    };
    let (result, err) = if busy(&now) || busy(&last) {
        ("running", String::new())
    } else if state == "error_detect" {
        ("failed", "backup destination has errors".to_string())
    } else {
        match last.as_str() {
            "done" | "success" => ("ok", String::new()),
            "partial" => ("failed", join("partially completed", &detail())),
            "cancel" => ("failed", "cancelled".to_string()),
            "suspend" => ("failed", join("suspended", &detail())),
            s if s.starts_with("fail") || s.ends_with("failed") => {
                ("failed", join("failed", &detail()))
            }
            "" | "none" if last_run == 0 && !t["last_bkp_result"].is_null() => {
                ("never", String::new())
            }
            _ => ("unknown", String::new()),
        }
    };
    SynoBackup {
        name: text(&t["name"]),
        result: result.into(),
        last_ok,
        last_run,
        err,
    }
}

fn join(a: &str, b: &str) -> String {
    if b.is_empty() {
        a.to_string()
    } else {
        format!("{a}: {b}")
    }
}

pub struct Sampler {
    root: PathBuf,
    webapi: String,
    api_at: Option<Instant>,
    /// Faults of the last API round, repeated in the status until the next one.
    api_faults: Vec<Fault>,
    last: Syno,
    ok_at: i64,
    stat_busy: Arc<AtomicBool>,
}

impl Default for Sampler {
    fn default() -> Self {
        Self::at(Path::new("/"), WEBAPI)
    }
}

impl Sampler {
    /// Reads below `root` and calls `webapi` (tests use a scratch directory and a script).
    pub fn at(root: &Path, webapi: &str) -> Self {
        Self {
            root: root.into(),
            webapi: webapi.into(),
            api_at: None,
            api_faults: Vec::new(),
            last: Syno::default(),
            ok_at: 0,
            stat_busy: Arc::default(),
        }
    }

    fn read(&self, path: &str) -> Result<String, Fault> {
        std::fs::read(self.root.join(path.trim_start_matches('/')))
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .map_err(|e| Fault::io(path, &e))
    }

    pub async fn sample(&mut self) -> Reading<Syno> {
        let (ver, info) = (
            self.read("/etc.defaults/VERSION"),
            self.read("/etc.defaults/synoinfo.conf"),
        );
        let (Ok(ver), Ok(info)) = (&ver, &info) else {
            let denied = [ver.err(), info.err()]
                .into_iter()
                .flatten()
                .find(|f| f.reason != "not_present");
            return match denied {
                Some(f) => Reading {
                    value: None,
                    status: status("syno", &[f], self.ok_at),
                },
                None => Reading::absent(
                    "syno",
                    Fault::new("not_present", "/etc.defaults/VERSION", "not a Synology NAS"),
                ),
            };
        };
        self.last.dsm = dsm_version(ver);
        self.last.model = clip(conf_get(info, "upnpmodelname").unwrap_or(""), 80);
        let mut faults = self.volumes().await;
        if self.api_at.is_none_or(|t| t.elapsed() >= API_EVERY) {
            self.api_at = Some(Instant::now());
            self.api_faults = self.api().await;
        }
        faults.extend(self.api_faults.iter().cloned());
        self.ok_at = now_ms();
        Reading {
            value: Some(self.last.clone()),
            status: status("syno", &faults, self.ok_at),
        }
    }

    async fn volumes(&mut self) -> Vec<Fault> {
        let mut faults = Vec::new();
        let mut get = |p: &str| self.read(p).map_err(|f| faults.push(f)).ok();
        let tab = get("/run/synostorage/volumetab").map(|s| parse_volumetab(&s));
        let md = get("/proc/mdstat").map(|s| parse_mdstat(&s));
        let spaces = get("/run/space/space_table").map(|s| parse_space_table(&s));
        let mnt = get("/proc/self/mountinfo").map(|s| mounts::parse_mountinfo(&s));
        if spaces == Some(None) {
            faults.push(Fault::failed("space_table", "space_table: unreadable"));
        }
        let Some(mnt) = mnt else { return faults };
        let (tab, md) = (tab.unwrap_or_default(), md.unwrap_or_default());
        let spaces = spaces.flatten().unwrap_or_default();
        let mounted: BTreeMap<&str, &noc_domain::inv::Mount> = mnt
            .iter()
            .filter(|m| is_volume(&m.path))
            .map(|m| (m.path.as_str(), m))
            .collect();
        let paths: BTreeSet<String> = (tab.keys().map(String::as_str))
            .chain(spaces.keys().map(String::as_str))
            .chain(mounted.keys().copied())
            .map(str::to_string)
            .collect();
        let sizes = match self
            .sizes(mounted.keys().map(|p| p.to_string()).collect())
            .await
        {
            Ok(s) => s,
            Err(f) => {
                faults.push(f);
                BTreeMap::new()
            }
        };
        let vols = paths
            .into_iter()
            .map(|p| {
                let raids = spaces.get(&p).map_or(&[][..], Vec::as_slice);
                let m = mounted.get(p.as_str());
                let old = self.last.volumes.iter().find(|v| v.path == p);
                let (total, used) = sizes
                    .get(&p)
                    .copied()
                    .or(old.map(|v| (v.total, v.used)))
                    .unwrap_or_default();
                let raid = raid_label(raids, &md);
                SynoVolume {
                    status: volume_status(tab.get(&p).map(String::as_str), raids, &md, m.is_some()),
                    raid: if raid.is_empty() {
                        old.map(|v| v.raid.clone()).unwrap_or_default()
                    } else {
                        raid
                    },
                    fs: m
                        .map(|m| m.fs.clone())
                        .or(old.map(|v| v.fs.clone()))
                        .unwrap_or_default(),
                    total,
                    used,
                    path: p,
                }
            })
            .collect();
        self.last.volumes = vols;
        faults
    }

    /// `statvfs` of the mounted volumes; at most one thread can be stuck on a dead volume.
    async fn sizes(&self, paths: Vec<String>) -> Result<BTreeMap<String, (u64, u64)>, Fault> {
        let slow = || {
            Fault::new(
                "timeout",
                "statvfs",
                "volume size: no answer from the filesystem",
            )
        };
        if self.stat_busy.swap(true, Ordering::SeqCst) {
            return Err(slow());
        }
        let (busy, root) = (self.stat_busy.clone(), self.root.clone());
        let h = tokio::task::spawn_blocking(move || {
            let out = paths
                .into_iter()
                .filter_map(|p| Some((p.clone(), stat(&root.join(p.trim_start_matches('/')))?)))
                .collect();
            busy.store(false, Ordering::SeqCst);
            out
        });
        match tokio::time::timeout(STAT_TIMEOUT, h).await {
            Ok(Ok(m)) => Ok(m),
            _ => Err(slow()),
        }
    }

    async fn call(&self, api: &str, version: &str, additional: &str) -> Result<String, Fault> {
        let (api, version) = (format!("api={api}"), format!("version={version}"));
        let additional = format!("additional={additional}");
        let args = ["--exec", &api, "method=list", &version, &additional];
        run(&self.webapi, &args, API_TIMEOUT, OUT_CAP).await
    }

    async fn api(&mut self) -> Vec<Fault> {
        let mut faults = Vec::new();
        let dir = self.root.join("var/packages");
        let bad = |what: &str, e: String| Fault::failed("synowebapi", format!("{what}: {e}"));
        let r = self.call("SYNO.Core.Package", "2", r#"["status"]"#).await;
        match r.and_then(|s| {
            parse_packages(&s, |id| dir.join(id).join("enabled").exists())
                .map_err(|e| bad("packages", e))
        }) {
            Ok(p) => self.last.packages = p,
            Err(f) => faults.push(f),
        }
        // Without Hyper Backup, or without a task, there is nothing to ask.
        let conf = match self.read("/var/packages/HyperBackup/etc/synobackup.conf") {
            Ok(c) => c,
            Err(f) if f.reason == "not_present" => String::new(),
            Err(f) => {
                faults.push(f);
                return faults;
            }
        };
        if !has_backup_tasks(&conf) {
            self.last.backups.clear();
            return faults;
        }
        let fields = r#"["last_bkp_time","last_bkp_end_time","last_bkp_success_time","last_bkp_result","last_bkp_error","last_bkp_error_code"]"#;
        let r = self.call("SYNO.Backup.Task", "1", fields).await;
        match r.and_then(|s| {
            parse_backups(&s, &TimeZone::system()).map_err(|e| bad("Hyper Backup", e))
        }) {
            Ok(b) => self.last.backups = b,
            Err(f) => faults.push(f),
        }
        faults
    }
}

#[cfg(unix)]
fn stat(p: &Path) -> Option<(u64, u64)> {
    let st = rustix::fs::statvfs(p.to_str()?).ok()?;
    Some(mounts::usage(st.f_blocks, st.f_bfree, st.f_frsize))
}

#[cfg(not(unix))]
fn stat(_: &Path) -> Option<(u64, u64)> {
    None
}
