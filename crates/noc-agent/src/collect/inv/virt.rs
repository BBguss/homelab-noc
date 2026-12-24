//! Proxmox VE guests of this node, their backups and whether a backup job covers them.
//!
//! `pvesh get` runs the API code locally (about 0.9 s of perl per call), so guest status is
//! asked once a minute with one call and backups every 15 minutes in the background: jobs,
//! backup storages and their contents through `pvesh`, failures from the vzdump task logs in
//! `/var/log/pve/tasks`. Only `pvesh get` is used. In a cluster every node reports its own
//! guests.
use super::now_ms;
use super::sect::{Fault, Reading, clip, run, status};
use noc_domain::inv::{Guest, Virt};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

pub const EVERY: Duration = Duration::from_secs(60);
const BACKUP_EVERY: Duration = Duration::from_secs(900);
const STATUS_TIMEOUT: Duration = Duration::from_secs(30);
/// Listing a remote (NFS, PBS) storage can take long.
const LIST_TIMEOUT: Duration = Duration::from_secs(90);
/// How long the first report waits for the first backup round.
const FIRST_WAIT: Duration = Duration::from_secs(60);
const OUT_CAP: usize = 32 << 20;
const MAX_GUESTS: usize = 2000;
const MAX_STORAGES: usize = 20;
/// Newest vzdump tasks whose logs are read, and how old they may be.
const MAX_TASKS: usize = 40;
const TASK_AGE_S: i64 = 60 * 86400;
const LOG_CAP: u64 = 8 << 20;
const PVESH: &str = "/usr/bin/pvesh";

/// Numbers and flags come as JSON numbers, strings or booleans depending on the PVE version.
fn num(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok(),
        Value::Bool(b) => Some(f64::from(u8::from(*b))),
        _ => None,
    }
    .filter(|n| n.is_finite())
}

fn uint(v: &Value) -> u64 {
    num(v).unwrap_or(0.0).max(0.0) as u64
}

fn flag(v: &Value) -> bool {
    num(v).is_some_and(|n| n != 0.0)
}

fn vmid(v: &Value) -> Option<u32> {
    num(v)
        .filter(|n| *n >= 1.0 && *n <= f64::from(u32::MAX))
        .map(|n| n as u32)
}

fn text(v: &Value) -> String {
    clip(v.as_str().unwrap_or_default(), 200)
}

fn list(s: &str) -> Option<Vec<Value>> {
    match serde_json::from_str(s).ok()? {
        Value::Array(a) => Some(a),
        _ => None,
    }
}

/// `/cluster/resources --type vm`: the guests of `node` (sorted by id) with their pool.
pub fn parse_guests(s: &str, node: &str) -> Option<Vec<(Guest, String)>> {
    let mut out: Vec<(Guest, String)> = list(s)?
        .iter()
        .filter(|v| matches!(v["type"].as_str(), Some("qemu" | "lxc")))
        .filter(|v| v["node"].as_str() == Some(node))
        .filter_map(|v| {
            let g = Guest {
                id: vmid(&v["vmid"])?,
                name: text(&v["name"]),
                kind: text(&v["type"]),
                status: match text(&v["status"]) {
                    s if s.is_empty() => "unknown".into(),
                    s => s,
                },
                template: flag(&v["template"]),
                cpus: num(&v["maxcpu"]).unwrap_or(0.0),
                mem: uint(&v["mem"]),
                mem_max: uint(&v["maxmem"]),
                uptime: uint(&v["uptime"]),
                ..Default::default()
            };
            Some((g, text(&v["pool"])))
        })
        .take(MAX_GUESTS)
        .collect();
    out.sort_by_key(|(g, _)| g.id);
    out.dedup_by_key(|(g, _)| g.id);
    Some(out)
}

/// `onboot` from a guest config; snapshot sections (`[name]`) repeat the keys and are skipped.
pub fn parse_onboot(conf: &str) -> bool {
    conf.lines()
        .take_while(|l| !l.starts_with('['))
        .filter_map(|l| l.split_once(':'))
        .any(|(k, v)| k == "onboot" && v.trim() == "1")
}

/// Which guests a backup job takes; PVE looks at `pool`, `vmid`, `all` in this order.
#[derive(Clone, Debug, PartialEq)]
pub enum Cover {
    Pool(String),
    Ids(HashSet<u32>),
    AllBut(HashSet<u32>),
}

/// The enabled jobs of `/cluster/backup` that run on `node`.
pub fn parse_jobs(s: &str, node: &str) -> Option<Vec<Cover>> {
    let ids = |v: &Value| -> HashSet<u32> {
        match v {
            Value::String(s) => s
                .split(|c: char| matches!(c, ',' | ';') || c.is_whitespace())
                .filter_map(|p| p.parse().ok())
                .collect(),
            v => vmid(v).into_iter().collect(),
        }
    };
    Some(
        list(s)?
            .iter()
            .filter(|j| j["enabled"].is_null() || flag(&j["enabled"]))
            .filter(|j| j["node"].as_str().is_none_or(|n| n.is_empty() || n == node))
            .filter_map(|j| match j["pool"].as_str() {
                Some(p) if !p.is_empty() => Some(Cover::Pool(p.into())),
                _ if !ids(&j["vmid"]).is_empty() => Some(Cover::Ids(ids(&j["vmid"]))),
                _ => flag(&j["all"]).then(|| Cover::AllBut(ids(&j["exclude"]))),
            })
            .collect(),
    )
}

pub fn covered(jobs: &[Cover], id: u32, pool: &str) -> bool {
    jobs.iter().any(|j| match j {
        Cover::Pool(p) => p == pool,
        Cover::Ids(v) => v.contains(&id),
        Cover::AllBut(x) => !x.contains(&id),
    })
}

/// `/nodes/<node>/storage --content backup --enabled 1`: (name, reachable).
pub fn parse_storages(s: &str) -> Option<Vec<(String, bool)>> {
    Some(
        list(s)?
            .iter()
            .map(|v| (text(&v["storage"]), flag(&v["active"])))
            .filter(|(n, _)| {
                // Goes into an API path.
                !n.is_empty()
                    && n.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                    && !n.starts_with('.')
            })
            .take(MAX_STORAGES)
            .collect(),
    )
}

/// `/nodes/<node>/storage/<name>/content --content backup`: adds the newest time (unix ms)
/// per guest to `newest`. `None` when it is not a list.
pub fn parse_content(s: &str, newest: &mut BTreeMap<u32, i64>) -> Option<()> {
    for v in list(s)? {
        if let Some(id) = vmid(&v["vmid"]) {
            let ms = (uint(&v["ctime"]).min(1 << 40) as i64) * 1000;
            let e = newest.entry(id).or_default();
            *e = ms.max(*e);
        }
    }
    Some(())
}

/// A finished vzdump task from `/var/log/pve/tasks/{active,index,index.1}`.
#[derive(Clone, Debug, PartialEq)]
pub struct Task {
    pub upid: String,
    /// Unix seconds.
    pub start: i64,
    /// Set when the task was started for exactly one guest.
    pub guest: Option<u32>,
    /// `OK`, `WARNINGS: 1`, or the error.
    pub status: String,
}

impl Task {
    fn ok(&self) -> bool {
        self.status == "OK" || self.status.starts_with("WARNINGS")
    }
}

/// `UPID:<node>:<pid>:<pstart>:<start>:<type>:<id>:<user>: [<saved>] <end> <status>`.
/// Running tasks have no end and are left out.
pub fn parse_task(l: &str) -> Option<Task> {
    let mut f = l.trim_end().splitn(2, ' ');
    let (upid, rest) = (f.next()?, f.next()?.trim_start());
    let u: Vec<&str> = upid.split(':').collect();
    if u.len() < 8 || u[0] != "UPID" || u[5] != "vzdump" || upid.contains('/') {
        return None;
    }
    let rest = rest
        .strip_prefix("0 ")
        .or_else(|| rest.strip_prefix("1 "))
        .unwrap_or(rest);
    let (end, status) = rest.split_once(' ')?;
    i64::from_str_radix(end, 16).ok()?;
    Some(Task {
        start: i64::from_str_radix(u[4], 16).ok()?,
        guest: u[6].parse().ok(),
        status: clip(status, 160),
        upid: upid.into(),
    })
}

/// Guest → `Ok`, or the error text.
pub type Outcomes = BTreeMap<u32, Result<(), String>>;

/// Per-guest outcome in one vzdump task log.
pub fn parse_task_log(log: impl BufRead) -> Outcomes {
    let id = |s: &str| -> Option<(u32, String)> {
        let n = s.bytes().take_while(u8::is_ascii_digit).count();
        Some((s[..n].parse().ok()?, s[n..].to_string()))
    };
    let mut out = BTreeMap::new();
    for l in log.split(b'\n').map_while(Result::ok) {
        let l = String::from_utf8_lossy(&l);
        if let Some((n, _)) = l.strip_prefix("INFO: Starting Backup of VM ").and_then(id) {
            out.insert(n, Err("interrupted".to_string()));
        } else if let Some((n, _)) = l.strip_prefix("INFO: Finished Backup of VM ").and_then(id) {
            out.insert(n, Ok(()));
        } else if let Some((n, r)) = l.strip_prefix("ERROR: Backup of VM ").and_then(id) {
            let e = r.trim_start().trim_start_matches("failed").trim_start();
            let e = clip(e.trim_start_matches('-'), 160);
            out.insert(n, Err(if e.is_empty() { "failed".into() } else { e }));
        }
    }
    out
}

/// Outcome of the newest task per guest.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Tasks {
    /// Guest → (task start in unix seconds, error if it failed).
    pub guests: BTreeMap<u32, (i64, Option<String>)>,
    /// The newest task that failed before it reached any guest (storage not available, ...).
    pub whole: Option<(i64, String)>,
}

/// Merge tasks (newest first) with the outcomes from their logs.
pub fn merge_tasks(tasks: &[(Task, Outcomes)]) -> Tasks {
    let mut out = Tasks::default();
    for (t, log) in tasks {
        for (id, r) in log {
            out.guests
                .entry(*id)
                .or_insert_with(|| (t.start, r.clone().err()));
        }
        if log.is_empty() {
            let err = (!t.ok()).then(|| t.status.clone());
            match (t.guest, err) {
                (Some(id), e) => {
                    out.guests.entry(id).or_insert((t.start, e));
                }
                (None, Some(e)) if out.whole.is_none() => out.whole = Some((t.start, e)),
                _ => {}
            }
        }
    }
    out
}

/// Reads the newest vzdump tasks below `dir` (`/var/log/pve/tasks`).
pub fn read_tasks(dir: &Path, now_s: i64) -> Result<Tasks, Fault> {
    let mut tasks: BTreeMap<String, Task> = BTreeMap::new();
    for n in ["index.1", "index", "active"] {
        match std::fs::read(dir.join(n)) {
            Ok(b) => tasks.extend(
                String::from_utf8_lossy(&b)
                    .lines()
                    .filter_map(parse_task)
                    .map(|t| (t.upid.clone(), t)),
            ),
            // No task was ever run or the index was not rotated yet.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Fault::io(&format!("/var/log/pve/tasks/{n}"), &e)),
        }
    }
    let mut tasks: Vec<Task> = tasks
        .into_values()
        .filter(|t| now_s - t.start < TASK_AGE_S)
        .collect();
    tasks.sort_by_key(|t| std::cmp::Reverse(t.start));
    tasks.truncate(MAX_TASKS);
    let with_logs: Vec<_> = tasks
        .into_iter()
        .map(|t| {
            // Logs are spread over directories named after the last digit of the start time.
            let sub = t.upid.split(':').nth(4).and_then(|s| s.chars().last());
            let path = dir
                .join(sub.map(String::from).unwrap_or_default())
                .join(&t.upid);
            let log = std::fs::File::open(path).map_or_else(
                |_| BTreeMap::new(),
                |f| parse_task_log(std::io::BufReader::new(f.take(LOG_CAP))),
            );
            (t, log)
        })
        .collect();
    Ok(merge_tasks(&with_logs))
}

/// One backup round.
#[derive(Clone, Debug, Default)]
struct Backups {
    version: Option<String>,
    jobs: Option<Vec<Cover>>,
    newest: BTreeMap<u32, i64>,
    /// Every backup storage could be listed.
    complete: bool,
    tasks: Option<Tasks>,
    faults: Vec<Fault>,
}

async fn pvesh(prog: &str, args: &[&str], timeout: Duration) -> Result<String, Fault> {
    let mut a = vec!["get"];
    a.extend(args);
    a.extend(["--output-format", "json"]);
    run(prog, &a, timeout, OUT_CAP).await
}

fn garbage(path: &str) -> Fault {
    Fault::failed("pvesh", format!("pvesh {path}: unreadable answer"))
}

async fn backup_round(prog: String, node: String, tasks_dir: PathBuf) -> Backups {
    let mut b = Backups::default();
    match pvesh(&prog, &["/version"], STATUS_TIMEOUT).await {
        Ok(s) => {
            let v: Value = serde_json::from_str(&s).unwrap_or_default();
            b.version = Some(text(&v["version"])).filter(|v| !v.is_empty());
        }
        Err(f) => b.faults.push(f),
    }
    let r = pvesh(&prog, &["/cluster/backup"], STATUS_TIMEOUT).await;
    match r.and_then(|s| parse_jobs(&s, &node).ok_or_else(|| garbage("/cluster/backup"))) {
        Ok(j) => b.jobs = Some(j),
        Err(f) => b.faults.push(f),
    }
    let args = [
        "/nodes/localhost/storage",
        "--content",
        "backup",
        "--enabled",
        "1",
    ];
    let r = pvesh(&prog, &args, LIST_TIMEOUT).await;
    match r.and_then(|s| parse_storages(&s).ok_or_else(|| garbage(args[0]))) {
        Ok(st) => {
            b.complete = true;
            for (name, active) in st {
                let path = format!("/nodes/localhost/storage/{name}/content");
                let r = if active {
                    pvesh(&prog, &[&path, "--content", "backup"], LIST_TIMEOUT)
                        .await
                        .and_then(|s| {
                            parse_content(&s, &mut b.newest).ok_or_else(|| garbage(&path))
                        })
                } else {
                    Err(Fault::failed(
                        "pvesh",
                        format!("backup storage {name} is not available"),
                    ))
                };
                if let Err(f) = r {
                    b.complete = false;
                    b.faults.push(f);
                }
            }
        }
        Err(f) => b.faults.push(f),
    }
    let r = tokio::task::spawn_blocking(move || read_tasks(&tasks_dir, now_ms() / 1000)).await;
    match r {
        Ok(Ok(t)) => b.tasks = Some(t),
        Ok(Err(f)) => b.faults.push(f),
        Err(e) => b
            .faults
            .push(Fault::failed("tasks", format!("task logs: {e}"))),
    }
    b
}

/// Fold a new round into the last known backup facts; what failed keeps its old value.
fn merge_round(old: &mut Backups, new: Backups) {
    old.version = new.version.or(old.version.take());
    old.jobs = new.jobs.or(old.jobs.take());
    old.tasks = new.tasks.or(old.tasks.take());
    if new.complete {
        old.newest = new.newest;
    } else {
        for (id, ms) in new.newest {
            let e = old.newest.entry(id).or_default();
            *e = ms.max(*e);
        }
    }
    old.complete = new.complete;
    old.faults = new.faults;
}

fn apply(b: &Backups, g: &mut Guest, pool: &str) {
    g.backup_job = b.jobs.as_deref().is_some_and(|j| covered(j, g.id, pool));
    g.last_backup = b.newest.get(&g.id).copied().unwrap_or(0);
    let Some(t) = &b.tasks else { return };
    let own = t.guests.get(&g.id);
    if let Some((start, None)) = own
        && !b.complete
    {
        // A storage could not be listed: a task that succeeded still proves a backup.
        g.last_backup = g.last_backup.max(start.saturating_mul(1000));
    }
    g.backup_err = own.and_then(|(_, e)| e.clone()).unwrap_or_default();
    if let Some((at, e)) = &t.whole
        && g.backup_job
        && own.is_none_or(|(start, _)| start < at)
    {
        g.backup_err = e.clone();
    }
}

pub struct Sampler {
    root: PathBuf,
    pvesh: String,
    guests: Option<Vec<(Guest, String)>>,
    backups: Backups,
    round: Option<JoinHandle<Backups>>,
    round_at: Option<Instant>,
    ok_at: i64,
}

impl Default for Sampler {
    fn default() -> Self {
        Self::at(Path::new("/"), PVESH)
    }
}

impl Sampler {
    /// Reads below `root` and calls `pvesh` (tests use a scratch directory and a script).
    pub fn at(root: &Path, pvesh: &str) -> Self {
        Self {
            root: root.into(),
            pvesh: pvesh.into(),
            guests: None,
            backups: Backups::default(),
            round: None,
            round_at: None,
            ok_at: 0,
        }
    }

    /// This node's name: the target of `/etc/pve/local`, else the short host name.
    fn node(&self) -> String {
        std::fs::read_link(self.root.join("etc/pve/local"))
            .ok()
            .and_then(|p| Some(p.file_name()?.to_string_lossy().into_owned()))
            .or_else(|| {
                let h = std::fs::read_to_string(self.root.join("proc/sys/kernel/hostname")).ok()?;
                Some(h.trim().split('.').next()?.to_string())
            })
            .unwrap_or_default()
    }

    pub async fn sample(&mut self) -> Reading<Virt> {
        let (conf, tool) = (
            self.root.join("etc/pve").is_dir(),
            Path::new(&self.pvesh).is_file(),
        );
        if !tool {
            return Reading::absent(
                "virt",
                if conf {
                    Fault::new("not_installed", "pvesh", "pvesh not installed")
                } else {
                    Fault::new("not_present", "/etc/pve", "not a Proxmox VE host")
                },
            );
        }
        let node = self.node();
        let mut faults = Vec::new();
        let path = "/cluster/resources";
        let r = pvesh(&self.pvesh, &[path, "--type", "vm"], STATUS_TIMEOUT).await;
        match r.and_then(|s| parse_guests(&s, &node).ok_or_else(|| garbage(path))) {
            Ok(g) => {
                self.guests = Some(g);
                self.ok_at = now_ms();
            }
            Err(f) => faults.push(f),
        }
        if let Some(f) = self.read_onboot() {
            faults.push(f);
        }
        self.poll_round(&node).await;
        faults.extend(self.backups.faults.iter().cloned());
        let value = self.guests.as_ref().map(|gs| Virt {
            kind: "pve".into(),
            version: self.backups.version.clone().unwrap_or_default(),
            guests: gs
                .iter()
                .map(|(g, pool)| {
                    let mut g = g.clone();
                    apply(&self.backups, &mut g, pool);
                    g
                })
                .collect(),
        });
        Reading {
            value,
            status: status("virt", &faults, self.ok_at),
        }
    }

    fn read_onboot(&mut self) -> Option<Fault> {
        let mut fault = None;
        for (g, _) in self.guests.iter_mut().flatten() {
            let dir = if g.kind == "lxc" {
                "lxc"
            } else {
                "qemu-server"
            };
            let p = format!("/etc/pve/{dir}/{}.conf", g.id);
            match std::fs::read(self.root.join(&p[1..])) {
                Ok(b) => g.onboot = parse_onboot(&String::from_utf8_lossy(&b)),
                // Removed or moved to another node a moment ago.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => fault = Some(Fault::io(&p, &e)),
            }
        }
        fault
    }

    /// Start a backup round when due and take over a finished one, without holding up the
    /// guest status; only the first report waits for it.
    async fn poll_round(&mut self, node: &str) {
        let first = self.round_at.is_none();
        if self.round.is_none() && self.round_at.is_none_or(|t| t.elapsed() >= BACKUP_EVERY) {
            self.round_at = Some(Instant::now());
            self.round = Some(tokio::spawn(backup_round(
                self.pvesh.clone(),
                node.to_string(),
                self.root.join("var/log/pve/tasks"),
            )));
        }
        let Some(h) = self.round.as_mut() else { return };
        if !first && !h.is_finished() {
            return;
        }
        match tokio::time::timeout(FIRST_WAIT, h).await {
            Err(_) => {
                self.backups.faults = vec![Fault::new(
                    "timeout",
                    "pvesh",
                    "backups: still being listed",
                )];
            }
            Ok(r) => {
                self.round = None;
                match r {
                    Ok(b) => merge_round(&mut self.backups, b),
                    Err(e) => {
                        self.backups.faults = vec![Fault::failed("pvesh", format!("backups: {e}"))];
                    }
                }
            }
        }
    }
}
