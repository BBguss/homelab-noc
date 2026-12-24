//! Top processes by resident memory, read (`/proc`, `ps` on macOS, Win32 on Windows) only while memory is tight (see
//! [`TopProcs`]): which process holds the RAM is what an operator needs at alert time.
use noc_domain::model::{Metrics, TopProc};
use std::collections::HashMap;

/// How many processes are reported.
pub const TOP_N: usize = 5;
/// Rescan at most this often; the last list is re-sent in between.
pub const RESCAN_MS: i64 = 30_000;
/// Memory used (percent) from which the list is collected. Below the 90% "High memory"
/// threshold so the list is there for the whole time the alert can stay active (it clears
/// below 85%).
pub const MEM_PCT: f64 = 85.0;
/// PSI memory `full avg10` (percent) from which the list is collected regardless of usage.
pub const PSI_FULL: f64 = 5.0;

/// Whether the sample is tight enough to look at processes.
pub fn wanted(m: &Metrics) -> bool {
    let used = m.mem_total > 0 && 100.0 * m.mem_used as f64 / m.mem_total as f64 >= MEM_PCT;
    // macOS: Activity Monitor's yellow and red memory pressure.
    used || matches!(m.mem_pressure.as_str(), "warn" | "critical")
        || m.psi.as_ref().is_some_and(|p| p.mem_full >= PSI_FULL)
}

/// Resident set size in bytes from `/proc/<pid>/statm` (second field, in pages).
pub fn parse_statm(s: &str, page: u64) -> Option<u64> {
    s.split_whitespace()
        .nth(1)?
        .parse::<u64>()
        .ok()
        .map(|p| p * page)
}

/// Real UID from `/proc/<pid>/status` (`Uid:\t<real>\t<eff>...`).
pub fn parse_status_uid(s: &str) -> Option<u32> {
    s.lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// uid → user name from `/etc/passwd`.
pub fn parse_passwd(s: &str) -> HashMap<u32, String> {
    s.lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?;
            let uid = f.nth(1)?.parse().ok()?;
            Some((uid, name.to_string()))
        })
        .collect()
}

fn short_id(id: &str) -> String {
    id.chars().take(12).collect()
}

/// The unit, user slice or container a process runs in, from `/proc/<pid>/cgroup`
/// (cgroup v2 `0::/path`, or the v1 `memory`/`name=systemd` hierarchy).
pub fn parse_cgroup(s: &str) -> String {
    let path = s
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .or_else(|| {
            s.lines().find_map(|l| {
                let mut f = l.splitn(3, ':');
                let (_, ctl, p) = (f.next()?, f.next()?, f.next()?);
                (ctl.split(',').any(|c| c == "memory") || ctl == "name=systemd").then_some(p)
            })
        })
        .unwrap_or("");
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    for (i, p) in parts.iter().enumerate().rev() {
        for (pre, label) in [
            ("docker-", "docker"),
            ("libpod-", "podman"),
            ("cri-containerd-", "ctr"),
        ] {
            if let Some(id) = p.strip_prefix(pre).and_then(|x| x.strip_suffix(".scope")) {
                return format!("{label}:{}", short_id(id));
            }
        }
        // cgroup v1 docker: /docker/<id>
        if i > 0 && parts[i - 1] == "docker" && p.len() >= 12 {
            return format!("docker:{}", short_id(p));
        }
    }
    if let Some(svc) = parts
        .iter()
        .rev()
        .filter_map(|p| p.strip_suffix(".service"))
        .find(|p| !p.starts_with("user@"))
    {
        return svc.to_string();
    }
    if let Some(us) = parts
        .iter()
        .filter_map(|p| p.strip_suffix(".slice"))
        .find(|p| p.starts_with("user-"))
    {
        return us.to_string();
    }
    parts
        .last()
        .map(|p| {
            p.trim_end_matches(".scope")
                .trim_end_matches(".slice")
                .to_string()
        })
        .unwrap_or_default()
}

/// The `n` largest by RSS, largest first (ties by pid).
pub fn top(mut v: Vec<TopProc>, n: usize) -> Vec<TopProc> {
    v.sort_by(|a, b| b.rss.cmp(&a.rss).then(a.pid.cmp(&b.pid)));
    v.truncate(n);
    v
}

/// Rate-limited top-process list carried by the sampler.
#[derive(Default)]
pub struct TopProcs {
    at_ms: i64,
    last: Vec<TopProc>,
    users: Option<HashMap<u32, String>>,
}

impl TopProcs {
    /// The list to attach to `m`: empty when memory is fine, else the last scan (rescanned
    /// when it is older than [`RESCAN_MS`]). `scan` reads the processes.
    pub fn update(
        &mut self,
        now_ms: i64,
        m: &Metrics,
        scan: impl FnOnce(&mut Option<HashMap<u32, String>>) -> Vec<TopProc>,
    ) -> Vec<TopProc> {
        if !wanted(m) {
            self.last.clear();
            self.at_ms = 0;
            return Vec::new();
        }
        if self.last.is_empty() || now_ms - self.at_ms >= RESCAN_MS || now_ms < self.at_ms {
            self.last = scan(&mut self.users);
            self.at_ms = now_ms;
        }
        self.last.clone()
    }
}

/// Scan `/proc` for the [`TOP_N`] largest processes (Linux).
#[cfg(target_os = "linux")]
pub fn scan_proc(users: &mut Option<HashMap<u32, String>>) -> Vec<TopProc> {
    let page = rustix::param::page_size() as u64;
    let users = users.get_or_insert_with(|| {
        parse_passwd(&std::fs::read_to_string("/etc/passwd").unwrap_or_default())
    });
    let mut all = Vec::new();
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        let dir = e.path();
        let Some(rss) = std::fs::read_to_string(dir.join("statm"))
            .ok()
            .and_then(|s| parse_statm(&s, page))
            .filter(|r| *r > 0)
        else {
            continue; // gone, or a kernel thread
        };
        all.push((pid, rss));
    }
    all.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let mut out = Vec::new();
    for (pid, rss) in all.into_iter().take(TOP_N) {
        let dir = std::path::PathBuf::from(format!("/proc/{pid}"));
        let rd = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap_or_default();
        let uid = parse_status_uid(&rd("status"));
        out.push(TopProc {
            pid,
            name: rd("comm").trim_end().to_string(),
            user: uid
                .map(|u| users.get(&u).cloned().unwrap_or_else(|| u.to_string()))
                .unwrap_or_default(),
            rss,
            unit: parse_cgroup(&rd("cgroup")),
        });
    }
    top(out, TOP_N)
}
