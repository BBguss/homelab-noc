//! `/proc` and `/sys` parsers for CPU, memory, load, disk and temperature (Go `collect.go:50-131`).
use noc_domain::model::Metrics;
use std::path::Path;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuSample {
    pub idle: u64,
    pub total: u64,
}

fn atou(s: &str) -> u64 {
    s.trim().parse().unwrap_or(0)
}

fn atof(s: &str) -> f64 {
    s.trim().parse().unwrap_or(0.0)
}

/// First line of `/proc/stat`; up to 8 columns (guest columns are already in user/nice).
pub fn parse_cpu(stat: &str) -> CpuSample {
    let line = stat.lines().next().unwrap_or("");
    let mut s = CpuSample::default();
    for (i, v) in line.split_whitespace().skip(1).take(8).enumerate() {
        let n = atou(v);
        s.total = s.total.wrapping_add(n);
        if i == 3 || i == 4 {
            s.idle = s.idle.wrapping_add(n);
        }
    }
    s
}

pub fn cpu_percent(prev: CpuSample, cur: CpuSample) -> f64 {
    if cur.total <= prev.total {
        return 0.0;
    }
    let dt = (cur.total - prev.total) as f64;
    100.0 * (1.0 - cur.idle.wrapping_sub(prev.idle) as f64 / dt)
}

pub fn parse_meminfo(s: &str, m: &mut Metrics) {
    let val = |key: &str| -> u64 {
        s.lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| *k == key)
            .and_then(|(_, v)| v.split_whitespace().next())
            .map_or(0, |v| atou(v) * 1024)
    };
    m.mem_total = val("MemTotal");
    m.mem_available = val("MemAvailable");
    m.mem_used = m.mem_total.saturating_sub(m.mem_available);
    m.swap_total = val("SwapTotal");
    m.swap_used = m.swap_total.saturating_sub(val("SwapFree"));
    m.mlocked = val("Mlocked");
    m.unevictable = val("Unevictable");
    m.shmem = val("Shmem");
}

/// `avg10` of the `some` and `full` lines of a `/proc/pressure/<res>` file
/// (`full` is absent for cpu on older kernels). None when the file is empty or unparsable.
pub fn parse_psi(s: &str) -> Option<(f64, f64)> {
    let mut some = None;
    let mut full = 0.0;
    for l in s.lines() {
        let mut it = l.split_whitespace();
        let kind = it.next();
        let avg10 = it
            .find_map(|f| f.strip_prefix("avg10="))
            .and_then(|v| v.parse::<f64>().ok());
        match (kind, avg10) {
            (Some("some"), Some(v)) => some = Some(v),
            (Some("full"), Some(v)) => full = v,
            _ => {}
        }
    }
    some.map(|s| (s, full))
}

/// PSI for memory, cpu and io; None when memory pressure is not available.
pub fn psi_from(mem: &str, cpu: &str, io: &str) -> Option<noc_domain::model::Psi> {
    let (mem_some, mem_full) = parse_psi(mem)?;
    Some(noc_domain::model::Psi {
        mem_some,
        mem_full,
        cpu_some: parse_psi(cpu).map_or(0.0, |p| p.0),
        io_some: parse_psi(io).map_or(0.0, |p| p.0),
    })
}

/// `oom_kill` counter of `/proc/vmstat` (Linux 4.13+); None when absent.
pub fn parse_vmstat_oom(s: &str) -> Option<u64> {
    s.lines().find_map(|l| {
        let (k, v) = l.split_once(' ')?;
        (k == "oom_kill").then(|| v.trim().parse().ok()).flatten()
    })
}

pub fn parse_load_uptime(loadavg: &str, uptime: &str, m: &mut Metrics) {
    let f: Vec<&str> = loadavg.split_whitespace().collect();
    if f.len() >= 3 {
        m.load1 = atof(f[0]);
        m.load5 = atof(f[1]);
        m.load15 = atof(f[2]);
    }
    if let Some(u) = uptime.split_whitespace().next() {
        m.uptime = atof(u);
    }
}

#[cfg(unix)]
pub fn read_disk(m: &mut Metrics) {
    if let Ok(st) = rustix::fs::statfs("/") {
        let bs = st.f_bsize as u64;
        let blocks = st.f_blocks;
        m.disk_total = blocks * bs;
        m.disk_used = blocks.saturating_sub(st.f_bfree) * bs;
    }
}

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

/// CPU package temperature (deg C) from hwmon; 0 when unavailable.
pub fn read_cpu_temp() -> f64 {
    let mut dirs: Vec<_> = std::fs::read_dir("/sys/class/hwmon")
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("hwmon"))
        })
        .collect();
    dirs.sort();
    for d in dirs {
        match read(&d.join("name")).trim() {
            "k10temp" | "coretemp" | "zenpower" | "cpu_thermal" => {}
            _ => continue,
        }
        let mut max = 0.0f64;
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with("temp") && n.ends_with("_input") {
                max = max.max(atof(&read(&e.path())) / 1000.0);
            }
        }
        if max > 0.0 {
            return max;
        }
    }
    0.0
}
