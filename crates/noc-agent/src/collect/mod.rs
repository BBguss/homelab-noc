//! Metric collectors: pure parsers plus thin per-platform readers: `/proc` and `/sys` on
//! Linux (Go `agent.go:168-212`), sysctl/Mach on macOS ([`darwin`]), Win32 on Windows
//! ([`windows`]). The parsers compile everywhere so their tests run on any host.
pub mod cmd;
pub mod coverage;
#[cfg(target_os = "macos")]
pub mod darwin;
pub mod gpu;
pub mod inv;
pub mod macutil;
pub mod net;
pub mod netstat;
pub mod proc;
pub mod tcp;
pub mod topproc;
#[cfg(windows)]
pub mod windows;
pub mod winutil;

use net::NetSample;
use noc_domain::model::{Iface, Metrics};
use proc::CpuSample;
use std::collections::BTreeMap;

#[cfg(not(any(target_os = "macos", windows)))]
fn read(p: &str) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

#[derive(Default)]
pub struct MetricsSampler {
    prev_cpu: CpuSample,
    prev_net: BTreeMap<String, NetSample>,
    prev_at_ms: i64,
    /// Slow-changing values refreshed every few samples on macOS/Windows
    /// (default interface, TCP summary), with when they were read.
    #[allow(dead_code)]
    slow: Option<(i64, Metrics)>,
    /// Top processes by RSS while memory is tight.
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "macos", windows)),
        allow(dead_code)
    )]
    top: topproc::TopProcs,
}

impl MetricsSampler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fills `m.ifaces`, `m.net_rx`, `m.net_tx` from `cur` against the previous sample.
    /// Skips counter wraps and `virtual` interfaces; only `phys` adds to the totals.
    pub fn update_net(
        &mut self,
        now_ms: i64,
        cur: BTreeMap<String, NetSample>,
        is_up: impl Fn(&str) -> bool,
        m: &mut Metrics,
    ) {
        let secs = (now_ms - self.prev_at_ms) as f64 / 1000.0;
        for (name, s) in &cur {
            let Some(p) = self.prev_net.get(name) else {
                continue;
            };
            if secs <= 0.0 || s.rx < p.rx || s.tx < p.tx {
                continue;
            }
            let kind = if s.kind.is_empty() {
                net::iface_kind(name)
            } else {
                s.kind
            };
            if kind == "virtual" {
                continue;
            }
            let ifc = Iface {
                name: name.clone(),
                rx: (s.rx - p.rx) as f64 / secs,
                tx: (s.tx - p.tx) as f64 / secs,
                up: is_up(name),
                kind: kind.to_string(),
            };
            if kind == "phys" {
                m.net_rx += ifc.rx;
                m.net_tx += ifc.tx;
            }
            m.ifaces.push(ifc);
        }
        m.ifaces.sort_by(|a, b| a.name.cmp(&b.name));
        self.prev_net = cur;
        self.prev_at_ms = now_ms;
    }

    pub fn sample(&mut self, now_ms: i64) -> Metrics {
        #[cfg(target_os = "macos")]
        return darwin::sample(self, now_ms);
        #[cfg(windows)]
        return windows::sample(self, now_ms);
        #[cfg(not(any(target_os = "macos", windows)))]
        self.sample_linux(now_ms)
    }

    /// Fields that cost a child process (or a big table) and change slowly: re-read with
    /// `read` at most every `every_ms`, else copied from the last read.
    #[allow(dead_code)]
    pub(crate) fn slow_fields(
        &mut self,
        now_ms: i64,
        every_ms: i64,
        m: &mut Metrics,
        read: impl FnOnce() -> Metrics,
    ) {
        let fresh = self
            .slow
            .as_ref()
            .is_some_and(|(at, _)| now_ms - at < every_ms && now_ms >= *at);
        if !fresh {
            self.slow = Some((now_ms, read()));
        }
        if let Some((_, s)) = &self.slow {
            m.def_iface = s.def_iface.clone();
            m.tcp = s.tcp.clone();
            m.ssh_conns = s.ssh_conns.clone();
            m.remotes = s.remotes.clone();
        }
    }

    #[cfg(not(any(target_os = "macos", windows)))]
    fn sample_linux(&mut self, now_ms: i64) -> Metrics {
        let mut m = Metrics {
            ts: now_ms,
            ..Metrics::default()
        };
        let cpu = proc::parse_cpu(&read("/proc/stat"));
        m.cpu = proc::cpu_percent(self.prev_cpu, cpu);
        self.prev_cpu = cpu;
        proc::parse_meminfo(&read("/proc/meminfo"), &mut m);
        m.psi = proc::psi_from(
            &read("/proc/pressure/memory"),
            &read("/proc/pressure/cpu"),
            &read("/proc/pressure/io"),
        );
        m.oom_kills = proc::parse_vmstat_oom(&read("/proc/vmstat"));
        proc::parse_load_uptime(&read("/proc/loadavg"), &read("/proc/uptime"), &mut m);
        m.cores = std::thread::available_parallelism().map_or(1, |n| n.get() as i32);
        proc::read_disk(&mut m);
        m.cpu_temp = proc::read_cpu_temp();
        self.update_net(
            now_ms,
            net::parse_netdev(&read("/proc/net/dev")),
            |n| read(&format!("/sys/class/net/{n}/operstate")).trim_end_matches('\n') != "down",
            &mut m,
        );
        m.def_iface = net::parse_default_iface(&read("/proc/net/route"));
        m.wifi = net::parse_wifi(&read("/proc/net/wireless"));
        tcp::tcp_summary(&read("/proc/net/tcp"), &read("/proc/net/tcp6"), &mut m);
        #[cfg(target_os = "linux")]
        {
            m.top_procs = self.top.update(now_ms, &m, topproc::scan_proc);
        }
        m
    }
}
