use noc_domain::alert::{DOWN_AFTER_MS, LATE_AFTER_MS};
use noc_domain::model::{Metrics, State};
use noc_proto::{HistOut, HostOut};
use std::collections::VecDeque;

pub(crate) const HIST_LEN: usize = 1800;

#[derive(Clone, Debug, Default)]
pub(crate) struct Point {
    pub ts: i64,
    pub cpu: f64,
    /// Memory used, in percent.
    pub mem: f64,
    pub load1: f64,
    pub rx: f64,
    pub tx: f64,
    pub gutil: Vec<f64>,
    pub gtemp: Vec<f64>,
    /// GPU memory used, in percent.
    pub gmem: Vec<f64>,
    /// CPU package temperature, °C (0 unknown).
    pub ctemp: f64,
    /// Hottest disk, °C (0 unknown).
    pub dtemp: f64,
}

impl Point {
    /// Port of the history-point construction in Go `handleIngest`.
    pub(crate) fn from_metrics(m: &Metrics) -> Point {
        let mut p = Point {
            ts: m.ts,
            cpu: m.cpu,
            load1: m.load1,
            rx: m.net_rx,
            tx: m.net_tx,
            ctemp: m.cpu_temp,
            dtemp: m.disk_temp,
            ..Default::default()
        };
        if m.mem_total > 0 {
            p.mem = 100.0 * m.mem_used as f64 / m.mem_total as f64;
        }
        for g in &m.gpus {
            p.gutil.push(g.util);
            p.gtemp.push(g.temp);
            p.gmem.push(if g.mem_total > 0.0 {
                100.0 * g.mem_used / g.mem_total
            } else {
                0.0
            });
        }
        p
    }
}

/// Latest data of one host plus its history ring.
#[derive(Clone, Debug)]
pub struct HostRec {
    pub name: String,
    pub metrics: Option<Metrics>,
    pub state: Option<State>,
    pub inv: Option<noc_domain::inv::Inventory>,
    pub last_seen_ms: i64,
    /// Restarts in the last hour per service (see `noc_domain::flap`).
    pub flaps: std::collections::BTreeMap<String, u32>,
    hist: VecDeque<Point>,
}

impl HostRec {
    pub(crate) fn new(name: &str) -> HostRec {
        HostRec {
            name: name.to_string(),
            metrics: None,
            state: None,
            inv: None,
            last_seen_ms: 0,
            flaps: Default::default(),
            hist: VecDeque::new(),
        }
    }

    pub(crate) fn add(&mut self, p: Point) {
        if self.hist.len() >= HIST_LEN {
            self.hist.pop_front();
        }
        self.hist.push_back(p);
    }

    pub fn out(&self, now_ms: i64) -> HostOut {
        let age = now_ms - self.last_seen_ms;
        HostOut {
            name: self.name.clone(),
            metrics: self.metrics.clone(),
            state: self.state.clone(),
            last_seen: self.last_seen_ms,
            online: age < DOWN_AFTER_MS,
            inv: self.inv.clone(),
            flaps: self.flaps.clone(),
            link: if age < LATE_AFTER_MS {
                "live"
            } else if age < DOWN_AFTER_MS {
                "late"
            } else {
                "down"
            }
            .into(),
            maintenance: None,
        }
    }

    /// Column-wise history; GPU columns are padded with -1 where a point has fewer GPUs.
    pub fn history(&self) -> HistOut {
        let ng = self.hist.iter().map(|p| p.gutil.len()).max().unwrap_or(0);
        let mut o = HistOut {
            gutil: vec![Vec::new(); ng],
            gtemp: vec![Vec::new(); ng],
            gmem: vec![Vec::new(); ng],
            ..Default::default()
        };
        for p in &self.hist {
            o.ts.push(p.ts);
            o.cpu.push(p.cpu);
            o.mem.push(p.mem);
            o.load1.push(p.load1);
            o.rx.push(p.rx);
            o.tx.push(p.tx);
            o.ctemp.push(p.ctemp);
            o.dtemp.push(p.dtemp);
            for g in 0..ng {
                o.gutil[g].push(p.gutil.get(g).copied().unwrap_or(-1.0));
                o.gtemp[g].push(p.gtemp.get(g).copied().unwrap_or(-1.0));
                o.gmem[g].push(p.gmem.get(g).copied().unwrap_or(-1.0));
            }
        }
        o
    }
}
