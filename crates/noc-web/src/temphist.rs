//! Temperature history: per host and sensor (`disk:<name>`, `cpu`, `gpu<N>`) samples taken about
//! once a minute from the hardware inventory, kept for 7 days and stored in `temp-history.json`
//! in the hub data dir. Samples older than 24 h are downsampled to the maximum of each 10 minute
//! bucket so memory and file stay small. Served at `GET /api/history/temps?host=&range=24h|7d`.
use crate::files::{read_optional, write_private};
use crate::routes::{App, json_response, text, unauthorized};
use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::get;
use noc_proto::Snapshot;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// File name in the hub data dir.
pub const HISTORY_FILE: &str = "temp-history.json";
const MIN_GAP_MS: i64 = 50_000;
const DAY_MS: i64 = 86_400_000;
const FINE_MS: i64 = DAY_MS;
const KEEP_MS: i64 = 7 * DAY_MS;
const BUCKET_MS: i64 = 600_000;
/// Safety caps against a runaway agent.
const MAX_SENSORS: usize = 64;
const MAX_HOSTS: usize = 256;

type Series = Vec<(i64, f32)>;

/// A stored tenth of a degree as a clean JSON number (41.3, not 41.29999923706055).
fn tenth(v: f32) -> f64 {
    (f64::from(v) * 10.0).round() / 10.0
}
type HostMap = BTreeMap<String, BTreeMap<String, Series>>;

/// Sensors of one host from its inventory: `(id, °C)`.
pub fn sensors_of(hw: &noc_domain::hw::Hardware) -> Vec<(String, f64)> {
    let mut out = Vec::new();
    let ok = |t: f64| t.is_finite() && t > 0.0 && t < 200.0;
    if let Some(t) = hw.cpu.temp.filter(|t| ok(*t)) {
        out.push(("cpu".to_string(), t));
    }
    for (i, g) in hw.gpus.iter().enumerate() {
        if let Some(t) = g.temp.filter(|t| ok(*t)) {
            out.push((format!("gpu{i}"), t));
        }
    }
    for d in &hw.disks {
        if let Some(t) = d.temp.filter(|t| ok(*t)) {
            out.push((format!("disk:{}", d.name), t));
        }
    }
    out
}

/// Keep raw points for 24 h, 10 minute maxima up to 7 days, drop the rest. Input is sorted.
pub fn compact(s: &mut Series, now: i64) {
    s.retain(|(t, _)| now - *t <= KEEP_MS);
    let mut out: Series = Vec::with_capacity(s.len());
    for &(t, v) in s.iter() {
        if now - t > FINE_MS {
            let b = t.div_euclid(BUCKET_MS);
            if let Some(last) = out.last_mut()
                && now - last.0 > FINE_MS
                && last.0.div_euclid(BUCKET_MS) == b
            {
                last.1 = last.1.max(v);
                continue;
            }
        }
        out.push((t, v));
    }
    *s = out;
}

#[derive(Default)]
struct Inner {
    hosts: HostMap,
    dirty: bool,
}

pub struct TempHistory {
    path: Option<PathBuf>,
    inner: Mutex<Inner>,
}

impl TempHistory {
    pub fn memory() -> TempHistory {
        TempHistory {
            path: None,
            inner: Mutex::new(Inner::default()),
        }
    }

    /// Load `<dir>/temp-history.json`; an unreadable file starts empty (the next flush replaces it).
    pub fn open(dir: &Path) -> anyhow::Result<TempHistory> {
        let path = dir.join(HISTORY_FILE);
        let mut inner = Inner::default();
        if let Some(b) = read_optional(&path)? {
            match parse(&b) {
                Some(h) => inner.hosts = h,
                None => tracing::warn!("{}: invalid, ignored", path.display()),
            }
        }
        Ok(TempHistory {
            path: Some(path),
            inner: Mutex::new(inner),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Add one sample per sensor of `host` (ignored when the last one is less than 50 s old).
    pub fn record(&self, host: &str, sensors: &[(String, f64)], now: i64) {
        if sensors.is_empty() {
            return;
        }
        let mut g = self.lock();
        if !g.hosts.contains_key(host) && g.hosts.len() >= MAX_HOSTS {
            return;
        }
        let h = g.hosts.entry(host.to_string()).or_default();
        for (id, v) in sensors {
            if !h.contains_key(id) && h.len() >= MAX_SENSORS {
                continue;
            }
            let s = h.entry(id.clone()).or_default();
            if s.last().is_some_and(|(t, _)| now - *t < MIN_GAP_MS) {
                continue;
            }
            s.push((now, (*v * 10.0).round() as f32 / 10.0));
        }
        g.dirty = true;
    }

    /// Sample every host of a snapshot that is reporting (a late one still shows old values).
    pub fn record_snapshot(&self, snap: &Snapshot, now: i64) {
        for h in &snap.hosts {
            if !h.host.online || h.host.link == "late" {
                continue;
            }
            if let Some(hw) = h.host.inv.as_ref().and_then(|i| i.hardware.as_ref()) {
                self.record(&h.host.name, &sensors_of(hw), now);
            }
        }
    }

    /// Downsample, drop hosts and sensors without data, and write the file when changed.
    pub fn flush(&self, now: i64) -> std::io::Result<()> {
        let mut g = self.lock();
        for h in g.hosts.values_mut() {
            for s in h.values_mut() {
                compact(s, now);
            }
            h.retain(|_, s| !s.is_empty());
        }
        g.hosts.retain(|_, h| !h.is_empty());
        let Some(p) = &self.path else { return Ok(()) };
        if !g.dirty {
            return Ok(());
        }
        let hosts: BTreeMap<&String, BTreeMap<&String, Vec<Value>>> = g
            .hosts
            .iter()
            .map(|(h, m)| {
                let m = m
                    .iter()
                    .map(|(k, s)| {
                        (
                            k,
                            s.iter()
                                .map(|(t, v)| json!([t / 1000, tenth(*v)]))
                                .collect(),
                        )
                    })
                    .collect();
                (h, m)
            })
            .collect();
        let mut body = serde_json::to_vec(&json!({"version": 1, "hosts": hosts}))
            .map_err(std::io::Error::other)?;
        body.push(b'\n');
        write_private(p, &body)?;
        g.dirty = false;
        Ok(())
    }

    /// Series of one host for the last `range_ms`: 1 min points up to 24 h, 10 min maxima beyond.
    pub fn query(&self, host: &str, range_ms: i64, now: i64) -> Value {
        let g = self.lock();
        let from = now - range_ms;
        let mut series = Vec::new();
        if let Some(h) = g.hosts.get(host) {
            for (id, s) in h {
                let mut pts: Series = s.iter().copied().filter(|(t, _)| *t >= from).collect();
                if range_ms > FINE_MS {
                    pts = bucket_max(&pts);
                }
                if pts.is_empty() {
                    continue;
                }
                let kind = if id == "cpu" {
                    "cpu"
                } else if id.starts_with("gpu") {
                    "gpu"
                } else {
                    "disk"
                };
                let name = id.strip_prefix("disk:").unwrap_or(id);
                series.push(json!({
                    "id": id, "kind": kind, "name": name,
                    "t": pts.iter().map(|p| p.0 / 1000).collect::<Vec<_>>(),
                    "v": pts.iter().map(|p| tenth(p.1)).collect::<Vec<_>>(),
                }));
            }
        }
        json!({"host": host, "from": from / 1000, "to": now / 1000, "series": series})
    }
}

fn bucket_max(pts: &[(i64, f32)]) -> Series {
    let mut out: Series = Vec::new();
    for &(t, v) in pts {
        let b = t.div_euclid(BUCKET_MS) * BUCKET_MS;
        match out.last_mut() {
            Some(l) if l.0 == b => l.1 = l.1.max(v),
            _ => out.push((b, v)),
        }
    }
    out
}

fn parse(b: &[u8]) -> Option<HostMap> {
    let v: Value = serde_json::from_slice(b).ok()?;
    if v.get("version")?.as_u64()? != 1 {
        return None;
    }
    let mut out = HostMap::new();
    for (h, m) in v.get("hosts")?.as_object()? {
        let mut sm = BTreeMap::new();
        for (k, arr) in m.as_object()? {
            let mut s: Series = arr
                .as_array()?
                .iter()
                .filter_map(|p| Some((p.get(0)?.as_i64()? * 1000, p.get(1)?.as_f64()? as f32)))
                .collect();
            s.sort_by_key(|p| p.0);
            sm.insert(k.clone(), s);
        }
        out.insert(h.clone(), sm);
    }
    Some(out)
}

/// `24h` (default) or `7d` in ms.
pub fn parse_range(s: &str) -> Option<i64> {
    match s {
        "" | "24h" => Some(DAY_MS),
        "7d" => Some(KEEP_MS),
        _ => None,
    }
}

pub(crate) fn routes() -> Router<App> {
    Router::new().route("/api/history/temps", get(view))
}

async fn view(
    State(a): State<App>,
    h: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if !a.session_ok(&h) {
        return unauthorized();
    }
    let Some(s) = a.hist.clone() else {
        return text(StatusCode::NOT_FOUND, "temperature history disabled");
    };
    let host = q.get("host").map(String::as_str).unwrap_or("");
    if host.is_empty() || host.len() > 128 {
        return text(StatusCode::BAD_REQUEST, "host required");
    }
    let Some(range) = parse_range(q.get("range").map(String::as_str).unwrap_or("")) else {
        return text(StatusCode::BAD_REQUEST, "range must be 24h or 7d");
    };
    json_response(&s.query(host, range, a.now_ms()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_800_000_000_000;

    fn one(v: f64) -> Vec<(String, f64)> {
        vec![("disk:sata1".into(), v)]
    }

    fn len(q: &Value) -> usize {
        q["series"][0]["t"].as_array().unwrap().len()
    }

    #[test]
    fn dedupes_close_samples_and_rounds() {
        let h = TempHistory::memory();
        h.record("nas", &one(41.26), T0);
        h.record("nas", &one(42.0), T0 + 20_000);
        h.record("nas", &one(43.0), T0 + 60_000);
        let q = h.query("nas", DAY_MS, T0 + 60_000);
        assert_eq!(q["series"][0]["v"], json!([41.3, 43.0]));
        assert_eq!(q["series"][0]["name"], "sata1");
        assert_eq!(q["series"][0]["kind"], "disk");
    }

    #[test]
    fn compacts_old_samples_to_ten_minute_maxima() {
        let mut s: Series = (0..30)
            .map(|i| (T0 + i * 60_000, 40.0 + i as f32))
            .collect();
        compact(&mut s, T0 + 2 * DAY_MS);
        assert!((3..=4).contains(&s.len()), "{}", s.len());
        assert_eq!(s.iter().map(|p| p.1).fold(0.0, f32::max), 69.0);
        // Fresh samples stay raw; older than 7 days are dropped.
        let mut s: Series = vec![(T0 - 8 * DAY_MS, 1.0), (T0, 2.0), (T0 + 60_000, 3.0)];
        compact(&mut s, T0 + 60_000);
        assert_eq!(s.len(), 2);
    }

    #[test]
    fn long_range_buckets_and_range_filter() {
        let h = TempHistory::memory();
        for i in 0..40 {
            h.record("nas", &one(40.0 + (i % 5) as f64), T0 + i * 60_000);
        }
        let now = T0 + 40 * 60_000;
        assert_eq!(len(&h.query("nas", DAY_MS, now)), 40);
        assert!(len(&h.query("nas", KEEP_MS, now)) <= 5);
        let old = h.query("nas", 600_000, now + 3_600_000);
        assert!(old["series"].as_array().unwrap().is_empty());
        let none = h.query("other", DAY_MS, now);
        assert!(none["series"].as_array().unwrap().is_empty());
    }

    #[test]
    fn file_round_trip_and_bad_file_ignored() {
        let d = tempfile::tempdir().unwrap();
        let h = TempHistory::open(d.path()).unwrap();
        h.record("nas", &one(45.0), T0);
        h.record("nas", &[("cpu".into(), 60.0)], T0);
        h.flush(T0 + 1000).unwrap();
        let again = TempHistory::open(d.path()).unwrap();
        let q = again.query("nas", DAY_MS, T0 + 1000);
        assert_eq!(q["series"].as_array().unwrap().len(), 2);
        std::fs::write(d.path().join(HISTORY_FILE), b"{nope").unwrap();
        let bad = TempHistory::open(d.path()).unwrap();
        let q = bad.query("nas", DAY_MS, T0);
        assert!(q["series"].as_array().unwrap().is_empty());
    }

    #[test]
    fn sensors_from_hardware() {
        use noc_domain::hw::{Hardware, HwCpu, HwDisk, HwGpu};
        let disk = |n: &str, t| HwDisk {
            name: n.into(),
            temp: t,
            ..Default::default()
        };
        let hw = Hardware {
            cpu: HwCpu {
                temp: Some(55.0),
                ..Default::default()
            },
            gpus: vec![HwGpu {
                temp: Some(40.0),
                ..Default::default()
            }],
            disks: vec![disk("sata1", Some(38.0)), disk("sata2", None)],
            ..Default::default()
        };
        let ids: Vec<_> = sensors_of(&hw).into_iter().map(|s| s.0).collect();
        assert_eq!(ids, ["cpu", "gpu0", "disk:sata1"]);
    }

    #[test]
    fn ranges() {
        assert_eq!(parse_range("24h"), Some(DAY_MS));
        assert_eq!(parse_range("7d"), Some(KEEP_MS));
        assert_eq!(parse_range("1y"), None);
    }
}
