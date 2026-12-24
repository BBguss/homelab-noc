//! Docker containers via the Engine API on the unix socket (read only: GET requests only).
//!
//! One run: `GET /containers/json?all=1`, then per container `GET /containers/{id}/json`
//! (restart count, OOM kill, exit code, start/finish times, memory limit) and, for running
//! containers, `GET /containers/{id}/stats?stream=false&one-shot=true` (memory and CPU).
//! One-shot stats carry no `precpu_stats`, so CPU % is computed against the previous run's
//! sample kept in [`Docker`]; the first sample of a container reports `cpu = -1`.
//!
//! Paths are unversioned so the daemon answers with its own API version (pinning e.g.
//! `/v1.41` is rejected by daemons whose minimum API version is newer).
//!
//! The HTTP client is deliberately tiny: HTTP/1.0, `Connection: close`, read to EOF.
use super::Outcome;
use anyhow::{Context, Result, anyhow, bail};
use noc_domain::inv::Container;
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Per-request timeout (connect + write + read).
const REQ_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest response accepted.
const MAX_BODY: usize = 32 << 20;
/// Containers inspected per run.
const MAX_INSPECT: usize = 200;
/// Running containers whose stats are read per run.
const MAX_STATS: usize = 50;
/// Concurrent per-container requests.
const CONCURRENCY: usize = 4;

/// CPU counters from one stats sample.
#[derive(Clone, Copy, Debug, PartialEq, Default)]
pub struct CpuSample {
    /// `cpu_stats.cpu_usage.total_usage` (ns).
    pub total: u64,
    /// `cpu_stats.system_cpu_usage` (ns, summed over all CPUs).
    pub system: u64,
    /// `cpu_stats.online_cpus` (falls back to `percpu_usage` length, then 1).
    pub cpus: u32,
}

/// What one stats response gives.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Stats {
    pub cpu: Option<CpuSample>,
    /// Usage minus inactive file cache, bytes.
    pub mem: u64,
    /// `memory_stats.limit` (the host RAM when unlimited).
    pub limit: u64,
}

pub struct Docker {
    socket: PathBuf,
    prev: HashMap<String, CpuSample>,
}

impl Default for Docker {
    fn default() -> Self {
        Docker::new("/var/run/docker.sock")
    }
}

impl Docker {
    pub fn new(socket: impl Into<std::path::PathBuf>) -> Self {
        Docker {
            socket: socket.into(),
            prev: HashMap::new(),
        }
    }

    pub async fn sample(&mut self) -> Outcome<Vec<Container>> {
        let body = match get(&self.socket, "/containers/json?all=1").await {
            Ok(b) => b,
            Err(o) => return o,
        };
        let mut list = match parse_list(&String::from_utf8_lossy(&body)) {
            Ok(l) => l,
            Err(e) => return Outcome::Error(format!("docker: {e:#}")),
        };

        // Inspect (all, capped) and stats (running, capped) with small concurrency.
        let mut stats_left = MAX_STATS;
        let mut jobs: Vec<(usize, String, bool)> = Vec::new();
        for (i, c) in list.iter().enumerate().take(MAX_INSPECT) {
            let want_stats = c.state == "running" && stats_left > 0;
            if want_stats {
                stats_left -= 1;
            }
            jobs.push((i, c.id.clone(), want_stats));
        }
        let mut set = tokio::task::JoinSet::new();
        let mut pending = jobs.into_iter();
        let mut results: Vec<(usize, Option<String>, Option<String>)> = Vec::new();
        loop {
            while set.len() < CONCURRENCY {
                let Some((i, id, want_stats)) = pending.next() else {
                    break;
                };
                let sock = self.socket.clone();
                set.spawn(async move {
                    let insp = get(&sock, &format!("/containers/{id}/json"))
                        .await
                        .ok()
                        .map(|b| String::from_utf8_lossy(&b).into_owned());
                    let st = if want_stats {
                        get(
                            &sock,
                            &format!("/containers/{id}/stats?stream=false&one-shot=true"),
                        )
                        .await
                        .ok()
                        .map(|b| String::from_utf8_lossy(&b).into_owned())
                    } else {
                        None
                    };
                    (i, insp, st)
                });
            }
            match set.join_next().await {
                Some(Ok(r)) => results.push(r),
                Some(Err(_)) => {}
                None => break,
            }
        }

        let mut next_prev = HashMap::new();
        for (i, insp, st) in results {
            let c = &mut list[i];
            if let Some(j) = insp {
                let _ = apply_inspect(c, &j);
            }
            if let Some(j) = st
                && let Ok(s) = parse_stats(&j)
            {
                c.mem = s.mem;
                if let Some(cur) = s.cpu {
                    if let Some(p) = self.prev.get(&c.id) {
                        c.cpu = cpu_percent(p, &cur);
                    }
                    next_prev.insert(c.id.clone(), cur);
                }
            }
        }
        // Containers that vanished (or stopped) lose their previous sample.
        self.prev = next_prev;
        Outcome::Ok(list)
    }
}

/// GET `path` on the docker socket; the body on 200, an [`Outcome`] otherwise.
async fn get(socket: &Path, path: &str) -> std::result::Result<Vec<u8>, Outcome<Vec<Container>>> {
    let run = async {
        let mut s = match super::connect_local(socket).await {
            Ok(s) => s,
            Err(e) => {
                return Err(match e.kind() {
                    std::io::ErrorKind::NotFound => Outcome::Absent("no docker socket".into()),
                    std::io::ErrorKind::PermissionDenied => Outcome::Denied(format!(
                        "docker socket {}: permission denied",
                        socket.display()
                    )),
                    _ => Outcome::Error(format!("docker socket {}: {e}", socket.display())),
                });
            }
        };
        let req = format!("GET {path} HTTP/1.0\r\nHost: docker\r\nConnection: close\r\n\r\n");
        let io = |e: std::io::Error| Outcome::Error(format!("docker: {e}"));
        s.write_all(req.as_bytes()).await.map_err(io)?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 16 << 10];
        loop {
            let n = s.read(&mut chunk).await.map_err(io)?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() > MAX_BODY {
                return Err(Outcome::Error("docker: response too large".into()));
            }
        }
        let (code, body) =
            parse_http(&buf).map_err(|e| Outcome::Error(format!("docker: {e:#}")))?;
        if code != 200 {
            let msg = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|v| v["message"].as_str().map(str::to_owned))
                .unwrap_or_default();
            let msg: String = msg.chars().take(160).collect();
            return Err(Outcome::Error(format!("docker: HTTP {code} {msg}")));
        }
        Ok(body)
    };
    match tokio::time::timeout(REQ_TIMEOUT, run).await {
        Ok(r) => r,
        Err(_) => Err(Outcome::Error(format!(
            "docker: timed out after {}s",
            REQ_TIMEOUT.as_secs()
        ))),
    }
}

/// Split a raw HTTP/1.x response into status code and body, decoding a chunked body.
pub fn parse_http(raw: &[u8]) -> Result<(u16, Vec<u8>)> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("no end of HTTP headers"))?;
    let head = std::str::from_utf8(&raw[..end]).context("HTTP headers not UTF-8")?;
    let body = &raw[end + 4..];
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("");
    let mut parts = status.split_whitespace();
    if !parts.next().is_some_and(|p| p.starts_with("HTTP/")) {
        bail!("bad HTTP status line");
    }
    let code: u16 = parts
        .next()
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| anyhow!("bad HTTP status code"))?;
    let mut chunked = false;
    let mut len: Option<usize> = None;
    for l in lines {
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        if k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        } else if k.eq_ignore_ascii_case("content-length") {
            len = v.parse().ok();
        }
    }
    if chunked {
        return Ok((code, dechunk(body)?));
    }
    let body = match len {
        Some(n) if n <= body.len() => &body[..n],
        _ => body,
    };
    Ok((code, body.to_vec()))
}

fn dechunk(mut b: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let eol = b
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow!("truncated chunk size"))?;
        let line = std::str::from_utf8(&b[..eol]).context("bad chunk size")?;
        let hex = line.split(';').next().unwrap_or("").trim();
        let n = usize::from_str_radix(hex, 16).context("bad chunk size")?;
        b = &b[eol + 2..];
        if n == 0 {
            return Ok(out);
        }
        if b.len() < n {
            bail!("truncated chunk");
        }
        out.extend_from_slice(&b[..n]);
        b = &b[n..];
        b = b.strip_prefix(b"\r\n").unwrap_or(b);
    }
}

/// Parse `GET /containers/json?all=1`. Fields filled only by inspect/stats are left at
/// their defaults, with `cpu = -1` (not sampled). Sorted by name.
pub fn parse_list(json: &str) -> Result<Vec<Container>> {
    let v: Value = serde_json::from_str(json).context("container list JSON")?;
    let arr = v
        .as_array()
        .ok_or_else(|| anyhow!("container list is not an array"))?;
    let mut out: Vec<Container> = arr.iter().map(list_entry).collect();
    out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
    Ok(out)
}

fn list_entry(c: &Value) -> Container {
    let s = |k: &str| c[k].as_str().unwrap_or("").to_owned();
    let id: String = s("Id").chars().take(12).collect();
    let name = c["Names"]
        .as_array()
        .and_then(|n| n.first())
        .and_then(Value::as_str)
        .map(|n| n.trim_start_matches('/').to_owned())
        .unwrap_or_else(|| id.clone());
    let status = s("Status");
    let labels = &c["Labels"];
    let group = [
        "com.docker.compose.project",
        "com.docker.swarm.service.name",
    ]
    .iter()
    .find_map(|k| labels[*k].as_str().filter(|g| !g.is_empty()))
    .unwrap_or("")
    .to_owned();
    let swarm_task = labels["com.docker.swarm.task.name"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    Container {
        id,
        name,
        swarm_task,
        image: s("Image"),
        state: s("State"),
        health: health_from_status(&status),
        status,
        cpu: -1.0,
        ports: c["Ports"].as_array().map(|p| ports(p)).unwrap_or_default(),
        group,
        ..Default::default()
    }
}

/// `healthy` / `unhealthy` / `starting` from a `Status` like `Up 2 hours (healthy)`.
pub fn health_from_status(status: &str) -> String {
    if status.contains("(unhealthy)") {
        "unhealthy"
    } else if status.contains("(healthy)") {
        "healthy"
    } else if status.contains("(health: starting)") {
        "starting"
    } else {
        ""
    }
    .into()
}

/// Format `Ports` like `docker ps`: `IP:Public->Private/type`, or `Private/type` when not
/// published. An IPv6 `::` binding that duplicates an IPv4 `0.0.0.0` one is dropped.
fn ports(arr: &[Value]) -> Vec<String> {
    struct P {
        ip: String,
        public: u64,
        private: u64,
        ty: String,
    }
    let ps: Vec<P> = arr
        .iter()
        .map(|p| P {
            ip: p["IP"].as_str().unwrap_or("").to_owned(),
            public: p["PublicPort"].as_u64().unwrap_or(0),
            private: p["PrivatePort"].as_u64().unwrap_or(0),
            ty: p["Type"].as_str().unwrap_or("tcp").to_owned(),
        })
        .collect();
    let mut keyed: Vec<((u64, u64, String, u8), String)> = Vec::new();
    for p in &ps {
        if p.public == 0 {
            keyed.push((
                (p.private, 0, p.ty.clone(), 0),
                format!("{}/{}", p.private, p.ty),
            ));
            continue;
        }
        let v6 = p.ip.contains(':');
        if v6
            && ps.iter().any(|q| {
                !q.ip.contains(':')
                    && q.public == p.public
                    && q.private == p.private
                    && q.ty == p.ty
            })
        {
            continue;
        }
        let ip = if v6 {
            format!("[{}]", p.ip)
        } else if p.ip.is_empty() {
            "0.0.0.0".into()
        } else {
            p.ip.clone()
        };
        keyed.push((
            (p.private, p.public, p.ty.clone(), u8::from(v6)),
            format!("{ip}:{}->{}/{}", p.public, p.private, p.ty),
        ));
    }
    keyed.sort();
    let mut out: Vec<String> = Vec::new();
    for (_, s) in keyed {
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

/// Fill restart count, OOM kill, exit code, start/finish times, health and memory limit
/// from `GET /containers/{id}/json`.
pub fn apply_inspect(c: &mut Container, json: &str) -> Result<()> {
    let v: Value = serde_json::from_str(json).context("inspect JSON")?;
    let st = &v["State"];
    c.restarts = v["RestartCount"]
        .as_u64()
        .map_or(0, |n| n.min(u32::MAX as u64) as u32);
    c.oom_killed = st["OOMKilled"].as_bool().unwrap_or(false);
    c.exit_code = st["ExitCode"].as_i64().unwrap_or(0);
    c.started = ts_ms(st["StartedAt"].as_str().unwrap_or(""));
    let running = matches!(c.state.as_str(), "running" | "paused");
    c.finished = if running {
        0
    } else {
        ts_ms(st["FinishedAt"].as_str().unwrap_or(""))
    };
    if let Some(h) = st["Health"]["Status"].as_str().filter(|h| !h.is_empty()) {
        c.health = h.to_owned();
    }
    c.mem_limit = v["HostConfig"]["Memory"].as_u64().unwrap_or(0);
    Ok(())
}

/// RFC 3339 (nanosecond precision) to unix ms; zero time, empty or unparsable → 0.
pub fn ts_ms(s: &str) -> i64 {
    if s.is_empty() || s.starts_with("0001-") {
        return 0;
    }
    s.parse::<jiff::Timestamp>()
        .map_or(0, |t| t.as_millisecond().max(0))
}

/// Parse `GET /containers/{id}/stats?stream=false&one-shot=true`.
pub fn parse_stats(json: &str) -> Result<Stats> {
    let v: Value = serde_json::from_str(json).context("stats JSON")?;
    let cs = &v["cpu_stats"];
    let cpu = match (
        cs["cpu_usage"]["total_usage"].as_u64(),
        cs["system_cpu_usage"].as_u64(),
    ) {
        (Some(total), Some(system)) => {
            let cpus = cs["online_cpus"]
                .as_u64()
                .filter(|n| *n > 0)
                .or_else(|| {
                    cs["cpu_usage"]["percpu_usage"]
                        .as_array()
                        .map(|a| a.len() as u64)
                        .filter(|n| *n > 0)
                })
                .unwrap_or(1);
            Some(CpuSample {
                total,
                system,
                cpus: cpus.min(u32::MAX as u64) as u32,
            })
        }
        _ => None,
    };
    Ok(Stats {
        cpu,
        mem: mem_used(&v),
        limit: v["memory_stats"]["limit"].as_u64().unwrap_or(0),
    })
}

/// Memory in use like `docker stats`: usage minus inactive file cache
/// (cgroup v2 `inactive_file`, v1 `total_inactive_file`, else v1 `cache`).
pub fn mem_used(stats: &Value) -> u64 {
    let m = &stats["memory_stats"];
    let usage = m["usage"].as_u64().unwrap_or(0);
    let s = &m["stats"];
    let cache = s["inactive_file"]
        .as_u64()
        .or_else(|| s["total_inactive_file"].as_u64())
        .or_else(|| s["cache"].as_u64())
        .unwrap_or(0);
    if cache < usage { usage - cache } else { usage }
}

/// CPU % of one core between two samples, like the docker CLI:
/// `Δcpu / Δsystem * online_cpus * 100`. 0 when the counters did not advance or reset.
pub fn cpu_percent(prev: &CpuSample, cur: &CpuSample) -> f64 {
    let dsys = cur.system.saturating_sub(prev.system);
    if dsys == 0 || cur.total < prev.total {
        return 0.0;
    }
    let dcpu = cur.total - prev.total;
    dcpu as f64 / dsys as f64 * cur.cpus.max(1) as f64 * 100.0
}
