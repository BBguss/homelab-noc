//! Docker container events (`GET /events`, a long-lived stream on the unix socket) turned
//! into agent events: crashes, OOM kills, (re)starts and health changes.
//!
//! [`parse_event`] and [`Tracker`] are pure; [`follow`] is the thin socket loop. Read only:
//! one GET request. Folding of repeats (a crash-looping container) is left to the agent's
//! event folder, like journald events.
use noc_domain::classify::codes;
use noc_domain::event::{Event, Fields};
use noc_domain::severity::{Category, Severity};
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

/// Container actions subscribed to. `kill` is not reported itself: it marks the following
/// `die` as a requested stop (`docker stop` exits 143/137) rather than a crash.
pub const FILTERS: &str =
    r#"{"type":["container"],"event":["die","oom","start","health_status","restart","kill"]}"#;
/// A `start` this soon after a non-zero `die` of the same container is a recovery.
pub const RECOVER_WINDOW_MS: i64 = 10 * 60_000;
/// A `die` this soon after a `kill` of the same container is a requested stop.
pub const KILL_WINDOW_MS: i64 = 2 * 60_000;
/// Containers remembered per map before old entries are pruned.
const MAX_TRACKED: usize = 1000;
/// Longest event line accepted.
const MAX_LINE: u64 = 1 << 20;

const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// How often a missing (or unreadable) socket is looked for again.
const ABSENT_EVERY: Duration = Duration::from_secs(60);
/// A stream that stayed up this long resets the backoff.
const STABLE_AFTER: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// One container event from the stream.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct DockerEvent {
    /// `die`, `oom`, `start`, `kill`, `restart`, `health_status`, ...
    pub action: String,
    /// For `health_status`: `healthy`, `unhealthy`, `starting`.
    pub health: String,
    /// Full container id.
    pub id: String,
    /// Container name without the leading `/`.
    pub name: String,
    pub image: String,
    /// `die` only.
    pub exit_code: Option<i64>,
    /// Unix ms.
    pub ts: i64,
}

/// Parse one line of the `/events` stream. Non-container or unparsable lines → `None`.
pub fn parse_event(line: &str) -> Option<DockerEvent> {
    let line = line.trim();
    if !line.starts_with('{') {
        return None;
    }
    let v: Value = serde_json::from_str(line).ok()?;
    let ty = v["Type"].as_str().unwrap_or("container");
    if ty != "container" {
        return None;
    }
    let raw = v["Action"]
        .as_str()
        .or_else(|| v["status"].as_str())
        .unwrap_or("")
        .trim();
    if raw.is_empty() {
        return None;
    }
    let (action, health) = match raw.split_once(':') {
        Some((a, h)) => (a.trim().to_owned(), h.trim().to_owned()),
        None => (raw.to_owned(), String::new()),
    };
    let attrs = &v["Actor"]["Attributes"];
    let id = v["Actor"]["ID"]
        .as_str()
        .or_else(|| v["id"].as_str())
        .unwrap_or("")
        .to_owned();
    let name = attrs["name"]
        .as_str()
        .map(|n| n.trim_start_matches('/').to_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| id.chars().take(12).collect());
    if name.is_empty() {
        return None;
    }
    let image = attrs["image"]
        .as_str()
        .or_else(|| v["from"].as_str())
        .unwrap_or("")
        .to_owned();
    let exit_code = match &attrs["exitCode"] {
        Value::String(s) => s.trim().parse().ok(),
        Value::Number(n) => n.as_i64(),
        _ => None,
    };
    let ts = v["timeNano"]
        .as_i64()
        .map(|n| n / 1_000_000)
        .or_else(|| v["time"].as_i64().map(|s| s * 1000))
        .unwrap_or(0);
    Some(DockerEvent {
        action,
        health,
        id,
        name,
        image,
        exit_code,
        ts,
    })
}

/// Pairs crashes with restarts and unhealthy with healthy, so recoveries carry `down_ms`.
#[derive(Default)]
pub struct Tracker {
    /// name → (ts, exit code) of the last non-zero die.
    died: HashMap<String, (i64, i64)>,
    /// name → ts of the first unhealthy report.
    unhealthy: HashMap<String, i64>,
    /// name → ts of the last kill.
    killed: HashMap<String, i64>,
}

impl Tracker {
    /// The agent event for `e`, if it is worth one.
    pub fn on_event(&mut self, e: &DockerEvent) -> Option<Event> {
        self.prune(e.ts);
        let name = e.name.as_str();
        match e.action.as_str() {
            "kill" => {
                self.killed.insert(name.to_owned(), e.ts);
                None
            }
            "die" => {
                let code = e.exit_code.unwrap_or(0);
                let killed = self
                    .killed
                    .remove(name)
                    .is_some_and(|t| e.ts - t <= KILL_WINDOW_MS);
                let mut ev = base(e, Severity::Info);
                ev.params.insert("exit_code".into(), code.to_string());
                if code == 0 || killed {
                    self.died.remove(name);
                    ev.code = Some(codes::DOCKER_STOPPED.into());
                    ev.msg = format!("container {name} stopped (exit code {code})");
                } else {
                    self.died.insert(name.to_owned(), (e.ts, code));
                    ev.sev = Severity::Warn;
                    ev.code = Some(codes::DOCKER_DIED.into());
                    ev.msg = format!("container {name} exited with code {code}");
                    ev.set_field("state", "down");
                }
                Some(ev)
            }
            "oom" => {
                let mut ev = base(e, Severity::Crit);
                ev.code = Some(codes::DOCKER_OOM.into());
                ev.msg = format!("container {name} ran out of memory (OOM kill)");
                Some(ev)
            }
            "start" => {
                let mut ev = base(e, Severity::Info);
                match self.died.remove(name) {
                    Some((t, code)) if e.ts - t <= RECOVER_WINDOW_MS => {
                        let d = (e.ts - t).max(0);
                        ev.sev = Severity::Notice;
                        ev.code = Some(codes::DOCKER_RECOVERED.into());
                        ev.msg = format!("container {name} running again after exit code {code}");
                        ev.params.insert("exit_code".into(), code.to_string());
                        recovered(&mut ev, d);
                    }
                    _ => {
                        ev.code = Some(codes::DOCKER_STARTED.into());
                        ev.msg = format!("container {name} started");
                    }
                }
                Some(ev)
            }
            "health_status" => match e.health.as_str() {
                "unhealthy" => {
                    self.unhealthy.entry(name.to_owned()).or_insert(e.ts);
                    let mut ev = base(e, Severity::Warn);
                    ev.code = Some(codes::DOCKER_UNHEALTHY.into());
                    ev.msg = format!("container {name} is unhealthy");
                    ev.set_field("state", "down");
                    Some(ev)
                }
                "healthy" => {
                    let t = self.unhealthy.remove(name)?;
                    let mut ev = base(e, Severity::Notice);
                    ev.code = Some(codes::DOCKER_HEALTHY.into());
                    ev.msg = format!("container {name} is healthy again");
                    recovered(&mut ev, (e.ts - t).max(0));
                    Some(ev)
                }
                _ => None,
            },
            _ => None,
        }
    }

    fn prune(&mut self, now: i64) {
        if self.died.len() > MAX_TRACKED {
            self.died.retain(|_, (t, _)| now - *t <= RECOVER_WINDOW_MS);
        }
        if self.killed.len() > MAX_TRACKED {
            self.killed.retain(|_, t| now - *t <= KILL_WINDOW_MS);
        }
        if self.unhealthy.len() > MAX_TRACKED {
            self.unhealthy.clear();
        }
    }
}

fn base(e: &DockerEvent, sev: Severity) -> Event {
    let mut params = Fields::new();
    params.insert("name".into(), e.name.clone());
    if !e.image.is_empty() {
        params.insert("image".into(), e.image.clone());
    }
    Event {
        ts: e.ts,
        last: e.ts,
        count: 1,
        cat: Category::Docker,
        sev,
        params,
        ..Event::default()
    }
}

/// Shape a recovery like journald ones (`state=recovered`, `down_ms`) so the folder sums
/// downtime across repeats.
fn recovered(ev: &mut Event, down_ms: i64) {
    ev.set_field("state", "recovered");
    ev.set_field("down_ms", down_ms.to_string());
}

/// Percent-encode a query value (everything but RFC 3986 unreserved characters).
pub fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The request path for the event stream.
pub fn events_path() -> String {
    format!("/events?filters={}", url_encode(FILTERS))
}

enum StreamEnd {
    /// No socket, or not allowed to open it: look again later.
    Unavailable(String),
    /// Connected but failed or ended.
    Ended(String),
}

/// Follow the event stream forever, calling `on_event` for each container event.
/// Reconnects with backoff (1 s doubling to 30 s); when the socket is missing or unreadable
/// it looks again every 60 s.
pub async fn follow(socket: PathBuf, mut on_event: impl FnMut(DockerEvent) + Send) {
    let mut backoff = BACKOFF_MIN;
    let mut last_err = String::new();
    loop {
        let started = Instant::now();
        let end = stream(&socket, &mut on_event).await;
        let wait = match end {
            StreamEnd::Unavailable(m) => {
                if m != last_err {
                    tracing::debug!("docker events: {m}");
                    last_err = m;
                }
                backoff = BACKOFF_MIN;
                ABSENT_EVERY
            }
            StreamEnd::Ended(m) => {
                if m != last_err {
                    tracing::info!("docker events: {m}");
                    last_err = m;
                }
                if started.elapsed() >= STABLE_AFTER {
                    backoff = BACKOFF_MIN;
                }
                let w = backoff;
                backoff = (backoff * 2).min(BACKOFF_MAX);
                w
            }
        };
        tokio::time::sleep(wait).await;
    }
}

async fn stream(socket: &Path, on_event: &mut (impl FnMut(DockerEvent) + Send)) -> StreamEnd {
    let s = match tokio::time::timeout(CONNECT_TIMEOUT, super::connect_local(socket)).await {
        Err(_) => return StreamEnd::Ended("connect timed out".into()),
        Ok(Err(e)) => {
            return match e.kind() {
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => {
                    StreamEnd::Unavailable("no docker socket".into())
                }
                std::io::ErrorKind::PermissionDenied => {
                    StreamEnd::Unavailable("docker socket: permission denied".into())
                }
                _ => StreamEnd::Ended(format!("connect: {e}")),
            };
        }
        Ok(Ok(s)) => s,
    };
    let mut rd = BufReader::new(s);
    // HTTP/1.0: the daemon streams the body unchunked until it closes the connection.
    let req = format!(
        "GET {} HTTP/1.0\r\nHost: docker\r\nConnection: close\r\n\r\n",
        events_path()
    );
    if let Err(e) = rd.get_mut().write_all(req.as_bytes()).await {
        return StreamEnd::Ended(format!("write: {e}"));
    }
    // Status line and headers.
    let mut buf = Vec::new();
    let head = async {
        let mut status = 0u16;
        loop {
            buf.clear();
            let n = (&mut rd).take(8192).read_until(b'\n', &mut buf).await?;
            if n == 0 {
                return Err(std::io::Error::other("closed before headers"));
            }
            let l = String::from_utf8_lossy(&buf);
            let l = l.trim();
            if status == 0 {
                status = l
                    .split_whitespace()
                    .nth(1)
                    .and_then(|c| c.parse().ok())
                    .ok_or_else(|| std::io::Error::other("bad status line"))?;
            } else if l.is_empty() {
                return Ok(status);
            }
        }
    };
    match tokio::time::timeout(CONNECT_TIMEOUT, head).await {
        Err(_) => return StreamEnd::Ended("no response headers".into()),
        Ok(Err(e)) => return StreamEnd::Ended(format!("read: {e}")),
        Ok(Ok(200)) => {}
        Ok(Ok(code)) => return StreamEnd::Ended(format!("HTTP {code}")),
    }
    // One JSON object per line. Should the body be chunked anyway, the chunk-size lines
    // are not JSON and are skipped.
    loop {
        buf.clear();
        match (&mut rd).take(MAX_LINE).read_until(b'\n', &mut buf).await {
            Ok(0) => return StreamEnd::Ended("stream closed".into()),
            Err(e) => return StreamEnd::Ended(format!("read: {e}")),
            Ok(_) => {}
        }
        if let Some(e) = parse_event(&String::from_utf8_lossy(&buf)) {
            on_event(e);
        }
    }
}
