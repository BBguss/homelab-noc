//! Command-based collectors (Go `collect.go:274-436`): pure parsers plus thin async readers.
use super::inv::{Outcome, exec};
use jiff::tz::TimeZone;
use noc_domain::classify::parse_systemd_time;
use noc_domain::model::{Pm2Proc, Session, State, Tailscale, TsPeer};
use serde_json::Value;
use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

pub fn os_pretty(os_release: &str) -> String {
    os_release
        .split('\n')
        .find_map(|l| l.strip_prefix("PRETTY_NAME="))
        .map_or_else(|| "linux".to_string(), |v| v.trim_matches('"').to_string())
}

pub fn parse_failed_units(out: &str) -> Vec<String> {
    out.trim()
        .split('\n')
        .filter_map(|l| l.split_whitespace().next().map(str::to_string))
        .collect()
}

pub fn parse_pm2(out: &str) -> Option<Vec<Pm2Proc>> {
    let json = &out[out.find('[')?..];
    let raw: Vec<Value> = serde_json::from_str(json).ok()?;
    let mut procs: Vec<Pm2Proc> = raw
        .iter()
        .map(|r| {
            let s = |v: &Value| v.as_str().unwrap_or_default().to_string();
            Pm2Proc {
                name: s(&r["name"]),
                status: s(&r["pm2_env"]["status"]),
                pid: r["pid"].as_i64().unwrap_or(0) as i32,
                mem: r["monit"]["memory"].as_u64().unwrap_or(0),
                cpu: r["monit"]["cpu"].as_f64().unwrap_or(0.0),
                restarts: r["pm2_env"]["restart_time"].as_i64().unwrap_or(0) as i32,
                since: r["pm2_env"]["pm_uptime"].as_i64().unwrap_or(0),
            }
        })
        .collect();
    procs.sort_by(|a, b| a.name.cmp(&b.name));
    Some(procs)
}

pub fn parse_tailscale(json: &str) -> Option<Tailscale> {
    let raw: Value = serde_json::from_str(json).ok()?;
    let first_ip = |v: &Value| {
        v["TailscaleIPs"]
            .get(0)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let mut ts = Tailscale {
        self_: raw["Self"]["HostName"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        ip: first_ip(&raw["Self"]),
        ..Tailscale::default()
    };
    if let Some(peers) = raw["Peer"].as_object() {
        for p in peers.values() {
            let s = |k: &str| p[k].as_str().unwrap_or_default().to_string();
            let online = p["Online"].as_bool().unwrap_or(false);
            ts.peers.push(TsPeer {
                name: s("HostName"),
                ip: first_ip(p),
                os: s("OS"),
                online,
                direct: !s("CurAddr").is_empty(),
                relay: s("Relay"),
            });
            ts.total += 1;
            if online {
                ts.online += 1;
            }
        }
    }
    ts.peers
        .sort_by(|a, b| b.online.cmp(&a.online).then_with(|| a.name.cmp(&b.name)));
    Some(ts)
}

pub fn parse_who(out: &str) -> Vec<Session> {
    out.trim()
        .split('\n')
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 4 {
                return None;
            }
            // Linux: `user pts/0 2026-11-19 09:33 (host)`; BSD/macOS:
            // `user ttys000 Nov 19 09:33 (host)`. The origin is the parenthesized tail.
            let (from, end) = match f.last() {
                Some(l) if f.len() >= 5 && l.starts_with('(') => {
                    (l.trim_matches(['(', ')']).to_string(), f.len() - 1)
                }
                _ => (String::new(), f.len()),
            };
            Some(Session {
                user: f[0].to_string(),
                tty: f[1].to_string(),
                since: f[2..end].join(" "),
                from,
            })
        })
        .collect()
}

/// Runs `prog`; `None` on spawn error, non-zero exit or timeout (child is killed on drop).
pub async fn run(timeout: Duration, prog: &str, args: &[&str]) -> Option<String> {
    let child = Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(timeout, child).await.ok()?.ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub async fn failed_units() -> Vec<String> {
    run(
        Duration::from_secs(5),
        "systemctl",
        &["--failed", "--no-legend", "--plain", "--no-pager"],
    )
    .await
    .map(|o| parse_failed_units(&o))
    .unwrap_or_default()
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// Failed units with when they entered that state (unix ms; now if unknown).
pub async fn failed_since(tz: &TimeZone) -> BTreeMap<String, i64> {
    let mut out = BTreeMap::new();
    for u in failed_units().await {
        let ts = run(
            Duration::from_secs(5),
            "systemctl",
            &["show", "-p", "StateChangeTimestamp", "--value", &u],
        )
        .await
        .and_then(|b| parse_systemd_time(&b, tz))
        .unwrap_or_else(now_ms);
        out.insert(u, ts);
    }
    out
}

/// `exec` + a parser that may reject the output.
async fn read_with<T>(
    secs: u64,
    prog: &str,
    args: &[&str],
    parse: impl FnOnce(&str) -> Option<T>,
) -> Outcome<T> {
    match exec(Duration::from_secs(secs), prog, args, &[]).await {
        Outcome::Ok(s) => match parse(&s) {
            Some(v) => Outcome::Ok(v),
            None => Outcome::Error(format!("{prog}: unreadable output")),
        },
        Outcome::Absent(m) => Outcome::Absent(m),
        Outcome::Denied(m) => Outcome::Denied(m),
        Outcome::Error(m) => Outcome::Error(m),
    }
}

pub async fn read_pm2() -> Outcome<Vec<Pm2Proc>> {
    read_with(10, "pm2", &["jlist"], parse_pm2).await
}

pub async fn read_tailscale() -> Outcome<Tailscale> {
    read_with(5, "tailscale", &["status", "--json"], parse_tailscale).await
}

pub async fn read_sessions() -> Outcome<Vec<Session>> {
    read_with(3, "who", &[], |s| Some(parse_who(s))).await
}

/// How the sources behind [`State`] fared, by collector name.
pub type Statuses = Vec<(&'static str, Outcome<()>)>;

pub struct StateSampler;

/// (hostname, os, kernel) on Linux.
#[cfg(not(any(target_os = "macos", windows)))]
fn host_facts() -> (String, String, String) {
    let rd = |p: &str| {
        std::fs::read_to_string(p)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    (
        rd("/proc/sys/kernel/hostname"),
        os_pretty(&std::fs::read_to_string("/etc/os-release").unwrap_or_default()),
        rd("/proc/sys/kernel/osrelease"),
    )
}

/// (hostname, os, kernel) on macOS: `example-mac`, `macOS 26.5`, `Darwin 25.5.0`.
#[cfg(target_os = "macos")]
fn host_facts() -> (String, String, String) {
    use crate::collect::darwin::sysctl_string;
    let host = sysctl_string("kern.hostname").unwrap_or_default();
    (
        mac_hostname(&host),
        format!(
            "macOS {}",
            sysctl_string("kern.osproductversion").unwrap_or_default()
        ),
        format!(
            "Darwin {}",
            sysctl_string("kern.osrelease").unwrap_or_default()
        ),
    )
}

#[cfg(windows)]
fn host_facts() -> (String, String, String) {
    crate::collect::windows::host_facts()
}

/// macOS host names carry the Bonjour `.local` suffix.
pub fn mac_hostname(h: &str) -> String {
    h.trim().trim_end_matches(".local").to_string()
}

impl StateSampler {
    pub async fn sample(&self) -> (State, Statuses) {
        let (hostname, os, kernel) = host_facts();
        let pm2 = read_pm2().await;
        let tailscale = read_tailscale().await;
        let sessions = read_sessions().await;
        let mut st = vec![("pm2", pm2.status()), ("tailscale", tailscale.status())];
        if !cfg!(windows) {
            st.push(("sessions", sessions.status()));
        }
        let state = State {
            hostname,
            os,
            kernel,
            // On macOS and Windows the runtime fills this from the services inventory.
            failed_units: if cfg!(any(target_os = "macos", windows)) {
                Vec::new()
            } else {
                failed_units().await
            },
            pm2: pm2.ok().unwrap_or_default(),
            tailscale: tailscale.ok(),
            sessions: sessions.ok().unwrap_or_default(),
            agent_ver: env!("CARGO_PKG_VERSION").to_string(),
            platform: crate::platform::OS.to_string(),
            arch: crate::platform::ARCH.to_string(),
            ..Default::default()
        };
        (state, st)
    }
}
