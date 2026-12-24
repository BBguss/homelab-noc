//! Reachability: default gateway, the internet, DNS, and custom `host:port` TCP targets;
//! plus interface addresses for the Network page. A failed probe is data (`ok=false`), not a
//! collector error.
//!
//! "Internet" is several independent paths run by different operators over different
//! protocols (see [`internet_paths`]); it is up while at least half of them work, so one
//! filtered ICMP target or one broken address family is not an outage. DNS looks up two
//! names and says whether the resolver is at fault or the internet is gone.
//!
//! Everything runs in parallel: one round takes at most [`NETINFO_TIMEOUT`] +
//! [`PROBE_TIMEOUT`], under 3 s.
use super::{Outcome, on_path};
use noc_domain::inv::{IfAddr, Probe, ProbePath};
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// Reading the gateway and addresses; the previous values are used when it takes longer.
const NETINFO_TIMEOUT: Duration = Duration::from_millis(900);
/// Two zones of different operators.
const DNS_NAMES: [&str; 2] = ["one.one.one.one", "dns.google"];

/// The internet paths that apply to a host with these addresses, as `(kind, target)`:
/// ICMP to Cloudflare, TCP to Google, TCP over IPv6 to Quad9 and an HTTPS request to Apple.
/// An address family the host does not have is left out rather than counted as failed.
/// Unknown addresses (`[]`) count as IPv4.
pub fn internet_paths(addrs: &[IfAddr]) -> Vec<(&'static str, &'static str)> {
    let ip = |a: &IfAddr| {
        a.addr
            .split('/')
            .next()
            .and_then(|s| s.parse::<IpAddr>().ok())
    };
    let v4 = addrs
        .iter()
        .any(|a| matches!(ip(a), Some(IpAddr::V4(x)) if !x.is_link_local() && !x.is_loopback()));
    // 2000::/3; unique local (fd00::/8, tailnets) and link-local addresses reach no internet.
    let v6 = addrs
        .iter()
        .any(|a| matches!(ip(a), Some(IpAddr::V6(x)) if x.segments()[0] & 0xe000 == 0x2000));
    let mut out = Vec::new();
    if v4 || !v6 {
        out.push(("icmp4", "1.1.1.1"));
        out.push(("tcp4", "8.8.8.8:443"));
    }
    if v6 {
        out.push(("tcp6", "[2620:fe::fe]:443"));
    }
    out.push(("https", "captive.apple.com"));
    out
}

/// A probe over several targets: `ok` while at least half of `paths` work, `ms` the best
/// round trip, `err` which ones failed (also set when only a minority did).
pub fn judge(id: &str, kind: &str, paths: Vec<ProbePath>) -> Probe {
    let failed: Vec<String> = paths
        .iter()
        .filter(|p| !p.ok)
        .map(|p| format!("{} {}", p.target, p.err))
        .collect();
    let works = paths.len() - failed.len();
    let best = paths
        .iter()
        .filter(|p| p.ok)
        .map(|p| p.ms)
        .min_by(f64::total_cmp);
    Probe {
        id: id.into(),
        target: paths
            .iter()
            .map(|p| p.target.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        kind: kind.into(),
        ok: works > 0 && 2 * works >= paths.len(),
        ms: best.unwrap_or(-1.0),
        err: if failed.is_empty() {
            String::new()
        } else {
            format!(
                "{} of {} failed: {}",
                failed.len(),
                paths.len(),
                failed.join("; ")
            )
        },
        fails: 0,
        paths,
    }
}

/// Says in a failed DNS probe's `err` what is at fault: the resolver when the internet
/// probe works, else the missing internet.
pub fn explain_dns(probes: &mut [Probe]) {
    let Some(net) = probes.iter().find(|p| p.id == "internet").map(|p| p.ok) else {
        return;
    };
    if let Some(d) = probes.iter_mut().find(|p| p.id == "dns" && !p.ok) {
        let why = if net {
            "resolver not answering"
        } else {
            "no internet"
        };
        d.err = format!("{why}: {}", d.err);
    }
}

/// Network facts that change slowly: default gateway and interface addresses.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NetInfo {
    pub gateway: String,
    pub addrs: Vec<IfAddr>,
}

pub struct Reach {
    /// Extra `host:port` TCP targets from `--reach`.
    pub targets: Vec<String>,
    /// Consecutive failures per probe id.
    fails: BTreeMap<String, u32>,
    net: NetInfo,
    /// For the HTTPS path; `None` when the TLS client could not be set up.
    https: Option<reqwest::Client>,
}

/// Default IPv4 gateway (lowest metric) from `/proc/net/route`, dotted; empty if none.
/// Addresses there are hex in host (little-endian) byte order.
pub fn parse_gateway(route: &str) -> String {
    let mut best: Option<(i64, u32)> = None;
    for l in route.lines().skip(1) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 8 || f[1] != "00000000" || f[7] != "00000000" {
            continue;
        }
        let Ok(gw) = u32::from_str_radix(f[2], 16) else {
            continue;
        };
        let flags = u32::from_str_radix(f[3], 16).unwrap_or(0);
        if gw == 0 || flags & 0x1 == 0 {
            continue;
        }
        let metric: i64 = f[6].parse().unwrap_or(0);
        if best.is_none_or(|(m, _)| metric < m) {
            best = Some((metric, gw));
        }
    }
    best.map_or_else(String::new, |(_, gw)| {
        std::net::Ipv4Addr::from(gw.to_le_bytes()).to_string()
    })
}

/// `ip -j addr show`: `iface` + `addr/prefixlen`, loopback skipped; all IPv4 first, then
/// global IPv6 (link-local dropped).
pub fn parse_ip_addr(json: &str) -> Vec<IfAddr> {
    let Ok(v) = serde_json::from_str::<Vec<Value>>(json) else {
        return Vec::new();
    };
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    for i in &v {
        let name = i.get("ifname").and_then(Value::as_str).unwrap_or("");
        let lo = i
            .get("flags")
            .and_then(Value::as_array)
            .is_some_and(|f| f.iter().any(|x| x == "LOOPBACK"));
        if name.is_empty() || name == "lo" || lo {
            continue;
        }
        for a in i
            .get("addr_info")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let (Some(local), Some(plen)) = (
                a.get("local").and_then(Value::as_str),
                a.get("prefixlen").and_then(Value::as_u64),
            ) else {
                continue;
            };
            let ia = IfAddr {
                iface: name.to_string(),
                addr: format!("{local}/{plen}"),
            };
            match a.get("family").and_then(Value::as_str) {
                Some("inet") => v4.push(ia),
                Some("inet6")
                    if a.get("scope").and_then(Value::as_str) == Some("global")
                        && !local.to_ascii_lowercase().starts_with("fe80") =>
                {
                    v6.push(ia)
                }
                _ => {}
            }
        }
    }
    v4.extend(v6);
    v4
}

/// `ip -o addr show` text, for iproute2 without `-j` (Synology DSM): the same result as
/// [`parse_ip_addr`].
pub fn parse_ip_addr_text(text: &str) -> Vec<IfAddr> {
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    for l in text.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        let [_, iface, family, addr, rest @ ..] = f.as_slice() else {
            continue;
        };
        let iface = iface.split('@').next().unwrap_or(iface);
        if iface == "lo" {
            continue;
        }
        // Point-to-point: `inet 10.8.0.2 peer 10.8.0.1/32`.
        let addr = match rest {
            ["peer", peer, ..] if !addr.contains('/') => {
                format!("{addr}/{}", peer.split('/').nth(1).unwrap_or("32"))
            }
            _ => (*addr).to_string(),
        };
        let ia = IfAddr {
            iface: iface.to_string(),
            addr,
        };
        match *family {
            "inet" => v4.push(ia),
            "inet6"
                if rest.windows(2).any(|w| w == ["scope", "global"])
                    && !ia.addr.to_ascii_lowercase().starts_with("fe80") =>
            {
                v6.push(ia)
            }
            _ => {}
        }
    }
    v4.extend(v6);
    v4
}

/// BSD `ifconfig` (macOS): `iface` + `addr/prefixlen`, loopback skipped; all IPv4 first,
/// then global IPv6 (link-local dropped). IPv4 netmasks are hex (`0xffffff00`).
pub fn parse_ifconfig(text: &str) -> Vec<IfAddr> {
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    let mut iface = String::new();
    let mut lo = false;
    for l in text.lines() {
        if !l.starts_with(['\t', ' ']) {
            if let Some((name, rest)) = l.split_once(':') {
                iface = name.to_string();
                lo = rest.contains("LOOPBACK") || name.starts_with("lo");
            }
            continue;
        }
        if lo || iface.is_empty() {
            continue;
        }
        let f: Vec<&str> = l.split_whitespace().collect();
        match f.as_slice() {
            ["inet", addr, "netmask", mask, ..] => {
                let bits = u32::from_str_radix(mask.trim_start_matches("0x"), 16)
                    .map_or(32, |m| m.count_ones());
                v4.push(IfAddr {
                    iface: iface.clone(),
                    addr: format!("{addr}/{bits}"),
                });
            }
            ["inet6", addr, "prefixlen", plen, ..] => {
                let a = addr.split('%').next().unwrap_or(addr);
                if !a.to_ascii_lowercase().starts_with("fe80") && !a.starts_with("::1") {
                    v6.push(IfAddr {
                        iface: iface.clone(),
                        addr: format!("{a}/{plen}"),
                    });
                }
            }
            _ => {}
        }
    }
    v4.extend(v6);
    v4
}

/// Round trip from iputils `ping` output (`time=1.23 ms`, or `time<1 ms`); `None` when no
/// reply came back.
pub fn parse_ping(out: &str) -> Option<f64> {
    for l in out.lines() {
        if let Some(i) = l.find("time=").or_else(|| l.find("time<")) {
            let rest = &l[i + 5..];
            let num: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            if let Ok(ms) = num.parse() {
                return Some(ms);
            }
        }
    }
    None
}

/// Set each probe's `fails` from the previous run's counts (reset on success) and return
/// the new map; ids no longer probed are dropped.
pub fn apply_fails(prev: &BTreeMap<String, u32>, probes: &mut [Probe]) -> BTreeMap<String, u32> {
    let mut next = BTreeMap::new();
    for p in probes {
        p.fails = if p.ok {
            0
        } else {
            prev.get(&p.id).copied().unwrap_or(0).saturating_add(1)
        };
        next.insert(p.id.clone(), p.fails);
    }
    next
}

fn ms_since(t: Instant) -> f64 {
    (t.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0
}

fn short(e: impl std::fmt::Display) -> String {
    let s = e.to_string();
    s.chars().take(80).collect()
}

/// TCP connect; a refused connection still proves the host answered.
async fn tcp(addr: &str, limit: Duration) -> Result<f64, String> {
    let t = Instant::now();
    match tokio::time::timeout(limit, TcpStream::connect(addr)).await {
        Err(_) => Err("timeout".into()),
        Ok(Ok(_)) => Ok(ms_since(t)),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => Ok(ms_since(t)),
        Ok(Err(e)) => Err(short(e)),
    }
}

enum Ping {
    Reply(f64),
    NoReply,
    /// ping itself could not run (missing, not permitted, ...).
    Unusable,
}

/// Whether ping's stderr says it was not allowed to send (as opposed to "no reply").
pub fn ping_refused(stderr: &str) -> bool {
    let s = stderr.to_ascii_lowercase();
    s.contains("not permitted") || s.contains("permission denied")
}

/// One-packet ping with a 1 s wait, per platform, and the exit code meaning "no reply".
fn ping_cmd(ip: &str) -> (Vec<&str>, i32) {
    if cfg!(windows) {
        (vec!["-n", "1", "-w", "1000", ip], 1)
    } else if cfg!(target_os = "macos") {
        // BSD ping: -t is the overall timeout in seconds (-W is per-reply in ms); exit 2.
        (vec!["-n", "-c", "1", "-t", "1", ip], 2)
    } else {
        (vec!["-n", "-c", "1", "-W", "1", ip], 1)
    }
}

async fn ping(ip: &str) -> Ping {
    if !on_path("ping") {
        return Ping::Unusable;
    }
    let (args, no_reply) = ping_cmd(ip);
    let child = tokio::process::Command::new("ping")
        .args(args)
        .stdin(std::process::Stdio::null())
        .env("LC_ALL", "C")
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(Duration::from_millis(1800), child).await {
        Ok(Ok(o)) => match parse_ping(&String::from_utf8_lossy(&o.stdout)) {
            Some(ms) => Ping::Reply(ms),
            // busybox also exits 1 when it may not open the socket.
            None if ping_refused(&String::from_utf8_lossy(&o.stderr)) => Ping::Unusable,
            // iputils: 1 = no reply, 2 = other error (socket not permitted, ...).
            None if o.status.code() == Some(no_reply) => Ping::NoReply,
            None => Ping::Unusable,
        },
        Ok(Err(_)) => Ping::Unusable,
        Err(_) => Ping::NoReply,
    }
}

fn probe(id: &str, target: &str, kind: &str, r: Result<f64, String>) -> Probe {
    let (ok, ms, err) = match r {
        Ok(ms) => (true, ms, String::new()),
        Err(e) => (false, -1.0, e),
    };
    Probe {
        id: id.into(),
        target: target.into(),
        kind: kind.into(),
        ok,
        ms,
        err,
        fails: 0,
        ..Default::default()
    }
}

/// ICMP via `ping`, or TCP connects to `ports` (1 s each) when ping cannot be used.
/// Returns the protocol that was used (`icmp` or `tcp`).
async fn icmp_or_tcp(ip: &str, ports: &[u16]) -> (&'static str, Result<f64, String>) {
    match ping(ip).await {
        Ping::Reply(ms) => ("icmp", Ok(ms)),
        Ping::NoReply => ("icmp", Err("no reply".into())),
        Ping::Unusable => {
            let mut r = Err("no ports".to_string());
            for p in ports {
                r = tcp(&format!("{ip}:{p}"), Duration::from_secs(1)).await;
                if r.is_ok() {
                    break;
                }
            }
            ("tcp", r)
        }
    }
}

/// TCP connect to a service known to listen: unlike [`tcp`], a refused connection fails
/// (a firewall on the way answers for hosts it blocks).
async fn tcp_open(addr: &str) -> Result<f64, String> {
    let t = Instant::now();
    match tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(addr)).await {
        Err(_) => Err("timeout".into()),
        Ok(Ok(_)) => Ok(ms_since(t)),
        Ok(Err(e)) => Err(short(e)),
    }
}

/// `HEAD https://<name>/`: DNS, TCP and a verified TLS handshake (a captive portal fails).
/// Any HTTP status counts as working.
async fn https(client: &reqwest::Client, name: &str) -> Result<f64, String> {
    let t = Instant::now();
    match client.head(format!("https://{name}/")).send().await {
        Ok(_) => Ok(ms_since(t)),
        Err(e) if e.is_timeout() => Err("timeout".into()),
        Err(e) => {
            // The outermost message is only "error sending request".
            let mut root: &dyn std::error::Error = &e;
            while let Some(s) = root.source() {
                root = s;
            }
            Err(short(root))
        }
    }
}

async fn dns(name: &str) -> Result<f64, String> {
    let t = Instant::now();
    match tokio::net::lookup_host((name, 443)).await {
        Err(e) => Err(short(e)),
        Ok(mut it) => match it.next() {
            Some(_) => Ok(ms_since(t)),
            None => Err("no address".into()),
        },
    }
}

/// Run one path of a multi-target probe within [`PROBE_TIMEOUT`].
async fn run_path(
    client: Option<reqwest::Client>,
    kind: &'static str,
    target: &'static str,
) -> ProbePath {
    let run = async {
        match (kind, &client) {
            ("icmp4", _) => match icmp_or_tcp(target, &[443]).await {
                ("icmp", r) => ("icmp4", r),
                (_, r) => ("tcp4", r),
            },
            ("dns", _) => ("dns", dns(target).await),
            ("https", Some(c)) => ("https", https(c, target).await),
            _ => (kind, tcp_open(target).await),
        }
    };
    let (kind, r) = tokio::time::timeout(PROBE_TIMEOUT, run)
        .await
        .unwrap_or((kind, Err("timeout".into())));
    let ok = r.is_ok();
    let (ms, err) = match r {
        Ok(ms) => (ms, String::new()),
        Err(e) => (-1.0, e),
    };
    ProbePath {
        target: target.into(),
        kind: kind.into(),
        ok,
        ms,
        err,
    }
}

/// Run all `paths` at once and judge them as one probe.
async fn multi(
    id: &'static str,
    kind: &'static str,
    client: Option<reqwest::Client>,
    paths: Vec<(&'static str, &'static str)>,
) -> Probe {
    let tasks: Vec<_> = paths
        .iter()
        .map(|&(k, t)| (k, t, tokio::spawn(run_path(client.clone(), k, t))))
        .collect();
    let mut done = Vec::with_capacity(tasks.len());
    for (kind, target, h) in tasks {
        done.push(h.await.unwrap_or_else(|e| ProbePath {
            target: target.into(),
            kind: kind.into(),
            ok: false,
            ms: -1.0,
            err: short(e),
        }));
    }
    judge(id, kind, done)
}

async fn gateway(gw: String) -> Probe {
    match tokio::time::timeout(PROBE_TIMEOUT, icmp_or_tcp(&gw, &[53, 80])).await {
        Ok((kind, r)) => probe("gateway", &gw, kind, r),
        Err(_) => probe("gateway", &gw, "icmp", Err("timeout".into())),
    }
}

#[cfg(target_os = "macos")]
pub async fn read_netinfo() -> NetInfo {
    let t = Duration::from_secs(2);
    let (route, ifconfig) = tokio::join!(
        super::exec(t, "/sbin/route", &["-n", "get", "default"], &[]),
        super::exec(t, "/sbin/ifconfig", &[], &[]),
    );
    let gateway = match route {
        Outcome::Ok(s) => crate::collect::netstat::parse_route_get(&s).0,
        _ => String::new(),
    };
    let addrs = match ifconfig {
        Outcome::Ok(s) => parse_ifconfig(&s),
        _ => Vec::new(),
    };
    NetInfo { gateway, addrs }
}

#[cfg(windows)]
pub async fn read_netinfo() -> NetInfo {
    tokio::task::spawn_blocking(crate::collect::windows::netinfo)
        .await
        .unwrap_or_default()
}

#[cfg(not(any(target_os = "macos", windows)))]
pub async fn read_netinfo() -> NetInfo {
    let gateway = std::fs::read_to_string("/proc/net/route")
        .map(|s| parse_gateway(&s))
        .unwrap_or_default();
    let t = Duration::from_secs(2);
    let addrs = match super::exec(t, "ip", &["-j", "addr", "show"], &[]).await {
        Outcome::Ok(s) => parse_ip_addr(&s),
        Outcome::Absent(_) => Vec::new(),
        // iproute2 before 4.13 has no `-j`.
        _ => match super::exec(t, "ip", &["-o", "addr", "show"], &[]).await {
            Outcome::Ok(s) => parse_ip_addr_text(&s),
            _ => Vec::new(),
        },
    };
    NetInfo { gateway, addrs }
}

impl Reach {
    pub fn new(targets: Vec<String>) -> Self {
        Reach {
            targets,
            fails: BTreeMap::new(),
            net: NetInfo::default(),
            // No idle connections: every round has to connect again to prove anything.
            https: reqwest::Client::builder()
                .timeout(PROBE_TIMEOUT)
                .pool_max_idle_per_host(0)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| tracing::warn!("reach: https path off: {e}"))
                .ok(),
        }
    }

    pub async fn sample(&mut self) -> Outcome<(NetInfo, Vec<Probe>)> {
        if let Ok(n) = tokio::time::timeout(NETINFO_TIMEOUT, read_netinfo()).await {
            self.net = n;
        }
        let net = self.net.clone();
        let mut tasks = Vec::new();
        if !net.gateway.is_empty() {
            tasks.push(tokio::spawn(gateway(net.gateway.clone())));
        }
        let mut paths = internet_paths(&net.addrs);
        paths.retain(|(k, _)| *k != "https" || self.https.is_some());
        tasks.push(tokio::spawn(multi(
            "internet",
            "multi",
            self.https.clone(),
            paths,
        )));
        let names = DNS_NAMES.map(|n| ("dns", n)).to_vec();
        tasks.push(tokio::spawn(multi("dns", "dns", None, names)));
        for t in &self.targets {
            let t = t.trim().to_string();
            if t.is_empty() {
                continue;
            }
            tasks.push(tokio::spawn(async move {
                let r = tcp(&t, PROBE_TIMEOUT).await;
                probe(&format!("tcp:{t}"), &t, "tcp", r)
            }));
        }
        let mut probes = Vec::with_capacity(tasks.len());
        for h in tasks {
            match h.await {
                Ok(p) => probes.push(p),
                Err(e) => return Outcome::Error(format!("probe task: {e}")),
            }
        }
        explain_dns(&mut probes);
        self.fails = apply_fails(&self.fails, &mut probes);
        Outcome::Ok((net, probes))
    }
}
