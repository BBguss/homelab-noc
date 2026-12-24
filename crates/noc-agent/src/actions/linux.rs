//! Linux host context: ufw/nftables, interfaces, sshd ports, NOC-managed state.
//! Read-only: it only runs status/list commands.
use super::Settings;
use crate::collect::inv::{Outcome, exec, firewall::parse_ufw};
use crate::collect::net::parse_default_iface;
use noc_domain::action::plan::{UNIT_PATH, state_path};
use noc_domain::action::{Backend, Bins, HostCtx, IfaceInfo, Managed, Policy, ufw};
use std::path::Path;
use std::time::Duration;

const SEARCH: [&str; 6] = [
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];

/// Absolute path of `prog` on PATH or in the usual system dirs, else empty.
pub fn find_bin(prog: &str) -> String {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(SEARCH.iter().map(std::path::PathBuf::from))
        .map(|d| d.join(prog))
        .find(|p| p.is_file())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

pub fn bins() -> Bins {
    Bins {
        ufw: find_bin("ufw"),
        nft: find_bin("nft"),
        ip: find_bin("ip"),
        sysctl: find_bin("sysctl"),
        systemctl: find_bin("systemctl"),
        dnsmasq: find_bin("dnsmasq"),
    }
}

/// `ip -j addr` → interfaces with their IPv4 addresses (also those without any, e.g. a LAN port
/// that sharing will give an address; `ip -4` would leave them out).
pub fn parse_ip_addr(json: &str) -> Vec<IfaceInfo> {
    let Ok(serde_json::Value::Array(items)) = serde_json::from_str::<serde_json::Value>(json)
    else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|it| {
            let name = it.get("ifname")?.as_str()?.to_string();
            let up = it
                .get("flags")
                .and_then(|f| f.as_array())
                .is_some_and(|f| f.iter().any(|x| x == "UP"));
            let v4 = it
                .get("addr_info")
                .and_then(|a| a.as_array())
                .map(|a| {
                    a.iter()
                        .filter(|x| x.get("family").and_then(|f| f.as_str()) == Some("inet"))
                        .filter_map(|x| {
                            Some(format!(
                                "{}/{}",
                                x.get("local")?.as_str()?,
                                x.get("prefixlen")?.as_u64()?
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default();
            Some(IfaceInfo { name, v4, up })
        })
        .collect()
}

/// `Port` values from `sshd -T` (lowercase `port N`) or sshd_config (`Port N`).
pub fn parse_ssh_ports(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let k = it.next()?;
            (k.eq_ignore_ascii_case("port"))
                .then(|| it.next()?.parse().ok())
                .flatten()
        })
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

async fn ssh_ports() -> Vec<u16> {
    let t = Duration::from_secs(3);
    if let Outcome::Ok(s) = exec(t, &find_bin("sshd"), &["-T"], &[]).await {
        let p = parse_ssh_ports(&s);
        if !p.is_empty() {
            return p;
        }
    }
    let mut text = std::fs::read_to_string("/etc/ssh/sshd_config").unwrap_or_default();
    if let Ok(rd) = std::fs::read_dir("/etc/ssh/sshd_config.d") {
        for e in rd.flatten() {
            text.push('\n');
            text.push_str(&std::fs::read_to_string(e.path()).unwrap_or_default());
        }
    }
    let p = parse_ssh_ports(&text);
    if p.is_empty() { vec![22] } else { p }
}

/// (host, port) of the hub URL.
pub fn hub_addr(hub: &str) -> (String, u16) {
    let (https, rest) = match hub.split_once("://") {
        Some((s, r)) => (s == "https", r),
        None => (false, hub),
    };
    let auth = rest.split('/').next().unwrap_or("");
    let (host, port) = if let Some(r) = auth.strip_prefix('[') {
        let (h, p) = r.split_once(']').unwrap_or((r, ""));
        (
            h.to_string(),
            p.strip_prefix(':').and_then(|p| p.parse().ok()),
        )
    } else {
        match auth.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse().ok()),
            None => (auth.to_string(), None),
        }
    };
    (host, port.unwrap_or(if https { 443 } else { 80 }))
}

async fn hub_is_local(host: &str, ifaces: &[IfaceInfo]) -> bool {
    if host == "localhost" {
        return true;
    }
    let addrs: Vec<std::net::IpAddr> = match tokio::net::lookup_host((host, 0)).await {
        Ok(it) => it.map(|a| a.ip()).collect(),
        Err(_) => return false,
    };
    addrs.iter().any(|a| {
        a.is_loopback()
            || ifaces
                .iter()
                .flat_map(|i| i.v4_cidrs())
                .any(|c| c.addr == *a)
    })
}

pub fn read_managed(dir: &str) -> Managed {
    std::fs::read(state_path(dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Full context (runs a few read-only commands).
pub async fn context(s: &Settings) -> HostCtx {
    let t = Duration::from_secs(5);
    let bins = bins();
    let mut c = HostCtx {
        os: "linux".into(),
        supported: true,
        groups: s.groups.clone(),
        allow_file: s.allow_file.clone(),
        dir: s.dir.clone(),
        managed: read_managed(&s.dir),
        ip_forward: std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
            .is_ok_and(|v| v.trim() == "1"),
        unit_present: Path::new(UNIT_PATH).exists(),
        dnsmasq: !bins.dnsmasq.is_empty() && Path::new("/etc/dnsmasq.d").is_dir(),
        uplink: parse_default_iface(
            &std::fs::read_to_string("/proc/net/route").unwrap_or_default(),
        ),
        ..Default::default()
    };
    if !bins.ip.is_empty()
        && let Outcome::Ok(j) = exec(t, &bins.ip, &["-j", "addr", "show"], &[]).await
    {
        c.ifaces = parse_ip_addr(&j);
    }
    c.ifaces.retain(|i| i.name != "lo");
    c.ssh_ports = ssh_ports().await;
    let (host, port) = hub_addr(&s.hub);
    c.hub_port = port;
    c.hub_local = hub_is_local(&host, &c.ifaces).await;
    if !bins.ufw.is_empty() {
        c.backend = Backend::Ufw;
        if let Outcome::Ok(st) = exec(t, &bins.ufw, &["status", "verbose"], &[]).await {
            let fw = parse_ufw(&st);
            c.fw_active = fw.active;
            c.default_in = Policy::from_report(&fw.default_in);
        }
        if c.default_in.is_none() {
            c.default_in = std::fs::read_to_string("/etc/default/ufw")
                .ok()
                .and_then(|s| {
                    s.lines()
                        .find_map(|l| l.strip_prefix("DEFAULT_INPUT_POLICY="))
                        .and_then(|v| {
                            Policy::from_report(&v.trim_matches('"').to_ascii_lowercase())
                        })
                });
        }
        if let Outcome::Ok(added) = exec(t, &bins.ufw, &["show", "added"], &[]).await {
            (c.ufw_rules, c.ufw_other) = ufw::parse_added(&added);
        }
    } else if !bins.nft.is_empty() {
        c.backend = Backend::Nft;
        c.fw_active = c.managed.fw.enabled;
        c.default_in = Some(c.managed.fw.policy);
    }
    c.bins = bins;
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_json() {
        let j = r#"[{"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP"],"addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8}]},
        {"ifindex":2,"ifname":"eth0","flags":["BROADCAST","UP","LOWER_UP"],"addr_info":[{"family":"inet","local":"192.0.2.10","prefixlen":24}]},
        {"ifindex":3,"ifname":"eth1","flags":["BROADCAST"],"addr_info":[{"family":"inet6","local":"fe80::1","prefixlen":64}]}]"#;
        let v = parse_ip_addr(j);
        assert_eq!(v.len(), 3);
        assert_eq!(v[1].v4, vec!["192.0.2.10/24"]);
        assert!(v[1].up && !v[2].up);
        assert!(
            v[2].v4.is_empty(),
            "IPv6-only interface listed without IPv4"
        );
        assert!(parse_ip_addr("garbage").is_empty());
    }

    #[test]
    fn ssh_ports_from_both_formats() {
        assert_eq!(
            parse_ssh_ports("port 2222\nport 22\naddressfamily any\n"),
            vec![22, 2222]
        );
        assert_eq!(parse_ssh_ports("#Port 22\nPort 2200\n"), vec![2200]);
        assert!(parse_ssh_ports("").is_empty());
    }

    #[test]
    fn hub_urls() {
        assert_eq!(hub_addr("http://10.0.0.1:5195"), ("10.0.0.1".into(), 5195));
        assert_eq!(hub_addr("https://noc.example"), ("noc.example".into(), 443));
        assert_eq!(
            hub_addr("http://[fd00::1]:8080/x"),
            ("fd00::1".into(), 8080)
        );
        assert_eq!(hub_addr("http://hub"), ("hub".into(), 80));
    }
}
