//! BSD (macOS) `netstat` / `route` text parsers. Pure, so they are tested on any host.
use super::tcp::Conn;
use std::net::IpAddr;

/// `addr.port` as printed by BSD netstat (`192.0.2.1.22`, `*.22`, `fe80::1%lo0.1024`).
fn split_port(s: &str) -> Option<(&str, u16)> {
    let (a, p) = s.rsplit_once('.')?;
    Some((a, p.parse().ok()?))
}

/// `netstat -anW -p tcp` rows → connections. IPv6 peers are left out of the remote
/// address (netstat truncates long IPv6 addresses even with `-W`), but still counted.
pub fn parse_bsd_netstat(out: &str) -> Vec<Conn> {
    let mut v = Vec::new();
    for l in out.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 6 || !f[0].starts_with("tcp") {
            continue;
        }
        let local_port = split_port(f[3]).map_or(0, |(_, p)| p);
        let remote = if f[0] == "tcp4" {
            split_port(f[4]).and_then(|(a, _)| a.parse::<IpAddr>().ok())
        } else {
            None
        };
        v.push(Conn {
            state: f[5].to_string(),
            local_port,
            remote,
        });
    }
    v
}

/// `route -n get default` → (gateway, interface); empty strings when there is no
/// default route (`route: writing to routing socket: not in table`).
pub fn parse_route_get(out: &str) -> (String, String) {
    let mut gw = String::new();
    let mut iface = String::new();
    for l in out.lines() {
        match l.trim().split_once(':') {
            Some(("gateway", v)) => gw = v.trim().to_string(),
            Some(("interface", v)) => iface = v.trim().to_string(),
            _ => {}
        }
    }
    // A link-scoped default (`gateway: link#12`) has no IPv4 next hop.
    if gw.parse::<std::net::Ipv4Addr>().is_err() {
        gw.clear();
    }
    (gw, iface)
}
