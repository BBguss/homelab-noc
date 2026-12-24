//! Network parsers (Go `collect.go:134-196`).
use noc_domain::model::Wifi;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetSample {
    pub rx: u64,
    pub tx: u64,
    /// `phys`, `tunnel` or `virtual` when the platform knows it (Windows interface types);
    /// empty means guess from the name with [`iface_kind`].
    pub kind: &'static str,
}

pub fn iface_kind(name: &str) -> &'static str {
    if ["en", "eth", "wl"].iter().any(|p| name.starts_with(p)) {
        "phys"
    } else if ["tailscale", "zt", "wg", "tun", "utun"]
        .iter()
        .any(|p| name.starts_with(p))
        || name.eq_ignore_ascii_case("CloudflareWARP")
    {
        "tunnel"
    } else {
        "virtual"
    }
}

pub fn parse_netdev(s: &str) -> BTreeMap<String, NetSample> {
    let mut out = BTreeMap::new();
    for l in s.lines() {
        let Some((name, rest)) = l.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let f: Vec<&str> = rest.split_whitespace().collect();
        if f.len() < 9 || name == "lo" {
            continue;
        }
        let n = |i: usize| f[i].parse().unwrap_or(0);
        out.insert(
            name.to_string(),
            NetSample {
                rx: n(0),
                tx: n(8),
                kind: "",
            },
        );
    }
    out
}

/// Interface of the default route (destination `00000000`) with the lowest metric.
pub fn parse_default_iface(route: &str) -> String {
    let mut best = String::new();
    let mut best_metric = i64::MAX;
    for l in route.lines().skip(1) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 7 || f[1] != "00000000" {
            continue;
        }
        let m: i64 = f[6].parse().unwrap_or(0);
        if m < best_metric {
            best = f[0].to_string();
            best_metric = m;
        }
    }
    best
}

pub fn parse_wifi(s: &str) -> Option<Wifi> {
    let num = |t: &str| t.trim_end_matches('.').parse().unwrap_or(0.0);
    for l in s.lines().skip(2) {
        let Some((name, rest)) = l.split_once(':') else {
            continue;
        };
        let f: Vec<&str> = rest.split_whitespace().collect();
        if f.len() >= 3 {
            return Some(Wifi {
                iface: name.trim().to_string(),
                quality: num(f[1]),
                signal: num(f[2]),
            });
        }
    }
    None
}
