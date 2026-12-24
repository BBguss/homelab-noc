//! `/proc/net/tcp{,6}` parsing (Go `collect.go:198-272`).
use noc_domain::model::{Metrics, Remote};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn state_name(code: &str) -> &'static str {
    match code {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSE",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" => "LISTEN",
        "0B" => "CLOSING",
        _ => "",
    }
}

fn unhex(h: &str) -> Option<Vec<u8>> {
    if !h.is_ascii() || !h.len().is_multiple_of(2) {
        return None;
    }
    (0..h.len() / 2)
        .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok())
        .collect()
}

/// Decodes `0100007F:0016` (v4) or a 32-hex v6 address; each 32-bit word is little-endian.
pub fn parse_proc_addr(s: &str) -> Option<(IpAddr, u16)> {
    let (h, p) = s.split_once(':')?;
    let port = u16::from_str_radix(p, 16).unwrap_or(0);
    let mut b = unhex(h)?;
    if b.len() != 4 && b.len() != 16 {
        return None;
    }
    for w in b.as_chunks_mut::<4>().0 {
        w.reverse();
    }
    let ip = if b.len() == 4 {
        IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
    } else {
        let v6 = Ipv6Addr::from(<[u8; 16]>::try_from(b.as_slice()).ok()?);
        v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
    };
    Some((ip, port))
}

/// One TCP socket for [`summarize`]: state name (`ESTABLISHED`, `LISTEN`, ...), local
/// port and remote address.
#[derive(Clone, Debug, PartialEq)]
pub struct Conn {
    pub state: String,
    pub local_port: u16,
    pub remote: Option<IpAddr>,
}

pub fn tcp_summary(tcp4: &str, tcp6: &str, m: &mut Metrics) {
    let mut conns = Vec::new();
    for file in [tcp4, tcp6] {
        for l in file.lines().skip(1) {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 4 {
                continue;
            }
            conns.push(Conn {
                state: state_name(f[3]).to_string(),
                local_port: parse_proc_addr(f[1]).map_or(0, |(_, p)| p),
                remote: parse_proc_addr(f[2]).map(|(ip, _)| ip),
            });
        }
    }
    summarize(&conns, m);
}

/// Count sockets per state, established non-loopback peers (top 8) and SSH clients
/// (peers of local port 22).
pub fn summarize(conns: &[Conn], m: &mut Metrics) {
    m.tcp = BTreeMap::new();
    let mut remotes: BTreeMap<String, i32> = BTreeMap::new();
    let mut ssh: BTreeSet<String> = BTreeSet::new();
    for c in conns {
        *m.tcp.entry(c.state.clone()).or_insert(0) += 1;
        if c.state != "ESTABLISHED" {
            continue;
        }
        let Some(rip) = c.remote else {
            continue;
        };
        if rip.is_loopback() {
            continue;
        }
        let r = rip.to_string();
        if c.local_port == 22 {
            ssh.insert(r.clone());
        }
        *remotes.entry(r).or_insert(0) += 1;
    }
    let mut v: Vec<Remote> = remotes
        .into_iter()
        .map(|(addr, n)| Remote { addr, n })
        .collect();
    v.sort_by(|a, b| b.n.cmp(&a.n).then_with(|| a.addr.cmp(&b.addr)));
    v.truncate(8);
    m.remotes = v;
    m.ssh_conns = ssh.into_iter().collect();
}
