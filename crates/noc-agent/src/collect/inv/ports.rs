//! Listening sockets from `/proc/net/{tcp,tcp6,udp,udp6}`, with the owning process found
//! by matching socket inodes against `/proc/[pid]/fd/*` links. Read-only.
use super::{Outcome, io_outcome};
use crate::collect::tcp::parse_proc_addr;
use noc_domain::inv::Listen;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

/// At most this many entries are reported.
pub const MAX_PORTS: usize = 500;
/// UDP sockets bound at or above this port are treated as ephemeral client sockets.
const UDP_EPHEMERAL: u16 = 32768;

pub async fn sample() -> Outcome<Vec<Listen>> {
    let joined = tokio::task::spawn_blocking(|| collect(Path::new("/proc"))).await;
    match joined {
        Ok(o) => o,
        Err(e) => Outcome::Error(format!("ports: {e}")),
    }
}

fn collect(proc_root: &Path) -> Outcome<Vec<Listen>> {
    let net = proc_root.join("net");
    let tcp4 = match std::fs::read_to_string(net.join("tcp")) {
        Ok(s) => s,
        Err(e) => return io_outcome("/proc/net/tcp", &e),
    };
    // IPv6 may be disabled; the other tables are optional.
    let opt = |n: &str| std::fs::read_to_string(net.join(n)).unwrap_or_default();
    let mut socks = parse_proc_net(&tcp4, "tcp", false);
    socks.extend(parse_proc_net(&opt("tcp6"), "tcp", true));
    socks.extend(parse_proc_net(&opt("udp"), "udp", false));
    socks.extend(parse_proc_net(&opt("udp6"), "udp", true));
    let owners = inode_owners(proc_root);
    Outcome::Ok(attach(socks, &owners))
}

/// Decode a `/proc/net` hex address (each 32-bit word little-endian). v4-mapped IPv6
/// addresses are shown as IPv4. Returns an empty string for malformed input.
pub fn decode_addr(hex: &str, v6: bool) -> String {
    let want = if v6 { 32 } else { 8 };
    if hex.len() != want {
        return String::new();
    }
    parse_proc_addr(&format!("{hex}:0")).map_or_else(String::new, |(ip, _)| ip.to_string())
}

/// Listening sockets in one `/proc/net/{tcp,udp}{,6}` table, with their socket inode.
/// TCP: state `0A` (LISTEN). UDP: state `07` with a zero remote and a local port in
/// 1..32768 (higher ports are ephemeral client sockets).
pub fn parse_proc_net(text: &str, proto: &str, v6: bool) -> Vec<(Listen, u64)> {
    let mut out = Vec::new();
    for l in text.lines().skip(1) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let Some((lhex, lport)) = f[1].split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(lport, 16) else {
            continue;
        };
        let keep = if proto == "udp" {
            let remote_zero = f[2]
                .split_once(':')
                .is_some_and(|(a, p)| a.bytes().all(|b| b == b'0') && p == "0000");
            f[3] == "07" && remote_zero && port != 0 && port < UDP_EPHEMERAL
        } else {
            f[3] == "0A"
        };
        if !keep {
            continue;
        }
        let addr = decode_addr(lhex, v6);
        if addr.is_empty() {
            continue;
        }
        let inode = f[9].parse().unwrap_or(0);
        out.push((
            Listen {
                proto: proto.to_string(),
                port,
                addr,
                prog: String::new(),
                pid: 0,
            },
            inode,
        ));
    }
    out
}

/// Map socket inode → (pid, comm) by reading `<proc_root>/[pid]/fd/*` links
/// (`socket:[inode]`). Unreadable processes are skipped; the lowest pid wins.
pub fn inode_owners(proc_root: &Path) -> HashMap<u64, (i32, String)> {
    let mut map = HashMap::new();
    let Ok(rd) = std::fs::read_dir(proc_root) else {
        return map;
    };
    let mut pids: Vec<i32> = rd
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    pids.sort_unstable();
    for pid in pids {
        let dir = proc_root.join(pid.to_string());
        let Ok(fds) = std::fs::read_dir(dir.join("fd")) else {
            continue;
        };
        let mut comm: Option<String> = None;
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let Some(inode) = target
                .to_str()
                .and_then(|t| t.strip_prefix("socket:["))
                .and_then(|t| t.strip_suffix(']'))
                .and_then(|t| t.parse::<u64>().ok())
            else {
                continue;
            };
            if map.contains_key(&inode) {
                continue;
            }
            let c = comm.get_or_insert_with(|| {
                std::fs::read_to_string(dir.join("comm"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default()
            });
            map.insert(inode, (pid, c.clone()));
        }
    }
    map
}

/// Fill in program and pid, drop duplicate (proto, port, addr) entries (preferring one
/// with a known program), sort by proto, port, addr and cap at [`MAX_PORTS`].
pub fn attach(socks: Vec<(Listen, u64)>, owners: &HashMap<u64, (i32, String)>) -> Vec<Listen> {
    let mut uniq: BTreeMap<(String, u16, String), Listen> = BTreeMap::new();
    for (mut l, inode) in socks {
        if inode != 0
            && let Some((pid, comm)) = owners.get(&inode)
        {
            l.pid = *pid;
            l.prog = comm.clone();
        }
        let k = (l.proto.clone(), l.port, l.addr.clone());
        match uniq.get(&k) {
            Some(old) if !old.prog.is_empty() || l.prog.is_empty() => {}
            _ => {
                uniq.insert(k, l);
            }
        }
    }
    uniq.into_values().take(MAX_PORTS).collect()
}
