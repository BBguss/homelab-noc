//! macOS listening sockets from `lsof -nP -F pcPtn` (TCP in LISTEN, and bound UDP
//! sockets without a peer below the ephemeral range). Run as root to see every process.
use super::ports::attach;
use super::{Outcome, exec};
use noc_domain::inv::Listen;
use std::collections::HashMap;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(15);
/// macOS hands out ephemeral ports from 49152.
const UDP_EPHEMERAL: u16 = 49152;

/// `*:22` / `127.0.0.1:8021` / `[::1]:8021` → (addr, port); `*` becomes `0.0.0.0` or `::`
/// from the socket type. Connected sockets (`a->b`) and `*:*` → None.
fn addr_port(n: &str, v6: bool) -> Option<(String, u16)> {
    if n.contains("->") {
        return None;
    }
    let (a, p) = n.rsplit_once(':')?;
    let port: u16 = p.parse().ok()?;
    let a = a.trim_start_matches('[').trim_end_matches(']');
    let addr = match a {
        "*" if v6 => "::".to_string(),
        "*" => "0.0.0.0".to_string(),
        a => a.to_string(),
    };
    Some((addr, port))
}

/// Parse `lsof -F pcPtn` output (one field per line: `p` pid, `c` command, `f` fd,
/// `t` IPv4/IPv6, `P` TCP/UDP, `n` name). TCP rows are taken as listening (the command
/// filters with `-sTCP:LISTEN`).
pub fn parse_lsof(text: &str) -> Vec<Listen> {
    let (mut pid, mut cmd, mut v6, mut proto) = (0i32, String::new(), false, String::new());
    let mut socks = Vec::new();
    for l in text.lines() {
        let Some(tag) = l.chars().next() else {
            continue;
        };
        let val = &l[tag.len_utf8()..];
        match tag {
            'p' => {
                pid = val.parse().unwrap_or(0);
                cmd.clear();
            }
            'c' => cmd = val.to_string(),
            'f' => {
                v6 = false;
                proto.clear();
            }
            't' => v6 = val == "IPv6",
            'P' => proto = val.to_ascii_lowercase(),
            'n' => {
                let Some((addr, port)) = addr_port(val, v6) else {
                    continue;
                };
                if port == 0 || (proto == "udp" && port >= UDP_EPHEMERAL) {
                    continue;
                }
                if proto != "tcp" && proto != "udp" {
                    continue;
                }
                socks.push((
                    Listen {
                        proto: proto.clone(),
                        port,
                        addr,
                        prog: cmd.clone(),
                        pid,
                    },
                    0,
                ));
            }
            _ => {}
        }
    }
    attach(socks, &HashMap::new())
}

pub async fn sample() -> Outcome<Vec<Listen>> {
    let tcp = match exec(
        TIMEOUT,
        "/usr/sbin/lsof",
        &["-nP", "-iTCP", "-sTCP:LISTEN", "-FpcPtn"],
        // lsof exits 1 when nothing matched.
        &[1],
    )
    .await
    {
        Outcome::Ok(s) => s,
        o => return o.map(|_| unreachable!()),
    };
    let udp = match exec(
        TIMEOUT,
        "/usr/sbin/lsof",
        &["-nP", "-iUDP", "-FpcPtn"],
        &[1],
    )
    .await
    {
        Outcome::Ok(s) => s,
        _ => String::new(),
    };
    Outcome::Ok(parse_lsof(&format!("{tcp}\n{udp}")))
}
