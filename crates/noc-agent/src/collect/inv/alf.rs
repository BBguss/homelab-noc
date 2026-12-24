//! macOS firewall: the Application Firewall (`socketfilterfw`) plus whether the packet
//! filter (`pfctl -s info`) is enabled.
//!
//! The application firewall filters per program, not per port: when it is on, signed
//! software may accept connections and the listed apps follow their allow/block entry.
//! Only "block all incoming connections" makes the default inbound policy `deny`; with it
//! off the default is reported as `allow` (signed apps), with it on as `deny`.
use super::{Outcome, exec};
use noc_domain::inv::{Firewall, FwRule};
use std::time::Duration;

const SFW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";
const TIMEOUT: Duration = Duration::from_secs(10);

/// Combined output of `--getglobalstate --getblockall --listapps`.
pub fn parse_socketfilterfw(s: &str) -> Firewall {
    let low = s.to_ascii_lowercase();
    let active = low.contains("firewall is enabled");
    let block_all = low.contains("block all state set to enabled");
    let mut rules = Vec::new();
    let mut app: Option<String> = None;
    for l in s.lines() {
        let t = l.trim();
        // `3 : /usr/bin/python3` then an indented `(Allow incoming connections)`.
        if let Some((n, path)) = t.split_once(" : ")
            && n.trim().parse::<u32>().is_ok()
        {
            app = Some(path.trim().to_string());
            continue;
        }
        if let Some(a) = app.take() {
            let tl = t.to_ascii_lowercase();
            let action = if tl.contains("block") {
                "DENY IN"
            } else if tl.contains("allow") {
                "ALLOW IN"
            } else {
                continue;
            };
            rules.push(FwRule {
                to: a,
                action: action.into(),
                from: "Anywhere".into(),
                v6: false,
            });
        }
    }
    Firewall {
        kind: "alf".into(),
        active,
        default_in: if !active {
            String::new()
        } else if block_all {
            "deny".into()
        } else {
            "allow".into()
        },
        default_out: if active {
            "allow".into()
        } else {
            String::new()
        },
        rule_count: rules.len() as u32,
        rules,
        blocked_24h: -1,
        ..Firewall::default()
    }
}

/// `pfctl -s info`: `Status: Enabled for 0 days 01:09:48 ...`.
pub fn parse_pf_enabled(s: &str) -> bool {
    s.lines()
        .find_map(|l| l.trim().strip_prefix("Status:"))
        .is_some_and(|v| v.trim_start().starts_with("Enabled"))
}

pub async fn sample() -> Outcome<Firewall> {
    let out = match exec(
        TIMEOUT,
        SFW,
        &["--getglobalstate", "--getblockall", "--listapps"],
        &[],
    )
    .await
    {
        Outcome::Ok(s) => s,
        o => return o.map(|_| unreachable!()),
    };
    let mut fw = parse_socketfilterfw(&out);
    // pf is usually on only for anchors of VPN clients; say so, but do not count it as
    // filtering inbound traffic.
    if let Outcome::Ok(pf) = exec(TIMEOUT, "/sbin/pfctl", &["-s", "info"], &[]).await
        && parse_pf_enabled(&pf)
    {
        fw.kind = "alf+pf".into();
    }
    Outcome::Ok(fw)
}
