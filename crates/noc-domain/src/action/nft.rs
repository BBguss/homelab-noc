//! Render the NOC-managed state into one nftables script for the dedicated `inet noc`
//! table. The script replaces only that table (create, delete, recreate in one atomic
//! transaction), so other tables (ufw, Docker, hand-written rules) are never touched.
use super::ctx::Managed;
use super::types::{Policy, Proto, Rule, Verdict};
use core::fmt::Write;

pub const TABLE: &str = "inet noc";

fn src(r: &Rule) -> String {
    match r.from {
        Some(c) if c.is_v4() => format!("ip saddr {c} "),
        Some(c) => format!("ip6 saddr {c} "),
        None => String::new(),
    }
}

fn l4(proto: Proto, ports: Option<super::types::Ports>) -> String {
    match (proto, ports) {
        (Proto::Any, Some(p)) => format!("meta l4proto {{ tcp, udp }} th dport {} ", p.nft()),
        (pr, Some(p)) => format!("{} dport {} ", pr.as_str(), p.nft()),
        (Proto::Any, None) => String::new(),
        (pr, None) => format!("meta l4proto {} ", pr.as_str()),
    }
}

fn comment(c: &str) -> String {
    if c.is_empty() {
        String::new()
    } else {
        // valid_comment() admits no quotes or backslashes.
        format!(" comment \"{c}\"")
    }
}

/// The nft rule line(s) for one firewall rule.
pub fn rule_lines(r: &Rule) -> Vec<String> {
    let m = format!("{}{}", src(r), l4(r.proto, r.ports));
    let c = comment(&r.comment);
    match r.verdict {
        Verdict::Allow => vec![format!("{m}accept{c}")],
        Verdict::Deny => vec![format!("{m}drop{c}")],
        Verdict::Reject => vec![format!("{m}reject{c}")],
        Verdict::Limit => vec![
            format!("{m}ct state new limit rate over 6/minute burst 6 packets drop{c}"),
            format!("{m}accept{c}"),
        ],
    }
}

/// Firewall rules in evaluation order: blocks first, then rate limits, then allows, so a
/// block always wins (ufw gets the same effect by prepending block rules).
fn ordered(rules: &[Rule]) -> Vec<&Rule> {
    let rank = |r: &&Rule| match r.verdict {
        Verdict::Deny | Verdict::Reject => 0,
        Verdict::Limit => 1,
        Verdict::Allow => 2,
    };
    let mut v: Vec<&Rule> = rules.iter().collect();
    v.sort_by_key(rank);
    v
}

/// Full script; applying it with `nft -f` replaces the `inet noc` table (or removes it when
/// nothing is managed).
pub fn render(m: &Managed) -> String {
    let mut s = String::from(
        "#!/usr/sbin/nft -f\n# Managed by the NOC agent: changes here are overwritten.\n\
         table inet noc\ndelete table inet noc\n",
    );
    if m.is_empty() {
        return s;
    }
    s.push_str("table inet noc {\n");
    let mut chain = |name: &str, head: &str, body: Vec<String>| {
        let _ = writeln!(s, "\tchain {name} {{\n\t\t{head}");
        for l in body {
            let _ = writeln!(s, "\t\t{l}");
        }
        s.push_str("\t}\n");
    };
    if m.fw.enabled {
        let pol = match m.fw.policy {
            Policy::Allow => "accept",
            _ => "drop",
        };
        let mut b = vec![
            "ct state established,related accept".to_string(),
            "ct state invalid drop".into(),
            "iif \"lo\" accept".into(),
            "meta l4proto { icmp, ipv6-icmp } accept".into(),
            "udp sport 67 udp dport 68 accept".into(),
            "udp dport 546 accept".into(),
        ];
        if let Some(sh) = m.share.as_ref().filter(|s| s.dhcp) {
            b.push(format!(
                "iifname \"{}\" udp dport {{ 53, 67 }} accept",
                sh.lan
            ));
            b.push(format!("iifname \"{}\" tcp dport 53 accept", sh.lan));
        }
        for r in ordered(&m.fw.rules) {
            b.extend(rule_lines(r));
        }
        if m.fw.policy == Policy::Reject {
            b.push("reject".into());
        }
        chain(
            "input",
            &format!("type filter hook input priority filter; policy {pol};"),
            b,
        );
    }
    // Firewall off: its rules stay in state.json but are not applied.
    if m.needs_forwarding() {
        let mut b = vec!["ct state established,related accept".to_string()];
        if let Some(sh) = &m.share {
            b.push(format!(
                "iifname \"{}\" oifname \"{}\" accept",
                sh.lan, sh.uplink
            ));
        }
        if !m.forwards.is_empty() {
            b.push("ct status dnat accept".into());
        }
        chain(
            "forward",
            "type filter hook forward priority filter; policy accept;",
            b,
        );
    }
    if !m.forwards.is_empty() {
        let b = m
            .forwards
            .iter()
            .map(|f| {
                format!(
                    "iifname \"{}\" {}dnat ip to {}:{}{}",
                    f.iface,
                    l4(f.proto, Some(super::types::Ports::one(f.port))),
                    f.to,
                    f.target_port(),
                    comment(&f.comment)
                )
            })
            .collect();
        chain(
            "prerouting",
            "type nat hook prerouting priority dstnat; policy accept;",
            b,
        );
    }
    if let Some(sh) = &m.share {
        let net = m
            .lan_addr
            .map(|a| format!("ip saddr {} ", a.network()))
            .unwrap_or_default();
        chain(
            "postrouting",
            "type nat hook postrouting priority srcnat; policy accept;",
            vec![format!("oifname \"{}\" {net}masquerade", sh.uplink)],
        );
    }
    s.push_str("}\n");
    s
}

/// Script that removes the table (rollback when nothing was managed before).
pub fn remove_script() -> String {
    render(&Managed::default())
}
