//! ufw: argument vectors for rules, and parsing `ufw show added` back into rules.
use super::types::{Cidr, Ports, Proto, Rule, Verdict};

fn verdict(s: &str) -> Option<Verdict> {
    Some(match s {
        "allow" => Verdict::Allow,
        "deny" => Verdict::Deny,
        "reject" => Verdict::Reject,
        "limit" => Verdict::Limit,
        _ => return None,
    })
}

/// The rule part of a ufw command (after `allow`/`deny`/...), e.g. `22/tcp` or
/// `proto tcp from 10.0.0.0/8 to any port 22`.
pub fn spec(r: &Rule) -> Vec<String> {
    let proto = |v: &mut Vec<String>| {
        if r.proto != Proto::Any {
            v.push("proto".into());
            v.push(r.proto.as_str().into());
        }
    };
    let mut v = Vec::new();
    match (r.from, r.ports) {
        (None, Some(p)) => v.push(if r.proto == Proto::Any {
            p.to_string()
        } else {
            format!("{p}/{}", r.proto.as_str())
        }),
        (from, ports) => {
            proto(&mut v);
            v.push("from".into());
            v.push(from.map_or("any".into(), |c| c.to_string()));
            if let Some(p) = ports {
                v.extend(["to".into(), "any".into(), "port".into(), p.to_string()]);
            }
        }
    }
    v
}

/// `allow 22/tcp`: the rule as ufw shows it in `ufw show added`.
pub fn spec_line(r: &Rule) -> String {
    let mut v = vec![r.verdict.as_str().to_string()];
    v.extend(spec(r));
    v.join(" ")
}

/// `ufw [prepend] <verdict> <spec> [comment <c>]`; block rules are prepended when other
/// rules exist so they win over earlier allows.
pub fn add_argv(bin: &str, r: &Rule, prepend: bool) -> Vec<String> {
    let mut v = vec![bin.to_string()];
    if prepend {
        v.push("prepend".into());
    }
    v.push(r.verdict.as_str().into());
    v.extend(spec(r));
    if !r.comment.is_empty() {
        v.push("comment".into());
        v.push(r.comment.clone());
    }
    v
}

pub fn delete_argv(bin: &str, r: &Rule) -> Vec<String> {
    let mut v = vec![bin.to_string(), "delete".into(), r.verdict.as_str().into()];
    v.extend(spec(r));
    v
}

fn port_proto(tok: &str) -> Option<(Option<Ports>, Proto)> {
    let (p, pr) = match tok.split_once('/') {
        Some((p, "tcp")) => (p, Proto::Tcp),
        Some((p, "udp")) => (p, Proto::Udp),
        Some(_) => return None,
        None => (tok, Proto::Any),
    };
    Some((Some(p.parse().ok()?), pr))
}

/// Parse one `ufw show added` line (`ufw allow 22/tcp`, `ufw allow from 10.0.0.0/8 to any
/// port 22 proto tcp comment 'x'`). `None` for rules this model cannot express
/// (interfaces, routes, outgoing, app profiles, source ports, specific destinations).
pub fn parse_line(line: &str) -> Option<Rule> {
    let line = line.trim();
    let (body, comment) = match line.find(" comment ") {
        Some(i) => (
            &line[..i],
            line[i + 9..]
                .trim()
                .trim_matches('\'')
                .trim_matches('"')
                .to_string(),
        ),
        None => (line, String::new()),
    };
    let toks: Vec<&str> = body.split_whitespace().collect();
    let mut it = toks.iter().copied().peekable();
    if it.next()? != "ufw" {
        return None;
    }
    let verdict = verdict(it.next()?)?;
    if it.peek() == Some(&"in") {
        it.next();
    }
    let rest: Vec<&str> = it.collect();
    let mut rule = Rule {
        verdict,
        proto: Proto::Any,
        ports: None,
        from: None,
        comment,
    };
    if rest.len() == 1 {
        let (ports, proto) = port_proto(rest[0])?;
        rule.ports = ports;
        rule.proto = proto;
        return Some(rule);
    }
    let mut i = 0;
    let mut seen_from = false;
    while i < rest.len() {
        let val = rest.get(i + 1).copied();
        match (rest[i], val) {
            ("proto", Some("tcp")) => rule.proto = Proto::Tcp,
            ("proto", Some("udp")) => rule.proto = Proto::Udp,
            ("from", Some("any")) => seen_from = true,
            ("from", Some(c)) => {
                rule.from = Some(c.parse::<Cidr>().ok()?);
                seen_from = true;
            }
            ("to", Some("any")) => {}
            ("port", Some(p)) if seen_from && rest.get(i.wrapping_sub(2)) == Some(&"to") => {
                rule.ports = Some(p.parse().ok()?);
            }
            _ => return None,
        }
        i += 2;
    }
    if !seen_from {
        return None;
    }
    // ufw normalises networks; anything else is not ours to edit.
    if rule.from.is_some_and(|c| !c.is_network()) || rule.validate().is_err() {
        return None;
    }
    Some(rule)
}

/// Split `ufw show added` into understood rules and the rest (shown read-only).
pub fn parse_added(out: &str) -> (Vec<Rule>, Vec<String>) {
    let (mut rules, mut other) = (Vec::new(), Vec::new());
    for l in out.lines().map(str::trim).filter(|l| l.starts_with("ufw ")) {
        match parse_line(l) {
            Some(r) => rules.push(r),
            None => other.push(l.trim_start_matches("ufw ").to_string()),
        }
    }
    (rules, other)
}
