//! Windows Defender Firewall from the registry (locale-free, no `netsh` parsing):
//! per-profile `EnableFirewall` / `DefaultInboundAction` and the rule strings under
//! `FirewallRules`, with Group Policy values taking precedence over local ones.
//!
//! The host counts as protected when the Private and Public profiles are on (the Domain
//! profile only applies inside an Active Directory network); a profile that is off is named
//! in `kind`. Rules: inbound rules that are enabled and open a port (or every port);
//! program-only rules are counted but not listed, like the macOS application firewall.
use super::Outcome;
use noc_domain::inv::{Firewall, FwRule};

/// One profile's settings; `None` means the value is not set (Windows' default applies:
/// firewall on, inbound blocked).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Profile {
    pub enabled: Option<bool>,
    /// `DefaultInboundAction`: 1 = block, 0 = allow.
    pub block_in: Option<bool>,
}

impl Profile {
    /// Policy values override local ones field by field.
    pub fn merge(policy: Profile, local: Profile) -> Profile {
        Profile {
            enabled: policy.enabled.or(local.enabled),
            block_in: policy.block_in.or(local.block_in),
        }
    }
    fn on(&self) -> bool {
        self.enabled.unwrap_or(true)
    }
    fn blocks(&self) -> bool {
        self.block_in.unwrap_or(true)
    }
}

/// A parsed `v2.x|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|...` rule.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WinRule {
    pub allow: bool,
    pub active: bool,
    pub inbound: bool,
    /// IANA protocol number; `None` = any.
    pub protocol: Option<u32>,
    pub ports: Vec<String>,
    pub remote: Vec<String>,
    pub app: String,
    pub v6_only: bool,
}

pub fn parse_rule(s: &str) -> Option<WinRule> {
    let mut f = s.split('|');
    if !f.next()?.starts_with('v') {
        return None;
    }
    let mut r = WinRule::default();
    let (mut v4, mut v6) = (false, false);
    for kv in f {
        let Some((k, v)) = kv.split_once('=') else {
            continue;
        };
        match k {
            "Action" => r.allow = v.eq_ignore_ascii_case("allow"),
            "Active" => r.active = v.eq_ignore_ascii_case("true"),
            "Dir" => r.inbound = v.eq_ignore_ascii_case("in"),
            "Protocol" => r.protocol = v.parse().ok(),
            "LPort" | "LPort2_10" => r.ports.extend(v.split(',').map(str::to_string)),
            "RA4" => {
                v4 = true;
                r.remote.extend(v.split(',').map(str::to_string));
            }
            "RA6" => {
                v6 = true;
                r.remote.extend(v.split(',').map(str::to_string));
            }
            "App" => r.app = v.to_string(),
            _ => {}
        }
    }
    r.v6_only = v6 && !v4;
    r.remote.dedup();
    Some(r)
}

fn proto_name(p: Option<u32>) -> Option<&'static str> {
    match p {
        Some(6) => Some("tcp"),
        Some(17) => Some("udp"),
        _ => None,
    }
}

/// Listed form of an inbound rule that opens ports: `to` = `3389/tcp`, `80,443/tcp`,
/// `5353/udp` or `Anywhere`; `from` = the remote addresses or `Anywhere`.
fn to_fw_rule(r: &WinRule) -> Option<FwRule> {
    let ports: Vec<&str> = r
        .ports
        .iter()
        .map(String::as_str)
        .filter(|p| !p.is_empty())
        .collect();
    if ports.is_empty() && !r.app.is_empty() {
        return None; // program-scoped
    }
    if matches!(r.protocol, Some(1) | Some(58)) {
        return None; // ICMP echo and friends
    }
    let to = if ports.is_empty() || ports == ["*"] {
        match proto_name(r.protocol) {
            Some(p) if !ports.is_empty() || r.protocol.is_some() => format!("any/{p}"),
            _ => "Anywhere".into(),
        }
    } else {
        let p = ports.join(",");
        match proto_name(r.protocol) {
            Some(pr) => format!("{p}/{pr}"),
            None => p,
        }
    };
    let from = if r.remote.is_empty() || r.remote.iter().any(|a| a == "*") {
        "Anywhere".to_string()
    } else {
        r.remote.join(",")
    };
    Some(FwRule {
        to,
        action: if r.allow { "ALLOW IN" } else { "DENY IN" }.into(),
        from,
        v6: r.v6_only,
    })
}

/// Build the report from the three profiles (domain, private, public) and the rule
/// strings.
pub fn build(profiles: [Profile; 3], rule_strings: &[String]) -> Firewall {
    let names = ["domain", "private", "public"];
    let off: Vec<&str> = names
        .iter()
        .zip(profiles.iter())
        .filter(|(_, p)| !p.on())
        .map(|(n, _)| *n)
        .collect();
    let active = profiles[1].on() && profiles[2].on();
    let on_profiles: Vec<&Profile> = profiles.iter().filter(|p| p.on()).collect();
    let default_in = if on_profiles.is_empty() {
        String::new()
    } else if on_profiles.iter().all(|p| p.blocks()) {
        "deny".into()
    } else {
        "allow".into()
    };
    let parsed: Vec<WinRule> = rule_strings
        .iter()
        .filter_map(|s| parse_rule(s))
        .filter(|r| r.active && r.inbound)
        .collect();
    let mut rules: Vec<FwRule> = Vec::new();
    for r in parsed.iter().filter_map(to_fw_rule) {
        if !rules.contains(&r) {
            rules.push(r);
        }
    }
    Firewall {
        kind: if off.is_empty() {
            "windows".into()
        } else {
            format!("windows ({} off)", off.join(", "))
        },
        active,
        default_in,
        default_out: if on_profiles.is_empty() {
            String::new()
        } else {
            "allow".into()
        },
        rule_count: parsed.len() as u32,
        rules,
        blocked_24h: -1,
        ..Firewall::default()
    }
}

#[cfg(windows)]
pub async fn sample() -> Outcome<Firewall> {
    use crate::collect::windows::{reg_dword, reg_key_exists, reg_string_values};
    const LOCAL: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
    const POLICY: &str = r"SOFTWARE\Policies\Microsoft\WindowsFirewall";
    let r = tokio::task::spawn_blocking(|| {
        if !reg_key_exists(LOCAL) {
            return Outcome::Absent("Windows Firewall service settings not found".into());
        }
        let read = |base: &str, key: &str| Profile {
            enabled: reg_dword(&format!(r"{base}\{key}"), "EnableFirewall").map(|v| v != 0),
            block_in: reg_dword(&format!(r"{base}\{key}"), "DefaultInboundAction").map(|v| v != 0),
        };
        let profiles = [
            ("DomainProfile", "DomainProfile"),
            ("StandardProfile", "PrivateProfile"),
            ("PublicProfile", "PublicProfile"),
        ]
        .map(|(local, policy)| Profile::merge(read(POLICY, policy), read(LOCAL, local)));
        let mut rules = reg_string_values(&format!(r"{LOCAL}\FirewallRules")).unwrap_or_default();
        rules.extend(reg_string_values(&format!(r"{POLICY}\FirewallRules")).unwrap_or_default());
        Outcome::Ok(build(profiles, &rules))
    })
    .await;
    r.unwrap_or_else(|e| Outcome::Error(format!("firewall: {e}")))
}

#[cfg(not(windows))]
pub async fn sample() -> Outcome<Firewall> {
    Outcome::Absent("firewall: not supported on this OS".into())
}
