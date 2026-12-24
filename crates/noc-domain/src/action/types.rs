//! Typed, validated action parameters. Every value that ends up in a command line is one of
//! these types, parsed from a string by a strict grammar, so a request can never smuggle
//! shell syntax, options or extra arguments into a program's argument vector.
use core::fmt;
use core::net::{IpAddr, Ipv4Addr};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A reason, with a stable `code` the UI translates (`act.msg.<code>`), an English `msg`
/// fallback and the `params` the translation needs.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Msg {
    pub code: String,
    pub msg: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
}

impl Msg {
    pub fn new(code: &str, msg: impl Into<String>) -> Msg {
        Msg {
            code: code.into(),
            msg: msg.into(),
            params: BTreeMap::new(),
        }
    }
    pub fn with(mut self, k: &str, v: impl fmt::Display) -> Msg {
        self.params.insert(k.into(), v.to_string());
        self
    }
}

impl fmt::Display for Msg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}

/// Why an action was not run.
pub type Refusal = Msg;

fn bad(what: &str, v: &str) -> String {
    format!("invalid {what}: {v:?}")
}

/// Capability groups an agent can opt into (`--allow-actions firewall,sharing`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Group {
    /// Firewall on/off, default policy, rules.
    Firewall,
    /// Internet sharing (NAT) and port forwarding.
    Sharing,
    /// Replacing the agent's own binary with a signed release. Only on when named: `all`
    /// does not include it.
    Update,
}

impl Group {
    /// What `all` stands for.
    pub const ALL: [Group; 2] = [Group::Firewall, Group::Sharing];
    pub fn as_str(self) -> &'static str {
        match self {
            Group::Firewall => "firewall",
            Group::Sharing => "sharing",
            Group::Update => "update",
        }
    }
    pub fn parse(s: &str) -> Option<Group> {
        Group::ALL
            .into_iter()
            .chain([Group::Update])
            .find(|g| g.as_str() == s.trim())
    }
    /// Parse a comma/space/newline separated list (`firewall,sharing`, `all`). Unknown
    /// names are returned as the error.
    pub fn parse_list(s: &str) -> Result<Vec<Group>, String> {
        let (known, unknown) = Group::parse_known(s);
        match unknown.into_iter().next() {
            Some(w) => Err(w),
            None => Ok(known),
        }
    }

    /// Like [`Group::parse_list`], with the unknown names apart.
    pub fn parse_known(s: &str) -> (Vec<Group>, Vec<String>) {
        let (mut out, mut unknown) = (Vec::new(), Vec::new());
        for w in s
            .lines()
            .map(|l| l.split('#').next().unwrap_or(""))
            .flat_map(|l| l.split(|c: char| c == ',' || c.is_whitespace()))
            .filter(|w| !w.is_empty())
        {
            if w == "all" {
                out.extend(Group::ALL);
            } else if let Some(g) = Group::parse(w) {
                out.push(g);
            } else {
                unknown.push(w.to_string());
            }
        }
        out.sort();
        out.dedup();
        (out, unknown)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
    /// Both TCP and UDP.
    #[default]
    Any,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
            Proto::Any => "any",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Allow,
    Deny,
    Reject,
    /// Allow, but refuse a source that opens 6+ connections in 30 s (ufw `limit`).
    Limit,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Allow => "allow",
            Verdict::Deny => "deny",
            Verdict::Reject => "reject",
            Verdict::Limit => "limit",
        }
    }
    pub fn blocks(self) -> bool {
        matches!(self, Verdict::Deny | Verdict::Reject)
    }
}

/// Default policy for incoming connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Policy {
    #[default]
    Allow,
    Deny,
    Reject,
}

impl Policy {
    pub fn as_str(self) -> &'static str {
        match self {
            Policy::Allow => "allow",
            Policy::Deny => "deny",
            Policy::Reject => "reject",
        }
    }
    /// Map the firewall collector's `default_in` (`deny`, `drop`, `reject`, `allow`, ...).
    pub fn from_report(s: &str) -> Option<Policy> {
        match s {
            "allow" | "accept" => Some(Policy::Allow),
            "deny" | "drop" => Some(Policy::Deny),
            "reject" => Some(Policy::Reject),
            _ => None,
        }
    }
}

/// An IPv4/IPv6 address with a prefix length (`192.168.1.0/24`, `10.0.0.5`, `fd00::/8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    pub fn max_prefix(addr: IpAddr) -> u8 {
        if addr.is_ipv4() { 32 } else { 128 }
    }
    pub fn is_v4(&self) -> bool {
        self.addr.is_ipv4()
    }
    fn bits(a: IpAddr) -> u128 {
        match a {
            IpAddr::V4(v) => u32::from(v) as u128,
            IpAddr::V6(v) => u128::from(v),
        }
    }
    fn mask(&self) -> u128 {
        let w = Cidr::max_prefix(self.addr) as u32;
        let host = w - self.prefix as u32;
        let full: u128 = if w == 32 { u32::MAX as u128 } else { u128::MAX };
        if host >= 128 {
            0
        } else {
            full & !((1u128 << host) - 1)
        }
    }
    /// The network address (host bits cleared).
    pub fn network(&self) -> Cidr {
        let b = Cidr::bits(self.addr) & self.mask();
        let addr = match self.addr {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::from(b as u32)),
            IpAddr::V6(_) => IpAddr::V6(core::net::Ipv6Addr::from(b)),
        };
        Cidr {
            addr,
            prefix: self.prefix,
        }
    }
    /// True when the host bits are all zero (a network, not an address in one).
    pub fn is_network(&self) -> bool {
        self.network().addr == self.addr
    }
    pub fn contains(&self, ip: IpAddr) -> bool {
        ip.is_ipv4() == self.is_v4()
            && (Cidr::bits(ip) & self.mask()) == Cidr::bits(self.network().addr)
    }
    /// IPv4 only: (first host, last host) of the network, if it has at least two hosts.
    pub fn v4_hosts(&self) -> Option<(u32, u32)> {
        let IpAddr::V4(_) = self.addr else {
            return None;
        };
        if self.prefix > 30 {
            return None;
        }
        let net = Cidr::bits(self.network().addr) as u32;
        let size = 1u32 << (32 - self.prefix as u32);
        Some((net + 1, net + size - 2))
    }
}

impl core::str::FromStr for Cidr {
    type Err = String;
    fn from_str(s: &str) -> Result<Cidr, String> {
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        // `IpAddr::from_str` accepts only plain addresses (no zones, no spaces).
        let addr: IpAddr = a.parse().map_err(|_| bad("address", s))?;
        let max = Cidr::max_prefix(addr);
        let prefix = match p {
            None => max,
            Some(p) if !p.is_empty() && p.len() <= 3 && p.bytes().all(|c| c.is_ascii_digit()) => {
                p.parse::<u8>().map_err(|_| bad("prefix", s))?
            }
            Some(_) => return Err(bad("prefix", s)),
        };
        if prefix > max {
            return Err(bad("prefix", s));
        }
        Ok(Cidr { addr, prefix })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.prefix == Cidr::max_prefix(self.addr) {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

impl TryFrom<String> for Cidr {
    type Error = String;
    fn try_from(s: String) -> Result<Cidr, String> {
        s.parse()
    }
}

impl From<Cidr> for String {
    fn from(c: Cidr) -> String {
        c.to_string()
    }
}

/// A port or an inclusive port range (`22`, `6000:6007`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Ports {
    pub lo: u16,
    pub hi: u16,
}

impl Ports {
    pub fn one(p: u16) -> Ports {
        Ports { lo: p, hi: p }
    }
    pub fn is_range(&self) -> bool {
        self.hi != self.lo
    }
    pub fn contains(&self, p: u16) -> bool {
        self.lo <= p && p <= self.hi
    }
    /// nftables syntax (`22`, `6000-6007`).
    pub fn nft(&self) -> String {
        if self.is_range() {
            format!("{}-{}", self.lo, self.hi)
        } else {
            self.lo.to_string()
        }
    }
}

fn port(s: &str) -> Option<u16> {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse::<u16>().ok().filter(|p| *p > 0)
}

impl core::str::FromStr for Ports {
    type Err = String;
    fn from_str(s: &str) -> Result<Ports, String> {
        let (lo, hi) = match s.split_once([':', '-']) {
            Some((a, b)) => (port(a), port(b)),
            None => (port(s), port(s)),
        };
        match (lo, hi) {
            (Some(lo), Some(hi)) if lo <= hi => Ok(Ports { lo, hi }),
            _ => Err(bad("port", s)),
        }
    }
}

impl fmt::Display for Ports {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_range() {
            write!(f, "{}:{}", self.lo, self.hi)
        } else {
            write!(f, "{}", self.lo)
        }
    }
}

impl TryFrom<String> for Ports {
    type Error = String;
    fn try_from(s: String) -> Result<Ports, String> {
        s.parse()
    }
}

impl From<Ports> for String {
    fn from(p: Ports) -> String {
        p.to_string()
    }
}

/// A network interface name: 1-15 of `[A-Za-z0-9_.-]`, starting with a letter or digit.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Iface(String);

impl Iface {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl core::str::FromStr for Iface {
    type Err = String;
    fn from_str(s: &str) -> Result<Iface, String> {
        let ok = !s.is_empty()
            && s.len() <= 15
            && s.as_bytes()[0].is_ascii_alphanumeric()
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'));
        if ok {
            Ok(Iface(s.to_string()))
        } else {
            Err(bad("interface", s))
        }
    }
}

impl fmt::Display for Iface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for Iface {
    type Error = String;
    fn try_from(s: String) -> Result<Iface, String> {
        s.parse()
    }
}

impl From<Iface> for String {
    fn from(i: Iface) -> String {
        i.0
    }
}

pub const MAX_COMMENT: usize = 40;

/// A rule comment: up to 40 of letters, digits, space and `_.,:-()`. Empty is fine.
pub fn valid_comment(s: &str) -> bool {
    s.chars().count() <= MAX_COMMENT
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '.' | ',' | ':' | '-' | '(' | ')')
        })
        && s.trim() == s
}

/// One incoming-traffic rule.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub verdict: Verdict,
    #[serde(default)]
    pub proto: Proto,
    /// Destination port(s); `None` matches every port (then `from` is required).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<Ports>,
    /// Source network; `None` means anywhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<Cidr>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

impl Rule {
    /// The same rule without its comment (rules are compared without comments).
    pub fn key(&self) -> Rule {
        Rule {
            comment: String::new(),
            ..self.clone()
        }
    }

    pub fn validate(&self) -> Result<(), Refusal> {
        if self.ports.is_none() && self.from.is_none() {
            return Err(Msg::new(
                "rule_needs_target",
                "A rule needs a port or a source address",
            ));
        }
        if self.ports.is_some_and(|p| p.is_range()) && self.proto == Proto::Any {
            return Err(Msg::new(
                "range_needs_proto",
                "A port range needs TCP or UDP, not both",
            ));
        }
        if self.verdict == Verdict::Limit && (self.ports.is_none() || self.proto != Proto::Tcp) {
            return Err(Msg::new(
                "limit_needs_tcp",
                "Rate limiting needs a TCP port",
            ));
        }
        if let Some(c) = self.from
            && !c.is_network()
        {
            return Err(Msg::new(
                "host_bits",
                format!("{c} is not a network address; use {}", c.network()),
            )
            .with("cidr", c)
            .with("net", c.network()));
        }
        if !valid_comment(&self.comment) {
            return Err(Msg::new(
                "bad_comment",
                "Comments may use letters, digits, spaces and _.,:-() (max 40)",
            ));
        }
        Ok(())
    }

    /// Whether this rule matches TCP traffic to `port` from anywhere it allows.
    pub fn covers_tcp(&self, port: u16) -> bool {
        self.proto != Proto::Udp && self.ports.is_none_or(|p| p.contains(port))
    }
}

/// A port forward (DNAT) from a port on `iface` to an address on the LAN.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    pub proto: Proto,
    /// Incoming port on this host.
    pub port: u16,
    /// Interface the connections arrive on (normally the uplink).
    pub iface: Iface,
    pub to: Ipv4Addr,
    /// Port on the target; 0 keeps `port`.
    #[serde(default)]
    pub to_port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

impl Forward {
    pub fn target_port(&self) -> u16 {
        if self.to_port == 0 {
            self.port
        } else {
            self.to_port
        }
    }
    /// Forwards are identified by (proto, port, iface).
    pub fn same_slot(&self, o: &Forward) -> bool {
        self.port == o.port
            && self.iface == o.iface
            && (self.proto == o.proto || self.proto == Proto::Any || o.proto == Proto::Any)
    }
    pub fn validate(&self) -> Result<(), Refusal> {
        if self.port == 0 {
            return Err(Msg::new("bad_port", "Port must be 1-65535"));
        }
        let t = self.to;
        if t.is_unspecified() || t.is_loopback() || t.is_multicast() || t.is_broadcast() {
            return Err(
                Msg::new("bad_target", format!("{t} cannot be a forward target")).with("ip", t),
            );
        }
        if !valid_comment(&self.comment) {
            return Err(Msg::new(
                "bad_comment",
                "Comments may use letters, digits, spaces and _.,:-() (max 40)",
            ));
        }
        Ok(())
    }
}

/// Internet sharing: NAT from `lan` out through `uplink`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Share {
    pub uplink: Iface,
    pub lan: Iface,
    /// Address to give the LAN interface (`192.168.50.1/24`) when it has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<Cidr>,
    /// Hand out addresses on the LAN with dnsmasq (only when dnsmasq is installed).
    #[serde(default)]
    pub dhcp: bool,
}

impl Share {
    pub fn validate(&self) -> Result<(), Refusal> {
        if self.uplink == self.lan {
            return Err(Msg::new(
                "same_iface",
                "The LAN interface must differ from the uplink",
            ));
        }
        if let Some(a) = self.addr
            && (!a.is_v4() || a.is_network() || a.prefix > 30 || a.prefix < 8)
        {
            return Err(Msg::new(
                "bad_lan_addr",
                format!(
                    "{a} must be an IPv4 host address with a /8../30 prefix, e.g. 192.168.50.1/24"
                ),
            )
            .with("addr", a));
        }
        Ok(())
    }
}

/// Everything the hub can ask an agent to do. Closed set: new kinds need new code on both
/// ends, never a free-form command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    FwEnable,
    FwDisable,
    FwDefault {
        policy: Policy,
    },
    FwAdd {
        rule: Rule,
    },
    FwDelete {
        rule: Rule,
    },
    ShareOn {
        share: Share,
    },
    ShareOff,
    ForwardAdd {
        fwd: Forward,
    },
    ForwardDelete {
        fwd: Forward,
    },
    /// Install the signed agent build the hub offers. It has no step plan: the hub queues it
    /// from `POST /api/agents/update` and the agent runs it in its `update` module.
    AgentUpdate {
        build: String,
        built: i64,
    },
}

/// Well-known service names for summaries.
pub fn service_name(port: u16) -> Option<&'static str> {
    Some(match port {
        21 => "FTP",
        22 => "SSH",
        25 => "SMTP",
        53 => "DNS",
        80 => "HTTP",
        139 => "NetBIOS",
        443 => "HTTPS",
        445 => "Samba",
        1194 => "OpenVPN",
        2049 => "NFS",
        3389 => "RDP",
        5900 => "VNC",
        8080 => "HTTP-alt",
        51820 => "WireGuard",
        _ => return None,
    })
}

fn ports_text(proto: Proto, ports: Option<Ports>) -> String {
    let pp = match (ports, proto) {
        (None, Proto::Any) => "all traffic".to_string(),
        (None, p) => format!("all {}", p.as_str().to_uppercase()),
        (Some(p), Proto::Any) => p.to_string(),
        (Some(p), pr) => format!("{p}/{}", pr.as_str()),
    };
    match ports.and_then(|p| (!p.is_range()).then(|| service_name(p.lo)).flatten()) {
        Some(n) => format!("{n} ({pp})"),
        None => pp,
    }
}

impl Rule {
    /// "Allow SSH (22/tcp) from 192.168.1.0/24".
    pub fn summary(&self) -> String {
        let verb = match self.verdict {
            Verdict::Allow => "Allow",
            Verdict::Deny => "Block",
            Verdict::Reject => "Reject",
            Verdict::Limit => "Rate-limit",
        };
        let from = match self.from {
            Some(c) => format!(" from {c}"),
            None => " from anywhere".into(),
        };
        format!("{verb} {}{from}", ports_text(self.proto, self.ports))
    }
}

impl Forward {
    pub fn summary(&self) -> String {
        format!(
            "Forward {} on {} to {}:{}",
            ports_text(self.proto, Some(Ports::one(self.port))),
            self.iface,
            self.to,
            self.target_port()
        )
    }
}

impl Action {
    pub fn group(&self) -> Group {
        match self {
            Action::FwEnable
            | Action::FwDisable
            | Action::FwDefault { .. }
            | Action::FwAdd { .. }
            | Action::FwDelete { .. } => Group::Firewall,
            Action::AgentUpdate { .. } => Group::Update,
            _ => Group::Sharing,
        }
    }

    /// Stable kind name (`fw_add`, ...).
    pub fn kind(&self) -> &'static str {
        match self {
            Action::FwEnable => "fw_enable",
            Action::FwDisable => "fw_disable",
            Action::FwDefault { .. } => "fw_default",
            Action::FwAdd { .. } => "fw_add",
            Action::FwDelete { .. } => "fw_delete",
            Action::ShareOn { .. } => "share_on",
            Action::ShareOff => "share_off",
            Action::ForwardAdd { .. } => "forward_add",
            Action::ForwardDelete { .. } => "forward_delete",
            Action::AgentUpdate { .. } => "agent_update",
        }
    }

    /// Parameter checks that need no host context.
    pub fn validate(&self) -> Result<(), Refusal> {
        match self {
            Action::FwAdd { rule } | Action::FwDelete { rule } => rule.validate(),
            Action::ShareOn { share } => share.validate(),
            Action::ForwardAdd { fwd } | Action::ForwardDelete { fwd } => fwd.validate(),
            _ => Ok(()),
        }
    }

    /// Plain-language English summary (the UI renders its own, translated).
    pub fn summary(&self) -> String {
        match self {
            Action::FwEnable => "Turn the firewall on".into(),
            Action::FwDisable => "Turn the firewall off".into(),
            Action::FwDefault { policy } => match policy {
                Policy::Allow => "Allow incoming connections by default".into(),
                Policy::Deny => "Block incoming connections by default".into(),
                Policy::Reject => "Reject incoming connections by default".into(),
            },
            Action::FwAdd { rule } => rule.summary(),
            Action::FwDelete { rule } => format!("Remove rule: {}", rule.summary()),
            Action::ShareOn { share } => format!(
                "Share the internet connection of {} with {}{}",
                share.uplink,
                share.lan,
                if share.dhcp { " (with DHCP)" } else { "" }
            ),
            Action::ShareOff => "Stop internet sharing".into(),
            Action::ForwardAdd { fwd } => fwd.summary(),
            Action::ForwardDelete { fwd } => format!("Remove port forward: {}", fwd.summary()),
            Action::AgentUpdate { build, .. } => format!("Update the agent to build {build}"),
        }
    }
}
