//! What an agent reports about its host for actions: which groups are enabled, the firewall
//! backend, interfaces, SSH ports, and the NOC-managed network state. The hub uses it to
//! preview a plan; the agent re-reads it right before running one.
use super::types::{Cidr, Forward, Group, Msg, Policy, Rule, Share};
use serde::{Deserialize, Serialize};

/// Firewall tool the agent drives for firewall actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    /// `ufw` is installed: rules go through it (it persists them itself).
    Ufw,
    /// No ufw, but `nft`: rules live in the agent's own `inet noc` table.
    Nft,
    #[default]
    None,
}

#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct IfaceInfo {
    pub name: String,
    /// IPv4 addresses with prefix (`192.168.1.10/24`).
    pub v4: Vec<String>,
    pub up: bool,
}

impl IfaceInfo {
    pub fn v4_cidrs(&self) -> Vec<Cidr> {
        self.v4
            .iter()
            .filter_map(|s| s.parse::<Cidr>().ok())
            .filter(|c| c.is_v4())
            .collect()
    }
}

/// Firewall settings of the `inet noc` table (nft backend only).
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NftFw {
    pub enabled: bool,
    pub policy: Policy,
    pub rules: Vec<Rule>,
}

/// Network state owned by the agent (`<actions dir>/state.json`), rendered into the
/// `inet noc` nftables table.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Managed {
    pub fw: NftFw,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub share: Option<Share>,
    /// LAN address of the shared interface (`192.168.50.1/24`), fixed when sharing starts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lan_addr: Option<Cidr>,
    pub forwards: Vec<Forward>,
}

impl Managed {
    pub fn is_empty(&self) -> bool {
        !self.fw.enabled
            && self.fw.rules.is_empty()
            && self.share.is_none()
            && self.forwards.is_empty()
    }
    /// Routing between interfaces is needed (sharing or a port forward).
    pub fn needs_forwarding(&self) -> bool {
        self.share.is_some() || !self.forwards.is_empty()
    }
}

/// Absolute paths of the programs a plan runs (empty when not installed).
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Bins {
    pub ufw: String,
    pub nft: String,
    pub ip: String,
    pub sysctl: String,
    pub systemctl: String,
    pub dnsmasq: String,
}

/// Whether this agent can be updated from the dashboard. Kept apart from `groups` so a hub
/// that does not know the `update` group still understands the rest of the context.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct UpdateCtx {
    /// The `update` group is enabled on the host.
    pub enabled: bool,
    /// Everything local is in place (opt-in, pinned key, writable folder, platform).
    pub ready: bool,
    /// Why it is not ready, and what to do.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<Msg>,
    /// Go-style names, as in `noc-<os>-<arch>`.
    pub os: String,
    pub arch: String,
    /// The running build and its commit time (unix ms).
    pub build: String,
    pub built: i64,
    /// Ids of the pinned release keys.
    pub keys: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HostCtx {
    /// `linux`, `macos`, `windows`.
    pub os: String,
    /// This agent has an action backend for its platform.
    pub supported: bool,
    /// Groups enabled on the agent (opt-in).
    pub groups: Vec<Group>,
    /// Where the opt-in is read from, for the "how to enable" hint.
    pub allow_file: String,
    pub backend: Backend,
    /// The firewall currently filters incoming traffic.
    pub fw_active: bool,
    /// Current default incoming policy, when known.
    pub default_in: Option<Policy>,
    /// ufw rules the agent understood (`ufw show added`), in order.
    pub ufw_rules: Vec<Rule>,
    /// ufw rules shown read-only (interface rules, app profiles, routes, ...).
    pub ufw_other: Vec<String>,
    pub ifaces: Vec<IfaceInfo>,
    /// Interface of the default IPv4 route.
    pub uplink: String,
    /// Ports sshd listens on (22 when unknown).
    pub ssh_ports: Vec<u16>,
    /// The hub runs on this host (its port must stay reachable).
    pub hub_local: bool,
    pub hub_port: u16,
    pub managed: Managed,
    pub ip_forward: bool,
    /// The noc-net.service unit exists (sharing/forwards persist across reboots).
    pub unit_present: bool,
    /// `/etc/dnsmasq.d` exists and dnsmasq is installed.
    pub dnsmasq: bool,
    pub bins: Bins,
    /// Directory of `state.json` and `noc.nft`.
    pub dir: String,
    /// Absent from agents that cannot update themselves.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update: Option<UpdateCtx>,
}

impl HostCtx {
    pub fn iface(&self, name: &str) -> Option<&IfaceInfo> {
        self.ifaces.iter().find(|i| i.name == name)
    }
    pub fn enabled(&self, g: Group) -> bool {
        self.groups.contains(&g)
    }
    pub fn ssh_ports(&self) -> Vec<u16> {
        if self.ssh_ports.is_empty() {
            vec![22]
        } else {
            self.ssh_ports.clone()
        }
    }
    /// Firewall rules the active backend applies, in order.
    pub fn rules(&self) -> &[Rule] {
        match self.backend {
            Backend::Ufw => &self.ufw_rules,
            _ => &self.managed.fw.rules,
        }
    }
    pub fn policy(&self) -> Policy {
        match self.backend {
            Backend::Nft => self.managed.fw.policy,
            _ => self.default_in.unwrap_or(Policy::Deny),
        }
    }
    pub fn active(&self) -> bool {
        match self.backend {
            Backend::Nft => self.managed.fw.enabled,
            _ => self.fw_active,
        }
    }
}
