//! Anti-lockout decisions: refuse actions that would obviously cut the host off (SSH, the hub)
//! or that do not fit the host, before anything runs. The agent additionally rolls back any
//! change after which it cannot reach the hub (see `noc-agent` actions).
use super::ctx::{Backend, HostCtx};
use super::types::{Action, Msg, Policy, Proto, Refusal, Rule};

/// Firewall as it would be after `a`: (filters incoming, default policy, rules in order).
pub fn fw_after(a: &Action, ctx: &HostCtx) -> (bool, Policy, Vec<Rule>) {
    let (mut on, mut pol, mut rules) = (ctx.active(), ctx.policy(), ctx.rules().to_vec());
    match a {
        Action::FwEnable => on = true,
        Action::FwDisable => on = false,
        Action::FwDefault { policy } => pol = *policy,
        Action::FwAdd { rule } => {
            if rule.verdict.blocks() {
                rules.insert(0, rule.clone());
            } else {
                rules.push(rule.clone());
            }
        }
        Action::FwDelete { rule } => rules.retain(|r| r.key() != rule.key()),
        _ => {}
    }
    (on, pol, rules)
}

/// Whether TCP `port` stays reachable from anywhere it is allowed today: no block rule
/// from anywhere for it, and (under a non-allow policy) an allow/limit rule for it.
fn reachable(port: u16, pol: Policy, rules: &[Rule]) -> bool {
    let blocked = rules
        .iter()
        .any(|r| r.verdict.blocks() && r.from.is_none() && r.covers_tcp(port));
    let allowed = pol == Policy::Allow
        || rules
            .iter()
            .any(|r| !r.verdict.blocks() && r.covers_tcp(port));
    !blocked && allowed
}

fn need(code: &str, msg: String, port: u16) -> Refusal {
    Msg::new(code, msg).with("port", port)
}

/// Checks that need the host context. `Ok` means the plan may be built and run.
pub fn check(a: &Action, ctx: &HostCtx) -> Result<(), Refusal> {
    if let Action::AgentUpdate { .. } = a {
        return Err(Msg::new(
            "not_a_plan",
            "Agent updates are started from the Access page, not as a configuration change",
        ));
    }
    a.validate()?;
    if !ctx.supported {
        return Err(Msg::new(
            "unsupported",
            format!("Actions are not supported on {} yet", ctx.os),
        )
        .with("os", &ctx.os));
    }
    if !ctx.enabled(a.group()) {
        return Err(Msg::new(
            "group_off",
            format!(
                "'{}' actions are not enabled on this host",
                a.group().as_str()
            ),
        )
        .with("group", a.group().as_str()));
    }
    match a {
        Action::AgentUpdate { .. } => Ok(()),
        Action::FwEnable
        | Action::FwDisable
        | Action::FwDefault { .. }
        | Action::FwAdd { .. }
        | Action::FwDelete { .. } => check_fw(a, ctx),
        Action::ShareOn { share } => {
            nft_needed(ctx)?;
            for i in [&share.uplink, &share.lan] {
                if ctx.iface(i.as_str()).is_none() {
                    return Err(Msg::new(
                        "unknown_iface",
                        format!("No interface {i} on this host"),
                    )
                    .with("iface", i));
                }
            }
            if share.lan.as_str() == ctx.uplink {
                return Err(Msg::new(
                    "lan_is_uplink",
                    format!(
                        "{} carries the default route; pick the LAN-side interface",
                        share.lan
                    ),
                )
                .with("iface", &share.lan));
            }
            let lan = ctx
                .iface(share.lan.as_str())
                .map(|i| i.v4_cidrs())
                .unwrap_or_default();
            if lan.is_empty() && share.addr.is_none() {
                return Err(Msg::new(
                    "lan_no_addr",
                    format!(
                        "{} has no IPv4 address; give it one (e.g. 192.168.50.1/24)",
                        share.lan
                    ),
                )
                .with("iface", &share.lan));
            }
            if let Some(a) = share.addr
                && ctx.ifaces.iter().any(|i| {
                    i.name != share.lan.as_str()
                        && i.v4_cidrs().iter().any(|c| c.network().contains(a.addr))
                })
            {
                return Err(Msg::new(
                    "addr_clash",
                    format!("{a} overlaps a network another interface is on"),
                )
                .with("addr", a));
            }
            Ok(())
        }
        Action::ShareOff => {
            if ctx.managed.share.is_none() {
                return Err(Msg::new("missing", "Internet sharing is not on"));
            }
            Ok(())
        }
        Action::ForwardAdd { fwd } => {
            nft_needed(ctx)?;
            if ctx.iface(fwd.iface.as_str()).is_none() {
                return Err(Msg::new(
                    "unknown_iface",
                    format!("No interface {} on this host", fwd.iface),
                )
                .with("iface", &fwd.iface));
            }
            let tcp = fwd.proto != Proto::Udp;
            if tcp && ctx.ssh_ports().contains(&fwd.port) {
                return Err(need(
                    "fwd_ssh",
                    format!(
                        "Port {} is this host's SSH port; forwarding it would cut SSH off",
                        fwd.port
                    ),
                    fwd.port,
                ));
            }
            if tcp && ctx.hub_local && fwd.port == ctx.hub_port {
                return Err(need(
                    "fwd_hub",
                    format!("Port {} is the NOC hub's port on this host", fwd.port),
                    fwd.port,
                ));
            }
            if ctx.managed.forwards.iter().any(|f| f.same_slot(fwd)) {
                return Err(Msg::new("exists", "That port is already forwarded"));
            }
            Ok(())
        }
        Action::ForwardDelete { fwd } => {
            if !ctx.managed.forwards.contains(fwd) {
                return Err(Msg::new("missing", "No such port forward"));
            }
            Ok(())
        }
    }
}

fn nft_needed(ctx: &HostCtx) -> Result<(), Refusal> {
    if ctx.bins.nft.is_empty() {
        return Err(Msg::new(
            "no_nft",
            "nftables (nft) is not installed on this host",
        ));
    }
    Ok(())
}

fn check_fw(a: &Action, ctx: &HostCtx) -> Result<(), Refusal> {
    if ctx.backend == Backend::None {
        return Err(Msg::new(
            "no_firewall",
            "No firewall tool on this host (install ufw or nftables)",
        ));
    }
    match a {
        Action::FwAdd { rule } if ctx.rules().iter().any(|r| r.key() == rule.key()) => {
            return Err(Msg::new("exists", "That rule already exists"));
        }
        Action::FwDelete { rule } if !ctx.rules().iter().any(|r| r.key() == rule.key()) => {
            return Err(Msg::new("missing", "No such rule"));
        }
        _ => {}
    }
    if let Action::FwAdd { rule } = a
        && rule.verdict.blocks()
        && rule.from.is_none()
    {
        for p in ctx.ssh_ports() {
            if rule.covers_tcp(p) {
                return Err(need(
                    "deny_ssh",
                    format!("Blocking port {p} from anywhere would cut SSH off"),
                    p,
                ));
            }
        }
        if ctx.hub_local && rule.covers_tcp(ctx.hub_port) {
            return Err(need(
                "deny_hub",
                format!("Port {} is the NOC hub's port on this host", ctx.hub_port),
                ctx.hub_port,
            ));
        }
    }
    // Only a change that makes a reachable port unreachable is refused: if SSH is already
    // filtered (e.g. reachable through an interface rule this model does not show), other
    // edits stay possible.
    let open_now = |p: u16| !ctx.active() || reachable(p, ctx.policy(), ctx.rules());
    let (on, pol, rules) = fw_after(a, ctx);
    if !on {
        return Ok(());
    }
    for p in ctx.ssh_ports() {
        if open_now(p) && !reachable(p, pol, &rules) {
            return Err(need(
                "ssh_needed",
                format!("SSH ({p}/tcp) would be blocked: allow it first"),
                p,
            ));
        }
    }
    if ctx.hub_local && open_now(ctx.hub_port) && !reachable(ctx.hub_port, pol, &rules) {
        return Err(need(
            "hub_needed",
            format!(
                "The NOC hub port ({}/tcp) would be blocked: allow it first",
                ctx.hub_port
            ),
            ctx.hub_port,
        ));
    }
    Ok(())
}

/// Ports that must stay reachable (SSH, and the hub's when it runs here) but are not, given
/// the firewall in `ctx`. The agent checks this again after applying a change.
pub fn blocked_ports(ctx: &HostCtx) -> Vec<u16> {
    if !ctx.active() {
        return Vec::new();
    }
    let mut ports = ctx.ssh_ports();
    if ctx.hub_local {
        ports.push(ctx.hub_port);
    }
    ports
        .into_iter()
        .filter(|p| !reachable(*p, ctx.policy(), ctx.rules()))
        .collect()
}
