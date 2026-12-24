//! Turn an action plus the host context into an exact, reviewable plan: the program
//! invocations (argument vectors, never shell strings) and files to write, what to snapshot
//! first, and how to roll back. The hub renders it as a preview; the agent renders it again
//! from its live context and runs it only if both match (`fingerprint`).
use super::ctx::{Backend, HostCtx, Managed};
use super::guard;
use super::nft;
use super::types::{Action, Cidr, Forward, Msg, Policy, Proto, Refusal, Share};
use super::ufw;
use core::fmt::Write as _;
use core::net::{IpAddr, Ipv4Addr};
use serde::{Deserialize, Serialize};

pub const UNIT_PATH: &str = "/etc/systemd/system/noc-net.service";
pub const UNIT_WANTS: &str = "/etc/systemd/system/multi-user.target.wants/noc-net.service";
pub const UNIT_NAME: &str = "noc-net.service";
pub const SYSCTL_PATH: &str = "/etc/sysctl.d/90-noc-forward.conf";
pub const DNSMASQ_DIR: &str = "/etc/dnsmasq.d";
/// ufw's state; restored on rollback.
pub const UFW_FILES: [&str; 4] = [
    "/etc/ufw/user.rules",
    "/etc/ufw/user6.rules",
    "/etc/ufw/ufw.conf",
    "/etc/default/ufw",
];

pub fn state_path(dir: &str) -> String {
    format!("{}/state.json", dir.trim_end_matches('/'))
}
pub fn nft_path(dir: &str) -> String {
    format!("{}/noc.nft", dir.trim_end_matches('/'))
}
pub fn dnsmasq_path(lan: &str) -> String {
    format!("{DNSMASQ_DIR}/noc-{lan}.conf")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum Step {
    /// Run a program (no shell). `check`: a non-zero exit fails the plan.
    Run {
        argv: Vec<String>,
        check: bool,
    },
    /// Run a program with `input` on stdin.
    Input {
        argv: Vec<String>,
        input: String,
    },
    Write {
        path: String,
        content: String,
        mode: u32,
    },
    Remove {
        path: String,
    },
}

fn run(argv: &[&str]) -> Step {
    Step::Run {
        argv: argv.iter().map(|s| s.to_string()).collect(),
        check: true,
    }
}
fn run_v(argv: Vec<String>) -> Step {
    Step::Run { argv, check: true }
}
fn try_run(argv: &[&str]) -> Step {
    Step::Run {
        argv: argv.iter().map(|s| s.to_string()).collect(),
        check: false,
    }
}

fn shell_word(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_./:=,-+@".contains(&c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

impl Step {
    /// One display line (file contents are shown separately).
    pub fn line(&self) -> String {
        match self {
            Step::Run { argv, .. } => argv
                .iter()
                .map(|a| shell_word(a))
                .collect::<Vec<_>>()
                .join(" "),
            Step::Input { argv, .. } => format!(
                "{} < (script)",
                argv.iter()
                    .map(|a| shell_word(a))
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            Step::Write { path, .. } => format!("write {path}"),
            Step::Remove { path } => format!("remove {path}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Plan {
    pub summary: String,
    pub steps: Vec<Step>,
    /// Run (best effort) after the snapshot files are restored.
    pub rollback: Vec<Step>,
    /// Files saved before running and restored on rollback (missing ones are removed).
    pub snapshot: Vec<String>,
    /// The resulting rule(s), as the firewall will hold them.
    pub rules: Vec<String>,
    pub notes: Vec<Msg>,
    /// New managed state to save to `state.json` (only for actions that change it).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed: Option<Managed>,
    /// The action that undoes this one, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub undo: Option<Action>,
    /// Plan identity: the agent runs a job only if its own plan has the same fingerprint.
    pub fingerprint: String,
}

/// FNV-1a over every step, field by field (stable across builds and versions).
pub fn fingerprint(steps: &[Step]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |s: &str| {
        for b in s.bytes().chain([0u8]) {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for s in steps {
        match s {
            Step::Run { argv, check } => {
                eat("run");
                eat(if *check { "1" } else { "0" });
                argv.iter().for_each(|a| eat(a));
            }
            Step::Input { argv, input } => {
                eat("input");
                argv.iter().for_each(|a| eat(a));
                eat(input);
            }
            Step::Write {
                path,
                content,
                mode,
            } => {
                eat("write");
                eat(path);
                eat(content);
                eat(&mode.to_string());
            }
            Step::Remove { path } => {
                eat("remove");
                eat(path);
            }
        }
    }
    format!("{h:016x}")
}

/// The action that reverses `a` on a host in state `ctx` (before `a` runs).
pub fn inverse(a: &Action, ctx: &HostCtx) -> Option<Action> {
    Some(match a {
        Action::FwEnable if !ctx.active() => Action::FwDisable,
        Action::FwDisable if ctx.active() => Action::FwEnable,
        Action::FwDefault { policy } if *policy != ctx.policy() => Action::FwDefault {
            policy: ctx.policy(),
        },
        Action::FwAdd { rule } => Action::FwDelete { rule: rule.clone() },
        Action::FwDelete { rule } => Action::FwAdd {
            rule: ctx
                .rules()
                .iter()
                .find(|r| r.key() == rule.key())
                .cloned()
                .unwrap_or_else(|| rule.clone()),
        },
        Action::ShareOn { .. } => match &ctx.managed.share {
            Some(prev) => Action::ShareOn {
                share: prev.clone(),
            },
            None => Action::ShareOff,
        },
        Action::ShareOff => Action::ShareOn {
            share: ctx.managed.share.clone()?,
        },
        Action::ForwardAdd { fwd } => Action::ForwardDelete { fwd: fwd.clone() },
        Action::ForwardDelete { fwd } => Action::ForwardAdd { fwd: fwd.clone() },
        _ => return None,
    })
}

/// Check `a` against `ctx` and build its plan.
pub fn plan(a: &Action, ctx: &HostCtx) -> Result<Plan, Refusal> {
    guard::check(a, ctx)?;
    let mut p = Plan {
        summary: a.summary(),
        undo: inverse(a, ctx),
        ..Default::default()
    };
    let ufw_fw = ctx.backend == Backend::Ufw;
    match a {
        Action::FwEnable
        | Action::FwDisable
        | Action::FwDefault { .. }
        | Action::FwAdd { .. }
        | Action::FwDelete { .. }
            if ufw_fw =>
        {
            ufw_plan(a, ctx, &mut p);
        }
        _ => managed_plan(a, ctx, &mut p)?,
    }
    let mut seen = std::collections::BTreeSet::new();
    for s in &p.steps {
        if let Step::Write { path, .. } | Step::Remove { path } = s
            && seen.insert(path.clone())
        {
            p.snapshot.push(path.clone());
        }
    }
    if p.managed.is_some() && seen.insert(state_path(&ctx.dir)) {
        p.snapshot.push(state_path(&ctx.dir));
    }
    p.fingerprint = fingerprint(&p.steps);
    Ok(p)
}

fn ufw_rollback(ctx: &HostCtx, p: &mut Plan) {
    for f in UFW_FILES {
        if !p.snapshot.iter().any(|s| s == f) {
            p.snapshot.push(f.to_string());
        }
    }
    let b = ctx.bins.ufw.as_str();
    if !p
        .rollback
        .iter()
        .any(|s| matches!(s, Step::Run { argv, .. } if argv.first().is_some_and(|x| x == b)))
    {
        p.rollback.push(if ctx.fw_active {
            try_run(&[b, "--force", "enable"])
        } else {
            try_run(&[b, "disable"])
        });
    }
}

fn ufw_plan(a: &Action, ctx: &HostCtx, p: &mut Plan) {
    let b = ctx.bins.ufw.as_str();
    let step = match a {
        Action::FwEnable => run(&[b, "--force", "enable"]),
        Action::FwDisable => run(&[b, "disable"]),
        Action::FwDefault { policy } => run(&[b, "default", policy.as_str(), "incoming"]),
        Action::FwAdd { rule } => {
            let prepend =
                rule.verdict.blocks() && !(ctx.ufw_rules.is_empty() && ctx.ufw_other.is_empty());
            let argv = ufw::add_argv(b, rule, prepend);
            p.rules.push(format!("ufw {}", ufw::spec_line(rule)));
            run_v(argv)
        }
        Action::FwDelete { rule } => run_v(ufw::delete_argv(b, rule)),
        _ => return,
    };
    p.steps.push(step);
    ufw_rollback(ctx, p);
}

/// LAN address for sharing: the one asked for, else the interface's first IPv4.
fn lan_addr(share: &Share, ctx: &HostCtx) -> Option<Cidr> {
    share.addr.or_else(|| {
        ctx.iface(share.lan.as_str())
            .and_then(|i| i.v4_cidrs().into_iter().next())
    })
}

fn mask(prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    })
}

/// dnsmasq config for DHCP on the shared LAN: the upper half of the network, skipping our
/// own address. `None` when the network is too small.
pub fn dnsmasq_conf(lan: &str, addr: Cidr) -> Option<String> {
    let IpAddr::V4(own) = addr.addr else {
        return None;
    };
    let (first, last) = addr.v4_hosts()?;
    let own_n = u32::from(own);
    let mut start = first + (last - first) / 2;
    if (start..=last).contains(&own_n) {
        start = own_n + 1;
    }
    if last < start || last - start < 3 {
        return None;
    }
    Some(format!(
        "# Managed by the NOC agent (internet sharing on {lan}).\n\
         interface={lan}\nbind-dynamic\n\
         dhcp-range={},{},{},12h\n\
         dhcp-option=option:router,{own}\n\
         dhcp-option=option:dns-server,{own}\n",
        Ipv4Addr::from(start),
        Ipv4Addr::from(last),
        mask(addr.prefix),
    ))
}

/// systemd unit that re-applies the managed state at boot.
pub fn unit(ctx: &HostCtx, m: &Managed) -> String {
    let mut s = String::from(
        "# Managed by the NOC agent: re-applies sharing, port forwards and the inet noc table.\n\
         [Unit]\nDescription=NOC network settings (sharing, port forwards, firewall table inet noc)\n\
         Wants=network-pre.target\nAfter=network-pre.target\nBefore=network.target\n\n\
         [Service]\nType=oneshot\nRemainAfterExit=yes\n",
    );
    if let (Some(sh), Some(a)) = (&m.share, m.share.as_ref().and_then(|s| s.addr)) {
        let _ = writeln!(
            s,
            "ExecStart=-{} addr replace {a} dev {}",
            ctx.bins.ip, sh.lan
        );
        let _ = writeln!(s, "ExecStart=-{} link set {} up", ctx.bins.ip, sh.lan);
    }
    let _ = writeln!(s, "ExecStart={} -f {}", ctx.bins.nft, nft_path(&ctx.dir));
    s.push_str("\n[Install]\nWantedBy=multi-user.target\n");
    s
}

fn ufw_route_share(b: &str, sh: &Share, add: bool) -> Vec<Step> {
    let mut v = vec![b.to_string(), "route".into()];
    if !add {
        v.push("delete".into());
    }
    v.extend(
        [
            "allow",
            "in",
            "on",
            sh.lan.as_str(),
            "out",
            "on",
            sh.uplink.as_str(),
        ]
        .map(String::from),
    );
    let mut out = vec![Step::Run {
        argv: v,
        check: add,
    }];
    if sh.dhcp {
        for (port, proto) in [("67", Some("udp")), ("53", None)] {
            let mut v = vec![b.to_string()];
            if !add {
                v.push("delete".into());
            }
            v.extend(
                [
                    "allow",
                    "in",
                    "on",
                    sh.lan.as_str(),
                    "to",
                    "any",
                    "port",
                    port,
                ]
                .map(String::from),
            );
            if let Some(pr) = proto {
                v.extend(["proto", pr].map(String::from));
            }
            out.push(Step::Run {
                argv: v,
                check: add,
            });
        }
    }
    out
}

fn ufw_route_fwd(b: &str, f: &Forward, add: bool) -> Step {
    let mut v = vec![b.to_string(), "route".into()];
    if !add {
        v.push("delete".into());
    }
    // ufw wants the interface clause first and `proto` last for route rules.
    v.extend([
        "allow".into(),
        "in".into(),
        "on".into(),
        f.iface.to_string(),
        "to".into(),
        f.to.to_string(),
        "port".into(),
        f.target_port().to_string(),
    ]);
    if f.proto != Proto::Any {
        v.extend(["proto".into(), f.proto.as_str().into()]);
    }
    Step::Run {
        argv: v,
        check: add,
    }
}

fn managed_plan(a: &Action, ctx: &HostCtx, p: &mut Plan) -> Result<(), Refusal> {
    let old = &ctx.managed;
    let mut new = old.clone();
    let bins = &ctx.bins;
    let ufw_routes = ctx.backend == Backend::Ufw && !bins.ufw.is_empty();
    let mut ufw_steps: Vec<Step> = Vec::new();
    let mut pre: Vec<Step> = Vec::new();
    let mut post: Vec<Step> = Vec::new();
    let mut rollback: Vec<Step> = Vec::new();
    match a {
        // `guard::check` refuses it; it never has a plan.
        Action::AgentUpdate { .. } => {}
        Action::FwEnable => new.fw.enabled = true,
        Action::FwDisable => new.fw.enabled = false,
        Action::FwDefault { policy } => new.fw.policy = *policy,
        Action::FwAdd { rule } => {
            new.fw.rules.push(rule.clone());
            p.rules = nft::rule_lines(rule);
        }
        Action::FwDelete { rule } => new.fw.rules.retain(|r| r.key() != rule.key()),
        Action::ShareOn { share } => {
            let addr = lan_addr(share, ctx).ok_or_else(|| {
                Msg::new("lan_no_addr", format!("{} has no IPv4 address", share.lan))
                    .with("iface", &share.lan)
            })?;
            if let Some(prev) = &old.share {
                pre.extend(undo_share(ctx, prev, Some(share), ufw_routes));
            }
            new.share = Some(share.clone());
            new.lan_addr = Some(addr);
            if let Some(ad) = share.addr {
                let ad = ad.to_string();
                pre.push(run(&[
                    &bins.ip,
                    "addr",
                    "replace",
                    &ad,
                    "dev",
                    share.lan.as_str(),
                ]));
                pre.push(run(&[&bins.ip, "link", "set", share.lan.as_str(), "up"]));
                if old.share.as_ref().and_then(|s| s.addr) != share.addr {
                    rollback.push(try_run(&[
                        &bins.ip,
                        "addr",
                        "del",
                        &ad,
                        "dev",
                        share.lan.as_str(),
                    ]));
                }
            }
            if share.dhcp {
                match (ctx.dnsmasq, dnsmasq_conf(share.lan.as_str(), addr)) {
                    (true, Some(conf)) => {
                        post.push(Step::Write {
                            path: dnsmasq_path(share.lan.as_str()),
                            content: conf,
                            mode: 0o644,
                        });
                        if !bins.systemctl.is_empty() {
                            post.push(run(&[&bins.systemctl, "restart", "dnsmasq"]));
                            rollback.push(try_run(&[&bins.systemctl, "restart", "dnsmasq"]));
                        }
                    }
                    (false, _) => p.notes.push(Msg::new(
                        "dhcp_skipped",
                        "dnsmasq is not installed: DHCP skipped; give LAN devices a static address",
                    )),
                    (true, None) => p.notes.push(Msg::new(
                        "dhcp_small",
                        "The LAN network is too small for a DHCP range: DHCP skipped",
                    )),
                }
            }
            if ufw_routes {
                ufw_steps.extend(ufw_route_share(&bins.ufw, share, true));
            }
            p.rules.push(format!(
                "oifname \"{}\" ip saddr {} masquerade",
                share.uplink,
                addr.network()
            ));
        }
        Action::ShareOff => {
            if let Some(prev) = &old.share {
                pre.extend(undo_share(ctx, prev, None, ufw_routes));
                if let Some(ad) = prev.addr {
                    let ad = ad.to_string();
                    post.push(try_run(&[
                        &bins.ip,
                        "addr",
                        "del",
                        &ad,
                        "dev",
                        prev.lan.as_str(),
                    ]));
                    rollback.push(try_run(&[
                        &bins.ip,
                        "addr",
                        "replace",
                        &ad,
                        "dev",
                        prev.lan.as_str(),
                    ]));
                }
            }
            new.share = None;
            new.lan_addr = None;
        }
        Action::ForwardAdd { fwd } => {
            new.forwards.push(fwd.clone());
            if ufw_routes {
                ufw_steps.push(ufw_route_fwd(&bins.ufw, fwd, true));
            }
            if new.share.is_none() {
                p.notes.push(Msg::new(
                    "fwd_needs_route",
                    "The target must use this host as its gateway (true when it is on a LAN shared from here)",
                ));
            }
        }
        Action::ForwardDelete { fwd } => {
            new.forwards.retain(|f| f != fwd);
            if ufw_routes {
                ufw_steps.push(ufw_route_fwd(&bins.ufw, fwd, false));
            }
        }
    }
    let script = nft::render(&new);
    let path = nft_path(&ctx.dir);
    p.steps.extend(pre);
    p.steps.push(Step::Write {
        path: path.clone(),
        content: script,
        mode: 0o600,
    });
    p.steps.push(run(&[&bins.nft, "-f", &path]));
    rollback.insert(
        0,
        Step::Input {
            argv: vec![bins.nft.clone(), "-f".into(), "-".into()],
            input: nft::render(old),
        },
    );
    // Forwarding between interfaces.
    if new.needs_forwarding() {
        p.steps.push(Step::Write {
            path: SYSCTL_PATH.into(),
            content: "# Managed by the NOC agent (internet sharing / port forwards).\nnet.ipv4.ip_forward = 1\n".into(),
            mode: 0o644,
        });
        if !ctx.ip_forward {
            p.steps
                .push(run(&[&bins.sysctl, "-w", "net.ipv4.ip_forward=1"]));
            rollback.push(try_run(&[&bins.sysctl, "-w", "net.ipv4.ip_forward=0"]));
        }
    } else if old.needs_forwarding() {
        p.steps.push(Step::Remove {
            path: SYSCTL_PATH.into(),
        });
        p.notes.push(Msg::new(
            "forward_left_on",
            "IP forwarding stays on until the next reboot (other software may rely on it)",
        ));
    }
    p.steps.extend(post);
    // Persistence across reboots.
    if bins.systemctl.is_empty() {
        p.notes.push(Msg::new(
            "not_persisted",
            "No systemd here: the change is lost at reboot",
        ));
    } else if !new.is_empty() {
        p.steps.push(Step::Write {
            path: UNIT_PATH.into(),
            content: unit(ctx, &new),
            mode: 0o644,
        });
        p.steps.push(run(&[&bins.systemctl, "daemon-reload"]));
        p.steps.push(run(&[&bins.systemctl, "enable", UNIT_NAME]));
        rollback.push(try_run(&[&bins.systemctl, "daemon-reload"]));
        if !ctx.unit_present {
            rollback.push(Step::Remove {
                path: UNIT_WANTS.into(),
            });
        }
    } else if ctx.unit_present {
        p.steps
            .push(try_run(&[&bins.systemctl, "disable", UNIT_NAME]));
        p.steps.push(Step::Remove {
            path: UNIT_PATH.into(),
        });
        p.steps.push(run(&[&bins.systemctl, "daemon-reload"]));
        rollback.push(try_run(&[&bins.systemctl, "daemon-reload"]));
        rollback.push(try_run(&[&bins.systemctl, "enable", UNIT_NAME]));
    }
    let touched_ufw = !ufw_steps.is_empty();
    p.steps.extend(ufw_steps);
    p.rollback = rollback;
    if touched_ufw {
        ufw_rollback(ctx, p);
    }
    if p.rules.is_empty()
        && let Action::ForwardAdd { fwd } = a
    {
        p.rules = nft_fwd_line(fwd);
    }
    if matches!(a, Action::FwEnable | Action::FwDefault { .. }) && new.fw.policy != Policy::Allow {
        p.rules.push(format!(
            "policy {}",
            if new.fw.policy == Policy::Reject {
                "reject"
            } else {
                "drop"
            }
        ));
    }
    p.managed = Some(new);
    Ok(())
}

fn nft_fwd_line(f: &Forward) -> Vec<String> {
    let rendered = nft::render(&Managed {
        forwards: vec![f.clone()],
        ..Default::default()
    });
    rendered
        .lines()
        .map(str::trim)
        .filter(|l| l.contains("dnat ip to"))
        .map(String::from)
        .collect()
}

/// Steps that tear down the side effects of the share `prev` before it is replaced by
/// `next` (or removed when `next` is `None`).
fn undo_share(ctx: &HostCtx, prev: &Share, next: Option<&Share>, ufw_routes: bool) -> Vec<Step> {
    let mut v = Vec::new();
    if next == Some(prev) {
        return v;
    }
    if prev.dhcp && next.is_none_or(|n| n.lan != prev.lan || !n.dhcp) {
        v.push(Step::Remove {
            path: dnsmasq_path(prev.lan.as_str()),
        });
        if ctx.dnsmasq && !ctx.bins.systemctl.is_empty() {
            v.push(try_run(&[&ctx.bins.systemctl, "restart", "dnsmasq"]));
        }
    }
    if ufw_routes {
        v.extend(ufw_route_share(&ctx.bins.ufw, prev, false));
    }
    v
}
