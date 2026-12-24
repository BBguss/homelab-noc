//! Host actions: parameter validation, rule rendering (ufw argv, nft script), anti-lockout
//! decisions and plans.
use noc_domain::action::plan::{self, Step};
use noc_domain::action::*;

fn rule(j: &str) -> Rule {
    serde_json::from_str(j).unwrap()
}

fn ctx(backend: Backend) -> HostCtx {
    HostCtx {
        os: "linux".into(),
        supported: true,
        groups: vec![Group::Firewall, Group::Sharing],
        backend,
        ifaces: vec![
            IfaceInfo {
                name: "eth0".into(),
                v4: vec!["192.0.2.10/24".into()],
                up: true,
            },
            IfaceInfo {
                name: "eth1".into(),
                v4: vec![],
                up: true,
            },
            IfaceInfo {
                name: "lan0".into(),
                v4: vec!["192.168.50.1/24".into()],
                up: true,
            },
        ],
        uplink: "eth0".into(),
        ssh_ports: vec![22],
        hub_port: 5195,
        bins: Bins {
            ufw: "/usr/sbin/ufw".into(),
            nft: "/usr/sbin/nft".into(),
            ip: "/usr/sbin/ip".into(),
            sysctl: "/usr/sbin/sysctl".into(),
            systemctl: "/usr/bin/systemctl".into(),
            dnsmasq: String::new(),
        },
        dir: "/etc/noc/actions".into(),
        ..Default::default()
    }
}

fn argvs(p: &Plan) -> Vec<String> {
    p.steps
        .iter()
        .filter(|s| matches!(s, Step::Run { .. }))
        .map(Step::line)
        .collect()
}

fn refused(a: &Action, c: &HostCtx) -> String {
    plan::plan(a, c).expect_err("should be refused").code
}

// ---- validation -------------------------------------------------------------------------

#[test]
fn values_parse_strictly() {
    assert_eq!("22".parse::<Ports>().unwrap(), Ports::one(22));
    assert_eq!(
        "6000:6007".parse::<Ports>().unwrap().to_string(),
        "6000:6007"
    );
    assert_eq!("6000-6007".parse::<Ports>().unwrap().nft(), "6000-6007");
    for bad in ["", "0", "65536", "22;", "-1", "7:3", "1 2", "22/tcp", "+5"] {
        assert!(bad.parse::<Ports>().is_err(), "{bad}");
    }
    assert_eq!(
        "10.0.0.0/8".parse::<Cidr>().unwrap().to_string(),
        "10.0.0.0/8"
    );
    assert_eq!("10.0.0.5".parse::<Cidr>().unwrap().to_string(), "10.0.0.5");
    assert_eq!("fd00::/8".parse::<Cidr>().unwrap().to_string(), "fd00::/8");
    for bad in [
        "",
        "10.0.0.0/33",
        "10.0.0.0/",
        "any",
        "10.0.0.0/8 ",
        "1.2.3.4/+8",
        "-x",
        "fe80::1%eth0",
    ] {
        assert!(bad.parse::<Cidr>().is_err(), "{bad}");
    }
    let c: Cidr = "192.168.1.7/24".parse().unwrap();
    assert!(!c.is_network());
    assert_eq!(c.network().to_string(), "192.168.1.0/24");
    assert!(c.contains("192.168.1.200".parse().unwrap()));
    assert!(!c.contains("192.168.2.1".parse().unwrap()));
    assert!(
        "0.0.0.0/0"
            .parse::<Cidr>()
            .unwrap()
            .contains("8.8.8.8".parse().unwrap())
    );
    for ok in [
        "eth0",
        "wlp3s0",
        "br-1a2b",
        "enp0s31f6",
        "tailscale0",
        "eth0.100",
    ] {
        assert!(ok.parse::<Iface>().is_ok(), "{ok}");
    }
    for bad in [
        "",
        "-eth0",
        "eth 0",
        "eth0;rm",
        "a/b",
        "averyveryverylong0",
        "$(x)",
    ] {
        assert!(bad.parse::<Iface>().is_err(), "{bad}");
    }
}

#[test]
fn json_rejects_unknown_fields_and_bad_values() {
    for bad in [
        r#"{"kind":"fw_add","rule":{"verdict":"allow","ports":"22","extra":"x"}}"#,
        r#"{"kind":"fw_add","rule":{"verdict":"allow","ports":"22; rm -rf /"}}"#,
        r#"{"kind":"fw_add","rule":{"verdict":"accept","ports":"22"}}"#,
        r#"{"kind":"shell","cmd":"id"}"#,
        r#"{"kind":"share_on","share":{"uplink":"eth0","lan":"x y"}}"#,
        r#"{"kind":"forward_add","fwd":{"proto":"tcp","port":80,"iface":"eth0","to":"192.168.50.300"}}"#,
    ] {
        assert!(serde_json::from_str::<Action>(bad).is_err(), "{bad}");
    }
    let a: Action = serde_json::from_str(
        r#"{"kind":"fw_add","rule":{"verdict":"allow","proto":"tcp","ports":"22","from":"192.168.1.0/24"}}"#,
    )
    .unwrap();
    assert_eq!(a.group(), Group::Firewall);
    assert_eq!(a.summary(), "Allow SSH (22/tcp) from 192.168.1.0/24");
    let back = serde_json::to_string(&a).unwrap();
    assert_eq!(serde_json::from_str::<Action>(&back).unwrap(), a);
}

#[test]
fn rule_validation() {
    let code = |j: &str| rule(j).validate().err().map(|e| e.code);
    assert_eq!(
        code(r#"{"verdict":"allow"}"#).as_deref(),
        Some("rule_needs_target")
    );
    assert_eq!(
        code(r#"{"verdict":"allow","ports":"1:9"}"#).as_deref(),
        Some("range_needs_proto")
    );
    assert_eq!(
        code(r#"{"verdict":"limit","ports":"22"}"#).as_deref(),
        Some("limit_needs_tcp")
    );
    assert_eq!(
        code(r#"{"verdict":"deny","from":"10.1.2.3/8"}"#).as_deref(),
        Some("host_bits")
    );
    assert_eq!(
        code(r#"{"verdict":"allow","ports":"22","comment":"it's"}"#).as_deref(),
        Some("bad_comment")
    );
    assert_eq!(code(r#"{"verdict":"deny","from":"10.1.2.3"}"#), None);
    assert_eq!(
        code(r#"{"verdict":"allow","proto":"udp","ports":"60000:61000","comment":"mosh"}"#),
        None
    );
}

#[test]
fn group_lists() {
    assert_eq!(
        Group::parse_list("firewall, sharing\n").unwrap(),
        Group::ALL.to_vec()
    );
    assert_eq!(Group::parse_list("all").unwrap(), Group::ALL.to_vec());
    // Self-update must be asked for by name.
    assert!(!Group::parse_list("all").unwrap().contains(&Group::Update));
    assert_eq!(
        Group::parse_list("all,update").unwrap(),
        vec![Group::Firewall, Group::Sharing, Group::Update]
    );
    assert_eq!(Group::parse_list("# none\n").unwrap(), vec![]);
    assert_eq!(Group::parse_list("firewall,shell").unwrap_err(), "shell");
    assert_eq!(
        Group::parse_known("firewall\nshell"),
        (vec![Group::Firewall], vec!["shell".to_string()])
    );
}

// ---- rendering ----------------------------------------------------------------------------

#[test]
fn ufw_argv_and_parse_round_trip() {
    let cases = [
        (
            r#"{"verdict":"allow","proto":"tcp","ports":"22"}"#,
            "allow 22/tcp",
        ),
        (r#"{"verdict":"allow","ports":"53"}"#, "allow 53"),
        (
            r#"{"verdict":"allow","proto":"udp","ports":"6000:6007"}"#,
            "allow 6000:6007/udp",
        ),
        (
            r#"{"verdict":"deny","from":"203.0.113.0/24"}"#,
            "deny from 203.0.113.0/24",
        ),
        (
            r#"{"verdict":"allow","proto":"tcp","ports":"445","from":"192.168.1.0/24"}"#,
            "allow proto tcp from 192.168.1.0/24 to any port 445",
        ),
        (
            r#"{"verdict":"limit","proto":"tcp","ports":"2222"}"#,
            "limit 2222/tcp",
        ),
    ];
    for (j, want) in cases {
        let r = rule(j);
        assert_eq!(ufw::spec_line(&r), want);
        assert_eq!(
            ufw::add_argv("ufw", &r, false).join(" "),
            format!("ufw {want}")
        );
        assert_eq!(
            ufw::delete_argv("ufw", &r).join(" "),
            format!("ufw delete {want}")
        );
    }
    let r = rule(
        r#"{"verdict":"allow","proto":"tcp","ports":"445","from":"192.168.1.0/24","comment":"smb share"}"#,
    );
    let argv = ufw::add_argv("ufw", &r, true);
    assert_eq!(argv[1], "prepend");
    assert_eq!(
        argv.last().unwrap(),
        "smb share",
        "comment is one argument, unquoted"
    );
}

#[test]
fn ufw_show_added_parses_real_output() {
    // Captured from ufw 0.36.2.
    let out = "Added user rules (see 'ufw status' for running firewall):
ufw deny from 198.51.100.7 to any port 23 proto tcp
ufw deny from 203.0.113.0/24
ufw allow 22/tcp
ufw allow from 192.168.1.0/24 to any port 445 proto tcp comment 'smb share'
ufw allow from 10.0.0.0/8
ufw allow 6000:6007/udp
ufw limit 2222/tcp
ufw allow in on eth0 to any port 80
ufw route allow in on eth1 out on eth0
ufw allow OpenSSH
";
    let (rules, other) = ufw::parse_added(out);
    assert_eq!(
        other,
        vec![
            "allow in on eth0 to any port 80",
            "route allow in on eth1 out on eth0",
            "allow OpenSSH"
        ]
    );
    let lines: Vec<String> = rules.iter().map(ufw::spec_line).collect();
    assert_eq!(
        lines,
        vec![
            "deny proto tcp from 198.51.100.7 to any port 23",
            "deny from 203.0.113.0/24",
            "allow 22/tcp",
            "allow proto tcp from 192.168.1.0/24 to any port 445",
            "allow from 10.0.0.0/8",
            "allow 6000:6007/udp",
            "limit 2222/tcp",
        ]
    );
    assert_eq!(rules[3].comment, "smb share");
}

#[test]
fn nft_script_replaces_only_its_table() {
    let mut m = Managed::default();
    let empty = nft::render(&m);
    assert!(empty.contains("table inet noc\ndelete table inet noc\n"));
    assert!(!empty.contains("chain"));
    m.fw.enabled = true;
    m.fw.policy = Policy::Deny;
    m.fw.rules = vec![
        rule(r#"{"verdict":"allow","proto":"tcp","ports":"22"}"#),
        rule(r#"{"verdict":"deny","from":"203.0.113.0/24","comment":"bad net"}"#),
        rule(r#"{"verdict":"allow","ports":"53","from":"fd00::/8"}"#),
        rule(r#"{"verdict":"limit","proto":"tcp","ports":"2222"}"#),
    ];
    let s = nft::render(&m);
    assert!(s.contains("policy drop;"), "{s}");
    assert!(s.contains("ct state established,related accept"));
    let deny = s
        .find("ip saddr 203.0.113.0/24 drop comment \"bad net\"")
        .expect(&s);
    let limit = s
        .find("tcp dport 2222 ct state new limit rate over 6/minute")
        .expect(&s);
    let allow = s.find("tcp dport 22 accept").expect(&s);
    assert!(
        deny < limit && limit < allow,
        "blocks, then limits, then allows:\n{s}"
    );
    assert!(s.contains("ip6 saddr fd00::/8 meta l4proto { tcp, udp } th dport 53 accept"));
    assert!(!s.contains("chain postrouting"));
}

// ---- guard (anti-lockout) ---------------------------------------------------------------

#[test]
fn refuses_default_deny_without_ssh_allow() {
    let mut c = ctx(Backend::Ufw);
    c.default_in = Some(Policy::Deny);
    assert_eq!(refused(&Action::FwEnable, &c), "ssh_needed");
    c.ufw_rules = vec![rule(
        r#"{"verdict":"allow","proto":"tcp","ports":"22","from":"192.168.1.0/24"}"#,
    )];
    assert!(
        plan::plan(&Action::FwEnable, &c).is_ok(),
        "SSH allowed from the LAN is enough"
    );
    // A non-standard sshd port must be the one allowed.
    c.ssh_ports = vec![2222];
    assert_eq!(refused(&Action::FwEnable, &c), "ssh_needed");
    c.ssh_ports = vec![22];
    // ... and the hub's port when the hub runs here.
    c.hub_local = true;
    let e = plan::plan(&Action::FwEnable, &c).unwrap_err();
    assert_eq!(
        (e.code.as_str(), e.params["port"].as_str()),
        ("hub_needed", "5195")
    );
    // Policy allow: nothing to lock out.
    c.default_in = Some(Policy::Allow);
    assert!(plan::plan(&Action::FwEnable, &c).is_ok());
}

#[test]
fn refuses_switching_default_to_deny_and_deleting_the_ssh_rule() {
    let mut c = ctx(Backend::Ufw);
    c.fw_active = true;
    c.default_in = Some(Policy::Allow);
    let deny = Action::FwDefault {
        policy: Policy::Deny,
    };
    assert_eq!(refused(&deny, &c), "ssh_needed");
    let ssh = rule(r#"{"verdict":"limit","proto":"tcp","ports":"22"}"#);
    c.ufw_rules = vec![ssh.clone()];
    assert!(
        plan::plan(&deny, &c).is_ok(),
        "a rate-limited SSH is reachable"
    );
    c.default_in = Some(Policy::Deny);
    assert_eq!(
        refused(&Action::FwDelete { rule: ssh.clone() }, &c),
        "ssh_needed"
    );
    c.fw_active = false;
    assert!(
        plan::plan(&Action::FwDelete { rule: ssh }, &c).is_ok(),
        "firewall off: fine"
    );
}

#[test]
fn refuses_blocking_ssh_or_hub_from_anywhere() {
    let mut c = ctx(Backend::Nft);
    c.hub_local = true;
    let a = |j: &str| Action::FwAdd { rule: rule(j) };
    assert_eq!(
        refused(&a(r#"{"verdict":"deny","proto":"tcp","ports":"22"}"#), &c),
        "deny_ssh"
    );
    assert_eq!(
        refused(
            &a(r#"{"verdict":"deny","proto":"tcp","ports":"20:30"}"#),
            &c
        ),
        "deny_ssh"
    );
    assert_eq!(
        refused(&a(r#"{"verdict":"reject","ports":"5195"}"#), &c),
        "deny_hub"
    );
    // UDP 22 or a scoped source is not a lockout.
    assert!(plan::plan(&a(r#"{"verdict":"deny","proto":"udp","ports":"22"}"#), &c).is_ok());
    assert!(
        plan::plan(
            &a(r#"{"verdict":"deny","proto":"tcp","ports":"22","from":"203.0.113.0/24"}"#),
            &c
        )
        .is_ok()
    );
    // Duplicates and missing rules.
    c.managed.fw.rules = vec![rule(
        r#"{"verdict":"allow","proto":"tcp","ports":"80","comment":"web"}"#,
    )];
    assert_eq!(
        refused(&a(r#"{"verdict":"allow","proto":"tcp","ports":"80"}"#), &c),
        "exists"
    );
    assert_eq!(
        refused(
            &Action::FwDelete {
                rule: rule(r#"{"verdict":"allow","ports":"81"}"#)
            },
            &c
        ),
        "missing"
    );
}

#[test]
fn refuses_when_not_enabled_or_unsupported() {
    let mut c = ctx(Backend::Ufw);
    c.groups = vec![Group::Sharing];
    assert_eq!(refused(&Action::FwDisable, &c), "group_off");
    c.groups = vec![Group::Firewall];
    c.backend = Backend::None;
    assert_eq!(refused(&Action::FwDisable, &c), "no_firewall");
    c.supported = false;
    assert_eq!(refused(&Action::FwDisable, &c), "unsupported");
}

#[test]
fn sharing_guards() {
    let c = ctx(Backend::Nft);
    let share = |j: &str| Action::ShareOn {
        share: serde_json::from_str(j).unwrap(),
    };
    assert_eq!(
        refused(&share(r#"{"uplink":"eth0","lan":"eth0"}"#), &c),
        "same_iface"
    );
    assert_eq!(
        refused(&share(r#"{"uplink":"lan0","lan":"eth0"}"#), &c),
        "lan_is_uplink"
    );
    assert_eq!(
        refused(&share(r#"{"uplink":"eth0","lan":"wlan9"}"#), &c),
        "unknown_iface"
    );
    assert_eq!(
        refused(&share(r#"{"uplink":"eth0","lan":"eth1"}"#), &c),
        "lan_no_addr"
    );
    assert_eq!(
        refused(
            &share(r#"{"uplink":"eth0","lan":"eth1","addr":"192.168.50.9/24"}"#),
            &c
        ),
        "addr_clash"
    );
    assert_eq!(
        refused(
            &share(r#"{"uplink":"eth0","lan":"eth1","addr":"192.168.60.0/24"}"#),
            &c
        ),
        "bad_lan_addr"
    );
    assert!(
        plan::plan(
            &share(r#"{"uplink":"eth0","lan":"eth1","addr":"192.168.60.1/24"}"#),
            &c
        )
        .is_ok()
    );
    assert_eq!(refused(&Action::ShareOff, &c), "missing");
    let fwd = |j: &str| Action::ForwardAdd {
        fwd: serde_json::from_str(j).unwrap(),
    };
    assert_eq!(
        refused(
            &fwd(r#"{"proto":"tcp","port":22,"iface":"eth0","to":"192.168.50.20"}"#),
            &c
        ),
        "fwd_ssh"
    );
    assert!(
        plan::plan(
            &fwd(r#"{"proto":"udp","port":22,"iface":"eth0","to":"192.168.50.20"}"#),
            &c
        )
        .is_ok()
    );
    assert_eq!(
        refused(
            &fwd(r#"{"proto":"tcp","port":80,"iface":"eth0","to":"127.0.0.1"}"#),
            &c
        ),
        "bad_target"
    );
    let mut c2 = c.clone();
    c2.bins.nft.clear();
    assert_eq!(
        refused(
            &fwd(r#"{"proto":"tcp","port":80,"iface":"eth0","to":"192.168.50.20"}"#),
            &c2
        ),
        "no_nft"
    );
}

// ---- plans --------------------------------------------------------------------------------

#[test]
fn ufw_add_plan_is_one_argv_with_rollback() {
    let mut c = ctx(Backend::Ufw);
    c.fw_active = true;
    c.ufw_rules = vec![rule(r#"{"verdict":"allow","proto":"tcp","ports":"22"}"#)];
    let a = Action::FwAdd {
        rule: rule(r#"{"verdict":"deny","from":"203.0.113.0/24","comment":"scanner"}"#),
    };
    let p = plan::plan(&a, &c).unwrap();
    assert_eq!(
        argvs(&p),
        vec!["/usr/sbin/ufw prepend deny from 203.0.113.0/24 comment scanner"]
    );
    assert_eq!(p.rules, vec!["ufw deny from 203.0.113.0/24"]);
    assert!(p.snapshot.contains(&"/etc/ufw/user.rules".to_string()));
    assert_eq!(
        p.rollback.iter().map(Step::line).collect::<Vec<_>>(),
        vec!["/usr/sbin/ufw --force enable"]
    );
    assert_eq!(p.undo, Some(Action::FwDelete { rule: a_rule(&a) }));
    assert!(p.managed.is_none());
    assert_eq!(p.fingerprint.len(), 16);
    // Same input, same plan; different input, different fingerprint.
    assert_eq!(plan::plan(&a, &c).unwrap().fingerprint, p.fingerprint);
    c.ufw_rules.clear();
    let p2 = plan::plan(&a, &c).unwrap();
    assert_eq!(
        argvs(&p2),
        vec!["/usr/sbin/ufw deny from 203.0.113.0/24 comment scanner"]
    );
    assert_ne!(p2.fingerprint, p.fingerprint);
}

fn a_rule(a: &Action) -> Rule {
    match a {
        Action::FwAdd { rule } => rule.clone(),
        _ => unreachable!(),
    }
}

#[test]
fn share_plan_writes_nft_sysctl_unit_and_ufw_routes() {
    let mut c = ctx(Backend::Ufw);
    c.dnsmasq = true;
    let a = Action::ShareOn {
        share: serde_json::from_str(
            r#"{"uplink":"eth0","lan":"eth1","addr":"192.168.60.1/24","dhcp":true}"#,
        )
        .unwrap(),
    };
    let p = plan::plan(&a, &c).unwrap();
    let lines: Vec<String> = p.steps.iter().map(Step::line).collect();
    let want = [
        "/usr/sbin/ip addr replace 192.168.60.1/24 dev eth1",
        "/usr/sbin/ip link set eth1 up",
        "write /etc/noc/actions/noc.nft",
        "/usr/sbin/nft -f /etc/noc/actions/noc.nft",
        "write /etc/sysctl.d/90-noc-forward.conf",
        "/usr/sbin/sysctl -w net.ipv4.ip_forward=1",
        "write /etc/dnsmasq.d/noc-eth1.conf",
        "/usr/bin/systemctl restart dnsmasq",
        "write /etc/systemd/system/noc-net.service",
        "/usr/bin/systemctl daemon-reload",
        "/usr/bin/systemctl enable noc-net.service",
        "/usr/sbin/ufw route allow in on eth1 out on eth0",
        "/usr/sbin/ufw allow in on eth1 to any port 67 proto udp",
        "/usr/sbin/ufw allow in on eth1 to any port 53",
    ];
    assert_eq!(lines, want);
    let nft = match &p.steps[2] {
        Step::Write { content, .. } => content.clone(),
        _ => unreachable!(),
    };
    assert!(
        nft.contains("oifname \"eth0\" ip saddr 192.168.60.0/24 masquerade"),
        "{nft}"
    );
    assert!(
        nft.contains("iifname \"eth1\" oifname \"eth0\" accept"),
        "{nft}"
    );
    let conf = p.steps.iter().find_map(|s| match s {
        Step::Write { path, content, .. } if path.ends_with("noc-eth1.conf") => {
            Some(content.clone())
        }
        _ => None,
    });
    assert!(
        conf.unwrap()
            .contains("dhcp-range=192.168.60.127,192.168.60.254,255.255.255.0,12h")
    );
    // Rollback: old (empty) table back, forwarding off again, address removed, unit link gone.
    let rb: Vec<String> = p.rollback.iter().map(Step::line).collect();
    assert_eq!(rb[0], "/usr/sbin/nft -f - < (script)");
    assert!(
        rb.contains(&"/usr/sbin/sysctl -w net.ipv4.ip_forward=0".to_string()),
        "{rb:?}"
    );
    assert!(
        rb.contains(&"/usr/sbin/ip addr del 192.168.60.1/24 dev eth1".to_string()),
        "{rb:?}"
    );
    assert!(rb.contains(
        &"remove /etc/systemd/system/multi-user.target.wants/noc-net.service".to_string()
    ));
    assert!(rb.contains(&"/usr/sbin/ufw disable".to_string()));
    for f in [
        "/etc/noc/actions/noc.nft",
        "/etc/noc/actions/state.json",
        "/etc/ufw/user.rules",
        "/etc/systemd/system/noc-net.service",
    ] {
        assert!(p.snapshot.contains(&f.to_string()), "{f} not snapshotted");
    }
    let m = p.managed.clone().unwrap();
    assert_eq!(m.lan_addr.unwrap().to_string(), "192.168.60.1/24");
    assert_eq!(p.undo, Some(Action::ShareOff));
}

#[test]
fn share_without_dnsmasq_notes_and_off_cleans_up() {
    let mut c = ctx(Backend::Nft);
    let share: Share =
        serde_json::from_str(r#"{"uplink":"eth0","lan":"lan0","dhcp":true}"#).unwrap();
    let p = plan::plan(
        &Action::ShareOn {
            share: share.clone(),
        },
        &c,
    )
    .unwrap();
    assert_eq!(
        p.notes.iter().map(|n| n.code.as_str()).collect::<Vec<_>>(),
        vec!["dhcp_skipped"]
    );
    assert!(
        !argvs(&p).iter().any(|l| l.contains("ufw")),
        "nft backend: no ufw routes"
    );
    // Now on: turning it off removes forwarding config and the unit.
    c.managed = p.managed.unwrap();
    c.ip_forward = true;
    c.unit_present = true;
    let off = plan::plan(&Action::ShareOff, &c).unwrap();
    let lines: Vec<String> = off.steps.iter().map(Step::line).collect();
    assert!(
        lines.contains(&"remove /etc/sysctl.d/90-noc-forward.conf".into()),
        "{lines:?}"
    );
    assert!(
        lines.contains(&"/usr/bin/systemctl disable noc-net.service".into()),
        "{lines:?}"
    );
    assert!(
        lines.contains(&"remove /etc/systemd/system/noc-net.service".into()),
        "{lines:?}"
    );
    assert!(off.notes.iter().any(|n| n.code == "forward_left_on"));
    assert_eq!(off.undo, Some(Action::ShareOn { share }));
    let script = match &off
        .steps
        .iter()
        .find(|s| matches!(s, Step::Write { .. }))
        .unwrap()
    {
        Step::Write { content, .. } => content.clone(),
        _ => unreachable!(),
    };
    assert!(!script.contains("chain"), "table emptied:\n{script}");
}

#[test]
fn forward_plan_renders_dnat() {
    let c = ctx(Backend::Nft);
    let fwd: Forward = serde_json::from_str(
        r#"{"proto":"tcp","port":8080,"iface":"eth0","to":"192.168.50.20","to_port":80}"#,
    )
    .unwrap();
    let p = plan::plan(&Action::ForwardAdd { fwd: fwd.clone() }, &c).unwrap();
    assert_eq!(
        p.rules,
        vec!["iifname \"eth0\" tcp dport 8080 dnat ip to 192.168.50.20:80"]
    );
    assert_eq!(
        fwd.summary(),
        "Forward HTTP-alt (8080/tcp) on eth0 to 192.168.50.20:80"
    );
    assert!(p.notes.iter().any(|n| n.code == "fwd_needs_route"));
    assert_eq!(p.undo, Some(Action::ForwardDelete { fwd }));
}

#[test]
fn nft_firewall_plan_and_policy_line() {
    let mut c = ctx(Backend::Nft);
    c.managed.fw.rules = vec![rule(r#"{"verdict":"allow","proto":"tcp","ports":"22"}"#)];
    c.managed.fw.policy = Policy::Deny;
    let p = plan::plan(&Action::FwEnable, &c).unwrap();
    assert_eq!(p.rules, vec!["policy drop"]);
    assert!(p.managed.as_ref().unwrap().fw.enabled);
    assert_eq!(p.undo, Some(Action::FwDisable));
    let w = p.steps.iter().find_map(|s| match s {
        Step::Write { content, .. } => Some(content.clone()),
        _ => None,
    });
    assert!(
        w.unwrap()
            .contains("type filter hook input priority filter; policy drop;")
    );
}

#[test]
fn step_lines_quote_for_display() {
    let s = Step::Run {
        argv: vec![
            "ufw".into(),
            "allow".into(),
            "comment".into(),
            "my rule".into(),
        ],
        check: true,
    };
    assert_eq!(s.line(), "ufw allow comment 'my rule'");
}

#[test]
fn blocked_ports_after_the_fact() {
    let mut c = ctx(Backend::Ufw);
    assert!(guard::blocked_ports(&c).is_empty(), "firewall off");
    c.fw_active = true;
    c.default_in = Some(Policy::Deny);
    c.hub_local = true;
    assert_eq!(guard::blocked_ports(&c), vec![22, 5195]);
    c.ufw_rules = vec![
        rule(r#"{"verdict":"allow","proto":"tcp","ports":"22"}"#),
        rule(r#"{"verdict":"allow","ports":"5000:5999","proto":"tcp"}"#),
    ];
    assert!(guard::blocked_ports(&c).is_empty());
}

#[test]
fn ufw_forward_route_puts_proto_last() {
    // ufw 0.36 rejects `route allow proto tcp in on ...` ("Invalid interface clause").
    let c = ctx(Backend::Ufw);
    let fwd: Forward = serde_json::from_str(
        r#"{"proto":"tcp","port":8080,"iface":"eth0","to":"192.168.50.20","to_port":80}"#,
    )
    .unwrap();
    let p = plan::plan(&Action::ForwardAdd { fwd: fwd.clone() }, &c).unwrap();
    let route: Vec<String> = p
        .steps
        .iter()
        .filter(|s| s.line().contains(" route "))
        .map(|s| s.line())
        .collect();
    assert_eq!(
        route,
        vec!["/usr/sbin/ufw route allow in on eth0 to 192.168.50.20 port 80 proto tcp"]
    );
    let back = plan::plan(&Action::ForwardDelete { fwd }, &{
        let mut c2 = c.clone();
        c2.managed = p.managed.clone().unwrap();
        c2
    })
    .unwrap();
    assert!(back.steps.iter().any(|s| s.line()
        == "/usr/sbin/ufw route delete allow in on eth0 to 192.168.50.20 port 80 proto tcp"));
}

#[test]
fn agent_update_never_becomes_a_plan() {
    let a: Action =
        serde_json::from_str(r#"{"kind":"agent_update","build":"abc123def456","built":5}"#)
            .unwrap();
    assert_eq!(a.group(), Group::Update);
    let mut c = HostCtx {
        supported: true,
        ..Default::default()
    };
    for groups in [vec![], vec![Group::Update]] {
        c.groups = groups;
        assert_eq!(plan(&a, &c).unwrap_err().code, "not_a_plan");
    }
}
