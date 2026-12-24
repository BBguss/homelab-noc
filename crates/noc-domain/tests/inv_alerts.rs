//! Phase 3 alert rules over the host inventory.
use noc_domain::alert::{Alert, AlertInput, HostView, TransitionKind, evaluate, inv_alert_key};
use noc_domain::inv::*;
use noc_domain::model::Metrics;
use noc_domain::severity::Severity;
use std::collections::{BTreeMap, BTreeSet};

const NOW: i64 = 1_800_000_000_000;

fn metrics() -> Metrics {
    Metrics {
        def_iface: "eth0".into(),
        ..Default::default()
    }
}

fn run(
    active: &mut BTreeMap<String, Alert>,
    inv: Option<&Inventory>,
) -> Vec<(TransitionKind, String)> {
    let m = metrics();
    let input = AlertInput {
        hosts: vec![HostView {
            name: "h",
            last_seen_ms: NOW,
            metrics: Some(&m),
            state: None,
            inv,
        }],
        ignore_units: &BTreeSet::new(),
        ssh_brute: vec![],
        web_access: vec![],
        flaps: vec![],
        capacity: vec![],
        now_ms: NOW,
        ..Default::default()
    };
    let out = evaluate(active, &input);
    for a in active.values() {
        assert!(!a.code.is_empty(), "{} has no code", a.id);
    }
    out.into_iter().map(|t| (t.kind, t.alert.id)).collect()
}

fn ids(inv: &Inventory) -> BTreeMap<String, Severity> {
    let mut act = BTreeMap::new();
    run(&mut act, Some(inv));
    act.into_iter().map(|(k, a)| (k, a.sev)).collect()
}

fn ctr(name: &str, state: &str) -> Container {
    Container {
        name: name.into(),
        state: state.into(),
        cpu: -1.0,
        ..Default::default()
    }
}

#[test]
fn containers() {
    let mut oom = ctr("db", "exited");
    oom.exit_code = 137;
    oom.oom_killed = true;
    oom.finished = NOW - 3_600_000;
    let mut old = ctr("old", "exited");
    old.exit_code = 1;
    old.finished = NOW - 3 * 86_400_000;
    let mut clean = ctr("job", "exited");
    clean.finished = NOW - 60_000;
    let mut sick = ctr("web", "running");
    sick.health = "unhealthy".into();
    let mut full = ctr("media", "running");
    full.mem = 97;
    full.mem_limit = 100;
    let inv = Inventory {
        containers: Some(vec![
            ctr("loop", "restarting"),
            oom,
            old,
            clean,
            sick,
            full,
            ctr("ok", "running"),
        ]),
        ..Default::default()
    };
    let got = ids(&inv);
    assert_eq!(got.get("h/ctr-loop"), Some(&Severity::Crit));
    assert_eq!(got.get("h/ctr-db"), Some(&Severity::Crit));
    assert_eq!(got.get("h/ctr-web"), Some(&Severity::Warn));
    assert_eq!(got.get("h/ctr-media"), Some(&Severity::Warn));
    assert!(
        !got.contains_key("h/ctr-old"),
        "exited days ago is not news"
    );
    assert!(!got.contains_key("h/ctr-job"), "clean exit");
    assert!(!got.contains_key("h/ctr-ok"));
}

fn swarm(svc: &str, slot: &str, task: &str, state: &str, code: i64, ago_ms: i64) -> Container {
    let mut c = ctr(&format!("{svc}.{slot}.{task}"), state);
    c.group = svc.into();
    c.exit_code = code;
    if state == "exited" {
        c.finished = NOW - ago_ms;
    }
    c
}

const T1: &str = "u2k87qz0a5ghlh5d1ob4v2s9x";
const T2: &str = "kmhqwb2lp3c8d1n7r4t6y0e5j";

#[test]
fn swarm_task_history_after_reboot_is_not_an_alert() {
    let inv = Inventory {
        containers: Some(vec![
            swarm("rag-service-asvbaw", "1", T1, "exited", 255, 600_000),
            swarm("rag-service-asvbaw", "1", T2, "running", 0, 0),
            swarm(
                "portainer_agent",
                "xk3j9a8qv2m1n7b5c4d6e0f2g",
                T1,
                "exited",
                2,
                600_000,
            ),
            swarm(
                "portainer_agent",
                "xk3j9a8qv2m1n7b5c4d6e0f2g",
                T2,
                "running",
                0,
                0,
            ),
        ]),
        ..Default::default()
    };
    let got = ids(&inv);
    assert!(got.is_empty(), "{got:?}");
}

#[test]
fn swarm_slot_without_live_task_alerts_after_grace() {
    let mk = |ago| Inventory {
        containers: Some(vec![
            swarm("api", "1", T1, "exited", 1, ago),
            swarm("api", "2", T1, "exited", 255, 9_000_000),
            swarm("api", "2", T2, "running", 0, 0),
        ]),
        ..Default::default()
    };
    assert!(ids(&mk(60_000)).is_empty(), "inside the 2 min grace");
    let got = ids(&mk(300_000));
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got.get("h/ctr-svc-api.1"), Some(&Severity::Warn));
}

#[test]
fn swarm_parsing_uses_label_or_name() {
    let mut c = swarm("web", "3", T1, "exited", 1, 1);
    assert_eq!(c.swarm_slot(), Some(("web", "3")));
    c.group = String::new(); // old agent without group: not trusted
    assert_eq!(c.swarm_slot(), None);
    c.swarm_task = format!("web.3.{T1}");
    assert_eq!(c.swarm_slot(), Some(("web", "3")));
    assert_eq!(ctr("my.app.v1", "exited").swarm_slot(), None);
}

fn listen(proto: &str, port: u16, addr: &str) -> Listen {
    Listen {
        proto: proto.into(),
        port,
        addr: addr.into(),
        prog: "sshd".into(),
        pid: 1,
    }
}

#[test]
fn firewall_and_exposure() {
    let ufw_off = Firewall {
        kind: "ufw".into(),
        active: false,
        ..Default::default()
    };
    // Private addresses only: firewall off warns, nothing is "exposed to the internet".
    let lan = Inventory {
        firewall: Some(ufw_off.clone()),
        ports: vec![listen("tcp", 22, "0.0.0.0")],
        addrs: vec![IfAddr {
            iface: "eth0".into(),
            addr: "192.168.1.10/24".into(),
        }],
        ..Default::default()
    };
    let got = ids(&lan);
    assert_eq!(got.get("h/fw"), Some(&Severity::Warn));
    assert!(!got.contains_key("h/exposed"));

    // Public address + firewall off: wildcard listener is exposed, loopback one is not.
    let mut vps = lan.clone();
    vps.addrs.push(IfAddr {
        iface: "eth1".into(),
        addr: "203.0.113.7/24".into(),
    });
    vps.ports.push(listen("tcp", 5432, "127.0.0.1"));
    let mut act = BTreeMap::new();
    run(&mut act, Some(&vps));
    let a = &act["h/exposed"];
    assert_eq!(a.sev, Severity::Crit);
    assert!(a.title.starts_with("1 port"), "{}", a.title);
    assert!(
        a.detail.contains("22/tcp (sshd)") && !a.detail.contains("5432"),
        "{}",
        a.detail
    );

    // Firewall state unknown (collector denied): no exposure claim.
    let mut unknown = vps.clone();
    unknown.firewall = None;
    unknown.collectors.push(CollectorStatus {
        name: "firewall".into(),
        state: CollectorState::Denied,
        msg: String::new(),
        ..Default::default()
    });
    assert!(!ids(&unknown).contains_key("h/exposed"));
    // No firewall installed at all (absent): exposed.
    unknown.collectors[0].state = CollectorState::Absent;
    assert!(ids(&unknown).contains_key("h/exposed"));
    // A global IPv6 alone (e.g. a WARP tunnel) is not internet evidence.
    let mut v6 = lan.clone();
    v6.addrs.push(IfAddr {
        iface: "warp".into(),
        addr: "2001:db8::5/64".into(),
    });
    assert!(!ids(&v6).contains_key("h/exposed"));

    // Firewall on with deny default: only ports allowed from Anywhere count.
    let mut fw = Firewall {
        kind: "ufw".into(),
        active: true,
        default_in: "deny".into(),
        ..Default::default()
    };
    fw.rules.push(FwRule {
        to: "22/tcp".into(),
        action: "ALLOW IN".into(),
        from: "Anywhere".into(),
        v6: false,
    });
    fw.rules.push(FwRule {
        to: "80".into(),
        action: "ALLOW IN".into(),
        from: "192.168.1.0/24".into(),
        v6: false,
    });
    let mut ok = vps.clone();
    ok.firewall = Some(fw);
    ok.ports.push(listen("tcp", 80, "0.0.0.0"));
    let mut act = BTreeMap::new();
    run(&mut act, Some(&ok));
    assert!(!act.contains_key("h/fw"));
    let d = &act["h/exposed"].detail;
    assert!(d.contains("22/tcp") && !d.contains("80/tcp"), "{d}");
}

#[test]
fn public_ip_ranges() {
    use noc_domain::alert::public_ip;
    for p in ["203.0.113.7", "8.8.8.8/32", "2001:db8::1"] {
        assert!(public_ip(p), "{p}");
    }
    for p in [
        "10.0.0.1",
        "192.168.1.2/24",
        "172.16.0.1",
        "100.64.1.1",
        "127.0.0.1",
        "169.254.1.1",
        "fe80::1",
        "fd7a:115c::1",
        "::1",
        "nonsense",
    ] {
        assert!(!public_ip(p), "{p}");
    }
}

#[test]
fn smart_updates_zfs_mounts_reach() {
    let disk = |dev: &str| SmartDisk {
        dev: dev.into(),
        passed: true,
        wear: -1.0,
        ..Default::default()
    };
    let mut bad = disk("/dev/sda");
    bad.passed = false;
    let mut realloc = disk("/dev/sdb");
    realloc.realloc = 8;
    let mut worn = disk("/dev/nvme0");
    worn.wear = 93.0;
    let inv = Inventory {
        smart: vec![bad, realloc, worn, disk("/dev/sdc")],
        updates: Some(Updates {
            pending: 10,
            security: 2,
            reboot: true,
            reboot_pkgs: vec!["linux-image".into()],
        }),
        pools: vec![
            Pool {
                name: "tank".into(),
                state: "DEGRADED".into(),
                msg: " status: One or more devices could not be used\n".into(),
            },
            Pool {
                name: "ok".into(),
                state: "ONLINE".into(),
                msg: String::new(),
            },
        ],
        mounts: vec![
            Mount {
                path: "/".into(),
                total: 100,
                used: 99,
                ..Default::default()
            },
            Mount {
                path: "/srv".into(),
                total: 100,
                used: 96,
                ..Default::default()
            },
            Mount {
                path: "/data".into(),
                total: 100,
                used: 91,
                ..Default::default()
            },
            Mount {
                path: "/nas".into(),
                total: 0,
                used: 0,
                net: true,
                ..Default::default()
            },
        ],
        reach: vec![
            Probe {
                id: "gateway".into(),
                target: "192.168.1.1".into(),
                ok: false,
                fails: 3,
                ms: -1.0,
                ..Default::default()
            },
            Probe {
                id: "internet".into(),
                target: "1.1.1.1".into(),
                ok: false,
                fails: 1,
                ms: -1.0,
                ..Default::default()
            },
            Probe {
                id: "tcp:nas:2049".into(),
                target: "nas:2049".into(),
                ok: false,
                fails: 5,
                ms: -1.0,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let got = ids(&inv);
    assert_eq!(got.get("h/smart-sda"), Some(&Severity::Crit));
    assert_eq!(got.get("h/smart-sdb"), Some(&Severity::Warn));
    assert_eq!(got.get("h/smart-nvme0"), Some(&Severity::Warn));
    assert!(!got.contains_key("h/smart-sdc"));
    assert_eq!(got.get("h/updates"), Some(&Severity::Notice));
    assert_eq!(got.get("h/reboot"), Some(&Severity::Notice));
    assert_eq!(got.get("h/zpool-tank"), Some(&Severity::Warn));
    assert!(!got.contains_key("h/zpool-ok"));
    assert!(!got.contains_key("h/mount-/"), "root is the disk rule");
    assert_eq!(got.get("h/mount-/srv"), Some(&Severity::Crit));
    assert_eq!(got.get("h/mount-/data"), Some(&Severity::Warn));
    assert_eq!(got.get("h/reach-gateway"), Some(&Severity::Crit));
    assert!(
        !got.contains_key("h/reach-internet"),
        "one failure is not an outage"
    );
    assert_eq!(got.get("h/reach-tcp:nas:2049"), Some(&Severity::Warn));
    for k in got.keys() {
        assert!(inv_alert_key(k.trim_start_matches("h/")), "{k}");
    }
}

#[test]
fn unknown_inventory_carries_and_clears_when_fixed() {
    let inv = Inventory {
        containers: Some(vec![ctr("loop", "restarting")]),
        ..Default::default()
    };
    let mut act = BTreeMap::new();
    let t = run(&mut act, Some(&inv));
    assert_eq!(t, vec![(TransitionKind::Raised, "h/ctr-loop".to_string())]);
    // An agent without inventory (old version, or not sent yet) keeps it.
    assert!(run(&mut act, None).is_empty());
    assert!(act.contains_key("h/ctr-loop"));
    // Fixed: cleared.
    let ok = Inventory {
        containers: Some(vec![ctr("loop", "running")]),
        ..Default::default()
    };
    assert_eq!(
        run(&mut act, Some(&ok)),
        vec![(TransitionKind::Cleared, "h/ctr-loop".to_string())]
    );
}

// ---------- hardware temperatures and NVMe health ----------

fn hw_inv(disks: Vec<(&str, &str, f64)>, cpu: Option<f64>) -> Inventory {
    use noc_domain::hw::{Hardware, HwCpu, HwDisk};
    Inventory {
        hardware: Some(Hardware {
            cpu: HwCpu {
                temp: cpu,
                ..Default::default()
            },
            disks: disks
                .into_iter()
                .map(|(name, kind, t)| HwDisk {
                    name: name.into(),
                    kind: kind.into(),
                    model: "M".into(),
                    temp: Some(t),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

#[test]
fn disk_and_cpu_temperature_thresholds() {
    let inv = hw_inv(
        vec![
            ("sata1", "hdd", 49.0),
            ("sata2", "hdd", 50.0),
            ("sata3", "hdd", 61.0),
            ("sdd", "ssd", 59.9),
            ("nvme0n1", "nvme", 69.0),
            ("nvme1n1", "nvme", 72.0),
            ("nvme2n1", "nvme", 80.0),
        ],
        Some(85.0),
    );
    let got = ids(&inv);
    assert!(!got.contains_key("h/temp-sata1"));
    assert_eq!(got.get("h/temp-sata2"), Some(&Severity::Warn));
    assert_eq!(got.get("h/temp-sata3"), Some(&Severity::Crit));
    assert_eq!(got.get("h/temp-sdd"), Some(&Severity::Warn));
    assert!(
        !got.contains_key("h/temp-nvme0n1"),
        "NVMe at 69 °C is normal"
    );
    assert_eq!(got.get("h/temp-nvme1n1"), Some(&Severity::Warn));
    assert_eq!(got.get("h/temp-nvme2n1"), Some(&Severity::Crit));
    assert_eq!(got.get("h/temp-cpu"), Some(&Severity::Warn));
    assert_eq!(
        ids(&hw_inv(vec![], Some(95.0))).get("h/temp-cpu"),
        Some(&Severity::Crit)
    );
    assert!(ids(&hw_inv(vec![], Some(84.9))).is_empty());
    assert!(inv_alert_key("temp-sata1") && inv_alert_key("temp-cpu"));
}

#[test]
fn temperature_alert_has_hysteresis_and_recovers() {
    let mut act = BTreeMap::new();
    let t = run(&mut act, Some(&hw_inv(vec![("sda", "hdd", 52.0)], None)));
    assert_eq!(t, [(TransitionKind::Raised, "h/temp-sda".to_string())]);
    assert!(
        act["h/temp-sda"].detail.contains("52 °C"),
        "{:?}",
        act["h/temp-sda"]
    );
    // 49 °C: below 50 but within 3 °C of it: stays.
    let t = run(&mut act, Some(&hw_inv(vec![("sda", "hdd", 49.0)], None)));
    assert!(
        t.iter().all(|(k, _)| *k != TransitionKind::Cleared),
        "{t:?}"
    );
    assert!(act.contains_key("h/temp-sda"));
    // 47.5 °C is still within 3 °C of the limit; 46.5 °C is back to normal → cleared.
    run(&mut act, Some(&hw_inv(vec![("sda", "hdd", 47.5)], None)));
    assert!(act.contains_key("h/temp-sda"));
    let t = run(&mut act, Some(&hw_inv(vec![("sda", "hdd", 46.5)], None)));
    assert_eq!(t, [(TransitionKind::Cleared, "h/temp-sda".to_string())]);
    // Crit with hysteresis too: 58 after 61 stays crit, 56 drops to warn.
    run(&mut act, Some(&hw_inv(vec![("sda", "hdd", 61.0)], None)));
    run(&mut act, Some(&hw_inv(vec![("sda", "hdd", 58.0)], None)));
    assert_eq!(act["h/temp-sda"].sev, Severity::Crit);
    run(&mut act, Some(&hw_inv(vec![("sda", "hdd", 56.0)], None)));
    assert_eq!(act["h/temp-sda"].sev, Severity::Warn);
    // Unknown inventory (older agent / missed push) carries the alert.
    run(&mut act, None);
    assert!(act.contains_key("h/temp-sda"));
}

#[test]
fn each_disk_alerts_and_recovers_on_its_own() {
    let mut act = BTreeMap::new();
    let all = |a: f64, b: f64, c: f64, n: f64| {
        hw_inv(
            vec![
                ("sata1", "hdd", a),
                ("sata2", "hdd", b),
                ("sata3", "hdd", c),
                ("nvme0n1", "nvme", n),
            ],
            None,
        )
    };
    let t = run(&mut act, Some(&all(40.0, 52.0, 61.0, 75.0)));
    let raised: BTreeSet<_> = t.iter().map(|(_, id)| id.as_str()).collect();
    assert_eq!(
        raised,
        BTreeSet::from(["h/temp-sata2", "h/temp-sata3", "h/temp-nvme0n1"])
    );
    for (id, name, temp) in [
        ("h/temp-sata2", "sata2", "52 °C"),
        ("h/temp-sata3", "sata3", "61 °C"),
        ("h/temp-nvme0n1", "nvme0n1", "75 °C"),
    ] {
        let a = &act[id];
        assert!(a.title.contains(name) && a.title.contains(temp), "{a:?}");
        assert!(a.detail.contains(temp), "{a:?}");
    }
    // sata3 cools below crit-3 and warn-3: only it clears; the others keep their alerts.
    let t = run(&mut act, Some(&all(40.0, 52.0, 45.0, 75.0)));
    assert_eq!(t, [(TransitionKind::Cleared, "h/temp-sata3".to_string())]);
    assert!(act.contains_key("h/temp-sata2") && act.contains_key("h/temp-nvme0n1"));
    // nvme within 3 °C of its warn limit (70) stays; 66 clears.
    run(&mut act, Some(&all(40.0, 52.0, 45.0, 68.0)));
    assert!(act.contains_key("h/temp-nvme0n1"));
    let t = run(&mut act, Some(&all(40.0, 52.0, 45.0, 66.0)));
    assert_eq!(t, [(TransitionKind::Cleared, "h/temp-nvme0n1".to_string())]);
    assert_eq!(act.len(), 1);
}

#[test]
fn standby_disk_keeps_its_temperature_alert() {
    let mut act = BTreeMap::new();
    run(&mut act, Some(&hw_inv(vec![("sata1", "hdd", 55.0)], None)));
    let mut inv = hw_inv(vec![("sata1", "hdd", 0.0)], None);
    let d = &mut inv.hardware.as_mut().unwrap().disks[0];
    d.temp = None;
    d.standby = true;
    assert!(run(&mut act, Some(&inv)).is_empty());
    assert!(act.contains_key("h/temp-sata1"));
    // Not in standby and no reading: the alert goes away.
    inv.hardware.as_mut().unwrap().disks[0].standby = false;
    let t = run(&mut act, Some(&inv));
    assert_eq!(t, [(TransitionKind::Cleared, "h/temp-sata1".to_string())]);
}

#[test]
fn nvme_critical_warning_uncorrectable_and_wear() {
    let disk = |dev: &str| SmartDisk {
        dev: dev.into(),
        passed: true,
        wear: -1.0,
        ..Default::default()
    };
    let mut cw = disk("/dev/nvme0n1");
    cw.crit_warning = 0x04;
    let mut unc = disk("/dev/sdb");
    unc.uncorrect = 3;
    let mut dead = disk("/dev/nvme1n1");
    dead.wear = 100.0;
    let inv = Inventory {
        smart: vec![cw, unc, dead, disk("/dev/sdc")],
        ..Default::default()
    };
    let mut act = BTreeMap::new();
    run(&mut act, Some(&inv));
    assert_eq!(act["h/smart-nvme0n1"].sev, Severity::Crit);
    assert!(
        act["h/smart-nvme0n1"].detail.contains("reliability"),
        "{:?}",
        act["h/smart-nvme0n1"]
    );
    assert_eq!(act["h/smart-sdb"].sev, Severity::Warn);
    assert!(act["h/smart-sdb"].detail.contains("uncorrectable 3"));
    assert_eq!(act["h/smart-nvme1n1"].sev, Severity::Crit);
    assert!(!act.contains_key("h/smart-sdc"));
}

// ---------- storage: md arrays and capacity forecast ----------

fn arr(name: &str, level: &str, status: &str, disks: &[&str]) -> noc_domain::hw::HwArray {
    noc_domain::hw::HwArray {
        name: name.into(),
        kind: "md".into(),
        level: level.into(),
        state: "active".into(),
        status: status.into(),
        disks: disks.iter().map(|d| d.to_string()).collect(),
        ..Default::default()
    }
}

fn with_arrays(vendor: &str, arrays: Vec<noc_domain::hw::HwArray>) -> Inventory {
    let mut hw = noc_domain::hw::Hardware::default();
    hw.system.vendor = vendor.into();
    hw.arrays = arrays;
    Inventory {
        hardware: Some(hw),
        ..Default::default()
    }
}

#[test]
fn raid_alerts() {
    let mut rebuild = arr("md5", "raid1", "[2/2] [UU]", &["sda1", "sdb1"]);
    rebuild.sync = "resync".into();
    rebuild.sync_pct = Some(12.5);
    let inv = with_arrays(
        "Synology",
        vec![
            arr("md0", "raid1", "[4/3] [UUU_]", &["a", "b", "c"]),
            arr("md2", "raid0", "[2/2] [UU]", &["a", "b"]),
            arr("md3", "raid1", "[1/1] [U]", &["a"]),
            arr("md6", "raid1", "[2/1] [U_]", &["a", "b (F)"]),
            arr("md7", "raid5", "[3/2] [UU_]", &["a", "b"]),
            rebuild,
        ],
    );
    let got = ids(&inv);
    assert!(!got.contains_key("h/raid-md0"), "Synology empty bay");
    assert!(
        !got.contains_key("h/raid-md2"),
        "raid0 is info in the UI, not an alert"
    );
    assert!(!got.contains_key("h/raid-md3"));
    assert_eq!(got.get("h/raid-md6"), Some(&Severity::Warn));
    assert_eq!(got.get("h/raid-md7"), Some(&Severity::Warn));
    assert_eq!(got.get("h/raid-md5"), Some(&Severity::Notice));
    // the same md0 on another vendor is degraded
    let inv = with_arrays("Dell", vec![arr("md0", "raid1", "[4/3] [UUU_]", &["a"])]);
    assert_eq!(ids(&inv).get("h/raid-md0"), Some(&Severity::Warn));
    assert!(inv_alert_key("raid-md0") && inv_alert_key("capacity-/data"));
}

#[test]
fn capacity_alert_and_carry() {
    use noc_domain::capacity::CapacityAlert;
    let m = metrics();
    let mk =
        |inv: Option<&Inventory>, cap: Vec<CapacityAlert>, act: &mut BTreeMap<String, Alert>| {
            let input = AlertInput {
                hosts: vec![HostView {
                    name: "h",
                    last_seen_ms: NOW,
                    metrics: Some(&m),
                    state: None,
                    inv,
                }],
                ignore_units: &BTreeSet::new(),
                ssh_brute: vec![],
                web_access: vec![],
                capacity: cap,
                flaps: vec![],
                now_ms: NOW,
                ..Default::default()
            };
            evaluate(act, &input);
        };
    let c = |d: f64, crit: bool| CapacityAlert {
        host: "h".into(),
        mount: "/data".into(),
        days: d,
        crit,
    };
    let mut act = BTreeMap::new();
    mk(Some(&Inventory::default()), vec![c(10.0, false)], &mut act);
    assert_eq!(act["h/capacity-/data"].sev, Severity::Warn);
    assert!(act["h/capacity-/data"].title.contains("~10 days"));
    mk(Some(&Inventory::default()), vec![c(1.0, true)], &mut act);
    assert_eq!(act["h/capacity-/data"].sev, Severity::Crit);
    mk(Some(&Inventory::default()), vec![], &mut act);
    assert!(act.is_empty(), "cleared when the forecast recovers");
    mk(None, vec![c(1.0, true)], &mut act);
    mk(None, vec![], &mut act);
    assert!(
        act.contains_key("h/capacity-/data"),
        "carried while inventory unknown"
    );
}

#[test]
fn a_full_apfs_container_is_only_the_disk_alert() {
    let m = |path: &str, dev: &str, fs: &str| Mount {
        path: path.into(),
        dev: dev.into(),
        fs: fs.into(),
        total: 100,
        used: 94,
        net: false,
    };
    let inv = Inventory {
        mounts: vec![
            m("/System/Volumes/Data", "/dev/disk3s1", "apfs"),
            m("/Volumes/Work", "/dev/disk3s7", "apfs"),
            m("/Volumes/Ext", "/dev/disk6s1", "exfat"),
        ],
        ..Default::default()
    };
    let got = ids(&inv);
    let mounts: Vec<&str> = got
        .keys()
        .filter(|k| k.contains("mount-"))
        .map(String::as_str)
        .collect();
    assert_eq!(mounts, ["h/mount-/Volumes/Ext"]);
}
