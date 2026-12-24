//! Alerts from hypervisor guests, Synology DSM, storage without a copy, and old agents.
use noc_domain::alert::{Alert, AlertInput, HostView, evaluate};
use noc_domain::hw::{Hardware, HwArray, HwSystem};
use noc_domain::inv::{
    CollectorState, Guest, Inventory, Syno, SynoBackup, SynoPackage, SynoVolume, Virt,
};
use noc_domain::model::State;
use noc_domain::severity::Severity;
use std::collections::BTreeMap;

const NOW: i64 = 1_800_000_000_000;
const DAY: i64 = 86_400_000;

fn run_state(inv: &Inventory, st: &State, hub: (&str, i64)) -> BTreeMap<String, Alert> {
    let mut act = BTreeMap::new();
    let input = AlertInput {
        hosts: vec![HostView {
            name: "h",
            last_seen_ms: NOW,
            metrics: None,
            state: Some(st),
            inv: Some(inv),
        }],
        hub_build: hub.0,
        hub_built: hub.1,
        now_ms: NOW,
        ..Default::default()
    };
    evaluate(&mut act, &input);
    assert!(act.values().all(|a| !a.code.is_empty()));
    act
}

fn run(inv: &Inventory) -> BTreeMap<String, Alert> {
    run_state(inv, &State::default(), ("", 0))
}

fn guest(id: u32, status: &str) -> Guest {
    Guest {
        id,
        name: format!("g{id}"),
        status: status.into(),
        onboot: true,
        ..Default::default()
    }
}

fn virt(guests: Vec<Guest>) -> Inventory {
    Inventory {
        virt: Some(Virt {
            guests,
            ..Default::default()
        }),
        ..Default::default()
    }
}

#[test]
fn only_guests_that_start_with_the_host_count_as_stopped() {
    let mut v = virt(vec![
        guest(100, "stopped"),
        guest(101, "running"),
        Guest {
            onboot: false,
            ..guest(102, "stopped")
        },
        Guest {
            template: true,
            ..guest(103, "stopped")
        },
        guest(104, ""),
        guest(105, "unknown"),
    ]);
    for g in &mut v.virt.as_mut().unwrap().guests {
        g.last_backup = NOW;
    }
    let a = run(&v);
    assert_eq!(a.keys().collect::<Vec<_>>(), ["h/vm-100"]);
    let v = &a["h/vm-100"];
    assert_eq!((v.code.as_str(), v.sev), ("vm.stopped", Severity::Warn));
    assert_eq!(v.params["name"], "g100");
    assert_eq!(v.params["status"], "stopped");
}

#[test]
fn guest_backups_failed_or_old_while_a_job_covers_them() {
    let g = |id, job, last: i64, err: &str| Guest {
        backup_job: job,
        last_backup: last,
        backup_err: err.into(),
        ..guest(id, "running")
    };
    let a = run(&virt(vec![
        g(1, true, NOW - 6 * DAY, ""),
        g(2, true, NOW - 8 * DAY, ""),
        g(3, false, NOW - 30 * DAY, ""),
        g(4, true, NOW - DAY, "job errors"),
        g(5, true, 0, ""),
        Guest {
            uptime: 9 * 86_400,
            ..g(6, true, 0, "")
        },
    ]));
    assert_eq!(
        a.keys().collect::<Vec<_>>(),
        [
            "h/vmbackup-2",
            "h/vmbackup-4",
            "h/vmbackup-5",
            "h/vmbackup-6"
        ]
    );
    assert_eq!(a["h/vmbackup-2"].params["age"], "8d");
    assert_eq!(a["h/vmbackup-4"].params["err"], "job errors");
    // Never backed up: maybe just new, unless the job had more than a week.
    let never = |id: &str| (a[id].code.as_str(), a[id].sev);
    assert_eq!(never("h/vmbackup-5"), ("vm.neverbackup", Severity::Notice));
    assert_eq!(never("h/vmbackup-6"), ("vm.neverbackup", Severity::Warn));
}

#[test]
fn guests_nobody_backs_up_are_one_notice() {
    let mut v = virt(vec![
        guest(100, "running"),
        guest(101, "running"),
        Guest {
            backup_job: true,
            last_backup: NOW,
            ..guest(102, "running")
        },
        Guest {
            last_backup: NOW - 90 * DAY,
            ..guest(103, "running")
        },
        Guest {
            onboot: false,
            ..guest(104, "running")
        },
        Guest {
            template: true,
            ..guest(105, "stopped")
        },
    ]);
    let a = run(&v);
    assert_eq!(a.keys().collect::<Vec<_>>(), ["h/vmnobackup"]);
    let x = &a["h/vmnobackup"];
    assert_eq!((x.code.as_str(), x.sev), ("vm.nobackup", Severity::Notice));
    assert_eq!(
        (x.params["n"].as_str(), x.params["names"].as_str()),
        ("2", "g100, g101")
    );
    // Backups that could not be listed are unknown, not missing.
    v.set_status("virt", CollectorState::Error, "backups: still being listed");
    assert!(run(&v).is_empty());
    let mut act = a.clone();
    let input = AlertInput {
        hosts: vec![HostView {
            name: "h",
            last_seen_ms: NOW,
            metrics: None,
            state: None,
            inv: Some(&v),
        }],
        now_ms: NOW,
        ..Default::default()
    };
    assert!(evaluate(&mut act, &input).is_empty());
    assert!(act.contains_key("h/vmnobackup"), "kept while unknown");
}

#[test]
fn synology_volumes_packages_and_backups() {
    let vol = |p: &str, s: &str| SynoVolume {
        path: p.into(),
        status: s.into(),
        raid: "raid5".into(),
        ..Default::default()
    };
    let pkg = |id: &str, s: &str, enabled| SynoPackage {
        id: id.into(),
        name: id.to_uppercase(),
        status: s.into(),
        enabled,
        ..Default::default()
    };
    let bak = |n: &str, r: &str, last_ok| SynoBackup {
        name: n.into(),
        result: r.into(),
        last_ok,
        ..Default::default()
    };
    let a = run(&Inventory {
        syno: Some(Syno {
            volumes: vec![
                vol("/volume1", "normal"),
                vol("/volume2", "degraded"),
                vol("/volume3", "crashed"),
                vol("/volume4", ""),
                vol("/volume5", "data_scrubbing"),
                vol("/volume6", "repairing"),
                vol("/volume7", "unmounted"),
            ],
            packages: vec![
                pkg("a", "running", true),
                pkg("b", "stopped", true),
                pkg("c", "stopped", false),
                pkg("d", "broken", true),
            ],
            backups: vec![
                bak("fine", "ok", NOW - DAY),
                bak("bad", "failed", NOW - DAY),
                bak("old", "ok", NOW - 9 * DAY),
                bak("dunno", "unknown", 0),
            ],
            ..Default::default()
        }),
        ..Default::default()
    });
    let got: Vec<_> = a.iter().map(|(k, a)| (k.as_str(), a.sev)).collect();
    use Severity::*;
    assert_eq!(
        got,
        [
            ("h/syno-backup-bad", Warn),
            ("h/syno-backup-old", Warn),
            ("h/syno-package-b", Warn),
            ("h/syno-package-d", Notice),
            ("h/syno-volume-/volume2", Warn),
            ("h/syno-volume-/volume3", Crit),
            ("h/syno-volume-/volume5", Notice),
            ("h/syno-volume-/volume6", Warn),
            ("h/syno-volume-/volume7", Warn),
        ]
    );
    assert_eq!(a["h/syno-backup-old"].params["age"], "9d");
}

fn md(name: &str, level: &str, disks: &[&str]) -> HwArray {
    HwArray {
        name: name.into(),
        kind: "md".into(),
        level: level.into(),
        state: "active".into(),
        status: format!("[{}]", "U".repeat(disks.len())),
        disks: disks.iter().map(|d| d.to_string()).collect(),
        ..Default::default()
    }
}

#[test]
fn storage_without_a_copy_is_a_notice() {
    let hw = |vendor: &str, arrays| Inventory {
        hardware: Some(Hardware {
            system: HwSystem {
                vendor: vendor.into(),
                ..Default::default()
            },
            arrays,
            ..Default::default()
        }),
        ..Default::default()
    };
    let arrays = || {
        vec![
            md("md0", "raid1", &["sda1"]),
            md("md2", "raid0", &["sda3", "sdb3"]),
            md("md3", "raid1", &["sdc3"]),
            md("md4", "raid1", &["sdd3", "sde3"]),
        ]
    };
    let a = run(&hw("Synology Inc.", arrays()));
    assert_eq!(
        a.keys().collect::<Vec<_>>(),
        ["h/raidrisk-md2", "h/raidrisk-md3"]
    );
    let x = &a["h/raidrisk-md2"];
    assert_eq!((x.code.as_str(), x.sev), ("raid.none", Severity::Notice));
    assert_eq!(
        (x.params["level"].as_str(), x.params["disks"].as_str()),
        ("raid0", "2")
    );
    let a = run(&hw("Example", arrays()));
    assert_eq!(
        a.keys().collect::<Vec<_>>(),
        ["h/raidrisk-md2"],
        "not a NAS"
    );
    for (raid, risky) in [
        ("single", true),
        ("linear", true),
        ("raid1", false),
        ("", false),
    ] {
        let v = Inventory {
            syno: Some(Syno {
                volumes: vec![SynoVolume {
                    path: "/volume1".into(),
                    raid: raid.into(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(!run(&v).is_empty(), risky, "{raid}");
    }
    // DSM's own volume list wins over the arrays under it.
    let mut v = hw("Synology Inc.", arrays());
    v.syno = Some(Syno {
        volumes: vec![SynoVolume {
            path: "/volume1".into(),
            status: "normal".into(),
            raid: "raid0".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    assert_eq!(run(&v).keys().collect::<Vec<_>>(), ["h/raidrisk-/volume1"]);
}

#[test]
fn an_agent_is_old_only_when_both_build_times_are_known() {
    let st = |build: &str, built| State {
        agent_build: build.into(),
        agent_built: built,
        ..Default::default()
    };
    let inv = Inventory::default();
    let old = |s: State, hub| run_state(&inv, &s, hub).contains_key("h/agentold");
    assert!(old(st("aaa", 5), ("bbb", 9)));
    assert!(!old(st("bbb", 9), ("bbb", 9)));
    assert!(!old(st("ccc", 12), ("bbb", 9)), "newer than the hub");
    assert!(!old(st("", 0), ("bbb", 9)), "agent does not say");
    assert!(!old(st("aaa", 5), ("", 0)), "hub does not know");
    let a = run_state(&inv, &st("aaa", 5), ("bbb", 9));
    assert_eq!(a["h/agentold"].sev, Severity::Notice);
    assert_eq!(a["h/agentold"].params["hub_build"], "bbb");
}

/// Evaluates `inv` for host `h` at `now` on top of `act`.
fn step(act: &mut BTreeMap<String, Alert>, inv: &Inventory, now: i64) {
    let input = AlertInput {
        hosts: vec![HostView {
            name: "h",
            last_seen_ms: now,
            metrics: None,
            state: None,
            inv: Some(inv),
        }],
        now_ms: now,
        ..Default::default()
    };
    evaluate(act, &input);
}

#[test]
fn a_backup_job_that_never_ran_shows_although_the_guest_restarts() {
    let v = virt(vec![Guest {
        backup_job: true,
        uptime: 3600,
        ..guest(7, "running")
    }]);
    let mut act = BTreeMap::new();
    step(&mut act, &v, NOW);
    assert_eq!(act["h/vmbackup-7"].sev, Severity::Notice);
    step(&mut act, &v, NOW + 7 * DAY);
    assert_eq!(act["h/vmbackup-7"].sev, Severity::Notice);
    step(&mut act, &v, NOW + 9 * DAY);
    assert_eq!(act["h/vmbackup-7"].sev, Severity::Warn);
    // The list could not be read: nothing is raised by it, nothing cleared.
    let mut e = v.clone();
    e.set_status("virt", CollectorState::Error, "backups: timed out");
    assert!(run(&e).is_empty());
    step(&mut act, &e, NOW + 9 * DAY);
    assert_eq!(act["h/vmbackup-7"].sev, Severity::Warn);
}
