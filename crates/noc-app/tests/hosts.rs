//! Known hosts survive a hub restart; which alerts messages may be about.
mod fakes;
use fakes::*;
use noc_domain::alert::AckMode;
use noc_domain::model::{Metrics, Pm2Proc, State};
use noc_proto::Ingest;

const T0: i64 = 1_800_000_000_000;
const S: i64 = 1000;
const MIN: i64 = 60 * S;

fn beat(host: &str) -> Ingest {
    Ingest {
        host: host.into(),
        metrics: Some(Metrics {
            def_iface: "eth0".into(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn restarted(hosts: &MemHosts, old: &Rig, now: i64) -> Rig {
    let mut r = rig_with(old.log.clone(), old.alerts.clone());
    r.hub.set_host_store(Box::new(hosts.clone()));
    r.hub.start(now);
    r
}

#[test]
fn a_host_that_died_unalerted_before_a_restart_is_reported() {
    let hosts = MemHosts::default();
    let mut r = rig();
    r.hub.set_host_store(Box::new(hosts.clone()));
    r.hub.start(T0);
    for h in ["pi", "nas", "mini", "forge"] {
        r.hub.ingest(beat(h), T0 + S);
    }
    for t in 2..40 {
        for h in ["nas", "mini", "forge"] {
            r.hub.ingest(beat(h), T0 + t * S);
        }
    }
    assert!(*hosts.saves.lock().unwrap() <= 5, "written rarely");
    r.hub.flush_journal(T0 + 40 * S);
    assert_eq!(hosts.saved.lock().unwrap().hosts["pi"], T0 + S);

    let up = T0 + MIN;
    let mut r = restarted(&hosts, &r, up);
    let run = |r: &mut Rig, from: i64, to: i64| {
        for t in from..to {
            for h in ["nas", "mini", "forge"] {
                r.hub.ingest(beat(h), up + t * S);
            }
            r.hub.eval(up + t * S);
        }
    };
    run(&mut r, 1, 89);
    let snap = r.hub.snapshot(up + 89 * S);
    let pi = &snap
        .hosts
        .iter()
        .find(|h| h.host.name == "pi")
        .unwrap()
        .host;
    assert_eq!((pi.online, pi.link.as_str()), (false, "down"));
    assert!(pi.metrics.is_none() && pi.inv.is_none());
    assert!(r.hub.active_alerts().is_empty());
    run(&mut r, 89, 100);
    assert!(r.hub.active_alerts().contains_key("pi/stale"));

    // Removed: not back after the next restart.
    assert!(r.hub.forget("pi"));
    let mut r = restarted(&hosts, &r, up + 10 * MIN);
    run(&mut r, 600, 800);
    assert!(r.hub.snapshot(up).hosts.iter().all(|h| h.host.name != "pi"));
    assert!(r.hub.active_alerts().is_empty());
}

/// pi, nas and mini went down together; then the hub restarts and pi is put in maintenance.
/// `kept`: the old hub already saved its hosts.
fn outage_member_in_maintenance(kept: bool) {
    let hosts = MemHosts::default();
    let mut r = rig();
    if kept {
        r.hub.set_host_store(Box::new(hosts.clone()));
    }
    r.hub.start(T0);
    for h in ["forge", "pi", "nas", "mini"] {
        r.hub.ingest(beat(h), T0 + S);
    }
    let run = |r: &mut Rig, up: &[&str], from: i64, to: i64| {
        for t in from..to {
            for h in up {
                r.hub.ingest(beat(h), T0 + t * S);
            }
            r.hub.eval(T0 + t * S);
        }
    };
    run(&mut r, &["forge"], 2, 200);
    let alerts = |r: &Rig| r.hub.active_alerts().keys().cloned().collect::<Vec<_>>();
    assert_eq!(alerts(&r), ["hubhost/outage"]);
    let mut r = restarted(&hosts, &r, T0 + 200 * S);
    r.hub
        .maintenance_start("pi", 10, "", "me", T0 + 201 * S)
        .unwrap();
    run(&mut r, &["forge", "nas", "mini"], 201, 700);
    assert!(alerts(&r).is_empty(), "{:?}", alerts(&r));
    run(&mut r, &["forge", "nas", "mini"], 700, 1000);
    assert_eq!(alerts(&r), ["pi/stale"], "kept: {kept}");
}

#[test]
fn a_host_down_in_maintenance_over_a_restart_is_raised_when_that_ends() {
    outage_member_in_maintenance(true);
    outage_member_in_maintenance(false);
}

#[test]
fn raise_times_are_saved_and_loaded() {
    let hosts = MemHosts::default();
    let mut r = rig();
    r.hub.set_host_store(Box::new(hosts.clone()));
    r.hub.start(T0);
    r.hub.ingest(beat("nas"), T0 + S);
    let mut down = beat("nas");
    down.metrics = None;
    down.state = Some(State {
        pm2: vec![Pm2Proc {
            name: "a".into(),
            status: "waiting restart".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    r.hub.ingest(down, T0 + 2 * S);
    r.hub.flush_journal(T0 + 3 * S);
    let raises = hosts.saved.lock().unwrap().raises.clone();
    assert_eq!(raises["nas/pm2-a"], [T0 + 2 * S]);
    let mut r = restarted(&hosts, &r, T0 + MIN);
    r.hub.flush_journal(T0 + MIN);
    assert_eq!(hosts.saved.lock().unwrap().raises, raises);
}

#[test]
fn snoozed_alerts_and_hosts_in_maintenance_wait_acked_ones_do_not() {
    let mut r = rig();
    let mut i = beat("nas");
    i.state = Some(State {
        pm2: ["a", "b", "c"]
            .map(|n| Pm2Proc {
                name: n.into(),
                status: "waiting restart".into(),
                ..Default::default()
            })
            .into(),
        ..Default::default()
    });
    r.hub.ingest(i, T0);
    r.hub
        .ack("nas/pm2-a", AckMode::Ack, None, "me", T0)
        .unwrap();
    r.hub
        .ack("nas/pm2-b", AckMode::Snooze, Some(T0 + MIN), "me", T0)
        .unwrap();
    let list = |r: &Rig, now| -> Vec<(String, bool)> {
        let l = r.hub.alerts_to_tell(now);
        l.into_iter()
            .map(|(a, held)| (a.id.clone(), held))
            .collect()
    };
    let is = |b, c| vec![("nas/pm2-b".to_string(), b), ("nas/pm2-c".to_string(), c)];
    assert_eq!(list(&r, T0), is(true, false));
    assert_eq!(list(&r, T0 + 2 * MIN), is(false, false));
    r.hub.maintenance_start("nas", 10, "", "me", T0).unwrap();
    assert_eq!(list(&r, T0), is(true, true));
}
