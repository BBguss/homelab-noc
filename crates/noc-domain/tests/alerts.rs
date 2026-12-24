mod common;
use common::{T0, jkt};
use noc_domain::alert::{
    Alert, AlertInput, HostView, SshFailTracker, Transition, TransitionKind, alert_order, evaluate,
    state_alert_key, transition_event,
};
use noc_domain::event::Event;
use noc_domain::model::{Gpu, Metrics, Pm2Proc, State, Wifi};
use noc_domain::severity::{Category, Severity};
use std::collections::{BTreeMap, BTreeSet};

type Hosts = BTreeMap<String, (i64, Metrics, Option<State>)>;

fn set_host(hosts: &mut Hosts, name: &str, failed: &[&str], mem_pct: f64, now: i64) {
    let m = Metrics {
        mem_total: 1000,
        mem_used: (mem_pct * 10.0) as u64,
        def_iface: "eth0".into(),
        ..Default::default()
    };
    let st = State {
        failed_units: failed.iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    };
    hosts.insert(name.into(), (now, m, Some(st)));
}

fn run_with(
    active: &mut BTreeMap<String, Alert>,
    hosts: &Hosts,
    ignore: &BTreeSet<String>,
    ssh: Vec<(String, String, usize)>,
    now: i64,
) -> Vec<Transition> {
    let views = hosts
        .iter()
        .map(|(n, (ls, m, s))| HostView {
            name: n,
            last_seen_ms: *ls,
            metrics: Some(m),
            state: s.as_ref(),
            inv: None,
        })
        .collect();
    let input = AlertInput {
        hosts: views,
        ignore_units: ignore,
        ssh_brute: ssh,
        web_access: vec![],
        flaps: vec![],
        capacity: vec![],
        now_ms: now,
        ..Default::default()
    };
    let out = evaluate(active, &input);
    for a in active.values() {
        assert!(
            a.host == "ghost" || !a.code.is_empty(),
            "{} has no code",
            a.id
        );
    }
    out
}

/// Evaluate and collect ALERT events, like the hub's evalAlerts.
fn eval(active: &mut BTreeMap<String, Alert>, hosts: &Hosts, now: i64, log: &mut Vec<Event>) {
    let ts = run_with(active, hosts, &BTreeSet::new(), vec![], now);
    log.extend(ts.iter().map(|t| transition_event(t, now, &jkt())));
}

#[test]
fn alert_cleared_carries_last_detail_and_duration() {
    let (mut act, mut hosts, mut log) = (BTreeMap::new(), Hosts::new(), vec![]);
    set_host(&mut hosts, "host-a", &["logrotate.service"], 10.0, T0);
    eval(&mut act, &hosts, T0, &mut log);
    act.get_mut("host-a/units").unwrap().since = T0 - 61 * 60_000;
    set_host(&mut hosts, "host-a", &[], 10.0, T0);
    eval(&mut act, &hosts, T0, &mut log);
    assert_eq!(log.len(), 2, "{log:?}");
    let c = &log[1];
    assert_eq!(c.sev, Severity::Notice);
    assert!(
        c.msg
            .starts_with("CLEARED 1 systemd unit failed — logrotate.service")
    );
    assert!(c.msg.contains("active 1h 1m"), "{}", c.msg);
    assert_eq!(c.fields["state"], "recovered");
    assert_eq!(c.fields["alert"], "host-a/units");
    assert!(!c.fields["active_ms"].is_empty());
    assert_eq!(c.fields["active_ms"], "3660000");
    assert_eq!(c.fields["since"], "2026-11-14T02:07:42+07:00");
    assert_eq!(c.fields["last_sev"], "warn");
    assert_eq!(c.code.as_deref(), Some("alert.cleared"));
    assert_eq!(c.cat, Category::Alert);
    assert_eq!(c.id, format!("alert-host-a/units-{T0}000000"));
}

#[test]
fn alert_updated_when_failed_unit_set_changes() {
    let (mut act, mut hosts, mut log) = (BTreeMap::new(), Hosts::new(), vec![]);
    set_host(&mut hosts, "host-a", &["logrotate.service"], 10.0, T0);
    eval(&mut act, &hosts, T0, &mut log);
    set_host(
        &mut hosts,
        "host-a",
        &["logrotate.service", "motd-news.service"],
        10.0,
        T0,
    );
    eval(&mut act, &hosts, T0, &mut log);
    assert_eq!(log.len(), 2, "{log:?}");
    let u = &log[1];
    assert_eq!(u.sev, Severity::Warn);
    assert_eq!(
        u.msg,
        "UPDATED 2 systemd units failed — logrotate.service, motd-news.service (previously: logrotate.service)"
    );
    assert_eq!(u.code.as_deref(), Some("alert.updated"));
    assert_eq!(u.params["prev_detail"], "logrotate.service");
    assert_eq!(act["host-a/units"].title, "2 systemd units failed");
    eval(&mut act, &hosts, T0, &mut log);
    assert_eq!(log.len(), 2, "unchanged state emitted events");
}

#[test]
fn alert_value_change_does_not_emit_event() {
    let (mut act, mut hosts, mut log) = (BTreeMap::new(), Hosts::new(), vec![]);
    set_host(&mut hosts, "host-a", &[], 91.0, T0);
    eval(&mut act, &hosts, T0, &mut log);
    set_host(&mut hosts, "host-a", &[], 93.0, T0);
    eval(&mut act, &hosts, T0, &mut log);
    assert_eq!(log.len(), 1, "{log:?}");
    assert!(log[0].msg.starts_with("RAISED High memory"));
    assert_eq!(act["host-a/mem"].detail, "93.0% (limit 90%)");
}

#[test]
fn alert_severity_change_is_escalated_or_deescalated() {
    let (mut act, mut hosts, mut log) = (BTreeMap::new(), Hosts::new(), vec![]);
    for pct in [91u64, 96, 92] {
        set_host(&mut hosts, "host-a", &[], 10.0, T0);
        let m = &mut hosts.get_mut("host-a").unwrap().1;
        m.disk_total = 100;
        m.disk_used = pct;
        eval(&mut act, &hosts, T0, &mut log);
    }
    assert_eq!(log.len(), 3, "{log:?}");
    assert!(log[1].msg.starts_with("ESCALATED Disk / almost full"));
    assert_eq!(log[1].sev, Severity::Crit);
    assert_eq!(
        log[1].msg,
        "ESCALATED Disk / almost full — 96.0% used (limits 90 / 95%) (warn → crit)"
    );
    assert_eq!(log[1].params["from_sev"], "warn");
    assert_eq!(log[1].params["to_sev"], "crit");
    assert_eq!(log[1].fields["state"], "escalated");
    assert!(log[2].msg.starts_with("DEESCALATED Disk / almost full"));
    assert_eq!(log[2].sev, Severity::Warn);
    assert_eq!(log[2].code.as_deref(), Some("alert.deescalated"));
}

#[test]
fn stale_host_keeps_its_other_alerts_and_clears_with_duration() {
    let (mut act, mut hosts, mut log) = (BTreeMap::new(), Hosts::new(), vec![]);
    set_host(&mut hosts, "host-b", &["logrotate.service"], 10.0, T0);
    eval(&mut act, &hosts, T0, &mut log);
    let now = T0;
    hosts.get_mut("host-b").unwrap().0 = T0 - 76_000;
    eval(&mut act, &hosts, now, &mut log);
    assert!(
        act.contains_key("host-b/units"),
        "units alert dropped while agent was stale"
    );
    act.get_mut("host-b/stale").unwrap().since = now - 125_000;
    set_host(&mut hosts, "host-b", &["logrotate.service"], 10.0, now);
    eval(&mut act, &hosts, now, &mut log);
    let msgs: Vec<_> = log.iter().map(|e| e.msg.as_str()).collect();
    assert_eq!(log.len(), 3, "{msgs:?}");
    assert!(log[1].msg.starts_with("RAISED Agent not reporting"));
    assert!(log[2].msg.starts_with("CLEARED Agent not reporting"));
    assert!(log[2].msg.contains("active 2m 5s"), "{msgs:?}");
}

#[test]
fn state_alerts_kept_until_agent_state_arrives() {
    let (mut act, mut hosts, mut log) = (BTreeMap::new(), Hosts::new(), vec![]);
    set_host(&mut hosts, "host-a", &["logrotate.service"], 10.0, T0);
    eval(&mut act, &hosts, T0, &mut log);
    hosts.get_mut("host-a").unwrap().2 = None;
    eval(&mut act, &hosts, T0, &mut log);
    assert!(
        act.contains_key("host-a/units") && log.len() == 1,
        "{log:?}"
    );
}

#[test]
fn metrics_none_keeps_metric_alerts_but_drops_state_and_stale_rules() {
    let (mut act, mut hosts, mut log) = (BTreeMap::new(), Hosts::new(), vec![]);
    set_host(&mut hosts, "host-a", &[], 95.0, T0);
    eval(&mut act, &hosts, T0, &mut log);
    let st = State::default();
    let input = AlertInput {
        hosts: vec![HostView {
            name: "host-a",
            last_seen_ms: T0,
            metrics: None,
            state: Some(&st),
            inv: None,
        }],
        ignore_units: &BTreeSet::new(),
        ssh_brute: vec![],
        web_access: vec![],
        flaps: vec![],
        capacity: vec![],
        now_ms: T0,
        ..Default::default()
    };
    assert!(evaluate(&mut act, &input).is_empty());
    assert!(act.contains_key("host-a/mem"));
}

#[test]
fn unknown_host_alerts_are_carried() {
    let mut act = BTreeMap::new();
    act.insert(
        "ghost/units".to_string(),
        Alert {
            id: "ghost/units".into(),
            host: "ghost".into(),
            ..Default::default()
        },
    );
    let ts = run_with(&mut act, &Hosts::new(), &BTreeSet::new(), vec![], T0);
    assert!(ts.is_empty());
    assert!(act.contains_key("ghost/units"));
}

fn one(f: impl FnOnce(&mut Metrics, &mut State)) -> (BTreeMap<String, Alert>, Vec<Transition>) {
    let mut hosts = Hosts::new();
    set_host(&mut hosts, "h", &[], 10.0, T0);
    {
        let (_, m, s) = hosts.get_mut("h").unwrap();
        f(m, s.as_mut().unwrap());
    }
    let mut act = BTreeMap::new();
    let ts = run_with(&mut act, &hosts, &BTreeSet::new(), vec![], T0);
    (act, ts)
}

fn gpu(temp: f64, used: f64) -> Gpu {
    Gpu {
        index: 0,
        temp,
        mem_used: used,
        mem_total: 8192.0,
        ..Default::default()
    }
}

#[test]
fn rules_table() {
    let chk = |act: &BTreeMap<String, Alert>, id: &str, sev, title: &str| {
        let a = act
            .get(id)
            .unwrap_or_else(|| panic!("{id} missing: {act:?}"));
        assert_eq!((a.sev, a.title.as_str()), (sev, title), "{id}");
        a.clone()
    };
    let (a, _) = one(|m, _| m.gpus = vec![gpu(85.0, 0.0)]);
    let x = chk(&a, "h/gpu0-temp", Severity::Crit, "GPU0 hot");
    assert_eq!(x.detail, "85 °C (limits 80 / 85 °C)");
    let (a, _) = one(|m, _| m.gpus = vec![gpu(80.0, 0.0)]);
    chk(&a, "h/gpu0-temp", Severity::Warn, "GPU0 hot");
    let (a, _) = one(|m, _| m.gpus = vec![gpu(79.0, 0.0)]);
    assert!(!a.contains_key("h/gpu0-temp"));
    let (a, _) = one(|m, _| m.gpus = vec![gpu(50.0, 7892.0)]);
    let x = chk(&a, "h/gpu0-vram", Severity::Warn, "GPU0 VRAM almost full");
    assert_eq!(x.detail, "300 MiB free of 8192 (limit 400)");
    let disk = |used| {
        one(move |m, _| {
            m.disk_total = 1000;
            m.disk_used = used;
        })
        .0
    };
    let x = chk(&disk(950), "h/disk", Severity::Crit, "Disk / almost full");
    assert_eq!(x.detail, "95.0% used (limits 90 / 95%)");
    chk(&disk(900), "h/disk", Severity::Warn, "Disk / almost full");
    assert!(disk(899).is_empty());
    let (a, _) = one(|m, _| m.mem_used = 900);
    let x = chk(&a, "h/mem", Severity::Warn, "High memory");
    assert_eq!(x.detail, "90.0% (limit 90%)");
    let (a, _) = one(|m, _| {
        m.cores = 4;
        m.load1 = 9.0;
    });
    let x = chk(&a, "h/load", Severity::Warn, "High load");
    assert_eq!(x.detail, "9.00 on 4 cores (limit 8)");
    let (a, _) = one(|m, _| {
        m.cores = 4;
        m.load1 = 8.0;
    });
    assert!(a.is_empty());
    let (a, _) = one(|m, _| {
        m.wifi = Some(Wifi {
            iface: "wlan0".into(),
            quality: 0.0,
            signal: -80.0,
        })
    });
    let x = chk(&a, "h/wifi", Severity::Warn, "Weak Wi-Fi signal");
    assert_eq!(x.detail, "wlan0 -80 dBm (limit -75 dBm)");
    let (a, _) = one(|m, _| m.def_iface.clear());
    let x = chk(&a, "h/route", Severity::Crit, "No default route");
    assert_eq!(x.detail, "host has lost its uplink");
    let (a, _) = one(|_, s| s.failed_units = vec!["b.service".into(), "a.service".into()]);
    let x = chk(&a, "h/units", Severity::Warn, "2 systemd units failed");
    assert_eq!(
        (x.detail.as_str(), x.sig.as_str()),
        ("a.service, b.service", "a.service, b.service")
    );
    let (a, _) = one(|_, s| {
        s.platform = "darwin".into();
        s.failed_units = vec!["org.example.tunnel".into()];
    });
    let x = chk(&a, "h/units", Severity::Warn, "1 service failed");
    assert_eq!(x.params["platform"], "darwin");
    let pm2 = |status: &str, pid| Pm2Proc {
        name: "api".into(),
        status: status.into(),
        pid,
        restarts: 3,
        ..Default::default()
    };
    let (a, _) = one(|_, s| s.pm2 = vec![pm2("stopped", 0)]);
    let x = chk(
        &a,
        "h/pm2-api",
        Severity::Notice,
        "PM2 api stopped manually",
    );
    assert_eq!(
        (x.sig.as_str(), x.detail.as_str()),
        ("stopped", "restarts: 3")
    );
    let (a, _) = one(|_, s| s.pm2 = vec![pm2("errored", 0)]);
    let x = chk(&a, "h/pm2-api", Severity::Crit, "PM2 api errored");
    assert_eq!(x.sig, "errored");
    let (a, _) = one(|_, s| s.pm2 = vec![pm2("waiting restart", 0)]);
    chk(
        &a,
        "h/pm2-api",
        Severity::Warn,
        "PM2 api waiting to restart",
    );
    for quiet in ["launching", "stopping", "one-launch-status"] {
        let (a, _) = one(|_, s| s.pm2 = vec![pm2(quiet, 0)]);
        assert!(a.is_empty(), "{quiet}");
    }
    let (a, _) = one(|_, s| s.pm2 = vec![pm2("online", 0)]);
    let x = chk(&a, "h/pm2-api", Severity::Crit, "PM2 api has no PID");
    assert_eq!(x.sig, "nopid");
    assert_eq!(x.detail, "status online but no process");
    let (a, _) = one(|_, s| s.pm2 = vec![pm2("online", 7)]);
    assert!(a.is_empty());
}

#[test]
fn transient_scope_units_are_not_counted() {
    let (a, _) = one(|_, s| {
        s.failed_units = vec![
            "kbx-kbx_praktikum5_u1796613-r1796648512-26148.scope".into(),
            "a.service".into(),
        ]
    });
    let x = &a["h/units"];
    assert_eq!(x.title, "1 systemd unit failed");
    assert_eq!(x.detail, "a.service");
    let (a, _) = one(|_, s| s.failed_units = vec!["session-3.scope".into()]);
    assert!(a.is_empty());
}

#[test]
fn ignore_units_filters_failed_units() {
    let mut hosts = Hosts::new();
    set_host(&mut hosts, "h", &["motd-news.service"], 10.0, T0);
    let ignore: BTreeSet<String> = ["motd-news.service".to_string()].into();
    let mut act = BTreeMap::new();
    run_with(&mut act, &hosts, &ignore, vec![], T0);
    assert!(act.is_empty());
}

#[test]
fn ssh_brute_force_threshold() {
    let mut t = SshFailTracker::default();
    for i in 0..4 {
        t.note("h", "1.2.3.4", T0 + i);
    }
    let mut hosts = Hosts::new();
    set_host(&mut hosts, "h", &[], 10.0, T0);
    let mut act = BTreeMap::new();
    run_with(&mut act, &hosts, &BTreeSet::new(), t.counts(T0 + 10), T0);
    assert!(act.is_empty());
    t.note("h", "1.2.3.4", T0 + 5);
    run_with(&mut act, &hosts, &BTreeSet::new(), t.counts(T0 + 10), T0);
    let a = &act["h/sshfail-1.2.3.4"];
    assert_eq!(a.sev, Severity::Warn);
    assert_eq!(a.title, "SSH brute force from 1.2.3.4");
    assert_eq!(a.detail, "5 failures in 5 minutes (limit 5)");
}

#[test]
fn ssh_tracker_prunes_after_five_minutes() {
    let mut t = SshFailTracker::default();
    t.note("h", "1.2.3.4", T0);
    t.note("h", "1.2.3.4", T0 + 200_000);
    assert_eq!(
        t.counts(T0 + 300_000),
        vec![("h".into(), "1.2.3.4".into(), 2)]
    );
    assert_eq!(
        t.counts(T0 + 300_001),
        vec![("h".into(), "1.2.3.4".into(), 1)]
    );
    assert!(t.counts(T0 + 600_000).is_empty());
}

#[test]
fn stale_detail_uses_go_duration() {
    let mut hosts = Hosts::new();
    set_host(&mut hosts, "h", &[], 10.0, T0 - 80_000);
    let mut act = BTreeMap::new();
    run_with(&mut act, &hosts, &BTreeSet::new(), vec![], T0);
    let a = &act["h/stale"];
    assert_eq!(a.sev, Severity::Crit);
    assert_eq!(a.title, "Agent not reporting");
    assert_eq!(a.detail, "last seen 1m20s ago (limit 1m15s)");
}

#[test]
fn raised_event_shape() {
    let a = Alert {
        id: "h/mem".into(),
        sev: Severity::Warn,
        host: "h".into(),
        title: "High memory".into(),
        detail: "91.0%".into(),
        since: T0,
        sig: String::new(),
        ..Default::default()
    };
    let t = Transition {
        kind: TransitionKind::Raised,
        alert: a,
        prev: None,
    };
    let e = transition_event(&t, T0, &jkt());
    assert_eq!(e.msg, "RAISED High memory — 91.0%");
    assert_eq!(e.fields["state"], "raised");
    assert_eq!(e.code.as_deref(), Some("alert.raised"));
    assert_eq!((e.ts, e.last, e.count), (T0, T0, 1));
    assert_eq!(e.params["title"], "High memory");
    assert_eq!(e.params["detail"], "91.0%");
}

#[test]
fn order_and_key_helpers() {
    let mk = |sev, since| Alert {
        sev,
        since,
        ..Default::default()
    };
    let mut v = [
        mk(Severity::Warn, 1),
        mk(Severity::Crit, 9),
        mk(Severity::Warn, 0),
    ];
    v.sort_by(alert_order);
    let got: Vec<_> = v.iter().map(|a| (a.sev, a.since)).collect();
    assert_eq!(
        got,
        vec![
            (Severity::Crit, 9),
            (Severity::Warn, 0),
            (Severity::Warn, 1)
        ]
    );
    assert!(state_alert_key("units") && state_alert_key("pm2-api"));
    assert!(!state_alert_key("mem") && !state_alert_key("stale"));
}

#[test]
fn saved_alert_json_is_flat_with_sig() {
    let s = noc_domain::alert::SavedAlert {
        alert: Alert {
            id: "h/units".into(),
            sev: Severity::Warn,
            host: "h".into(),
            title: "t".into(),
            detail: "d".into(),
            since: 5,
            sig: "x".into(),
            ..Default::default()
        },
        sig: "x".into(),
    };
    let j = serde_json::to_string(&s).unwrap();
    assert_eq!(
        j,
        r#"{"id":"h/units","sev":"warn","host":"h","title":"t","detail":"d","since":5,"sig":"x"}"#
    );
    let back: noc_domain::alert::SavedAlert = serde_json::from_str(&j).unwrap();
    assert_eq!(back.sig, "x");
    assert_eq!(back.alert.id, "h/units");
}
