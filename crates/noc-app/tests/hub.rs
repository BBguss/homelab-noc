mod fakes;
use fakes::*;
use noc_domain::alert::{Alert, SavedAlert};
use noc_domain::event::Event;
use noc_domain::model::{Gpu, Metrics, State};
use noc_domain::severity::{Category, Severity};
use noc_proto::Ingest;

const T0: i64 = 1_700_000_000_000; // 2023-11-14 22:13:20 UTC = 2023-11-15 05:13 Asia/Jakarta

fn ev(id: &str, count: u32, fields: &[(&str, &str)]) -> Event {
    let mut e = Event {
        id: id.into(),
        ts: T0,
        last: T0,
        count,
        host: "ignored".into(),
        cat: Category::Ssh,
        sev: Severity::Warn,
        msg: "m".into(),
        ..Default::default()
    };
    for (k, v) in fields {
        e.set_field(*k, *v);
    }
    e
}

fn ing(host: &str, events: Vec<Event>) -> Ingest {
    Ingest {
        host: host.into(),
        events,
        ..Default::default()
    }
}

fn metrics(gpus: usize) -> Metrics {
    Metrics {
        ts: T0,
        mem_total: 200,
        mem_used: 50,
        gpus: (0..gpus)
            .map(|i| Gpu {
                index: i as i32,
                util: 10.0 + i as f64,
                temp: 40.0,
                mem_total: 8000.0,
                mem_used: 2000.0,
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    }
}

#[test]
fn ingest_upserts_event_by_id() {
    let mut r = rig();
    r.hub.ingest(ing("h", vec![ev("e1", 1, &[])]), T0);
    r.hub.ingest(ing("h", vec![ev("e1", 4, &[])]), T0 + 1);
    assert_eq!(r.hub.events().len(), 1);
    assert_eq!(r.hub.events()[0].count, 4);
    assert_eq!(r.hub.events()[0].host, "h");
    // The repeat is live at once but journaled only after the coalescing window.
    assert_eq!(r.log.all.lock().unwrap().len(), 1);
    r.hub.eval(T0 + noc_app::JOURNAL_COALESCE_MS);
    let all = r.log.all.lock().unwrap();
    let e1: Vec<_> = all.iter().filter(|e| e.id == "e1").collect();
    assert_eq!(e1.len(), 2);
    assert_eq!(e1[1].count, 4);
}

#[test]
fn repeating_event_journals_at_most_once_per_window() {
    let mut r = rig();
    for i in 0..120 {
        r.hub
            .ingest(ing("h", vec![ev("spam", i + 1, &[])]), T0 + i as i64 * 1000);
    }
    // 120 s of one update per second: the first write plus one per 30 s window.
    let n = r.log.all.lock().unwrap().len();
    assert!((4..=5).contains(&n), "{n} journal lines");
    assert_eq!(
        r.bus.count("event"),
        120,
        "the live view still gets every update"
    );
    r.hub.flush_journal(T0 + 121_000);
    let all = r.log.all.lock().unwrap();
    assert_eq!(all.last().unwrap().count, 120, "the final count is kept");
}

#[test]
fn frequent_web_access_raises_one_alert() {
    let mut r = rig();
    let acc = |count: u32| {
        let mut e = ev(
            "web1",
            count,
            &[("user", "admin"), ("ip", "100.64.0.9"), ("service", "DSM")],
        );
        e.cat = Category::Auth;
        e.sev = Severity::Notice;
        e.code = Some("web.access".into());
        e
    };
    r.hub.ingest(ing("nas", vec![acc(59)]), T0);
    assert!(
        !r.hub
            .active_alerts()
            .contains_key("nas/webaccess-admin-100.64.0.9")
    );
    r.hub.ingest(ing("nas", vec![acc(60)]), T0 + 1000);
    let a = &r.hub.active_alerts()["nas/webaccess-admin-100.64.0.9"];
    assert_eq!(a.sev, Severity::Warn);
    assert_eq!(a.title, "Repeated web logins: admin from 100.64.0.9");
    // An hour later without new accesses it clears.
    r.hub.ingest(ing("nas", vec![]), T0 + 3_700_000);
    assert!(
        !r.hub
            .active_alerts()
            .contains_key("nas/webaccess-admin-100.64.0.9")
    );
}

#[test]
fn empty_id_is_ignored() {
    let mut r = rig();
    r.hub.ingest(ing("h", vec![ev("", 1, &[])]), T0);
    assert!(r.hub.events().is_empty());
}

#[test]
fn ssh_failures_counted_by_count_delta() {
    let mut r = rig();
    let f = [("result", "fail"), ("ip", "203.0.113.5")];
    r.hub.ingest(ing("h", vec![ev("s1", 3, &f)]), T0);
    assert!(r.hub.active_alerts().is_empty());
    r.hub.ingest(ing("h", vec![ev("s1", 5, &f)]), T0 + 1000);
    r.hub.eval(T0 + 1000);
    assert!(r.hub.active_alerts().contains_key("h/sshfail-203.0.113.5"));
}

#[test]
fn ssh_failures_without_ip_or_fail_are_not_noted() {
    let mut r = rig();
    r.hub
        .ingest(ing("h", vec![ev("a", 9, &[("result", "fail")])]), T0);
    r.hub
        .ingest(ing("h", vec![ev("b", 9, &[("ip", "203.0.113.5")])]), T0);
    assert!(r.hub.active_alerts().is_empty());
}

#[test]
fn event_ring_trims_to_3000_after_3750() {
    let mut r = rig();
    let evs: Vec<Event> = (0..3750).map(|i| ev(&format!("e{i}"), 1, &[])).collect();
    r.hub.ingest(ing("h", evs), T0);
    assert_eq!(r.hub.events().len(), 3750);
    r.hub.ingest(ing("h", vec![ev("last", 1, &[])]), T0);
    assert_eq!(r.hub.events().len(), 3000);
    assert_eq!(r.hub.events().last().unwrap().id, "last");
    assert_eq!(r.hub.events()[0].id, "e751");
    // index stays valid after the rebuild
    r.hub.ingest(ing("h", vec![ev("e3000", 7, &[])]), T0);
    assert_eq!(r.hub.events().len(), 3000);
    assert_eq!(
        r.hub
            .events()
            .iter()
            .find(|e| e.id == "e3000")
            .unwrap()
            .count,
        7
    );
}

#[test]
fn history_pads_missing_gpu_with_minus_one() {
    let mut r = rig();
    let mut m1 = metrics(2);
    m1.ts = 1;
    let mut m2 = metrics(1);
    m2.ts = 2;
    r.hub.ingest(
        Ingest {
            host: "h".into(),
            metrics: Some(m1),
            ..Default::default()
        },
        T0,
    );
    r.hub.ingest(
        Ingest {
            host: "h".into(),
            metrics: Some(m2),
            ..Default::default()
        },
        T0 + 1,
    );
    let snap = r.hub.snapshot(T0 + 2);
    let h = &snap.hosts[0].hist;
    assert_eq!(h.ts, vec![1, 2]);
    assert_eq!(h.gutil[1], vec![11.0, -1.0]);
    assert_eq!(h.gtemp[1], vec![40.0, -1.0]);
    assert_eq!(h.gmem[1], vec![25.0, -1.0]);
    assert_eq!(h.mem, vec![25.0, 25.0]);
}

#[test]
fn history_ring_keeps_last_1800_in_order() {
    let mut r = rig();
    for i in 0..1805 {
        let mut m = metrics(0);
        m.ts = i;
        r.hub.ingest(
            Ingest {
                host: "h".into(),
                metrics: Some(m),
                ..Default::default()
            },
            T0,
        );
    }
    let h = r.hub.snapshot(T0).hosts[0].hist.clone();
    assert_eq!(h.ts.len(), 1800);
    assert_eq!(h.ts[0], 5);
    assert_eq!(h.ts[1799], 1804);
}

#[test]
fn start_logs_hub_start_event_with_loaded_alert_count() {
    let alerts = MemAlerts::default();
    *alerts.saved.lock().unwrap() = vec![SavedAlert {
        alert: Alert {
            id: "h/x".into(),
            host: "h".into(),
            ..Default::default()
        },
        sig: "s".into(),
    }];
    let mut r = rig_with(MemLog::default(), alerts);
    let n = r.hub.start(T0);
    assert_eq!(n, 1);
    let e = &r.hub.events()[0];
    assert_eq!(e.id, format!("hub-start-{T0}000000"));
    assert_eq!(
        e.msg,
        "NOC hub 9.9 started; 1 active alerts loaded from disk"
    );
    assert_eq!(e.cat, Category::Sys);
    assert_eq!(e.sev, Severity::Notice);
    assert_eq!(e.host, "hubhost");
    assert_eq!(e.code.as_deref(), Some("hub.started"));
    assert_eq!(e.params["version"], "9.9");
    assert_eq!(e.params["alerts"], "1");
    assert_eq!(r.log.pruned.lock().unwrap().as_slice(), ["2023-11-01"]);
}

#[test]
fn start_loads_events_and_caps_at_3000() {
    let log = MemLog::default();
    {
        let mut d = log.days.lock().unwrap();
        d.insert(
            "2023-11-15".into(),
            (0..3100).map(|i| ev(&format!("e{i}"), 1, &[])).collect(),
        );
        d.insert("2023-11-13".into(), vec![ev("old", 1, &[])]);
    }
    let mut r = rig_with(log, MemAlerts::default());
    r.hub.start(T0);
    // 3000 loaded + hub start event
    assert_eq!(r.hub.events().len(), 3001);
    assert_eq!(r.hub.events()[0].id, "e100");
}

#[test]
fn loaded_alert_sig_prevents_spurious_update() {
    let alerts = MemAlerts::default();
    let mut r0 = rig();
    // Learn what the evaluator produces, then reuse it as "saved".
    let st = State {
        failed_units: vec!["a.service".into()],
        ..Default::default()
    };
    r0.hub.ingest(
        Ingest {
            host: "h".into(),
            state: Some(st.clone()),
            ..Default::default()
        },
        T0,
    );
    let produced: Vec<Alert> = r0.hub.active_alerts().values().cloned().collect();
    assert_eq!(produced.len(), 1);
    assert_eq!(produced[0].sig, "a.service");
    *alerts.saved.lock().unwrap() = produced
        .into_iter()
        .map(|a| SavedAlert {
            sig: "a.service".into(),
            alert: Alert {
                sig: String::new(),
                ..a
            },
        })
        .collect();

    let mut r = rig_with(MemLog::default(), alerts);
    r.hub.start(T0 + 5000);
    let before = r.hub.events().len();
    r.hub.ingest(
        Ingest {
            host: "h".into(),
            state: Some(st),
            ..Default::default()
        },
        T0 + 6000,
    );
    assert_eq!(r.hub.events().len(), before, "no transition event expected");
    assert_eq!(r.hub.active_alerts().len(), 1);
}

#[test]
fn eval_publishes_alerts_only_on_change_or_every_5s() {
    let mut r = rig();
    let st = State {
        failed_units: vec!["a.service".into()],
        ..Default::default()
    };
    // second % 5 != 0 -> change publishes once
    let t = T0 + 1000; // :21 s
    assert_ne!((t / 1000) % 60 % 5, 0);
    r.hub.ingest(
        Ingest {
            host: "h".into(),
            state: Some(st),
            ..Default::default()
        },
        t,
    );
    assert_eq!(r.bus.count("alerts"), 1);
    assert_eq!(r.alerts.saved.lock().unwrap().len(), 1);
    let saves = *r.alerts.saves.lock().unwrap();
    r.bus.clear();
    r.hub.eval(t + 1000); // :22 no change
    assert_eq!(r.bus.count("alerts"), 0);
    r.hub.eval(t + 4000); // :25 refresh
    assert_eq!(r.bus.count("alerts"), 1);
    assert_eq!(*r.alerts.saves.lock().unwrap(), saves);
}

#[test]
fn ingest_publishes_host_and_events() {
    let mut r = rig();
    let out = r.hub.ingest(ing("h", vec![ev("e1", 1, &[])]), T0);
    assert_eq!(out.name, "h");
    assert!(out.online);
    assert_eq!(out.last_seen, T0);
    assert_eq!(r.bus.count("event"), 1);
    assert_eq!(r.bus.count("host"), 1);
}

#[test]
fn snapshot_caps_events_at_500_and_sorts_hosts() {
    let mut r = rig();
    for h in ["zeta", "alpha", "mid"] {
        r.hub.ingest(ing(h, vec![]), T0);
    }
    let evs: Vec<Event> = (0..600).map(|i| ev(&format!("e{i}"), 1, &[])).collect();
    r.hub.ingest(ing("alpha", evs), T0);
    let s = r.hub.snapshot(T0 + 20_000);
    assert_eq!(s.version, "9.9");
    assert_eq!(s.now, T0 + 20_000);
    assert_eq!(s.events.len(), 500);
    assert_eq!(s.events[0].id, "e100");
    let names: Vec<_> = s.hosts.iter().map(|h| h.host.name.as_str()).collect();
    assert_eq!(names, ["alpha", "mid", "zeta"]);
    let link = |ms| {
        let h = &r.hub.snapshot(T0 + ms).hosts[0].host;
        (h.link.clone(), h.online)
    };
    assert_eq!(link(14_000), ("live".into(), true));
    assert_eq!(link(20_000), ("late".into(), true));
    assert_eq!(link(75_000), ("down".into(), false));
}

#[test]
fn events_for_day_delegates_to_log() {
    let mut r = rig();
    r.hub.ingest(ing("h", vec![ev("e1", 1, &[])]), T0);
    assert_eq!(r.hub.events_for_day("2023-11-15").unwrap().len(), 1);
    assert!(r.hub.events_for_day("2023-11-14").unwrap().is_empty());
}

#[test]
fn record_logs_publishes_and_keeps_ids_unique() {
    let mut r = rig();
    let mut p = noc_domain::event::Fields::new();
    p.insert("ip".into(), "192.0.2.7".into());
    p.insert("method".into(), "password".into());
    for _ in 0..2 {
        r.hub.record(
            Category::Auth,
            Severity::Notice,
            "auth.login_failed",
            "Dashboard sign-in failed".into(),
            p.clone(),
            T0,
        );
    }
    let evs = r.hub.events();
    assert_eq!(evs.len(), 2);
    assert_ne!(evs[0].id, evs[1].id);
    let e = &evs[0];
    assert!(e.id.starts_with("auth-login_failed-"), "{}", e.id);
    assert_eq!((e.cat, e.sev), (Category::Auth, Severity::Notice));
    assert_eq!(e.host, "hubhost");
    assert_eq!(e.code.as_deref(), Some("auth.login_failed"));
    assert_eq!(e.params["ip"], "192.0.2.7");
    assert!(e.fields.is_empty(), "not counted as an SSH failure");
    assert_eq!(r.bus.count("event"), 2);
    assert_eq!(r.hub.events_for_day("2023-11-15").unwrap().len(), 2);
}

#[test]
fn probe_logins_fold_into_one_rolling_event_and_journal_rarely() {
    let mut r = rig();
    let f = [
        ("user", "atlas"),
        ("ip", "100.64.80.95"),
        ("method", "password"),
    ];
    let mut login = ev("k-1", 1, &f);
    login.code = Some("ssh.login_ok".into());
    let mut close = ev("c-1", 1, &[("user", "atlas"), ("ip", "100.64.80.95")]);
    close.code = Some("ssh.session_closed".into());
    for i in 0..360u32 {
        let t = T0 + i as i64 * 10_000;
        login.count = i + 1;
        close.count = i + 1;
        r.hub
            .ingest(ing("atlas", vec![login.clone(), close.clone()]), t);
    }
    r.hub.flush_journal(T0 + 3_700_000);
    let evs = r.hub.events();
    let rolling: Vec<_> = evs
        .iter()
        .filter(|e| e.code.as_deref() == Some("ssh.login_repeated"))
        .collect();
    assert_eq!(rolling.len(), 1);
    assert!(rolling[0].count >= 350, "{}", rolling[0].count);
    assert!(
        evs.iter()
            .all(|e| e.code.as_deref() != Some("ssh.session_closed") || e.count < 6),
        "closes after classification are folded away"
    );
    let n = r.log.all.lock().unwrap().len();
    assert!(n < 30, "{n} journal lines for an hour of probes");
}

#[test]
fn oom_counter_and_kernel_line_raise_one_oom_alert() {
    let mut r = rig();
    let with = |n: u64| Ingest {
        host: "kb".into(),
        metrics: Some(Metrics {
            oom_kills: Some(n),
            def_iface: "eth0".into(),
            ..metrics(0)
        }),
        ..Default::default()
    };
    r.hub.ingest(with(3), T0);
    assert!(
        !r.hub.active_alerts().contains_key("kb/oom"),
        "baseline only"
    );
    r.hub.ingest(with(4), T0 + 2_000);
    let mut kill = ev("k1", 1, &[]);
    kill.cat = Category::Kernel;
    kill.sev = Severity::Crit;
    kill.code = Some("kernel.oom".into());
    kill.msg = "Out of memory: Killed process 4242 (python3) total-vm:1kB, anon-rss:8687500kB, file-rss:1024kB, shmem-rss:0kB".into();
    r.hub.ingest(
        Ingest {
            events: vec![kill],
            ..with(4)
        },
        T0 + 3_000,
    );
    let a = &r.hub.active_alerts()["kb/oom"];
    assert_eq!(a.sev, Severity::Crit);
    assert_eq!(a.detail, "killed python3 (8.9 GB)");
    let raised = r
        .hub
        .events()
        .iter()
        .filter(|e| e.code.as_deref() == Some("alert.raised") && e.fields["alert"] == "kb/oom")
        .count();
    assert_eq!(raised, 1);
}

fn alert_events(r: &Rig, code: &str) -> Vec<Event> {
    r.hub
        .events()
        .iter()
        .filter(|e| e.code.as_deref() == Some(code))
        .cloned()
        .collect()
}

fn hot(host: &str, t: f64) -> Ingest {
    use noc_domain::{hw::Hardware, inv::Inventory};
    let mut hw = Hardware::default();
    hw.cpu.temp = Some(t);
    Ingest {
        inv: Some(Inventory {
            hardware: Some(hw),
            ..Default::default()
        }),
        ..ing(host, vec![])
    }
}

#[test]
fn a_short_spike_is_history_not_an_alert() {
    let mut r = rig();
    for i in 0..60 {
        r.hub.ingest(hot("h", 90.0), T0 + i * 1000);
    }
    r.hub.ingest(hot("h", 60.0), T0 + 60_000);
    assert!(r.hub.active_alerts().is_empty());
    assert!(alert_events(&r, "alert.raised").is_empty());
    let n = alert_events(&r, "alert.suppressed");
    assert_eq!(n.len(), 1);
    assert_eq!(n[0].params["max_ms"], "60000");
    assert_eq!(r.hub.events_for_day("2023-11-15").unwrap().len(), 1);
}

#[test]
fn a_shared_outage_is_one_alert_on_the_hub_host() {
    let mut r = rig();
    r.hub.start(T0);
    for h in ["hubhost", "nas", "pi", "mini"] {
        r.hub.ingest(ing(h, vec![]), T0 + 80_000);
    }
    for i in 81..200 {
        r.hub.ingest(ing("hubhost", vec![]), T0 + i * 1000);
    }
    let up = alert_events(&r, "alert.raised");
    assert_eq!(up.len(), 1, "{up:?}");
    assert_eq!(up[0].host, "hubhost");
    assert_eq!(up[0].fields["acode"], "hub.link");
    assert_eq!(up[0].params["hosts"], "mini,nas,pi");
    // The saved copy is enough for the next hub process.
    let mut r = rig_with(r.log.clone(), r.alerts.clone());
    assert_eq!(r.hub.start(T0 + 300_000), 1);
    r.hub.eval(T0 + 500_000);
    assert!(r.hub.active_alerts().contains_key("hubhost/outage"));
}

#[test]
fn maintenance_is_logged_and_what_holds_at_the_end_is_raised() {
    let mut r = rig();
    r.hub.maintenance_start("h", 60, "", "me", T0).unwrap();
    r.hub.ingest(hot("h", 97.0), T0);
    r.hub.eval(T0 + 1000);
    assert!(r.hub.active_alerts().is_empty());
    let n = alert_events(&r, "alert.suppressed");
    assert_eq!(n[0].fields["maintenance"], "1");
    assert!(r.hub.maintenance_end("h", "me", T0 + 1500));
    r.hub.eval(T0 + 2000);
    let up = alert_events(&r, "alert.raised");
    assert_eq!(up.len(), 1);
    assert!(!up[0].fields.contains_key("maintenance"));
    // An alert that clears during maintenance is marked, so nobody is messaged.
    r.hub
        .maintenance_start("h", 60, "", "me", T0 + 2500)
        .unwrap();
    r.hub.ingest(hot("h", 50.0), T0 + 3000);
    r.hub.ingest(hot("h", 50.0), T0 + 64_000);
    assert_eq!(
        alert_events(&r, "alert.cleared")[0].fields["maintenance"],
        "1"
    );
}

#[test]
fn the_build_of_the_hub_is_in_the_snapshot_and_makes_agents_old() {
    let mut c = cfg();
    (c.build, c.built) = ("abc1234".into(), 2000);
    let mut hub = noc_app::Hub::new(
        c,
        Box::new(MemLog::default()),
        Box::new(MemAlerts::default()),
        std::sync::Arc::new(RecBus::default()),
    );
    let mut i = ing("h", vec![]);
    i.state = Some(State {
        agent_build: "0ld".into(),
        agent_built: 1000,
        ..Default::default()
    });
    hub.ingest(i, T0);
    let s = hub.snapshot(T0);
    assert_eq!((s.build.as_str(), s.built), ("abc1234", 2000));
    assert_eq!(s.alerts[0].alert.code, "agent.old");
}

#[test]
fn routine_sudo_folds_and_is_journaled_every_ten_minutes() {
    let mut r = rig();
    for n in 0..200u32 {
        let t = 1_000_000 + i64::from(n) * 5_000;
        let mut e = ev(&format!("s{n}"), 1, &[("user", "app")]);
        e.cat = Category::Auth;
        e.code = Some("sudo.command".into());
        e.ts = t;
        e.last = t;
        e.params.insert("target".into(), "root".into());
        e.params.insert("cmd".into(), "/usr/local/bin/job".into());
        r.hub.ingest(ing("forge", vec![e]), t);
    }
    let rolled: Vec<&Event> = r
        .hub
        .events()
        .iter()
        .filter(|e| e.id.starts_with("fold-"))
        .collect();
    assert_eq!(rolled.len(), 1);
    assert_eq!(rolled[0].count, 198);
    assert_eq!(r.hub.events().len(), 3);
    // Two listed, the rolling event's first version and one ten minutes later.
    assert_eq!(r.log.all.lock().unwrap().len(), 4);
    r.hub.flush_journal(2_000_000);
    assert_eq!(r.log.all.lock().unwrap().last().unwrap().count, 198);
}

#[test]
fn rolling_event_is_journaled_on_entering_a_new_hour() {
    let mut r = rig();
    // 3_585_000 ms is fifteen seconds before a full hour.
    for n in 0..5u32 {
        let t = 3_585_000 + i64::from(n) * 5_000;
        let mut e = ev(&format!("s{n}"), 1, &[("user", "app")]);
        e.code = Some("sudo.command".into());
        e.ts = t;
        e.last = t;
        hub_ingest(&mut r, e, t);
    }
    let all = r.log.all.lock().unwrap();
    let rolled: Vec<u32> = all
        .iter()
        .filter(|e| e.id.starts_with("fold-"))
        .map(|e| e.count)
        .collect();
    assert_eq!(rolled, [1, 2]);
}

fn hub_ingest(r: &mut Rig, e: Event, t: i64) {
    r.hub.ingest(ing("forge", vec![e]), t);
}

#[test]
fn folded_unit_lines_do_not_hide_restarts_from_flap_and_unit_alerts() {
    use noc_domain::inv::{Inventory, Unit};
    let mut r = rig();
    for n in 1..=12u32 {
        let t = T0 + i64::from(n) * 20_000;
        let events = ["unit.failed", "unit.recovered"]
            .iter()
            .map(|code| {
                let mut e = ev(&format!("{code}-{n}"), 1, &[("unit", "app.service")]);
                e.cat = Category::Svc;
                e.code = Some((*code).into());
                e.msg = format!("app.service: {code}");
                e.ts = t;
                e.last = t;
                e
            })
            .collect();
        let mut inp = ing("forge", events);
        inp.state = Some(State {
            failed_units: vec!["app.service".into()],
            ..Default::default()
        });
        inp.inv = Some(Inventory {
            units: vec![Unit {
                name: "app.service".into(),
                sub: "running".into(),
                active: "active".into(),
                restarts: n,
                ..Default::default()
            }],
            ..Default::default()
        });
        r.hub.ingest(inp, t);
    }
    assert!(r.hub.events().iter().any(|e| e.id.starts_with("fold-")));
    let out = r.hub.snapshot(T0 + 240_000);
    // 12 inventories, the first is the baseline: 11 restarts, each counted.
    assert_eq!(out.hosts[0].host.flaps["u|app.service"], 11);
    let ids: Vec<&String> = r.hub.active_alerts().keys().collect();
    assert!(ids.iter().any(|i| i.contains("flap-")), "{ids:?}");
    assert!(ids.iter().any(|i| i.ends_with("units")), "{ids:?}");
}
