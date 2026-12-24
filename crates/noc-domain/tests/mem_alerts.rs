//! Memory exhaustion: hysteresis + hold on threshold alerts, mempressure, oom, mlock, and the
//! OOM victim parser. Modelled on a 62 GB machine with 2 GB swap.
mod common;
use common::{T0, classifier, kern, must_keep};
use noc_domain::alert::{
    Alert, AlertInput, HostView, MIN_HOLD_MS, Transition, TransitionKind, evaluate_with,
    top_procs_text,
};
use noc_domain::classify::oom_victim;
use noc_domain::inv::{Container, Inventory};
use noc_domain::memwatch::{MemWatch, OOM_HOLD_MS, PRESSURE_HOLD_MS};
use noc_domain::model::{Metrics, Psi, TopProc};
use noc_domain::severity::Severity;
use std::collections::{BTreeMap, BTreeSet};

const GB: u64 = 1_000_000_000;

fn eval(
    act: &mut BTreeMap<String, Alert>,
    m: &Metrics,
    inv: Option<&Inventory>,
    mw: &mut MemWatch,
    now: i64,
) -> Vec<Transition> {
    let extra = mw.alerts(now);
    let input = AlertInput {
        hosts: vec![HostView {
            name: "pi",
            last_seen_ms: now,
            metrics: Some(m),
            state: None,
            inv,
        }],
        ignore_units: &BTreeSet::new(),
        ssh_brute: vec![],
        web_access: vec![],
        flaps: vec![],
        capacity: vec![],
        now_ms: now,
        ..Default::default()
    };
    evaluate_with(act, &input, &extra)
}

fn mem(pct: f64) -> Metrics {
    Metrics {
        mem_total: 1000 * GB / 10,
        mem_used: (pct * GB as f64) as u64,
        def_iface: "eth0".into(),
        ..Default::default()
    }
}

fn kinds(ts: &[Transition], id: &str) -> Vec<TransitionKind> {
    ts.iter()
        .filter(|t| t.alert.id == id)
        .map(|t| t.kind)
        .collect()
}

#[test]
fn high_memory_does_not_flap_around_90() {
    let (mut act, mut mw) = (BTreeMap::new(), MemWatch::default());
    let mut log = vec![];
    // one hour of 89.9 / 90.1 alternating every 10 s (the 2026-12-11 pattern)
    for i in 0..360 {
        let p = if i % 2 == 0 { 90.1 } else { 89.9 };
        log.extend(eval(&mut act, &mem(p), None, &mut mw, T0 + i * 10_000));
    }
    assert_eq!(kinds(&log, "pi/mem"), [TransitionKind::Raised], "{log:?}");
    // 86 % keeps it (hysteresis), well after the hold
    let t = T0 + 3_700_000;
    assert!(eval(&mut act, &mem(86.0), None, &mut mw, t).is_empty());
    assert_eq!(act["pi/mem"].detail, "86.0% (limit 90%)");
    // below 85 % it clears
    let ts = eval(&mut act, &mem(84.9), None, &mut mw, t + 10_000);
    assert_eq!(kinds(&ts, "pi/mem"), [TransitionKind::Cleared]);
}

#[test]
fn high_memory_holds_for_minimum_time() {
    let (mut act, mut mw) = (BTreeMap::new(), MemWatch::default());
    eval(&mut act, &mem(95.0), None, &mut mw, T0);
    // a sudden drop right after raising does not clear it yet
    assert!(eval(&mut act, &mem(40.0), None, &mut mw, T0 + 10_000).is_empty());
    assert!(act.contains_key("pi/mem"));
    let ts = eval(&mut act, &mem(40.0), None, &mut mw, T0 + MIN_HOLD_MS);
    assert_eq!(kinds(&ts, "pi/mem"), [TransitionKind::Cleared]);
}

#[test]
fn disk_and_load_use_hysteresis() {
    let (mut act, mut mw) = (BTreeMap::new(), MemWatch::default());
    let disk = |p: u64| Metrics {
        disk_total: 1000,
        disk_used: p * 10,
        ..mem(10.0)
    };
    eval(&mut act, &disk(96), None, &mut mw, T0);
    assert_eq!(act["pi/disk"].sev, Severity::Crit);
    eval(&mut act, &disk(94), None, &mut mw, T0 + 10_000);
    assert_eq!(
        act["pi/disk"].sev,
        Severity::Crit,
        "crit holds 2 points below"
    );
    eval(&mut act, &disk(92), None, &mut mw, T0 + 20_000);
    assert_eq!(act["pi/disk"].sev, Severity::Warn);
    eval(&mut act, &disk(89), None, &mut mw, T0 + MIN_HOLD_MS);
    assert_eq!(
        act["pi/disk"].sev,
        Severity::Warn,
        "warn holds 2 points below"
    );
    eval(
        &mut act,
        &disk(87),
        None,
        &mut mw,
        T0 + MIN_HOLD_MS + 10_000,
    );
    assert!(!act.contains_key("pi/disk"));

    let load = |l: f64| Metrics {
        cores: 4,
        load1: l,
        ..mem(10.0)
    };
    eval(&mut act, &load(8.5), None, &mut mw, T0);
    assert!(act.contains_key("pi/load"));
    eval(&mut act, &load(7.0), None, &mut mw, T0 + MIN_HOLD_MS);
    assert!(act.contains_key("pi/load"), "stays above 1.5 per core");
    eval(
        &mut act,
        &load(6.0),
        None,
        &mut mw,
        T0 + MIN_HOLD_MS + 10_000,
    );
    assert!(!act.contains_key("pi/load"));
}

fn procs() -> Vec<TopProc> {
    vec![
        TopProc {
            pid: 10,
            name: "llama-server".into(),
            user: "llm".into(),
            rss: 12_300_000_000,
            unit: "llm".into(),
        },
        TopProc {
            pid: 11,
            name: "python".into(),
            user: "root".into(),
            rss: 8_900_000_000,
            unit: "docker:3f2a9c1b7d2e".into(),
        },
        TopProc {
            pid: 12,
            name: "ollama".into(),
            user: "ollama".into(),
            rss: 900_000_000,
            unit: "ollama".into(),
        },
    ]
}

#[test]
fn high_memory_detail_lists_top_processes() {
    let inv = Inventory {
        containers: Some(vec![Container {
            id: "3f2a9c1b7d2e4f5a6b7c".into(),
            name: "speech".into(),
            ..Default::default()
        }]),
        ..Default::default()
    };
    let (mut act, mut mw) = (BTreeMap::new(), MemWatch::default());
    let m = Metrics {
        top_procs: procs(),
        ..mem(92.0)
    };
    eval(&mut act, &m, Some(&inv), &mut mw, T0);
    assert_eq!(
        act["pi/mem"].detail,
        "92.0% (limit 90%) · llama-server 12 GB (llm), python 8.9 GB (speech), ollama 900 MB"
    );
    // without the inventory the container id is shown
    assert_eq!(
        top_procs_text(&procs(), None, 2),
        "llama-server 12 GB (llm), python 8.9 GB (docker:3f2a9c1b7d2e)"
    );
}

fn pressure(full: f64, swap_pct: f64, used_pct: f64) -> Metrics {
    Metrics {
        psi: Some(Psi {
            mem_full: full,
            ..Default::default()
        }),
        swap_total: 2 * GB,
        swap_used: (swap_pct / 100.0 * 2.0 * GB as f64) as u64,
        ..mem(used_pct)
    }
}

/// Feed one sample to the watcher and evaluate, like the hub's ingest + eval.
fn step(
    act: &mut BTreeMap<String, Alert>,
    mw: &mut MemWatch,
    m: &Metrics,
    now: i64,
) -> Vec<Transition> {
    mw.observe("pi", m, now);
    eval(act, m, None, mw, now)
}

#[test]
fn mempressure_warns_only_when_psi_lasts_a_minute() {
    let (mut act, mut mw) = (BTreeMap::new(), MemWatch::default());
    for i in 0..6 {
        step(
            &mut act,
            &mut mw,
            &pressure(12.0, 0.0, 70.0),
            T0 + i * 10_000,
        );
        assert!(!act.contains_key("pi/mempressure"), "after {}s", i * 10);
    }
    let ts = step(&mut act, &mut mw, &pressure(12.0, 0.0, 70.0), T0 + 60_000);
    assert_eq!(kinds(&ts, "pi/mempressure"), [TransitionKind::Raised]);
    let a = &act["pi/mempressure"];
    assert_eq!(
        (a.sev, a.title.as_str()),
        (Severity::Warn, "Memory pressure")
    );
    assert_eq!(
        a.detail,
        "PSI full 12% (limit 10%) · swap 0% · 30 GB available"
    );
    // a dip breaks the streak only for raising; the active alert holds (PSI still >= 5)
    step(&mut act, &mut mw, &pressure(6.0, 0.0, 70.0), T0 + 70_000);
    step(
        &mut act,
        &mut mw,
        &pressure(6.0, 0.0, 70.0),
        T0 + 70_000 + PRESSURE_HOLD_MS,
    );
    assert!(act.contains_key("pi/mempressure"));
    // calm for the hold time: clears
    step(&mut act, &mut mw, &pressure(1.0, 0.0, 70.0), T0 + 300_000);
    let ts = step(
        &mut act,
        &mut mw,
        &pressure(1.0, 0.0, 70.0),
        T0 + 300_000 + PRESSURE_HOLD_MS,
    );
    assert_eq!(kinds(&ts, "pi/mempressure"), [TransitionKind::Cleared]);
}

#[test]
fn mempressure_crit_and_swap_rules() {
    let (mut act, mut mw) = (BTreeMap::new(), MemWatch::default());
    // PSI full >= 30 %: crit at once
    step(&mut act, &mut mw, &pressure(31.0, 0.0, 70.0), T0);
    assert_eq!(act["pi/mempressure"].sev, Severity::Crit);

    let (mut act, mut mw) = (BTreeMap::new(), MemWatch::default());
    // swap 85 % but plenty available: nothing
    step(&mut act, &mut mw, &pressure(0.0, 85.0, 80.0), T0);
    assert!(!act.contains_key("pi/mempressure"));
    // swap 85 % with 8 % available: warn
    step(&mut act, &mut mw, &pressure(0.0, 85.0, 92.0), T0 + 10_000);
    assert_eq!(act["pi/mempressure"].sev, Severity::Warn);
    // swap 97 % with 3 % available: crit (the 15:53 → 16:04 slide)
    let m = Metrics {
        top_procs: procs(),
        ..pressure(4.0, 97.0, 97.0)
    };
    let ts = step(&mut act, &mut mw, &m, T0 + 20_000);
    assert_eq!(kinds(&ts, "pi/mempressure"), [TransitionKind::Escalated]);
    assert_eq!(
        act["pi/mempressure"].detail,
        "PSI full 4% (limit 10%) · swap 97% · 3.0 GB available · llama-server 12 GB (llm), python 8.9 GB (docker:3f2a9c1b7d2e), ollama 900 MB"
    );
    // no swap at all: the swap rule never fires
    let (mut act, mut mw) = (BTreeMap::new(), MemWatch::default());
    let m = Metrics {
        swap_total: 0,
        swap_used: 0,
        ..pressure(0.0, 0.0, 99.0)
    };
    step(&mut act, &mut mw, &m, T0);
    assert!(!act.contains_key("pi/mempressure"));
}

const OOM_LINE: &str = "Out of memory: Killed process 4242 (python3) total-vm:12000000kB, anon-rss:8687500kB, file-rss:1024kB, shmem-rss:0kB, UID:1000 pgtables:20000kB oom_score_adj:0";

#[test]
fn oom_victim_is_extracted() {
    let v = oom_victim(OOM_LINE).unwrap();
    assert_eq!((v.pid, v.name.as_str()), (4242, "python3"));
    assert_eq!(v.rss, (8_687_500 + 1024) * 1024);
    assert!(!v.cgroup);
    let cg = oom_victim("Memory cgroup out of memory: Killed process 77 (node) total-vm:1kB, anon-rss:2048kB, file-rss:0kB, shmem-rss:0kB").unwrap();
    assert!(cg.cgroup);
    assert_eq!(cg.rss, 2048 * 1024);
    assert_eq!(oom_victim("Killed process 5 (a b)").unwrap().name, "a b");
    assert!(oom_victim("python3 invoked oom-killer: gfp_mask=0x140cca").is_none());
    assert!(oom_victim("oom_reaper: reaped process 4242 (python3)").is_none());
    // the classifier puts the victim in params
    let mut c = classifier();
    let ev = must_keep(&mut c, kern(T0, OOM_LINE));
    assert_eq!(ev.code.as_deref(), Some("kernel.oom"));
    assert_eq!(ev.params["proc"], "python3");
    assert_eq!(ev.params["pid"], "4242");
    assert_eq!(ev.params["rss"], ((8_687_500u64 + 1024) * 1024).to_string());
}

fn with_oom(n: u64) -> Metrics {
    Metrics {
        oom_kills: Some(n),
        ..mem(50.0)
    }
}

#[test]
fn oom_alert_from_counter_lives_30_minutes() {
    let (mut act, mut mw) = (BTreeMap::new(), MemWatch::default());
    // the first counter value is only a baseline (hub restart / new agent)
    step(&mut act, &mut mw, &with_oom(3), T0);
    assert!(!act.contains_key("pi/oom"));
    let ts = step(&mut act, &mut mw, &with_oom(4), T0 + 2_000);
    assert_eq!(kinds(&ts, "pi/oom"), [TransitionKind::Raised]);
    let a = &act["pi/oom"];
    assert_eq!(
        (a.sev, a.title.as_str()),
        (Severity::Crit, "OOM killer fired")
    );
    assert_eq!(a.detail, "a process was killed");
    // the kernel line arrives a moment later: it names the victim without counting twice
    let mut c = classifier();
    let ev = must_keep(&mut c, kern(T0 + 3_000, OOM_LINE));
    mw.note_event("pi", &ev, T0 + 3_000);
    eval(&mut act, &with_oom(4), None, &mut mw, T0 + 4_000);
    assert_eq!(act["pi/oom"].detail, "killed python3 (8.9 GB)");
    // a second kill 10 minutes later: UPDATED, and the 30 minutes restart from it
    let t2 = T0 + 600_000;
    let ts = step(&mut act, &mut mw, &with_oom(5), t2);
    assert_eq!(kinds(&ts, "pi/oom"), [TransitionKind::Updated]);
    assert_eq!(act["pi/oom"].detail, "a process was killed · 2 kills");
    assert!(step(&mut act, &mut mw, &with_oom(5), t2 + OOM_HOLD_MS - 1_000).is_empty());
    let ts = step(&mut act, &mut mw, &with_oom(5), t2 + OOM_HOLD_MS);
    assert_eq!(kinds(&ts, "pi/oom"), [TransitionKind::Cleared]);
    // a reboot resets the counter: new baseline, no alert
    step(&mut act, &mut mw, &with_oom(0), t2 + OOM_HOLD_MS + 10_000);
    assert!(!act.contains_key("pi/oom"));
}

#[test]
fn oom_alert_from_event_only() {
    // an agent without the counter (older agent, or event before the next sample)
    let (mut act, mut mw) = (BTreeMap::new(), MemWatch::default());
    let mut c = classifier();
    let ev = must_keep(&mut c, kern(T0, OOM_LINE));
    mw.note_event("pi", &ev, T0);
    mw.note_event("pi", &ev, T0 + 1_000); // same event again (fold/resend): one kill
    eval(&mut act, &mem(50.0), None, &mut mw, T0 + 2_000);
    assert_eq!(act["pi/oom"].detail, "killed python3 (8.9 GB)");
    // the other lines of the OOM report do not count
    let other = must_keep(
        &mut c,
        kern(T0 + 1, "python3 invoked oom-killer: gfp_mask=0x140cca"),
    );
    mw.note_event("pi", &other, T0 + 3_000);
    eval(&mut act, &mem(50.0), None, &mut mw, T0 + 4_000);
    assert_eq!(act["pi/oom"].detail, "killed python3 (8.9 GB)");
    let ts = eval(&mut act, &mem(50.0), None, &mut mw, T0 + OOM_HOLD_MS);
    assert_eq!(kinds(&ts, "pi/oom"), [TransitionKind::Cleared]);
}

#[test]
fn mlock_warning_over_a_quarter_of_ram() {
    let (mut act, mut mw) = (BTreeMap::new(), MemWatch::default());
    let m = |locked: u64| Metrics {
        mlocked: locked,
        ..mem(60.0)
    };
    eval(&mut act, &m(20 * GB), None, &mut mw, T0);
    assert!(!act.contains_key("pi/mlock"), "20 %");
    eval(&mut act, &m(30 * GB), None, &mut mw, T0 + 10_000);
    let a = &act["pi/mlock"];
    assert_eq!(
        (a.sev, a.title.as_str()),
        (Severity::Warn, "Memory locked in RAM")
    );
    assert_eq!(
        a.detail,
        "30 GB locked in RAM (unevictable) · 30% of RAM (limit 25%)"
    );
    eval(
        &mut act,
        &m(22 * GB),
        None,
        &mut mw,
        T0 + 10_000 + MIN_HOLD_MS,
    );
    assert!(act.contains_key("pi/mlock"), "hysteresis down to 20 %");
    eval(
        &mut act,
        &m(19 * GB),
        None,
        &mut mw,
        T0 + 20_000 + MIN_HOLD_MS,
    );
    assert!(!act.contains_key("pi/mlock"));
}
