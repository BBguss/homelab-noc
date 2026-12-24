//! When an alert is raised: how long a condition must hold, shared outages, hub restarts,
//! alerts that keep coming back, planned maintenance.
use noc_domain::alert::{
    Alert, AlertInput, HostView, Tracker, Transition, TransitionKind, transition_event,
};
use noc_domain::event::Event;
use noc_domain::hw::{Hardware, HwCpu, HwDisk};
use noc_domain::inv::{
    CollectorState, Guest, Inventory, Probe, SmartDisk, Syno, SynoPackage, Virt,
};
use noc_domain::model::{LostGpu, Metrics, State};
use noc_domain::severity::Severity;
use std::collections::{BTreeMap, BTreeSet};

const T0: i64 = 1_800_000_000_000;
const S: i64 = 1000;
const M: i64 = 60 * S;

#[derive(Default)]
struct Host {
    seen: i64,
    up: bool,
    m: Option<Metrics>,
    st: Option<State>,
    inv: Option<Inventory>,
}

/// A hub in miniature: evaluates every second, hosts that are up report every second.
#[derive(Default)]
struct Sim {
    t: Tracker,
    active: BTreeMap<String, Alert>,
    hosts: BTreeMap<String, Host>,
    maintenance: BTreeSet<String>,
    snoozed: BTreeSet<String>,
    now: i64,
    /// The hub saves its hosts and raise times (it does; the tracker must also cope without).
    keep_hosts: bool,
    log: Vec<(i64, Transition)>,
    notes: Vec<Event>,
}

fn healthy() -> Metrics {
    Metrics {
        cores: 4,
        load1: 0.5,
        def_iface: "eth0".into(),
        ..Default::default()
    }
}

fn cpu(t: f64) -> Inventory {
    Inventory {
        hardware: Some(Hardware {
            cpu: HwCpu {
                temp: Some(t),
                ..Default::default()
            },
            ..Default::default()
        }),
        ..Default::default()
    }
}

impl Sim {
    fn new(names: &[&str]) -> Sim {
        let mut s = Sim {
            now: T0,
            ..Default::default()
        };
        for n in names {
            s.add(n);
        }
        s
    }
    fn add(&mut self, n: &str) {
        self.hosts.insert(
            n.to_string(),
            Host {
                seen: self.now,
                up: true,
                m: Some(healthy()),
                st: Some(State::default()),
                inv: Some(cpu(40.0)),
            },
        );
    }
    fn h(&mut self, n: &str) -> &mut Host {
        self.hosts.get_mut(n).unwrap()
    }
    fn up(&mut self, n: &str, up: bool) {
        self.h(n).up = up;
    }
    fn temp(&mut self, n: &str, t: f64) {
        self.h(n).inv = Some(cpu(t));
    }
    fn load(&mut self, n: &str, l: f64) {
        self.h(n).m.as_mut().unwrap().load1 = l;
    }
    fn run(&mut self, ms: i64) {
        let end = self.now + ms;
        while self.now < end {
            self.now += S;
            for h in self.hosts.values_mut().filter(|h| h.up) {
                h.seen = self.now;
            }
            self.eval();
        }
    }
    fn eval(&mut self) {
        let input = AlertInput {
            hosts: self
                .hosts
                .iter()
                .map(|(n, h)| HostView {
                    name: n,
                    last_seen_ms: h.seen,
                    metrics: h.m.as_ref(),
                    state: h.st.as_ref(),
                    inv: h.inv.as_ref(),
                })
                .collect(),
            maintenance: &self.maintenance,
            snoozed: &self.snoozed,
            hub_host: "hub",
            now_ms: self.now,
            ..Default::default()
        };
        let o = self.t.evaluate(&mut self.active, &input, &[]);
        let now = self.now;
        self.log.extend(o.transitions.into_iter().map(|t| (now, t)));
        self.notes.extend(o.notes);
    }
    /// The hub process stops and starts: only the saved alerts survive.
    fn restart(&mut self) {
        let json = serde_json::to_string(&self.active).unwrap();
        self.active = serde_json::from_str(&json).unwrap();
        let raises = self.t.raises();
        self.t = Tracker::default();
        if self.keep_hosts {
            self.t.restore_raises(raises);
        }
        self.t.start(&self.active, self.now);
        if !self.keep_hosts {
            self.hosts.retain(|_, h| h.up);
        }
        for h in self.hosts.values_mut() {
            h.inv = None;
            h.m = None;
            h.st = None;
        }
    }
    /// When, and why, an update of `id` was marked to be told.
    fn told(&self, id: &str) -> Vec<(i64, String)> {
        self.log
            .iter()
            .filter(|(_, t)| t.alert.id == id)
            .filter_map(|(at, t)| Some(((at - T0) / S, t.alert.params.get("persist")?.clone())))
            .collect()
    }
    /// The event of the newest clear of `id`.
    fn cleared(&self, id: &str) -> Event {
        let hit =
            |(_, t): &&(i64, Transition)| t.kind == TransitionKind::Cleared && t.alert.id == id;
        let (at, t) = self.log.iter().rev().find(hit).unwrap();
        transition_event(t, *at, &jiff::tz::TimeZone::UTC)
    }
    fn has(&self, id: &str) -> bool {
        self.active.contains_key(id)
    }
    fn raised(&self, id: &str) -> Vec<i64> {
        self.of(id, TransitionKind::Raised)
    }
    fn of(&self, id: &str, k: TransitionKind) -> Vec<i64> {
        self.log
            .iter()
            .filter(|(_, t)| t.alert.id == id && t.kind == k)
            .map(|(at, _)| (at - T0) / S)
            .collect()
    }
    fn note(&self, id: &str, reason: &str) -> Option<&Event> {
        self.notes
            .iter()
            .rev()
            .find(|e| e.fields["alert"] == id && e.fields["reason"] == reason)
    }
}

#[test]
fn short_spikes_are_logged_once_and_not_raised() {
    let mut s = Sim::new(&["hub", "pi"]);
    for t in [90.0, 92.0, 88.0] {
        s.temp("pi", t);
        s.run(60 * S);
        s.temp("pi", 50.0);
        s.run(5 * M);
    }
    assert!(s.log.is_empty(), "{:?}", s.log);
    let n = s.note("pi/temp-cpu", "short").unwrap();
    assert_eq!((n.count, n.sev), (3, Severity::Info));
    assert_eq!(n.code.as_deref(), Some("alert.suppressed"));
    assert_eq!(n.fields["acode"], "temp.cpu");
    assert_eq!(n.params["max_ms"], "60000");
    let ids: BTreeSet<_> = s.notes.iter().map(|e| &e.id).collect();
    assert_eq!(ids.len(), 1, "one folded event");
}

#[test]
fn sustained_temperature_and_load_are_raised_after_their_window() {
    let mut s = Sim::new(&["hub", "pi"]);
    s.temp("pi", 90.0);
    s.load("pi", 9.0);
    s.run(10 * M);
    let t = s.raised("pi/temp-cpu");
    assert!((120..=122).contains(&t[0]), "{t:?}");
    let l = s.raised("pi/load");
    assert!((180..=182).contains(&l[0]), "{l:?}");
    let a = &s.active["pi/temp-cpu"];
    assert_eq!(a.code, "temp.cpu");
    assert_eq!(a.params["temp"], "90");
    assert_eq!(a.params["from"], (T0 + S).to_string());
    assert!(s.notes.is_empty());
}

#[test]
fn a_value_hovering_at_the_limit_never_holds_long_enough() {
    let mut s = Sim::new(&["hub", "pi"]);
    for i in 0..60 {
        s.temp("pi", if i % 2 == 0 { 85.5 } else { 84.0 });
        s.run(30 * S);
    }
    assert!(s.log.is_empty());
    // Once raised, the same hovering does not clear it: that needs 3 degrees less for 1 min.
    s.temp("pi", 86.0);
    s.run(3 * M);
    assert!(s.has("pi/temp-cpu"));
    for i in 0..60 {
        s.temp("pi", if i % 2 == 0 { 81.0 } else { 83.0 });
        s.run(30 * S);
    }
    assert!(s.has("pi/temp-cpu"));
    s.temp("pi", 81.0);
    s.run(59 * S);
    assert!(s.has("pi/temp-cpu"));
    s.run(3 * S);
    assert!(!s.has("pi/temp-cpu"));
    assert_eq!(s.raised("pi/temp-cpu").len(), 1);
}

#[test]
fn critical_is_never_delayed() {
    let mut s = Sim::new(&["hub", "pi"]);
    s.temp("pi", 96.0);
    let m = s.h("pi").m.as_mut().unwrap();
    (m.disk_total, m.disk_used) = (100, 97);
    s.run(S);
    assert_eq!(s.active["pi/temp-cpu"].sev, Severity::Crit);
    assert_eq!(s.active["pi/disk"].sev, Severity::Crit);
    // A pending warning that turns critical goes out at that moment.
    let mut s = Sim::new(&["hub", "pi"]);
    s.temp("pi", 90.0);
    s.run(20 * S);
    assert!(!s.has("pi/temp-cpu"));
    s.temp("pi", 96.0);
    s.run(S);
    assert!(s.has("pi/temp-cpu"));
}

#[test]
fn a_silent_spell_of_the_agent_neither_counts_nor_resets() {
    let mut s = Sim::new(&["hub", "pi", "nas"]);
    s.temp("pi", 90.0);
    s.run(100 * S);
    s.up("pi", false);
    s.run(60 * S);
    assert!(!s.has("pi/temp-cpu"));
    s.up("pi", true);
    s.run(30 * S);
    assert!(s.has("pi/temp-cpu"));
    assert!(s.note("pi/temp-cpu", "short").is_none());
    // The silence itself is in the history.
    assert_eq!(
        s.note("pi/stale", "short").unwrap().params["last_ms"],
        "61000"
    );
}

#[test]
fn one_host_down_alerts_after_75_seconds() {
    let mut s = Sim::new(&["hub", "pi", "nas", "mini"]);
    s.up("pi", false);
    s.run(74 * S);
    assert!(s.active.is_empty());
    s.run(2 * S);
    let a = &s.active["pi/stale"];
    assert_eq!((a.code.as_str(), a.sev), ("host.down", Severity::Crit));
    assert_eq!(a.params["last_seen"], T0.to_string());
    s.run(60 * M);
    assert!(s.has("pi/stale"));
    s.up("pi", true);
    s.run(S);
    assert!(!s.has("pi/stale"));
}

#[test]
fn hosts_that_vanish_together_are_one_alert() {
    let mut s = Sim::new(&["hub", "pi", "nas", "mini", "forge"]);
    s.up("pi", false);
    s.run(30 * S);
    s.up("nas", false);
    s.run(50 * S);
    assert!(s.active.is_empty(), "waiting to see whether nas follows");
    s.run(30 * S);
    let a = &s.active["hub/outage"];
    assert_eq!((a.code.as_str(), a.sev), ("hub.link", Severity::Crit));
    assert_eq!(a.params["hosts"], "nas,pi");
    assert_eq!(
        (a.params["n"].as_str(), a.params["total"].as_str()),
        ("2", "4")
    );
    s.run(20 * M);
    s.up("pi", true);
    s.up("nas", true);
    s.run(S);
    assert!(s.active.is_empty());
    assert!(s.raised("pi/stale").is_empty() && s.raised("nas/stale").is_empty());
    let n = s.note("pi/stale", "outage").unwrap();
    assert!(n.params["last_ms"].parse::<i64>().unwrap() > 20 * M);
}

#[test]
fn two_of_five_hosts_down_are_two_alerts() {
    let mut s = Sim::new(&["hub", "pi", "nas", "mini", "forge", "web"]);
    s.up("pi", false);
    s.up("nas", false);
    s.run(80 * S);
    assert!(s.has("pi/stale") && s.has("nas/stale") && !s.has("hub/outage"));
}

#[test]
fn a_neighbour_that_only_hiccups_does_not_hide_a_real_failure() {
    let mut s = Sim::new(&["hub", "pi", "nas"]);
    s.up("pi", false);
    s.run(20 * S);
    s.up("nas", false);
    s.run(56 * S);
    assert!(s.active.is_empty());
    s.up("nas", true);
    s.run(S);
    assert!(s.has("pi/stale") && !s.has("hub/outage"));
}

#[test]
fn a_host_that_stays_down_after_a_shared_outage_gets_its_own_alert() {
    let mut s = Sim::new(&["hub", "pi", "nas", "mini"]);
    for h in ["pi", "nas", "mini"] {
        s.up(h, false);
    }
    s.run(5 * M);
    assert_eq!(s.active.len(), 1);
    s.up("nas", true);
    s.up("mini", true);
    s.run(170 * S);
    let p = &s.active["hub/outage"].params;
    assert_eq!((p["hosts"].as_str(), p["n"].as_str()), ("mini,nas,pi", "3"));
    assert_eq!(p["missing"], "pi");
    assert!(!s.has("pi/stale"));
    s.run(12 * S);
    assert!(s.has("pi/stale") && !s.has("hub/outage"));
    let seen = T0.to_string();
    let p = s.cleared("hub/outage").params;
    assert_eq!(p["hosts"], "mini,nas,pi", "also those that came back first");
    assert_eq!(p["last_seen"], [seen.as_str(); 3].join(","));
    s.up("pi", true);
    s.run(S);
    assert_eq!(s.cleared("pi/stale").params["last_seen"], seen);
}

#[test]
fn a_package_that_restarts_during_an_update_is_not_an_alert() {
    let mut s = Sim::new(&["hub", "nas"]);
    let set = |s: &mut Sim, status: &str| {
        s.h("nas").inv = Some(Inventory {
            syno: Some(Syno {
                packages: vec![SynoPackage {
                    id: "a".into(),
                    status: status.into(),
                    enabled: true,
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        });
    };
    let id = "nas/syno-package-a";
    set(&mut s, "stopped");
    s.run(9 * M);
    set(&mut s, "broken");
    s.run(11 * M);
    assert_eq!(s.active[id].sev, Severity::Notice);
    // Stopped for a moment while it is being updated: no warning, but in the history.
    set(&mut s, "stopped");
    s.run(9 * M);
    set(&mut s, "broken");
    s.run(M);
    assert_eq!(s.active[id].sev, Severity::Notice);
    assert_eq!(s.log.len(), 1);
    assert_eq!(s.note(id, "short").unwrap().params["asev"], "warn");
    set(&mut s, "stopped");
    s.run(11 * M);
    assert_eq!(s.active[id].sev, Severity::Warn);
    assert_eq!(s.of(id, TransitionKind::Escalated).len(), 1);
}

#[test]
fn hub_restart_does_not_raise_or_forget() {
    let mut s = Sim::new(&["hub", "pi", "nas", "mini", "forge", "web"]);
    s.up("pi", false);
    s.temp("nas", 90.0);
    s.run(5 * M);
    assert!(s.has("pi/stale") && s.has("nas/temp-cpu"));
    s.log.clear();
    s.restart();
    s.run(60 * S);
    assert!(
        s.has("pi/stale"),
        "a host never heard of again is still down"
    );
    assert!(s.has("nas/temp-cpu"), "no inventory yet: unknown, not cool");
    // An agent that reported once and is slow to come back is not reported down yet.
    s.up("mini", false);
    s.run(25 * S);
    s.up("mini", true);
    s.run(M);
    assert!(s.log.is_empty(), "{:?}", s.log);
    s.temp("nas", 50.0);
    s.run(2 * M);
    assert!(!s.has("nas/temp-cpu") && s.has("pi/stale"));
}

#[test]
fn no_down_alert_in_the_first_90_seconds_after_start() {
    let mut s = Sim::new(&["hub", "pi", "nas", "mini", "forge"]);
    s.t.start(&BTreeMap::new(), T0);
    s.up("pi", false);
    s.run(88 * S);
    assert!(s.active.is_empty());
    s.run(4 * S);
    assert!(s.has("pi/stale"));
}

#[test]
fn a_shared_outage_survives_a_hub_restart() {
    let mut s = Sim::new(&["hub", "pi", "nas", "mini"]);
    for h in ["pi", "nas", "mini"] {
        s.up(h, false);
    }
    s.run(5 * M);
    s.restart();
    s.run(5 * M);
    assert_eq!(s.active["hub/outage"].params["n"], "3");
    s.add("nas");
    s.add("mini");
    s.run(4 * M);
    // pi was never heard by the new process, and is still down.
    assert_eq!(s.active.keys().collect::<Vec<_>>(), ["pi/stale"]);
    s.add("pi");
    s.run(2 * S);
    assert!(s.active.is_empty());
}

fn internet(s: &mut Sim, fails: u32) {
    s.h("pi").inv = Some(Inventory {
        reach: vec![Probe {
            id: "internet".into(),
            target: "192.0.2.1".into(),
            ok: fails == 0,
            fails,
            ..Default::default()
        }],
        ..Default::default()
    });
}

/// `n` rounds of 1 minute down, 5 minutes up.
fn flap(s: &mut Sim, n: usize) {
    for _ in 0..n {
        internet(s, 3);
        s.run(M);
        internet(s, 0);
        s.run(5 * M);
    }
}

#[test]
fn an_alert_that_keeps_coming_back_stays_raised() {
    let mut s = Sim::new(&["hub", "pi"]);
    flap(&mut s, 9);
    let id = "pi/reach-internet";
    assert_eq!(s.raised(id).len(), 4, "3 normal rounds, then one recurring");
    assert_eq!(s.of(id, TransitionKind::Cleared).len(), 3);
    // Raised at 18 minutes; round 9 is the first one 30 minutes after that.
    assert_eq!(s.told(id), [(48 * 60 + 1, "again".to_string())]);
    let a = &s.active[id];
    assert_eq!(a.params["recur"], "9");
    assert!(a.params.contains_key("quiet_since"));
    assert!(
        a.detail.ends_with("recurring: 9 times in 24 h, ok now"),
        "{}",
        a.detail
    );
    assert_eq!(a.detail.matches("recurring").count(), 1);
    // Rounds 5 to 9 have an opening and a closing event of their own; round 4 opened with
    // the raise.
    let rounds = |open: bool| {
        s.notes
            .iter()
            .filter(|n| n.fields["reason"] == "recurring")
            .filter(|n| n.fields.contains_key("active_ms") != open)
            .collect::<Vec<_>>()
    };
    assert_eq!((rounds(true).len(), rounds(false).len()), (5, 6));
    assert!(
        rounds(false)
            .iter()
            .all(|n| n.fields["active_ms"] == (60 * S).to_string() && n.last - n.ts == 60 * S)
    );
    let ids: BTreeSet<_> = rounds(false).iter().map(|n| &n.id).collect();
    assert_eq!(ids.len(), 6, "not folded");
    s.run(26 * M);
    assert!(!s.has(id), "30 quiet minutes");
    let ev = s.cleared(id);
    assert_eq!(ev.fields["true_ms"], (6 * M).to_string());
    assert_eq!(
        ev.fields["active_ms"],
        (5 * 6 * M + M + 30 * M).to_string(),
        "from the raise to the end of the quiet time"
    );
    assert!(!ev.params.contains_key("true_ms") && !ev.params.contains_key("round"));
}

#[test]
fn a_real_outage_inside_a_recurring_episode_is_told_once() {
    let mut s = Sim::new(&["hub", "pi"]);
    let id = "pi/reach-internet";
    flap(&mut s, 5);
    internet(&mut s, 3);
    s.run(4 * M);
    assert!(s.of(id, TransitionKind::Updated).is_empty());
    s.run(20 * M);
    let told: Vec<_> = s
        .log
        .iter()
        .filter(|(_, t)| t.alert.params.contains_key("persist"))
        .collect();
    assert_eq!(told.len(), 1);
    assert!(!s.active[id].params.contains_key("persist"));
    assert!(!s.active[id].params.contains_key("quiet_since"));
}

#[test]
fn a_recurring_warning_that_turns_critical_escalates_at_once() {
    let mut s = Sim::new(&["hub", "pi"]);
    for _ in 0..5 {
        s.temp("pi", 90.0);
        s.run(4 * M);
        s.temp("pi", 50.0);
        s.run(3 * M);
    }
    assert!(s.active["pi/temp-cpu"].params.contains_key("quiet_since"));
    s.temp("pi", 97.0);
    s.run(S);
    assert_eq!(s.active["pi/temp-cpu"].sev, Severity::Crit);
    assert_eq!(s.of("pi/temp-cpu", TransitionKind::Escalated).len(), 1);
}

#[test]
fn a_recurring_alert_survives_a_hub_restart() {
    let mut s = Sim::new(&["hub", "pi"]);
    flap(&mut s, 6);
    s.restart();
    internet(&mut s, 0);
    s.run(10 * M);
    let id = "pi/reach-internet";
    assert_eq!(s.active[id].params["recur"], "6");
    s.log.clear();
    internet(&mut s, 3);
    s.run(M);
    assert_eq!(s.active[id].params["recur"], "7");
    assert!(s.log.is_empty());
    s.restart();
    s.h("pi").seen = s.now;
    s.run(M);
    internet(&mut s, 0);
    s.run(32 * M);
    assert!(!s.has(id));
    // Rounds 4 to 6, and the one the hub restarted in.
    assert_eq!(s.cleared(id).fields["true_ms"], (5 * M).to_string());
}

#[test]
fn a_recurring_alert_is_not_quiet_while_its_host_is_silent() {
    let mut s = Sim::new(&["hub", "pi", "nas", "mini"]);
    flap(&mut s, 5);
    s.up("pi", false);
    s.run(60 * M);
    assert!(s.has("pi/reach-internet") && s.has("pi/stale"));
}

#[test]
fn a_probe_that_fails_once_or_twice_is_only_logged() {
    let mut s = Sim::new(&["hub", "pi"]);
    internet(&mut s, 1);
    s.run(30 * S);
    internet(&mut s, 2);
    s.run(30 * S);
    internet(&mut s, 0);
    s.run(M);
    assert!(s.log.is_empty());
    let n = s.note("pi/reach-internet", "short").unwrap();
    assert_eq!(n.params["runs"], "2");
}

#[test]
fn maintenance_holds_back_and_raises_what_is_left_at_the_end() {
    let mut s = Sim::new(&["hub", "pi", "nas", "mini", "forge"]);
    s.maintenance.insert("pi".into());
    s.up("pi", false);
    s.run(10 * M);
    assert!(s.log.is_empty() && s.active.is_empty());
    let n = s.note("pi/stale", "maintenance").unwrap();
    assert_eq!(n.fields["maintenance"], "1");
    s.up("pi", true);
    s.temp("pi", 96.0);
    s.run(10 * M);
    assert!(s.active.is_empty());
    let n = s.note("pi/stale", "maintenance").unwrap();
    assert_eq!(n.count, 1, "start and end are one episode");
    assert!(n.params["last_ms"].parse::<i64>().unwrap() > 8 * M);
    s.maintenance.clear();
    s.run(S);
    assert_eq!(s.active.keys().collect::<Vec<_>>(), ["pi/temp-cpu"]);
}

#[test]
fn a_warning_that_held_through_maintenance_is_raised_when_it_ends() {
    let mut s = Sim::new(&["hub", "pi", "nas", "mini", "forge"]);
    s.maintenance.insert("pi".into());
    s.temp("pi", 90.0);
    s.run(10 * M);
    assert!(s.active.is_empty());
    s.maintenance.clear();
    s.run(S);
    assert!(s.has("pi/temp-cpu"));
}

#[test]
fn maintenance_does_not_escalate_an_active_alert_but_lets_it_clear() {
    let mut s = Sim::new(&["hub", "pi", "nas", "mini", "forge"]);
    s.temp("pi", 90.0);
    s.run(3 * M);
    s.maintenance.insert("pi".into());
    s.temp("pi", 97.0);
    s.run(M);
    assert_eq!(s.active["pi/temp-cpu"].sev, Severity::Warn);
    assert!(s.note("pi/temp-cpu", "maintenance").is_some());
    s.maintenance.clear();
    s.run(S);
    assert_eq!(s.active["pi/temp-cpu"].sev, Severity::Crit);
    s.maintenance.insert("pi".into());
    s.temp("pi", 40.0);
    s.run(2 * M);
    assert!(s.active.is_empty());
}

#[test]
fn a_host_in_maintenance_does_not_count_towards_a_shared_outage() {
    let mut s = Sim::new(&["hub", "pi", "nas", "mini"]);
    s.maintenance.insert("pi".into());
    s.up("pi", false);
    s.up("nas", false);
    s.run(80 * S);
    assert_eq!(s.active.keys().collect::<Vec<_>>(), ["nas/stale"]);
}

#[test]
fn maintenance_of_the_hub_host_does_not_hide_a_shared_outage() {
    let mut s = Sim::new(&["hub", "pi", "nas"]);
    s.maintenance.insert("hub".into());
    s.up("pi", false);
    s.up("nas", false);
    s.run(80 * S);
    assert!(s.has("hub/outage"));
}

#[test]
fn alerts_saved_by_the_previous_version_are_kept() {
    let mut s = Sim::new(&["hub", "pi", "nas", "mini", "forge", "web"]);
    let old = r#"{"pi/stale":{"id":"pi/stale","sev":"crit","host":"pi","title":"Agent not reporting","detail":"last seen 20s ago","since":5}}"#;
    s.active = serde_json::from_str(old).unwrap();
    s.t.start(&s.active, T0);
    s.up("pi", false);
    s.h("pi").seen = T0 - 20 * S;
    s.run(80 * S);
    assert!(s.log.is_empty());
    assert_eq!(s.active["pi/stale"].since, 5);
    assert_eq!(s.active["pi/stale"].code, "host.down");
    s.up("pi", true);
    s.run(S);
    assert!(s.active.is_empty());
}

#[test]
fn a_disk_in_standby_keeps_its_temperature_alert() {
    let disk = |temp: Option<f64>, standby| Inventory {
        hardware: Some(Hardware {
            disks: vec![HwDisk {
                name: "sda".into(),
                temp,
                standby,
                ..Default::default()
            }],
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut s = Sim::new(&["hub", "nas"]);
    s.h("nas").inv = Some(disk(Some(55.0), false));
    s.run(3 * M);
    assert!(s.has("nas/temp-sda"));
    s.h("nas").inv = Some(disk(None, true));
    s.run(10 * M);
    assert!(s.has("nas/temp-sda"));
}

#[test]
fn a_removed_host_leaves_nothing_behind() {
    let mut s = Sim::new(&["hub", "pi", "nas"]);
    s.up("pi", false);
    s.up("nas", false);
    s.run(2 * M);
    assert!(s.has("hub/outage"));
    for h in ["pi", "nas"] {
        s.hosts.remove(h);
        s.t.forget(h);
    }
    s.run(5 * M);
    assert!(s.active.is_empty(), "{:?}", s.active);
}

// --- a host that died before the hub restarted

#[test]
fn a_host_that_died_just_before_a_restart_is_reported_after_the_grace() {
    let mut s = Sim::new(&["hub", "pi", "nas", "mini", "forge", "web"]);
    s.keep_hosts = true;
    s.run(M);
    s.up("pi", false);
    s.run(30 * S);
    assert!(s.active.is_empty());
    // The hub is off for half an hour.
    s.now += 30 * M;
    s.restart();
    s.run(88 * S);
    assert!(s.active.is_empty(), "{:?}", s.active);
    s.run(4 * S);
    assert_eq!(s.active.keys().collect::<Vec<_>>(), ["pi/stale"]);
    let seen = (T0 + M).to_string();
    assert_eq!(s.active["pi/stale"].params["last_seen"], seen);
}

#[test]
fn hosts_that_all_stay_away_after_a_restart_are_one_outage() {
    let mut s = Sim::new(&["hub", "pi", "nas", "mini"]);
    s.keep_hosts = true;
    s.run(M);
    for h in ["pi", "nas", "mini"] {
        s.up(h, false);
    }
    s.now += 30 * M;
    s.restart();
    s.run(3 * M);
    assert_eq!(s.active.keys().collect::<Vec<_>>(), ["hub/outage"]);
    s.up("nas", true);
    s.up("mini", true);
    s.run(4 * M);
    assert_eq!(s.active.keys().collect::<Vec<_>>(), ["pi/stale"]);
}

// --- shared outages

#[test]
fn an_outage_with_hosts_already_back_settles_after_a_restart() {
    for keep in [false, true] {
        let mut s = Sim::new(&["hub", "pi", "nas", "mini"]);
        s.keep_hosts = keep;
        for h in ["pi", "nas", "mini"] {
            s.up(h, false);
        }
        s.run(5 * M);
        s.up("nas", true);
        s.up("mini", true);
        s.run(M);
        s.restart();
        s.run(4 * M);
        assert_eq!(s.active.keys().collect::<Vec<_>>(), ["pi/stale"], "{keep}");
    }
}

#[test]
fn an_outage_that_takes_more_hosts_is_told_once_more() {
    let mut s = Sim::new(&["hub", "pi", "nas", "mini", "forge"]);
    s.up("pi", false);
    s.up("nas", false);
    s.run(40 * S);
    s.up("mini", false);
    s.run(20 * S);
    s.up("forge", false);
    s.run(20 * S);
    assert_eq!(s.active["hub/outage"].params["n"], "2");
    s.run(10 * M);
    assert_eq!(s.active["hub/outage"].params["n"], "4");
    let told = s.told("hub/outage");
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0].1, "grew");
    let (_, t) = s
        .log
        .iter()
        .find(|(_, t)| t.alert.params.contains_key("persist"))
        .unwrap();
    let ev = transition_event(t, s.now, &jiff::tz::TimeZone::UTC);
    assert_eq!(ev.fields["persist"], "grew");
    assert_eq!(ev.params["hosts"], "forge,mini,nas,pi");
    assert!(!ev.params.contains_key("grown"));
}

// --- recurring alerts that stop recovering

#[test]
fn a_recurring_alert_told_once_is_told_again_when_it_becomes_permanent() {
    let id = "pi/temp-cpu";
    for restart in [false, true] {
        let mut s = Sim::new(&["hub", "pi"]);
        let round = |s: &mut Sim, hot, cool| {
            s.temp("pi", 90.0);
            s.run(hot);
            s.temp("pi", 50.0);
            s.run(cool);
        };
        for _ in 0..5 {
            round(&mut s, 4 * M, 3 * M);
        }
        round(&mut s, 9 * M, 5 * M);
        assert_eq!(s.told(id).len(), 1);
        round(&mut s, 9 * M, 5 * M);
        assert_eq!(s.told(id).len(), 1, "not every round");
        s.temp("pi", 90.0);
        s.run(3 * M);
        if restart {
            s.restart();
            s.temp("pi", 90.0);
        }
        s.run(3 * 60 * M);
        let told = s.told(id);
        assert_eq!(told.len(), 2, "{told:?}");
        assert!(told[1].0 - told[0].0 <= 3601);
    }
}

#[test]
fn a_permanent_round_is_told_after_a_restart_in_its_middle() {
    let mut s = Sim::new(&["hub", "pi"]);
    flap(&mut s, 5);
    internet(&mut s, 3);
    s.run(M);
    s.restart();
    internet(&mut s, 3);
    s.run(30 * M);
    assert_eq!(s.told("pi/reach-internet").len(), 1);
}

#[test]
fn a_snooze_does_not_use_up_the_message() {
    let mut s = Sim::new(&["hub", "pi"]);
    let id = "pi/reach-internet";
    flap(&mut s, 5);
    s.snoozed.insert(id.into());
    internet(&mut s, 3);
    s.run(20 * M);
    assert!(s.told(id).is_empty());
    s.snoozed.clear();
    s.run(S);
    assert_eq!(s.told(id).len(), 1);
}

#[test]
fn a_critical_round_is_told_at_once_but_not_twice_in_30_minutes() {
    let mut s = Sim::new(&["hub", "pi"]);
    let id = "pi/reach-internet";
    flap(&mut s, 5);
    for _ in 0..3 {
        internet(&mut s, 3);
        s.run(M);
        internet(&mut s, 0);
        s.run(20 * M);
    }
    // Rounds at 51, 72 and 93 minutes; the one at 72 is over before its 30 minutes are.
    internet(&mut s, 3);
    s.run(M);
    internet(&mut s, 0);
    s.run(9 * M);
    // Back 10 minutes after the last word, and it stays.
    internet(&mut s, 3);
    s.run(3 * 60 * M);
    let told = s.told(id);
    let at = |min: i64, why: &str| (min * 60 + 1, why.to_string());
    assert_eq!(told, [at(51, "again"), at(93, "again"), at(123, "1")]);
}

#[test]
fn a_round_that_lasts_for_a_day_is_a_plain_alert_again() {
    let mut s = Sim::new(&["hub", "pi"]);
    let id = "pi/reach-internet";
    flap(&mut s, 5);
    internet(&mut s, 3);
    s.run(25 * 60 * M);
    let a = &s.active[id];
    assert!(!a.detail.contains("recurring"), "{}", a.detail);
    for k in ["recur", "round", "told", "again", "true_ms"] {
        assert!(!a.params.contains_key(k), "{k}");
    }
    internet(&mut s, 0);
    s.run(2 * S);
    assert!(!s.has(id), "clears like any other alert");
}

#[test]
fn raise_times_survive_a_restart() {
    let id = "pi/reach-internet";
    // Not recurring yet: the fourth raise within the hour is.
    let mut s = Sim::new(&["hub", "pi"]);
    s.keep_hosts = true;
    flap(&mut s, 3);
    s.restart();
    flap(&mut s, 1);
    assert_eq!(s.active[id].params["recur"], "4");
    // Without the single times, the last round stands for them: still a count, not "1 times".
    s.keep_hosts = false;
    flap(&mut s, 3);
    for _ in 0..70 {
        internet(&mut s, 3);
        s.run(M);
        internet(&mut s, 0);
        s.run(20 * M);
    }
    let n: usize = s.active[id].params["recur"].parse().unwrap();
    assert!(n > 60);
    s.restart();
    internet(&mut s, 0);
    s.run(S);
    assert_eq!(s.active[id].params["recur"], n.to_string());
}

// --- collectors that have not looked yet

/// A new agent process: it says how its collectors fared, but `virt` and the like are not in yet.
fn started() -> Inventory {
    let mut v = Inventory::default();
    v.set_status("mounts", CollectorState::Ok, "");
    v
}

#[test]
fn a_restarted_agent_does_not_clear_what_it_has_not_looked_at() {
    let bad = Inventory {
        smart: vec![SmartDisk {
            dev: "/dev/sda".into(),
            passed: false,
            ..Default::default()
        }],
        hardware: Some(Hardware {
            arrays: vec![noc_domain::hw::HwArray {
                name: "md2".into(),
                kind: "md".into(),
                level: "raid1".into(),
                state: "inactive".into(),
                ..Default::default()
            }],
            cpu: HwCpu {
                temp: Some(97.0),
                ..Default::default()
            },
            ..Default::default()
        }),
        virt: Some(Virt {
            guests: vec![Guest {
                id: 100,
                status: "stopped".into(),
                onboot: true,
                last_backup: T0,
                ..Default::default()
            }],
            ..Default::default()
        }),
        syno: Some(Syno {
            packages: vec![SynoPackage {
                id: "a".into(),
                status: "stopped".into(),
                enabled: true,
                ..Default::default()
            }],
            ..Default::default()
        }),
        reach: vec![Probe {
            id: "gateway".into(),
            fails: 5,
            ..Default::default()
        }],
        ..Default::default()
    };
    let ids = [
        "nas/raid-md2",
        "nas/reach-gateway",
        "nas/smart-sda",
        "nas/syno-package-a",
        "nas/temp-cpu",
        "nas/vm-100",
    ];
    let mut s = Sim::new(&["hub", "nas"]);
    s.h("nas").inv = Some(bad.clone());
    s.run(12 * M);
    assert_eq!(s.active.keys().collect::<Vec<_>>(), ids);
    s.log.clear();
    s.h("nas").inv = Some(started());
    s.run(20 * M);
    assert!(s.log.is_empty(), "{:?}", s.log);
    // Looked, and could not read: still unknown.
    let mut v = started();
    for c in ["virt", "syno", "hardware", "smart", "reach"] {
        v.set_status(c, CollectorState::Error, "timed out");
    }
    s.h("nas").inv = Some(v.clone());
    s.run(20 * M);
    assert!(s.log.is_empty(), "{:?}", s.log);
    for c in ["virt", "syno", "hardware", "smart", "reach"] {
        v.set_status(c, CollectorState::Absent, "none here");
    }
    s.h("nas").inv = Some(v);
    s.run(2 * M);
    assert!(s.active.is_empty(), "{:?}", s.active);

    // An agent too old to name its collectors: only a short wait.
    let mut s = Sim::new(&["hub", "nas"]);
    s.h("nas").inv = Some(bad);
    s.run(12 * M);
    s.h("nas").inv = Some(Inventory::default());
    s.run(2 * M);
    assert_eq!(s.active.len(), ids.len());
    s.run(3 * M);
    assert!(s.active.is_empty(), "{:?}", s.active);
}

// --- conditions that keep breaking off

fn guest_status(s: &mut Sim, status: &str) {
    s.h("forge").inv = Some(Inventory {
        virt: Some(Virt {
            guests: vec![Guest {
                id: 100,
                status: status.into(),
                onboot: true,
                last_backup: T0,
                ..Default::default()
            }],
            ..Default::default()
        }),
        ..Default::default()
    });
}

#[test]
fn a_condition_that_breaks_off_just_before_its_limit_is_raised_by_its_share_of_time() {
    let mut s = Sim::new(&["hub", "pi", "nas", "mini", "forge"]);
    for _ in 0..15 {
        s.temp("pi", 94.0);
        guest_status(&mut s, "stopped");
        s.up("nas", false);
        s.run(74 * S);
        s.up("nas", true);
        s.run(S);
        s.up("nas", false);
        s.run(25 * S);
        guest_status(&mut s, "running");
        s.run(15 * S);
        s.up("nas", true);
        s.temp("pi", 50.0);
        s.run(5 * S);
    }
    for id in ["pi/temp-cpu", "forge/vm-100", "nas/stale"] {
        let at = s.raised(id);
        assert_eq!(at.len(), 1, "{id}: {at:?}");
        assert!((390..=600).contains(&at[0]), "{id}: {at:?}");
        assert!(s.of(id, TransitionKind::Cleared).is_empty(), "{id}");
        assert!(s.active[id].detail.contains("on and off"), "{id}");
    }
    assert_eq!(s.active["pi/temp-cpu"].params["from"], (T0 + S).to_string());
    // Over for good: gone once most of the last 10 minutes were fine.
    s.up("nas", true);
    s.run(7 * M);
    assert!(s.active.is_empty(), "{:?}", s.active);
}

#[test]
fn a_probe_that_fails_two_of_three_runs_is_raised() {
    let mut s = Sim::new(&["hub", "pi"]);
    for _ in 0..12 {
        for fails in [1, 2, 0] {
            internet(&mut s, fails);
            s.run(30 * S);
        }
    }
    assert_eq!(s.raised("pi/reach-internet").len(), 1);
}

#[test]
fn a_slow_agent_and_a_condition_half_of_the_time_are_not_raised() {
    let mut s = Sim::new(&["hub", "pi", "nas", "mini", "forge"]);
    for i in 0..240 {
        s.up("nas", i % 2 == 1);
        s.load("pi", if i % 8 < 4 { 9.0 } else { 0.1 });
        s.run(if i % 2 == 1 { S } else { 25 * S });
    }
    assert!(s.log.is_empty(), "{:?}", s.log);
}

#[test]
fn a_lost_gpu_is_raised_after_two_minutes_and_kept_while_unknown() {
    let lost = |s: &mut Sim, v: Option<&[&str]>| {
        s.h("pi").m.as_mut().unwrap().gpus_lost = v.map(|v| {
            v.iter()
                .map(|b| LostGpu {
                    bus: b.to_string(),
                    name: "NVIDIA GeForce GTX 1070".into(),
                })
                .collect()
        });
    };
    let id = "pi/gpulost-0000:01:00.0";
    let mut s = Sim::new(&["hub", "pi"]);
    s.h("pi").m = Some(healthy());
    // the driver was only reloading
    lost(&mut s, Some(&["0000:01:00.0"]));
    s.run(M);
    lost(&mut s, Some(&[]));
    s.run(M);
    assert!(s.raised(id).is_empty());

    lost(&mut s, Some(&["0000:01:00.0", "0000:04:00.0"]));
    s.run(3 * M);
    let t = s.raised(id);
    assert!((240..=242).contains(&t[0]), "{t:?}");
    let a = &s.active[id];
    assert_eq!((a.sev, a.code.as_str()), (Severity::Warn, "gpu.lost"));
    assert_eq!(a.params["bus"], "0000:01:00.0");
    assert_eq!(a.params["name"], "NVIDIA GeForce GTX 1070");

    // nvidia-smi gave no answer, the agent restarted: nothing known
    lost(&mut s, None);
    s.run(10 * M);
    assert!(s.has(id));

    lost(&mut s, Some(&["0000:04:00.0"]));
    s.run(2 * M);
    assert!(!s.has(id));
    assert!(s.has("pi/gpulost-0000:04:00.0"));
}

#[test]
fn an_unknown_gpu_state_raises_nothing() {
    let mut s = Sim::new(&["hub", "pi"]);
    s.h("pi").m = Some(healthy());
    s.run(5 * M);
    assert!(s.active.is_empty());
    let json = serde_json::to_string(&healthy()).unwrap();
    assert!(!json.contains("gpusLost"), "older hubs see no new field");
}
