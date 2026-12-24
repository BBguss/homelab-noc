//! Episodes, noise score, daily report, incident timeline and maintenance windows.
use jiff::tz::TimeZone;
use noc_domain::alert::{
    AckMode, AckView, Alert, AlertInput, AlertOut, HostView, Tracker, Transition, TransitionKind,
    transition_event,
};
use noc_domain::alertlog::{AlertRec, End, Step, day_bounds, days_between, episodes};
use noc_domain::event::Event;
use noc_domain::incident::{ItemKind, MAX_ITEMS, Timeline, find};
use noc_domain::maintenance::{MaintError, Windows};
use noc_domain::noise::{Advice, rows};
use noc_domain::report::{Input, Report, build};
use noc_domain::severity::{Category, Severity};
use std::collections::{BTreeMap, BTreeSet};

const MIN: i64 = 60_000;
const H: i64 = 60 * MIN;
const T0: i64 = 1_800_000_000_000;

fn alert(id: &str, sev: Severity, since: i64) -> Alert {
    Alert {
        id: id.into(),
        sev,
        host: id.split('/').next().unwrap().into(),
        title: format!("title {id}"),
        detail: "d".into(),
        since,
        ..Default::default()
    }
}

fn tr(kind: TransitionKind, id: &str, sev: Severity, since: i64, now: i64) -> AlertRec {
    let t = Transition {
        kind,
        alert: alert(id, sev, since),
        prev: None,
    };
    AlertRec::from_event(&transition_event(&t, now, &TimeZone::UTC)).unwrap()
}

/// Raise at `start`, clear after `ms`.
fn ep(id: &str, sev: Severity, start: i64, ms: i64) -> [AlertRec; 2] {
    [
        tr(TransitionKind::Raised, id, sev, start, start),
        tr(TransitionKind::Cleared, id, sev, start, start + ms),
    ]
}

fn out(a: Alert) -> AlertOut {
    AlertOut {
        alert: a,
        ack: None,
    }
}

fn hosts(l: &[&str]) -> BTreeSet<String> {
    l.iter().map(|s| s.to_string()).collect()
}

fn report(recs: &[AlertRec], active: &[AlertOut], known: &[&str], now: i64) -> Report {
    let mut recs = recs.to_vec();
    recs.sort_by_key(|r| r.ts);
    build(&Input {
        day: "2027-01-15",
        from: T0,
        to: T0 + 24 * H,
        now,
        recs: &recs,
        active,
        hosts: &hosts(known),
        maintenance: &hosts(&["forge"]),
    })
}

#[test]
fn reads_transitions_of_old_and_new_hubs() {
    let r = tr(
        TransitionKind::Cleared,
        "nas/disk",
        Severity::Crit,
        T0,
        T0 + MIN,
    );
    assert_eq!((r.id.as_str(), r.host.as_str()), ("nas/disk", "nas"));
    assert_eq!((r.sev, r.alert_sev), (Severity::Notice, Severity::Crit));
    assert_eq!(r.active_ms, Some(MIN));
    assert!(r.code.is_empty() && r.alert_params.is_empty() && !r.maintenance);
    assert_eq!((r.title(), r.detail()), ("title nas/disk", "d"));

    let t = Transition {
        kind: TransitionKind::Raised,
        alert: alert("nas/disk", Severity::Warn, T0),
        prev: None,
    };
    let mut ev = transition_event(&t, T0, &TimeZone::UTC);
    ev.set_field("code", "disk.full");
    ev.set_field("p.pct", "91");
    ev.set_field("p.detail", "own");
    ev.set_field("maintenance", "1");
    let r = AlertRec::from_event(&ev).unwrap();
    assert_eq!(r.code, "disk.full");
    assert_eq!(r.alert_params["pct"], "91");
    assert_eq!(
        (r.alert_params["detail"].as_str(), r.detail()),
        ("own", "d")
    );
    assert!(r.maintenance);

    // Params merged into the event's own.
    let mut ev = transition_event(&t, T0, &TimeZone::UTC);
    ev.set_field("acode", "disk.full");
    ev.params.insert("pct".into(), "91".into());
    let r = AlertRec::from_event(&ev).unwrap();
    assert_eq!((r.code.as_str(), r.alert_params.len()), ("disk.full", 1));
    assert_eq!((r.alert_params["pct"].as_str(), r.detail()), ("91", "d"));

    // Suppressed conditions show in a timeline but make no episode.
    ev.code = Some("alert.suppressed".into());
    let r = AlertRec::from_event(&ev).unwrap();
    assert!(episodes(&[r], []).is_empty());
}

#[test]
fn episodes_open_late_stay_active_or_get_lost() {
    let recs = [
        // Raised before the log starts.
        tr(TransitionKind::Cleared, "nas/a", Severity::Warn, T0 - H, T0),
        tr(TransitionKind::Raised, "nas/b", Severity::Warn, T0, T0),
        tr(
            TransitionKind::Escalated,
            "nas/b",
            Severity::Crit,
            T0,
            T0 + MIN,
        ),
        tr(TransitionKind::Raised, "gone/c", Severity::Warn, T0, T0),
    ];
    let act = alert("nas/b", Severity::Warn, T0);
    let e = episodes(&recs, [&act]);
    let get = |id: &str| e.iter().find(|x| x.id == id).unwrap();
    assert_eq!(
        (get("nas/a").start, get("nas/a").end),
        (T0 - H, End::Cleared(T0))
    );
    assert_eq!(
        (get("nas/b").end, get("nas/b").sev),
        (End::Active, Severity::Crit)
    );
    assert_eq!(get("gone/c").end, End::Lost);
    assert_eq!(get("gone/c").end_or(T0 + H), T0);
}

#[test]
fn noise_ranks_flapping_first_and_gives_advice() {
    let mut recs = Vec::new();
    for i in 0..21 {
        recs.extend(ep("nas/flap", Severity::Crit, T0 + i * 10 * MIN, MIN));
    }
    for i in 0..5 {
        recs.extend(ep("nas/unseen", Severity::Warn, T0 + i * 5 * H, H));
        recs.extend(ep("nas/short", Severity::Warn, T0 + i * 6 * H, MIN));
    }
    recs.extend(ep("nas/once", Severity::Warn, T0, H));
    let mut m = ep("nas/planned", Severity::Warn, T0, MIN);
    m[0].maintenance = true;
    recs.extend(m);
    recs.sort_by_key(|r| r.ts);
    let v = rows(&episodes(&recs, []), &recs, T0, 7);
    let ids: Vec<&str> = v.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, ["nas/flap", "nas/short", "nas/unseen", "nas/once"]);
    assert_eq!((v[0].score, v[0].advice), (100, Advice::Flapping));
    assert_eq!((v[0].raised, v[0].short_lived), (21, 21));
    assert_eq!((v[0].median_ms, v[0].max_ms), (Some(MIN), Some(MIN)));
    assert_eq!(v[1].advice, Advice::Short);
    assert_eq!(v[2].advice, Advice::NeverAcked);
    assert_eq!(v[3].advice, Advice::Ok);
    assert!(v[3].score < 5);
    let j = serde_json::to_value(&v[2]).unwrap();
    assert_eq!(j["advice"], "never_acked");
    assert_eq!(j["shortLived"], 0);
}

#[test]
fn report_groups_repeats_and_separates_action_from_recovered() {
    let mut recs: Vec<AlertRec> = Vec::new();
    recs.extend(ep("nas/reach", Severity::Crit, T0 + H, 5 * MIN));
    recs.extend(ep("nas/reach", Severity::Crit, T0 + 2 * H, 10 * MIN));
    recs.push(tr(
        TransitionKind::Raised,
        "pi/disk",
        Severity::Warn,
        T0 + H,
        T0 + H,
    ));
    // Raised the day before, recovered today.
    recs.push(tr(
        TransitionKind::Cleared,
        "mini/load",
        Severity::Warn,
        T0 - H,
        T0 + H,
    ));
    let mut m = ep("forge/stale", Severity::Crit, T0 + H, H);
    m[0].maintenance = true;
    recs.extend(m);
    let mut acked = out(alert("pi/fw", Severity::Warn, T0 - H));
    acked.ack = Some(AckView {
        mode: AckMode::Ack,
        until: None,
        by: "me".into(),
        at: T0,
    });
    let active = [
        out(alert("pi/disk", Severity::Warn, T0 + H)),
        out(alert("pi/raid", Severity::Crit, T0 + 3 * H)),
        out(alert("pi/raidrisk", Severity::Notice, T0 - H)),
        out(alert("forge/units", Severity::Warn, T0 - H)),
        acked,
    ];
    let known = ["nas", "pi", "mini", "forge", "calm"];
    let r = report(&recs, &active, &known, T0 + 5 * H);
    let b: Vec<(&str, u32)> = r.broke.iter().map(|i| (i.id.as_str(), i.times)).collect();
    assert_eq!(b, [("nas/reach", 2), ("pi/raid", 1), ("pi/disk", 1)]);
    let rec: Vec<(&str, i64)> = r
        .recovered
        .iter()
        .map(|i| (i.id.as_str(), i.active_ms.unwrap()))
        .collect();
    assert_eq!(rec, [("nas/reach", 15 * MIN), ("mini/load", 2 * H)]);
    let act: Vec<&str> = r.action.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(act, ["pi/raid", "pi/disk"]);
    assert_eq!(r.quiet, ["calm"]);
    let nas = r.hosts.iter().find(|h| h.host == "nas").unwrap();
    assert_eq!((nas.raised, nas.cleared, nas.down_ms), (2, 2, 0));
    let forge = r.hosts.iter().find(|h| h.host == "forge").unwrap();
    assert_eq!((forge.raised, forge.down_ms), (0, 0));
}

#[test]
fn an_alert_that_broke_again_is_not_recovered() {
    let mut recs = ep("nas/x", Severity::Warn, T0, MIN).to_vec();
    recs.push(tr(
        TransitionKind::Raised,
        "nas/x",
        Severity::Warn,
        T0 + H,
        T0 + H,
    ));
    let r = report(
        &recs,
        &[out(alert("nas/x", Severity::Warn, T0 + H))],
        &["nas"],
        T0 + 2 * H,
    );
    assert!(r.recovered.is_empty());
    assert_eq!((r.broke.len(), r.action.len()), (1, 1));
}

#[test]
fn downtime_is_the_union_clipped_to_the_day() {
    // Down since the day before until 01:00, and an overlapping shared outage until 02:00.
    let mut recs = vec![tr(
        TransitionKind::Cleared,
        "nas/stale",
        Severity::Crit,
        T0 - 5 * H,
        T0 + H,
    )];
    let mut o = ep("hub/outage", Severity::Crit, T0 + H / 2, 90 * MIN);
    for r in &mut o {
        r.code = "hub.link".into();
        r.alert_params.insert("hosts".into(), "nas, pi".into());
    }
    recs.extend(o);
    let r = report(&recs, &[], &["nas", "pi", "hub"], T0 + 30 * H);
    let d = |h: &str| r.hosts.iter().find(|x| x.host == h).unwrap().down_ms;
    assert_eq!((d("nas"), d("pi"), d("hub")), (2 * H, 90 * MIN, 0));
    assert!(r.quiet.is_empty());

    // Down through the whole day: known only from the clear two days later.
    let recs = [tr(
        TransitionKind::Cleared,
        "nas/stale",
        Severity::Crit,
        T0 - H,
        T0 + 48 * H,
    )];
    let r = report(&recs, &[], &["nas"], T0 + 50 * H);
    assert_eq!(r.hosts[0].down_ms, 24 * H);
    assert_eq!((r.hosts[0].cleared, r.recovered.len()), (0, 0));
}

fn down_of(r: &Report, h: &str) -> i64 {
    r.hosts.iter().find(|x| x.host == h).unwrap().down_ms
}

/// Runs the real tracker every 5 s over hosts that are silent in the given stretches, and
/// returns what the hub logs plus what is still active at the end.
fn sim(silent: &[(&str, i64, i64)], until: i64) -> (Vec<AlertRec>, Vec<AlertOut>) {
    let names = ["hub", "nas", "pi", "mini"];
    let mut seen = [T0; 4];
    let (mut tracker, mut active) = (Tracker::default(), BTreeMap::new());
    tracker.start(&active, T0 - H);
    let mut events: BTreeMap<String, Event> = BTreeMap::new();
    let mut now = T0;
    while now <= until {
        for (n, s) in names.iter().zip(&mut seen) {
            let off = |x: &&(&str, i64, i64)| x.0 == *n && (x.1..x.2).contains(&now);
            if silent.iter().find(off).is_none() {
                *s = now;
            }
        }
        let views: Vec<HostView> = names
            .iter()
            .zip(seen)
            .map(|(name, last_seen_ms)| HostView {
                name,
                last_seen_ms,
                state: None,
                metrics: None,
                inv: None,
            })
            .collect();
        let input = AlertInput {
            now_ms: now,
            hub_host: "hub",
            hosts: views,
            ..Default::default()
        };
        let o = tracker.evaluate(&mut active, &input, &[]);
        let logged = o.transitions.iter();
        let logged = logged.map(|t| transition_event(t, now, &TimeZone::UTC));
        for e in o.notes.into_iter().chain(logged) {
            events.insert(e.id.clone(), e);
        }
        now += 5000;
    }
    let mut recs: Vec<AlertRec> = events.values().filter_map(AlertRec::from_event).collect();
    recs.sort_by_key(|r| r.ts);
    (recs, active.into_values().map(out).collect())
}

/// Within one tracker step of `want`.
fn near(got: i64, want: i64) -> bool {
    (got - want).abs() <= 10_000
}

#[test]
fn quiet_time_of_a_recurring_alert_does_not_count() {
    let mut c = tr(
        TransitionKind::Cleared,
        "nas/x",
        Severity::Warn,
        T0 + H,
        T0 + 2 * H,
    );
    c.true_ms = Some(MIN);
    let recs = [
        tr(
            TransitionKind::Raised,
            "nas/x",
            Severity::Warn,
            T0 + H,
            T0 + H,
        ),
        c,
    ];
    let n = rows(&episodes(&recs, []), &recs, T0, 1);
    assert_eq!((n[0].median_ms, n[0].max_ms), (Some(MIN), Some(MIN)));
    assert_eq!(n[0].short_lived, 1);
    let r = report(&recs, &[], &["nas"], T0 + 5 * H);
    assert_eq!(r.recovered[0].active_ms, Some(MIN));
}

#[test]
fn a_recurring_host_down_counts_only_its_rounds() {
    // Six times silent for 3 minutes, every 8 minutes.
    let at = |i: i64| T0 + 10 * MIN + i * 8 * MIN;
    let off: Vec<_> = (0..6).map(|i| ("nas", at(i), at(i) + 3 * MIN)).collect();
    // Still raised, but quiet.
    let (recs, active) = sim(&off, T0 + H);
    assert_eq!(active.len(), 1);
    assert!(active[0].params.contains_key("quiet_since"));
    let r = report(&recs, &active, &["nas"], T0 + H);
    let d = down_of(&r, "nas");
    assert!(near(d / 6, 3 * MIN), "{d}");

    let (recs, active) = sim(&off, T0 + 2 * H);
    assert!(active.is_empty());
    let r = report(&recs, &[], &["nas"], T0 + 2 * H);
    let d = down_of(&r, "nas");
    assert!(near(d / 6, 3 * MIN), "{d}");
    let ms = r.recovered[0].active_ms.unwrap();
    assert!(ms > 6 * MIN && ms < 18 * MIN, "{ms}");

    // The rounds are not in the log: no more than the clear says.
    let clear: Vec<AlertRec> = recs
        .iter()
        .rfind(|r| r.true_ms.is_some())
        .cloned()
        .into_iter()
        .collect();
    let r = report(&clear, &[], &["nas"], T0 + 2 * H);
    assert!(near(down_of(&r, "nas"), clear[0].true_ms.unwrap()));
}

#[test]
fn each_host_of_a_shared_outage_has_its_own_down_time() {
    let s = 1000;
    let t = T0 + 10 * MIN;
    let off = [
        ("mini", t, t + 6 * MIN),
        ("nas", t + 20 * s, t + 8 * MIN),
        ("pi", t + 40 * s, t + 50 * MIN),
    ];
    let known = ["hub", "nas", "pi", "mini"];
    // One host is still missing.
    let (recs, active) = sim(&off, t + 10 * MIN);
    assert_eq!(active[0].params["missing"], "pi");
    let r = report(&recs, &active, &known, t + 10 * MIN);
    assert!(near(down_of(&r, "mini"), 6 * MIN), "{:?}", r.hosts);
    assert!(near(down_of(&r, "nas"), 8 * MIN - 20 * s), "{:?}", r.hosts);
    assert!(near(down_of(&r, "pi"), 10 * MIN - 40 * s), "{:?}", r.hosts);

    // Later it gets an alert of its own, then all is well.
    let (recs, active) = sim(&off, t + H);
    assert!(active.is_empty());
    let codes: Vec<&str> = recs
        .iter()
        .filter(|r| r.step == Step::Cleared)
        .map(|r| r.code.as_str())
        .collect();
    assert_eq!(codes, ["hub.link", "host.down"]);
    let r = report(&recs, &[], &known, t + H);
    assert!(near(down_of(&r, "mini"), 6 * MIN), "{:?}", r.hosts);
    assert!(near(down_of(&r, "nas"), 8 * MIN - 20 * s), "{:?}", r.hosts);
    assert!(near(down_of(&r, "pi"), 50 * MIN - 40 * s), "{:?}", r.hosts);
    assert_eq!(down_of(&r, "hub"), 0);

    // Only the clear is known: when the others came back is not, so they do not count.
    let clear = [recs
        .iter()
        .find(|r| r.step == Step::Cleared)
        .cloned()
        .unwrap()];
    let r = report(&clear, &[], &known, t + H);
    assert_eq!((down_of(&r, "mini"), down_of(&r, "nas")), (0, 0));
    assert!(down_of(&r, "pi") > 8 * MIN);
}

#[test]
fn a_host_that_drops_out_again_during_an_outage_counts_twice() {
    let p = |step, at: i64, missing: &str| {
        let mut r = tr(
            step,
            "hub/outage",
            Severity::Crit,
            T0 + 2 * MIN,
            T0 + at * MIN,
        );
        r.code = "hub.link".into();
        let seen = format!("{},{}", T0 + MIN, T0 + 30_000);
        for (k, v) in [
            ("hosts", "nas,pi"),
            ("last_seen", &seen),
            ("missing", missing),
        ] {
            r.alert_params.insert(k.into(), v.into());
        }
        r
    };
    let recs = [
        p(TransitionKind::Raised, 2, "nas,pi"),
        p(TransitionKind::Updated, 5, "nas"),
        p(TransitionKind::Updated, 7, "nas,pi"),
        p(TransitionKind::Cleared, 10, "nas,pi"),
    ];
    let r = report(&recs, &[], &["nas", "pi"], T0 + H);
    assert_eq!(down_of(&r, "nas"), 9 * MIN);
    assert_eq!(down_of(&r, "pi"), 5 * MIN - 30_000 + 3 * MIN);
}

fn ev(id: &str, host: &str, sev: Severity, ts: i64) -> Event {
    Event {
        id: id.into(),
        ts,
        host: host.into(),
        cat: Category::Sys,
        sev,
        msg: "m".into(),
        code: Some("sys.log".into()),
        ..Default::default()
    }
}

#[test]
fn incident_window_order_and_last_version() {
    let recs = [
        ep("nas/x", Severity::Crit, T0, 20 * MIN),
        ep("pi/y", Severity::Warn, T0 - 5 * MIN, MIN),
        ep("pi/old", Severity::Warn, T0 - H, MIN),
    ]
    .concat();
    let mut sorted = recs.clone();
    sorted.sort_by_key(|r| r.ts);
    let eps = episodes(&sorted, []);
    let now = T0 + 5 * H;
    for ts in [T0, T0 + 5 * MIN, T0 + 20 * MIN] {
        assert_eq!(find(&eps, "nas/x", ts, now).unwrap().start, T0);
    }
    assert!(find(&eps, "nas/x", T0 + H, now).is_none());
    assert!(find(&eps, "nas/nope", T0, now).is_none());
    let mut t = Timeline::new(find(&eps, "nas/x", T0, now).unwrap(), now);
    assert_eq!(t.window(), (T0 - 10 * MIN, T0 + 25 * MIN));
    for r in &sorted {
        t.alert(r);
    }
    let mut again = ev("e1", "nas", Severity::Info, T0 - MIN);
    t.event(again.clone());
    again.msg = "newer".into();
    t.event(again);
    t.event(ev("e2", "pi", Severity::Crit, T0));
    t.event(ev("e3", "nas", Severity::Crit, T0 - H));
    let inc = t.finish();
    let ids: Vec<&str> = inc.items.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, ["e1", "nas/x", "nas/x", "pi/y", "pi/y"]);
    assert_eq!(inc.items[0].msg, "newer");
    assert_eq!(inc.items[1].kind, ItemKind::Alert);
    assert_eq!(inc.items[1].code, "alert.raised");
    assert!(!inc.truncated);
    assert_eq!(inc.alert.cleared, Some(T0 + 20 * MIN));
}

#[test]
fn incident_is_capped_keeping_alerts_and_the_worst() {
    let recs = ep("nas/x", Severity::Crit, T0, MIN);
    let eps = episodes(&recs, []);
    let mut t = Timeline::new(&eps[0], T0 + H);
    recs.iter().for_each(|r| t.alert(r));
    t.event(ev("bad", "nas", Severity::Crit, T0 - 9 * MIN));
    for i in 0..5000 {
        t.event(ev(
            &format!("i{i}"),
            "nas",
            Severity::Info,
            T0 - 8 * MIN + i,
        ));
    }
    let inc = t.finish();
    assert!(inc.truncated);
    assert_eq!(inc.items.len(), MAX_ITEMS);
    assert!(inc.items.iter().any(|i| i.id == "bad"));
    assert_eq!(
        inc.items
            .iter()
            .filter(|i| i.kind == ItemKind::Alert)
            .count(),
        2
    );
}

#[test]
fn maintenance_limits_extend_and_expire() {
    let mut w = Windows::default();
    for m in [0, 4, 10_081, -5, i64::MAX] {
        assert_eq!(w.start("nas", m, "", "me", T0), Err(MaintError::Minutes));
    }
    let long = "x".repeat(201);
    for bad in ["a\nb", long.as_str()] {
        assert_eq!(w.start("nas", 5, bad, "me", T0), Err(MaintError::Reason));
    }
    w.start("nas", 5, " disk swap ", "me", T0).unwrap();
    assert_eq!(w.0["nas"].reason, "disk swap");
    // Extending keeps the start.
    let r = w.start("nas", 60, "", "me", T0 + MIN).unwrap();
    assert_eq!((r.since, r.until), (T0, T0 + 61 * MIN));
    assert_eq!(w.hosts(T0 + 60 * MIN), hosts(&["nas"]));
    assert!(w.expire(T0 + 60 * MIN).is_empty());
    // Over at the exact end, also before the next expiry run.
    assert!(w.hosts(T0 + 61 * MIN).is_empty());
    assert!(w.active("nas", T0 + 61 * MIN).is_none());
    assert_eq!(w.expire(T0 + 61 * MIN).len(), 1);
    assert!(w.0.is_empty());
}

#[test]
fn days_follow_the_zone() {
    let tz = TimeZone::get("Asia/Jakarta").unwrap();
    let (a, b) = day_bounds("2026-12-22", &tz).unwrap();
    assert_eq!(b - a, 24 * H);
    assert_eq!(days_between(a, b - 1, 14, &tz), ["2026-12-22"]);
    assert_eq!(days_between(a - 1, b, 14, &tz).len(), 3);
    assert_eq!(days_between(a - 1, b, 2, &tz), ["2026-12-22", "2026-12-23"]);
    assert!(day_bounds("2026-02-30", &tz).is_none());
    assert!(day_bounds("../../etc", &tz).is_none());
    let ny = TimeZone::get("America/New_York").unwrap();
    let (a, b) = day_bounds("2026-03-08", &ny).unwrap();
    assert_eq!(b - a, 23 * H);
}
