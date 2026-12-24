//! UPS alert rules and the SMART-trend alerts fed through `evaluate_with`.
use noc_domain::alert::{Alert, AlertInput, HostView, evaluate, evaluate_with, inv_alert_key};
use noc_domain::inv::*;
use noc_domain::model::Metrics;
use noc_domain::severity::Severity;
use noc_domain::smarttrend::{MS_PER_DAY, SmartTrends};
use noc_domain::ups::Ups;
use std::collections::{BTreeMap, BTreeSet};

const NOW: i64 = 1_800_000_000_000;

fn ups(status: &str, battery: f64, runtime: i64) -> Ups {
    Ups {
        name: "apc".into(),
        status: status.into(),
        battery,
        runtime,
        load: 20.0,
        input_v: 230.0,
        ..Default::default()
    }
}

fn run(inv: &Inventory, extra: &SmartTrends) -> BTreeMap<String, Severity> {
    let m = Metrics::default();
    let input = AlertInput {
        hosts: vec![HostView {
            name: "h",
            last_seen_ms: NOW,
            metrics: Some(&m),
            state: None,
            inv: Some(inv),
        }],
        ignore_units: &BTreeSet::new(),
        ssh_brute: vec![],
        web_access: vec![],
        capacity: vec![],
        flaps: vec![],
        now_ms: NOW,
        ..Default::default()
    };
    let mut act: BTreeMap<String, Alert> = BTreeMap::new();
    evaluate_with(&mut act, &input, &extra.alerts("h"));
    act.into_iter().map(|(k, a)| (k, a.sev)).collect()
}

fn with_ups(u: Ups) -> Inventory {
    Inventory {
        ups: vec![u],
        ..Default::default()
    }
}

#[test]
fn mains_ok_is_quiet() {
    let a = run(&with_ups(ups("OL CHRG", 100.0, 1800)), &Default::default());
    assert!(a.keys().all(|k| !k.contains("ups")), "{a:?}");
}

#[test]
fn on_battery_warns_then_crits() {
    let t = SmartTrends::default();
    let a = run(&with_ups(ups("OB DISCHRG", 90.0, 1500)), &t);
    assert_eq!(a["h/ups-onbattery-apc"], Severity::Warn);
    assert!(!a.contains_key("h/ups-battery-low-apc"));
    let a = run(&with_ups(ups("OB DISCHRG", 40.0, 240)), &t);
    assert_eq!(a["h/ups-onbattery-apc"], Severity::Crit);
    let a = run(&with_ups(ups("OB LB", 15.0, 600)), &t);
    assert_eq!(a["h/ups-onbattery-apc"], Severity::Crit);
    assert_eq!(a["h/ups-battery-low-apc"], Severity::Crit);
}

#[test]
fn unknown_runtime_does_not_crit() {
    let a = run(&with_ups(ups("OB", 80.0, -1)), &Default::default());
    assert_eq!(a["h/ups-onbattery-apc"], Severity::Warn);
}

#[test]
fn low_charge_and_replace_battery_warn() {
    let t = SmartTrends::default();
    let a = run(&with_ups(ups("OL CHRG", 12.0, 300)), &t);
    assert_eq!(a["h/ups-battery-low-apc"], Severity::Warn);
    let a = run(&with_ups(ups("OL RB", 100.0, 900)), &t);
    assert_eq!(a["h/ups-battery-low-apc"], Severity::Warn);
}

#[test]
fn ups_alerts_are_carried_without_inventory() {
    assert!(inv_alert_key("ups-onbattery-apc"));
    let inv: &'static Inventory = Box::leak(Box::new(with_ups(ups("OB", 80.0, 900))));
    let m = Metrics::default();
    let none = BTreeSet::new();
    let mk = |inv: Option<&'static Inventory>| AlertInput {
        hosts: vec![HostView {
            name: "h",
            last_seen_ms: NOW,
            metrics: Some(&m),
            state: None,
            inv,
        }],
        ignore_units: &none,
        ssh_brute: vec![],
        web_access: vec![],
        capacity: vec![],
        flaps: vec![],
        now_ms: NOW,
        ..Default::default()
    };
    let mut act = BTreeMap::new();
    evaluate(&mut act, &mk(Some(inv)));
    assert!(act.contains_key("h/ups-onbattery-apc"));
    evaluate(&mut act, &mk(None));
    assert!(act.contains_key("h/ups-onbattery-apc"));
}

#[test]
fn smart_trend_alert_flows_through_evaluate_with() {
    let mut t = SmartTrends::default();
    for d in 0..8 {
        let disk = SmartDisk {
            dev: "/dev/sda".into(),
            realloc: if d == 7 { 12 } else { 0 },
            wear: -1.0,
            passed: true,
            ..Default::default()
        };
        t.record("h", &[disk], 20_000 * MS_PER_DAY + d * MS_PER_DAY);
    }
    let a = run(&Inventory::default(), &t);
    assert_eq!(a["h/smart-trend-sda"], Severity::Crit);
}

#[test]
fn inventory_without_ups_field_parses() {
    let v: Inventory = serde_json::from_str(r#"{"gateway":"1.1.1.1"}"#).unwrap();
    assert!(v.ups.is_empty());
    let j = serde_json::to_string(&with_ups(ups("OL", 100.0, 10))).unwrap();
    assert!(j.contains("\"inputV\":230"), "{j}");
}
