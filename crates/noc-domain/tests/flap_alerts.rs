use noc_domain::alert::{Alert, AlertInput, HostView, evaluate};
use noc_domain::flap::{FlapAlert, flap_alert_key};
use noc_domain::severity::Severity;
use std::collections::{BTreeMap, BTreeSet};

fn run(active: &mut BTreeMap<String, Alert>, flaps: Vec<FlapAlert>, now: i64) {
    let input = AlertInput {
        hosts: vec![HostView {
            name: "h",
            last_seen_ms: now,
            metrics: None,
            state: None,
            inv: None,
        }],
        ignore_units: &BTreeSet::new(),
        ssh_brute: vec![],
        web_access: vec![],
        capacity: vec![],
        flaps,
        now_ms: now,
        ..Default::default()
    };
    evaluate(active, &input);
}

#[test]
fn flap_alert_raises_escalates_and_clears() {
    let mut active = BTreeMap::new();
    let f = |count, sev| FlapAlert {
        host: "h".into(),
        name: "api".into(),
        count,
        sev,
    };
    run(&mut active, vec![f(3, Severity::Warn)], 1);
    let a = &active["h/flap-h-api"];
    assert_eq!(a.sev, Severity::Warn);
    assert!(flap_alert_key("flap-h-api"));
    assert!(a.detail.contains('3'));
    run(&mut active, vec![f(11, Severity::Crit)], 2);
    assert_eq!(active["h/flap-h-api"].sev, Severity::Crit);
    run(&mut active, vec![], 3);
    assert!(active.is_empty());
}
