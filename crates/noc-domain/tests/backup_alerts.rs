//! Alert rules for backup freshness and certificate expiry.
use noc_domain::alert::{Alert, AlertInput, HostView, TransitionKind, evaluate, inv_alert_key};
use noc_domain::inv::*;
use noc_domain::model::Metrics;
use noc_domain::severity::Severity;
use std::collections::{BTreeMap, BTreeSet};

const NOW: i64 = 1_800_000_000_000;

fn run(
    active: &mut BTreeMap<String, Alert>,
    inv: Option<&Inventory>,
) -> Vec<(TransitionKind, String)> {
    let m = Metrics {
        def_iface: "eth0".into(),
        ..Default::default()
    };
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
        capacity: vec![],
        flaps: vec![],
        now_ms: NOW,
        ..Default::default()
    };
    evaluate(active, &input)
        .into_iter()
        .map(|t| (t.kind, t.alert.id))
        .collect()
}

fn ids(inv: &Inventory) -> BTreeMap<String, Severity> {
    let mut act = BTreeMap::new();
    run(&mut act, Some(inv));
    act.into_iter().map(|(k, a)| (k, a.sev)).collect()
}

fn backup(name: &str, age_h: i64, max_h: u64) -> BackupStatus {
    BackupStatus {
        name: name.into(),
        path: "/b/*.tar".into(),
        last: if age_h < 0 {
            0
        } else {
            NOW - age_h * 3_600_000
        },
        max_age: max_h * 3600,
        ..Default::default()
    }
}

#[test]
fn backup_alerts() {
    let inv = Inventory {
        backups: vec![
            backup("fresh", 3, 26),
            backup("late", 30, 26),
            backup("very-late", 60, 26),
            backup("empty", -1, 26),
        ],
        ..Default::default()
    };
    let m = ids(&inv);
    assert!(!m.contains_key("h/backup-fresh"));
    assert_eq!(m["h/backup-late"], Severity::Warn);
    assert_eq!(m["h/backup-very-late"], Severity::Crit);
    assert_eq!(m["h/backup-empty"], Severity::Crit);
    assert!(inv_alert_key("backup-late") && inv_alert_key("cert-a:443"));
}

#[test]
fn backup_recovers_when_fresh() {
    let mut act = BTreeMap::new();
    let mut inv = Inventory {
        backups: vec![backup("db", 60, 26)],
        ..Default::default()
    };
    run(&mut act, Some(&inv));
    assert!(act.contains_key("h/backup-db"));
    inv.backups[0] = backup("db", 1, 26);
    let t = run(&mut act, Some(&inv));
    assert!(
        t.iter()
            .any(|(k, id)| *k == TransitionKind::Cleared && id == "h/backup-db"),
        "{t:?}"
    );
    assert!(act.is_empty());
}

fn cert(target: &str, days: i64) -> CertInfo {
    CertInfo {
        target: target.into(),
        kind: "tls".into(),
        issuer: "R3".into(),
        not_after: NOW + days * 86_400_000 + 1000,
        ..Default::default()
    }
}

#[test]
fn cert_alerts() {
    let inv = Inventory {
        certs: vec![
            cert("ok:443", 60),
            cert("warn:443", 20),
            cert("crit:443", 6),
            cert("gone:443", -2),
            CertInfo {
                target: "err:443".into(),
                err: "timeout".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let m = ids(&inv);
    assert!(!m.contains_key("h/cert-ok:443"));
    assert!(!m.contains_key("h/cert-err:443"));
    assert_eq!(m["h/cert-warn:443"], Severity::Warn);
    assert_eq!(m["h/cert-crit:443"], Severity::Crit);
    assert_eq!(m["h/cert-gone:443"], Severity::Crit);
}
