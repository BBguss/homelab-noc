//! Ports of Go `TestAlertRecoveredWhileHubDownIsClearedAfterRestart` and
//! `TestAlertStillActiveAfterRestartIsNotRaisedAgain` (hub_test.go:132-170),
//! with two hubs over the same data dir.
use jiff::tz::TimeZone;
use noc_app::{Bus, Hub, HubConfig};
use noc_domain::model::{Metrics, State};
use noc_domain::severity::Category;
use noc_proto::Ingest;
use noc_store_jsonl::{JsonAlertStore, JsonlEventLog};
use std::path::Path;
use std::sync::Arc;

const T0: i64 = 1_700_000_000_000;

struct NullBus;
impl Bus for NullBus {
    fn publish(&self, _kind: &'static str, _json: String) {}
}

fn hub_in(dir: &Path) -> Hub {
    Hub::new(
        HubConfig {
            ignore_units: Default::default(),
            tz: TimeZone::get("Asia/Jakarta").unwrap(),
            hostname: "hubhost".into(),
            version: "9.9".into(),
            ..Default::default()
        },
        Box::new(JsonlEventLog::new(dir.to_path_buf()).unwrap()),
        Box::new(JsonAlertStore::new(dir.to_path_buf())),
        Arc::new(NullBus),
    )
}

fn report(h: &mut Hub, failed: &[&str], now: i64) {
    h.ingest(
        Ingest {
            host: "host-a".into(),
            metrics: Some(Metrics {
                ts: now,
                mem_total: 1000,
                mem_used: 100,
                def_iface: "eth0".into(),
                ..Default::default()
            }),
            state: Some(State {
                failed_units: failed.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            }),
            ..Default::default()
        },
        now,
    );
}

fn alert_msgs(h: &Hub) -> Vec<(String, std::collections::BTreeMap<String, String>)> {
    h.events()
        .iter()
        .filter(|e| e.cat == Category::Alert)
        .map(|e| (e.msg.clone(), e.fields.clone()))
        .collect()
}

#[test]
fn alert_recovered_while_hub_down_is_cleared_after_restart() {
    let t = tempfile::tempdir().unwrap();
    let mut h1 = hub_in(t.path());
    h1.start(T0);
    report(&mut h1, &["logrotate.service"], T0 + 1000);
    h1.eval(T0 + 2000);
    let since = h1.active_alerts()["host-a/units"].since;
    drop(h1);

    let mut h2 = hub_in(t.path());
    assert_eq!(h2.start(T0 + 60_000), 1);
    let before = alert_msgs(&h2).len();
    h2.eval(T0 + 61_000); // no host has reported yet: nothing may be cleared on a guess
    assert_eq!(alert_msgs(&h2).len(), before);
    assert_eq!(h2.active_alerts().len(), 1);

    report(&mut h2, &[], T0 + 62_000);
    h2.eval(T0 + 62_000);
    let evs = alert_msgs(&h2);
    let cleared: Vec<_> = evs
        .iter()
        .filter(|(m, _)| m.starts_with("CLEARED 1 systemd unit failed — logrotate.service"))
        .collect();
    assert_eq!(cleared.len(), 1, "{evs:?}");
    assert_eq!(
        evs.len(),
        before + 1,
        "exactly one new alert event: {evs:?}"
    );
    let want_since = jiff::Timestamp::from_millisecond(since)
        .unwrap()
        .to_zoned(TimeZone::get("Asia/Jakarta").unwrap())
        .strftime("%Y-%m-%dT%H:%M:%S%:z")
        .to_string();
    assert_eq!(cleared[0].1["since"], want_since);
    assert!(h2.active_alerts().is_empty());
}

#[test]
fn alert_still_active_after_restart_is_not_raised_again() {
    let t = tempfile::tempdir().unwrap();
    let mut h1 = hub_in(t.path());
    h1.start(T0);
    report(&mut h1, &["logrotate.service"], T0 + 1000);
    h1.eval(T0 + 2000);
    drop(h1);

    let mut h2 = hub_in(t.path());
    h2.start(T0 + 60_000);
    // h1's own RAISED event is reloaded from disk; nothing new may follow it.
    let before = alert_msgs(&h2);
    assert_eq!(before.len(), 1, "{before:?}");
    report(&mut h2, &["logrotate.service"], T0 + 61_000);
    h2.eval(T0 + 62_000);
    assert_eq!(alert_msgs(&h2), before, "re-raised after restart");
    assert_eq!(h2.active_alerts().len(), 1);
}
