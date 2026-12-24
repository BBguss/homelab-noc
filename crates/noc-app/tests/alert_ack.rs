//! Hub alert acknowledgement: payload decoration, events, auto-unack, persistence, and the
//! `acked` mark that keeps notifications quiet.
mod fakes;
use fakes::*;
use noc_app::AckStore;
use noc_domain::alert::{AckMode, Acks};
use noc_domain::event::Event;
use noc_domain::model::State;
use noc_proto::Ingest;
use std::sync::{Arc, Mutex};

const T0: i64 = 1_700_000_001_000;
const H: i64 = 3_600_000;

#[derive(Clone, Default)]
struct MemAcks(Arc<Mutex<Acks>>);

impl AckStore for MemAcks {
    fn save(&self, a: &Acks) -> anyhow::Result<()> {
        *self.0.lock().unwrap() = a.clone();
        Ok(())
    }
    fn load(&self) -> anyhow::Result<Acks> {
        Ok(self.0.lock().unwrap().clone())
    }
}

fn units(r: &mut Rig, list: &[&str], now: i64) {
    r.hub.ingest(
        Ingest {
            host: "h".into(),
            state: Some(State {
                failed_units: list.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            }),
            ..Default::default()
        },
        now,
    );
}

fn events(r: &Rig, code: &str) -> Vec<Event> {
    r.hub
        .events()
        .iter()
        .filter(|e| e.code.as_deref() == Some(code))
        .cloned()
        .collect()
}

fn last_alerts_json(r: &Rig) -> serde_json::Value {
    let msgs = r.bus.msgs.lock().unwrap();
    let (_, j) = msgs.iter().rev().find(|m| m.0 == "alerts").unwrap();
    serde_json::from_str(j).unwrap()
}

#[test]
fn ack_decorates_payload_logs_and_persists() {
    let mut r = rig();
    let store = MemAcks::default();
    r.hub.set_ack_store(Box::new(store.clone()));
    units(&mut r, &["a.service"], T0);
    let v = r
        .hub
        .ack("h/units", AckMode::Ack, None, "Firefox", T0 + 1)
        .unwrap();
    assert_eq!(v.by, "Firefox");
    let j = last_alerts_json(&r);
    assert_eq!(j[0]["id"], "h/units");
    assert_eq!(j[0]["ack"]["mode"], "ack");
    assert_eq!(j[0]["ack"]["at"], T0 + 1);
    let snap = r.hub.snapshot(T0 + 2);
    assert_eq!(snap.alerts[0].ack.as_ref().unwrap().by, "Firefox");
    let ev = &events(&r, "alert.acked")[0];
    assert_eq!(ev.host, "h");
    assert_eq!(ev.params["alert"], "h/units");
    assert_eq!(ev.params["mode"], "ack");
    assert!(store.0.lock().unwrap().get("h/units").is_some());
    assert!(r.hub.is_acked("h/units", T0 + 2));
    assert_eq!(r.hub.unacked_alerts(T0 + 2).count(), 0);
    assert!(
        r.hub
            .ack("h/nope", AckMode::Ack, None, "x", T0 + 3)
            .is_err()
    );
    // A new hub with the same store keeps the ack.
    let mut r2 = rig();
    r2.hub.set_ack_store(Box::new(store.clone()));
    units(&mut r2, &["a.service"], T0 + 10);
    assert!(r2.hub.is_acked("h/units", T0 + 10));
}

#[test]
fn sig_change_lifts_ack_and_logs_unack() {
    let mut r = rig();
    units(&mut r, &["a.service"], T0);
    r.hub
        .ack("h/units", AckMode::Ack, None, "me", T0 + 1)
        .unwrap();
    units(&mut r, &["a.service", "b.service"], T0 + 2000);
    assert!(!r.hub.is_acked("h/units", T0 + 2000));
    let un = events(&r, "alert.unacked");
    assert_eq!(un.len(), 1);
    assert_eq!(un[0].params["reason"], "changed");
    // The UPDATED transition is not marked acked: it happened after the ack stopped holding.
    let upd = events(&r, "alert.updated");
    assert!(!upd[0].fields.contains_key("acked"));
    assert!(last_alerts_json(&r)[0].get("ack").is_none());
}

#[test]
fn clear_removes_ack_and_marks_cleared_acked() {
    let mut r = rig();
    units(&mut r, &["a.service"], T0);
    r.hub
        .ack("h/units", AckMode::Ack, None, "me", T0 + 1)
        .unwrap();
    units(&mut r, &[], T0 + 2000);
    let cl = events(&r, "alert.cleared");
    assert_eq!(cl[0].fields["acked"], "ack");
    // No unack event for a clear (the clear itself is logged).
    assert!(events(&r, "alert.unacked").is_empty());
    // It recurs: raised again and not acked, so it notifies.
    units(&mut r, &["a.service"], T0 + 4000);
    let raised = events(&r, "alert.raised");
    assert!(!raised.last().unwrap().fields.contains_key("acked"));
    assert!(!r.hub.is_acked("h/units", T0 + 4000));
}

#[test]
fn mute_survives_clear_and_marks_raise() {
    let mut r = rig();
    units(&mut r, &["synoindex.service"], T0);
    r.hub
        .ack("h/units", AckMode::Mute, None, "me", T0 + 1)
        .unwrap();
    units(&mut r, &[], T0 + 2000);
    assert_eq!(r.hub.mutes().len(), 1);
    units(&mut r, &["other.service"], T0 + 4000);
    let raised = events(&r, "alert.raised");
    assert_eq!(raised.last().unwrap().fields["acked"], "mute");
    assert!(r.hub.is_acked("h/units", T0 + 4000));
    assert!(r.hub.unack("h/units", "me", T0 + 5000));
    assert!(!r.hub.unack("h/units", "me", T0 + 5001));
    assert!(r.hub.mutes().is_empty());
    let un = events(&r, "alert.unacked");
    assert_eq!(un[0].params["reason"], "manual");
    assert_eq!(un[0].params["by"], "me");
}

#[test]
fn snooze_expires_on_eval() {
    let mut r = rig();
    units(&mut r, &["a.service"], T0);
    r.hub
        .ack("h/units", AckMode::Snooze, Some(T0 + H), "me", T0 + 1)
        .unwrap();
    // Keep the host fresh so only the snooze runs out.
    units(&mut r, &["a.service"], T0 + H - 1000);
    assert!(r.hub.is_acked("h/units", T0 + H - 1000));
    units(&mut r, &["a.service"], T0 + H);
    assert!(!r.hub.is_acked("h/units", T0 + H));
    assert_eq!(events(&r, "alert.unacked")[0].params["reason"], "expired");
}
