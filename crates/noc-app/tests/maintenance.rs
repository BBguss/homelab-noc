//! Hub maintenance windows: events, publishing, expiry, persistence, removed hosts.
mod fakes;
use fakes::*;
use noc_app::MaintStore;
use noc_domain::event::Event;
use noc_domain::maintenance::Windows;
use noc_proto::Ingest;
use std::sync::{Arc, Mutex};

const T0: i64 = 1_800_000_000_000;
const MIN: i64 = 60_000;

#[derive(Clone, Default)]
struct Mem(Arc<Mutex<Windows>>);

impl MaintStore for Mem {
    fn save(&self, w: &Windows) -> anyhow::Result<()> {
        *self.0.lock().unwrap() = w.clone();
        Ok(())
    }
    fn load(&self) -> anyhow::Result<Windows> {
        Ok(self.0.lock().unwrap().clone())
    }
}

fn rig_nas(store: &Mem) -> Rig {
    let mut r = rig();
    r.hub.set_maintenance_store(Box::new(store.clone()));
    let i = Ingest {
        host: "nas".into(),
        ..Default::default()
    };
    r.hub.ingest(i, T0);
    r
}

fn events(r: &Rig, code: &str) -> Vec<Event> {
    let all = r.hub.events().iter();
    all.filter(|e| e.code.as_deref() == Some(code))
        .cloned()
        .collect()
}

#[test]
fn start_publishes_and_expiry_is_logged_once() {
    let store = Mem::default();
    let mut r = rig_nas(&store);
    r.bus.clear();
    let m = r
        .hub
        .maintenance_start("nas", 10, "disk swap", "me", T0)
        .unwrap();
    assert_eq!((m.since, m.until), (T0, T0 + 10 * MIN));
    assert_eq!(r.bus.kinds(), ["event", "host"]);
    assert_eq!(r.hub.snapshot(T0).hosts[0].host.maintenance, Some(m));
    let e = &events(&r, "maint.started")[0];
    assert_eq!(
        (e.host.as_str(), e.params["reason"].as_str()),
        ("nas", "disk swap")
    );
    assert!(r.hub.maintenance_hosts(T0 + 9 * MIN).contains("nas"));
    assert_eq!(store.0.lock().unwrap().0.len(), 1);

    for s in 0..3 {
        r.hub.eval(T0 + 10 * MIN + s * 1000);
    }
    let e = events(&r, "maint.ended");
    assert_eq!((e.len(), e[0].params["reason"].as_str()), (1, "expired"));
    assert!(
        r.hub.snapshot(T0 + 11 * MIN).hosts[0]
            .host
            .maintenance
            .is_none()
    );
    assert!(store.0.lock().unwrap().0.is_empty());
    assert!(!r.hub.maintenance_end("nas", "me", T0 + 11 * MIN));
}

#[test]
fn manual_end_restart_and_removed_host() {
    let store = Mem::default();
    let mut r = rig_nas(&store);
    r.hub.maintenance_start("nas", 10, "", "me", T0).unwrap();
    assert!(r.hub.maintenance_end("nas", "me", T0 + MIN));
    let e = &events(&r, "maint.ended")[0];
    assert_eq!(
        (e.params["reason"].as_str(), e.params["by"].as_str()),
        ("manual", "me")
    );

    r.hub.maintenance_start("nas", 10, "", "me", T0).unwrap();
    // A restarted hub still holds the window, before the host reports again.
    let mut r2 = rig();
    r2.hub.set_maintenance_store(Box::new(store.clone()));
    assert_eq!(r2.hub.maintenance_list(T0 + MIN).len(), 1);
    // It ran out while the hub was down.
    r2.hub.eval(T0 + 60 * MIN);
    assert_eq!(events(&r2, "maint.ended").len(), 1);

    r.hub.maintenance_start("nas", 10, "", "me", T0).unwrap();
    assert!(r.hub.forget("nas"));
    assert!(store.0.lock().unwrap().0.is_empty());
    assert!(r.hub.maintenance_list(T0).is_empty());
}
