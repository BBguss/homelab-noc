//! SMART trends in the hub: daily snapshots on ingest, `smart-trend-<disk>` alerts,
//! persistence through the port, and clearing when the host is forgotten.
mod fakes;
use fakes::*;
use noc_app::SmartStore;
use noc_domain::inv::{Inventory, SmartDisk};
use noc_domain::model::Metrics;
use noc_domain::severity::Severity;
use noc_domain::smarttrend::{MS_PER_DAY, SmartTrends};
use noc_proto::Ingest;
use std::sync::{Arc, Mutex};

const D0: i64 = 20_500 * MS_PER_DAY;

#[derive(Clone, Default)]
struct MemSmart(Arc<Mutex<(SmartTrends, usize)>>);

impl SmartStore for MemSmart {
    fn load(&self) -> anyhow::Result<SmartTrends> {
        Ok(self.0.lock().unwrap().0.clone())
    }
    fn save(&self, t: &SmartTrends) -> anyhow::Result<()> {
        let mut g = self.0.lock().unwrap();
        g.0 = t.clone();
        g.1 += 1;
        Ok(())
    }
}

fn ingest(realloc: u64) -> Ingest {
    Ingest {
        host: "nas".into(),
        metrics: Some(Metrics::default()),
        inv: Some(Inventory {
            smart: vec![SmartDisk {
                dev: "/dev/sda".into(),
                passed: true,
                realloc,
                hours: 5000,
                wear: -1.0,
                ..Default::default()
            }],
            ..Default::default()
        }),
        ..Default::default()
    }
}

#[test]
fn snapshots_alert_persist_and_forget() {
    let mut r = rig();
    let st = MemSmart::default();
    r.hub.set_smart_store(Box::new(st.clone()));
    for d in 0..8 {
        let now = D0 + d * MS_PER_DAY;
        r.hub.ingest(ingest(0), now);
    }
    assert!(!r.hub.active_alerts().contains_key("nas/smart-trend-sda"));
    let now = D0 + 8 * MS_PER_DAY;
    r.hub.ingest(ingest(12), now);
    let a = &r.hub.active_alerts()["nas/smart-trend-sda"];
    assert_eq!(a.sev, Severity::Crit);
    assert!(a.detail.contains("realloc +12"), "{}", a.detail);

    let h = r.hub.smart_history("nas");
    assert_eq!(h.disks.len(), 1);
    assert_eq!(h.disks[0].points.len(), 9);
    assert_eq!(h.disks[0].d7.as_ref().unwrap().realloc, 12);
    assert!(r.hub.smart_history("other").disks.is_empty());

    // written out (throttled), and again on flush
    r.hub.flush_journal(now);
    assert!(st.0.lock().unwrap().1 >= 1);
    assert_eq!(st.load().unwrap().hosts["nas"]["sda"].len(), 9);

    // a restarted hub reloads the history and keeps alerting
    let mut r2 = rig();
    r2.hub.set_smart_store(Box::new(st.clone()));
    assert_eq!(r2.hub.smart_history("nas").disks[0].points.len(), 9);

    assert!(r.hub.forget("nas"));
    assert!(!r.hub.active_alerts().contains_key("nas/smart-trend-sda"));
    assert!(r.hub.smart_history("nas").disks.is_empty());
    assert!(st.load().unwrap().hosts.is_empty());
}

#[test]
fn no_store_still_works() {
    let mut r = rig();
    for d in 0..3 {
        r.hub.ingest(ingest(d as u64), D0 + d * MS_PER_DAY);
    }
    assert_eq!(r.hub.smart_history("nas").disks[0].points.len(), 3);
}
